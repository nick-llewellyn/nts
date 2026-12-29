//! NTS-KE record codec (RFC 8915 §4).
//!
//! Operates on byte slices and `Vec<u8>` only. The handshake driver in
//! `super::ke` is responsible for moving these over a TLS stream.

use std::fmt;

use zeroize::Zeroizing;

/// Hard cap on a single NTS-KE message we'll accept on the wire.
///
/// RFC 8915 §4 states that clients SHOULD accept NTS-KE responses of at
/// least 65,536 octets (64 KiB). Real-world 8-cookie responses are ~1 KiB;
/// capping at 64 KiB satisfies the RFC floor while bounding memory use.
pub const MAX_MESSAGE_BYTES: usize = 65_536;

/// Record-type identifiers from the IANA registry (RFC 8915 §7.6).
pub mod record_type {
    pub const END_OF_MESSAGE: u16 = 0;
    pub const NEXT_PROTOCOL: u16 = 1;
    pub const ERROR: u16 = 2;
    pub const WARNING: u16 = 3;
    pub const AEAD_ALGORITHM: u16 = 4;
    pub const NEW_COOKIE: u16 = 5;
    pub const NTPV4_SERVER: u16 = 6;
    pub const NTPV4_PORT: u16 = 7;
}

/// IANA "Network Time Security Next Protocols" registry (RFC 8915 §7.7).
pub const NEXT_PROTO_NTPV4: u16 = 0;

/// IANA "AEAD Algorithm" registry — the IDs we either support or recognize.
///
/// Per the registry at <https://www.iana.org/assignments/aead-parameters>,
/// SIV-CMAC variants and GCM-SIV variants share the registry; RFC 8915 §5.1
/// only lists the SIV-CMAC family but RFC 8452 (GCM-SIV) is registered too
/// and sees field deployment.
pub mod aead {
    pub const AES_SIV_CMAC_256: u16 = 15;
    #[cfg(test)]
    pub const AES_SIV_CMAC_384: u16 = 16;
    pub const AES_SIV_CMAC_512: u16 = 17;
    pub const AES_128_GCM_SIV: u16 = 30;
    pub const AES_256_GCM_SIV: u16 = 31;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub critical: bool,
    pub kind: RecordKind,
}

#[derive(Clone, PartialEq, Eq)]
pub enum RecordKind {
    EndOfMessage,
    NextProtocol(Vec<u16>),
    Error(ErrorCode),
    Warning(WarningCode),
    AeadAlgorithm(Vec<u16>),
    /// Server-issued NTS cookie (RFC 8915 §4.1.6). Wrapped in
    /// [`Zeroizing`] so the bytes are wiped from RAM when the record
    /// drops — closing the liveness exposure between the parser and
    /// the [`crate::nts::cookies::CookieJar`] (bd nts-8ey). A
    /// recovered cookie lets an attacker impersonate the original
    /// client to the NTS server for the lifetime of the cookie's
    /// server-side AEAD key, so the wrap matches the
    /// `ZeroizeOnDrop` discipline the jar already applies to its
    /// stored cookies.
    NewCookie(Zeroizing<Vec<u8>>),
    Server(String),
    Port(u16),
    Unknown {
        record_type: u16,
        body: Vec<u8>,
    },
}

/// Manual `Debug` that redacts the [`RecordKind::NewCookie`] payload.
/// The other variants pass through to their natural rendering. The
/// cookie body is RFC 8915 §6 authentication material — a recovered
/// cookie lets an attacker impersonate the original client to the NTS
/// server for the lifetime of the cookie's server-side AEAD key — and
/// must not leak via accidental `{:?}` in logs, panic messages, or
/// diagnostic output. The `Zeroizing<Vec<u8>>` wrapper closes the
/// freed-allocation surface; this `Debug` impl closes the formatting
/// surface (`Zeroizing<Vec<u8>>`'s derived `Debug` would otherwise
/// delegate to the inner `Vec<u8>::Debug` and emit the bytes
/// verbatim). Mirrors the redaction on
/// [`crate::nts::ke::KeOutcome`] and
/// [`crate::nts::cookies::CookieJar`].
impl fmt::Debug for RecordKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EndOfMessage => f.write_str("EndOfMessage"),
            Self::NextProtocol(v) => f.debug_tuple("NextProtocol").field(v).finish(),
            Self::Error(c) => f.debug_tuple("Error").field(c).finish(),
            Self::Warning(c) => f.debug_tuple("Warning").field(c).finish(),
            Self::AeadAlgorithm(v) => f.debug_tuple("AeadAlgorithm").field(v).finish(),
            Self::NewCookie(b) => f
                .debug_tuple("NewCookie")
                .field(&format_args!("<redacted; {} bytes>", b.len()))
                .finish(),
            Self::Server(s) => f.debug_tuple("Server").field(s).finish(),
            Self::Port(p) => f.debug_tuple("Port").field(p).finish(),
            Self::Unknown { record_type, body } => f
                .debug_struct("Unknown")
                .field("record_type", record_type)
                .field("body", body)
                .finish(),
        }
    }
}

/// Typed wrapper over the u16 payload of an NTS-KE Error record
/// (RFC 8915 §4.1.3 record type 2). The three IANA-registered codes
/// in the original specification get named variants; any other value
/// — including future IANA registry additions — round-trips through
/// the `Unknown(u16)` catch-all so a non-conforming server cannot
/// crash the parser by sending an unrecognized code, and the
/// numeric payload remains visible to logs and to the `From<_> for
/// u16` round-trip.
///
/// Mirrors the shape used by `pendulum-project/ntpd-rs`'s
/// `nts::ErrorCode` (v1.7.2) so the two implementations agree on
/// the canonical naming of the three spec'd codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// RFC 8915 §4.1.3 code 0 — server received a critical record
    /// type it does not understand.
    UnrecognizedCriticalRecord,
    /// RFC 8915 §4.1.3 code 1 — request was malformed or otherwise
    /// unacceptable to the server.
    BadRequest,
    /// RFC 8915 §4.1.3 code 2 — server failed to process an
    /// otherwise-acceptable request for an internal reason.
    InternalServerError,
    /// Any code outside the IANA-registered set above. Preserved as
    /// the raw u16 so the diagnostic and any round-trip back onto
    /// the wire keep the server's choice intact.
    Unknown(u16),
}

impl From<u16> for ErrorCode {
    fn from(value: u16) -> Self {
        match value {
            0 => Self::UnrecognizedCriticalRecord,
            1 => Self::BadRequest,
            2 => Self::InternalServerError,
            other => Self::Unknown(other),
        }
    }
}

impl From<ErrorCode> for u16 {
    fn from(code: ErrorCode) -> Self {
        match code {
            ErrorCode::UnrecognizedCriticalRecord => 0,
            ErrorCode::BadRequest => 1,
            ErrorCode::InternalServerError => 2,
            ErrorCode::Unknown(other) => other,
        }
    }
}

impl ErrorCode {
    /// Numeric code that will be written to the wire for this
    /// variant. Convenience alias for `u16::from(self)`; useful at
    /// FFI boundaries where the named variant is not the natural
    /// payload.
    #[must_use]
    pub fn as_u16(self) -> u16 {
        self.into()
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnrecognizedCriticalRecord => f.write_str("UnrecognizedCriticalRecord"),
            Self::BadRequest => f.write_str("BadRequest"),
            Self::InternalServerError => f.write_str("InternalServerError"),
            Self::Unknown(code) => write!(f, "Unknown({code})"),
        }
    }
}

/// Typed wrapper over the u16 payload of an NTS-KE Warning record
/// (RFC 8915 §4.1.4 record type 3). The IANA registry for warning
/// codes is empty as of RFC 8915, so every observed value lands in
/// the `Unknown(u16)` catch-all today; the typed wrapper exists so
/// future registry additions can be promoted to named variants
/// without changing every call site.
///
/// Deliberate deviation from RFC 8915 §4.1.4: the RFC states that a
/// client receiving an unrecognized warning code MUST treat it as an
/// error. This client intentionally accepts Warning records, logs them
/// at `WARN`, and surfaces the raw codes on `KeOutcome::warnings` /
/// `keWarnings` rather than aborting the handshake (see
/// `ke::validate_response` and `api::nts`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WarningCode {
    /// Any code observed on the wire. The IANA registry is empty
    /// at the spec's publication time; future named variants will
    /// take precedence over this catch-all when added.
    Unknown(u16),
}

impl From<u16> for WarningCode {
    fn from(value: u16) -> Self {
        Self::Unknown(value)
    }
}

impl From<WarningCode> for u16 {
    fn from(code: WarningCode) -> Self {
        match code {
            WarningCode::Unknown(other) => other,
        }
    }
}

impl WarningCode {
    /// Numeric code that will be written to the wire for this
    /// variant. Convenience alias for `u16::from(self)`; useful at
    /// FFI boundaries where the named variant is not the natural
    /// payload.
    #[must_use]
    pub fn as_u16(self) -> u16 {
        self.into()
    }
}

impl fmt::Display for WarningCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown(code) => write!(f, "Unknown({code})"),
        }
    }
}

#[derive(Debug)]
pub enum CodecError {
    MessageTooLarge {
        actual: usize,
    },
    TruncatedHeader,
    BodyOverflow {
        claimed: usize,
        remaining: usize,
    },
    OddU16Array {
        len: usize,
    },
    BodyLengthMismatch {
        actual: usize,
        expected: usize,
    },
    InvalidUtf8,
    MissingTerminator,
    NonEmptyEndOfMessage,
    /// A NewCookie record body exceeded
    /// [`crate::nts::cookies::MAX_COOKIE_LEN`]. RFC 8915 §4.1.6 sets no
    /// upper bound, so without this check a cookie is limited only by
    /// the enclosing message and its length propagates into every
    /// subsequent NTP request via the placeholder sizing in
    /// [`crate::nts::ntp::build_client_request`]. Rejecting the whole
    /// message (rather than skipping the record) keeps the handshake
    /// atomic: a server issuing cookies this large is misbehaving, and
    /// a partial harvest would silently degrade the pool.
    CookieTooLarge {
        actual: usize,
    },
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MessageTooLarge { actual } => write!(
                f,
                "NTS-KE message too large: {actual} bytes (cap {MAX_MESSAGE_BYTES})",
            ),
            Self::TruncatedHeader => f.write_str("truncated NTS-KE record header"),
            Self::BodyOverflow { claimed, remaining } => write!(
                f,
                "record body length {claimed} exceeds remaining {remaining} bytes",
            ),
            Self::OddU16Array { len } => {
                write!(f, "u16-array record body length {len} is not even")
            }
            Self::BodyLengthMismatch { actual, expected } => {
                write!(f, "body length {actual} != expected {expected}")
            }
            Self::InvalidUtf8 => f.write_str("NTPv4-Server record contained invalid UTF-8"),
            Self::MissingTerminator => f.write_str("NTS-KE message has no End-of-Message record"),
            Self::NonEmptyEndOfMessage => f.write_str("End-of-Message record body must be empty"),
            Self::CookieTooLarge { actual } => write!(
                f,
                "NTS-KE cookie too large: {actual} bytes (cap {})",
                crate::nts::cookies::MAX_COOKIE_LEN,
            ),
        }
    }
}

impl std::error::Error for CodecError {}

impl Record {
    pub const fn new(critical: bool, kind: RecordKind) -> Self {
        Self { critical, kind }
    }

    /// Number of body octets this record will serialize to.
    pub fn body_len(&self) -> usize {
        match &self.kind {
            RecordKind::EndOfMessage => 0,
            RecordKind::NextProtocol(v) | RecordKind::AeadAlgorithm(v) => v.len() * 2,
            RecordKind::Error(_) | RecordKind::Warning(_) | RecordKind::Port(_) => 2,
            RecordKind::NewCookie(b) => b.len(),
            RecordKind::Server(s) => s.len(),
            RecordKind::Unknown { body, .. } => body.len(),
        }
    }

    fn record_type(&self) -> u16 {
        match &self.kind {
            RecordKind::EndOfMessage => record_type::END_OF_MESSAGE,
            RecordKind::NextProtocol(_) => record_type::NEXT_PROTOCOL,
            RecordKind::Error(_) => record_type::ERROR,
            RecordKind::Warning(_) => record_type::WARNING,
            RecordKind::AeadAlgorithm(_) => record_type::AEAD_ALGORITHM,
            RecordKind::NewCookie(_) => record_type::NEW_COOKIE,
            RecordKind::Server(_) => record_type::NTPV4_SERVER,
            RecordKind::Port(_) => record_type::NTPV4_PORT,
            RecordKind::Unknown { record_type, .. } => *record_type,
        }
    }

    fn write_to(&self, out: &mut Vec<u8>) {
        let mut header = self.record_type();
        if self.critical {
            header |= 0x8000;
        }
        out.extend_from_slice(&header.to_be_bytes());
        let body_len = self.body_len() as u16;
        out.extend_from_slice(&body_len.to_be_bytes());
        match &self.kind {
            RecordKind::EndOfMessage => {}
            RecordKind::NextProtocol(v) | RecordKind::AeadAlgorithm(v) => {
                for n in v {
                    out.extend_from_slice(&n.to_be_bytes());
                }
            }
            // The three single-u16-body record types share the same
            // wire shape but no longer share a Rust type after the
            // typed `ErrorCode` / `WarningCode` wrappers landed
            // (bd nts-zqn). Each arm calls `as_u16()` (for the typed
            // wrappers) or uses the value directly (for `Port`'s
            // remaining bare `u16`); the `to_be_bytes` invocation
            // is identical across the three.
            RecordKind::Error(code) => out.extend_from_slice(&code.as_u16().to_be_bytes()),
            RecordKind::Warning(code) => out.extend_from_slice(&code.as_u16().to_be_bytes()),
            RecordKind::Port(p) => out.extend_from_slice(&p.to_be_bytes()),
            // `NewCookie` and `Unknown` carry their bodies in
            // different byte containers — `NewCookie` wraps the bytes
            // in `Zeroizing<Vec<u8>>` so the cookie material wipes on
            // drop (bd nts-8ey), while `Unknown` keeps a plain
            // `Vec<u8>` because non-cookie record bodies have no
            // confidentiality requirement. The two arms cannot share
            // a single binder under a `|` pattern (the binder would
            // need a single type), so they fan out into separate
            // arms; both fall through to `extend_from_slice` via the
            // standard `&[u8]` coercion (`Zeroizing<Vec<u8>>` derefs
            // to `Vec<u8>` derefs to `[u8]`).
            RecordKind::NewCookie(b) => out.extend_from_slice(b),
            RecordKind::Unknown { body, .. } => out.extend_from_slice(body),
            RecordKind::Server(s) => out.extend_from_slice(s.as_bytes()),
        }
    }
}

/// Serialize a sequence of records, in order, into a single message.
///
/// Caller is responsible for placing `RecordKind::EndOfMessage` last
/// (RFC 8915 §4 — every NTS-KE message ends with an EndOfMessage
/// record). Both an empty record slice and a non-empty slice whose
/// last record is not `EndOfMessage` panic via `assert!`, which fires
/// in both debug and release builds. The function runs at most once
/// per KE handshake and the check is a single tail comparison plus a
/// pattern match, so the runtime cost is irrelevant; the assertion
/// is here to fail at the offending call site rather than emit a
/// malformed wire packet that the peer would reject as an opaque
/// parse error.
///
/// Earlier this check used `debug_assert!`, which compiles to nothing
/// in release builds — so a release-mode regression in any call site
/// (or in a future caller that builds the record list dynamically)
/// would silently emit a malformed message. Promoted to `assert!` so
/// the invariant is load-bearing in shipped binaries too.
pub fn serialize_message(records: &[Record]) -> Vec<u8> {
    assert!(
        records
            .last()
            .is_some_and(|r| matches!(r.kind, RecordKind::EndOfMessage)),
        "RFC 8915 §4: NTS-KE message must end with EndOfMessage record",
    );
    let total: usize = records.iter().map(|r| 4 + r.body_len()).sum();
    let mut out = Vec::with_capacity(total);
    for r in records {
        r.write_to(&mut out);
    }
    out
}

/// Parse a complete NTS-KE message into a record list.
///
/// On success the last record is guaranteed to be `EndOfMessage` and any
/// `EndOfMessage` body is required to be empty (RFC 8915 §4.1.1).
pub fn parse_message(bytes: &[u8]) -> Result<Vec<Record>, CodecError> {
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(CodecError::MessageTooLarge {
            actual: bytes.len(),
        });
    }
    let mut out = Vec::new();
    let mut cursor = 0usize;
    let mut saw_terminator = false;
    while cursor < bytes.len() {
        if saw_terminator {
            return Err(CodecError::BodyLengthMismatch {
                actual: bytes.len() - cursor,
                expected: 0,
            });
        }
        if bytes.len() - cursor < 4 {
            return Err(CodecError::TruncatedHeader);
        }
        let header = u16::from_be_bytes([bytes[cursor], bytes[cursor + 1]]);
        let body_len = u16::from_be_bytes([bytes[cursor + 2], bytes[cursor + 3]]) as usize;
        cursor += 4;
        let critical = (header & 0x8000) != 0;
        let record_type = header & 0x7FFF;
        let remaining = bytes.len() - cursor;
        if body_len > remaining {
            return Err(CodecError::BodyOverflow {
                claimed: body_len,
                remaining,
            });
        }
        let body = &bytes[cursor..cursor + body_len];
        cursor += body_len;
        let kind = decode_kind(record_type, body)?;
        if matches!(kind, RecordKind::EndOfMessage) {
            saw_terminator = true;
        }
        out.push(Record { critical, kind });
    }
    if !saw_terminator {
        return Err(CodecError::MissingTerminator);
    }
    Ok(out)
}

fn decode_kind(record_type: u16, body: &[u8]) -> Result<RecordKind, CodecError> {
    match record_type {
        record_type::END_OF_MESSAGE => {
            if !body.is_empty() {
                return Err(CodecError::NonEmptyEndOfMessage);
            }
            Ok(RecordKind::EndOfMessage)
        }
        record_type::NEXT_PROTOCOL => Ok(RecordKind::NextProtocol(decode_u16_array(body)?)),
        record_type::AEAD_ALGORITHM => Ok(RecordKind::AeadAlgorithm(decode_u16_array(body)?)),
        record_type::ERROR => Ok(RecordKind::Error(ErrorCode::from(decode_u16_scalar(body)?))),
        record_type::WARNING => Ok(RecordKind::Warning(WarningCode::from(decode_u16_scalar(
            body,
        )?))),
        record_type::NTPV4_PORT => Ok(RecordKind::Port(decode_u16_scalar(body)?)),
        // Wrap at the allocation site so the cookie bytes are
        // covered by `Zeroizing`'s wipe-on-drop from the moment they
        // leave the wire buffer. The growth-free construction
        // discipline (`body.to_vec()` allocates exactly `body.len()`
        // bytes with no reallocation history) is preserved — the
        // wrapper only adds a `Drop` impl, not any allocator
        // intermediates that could leave residual copies. See bd
        // nts-8ey and the `AGENTS.md` "Security: Zeroization"
        // conventions.
        record_type::NEW_COOKIE => {
            // Bound the cookie before the copy, so an oversized body is
            // never allocated at all (see `CookieTooLarge`).
            if body.len() > crate::nts::cookies::MAX_COOKIE_LEN {
                return Err(CodecError::CookieTooLarge { actual: body.len() });
            }
            Ok(RecordKind::NewCookie(Zeroizing::new(body.to_vec())))
        }
        record_type::NTPV4_SERVER => std::str::from_utf8(body)
            .map(|s| RecordKind::Server(s.to_owned()))
            .map_err(|_| CodecError::InvalidUtf8),
        other => Ok(RecordKind::Unknown {
            record_type: other,
            body: body.to_vec(),
        }),
    }
}

fn decode_u16_array(body: &[u8]) -> Result<Vec<u16>, CodecError> {
    let (chunks, remainder) = body.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(CodecError::OddU16Array { len: body.len() });
    }
    Ok(chunks.iter().copied().map(u16::from_be_bytes).collect())
}

fn decode_u16_scalar(body: &[u8]) -> Result<u16, CodecError> {
    if body.len() != 2 {
        return Err(CodecError::BodyLengthMismatch {
            actual: body.len(),
            expected: 2,
        });
    }
    Ok(u16::from_be_bytes([body[0], body[1]]))
}

// Compile-time pin that the protocol-code enums implement
// `Hash`. The `derive(Hash)` lines above are added so callers can
// key counters and `HashMap`s on protocol codes (e.g.
// per-`ErrorCode` error-frequency telemetry) without local
// boilerplate; without an active use site today, a future drop of
// the derive would otherwise go silently. The closure compiles only
// if every named type satisfies `T: Hash`; it is never called and
// has no runtime cost (bd nts-b6m sub-item A). The leading `_` on
// the const name is the standard Rust opt-out from `dead_code`, so
// no lint suppression is needed here.
//
// `RecordKind` is intentionally NOT in this list: the `NewCookie`
// variant now carries `Zeroizing<Vec<u8>>` (bd nts-8ey), and
// `Zeroizing<Z>` does not implement `Hash`. `RecordKind`'s use sites
// (parser-driven enumeration in `validate_response`, equality checks
// in tests) do not need `Hash`, and a `HashMap<RecordKind, _>` keyed
// on a multi-hundred-byte cookie body would be a misuse anyway; the
// payload-bearing variants (`NewCookie`, `Unknown`) are unsuitable
// hash keys regardless of the wrapper.
#[cfg(test)]
const _ASSERT_HASH_DERIVES: fn() = || {
    fn requires_hash<T: std::hash::Hash>() {}
    requires_hash::<ErrorCode>();
    requires_hash::<WarningCode>();
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nts::test_helpers::rec;

    #[test]
    fn round_trip_full_message() {
        let msg = vec![
            rec(true, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4])),
            rec(
                true,
                RecordKind::AeadAlgorithm(vec![aead::AES_SIV_CMAC_256]),
            ),
            rec(
                false,
                RecordKind::NewCookie(Zeroizing::new(vec![0xAA; 100])),
            ),
            rec(false, RecordKind::Server("time.example.com".to_owned())),
            rec(false, RecordKind::Port(123)),
            rec(false, RecordKind::Warning(WarningCode::Unknown(0x1234))),
            rec(true, RecordKind::EndOfMessage),
        ];
        let bytes = serialize_message(&msg);
        let parsed = parse_message(&bytes).expect("round-trip");
        assert_eq!(parsed, msg);
    }

    #[test]
    fn critical_bit_preserved() {
        let critical = serialize_message(&[
            rec(true, RecordKind::Port(456)),
            rec(true, RecordKind::EndOfMessage),
        ]);
        // First byte: 0x80 | 0x00 (high bit) | 0x07 (NTPV4_PORT) = 0x80, 0x07.
        assert_eq!(critical[0], 0x80);
        assert_eq!(critical[1], 0x07);

        let non_critical = serialize_message(&[
            rec(false, RecordKind::Port(456)),
            rec(true, RecordKind::EndOfMessage),
        ]);
        assert_eq!(non_critical[0], 0x00);
        assert_eq!(non_critical[1], 0x07);
    }

    #[test]
    fn unknown_record_round_trips() {
        let msg = vec![
            rec(
                true,
                RecordKind::Unknown {
                    record_type: 0x1234,
                    body: vec![1, 2, 3, 4, 5],
                },
            ),
            rec(true, RecordKind::EndOfMessage),
        ];
        let parsed = parse_message(&serialize_message(&msg)).unwrap();
        assert_eq!(parsed, msg);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "table-driven malformed-wire parse_message test matrix"
    )]
    fn rejects_malformed_messages() {
        let mut trailing_eom = serialize_message(&[rec(true, RecordKind::EndOfMessage)]);
        trailing_eom.extend_from_slice(&[0x00, 0x07, 0x00, 0x02, 0x00, 0x7B]);
        let over_cookie = crate::nts::cookies::MAX_COOKIE_LEN + 1;
        let oversized_cookie = serialize_message(&[
            Record {
                critical: true,
                kind: RecordKind::NewCookie(Zeroizing::new(vec![0xAB; over_cookie])),
            },
            Record {
                critical: true,
                kind: RecordKind::EndOfMessage,
            },
        ]);
        let cases: Vec<(&str, Vec<u8>, CodecError)> = vec![
            (
                "truncated header",
                vec![0x80, 0x00, 0x00],
                CodecError::TruncatedHeader,
            ),
            (
                "body overflow",
                vec![0x80, 0x00, 0x00, 0x08, 0xAA, 0xBB],
                CodecError::BodyOverflow {
                    claimed: 8,
                    remaining: 2,
                },
            ),
            (
                "odd u16 array in AEAD record",
                vec![0x80, 0x04, 0x00, 0x03, 0x00, 0x0F, 0x00],
                CodecError::OddU16Array { len: 3 },
            ),
            (
                "missing terminator",
                vec![0x00, record_type::NTPV4_PORT as u8, 0x00, 0x02, 0x00, 0x7B],
                CodecError::MissingTerminator,
            ),
            (
                "non-empty end of message",
                vec![0x80, 0x00, 0x00, 0x02, 0xAA, 0xBB],
                CodecError::NonEmptyEndOfMessage,
            ),
            (
                "bytes after terminator",
                trailing_eom,
                CodecError::BodyLengthMismatch {
                    actual: 6,
                    expected: 0,
                },
            ),
            (
                "invalid UTF-8 in server record",
                vec![0x00, 0x06, 0x00, 0x02, 0xFF, 0xFE, 0x80, 0x00, 0x00, 0x00],
                CodecError::InvalidUtf8,
            ),
            (
                "message too large",
                vec![0u8; MAX_MESSAGE_BYTES + 1],
                CodecError::MessageTooLarge {
                    actual: MAX_MESSAGE_BYTES + 1,
                },
            ),
            (
                "wrong-length error record",
                vec![
                    0x80, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00,
                ],
                CodecError::BodyLengthMismatch {
                    actual: 4,
                    expected: 2,
                },
            ),
            (
                "port len=1",
                vec![0x00, record_type::NTPV4_PORT as u8, 0x00, 0x01, 0x00],
                CodecError::BodyLengthMismatch {
                    actual: 1,
                    expected: 2,
                },
            ),
            (
                "port len=3",
                vec![
                    0x00,
                    record_type::NTPV4_PORT as u8,
                    0x00,
                    0x03,
                    0x00,
                    0x7B,
                    0x05,
                ],
                CodecError::BodyLengthMismatch {
                    actual: 3,
                    expected: 2,
                },
            ),
            (
                "port overflow",
                vec![0x00, record_type::NTPV4_PORT as u8, 0x00, 0x02, 0x00],
                CodecError::BodyOverflow {
                    claimed: 2,
                    remaining: 1,
                },
            ),
            (
                "warning critical len=1",
                vec![0x80, record_type::WARNING as u8, 0x00, 0x01, 0x00],
                CodecError::BodyLengthMismatch {
                    actual: 1,
                    expected: 2,
                },
            ),
            (
                "warning critical len=3",
                vec![
                    0x80,
                    record_type::WARNING as u8,
                    0x00,
                    0x03,
                    0x12,
                    0x34,
                    0x56,
                ],
                CodecError::BodyLengthMismatch {
                    actual: 3,
                    expected: 2,
                },
            ),
            (
                "warning non-critical len=1",
                vec![0x00, record_type::WARNING as u8, 0x00, 0x01, 0x00],
                CodecError::BodyLengthMismatch {
                    actual: 1,
                    expected: 2,
                },
            ),
            (
                "warning non-critical len=3",
                vec![
                    0x00,
                    record_type::WARNING as u8,
                    0x00,
                    0x03,
                    0x12,
                    0x34,
                    0x56,
                ],
                CodecError::BodyLengthMismatch {
                    actual: 3,
                    expected: 2,
                },
            ),
            (
                "truncated new_cookie",
                vec![0x80, record_type::NEW_COOKIE as u8, 0x00, 0x03, 0x01, 0x02],
                CodecError::BodyOverflow {
                    claimed: 3,
                    remaining: 2,
                },
            ),
            (
                "oversized new_cookie",
                oversized_cookie,
                CodecError::CookieTooLarge {
                    actual: over_cookie,
                },
            ),
            (
                "truncated server record",
                vec![
                    0x80,
                    record_type::NTPV4_SERVER as u8,
                    0x00,
                    0x05,
                    b'h',
                    b'e',
                    b'l',
                ],
                CodecError::BodyOverflow {
                    claimed: 5,
                    remaining: 3,
                },
            ),
        ];
        for (label, bytes, expected) in cases {
            let err = match parse_message(&bytes) {
                Err(err) => err,
                Ok(parsed) => panic!("{label}: expected Err({expected:?}), got Ok({parsed:?})"),
            };
            assert_eq!(format!("{err:?}"), format!("{expected:?}"), "{label}");
        }
    }

    #[test]
    #[should_panic(expected = "RFC 8915 §4")]
    fn serialize_message_panics_when_eom_terminator_missing() {
        let msg = vec![rec(true, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4]))];
        let _ = serialize_message(&msg);
    }

    #[test]
    #[should_panic(expected = "RFC 8915 §4")]
    fn serialize_message_panics_on_empty_input() {
        let _ = serialize_message(&[]);
    }

    /// A NewCookie body at exactly [`crate::nts::cookies::MAX_COOKIE_LEN`]
    /// must still parse: the cap is an inclusive upper bound, and an
    /// off-by-one here would reject conforming servers that happen to
    /// sit on the boundary.
    #[test]
    fn accepts_new_cookie_at_size_cap() {
        let body = vec![0xAB; crate::nts::cookies::MAX_COOKIE_LEN];
        let bytes = serialize_message(&[
            Record {
                critical: true,
                kind: RecordKind::NewCookie(Zeroizing::new(body.clone())),
            },
            Record {
                critical: true,
                kind: RecordKind::EndOfMessage,
            },
        ]);
        let records = parse_message(&bytes).expect("cookie at the cap must parse");
        match &records[0].kind {
            RecordKind::NewCookie(c) => assert_eq!(c.len(), body.len()),
            other => panic!("expected NewCookie, got {other:?}"),
        }
    }

    /// Per-variant boundary for the NTPv4-Server record (RFC 8915 §4.1.7).
    #[test]
    fn parser_tolerates_either_critical_bit_per_known_variant() {
        // Per-variant minimal-body samples for each non-EOM record
        // type. Each kind is paired with both critical settings;
        // EndOfMessage is exercised separately below because it
        // doubles as the message terminator.
        let kinds: Vec<RecordKind> = vec![
            RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4]),
            RecordKind::Error(ErrorCode::InternalServerError),
            RecordKind::Warning(WarningCode::Unknown(0)),
            RecordKind::AeadAlgorithm(vec![aead::AES_SIV_CMAC_256]),
            RecordKind::NewCookie(Zeroizing::new(vec![0xAB; 4])),
            RecordKind::Server("h".to_owned()),
            RecordKind::Port(123),
        ];
        for kind in kinds {
            for critical in [true, false] {
                let msg = vec![
                    rec(critical, kind.clone()),
                    rec(true, RecordKind::EndOfMessage),
                ];
                let bytes = serialize_message(&msg);
                let parsed = parse_message(&bytes).unwrap_or_else(|e| {
                    panic!("kind={kind:?} critical={critical}: parse failed with {e:?}",)
                });
                assert_eq!(
                    parsed.len(),
                    2,
                    "kind={kind:?} critical={critical}: expected 2 records, got {}",
                    parsed.len(),
                );
                assert_eq!(
                    parsed[0].critical, critical,
                    "kind={kind:?}: critical bit not round-tripped",
                );
                assert_eq!(
                    parsed[0].kind, kind,
                    "kind={kind:?}: payload not round-tripped under critical={critical}",
                );
            }
        }

        // EndOfMessage as the sole record under both critical
        // settings. RFC 8915 §4.1.1 requires the EOM record to have the
        // critical bit set; the codec must preserve whichever bit the
        // peer sent so the validation layer can apply policy.
        for critical in [true, false] {
            let msg = vec![rec(critical, RecordKind::EndOfMessage)];
            let bytes = serialize_message(&msg);
            let parsed = parse_message(&bytes).unwrap_or_else(|e| {
                panic!("EndOfMessage critical={critical}: parse failed with {e:?}",)
            });
            assert_eq!(parsed.len(), 1);
            assert_eq!(parsed[0].critical, critical);
            assert_eq!(parsed[0].kind, RecordKind::EndOfMessage);
        }
    }

    /// Pin the `u16` ⇄ `ErrorCode` round-trip across the three
    /// IANA-registered codes (RFC 8915 §4.1.3 — 0/1/2) plus an
    /// out-of-registry sample and the `u16` ceiling, both routed
    /// through the `Unknown(u16)` wrapper variant (not a spec'd
    /// code — the IANA registry stops at 2). The round-trip itself
    /// proves encoder/decoder symmetry and `Unknown` payload
    /// preservation. The named-variant spot checks below pin the
    /// asymmetric failure mode in the two `From` impls:
    /// `From<ErrorCode> for u16` is an exhaustive match that
    /// refuses to compile if a future variant is added without an
    /// arm (good), but `From<u16> for ErrorCode` ends in a
    /// catch-all `other => Self::Unknown(other)` arm that would
    /// silently route a future spec'd code (e.g. IANA code 3)
    /// through `Unknown` until a matching arm is added — so the
    /// spot checks for 0/1/2 must trip if any of those mappings
    /// regresses.
    #[test]
    fn error_code_round_trips_all_iana_codes() {
        for code in [0u16, 1, 2, 0xBEEF, 0xFFFF] {
            let typed = ErrorCode::from(code);
            assert_eq!(u16::from(typed), code, "round-trip lost code {code}");
            assert_eq!(typed.as_u16(), code, "as_u16() disagreed for {code}");
        }
        // Spot-check the named-variant assignment matches RFC 8915
        // §4.1.3's numbering directly so a transposition (e.g.
        // BadRequest <-> InternalServerError) fails immediately.
        assert_eq!(ErrorCode::from(0), ErrorCode::UnrecognizedCriticalRecord);
        assert_eq!(ErrorCode::from(1), ErrorCode::BadRequest);
        assert_eq!(ErrorCode::from(2), ErrorCode::InternalServerError);
        assert_eq!(ErrorCode::from(3), ErrorCode::Unknown(3));
    }

    /// Pin the `Display` rendering of every `ErrorCode` variant.
    /// Logs and `KeError::ServerError`'s `Display` rely on this; a
    /// rename of any spec'd variant must trip this test before it
    /// silently changes the diagnostic surface.
    #[test]
    fn error_code_display_matches_iana_names() {
        assert_eq!(
            ErrorCode::UnrecognizedCriticalRecord.to_string(),
            "UnrecognizedCriticalRecord"
        );
        assert_eq!(ErrorCode::BadRequest.to_string(), "BadRequest");
        assert_eq!(
            ErrorCode::InternalServerError.to_string(),
            "InternalServerError"
        );
        assert_eq!(ErrorCode::Unknown(0xBEEF).to_string(), "Unknown(48879)");
    }

    /// Symmetric round-trip pin for `WarningCode`. The IANA registry
    /// is empty as of RFC 8915 so every code lands in `Unknown`
    /// today; this test exists so a future named-variant promotion
    /// has a single place to extend and a single place to assert
    /// the existing catch-all behaviour was not regressed.
    #[test]
    fn warning_code_round_trips_unknown_payload() {
        for code in [0u16, 1, 0x1234, 0xFFFF] {
            let typed = WarningCode::from(code);
            assert_eq!(u16::from(typed), code);
            assert_eq!(typed.as_u16(), code);
            assert_eq!(typed, WarningCode::Unknown(code));
        }
        assert_eq!(WarningCode::Unknown(0x1234).to_string(), "Unknown(4660)");
    }

    /// Wire-level pin: an Error record carrying each IANA-registered
    /// code (and one out-of-registry code) round-trips through the
    /// codec without dropping the typed wrapper. Catches a decoder
    /// that forgets to wrap (or an encoder that double-wraps).
    #[test]
    fn error_record_round_trips_through_codec() {
        for code in [
            ErrorCode::UnrecognizedCriticalRecord,
            ErrorCode::BadRequest,
            ErrorCode::InternalServerError,
            ErrorCode::Unknown(0xBEEF),
        ] {
            let msg = vec![
                rec(true, RecordKind::Error(code)),
                rec(true, RecordKind::EndOfMessage),
            ];
            let bytes = serialize_message(&msg);
            let parsed = parse_message(&bytes)
                .unwrap_or_else(|e| panic!("code={code:?}: parse failed with {e:?}"));
            assert_eq!(parsed[0].kind, RecordKind::Error(code));
        }
    }

    /// Pins the [`RecordKind::NewCookie`] redacted `Debug` (bd
    /// nts-8ey). Cookies are RFC 8915 §6 authentication material;
    /// any `{:?}` site that touches a `Record` (assertion-failure
    /// messages, panic payloads, accidental log lines) must not emit
    /// the byte sequence. A regression that reverted to
    /// `#[derive(Debug)]` would delegate through
    /// `Zeroizing<Vec<u8>>::Debug` → `Vec<u8>::Debug` and leak the
    /// bytes as `[222, 173, ...]`. The negative assertion against
    /// the exact `Vec<u8>::Debug` rendering of the sentinel is the
    /// load-bearing shape — mirrors
    /// [`crate::nts::cookies::CookieJar`]'s
    /// `debug_impl_renders_counts_only_and_does_not_leak_cookie_bytes`.
    #[test]
    fn new_cookie_debug_redacts_payload() {
        let sentinel = vec![0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF];
        let kind = RecordKind::NewCookie(Zeroizing::new(sentinel.clone()));
        let rendered = format!("{kind:?}");
        let leaked_form = format!("{sentinel:?}");
        assert!(
            !rendered.contains(&leaked_form),
            "RecordKind::NewCookie Debug must not contain a Vec<u8>::Debug \
             rendering of the cookie ({leaked_form:?}); full output: {rendered}",
        );
        assert!(
            rendered.contains("NewCookie") && rendered.contains("<redacted"),
            "RecordKind::NewCookie Debug must carry the variant name and a \
             redaction marker (full output: {rendered})",
        );
        assert!(
            rendered.contains("8 bytes"),
            "RecordKind::NewCookie Debug must surface the byte count for \
             diagnostics (full output: {rendered})",
        );
    }

    /// Compile-time pin that [`RecordKind::NewCookie`] carries
    /// `Zeroizing<Vec<u8>>` (bd nts-8ey). A regression that reverted
    /// the variant payload to bare `Vec<u8>` would re-open the
    /// freed-allocation surface the wrapper closes; the
    /// `assert_zeroizing_vec` helper only accepts `&Zeroizing<Vec<u8>>`
    /// so the test fails at compile time on that regression. Mirrors
    /// the analogous pin in `cookies::tests::take_returns_zeroizing_wrapped_cookie`.
    #[test]
    fn new_cookie_payload_is_zeroizing_wrapped() {
        fn assert_zeroizing_vec(_: &Zeroizing<Vec<u8>>) {}
        let kind = RecordKind::NewCookie(Zeroizing::new(vec![0xAB; 32]));
        match &kind {
            RecordKind::NewCookie(b) => assert_zeroizing_vec(b),
            other => panic!("expected NewCookie, got {other:?}"),
        }
    }
}
