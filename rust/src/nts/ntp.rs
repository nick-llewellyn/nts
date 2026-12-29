//! NTPv4 wire codec with NTS extension fields (RFC 5905, RFC 7822, RFC 8915 §5).
//!
//! The codec is symmetric: `build_client_request` produces an authenticated
//! NTPv4 packet using the C2S key from NTS-KE, and `parse_server_response`
//! verifies the corresponding S2C-authenticated reply and recovers any fresh
//! NTS cookies the server included in the encrypted extension fields.
//!
//! All randomness (Unique Identifier, Authenticator Nonce) is supplied by the
//! caller; this module is free of `getrandom`/`rand` dependencies and stays
//! deterministic for unit tests.

use zeroize::Zeroizing;

use super::aead::{AeadError, AeadKey, TAG_LEN};

/// Length of the fixed NTPv4 header preceding any extensions (RFC 5905 §7.3).
pub const HEADER_LEN: usize = 48;

/// RFC 7822 §7.5 minimum unencrypted NTPv4 extension-field length (header + padded body).
pub const EXT_MIN_TOTAL: usize = 16;

/// RFC 8915 §5.6 minimum encrypted extension-field length inside the NTS
/// Authenticator plaintext (4-octet header; zero-length body permitted,
/// total must remain a multiple of 4 octets).
pub const ENCRYPTED_EXT_MIN_TOTAL: usize = EXT_HEADER_LEN;

/// Minimum cookie body length that can be echoed verbatim in an unencrypted
/// RFC 7822 §7.5 client-request `NTS_COOKIE` extension (16-octet outer
/// extension minus 4-octet header = 12 octets). Shorter encrypted cookie
/// bodies would be zero-padded by [`encode_extension`] on the next request,
/// mutating the opaque token, so [`parse_server_response`] skips them
/// without rejecting the authenticated time sample and records the count on
/// [`ServerResponse::undersized_cookies_dropped`].
pub const MIN_REQUEST_COOKIE_LEN: usize = EXT_MIN_TOTAL - EXT_HEADER_LEN;

/// RFC 5905 §7.3 extension-field header length (Field Type + Length).
pub const EXT_HEADER_LEN: usize = 4;

/// IANA "NTPv4 Extension Field Types" registry (RFC 8915 §7.5).
pub mod ext_type {
    pub const UNIQUE_IDENTIFIER: u16 = 0x0104;
    pub const NTS_COOKIE: u16 = 0x0204;
    pub const NTS_COOKIE_PLACEHOLDER: u16 = 0x0304;
    pub const NTS_AUTHENTICATOR: u16 = 0x0404;
}

/// `LI(2) | VN(3) | Mode(3)` — see RFC 5905 §7.3.
pub mod mode {
    pub const CLIENT: u8 = 3;
    pub const SERVER: u8 = 4;
}

/// RFC 5905 — current NTP version and the only one NTS targets.
pub const VERSION_4: u8 = 4;

/// `LI=0, VN=4, Mode=3` for an unsynchronized client request (`0x23`).
pub const LI_VN_MODE_CLIENT: u8 = (VERSION_4 << 3) | mode::CLIENT;

/// Leap Indicator value `11` — server clock is unsynchronized / in an alarm
/// condition (RFC 5905 §7.3). A reply carrying this LI conveys no usable
/// time and must be rejected before it reaches the caller.
pub const LI_UNSYNCHRONIZED: u8 = 3;

/// Stratum value reserved for Kiss-o'-Death packets (RFC 5905 §7.4). When the
/// stratum field is `0`, `reference_id` carries a 4-octet ASCII kiss code
/// (e.g. `RATE`, `DENY`, `RSTR`, `NTSN`) describing why the server is
/// refusing service.
pub const STRATUM_KISS_OF_DEATH: u8 = 0;

/// First stratum value RFC 5905 §7.3 marks as "unsynchronized" (`16`) or
/// "reserved" (`17`–`255`). A reply carrying any of these conveys no usable
/// time regardless of the Leap Indicator and must be rejected.
pub const STRATUM_UNSYNCHRONIZED_FLOOR: u8 = 16;

/// Refuse to emit a client request larger than this many octets.
///
/// 1200 is the conventional "safe" IPv6 UDP payload: RFC 8085 §3.2 advises
/// staying at or below the minimum path MTU, and RFC 8200 §5 sets the IPv6
/// minimum link MTU at 1280, leaving 1232 after the 40-octet IPv6 header
/// and 8-octet UDP header. 1200 keeps a small margin for tunnel overhead.
///
/// This is a belt-and-braces backstop rather than the primary control:
/// [`crate::nts::cookies::MAX_COOKIE_LEN`] already bounds the only
/// caller-influenced input that scales, so a request built from a
/// conforming cookie with one placeholder tops out near 1156 octets and
/// can never reach this ceiling. The guard exists to catch the
/// combinations the cookie cap alone does not constrain — an unusually
/// large `unique_id`, or a `placeholder_count` above the production
/// `PLACEHOLDERS_PER_QUERY` of 1 — before the datagram hits the wire and
/// fails as an opaque send error or a silent path-MTU black hole.
pub const MAX_CLIENT_PACKET_BYTES: usize = 1200;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtpHeader {
    pub li_vn_mode: u8,
    pub stratum: u8,
    pub poll: i8,
    pub precision: i8,
    pub root_delay: u32,
    pub root_dispersion: u32,
    pub reference_id: [u8; 4],
    pub reference_timestamp: u64,
    pub origin_timestamp: u64,
    pub receive_timestamp: u64,
    pub transmit_timestamp: u64,
}

impl NtpHeader {
    /// Build a zeroed client-request header carrying just the transmit timestamp.
    #[must_use]
    pub fn client_request(transmit_timestamp: u64) -> Self {
        Self {
            li_vn_mode: LI_VN_MODE_CLIENT,
            stratum: 0,
            poll: 0,
            precision: 0,
            root_delay: 0,
            root_dispersion: 0,
            reference_id: [0; 4],
            reference_timestamp: 0,
            origin_timestamp: 0,
            receive_timestamp: 0,
            transmit_timestamp,
        }
    }

    pub fn version(&self) -> u8 {
        (self.li_vn_mode >> 3) & 0x07
    }

    pub fn mode(&self) -> u8 {
        self.li_vn_mode & 0x07
    }

    /// Two-bit Leap Indicator field (RFC 5905 §7.3). Value `3` means the
    /// server's clock is unsynchronized; values `0`–`2` describe known
    /// upcoming leap-second adjustments.
    pub fn leap(&self) -> u8 {
        (self.li_vn_mode >> 6) & 0x03
    }

    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0] = self.li_vn_mode;
        b[1] = self.stratum;
        b[2] = self.poll as u8;
        b[3] = self.precision as u8;
        b[4..8].copy_from_slice(&self.root_delay.to_be_bytes());
        b[8..12].copy_from_slice(&self.root_dispersion.to_be_bytes());
        b[12..16].copy_from_slice(&self.reference_id);
        b[16..24].copy_from_slice(&self.reference_timestamp.to_be_bytes());
        b[24..32].copy_from_slice(&self.origin_timestamp.to_be_bytes());
        b[32..40].copy_from_slice(&self.receive_timestamp.to_be_bytes());
        b[40..48].copy_from_slice(&self.transmit_timestamp.to_be_bytes());
        b
    }

    #[must_use]
    pub fn from_bytes(b: &[u8; HEADER_LEN]) -> Self {
        Self {
            li_vn_mode: b[0],
            stratum: b[1],
            poll: b[2] as i8,
            precision: b[3] as i8,
            root_delay: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
            root_dispersion: u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
            reference_id: [b[12], b[13], b[14], b[15]],
            reference_timestamp: u64::from_be_bytes(b[16..24].try_into().unwrap()),
            origin_timestamp: u64::from_be_bytes(b[24..32].try_into().unwrap()),
            receive_timestamp: u64::from_be_bytes(b[32..40].try_into().unwrap()),
            transmit_timestamp: u64::from_be_bytes(b[40..48].try_into().unwrap()),
        }
    }
}

#[derive(Debug)]
pub enum NtpError {
    PacketTooShort,
    TruncatedExtension,
    InvalidExtensionLength,
    UnexpectedMode {
        actual: u8,
    },
    UnexpectedVersion {
        actual: u8,
    },
    MissingUniqueIdentifier,
    UniqueIdentifierMismatch,
    /// Response carried more than one Unique Identifier extension in
    /// the AAD (i.e. before the Authenticator). RFC 8915 §5.3 says
    /// "the Unique Identifier extension field" (singular) appears in
    /// every NTS-protected NTP packet; a packet with two distinct
    /// UIDs in the cleartext-but-authenticated portion is malformed
    /// and must be rejected outright rather than implicitly resolving
    /// to "the first one". An attacker who could splice a second UID
    /// extension into a valid response (and re-seal the AAD via a
    /// compromised server, or via an off-path replay against a future
    /// in-flight request whose UID happens to match) would otherwise
    /// be able to confuse downstream UID-correlation logic into
    /// associating the response with the wrong outstanding request.
    /// Rejecting at the parser keeps the "one UID per packet"
    /// invariant load-bearing for every caller.
    DuplicateUniqueIdentifier,
    MissingAuthenticator,
    MalformedAuthenticator,
    EmptyNonce,
    /// Server's `origin_timestamp` did not echo the client's `transmit_timestamp`.
    /// Defense-in-depth replay guard layered on top of the AEAD (RFC 5905 §8).
    OriginTimestampMismatch {
        expected: u64,
        actual: u64,
    },
    /// Server-attested "no usable time" signal: either Leap Indicator
    /// `11` (alarm condition, RFC 5905 §7.3) or a stratum at or above
    /// [`STRATUM_UNSYNCHRONIZED_FLOOR`] (`16` = unsynchronized,
    /// `17`–`255` reserved). Both conditions collapse into this
    /// variant because they carry identical semantics for the caller:
    /// the packet may be AEAD-authentic but the sample must be
    /// dropped rather than fed to the clock discipline.
    Unsynchronized,
    /// Server returned a Kiss-o'-Death packet (RFC 5905 §7.4): stratum `0`
    /// with a 4-octet ASCII kiss code in `reference_id`. Common codes are
    /// `RATE` (rate-limited), `DENY` (access denied), `RSTR` (restricted),
    /// and the NTS-specific `NTSN` (cookie not recognised, RFC 8915 §5.7).
    KissOfDeath(String),
    /// RFC 8915 §5.7 NTSN Kiss-o'-Death response with a matching Unique
    /// Identifier. A standards-compliant server that cannot validate the
    /// cookie SHOULD respond with stratum `0` and `reference_id` =
    /// `NTSN`, and that response MUST NOT carry an Authenticator or
    /// Encrypted Extension Fields — the server has no usable session
    /// keys to AEAD-sign with. The matching UID echoed from the request
    /// is the only authenticity signal available; an off-path attacker
    /// who could observe one wire packet and forge a UID-matching NTSN
    /// can at worst force one extra KE handshake before the next
    /// legitimate response heals the session.
    ///
    /// Surfaced as a dedicated variant (rather than collapsing into the
    /// AEAD-authenticated `KissOfDeath` arm) so the `nts_query` caller
    /// can evict the now-stale cached session without trusting an
    /// unauthenticated header for any other purpose.
    StaleCookie,
    /// The cookie supplied for this request exceeded
    /// [`crate::nts::cookies::MAX_COOKIE_LEN`]. Only reachable when a
    /// caller mints a [`ClientRequest`] directly: the production path
    /// sources cookies from the [`crate::nts::cookies::CookieJar`],
    /// which only ever admits cookies that already cleared the same cap
    /// at KE parse or NTP response parse.
    CookieTooLarge {
        actual: usize,
    },
    /// The request would serialise to more than
    /// [`MAX_CLIENT_PACKET_BYTES`] octets. See that constant for why the
    /// cookie cap alone does not make this unreachable.
    PacketTooLarge {
        actual: usize,
    },
    Aead(AeadError),
}

impl NtpError {
    /// Whether the reply passed the AEAD check before it was refused, so
    /// the refusal comes from the server and no better reply will follow.
    ///
    /// Everything else can be caused by any sender that reaches the
    /// socket. The extension-length errors count as unauthenticated even
    /// though [`parse_server_response`] can also raise them for the
    /// decrypted fields; the variant does not say which.
    ///
    /// No wildcard arm, so a new variant has to be classified here.
    #[must_use]
    pub fn is_authenticated(&self) -> bool {
        match self {
            Self::KissOfDeath(_) | Self::Unsynchronized | Self::OriginTimestampMismatch { .. } => {
                true
            }
            Self::PacketTooShort
            | Self::TruncatedExtension
            | Self::InvalidExtensionLength
            | Self::UnexpectedMode { .. }
            | Self::UnexpectedVersion { .. }
            | Self::MissingUniqueIdentifier
            | Self::UniqueIdentifierMismatch
            | Self::DuplicateUniqueIdentifier
            | Self::MissingAuthenticator
            | Self::MalformedAuthenticator
            | Self::EmptyNonce
            | Self::StaleCookie
            | Self::CookieTooLarge { .. }
            | Self::PacketTooLarge { .. }
            | Self::Aead(_) => false,
        }
    }

    /// Whether this failure is a reason to replace the cached session: a
    /// failed AEAD seal/open, or an NTSN notice (RFC 8915 §5.7), which
    /// normally arrives without authentication as [`Self::StaleCookie`].
    ///
    /// Pre-tag AEAD input errors (such as [`AeadError::InvalidNonceLength`]
    /// on GCM-SIV) are excluded so a malformed wire packet is discarded
    /// without shortening the receive wait or evicting a valid session.
    ///
    /// No wildcard arm, for the same reason as [`Self::is_authenticated`].
    #[must_use]
    pub fn is_rekey_signal(&self) -> bool {
        match self {
            Self::Aead(AeadError::OpenFailed | AeadError::SealFailed) | Self::StaleCookie => true,
            Self::KissOfDeath(code) => code == "NTSN",
            Self::Aead(
                AeadError::InvalidNonceLength { .. }
                | AeadError::InvalidKeyLength { .. }
                | AeadError::UnsupportedAlgorithm(_),
            )
            | Self::PacketTooShort
            | Self::TruncatedExtension
            | Self::InvalidExtensionLength
            | Self::UnexpectedMode { .. }
            | Self::UnexpectedVersion { .. }
            | Self::MissingUniqueIdentifier
            | Self::UniqueIdentifierMismatch
            | Self::DuplicateUniqueIdentifier
            | Self::MissingAuthenticator
            | Self::MalformedAuthenticator
            | Self::EmptyNonce
            | Self::OriginTimestampMismatch { .. }
            | Self::Unsynchronized
            | Self::CookieTooLarge { .. }
            | Self::PacketTooLarge { .. } => false,
        }
    }
}

impl std::fmt::Display for NtpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PacketTooShort => f.write_str("NTP packet shorter than 48-byte header"),
            Self::TruncatedExtension => f.write_str("extension field truncated"),
            Self::InvalidExtensionLength => f.write_str("extension field length invalid"),
            Self::UnexpectedMode { actual } => write!(f, "unexpected NTP mode {actual}"),
            Self::UnexpectedVersion { actual } => write!(f, "unexpected NTP version {actual}"),
            Self::MissingUniqueIdentifier => f.write_str("response lacks Unique Identifier"),
            Self::UniqueIdentifierMismatch => f.write_str("Unique Identifier did not echo request"),
            Self::DuplicateUniqueIdentifier => {
                f.write_str("response carries more than one Unique Identifier extension")
            }
            Self::MissingAuthenticator => f.write_str("response lacks Authenticator extension"),
            Self::MalformedAuthenticator => f.write_str("Authenticator body malformed"),
            Self::EmptyNonce => f.write_str("nonce must be non-empty"),
            Self::OriginTimestampMismatch { expected, actual } => write!(
                f,
                "origin timestamp {actual:#018x} did not echo client transmit {expected:#018x}",
            ),
            Self::Unsynchronized => {
                f.write_str("server reports unsynchronized clock (LI=3 or stratum >= 16)")
            }
            Self::KissOfDeath(code) => write!(f, "kiss-o'-death: {code}"),
            Self::StaleCookie => f.write_str(
                "server reports stale cookie (RFC 8915 §5.7 unauthenticated NTSN with matching UID)",
            ),
            Self::CookieTooLarge { actual } => write!(
                f,
                "cookie too large: {actual} bytes (cap {})",
                crate::nts::cookies::MAX_COOKIE_LEN,
            ),
            Self::PacketTooLarge { actual } => write!(
                f,
                "client request too large: {actual} bytes (cap {MAX_CLIENT_PACKET_BYTES})",
            ),
            Self::Aead(e) => write!(f, "AEAD: {e}"),
        }
    }
}

impl std::error::Error for NtpError {}

impl From<AeadError> for NtpError {
    fn from(e: AeadError) -> Self {
        Self::Aead(e)
    }
}

/// Encode a single extension field: `field_type || total_len || body || zero-pad`.
///
/// `total_len` is the on-wire length including the 4-byte header. The output
/// satisfies RFC 7822 §7.5 (multiple of 4 octets, ≥ 16 octets).
pub fn encode_extension(field_type: u16, body: &[u8]) -> Vec<u8> {
    let raw_total = EXT_HEADER_LEN + body.len();
    let aligned = raw_total.div_ceil(4) * 4;
    let total = aligned.max(EXT_MIN_TOTAL);
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&field_type.to_be_bytes());
    out.extend_from_slice(&(total as u16).to_be_bytes());
    out.extend_from_slice(body);
    out.resize(total, 0);
    out
}

/// On-wire length [`encode_extension`] will produce for a body of
/// `body_len` octets, without building the extension.
///
/// Mirrors the padding arithmetic in [`encode_extension`] exactly; the
/// `build_request_projection_matches_encoded_length` test pins the two
/// together.
///
/// Saturating rather than wrapping. A `body_len` near [`usize::MAX`] is
/// unreachable from a real `Vec` — the allocation would have failed
/// first — but the projection in [`build_client_request`] is a
/// *security* check, and a wrap here would hand it a small total that
/// slips under [`MAX_CLIENT_PACKET_BYTES`]. Saturating fails safe: the
/// total stays above the cap and the request is refused.
#[must_use]
pub fn extension_total_len(body_len: usize) -> usize {
    (EXT_HEADER_LEN
        .saturating_add(body_len)
        .div_ceil(4)
        .saturating_mul(4))
    .max(EXT_MIN_TOTAL)
}

/// Length [`encode_authenticator_body`] will produce for a nonce of
/// `nonce_len` octets and a [`TAG_LEN`] ciphertext, with no additional
/// padding — the shape [`build_client_request`] always emits.
///
/// Saturating for the same reason as [`extension_total_len`].
#[must_use]
fn authenticator_body_len(nonce_len: usize) -> usize {
    nonce_len
        .div_ceil(4)
        .saturating_mul(4)
        .saturating_add(TAG_LEN.div_ceil(4) * 4)
        .saturating_add(4)
}

/// A single decoded extension field. `body` includes any zero padding bytes.
#[cfg(any(test, feature = "__internal-fuzz"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawExt {
    pub field_type: u16,
    pub body: Vec<u8>,
}

/// Validate a sequence of NTPv4 extension fields starting at `bytes[0]` and
/// return borrowed `(field_type, body)` slices pointing into `bytes`.
///
/// Each header is validated (`length` must be a multiple of 4, at least
/// `min_total` — [`EXT_MIN_TOTAL`] (16) for cleartext RFC 7822 extension
/// fields or [`ENCRYPTED_EXT_MIN_TOTAL`] (4) for decrypted RFC 8915 §5.6
/// encrypted extension fields — and within remaining bytes). Returning
/// borrowed slices lets callers on secret-bearing buffers (such as
/// [`parse_server_response`] over AEAD `Zeroizing` plaintext) validate every
/// extension header before allocating any copy, so a truncated or malformed
/// trailing extension never drops previously copied cookie bytes without
/// zeroizing them, and non-cookie, undersized, or oversized encrypted
/// extensions are never copied out of the `Zeroizing` plaintext buffer at
/// all.
fn parse_extension_slices(bytes: &[u8], min_total: usize) -> Result<Vec<(u16, &[u8])>, NtpError> {
    let min_total = min_total.max(EXT_HEADER_LEN);
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        if bytes.len() - pos < EXT_HEADER_LEN {
            return Err(NtpError::TruncatedExtension);
        }
        let ft = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
        let len = u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize;
        if len < min_total || !len.is_multiple_of(4) || pos + len > bytes.len() {
            return Err(NtpError::InvalidExtensionLength);
        }
        out.push((ft, &bytes[pos + EXT_HEADER_LEN..pos + len]));
        pos += len;
    }
    Ok(out)
}

/// Parse a sequence of unencrypted NTPv4 extension fields starting at `bytes[0]`.
///
/// Each header is validated per RFC 7822 §7.5 (`length` must be a multiple of
/// 4, ≥ 16, and within remaining bytes). The decoded `body` includes whatever
/// padding was on the wire — the caller decides how to interpret it per
/// extension type.
#[cfg(any(test, feature = "__internal-fuzz"))]
pub fn parse_extensions(bytes: &[u8]) -> Result<Vec<RawExt>, NtpError> {
    Ok(parse_extension_slices(bytes, EXT_MIN_TOTAL)?
        .into_iter()
        .map(|(field_type, body)| RawExt {
            field_type,
            body: body.to_vec(),
        })
        .collect())
}

/// Fuzz-only entry point exercising [`parse_extension_slices`] with the
/// RFC 8915 §5.6 4-octet minimum ([`ENCRYPTED_EXT_MIN_TOTAL`]) used for
/// decrypted Authenticator plaintext in [`parse_server_response`].
#[cfg(feature = "__internal-fuzz")]
pub(crate) fn parse_encrypted_extensions(bytes: &[u8]) -> Result<(), NtpError> {
    parse_extension_slices(bytes, ENCRYPTED_EXT_MIN_TOTAL).map(|_| ())
}

/// Encode an NTS Authenticator extension body (RFC 8915 §5.6).
///
/// Layout: `nonce_len (2) || ct_len (2) || nonce || nonce_pad || ciphertext ||
/// ct_pad || additional_pad`. All padded sections align on a 4-byte boundary.
pub fn encode_authenticator_body(
    nonce: &[u8],
    ciphertext: &[u8],
    additional_padding: usize,
) -> Result<Vec<u8>, NtpError> {
    if nonce.is_empty() {
        return Err(NtpError::EmptyNonce);
    }
    let nonce_padded = nonce.len().div_ceil(4) * 4;
    let ct_padded = ciphertext.len().div_ceil(4) * 4;
    let extra_padded = additional_padding.div_ceil(4) * 4;
    let total = 4 + nonce_padded + ct_padded + extra_padded;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(nonce.len() as u16).to_be_bytes());
    out.extend_from_slice(&(ciphertext.len() as u16).to_be_bytes());
    out.extend_from_slice(nonce);
    out.resize(4 + nonce_padded, 0);
    out.extend_from_slice(ciphertext);
    out.resize(4 + nonce_padded + ct_padded, 0);
    out.resize(total, 0);
    Ok(out)
}

/// Decoded NTS Authenticator body — borrows nonce and ciphertext from `body`.
#[derive(Debug, Clone)]
pub struct AuthenticatorBody<'a> {
    pub nonce: &'a [u8],
    pub ciphertext: &'a [u8],
}

/// Parse an NTS Authenticator body. Validates the four-byte length prefix and
/// confirms the announced sizes fit within the extension's body.
pub fn parse_authenticator_body(body: &[u8]) -> Result<AuthenticatorBody<'_>, NtpError> {
    if body.len() < 4 {
        return Err(NtpError::MalformedAuthenticator);
    }
    let nonce_len = u16::from_be_bytes([body[0], body[1]]) as usize;
    let ct_len = u16::from_be_bytes([body[2], body[3]]) as usize;
    if nonce_len == 0 {
        return Err(NtpError::EmptyNonce);
    }
    let nonce_padded = nonce_len.div_ceil(4) * 4;
    let ct_padded = ct_len.div_ceil(4) * 4;
    let consumed = 4 + nonce_padded + ct_padded;
    if consumed > body.len() {
        return Err(NtpError::MalformedAuthenticator);
    }
    let nonce = &body[4..4 + nonce_len];
    let ct_start = 4 + nonce_padded;
    let ciphertext = &body[ct_start..ct_start + ct_len];
    Ok(AuthenticatorBody { nonce, ciphertext })
}

/// Inputs for [`build_client_request`]. All randomness is supplied by the
/// caller; the api layer threads the OS RNG through in phase 3.
///
/// `Debug` is implemented manually below to redact the `cookie`
/// field. RFC 8915 §6 treats cookies as authentication material; a
/// recovered cookie lets an attacker mint requests on the client's
/// behalf without re-handshaking. Without the manual impl,
/// `Zeroizing<Vec<u8>>`'s derived `Debug` would delegate to the
/// inner `Vec<u8>` and print the raw cookie bytes verbatim through
/// any `{:?}` site (assertion-failure messages, panic payloads,
/// accidental log lines). Mirrors the redaction discipline already
/// applied to [`crate::nts::ke::KeOutcome::cookies`] and
/// [`crate::nts::cookies::CookieJar`].
#[derive(Clone)]
pub struct ClientRequest {
    /// Per-packet identifier (RFC 8915 §5.3); 32 octets is the canonical size.
    pub unique_id: Vec<u8>,
    /// One cookie value spent for this packet (RFC 8915 §5.4).
    /// Wrapped in [`Zeroizing`] so the spent cookie bytes are wiped
    /// from RAM when this `ClientRequest` drops (after
    /// `build_client_request` has serialised them onto the wire) —
    /// the last residual surface in the
    /// [`crate::nts::cookies::CookieJar`] → `QueryContext` →
    /// `ClientRequest` → packet pipeline where a spent cookie could
    /// linger in a freed allocation.
    pub cookie: Zeroizing<Vec<u8>>,
    /// Number of NTS Cookie Placeholder fields requesting extra cookies in the reply.
    pub placeholder_count: usize,
    /// SIV nonce; `RECOMMENDED_NONCE_LEN` octets matches the high-level
    /// Aead trait.
    ///
    /// Like `unique_id`, the caller MUST source this from a CSPRNG and
    /// MUST NOT reuse it across requests under a given C2S key. This
    /// module cannot enforce that contract — it is RNG-free by design
    /// (see the module-level rustdoc) and [`build_client_request`] only
    /// rejects the empty nonce. Per-request uniqueness is what the AEAD
    /// seal depends on: a reused nonce under the same key voids the SIV
    /// authentication guarantee (RFC 8915 §5.6). The production funnel
    /// `crate::api::nts::fresh_request_uid_and_nonce` satisfies this via
    /// `getrandom::fill`; the regression test
    /// `crate::api::nts::tests::consecutive_request_nonces_from_helper_are_distinct`
    /// pins it at that call site.
    pub nonce: Vec<u8>,
    /// Client transmit timestamp (NTP 64-bit short format).
    pub transmit_timestamp: u64,
}

impl std::fmt::Debug for ClientRequest {
    /// Manual `Debug` that redacts the `cookie` field; renders it as
    /// `<redacted; N bytes>` so the on-wire cookie length stays
    /// observable for diagnostics without leaking the underlying
    /// authentication material. Non-secret fields pass through
    /// verbatim. See the type-level rustdoc for the threat model.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientRequest")
            .field("unique_id", &self.unique_id)
            .field(
                "cookie",
                &format_args!("<redacted; {} bytes>", self.cookie.len()),
            )
            .field("placeholder_count", &self.placeholder_count)
            .field("nonce", &self.nonce)
            .field("transmit_timestamp", &self.transmit_timestamp)
            .finish()
    }
}

/// Build a fully-authenticated NTPv4 client request packet.
///
/// Returns the on-wire packet bytes. The caller MUST retain `unique_id` to
/// match the server's reply and the AEAD machinery validates that the entire
/// packet body (header + extensions before the Authenticator) is authenticated.
///
/// `c2s_key` selects the AEAD algorithm: SIV-CMAC-256 emits a 16-byte
/// authenticator tag (empty plaintext, RFC 8915 §5.6); GCM-SIV emits a
/// 16-byte tag too (the GCM-SIV tag length, RFC 8452).
///
/// # Nonce contract
///
/// `req.nonce` MUST be CSPRNG-sourced and unique per request under a
/// given `c2s_key`. This function validates only that the nonce is
/// non-empty — the deeper unpredictability and per-request-uniqueness
/// obligations cannot be checked here because the codec is RNG-free and
/// stateless by design (see the module-level rustdoc). A reused nonce
/// under the same key collapses the AEAD authentication guarantee
/// (RFC 8915 §5.6), so any caller minting its own [`ClientRequest`] must
/// uphold this; the production path funnels every nonce through
/// `crate::api::nts::fresh_request_uid_and_nonce`.
pub fn build_client_request(req: &ClientRequest, c2s_key: &AeadKey) -> Result<Vec<u8>, NtpError> {
    if req.unique_id.is_empty() {
        return Err(NtpError::MissingUniqueIdentifier);
    }
    // Floor check only: per-request uniqueness and CSPRNG sourcing are
    // the caller's contract (see `# Nonce contract` above); a stateless
    // codec cannot verify either.
    if req.nonce.is_empty() {
        return Err(NtpError::EmptyNonce);
    }
    if req.cookie.len() > crate::nts::cookies::MAX_COOKIE_LEN {
        return Err(NtpError::CookieTooLarge {
            actual: req.cookie.len(),
        });
    }
    // Project the on-wire size before allocating anything, so an
    // oversized request is refused without first materialising the
    // placeholder bodies it would need. `placeholder_count` is
    // caller-supplied and otherwise unbounded, so every term saturates:
    // a wrap here would produce a *small* total that slips under the cap
    // and defeats the guard, whereas saturation pins the total at
    // `usize::MAX` and the request is refused.
    let projected = HEADER_LEN
        .saturating_add(extension_total_len(req.unique_id.len()))
        .saturating_add(extension_total_len(req.cookie.len()))
        .saturating_add(
            req.placeholder_count
                .saturating_mul(extension_total_len(req.cookie.len())),
        )
        .saturating_add(extension_total_len(authenticator_body_len(req.nonce.len())));
    if projected > MAX_CLIENT_PACKET_BYTES {
        return Err(NtpError::PacketTooLarge { actual: projected });
    }
    let header = NtpHeader::client_request(req.transmit_timestamp);
    let mut packet = Vec::with_capacity(projected);
    packet.extend_from_slice(&header.to_bytes());
    packet.extend_from_slice(&encode_extension(
        ext_type::UNIQUE_IDENTIFIER,
        &req.unique_id,
    ));
    packet.extend_from_slice(&encode_extension(ext_type::NTS_COOKIE, &req.cookie));
    let placeholder_body = vec![0u8; req.cookie.len()];
    for _ in 0..req.placeholder_count {
        packet.extend_from_slice(&encode_extension(
            ext_type::NTS_COOKIE_PLACEHOLDER,
            &placeholder_body,
        ));
    }
    let aad: &[u8] = &packet;
    let sealed = c2s_key.seal_packet(aad, &req.nonce, &[])?;
    debug_assert_eq!(sealed.len(), TAG_LEN);
    let auth_body = encode_authenticator_body(&req.nonce, &sealed, 0)?;
    packet.extend_from_slice(&encode_extension(ext_type::NTS_AUTHENTICATOR, &auth_body));
    Ok(packet)
}

/// Successfully verified server reply.
///
/// `Debug` is implemented manually below to redact the
/// `fresh_cookies` field — same threat model as [`ClientRequest`]:
/// RFC 8915 §6 treats cookies as authentication material, and
/// `Zeroizing<Vec<u8>>`'s derived `Debug` would delegate to the
/// inner `Vec<u8>` and print the raw bytes through any `{:?}` site.
#[derive(Clone)]
pub struct ServerResponse {
    pub header: NtpHeader,
    pub unique_id: Vec<u8>,
    /// Fresh NTS cookies recovered from the encrypted extension fields.
    /// Each cookie is wrapped in [`Zeroizing`] at the parse site so the
    /// bytes are wiped from RAM wherever the response is dropped —
    /// including the deposit-side discard paths (stale generation,
    /// evicted session) that never reach the
    /// [`crate::nts::cookies::CookieJar`], which previously dropped
    /// naked `Vec<u8>` allocations (bd nts-wpvd / NTS-61).
    pub fresh_cookies: Vec<Zeroizing<Vec<u8>>>,
    /// Count of encrypted NTS Cookie extensions dropped for exceeding
    /// [`crate::nts::cookies::MAX_COOKIE_LEN`].
    ///
    /// Oversized cookies are filtered rather than rejecting the packet:
    /// the response is AEAD-authenticated by the time the encrypted
    /// extensions are parsed, so the time sample it carries is sound and
    /// discarding it would trade a real synchronisation for a cookie the
    /// client was free to ignore. Dropping the cookie instead starves the
    /// jar, which the existing empty-jar path already handles by
    /// re-running NTS-KE. The count keeps that degradation observable
    /// rather than silent.
    pub oversized_cookies_dropped: usize,
    /// Count of encrypted NTS Cookie extensions dropped for being shorter
    /// than [`MIN_REQUEST_COOKIE_LEN`] (12 octets).
    ///
    /// RFC 8915 §5.6 allows encrypted extension fields as short as 4 octets
    /// (0-byte body), but sending such a cookie back in an unencrypted
    /// RFC 7822 §7.5 client-request `NTS_COOKIE` extension would force
    /// [`encode_extension`] to zero-pad it to 12 octets and mutate the
    /// opaque token. Skipping these cookies preserves the authenticated
    /// time sample while keeping cookie-jar starvation observable via a
    /// separate counter from [`Self::oversized_cookies_dropped`].
    pub undersized_cookies_dropped: usize,
}

impl std::fmt::Debug for ServerResponse {
    /// Manual `Debug` that redacts `fresh_cookies`; renders it as
    /// `<redacted; N cookies>` so the harvested count stays observable
    /// for diagnostics without leaking the underlying authentication
    /// material. Non-secret fields pass through verbatim. See the
    /// type-level rustdoc for the threat model.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerResponse")
            .field("header", &self.header)
            .field("unique_id", &self.unique_id)
            .field(
                "fresh_cookies",
                &format_args!("<redacted; {} cookies>", self.fresh_cookies.len()),
            )
            .field("oversized_cookies_dropped", &self.oversized_cookies_dropped)
            .field(
                "undersized_cookies_dropped",
                &self.undersized_cookies_dropped,
            )
            .finish()
    }
}

/// Parse and authenticate a server reply against the request's `expected_uid`
/// and `expected_origin_timestamp`.
///
/// On success returns the timestamps along with any fresh cookies the server
/// shipped inside the Authenticator's encrypted plaintext. AEAD failures map
/// to [`NtpError::Aead`]; unique-id and origin-timestamp mismatches are
/// reported separately so the caller can distinguish replay/splice attempts
/// from tampered packets.
///
/// The origin-timestamp check is layered on top of the AEAD per RFC 5905 §8:
/// the AEAD already covers the header, so a mismatch here implies the server
/// itself signed a stale or otherwise wrong reply (e.g. a replay where the
/// adversary recovered the S2C key from another session).
pub fn parse_server_response(
    bytes: &[u8],
    expected_uid: &[u8],
    expected_origin_timestamp: u64,
    s2c_key: &AeadKey,
) -> Result<ServerResponse, NtpError> {
    if bytes.len() < HEADER_LEN {
        return Err(NtpError::PacketTooShort);
    }
    let header_bytes: &[u8; HEADER_LEN] = bytes[..HEADER_LEN].try_into().expect("checked above");
    let header = NtpHeader::from_bytes(header_bytes);
    if header.version() != VERSION_4 {
        return Err(NtpError::UnexpectedVersion {
            actual: header.version(),
        });
    }
    if header.mode() != mode::SERVER {
        return Err(NtpError::UnexpectedMode {
            actual: header.mode(),
        });
    }

    let extensions = parse_extension_slices(&bytes[HEADER_LEN..], EXT_MIN_TOTAL)?;
    let auth_idx = match extensions
        .iter()
        .position(|(ft, _)| *ft == ext_type::NTS_AUTHENTICATOR)
    {
        Some(idx) => idx,
        None => {
            // RFC 8915 §5.7: a server that cannot validate the cookie
            // SHOULD respond with a stratum-0 NTSN Kiss-o'-Death, and
            // that response MUST NOT include an Authenticator or
            // Encrypted Extension Fields — the server has no usable
            // session keys to AEAD-sign with. The matching Unique
            // Identifier echoed from the request is the only
            // authenticity signal we have; without it we cannot
            // distinguish a server NAK from an off-path attacker
            // forging a "your cookie is stale" prod, so a non-matching
            // (or absent) UID falls through to the standard
            // `MissingAuthenticator` rejection.
            //
            // This check is deliberately scoped to the no-Authenticator
            // path: an authenticated stratum-0 reply (whether NTSN or
            // any other kiss code) still flows through the AEAD verify
            // below and surfaces as `KissOfDeath`, preserving the
            // post-AEAD ordering pinned by
            // `parse_response_rejects_post_seal_kod_tamper_as_aead_failure`.
            if header.stratum == STRATUM_KISS_OF_DEATH
                && header.reference_id == *b"NTSN"
                && extensions
                    .iter()
                    .any(|(ft, body)| *ft == ext_type::UNIQUE_IDENTIFIER && *body == expected_uid)
            {
                return Err(NtpError::StaleCookie);
            }
            return Err(NtpError::MissingAuthenticator);
        }
    };

    // RFC 8915 §5.7: any extension fields appearing *after* the NTS
    // Authenticator are unauthenticated and MUST be ignored rather than
    // causing the authenticated reply to be rejected. Scope every
    // authenticated check (UID uniqueness/matching and AAD extent) strictly
    // to `authenticated_exts` (`extensions[..auth_idx]`) so trailing
    // unauthenticated fields can never satisfy a missing UID, trigger a
    // false duplicate-UID error, alter AAD bounds, or enter `fresh_cookies`.
    let authenticated_exts = &extensions[..auth_idx];

    // RFC 8915 §5.3 mandates "the" Unique Identifier extension
    // (singular). Count UID extensions in the AAD (everything before
    // the Authenticator) and reject outright if more than one is
    // present, rather than implicitly resolving to the first match
    // and ignoring any extras: a packet with two distinct UIDs in
    // the AAD is malformed, and accepting "the first" would let an
    // attacker who could splice in a second UID extension confuse
    // downstream UID-correlation logic into associating the response
    // with the wrong outstanding request.
    let uid_count = authenticated_exts
        .iter()
        .filter(|(ft, _)| *ft == ext_type::UNIQUE_IDENTIFIER)
        .count();
    if uid_count > 1 {
        return Err(NtpError::DuplicateUniqueIdentifier);
    }

    let uid_slice = authenticated_exts
        .iter()
        .find_map(|(ft, body)| (*ft == ext_type::UNIQUE_IDENTIFIER).then_some(*body))
        .ok_or(NtpError::MissingUniqueIdentifier)?;
    if uid_slice != expected_uid {
        return Err(NtpError::UniqueIdentifierMismatch);
    }

    let auth_body = parse_authenticator_body(extensions[auth_idx].1)?;
    // Every supported AEAD carries a `TAG_LEN`-byte authentication tag.
    // Reject shorter ciphertexts here as a malformed packet before
    // calling `open_packet`, which would report `AeadError::OpenFailed`
    // and falsely trigger rekey grace and session eviction even though
    // no tag could be verified.
    if auth_body.ciphertext.len() < TAG_LEN {
        return Err(NtpError::MalformedAuthenticator);
    }
    let aad_end = HEADER_LEN
        + authenticated_exts
            .iter()
            .map(|(_, body)| EXT_HEADER_LEN + body.len())
            .sum::<usize>();
    let aad = &bytes[..aad_end];
    // Wrap the AEAD-decrypted body immediately: it carries the fresh
    // cookies (and any other encrypted extensions), so it must be wiped
    // when this function returns rather than freed as a naked `Vec<u8>`.
    // Allocations the AEAD crate makes internally while producing this
    // buffer are upstream-owned and out of reach here.
    let plaintext =
        Zeroizing::new(s2c_key.open_packet(aad, auth_body.nonce, auth_body.ciphertext)?);

    if header.origin_timestamp != expected_origin_timestamp {
        return Err(NtpError::OriginTimestampMismatch {
            expected: expected_origin_timestamp,
            actual: header.origin_timestamp,
        });
    }

    // Reject Stratum = 0 (Kiss-o'-Death) and Leap Indicator = 3 (alarm /
    // unsynchronized) only after the AEAD has cleared. RFC 8915 §5.7 is
    // explicit: "NTS clients MUST verify the AEAD authenticator on KoD
    // packets before acting on them." Otherwise an off-path attacker
    // could spoof a `DENY` or unsync state and trick the client into
    // discarding a healthy server. Both checks read header fields that
    // are part of the AAD, so by this point they are server-attested.
    //
    // Order matters: KoD packets routinely ship with LI=3 because a
    // server that is refusing service has no synchronised time to
    // advertise (RFC 5905 §7.4). Checking stratum first preserves the
    // 4-octet kiss code (`RATE`, `DENY`, `RSTR`, `NTSN`, …) for
    // diagnostics and back-off logic; the inverse order would collapse
    // every authenticated KoD into the generic `Unsynchronized` arm
    // and silently drop that information.
    if header.stratum == STRATUM_KISS_OF_DEATH {
        // RFC 5905 §7.4: kiss codes are 4 ASCII octets carried verbatim
        // in `reference_id`. `from_utf8_lossy` keeps the standard codes
        // intact while preserving diagnostic value if a server ships
        // non-printable bytes.
        let code = String::from_utf8_lossy(&header.reference_id).into_owned();
        return Err(NtpError::KissOfDeath(code));
    }
    // Anything from stratum 16 upward is server-attested "no usable
    // time": RFC 5905 §7.3 reserves `16` for explicit unsynchronized
    // state and `17`–`255` for future use. Folded into the same arm
    // as LI=3 because both signals carry identical semantics for the
    // caller (drop the sample; do not feed an offset to the clock
    // discipline). The stratum check is paired with the LI check
    // rather than the KoD arm so that an authenticated `RATE`/`DENY`
    // at stratum 0 still surfaces with its kiss code intact.
    if header.leap() == LI_UNSYNCHRONIZED || header.stratum >= STRATUM_UNSYNCHRONIZED_FLOOR {
        return Err(NtpError::Unsynchronized);
    }

    // Validate every encrypted extension header directly over borrowed
    // slices into `Zeroizing`-wrapped `plaintext` before allocating any
    // cookie copy. RFC 8915 §5.6 exempts encrypted extension fields from
    // RFC 7822's 16-octet minimum: any multiple-of-4 length ≥ 4 octets
    // (`ENCRYPTED_EXT_MIN_TOTAL`) is valid here. A malformed trailing
    // extension still returns `Err` without ever having allocated (or
    // dropped unwiped) an earlier cookie's `Vec<u8>`, and non-cookie,
    // undersized, or oversized encrypted extensions never leave the
    // `Zeroizing` plaintext buffer at all. Accepted cookies are copied once
    // via `to_vec()` (growth-free exact allocation) and wrapped immediately
    // in `Zeroizing`.
    // Drop oversized cookies (> MAX_COOKIE_LEN) and undersized cookies
    // (< MIN_REQUEST_COOKIE_LEN, which RFC 7822 outer padding in
    // `build_client_request` would alter by appending zero bytes) rather
    // than failing the packet — see
    // `ServerResponse::oversized_cookies_dropped` and
    // `ServerResponse::undersized_cookies_dropped` for why the sample is
    // still worth keeping and why both counts are kept distinct.
    let encrypted_exts = parse_extension_slices(&plaintext, ENCRYPTED_EXT_MIN_TOTAL)?;
    let mut oversized_cookies_dropped = 0usize;
    let mut undersized_cookies_dropped = 0usize;
    let fresh_cookies = encrypted_exts
        .into_iter()
        .filter_map(|(field_type, body)| {
            if field_type != ext_type::NTS_COOKIE {
                return None;
            }
            if body.len() < MIN_REQUEST_COOKIE_LEN {
                undersized_cookies_dropped += 1;
                return None;
            }
            if body.len() > crate::nts::cookies::MAX_COOKIE_LEN {
                oversized_cookies_dropped += 1;
                return None;
            }
            Some(Zeroizing::new(body.to_vec()))
        })
        .collect();

    Ok(ServerResponse {
        header,
        unique_id: uid_slice.to_vec(),
        fresh_cookies,
        oversized_cookies_dropped,
        undersized_cookies_dropped,
    })
}

#[cfg(test)]
mod tests;
