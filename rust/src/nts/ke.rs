//! NTS-KE handshake driver (RFC 8915 §4).
//!
//! Synchronous, single-threaded, no async runtime. The handshake is a
//! TCP connect → TLS 1.3 handshake (ALPN `ntske/1`) → exchange of two
//! short record blobs → TLS exporter call → close. The whole thing
//! finishes in well under a second on a healthy network and integrates
//! cleanly into the FRB v2 worker pool as a plain `pub fn`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use super::boottime::{BootInstant, ClockFault, SequentialReader};
use super::dns::{resolve_with_global, system_lookup, SPAWN_FAILED_PREFIX};
use super::hybrid_verifier::{
    DeadlineBudget, PreEpochSafeTimeProvider, VerificationTimePolicy, VerifierTimedOut,
};

use rustls::client::danger::ServerCertVerifier;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::time_provider::TimeProvider;
use rustls::{ClientConfig, ClientConnection, RootCertStore, Stream, SupportedProtocolVersion};
use zeroize::Zeroizing;

use super::records::{
    aead, parse_message, record_type, serialize_message, CodecError, ErrorCode, Record, RecordKind,
    WarningCode, MAX_MESSAGE_BYTES, NEXT_PROTO_NTPV4,
};

/// RFC 8915 §5.1 fixed exporter label.
const EXPORTER_LABEL: &[u8] = b"EXPORTER-network-time-security";

/// RFC 8915 §4.1.8 — default NTPv4 port when the server omits a Port record.
const DEFAULT_NTPV4_PORT: u16 = 123;

/// IANA "NTS Key Establishment" ALPN protocol identifier (RFC 8915 §4).
const ALPN_NTSKE: &[u8] = b"ntske/1";

/// Per-handshake streaming-read budget for the NTS-KE response.
///
/// RFC 8915 §4 states that clients SHOULD accept NTS-KE responses of at
/// least 65,536 octets (64 KiB). Setting the streaming ceiling equal to
/// [`super::records::MAX_MESSAGE_BYTES`] satisfies that floor while
/// rejecting oversized responses mid-stream in [`read_to_end_capped`]
/// before [`super::records::parse_message`] runs. Singleflight in
/// `crate::api::nts` already coalesces concurrent handshakes per server,
/// and the accumulator is pre-allocated once inside [`Zeroizing`] and
/// dropped immediately after `parse_message`, bounding per-handshake
/// heap usage without reallocating decrypted cookie bytes.
pub const NTS_KE_READ_BUDGET: usize = MAX_MESSAGE_BYTES;

/// RFC 8915 §3 — "TLS 1.3 [RFC8446] is the minimum version of TLS that
/// MUST be supported. Earlier versions of TLS MUST NOT be negotiated."
///
/// Pinned to a single-element slice so the rustls config builder cannot
/// fall through to its `with_safe_default_protocol_versions()` path,
/// which (with `--features tls12` enabled anywhere in the dep graph)
/// would also offer TLS 1.2. Combined with the omission of the `tls12`
/// Cargo feature on the `rustls` dependency in `Cargo.toml`, this is a
/// belt-and-braces enforcement of the RFC's downgrade prohibition. See
/// `tls_protocol_versions_are_tls13_only` test below for the regression
/// guard that pins this constant.
const TLS_PROTOCOL_VERSIONS: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// Single wall-clock budget shared across every blocking phase of one
/// NTS-KE handshake — DNS lookup, per-address TCP connect attempts, TLS
/// handshake, and the chunked record-exchange read loop. Bound at the
/// top of `perform_handshake` to the absolute endpoint the caller
/// supplied in `req.deadline`, so the budget shrinks monotonically as
/// those phases consume time, in place of the prior pattern where each
/// phase received a fresh `Duration` and the wall-clock cost of a
/// single handshake could overshoot the caller's budget by 2-3x. The
/// endpoint is not re-anchored here: a relative remainder handed down
/// from the caller's last reading would credit back whatever elapsed
/// between that reading and this one — a preemption or a device
/// suspend across the call boundary — and the caller's single deadline
/// would overshoot by that much.
///
/// Anchored on the strict sleep-aware clock rather than
/// `std::time::Instant`: the latter can stop counting during device
/// sleep (it does on Linux, Android and Apple platforms), so a handshake
/// interrupted by device sleep would resume with most of its original
/// budget intact even though the caller's wall-clock limit had already
/// passed. The deadline borrows
/// the [`SequentialReader`] of the operation that requested the
/// handshake rather than binding its own, so every remaining check is
/// a strict read in that operation's sequence: a clock fault during
/// the handshake surfaces as [`KeError::ClockFault`] on that check, and
/// is never collapsed to "no time left". Regression detection is per
/// reader, so a second reader here would let the source step
/// backwards across the session/handshake boundary unnoticed — the
/// caller's reading before the handshake and the first one inside it
/// would never be compared. Expiry itself is not a fault — a reading
/// past the deadline is a legal zero remaining.
#[derive(Debug)]
struct Deadline<'a> {
    at: BootInstant,
    clock: &'a SequentialReader,
}

impl<'a> Deadline<'a> {
    /// Bind the caller's absolute endpoint `at` to `clock` without
    /// reading it. Production callers pass `req.deadline`, anchored
    /// by the operation that requested the handshake; subsequent
    /// phases consult [`Deadline::remaining`] before issuing any
    /// blocking syscall.
    fn at(clock: &'a SequentialReader, at: BootInstant) -> Self {
        Self { at, clock }
    }

    /// Absolute `CLOCK_BOOTTIME` endpoint in microseconds.
    fn at_micros(&self) -> i64 {
        self.at.micros()
    }

    /// Anchor a deadline `total` from a fresh strict reading on
    /// `clock`. Test-only: the connect helpers that take a relative
    /// budget have no caller-anchored endpoint to bind.
    #[cfg(test)]
    fn new(clock: &'a SequentialReader, total: Duration) -> Result<Self, KeError> {
        let at = clock
            .instant()
            .and_then(|now| now.checked_add(total))
            .map_err(|fault| KeError::ClockFault {
                fault,
                generation: clock.generation(),
            })?;
        Ok(Self { at, clock })
    }

    /// Time left before the deadline expires, from a fresh strict
    /// reading. Zero once it has elapsed, so callers can branch on
    /// `is_zero()` without handling a negative-duration case.
    fn remaining(&self) -> Result<Duration, KeError> {
        self.clock
            .remaining_until(self.at)
            .map_err(|fault| KeError::ClockFault {
                fault,
                generation: self.clock.generation(),
            })
    }

    /// Refresh `tcp`'s read+write timeouts so the *next* blocking
    /// syscall on that socket fires no later than the global deadline.
    /// Returns `io::ErrorKind::TimedOut` when the deadline has already
    /// elapsed and `io::ErrorKind::Other` on a clock fault; callers
    /// that want typed errors should use
    /// [`Deadline::apply_to_with_phase`] instead. [`DeadlineTransport`]
    /// reapplies this before every underlying read, write and flush.
    fn apply_to(&self, tcp: &TcpStream) -> std::io::Result<Duration> {
        let remaining = self.remaining().map_err(std::io::Error::other)?;
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "NTS-KE deadline elapsed",
            ));
        }
        tcp.set_read_timeout(Some(remaining))?;
        tcp.set_write_timeout(Some(remaining))?;
        Ok(remaining)
    }

    /// Phase-aware variant of [`Deadline::apply_to`]. Translates a
    /// budget-exhausted result directly into `KeError::PhaseTimeout`
    /// so the caller does not have to rely on the
    /// `io::ErrorKind::TimedOut → NtsError::Timeout` round-trip
    /// (which loses phase attribution).
    fn apply_to_with_phase(
        &self,
        tcp: &TcpStream,
        phase: KeTimeoutPhase,
    ) -> Result<Duration, KeError> {
        let remaining = self.check_or_timeout(phase)?;
        tcp.set_read_timeout(Some(remaining)).map_err(KeError::Io)?;
        tcp.set_write_timeout(Some(remaining))
            .map_err(KeError::Io)?;
        Ok(remaining)
    }

    /// Yield the remaining budget when there is still time on the
    /// clock and `KeError::PhaseTimeout(phase)` once it has elapsed.
    /// Used immediately before a blocking step so an already-blown
    /// budget short-circuits with the phase that *would* have
    /// consumed it, rather than producing a generic timeout.
    fn check_or_timeout(&self, phase: KeTimeoutPhase) -> Result<Duration, KeError> {
        let remaining = self.remaining()?;
        if remaining.is_zero() {
            return Err(KeError::PhaseTimeout(phase));
        }
        Ok(remaining)
    }
}

/// Translate an `io::Error` raised inside the bounded DNS resolver
/// into the matching [`KeError::PhaseTimeout`] tag. `WouldBlock` is
/// the resolver-refusal signal, split by message prefix into the
/// cap-saturation shape published by
/// [`crate::nts::dns::try_acquire_slot`] and the thread-spawn refusal
/// marked with [`SPAWN_FAILED_PREFIX`]; `TimedOut` is the
/// budget-exceeded signal from `recv_timeout`. Anything else is a
/// real lookup failure (NXDOMAIN, network unreachable, …) and stays
/// as `KeError::Io` so the `From<KeError> for NtsError` mapping can
/// route it onto `NtsError::Network` with the diagnostic preserved.
///
/// The prefix match is deliberate: the OS reports a refused
/// `thread::Builder::spawn` as `EAGAIN` (→ `WouldBlock`) or `ENOMEM`
/// (→ `OutOfMemory`), so keying off `ErrorKind` alone would both
/// conflate the `EAGAIN` case with cap saturation and let the `ENOMEM`
/// case fall through to `KeError::Io` and reach Dart mislabelled as a
/// network failure. The resolver normalises the kind so both land here.
fn dns_error_to_ke(e: std::io::Error) -> KeError {
    match e.kind() {
        std::io::ErrorKind::WouldBlock if e.to_string().starts_with(SPAWN_FAILED_PREFIX) => {
            KeError::PhaseTimeout(KeTimeoutPhase::DnsSpawnFailed)
        }
        std::io::ErrorKind::WouldBlock => KeError::PhaseTimeout(KeTimeoutPhase::DnsSaturation),
        std::io::ErrorKind::TimedOut => KeError::PhaseTimeout(KeTimeoutPhase::DnsTimeout),
        _ => KeError::Io(e),
    }
}

/// Translate an `io::Error` raised during per-address TCP connect
/// into the matching [`KeError`]. `TimedOut` (the deadline-driven
/// shape) becomes `KeError::PhaseTimeout(Connect)`; non-timeout
/// failures (`ConnectionRefused`, `NetworkUnreachable`, …) stay as
/// `KeError::Io` so they reach Dart as `NtsError::Network`.
fn connect_error_to_ke(e: std::io::Error) -> KeError {
    match e.kind() {
        std::io::ErrorKind::TimedOut => KeError::PhaseTimeout(KeTimeoutPhase::Connect),
        _ => KeError::Io(e),
    }
}

/// Translate an `io::Error` from the TLS / record I/O phases. The
/// rustls Stream surfaces a stalled TCP read/write as
/// `io::ErrorKind::TimedOut` from the underlying socket, and wraps any
/// `rustls::Error` (certificate rejections, TLS alerts, protocol
/// violations, or `FailedToGetCurrentTime`) in an `io::Error`. Unwrap
/// `KeError` (strict clock faults from [`DeadlineTransport`]) and
/// `rustls::Error` into their typed [`KeError`] variants so TLS
/// failures surface as `NtsError::KeProtocol` rather than
/// `NtsError::Network`. Plain socket I/O failures (EOF, reset, broken
/// pipe, …) stay as [`KeError::Io`].
fn phase_io_to_ke(e: std::io::Error, phase: KeTimeoutPhase) -> KeError {
    // Preserve strict clock faults across rustls's io::Result boundary.
    let e = match e.downcast::<KeError>() {
        Ok(ke) => return ke,
        Err(e) => e,
    };
    let e = match e.downcast::<rustls::Error>() {
        Ok(rustls::Error::Other(ref other)) if other.0.is::<VerifierTimedOut>() => {
            return KeError::PhaseTimeout(phase);
        }
        Ok(tls) => return KeError::Tls(tls),
        Err(e) => e,
    };
    match e.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
            KeError::PhaseTimeout(phase)
        }
        _ => KeError::Io(e),
    }
}

/// Substring present in every diagnostic that attributes a failure to
/// the server not meeting [`KeCryptoPolicy::StrictPostQuantum`], whichever
/// stage failed. Callers that need to recognise these failures should
/// match on it rather than on the full text, which differs by stage and
/// carries the underlying detail at the end. Shared with the unit tests so
/// they assert on the wording the caller sees.
const STRICT_PQ_MARKER: &str = "support the strict post-quantum policy";

/// What the strict policy requires of the TLS handshake, named in the
/// handshake-stage diagnostics.
const STRICT_PQ_TLS_DETAIL: &str = "(ML-KEM key exchange with a 256-bit TLS 1.3 cipher suite)";

/// How a server turned down a `StrictPostQuantum` ClientHello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StrictPqRefusal {
    /// The server answered with a `handshake_failure` or
    /// `insufficient_security` alert: an explicit refusal.
    Alert,
    /// The transport closed or reset during the handshake with no alert.
    /// Some servers hang up on a ClientHello they cannot serve, but a
    /// dropped connection (a rate limiter, a restart, a flaky path) looks
    /// identical, so this is only a likely cause.
    Closed,
}

/// Diagnostic for a [`StrictPqRefusal`], with the original cause text
/// kept at the end. An explicit alert is stated plainly; a bare close is
/// hedged, because it is not proof of anything on its own.
fn strict_pq_refusal_message(refusal: StrictPqRefusal, cause: &dyn std::fmt::Display) -> String {
    match refusal {
        StrictPqRefusal::Alert => format!(
            "server does not appear to {STRICT_PQ_MARKER} {STRICT_PQ_TLS_DETAIL}: \
             it rejected the TLS handshake ({cause})"
        ),
        StrictPqRefusal::Closed => format!(
            "server may not {STRICT_PQ_MARKER} {STRICT_PQ_TLS_DETAIL}: it closed the \
             connection during the TLS handshake, which a transient network drop \
             also causes ({cause})"
        ),
    }
}

/// TLS-handshake variant of [`phase_io_to_ke`]. Under
/// [`KeCryptoPolicy::StrictPostQuantum`] a server that cannot do ML-KEM
/// key exchange or a 256-bit cipher suite fails here with a bare
/// transport message (`unexpected end of file`) or TLS alert (`received
/// fatal alert: HandshakeFailure`) that gives an end user no hint the
/// policy is the cause. RFC 8446 §4.1.1 asks it to abort with a
/// `handshake_failure` or `insufficient_security` alert, while some
/// servers close the TCP connection after the ClientHello instead. Both
/// shapes are re-labelled by [`strict_pq_refusal_message`] with the
/// original cause kept at the end; timeouts are handled by
/// [`phase_io_to_ke`] first, and other failures (DNS, TLS certificate
/// rejections, other alerts, …) are left untouched.
///
/// `still_handshaking` must be the connection's
/// `ClientConnection::is_handshaking` state read *after* the failed
/// operation. rustls drives the TLS 1.3 handshake lazily inside the
/// first `write_all`, and the same `write_all` / `flush` pair then
/// carries the NTS-KE request. Once the handshake has completed, the
/// ML-KEM group and 256-bit suite were evidently accepted, so a
/// reset or alert while sending the request says nothing about policy
/// support and keeps its original message.
///
/// An explicit `handshake_failure` or `insufficient_security` alert
/// becomes [`KeError::StrictPolicyUnsupported`] (reaching Dart as
/// `NtsError::KeProtocol`, matching every other `rustls::Error` and
/// post-handshake AEAD refusals). A bare connection close or reset
/// stays [`KeError::Io`] with the same [`std::io::ErrorKind`] (reaching
/// Dart as `NtsError::Network`, because a transient network drop looks
/// identical). [`KeCryptoPolicy::Standard`] is unaffected.
fn tls_phase_io_to_ke(
    e: std::io::Error,
    policy: KeCryptoPolicy,
    still_handshaking: bool,
) -> KeError {
    match (policy, phase_io_to_ke(e, KeTimeoutPhase::Tls)) {
        (KeCryptoPolicy::StrictPostQuantum, KeError::Tls(tls)) if still_handshaking => match tls {
            rustls::Error::AlertReceived(
                rustls::AlertDescription::HandshakeFailure
                | rustls::AlertDescription::InsufficientSecurity,
            ) => KeError::StrictPolicyUnsupported(strict_pq_refusal_message(
                StrictPqRefusal::Alert,
                &tls,
            )),
            other => KeError::Tls(other),
        },
        (KeCryptoPolicy::StrictPostQuantum, KeError::Io(io)) if still_handshaking => {
            match io.kind() {
                std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe => KeError::Io(std::io::Error::new(
                    io.kind(),
                    strict_pq_refusal_message(StrictPqRefusal::Closed, &io),
                )),
                _ => KeError::Io(io),
            }
        }
        (_, ke) => ke,
    }
}

/// Classify a failed operation on the TLS stream, reading the handshake
/// state from the live connection.
///
/// This is the only place the `still_handshaking` input of
/// [`tls_phase_io_to_ke`] is read from a real connection, and both the
/// request write and the flush in [`perform_handshake_with_tls_builder`] go
/// through it. It must be called *after* the failed operation: reading the
/// state first would report "still handshaking" for a handshake that the
/// failing call itself was about to finish.
fn tls_stream_io_to_ke(
    conn: &ClientConnection,
    e: std::io::Error,
    policy: KeCryptoPolicy,
) -> KeError {
    tls_phase_io_to_ke(e, policy, conn.is_handshaking())
}

/// Re-label a strict-policy NTS-KE *AEAD* refusal.
///
/// Under [`KeCryptoPolicy::StrictPostQuantum`] only the 256-bit AEADs in
/// [`STRICT_256BIT_AEAD_IDS`] are offered. A server that passes the ML-KEM
/// TLS handshake but then returns an empty AEAD Algorithm record (RFC 8915
/// §4.1.5 negotiation refusal), or answers with a 128-bit AEAD instead,
/// does not meet the policy, yet used to surface as a bare protocol error
/// that never mentioned it. Both shapes are re-labelled with the original
/// text kept at the end.
///
/// Any other error, an unknown AEAD ID included, and every error under
/// [`KeCryptoPolicy::Standard`] is returned unchanged. The result maps to
/// the same `NtsError::KeProtocol` variant as before.
fn strict_pq_aead_refusal(error: KeError, policy: KeCryptoPolicy) -> KeError {
    if policy != KeCryptoPolicy::StrictPostQuantum {
        return error;
    }
    let what = match &error {
        KeError::AeadNegotiationRefused => "it offers none of the 256-bit NTS AEAD algorithms",
        KeError::UnsupportedAead(aead::AES_SIV_CMAC_256 | aead::AES_128_GCM_SIV) => {
            "it chose a 128-bit NTS AEAD instead of a 256-bit one"
        }
        _ => return error,
    };
    KeError::StrictPolicyUnsupported(format!(
        "server does not appear to {STRICT_PQ_MARKER} (256-bit NTS AEAD: \
         AES-SIV-CMAC-512 or AES-256-GCM-SIV): the TLS handshake succeeded with \
         ML-KEM, but {what}; {error}"
    ))
}

/// Opaque wrapper for caller-supplied root certificates.
///
/// Stored as `Arc<Zeroizing<Vec<u8>>>`:
/// 1. `Zeroizing` wipes the certificate bytes from RAM when the
///    backing `Vec<u8>` is dropped. `zeroize` ≥ 1.8's
///    `impl Zeroize for Vec<u8>` wipes both the initialised length
///    *and* the spare capacity (`spare_capacity_mut().zeroize()`),
///    so the wrapper does not need to call `Vec::shrink_to_fit` to
///    be safe at drop time — see `AGENTS.md` ("Security:
///    Zeroization") for the dependency-version contract.
/// 2. `Arc` keeps cloning `KeTrustMode` (and therefore every
///    `nts_query` that captures it) O(1). The bytes are zeroised
///    on the **final** `Arc` drop — i.e. when the last clone goes
///    out of scope; an intermediate clone going out of scope does
///    not wipe the backing allocation. Within this codebase the
///    clone chain is internal to the KE / query pipeline and
///    terminates with the owning [`KeTrustMode`] field, so the
///    bytes are wiped as soon as that field is dropped.
/// 3. `Debug` is manually implemented to redact the bytes — see
///    the `impl std::fmt::Debug` below.
///
/// # Zeroization contract: scope and limits
///
/// The wrapper guarantees the **input buffer** is wiped on final-
/// clone drop. It does **not** extend zeroisation through
/// downstream copies made during trust-anchor parsing:
///
/// - **DER path** ([`build_with_custom_roots`]): the input
///   buffer is handed to rustls via
///   [`CertificateDer::from_slice`], which borrows out of the
///   `Zeroizing<Vec<u8>>` instead of cloning. No intermediate
///   `Vec<u8>` is allocated, so no intermediate copy exists to
///   leak. rustls' `RootCertStore::add` then extracts the trust
///   anchor and retains only the parsed anchor — not the input
///   DER — so the borrow window is bounded by the `add` call.
/// - **PEM path** ([`build_with_custom_roots`]): the input is
///   streamed through
///   [`CertificateDer::pem_slice_iter`][rustls::pki_types::CertificateDer::pem_slice_iter]
///   from `rustls-pki-types`, which allocates a plain `Vec<u8>`
///   per certificate inside the upstream PEM parser. Those
///   per-certificate buffers are *not* `Zeroizing`-wrapped and
///   are not under this crate's control. They are dropped
///   immediately after each `RootCertStore::add` call (one cert
///   per loop iteration), which caps the residual liveness window
///   to a single iteration — but the bytes are *not* zeroised on
///   drop. Full closure requires an upstream rustls API that
///   accepts a `Zeroizing`-aware backing buffer; tracked as
///   `nts-xdo`.
/// - **rustls trust anchors**: once `RootCertStore::add` succeeds,
///   the parsed `TrustAnchor` (subject, SPKI, name constraints)
///   lives inside the `RootCertStore` and then inside the returned
///   `ClientConfig`. Those parsed components are not the original
///   DER bytes, but they are derived from them and retained for
///   the lifetime of the TLS config; zeroisation of *those*
///   components is upstream of this crate.
///
/// See `AGENTS.md` → "Security: Zeroization" → "Custom roots
/// parsing pipeline" for the full description.
///
/// [`CertificateDer::from_slice`]: rustls::pki_types::CertificateDer::from_slice
#[derive(Clone, PartialEq, Eq)]
pub struct CustomRootsBytes(Arc<Zeroizing<Vec<u8>>>);

impl CustomRootsBytes {
    /// Wrap raw certificate bytes.
    ///
    /// Does not call `Vec::shrink_to_fit` on the input. `zeroize`
    /// ≥ 1.8 already wipes the full capacity of the backing
    /// `Vec<u8>` on drop, so the extra step is not load-bearing
    /// — and per the standard-library contract `shrink_to_fit`
    /// may itself reallocate and free a non-zeroised intermediate
    /// buffer, which would *introduce* the residual-memory
    /// surface it was meant to remove. The construction chain
    /// that feeds this function (`Vec::to_vec` from the FRB
    /// bridge, then move into `Self`) never grows the vector, so
    /// there is no reallocation history to scrub either. See
    /// `AGENTS.md` ("Security: Zeroization") for the convention.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Arc::new(Zeroizing::new(bytes)))
    }

    /// Access the underlying bytes as a slice.
    ///
    /// Explicitly projects through `Arc<Zeroizing<Vec<u8>>>` → `Vec<u8>` →
    /// `&[u8]` via `Vec::as_slice` so the intent does not rely on
    /// return-type-driven deref coercion.
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl std::fmt::Debug for CustomRootsBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<REDACTED: {} bytes>", self.0.len())
    }
}

impl std::hash::Hash for CustomRootsBytes {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

/// Trust-anchor policy for [`KeRequest`]. Mirrors
/// [`crate::api::nts::TrustMode`] across the protocol-layer boundary
/// so the protocol module stays independent of the public-API enum
/// definition.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum KeTrustMode {
    /// Platform store first, falling back at setup time to the
    /// `webpki-roots` static bundle if `build_with_native_verifier` fails
    /// or — on Android — if `PlatformInit.init` JNI bootstrap has not
    /// succeeded yet (bypassing the native verifier builder before any
    /// handshake bytes go on the wire). Distinct from Android's per-chain
    /// [`HybridVerifier`](crate::nts::hybrid_verifier::HybridVerifier)
    /// fallback, which only runs after native-verifier construction
    /// succeeds. Default behaviour preserved across all releases prior to
    /// 3.0.0.
    PlatformWithFallback,
    /// Platform store only; setup-time failure (`build_with_native_verifier`
    /// error, or missing Android JNI bootstrap before builder invocation)
    /// surfaces as [`KeError::TrustBackendUnavailable`] rather than
    /// downgrading to the static bundle.
    PlatformOnly,
    /// Webpki-roots static bundle only; no platform-store consultation at all.
    BundledOnly,
    /// Caller-supplied custom root certificates in PEM or DER format.
    /// Wrapped in [`CustomRootsBytes`] so the per-handshake and
    /// per-`query` `.clone()` calls that flow `KeTrustMode` through
    /// `NtsClient` → `nts_*_inner` → `SessionTable::checkout` →
    /// `establish_session` → `KeRequest::trust_mode` stay O(1)
    /// (atomic refcount bump) regardless of bundle size; the
    /// `Vec<u8>` → `CustomRootsBytes` conversion happens once at the
    /// `From<TrustMode>` boundary in `crate::api::nts`.
    Custom(CustomRootsBytes),
}

/// Trust-anchor backend that authenticated this handshake's TLS chain.
/// Populated by [`perform_handshake`] from the `build_tls_config`
/// resolution and (on Android) from the per-handshake hybrid-fallback
/// observation. Mirrors [`crate::api::nts::TrustBackend`] across the
/// protocol-layer boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeTrustBackend {
    Platform,
    PlatformWithHybridFallback,
    WebpkiRoots,
    Custom,
}

/// Cryptographic posture enforced during an NTS-KE handshake.
///
/// Mirrors the public `CryptoPolicy` enum in `crate::api::nts`.
///
/// - [`Self::Standard`] (default): offers `X25519MLKEM768` first with
///   classical fallback groups (`X25519`, `secp256r1`, `secp384r1`),
///   all TLS 1.3 cipher suites, and [`OFFERED_AEAD_IDS`]
///   (`[17, 31, 15, 30]`).
/// - [`Self::StrictPostQuantum`]: fail-closed opt-in policy requiring
///   post-quantum ML-KEM key exchange (`X25519MLKEM768`,
///   `SECP256R1MLKEM768`, `MLKEM1024`, `MLKEM768`; no classical-only
///   fallback), 256-bit TLS 1.3 cipher suites
///   (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`; no
///   `TLS_AES_128_GCM_SHA256`), and 256-bit NTS AEADs
///   ([`STRICT_256BIT_AEAD_IDS`] = `[17, 31]`). Certificate signature
///   verification remains classical + `ML-DSA-{44,65,87}` for WebPKI
///   interoperability.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum KeCryptoPolicy {
    #[default]
    Standard,
    StrictPostQuantum,
}

impl KeCryptoPolicy {
    /// AEAD algorithm IDs offered on the wire under this policy.
    #[must_use]
    pub(crate) const fn offered_aead_ids(self) -> &'static [u16] {
        match self {
            Self::Standard => OFFERED_AEAD_IDS,
            Self::StrictPostQuantum => STRICT_256BIT_AEAD_IDS,
        }
    }

    /// Returns the shared `aws-lc-rs` [`rustls::crypto::CryptoProvider`]
    /// configured for this policy.
    pub(crate) fn crypto_provider(self) -> Arc<rustls::crypto::CryptoProvider> {
        match self {
            Self::Standard => {
                static STANDARD: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
                STANDARD
                    .get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
                    .clone()
            }
            Self::StrictPostQuantum => {
                static STRICT_PQ: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
                STRICT_PQ
                    .get_or_init(|| {
                        use rustls::crypto::aws_lc_rs::{cipher_suite, kx_group};
                        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
                        provider.kx_groups = vec![
                            kx_group::X25519MLKEM768,
                            kx_group::SECP256R1MLKEM768,
                            kx_group::MLKEM1024,
                            kx_group::MLKEM768,
                        ];
                        provider.cipher_suites = vec![
                            cipher_suite::TLS13_AES_256_GCM_SHA384,
                            cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
                        ];
                        Arc::new(provider)
                    })
                    .clone()
            }
        }
    }
}

/// Inputs for a single NTS-KE handshake.
#[derive(Debug, Clone)]
pub struct KeRequest {
    /// Hostname to connect to and to use as TLS SNI / cert-validation name.
    pub host: String,
    /// TCP port; RFC 8915 §6 reserves 4460.
    pub port: u16,
    /// AEAD algorithm IDs the client offers, in order of preference.
    /// At least one of `aead::AES_SIV_CMAC_*` must be present.
    pub aead_algorithms: Vec<u16>,
    /// Absolute strict deadline for the whole handshake, anchored by
    /// the caller on the same [`SequentialReader`] it passes to
    /// [`perform_handshake`]. Every blocking phase — DNS, connect,
    /// TLS, record I/O — arms its socket timeout from what remains
    /// until this instant. `None` leaves socket I/O unbounded (on Android,
    /// platform CRL/OCSP fetches still apply `RevocationCheck`'s 15 s safety
    /// cap so a stalled revocation server cannot hang indefinitely; every
    /// public API entry point supplies a concrete `Some(deadline)`).
    pub deadline: Option<BootInstant>,
    /// Per-call ceiling on the process-wide bounded DNS resolver pool
    /// (see [`crate::nts::dns`]). Compared against the global in-flight
    /// counter before the resolver thread is dispatched; saturation
    /// surfaces as `io::ErrorKind::WouldBlock` which the
    /// `From<io::Error> for NtsError` mapping reuses for `Timeout`.
    pub dns_concurrency_cap: usize,
    /// Trust-anchor policy for this handshake. Threads through
    /// [`build_tls_config`] to control the
    /// `build_with_native_verifier` failure-fallback decision. New
    /// in 3.0.0; the public-API layer (`crate::api::nts::NtsClient`)
    /// sets this from its own `TrustMode` field per call, and unit
    /// tests construct `KeRequest` literally with the desired
    /// variant. Pre-3.0 callers that did not name this field
    /// should add `trust_mode: KeTrustMode::PlatformWithFallback`
    /// to preserve existing behaviour.
    pub trust_mode: KeTrustMode,
    /// Cryptographic policy applied to TLS 1.3 key exchange, TLS 1.3
    /// cipher suites, and NTS-KE AEAD negotiation. Defaults to
    /// [`KeCryptoPolicy::Standard`].
    pub crypto_policy: KeCryptoPolicy,
    /// Optional policy adjusting the timestamp used by the TLS
    /// server-cert validity-window (`notBefore`/`notAfter`) check,
    /// plumbed from the public `VerificationTime` parameter. When
    /// `Some`, every TLS path wraps its verifier in
    /// [`TimeOverrideVerifier`](crate::nts::hybrid_verifier::TimeOverrideVerifier)
    /// with this policy (`Exact` pins the timestamp unconditionally;
    /// `AtLeast` clamps rustls's live `now` up to at least `floor`).
    /// Chain, name, and signature validation are unaffected. `None`
    /// leaves the system-clock behaviour untouched.
    pub verification_time_override: Option<VerificationTimePolicy>,
    /// Opt in to retaining bounded public certificate evidence after KE.
    pub(crate) retain_peer_chain: bool,
    /// Advisory live-phase channel for the singleflight machinery in
    /// `crate::api::nts`. When `Some`, [`perform_handshake`] records the
    /// milestone it is currently inside (Connect, Tls, KE record I/O) at
    /// each phase boundary so a *waiter* parked on the same handshake's
    /// singleflight slot can attribute a timeout to the phase the leader
    /// was actually in, instead of a blanket `KeRecordIo` guess. `None`
    /// for every non-singleflight caller (direct `perform_handshake`
    /// users, unit tests); those pay nothing. See [`PhaseReporter`].
    pub phase_reporter: Option<PhaseReporter>,
}

/// Phase of an NTS-KE handshake whose budget elapsed.
///
/// Carried by [`KeError::PhaseTimeout`] so the `From<KeError> for NtsError`
/// mapping in `api/nts.rs` can attribute a failure to a specific
/// pre-handshake step rather than collapsing every wall-clock-bound
/// failure onto an opaque `Timeout`. See `ARCHITECTURE.md`'s "Phase
/// attribution and timings" section for the diagnostic shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeTimeoutPhase {
    /// Bounded DNS resolver pool was already at capacity when the call
    /// arrived. Surfaces as `io::ErrorKind::WouldBlock` from
    /// [`crate::nts::dns::resolve_with_global`].
    DnsSaturation,
    /// Pool slot was granted but the OS refused to create the resolver
    /// worker thread (`EAGAIN` / `ENOMEM`). Distinct from
    /// [`Self::DnsSaturation`] because the cap was *not* the limiting
    /// factor: raising `dns_concurrency_cap` would make it worse. Also
    /// surfaces as `io::ErrorKind::WouldBlock`, tagged with
    /// [`crate::nts::dns::SPAWN_FAILED_PREFIX`], and is counted by
    /// `PoolStats::spawn_failed`.
    DnsSpawnFailed,
    /// Resolver took longer than the remaining budget. Surfaces as
    /// `io::ErrorKind::TimedOut` from the bounded resolver.
    DnsTimeout,
    /// Per-address `TcpStream::connect_timeout` budget elapsed before
    /// any candidate accepted, or the global deadline expired before
    /// the connect loop could try the next address.
    Connect,
    /// TLS handshake / initial request write tripped the deadline.
    /// Covers the rustls `Stream::write_all` + `flush` window inside
    /// [`perform_handshake`]; in TLS 1.3 the first write completes the
    /// ClientHello/ServerHello/Finished round-trip.
    Tls,
    /// Read of the NTS-KE response records exceeded the remaining
    /// budget — the server completed TLS but is now drip-feeding (or
    /// has stalled completely on) the record exchange.
    KeRecordIo,
}

/// Advisory live-phase channel from a singleflight *leader* running an
/// NTS-KE handshake to the *waiters* parked on its slot. The leader
/// stores the milestone it is currently inside via
/// [`enter`](Self::enter) at each phase boundary of
/// [`perform_handshake`]; a waiter that times out reads the latest
/// milestone via [`current`](Self::current) and attributes its
/// `Timeout` to the phase the leader was actually in, instead of the
/// blanket `KeRecordIo` it used to guess regardless of the leader's
/// true position.
///
/// The shared cell is an `AtomicU8` accessed with `Relaxed` ordering:
/// the value is purely advisory diagnostic metadata with no
/// happens-before relationship to any other state (the leader's actual
/// result is published through the slot's mutex + condvar in
/// `crate::api::nts`), so no stronger ordering is warranted. A waiter
/// may observe a milestone one boundary behind the leader's true
/// position; the attribution is monotonic
/// (DNS → Connect → Tls → KeRecordIo) and still far more accurate than
/// the previous always-`KeRecordIo` behaviour.
///
/// Only the milestones a leader can *linger* in are representable. The
/// default is DNS — a leader stuck there is a slow resolver, surfaced
/// to the waiter as `DnsTimeout`. `DnsSaturation` is a fast-fail
/// terminal error the leader publishes as an `Err` *result* on the
/// slot, never a live milestone, so [`enter`](Self::enter) folds it
/// onto the DNS encoding.
#[derive(Debug, Clone)]
pub struct PhaseReporter(Arc<AtomicU8>);

// `u8` milestone encoding for [`PhaseReporter`]. Only the phases a
// leader can linger in are represented; the default (`0`) is DNS.
const PHASE_DNS: u8 = 0;
const PHASE_CONNECT: u8 = 1;
const PHASE_TLS: u8 = 2;
const PHASE_KE_RECORD_IO: u8 = 3;

impl PhaseReporter {
    /// Create a reporter initialised to the DNS milestone. A leader
    /// that has not yet crossed its first phase boundary — or is
    /// genuinely stuck in resolution — is correctly attributed
    /// `DnsTimeout` by a waiter reading this initial value.
    #[must_use]
    pub fn new() -> Self {
        Self(Arc::new(AtomicU8::new(PHASE_DNS)))
    }

    /// Record that the leader has entered `phase`. Called at each phase
    /// boundary inside [`perform_handshake`] and
    /// [`connect_with_deadline_using`]. `Relaxed` because the value is
    /// advisory (see the type-level docs). `DnsSaturation`,
    /// `DnsSpawnFailed`, and `DnsTimeout` all fold onto the DNS
    /// milestone — none is a distinct lingering state a waiter must
    /// disambiguate from the default.
    pub fn enter(&self, phase: KeTimeoutPhase) {
        let code = match phase {
            KeTimeoutPhase::DnsSaturation
            | KeTimeoutPhase::DnsSpawnFailed
            | KeTimeoutPhase::DnsTimeout => PHASE_DNS,
            KeTimeoutPhase::Connect => PHASE_CONNECT,
            KeTimeoutPhase::Tls => PHASE_TLS,
            KeTimeoutPhase::KeRecordIo => PHASE_KE_RECORD_IO,
        };
        self.0.store(code, Ordering::Relaxed);
    }

    /// Read the leader's most recently recorded milestone, for a parked
    /// waiter attributing its `Timeout`. An unrecognised encoding (not
    /// reachable through [`enter`](Self::enter)) conservatively maps to
    /// `DnsTimeout`.
    #[must_use]
    pub fn current(&self) -> KeTimeoutPhase {
        match self.0.load(Ordering::Relaxed) {
            PHASE_CONNECT => KeTimeoutPhase::Connect,
            PHASE_TLS => KeTimeoutPhase::Tls,
            PHASE_KE_RECORD_IO => KeTimeoutPhase::KeRecordIo,
            _ => KeTimeoutPhase::DnsTimeout,
        }
    }
}

impl Default for PhaseReporter {
    fn default() -> Self {
        Self::new()
    }
}

/// Microsecond-resolution wall-clock breakdown of a successful
/// NTS-KE handshake. Populated by [`perform_handshake`] and exposed
/// to the FFI as `PhaseTimings` once a query returns an
/// `NtsTimeSample` (the on-success companion to
/// [`KeError::PhaseTimeout`] for failure attribution).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KePhaseTimings {
    /// Time spent resolving the KE host: starting the resolver worker
    /// ([`crate::nts::dns::resolve_with_global`]) and waiting for its
    /// result. `0` for callers that pass `req.deadline = None`
    /// because the unbounded path bypasses the resolver helper.
    pub dns_micros: i64,
    /// Time spent in the per-address `TcpStream::connect_timeout`
    /// loop. Cumulative across attempts when the first address fails.
    pub connect_micros: i64,
    /// Time spent on the rustls `Stream::write_all` + `flush` window.
    /// In TLS 1.3 this includes the ClientHello/ServerHello/Finished
    /// round-trip plus the initial NTS-KE request write.
    pub tls_handshake_micros: i64,
    /// Time spent in the chunked record read loop reading the server's
    /// NTS-KE response.
    pub ke_record_io_micros: i64,
}

/// TCP connection and the timing breakdown that produced it.
#[derive(Debug)]
struct ConnectedTcp {
    stream: TcpStream,
    dns_micros: i64,
    connect_micros: i64,
}

/// All artifacts negotiated during a successful handshake.
///
/// `Debug` is implemented manually below to redact every field
/// that carries authentication material:
///
/// - `c2s_key` / `s2c_key` — raw AEAD exporter bytes.
///   `Zeroizing<Vec<u8>>`'s derived `Debug` delegates to
///   `Vec<u8>`'s `Debug` and would print the raw key bytes
///   verbatim.
/// - `cookies` — RFC 8915 §6 NTS cookies. The cookies are
///   server-encrypted blobs that authorise the client to request
///   AEAD-protected NTPv4 samples; an attacker who recovers them
///   can mint requests on the client's behalf without performing
///   a fresh KE handshake. Treated with the same redaction
///   discipline as the keys themselves.
///
/// Without the manual impl, anything that formats a `KeOutcome`
/// with `{:?}` (assertion-failure messages, panic payloads,
/// accidental log lines) would leak live key material and active
/// cookies. The non-secret fields (`ntpv4_host`, `ntpv4_port`,
/// `ntpv4_server_record`, `ke_peer`, `aead_id`, `warnings`,
/// `phase_timings`, `trust_backend`) pass through verbatim. The
/// redaction pattern matches `SivKey` and `Aes128GcmSivKey` in
/// `aead.rs`, where manual `Debug` impls render the wrapped
/// fixed-size key arrays as `<redacted>`.
#[derive(Clone)]
pub struct KeOutcome {
    /// Server's chosen NTPv4 host (defaults to `request.host` when omitted).
    pub ntpv4_host: String,
    /// Server's chosen NTPv4 port (defaults to 123 when omitted).
    pub ntpv4_port: u16,
    /// Whether the response carried an NTPv4 Server record (RFC 8915
    /// §4.1.7). When it did not, `ntpv4_host` is the KE host and the
    /// NTP server is at `ke_peer`'s IP address.
    pub ntpv4_server_record: bool,
    /// Address the NTS-KE TCP connection reached, or `None` if the OS
    /// could not report the connected socket's peer.
    pub ke_peer: Option<SocketAddr>,
    /// AEAD algorithm IANA ID the server selected.
    pub aead_id: u16,
    /// Client-to-server AEAD key exported from the TLS session
    /// (RFC 8915 §5.1 EXPORTER label `EXPORTER-network-time-security`,
    /// context `0x0000 || aead_id || c2s_marker`). Wrapped in
    /// [`Zeroizing`] so the raw key bytes are wiped from RAM on
    /// `Drop` rather than lingering in the freed allocation; the
    /// wrapper transparently `Deref`s to `Vec<u8>` so existing
    /// callers (`AeadKey::from_keying_material(outcome.aead_id,
    /// &outcome.c2s_key)` in `crate::api::nts::establish_session`)
    /// continue to compile unchanged. Defends against memory-
    /// scraping attacks (cold-boot, swap inspection, post-process-
    /// crash core dumps); on mobile this matters because long-lived
    /// foreground processes get paged to disk under memory pressure.
    pub c2s_key: Zeroizing<Vec<u8>>,
    /// Server-to-client AEAD key exported from the TLS session.
    /// Same [`Zeroizing`] wrapper and rationale as `c2s_key`.
    pub s2c_key: Zeroizing<Vec<u8>>,
    /// Initial cookie pool delivered with the response.
    ///
    /// Each cookie is wrapped in [`Zeroizing`] so the bytes are
    /// wiped from RAM when the outcome (or the moved-out collection)
    /// drops. This closes the liveness exposure that previously
    /// existed between the [`crate::nts::records`] parser and the
    /// [`crate::nts::cookies::CookieJar`] (bd nts-8ey): a panic in
    /// the intermediate window — `RecordKind::NewCookie` → this
    /// collection → `jar.put_many` — would otherwise drop one or
    /// more `Vec<u8>` allocations with the cookie bytes intact.
    pub cookies: Vec<Zeroizing<Vec<u8>>>,
    /// Non-fatal warning codes (RFC 8915 §4.1.4 record type 3).
    /// Carried as the typed [`WarningCode`] so a future named-variant
    /// promotion (the IANA registry is empty as of RFC 8915) can land
    /// without changing every consumer's match shape; today every
    /// observed code rides through `WarningCode::Unknown(u16)` and the
    /// raw value is recoverable via `WarningCode::as_u16` / the
    /// `Display` rendering (bd nts-zqn).
    ///
    /// Deliberate deviation from RFC 8915 §4.1.4: the RFC states that
    /// unrecognized warning codes MUST be treated as errors, whereas
    /// this client logs and surfaces them without failing the
    /// handshake.
    pub warnings: Vec<WarningCode>,
    /// Microsecond-resolution per-phase wall-clock breakdown of the
    /// handshake. `0` for any phase the call did not enter (e.g.
    /// `req.deadline = None` short-circuits the bounded DNS resolver,
    /// leaving `dns_micros` at zero).
    pub phase_timings: KePhaseTimings,
    /// Trust-anchor backend that authenticated this handshake's TLS
    /// chain. Reflects the `build_tls_config` resolution at config
    /// time plus, on Android, the per-handshake hybrid-fallback
    /// observation: `Platform` if the platform verifier alone
    /// accepted the chain, `PlatformWithHybridFallback` if the
    /// Android `HybridVerifier` overrode a platform verdict via the
    /// `webpki-roots` fallback, `WebpkiRoots` if `build_tls_config`
    /// itself fell back to the static bundle at construction time.
    pub trust_backend: KeTrustBackend,
    /// IANA TLS Supported Group ID negotiated for the NTS-KE TLS 1.3
    /// key exchange (for example `0x001d` = `X25519`, `0x0017` =
    /// `secp256r1`, `0x11ec` = `X25519MLKEM768`), or `None` if `rustls`
    /// did not report a group (such as a PSK-only resumption without
    /// `(EC)DHE`). Captured from
    /// `ClientConnection::negotiated_key_exchange_group` after the
    /// TLS 1.3 handshake completes.
    pub tls_key_exchange_group: Option<u16>,
    /// IANA TLS Cipher Suite ID negotiated for the NTS-KE TLS 1.3
    /// handshake (for example `0x1301` = `TLS_AES_128_GCM_SHA256`,
    /// `0x1302` = `TLS_AES_256_GCM_SHA384`, `0x1303` =
    /// `TLS_CHACHA20_POLY1305_SHA256`), or `None` if `rustls` did not
    /// report a suite. Captured from
    /// `ClientConnection::negotiated_cipher_suite` after the TLS 1.3
    /// handshake completes.
    pub tls_cipher_suite: Option<u16>,
    /// Whether this handshake fell back to `webpki-roots` specifically
    /// because Android's JNI platform-verifier bootstrap had not succeeded
    /// when `build_tls_config_with_policy` ran (`false` on non-Android
    /// targets, for `BundledOnly`/`Custom`, for `Platform` outcomes, and
    /// for post-bootstrap native-verifier construction errors).
    pub fallback_due_to_uninit_android_jni: bool,
    /// Only for opted-in bundled-only handshakes with an AtLeast floor.
    pub(crate) peer_chain: Option<PeerChain>,
}

impl std::fmt::Debug for KeOutcome {
    /// Manual `Debug` that redacts both the `Zeroizing<Vec<u8>>`
    /// exporter keys and the `cookies` pool. Each redacted field
    /// renders as `<redacted; N {bytes,cookies}>` so the on-wire
    /// length stays observable for diagnostics without leaking the
    /// underlying material. Non-secret fields (`ntpv4_host`,
    /// `ntpv4_port`, `ntpv4_server_record`, `ke_peer`, `aead_id`,
    /// `warnings`, `phase_timings`, `trust_backend`,
    /// `tls_key_exchange_group`, `tls_cipher_suite`,
    /// `fallback_due_to_uninit_android_jni`) pass through verbatim.
    /// `peer_chain` contains public certificates, but `Debug` prints only
    /// whether the chain is present (`true` or `false`), not the DER bytes.
    /// See the type-level rustdoc on [`KeOutcome`] for the threat model.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeOutcome")
            .field("ntpv4_host", &self.ntpv4_host)
            .field("ntpv4_port", &self.ntpv4_port)
            .field("ntpv4_server_record", &self.ntpv4_server_record)
            .field("ke_peer", &self.ke_peer)
            .field("aead_id", &self.aead_id)
            .field(
                "c2s_key",
                &format_args!("<redacted; {} bytes>", self.c2s_key.len()),
            )
            .field(
                "s2c_key",
                &format_args!("<redacted; {} bytes>", self.s2c_key.len()),
            )
            .field(
                "cookies",
                &format_args!("<redacted; {} cookies>", self.cookies.len()),
            )
            .field("warnings", &self.warnings)
            .field("phase_timings", &self.phase_timings)
            .field("trust_backend", &self.trust_backend)
            .field("tls_key_exchange_group", &self.tls_key_exchange_group)
            .field("tls_cipher_suite", &self.tls_cipher_suite)
            .field("peer_chain", &self.peer_chain.is_some())
            .field(
                "fallback_due_to_uninit_android_jni",
                &self.fallback_due_to_uninit_android_jni,
            )
            .finish()
    }
}

#[derive(Debug)]
pub enum KeError {
    Io(std::io::Error),
    /// A timeout-shaped failure (`io::ErrorKind::TimedOut` or
    /// `WouldBlock`) tagged with the handshake phase it tripped.
    /// `From<KeError> for NtsError` maps this to
    /// `NtsError::Timeout(TimeoutPhase)` so callers can distinguish
    /// DNS saturation from a slow record I/O without inspecting
    /// free-form strings.
    PhaseTimeout(KeTimeoutPhase),
    /// The strict sleep-aware clock faulted while the handshake's
    /// [`Deadline`] was anchoring or checking its budget. `generation`
    /// is the strict-clock generation the deadline was bound to.
    /// `From<KeError> for NtsError` maps this to
    /// `NtsError::ClockFault { stage: Handshake, .. }`. Distinct from
    /// `PhaseTimeout`: the budget did not run out, the clock that
    /// measures it could not be trusted.
    ClockFault {
        fault: ClockFault,
        generation: i64,
    },
    Tls(rustls::Error),
    InvalidServerName,
    Codec(CodecError),
    /// Server returned an Error record (RFC 8915 §4.1.3 record type 2).
    /// The payload is the typed [`ErrorCode`] so the three IANA-
    /// registered codes (`UnrecognizedCriticalRecord`, `BadRequest`,
    /// `InternalServerError`) can be pattern-matched at the call site
    /// without re-parsing the raw `u16`; out-of-registry codes ride
    /// through `ErrorCode::Unknown(u16)` so the diagnostic preserves
    /// the server's choice (bd nts-zqn).
    ServerError(ErrorCode),
    /// A critical record we don't recognize was received (RFC 8915 §4.1.4).
    UnknownCritical(u16),
    MissingNextProtocol,
    /// `TrustMode::PlatformOnly` was selected and the platform trust
    /// backend was unavailable at setup time — either because
    /// `build_with_native_verifier` failed (carrying the rendered
    /// `rustls::Error`) or, on Android, because `PlatformInit.init` JNI
    /// bootstrap had not succeeded yet (bypassing the native verifier
    /// builder and supplying a plain diagnostic string). Also used for
    /// setup-time `Custom` root-bundle configuration errors. The payload
    /// preserves the diagnostic on the typed
    /// `NtsError::TrustBackendUnavailable` mapping. Distinct from `Tls`
    /// (and from Android's per-chain `HybridVerifier` fallback) because
    /// the error happens during `ClientConfig` setup, before any TLS
    /// handshake bytes go on the wire, and reflects a deployment-policy
    /// decision rather than a protocol failure.
    TrustBackendUnavailable(String),
    /// RFC 8915 §4.1.2 — "The NTS Next Protocol Negotiation record [...]
    /// MUST be sent with the Critical Bit set." A server that ships this
    /// record without the C bit is either non-compliant or attempting a
    /// downgrade by encouraging clients to skip a record they would
    /// otherwise be forced to honour; reject before any further parsing.
    NonCriticalNextProtocol,
    /// The server returned an empty protocol subset (RFC 8915 §4.1.2).
    NoCommonProtocol,
    /// The server selected one protocol ID, but not NTPv4 (ID `0`), the
    /// only protocol this client offers.
    UnofferedProtocol(u16),
    /// One record with multiple IDs, not a duplicate record. This client
    /// only offers NTPv4, so even a repeated ID is not a single selection.
    MultipleProtocolIds,
    MissingAead,
    /// RFC 8915 §4.1.5 limits a response record to at most one ID.
    MultipleAeadIds,
    /// RFC 8915 §4.1.5 — an `AeadAlgorithm` record was present but its
    /// body listed no algorithm IDs. Report refusal even when the server
    /// was required to accept the mandatory baseline (NTPv4 selected and
    /// ID 15 offered); never proceed with an empty selection. Distinct from
    /// [`Self::MissingAead`] (no `AeadAlgorithm` record at all) so the
    /// diagnostic preserves the difference between "server refused
    /// negotiation" and "server omitted a required record" — the two
    /// shapes warrant different operator responses (the former is a
    /// policy mismatch worth surfacing to the user; the latter is a
    /// non-conforming server).
    AeadNegotiationRefused,
    UnsupportedAead(u16),
    /// A server explicitly turned down [`KeCryptoPolicy::StrictPostQuantum`]
    /// — either during the TLS handshake with a `handshake_failure` or
    /// `insufficient_security` alert (built by [`tls_phase_io_to_ke`]), or
    /// after completing the ML-KEM handshake by refusing every 256-bit NTS
    /// AEAD (built by [`strict_pq_aead_refusal`] from
    /// [`Self::AeadNegotiationRefused`] or [`Self::UnsupportedAead`]).
    /// Carries the finished diagnostic, ending with the underlying error's
    /// text, and maps to `NtsError::KeProtocol`.
    StrictPolicyUnsupported(String),
    NoCookies,
    /// RFC 8915 §4.1.2 — the NTS Next Protocol Negotiation record
    /// MUST appear exactly once in a server response. ntpd-rs
    /// rejects duplicates on the request side
    /// (`ntp-proto/src/nts/messages.rs::test_request_basic_reject_multiple`,
    /// v1.7.2); the same threat shape applies on the response side:
    /// silently picking the first-seen value (which `find_map`
    /// would do) would mask the violation and could let an on-path
    /// tamper inject a record the client would later honour.
    DuplicateNextProtocol,
    /// RFC 8915 §4.1.5 — the AEAD Algorithm Negotiation record
    /// MUST appear exactly once. Same rationale as
    /// `DuplicateNextProtocol`: silently taking the first-seen
    /// AEAD id would let a duplicate record (server bug or
    /// on-path tamper) downgrade the client to an algorithm it
    /// would otherwise reject.
    DuplicateAeadAlgorithm,
    /// RFC 8915 §4.1.7 — the NTPv4 Server Negotiation record
    /// redirects the NTP phase to a different host. An empty body
    /// names no host at all, so honouring it would hand an empty
    /// string to the resolver and surface the malformation as an
    /// opaque DNS failure well after the handshake succeeded.
    /// Rejected here so the response is refused before any
    /// post-handshake I/O, matching the non-empty-host contract
    /// [`crate::api::nts::NtsServerSpec`] already enforces for the
    /// caller-supplied KE host.
    EmptyServer,
    /// RFC 8915 §4.1.7 — the NTPv4 Server Negotiation record body
    /// must be an IPv4 dotted-decimal address, an IPv6 text address
    /// (without brackets or zone identifier), or an ASCII domain name.
    /// Validated via [`is_valid_server_record`] (`ServerName::try_from`
    /// plus the 254-byte absolute-FQDN trailing-dot boundary case) so
    /// control characters, newlines, whitespace, non-ASCII UTF-8, URLs,
    /// and malformed hostnames are rejected before key export, logging
    /// of the redirect value, or NTP I/O. Carries no raw payload so
    /// attacker-controlled bytes never reach error strings or log lines.
    InvalidServer,
    /// RFC 8915 §4.1.8 — the NTPv4 Port Negotiation record redirects
    /// the NTP phase to a different port. Port 0 is not a routable
    /// UDP destination, so honouring it would surface as a connect
    /// or send failure after the handshake rather than as a protocol
    /// violation. Same rationale and same contract as
    /// [`Self::EmptyServer`].
    ZeroPort,
    /// RFC 8915 §4.1.7 — at most one NTPv4 Server Negotiation record
    /// may appear in a response. Same threat shape as
    /// [`Self::DuplicateNextProtocol`]: the `find_map` walk below
    /// would silently pin the first-seen host, hiding an ambiguity
    /// that is either a server bug or an on-path attempt to steer
    /// the NTP phase to an attacker-chosen endpoint.
    DuplicateServer,
    /// RFC 8915 §4.1.8 — at most one NTPv4 Port Negotiation record
    /// may appear in a response. Same rationale as
    /// [`Self::DuplicateServer`].
    DuplicatePort,
    /// Streaming-read accumulator in [`read_to_end_capped`] would
    /// exceed [`NTS_KE_READ_BUDGET`] (64 KiB, matching
    /// [`super::records::MAX_MESSAGE_BYTES`] and the RFC 8915 §4 floor)
    /// if the next chunk were appended. `received` is the post-append
    /// length the offending read would have produced; `cap` is the
    /// budget that was tripped. Distinct from
    /// `Codec(CodecError::MessageTooLarge)` (which enforces the same
    /// 64 KiB ceiling for non-streaming/direct `parse_message` callers)
    /// so callers can tell a streaming-layer mid-read abort from a
    /// parser-level rejection, and distinct from
    /// `PhaseTimeout(KeRecordIo)` so callers can tell server
    /// misbehaviour (sending too much) from network latency (sending
    /// too slowly).
    ResponseTooLarge {
        received: usize,
        cap: usize,
    },
    /// TLS 1.3 handshake completed but the server did not select the
    /// `ntske/1` ALPN protocol identifier required by RFC 8915 §4.
    ///
    /// `negotiated` carries the bytes the server actually selected:
    /// `None` when the server omitted the ALPN extension entirely
    /// (a TLS 1.3 server that doesn't speak ALPN at all), and
    /// `Some(bytes)` when the server picked a different protocol
    /// (e.g. an `h2`-only server that completed the TLS handshake
    /// despite our `alpn_protocols = [ntske/1]` preference list).
    ///
    /// Distinct from `Tls(rustls::Error::NoApplicationProtocol)`,
    /// which `rustls` raises *during* the handshake when the server
    /// respects ALPN but has no protocol in common with our offer.
    /// `AlpnMismatch` is the post-handshake guard for servers that
    /// complete the handshake without honouring the ALPN selection.
    AlpnMismatch {
        negotiated: Option<Vec<u8>>,
    },
}

impl KeError {
    /// Returns `true` when this failure is a trust-anchor certificate
    /// rejection (`rustls::CertificateError::UnknownIssuer`), surfaced as
    /// [`KeError::Tls`] (the normal path now that [`phase_io_to_ke`]
    /// unwraps `rustls::Error`) or defensively when wrapped inside a
    /// [`KeError::Io`] error.
    ///
    /// Trust-source-independent certificate errors (such as `Expired`,
    /// `NotValidYet`, `NotValidForName`, or `BadSignature`) return `false`
    /// because switching from `webpki-roots` to the OS/MDM trust store does
    /// not cure them.
    #[must_use]
    pub fn is_unknown_issuer_error(&self) -> bool {
        match self {
            Self::Tls(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            )) => true,
            Self::Io(io_err) => matches!(
                io_err
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<rustls::Error>()),
                Some(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::UnknownIssuer
                ))
            ),
            _ => false,
        }
    }
}

/// A [`KeError`] paired with the trust-anchor backend resolved by
/// [`build_tls_config`] before the failure fired.
///
/// Always `None` for failures that fired *before* `build_tls_config`
/// returned `Ok` (no TLS configuration existed yet, so no backend can
/// be attributed). Always `Some(b)` for post-build failures that
/// happened after the configuration was assembled — including TLS
/// handshake failures, KE record-exchange failures, and any
/// derived-key extraction failures. On Android, when the
/// `HybridVerifier`'s per-instance fallback counter incremented during
/// the handshake, `b == PlatformWithHybridFallback`; otherwise it
/// matches `build.initial_backend`.
///
/// `pub` because it sits on `perform_handshake`'s public signature
/// and threads through `From<KeFailure> for crate::api::nts::NtsError`
/// at the API boundary so the public-API error variants can carry
/// per-handshake trust-backend attribution on the wire.
///
/// `From<KeError> for KeFailure` exists so internal `?`-sites that
/// happen *before* `build_tls_config` succeeds auto-convert with
/// `trust_backend: None` (which is the only correct attribution at
/// that point); post-build sites in `perform_handshake` use
/// [`KeFailure::with_backend`] / [`KeFailure::with_backend_and_uninit_jni`]
/// explicitly so the resolved backend and Android-bootstrap provenance are
/// attached.
#[derive(Debug)]
pub struct KeFailure {
    pub error: KeError,
    pub trust_backend: Option<KeTrustBackend>,
    /// `true` when this failure came from an uninitialized-Android-JNI
    /// refusal (`PlatformOnly`) or from a handshake whose TLS configuration
    /// fell back to `webpki-roots` specifically because Android JNI
    /// bootstrap had not succeeded yet. Carried directly from
    /// `build_tls_config_with_policy` so post-bootstrap retry decisions do
    /// not race against an earlier readiness sample.
    pub due_to_uninit_android_jni: bool,
}

impl KeFailure {
    /// Construct a failure with the resolved trust-backend attached.
    /// Used at every `map_err` site in [`perform_handshake`] that fires
    /// after `build_tls_config` has succeeded.
    #[must_use]
    pub fn with_backend(error: KeError, trust_backend: Option<KeTrustBackend>) -> Self {
        Self::with_backend_and_uninit_jni(error, trust_backend, false)
    }

    /// Construct a failure with both the resolved trust-backend and exact
    /// uninitialized-Android-JNI provenance attached.
    #[must_use]
    pub fn with_backend_and_uninit_jni(
        error: KeError,
        trust_backend: Option<KeTrustBackend>,
        due_to_uninit_android_jni: bool,
    ) -> Self {
        Self {
            error,
            trust_backend,
            due_to_uninit_android_jni,
        }
    }
}

/// Auto-conversion for `?`-propagated errors that fire *before*
/// `build_tls_config` returns `Ok` — there is no resolved backend yet,
/// so `None` is the only honest attribution.
impl From<KeError> for KeFailure {
    fn from(error: KeError) -> Self {
        Self {
            error,
            trust_backend: None,
            due_to_uninit_android_jni: false,
        }
    }
}

impl std::fmt::Display for KeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::PhaseTimeout(p) => write!(f, "NTS-KE timeout in phase {p:?}"),
            Self::ClockFault { fault, generation } => write!(
                f,
                "NTS-KE strict clock fault (generation {generation}): {fault:?}"
            ),
            Self::Tls(e) => write!(f, "TLS error: {e}"),
            Self::InvalidServerName => f.write_str("hostname is not a valid TLS SNI value"),
            Self::Codec(e) => write!(f, "NTS-KE codec error: {e}"),
            Self::ServerError(c) => write!(f, "server returned NTS-KE error code {c}"),
            Self::UnknownCritical(t) => {
                write!(f, "server sent unknown critical record type {t}")
            }
            Self::MissingNextProtocol => f.write_str("response missing Next Protocol record"),
            Self::NonCriticalNextProtocol => {
                f.write_str("Next Protocol record received without Critical bit (RFC 8915 §4.1.2)")
            }
            Self::NoCommonProtocol => f.write_str("server does not support NTPv4"),
            Self::UnofferedProtocol(id) => write!(f, "server selected unoffered protocol ID {id}"),
            Self::MultipleProtocolIds => {
                f.write_str("Next Protocol record contains multiple IDs; only NTPv4 was offered")
            }
            Self::MissingAead => f.write_str("response missing AEAD Algorithm record"),
            Self::MultipleAeadIds => {
                f.write_str("AEAD Algorithm record contains multiple IDs (RFC 8915 §4.1.5)")
            }
            Self::AeadNegotiationRefused => f.write_str(
                "server returned empty AEAD Algorithm record (RFC 8915 §4.1.5 \
                 negotiation refusal)",
            ),
            Self::UnsupportedAead(id) => write!(f, "server selected unsupported AEAD ID {id}"),
            Self::StrictPolicyUnsupported(m) => f.write_str(m),
            Self::NoCookies => f.write_str("response delivered no cookies"),
            Self::DuplicateNextProtocol => f.write_str(
                "response contains more than one Next Protocol record (RFC 8915 §4.1.2)",
            ),
            Self::DuplicateAeadAlgorithm => f.write_str(
                "response contains more than one AEAD Algorithm record (RFC 8915 §4.1.5)",
            ),
            Self::EmptyServer => f.write_str(
                "server sent an empty NTPv4 Server Negotiation record (RFC 8915 §4.1.7)",
            ),
            Self::InvalidServer => f.write_str(
                "server sent an invalid NTPv4 Server Negotiation record (RFC 8915 §4.1.7)",
            ),
            Self::ZeroPort => f.write_str(
                "server sent NTPv4 Port Negotiation record with port 0 (RFC 8915 §4.1.8)",
            ),
            Self::DuplicateServer => f.write_str(
                "response contains more than one NTPv4 Server Negotiation record \
                 (RFC 8915 §4.1.7)",
            ),
            Self::DuplicatePort => f.write_str(
                "response contains more than one NTPv4 Port Negotiation record \
                 (RFC 8915 §4.1.8)",
            ),
            Self::ResponseTooLarge { received, cap } => write!(
                f,
                "NTS-KE response exceeded {cap}-byte streaming budget \
                 (next read would have produced {received} bytes)",
            ),
            Self::TrustBackendUnavailable(m) => {
                write!(f, "trust backend unavailable: {m}")
            }
            Self::AlpnMismatch { negotiated: None } => f.write_str(
                "TLS handshake completed without negotiating any ALPN \
                 protocol; RFC 8915 §4 requires `ntske/1`",
            ),
            Self::AlpnMismatch {
                negotiated: Some(bytes),
            } => write!(
                f,
                "TLS handshake negotiated ALPN {:?}, expected `ntske/1` \
                 (RFC 8915 §4)",
                String::from_utf8_lossy(bytes),
            ),
        }
    }
}

impl std::error::Error for KeError {}

impl From<std::io::Error> for KeError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<rustls::Error> for KeError {
    fn from(e: rustls::Error) -> Self {
        Self::Tls(e)
    }
}

impl From<CodecError> for KeError {
    fn from(e: CodecError) -> Self {
        Self::Codec(e)
    }
}

/// AEAD algorithms `establish_session` offers to the server in the
/// NTS-KE handshake, in order of preference.
///
/// **Cross-surface invariant** (pinned by
/// [`tests::offered_aead_ids_are_supported_end_to_end`]): every
/// entry here must satisfy
///
/// 1. [`aead_key_len`] returns `Some(n)` for the ID, AND
/// 2. `AeadKey::from_keying_material` (in `crate::nts::aead`)
///    constructs successfully when handed `n` bytes of keying
///    material.
///
/// A drift between this list and either of those two surfaces would
/// let `validate_response` accept a server-picked AEAD whose key the
/// downstream constructor cannot build. The actual surfacing path is
/// `establish_session` (in `rust/src/api/nts.rs`), which calls
/// `AeadKey::from_keying_material` after the KE handshake completes
/// and `map_err`s a constructor failure into
/// `NtsError::Internal("KE produced unusable C2S/S2C key: …")` —
/// confusing for the caller because the handshake itself succeeded.
/// The correct surfacing for a server-picked AEAD outside the
/// supported set is `KeError::UnsupportedAead(id)`, which the bd
/// invariant tests below pin.
///
/// `establish_session` (in `rust/src/api/nts.rs`) reads from this
/// constant rather than re-listing the IDs inline so that adding or
/// removing an offered AEAD is a single-site edit that the
/// invariant test catches at CI time if it leaves the three surfaces
/// out of step.
pub(crate) const OFFERED_AEAD_IDS: &[u16] = &[
    aead::AES_SIV_CMAC_512,
    aead::AES_256_GCM_SIV,
    aead::AES_SIV_CMAC_256,
    aead::AES_128_GCM_SIV,
];

/// Strict 256-bit AEAD subset offered under
/// [`KeCryptoPolicy::StrictPostQuantum`]. Omits both 128-bit AEADs
/// (`AEAD_AES_SIV_CMAC_256` ID 15 and `AEAD_AES_128_GCM_SIV` ID 30).
pub(crate) const STRICT_256BIT_AEAD_IDS: &[u16] = &[aead::AES_SIV_CMAC_512, aead::AES_256_GCM_SIV];

/// AEAD key length in octets per RFC 8915 §5.1 (SIV-CMAC family) and
/// RFC 8452 §4 (GCM-SIV).
///
/// Entries match exactly the IDs we both *offer* in the KE handshake
/// (see [`OFFERED_AEAD_IDS`]) and can *construct* in the AEAD layer
/// (`AeadKey::from_keying_material` in `crate::nts::aead`). The
/// 384-bit SIV-CMAC variant (IANA ID 16) is deliberately absent:
/// although it is a valid IANA registry value and used by
/// [`exporter_context`] for context-string round-trips, the AEAD
/// constructor does not implement it, so listing it here would let
/// `validate_response` accept an offered AEAD that derivation
/// immediately fails on. Any future expansion must update all three
/// surfaces (`OFFERED_AEAD_IDS`, this table, and the AEAD
/// constructor) together; the invariant tests in this module fail
/// otherwise.
fn aead_key_len(id: u16) -> Option<usize> {
    match id {
        aead::AES_SIV_CMAC_256 | aead::AES_256_GCM_SIV => Some(32),
        aead::AES_SIV_CMAC_512 => Some(64),
        aead::AES_128_GCM_SIV => Some(16),
        _ => None,
    }
}

/// Build the 5-octet RFC 8915 §5.1 exporter context for the given direction.
///
/// `s2c == false` → C2S (last byte 0x00).
/// `s2c == true`  → S2C (last byte 0x01).
fn exporter_context(aead_id: u16, s2c: bool) -> [u8; 5] {
    let aead_be = aead_id.to_be_bytes();
    [0x00, 0x00, aead_be[0], aead_be[1], u8::from(s2c)]
}

/// Build the client request blob: NextProtocol(NTPv4), AeadAlgorithm(prefs), EOM.
///
/// RFC 8915 §§4.1.1–2 require critical EOM and NextProtocol. We also set
/// the AEAD record's optional Critical bit (§4.1.5).
fn build_request(aead_algorithms: &[u16]) -> Vec<u8> {
    serialize_message(&[
        Record::new(true, RecordKind::NextProtocol(vec![NEXT_PROTO_NTPV4])),
        Record::new(true, RecordKind::AeadAlgorithm(aead_algorithms.to_vec())),
        Record::new(true, RecordKind::EndOfMessage),
    ])
}

/// Apply RFC 8915 §4 server-response validation rules to a parsed record list.
///
/// Returns the synthesized [`KeOutcome`] sans the exported keys; the caller
/// fills those in once the response has been validated against the live TLS
/// session it came from.
// `pub(crate)` so the `__internal_fuzz` re-export module in `lib.rs`
// (gated by the `__internal-fuzz` Cargo feature) can wrap this
// function for the cargo-fuzz harness in `rust/fuzz/`. The harness exposes
// only a thin shim that discards the `KeOutcomePartial` payload
// (which stays private), so widening from `fn` to `pub(crate)` does
// not enlarge the cross-module API surface for ordinary builds.
/// First-pass scan over a parsed response: surface fatal records
/// (`Error`, unknown-critical) and log diagnostic deviations
/// (non-critical `Error`, unknown non-critical drops) before
/// `validate_response` proceeds to the structural checks.
///
/// Extracted from [`validate_response`] purely to keep the latter
/// under the `clippy::too_many_lines` cap; behaviour is identical to
/// running the loop inline.
fn scan_for_fatal_or_log_deviations(records: &[Record]) -> Result<(), KeError> {
    for r in records {
        if let RecordKind::Error(code) = r.kind {
            // RFC 8915 §4.1.3 requires the Error record to carry the
            // Critical bit. A non-critical Error record is a protocol
            // violation; the response is still failed (fail-safe — an
            // Error record means something went wrong server-side
            // regardless of the bit), but the violation is logged so
            // operators can detect non-conforming servers without
            // having to inspect packet captures.
            if !r.critical {
                log::warn!(
                    target: "nts::ke",
                    "NTS-KE Error record received without Critical bit \
                     (RFC 8915 §4.1.3 requires Critical): code={code}",
                );
            }
            return Err(KeError::ServerError(code));
        }
        if let RecordKind::Unknown {
            record_type: t,
            body,
        } = &r.kind
        {
            if r.critical {
                return Err(KeError::UnknownCritical(*t));
            }
            // RFC 8915 §4.1.4 — unknown non-critical records MUST be
            // ignored. Correct behaviour, but logging the drop helps
            // operators notice a server that has started emitting a
            // new record type over time.
            log::debug!(
                target: "nts::ke",
                "ignoring unknown non-critical NTS-KE record \
                 (RFC 8915 §4.1.4): type={t} body_len={}",
                body.len(),
            );
        }
    }
    Ok(())
}

/// Resolves the negotiated AEAD identifier from the response records.
///
/// RFC 8915 §4.1.5 — unlike NextProtocol (§4.1.2), the Critical bit on
/// the AeadAlgorithm record MAY be set; the spec does not require it.
/// Conforming servers exist on both sides of that choice, so the bit is
/// observed and logged rather than enforced — rejecting a cleared bit
/// is a hard interop failure against public pools such as `ntp.br`. No
/// downgrade surface is opened: the record travels inside the TLS
/// channel, and the selected ID is validated against `offered_aead`
/// before it is returned.
///
/// An empty record signals refusal, distinct from [`KeError::MissingAead`].
/// A server may choose any offered ID, but never a list of choices.
///
/// Split out of [`validate_response`] to keep that function under the
/// `clippy::too_many_lines` cap; behaviour is identical to running the
/// checks inline.
fn select_aead(
    request_host: &str,
    offered_aead: &[u16],
    records: &[Record],
) -> Result<u16, KeError> {
    let (aead_critical, aead_body) = records
        .iter()
        .find_map(|r| match &r.kind {
            RecordKind::AeadAlgorithm(v) => Some((r.critical, v.as_slice())),
            _ => None,
        })
        .ok_or(KeError::MissingAead)?;
    if !aead_critical {
        log::debug!(
            target: "nts::ke",
            "AEAD Algorithm record received without Critical bit \
             (RFC 8915 §4.1.5 permits either): host={request_host} \
             body_len={}",
            aead_body.len(),
        );
    }
    let aead_id = match aead_body {
        [] => return Err(KeError::AeadNegotiationRefused),
        [id] => *id,
        _ => return Err(KeError::MultipleAeadIds),
    };
    if !offered_aead.contains(&aead_id) {
        return Err(KeError::UnsupportedAead(aead_id));
    }
    if aead_key_len(aead_id).is_none() {
        return Err(KeError::UnsupportedAead(aead_id));
    }
    Ok(aead_id)
}

/// Returns `true` when `host` is a valid non-empty RFC 8915 §4.1.7 NTPv4
/// Server Negotiation host (IPv4 dotted-decimal, IPv6 text without brackets
/// or zone ID, or ASCII DNS name).
fn is_valid_server_record(host: &str) -> bool {
    if ServerName::try_from(host).is_ok() {
        return true;
    }
    // RFC 1035 §2.3.4 / RFC 8915 §4.1.7: a maximum-length DNS name is 255
    // wire octets, which is 253 text bytes without a trailing root dot and
    // 254 text bytes with one (for example, label lengths 63.63.63.61.).
    // `rustls-pki-types` checks `len <= 253` before stripping the trailing
    // dot, so accept the 254-byte boundary case iff stripping the single
    // trailing `.` yields a `ServerName::DnsName` (never an `IpAddress`
    // and never a double trailing dot `..`).
    host.len() == 254
        && host
            .strip_suffix('.')
            .filter(|s| !s.ends_with('.'))
            .is_some_and(|s| matches!(ServerName::try_from(s), Ok(ServerName::DnsName(_))))
}

pub(crate) fn validate_response(
    request_host: &str,
    offered_aead: &[u16],
    records: &[Record],
) -> Result<KeOutcomePartial, KeError> {
    scan_for_fatal_or_log_deviations(records)?;
    // RFC 8915 §§4.1.2, 4.1.5, 4.1.7 and 4.1.8: exactly one NextProtocol,
    // exactly one AEAD Algorithm when NTPv4 is selected, and at most
    // one of each redirect.
    // Detect duplicates before the `find_map` walks below — those would
    // otherwise silently take the first occurrence and mask the
    // violation, allowing a duplicate record (server bug or on-path
    // tamper) to seed a downgrade or endpoint-steering attack the typed
    // `Duplicate*` variants make visible to the caller.
    let mut np_seen = 0usize;
    let mut aead_seen = 0usize;
    let mut server_seen = 0usize;
    let mut port_seen = 0usize;
    for r in records {
        match &r.kind {
            RecordKind::NextProtocol(_) => np_seen += 1,
            RecordKind::AeadAlgorithm(_) => aead_seen += 1,
            RecordKind::Server(_) => server_seen += 1,
            RecordKind::Port(_) => port_seen += 1,
            _ => {}
        }
    }
    if np_seen > 1 {
        return Err(KeError::DuplicateNextProtocol);
    }
    if aead_seen > 1 {
        return Err(KeError::DuplicateAeadAlgorithm);
    }
    if server_seen > 1 {
        return Err(KeError::DuplicateServer);
    }
    if port_seen > 1 {
        return Err(KeError::DuplicatePort);
    }
    // RFC 8915 §4.1.2 — the NextProtocol record MUST carry the Critical
    // bit. We capture the bit alongside the value (rather than checking
    // for presence first and the bit second) so a non-critical record is
    // surfaced via its dedicated error variant instead of being silently
    // ignored as if it were absent — that would collapse a downgrade
    // attempt into the indistinguishable "missing record" path.
    let (np_critical, next_proto) = records
        .iter()
        .find_map(|r| match &r.kind {
            RecordKind::NextProtocol(v) => Some((r.critical, v.as_slice())),
            _ => None,
        })
        .ok_or(KeError::MissingNextProtocol)?;
    if !np_critical {
        return Err(KeError::NonCriticalNextProtocol);
    }
    // §4.1.2 allows a subset. build_request offers only NTPv4, so we
    // accept exactly [0] for success, not a list that merely contains it.
    match next_proto {
        [] => return Err(KeError::NoCommonProtocol),
        [NEXT_PROTO_NTPV4] => {}
        [id] => return Err(KeError::UnofferedProtocol(*id)),
        _ => return Err(KeError::MultipleProtocolIds),
    }
    let aead_id = select_aead(request_host, offered_aead, records)?;
    // `b: &Zeroizing<Vec<u8>>`; `b.clone()` delegates to the inner
    // `Vec<u8>::clone()` and re-wraps in `Zeroizing`, so each cloned
    // cookie inherits the wipe-on-drop discipline. Carrying the
    // wrapper through the collection (instead of cloning into a
    // plain `Vec<u8>`) closes the liveness exposure tracked as bd
    // nts-8ey.
    let cookies: Vec<Zeroizing<Vec<u8>>> = records
        .iter()
        .filter_map(|r| match &r.kind {
            RecordKind::NewCookie(b) => Some(b.clone()),
            _ => None,
        })
        .collect();
    if cookies.is_empty() {
        return Err(KeError::NoCookies);
    }
    // RFC 8915 §4.1.7 / §4.1.8 — the Server and Port records redirect
    // the NTP phase away from the KE endpoint. Only the *redirected*
    // values are checked here: the fallbacks are a `request_host` the
    // API layer already validated and the constant [`DEFAULT_NTPV4_PORT`].
    // An empty or malformed host (control characters, newlines,
    // whitespace, non-ASCII, bracketed IPv6, zone IDs, URLs) or port 0
    // taken raw would reach logs, error messages, or the NTP resolver /
    // UDP socket; rejecting here before key export, logging of the
    // redirect value, or any post-handshake I/O aligns with the
    // caller-supplied KE host syntax rules (plus the intentional
    // 254-byte absolute-FQDN trailing-dot exception in
    // [`is_valid_server_record`]).
    let redirect_host = records.iter().find_map(|r| match &r.kind {
        RecordKind::Server(s) => Some(s.clone()),
        _ => None,
    });
    if let Some(host) = redirect_host.as_deref() {
        if host.is_empty() {
            return Err(KeError::EmptyServer);
        }
        if !is_valid_server_record(host) {
            return Err(KeError::InvalidServer);
        }
    }
    let ntpv4_server_record = redirect_host.is_some();
    let ntpv4_host = redirect_host.unwrap_or_else(|| request_host.to_owned());
    let redirect_port = records.iter().find_map(|r| match &r.kind {
        RecordKind::Port(p) => Some(*p),
        _ => None,
    });
    if redirect_port == Some(0) {
        return Err(KeError::ZeroPort);
    }
    let ntpv4_port = redirect_port.unwrap_or(DEFAULT_NTPV4_PORT);
    // Deliberate deviation from RFC 8915 §4.1.4 (nts-lge4.10 / NTS-264):
    // §4.1.4 defines no warning codes and says clients MUST treat
    // unrecognized warning codes as errors. Rather than aborting an
    // otherwise valid handshake if a server emits a future or
    // experimental warning code, we accept Warning records here and
    // have `api::nts::establish_session` log them at `WARN` and expose
    // the raw codes on `keWarnings` so callers can inspect or reject
    // them according to their own policy.
    let warnings = records
        .iter()
        .filter_map(|r| match r.kind {
            RecordKind::Warning(c) => Some(c),
            _ => None,
        })
        .collect();
    Ok(KeOutcomePartial {
        ntpv4_host,
        ntpv4_port,
        ntpv4_server_record,
        aead_id,
        cookies,
        warnings,
    })
}

// `pub(crate)` so the `__internal_fuzz` validate_response shim in
// `lib.rs` can reference this in its return type. The fields stay
// private (no `pub` on any field) — only the type-name visibility
// changes, not the data exposure. The shim discards the value via
// `.map(|_| ())` so the harness never observes the contents.
///
/// `Debug` is implemented manually below to redact the `cookies`
/// field. The cookies in this partial outcome are the same RFC
/// 8915 §6 authentication material the post-handshake
/// [`KeOutcome`] holds; without the manual impl, `#[derive(Debug)]`
/// would print them verbatim through any `{:?}` site (assertion-
/// failure messages, panic payloads, accidental log lines). The
/// `pub(crate)` visibility limits the surface to this crate but
/// does not eliminate it — internal refactors, `dbg!` macros, or a
/// future error-formatting chain that touches the partial outcome
/// could all leak cookies otherwise. Mirrors the redaction on
/// [`KeOutcome`].
pub(crate) struct KeOutcomePartial {
    ntpv4_host: String,
    ntpv4_port: u16,
    ntpv4_server_record: bool,
    aead_id: u16,
    cookies: Vec<Zeroizing<Vec<u8>>>,
    warnings: Vec<WarningCode>,
}

impl std::fmt::Debug for KeOutcomePartial {
    /// Manual `Debug` that redacts the `cookies` field; renders it
    /// as `<redacted; N cookies>` so the count survives for
    /// diagnostics without leaking bytes. Non-secret fields pass
    /// through verbatim. See the type-level rustdoc for rationale.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeOutcomePartial")
            .field("ntpv4_host", &self.ntpv4_host)
            .field("ntpv4_port", &self.ntpv4_port)
            .field("ntpv4_server_record", &self.ntpv4_server_record)
            .field("aead_id", &self.aead_id)
            .field(
                "cookies",
                &format_args!("<redacted; {} cookies>", self.cookies.len()),
            )
            .field("warnings", &self.warnings)
            .finish()
    }
}

/// Result of [`build_tls_config`]: a single-handshake `ClientConfig`, the
/// trust backend resolved at construction time (`Platform` if the
/// platform verifier was wired up, `WebpkiRoots` if the static-bundle
/// fallback fired), and on Android a handle to that handshake's dedicated
/// `HybridVerifier` (never cached or shared across concurrent handshakes)
/// so [`perform_handshake`] can drive its per-handshake `DeadlineBudget`
/// and sample its per-instance fallback counter after the handshake to tell
/// `Platform` from `PlatformWithHybridFallback` for *this* chain.
///
/// `pub(crate)` because every caller — [`build_tls_config`],
/// [`build_tls_config_inner`] (both cfg arms), and
/// [`perform_handshake`] — lives inside this module; the type is
/// not part of the public Rust API surface.
#[derive(Debug)]
pub(crate) struct TlsConfigBuild {
    pub(crate) config: Arc<ClientConfig>,
    pub(crate) initial_backend: KeTrustBackend,
    /// `true` only on Android when `PlatformWithFallback` fell back to
    /// `webpki-roots` specifically because `TRUST_STATE` reported JNI
    /// bootstrap had not succeeded yet (never `true` for post-bootstrap
    /// native-verifier construction errors, `BundledOnly`, `Custom`, or
    /// non-Android targets).
    pub(crate) fallback_due_to_uninit_android_jni: bool,
    /// `Some` only on Android and only when the platform path resolved
    /// successfully; `None` on every other platform and on the
    /// `WebpkiRoots` hard-fallback path. `perform_handshake` uses
    /// `Option::map(|h| h.fallback_count())` to read the
    /// per-handshake fallback signal without needing platform-gated
    /// match arms in the call site.
    #[cfg(target_os = "android")]
    pub(crate) hybrid: Option<Arc<crate::nts::hybrid_verifier::HybridVerifier>>,
}

/// Shared `aws-lc-rs` crypto provider (with `prefer-post-quantum`,
/// which puts `X25519MLKEM768` first in `kx_groups` and enables
/// `ML_DSA_{44,65,87}` verification schemes).
///
/// Passed explicitly to every `ClientConfig` and
/// `WebPkiServerVerifier` builder rather than relying on the
/// process-global `CryptoProvider::install_default()` slot, so linking
/// `nts_rust` into a Rust host that already installed a classical-only
/// provider cannot silently downgrade NTS-KE key exchange or signature
/// verification.
pub(crate) fn nts_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    KeCryptoPolicy::Standard.crypto_provider()
}

/// Build a `ClientConfig` with the configured trust store (either platform or
/// bundled webpki roots), `ntske/1` ALPN, and TLS 1.3 as the only acceptable
/// protocol version (RFC 8915 §3).
///
/// Every builder path below passes the policy's `CryptoProvider` and a
/// [`PreEpochSafeTimeProvider`] explicitly via
/// [`ClientConfig::builder_with_details`] (and
/// [`WebPkiServerVerifier::builder_with_provider`] on the webpki/custom
/// paths) rather than mutating or consulting the process-global default
/// `CryptoProvider` or rustls's panicking `DefaultTimeProvider`, and pins
/// [`TLS_PROTOCOL_VERSIONS`] so the resulting config will refuse to
/// negotiate TLS 1.2 even if a future `Cargo.toml` edit re-introduces
/// the `tls12` feature on the `rustls` dependency. The two layers of
/// defence are deliberate: the feature gate trims TLS 1.2 code from the
/// shipped binary, and the in-code constant guarantees protocol-version
/// pinning for any caller that re-enables that code by mistake.
///
/// Verifier selection:
/// - **Android**: [`HybridVerifier`](crate::nts::hybrid_verifier::HybridVerifier)
///   wrapping [`AndroidPlatformVerifier`](crate::android_init::AndroidPlatformVerifier)
///   (Conscrypt-backed chain and CRL revocation verification bounded by the
///   handshake deadline, with a `webpki-roots` fallback that activates only on
///   an unavailable revocation check or an Android JNI verifier failure).
///   Although `HybridVerifier` is compiled unconditionally on all platforms to
///   run contract tests in host CI, it is only instantiated in production
///   under Android targets.
/// - **Other platforms**: bare `rustls_platform_verifier::Verifier`,
///   constructed directly rather than via `ConfigVerifierExt` because
///   that helper hard-codes `with_safe_default_protocol_versions()`
///   which would re-admit TLS 1.2 if the `tls12` feature is on.
/// - **BundledOnly**: routes directly to a static `webpki-roots` config,
///   bypassing the platform verifier entirely.
/// - **Fallback path**: a static `webpki-roots` config is also used as a
///   fallback when platform verifier construction fails — or on Android,
///   when the JNI bootstrap (`PlatformInit.init`) has not succeeded or
///   when a `Some` [`VerificationTimePolicy`] is supplied (because
///   Android's `X509TrustManagerExtensions.checkServerTrusted` checks
///   intermediates and trust anchors against the device clock) — under
///   `PlatformWithFallback`. Under `PlatformOnly`, this fallback path is
///   disabled, and any of those conditions surfaces as
///   [`KeError::TrustBackendUnavailable`] rather than panicking inside
///   `rustls-platform-verifier` or bypassing full-chain timestamp
///   enforcement, so callers who pinned a corporate CA see a typed failure.
///
/// `pub(crate)` because every caller — [`perform_handshake`] and the
/// in-module test fixture — lives inside this module; the function
/// is not part of the public Rust API surface.
#[cfg(test)]
pub(crate) fn build_tls_config(
    trust_mode: KeTrustMode,
    verification_time_override: Option<VerificationTimePolicy>,
) -> Result<TlsConfigBuild, KeError> {
    build_tls_config_with_policy(
        trust_mode,
        KeCryptoPolicy::Standard,
        verification_time_override,
    )
    .map_err(|f| f.error)
}

/// Build a `ClientConfig` with both [`KeTrustMode`] and
/// [`KeCryptoPolicy`] applied, returning [`KeFailure`] on error so
/// uninitialized-Android-JNI provenance is preserved directly from the
/// config-build decision.
pub(crate) fn build_tls_config_with_policy(
    trust_mode: KeTrustMode,
    crypto_policy: KeCryptoPolicy,
    verification_time_override: Option<VerificationTimePolicy>,
) -> Result<TlsConfigBuild, KeFailure> {
    build_tls_config_inner(trust_mode, crypto_policy, verification_time_override)
}

/// Constructs a [`KeError::TrustBackendUnavailable`] for the `PlatformOnly`
/// failure path, embedding a `"PlatformOnly mode: "` tag so callers can
/// distinguish it from `Custom`-roots failures without inspecting variant
/// internals. Extracted so the tag format is unit-testable without triggering
/// a real platform-verifier failure.
fn platform_only_unavailable(e: impl std::fmt::Display) -> KeError {
    KeError::TrustBackendUnavailable(format!("PlatformOnly mode: {e}"))
}

/// Wrap `inner` in a
/// [`TimeOverrideVerifier`](crate::nts::hybrid_verifier::TimeOverrideVerifier)
/// when a `verification_time_override` policy is present, so the
/// certificate validity-window check runs against the resolved
/// timestamp (`Exact` or `AtLeast`). With `None` the inner verifier is
/// returned unchanged, keeping the default path byte-identical to its
/// unpinned behaviour. Used by every TLS build path so the policy
/// applies uniformly across all trust modes.
fn maybe_wrap_time_override(
    inner: Arc<dyn ServerCertVerifier>,
    verification_time_override: Option<VerificationTimePolicy>,
) -> Arc<dyn ServerCertVerifier> {
    match verification_time_override {
        Some(policy) => {
            Arc::new(crate::nts::hybrid_verifier::TimeOverrideVerifier::with_policy(inner, policy))
        }
        None => inner,
    }
}

#[cfg(any(target_os = "android", test))]
const ANDROID_JNI_UNINITIALIZED_REASON: &str =
    "Android JNI platform verifier was not initialized (PlatformInit.init did not run or failed)";

#[cfg(any(target_os = "android", test))]
const ANDROID_VERIFICATION_TIME_UNSUPPORTED_REASON: &str =
    "Android platform verifier (X509TrustManagerExtensions.checkServerTrusted) \
     cannot enforce a custom verificationTime across the full certificate chain \
     (only the leaf is checked against the supplied timestamp while intermediates \
     and trust anchors remain tied to the device clock); use TrustMode.bundledOnly \
     or TrustMode.custom";

/// Core of Android's [`build_tls_config_inner`], parameterised over the
/// JNI-bootstrap flag and native verifier builder so the exact uninitialized-
/// JNI fallback and `PlatformOnly` refusal paths are unit-tested on non-Android
/// hosts as well as compiled verbatim into the Android target.
#[cfg(any(target_os = "android", test))]
fn build_tls_config_android_with<F, H>(
    trust_mode: KeTrustMode,
    crypto_policy: KeCryptoPolicy,
    verification_time_override: Option<VerificationTimePolicy>,
    android_init_succeeded: bool,
    build_native: F,
) -> Result<(Arc<ClientConfig>, KeTrustBackend, Option<H>, bool), KeFailure>
where
    F: FnOnce(
        KeTrustMode,
        KeCryptoPolicy,
        Option<VerificationTimePolicy>,
    ) -> Result<(ClientConfig, H), rustls::Error>,
{
    if trust_mode == KeTrustMode::BundledOnly {
        return Ok((
            Arc::new(build_webpki_only_config(
                crypto_policy,
                verification_time_override,
            )?),
            KeTrustBackend::WebpkiRoots,
            None,
            false,
        ));
    }
    if let KeTrustMode::Custom(ref bytes) = trust_mode {
        return Ok((
            Arc::new(build_with_custom_roots(
                bytes.as_slice(),
                crypto_policy,
                verification_time_override,
            )?),
            KeTrustBackend::Custom,
            None,
            false,
        ));
    }
    // Android's `AndroidCertVerifier` checks only the end-entity leaf
    // against the supplied `UnixTime` (`leaf.checkValidity`); full-chain
    // `X509TrustManagerExtensions.checkServerTrusted` has no timestamp
    // parameter and validates intermediates and trust anchors against the
    // device clock. With a rolled-back RTC, that can accept a chain whose
    // intermediate expired at the requested floor (when the leaf is valid at
    // both times) or reject a valid chain as not-yet-valid.
    //
    // Therefore, whenever an explicit `VerificationTime` policy (`Exact` or
    // `AtLeast`) is supplied on Android:
    // - `PlatformOnly` fails closed with `TrustBackendUnavailable` rather
    //   than silently bypassing full-chain verification or downgrading away
    //   from the OS trust store.
    // - `PlatformWithFallback` falls back to `WebPkiServerVerifier`
    //   (`webpki-roots`), which enforces `effective_now` on the leaf and
    //   all intermediate certificates (trust-anchor validity windows are
    //   not checked by `rustls-webpki`), reporting
    //   `KeTrustBackend::WebpkiRoots` accurately (with
    //   `fallback_due_to_uninit_android_jni = false` so post-init
    //   retirement never switches the session back to the platform verifier).
    if verification_time_override.is_some() {
        return match trust_mode {
            KeTrustMode::PlatformOnly => Err(KeFailure::with_backend_and_uninit_jni(
                platform_only_unavailable(ANDROID_VERIFICATION_TIME_UNSUPPORTED_REASON),
                None,
                false,
            )),
            KeTrustMode::PlatformWithFallback => Ok((
                Arc::new(build_webpki_only_config(
                    crypto_policy,
                    verification_time_override,
                )?),
                KeTrustBackend::WebpkiRoots,
                None,
                false,
            )),
            KeTrustMode::BundledOnly | KeTrustMode::Custom(_) => {
                unreachable!("BundledOnly and Custom are handled by early returns above")
            }
        };
    }
    // `build_native` consumes `trust_mode` (the hybrid verifier stores it for
    // per-handshake fallback gating), so capture a cheap `Arc`-refcount clone
    // here for the post-call exhaustive match below. The clone is O(1)
    // regardless of payload size (see `KeTrustMode::Custom` rustdoc).
    let mode_for_fallback = trust_mode.clone();
    // On Android, check `TRUST_STATE.android_platform_init_succeeded()`
    // before constructing `HybridVerifier` so an uninitialized JNI bridge
    // behaves identically to a platform-verifier construction error:
    // `PlatformWithFallback` falls back to `webpki-roots` and `PlatformOnly`
    // returns `KeError::TrustBackendUnavailable`. Pass the diagnostic as a
    // plain `String` rather than wrapping it in `rustls::Error::General` so
    // `PlatformOnly` callers do not see a spurious `"unexpected error: "`
    // prefix for an expected initialization refusal.
    let native_result: Result<(ClientConfig, H), String> = if android_init_succeeded {
        build_native(trust_mode, crypto_policy, verification_time_override)
            .map_err(|e| e.to_string())
    } else {
        Err(ANDROID_JNI_UNINITIALIZED_REASON.to_owned())
    };
    match native_result {
        Ok((mut cfg, hybrid)) => {
            cfg.alpn_protocols = vec![ALPN_NTSKE.to_vec()];
            Ok((Arc::new(cfg), KeTrustBackend::Platform, Some(hybrid), false))
        }
        // Exhaustive over `KeTrustMode` so any new variant forces a
        // compile-time decision here rather than silently inheriting
        // the `PlatformWithFallback` arm. `BundledOnly` / `Custom`
        // are already short-circuited above before any call to
        // `build_native`, so the corresponding arms are `unreachable!`
        // rather than fabricating a behaviour.
        Err(e) => match mode_for_fallback {
            KeTrustMode::PlatformOnly => Err(KeFailure::with_backend_and_uninit_jni(
                platform_only_unavailable(e),
                None,
                !android_init_succeeded,
            )),
            KeTrustMode::PlatformWithFallback => Ok((
                Arc::new(build_webpki_only_config(
                    crypto_policy,
                    verification_time_override,
                )?),
                KeTrustBackend::WebpkiRoots,
                None,
                !android_init_succeeded,
            )),
            KeTrustMode::BundledOnly | KeTrustMode::Custom(_) => unreachable!(
                "BundledOnly and Custom are handled by early returns above; \
                 build_native is only reached for PlatformOnly and \
                 PlatformWithFallback"
            ),
        },
    }
}

#[cfg(target_os = "android")]
fn build_tls_config_inner(
    trust_mode: KeTrustMode,
    crypto_policy: KeCryptoPolicy,
    verification_time_override: Option<VerificationTimePolicy>,
) -> Result<TlsConfigBuild, KeFailure> {
    let (config, initial_backend, hybrid, fallback_due_to_uninit_android_jni) =
        build_tls_config_android_with(
            trust_mode,
            crypto_policy,
            verification_time_override,
            crate::nts::trust_state::TRUST_STATE.android_platform_init_succeeded(),
            build_with_native_verifier_android,
        )?;
    Ok(TlsConfigBuild {
        config,
        initial_backend,
        fallback_due_to_uninit_android_jni,
        hybrid,
    })
}

#[cfg(not(target_os = "android"))]
fn build_tls_config_inner(
    trust_mode: KeTrustMode,
    crypto_policy: KeCryptoPolicy,
    verification_time_override: Option<VerificationTimePolicy>,
) -> Result<TlsConfigBuild, KeFailure> {
    if trust_mode == KeTrustMode::BundledOnly {
        return Ok(TlsConfigBuild {
            config: Arc::new(build_webpki_only_config(
                crypto_policy,
                verification_time_override,
            )?),
            initial_backend: KeTrustBackend::WebpkiRoots,
            fallback_due_to_uninit_android_jni: false,
        });
    }
    if let KeTrustMode::Custom(ref bytes) = trust_mode {
        return Ok(TlsConfigBuild {
            config: Arc::new(build_with_custom_roots(
                bytes.as_slice(),
                crypto_policy,
                verification_time_override,
            )?),
            initial_backend: KeTrustBackend::Custom,
            fallback_due_to_uninit_android_jni: false,
        });
    }
    match build_with_native_verifier(crypto_policy, verification_time_override) {
        Ok(mut cfg) => {
            cfg.alpn_protocols = vec![ALPN_NTSKE.to_vec()];
            Ok(TlsConfigBuild {
                config: Arc::new(cfg),
                initial_backend: KeTrustBackend::Platform,
                fallback_due_to_uninit_android_jni: false,
            })
        }
        // Exhaustive over `KeTrustMode` so any new variant forces a
        // compile-time decision here rather than silently inheriting
        // the `PlatformWithFallback` arm. `BundledOnly` / `Custom`
        // are already short-circuited above before any call to
        // `build_with_native_verifier`, so the corresponding arms
        // are `unreachable!` rather than fabricating a behaviour.
        Err(e) => match trust_mode {
            KeTrustMode::PlatformOnly => Err(platform_only_unavailable(e).into()),
            KeTrustMode::PlatformWithFallback => Ok(TlsConfigBuild {
                config: Arc::new(build_webpki_only_config(
                    crypto_policy,
                    verification_time_override,
                )?),
                initial_backend: KeTrustBackend::WebpkiRoots,
                fallback_due_to_uninit_android_jni: false,
            }),
            KeTrustMode::BundledOnly | KeTrustMode::Custom(_) => unreachable!(
                "BundledOnly and Custom are handled by early returns above; \
                 build_with_native_verifier is only reached for \
                 PlatformOnly and PlatformWithFallback"
            ),
        },
    }
}

fn client_config_builder(
    provider: Arc<rustls::crypto::CryptoProvider>,
    time_provider: Arc<dyn rustls::time_provider::TimeProvider>,
) -> Result<rustls::ConfigBuilder<ClientConfig, rustls::WantsVerifier>, rustls::Error> {
    ClientConfig::builder_with_details(provider, time_provider)
        .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
}

#[cfg(target_os = "android")]
fn build_with_native_verifier_android(
    trust_mode: KeTrustMode,
    crypto_policy: KeCryptoPolicy,
    verification_time_override: Option<VerificationTimePolicy>,
) -> Result<
    (
        ClientConfig,
        Arc<crate::nts::hybrid_verifier::HybridVerifier>,
    ),
    rustls::Error,
> {
    use crate::nts::hybrid_verifier::HybridVerifier;
    let provider = crypto_policy.crypto_provider();
    let time_provider = Arc::new(PreEpochSafeTimeProvider::new(
        verification_time_override.is_some(),
    ));
    let builder = client_config_builder(provider.clone(), time_provider)?;
    let hybrid = Arc::new(HybridVerifier::new(trust_mode, provider)?);
    // Install a (possibly time-override-wrapped) dyn-coerced clone, but
    // still return the bare `hybrid` Arc so `perform_handshake` can
    // sample its per-instance fallback counter. With no override the
    // clone is installed unchanged — identical to the pre-rescue path.
    let verifier = maybe_wrap_time_override(hybrid.clone(), verification_time_override);
    let cfg = builder
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok((cfg, hybrid))
}

#[cfg(not(target_os = "android"))]
fn build_with_native_verifier(
    crypto_policy: KeCryptoPolicy,
    verification_time_override: Option<VerificationTimePolicy>,
) -> Result<ClientConfig, rustls::Error> {
    // We deliberately bypass `rustls_platform_verifier::ConfigVerifierExt`
    // here. That extension trait calls `ClientConfig::builder()` (which
    // expands to `with_safe_default_protocol_versions()`) and would re-
    // admit TLS 1.2 in any build that has the `rustls/tls12` feature on
    // — see RFC 8915 §3 for why that is forbidden. Constructing the
    // `Verifier` directly and threading it through the provider- and
    // protocol-version-pinned builder keeps both the TLS 1.3-only and
    // explicit `aws-lc-rs` provider invariants intact.
    use rustls_platform_verifier::Verifier as PlatformVerifier;
    let provider = crypto_policy.crypto_provider();
    let time_provider = Arc::new(PreEpochSafeTimeProvider::new(
        verification_time_override.is_some(),
    ));
    let builder = client_config_builder(provider.clone(), time_provider)?;
    let verifier: Arc<dyn ServerCertVerifier> = Arc::new(PlatformVerifier::new(provider)?);
    #[cfg(target_os = "windows")]
    let verifier: Arc<dyn ServerCertVerifier> =
        Arc::new(crate::nts::hybrid_verifier::WindowsFiletimeBoundsVerifier::new(verifier));
    let verifier = maybe_wrap_time_override(verifier, verification_time_override);
    Ok(builder
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

fn build_webpki_only_config(
    crypto_policy: KeCryptoPolicy,
    verification_time_override: Option<VerificationTimePolicy>,
) -> Result<ClientConfig, KeError> {
    let mut cfg = build_with_webpki_roots(crypto_policy, verification_time_override)?;
    cfg.alpn_protocols = vec![ALPN_NTSKE.to_vec()];
    Ok(cfg)
}

// Public peer certificates only. Never truncate the chain or retain a TLS
// connection. An over-budget chain is still a perfectly usable ordinary KE.
pub(crate) type PeerChain = Arc<[CertificateDer<'static>]>;

fn retain_chain(req: &KeRequest, chain: &[CertificateDer<'static>]) -> Option<PeerChain> {
    const MAX_CERTS: usize = 8;
    const MAX_BYTES: usize = 64 * 1024;
    if !req.retain_peer_chain
        || req.trust_mode != KeTrustMode::BundledOnly
        || !matches!(
            req.verification_time_override,
            Some(VerificationTimePolicy::AtLeast(_))
        )
        || chain.is_empty()
        || chain.len() > MAX_CERTS
    {
        return None;
    }
    chain
        .iter()
        .try_fold(MAX_BYTES, |left, cert| left.checked_sub(cert.len()))?;
    Some(Arc::from(chain))
}

// Both KE and local checks use this exact verifier construction. The local
// verifier has no time override attached: resolve a fresh time on each draw.
fn bundled_verifier(
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Result<Arc<WebPkiServerVerifier>, KeError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
        .build()
        .map_err(|e| {
            KeError::TrustBackendUnavailable(format!("webpki-roots verifier unavailable: {e}"))
        })
}

pub(crate) struct BundledFloorVerifier {
    verifier: Arc<WebPkiServerVerifier>,
    clock: PreEpochSafeTimeProvider,
}

impl BundledFloorVerifier {
    pub(crate) fn new(policy: KeCryptoPolicy) -> Result<Self, KeError> {
        Ok(Self {
            verifier: bundled_verifier(policy.crypto_provider())?,
            clock: PreEpochSafeTimeProvider::new(true),
        })
    }

    pub(crate) fn accepts(&self, chain: &PeerChain, host: &str, floor: UnixTime) -> bool {
        let Some((leaf, intermediates)) = chain.split_first() else {
            return false;
        };
        let Ok(name) = ServerName::try_from(host) else {
            return false;
        };
        let Some(now) = self.clock.current_time() else {
            return false;
        };
        let at = VerificationTimePolicy::AtLeast(floor).resolve(now);
        self.verifier
            .verify_server_cert(leaf, intermediates, &name, &[], at)
            .is_ok()
    }
}

fn build_with_webpki_roots(
    crypto_policy: KeCryptoPolicy,
    verification_time_override: Option<VerificationTimePolicy>,
) -> Result<ClientConfig, KeError> {
    let provider = crypto_policy.crypto_provider();
    let verifier = maybe_wrap_time_override(
        bundled_verifier(provider.clone())?,
        verification_time_override,
    );
    let time_provider = Arc::new(PreEpochSafeTimeProvider::new(
        verification_time_override.is_some(),
    ));
    let builder = client_config_builder(provider, time_provider).map_err(|e| {
        KeError::TrustBackendUnavailable(format!("TLS 1.3 config unavailable: {e}"))
    })?;
    Ok(builder
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

/// File-controlled bytes in a form that is safe to put in a message.
///
/// A PEM section label (or a malformed header line) comes from the
/// caller's file, and library callers log these messages, so raw control
/// characters would reach their terminal. Printable ASCII is kept so a
/// real label stays readable; everything else, escape included, is shown
/// as `\xNN`. Capped, so a long line cannot flood a log.
fn printable_pem_bytes(bytes: &[u8]) -> String {
    const MAX: usize = 64;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::new();
    for &b in bytes.iter().take(MAX) {
        if (0x20..=0x7e).contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str("\\x");
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
    }
    if bytes.len() > MAX {
        out.push('\u{2026}');
    }
    out
}

/// Readable form of a PEM parse failure for the custom-roots diagnostic.
///
/// `rustls-pki-types` formats `MissingSectionEnd` by Debug-printing the
/// label as a byte vector (`[67, 69, 82, ...]` for `CERTIFICATE`), which
/// is accurate and unreadable. The variants a truncated or mangled
/// roots file produces are spelled out; anything else keeps the
/// library's own text.
fn describe_pem_error(e: &rustls::pki_types::pem::Error) -> String {
    use rustls::pki_types::pem::Error as PemError;
    match e {
        PemError::MissingSectionEnd { end_marker } => format!(
            "a block has no closing -----END {}----- line; the file looks truncated",
            printable_pem_bytes(end_marker)
        ),
        PemError::IllegalSectionStart { line } => {
            format!(
                "a block starts with a malformed line ({})",
                printable_pem_bytes(line)
            )
        }
        PemError::Base64Decode(detail) => {
            format!("a block is not valid base64 ({detail})")
        }
        other => other.to_string(),
    }
}

/// Diagnostic for a certificate `RootCertStore::add` refused.
///
/// `index` is the 1-based ordinal of the certificate among the
/// certificates in the file, or `None` on the DER path, where there is
/// only one. It is not the position among all PEM sections: the reader
/// skips sections that are not certificates, so a `PRIVATE KEY` section
/// ahead of a bad certificate does not move that certificate off `#1`. A
/// `BadEncoding` failure reads as "invalid peer certificate" in
/// `rustls`, which is the wrong subject for a trust anchor the caller
/// supplied, and on the DER path it hides the assumption that led
/// there: the input was not UTF-8 text containing a PEM BEGIN line, so
/// it was read as one DER certificate.
fn custom_root_add_error(e: &rustls::Error, index: Option<usize>) -> KeError {
    use rustls::{CertificateError, Error as TlsError};
    let subject = match index {
        Some(n) => format!("Failed to add custom root certificate #{n}"),
        None => "Failed to add custom root certificate".to_owned(),
    };
    let reason = match (e, index) {
        (TlsError::InvalidCertificate(CertificateError::BadEncoding), Some(_)) => {
            "its PEM block does not hold a valid DER-encoded X.509 certificate \
             (BadEncoding)"
                .to_owned()
        }
        (TlsError::InvalidCertificate(CertificateError::BadEncoding), None) => {
            "the input was read as a single DER certificate (it is not UTF-8 \
             text containing a -----BEGIN CERTIFICATE----- line), and it is not \
             a valid DER-encoded X.509 certificate (BadEncoding)"
                .to_owned()
        }
        (other, _) => other.to_string(),
    };
    KeError::TrustBackendUnavailable(format!("{subject}: {reason}"))
}

fn build_with_custom_roots(
    bytes: &[u8],
    crypto_policy: KeCryptoPolicy,
    verification_time_override: Option<VerificationTimePolicy>,
) -> Result<ClientConfig, KeError> {
    let time_provider = Arc::new(PreEpochSafeTimeProvider::new(
        verification_time_override.is_some(),
    ));
    build_with_custom_roots_and_time_provider(
        bytes,
        crypto_policy,
        verification_time_override,
        time_provider,
    )
}

fn build_with_custom_roots_and_time_provider(
    bytes: &[u8],
    crypto_policy: KeCryptoPolicy,
    verification_time_override: Option<VerificationTimePolicy>,
    time_provider: Arc<dyn rustls::time_provider::TimeProvider>,
) -> Result<ClientConfig, KeError> {
    let mut roots = RootCertStore::empty();

    // PEM detection: treat the input as PEM whenever the UTF-8 view
    // contains a `-----BEGIN CERTIFICATE-----` marker anywhere, not
    // only at the very first non-whitespace byte. Real-world PEM
    // bundles (e.g. PKCS7 dumps from `openssl pkcs7 -print_certs`,
    // OpenSSL's "Bag Attributes" / "subject=" preambles, mail-quoted
    // chains) routinely carry attribute lines before the first BEGIN
    // marker; the previous `starts_with` check misclassified those as
    // DER and rejected them with a parse failure. `pem_slice_iter`
    // ignores any bytes between the start of input and the first
    // recognised PEM section, so feeding the original buffer through
    // when the marker is present anywhere is sufficient. Fall back to
    // raw DER only when the input is not valid UTF-8, or is valid
    // UTF-8 but carries no BEGIN-CERTIFICATE marker at all.
    let is_pem =
        std::str::from_utf8(bytes).is_ok_and(|s| s.contains("-----BEGIN CERTIFICATE-----"));

    // Stream-add certificates: each parsed `CertificateDer<'_>` is
    // handed to `RootCertStore::add` in the same iteration that
    // produced it and then dropped, so the function never accumulates
    // a collection of cert buffers across the parse → add boundary.
    //
    // For the PEM path this caps the residual liveness window of each
    // PEM-allocated `Vec<u8>` to a single loop iteration. Those
    // per-certificate buffers are not `Zeroizing`-wrapped (they are
    // owned by `pem_slice_iter`'s yielded `CertificateDer` values and
    // are not under this crate's control); a fully zeroised pipeline
    // requires an upstream API change tracked as `nts-xdo`.
    //
    // For the DER path this additionally elides the previous
    // `bytes.to_vec()` copy: `CertificateDer::from_slice` borrows
    // straight out of `CustomRootsBytes`' `Zeroizing<Vec<u8>>` backing
    // buffer, so no intermediate `Vec<u8>` is allocated and no
    // intermediate copy exists that would need to be zeroised on drop.
    // rustls 0.23 `RootCertStore::add` only needs to read the DER
    // during anchor extraction (see `webpki::anchors::RootCertStore::add`
    // → `anchor_from_trusted_cert(&der)?.to_owned()`) and retains only
    // the parsed `TrustAnchor`, so the borrow window is bounded by the
    // `add` call.
    let mut added: usize = 0;
    if is_pem {
        for cert in CertificateDer::pem_slice_iter(bytes) {
            let cert_der = cert.map_err(|e| {
                KeError::TrustBackendUnavailable(format!(
                    "Failed to parse PEM certificate: {}",
                    describe_pem_error(&e)
                ))
            })?;
            roots
                .add(cert_der)
                .map_err(|e| custom_root_add_error(&e, Some(added + 1)))?;
            added += 1;
        }
    } else {
        roots
            .add(CertificateDer::from_slice(bytes))
            .map_err(|e| custom_root_add_error(&e, None))?;
        added += 1;
    }

    if added == 0 {
        return Err(KeError::TrustBackendUnavailable(
            "No custom certificates found in input".to_string(),
        ));
    }

    // Build the verifier explicitly with `crypto_policy.crypto_provider()` so it
    // can be wrapped by `maybe_wrap_time_override` and never falls back
    // to a host-installed default `CryptoProvider`.
    let provider = crypto_policy.crypto_provider();
    let verifier: Arc<dyn ServerCertVerifier> =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .map_err(|e| {
                KeError::TrustBackendUnavailable(format!(
                    "Failed to build custom-roots verifier: {e}"
                ))
            })?;
    let verifier = maybe_wrap_time_override(verifier, verification_time_override);
    let mut cfg = client_config_builder(provider, time_provider)
        .map_err(|e| KeError::TrustBackendUnavailable(format!("TLS 1.3 config unavailable: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN_NTSKE.to_vec()];
    Ok(cfg)
}

/// Drive a complete NTS-KE handshake against `req.host:req.port` and return
/// the negotiated AEAD parameters, exporter-derived keys, and cookie pool.
///
/// `req.deadline`, when set, is enforced as a single global deadline
/// that spans every blocking phase of the handshake — DNS lookup,
/// per-address TCP connect, TLS handshake, request write, response
/// read loop. It is the caller's absolute endpoint, bound here via
/// [`Deadline::at`] rather than re-anchored from a fresh reading, and
/// the remaining budget is re-applied to the underlying `TcpStream`'s
/// read/write timeouts before each phase, so the wall-clock cost
/// cannot exceed the caller's budget regardless of how time is
/// distributed across phases. `req.deadline = None` keeps socket I/O
/// unbounded for internal callers/tests that opt out of timeout enforcement
/// (on Android, platform CRL/OCSP fetches still apply `RevocationCheck`'s
/// 15 s safety cap; all public API callers always pass a concrete deadline).
///
/// `clock` is the calling operation's [`SequentialReader`]; the
/// deadline reads through it rather than binding a reader of its own,
/// so the handshake's readings sit in the caller's sequence and a
/// regression across the boundary is detected (see [`Deadline`]).
pub fn perform_handshake(
    req: &KeRequest,
    clock: &SequentialReader,
) -> Result<KeOutcome, KeFailure> {
    perform_handshake_with_tls_builder(req, clock, build_tls_config_with_policy)
}

#[expect(
    clippy::too_many_lines,
    reason = "linear handshake driver: deadline construction, TLS config build, \
              TCP connect with deadline-threaded socket-timeout refresh, ALPN \
              selection, request-write/flush with deadline refresh, \
              read-to-end with budget-capped streaming, response parse, \
              `validate_response`, twice-called `export_keying_material` with \
              `Zeroizing` wrap, and `KeOutcome` assembly all need to live in a \
              single body so the deadline-threading and Zeroizing-wrap \
              invariants are visible at the call site rather than scattered \
              across helpers"
)]
pub(crate) fn perform_handshake_with_tls_builder<F>(
    req: &KeRequest,
    clock: &SequentialReader,
    build_tls: F,
) -> Result<KeOutcome, KeFailure>
where
    F: FnOnce(
        KeTrustMode,
        KeCryptoPolicy,
        Option<VerificationTimePolicy>,
    ) -> Result<TlsConfigBuild, KeFailure>,
{
    let offered_aeads: Vec<u16> = match req.crypto_policy {
        KeCryptoPolicy::Standard => req.aead_algorithms.clone(),
        KeCryptoPolicy::StrictPostQuantum => req
            .aead_algorithms
            .iter()
            .copied()
            .filter(|id| STRICT_256BIT_AEAD_IDS.contains(id))
            .collect(),
    };
    if offered_aeads.is_empty() {
        return Err(KeError::MissingAead.into());
    }
    let build = build_tls(
        req.trust_mode.clone(),
        req.crypto_policy,
        req.verification_time_override,
    )?;
    // Snapshot the per-instance hybrid-fallback counter *before* the
    // handshake so we can detect a fallback firing on this specific
    // chain. Only meaningful on Android with the platform path; `None`
    // on other platforms and on the WebpkiRoots hard-fallback path.
    #[cfg(target_os = "android")]
    let pre_fallback = build.hybrid.as_ref().map(|h| h.fallback_count());
    let initial_backend = build.initial_backend;
    // Advisory live-phase channel to any singleflight waiters parked on
    // this leader's slot (`None` for direct/non-singleflight callers).
    // Updated at each phase boundary below so a waiter that times out
    // reports the phase this handshake is actually in. The reporter is
    // created in DNS state, so the pre-connect window is already
    // attributed correctly without an explicit `enter` here.
    let reporter = req.phase_reporter.as_ref();

    // Closure that resolves the trust-backend attribution given the
    // handshake's current observable state. Called both in the success
    // path (to populate `KeOutcome.trust_backend`) and in every
    // post-build error path (to populate `KeFailure.trust_backend`),
    // so the same attribution logic produces the same answer for the
    // same chain whether the handshake succeeded or failed downstream.
    //
    // On non-Android the answer is fully determined at config-build
    // time. On Android the platform path is initially `Platform` and
    // upgrades to `PlatformWithHybridFallback` if and only if
    // `HybridVerifier::verify_server_cert` bumped its per-instance
    // counter past the snapshot we took above — which can only have
    // happened during the TLS handshake `write_all`/`flush` window
    // that completes before `read_to_end_capped` reads the first
    // KE record byte. That means a `KeFailure` raised by record
    // parsing or any later step correctly inherits the same
    // upgraded attribution that a successful handshake would have
    // recorded.
    let resolve_backend = || -> KeTrustBackend {
        #[cfg(target_os = "android")]
        {
            match (initial_backend, &build.hybrid, pre_fallback) {
                (KeTrustBackend::Platform, Some(h), Some(pre)) if h.fallback_count() > pre => {
                    KeTrustBackend::PlatformWithHybridFallback
                }
                (b, _, _) => b,
            }
        }
        #[cfg(not(target_os = "android"))]
        {
            initial_backend
        }
    };
    // Closure that attaches the resolved backend to a `KeError`. Used
    // at every `map_err` site below so post-build failures carry the
    // same attribution a successful handshake would have produced.
    let attribute = |error: KeError| -> KeFailure {
        KeFailure::with_backend_and_uninit_jni(
            error,
            Some(resolve_backend()),
            build.fallback_due_to_uninit_android_jni,
        )
    };

    let server_name = ServerName::try_from(req.host.as_str())
        .map_err(|_| KeError::InvalidServerName)
        .map_err(attribute)?;
    let server_name = server_name.to_owned();
    let mut conn = ClientConnection::new(build.config.clone(), server_name)
        .map_err(KeError::from)
        .map_err(attribute)?;

    let deadline = req.deadline.map(|at| Deadline::at(clock, at));
    let connected = connect_with_deadline_using(
        req.host.as_str(),
        req.port,
        deadline.as_ref(),
        req.dns_concurrency_cap,
        reporter,
        system_lookup,
    )
    .map_err(attribute)?;
    let ConnectedTcp {
        stream: tcp,
        dns_micros,
        connect_micros,
    } = connected;
    let ke_peer = tcp.peer_addr().ok();
    // Connect succeeded; the next blocking phase is the TLS handshake
    // (folded into the first `write_all`/`flush` under rustls' lazy
    // model). A waiter timing out from here on attributes to `Tls`.
    if let Some(r) = reporter {
        r.enter(KeTimeoutPhase::Tls);
    }
    #[cfg(target_os = "android")]
    let verifier_budget = build.hybrid.as_ref().map(|h| h.budget().clone());
    #[cfg(not(target_os = "android"))]
    let verifier_budget: Option<Arc<DeadlineBudget>> = None;

    if let Some(d) = deadline.as_ref() {
        let _remaining = d
            .apply_to_with_phase(&tcp, KeTimeoutPhase::Tls)
            .map_err(attribute)?;
        if let Some(budget) = &verifier_budget {
            budget.set_deadline_micros(d.at_micros());
        }
    }

    let mut tcp =
        DeadlineTransport::new(tcp, deadline.as_ref()).with_verifier_budget(verifier_budget);
    let request = build_request(&offered_aeads);
    // Time the TLS handshake + initial request write. In TLS 1.3,
    // rustls drives the ClientHello/ServerHello/Finished round-trip
    // lazily on the first `write_all`, so the wall-clock cost of the
    // handshake is folded into the write/flush window. The subsequent
    // record-read loop is timed separately so callers can attribute a
    // stalled record exchange to `KeRecordIo` rather than to TLS.
    let tls_started = Instant::now();
    let response = {
        let mut stream = Stream::new(&mut conn, &mut tcp);
        stream
            .write_all(&request)
            .map_err(|e| attribute(tls_stream_io_to_ke(stream.conn, e, req.crypto_policy)))?;
        stream
            .flush()
            .map_err(|e| attribute(tls_stream_io_to_ke(stream.conn, e, req.crypto_policy)))?;
        let tls_handshake_micros = tls_started.elapsed().as_micros() as i64;
        // Post-handshake ALPN verification (RFC 8915 §4). `flush()`
        // forces the TLS 1.3 handshake to completion under rustls'
        // lazy-handshake model, so by this point `alpn_protocol()`
        // reflects the server's actual selection. `rustls` raises
        // `Error::NoApplicationProtocol` during the handshake when
        // the server respects ALPN but has no protocol in common
        // with our offer; this check catches the *other* shape — a
        // server that completes the handshake without honouring our
        // `alpn_protocols = [ntske/1]` preference (either ignoring
        // ALPN entirely or selecting a different protocol). Without
        // this check, such a server's TLS payload would flow into
        // `read_to_end_capped` and the failure would surface as a
        // less-specific record-parse error.
        check_negotiated_alpn(stream.conn.alpn_protocol()).map_err(attribute)?;
        // TLS handshake + request write complete; the remaining blocking
        // work is the record-read loop. A waiter timing out from here on
        // attributes to `KeRecordIo`.
        if let Some(r) = reporter {
            r.enter(KeTimeoutPhase::KeRecordIo);
        }
        let record_started = Instant::now();
        let response = read_to_end_capped(&mut stream).map_err(attribute)?;
        let ke_record_io_micros = record_started.elapsed().as_micros() as i64;
        (response, tls_handshake_micros, ke_record_io_micros)
    };
    let (response, tls_handshake_micros, ke_record_io_micros) = response;

    let records = parse_message(&response)
        .map_err(KeError::from)
        .map_err(attribute)?;
    // Drop the decrypted KE response buffer immediately after record
    // parsing so `Zeroizing<Vec<u8>>` wipes the wire copy of the cookies
    // before key export, `close_notify`, or logging runs.
    drop(response);
    let partial = validate_response(&req.host, &offered_aeads, &records)
        .map_err(|e| attribute(strict_pq_aead_refusal(e, req.crypto_policy)))?;

    let key_len = aead_key_len(partial.aead_id).expect("validated above");
    let c2s_ctx = exporter_context(partial.aead_id, false);
    let s2c_ctx = exporter_context(partial.aead_id, true);
    // Wrap exporter outputs in `Zeroizing` immediately on receipt
    // from `export_keying_material` so the secret bytes are wiped
    // on `Drop` even if a downstream `?` short-circuits before the
    // `KeOutcome` is constructed. Without the wrap, an early return
    // between this point and the final `Ok(KeOutcome { ... })`
    // would leak the raw `Vec<u8>` allocation back to the heap with
    // the bytes still intact.
    let c2s_key = Zeroizing::new(
        conn.export_keying_material(vec![0u8; key_len], EXPORTER_LABEL, Some(&c2s_ctx))
            .map_err(KeError::from)
            .map_err(attribute)?,
    );
    let s2c_key = Zeroizing::new(
        conn.export_keying_material(vec![0u8; key_len], EXPORTER_LABEL, Some(&s2c_ctx))
            .map_err(KeError::from)
            .map_err(attribute)?,
    );

    let tls_key_exchange_group = conn
        .negotiated_key_exchange_group()
        .map(|kx| u16::from(kx.name()));
    let tls_cipher_suite = conn
        .negotiated_cipher_suite()
        .map(|cs| u16::from(cs.suite()));

    send_close_notify_best_effort(&mut conn, &mut tcp).map_err(attribute)?;

    let trust_backend = resolve_backend();

    // `ntp_host` / `ntp_port` are emitted as separate `key=value`
    // pairs rather than a combined `host:port` token because
    // `partial.ntpv4_host` can be an IPv6 literal (RFC 8915 §4.1.7
    // `Server` record carries a validated DNS name or IP literal), and
    // a flat `host:port` join makes the address-vs-port boundary
    // unparseable for log scrapers when the host itself contains
    // colons (e.g. `2001:db8::1` + port `4460`).
    log::info!(
        target: "nts::ke",
        "KE handshake ok: host={} aead_id={} cookies={} ntp_host={} ntp_port={} trust_backend={:?} tls_kx={:?} tls_cipher={:?}",
        req.host,
        partial.aead_id,
        partial.cookies.len(),
        partial.ntpv4_host,
        partial.ntpv4_port,
        trust_backend,
        tls_key_exchange_group,
        tls_cipher_suite,
    );

    Ok(KeOutcome {
        ntpv4_host: partial.ntpv4_host,
        ntpv4_port: partial.ntpv4_port,
        ntpv4_server_record: partial.ntpv4_server_record,
        ke_peer,
        aead_id: partial.aead_id,
        c2s_key,
        s2c_key,
        cookies: partial.cookies,
        warnings: partial.warnings,
        phase_timings: KePhaseTimings {
            dns_micros,
            connect_micros,
            tls_handshake_micros,
            ke_record_io_micros,
        },
        trust_backend,
        tls_key_exchange_group,
        tls_cipher_suite,
        fallback_due_to_uninit_android_jni: build.fallback_due_to_uninit_android_jni,
        peer_chain: conn
            .peer_certificates()
            .and_then(|chain| retain_chain(req, chain)),
    })
}

/// Open a TCP connection to `host:port`, bounded by `timeout`.
///
/// When `timeout` is `Some`, a single deadline is established before any
/// I/O begins and is shared by the DNS lookup *and* every per-address
/// `TcpStream::connect_timeout` attempt. The lookup runs through the
/// bounded resolver in [`crate::nts::dns`], which offloads the blocking
/// system call to a worker thread; this prevents a slow or blackholed
/// `getaddrinfo` from stretching the wall-clock cost beyond the
/// caller's budget. Once the deadline has elapsed, the next operation
/// yields a `TimedOut` `io::Error` which the `From<KeError> for
/// NtsError` mapping translates to `NtsError::Timeout` on the Dart
/// side. This replaces the prior plain `TcpStream::connect` call, whose
/// OS-default connect timeout could leave the FFI future hanging for
/// tens of seconds when TCP/4460 is blackholed.
///
/// When `timeout` is `None` (no caller deadline), falls through to
/// [`TcpStream::connect`] for parity with the previous behaviour.
#[cfg(test)]
fn connect_with_timeout(
    host: &str,
    port: u16,
    timeout: Option<Duration>,
) -> Result<ConnectedTcp, KeError> {
    connect_with_timeout_using(
        host,
        port,
        timeout,
        crate::nts::dns::DEFAULT_MAX_INFLIGHT_DNS_LOOKUPS,
        system_lookup,
    )
}

/// Test-friendly variant of [`connect_with_timeout`] that takes a
/// caller-supplied lookup closure. Production callers go through
/// [`connect_with_timeout`] which forwards [`system_lookup`]; the
/// `nts-6ka` slow-DNS regression test injects a closure that
/// `thread::sleep`s past the budget so the deadline path can be
/// exercised deterministically without standing up an adversarial
/// nameserver. Behaviour is otherwise identical to
/// [`connect_with_timeout`].
#[cfg(test)]
fn connect_with_timeout_using<F>(
    host: &str,
    port: u16,
    timeout: Option<Duration>,
    dns_concurrency_cap: usize,
    lookup: F,
) -> Result<ConnectedTcp, KeError>
where
    F: FnOnce(&str, u16) -> std::io::Result<Vec<SocketAddr>> + Send + 'static,
{
    let clock = SequentialReader::bind();
    let deadline = timeout
        .map(|total| Deadline::new(&clock, total))
        .transpose()?;
    connect_with_deadline_using(
        host,
        port,
        deadline.as_ref(),
        dns_concurrency_cap,
        None,
        lookup,
    )
}

/// Core connect helper bounded by an optional [`Deadline`]. When
/// `deadline` is `Some`, the same instant bounds the DNS lookup *and*
/// every per-`SocketAddr` `TcpStream::connect_timeout` attempt, so the
/// total wall-clock cost cannot exceed the caller's original budget;
/// [`connect_resolved`] splits what is left across the addresses.
/// When `deadline` is `None`, falls through to a plain
/// [`TcpStream::connect`] for parity with callers that explicitly opted
/// out of timeout enforcement.
///
/// Pulled out as a standalone helper so [`perform_handshake`] can build
/// its [`Deadline`] once at the top and thread the same instance
/// through both this connect step and the subsequent socket-timeout
/// refreshes during TLS I/O — the previous duration-per-phase API
/// allowed each phase to consume up to the whole budget in isolation.
///
/// Returns the connected `TcpStream` together with the wall-clock time
/// spent inside DNS resolution and the per-address connect loop, so
/// [`perform_handshake`] can populate
/// [`KeOutcome::phase_timings`] without re-instrumenting each call
/// site. When `deadline` is `None` (unbounded path) both fields are
/// reported as `0` since the unbounded `TcpStream::connect` does its
/// own internal lookup that is not separately measurable.
///
/// `reporter`, when `Some`, advances to the `Connect` milestone once
/// DNS resolution completes so a singleflight waiter can distinguish a
/// leader stuck in DNS from one stuck in the per-address connect loop.
fn connect_with_deadline_using<F>(
    host: &str,
    port: u16,
    deadline: Option<&Deadline<'_>>,
    dns_concurrency_cap: usize,
    reporter: Option<&PhaseReporter>,
    lookup: F,
) -> Result<ConnectedTcp, KeError>
where
    F: FnOnce(&str, u16) -> std::io::Result<Vec<SocketAddr>> + Send + 'static,
{
    let Some(deadline) = deadline else {
        // Unbounded path: a single blocking `connect` that does its own
        // internal lookup we cannot split. Best-effort advance to
        // `Connect` so a waiter (in the unlikely event one is parked on
        // an unbounded leader) is not pinned at the DNS default.
        if let Some(r) = reporter {
            r.enter(KeTimeoutPhase::Connect);
        }
        let stream = TcpStream::connect((host, port))?;
        return Ok(ConnectedTcp {
            stream,
            dns_micros: 0,
            connect_micros: 0,
        });
    };
    deadline.check_or_timeout(KeTimeoutPhase::DnsTimeout)?;
    // Bound the resolver by the live remaining budget rather than the
    // caller's original duration. A stalled getaddrinfo would otherwise
    // consume the entire budget before the first connect attempt could
    // even start.
    let dns_started = Instant::now();
    let pending =
        resolve_with_global(host, port, dns_concurrency_cap, lookup).map_err(dns_error_to_ke)?;
    let addrs = pending
        .wait(deadline.check_or_timeout(KeTimeoutPhase::DnsTimeout)?)
        .map_err(dns_error_to_ke)?;
    let dns_micros = dns_started.elapsed().as_micros() as i64;
    // DNS resolved; entering the per-address connect loop. A waiter
    // timing out from here on attributes to `Connect` rather than the
    // DNS default.
    if let Some(r) = reporter {
        r.enter(KeTimeoutPhase::Connect);
    }
    let connect_started = Instant::now();
    let stream = connect_resolved(host, port, addrs, deadline, TcpStream::connect_timeout)?;
    let connect_micros = connect_started.elapsed().as_micros() as i64;
    Ok(ConnectedTcp {
        stream,
        dns_micros,
        connect_micros,
    })
}

/// Connect to the first of `addrs` that accepts, within `deadline`.
///
/// Addresses are tried one at a time in [`interleave_families`] order,
/// and each attempt gets an equal share of the time left
/// (`remaining / addresses_left`) rather than all of it. An address
/// that never answers — typically IPv6 on a path that drops it — can
/// then use at most its share before the other family is tried; the
/// last attempt gets everything that remains, so the deadline is
/// still the only bound on the total.
///
/// `connect` is [`TcpStream::connect_timeout`] in production; the
/// tests inject a fake so a dead address can be simulated without
/// depending on how the host's network treats an unroutable one.
fn connect_resolved<C>(
    host: &str,
    port: u16,
    addrs: Vec<SocketAddr>,
    deadline: &Deadline<'_>,
    mut connect: C,
) -> Result<TcpStream, KeError>
where
    C: FnMut(&SocketAddr, Duration) -> std::io::Result<TcpStream>,
{
    let addrs = interleave_families(addrs);
    let mut last_err: Option<std::io::Error> = None;
    for (tried, addr) in addrs.iter().enumerate() {
        let remaining = deadline.check_or_timeout(KeTimeoutPhase::Connect)?;
        let left = u32::try_from(addrs.len() - tried).unwrap_or(u32::MAX);
        let share = remaining / left;
        // `connect_timeout` rejects a zero duration; a sub-nanosecond
        // share only happens on a budget that is about to expire.
        let attempt = if share.is_zero() { remaining } else { share };
        match connect(addr, attempt) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(connect_error_to_ke(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            format!("no addresses resolved for {host}:{port}"),
        )
    })))
}

/// Reorder `addrs` so IPv6 and IPv4 alternate, starting with the
/// family of the first address and keeping the resolver's order within
/// each family (RFC 8305 §4). With the resolver's usual IPv6-first
/// order, a dead IPv6 path then costs one attempt before IPv4 is tried
/// rather than one attempt per IPv6 address.
fn interleave_families(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let Some(first_is_v6) = addrs.first().map(SocketAddr::is_ipv6) else {
        return addrs;
    };
    let (first_family, other_family): (Vec<SocketAddr>, Vec<SocketAddr>) =
        addrs.into_iter().partition(|a| a.is_ipv6() == first_is_v6);
    let mut out = Vec::with_capacity(first_family.len() + other_family.len());
    let mut first_family = first_family.into_iter();
    let mut other_family = other_family.into_iter();
    loop {
        let (a, b) = (first_family.next(), other_family.next());
        if a.is_none() && b.is_none() {
            break;
        }
        out.extend(a);
        out.extend(b);
    }
    out
}

/// One rustls stream call can perform several partial reads and writes.
/// Refresh below rustls, including during handshake and close_notify.
///
/// rustls's `Stream::write` discards the error of the transport write it
/// attempts after buffering application data, and a strict clock fault
/// retires the reader's generation, so the next operation would read
/// `GenerationChanged` rather than the fault that caused it. The first
/// fault is therefore kept and returned again by every later operation.
struct DeadlineTransport<'a> {
    tcp: TcpStream,
    deadline: Option<&'a Deadline<'a>>,
    verifier_budget: Option<Arc<DeadlineBudget>>,
    fault: Option<(ClockFault, i64)>,
}

impl<'a> DeadlineTransport<'a> {
    fn new(tcp: TcpStream, deadline: Option<&'a Deadline<'a>>) -> Self {
        Self {
            tcp,
            deadline,
            verifier_budget: None,
            fault: None,
        }
    }

    fn with_verifier_budget(mut self, verifier_budget: Option<Arc<DeadlineBudget>>) -> Self {
        self.verifier_budget = verifier_budget;
        self
    }

    fn record_clock_error(&mut self, e: std::io::Error) -> std::io::Error {
        match e.downcast::<KeError>() {
            Ok(KeError::ClockFault { fault, generation }) => {
                self.fault = Some((fault, generation));
                std::io::Error::other(KeError::ClockFault { fault, generation })
            }
            Ok(other) => std::io::Error::other(other),
            Err(e) => e,
        }
    }

    fn arm(&mut self) -> std::io::Result<()> {
        if let Some((fault, generation)) = self.fault {
            return Err(std::io::Error::other(KeError::ClockFault {
                fault,
                generation,
            }));
        }
        let Some(d) = self.deadline else {
            return Ok(());
        };
        match d.apply_to(&self.tcp) {
            Ok(_remaining) => {
                if let Some(budget) = &self.verifier_budget {
                    budget.set_deadline_micros(d.at_micros());
                }
                Ok(())
            }
            Err(e) => {
                if e.kind() == std::io::ErrorKind::TimedOut {
                    if let Some(budget) = &self.verifier_budget {
                        budget.mark_expired();
                    }
                }
                Err(self.record_clock_error(e))
            }
        }
    }

    /// Re-check the strict deadline right after a TCP read completes so a
    /// clock fault or expiry observed while waiting for the server's TLS
    /// Certificate flight surfaces immediately before `rustls` invokes
    /// `ServerCertVerifier::verify_server_cert`. The shared verifier budget
    /// carries the absolute `CLOCK_BOOTTIME` endpoint so preemption or device
    /// suspend before Kotlin entry is never credited back.
    fn refresh_verifier_budget_after_read(&mut self) -> std::io::Result<()> {
        let (Some(d), Some(budget)) = (self.deadline, &self.verifier_budget) else {
            return Ok(());
        };
        let remaining = match d.remaining() {
            Ok(rem) => rem,
            Err(KeError::ClockFault { fault, generation }) => {
                self.fault = Some((fault, generation));
                return Err(std::io::Error::other(KeError::ClockFault {
                    fault,
                    generation,
                }));
            }
            Err(other) => return Err(std::io::Error::other(other)),
        };
        if remaining.is_zero() {
            budget.mark_expired();
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "NTS-KE deadline elapsed",
            ));
        }
        budget.set_deadline_micros(d.at_micros());
        Ok(())
    }
}

impl Read for DeadlineTransport<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.arm()?;
        let n = self.tcp.read(buf)?;
        self.refresh_verifier_budget_after_read()?;
        Ok(n)
    }
}

impl Write for DeadlineTransport<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.arm()?;
        self.tcp.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.arm()?;
        self.tcp.flush()
    }
}

/// Send `close_notify` after the handshake has produced its keys.
///
/// Delivery is best effort: the server has already answered, so an I/O
/// error here (a reset, a broken pipe, an expired budget) says nothing
/// about the handshake and is dropped. A strict clock fault is different.
/// [`DeadlineTransport`] re-reads the clock to arm this write, and a fault
/// there is a typed [`KeError::ClockFault`] wrapped in an `io::Error`;
/// dropping it would let the handshake report success and surface the same
/// fault later as an unattributed generation change when the session is
/// installed. It is returned instead.
fn send_close_notify_best_effort(
    conn: &mut ClientConnection,
    tcp: &mut DeadlineTransport<'_>,
) -> Result<(), KeError> {
    conn.send_close_notify();
    match Stream::new(conn, tcp).flush() {
        Err(e) => match e.downcast::<KeError>() {
            Ok(fault @ KeError::ClockFault { .. }) => Err(fault),
            _ => Ok(()),
        },
        Ok(()) => Ok(()),
    }
}

/// Read an NTS-KE response until End of Message, clean TLS EOF, or the cap.
///
/// RFC 8915 §4 specifies that NTS-KE messages are self-delimiting via the
/// End of Message record (§4.1.1). Stopping as soon as a complete End of
/// Message record has been read lets handshakes succeed promptly even if a
/// server keeps the TLS session open after sending End of Message or closes
/// TCP without sending TLS `close_notify`. Any trailing bytes already
/// received in the same read remain in the returned buffer so
/// [`parse_message`] still rejects them with `BodyLengthMismatch`.
///
/// A `WouldBlock` from the underlying TCP socket is mapped to
/// `KeError::PhaseTimeout(KeRecordIo)` so callers can attribute the
/// failure to the record-read phase rather than to a generic
/// `Network` error. [`DeadlineTransport`] checks the deadline before each
/// socket operation, even when a single `stream.read` spans several TLS
/// fragments.
///
/// The accumulator is allocated once at [`NTS_KE_READ_BUDGET`] (64 KiB)
/// inside [`Zeroizing`] so it never reallocates while growing and wipes
/// every decrypted cookie byte on drop across both success and error paths;
/// the 4 KiB stack read chunk is likewise wrapped in [`Zeroizing`]. The
/// streaming loop is factored into [`read_ke_message_capped`] and the cap
/// guard into [`next_chunk_within_budget`] for unit-test access without a
/// TLS stream.
fn read_to_end_capped(
    stream: &mut Stream<'_, ClientConnection, DeadlineTransport<'_>>,
) -> Result<Zeroizing<Vec<u8>>, KeError> {
    read_ke_message_capped(stream, NTS_KE_READ_BUDGET)
}

/// Framing-aware streaming reader extracted from [`read_to_end_capped`].
///
/// Allocates `Zeroizing::new(Vec::with_capacity(cap))` once up front and
/// refuses any chunk whose post-append length would exceed `cap` via
/// [`next_chunk_within_budget`], guaranteeing zero reallocation copies of
/// decrypted cookie bytes. Stops immediately once [`advance_ke_framing`]
/// observes a complete `EndOfMessage` record, or on clean EOF (`Ok(0)`).
fn read_ke_message_capped<R: Read>(
    reader: &mut R,
    cap: usize,
) -> Result<Zeroizing<Vec<u8>>, KeError> {
    let mut buf = Zeroizing::new(Vec::with_capacity(cap));
    let mut chunk = Zeroizing::new([0u8; 4096]);
    let mut scan_cursor = 0usize;
    loop {
        match reader.read(&mut chunk[..]) {
            Ok(0) => return Ok(buf),
            Ok(n) => {
                next_chunk_within_budget(buf.len(), n, cap)?;
                buf.extend_from_slice(&chunk[..n]);
                if advance_ke_framing(&buf, &mut scan_cursor) {
                    return Ok(buf);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(phase_io_to_ke(e, KeTimeoutPhase::KeRecordIo)),
        }
    }
}

/// Advance `scan_cursor` across every complete NTS-KE record now present in
/// `buf`, returning `true` once a complete `EndOfMessage` record
/// (RFC 8915 §4.1.1, record type `0`) has been framed.
///
/// Records are walked by their 4-octet `(flags+type, body_len)` headers so
/// `0x8000_0000` bytes inside another record's body (such as a `NewCookie`)
/// cannot trigger early termination. A non-empty `EndOfMessage` record is
/// still surfaced to [`parse_message`] once its declared body bytes arrive
/// (yielding `CodecError::NonEmptyEndOfMessage`), and any bytes already
/// buffered after `EndOfMessage` in the same read remain in `buf` for
/// [`parse_message`] to reject with `CodecError::BodyLengthMismatch`.
fn advance_ke_framing(buf: &[u8], scan_cursor: &mut usize) -> bool {
    while buf.len() - *scan_cursor >= 4 {
        let cursor = *scan_cursor;
        let header = u16::from_be_bytes([buf[cursor], buf[cursor + 1]]);
        let body_len = u16::from_be_bytes([buf[cursor + 2], buf[cursor + 3]]) as usize;
        let Some(record_end) = cursor.checked_add(4).and_then(|n| n.checked_add(body_len)) else {
            return false;
        };
        if record_end > buf.len() {
            return false;
        }
        *scan_cursor = record_end;
        if (header & 0x7FFF) == record_type::END_OF_MESSAGE {
            return true;
        }
    }
    false
}

/// Pure cap-budget decision extracted from [`read_to_end_capped`] so
/// the streaming-budget guard can be exercised by a unit test without
/// standing up a TLS stream. Returns `Ok(())` if appending `n` more
/// bytes to a buffer of length `buf_len` would keep the total at or
/// below `cap`; returns [`KeError::ResponseTooLarge`] otherwise, with
/// `received` set to the would-be post-append length so the caller
/// (and the operator looking at logs) can see how far over the budget
/// the offending read pushed the accumulator.
fn next_chunk_within_budget(buf_len: usize, n: usize, cap: usize) -> Result<(), KeError> {
    let received = buf_len.saturating_add(n);
    if received > cap {
        Err(KeError::ResponseTooLarge { received, cap })
    } else {
        Ok(())
    }
}

/// Pure ALPN-verification decision extracted from [`perform_handshake`]
/// so the post-handshake check can be exercised by a unit test
/// without standing up a TLS handshake. Returns `Ok(())` if the
/// server selected the `ntske/1` ALPN protocol identifier required by
/// RFC 8915 §4; returns [`KeError::AlpnMismatch`] otherwise, with
/// `negotiated` populated from the server's actual selection (either
/// `None` for "no ALPN extension at all" or `Some(bytes)` for "ALPN
/// negotiated but to a different protocol"). The byte payload is
/// owned (`Vec<u8>`) so the error variant survives past the
/// `ClientConnection`'s lifetime.
fn check_negotiated_alpn(actual: Option<&[u8]>) -> Result<(), KeError> {
    if actual == Some(ALPN_NTSKE) {
        Ok(())
    } else {
        Err(KeError::AlpnMismatch {
            negotiated: actual.map(<[u8]>::to_vec),
        })
    }
}

// Compile-time pin that the trust/timeout enums implement `Hash`.
// See the matching pin in `super::records` for rationale, including
// the `_`-prefix-vs-`#[expect]` choice for the const name.
const _ASSERT_HASH_DERIVES: fn() = || {
    fn requires_hash<T: std::hash::Hash>() {}
    requires_hash::<KeTrustMode>();
    requires_hash::<KeTrustBackend>();
    requires_hash::<KeTimeoutPhase>();
};

#[cfg(test)]
pub(crate) mod tests;
