//! Android-only hybrid TLS server-cert verifier.
//!
//! Wraps Android's Conscrypt-backed [`AndroidPlatformVerifier`] so that the
//! system trust store (and any user / MDM-installed roots) remains the primary
//! source of truth for chain validation and revocation checking.
//!
//! # Why
//!
//! On Android, CRLs are served over cleartext HTTP. The companion AAR's
//! merged `network_security_config.xml` permits the CCADB CRL hosts it knows,
//! so the Conscrypt CRL check normally succeeds in tens of milliseconds
//! without touching OpenJDK's `X509Factory.intern(X509CRL)` lock. It can still
//! fail to retrieve a CRL when the host app supplies its own
//! `android:networkSecurityConfig` without those hosts, or when a CRL endpoint
//! returns an error before the call deadline.
//!
//! Because [`AndroidPlatformVerifier`] distinguishes confirmed revocation from
//! an unavailable revocation check and from a deadline timeout:
//!
//! - **Confirmed revocation** ([`CertificateError::Revoked`]: listed in a
//!   verified CRL, reported revoked by OCSP, or carrying an invalid/stale
//!   stapled OCSP response) is **always final** in both `PlatformWithFallback`
//!   and `PlatformOnly`.
//! - **Deadline expiry** ([`VerifierTimedOut`]) is **always final** in both
//!   modes and surfaces as `KeError::PhaseTimeout(KeTimeoutPhase::Tls)`
//!   (`NtsError.timeout(phase: TimeoutPhase.tls)`).
//! - **Revocation unavailable before deadline** ([`RevocationUnavailableError`])
//!   propagates verbatim under [`KeTrustMode::PlatformOnly`] (fail closed) and
//!   retries against [`webpki_roots::TLS_SERVER_ROOTS`] under
//!   [`KeTrustMode::PlatformWithFallback`], logging at `WARN` and attributing
//!   `TrustBackend::PlatformWithHybridFallback` if the fallback accepts.
//!
//! An attacker who can immediately refuse or break the CRL download (without
//! triggering a timeout) can still cause [`KeTrustMode::PlatformWithFallback`]
//! to fall back to `webpki-roots`, which does not check revocation.
//! [`KeTrustMode::PlatformOnly`] closes that gap.
//!
//! Every other failure category (`Expired`, `NotValidYet`, `UnknownIssuer`,
//! `NotValidForName`, `BadEncoding`, `EkuError`, …) indicates a bad chain and
//! propagates verbatim in both modes.
//!
//! # Defence-in-depth: post-bootstrap JNI availability failures
//!
//! Bootstrap (`PlatformInit.nativeInit`) eagerly resolves
//! `com.nllewellyn.nts.AndroidCertVerifier` and checks `isAvailable()`, so a
//! stripped class or unavailable `AndroidCAStore` is caught at bootstrap and
//! handled via the build-time path (`TrustBackend::WebpkiRoots` under
//! [`KeTrustMode::PlatformWithFallback`], or
//! `NtsError::TrustBackendUnavailable` under [`KeTrustMode::PlatformOnly`]).
//!
//! If invoking `verifyCertificateChain` over JNI later fails with a bridge or
//! linkage error after bootstrap (for example, R8 kept the class shell while
//! stripping the method, or a JNI attachment/linkage error occurs),
//! [`AndroidPlatformVerifier`] surfaces an `Error::General` carrying
//! [`NATIVE_VERIFIER_JNI_MARKER`]. Under [`KeTrustMode::PlatformWithFallback`]
//! this verifier retries against `webpki-roots` rather than failing every
//! NTS-KE handshake; under [`KeTrustMode::PlatformOnly`] it propagates
//! verbatim. Java exceptions thrown inside the verifier are excluded from
//! [`NATIVE_VERIFIER_JNI_MARKER`] and fail closed in both modes.
//!
//! [`AndroidPlatformVerifier`]: crate::android_init::AndroidPlatformVerifier

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
#[cfg(any(target_os = "android", test))]
use rustls::OtherError;
use rustls::{
    CertificateError, DigitallySignedStruct, Error, PeerIncompatible, RootCertStore,
    SignatureScheme,
};

#[cfg(not(target_os = "android"))]
use rustls_platform_verifier::Verifier as PlatformVerifier;

use crate::nts::ke::KeTrustMode;
use crate::nts::trust_state::TRUST_STATE;

/// Substring uniquely identifying the `Error::General` variant raised when
/// invoking the Android JNI verifier glue fails. Narrowly scoped so unrelated
/// `Error::General` failures still propagate without falling back.
pub(crate) const NATIVE_VERIFIER_JNI_MARKER: &str = "failed to call native verifier";

/// Sentinel error returned inside `rustls::Error::Other(OtherError)` when
/// Android's deadline-bounded platform certificate check runs out of time.
///
/// `ke.rs::phase_io_to_ke` downcasts `Error::Other` for this exact type and
/// translates it into `KeError::PhaseTimeout(KeTimeoutPhase::Tls)`
/// (`NtsError::Timeout(TimeoutPhase::Tls)`). [`HybridVerifier`] never retries
/// it against `webpki-roots`.
#[derive(Debug)]
pub(crate) struct VerifierTimedOut;

impl std::fmt::Display for VerifierTimedOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("platform certificate verification timed out")
    }
}

impl std::error::Error for VerifierTimedOut {}

/// Typed error returned inside
/// `rustls::Error::InvalidCertificate(CertificateError::Other(OtherError))`
/// when Android's revocation check could not obtain a valid CRL or OCSP
/// answer before the call deadline (for example, cleartext HTTP blocked by
/// `android:networkSecurityConfig`, HTTP 4xx/5xx, CRL size cap exceeded, or
/// invalid/expired CRL).
///
/// Distinct from [`CertificateError::Revoked`] (confirmed revocation or bad
/// stapled OCSP, which is always final) and [`VerifierTimedOut`] (deadline
/// expiry, which maps to `TimeoutPhase::Tls`).
#[derive(Debug)]
pub(crate) struct RevocationUnavailableError(pub(crate) String);

impl std::fmt::Display for RevocationUnavailableError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "revocation status could not be checked: {}", self.0)
    }
}

impl std::error::Error for RevocationUnavailableError {}

/// An EKU extension was invalid for TLS server authentication.
#[derive(Debug)]
pub(crate) struct EkuError;

impl std::fmt::Display for EkuError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("certificate had invalid extensions")
    }
}

impl std::error::Error for EkuError {}

/// Sentinel stored in [`DeadlineBudget`] (and passed across JNI) when the
/// caller opted out of a deadline (`req.deadline = None`). The Kotlin side
/// still applies its internal 15 s safety cap from entry.
pub(crate) const DEADLINE_UNBOUNDED_MS: i64 = -1;

/// Sentinel stored in [`DeadlineBudget`] (and passed across JNI) when the
/// caller's deadline has already elapsed; verification fails immediately with
/// [`VerifierTimedOut`].
pub(crate) const DEADLINE_EXPIRED_MS: i64 = -2;

/// Absolute suspend-inclusive (`CLOCK_BOOTTIME`) deadline in milliseconds
/// shared between `ke.rs::DeadlineTransport` and Android's certificate
/// verifier.
///
/// Passing the absolute `CLOCK_BOOTTIME` expiry rather than a frozen
/// remaining duration ensures preemption or device suspend between the TCP
/// read and Kotlin entry is never credited back to verification: Android's
/// `SystemClock.elapsedRealtime()` reads the same `CLOCK_BOOTTIME` clock in
/// milliseconds.
///
/// Encoding:
/// - `>= 0`: absolute `CLOCK_BOOTTIME` expiry timestamp in milliseconds
///   (floored from `BootInstant::micros()`, never extending past the original
///   deadline).
/// - [`DEADLINE_UNBOUNDED_MS`] (`-1`): caller opted out of a deadline; the
///   Kotlin side applies its 15 s safety cap from entry.
/// - [`DEADLINE_EXPIRED_MS`] (`-2`): deadline has already elapsed;
///   verification fails immediately with [`VerifierTimedOut`].
#[derive(Debug)]
pub(crate) struct DeadlineBudget(AtomicI64);

impl DeadlineBudget {
    pub(crate) fn unbounded() -> Self {
        Self(AtomicI64::new(DEADLINE_UNBOUNDED_MS))
    }

    pub(crate) fn set_deadline_micros(&self, deadline_micros: i64) {
        let encoded = if deadline_micros < 0 {
            DEADLINE_EXPIRED_MS
        } else {
            deadline_micros / 1_000
        };
        self.0.store(encoded, Ordering::Release);
    }

    pub(crate) fn mark_expired(&self) {
        self.0.store(DEADLINE_EXPIRED_MS, Ordering::Release);
    }

    #[cfg(any(target_os = "android", test))]
    pub(crate) fn deadline_boottime_ms(&self) -> i64 {
        self.0.load(Ordering::Acquire)
    }
}

/// Returns `true` only when `err` represents a JNI bridge or symbol
/// availability failure (missing/unlinked class or method, detached/unavailable
/// JVM, or unsupported JNI version). Java exceptions thrown while running
/// `AndroidCertVerifier` (`JavaException`, `ExceptionInInitializer`,
/// `CaughtJavaException`), null return values, and argument/type mismatches
/// return `false` so they fail closed without triggering [`HybridVerifier`]'s
/// `webpki-roots` fallback.
///
/// Compiled on Android and host tests (`#[cfg(any(target_os = "android", test))]`)
/// so the host Rust test suite and coverage gate execute these classifications
/// directly.
#[cfg(any(target_os = "android", test))]
pub(crate) fn is_jni_availability_error(err: &jni::errors::Error) -> bool {
    use jni::errors::{Error as JniErr, JniError};
    matches!(
        err,
        JniErr::UninitializedJavaVM
            | JniErr::ClassNotFound { .. }
            | JniErr::NoClassDefFound { .. }
            | JniErr::ClassFormatError
            | JniErr::ClassCircularityError
            | JniErr::LinkageError { .. }
            | JniErr::MethodNotFound { .. }
            | JniErr::NoSuchMethod(_)
            | JniErr::FieldNotFound { .. }
            | JniErr::EnvMethodNotFound(_)
            | JniErr::UnsupportedVersion
            | JniErr::JniCall(JniError::ThreadDetached | JniError::WrongVersion)
    )
}

/// Maps a JNI error from calling `AndroidCertVerifier` to a `rustls::Error`,
/// attaching [`NATIVE_VERIFIER_JNI_MARKER`] only for availability/linkage
/// failures so Java exceptions fail closed in both trust modes.
#[cfg(any(target_os = "android", test))]
pub(crate) fn map_bridge_jni_error(err: jni::errors::Error) -> Error {
    if is_jni_availability_error(&err) {
        Error::General(format!("{NATIVE_VERIFIER_JNI_MARKER}: {err}"))
    } else {
        Error::General(format!("Android certificate verifier failed: {err}"))
    }
}

/// Parses the `"<code>"` / `"<code>:<diagnostic>"` result returned by
/// `com.nllewellyn.nts.AndroidCertVerifier.verifyCertificateChain` into the
/// matching `rustls` verdict.
///
/// Compiled unconditionally so host unit tests pin every status code without
/// needing an Android JVM.
#[cfg(any(target_os = "android", test))]
pub(crate) fn parse_android_verifier_response(raw: &str) -> Result<ServerCertVerified, Error> {
    let (code_str, detail) = match raw.split_once(':') {
        Some((code, msg)) => (code, Some(msg)),
        None => (raw, None),
    };
    let code: i32 = code_str.parse().map_err(|_| {
        Error::General(format!(
            "unexpected Android verifier response code: {code_str}"
        ))
    })?;
    match code {
        0 => Ok(ServerCertVerified::assertion()),
        1 => Err(Error::General(
            detail
                .unwrap_or("No system trust stores available")
                .to_owned(),
        )),
        2 => Err(Error::InvalidCertificate(CertificateError::Expired)),
        3 => Err(Error::InvalidCertificate(CertificateError::NotValidYet)),
        4 => {
            if let Some(msg) = detail {
                log::warn!(target: "nts::android", "certificate was not trusted: {msg}");
            }
            Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
        }
        5 => {
            if let Some(msg) = detail {
                log::warn!(target: "nts::android", "certificate was revoked: {msg}");
            }
            Err(Error::InvalidCertificate(CertificateError::Revoked))
        }
        6 => Err(Error::InvalidCertificate(CertificateError::BadEncoding)),
        7 => Err(Error::InvalidCertificate(CertificateError::Other(
            OtherError(Arc::new(EkuError)),
        ))),
        8 => Err(Error::InvalidCertificate(CertificateError::Other(
            OtherError(Arc::new(RevocationUnavailableError(
                detail.unwrap_or("revocation status unavailable").to_owned(),
            ))),
        ))),
        9 => Err(Error::Other(OtherError(Arc::new(VerifierTimedOut)))),
        other => Err(Error::General(format!(
            "unknown Android verifier status code: {other}"
        ))),
    }
}

/// Platform-first verifier with a `webpki-roots` safety net for chains whose
/// revocation check could not complete before the deadline (or whose JNI call
/// failed with a bridge availability error after bootstrap).
///
/// Construction is cheap: the `webpki-roots` trust-anchor set is parsed lazily
/// only on the first eligible fallback (see [`HybridVerifier::fallback`]).
/// Each [`HybridVerifier`] instance is strictly **single-handshake scoped**
/// (constructed fresh per `ClientConfig` inside `ke::perform_handshake` and
/// never cached or shared across concurrent handshakes), because both
/// `fallback_count` and `budget` track per-handshake state.
///
/// The per-chain fallback arms are gated by [`KeTrustMode`] passed at
/// construction time. [`KeTrustMode::PlatformWithFallback`] allows them for
/// [`RevocationUnavailableError`] and [`NATIVE_VERIFIER_JNI_MARKER`];
/// [`KeTrustMode::PlatformOnly`] suppresses both fallback arms and propagates
/// every platform error verbatim. Confirmed [`CertificateError::Revoked`] and
/// [`VerifierTimedOut`] are final in both modes.
#[derive(Debug)]
pub struct HybridVerifier {
    platform: Arc<dyn ServerCertVerifier>,
    /// Lazily built; the parsing cost of the bundled trust-anchor set is
    /// paid once, only on the first eligible fallback we actually see in the
    /// wild. Typed as `dyn ServerCertVerifier` so unit tests can pre-populate
    /// the `OnceLock` with a fake fallback via
    /// [`Self::with_platform_and_fallback`] without standing up a real
    /// `webpki-roots`-backed chain.
    fallback: OnceLock<Arc<dyn ServerCertVerifier>>,
    /// Per-instance count of `verify_server_cert` calls in which the
    /// `webpki-roots` fallback overrode a platform verdict. Read by
    /// `crate::nts::ke::perform_handshake` after the TLS handshake
    /// completes so the per-handshake `KeOutcome::trust_backend` can
    /// distinguish `Platform` from `PlatformWithHybridFallback` even
    /// though both run through the same `ServerCertVerifier`. The
    /// process-global counter in [`TRUST_STATE`] is bumped in
    /// lockstep so [`crate::api::nts::nts_trust_status`] sees the
    /// same fallback as a deployment-wide signal.
    fallback_count: AtomicU64,
    /// Trust-anchor policy for this verifier instance. Gates both
    /// per-chain fallback arms in [`Self::verify_server_cert`].
    trust_mode: KeTrustMode,
    /// Explicit provider passed to the lazy `WebPkiServerVerifier`
    /// fallback so it never falls back to a host-installed default
    /// `CryptoProvider`.
    crypto_provider: Arc<CryptoProvider>,
    /// Live remaining handshake budget shared with `ke.rs::DeadlineTransport`
    /// so Android revocation checks stay within the call deadline.
    budget: Arc<DeadlineBudget>,
}

impl HybridVerifier {
    /// Returns a new `HybridVerifier` gated by the provided `trust_mode`.
    ///
    /// Callers should typically obtain the `crypto_provider` from the
    /// same [`rustls::ConfigBuilder`] used to construct the
    /// `ClientConfig` (see `crate::nts::ke` for the Android and
    /// non-Android assembly patterns).
    pub fn new(
        trust_mode: KeTrustMode,
        crypto_provider: Arc<CryptoProvider>,
    ) -> Result<Self, Error> {
        let budget = Arc::new(DeadlineBudget::unbounded());
        #[cfg(target_os = "android")]
        let platform: Arc<dyn ServerCertVerifier> =
            Arc::new(crate::android_init::AndroidPlatformVerifier::new(
                crypto_provider.clone(),
                budget.clone(),
            ));
        #[cfg(not(target_os = "android"))]
        let platform: Arc<dyn ServerCertVerifier> =
            Arc::new(PlatformVerifier::new(crypto_provider.clone())?);
        Ok(Self {
            platform,
            fallback: OnceLock::new(),
            fallback_count: AtomicU64::new(0),
            trust_mode,
            crypto_provider,
            budget,
        })
    }

    /// Test-only constructor that injects a fake [`ServerCertVerifier`]
    /// in place of the real platform verifier.
    #[cfg(test)]
    pub(crate) fn with_platform(
        trust_mode: KeTrustMode,
        platform: Arc<dyn ServerCertVerifier>,
    ) -> Self {
        Self {
            platform,
            fallback: OnceLock::new(),
            fallback_count: AtomicU64::new(0),
            trust_mode,
            crypto_provider: crate::nts::ke::nts_crypto_provider(),
            budget: Arc::new(DeadlineBudget::unbounded()),
        }
    }

    /// Test-only constructor that injects both a fake platform
    /// verifier *and* a pre-populated fake fallback.
    #[cfg(test)]
    pub(crate) fn with_platform_and_fallback(
        trust_mode: KeTrustMode,
        platform: Arc<dyn ServerCertVerifier>,
        fallback: Arc<dyn ServerCertVerifier>,
    ) -> Self {
        let fallback_lock = OnceLock::new();
        fallback_lock
            .set(fallback)
            .expect("fresh OnceLock cannot already be set");
        Self {
            platform,
            fallback: fallback_lock,
            fallback_count: AtomicU64::new(0),
            trust_mode,
            crypto_provider: crate::nts::ke::nts_crypto_provider(),
            budget: Arc::new(DeadlineBudget::unbounded()),
        }
    }

    /// Shared remaining-budget handle updated by `ke.rs::DeadlineTransport`
    /// so Android revocation fetches honour the handshake's global deadline.
    #[cfg(any(target_os = "android", test))]
    pub(crate) fn budget(&self) -> &Arc<DeadlineBudget> {
        &self.budget
    }

    /// Snapshot the per-instance fallback counter. `perform_handshake`
    /// samples this before-and-after to detect a hybrid-fallback
    /// firing on this specific handshake.
    pub fn fallback_count(&self) -> u64 {
        self.fallback_count.load(Ordering::Relaxed)
    }

    /// Test-only accessor returning the lazily-initialized fallback
    /// verifier's `supported_verify_schemes()`, or `None` if `fallback()`
    /// has not been initialized yet.
    #[cfg(test)]
    pub(crate) fn fallback_verify_schemes(&self) -> Option<Vec<SignatureScheme>> {
        self.fallback.get().map(|v| v.supported_verify_schemes())
    }

    fn record_fallback(&self) {
        self.fallback_count.fetch_add(1, Ordering::Relaxed);
        TRUST_STATE.bump_hybrid_fallback();
    }

    fn fallback(&self) -> Result<&Arc<dyn ServerCertVerifier>, Error> {
        if let Some(v) = self.fallback.get() {
            return Ok(v);
        }
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        // The builder returns `Arc<WebPkiServerVerifier>`; the explicit
        // annotation coerces it to `Arc<dyn ServerCertVerifier>` at the
        // assignment site so the `OnceLock::set` call below has nothing
        // to infer.
        let verifier: Arc<dyn ServerCertVerifier> = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            self.crypto_provider.clone(),
        )
        .build()
        .map_err(|e| Error::General(format!("nts: webpki-roots fallback unavailable: {e}")))?;
        // First-writer-wins under a TLS-config build race; the loser drops
        // its own `verifier` and the next `get` returns the winner.
        let _ = self.fallback.set(verifier);
        Ok(self.fallback.get().expect("just populated"))
    }
}

impl ServerCertVerifier for HybridVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let platform_result = self.platform.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        match platform_result {
            Ok(v) => Ok(v),
            Err(Error::InvalidCertificate(CertificateError::Other(ref other)))
                if self.trust_mode == KeTrustMode::PlatformWithFallback
                    && other.0.is::<RevocationUnavailableError>() =>
            {
                let fallback = self.fallback()?;
                let result = fallback.verify_server_cert(
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp_response,
                    now,
                );
                // Both the warn line and the counter bump are gated on
                // `result.is_ok()` so they measure "fallback overrode a
                // platform verdict", not "fallback was attempted". A
                // failed fallback surfaces as the underlying webpki
                // error verbatim — no `WARN nts::hybrid_verifier` line
                // and no counter bump — so the invariant
                // `(grep -c WARN nts::hybrid_verifier) ==
                // nts_trust_status().android_hybrid_fallback_count`
                // holds across a process lifetime.
                if result.is_ok() {
                    let host = host_for_log(server_name);
                    log::warn!(
                        target: "nts::hybrid_verifier",
                        "platform revocation check unavailable for {host} ({other}); webpki-roots fallback accepted the chain (blocked CRL downloads are one cause — see the README's Android notes on android:networkSecurityConfig)",
                    );
                    self.record_fallback();
                }
                result
            }
            Err(Error::General(ref msg))
                if msg.contains(NATIVE_VERIFIER_JNI_MARKER)
                    && self.trust_mode == KeTrustMode::PlatformWithFallback =>
            {
                let fallback = self.fallback()?;
                let result = fallback.verify_server_cert(
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp_response,
                    now,
                );
                if result.is_ok() {
                    let host = host_for_log(server_name);
                    log::warn!(
                        target: "nts::hybrid_verifier",
                        "platform verifier failed via JNI after bootstrap for {host} ({msg}); webpki-roots fallback accepted the chain (check that com.nllewellyn.nts.AndroidCertVerifier.verifyCertificateChain is kept by android/consumer-rules.pro)",
                    );
                    self.record_fallback();
                }
                result
            }
            Err(other) => Err(other),
        }
    }

    /// RFC 8915 §3 forbids negotiating any TLS version below 1.3, so an
    /// NTS-KE handshake must never reach a TLS 1.2 signature-verification
    /// callback. The `rustls/tls12` Cargo feature is omitted in
    /// `rust/Cargo.toml` and `ke::TLS_PROTOCOL_VERSIONS`
    /// pins the negotiated version, so this method is unreachable in
    /// any well-formed build. We still implement it (the trait requires
    /// it) and fail closed via `PeerIncompatible::Tls12NotOfferedOrEnabled`
    /// to ensure that any future regression that re-enables TLS 1.2 in
    /// the dep graph cannot silently route an NTS-KE handshake through
    /// the platform verifier's TLS 1.2 path.
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::PeerIncompatible(
            PeerIncompatible::Tls12NotOfferedOrEnabled,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.platform.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.platform.supported_verify_schemes()
    }
}

/// Render a [`ServerName`] as a `String` suitable for the warn-level
/// logs above. `DnsName` is the overwhelmingly common case for NTS-KE
/// (servers in `nts-sources.yml` are listed by hostname); IP literals
/// and any future variants fall through to `Debug`.
fn host_for_log(server_name: &ServerName<'_>) -> String {
    match server_name {
        ServerName::DnsName(d) => d.as_ref().to_owned(),
        other => format!("{other:?}"),
    }
}

/// Policy controlling how [`TimeOverrideVerifier`] transforms rustls's
/// live `now: UnixTime` before delegating to the inner verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerificationTimePolicy {
    /// Replace rustls's live `now` unconditionally with a fixed instant
    /// (cold-start clock-skew rescue).
    Exact(UnixTime),
    /// Enforce a lower bound on rustls's live `now`:
    /// `if now.as_secs() >= floor.as_secs() { now } else { floor }`.
    /// Defends against RTC rollback without freezing the upper bound
    /// across DNS/TCP connect when the system clock is at or ahead of
    /// `floor`.
    AtLeast(UnixTime),
}

impl VerificationTimePolicy {
    /// Resolve the effective verification timestamp passed to the inner
    /// verifier given rustls's live `now`.
    #[must_use]
    pub const fn resolve(self, now: UnixTime) -> UnixTime {
        match self {
            Self::Exact(instant) => instant,
            Self::AtLeast(floor) => {
                if now.as_secs() >= floor.as_secs() {
                    now
                } else {
                    floor
                }
            }
        }
    }
}

/// A [`ServerCertVerifier`] decorator that applies a
/// [`VerificationTimePolicy`] to the `now` timestamp the inner verifier
/// consults for its time-based checks (chiefly the X.509
/// validity-window check).
///
/// Wraps an inner verifier and, on every [`Self::verify_server_cert`]
/// call, resolves `effective_now = self.policy.resolve(now)` before
/// delegating:
/// - [`VerificationTimePolicy::Exact`] replaces rustls's system-clock
///   `now` unconditionally with a caller-supplied fixed timestamp
///   (cold-start clock-skew rescue).
/// - [`VerificationTimePolicy::AtLeast`] clamps rustls's live `now` up
///   to at least a caller-supplied lower bound `floor` (`max(now,
///   floor)`), defending against RTC rollback while still enforcing
///   live upper-bound expiry when the system clock is at or ahead of
///   `floor`.
///
/// Every other trait method delegates verbatim, so the decorator is
/// transparent for signature verification and supported-scheme
/// negotiation.
///
/// # Scope of the policy
///
/// The substitution is deliberately confined to time-based checks: it
/// adjusts the `now` the inner verifier reads, so the X.509
/// validity-window check — and any other check the inner verifier
/// derives from `now`, such as stapled-OCSP timing — observes
/// `effective_now`. The inner verifier still performs chain-of-trust,
/// name, and signature validation against its own trust anchors; none
/// of those consult `now`, so an untrusted issuer, a hostname mismatch,
/// or a bad signature still fails.
#[derive(Debug)]
pub struct TimeOverrideVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    policy: VerificationTimePolicy,
}

impl TimeOverrideVerifier {
    /// Wrap `inner`, substituting `now_override` for the system-clock
    /// `now` on every [`Self::verify_server_cert`] call
    /// ([`VerificationTimePolicy::Exact`]). `inner` keeps ownership of
    /// every other verification responsibility.
    pub fn new(inner: Arc<dyn ServerCertVerifier>, now_override: UnixTime) -> Self {
        Self::with_policy(inner, VerificationTimePolicy::Exact(now_override))
    }

    /// Wrap `inner`, applying `policy` to rustls's live `now` on every
    /// [`Self::verify_server_cert`] call. `inner` keeps ownership of
    /// every other verification responsibility.
    pub fn with_policy(inner: Arc<dyn ServerCertVerifier>, policy: VerificationTimePolicy) -> Self {
        Self { inner, policy }
    }
}

impl ServerCertVerifier for TimeOverrideVerifier {
    /// Delegate to the inner verifier with `now` (derived by rustls
    /// from the system clock, see `rustls/src/client/tls13.rs`
    /// `now = config.current_time()`) transformed by `self.policy`.
    /// Every time-based check the inner verifier derives from `now` —
    /// chiefly the X.509 validity-window check — observes
    /// `effective_now`; the non-temporal checks (chain, name,
    /// signature) do not consult `now` and are unaffected.
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let effective_now = self.policy.resolve(now);
        self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            effective_now,
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// [`rustls::time_provider::TimeProvider`] that handles pre-1970 system
/// clocks without panicking.
///
/// rustls's default `DefaultTimeProvider` delegates to `UnixTime::now()`,
/// which unwraps `SystemTime::now().duration_since(UNIX_EPOCH)` and panics
/// *before* `ServerCertVerifier::verify_server_cert` is ever invoked. That
/// would crash both `VerificationTimePolicy::Exact` and
/// `VerificationTimePolicy::AtLeast` whenever a device boots with a
/// pre-1970 RTC (e.g. a dead RTC battery reading `1969-12-31`).
///
/// - When the clock is at or after `UNIX_EPOCH`, returns `Some(UnixTime)`
///   verbatim so `AtLeast` preserves live upper-bound expiry enforcement.
/// - When the clock is before `UNIX_EPOCH` and `clamp_pre_epoch_to_zero`
///   is `true` (an explicit [`VerificationTimePolicy`] is installed),
///   returns `Some(UnixTime(0))` so rustls enters [`TimeOverrideVerifier`],
///   where `Exact(t)` substitutes `t` and `AtLeast(floor)` clamps
///   `max(0, floor) = floor`.
/// - When the clock is before `UNIX_EPOCH` and `clamp_pre_epoch_to_zero`
///   is `false` (unpinned call), returns `None` so rustls fails cleanly
///   with `rustls::Error::FailedToGetCurrentTime` instead of panicking.
#[derive(Debug)]
pub(crate) struct PreEpochSafeTimeProvider {
    clamp_pre_epoch_to_zero: bool,
    #[cfg(test)]
    clock_override: Option<std::time::SystemTime>,
}

impl PreEpochSafeTimeProvider {
    pub(crate) fn new(clamp_pre_epoch_to_zero: bool) -> Self {
        Self {
            clamp_pre_epoch_to_zero,
            #[cfg(test)]
            clock_override: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_fixed_system_time(
        clamp_pre_epoch_to_zero: bool,
        now: std::time::SystemTime,
    ) -> Self {
        Self {
            clamp_pre_epoch_to_zero,
            clock_override: Some(now),
        }
    }
}

impl rustls::time_provider::TimeProvider for PreEpochSafeTimeProvider {
    fn current_time(&self) -> Option<UnixTime> {
        #[cfg(test)]
        let now = self
            .clock_override
            .unwrap_or_else(std::time::SystemTime::now);
        #[cfg(not(test))]
        let now = std::time::SystemTime::now();
        match now.duration_since(std::time::UNIX_EPOCH) {
            Ok(elapsed) => Some(UnixTime::since_unix_epoch(elapsed)),
            Err(_) if self.clamp_pre_epoch_to_zero => {
                Some(UnixTime::since_unix_epoch(std::time::Duration::ZERO))
            }
            Err(_) => None,
        }
    }
}

/// Maximum Unix timestamp (whole seconds) that upstream
/// `rustls-platform-verifier 0.7.1`'s Windows backend can convert to a
/// Windows `FILETIME` without overflowing `u64`.
///
/// Upstream computes
/// `((since_unix_epoch + 11_644_473_600) * 1_000_000_000) / 100`, which
/// overflows `u64` once `since_unix_epoch > u64::MAX / 1_000_000_000 -
/// 11_644_473_600` (`6_802_270_473`, i.e. `2185-07-21T23:34:33Z`),
/// wrapping silently in release builds (e.g. `2300-01-01` wraps to
/// ~`1715-06-13`) or panicking in debug builds.
#[cfg(any(target_os = "windows", test))]
pub(crate) const MAX_WINDOWS_PLATFORM_VERIFIER_UNIX_SECS: u64 =
    (u64::MAX / 1_000_000_000) - 11_644_473_600;

/// Guard wrapping Windows' `rustls_platform_verifier::Verifier` so any
/// resolved verification timestamp above
/// [`MAX_WINDOWS_PLATFORM_VERIFIER_UNIX_SECS`] fails closed instead of
/// triggering upstream's `u64` `FILETIME` multiplication overflow.
///
/// Installed *inside* [`TimeOverrideVerifier`] on Windows platform-trust
/// paths, so it checks the post-policy `effective_now` — covering
/// `Exact(t)` above the bound, `AtLeast(floor)` above the bound,
/// `AtLeast(floor)` with a live system clock above the bound, and
/// unpinned (`None`) calls when the system clock itself exceeds the
/// bound.
#[cfg(any(target_os = "windows", test))]
#[derive(Debug)]
pub(crate) struct WindowsFiletimeBoundsVerifier {
    inner: Arc<dyn ServerCertVerifier>,
}

#[cfg(any(target_os = "windows", test))]
impl WindowsFiletimeBoundsVerifier {
    pub(crate) fn new(inner: Arc<dyn ServerCertVerifier>) -> Self {
        Self { inner }
    }
}

#[cfg(any(target_os = "windows", test))]
impl ServerCertVerifier for WindowsFiletimeBoundsVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if now.as_secs() > MAX_WINDOWS_PLATFORM_VERIFIER_UNIX_SECS {
            return Err(Error::General(format!(
                "verification timestamp {}s exceeds Windows platform verifier FILETIME \
                 limit ({MAX_WINDOWS_PLATFORM_VERIFIER_UNIX_SECS}s / 2185-07-21T23:34:33Z); \
                 use TrustMode.bundledOnly or TrustMode.custom for later dates",
                now.as_secs(),
            )));
        }
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Configurable fake [`ServerCertVerifier`] for unit tests. A
    /// closure produces the result returned for each
    /// `verify_server_cert` call so a single test can synthesise
    /// `Revoked`, `General(JNI_MARKER)`, `Ok`, etc. on demand. The
    /// other trait methods are not exercised by `HybridVerifier`'s
    /// `verify_server_cert` path, so they are stubbed minimally.
    struct FakePlatform {
        result: Mutex<Box<dyn Fn() -> Result<ServerCertVerified, Error> + Send>>,
        call_count: AtomicU64,
    }

    impl std::fmt::Debug for FakePlatform {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("FakePlatform")
                .field("call_count", &self.call_count.load(Ordering::Relaxed))
                .finish_non_exhaustive()
        }
    }

    impl FakePlatform {
        fn new<F>(result: F) -> Arc<Self>
        where
            F: Fn() -> Result<ServerCertVerified, Error> + Send + 'static,
        {
            Arc::new(Self {
                result: Mutex::new(Box::new(result)),
                call_count: AtomicU64::new(0),
            })
        }
    }

    impl ServerCertVerifier for FakePlatform {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            self.call_count.fetch_add(1, Ordering::Relaxed);
            (self.result.lock().expect("FakePlatform poisoned"))()
        }

        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Err(Error::PeerIncompatible(
                PeerIncompatible::Tls12NotOfferedOrEnabled,
            ))
        }

        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            Vec::new()
        }
    }

    /// Synthesise the input arguments for `verify_server_cert`.
    /// The leaf body is intentionally non-conformant (`b"leaf-stub"`):
    /// the fake platform never inspects it, and the fallback path is
    /// what we want to assert is *not* taken in `PlatformOnly` mode
    /// (so the webpki-roots verifier never sees these bytes either).
    /// The four tests that exercise the fallback path
    /// (`platform_with_fallback_{revoked,jni}_dual_failure_does_not_attribute`
    /// and `platform_with_fallback_{revoked,jni}_success_path_attributes_fallback`)
    /// rely on the verdict-shape rather than on a successful chain
    /// validation against `webpki-roots`: the dual-failure pair pins
    /// "result is no longer the platform's original error", and the
    /// success-path pair injects a fake fallback returning `Ok`
    /// directly (via `with_platform_and_fallback`), so a non-conformant
    /// leaf is sufficient for all four. The stub leaf failing the
    /// webpki-roots verifier is *load-bearing* for the `nts-7di`
    /// dual-failure assertion: it guarantees `fallback_count` stays
    /// at 0 on those paths, which transitively pins the absence of
    /// a `WARN nts::hybrid_verifier` line. The success-path pair
    /// bypasses webpki-roots entirely so this load-bearing property
    /// does not apply to them.
    fn dummy_args() -> (
        CertificateDer<'static>,
        Vec<CertificateDer<'static>>,
        ServerName<'static>,
        UnixTime,
    ) {
        let leaf = CertificateDer::from_slice(b"leaf-stub").into_owned();
        let server_name = ServerName::try_from("nts.example.test").expect("dns name");
        let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_700_000_000));
        (leaf, Vec::new(), server_name, now)
    }

    /// Build a throwaway [`DigitallySignedStruct`] for the signature-method
    /// delegation tests, which need *some* `&DigitallySignedStruct` to pass
    /// in (its contents are never inspected — the inner fake returns a fixed
    /// verdict regardless).
    ///
    /// rustls 0.23 exposes no public constructor: `new` is `pub(crate)` and
    /// the `sig` field is private, so the only way to obtain one from outside
    /// the crate is `Codec::read_bytes` from the rustls TLS wire encoding.
    /// `Codec` is re-exported solely under `rustls::internal`, which rustls
    /// documents as "used in integration tests" but explicitly NOT part of
    /// its stable interface. We confine that single unstable dependency to
    /// this one helper: it is `#[cfg(test)]`-only, and should a future rustls
    /// upgrade move or rename the `internal` path, the breakage surfaces here
    /// at compile time on the Rust CI build with a one-line fix, never in
    /// shipped code.
    ///
    /// The bytes encode a 2-byte `SignatureScheme` (ED25519 = `0x0807`)
    /// followed by a `PayloadU16` signature (2-byte big-endian length
    /// `0x0002`, then the signature bytes).
    fn sample_dss() -> DigitallySignedStruct {
        use rustls::internal::msgs::codec::Codec;
        DigitallySignedStruct::read_bytes(&[0x08, 0x07, 0x00, 0x02, 0xAB, 0xCD])
            .expect("well-formed DigitallySignedStruct wire bytes")
    }

    fn revocation_unavailable_err(detail: &str) -> Error {
        Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(
            RevocationUnavailableError(detail.to_owned()),
        ))))
    }

    /// Confirmed `Revoked` is final in BOTH `PlatformWithFallback` and
    /// `PlatformOnly`: the `webpki-roots` fallback never runs.
    #[test]
    fn confirmed_revoked_propagates_without_fallback_in_both_modes() {
        for trust_mode in [KeTrustMode::PlatformWithFallback, KeTrustMode::PlatformOnly] {
            let platform =
                FakePlatform::new(|| Err(Error::InvalidCertificate(CertificateError::Revoked)));
            let fallback = FakePlatform::new(|| Ok(ServerCertVerified::assertion()));
            let verifier = HybridVerifier::with_platform_and_fallback(
                trust_mode.clone(),
                platform.clone(),
                fallback.clone(),
            );
            let (leaf, intermediates, server_name, now) = dummy_args();
            let result = verifier.verify_server_cert(&leaf, &intermediates, &server_name, &[], now);
            let propagated = matches!(
                result,
                Err(Error::InvalidCertificate(CertificateError::Revoked))
            );
            assert!(propagated, "Revoked must propagate verbatim");
            assert_eq!(platform.call_count.load(Ordering::Relaxed), 1);
            assert_eq!(fallback.call_count.load(Ordering::Relaxed), 0);
            assert_eq!(verifier.fallback_count(), 0);
        }
    }

    /// Deadline timeout (`VerifierTimedOut`) is final in BOTH modes: the
    /// `webpki-roots` fallback never runs so stalled CRL hosts surface as
    /// `TimeoutPhase::Tls`.
    #[test]
    fn verifier_timed_out_propagates_without_fallback_in_both_modes() {
        for trust_mode in [KeTrustMode::PlatformWithFallback, KeTrustMode::PlatformOnly] {
            let platform =
                FakePlatform::new(|| Err(Error::Other(OtherError(Arc::new(VerifierTimedOut)))));
            let fallback = FakePlatform::new(|| Ok(ServerCertVerified::assertion()));
            let verifier = HybridVerifier::with_platform_and_fallback(
                trust_mode.clone(),
                platform.clone(),
                fallback.clone(),
            );
            let (leaf, intermediates, server_name, now) = dummy_args();
            let result = verifier.verify_server_cert(&leaf, &intermediates, &server_name, &[], now);
            let propagated = matches!(
                result,
                Err(Error::Other(ref other)) if other.0.is::<VerifierTimedOut>()
            );
            assert!(propagated, "VerifierTimedOut must propagate verbatim");
            assert_eq!(platform.call_count.load(Ordering::Relaxed), 1);
            assert_eq!(fallback.call_count.load(Ordering::Relaxed), 0);
            assert_eq!(verifier.fallback_count(), 0);
        }
    }

    /// Under `PlatformOnly`, `RevocationUnavailableError` propagates verbatim
    /// without consulting `webpki-roots`.
    #[test]
    fn platform_only_propagates_revocation_unavailable_without_fallback() {
        let platform = FakePlatform::new(|| Err(revocation_unavailable_err("cleartext blocked")));
        let fallback = FakePlatform::new(|| Ok(ServerCertVerified::assertion()));
        let verifier = HybridVerifier::with_platform_and_fallback(
            KeTrustMode::PlatformOnly,
            platform.clone(),
            fallback.clone(),
        );
        let (leaf, intermediates, server_name, now) = dummy_args();
        let result = verifier.verify_server_cert(&leaf, &intermediates, &server_name, &[], now);
        let propagated = matches!(
            result,
            Err(Error::InvalidCertificate(CertificateError::Other(ref other)))
                if other.0.is::<RevocationUnavailableError>()
        );
        assert!(
            propagated,
            "PlatformOnly must propagate RevocationUnavailableError"
        );
        assert_eq!(platform.call_count.load(Ordering::Relaxed), 1);
        assert_eq!(fallback.call_count.load(Ordering::Relaxed), 0);
        assert_eq!(verifier.fallback_count(), 0);
    }

    /// `nts-2lh` acceptance criterion: when constructed with
    /// `KeTrustMode::PlatformOnly`, an `Error::General` carrying the
    /// JNI marker propagates verbatim without consulting `webpki-roots`.
    #[test]
    fn platform_only_propagates_jni_marker_without_fallback() {
        let fake = FakePlatform::new(|| {
            Err(Error::General(format!(
                "{NATIVE_VERIFIER_JNI_MARKER}: synthetic-jni-failure",
            )))
        });
        let verifier = HybridVerifier::with_platform(KeTrustMode::PlatformOnly, fake.clone());
        let (leaf, intermediates, server_name, now) = dummy_args();
        let result = verifier.verify_server_cert(&leaf, &intermediates, &server_name, &[], now);
        match result {
            Err(Error::General(msg)) => {
                assert!(
                    msg.contains(NATIVE_VERIFIER_JNI_MARKER),
                    "expected JNI-marker General propagated verbatim; got {msg:?}",
                );
            }
            _ => panic!("expected Err(General(JNI marker))"),
        }
        assert_eq!(fake.call_count.load(Ordering::Relaxed), 1);
        assert_eq!(verifier.fallback_count(), 0);
    }

    /// Non-fallback-eligible platform errors (`UnknownIssuer`, `EkuError`,
    /// `Expired`, `NotValidYet`, and non-marker `General` errors such as a
    /// Java exception from `AndroidCertVerifier`) propagate verbatim in both
    /// modes.
    #[test]
    fn non_fallback_errors_propagate_in_both_modes() {
        type ErrorFactory = fn() -> Error;
        let cases: [(&str, ErrorFactory); 5] = [
            ("UnknownIssuer", || {
                Error::InvalidCertificate(CertificateError::UnknownIssuer)
            }),
            ("Expired", || {
                Error::InvalidCertificate(CertificateError::Expired)
            }),
            ("NotValidYet", || {
                Error::InvalidCertificate(CertificateError::NotValidYet)
            }),
            ("EkuError", || {
                Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(EkuError))))
            }),
            ("PlainGeneral", || {
                Error::General("Android certificate verifier failed: Java exception".to_owned())
            }),
        ];
        for (label, make_err) in cases {
            for trust_mode in [KeTrustMode::PlatformWithFallback, KeTrustMode::PlatformOnly] {
                let platform = FakePlatform::new(move || Err(make_err()));
                let fallback = FakePlatform::new(|| Ok(ServerCertVerified::assertion()));
                let verifier = HybridVerifier::with_platform_and_fallback(
                    trust_mode.clone(),
                    platform,
                    fallback.clone(),
                );
                let (leaf, intermediates, server_name, now) = dummy_args();
                let result =
                    verifier.verify_server_cert(&leaf, &intermediates, &server_name, &[], now);
                assert!(result.is_err(), "{label} must stay Err");
                assert_eq!(
                    fallback.call_count.load(Ordering::Relaxed),
                    0,
                    "{label} must never invoke fallback"
                );
                assert_eq!(verifier.fallback_count(), 0);
            }
        }
    }

    /// When `RevocationUnavailableError` triggers fallback under
    /// `PlatformWithFallback` and the fallback itself also rejects the chain,
    /// `fallback_count` stays at 0 (warn/counter alignment).
    #[test]
    fn platform_with_fallback_revocation_unavailable_dual_failure_does_not_attribute() {
        let fake = FakePlatform::new(|| Err(revocation_unavailable_err("HTTP 503")));
        let verifier =
            HybridVerifier::with_platform(KeTrustMode::PlatformWithFallback, fake.clone());
        let (leaf, intermediates, server_name, now) = dummy_args();
        let result = verifier.verify_server_cert(&leaf, &intermediates, &server_name, &[], now);
        let still_unavailable = matches!(
            result,
            Err(Error::InvalidCertificate(CertificateError::Other(ref other)))
                if other.0.is::<RevocationUnavailableError>()
        );
        assert!(
            !still_unavailable,
            "fallback path was not taken: result still carries RevocationUnavailableError"
        );
        assert_eq!(fake.call_count.load(Ordering::Relaxed), 1);
        assert_eq!(verifier.fallback_count(), 0);
    }

    /// JNI-marker dual failure: fallback runs and fails, `fallback_count` stays 0.
    #[test]
    fn platform_with_fallback_jni_dual_failure_does_not_attribute() {
        let fake = FakePlatform::new(|| {
            Err(Error::General(format!(
                "{NATIVE_VERIFIER_JNI_MARKER}: synthetic-jni-failure",
            )))
        });
        let verifier =
            HybridVerifier::with_platform(KeTrustMode::PlatformWithFallback, fake.clone());
        let (leaf, intermediates, server_name, now) = dummy_args();
        let result = verifier.verify_server_cert(&leaf, &intermediates, &server_name, &[], now);
        match &result {
            Err(Error::General(msg)) => {
                assert!(
                    !msg.contains(NATIVE_VERIFIER_JNI_MARKER),
                    "fallback path was not taken: result still carries JNI marker",
                );
            }
            Ok(_) => panic!("stub leaf unexpectedly validated against webpki-roots"),
            Err(_) => {}
        }
        assert_eq!(fake.call_count.load(Ordering::Relaxed), 1);
        assert_eq!(verifier.fallback_count(), 0);
    }

    /// When `RevocationUnavailableError` triggers fallback and the fallback
    /// accepts, both per-instance and process-global fallback counters bump.
    #[test]
    fn platform_with_fallback_revocation_unavailable_success_attributes_fallback() {
        let platform = FakePlatform::new(|| Err(revocation_unavailable_err("cleartext blocked")));
        let fallback = FakePlatform::new(|| Ok(ServerCertVerified::assertion()));
        let trust_state_before = TRUST_STATE.snapshot().android_hybrid_fallback_count;
        let verifier = HybridVerifier::with_platform_and_fallback(
            KeTrustMode::PlatformWithFallback,
            platform.clone(),
            fallback.clone(),
        );
        let (leaf, intermediates, server_name, now) = dummy_args();
        let result = verifier.verify_server_cert(&leaf, &intermediates, &server_name, &[], now);
        result.expect("expected fallback to accept");
        assert_eq!(platform.call_count.load(Ordering::Relaxed), 1);
        assert_eq!(fallback.call_count.load(Ordering::Relaxed), 1);
        assert_eq!(verifier.fallback_count(), 1);
        let trust_state_after = TRUST_STATE.snapshot().android_hybrid_fallback_count;
        assert!(trust_state_after > trust_state_before);
    }

    /// JNI-marker fallback success path attributes fallback.
    #[test]
    fn platform_with_fallback_jni_success_path_attributes_fallback() {
        let platform = FakePlatform::new(|| {
            Err(Error::General(format!(
                "{NATIVE_VERIFIER_JNI_MARKER}: synthetic-jni-failure",
            )))
        });
        let fallback = FakePlatform::new(|| Ok(ServerCertVerified::assertion()));
        let trust_state_before = TRUST_STATE.snapshot().android_hybrid_fallback_count;
        let verifier = HybridVerifier::with_platform_and_fallback(
            KeTrustMode::PlatformWithFallback,
            platform.clone(),
            fallback.clone(),
        );
        let (leaf, intermediates, server_name, now) = dummy_args();
        let result = verifier.verify_server_cert(&leaf, &intermediates, &server_name, &[], now);
        result.expect("expected fallback to accept");
        assert_eq!(platform.call_count.load(Ordering::Relaxed), 1);
        assert_eq!(fallback.call_count.load(Ordering::Relaxed), 1);
        assert_eq!(verifier.fallback_count(), 1);
        let trust_state_after = TRUST_STATE.snapshot().android_hybrid_fallback_count;
        assert!(trust_state_after > trust_state_before);
    }

    #[test]
    fn jni_availability_errors_are_marked_for_fallback() {
        use jni::errors::{Error as JniErr, JniError};
        let availability = [
            JniErr::UninitializedJavaVM,
            JniErr::ClassNotFound {
                name: "com.nllewellyn.nts.AndroidCertVerifier".to_owned(),
            },
            JniErr::NoSuchMethod("verifyCertificateChain".to_owned()),
            JniErr::MethodNotFound {
                name: "verifyCertificateChain".to_owned(),
                sig: "()Ljava/lang/String;".to_owned(),
            },
            JniErr::JniCall(JniError::ThreadDetached),
            JniErr::JniCall(JniError::WrongVersion),
        ];
        for err in availability {
            assert!(is_jni_availability_error(&err));
            let mapped = map_bridge_jni_error(err);
            assert!(
                matches!(mapped, Error::General(ref msg) if msg.contains(NATIVE_VERIFIER_JNI_MARKER))
            );
        }
    }

    #[test]
    fn java_exceptions_and_null_returns_fail_closed_without_marker() {
        use jni::errors::{Error as JniErr, JniError};
        let non_availability = [
            JniErr::JavaException,
            JniErr::ExceptionInInitializer { exception: None },
            JniErr::NullPtr("verifyCertificateChain result"),
            JniErr::WrongObjectType,
            JniErr::JniCall(JniError::InvalidArguments),
            JniErr::JniCall(JniError::NoMemory),
            JniErr::JniCall(JniError::Unknown),
            JniErr::JniCall(JniError::Other(-1)),
            JniErr::SecurityViolation,
        ];
        for err in non_availability {
            assert!(!is_jni_availability_error(&err));
            let mapped = map_bridge_jni_error(err);
            assert!(
                matches!(mapped, Error::General(ref msg) if !msg.contains(NATIVE_VERIFIER_JNI_MARKER))
            );
        }
    }

    /// Pins every status code emitted by `AndroidCertVerifier.verifyCertificateChain`.
    #[test]
    fn parse_android_verifier_response_maps_every_status_code() {
        assert!(parse_android_verifier_response("0").is_ok());
        assert!(matches!(
            parse_android_verifier_response("1:no trust manager"),
            Err(Error::General(ref msg)) if msg == "no trust manager"
        ));
        assert!(matches!(
            parse_android_verifier_response("1"),
            Err(Error::General(ref msg)) if msg == "No system trust stores available"
        ));
        assert!(matches!(
            parse_android_verifier_response("2:expired"),
            Err(Error::InvalidCertificate(CertificateError::Expired))
        ));
        assert!(matches!(
            parse_android_verifier_response("3:not yet valid"),
            Err(Error::InvalidCertificate(CertificateError::NotValidYet))
        ));
        assert!(matches!(
            parse_android_verifier_response("4:unknown root"),
            Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
        ));
        assert!(matches!(
            parse_android_verifier_response("4"),
            Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
        ));
        assert!(matches!(
            parse_android_verifier_response("5:listed in CRL"),
            Err(Error::InvalidCertificate(CertificateError::Revoked))
        ));
        assert!(matches!(
            parse_android_verifier_response("5"),
            Err(Error::InvalidCertificate(CertificateError::Revoked))
        ));
        assert!(matches!(
            parse_android_verifier_response("6:bad der"),
            Err(Error::InvalidCertificate(CertificateError::BadEncoding))
        ));
        assert!(matches!(
            parse_android_verifier_response("7:bad eku"),
            Err(Error::InvalidCertificate(CertificateError::Other(ref other)))
                if other.0.is::<EkuError>()
        ));
        assert!(matches!(
            parse_android_verifier_response("8:CRL HTTP 503"),
            Err(Error::InvalidCertificate(CertificateError::Other(ref other)))
                if other.0.is::<RevocationUnavailableError>()
        ));
        assert!(matches!(
            parse_android_verifier_response("8"),
            Err(Error::InvalidCertificate(CertificateError::Other(ref other)))
                if other.0.is::<RevocationUnavailableError>()
        ));
        assert!(matches!(
            parse_android_verifier_response("9:timed out"),
            Err(Error::Other(ref other)) if other.0.is::<VerifierTimedOut>()
        ));
        assert!(matches!(
            parse_android_verifier_response("99:bogus"),
            Err(Error::General(_))
        ));
        assert!(matches!(
            parse_android_verifier_response("not-a-number"),
            Err(Error::General(_))
        ));
        assert_eq!(
            VerifierTimedOut.to_string(),
            "platform certificate verification timed out"
        );
        assert_eq!(EkuError.to_string(), "certificate had invalid extensions");
        assert_eq!(
            RevocationUnavailableError("HTTP 503".to_owned()).to_string(),
            "revocation status could not be checked: HTTP 503"
        );
    }

    /// Pins [`DeadlineBudget`] encoding: unbounded is `-1`, absolute
    /// `CLOCK_BOOTTIME` deadlines `>= 0` (including `0`) floor microseconds to
    /// milliseconds without colliding with the unbounded sentinel, and expired
    /// or negative deadlines encode as `-2`.
    #[test]
    fn deadline_budget_encodes_unbounded_absolute_and_expired() {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier =
            HybridVerifier::new(KeTrustMode::PlatformOnly, provider).expect("HybridVerifier::new");
        let budget = verifier.budget();
        assert_eq!(budget.deadline_boottime_ms(), DEADLINE_UNBOUNDED_MS);
        budget.set_deadline_micros(0);
        assert_eq!(budget.deadline_boottime_ms(), 0);
        budget.set_deadline_micros(100_080_900);
        assert_eq!(budget.deadline_boottime_ms(), 100_080);
        budget.set_deadline_micros(-1);
        assert_eq!(budget.deadline_boottime_ms(), DEADLINE_EXPIRED_MS);
        budget.set_deadline_micros(2_500_000);
        assert_eq!(budget.deadline_boottime_ms(), 2_500);
        budget.mark_expired();
        assert_eq!(budget.deadline_boottime_ms(), DEADLINE_EXPIRED_MS);
    }

    /// Exercises the production [`HybridVerifier::new`] constructor on
    /// the host-platform CI runner. The Android-only
    /// `build_with_native_verifier_android` call site in `ke.rs` is the
    /// sole production caller, so without this test the constructor
    /// body never executes outside Android and the patch-coverage
    /// signal flags every line on every refactor that touches it (e.g.
    /// the 0.5 → 0.7 `rustls-platform-verifier` bump that added the
    /// `Arc<CryptoProvider>` parameter and `Result` return). The
    /// `with_platform` test seam above intentionally bypasses
    /// `PlatformVerifier::new` so the behavioural tests do not depend
    /// on a real platform-verifier dependency; this test fills the
    /// remaining gap by asserting the real constructor succeeds with
    /// the aws-lc-rs provider used in production.
    #[test]
    fn new_constructs_with_aws_lc_rs_provider() {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = HybridVerifier::new(KeTrustMode::PlatformOnly, provider)
            .expect("HybridVerifier::new must succeed with the aws-lc-rs CryptoProvider");
        assert_eq!(verifier.fallback_count(), 0);
    }

    /// Test fake that records the `now: UnixTime` it was last invoked
    /// with (as whole seconds since the epoch), so a wrapping decorator's
    /// timestamp substitution can be asserted at the trait boundary
    /// without standing up a real chain or a skewed-clock handshake.
    /// `verify_server_cert` always accepts so the `TimeOverrideVerifier`
    /// success path is exercised end-to-end.
    struct NowCapturingVerifier {
        last_now_secs: AtomicU64,
    }

    impl std::fmt::Debug for NowCapturingVerifier {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("NowCapturingVerifier")
                .field("last_now_secs", &self.last_now_secs.load(Ordering::Relaxed))
                .finish()
        }
    }

    impl NowCapturingVerifier {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                last_now_secs: AtomicU64::new(0),
            })
        }
    }

    impl ServerCertVerifier for NowCapturingVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            self.last_now_secs.store(now.as_secs(), Ordering::Relaxed);
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Err(Error::PeerIncompatible(
                PeerIncompatible::Tls12NotOfferedOrEnabled,
            ))
        }

        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            Vec::new()
        }
    }

    /// `nts-lc03` (NTS-33) core acceptance criterion: the
    /// [`TimeOverrideVerifier`] decorator substitutes its pinned
    /// `now_override` for the system-derived `now` that rustls passes
    /// into `verify_server_cert`. We assert the substitution at the
    /// trait boundary: the inner verifier observes the override
    /// timestamp, not the (distinct) `now` from `dummy_args`.
    #[test]
    fn time_override_substitutes_now_at_trait_boundary() {
        let inner = NowCapturingVerifier::new();
        // Distinct from dummy_args' now (1_700_000_000) so a pass-through
        // bug (delegating the original `now`) would fail the assertion.
        let override_secs = 1_500_000_000u64;
        let override_time =
            UnixTime::since_unix_epoch(std::time::Duration::from_secs(override_secs));
        let verifier = TimeOverrideVerifier::new(inner.clone(), override_time);
        let (leaf, intermediates, server_name, now) = dummy_args();
        assert_ne!(
            now.as_secs(),
            override_secs,
            "test precondition: dummy_args `now` must differ from the override",
        );
        verifier
            .verify_server_cert(&leaf, &intermediates, &server_name, &[], now)
            .expect("inner accepts");
        assert_eq!(
            inner.last_now_secs.load(Ordering::Relaxed),
            override_secs,
            "decorator must pass the pinned override timestamp to the inner verifier, \
             not the system `now` rustls supplied",
        );
    }

    /// The decorator is transparent for verdicts: a rejection from the
    /// inner verifier propagates verbatim. This pins that the wrapper
    /// only rewrites the `now` argument and never masks the inner
    /// verifier's chain/name/signature decision.
    #[test]
    fn time_override_propagates_inner_rejection() {
        let inner =
            FakePlatform::new(|| Err(Error::InvalidCertificate(CertificateError::UnknownIssuer)));
        let override_time =
            UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_500_000_000));
        let verifier = TimeOverrideVerifier::new(inner.clone(), override_time);
        let (leaf, intermediates, server_name, now) = dummy_args();
        let result = verifier.verify_server_cert(&leaf, &intermediates, &server_name, &[], now);
        // Match on the verdict without interpolating `result` into the
        // failure message: the inner verifier returns an opaque `Err`
        // here, but formatting a `verify_server_cert` result into a
        // panic string trips CodeQL's "cleartext logging of sensitive
        // information" taint sink. The `matches!` arm fully encodes the
        // expectation, and the call-count assertion below corroborates
        // that the rejection came from the wrapped inner verifier.
        let propagated = matches!(
            result,
            Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
        );
        assert!(
            propagated,
            "decorator must propagate the inner verifier's rejection verbatim",
        );
        assert_eq!(inner.call_count.load(Ordering::Relaxed), 1);
    }

    /// The decorator rewrites only the `now` argument of
    /// `verify_server_cert`; the signature-verification and
    /// supported-scheme methods must forward verbatim to the inner
    /// verifier. Asserting the wrapped verifier's responses equal the
    /// bare inner's pins that pass-through and exercises the
    /// otherwise-uncovered delegated trait methods.
    #[test]
    fn time_override_delegates_non_now_methods_to_inner() {
        let inner = FakePlatform::new(|| Ok(ServerCertVerified::assertion()));
        let override_time =
            UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_500_000_000));
        let verifier = TimeOverrideVerifier::new(inner.clone(), override_time);
        let (leaf, _intermediates, _server_name, _now) = dummy_args();
        // `internal`-dependent construction is centralized in `sample_dss()`.
        let dss = sample_dss();

        // verify_tls12_signature forwards: the inner fails closed on TLS 1.2.
        assert!(
            matches!(
                verifier.verify_tls12_signature(b"msg", &leaf, &dss),
                Err(Error::PeerIncompatible(
                    PeerIncompatible::Tls12NotOfferedOrEnabled
                ))
            ),
            "tls12 signature verdict must come from the inner verifier",
        );
        // verify_tls13_signature forwards: the inner accepts.
        assert!(
            verifier.verify_tls13_signature(b"msg", &leaf, &dss).is_ok(),
            "tls13 signature verdict must come from the inner verifier",
        );
        // supported_verify_schemes forwards the inner's set verbatim.
        assert_eq!(
            verifier.supported_verify_schemes(),
            inner.supported_verify_schemes(),
            "supported schemes must be the inner verifier's set verbatim",
        );
    }

    /// `AtLeast(floor)` clamps a rolled-back live `now` up to `floor`.
    #[test]
    fn time_policy_at_least_clamps_now_below_floor() {
        let inner = NowCapturingVerifier::new();
        let (leaf, intermediates, server_name, now) = dummy_args();
        let floor_secs = now.as_secs() + 3_600;
        let floor = UnixTime::since_unix_epoch(std::time::Duration::from_secs(floor_secs));
        let verifier = TimeOverrideVerifier::with_policy(
            inner.clone(),
            VerificationTimePolicy::AtLeast(floor),
        );
        verifier
            .verify_server_cert(&leaf, &intermediates, &server_name, &[], now)
            .expect("inner accepts");
        assert_eq!(
            inner.last_now_secs.load(Ordering::Relaxed),
            floor_secs,
            "AtLeast must clamp now < floor up to floor",
        );
    }

    /// `AtLeast(floor)` preserves live `now` when `now >= floor` (both
    /// equal and strictly greater), so upper-bound certificate expiry
    /// stays enforced against the live clock.
    #[test]
    fn time_policy_at_least_preserves_live_now_at_or_above_floor() {
        let inner = NowCapturingVerifier::new();
        let (leaf, intermediates, server_name, now) = dummy_args();

        // Strictly above floor: live `now` wins.
        let lower_floor =
            UnixTime::since_unix_epoch(std::time::Duration::from_secs(now.as_secs() - 3_600));
        let verifier = TimeOverrideVerifier::with_policy(
            inner.clone(),
            VerificationTimePolicy::AtLeast(lower_floor),
        );
        verifier
            .verify_server_cert(&leaf, &intermediates, &server_name, &[], now)
            .expect("inner accepts");
        assert_eq!(
            inner.last_now_secs.load(Ordering::Relaxed),
            now.as_secs(),
            "AtLeast must pass live now verbatim when now > floor",
        );

        // Equal to floor: `now == floor`.
        let equal_verifier =
            TimeOverrideVerifier::with_policy(inner.clone(), VerificationTimePolicy::AtLeast(now));
        equal_verifier
            .verify_server_cert(&leaf, &intermediates, &server_name, &[], now)
            .expect("inner accepts");
        assert_eq!(
            inner.last_now_secs.load(Ordering::Relaxed),
            now.as_secs(),
            "AtLeast must pass now == floor verbatim",
        );
    }

    /// `AtLeast(floor)` propagates inner verifier rejections verbatim.
    #[test]
    fn time_policy_at_least_propagates_inner_rejection() {
        let inner = FakePlatform::new(|| Err(Error::InvalidCertificate(CertificateError::Expired)));
        let (leaf, intermediates, server_name, now) = dummy_args();
        let floor = UnixTime::since_unix_epoch(std::time::Duration::from_secs(now.as_secs() + 60));
        let verifier = TimeOverrideVerifier::with_policy(
            inner.clone(),
            VerificationTimePolicy::AtLeast(floor),
        );
        let result = verifier.verify_server_cert(&leaf, &intermediates, &server_name, &[], now);
        let propagated = matches!(
            result,
            Err(Error::InvalidCertificate(CertificateError::Expired))
        );
        assert!(
            propagated,
            "AtLeast decorator must propagate the inner verifier's rejection verbatim",
        );
        assert_eq!(inner.call_count.load(Ordering::Relaxed), 1);
    }

    /// Pins the exact overflow boundary of upstream
    /// `rustls-platform-verifier 0.7.1`'s Windows `FILETIME` conversion
    /// (`(since_unix_epoch + 11_644_473_600) * 1_000_000_000 / 100`) and
    /// verifies that [`WindowsFiletimeBoundsVerifier`] (stacked inside
    /// [`TimeOverrideVerifier`], matching `build_with_native_verifier` on
    /// Windows) fails closed without invoking the inner verifier for both
    /// `Exact` and `AtLeast` (whether the overflow comes from the floor or
    /// from the live clock) as well as unpinned calls.
    #[test]
    fn windows_filetime_bounds_verifier_fails_closed_above_overflow_boundary() {
        const UNIX_ADJUSTMENT: u64 = 11_644_473_600;
        // Verify the constant sits at the exact u64 overflow boundary.
        assert!(MAX_WINDOWS_PLATFORM_VERIFIER_UNIX_SECS
            .checked_add(UNIX_ADJUSTMENT)
            .and_then(|s| s.checked_mul(1_000_000_000))
            .is_some());
        assert!((MAX_WINDOWS_PLATFORM_VERIFIER_UNIX_SECS + 1)
            .checked_add(UNIX_ADJUSTMENT)
            .and_then(|s| s.checked_mul(1_000_000_000))
            .is_none());

        let (leaf, intermediates, server_name, normal_now) = dummy_args();
        let at_limit = UnixTime::since_unix_epoch(std::time::Duration::from_secs(
            MAX_WINDOWS_PLATFORM_VERIFIER_UNIX_SECS,
        ));
        let over_limit = UnixTime::since_unix_epoch(std::time::Duration::from_secs(
            MAX_WINDOWS_PLATFORM_VERIFIER_UNIX_SECS + 1,
        ));
        let year_2300 = UnixTime::since_unix_epoch(std::time::Duration::from_secs(10_413_792_000));

        // 1. At the exact limit: passes through for both Exact and AtLeast.
        for policy in [
            VerificationTimePolicy::Exact(at_limit),
            VerificationTimePolicy::AtLeast(at_limit),
        ] {
            let inner = NowCapturingVerifier::new();
            let bounded: Arc<dyn ServerCertVerifier> =
                Arc::new(WindowsFiletimeBoundsVerifier::new(inner.clone()));
            let verifier = TimeOverrideVerifier::with_policy(bounded, policy);
            verifier
                .verify_server_cert(&leaf, &intermediates, &server_name, &[], normal_now)
                .expect("timestamp at the exact Windows FILETIME limit must pass through");
            assert_eq!(
                inner.last_now_secs.load(Ordering::Relaxed),
                MAX_WINDOWS_PLATFORM_VERIFIER_UNIX_SECS,
            );
        }

        // 2. Above the limit (limit + 1 and 2300-01-01): fails closed for
        //    Exact, AtLeast (floor over limit), AtLeast (live now over limit),
        //    and unpinned (live now over limit) — inner verifier NEVER called.
        for (label, policy, live_now) in [
            (
                "Exact(limit+1)",
                Some(VerificationTimePolicy::Exact(over_limit)),
                normal_now,
            ),
            (
                "Exact(2300)",
                Some(VerificationTimePolicy::Exact(year_2300)),
                normal_now,
            ),
            (
                "AtLeast(limit+1)",
                Some(VerificationTimePolicy::AtLeast(over_limit)),
                normal_now,
            ),
            (
                "AtLeast(2300)",
                Some(VerificationTimePolicy::AtLeast(year_2300)),
                normal_now,
            ),
            (
                "AtLeast(normal) with live_now=2300",
                Some(VerificationTimePolicy::AtLeast(normal_now)),
                year_2300,
            ),
            ("unpinned with live_now=limit+1", None, over_limit),
        ] {
            let inner = FakePlatform::new(|| Ok(ServerCertVerified::assertion()));
            let bounded: Arc<dyn ServerCertVerifier> =
                Arc::new(WindowsFiletimeBoundsVerifier::new(inner.clone()));
            let verifier: Arc<dyn ServerCertVerifier> = match policy {
                Some(p) => Arc::new(TimeOverrideVerifier::with_policy(bounded, p)),
                None => bounded,
            };
            let res =
                verifier.verify_server_cert(&leaf, &intermediates, &server_name, &[], live_now);
            assert!(
                matches!(res, Err(Error::General(ref msg)) if msg.contains("FILETIME limit")),
                "{label}: expected fail-closed FILETIME limit error",
            );
            assert_eq!(
                inner.call_count.load(Ordering::Relaxed),
                0,
                "{label}: inner Windows verifier must never be called on overflow timestamp",
            );
        }
    }

    /// `WindowsFiletimeBoundsVerifier` guards only `verify_server_cert`;
    /// the signature-verification and supported-scheme methods must forward
    /// verbatim to the inner verifier.
    #[test]
    fn windows_filetime_bounds_verifier_delegates_non_now_methods_to_inner() {
        let inner = FakePlatform::new(|| Ok(ServerCertVerified::assertion()));
        let verifier = WindowsFiletimeBoundsVerifier::new(inner.clone());
        let (leaf, _intermediates, _server_name, _now) = dummy_args();
        let dss = sample_dss();

        assert!(
            matches!(
                verifier.verify_tls12_signature(b"msg", &leaf, &dss),
                Err(Error::PeerIncompatible(
                    PeerIncompatible::Tls12NotOfferedOrEnabled
                ))
            ),
            "tls12 signature verdict must come from the inner verifier",
        );
        assert!(
            verifier.verify_tls13_signature(b"msg", &leaf, &dss).is_ok(),
            "tls13 signature verdict must come from the inner verifier",
        );
        assert_eq!(
            verifier.supported_verify_schemes(),
            inner.supported_verify_schemes(),
            "supported schemes must be the inner verifier's set verbatim",
        );
    }

    /// `PreEpochSafeTimeProvider` never panics on a pre-1970 system clock:
    /// - When clamping is enabled (explicit `VerificationTimePolicy`),
    ///   pre-epoch readings return `Some(UnixTime(0))` so rustls proceeds
    ///   to `TimeOverrideVerifier` where `Exact(t)` / `AtLeast(floor)` runs.
    /// - When clamping is disabled (unpinned call), pre-epoch readings
    ///   return `None` so rustls fails cleanly with `FailedToGetCurrentTime`.
    /// - Post-epoch readings pass through verbatim so `AtLeast` keeps live
    ///   upper-bound expiry enforcement.
    #[test]
    fn pre_epoch_safe_time_provider_handles_pre_and_post_epoch_clocks() {
        use rustls::time_provider::TimeProvider;
        use std::time::{Duration, UNIX_EPOCH};

        let pre_epoch = UNIX_EPOCH - Duration::from_secs(86_400);
        let post_epoch = UNIX_EPOCH + Duration::from_secs(1_800_000_000);

        let clamped = PreEpochSafeTimeProvider::with_fixed_system_time(true, pre_epoch);
        assert_eq!(
            clamped.current_time(),
            Some(UnixTime::since_unix_epoch(Duration::ZERO)),
        );

        let unpinned = PreEpochSafeTimeProvider::with_fixed_system_time(false, pre_epoch);
        assert_eq!(unpinned.current_time(), None);

        let live = PreEpochSafeTimeProvider::with_fixed_system_time(true, post_epoch);
        assert_eq!(
            live.current_time(),
            Some(UnixTime::since_unix_epoch(Duration::from_secs(
                1_800_000_000
            ))),
        );
    }
}
