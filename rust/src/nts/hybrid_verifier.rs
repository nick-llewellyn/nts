//! Android-only hybrid TLS server-cert verifier.
//!
//! Wraps [`rustls_platform_verifier::Verifier`] so that the system trust
//! store (and any user / MDM-installed roots) remains the primary source
//! of truth for chain validation. When the platform reports
//! [`CertificateError::Revoked`] and a second look at the certificate's
//! revocation list (CRL) does not confirm it, this verifier retries the
//! chain against [`webpki_roots::TLS_SERVER_ROOTS`].
//!
//! # Why
//!
//! `rustls-platform-verifier` reports every failure of Android's
//! [`PKIXRevocationChecker`] as `Revoked`, and that checker fails hard in
//! one case that is not a revocation: the leaf names no OCSP responder
//! and its CRL cannot be fetched. Let's Encrypt certificates have carried
//! only a CRL URL since
//! <https://letsencrypt.org/2024/12/05/ending-ocsp.html>, and most public
//! NTS servers use them. CRLs are served over cleartext HTTP. The AAR
//! that ships with `rustls-platform-verifier` 0.7.1 permits the hosts it
//! knows, so the check normally works. It still fails when the host app
//! has its own network security config without those hosts, or when the
//! download fails.
//!
//! `webpki-roots` does not check revocation, so retrying any other
//! `Revoked` verdict would accept a certificate the platform had a reason
//! to refuse. A verdict is retried only if all of these hold:
//!
//! - The leaf names no OCSP responder. If it does, Android already accepts
//!   the certificate when the responder is unreachable, so a `Revoked`
//!   verdict has another cause.
//! - The server stapled no OCSP response. Android rejects a staple that is
//!   stale or badly signed, and the server chooses what it staples.
//! - [`CrlProbe`] finds that the CRL could not be downloaded, or that it
//!   does not list the certificate.
//!
//! The upstream verifier drops the reason for its verdict, so this is a
//! second check and not proof of what the first one found.
//!
//! An attacker who can block the CRL download can still have a revoked
//! certificate accepted, as with an OCSP responder. `PlatformOnly` closes
//! that gap for certificates without a responder.
//!
//! Every other failure category (`Expired`, `UnknownIssuer`,
//! `BadEncoding`, …) indicates a bad chain and propagates.
//!
//! # `TrustMode` gating (4.0.0)
//!
//! Both per-chain fallback arms are gated by the [`KeTrustMode`]
//! plumbed in at `HybridVerifier::new(trust_mode, crypto_provider)`. In
//! [`KeTrustMode::PlatformWithFallback`] (the default) both can fire. Up
//! to 13.x every `Revoked` verdict was retried; since 14.0 only those that
//! meet the conditions above are. In [`KeTrustMode::PlatformOnly`] both
//! arms are suppressed and the platform verifier's error propagates
//! verbatim — the `webpki-roots` anchor set is never consulted. This makes
//! `PlatformOnly` honour its "no static-bundle downgrade" intent at the
//! per-chain level on Android, not just at the build-time
//! `build_with_native_verifier` decision fixed in 3.0.0.
//!
//! # Defence-in-depth: native-verifier JNI failures
//!
//! `rustls-platform-verifier` 0.7.x maps every `JNIError` raised while
//! invoking the Kotlin `CertificateVerifier` glue to
//! `Error::General("failed to call native verifier: …")` (see
//! `rustls-platform-verifier-0.7.1/src/verification/android.rs`). The
//! most common cause in the wild is R8 / ProGuard dead-code-eliminating
//! the AAR's `org.rustls.platformverifier.*` classes when the host app
//! ships release builds without the keep rules contributed by the
//! `nts` plugin's `android/consumer-rules.pro`. The Rust side cannot
//! recover the AAR at
//! runtime, but it *can* avoid hard-failing every NTS-KE handshake by
//! retrying against `webpki-roots` — exactly the same safety net we
//! use for `Revoked`. We keep this fallback narrowly scoped to the
//! exact `Error::General` string surfaced by upstream so that other
//! `General` failures (e.g. `webpki` chain-building errors that bubble
//! up through the same variant) still propagate.
//!
//! [`PKIXRevocationChecker`]: https://developer.android.com/reference/java/security/cert/PKIXRevocationChecker

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, DigitallySignedStruct, Error, PeerIncompatible, RootCertStore,
    SignatureScheme,
};

use rustls_platform_verifier::Verifier as PlatformVerifier;

use crate::nts::ke::KeTrustMode;
use crate::nts::trust_state::TRUST_STATE;

/// Substring uniquely identifying the `Error::General` variant that
/// `rustls-platform-verifier` synthesises when a `JNIError` is raised
/// while invoking the Kotlin `CertificateVerifier` glue. Pinned to the
/// upstream format string so that breakage in the upstream wording
/// surfaces as a build-time test failure rather than a silent
/// behavioural regression.
const NATIVE_VERIFIER_JNI_MARKER: &str = "failed to call native verifier";

/// Asks the platform whether the leaf's CRL could not be downloaded, or was
/// and does not list it. Must return `false` in every other case, including
/// when it cannot answer, so that a failing probe never accepts a
/// certificate.
///
/// Arguments: end entity, intermediates.
pub(crate) type CrlProbe = fn(&CertificateDer<'_>, &[CertificateDer<'_>]) -> bool;

/// DER encoding of `id-ad-ocsp` (1.3.6.1.5.5.7.48.1), the access method
/// that marks an OCSP responder in a certificate.
const OCSP_ACCESS_METHOD: [u8; 10] = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01];

/// Whether the certificate names an OCSP responder. A plain search is
/// enough: a chance match elsewhere in the certificate only means that a
/// `Revoked` verdict is not retried.
fn names_ocsp_responder(cert: &CertificateDer<'_>) -> bool {
    cert.windows(OCSP_ACCESS_METHOD.len())
        .any(|window| window == OCSP_ACCESS_METHOD)
}

/// Platform-first verifier with a webpki-roots safety net for chains
/// that the platform reported as revoked without a CRL to confirm it.
///
/// Construction is cheap: the platform [`Verifier`][PlatformVerifier]
/// uses the provided `CryptoProvider` and the webpki-roots trust anchor
/// set is parsed lazily on first fallback (see
/// [`HybridVerifier::fallback`]). A fresh instance per `ClientConfig`
/// build is fine.
///
/// The per-chain fallback arms are gated by [`KeTrustMode`] passed at
/// construction time. [`KeTrustMode::PlatformWithFallback`] allows
/// them, for `Revoked` only under the conditions in the module docs;
/// [`KeTrustMode::PlatformOnly`] suppresses both fallback arms and
/// propagates the platform verifier's error verbatim. This makes
/// `PlatformOnly` honour its "no `webpki-roots` downgrade" intent at
/// the per-chain level, not just the build-time level fixed in 3.0.0.
#[derive(Debug)]
pub struct HybridVerifier {
    platform: Arc<dyn ServerCertVerifier>,
    /// Lazily built; the parsing cost of the bundled trust-anchor set is
    /// paid once, only on the first `Revoked` we actually see in the wild.
    /// Typed as `dyn ServerCertVerifier` so unit tests can pre-populate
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
    /// Last of the conditions for retrying a `Revoked` verdict.
    crl_probe: CrlProbe,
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
        Ok(Self {
            platform: Arc::new(PlatformVerifier::new(crypto_provider.clone())?),
            fallback: OnceLock::new(),
            fallback_count: AtomicU64::new(0),
            trust_mode,
            crypto_provider,
            #[cfg(target_os = "android")]
            crl_probe: crate::android_init::crl_unavailable_or_clean,
            // Never constructed in production off Android, where nothing
            // could answer.
            #[cfg(not(target_os = "android"))]
            crl_probe: |_, _| false,
        })
    }

    /// Test-only constructor that injects a fake [`ServerCertVerifier`]
    /// in place of the real platform verifier. Lets unit tests pin the
    /// `trust_mode` gating on synthesised platform errors without
    /// standing up a real platform-verifier dependency or an Android
    /// runtime.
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
            crl_probe: |_, _| true,
        }
    }

    /// Test-only constructor that injects both a fake platform
    /// verifier *and* a pre-populated fake fallback. Lets unit tests
    /// exercise the successful-fallback success path — the `Ok` arm
    /// of the `if result.is_ok()` block in each of the two curated
    /// fallback paths of [`Self::verify_server_cert`] — without
    /// having to construct a chain that actually validates against
    /// the bundled `webpki-roots`. The fallback is `.set()` into the
    /// `OnceLock` at construction so `verify_server_cert` reaches it
    /// without triggering the lazy webpki-roots build path.
    #[cfg(test)]
    pub(crate) fn with_platform_and_fallback(
        trust_mode: KeTrustMode,
        platform: Arc<dyn ServerCertVerifier>,
        fallback: Arc<dyn ServerCertVerifier>,
    ) -> Self {
        let fallback_lock = OnceLock::new();
        // The lock is freshly constructed and uniquely owned within
        // this function, so `set` cannot fail. Use `.expect()` rather
        // than `let _ =` so a future refactor that reorders the
        // construction (e.g. populating the lock elsewhere before
        // this point) fails loudly at the construction site rather
        // than silently no-opping the `set` and leaving the verifier
        // exercising the lazy `webpki-roots` build path the test seam
        // was meant to bypass. NB: the *production* lazy-init in
        // `Self::fallback()` deliberately uses `let _ = ... .set(...)`
        // because the race-loser there must silently drop its own
        // verifier — that pattern is correct in context and must not
        // be changed in lockstep with this site.
        fallback_lock
            .set(fallback)
            .expect("fresh OnceLock cannot already be set");
        Self {
            platform,
            fallback: fallback_lock,
            fallback_count: AtomicU64::new(0),
            trust_mode,
            crypto_provider: crate::nts::ke::nts_crypto_provider(),
            crl_probe: |_, _| true,
        }
    }

    /// Replace the probe of a verifier built by one of the constructors
    /// above, whose own probe allows the retry.
    #[cfg(test)]
    pub(crate) fn with_crl_probe(mut self, crl_probe: CrlProbe) -> Self {
        self.crl_probe = crl_probe;
        self
    }

    /// Whether a `Revoked` verdict from the platform may be retried, as set
    /// out in the module docs. The probe goes last because it repeats part
    /// of the platform's check.
    fn may_retry_revoked(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        ocsp_response: &[u8],
    ) -> bool {
        ocsp_response.is_empty()
            && !names_ocsp_responder(end_entity)
            && (self.crl_probe)(end_entity, intermediates)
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
            Err(Error::InvalidCertificate(CertificateError::Revoked))
                if self.trust_mode == KeTrustMode::PlatformWithFallback
                    && self.may_retry_revoked(end_entity, intermediates, ocsp_response) =>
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
                        "platform verifier reported Revoked for {host}, but a second CRL check did not confirm it; webpki-roots fallback accepted the chain (blocked CRL downloads are one cause — see the README's Android notes on android:networkSecurityConfig)",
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
                        "platform verifier failed via JNI for {host} ({msg}); webpki-roots fallback accepted the chain (likely R8 stripped org.rustls.platformverifier.* — see the nts plugin's android/consumer-rules.pro for the required keep rules)",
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

    /// Pin the marker substring against the exact format string upstream
    /// emits in `rustls-platform-verifier-0.7.x`. If the upstream wording
    /// changes (e.g. on a major bump) this test fails loudly so the
    /// fallback can be re-pointed at the new variant rather than silently
    /// stop catching JNI failures.
    #[test]
    fn jni_marker_matches_upstream_format() {
        // Upstream synthesises:
        //   `Error::General(format!("failed to call native verifier: {e:?}"))`
        // (see rustls-platform-verifier-0.7.1/src/verification/android.rs).
        // We mirror the exact prefix; any `{e:?}` payload still satisfies
        // `contains`.
        let synthesised = format!("failed to call native verifier: {:?}", "Error");
        assert!(
            synthesised.contains(NATIVE_VERIFIER_JNI_MARKER),
            "upstream format string drifted; expected to contain `{NATIVE_VERIFIER_JNI_MARKER}`, got `{synthesised}`",
        );
    }

    /// `nts-2lh` acceptance criterion: when constructed with
    /// `KeTrustMode::PlatformOnly`, the verifier propagates the
    /// platform's `Revoked` verdict verbatim. The `webpki-roots`
    /// fallback must not run, so `fallback_count` stays at 0.
    #[test]
    fn platform_only_propagates_revoked_without_fallback() {
        let fake = FakePlatform::new(|| Err(Error::InvalidCertificate(CertificateError::Revoked)));
        let verifier = HybridVerifier::with_platform(KeTrustMode::PlatformOnly, fake.clone());
        let (leaf, intermediates, server_name, now) = dummy_args();
        let result = verifier.verify_server_cert(&leaf, &intermediates, &server_name, &[], now);
        assert!(
            matches!(
                result,
                Err(Error::InvalidCertificate(CertificateError::Revoked))
            ),
            "expected Revoked propagated verbatim; got {result:?}",
        );
        assert_eq!(fake.call_count.load(Ordering::Relaxed), 1);
        assert_eq!(verifier.fallback_count(), 0);
    }

    /// `nts-2lh` acceptance criterion: when constructed with
    /// `KeTrustMode::PlatformOnly`, an `Error::General` carrying the
    /// JNI marker (R8 / ProGuard stripped the AAR's
    /// `org.rustls.platformverifier.*` glue) propagates verbatim
    /// without consulting `webpki-roots`.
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
            other => panic!("expected Err(General(JNI marker)); got {other:?}"),
        }
        assert_eq!(fake.call_count.load(Ordering::Relaxed), 1);
        assert_eq!(verifier.fallback_count(), 0);
    }

    /// `nts-2lh` acceptance criterion: a non-fallback-eligible
    /// platform error (e.g. `UnknownIssuer`) propagates verbatim in
    /// both `PlatformWithFallback` and `PlatformOnly` modes; the
    /// `trust_mode` gating only affects the two curated arms.
    #[test]
    fn unknown_issuer_propagates_in_both_modes() {
        for trust_mode in [KeTrustMode::PlatformWithFallback, KeTrustMode::PlatformOnly] {
            let fake = FakePlatform::new(|| {
                Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
            });
            let verifier = HybridVerifier::with_platform(trust_mode.clone(), fake.clone());
            let (leaf, intermediates, server_name, now) = dummy_args();
            let result = verifier.verify_server_cert(&leaf, &intermediates, &server_name, &[], now);
            assert!(
                matches!(
                    result,
                    Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
                ),
                "{trust_mode:?}: expected UnknownIssuer verbatim; got {result:?}",
            );
            assert_eq!(verifier.fallback_count(), 0);
        }
    }

    /// `PlatformWithFallback` regression test plus `nts-7di`
    /// acceptance criterion: the historical safety net still fires
    /// for `Revoked` so that 4.0.0's strict `PlatformOnly` change
    /// does not accidentally regress the default behaviour, AND
    /// when the fallback itself also rejects the chain (the stub
    /// `b"leaf-stub"` will never validate against webpki-roots) no
    /// fallback is attributed: this verifier's per-instance
    /// `fallback_count()` stays at 0.
    ///
    /// Because the `log::warn!` and `record_fallback()` calls now
    /// share the same `if result.is_ok()` predicate (and
    /// `record_fallback()` bumps the per-instance counter and the
    /// process-global `TRUST_STATE.android_hybrid_fallback_count`
    /// in lockstep), the per-instance assertion below is a proxy
    /// for "no `WARN nts::hybrid_verifier` line was emitted on
    /// *this verifier's* verify call". The process-wide invariant
    /// `(grep -c WARN nts::hybrid_verifier) ==
    /// nts_trust_status().android_hybrid_fallback_count` also
    /// holds by construction, but is not what this single-verifier
    /// test directly asserts.
    ///
    /// We assert the fallback was *attempted* (the platform-result
    /// error transforms into a `webpki`-flavoured error rather than
    /// the original `Revoked`); the exact error shape from the
    /// webpki-roots verifier on the stub leaf is unimportant.
    #[test]
    fn platform_with_fallback_revoked_dual_failure_does_not_attribute() {
        let fake = FakePlatform::new(|| Err(Error::InvalidCertificate(CertificateError::Revoked)));
        let verifier =
            HybridVerifier::with_platform(KeTrustMode::PlatformWithFallback, fake.clone());
        let (leaf, intermediates, server_name, now) = dummy_args();
        let result = verifier.verify_server_cert(&leaf, &intermediates, &server_name, &[], now);
        assert!(
            !matches!(
                result,
                Err(Error::InvalidCertificate(CertificateError::Revoked))
            ),
            "fallback path was not taken: result still carries the platform's Revoked verdict ({result:?})",
        );
        assert_eq!(fake.call_count.load(Ordering::Relaxed), 1);
        assert_eq!(
            verifier.fallback_count(),
            0,
            "stub leaf cannot validate against webpki-roots, so the fallback failed; \
             `fallback_count` must stay at 0 to keep the warn/counter alignment \
             (no `WARN nts::hybrid_verifier` line is emitted on a failed fallback)",
        );
    }

    /// `nts-7di` acceptance criterion (JNI-marker arm): when the
    /// platform raises an `Error::General` carrying the JNI marker
    /// AND the webpki-roots fallback also rejects the chain, no
    /// fallback is attributed to this verifier (per-instance
    /// `fallback_count()` stays at 0) and — by virtue of sharing
    /// the `if result.is_ok()` predicate with `record_fallback()`
    /// — no `WARN nts::hybrid_verifier` line is emitted on this
    /// verifier's verify call. The result carries the fallback's
    /// webpki rejection, not the original `General` JNI error.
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
        // The fallback path was taken: the result is no longer the
        // platform's JNI-marker `General` error.
        match &result {
            Err(Error::General(msg)) => {
                assert!(
                    !msg.contains(NATIVE_VERIFIER_JNI_MARKER),
                    "fallback path was not taken: result still carries the platform's JNI marker ({msg:?})",
                );
            }
            // Any non-`General` error (e.g. a webpki-flavoured
            // `InvalidCertificate` variant) is also acceptable — it
            // proves the fallback ran. Only an unexpected `Ok` would
            // be wrong here, and the stub leaf cannot validate.
            Ok(_) => panic!("stub leaf unexpectedly validated against webpki-roots"),
            Err(_) => {}
        }
        assert_eq!(fake.call_count.load(Ordering::Relaxed), 1);
        assert_eq!(
            verifier.fallback_count(),
            0,
            "stub leaf cannot validate against webpki-roots, so the fallback failed; \
             `fallback_count` must stay at 0 to keep the warn/counter alignment \
             (no `WARN nts::hybrid_verifier` line is emitted on a failed fallback)",
        );
    }

    /// A `Revoked` verdict is final unless every condition for the retry
    /// holds, although the fallback would accept the chain each time.
    #[test]
    fn platform_with_fallback_retries_revoked_only_if_every_condition_holds() {
        // authorityInfoAccess values as OpenSSL encodes them, each with the
        // location "u": one names a responder, the other only the issuer's
        // certificate. Written out, so that a wrong constant fails here.
        let with_responder =
            b"\x30\x0f\x30\x0d\x06\x08\x2b\x06\x01\x05\x05\x07\x30\x01\x86\x01u".to_vec();
        let ca_issuers =
            b"\x30\x0f\x30\x0d\x06\x08\x2b\x06\x01\x05\x05\x07\x30\x02\x86\x01u".to_vec();

        let unavailable: CrlProbe = |_, _| true;
        let not_the_cause: CrlProbe = |_, _| false;
        let must_not_run: CrlProbe = |_, _| panic!("probe must not run");
        for (name, leaf, staple, probe, retried) in [
            ("CRL unavailable", &ca_issuers, &b""[..], unavailable, true),
            ("listed in the CRL", &ca_issuers, b"", not_the_cause, false),
            (
                "stapled response",
                &ca_issuers,
                b"stale",
                must_not_run,
                false,
            ),
            (
                "names a responder",
                &with_responder,
                b"",
                must_not_run,
                false,
            ),
            ("both", &with_responder, b"stale", must_not_run, false),
        ] {
            let platform =
                FakePlatform::new(|| Err(Error::InvalidCertificate(CertificateError::Revoked)));
            let fallback = FakePlatform::new(|| Ok(ServerCertVerified::assertion()));
            let verifier = HybridVerifier::with_platform_and_fallback(
                KeTrustMode::PlatformWithFallback,
                platform,
                fallback.clone(),
            )
            .with_crl_probe(probe);
            let (_, intermediates, server_name, now) = dummy_args();
            let result = verifier.verify_server_cert(
                &CertificateDer::from(leaf.clone()),
                &intermediates,
                &server_name,
                staple,
                now,
            );
            let still_revoked = matches!(
                result,
                Err(Error::InvalidCertificate(CertificateError::Revoked))
            );
            assert_eq!(result.is_ok(), retried, "{name}");
            assert_eq!(still_revoked, !retried, "{name}");
            let calls = u64::from(retried);
            assert_eq!(fallback.call_count.load(Ordering::Relaxed), calls, "{name}");
            assert_eq!(verifier.fallback_count(), calls, "{name}");
        }
    }

    /// The probe sees the chain of the handshake.
    #[test]
    fn the_crl_probe_sees_the_chain() {
        let platform =
            FakePlatform::new(|| Err(Error::InvalidCertificate(CertificateError::Revoked)));
        let fallback = FakePlatform::new(|| Ok(ServerCertVerified::assertion()));
        let verifier = HybridVerifier::with_platform_and_fallback(
            KeTrustMode::PlatformWithFallback,
            platform,
            fallback,
        )
        .with_crl_probe(|leaf, intermediates| {
            leaf.as_ref() == b"leaf-stub"
                && intermediates == [CertificateDer::from(b"intermediate".to_vec())]
        });
        let (leaf, _, server_name, now) = dummy_args();
        let intermediates = [CertificateDer::from(b"intermediate".to_vec())];
        let result = verifier.verify_server_cert(&leaf, &intermediates, &server_name, &[], now);
        assert!(result.is_ok());
    }

    /// The probe can cost a second, so it runs only when its answer can
    /// change the outcome.
    #[test]
    fn the_crl_probe_runs_only_for_a_retriable_revoked_verdict() {
        let revoked: fn() -> Error = || Error::InvalidCertificate(CertificateError::Revoked);
        let jni: fn() -> Error = || Error::General(NATIVE_VERIFIER_JNI_MARKER.to_owned());
        let issuer: fn() -> Error = || Error::InvalidCertificate(CertificateError::UnknownIssuer);
        for (mode, verdict) in [
            (KeTrustMode::PlatformOnly, revoked),
            (KeTrustMode::PlatformOnly, jni),
            (KeTrustMode::PlatformWithFallback, jni),
            (KeTrustMode::PlatformWithFallback, issuer),
        ] {
            let platform = FakePlatform::new(move || Err(verdict()));
            let fallback = FakePlatform::new(|| Ok(ServerCertVerified::assertion()));
            let verifier = HybridVerifier::with_platform_and_fallback(mode, platform, fallback)
                .with_crl_probe(|_, _| panic!("probe must not run"));
            let (leaf, intermediates, server_name, now) = dummy_args();
            let _ = verifier.verify_server_cert(&leaf, &intermediates, &server_name, &[], now);
        }
    }

    /// Off Android nothing can answer the probe, so a verifier built by
    /// the production constructor must not retry.
    #[test]
    fn the_production_probe_fails_closed_off_android() {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = HybridVerifier::new(KeTrustMode::PlatformWithFallback, provider)
            .expect("HybridVerifier::new");
        let (leaf, intermediates, _, _) = dummy_args();
        assert!(!(verifier.crl_probe)(&leaf, &intermediates));
    }

    /// `nts-6ff` acceptance criterion (Revoked arm): when the
    /// platform raises `Revoked` AND the (injected fake) fallback
    /// accepts the chain, the success path through the `Revoked`
    /// arm's `if result.is_ok()` block is exercised end-to-end:
    /// `verify_server_cert` returns `Ok`, the per-instance
    /// `fallback_count()` bumps to 1, and the process-global
    /// `TRUST_STATE.android_hybrid_fallback_count` increments in
    /// lockstep via `record_fallback()`.
    ///
    /// Companion to
    /// `platform_with_fallback_revoked_dual_failure_does_not_attribute`
    /// above; together they pin both branches of the shared
    /// `if result.is_ok()` predicate that gates the warn line and
    /// the counter bump in `verify_server_cert`.
    ///
    /// `TRUST_STATE` is process-global, so its post-condition is
    /// "incremented by at least 1" rather than an exact-value
    /// equality: other tests in the same `cargo test --lib` run
    /// may also bump it concurrently. The per-instance
    /// `fallback_count() == 1` is the strong, race-free assertion
    /// that the success path ran exactly once for *this* verifier.
    #[test]
    fn platform_with_fallback_revoked_success_path_attributes_fallback() {
        let platform =
            FakePlatform::new(|| Err(Error::InvalidCertificate(CertificateError::Revoked)));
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
        assert_eq!(
            verifier.fallback_count(),
            1,
            "per-instance fallback_count must bump exactly once when the fallback accepts",
        );
        let trust_state_after = TRUST_STATE.snapshot().android_hybrid_fallback_count;
        assert!(
            trust_state_after > trust_state_before,
            "TRUST_STATE.android_hybrid_fallback_count must increment in lockstep with \
             record_fallback() (before: {trust_state_before}, after: {trust_state_after})",
        );
    }

    /// `nts-6ff` acceptance criterion (JNI-marker arm): the
    /// JNI-flavoured platform error is the second of the two
    /// fallback-eligible cases curated by `verify_server_cert`.
    /// When the (injected fake) fallback accepts the chain, the
    /// success path through the JNI-marker arm's `if result.is_ok()`
    /// block is exercised end-to-end. Same shape and assertions as
    /// the `Revoked` companion above.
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
        assert_eq!(
            verifier.fallback_count(),
            1,
            "per-instance fallback_count must bump exactly once when the fallback accepts",
        );
        let trust_state_after = TRUST_STATE.snapshot().android_hybrid_fallback_count;
        assert!(
            trust_state_after > trust_state_before,
            "TRUST_STATE.android_hybrid_fallback_count must increment in lockstep with \
             record_fallback() (before: {trust_state_before}, after: {trust_state_after})",
        );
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
