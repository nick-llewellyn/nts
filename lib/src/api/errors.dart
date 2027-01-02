// Hand-written public error contract for `package:nts`.
//
// Pairs with `lib/src/api/models.dart` to form the package's stable
// public surface. The wrapper functions in `lib/src/api/nts.dart`
// catch the FRB-generated `NtsError` and convert it to one of the
// variants defined here so consumer code never imports anything from
// `lib/src/ffi/`.
//
// Design notes:
// - `NtsError` is a Dart 3 `sealed class`, not a `freezed` class, so
//   exhaustive `switch (err) { ... }` in consumers does not require
//   `freezed_annotation` on the consumer side.
// - Variants whose precondition is "the TLS handshake had at least
//   reached config-build time" carry an optional `trustBackend`
//   field with the per-handshake trust-anchor backend resolved by
//   the Rust-side handshake (and on Android upgraded to
//   `TrustBackend.platformWithHybridFallback` if the hybrid
//   verifier's per-instance fallback counter incremented during the
//   handshake). New in 3.0.0; unaffected variants
//   (`invalidSpec`, `trustBackendUnavailable`, `internal`) carry
//   no `trustBackend` field.
// - Every variant with a non-`trustBackend` payload uses a
//   named-parameter constructor (`NtsError.keProtocol(message: ...,
//   trustBackend: ...)`, `NtsError.invalidSpec(message: ...)`,
//   etc.). The five `trustBackend`-carrying variants made the
//   move in 3.0.0; the three remaining single-payload variants
//   (`invalidSpec`, `trustBackendUnavailable`, `internal`) made the
//   move in 4.0.0 for surface uniformity. The pre-3.x back-compat
//   surface — the `field0` getter aliases and the underscore-
//   prefixed typedef aliases (`NtsError_InvalidSpec`, ...) — was
//   removed in 6.0.0 after three major-version lines of deprecation.

import 'models.dart' show TrustBackend;
import 'strict_clock.dart' show StrictClockError;

/// Phase of an `ntsQuery` or `ntsWarmCookies` call whose wall-clock
/// budget elapsed.
///
/// Carried as the payload of [NtsError]'s `timeout` variant so callers
/// can attribute a failure to a specific pre-NTP step instead of
/// inspecting free-form diagnostic strings. The Rust-side KE-pipeline
/// taxonomy maps onto this enum. [bridgeSaturation] covers both
/// bridge queues, before network work starts. The [ntp] variant covers the UDP
/// send/recv phase, and the three `dns*` variants distinguish saturation
/// (cap full), a refused worker-thread spawn, and timeout (resolver
/// slow). See `ARCHITECTURE.md`'s
/// "Phase attribution and timings" section for the full diagnostic
/// shape.
enum TimeoutPhase {
  /// The budget elapsed at the isolate-local admission gate or while
  /// waiting for a worker in the shared native pool. No network work
  /// starts, so `trustBackend` is always `null`. Reduce concurrent
  /// fan-out; raising `bridgeConcurrencyCap` cannot add native workers.
  bridgeSaturation,

  /// Bounded DNS resolver pool was already at capacity when the call
  /// arrived, so admission was refused without spawning a worker.
  /// Distinct from [dnsTimeout]: raising `dnsConcurrencyCap` or
  /// waiting for the in-flight pool to drain is the appropriate
  /// remediation, not lengthening `timeout`. Counted by
  /// [NtsDnsPoolStats.refused].
  dnsSaturation,

  /// A resolver pool slot was granted, but the operating system refused
  /// to create the worker thread (`EAGAIN` / `ENOMEM`).
  ///
  /// Distinct from [dnsSaturation] in remediation, not just in cause:
  /// the cap was *not* the binding constraint here, so raising
  /// `dnsConcurrencyCap` would make matters worse by admitting more
  /// lookups the process cannot service. The process is at a thread or
  /// memory ceiling — shedding concurrent load elsewhere, or raising
  /// the process thread limit, is what helps. Lengthening `timeout`
  /// does not, since nothing is waiting. Counted by
  /// [NtsDnsPoolStats.spawnFailed].
  dnsSpawnFailed,

  /// DNS resolution exceeded the remaining budget. Since 13.0, time
  /// spent starting the resolver worker reduces the time left to wait
  /// for its result. Earlier releases used the budget measured before
  /// startup.
  ///
  /// Lengthening `timeout` *or* swapping in a faster recursive resolver
  /// are the appropriate remediations; raising the concurrency cap would
  /// only allow more threads to wedge in the same lookup.
  dnsTimeout,

  /// Per-address `TcpStream::connect_timeout` budget elapsed before any
  /// KE-host candidate accepted, or the global deadline expired before
  /// the connect loop could try the next address.
  connect,

  /// TLS handshake / initial NTS-KE request write tripped the deadline.
  /// In TLS 1.3 the first write is what completes the
  /// ClientHello/ServerHello/Finished round-trip. Since 13.0, the client
  /// sets the socket timeout to the remaining call budget before each
  /// read, write and flush. Earlier releases could exceed the deadline
  /// within a single TLS stream call if a message arrived in fragments.
  tls,

  /// Read of the NTS-KE response records exceeded the remaining budget
  /// -- the server completed TLS but is now drip-feeding (or has
  /// stalled completely on) the record exchange. Also reported to a
  /// caller whose own handshake finished at or after its deadline: a
  /// late success is a timeout for that caller only, and callers
  /// sharing the handshake keep their own deadlines. New in 13.0;
  /// earlier releases could return such a late success.
  keRecordIo,

  /// AEAD-NTPv4 UDP send / recv exceeded the remaining budget. Either
  /// the destination is unreachable or the wire round-trip time was too
  /// long for the configured budget. Also reported for a reply received
  /// at or after the deadline: a late reply is a timeout, not a sample.
  /// New in 13.0; earlier releases could return such a late sample.
  ntp,
}

/// Where in an `ntsQuery` / `ntsWarmCookies` / `ntsGetTimeStrict`
/// call a strict clock read failed.
///
/// Carried as the `stage` of [NtsError.clockFault]. The first five
/// stages are Rust-authored and fire inside the native core, which
/// runs every security-relevant clock read strictly for every caller;
/// the last three are Dart-authored and only fire on the strict
/// surfaces (`ntsGetTimeStrict`, `NtsClient.getTimeStrict`, or a
/// `context` passed to the lower-level wrappers). Rust names the Dart
/// stages `Await` and `Return`; they are spelled [awaitResult] and
/// [attribution] here because `await` and `return` are reserved.
enum ClockFaultStage {
  /// Binding the call-wide budget on entry (Rust), or admitting the
  /// call through the Dart bridge gate — the enqueue read, the sweep,
  /// or the re-read on admission. A strict call parked in the gate also
  /// fails here when `NtsBridge.dispose()` runs or the gate's own clock
  /// fails (13.0), whether or not its context still reads.
  admission,

  /// Inside the NTS-KE handshake's own deadline: DNS, connect, TLS or
  /// record I/O.
  handshake,

  /// Session-table work: the singleflight budget or wait, the idle
  /// TTL check, the LRU prune, or the access-time refresh.
  session,

  /// Arming the UDP setup or `send` / `recv` deadlines against the
  /// call-wide budget.
  udp,

  /// Stamping the wire receipt, bracketing the round trip (a
  /// `StrictClockSuspendedInFlight` fault), or recording the
  /// replay-guard entry.
  receipt,

  /// Re-reading the strict budget between awaited bridge calls, or
  /// re-validating the context after one returned.
  awaitResult,

  /// Attributing a returned sample's receipt stamp to the strict
  /// context: a missing or foreign stamp, or a stamp that does not
  /// order against the context's own readings.
  attribution,

  /// Taking the anchor reading for the returned `StrictSyncedTime`.
  projection,
}

/// Typed reason a TLS server certificate was rejected during NTS-KE.
///
/// Carried on [NtsErrorKeProtocol.certReason] when `rustls` rejects the
/// peer certificate (`rustls::Error::InvalidCertificate`); `null` for
/// every other [NtsError.keProtocol] failure (TLS alerts, record errors,
/// time errors, NTS-KE framing or negotiation violations). Mapped from
/// the typed `rustls::CertificateError` variant, never from message
/// text. New in 14.0.
///
/// **Unauthenticated diagnostic only:** a rejected certificate has not
/// been authenticated — any on-path peer can present an expired,
/// not-yet-valid, untrusted, mismatched, or revoked certificate. Treat
/// this value strictly as a hint for diagnostics and user-facing
/// messages, never as evidence of the current time or proof of
/// interception.
///
/// **Platform verifier reporting differs by backend:**
/// - `TrustMode.bundledOnly`, `TrustMode.custom`, and Linux platform
///   mode use `webpki`, which distinguishes validity ([expired],
///   [notYetValid]), issuer ([unknownIssuer]), hostname
///   ([nameMismatch]), and [other]; these modes do not perform
///   revocation checking and do not emit [revoked].
/// - Android's package verifier (plus Rust hostname checking) checks
///   leaf revocation in addition to chain validity, issuer, and
///   hostname, and can emit all six variants ([expired], [notYetValid],
///   [unknownIssuer], [nameMismatch], [revoked], [other]); when a
///   non-null `VerificationTime` is supplied on Android,
///   `TrustMode.platformWithFallback` routes to `webpki` (no
///   revocation checking).
/// - Apple (`Security.framework` via `rustls-platform-verifier` 0.7.1)
///   does not separate expired or not-yet-valid verdicts and reports
///   [other] when the OS does not classify a rejection.
/// - Windows and other platform verifiers report only the reasons the
///   underlying OS verifier distinguishes, and [other] otherwise.
enum CertificateRejectionReason {
  /// Server certificate is past its `notAfter` validity bound.
  expired,

  /// Server certificate is before its `notBefore` validity bound.
  notYetValid,

  /// Server certificate chain did not anchor to a trusted issuer.
  unknownIssuer,

  /// Server certificate did not match the requested host name or IP.
  nameMismatch,

  /// Server certificate was reported as revoked.
  revoked,

  /// Certificate rejection whose cause is outside the variants above
  /// or was not distinguished by the platform verifier.
  other,
}

/// Typed diagnostic cause of an [NtsError.network] failure.
///
/// Carried on [NtsErrorNetwork.cause]. Mapped from the failing step
/// ([dnsFailure] for DNS errors or empty resolved address lists) and
/// `std::io::ErrorKind` — never by parsing error message text. New in
/// 14.0.
///
/// **Multi-address winner rule (TCP and UDP):** when a host resolves to
/// multiple addresses that fail differently, the winning cause follows
/// [connectionLost] > [refused] > [unreachable] > [other] (ties take
/// the final attempt). [dnsFailure] cannot mix with per-address
/// failures because DNS runs before the address loop.
///
/// **Diagnostic hint only — does not prove the device is offline:** a
/// DNS failure can reflect a missing domain or broken resolver rather
/// than lost connectivity, and an on-path attacker or firewall can
/// induce any of these causes.
enum NetworkErrorCause {
  /// DNS lookup failed or returned no addresses.
  dnsFailure,

  /// Destination host or network was unreachable.
  unreachable,

  /// Connection attempt was actively refused.
  refused,

  /// An established or in-progress connection dropped or reset.
  connectionLost,

  /// Any other socket or transport failure.
  other,
}

/// Failure surface for `ntsQuery` and `ntsWarmCookies`.
///
/// Sealed: every concrete instance is one of the eleven variants
/// declared below, and exhaustive `switch (err) { ... }` on an
/// `NtsError` value is checked at compile time. Implements [Exception]
/// so `try { ... } on NtsError catch (err)` and `try { ... } on
/// Exception catch (err)` both bind it.
sealed class NtsError implements Exception {
  const NtsError._();

  /// `spec` was rejected before any I/O happened.
  const factory NtsError.invalidSpec({required String message}) =
      NtsErrorInvalidSpec;

  /// Plain TCP/UDP I/O error or connection failure (DNS lookup
  /// failure, connection refused, reset, or bare close without a TLS
  /// alert).
  ///
  /// Since 14.0, TLS certificate rejections, TLS alerts, post-handshake
  /// TLS record errors, and TLS-time errors (`FailedToGetCurrentTime`)
  /// surface as [NtsError.keProtocol] rather than [NtsError.network]
  /// (earlier releases routed them here). `trustBackend` carries the
  /// per-handshake trust-anchor backend resolved before the failure
  /// fired (when the failure happened post-`build_tls_config`), or
  /// `null` when the failure pre-dated config construction.
  /// [NtsErrorNetwork.cause] carries the typed diagnostic cause (does
  /// not prove the device is offline).
  const factory NtsError.network({
    required String message,
    TrustBackend? trustBackend,
    NetworkErrorCause cause,
  }) = NtsErrorNetwork;

  /// TLS handshake or NTS-KE record exchange failed.
  ///
  /// Since 14.0, this variant covers all TLS certificate rejections
  /// (untrusted issuer, expired, not yet valid, name mismatch,
  /// revoked), TLS alerts (including `handshake_failure` and
  /// `insufficient_security` refusals under
  /// [CryptoPolicy.strictPostQuantum]), post-handshake TLS record
  /// errors, and TLS-time errors (`FailedToGetCurrentTime`), in
  /// addition to NTS-KE record violations. Earlier releases surfaced
  /// those TLS stream failures as [NtsError.network]. When `rustls`
  /// rejects the server certificate, [NtsErrorKeProtocol.certReason]
  /// carries the typed [CertificateRejectionReason] (diagnostic hint
  /// only — unauthenticated and never evidence of the current time).
  /// See [NtsError.network] for `trustBackend` semantics.
  const factory NtsError.keProtocol({
    required String message,
    TrustBackend? trustBackend,
    CertificateRejectionReason? certReason,
  }) = NtsErrorKeProtocol;

  /// NTPv4 packet parsing or extension validation failed, or the server
  /// refused the request. See [NtsError.network] for `trustBackend`
  /// semantics and [NtsErrorNtpProtocol.kissCode] for refusals.
  const factory NtsError.ntpProtocol({
    required String message,
    TrustBackend? trustBackend,
    String? kissCode,
  }) = NtsErrorNtpProtocol;

  /// AEAD seal/open failed (tag mismatch).
  ///
  /// Reserved for cryptographic-verification failures of the AEAD
  /// primitive itself on a fully negotiated algorithm — i.e. the
  /// `Aes128Siv`/`Aes256Siv`/`Aes128GcmSiv`/`Aes256GcmSiv`
  /// `decrypt`/`encrypt` call returned an error against a key derived
  /// from the TLS exporter. Pre-tag wire-shape errors (malformed nonce
  /// lengths, or ciphertexts shorter than the authentication tag)
  /// surface as non-refusal [NtsError.ntpProtocol] instead and retain
  /// the session. A monitoring rule wired to "tag mismatch" alarms
  /// should key on this variant only.
  ///
  /// AEAD-algorithm *negotiation* failures during NTS-KE — a server
  /// picking an AEAD identifier this client does not implement —
  /// surface as [NtsError.keProtocol] instead, not as
  /// [NtsError.authentication]. The primary path is
  /// `KeError::UnsupportedAead` raised inside
  /// `rust/src/nts/ke.rs::validate_response` and routed to
  /// `KeProtocol` by the catch-all arm of the
  /// `From<KeError> for NtsError` impl in `rust/src/api/nts.rs`.
  /// The defence-in-depth path (`AeadError::UnsupportedAlgorithm`,
  /// only reached if validation is bypassed) is routed to the same
  /// `KeProtocol` variant by the explicit arm of the
  /// `From<AeadError> for NtsError` impl in the same file. See the
  /// `describeError` dartdoc in
  /// `example/lib/src/state/nts_format.dart` for the example app's
  /// rendering of the same routing.
  const factory NtsError.authentication({
    required String message,
    TrustBackend? trustBackend,
  }) = NtsErrorAuthentication;

  /// Wall-clock budget elapsed inside one of the call's pre-NTP or NTP
  /// phases. The [TimeoutPhase] payload identifies which phase tripped
  /// the deadline so callers can choose the right remediation.
  ///
  /// `trustBackend` is typed as nullable to keep the Rust `KeFailure`
  /// attribution contract honest at the FFI boundary, but in
  /// practice every phase raised inside the Rust handshake pipeline
  /// fires after `build_tls_config` returned `Ok` and therefore carries
  /// the resolved backend. Rust `perform_handshake` calls
  /// `build_tls_config` before any DNS, connect, or TLS I/O begins,
  /// then attaches the resolved backend (via the per-call
  /// `attribute` closure) to every subsequent failure site —
  /// `dnsSaturation`, `dnsSpawnFailed`, and `dnsTimeout` from the
  /// bounded resolver,
  /// `connect` from the per-address `TcpStream::connect_timeout`
  /// loop, `tls` from the rustls handshake / write / flush window,
  /// `keRecordIo` from the chunked record-read loop, and the
  /// post-handshake UDP-leg `ntp` phase. The Android per-instance
  /// hybrid-fallback upgrade is reflected when the
  /// `HybridVerifier`'s fallback counter incremented during the TLS
  /// write/flush window. The one exception is
  /// [TimeoutPhase.bridgeSaturation], which fires before network
  /// work starts, whether in the Dart gate or in the native worker
  /// queue, and therefore always carries a `null` backend.
  const factory NtsError.timeout({
    required TimeoutPhase phase,
    TrustBackend? trustBackend,
  }) = NtsErrorTimeout;

  /// Cookie jar empty after a handshake (server delivered none).
  /// Always post-handshake, so `trustBackend` is populated when the
  /// caller cares to inspect which backend authenticated the chain
  /// that produced the empty pool.
  const factory NtsError.noCookies({TrustBackend? trustBackend}) =
      NtsErrorNoCookies;

  /// Caller selected `TrustMode.platformOnly` and the platform
  /// trust-anchor backend could not be initialised, constructed, or
  /// honour the call's verification-time policy (for example,
  /// native-verifier construction failed, Android JNI bootstrap has not
  /// succeeded yet since 12.0.0, or a non-null `VerificationTime` was
  /// supplied on Android since 13.0.0, where `checkServerTrusted` ties
  /// intermediate and root checks to the device clock). Surfaced
  /// instead of silently downgrading to the `webpki-roots` static
  /// bundle. Also raised when `TrustMode.custom` fails to parse or load
  /// `customRoots`. The payload carries the underlying diagnostic. New
  /// in 3.0.0; consumers using exhaustive `switch (err) { ... }` on
  /// `NtsError` must add an arm for this variant.
  const factory NtsError.trustBackendUnavailable({required String message}) =
      NtsErrorTrustBackendUnavailable;

  /// Bug guard for unreachable internal states.
  const factory NtsError.internal({required String message}) = NtsErrorInternal;

  /// The loaded native library and these Dart bindings disagree on
  /// the wire layout of a value crossing the FFI boundary. New in
  /// 8.0.0; consumers using exhaustive `switch (err) { ... }` on
  /// `NtsError` must add an arm for this variant.
  ///
  /// Not a server-side or network condition: no NTS exchange
  /// reached the point of failing. The call dispatched into the
  /// native library, which returned bytes the generated codec
  /// could not decode against the layout it was built for. The
  /// remediation is always to rebuild the native library from the
  /// Rust sources matching this package version — see the
  /// "Initialization has two layers" section of `README.md`.
  const factory NtsError.abiMismatch({required String message}) =
      NtsErrorAbiMismatch;

  /// A strict sleep-aware clock read failed, or a sample could not be
  /// attributed to the strict clock, and the call failed closed
  /// rather than continuing on a substitute timeline. New in 10.0.0;
  /// consumers using exhaustive `switch (err) { ... }` on `NtsError`
  /// must add an arm for this variant.
  ///
  /// `stage` names the read that failed; `fault` is the underlying
  /// [StrictClockError]; `generation` is the live generation the
  /// stage was operating under (`0` when the failure pre-dated the
  /// first strict read of the call). `trustBackend` identifies the backend
  /// attributed to this fault when available. See
  /// [NtsErrorClockFault.trustBackend].
  ///
  /// Native source faults and regressions also advance the
  /// process-wide generation, so every `StrictClockContext` resolved
  /// before them fails closed on its next read; resolve a new context
  /// before retrying. Three faults are per-sample verdicts that leave
  /// the clock and the context valid — retry the query on the same
  /// context: `StrictClockSuspendedInFlight` at
  /// [ClockFaultStage.receipt], and `StrictClockMissingReceipt` or
  /// `StrictClockForeignReceipt` at [ClockFaultStage.attribution],
  /// which reject the sample's provenance without reading the clock.
  const factory NtsError.clockFault({
    required ClockFaultStage stage,
    required StrictClockError fault,
    required int generation,
    TrustBackend? trustBackend,
  }) = NtsErrorClockFault;
}

/// Variant: `spec` (or one of the integer arguments accompanying
/// it) was rejected before any I/O happened. Surfaced from two
/// layers:
///
/// - **Dart wrapper, pre-FFI dispatch (new in 4.0.0).** The four
///   wrapper entry points ([ntsQuery], [ntsWarmCookies],
///   [NtsClient.query], [NtsClient.warmCookies]) reject `spec.port`
///   outside `1..65535`, and `timeout` / `dnsConcurrencyCap`
///   outside `1..0xFFFFFFFF`, with a wrapper-authored message
///   before any FFI dispatch happens. Values that would otherwise
///   escape as `RangeError` from the FRB encoder land here as
///   `NtsError.invalidSpec` instead, keeping the wrapper's
///   "single error surface" contract honest.
/// - **Rust API entry point (`rust/src/api/nts.rs::validate`).**
///   The Rust-side validator still catches the residual shapes
///   the wrapper does not check (e.g. empty `spec.host`, or a
///   `spec.host` the TLS layer cannot use as a server name:
///   whitespace, a URL or `host:port`, a non-ASCII name that is not
///   punycode) and serves as the load-bearing guard for callers
///   that bypass the wrapper (direct Rust API consumers, in-tree
///   integration tests). **New in 13.0:** a host that is not a
///   valid server name is reported here, before any I/O. Earlier
///   releases reported it as [NtsErrorKeProtocol] after the
///   handshake had started; only an empty host was `invalidSpec`. Its `port` and `timeout` checks remain in place as
///   defence-in-depth, even though the wrapper now front-loads
///   them.
final class NtsErrorInvalidSpec extends NtsError {
  /// Reason the spec was rejected.
  final String message;

  /// Construct an `InvalidSpec` variant.
  const NtsErrorInvalidSpec({required this.message}) : super._();

  @override
  int get hashCode => Object.hash(NtsErrorInvalidSpec, message);

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is NtsErrorInvalidSpec && message == other.message);

  @override
  String toString() => 'NtsError.invalidSpec($message)';
}

/// Variant: plain TCP/UDP I/O error or connection failure.
///
/// Covers socket and transport failures (DNS lookup failure, connection
/// refused, reset, or bare close without a TLS alert). Since 14.0, TLS
/// certificate rejections, TLS alerts, post-handshake TLS record errors,
/// and TLS-time errors surface as [NtsErrorKeProtocol] instead (earlier
/// releases routed them here).
final class NtsErrorNetwork extends NtsError {
  /// Diagnostic from the underlying `io::Error`.
  final String message;

  /// Per-handshake trust-anchor backend resolved before the failure
  /// fired, or `null` if the failure pre-dated config construction.
  final TrustBackend? trustBackend;

  /// Typed diagnostic cause of the network failure. New in 14.0.
  ///
  /// Diagnostic hint only — does not prove the device is offline. See
  /// [NetworkErrorCause] for the mapping and multi-address precedence
  /// rules.
  final NetworkErrorCause cause;

  /// Construct a `Network` variant.
  const NtsErrorNetwork({
    required this.message,
    this.trustBackend,
    this.cause = NetworkErrorCause.other,
  }) : super._();

  @override
  int get hashCode =>
      Object.hash(NtsErrorNetwork, message, trustBackend, cause);

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is NtsErrorNetwork &&
          message == other.message &&
          trustBackend == other.trustBackend &&
          cause == other.cause);

  @override
  String toString() {
    final extras = <String>[
      if (trustBackend != null) 'backend: ${trustBackend!.name}',
      if (cause != NetworkErrorCause.other) 'cause: ${cause.name}',
    ];
    return extras.isEmpty
        ? 'NtsError.network($message)'
        : 'NtsError.network($message, ${extras.join(', ')})';
  }
}

/// Variant: TLS handshake or NTS-KE record exchange failed.
///
/// Since 14.0, includes TLS certificate rejections, TLS alerts
/// (including `handshake_failure` and `insufficient_security` refusals
/// under `CryptoPolicy.strictPostQuantum`), post-handshake TLS record
/// errors, and TLS-time errors (`FailedToGetCurrentTime`), which
/// earlier releases surfaced as [NtsErrorNetwork].
final class NtsErrorKeProtocol extends NtsError {
  /// TLS / NTS-KE record diagnostic.
  final String message;

  /// Per-handshake trust-anchor backend resolved before the failure
  /// fired, or `null` if the failure pre-dated config construction.
  final TrustBackend? trustBackend;

  /// Typed reason when `rustls` rejected the server certificate, or
  /// `null` for every other `KeProtocol` failure. New in 14.0.
  ///
  /// Diagnostic hint only: a rejected certificate is unauthenticated
  /// and anyone on the path can present one, so never treat this as
  /// evidence of the current time. See [CertificateRejectionReason]
  /// for platform-verifier differences.
  final CertificateRejectionReason? certReason;

  /// Construct a `KeProtocol` variant.
  const NtsErrorKeProtocol({
    required this.message,
    this.trustBackend,
    this.certReason,
  }) : super._();

  @override
  int get hashCode =>
      Object.hash(NtsErrorKeProtocol, message, trustBackend, certReason);

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is NtsErrorKeProtocol &&
          message == other.message &&
          trustBackend == other.trustBackend &&
          certReason == other.certReason);

  @override
  String toString() {
    final extras = <String>[
      if (trustBackend != null) 'backend: ${trustBackend!.name}',
      if (certReason != null) 'certReason: ${certReason!.name}',
    ];
    return extras.isEmpty
        ? 'NtsError.keProtocol($message)'
        : 'NtsError.keProtocol($message, ${extras.join(', ')})';
  }
}

/// Variant: NTPv4 packet parsing or extension validation failed, or the
/// server refused the request.
///
/// Some of these failures come from the server itself: an authenticated
/// refusal, a clock it reports as unsynchronized, or a reply that echoes
/// the wrong request. They passed the AEAD check, so they are reported as
/// soon as they arrive (an authenticated `NTSN` also evicts the session
/// immediately).
///
/// The others come from a packet that did not prove where it came from.
/// Since 14.0 such a packet is discarded and the call keeps waiting for a
/// genuine reply — until the call deadline for malformed packets, or for
/// up to 500 ms for an unauthenticated `NTSN` notice with a matching
/// Unique Identifier (which then evicts the session). When reported, the
/// error means no genuine reply arrived in time and describes the
/// discarded packet. Earlier releases reported it at once.
final class NtsErrorNtpProtocol extends NtsError {
  /// NTPv4 parse / extension / KoD diagnostic, for people to read. Test
  /// [kissCode] rather than this text to recognise a refusal.
  final String message;

  /// Kiss code of the server's refusal (RFC 5905 §7.4), or `null` when
  /// the failure was not a refusal. New in 14.0.
  ///
  /// A non-null value asks the client to stop, so do not retry at once:
  ///
  /// - `RATE`: query this server less often.
  /// - `DENY`, `RSTR`: stop using this server.
  /// - `NTSN`: the server could not read the cookie. The cached session
  ///   is gone, and the next call runs a new handshake. If the refusal
  ///   comes straight back, wait before trying again; RFC 8915 §4.2
  ///   suggests at least 10 seconds, multiplied by 1.5 for each further
  ///   failure.
  ///
  /// Other values are possible. `NTSN` is normally not authenticated,
  /// because the server has no keys to authenticate it with, so anyone
  /// who can see the request can forge one. It costs a handshake and
  /// never produces a time.
  final String? kissCode;

  /// Per-handshake trust-anchor backend resolved before the failure
  /// fired, or `null` if the failure pre-dated config construction.
  final TrustBackend? trustBackend;

  /// Construct an `NtpProtocol` variant.
  const NtsErrorNtpProtocol({
    required this.message,
    this.trustBackend,
    this.kissCode,
  }) : super._();

  @override
  int get hashCode =>
      Object.hash(NtsErrorNtpProtocol, message, trustBackend, kissCode);

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is NtsErrorNtpProtocol &&
          message == other.message &&
          trustBackend == other.trustBackend &&
          kissCode == other.kissCode);

  @override
  String toString() => trustBackend == null
      ? 'NtsError.ntpProtocol($message)'
      : 'NtsError.ntpProtocol($message, backend: ${trustBackend!.name})';
}

/// Variant: AEAD seal/open failed (tag mismatch).
///
/// Pre-tag wire-shape errors (malformed nonce lengths, or ciphertexts
/// shorter than the authentication tag) surface as non-refusal
/// [NtsErrorNtpProtocol] instead and retain the session.
final class NtsErrorAuthentication extends NtsError {
  /// AEAD seal/open diagnostic.
  final String message;

  /// Per-handshake trust-anchor backend resolved before the failure
  /// fired, or `null` if the failure pre-dated config construction.
  final TrustBackend? trustBackend;

  /// Construct an `Authentication` variant.
  const NtsErrorAuthentication({required this.message, this.trustBackend})
    : super._();

  @override
  int get hashCode =>
      Object.hash(NtsErrorAuthentication, message, trustBackend);

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is NtsErrorAuthentication &&
          message == other.message &&
          trustBackend == other.trustBackend);

  @override
  String toString() => trustBackend == null
      ? 'NtsError.authentication($message)'
      : 'NtsError.authentication($message, backend: ${trustBackend!.name})';
}

/// Variant: wall-clock budget elapsed inside one of the call's pre-NTP
/// or NTP phases.
final class NtsErrorTimeout extends NtsError {
  /// Phase whose deadline tripped. See [TimeoutPhase] for the taxonomy.
  final TimeoutPhase phase;

  /// Per-handshake trust-anchor backend resolved before the timeout
  /// fired. Typed as nullable to keep the Rust `KeFailure`
  /// attribution contract honest at the FFI boundary, but in
  /// practice every `TimeoutPhase` value raised inside the Rust
  /// handshake pipeline (`dnsSaturation`, `dnsSpawnFailed`,
  /// `dnsTimeout`, `connect`, `tls`, `keRecordIo`, post-handshake
  /// `ntp`) fires after `build_tls_config` returned `Ok` and therefore
  /// carries the resolved backend — see the constructor-level
  /// [NtsError.timeout] dartdoc above for the per-phase attribution
  /// map. The `bridgeSaturation` phase fires before network work starts,
  /// in the Dart gate or in the native worker queue, and always carries
  /// `null`.
  final TrustBackend? trustBackend;

  /// Construct a `Timeout` variant.
  const NtsErrorTimeout({required this.phase, this.trustBackend}) : super._();

  @override
  int get hashCode => Object.hash(NtsErrorTimeout, phase, trustBackend);

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is NtsErrorTimeout &&
          phase == other.phase &&
          trustBackend == other.trustBackend);

  @override
  String toString() => trustBackend == null
      ? 'NtsError.timeout(${phase.name})'
      : 'NtsError.timeout(${phase.name}, backend: ${trustBackend!.name})';
}

/// Variant: cookie jar empty after a handshake (server delivered none).
final class NtsErrorNoCookies extends NtsError {
  /// Per-handshake trust-anchor backend resolved before the failure
  /// fired. Populated for every library-originated `NoCookies`
  /// failure (cache-hit short-circuit and the singleflight Leader
  /// arm both attach the resolved backend), but typed as nullable
  /// because the public factory `NtsError.noCookies()` accepts the
  /// no-backend form for callers (e.g. test fixtures) that need to
  /// construct the variant without a chain having authenticated.
  /// `toString()` preserves the no-backend form when the field is
  /// `null`.
  final TrustBackend? trustBackend;

  /// Construct a `NoCookies` variant.
  const NtsErrorNoCookies({this.trustBackend}) : super._();

  @override
  int get hashCode => Object.hash(NtsErrorNoCookies, trustBackend);

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is NtsErrorNoCookies && trustBackend == other.trustBackend);

  @override
  String toString() => trustBackend == null
      ? 'NtsError.noCookies()'
      : 'NtsError.noCookies(backend: ${trustBackend!.name})';
}

/// Variant: caller selected `TrustMode.platformOnly` and the
/// platform trust-anchor backend could not be constructed, Android JNI
/// bootstrap has not succeeded (12.0.0), or a non-null
/// `VerificationTime` was supplied on Android (13.0.0); or
/// `TrustMode.custom` failed to load `customRoots`.
/// New in 3.0.0; see [NtsError.trustBackendUnavailable].
final class NtsErrorTrustBackendUnavailable extends NtsError {
  /// Underlying setup or construction-failure diagnostic — for example,
  /// an Android uninitialized-JNI diagnostic (before native-verifier
  /// construction runs), a `rustls::Error` from
  /// `build_with_native_verifier`, or another TLS-config / custom-root
  /// setup failure rendered as a string.
  final String message;

  /// Construct a `TrustBackendUnavailable` variant.
  const NtsErrorTrustBackendUnavailable({required this.message}) : super._();

  @override
  int get hashCode => Object.hash(NtsErrorTrustBackendUnavailable, message);

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is NtsErrorTrustBackendUnavailable && message == other.message);

  @override
  String toString() => 'NtsError.trustBackendUnavailable($message)';
}

/// Variant: bug guard for unreachable internal states.
final class NtsErrorInternal extends NtsError {
  /// Bug-guard diagnostic.
  final String message;

  /// Construct an `Internal` variant.
  const NtsErrorInternal({required this.message}) : super._();

  @override
  int get hashCode => Object.hash(NtsErrorInternal, message);

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is NtsErrorInternal && message == other.message);

  @override
  String toString() => 'NtsError.internal($message)';
}

/// Variant: the loaded native library and these Dart bindings
/// disagree on the wire layout of a value crossing the FFI
/// boundary. New in 8.0.0; see [NtsError.abiMismatch].
///
/// Raised by the wrapper when a call into the native library
/// completes but the FRB-generated codec fails to decode the
/// returned bytes — an unrecognised enum discriminant, or a buffer
/// shorter than the layout the bindings were generated for. Those
/// failures arrive as bare Dart `Error`s (`RangeError`,
/// `UnimplementedError`) from the codec rather than as a structured
/// error from the Rust side, so the wrapper converts them here to
/// keep its single-error-surface contract.
///
/// The conversion is deliberately confined to those two shapes.
/// Anything else thrown from inside the call — including a bare
/// `ArgumentError`, a `FormatException`, or the `StateError` FRB
/// raises for a missed `NtsRustLib.init()` — reaches the caller
/// unchanged, because attributing it to a layout disagreement would
/// point the reader at a rebuild the fault does not lie in.
///
/// The overwhelmingly common cause is a stale native library: the
/// Rust sources changed and the library was not rebuilt. The
/// example CLI additionally warns about this ahead of the call
/// when it can compare timestamps, but that check cannot fire for
/// a library loaded from outside a crate tree, a prebuilt binary
/// shipped without sources, or a library built for another
/// architecture.
final class NtsErrorAbiMismatch extends NtsError {
  /// Diagnostic naming the decode failure and the remediation.
  final String message;

  /// Construct an `AbiMismatch` variant.
  const NtsErrorAbiMismatch({required this.message}) : super._();

  @override
  int get hashCode => Object.hash(NtsErrorAbiMismatch, message);

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is NtsErrorAbiMismatch && message == other.message);

  @override
  String toString() => 'NtsError.abiMismatch($message)';
}

/// Variant: a strict clock read failed or a sample could not be
/// attributed to the strict clock. New in 10.0.0; see
/// [NtsError.clockFault].
///
/// Raised from two layers. The Rust core raises it at the
/// [ClockFaultStage.admission] through [ClockFaultStage.receipt]
/// stages for every caller, strict or legacy, because its timeline
/// (deadlines, session TTLs, replay guard, receipt stamp) is shared
/// process-wide state and cannot run strict for some callers and
/// best-effort for others. The Dart wrapper raises it at the
/// remaining stages only on the strict surfaces, when the
/// `StrictClockContext` metering the call faults or a returned sample
/// cannot be attributed to it.
///
/// Value semantics compare [stage], [generation], [trustBackend], and
/// the [fault]'s runtime type and message; `StrictClockError` itself
/// has no structural equality.
final class NtsErrorClockFault extends NtsError {
  /// Read that failed.
  final ClockFaultStage stage;

  /// Underlying fault.
  final StrictClockError fault;

  /// Live generation the stage was operating under; `0` when the
  /// failure pre-dated the call's first strict read.
  final int generation;

  /// Trust-anchor backend attributed to this fault, if available.
  /// A fault raised while waiting for bridge admission can carry `null`
  /// even when an earlier warm-up resolved a backend: the burst propagates
  /// that query's fault without adding the warm-up's backend.
  ///
  /// A clock read after a failed query can report that query's backend
  /// since 10.0. Since 13.0, a read after a failed warm-up can likewise
  /// report its backend; in 10.0 through 12.x it reported `null`.
  final TrustBackend? trustBackend;

  /// Construct a `ClockFault` variant.
  const NtsErrorClockFault({
    required this.stage,
    required this.fault,
    required this.generation,
    this.trustBackend,
  }) : super._();

  @override
  int get hashCode => Object.hash(
    NtsErrorClockFault,
    stage,
    fault.runtimeType,
    fault.message,
    generation,
    trustBackend,
  );

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is NtsErrorClockFault &&
          stage == other.stage &&
          fault.runtimeType == other.fault.runtimeType &&
          fault.message == other.fault.message &&
          generation == other.generation &&
          trustBackend == other.trustBackend);

  @override
  String toString() {
    final backend = trustBackend == null
        ? ''
        : ', backend: ${trustBackend!.name}';
    return 'NtsError.clockFault(${stage.name}: ${fault.message}, '
        'generation: $generation$backend)';
  }
}
