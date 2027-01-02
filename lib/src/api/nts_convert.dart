// Conversion layer between the FFI and public surfaces.
//
// Part of the nts.dart library; see that file for the imports,
// re-exports, and defaults these declarations rely on.

part of 'nts.dart';

// --- conversion layer (FFI <-> public) -------------------------------
//
// All FFI types stay scoped to this file. Conversions are intentionally
// total (no fallback / catch-all arms) so a future Rust-side variant
// addition surfaces as an exhaustiveness error here rather than as a
// silently-dropped variant at the consumer.

ffi.NtsServerSpec _ffiSpec(NtsServerSpec spec) =>
    ffi.NtsServerSpec(host: spec.host, port: spec.port);

// `VerificationTime` crosses the boundary as the FRB freezed enum
// `ffi.VerificationTime` carrying a `PlatformInt64` epoch-milliseconds
// payload (`Exact(i64)` or `AtLeast(i64)` on the Rust side). On the
// native platforms this package targets (`web`/`wasm` are excluded —
// see `pubspec.yaml`) `PlatformInt64` is an alias for `int`, so
// `PlatformInt64Util.from` is an identity; keeping it explicit mirrors
// the `.toInt()` calls used in the FFI -> public direction. Out-of-range
// values are rejected by `_validateRanges` before reaching here.
ffi.VerificationTime? _ffiVerificationTime(
  _ResolvedVerificationTime? resolved,
) {
  if (resolved == null) return null;
  final ms = PlatformInt64Util.from(resolved.ms);
  return resolved.isAtLeast
      ? ffi.VerificationTime.atLeast(ms)
      : ffi.VerificationTime.exact(ms);
}

// Converts a resolved `Duration` budget to the FFI's millisecond `int`
// with a *ceiling*, so a live sub-millisecond remainder is never rounded
// down to a dead (zero) budget at dispatch. The forwarded value may
// exceed the true remainder by <1 ms — see the `_getTime` remaining()
// comment for the budget-accounting consequences.
int _ffiTimeoutMs(Duration d) => (d.inMicroseconds + 999) ~/ 1000;

NtsTimeSample _publicSample(ffi.NtsTimeSample s) => NtsTimeSample(
  utcUnixMicros: s.utcUnixMicros.toInt(),
  roundTripMicros: s.roundTripMicros.toInt(),
  serverStratum: s.serverStratum,
  aeadId: s.aeadId,
  freshCookies: s.freshCookies,
  phaseTimings: _publicPhase(s.phaseTimings),
  trustBackend: _publicTrustBackend(s.trustBackend),
  recvBoottimeMicros: s.recvBoottimeMicros.toInt(),
  recvClockGeneration: s.recvClockGeneration.toInt(),
  recvClockBackend: clockBackendFromFfi(s.recvClockBackend),
  offsetMicros: s.offsetMicros.toInt(),
  peerDelayMicros: s.peerDelayMicros.toInt(),
  rootDelayMicros: s.rootDelayMicros.toInt(),
  rootDispersionMicros: s.rootDispersionMicros.toInt(),
  serverPrecision: s.serverPrecision,
  keWarnings: _publicKeWarnings(s.keWarnings),
  tlsKeyExchangeGroup: s.tlsKeyExchangeGroup,
  tlsCipherSuite: s.tlsCipherSuite,
);

NtsWarmCookiesOutcome _publicWarm(ffi.NtsWarmCookiesOutcome o) =>
    NtsWarmCookiesOutcome(
      freshCookies: o.freshCookies,
      phaseTimings: _publicPhase(o.phaseTimings),
      trustBackend: _publicTrustBackend(o.trustBackend),
      keWarnings: _publicKeWarnings(o.keWarnings),
      tlsKeyExchangeGroup: o.tlsKeyExchangeGroup,
      tlsCipherSuite: o.tlsCipherSuite,
    );

// `Vec<u16>` crosses the boundary as a `Uint16List`. The public DTOs
// expose the platform-independent `List<int>` instead, so copy into an
// unmodifiable plain list: the typed-data view is backed by the FFI
// allocation, and handing it out directly would leak both a mutable
// handle and a typed-data-specific runtime type through the public
// surface. Empty stays `const []` so the overwhelmingly common
// no-warnings case allocates nothing.
List<int> _publicKeWarnings(Uint16List codes) =>
    codes.isEmpty ? const [] : List<int>.unmodifiable(codes);

PhaseTimings _publicPhase(ffi.PhaseTimings p) => PhaseTimings(
  dnsMicros: p.dnsMicros.toInt(),
  connectMicros: p.connectMicros.toInt(),
  tlsHandshakeMicros: p.tlsHandshakeMicros.toInt(),
  keRecordIoMicros: p.keRecordIoMicros.toInt(),
);

NtsDnsPoolStats _publicStats(ffi.NtsDnsPoolStats s) => NtsDnsPoolStats(
  inFlight: s.inFlight,
  highWaterMark: s.highWaterMark,
  recovered: s.recovered.toInt(),
  refused: s.refused.toInt(),
  spawnFailed: s.spawnFailed.toInt(),
);

TimeoutPhase _publicTimeoutPhase(ffi.TimeoutPhase phase) => switch (phase) {
  ffi.TimeoutPhase.bridgeSaturation => TimeoutPhase.bridgeSaturation,
  ffi.TimeoutPhase.dnsSaturation => TimeoutPhase.dnsSaturation,
  ffi.TimeoutPhase.dnsSpawnFailed => TimeoutPhase.dnsSpawnFailed,
  ffi.TimeoutPhase.dnsTimeout => TimeoutPhase.dnsTimeout,
  ffi.TimeoutPhase.connect => TimeoutPhase.connect,
  ffi.TimeoutPhase.tls => TimeoutPhase.tls,
  ffi.TimeoutPhase.keRecordIo => TimeoutPhase.keRecordIo,
  ffi.TimeoutPhase.ntp => TimeoutPhase.ntp,
};

ClockFaultStage _publicClockFaultStage(ffi.ClockFaultStage stage) =>
    switch (stage) {
      ffi.ClockFaultStage.admission => ClockFaultStage.admission,
      ffi.ClockFaultStage.handshake => ClockFaultStage.handshake,
      ffi.ClockFaultStage.session => ClockFaultStage.session,
      ffi.ClockFaultStage.udp => ClockFaultStage.udp,
      ffi.ClockFaultStage.receipt => ClockFaultStage.receipt,
      ffi.ClockFaultStage.await_ => ClockFaultStage.awaitResult,
      ffi.ClockFaultStage.return_ => ClockFaultStage.attribution,
      ffi.ClockFaultStage.projection => ClockFaultStage.projection,
    };

CertificateRejectionReason? _maybePublicCertReason(
  ffi.CertificateRejectionReason? reason,
) => reason == null ? null : _publicCertReason(reason);

CertificateRejectionReason _publicCertReason(
  ffi.CertificateRejectionReason reason,
) => switch (reason) {
  ffi.CertificateRejectionReason.expired => CertificateRejectionReason.expired,
  ffi.CertificateRejectionReason.notYetValid =>
    CertificateRejectionReason.notYetValid,
  ffi.CertificateRejectionReason.unknownIssuer =>
    CertificateRejectionReason.unknownIssuer,
  ffi.CertificateRejectionReason.nameMismatch =>
    CertificateRejectionReason.nameMismatch,
  ffi.CertificateRejectionReason.revoked => CertificateRejectionReason.revoked,
  ffi.CertificateRejectionReason.other => CertificateRejectionReason.other,
};

NetworkErrorCause _publicNetworkCause(ffi.NetworkErrorCause cause) =>
    switch (cause) {
      ffi.NetworkErrorCause.dnsFailure => NetworkErrorCause.dnsFailure,
      ffi.NetworkErrorCause.unreachable => NetworkErrorCause.unreachable,
      ffi.NetworkErrorCause.refused => NetworkErrorCause.refused,
      ffi.NetworkErrorCause.connectionLost => NetworkErrorCause.connectionLost,
      ffi.NetworkErrorCause.other => NetworkErrorCause.other,
    };

NtsError _publicError(ffi.NtsError err) => switch (err) {
  ffi.NtsError_InvalidSpec(:final field0) => NtsError.invalidSpec(
    message: field0,
  ),
  ffi.NtsError_Network(:final message, :final trustBackend, :final cause) =>
    NtsError.network(
      message: message,
      trustBackend: _maybePublicTrustBackend(trustBackend),
      cause: _publicNetworkCause(cause),
    ),
  ffi.NtsError_KeProtocol(
    :final message,
    :final trustBackend,
    :final certReason,
  ) =>
    NtsError.keProtocol(
      message: message,
      trustBackend: _maybePublicTrustBackend(trustBackend),
      certReason: _maybePublicCertReason(certReason),
    ),
  ffi.NtsError_NtpProtocol(
    :final message,
    :final trustBackend,
    :final kissCode,
  ) =>
    NtsError.ntpProtocol(
      message: message,
      trustBackend: _maybePublicTrustBackend(trustBackend),
      kissCode: kissCode,
    ),
  ffi.NtsError_Authentication(:final message, :final trustBackend) =>
    NtsError.authentication(
      message: message,
      trustBackend: _maybePublicTrustBackend(trustBackend),
    ),
  ffi.NtsError_Timeout(:final phase, :final trustBackend) => NtsError.timeout(
    phase: _publicTimeoutPhase(phase),
    trustBackend: _maybePublicTrustBackend(trustBackend),
  ),
  ffi.NtsError_NoCookies(:final trustBackend) => NtsError.noCookies(
    trustBackend: _maybePublicTrustBackend(trustBackend),
  ),
  ffi.NtsError_TrustBackendUnavailable(:final field0) =>
    NtsError.trustBackendUnavailable(message: field0),
  ffi.NtsError_ClockFault(
    :final stage,
    :final fault,
    :final generation,
    :final trustBackend,
  ) =>
    NtsError.clockFault(
      stage: _publicClockFaultStage(stage),
      fault: strictClockErrorFromFfi(fault),
      generation: generation.toInt(),
      trustBackend: _maybePublicTrustBackend(trustBackend),
    ),
  ffi.NtsError_Internal(:final field0) => NtsError.internal(message: field0),
};

TrustBackend? _maybePublicTrustBackend(ffi.TrustBackend? b) =>
    b == null ? null : _publicTrustBackend(b);

TrustBackend _publicTrustBackend(ffi.TrustBackend b) => switch (b) {
  ffi.TrustBackend.platform => TrustBackend.platform,
  ffi.TrustBackend.platformWithHybridFallback =>
    TrustBackend.platformWithHybridFallback,
  ffi.TrustBackend.webpkiRoots => TrustBackend.webpkiRoots,
  ffi.TrustBackend.custom => TrustBackend.custom,
};

TrustMode _publicTrustMode(ffi.TrustMode m) => switch (m) {
  ffi.TrustMode_PlatformWithFallback() => TrustMode.platformWithFallback,
  ffi.TrustMode_PlatformOnly() => TrustMode.platformOnly,
  ffi.TrustMode_BundledOnly() => TrustMode.bundledOnly,
  ffi.TrustMode_Custom() => TrustMode.custom,
};

CryptoPolicy _publicCryptoPolicy(ffi.CryptoPolicy p) => switch (p) {
  ffi.CryptoPolicy.standard => CryptoPolicy.standard,
  ffi.CryptoPolicy.strictPostQuantum => CryptoPolicy.strictPostQuantum,
};

ffi.CryptoPolicy _ffiCryptoPolicy(CryptoPolicy p) => switch (p) {
  CryptoPolicy.standard => ffi.CryptoPolicy.standard,
  CryptoPolicy.strictPostQuantum => ffi.CryptoPolicy.strictPostQuantum,
};

// The `custom` arm copies the caller's `List<int>` into the `Uint8List`
// the FFI encoder requires. That copy is this package's to own, so it is
// wiped by `_wipeCustomRoots` once the encode has consumed it; the
// caller's own list is never touched.
ffi.TrustMode _ffiTrustMode(
  TrustMode m, [
  List<int>? customRoots,
]) => switch (m) {
  TrustMode.platformWithFallback => const ffi.TrustMode.platformWithFallback(),
  TrustMode.platformOnly => const ffi.TrustMode.platformOnly(),
  TrustMode.bundledOnly => const ffi.TrustMode.bundledOnly(),
  TrustMode.custom => ffi.TrustMode.custom(Uint8List.fromList(customRoots!)),
};

// Overwrite the intermediate copy `_ffiTrustMode` made, once the FFI
// call that consumes it has returned. Trust material is caller-supplied
// and less hot than AEAD keying, but the Rust side holds its equivalent
// in a `Zeroizing<Vec<u8>>` (`CustomRootsBytes`), and leaving the Dart
// copy live until an unpredictable GC is the weaker end of that story.
//
// Sound because the copy has exactly one consumer: `withTrustMode`
// dispatches synchronously and the generated `sse_encode_*` path has
// already copied the bytes into the serializer buffer by the time it
// returns. Nothing retains the `Uint8List` afterwards.
//
// Bounded, not total. Two copies remain outside this package's reach:
// the caller's own `List<int>`, which is theirs to manage (see the
// [NtsClient] constructor dartdoc), and the FRB serializer buffer the
// encoder writes into, which is upstream-owned and not exposed for
// wiping — the same class of residue the Rust-side `CustomRootsBytes`
// docs record for the PEM parse path.
void _wipeCustomRoots(ffi.TrustMode m) {
  if (m is ffi.TrustMode_Custom) {
    m.field0.fillRange(0, m.field0.length, 0);
  }
}

NtsTrustStatus _publicTrustStatus(ffi.NtsTrustStatus s) => NtsTrustStatus(
  defaultClientBackend: _maybePublicTrustBackend(s.defaultClientBackend),
  defaultBackendPlatformCount: s.defaultBackendPlatformCount.toInt(),
  defaultBackendHybridCount: s.defaultBackendHybridCount.toInt(),
  defaultBackendWebpkiCount: s.defaultBackendWebpkiCount.toInt(),
  defaultBackendCustomCount: s.defaultBackendCustomCount.toInt(),
  androidPlatformInitSucceeded: s.androidPlatformInitSucceeded,
  androidHybridFallbackCount: s.androidHybridFallbackCount.toInt(),
);
