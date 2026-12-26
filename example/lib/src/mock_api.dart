// The example needs to construct a `NtsRustLibApi` instance to feed
// `NtsRustLib.initMock`, but `NtsRustLibApi` is intentionally not part of the
// public barrel — it's an internal contract that exists only so unit
// tests and showcase apps can stub the bridge without loading a dylib.
// The same pattern is used in `test/ffi_smoke_test.dart`.
//
// Because `NtsRustLibApi`'s overrides accept and return the FFI DTOs from
// `lib/src/ffi/api/nts.dart` (with their `PlatformInt64` microsecond
// fields and freezed-generated `NtsError`), this file imports those
// types directly rather than the public `package:nts/nts.dart` shapes
// that 3.0+ consumer code uses. The wrapper layer in
// `lib/src/api/nts.dart` converts at the boundary, so the rest of the
// example only ever sees the public types.
// ignore_for_file: implementation_imports, invalid_use_of_internal_member

import 'dart:io' show InternetAddress;
import 'dart:math';
import 'dart:typed_data' show Uint16List;

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart'
    show PlatformInt64, PlatformInt64Util;
import 'package:nts/src/ffi/api/nts.dart'
    show
        CryptoPolicy,
        NtsClient,
        NtsClockBackend,
        NtsClockDescriptor,
        NtsClockFault,
        NtsDnsPoolStats,
        NtsError,
        NtsServerSpec,
        NtsStrictClockReading,
        NtsTimeSample,
        NtsTrustStatus,
        NtsWarmCookiesOutcome,
        PhaseTimings,
        TrustBackend,
        TrustMode,
        TrustMode_BundledOnly,
        TrustMode_Custom,
        TrustMode_PlatformOnly,
        TrustMode_PlatformWithFallback,
        VerificationTime;
import 'package:nts/src/ffi/frb_generated.dart' show NtsRustLib, NtsRustLibApi;

import 'data/post_quantum_hosts.dart' show isKnownPostQuantumHost;

/// In-memory `NtsRustLibApi` implementation used by the example app and the
/// widget smoke test as an explicit alternative to the bundled Rust dylib.
///
/// Returns plausible-looking NTS samples so the UI is exercisable on any
/// host without TLS/UDP plumbing. The example launches against the real
/// bridge by default; pass `--dart-define=NTS_BRIDGE=mock` to bind this
/// fake implementation instead (handy for offline UI work or for hosts
/// where the Rust toolchain isn't set up).
///
/// The 3.0.0 trust-anchor diagnostics surface (`NtsClient` per-instance
/// methods, `ntsTrustStatus()`, [TrustMode] / [TrustBackend]) is
/// stubbed alongside the top-level `ntsQuery` / `ntsWarmCookies` so
/// the example's TrustMode toggle, TrustStatus panel, and
/// per-handshake backend log lines work identically under the mock
/// and the real bridge.
///
/// The 10.0 strict clock is stubbed too, but only for a context bound
/// through `StrictClockContext.resolveForTesting`, which the widget
/// tests use to drive the strict and compare clock modes. The app
/// itself calls `StrictClockContext.resolve`, which refuses a mock
/// bridge, so under this mock its strict mode reports the clock as
/// unavailable.
class MockNtsApi implements NtsRustLibApi {
  MockNtsApi({Random? random}) : _random = random ?? Random();

  final Random _random;

  /// Source of the stubbed strict clock. Read through
  /// [_strictClockMicros], which offsets it far above the
  /// `MonotonicClock` Stopwatch fallback so the legacy `getTime`
  /// path's plausibility window keeps rejecting the receipt stamps
  /// [_mockSample] takes on it.
  final Stopwatch _strictClock = Stopwatch()..start();

  static const int _kStrictClockBaseMicros = 1 << 40;

  /// Never advanced: the mock models no suspend, bridge reset or
  /// generation retirement, so `boundGeneration` always matches.
  static const int _kStrictClockGeneration = 1;

  static const NtsClockBackend _kStrictClockBackend =
      NtsClockBackend.appleContinuous;

  int _strictClockMicros() =>
      _kStrictClockBaseMicros + _strictClock.elapsedMicroseconds;

  /// When set, the next strict clock read fails as a source fault (a
  /// `clock_gettime` failure with `EIO`) and clears this flag. Lets
  /// widget tests drive a clock fault through a strict call, which
  /// invalidates the context it was read on.
  bool faultNextStrictRead = false;

  /// Per-fake-client trust mode pinned at construction so the
  /// `client.trustMode()` getter round-trips. Uses an [Expando]
  /// rather than a `Map<NtsClient, TrustMode>` so dropped fake
  /// clients are eligible for GC: every `TrustMode` toggle in the
  /// example mints a new fake client, and a strong-keyed map would
  /// pin every fake (and every per-client state attached to it)
  /// alive for the lifetime of the process. The `_RecordingApi` in
  /// `test/api_smoke_test.dart` uses a `Map` because tests are
  /// short-lived and benefit from a deterministic iterable view of
  /// the minted clients; the example app is the long-lived path
  /// and warrants the weak-key form.
  final Expando<TrustMode> _clientTrustModes = Expando<TrustMode>(
    'MockNtsApi._clientTrustModes',
  );

  final Expando<CryptoPolicy> _clientCryptoPolicies = Expando<CryptoPolicy>(
    'MockNtsApi._clientCryptoPolicies',
  );

  /// Most-recent backend resolved by the *singleton* path
  /// (top-level `crateApiNtsNtsQuery` / `crateApiNtsNtsWarmCookies`)
  /// only. Surfaced through [crateApiNtsNtsTrustStatus] as
  /// `defaultClientBackend`, mirroring the real Rust-side semantics
  /// where caller-minted [NtsClient] instances do not affect the
  /// singleton snapshot. Per-client paths track their backend
  /// out-of-band on the returned `NtsTimeSample` /
  /// `NtsWarmCookiesOutcome`.
  TrustBackend? _lastResolvedBackend;

  /// Cumulative recorded default-singleton backend events, one per
  /// [TrustBackend] variant. Bumped in lock-step with
  /// [_lastResolvedBackend] by [_recordSingletonBackend] so the
  /// trust-status panel's trend numbers grow as the mock runs,
  /// matching the real-bridge contract on the four
  /// `defaultBackend*Count` fields of [NtsTrustStatus].
  int _singletonPlatformCount = 0;
  int _singletonHybridCount = 0;
  int _singletonWebpkiCount = 0;
  int _singletonCustomCount = 0;

  /// Single recording point for the singleton-path trust-state
  /// updates. Centralises the "overwrite the pointer + bump the
  /// matching counter" pair so the two singleton call sites cannot
  /// drift apart on a future edit.
  void _recordSingletonBackend(TrustBackend b) {
    _lastResolvedBackend = b;
    switch (b) {
      case TrustBackend.platform:
        _singletonPlatformCount += 1;
      case TrustBackend.platformWithHybridFallback:
        _singletonHybridCount += 1;
      case TrustBackend.webpkiRoots:
        _singletonWebpkiCount += 1;
      case TrustBackend.custom:
        _singletonCustomCount += 1;
    }
  }

  // Match rustls-pki-types ServerName before any simulated backend choice
  // or negotiation. A TLS name is not a URI: no brackets or IPv6 zone.
  static final _badDnsCharacter = RegExp('[^A-Za-z0-9_.-]');
  static final _numericEnd = RegExp(r'^(?:[0-9]+|0[xX][0-9a-fA-F]*)$');

  static void _validateHost(String host) {
    if (host.isEmpty) {
      throw const NtsError.invalidSpec('host must be non-empty');
    }
    if (host.length <= 253 && _isServerName(host)) return;
    throw const NtsError.invalidSpec(
      'host is not a valid TLS server name: use a DNS name '
      '(letters, digits, hyphens and dots; punycode for non-ASCII names) or an IP address',
    );
  }

  static bool _isServerName(String host) {
    if (host.contains(':')) {
      // The platform IP parser may stop at NUL. Validate the whole host.
      return !host.contains('\x00') &&
          !host.contains('%') &&
          !host.contains('[') &&
          InternetAddress.tryParse(host) != null;
    }
    // The DNS parser accepts underscores and a single root dot, but
    // rejects numeric and hexadecimal final labels (ambiguous with IPs).
    if (_badDnsCharacter.hasMatch(host)) return false;
    final name = host.endsWith('.') ? host.substring(0, host.length - 1) : host;
    final labels = name.split('.');
    if (_numericEnd.hasMatch(labels.last)) {
      return labels.length == 4 &&
          !host.endsWith('.') &&
          labels.every((s) => s.length == 1 || !s.startsWith('0')) &&
          InternetAddress.tryParse(host) != null;
    }
    return labels.every(
      (label) =>
          label.isNotEmpty &&
          label.length <= 63 &&
          !label.startsWith('-') &&
          !label.endsWith('-'),
    );
  }

  @override
  Future<void> crateApiSimpleInitApp() async {}

  @override
  Future<NtsTimeSample> crateApiNtsNtsQuery({
    required NtsServerSpec spec,
    required int timeoutMs,
    required int dnsConcurrencyCap,
    VerificationTime? verificationTime,
  }) async {
    _validateHost(spec.host);
    // Simulate a realistic TLS+UDP RTT so the UI feels live.
    final rttMs = 25 + _random.nextInt(40);
    await Future<void>.delayed(Duration(milliseconds: rttMs));

    // Singleton path -- record the backend before the simulated NTP
    // exchange (and its synthetic AEAD failure below), matching the
    // real Rust path where session checkout updates
    // `defaultClientBackend` and the matching per-backend counter
    // before UDP NTP runs.
    _recordSingletonBackend(TrustBackend.platform);

    // 0.5% of mock calls fail with an authentication error so devs can
    // exercise the NtsError rendering path without a real server.
    if (_random.nextInt(200) == 0) {
      throw const NtsError.authentication(
        message: 'mock: synthetic AEAD tag mismatch',
        trustBackend: TrustBackend.platform,
      );
    }

    return _mockSample(
      rttMs: rttMs,
      backend: TrustBackend.platform,
      postQuantum: isKnownPostQuantumHost(spec.host),
    );
  }

  @override
  Future<NtsWarmCookiesOutcome> crateApiNtsNtsWarmCookies({
    required NtsServerSpec spec,
    required int timeoutMs,
    required int dnsConcurrencyCap,
    VerificationTime? verificationTime,
  }) async {
    _validateHost(spec.host);
    await Future<void>.delayed(const Duration(milliseconds: 80));
    _recordSingletonBackend(TrustBackend.platform);
    return _mockWarm(
      backend: TrustBackend.platform,
      postQuantum: isKnownPostQuantumHost(spec.host),
    );
  }

  @override
  Future<PhaseTimings> crateApiNtsPhaseTimingsDefault() async =>
      _mockPhaseTimings();

  // --- NtsClient surface --------------------------------------------
  //
  // Mirrors the `_RecordingApi` / `_FakeFfiNtsClient` pair in
  // `test/api_smoke_test.dart`: minted clients are
  // `_FakeMockNtsClient` instances whose method bodies forward back
  // through `NtsRustLib.instance.api`, which dispatches to the stubs
  // below.

  @override
  NtsClient crateApiNtsNtsClientNew() {
    final fake = _FakeMockNtsClient();
    _clientTrustModes[fake] = const TrustMode.platformWithFallback();
    _clientCryptoPolicies[fake] = CryptoPolicy.standard;
    return fake;
  }

  @override
  NtsClient crateApiNtsNtsClientWithTrustMode({required TrustMode trustMode}) {
    final fake = _FakeMockNtsClient();
    _clientTrustModes[fake] = trustMode;
    _clientCryptoPolicies[fake] = CryptoPolicy.standard;
    return fake;
  }

  @override
  NtsClient crateApiNtsNtsClientWithPolicy({
    required TrustMode trustMode,
    required CryptoPolicy cryptoPolicy,
  }) {
    final fake = _FakeMockNtsClient();
    _clientTrustModes[fake] = trustMode;
    _clientCryptoPolicies[fake] = cryptoPolicy;
    return fake;
  }

  @override
  TrustMode crateApiNtsNtsClientTrustMode({required NtsClient that}) =>
      _clientTrustModes[that] ?? const TrustMode.platformWithFallback();

  @override
  CryptoPolicy crateApiNtsNtsClientCryptoPolicy({required NtsClient that}) =>
      _clientCryptoPolicies[that] ?? CryptoPolicy.standard;

  @override
  Future<NtsTimeSample> crateApiNtsNtsClientQuery({
    required NtsClient that,
    required NtsServerSpec spec,
    required int timeoutMs,
    required int dnsConcurrencyCap,
    VerificationTime? verificationTime,
  }) async {
    _validateHost(spec.host);
    final rttMs = 25 + _random.nextInt(40);
    await Future<void>.delayed(Duration(milliseconds: rttMs));
    final backend = _resolveBackendForClient(that);
    final postQuantum = _resolveCryptoForClient(
      that,
      host: spec.host,
      backend: backend,
    );
    return _mockSample(
      rttMs: rttMs,
      backend: backend,
      postQuantum: postQuantum,
    );
  }

  @override
  Future<NtsWarmCookiesOutcome> crateApiNtsNtsClientWarmCookies({
    required NtsClient that,
    required NtsServerSpec spec,
    required int timeoutMs,
    required int dnsConcurrencyCap,
    VerificationTime? verificationTime,
  }) async {
    _validateHost(spec.host);
    await Future<void>.delayed(const Duration(milliseconds: 80));
    final backend = _resolveBackendForClient(that);
    final postQuantum = _resolveCryptoForClient(
      that,
      host: spec.host,
      backend: backend,
    );
    return _mockWarm(backend: backend, postQuantum: postQuantum);
  }

  @override
  bool crateApiNtsNtsClientInvalidate({
    required NtsClient that,
    required NtsServerSpec spec,
  }) => false;

  @override
  void crateApiNtsNtsClientClear({required NtsClient that}) {}

  @override
  NtsClockDescriptor crateApiNtsNtsClockDescriptor() =>
      const NtsClockDescriptor(
        backend: _kStrictClockBackend,
        semanticsVersion: 1,
        conversionVersion: 1,
      );

  @override
  NtsStrictClockReading crateApiNtsNtsStrictClockRead({
    PlatformInt64? boundGeneration,
  }) {
    if (faultNextStrictRead) {
      faultNextStrictRead = false;
      throw const NtsClockFault.syscallFailed(errno: 5);
    }
    return NtsStrictClockReading(
      micros: PlatformInt64Util.from(_strictClockMicros()),
      backend: _kStrictClockBackend,
      generation: PlatformInt64Util.from(_kStrictClockGeneration),
    );
  }

  @override
  NtsDnsPoolStats crateApiNtsNtsDnsPoolStats() => NtsDnsPoolStats(
    // The mock never touches the system resolver, so there is no pool
    // to report on: every counter stays at its process-start value.
    // A CLI run under `--mock` therefore prints an all-zero delta,
    // which is the honest answer — no lookups were admitted, refused,
    // or spawned.
    inFlight: 0,
    highWaterMark: 0,
    recovered: PlatformInt64Util.from(0),
    refused: PlatformInt64Util.from(0),
    spawnFailed: PlatformInt64Util.from(0),
  );

  @override
  NtsTrustStatus crateApiNtsNtsTrustStatus() => NtsTrustStatus(
    defaultClientBackend: _lastResolvedBackend,
    defaultBackendPlatformCount: PlatformInt64Util.from(
      _singletonPlatformCount,
    ),
    defaultBackendHybridCount: PlatformInt64Util.from(_singletonHybridCount),
    defaultBackendWebpkiCount: PlatformInt64Util.from(_singletonWebpkiCount),
    defaultBackendCustomCount: PlatformInt64Util.from(_singletonCustomCount),
    androidPlatformInitSucceeded: false,
    androidHybridFallbackCount: PlatformInt64Util.from(0),
  );

  /// Resolve the simulated backend for a per-client handshake. A
  /// [TrustMode.platformOnly] client occasionally surfaces
  /// `NtsErrorTrustBackendUnavailable` so the example exercises the
  /// strict-mode error path; a [TrustMode.platformWithFallback]
  /// client occasionally reports
  /// [TrustBackend.platformWithHybridFallback] so the on-screen log
  /// shows backend variety. Both cases are dialled in at sub-15%
  /// rates so the dominant signal stays the happy-path
  /// [TrustBackend.platform] case.
  TrustBackend _resolveBackendForClient(NtsClient that) {
    final mode =
        _clientTrustModes[that] ?? const TrustMode_PlatformWithFallback();
    if (mode is TrustMode_Custom) {
      return TrustBackend.custom;
    }
    if (mode is TrustMode_BundledOnly) {
      return TrustBackend.webpkiRoots;
    }
    if (mode is TrustMode_PlatformOnly && _random.nextInt(10) == 0) {
      throw const NtsError.trustBackendUnavailable(
        'mock: PlatformOnly refused fallback to webpki-roots bundle',
      );
    }
    return mode is TrustMode_PlatformWithFallback && _random.nextInt(8) == 0
        ? TrustBackend.platformWithHybridFallback
        : TrustBackend.platform;
  }

  /// Enforce the client's [CryptoPolicy] against [kKnownPostQuantumHosts]
  /// so mock-mode demos and widget tests can exercise both Standard
  /// (PQ negotiated when supported, classical fallback otherwise) and
  /// StrictPostQuantum (fails closed on classical-only hosts).
  ///
  /// A host outside the PQ set stands in for a classical-only server, which
  /// the real engine sees as a `handshake_failure` alert. The refusal reads
  /// as the engine's does ([_kStrictPqAlertRefusal]) and is a
  /// [NtsError.keProtocol], like the real one. The mock does not simulate the
  /// other two strict-policy failures: a server that hangs up without an
  /// alert (worded `server may not support ...`, an [NtsError.network]) and
  /// one that completes the ML-KEM handshake but offers no 256-bit NTS AEAD
  /// (also an [NtsError.keProtocol]).
  bool _resolveCryptoForClient(
    NtsClient that, {
    required String host,
    required TrustBackend backend,
  }) {
    final policy = _clientCryptoPolicies[that] ?? CryptoPolicy.standard;
    final supportsPq = isKnownPostQuantumHost(host);
    if (policy == CryptoPolicy.strictPostQuantum && !supportsPq) {
      throw NtsError.keProtocol(
        message: _kStrictPqAlertRefusal,
        trustBackend: backend,
      );
    }
    return supportsPq;
  }

  /// The engine's message for a server that turns the strict ClientHello
  /// down with a `handshake_failure` alert: `strict_pq_refusal_message` in
  /// `rust/src/nts/ke.rs` with the alert text the TLS layer reports. The
  /// text is kept in step by one shared file,
  /// `rust/src/nts/ke/testdata/strict_pq_alert_refusal.txt`: a Rust test
  /// compares the engine's output to it and `test/mock_api_test.dart`
  /// compares this constant to it, so a change on either side fails a test.
  static const String _kStrictPqAlertRefusal =
      'server does not appear to support the strict post-quantum policy '
      '(ML-KEM key exchange with a 256-bit TLS 1.3 cipher suite): it '
      'rejected the TLS handshake (received fatal alert: HandshakeFailure)';

  // Pure DTO factories: these are shared by both the singleton and
  // per-client paths and intentionally do NOT touch
  // `_lastResolvedBackend`. Singleton callers must record the
  // backend at their own call site (see crateApiNtsNtsQuery /
  // crateApiNtsNtsWarmCookies) so per-client paths cannot leak into
  // the singleton snapshot.
  NtsTimeSample _mockSample({
    required int rttMs,
    required TrustBackend backend,
    bool postQuantum = false,
  }) {
    final nowMicros = DateTime.now().toUtc().microsecondsSinceEpoch;
    return NtsTimeSample(
      utcUnixMicros: PlatformInt64Util.from(nowMicros),
      roundTripMicros: PlatformInt64Util.from(rttMs * 1000),
      serverStratum: 1,
      aeadId: postQuantum ? 17 : 15,
      freshCookies: 1,
      phaseTimings: _mockPhaseTimings(),
      trustBackend: backend,
      // Receipt stamp on the stubbed strict clock, taken after the
      // simulated round trip, so the strict path can attribute the
      // sample to a context bound through `resolveForTesting`. This
      // mock does not stub `crateApiNtsNtsBoottimeMicros`, so
      // `MonotonicClock` runs on its Stopwatch fallback with an
      // unrelated epoch; the stamp sits far above it, fails `_getTime`'s
      // epoch-plausibility window and deliberately selects the
      // post-`await` fallback arithmetic on the legacy path.
      recvBoottimeMicros: PlatformInt64Util.from(_strictClockMicros()),
      recvClockGeneration: PlatformInt64Util.from(_kStrictClockGeneration),
      recvClockBackend: _kStrictClockBackend,
      // Simulated RFC 5905 statistics: a small offset, a peer delay
      // slightly under the round trip (as if the server spent ~1 ms
      // processing), and modest root metrics for a stratum-1 server.
      offsetMicros: PlatformInt64Util.from(1_200),
      peerDelayMicros: PlatformInt64Util.from(
        rttMs > 1 ? rttMs * 1000 - 1000 : rttMs * 1000,
      ),
      rootDelayMicros: PlatformInt64Util.from(0),
      rootDispersionMicros: PlatformInt64Util.from(150),
      serverPrecision: -20,
      // No warning records: what every real server sends today, since
      // the IANA NTS-KE warning registry has no assignments as of
      // RFC 8915.
      keWarnings: Uint16List(0),
      tlsKeyExchangeGroup: postQuantum ? 0x11ec : 0x001d,
      tlsCipherSuite: 0x1302,
    );
  }

  NtsWarmCookiesOutcome _mockWarm({
    required TrustBackend backend,
    bool postQuantum = false,
  }) => NtsWarmCookiesOutcome(
    freshCookies: 8,
    phaseTimings: _mockPhaseTimings(),
    trustBackend: backend,
    keWarnings: Uint16List(0),
    tlsKeyExchangeGroup: postQuantum ? 0x11ec : 0x001d,
    tlsCipherSuite: 0x1302,
  );

  @override
  dynamic noSuchMethod(Invocation invocation) => throw UnsupportedError(
    'MockNtsApi: ${invocation.memberName} not stubbed',
  );
}

/// In-memory stand-in for the FFI-side `NtsClient` opaque handle.
/// Each method forwards back through `NtsRustLib.instance.api` so the
/// active [MockNtsApi] observes the call exactly as the real
/// `NtsClientImpl` would have routed it. `dispose` / `isDisposed`
/// are stubbed because the mock has no `Arc` to release.
class _FakeMockNtsClient implements NtsClient {
  @override
  void clear() => NtsRustLib.instance.api.crateApiNtsNtsClientClear(that: this);

  @override
  bool invalidate({required NtsServerSpec spec}) => NtsRustLib.instance.api
      .crateApiNtsNtsClientInvalidate(that: this, spec: spec);

  @override
  TrustMode trustMode() =>
      NtsRustLib.instance.api.crateApiNtsNtsClientTrustMode(that: this);

  @override
  CryptoPolicy cryptoPolicy() =>
      NtsRustLib.instance.api.crateApiNtsNtsClientCryptoPolicy(that: this);

  @override
  Future<NtsTimeSample> query({
    required NtsServerSpec spec,
    required int timeoutMs,
    required int dnsConcurrencyCap,
    VerificationTime? verificationTime,
  }) => NtsRustLib.instance.api.crateApiNtsNtsClientQuery(
    that: this,
    spec: spec,
    timeoutMs: timeoutMs,
    dnsConcurrencyCap: dnsConcurrencyCap,
    verificationTime: verificationTime,
  );

  @override
  Future<NtsWarmCookiesOutcome> warmCookies({
    required NtsServerSpec spec,
    required int timeoutMs,
    required int dnsConcurrencyCap,
    VerificationTime? verificationTime,
  }) => NtsRustLib.instance.api.crateApiNtsNtsClientWarmCookies(
    that: this,
    spec: spec,
    timeoutMs: timeoutMs,
    dnsConcurrencyCap: dnsConcurrencyCap,
    verificationTime: verificationTime,
  );

  @override
  void dispose() {}

  @override
  bool get isDisposed => false;
}

PhaseTimings _mockPhaseTimings() => PhaseTimings(
  dnsMicros: PlatformInt64Util.from(0),
  connectMicros: PlatformInt64Util.from(0),
  tlsHandshakeMicros: PlatformInt64Util.from(0),
  keRecordIoMicros: PlatformInt64Util.from(0),
);
