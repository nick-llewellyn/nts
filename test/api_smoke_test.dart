// Smoke test for the hand-written public-API wrapper in
// `lib/src/api/nts.dart`.
//
// Validates that:
//   1. Optional parameters (`timeoutMs`, `dnsConcurrencyCap`) get their
//      package defaults applied when omitted, matching what 1.2.0
//      callers got by passing the values explicitly.
//   2. Caller-supplied overrides are forwarded verbatim to the FRB
//      layer, including the `dnsConcurrencyCap = 0` sentinel.
//   3. The exported `kDefault*` constants line up with the
//      pre-1.3.0 behaviour pinned by `test/ffi_smoke_test.dart`.
//   4. The conversion layer maps FFI DTOs (with `PlatformInt64`
//      microsecond fields) onto public DTOs (plain `int`), and FFI
//      `NtsError` variants onto the hand-written public sealed class.
//
// The companion FRB toolchain smoke test (`test/ffi_smoke_test.dart`)
// exercises the underlying generated bindings directly and is kept
// separate as a contract test on the codegen pipeline.
//
// ignore_for_file: implementation_imports, invalid_use_of_internal_member

import 'dart:async';
import 'dart:ffi' as dart_ffi;
import 'dart:io' show Platform;
import 'dart:typed_data';

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart'
    show
        BaseApiImpl,
        BaseHandler,
        ExternalLibrary,
        FrbException,
        NativePortType,
        PlatformGeneralizedUint8ListPtr,
        PlatformInt64,
        PlatformInt64Util,
        SseDeserializer,
        SseSerializer;
// Not re-exported by the public FRB entrypoints; the real-bridge
// coverage test constructs the generated `NtsRustLibApiImpl` directly
// and needs these (file-level implementation_imports ignore above).
import 'package:flutter_rust_bridge/src/generalized_frb_rust_binding/generalized_frb_rust_binding.dart'
    show GeneralizedFrbRustBinding;
import 'package:flutter_rust_bridge/src/main_components/port_manager.dart'
    show PortManager;
import 'package:flutter_test/flutter_test.dart';
import 'package:nts/nts.dart';
import 'package:nts/src/ffi/api/nts.dart' as ffi;
import 'package:nts/src/ffi/frb_generated.dart';
import 'package:nts/src/ffi/frb_generated.io.dart' show NtsRustLibWire;

/// The variants of [NtsError], with what one of them does to a `getTime`
/// burst when it is not a refusal.
enum _ErrorKind {
  invalidSpec(endsBurst: true),
  network(endsBurst: false),
  keProtocol(endsBurst: true),
  ntpProtocol(endsBurst: false),
  authentication(endsBurst: true),
  timeout(endsBurst: false),
  noCookies(endsBurst: true),
  trustBackendUnavailable(endsBurst: true),
  internal(endsBurst: false),
  abiMismatch(endsBurst: true),
  clockFault(endsBurst: false);

  const _ErrorKind({required this.endsBurst});
  final bool endsBurst;
}

_ErrorKind _errorKind(NtsError error) => switch (error) {
  NtsErrorInvalidSpec() => _ErrorKind.invalidSpec,
  NtsErrorNetwork() => _ErrorKind.network,
  NtsErrorKeProtocol() => _ErrorKind.keProtocol,
  NtsErrorNtpProtocol() => _ErrorKind.ntpProtocol,
  NtsErrorAuthentication() => _ErrorKind.authentication,
  NtsErrorTimeout() => _ErrorKind.timeout,
  NtsErrorNoCookies() => _ErrorKind.noCookies,
  NtsErrorTrustBackendUnavailable() => _ErrorKind.trustBackendUnavailable,
  NtsErrorInternal() => _ErrorKind.internal,
  NtsErrorAbiMismatch() => _ErrorKind.abiMismatch,
  NtsErrorClockFault() => _ErrorKind.clockFault,
};

class _RecordingApi implements NtsRustLibApi {
  int? lastQueryTimeoutMs;
  int? lastQueryDnsCap;
  ffi.VerificationTime? lastQueryVerificationTime;
  int? lastWarmTimeoutMs;
  int? lastWarmDnsCap;
  ffi.VerificationTime? lastWarmVerificationTime;
  int dnsPoolStatsCalls = 0;
  // Pinned FFI values returned by the mock. Tests assert that the
  // wrapper converts these into the matching public DTOs.
  ffi.NtsTimeSample nextSample = _ffiSample();
  ffi.NtsWarmCookiesOutcome nextWarm = _ffiWarm(0);
  ffi.NtsDnsPoolStats nextDnsPoolStats = _zeroFfiDnsPoolStats();
  Object? nextThrow;

  // Thrown by the five synchronous endpoint mocks when non-null. Kept
  // separate from `nextThrow` so a test can arm a decode-shaped
  // failure on the sync path without disturbing the async endpoints,
  // which share this mock instance.
  Object? nextSyncThrow;

  // Per-call query scripting for the `getTime` burst tests. When
  // non-null and non-empty, each query endpoint call (top-level and
  // per-client alike) consumes the head entry: an `ffi.NtsTimeSample`
  // is returned, an `ffi.NtsTimeSample Function()` is invoked at
  // return time (so a test can stamp `recvBoottimeMicros` from the
  // mocked boottime clock at the moment the mock "receives"), and
  // anything else is thrown. Falls back to `nextThrow` / `nextSample`
  // when exhausted. `queryTimeouts` records the `timeoutMs` each
  // query call received, in dispatch order, so the shared-budget
  // tests can assert the deadline shrinks.
  List<Object>? queryScript;
  final List<int> queryTimeouts = [];

  // --- bridge-gate observation hooks --------------------------------
  //
  // `asyncGate`, when non-null, is awaited by all four async endpoint
  // mocks after they record their arguments, letting a test hold FFI
  // calls open to observe the public wrapper's bridge admission gate.
  // `asyncInFlight` / `asyncMaxInFlight` count how many of those mock
  // bodies are simultaneously open — i.e. how many calls the gate has
  // admitted — and `queryDispatches` counts `crateApiNtsNtsQuery`
  // entries so a test can assert a queued call never dispatched.
  Future<void> Function()? asyncGate;
  int asyncInFlight = 0;
  int asyncMaxInFlight = 0;
  int queryDispatches = 0;

  // Per-`NtsClient`-method recording. Distinct from the top-level
  // `lastQuery*` / `lastWarm*` fields above so a test that exercises
  // both surfaces can assert on each one independently. The `last*That`
  // fields hold the opaque `that:` handle the public wrapper passed
  // through, used by the isolation test to assert that two `NtsClient`
  // instances forward through distinct FFI handles.
  ffi.NtsClient? lastClientQueryThat;
  int? lastClientQueryTimeoutMs;
  int? lastClientQueryDnsCap;
  ffi.VerificationTime? lastClientQueryVerificationTime;
  ffi.NtsClient? lastClientWarmThat;
  int? lastClientWarmTimeoutMs;
  int? lastClientWarmDnsCap;
  ffi.VerificationTime? lastClientWarmVerificationTime;
  ffi.NtsClient? lastClientInvalidateThat;
  ffi.NtsServerSpec? lastClientInvalidateSpec;
  ffi.NtsClient? lastClientClearThat;
  int clientNewCalls = 0;
  // The fake handed back by the most recent `crateApiNtsNtsClientNew`,
  // so a test can inspect its `isDisposed` flag — the wrapper keeps
  // `_inner` private, and disposal is only observable from this side.
  _FakeFfiNtsClient? lastClientNew;
  int clientClearCalls = 0;
  int clientInvalidateCalls = 0;
  // Return value the mock hands back from the next
  // `crateApiNtsNtsClientInvalidate` call. Defaults to `false` so a
  // test that does not override it gets the documented "no entry was
  // cached" semantics.
  bool nextInvalidateResult = false;

  // --- Trust-anchor diagnostics surface ----------------------------
  //
  // `crateApiNtsNtsClientWithTrustMode` records the requested mode
  // and pins it to the minted fake handle so the wrapper's
  // `client.trustMode` getter (which dispatches through
  // `crateApiNtsNtsClientTrustMode`) round-trips the construction
  // choice. `crateApiNtsNtsTrustStatus` returns `nextTrustStatus`,
  // defaulting to a sentinel snapshot (no handshake observed) so a
  // test that does not override it gets the documented "process just
  // started" shape.
  int clientWithTrustModeCalls = 0;
  ffi.TrustMode? lastClientWithTrustModeMode;
  Uint8List? lastClientWithTrustModeRootsAtCall;
  Object? nextWithTrustModeThrow;
  int clientWithPolicyCalls = 0;
  ffi.TrustMode? lastClientWithPolicyTrustMode;
  ffi.CryptoPolicy? lastClientWithPolicyCryptoPolicy;
  Uint8List? lastClientWithPolicyRootsAtCall;
  Object? nextWithPolicyThrow;
  final Map<ffi.NtsClient, ffi.TrustMode> clientTrustModes =
      <ffi.NtsClient, ffi.TrustMode>{};
  final Map<ffi.NtsClient, ffi.CryptoPolicy> clientCryptoPolicies =
      <ffi.NtsClient, ffi.CryptoPolicy>{};
  int trustStatusCalls = 0;
  ffi.NtsTrustStatus nextTrustStatus = _zeroFfiTrustStatus();

  void reset() {
    lastQueryTimeoutMs = null;
    lastQueryDnsCap = null;
    lastQueryVerificationTime = null;
    lastWarmTimeoutMs = null;
    lastWarmDnsCap = null;
    lastWarmVerificationTime = null;
    dnsPoolStatsCalls = 0;
    nextSample = _ffiSample();
    nextWarm = _ffiWarm(0);
    nextDnsPoolStats = _zeroFfiDnsPoolStats();
    nextThrow = null;
    nextSyncThrow = null;
    queryScript = null;
    queryTimeouts.clear();
    asyncGate = null;
    asyncInFlight = 0;
    asyncMaxInFlight = 0;
    queryDispatches = 0;
    lastClientQueryThat = null;
    lastClientQueryTimeoutMs = null;
    lastClientQueryDnsCap = null;
    lastClientQueryVerificationTime = null;
    lastClientWarmThat = null;
    lastClientWarmTimeoutMs = null;
    lastClientWarmDnsCap = null;
    lastClientWarmVerificationTime = null;
    lastClientInvalidateThat = null;
    lastClientInvalidateSpec = null;
    lastClientClearThat = null;
    clientNewCalls = 0;
    lastClientNew = null;
    clientClearCalls = 0;
    clientInvalidateCalls = 0;
    nextInvalidateResult = false;
    clientWithTrustModeCalls = 0;
    lastClientWithTrustModeMode = null;
    lastClientWithTrustModeRootsAtCall = null;
    nextWithTrustModeThrow = null;
    clientWithPolicyCalls = 0;
    lastClientWithPolicyTrustMode = null;
    lastClientWithPolicyCryptoPolicy = null;
    lastClientWithPolicyRootsAtCall = null;
    nextWithPolicyThrow = null;
    clientTrustModes.clear();
    clientCryptoPolicies.clear();
    trustStatusCalls = 0;
    nextTrustStatus = _zeroFfiTrustStatus();
    onBoottimeRead = null;
    strictReadCalls = 0;
    clockInvalidateCalls = 0;
    descriptorCalls = 0;
    nextStrictThrow = null;
    strictMicrosOverride = null;
    strictReadBackendOverride = null;
    strictDescriptorOverride = null;
    onStrictRead = null;
    otherLiveGenerations.clear();
    // `strictGeneration` is deliberately not reset: like the offset
    // below it only ever advances, mirroring the Rust core's counter.
    // Do NOT reset `_bootSw` or `suspendOffsetMicros` — the mocked
    // boottime source feeds the isolate-wide MonotonicClock.instance,
    // so zeroing the offset here would jump the clock backwards after
    // the suspend-simulation test and could flake anchors captured in
    // earlier tests. Monotonicity across tests mirrors a real boot
    // clock; tests that adjust the offset must only ever increase it.
  }

  // Shared body for the four async endpoint mocks: bump the in-flight
  // gauges, optionally park on `asyncGate`, then produce `nextThrow` /
  // `result` exactly as the pre-gate mocks did. Scripted query calls
  // pass `honorNextThrow: false` so a consumed `queryScript` head is
  // authoritative and cannot be overridden by a stale `nextThrow`.
  Future<T> _asyncEndpoint<T>(
    T Function() result, {
    bool honorNextThrow = true,
  }) async {
    asyncInFlight++;
    if (asyncInFlight > asyncMaxInFlight) asyncMaxInFlight = asyncInFlight;
    try {
      final g = asyncGate;
      if (g != null) await g();
      if (honorNextThrow) {
        final t = nextThrow;
        if (t != null) throw t;
      }
      return result();
    } finally {
      asyncInFlight--;
    }
  }

  // Query-endpoint body shared by the top-level and per-client query
  // mocks: consumes the head of `queryScript` when present (sample =>
  // return, sample factory => invoke and return, anything else =>
  // throw) — bypassing `nextThrow`, which the script supersedes —
  // otherwise defers to the plain `_asyncEndpoint` path.
  Future<ffi.NtsTimeSample> _queryEndpoint() {
    final script = queryScript;
    if (script != null && script.isNotEmpty) {
      final head = script.removeAt(0);
      return _asyncEndpoint(honorNextThrow: false, () {
        if (head is ffi.NtsTimeSample) return head;
        if (head is ffi.NtsTimeSample Function()) return head();
        throw head;
      });
    }
    return _asyncEndpoint(() => nextSample);
  }

  @override
  Future<ffi.NtsTimeSample> crateApiNtsNtsQuery({
    required ffi.NtsServerSpec spec,
    required int timeoutMs,
    required int dnsConcurrencyCap,
    ffi.VerificationTime? verificationTime,
  }) {
    queryDispatches++;
    lastQueryTimeoutMs = timeoutMs;
    lastQueryDnsCap = dnsConcurrencyCap;
    lastQueryVerificationTime = verificationTime;
    queryTimeouts.add(timeoutMs);
    return _queryEndpoint();
  }

  @override
  Future<ffi.NtsWarmCookiesOutcome> crateApiNtsNtsWarmCookies({
    required ffi.NtsServerSpec spec,
    required int timeoutMs,
    required int dnsConcurrencyCap,
    ffi.VerificationTime? verificationTime,
  }) {
    lastWarmTimeoutMs = timeoutMs;
    lastWarmDnsCap = dnsConcurrencyCap;
    lastWarmVerificationTime = verificationTime;
    return _asyncEndpoint(() => nextWarm);
  }

  @override
  Future<ffi.PhaseTimings> crateApiNtsPhaseTimingsDefault() async =>
      _zeroFfiPhaseTimings();

  @override
  ffi.NtsDnsPoolStats crateApiNtsNtsDnsPoolStats() {
    dnsPoolStatsCalls++;
    final t = nextSyncThrow;
    if (t != null) throw t;
    return nextDnsPoolStats;
  }

  // Sleep-aware clock mock: advances with real time (so the existing
  // delay-based NtsSyncedTime tests keep passing) plus a mutable
  // offset that simulates time spent in device suspend. The offset is
  // increase-only and survives `reset()` — see the note there.
  final Stopwatch _bootSw = Stopwatch()..start();
  int suspendOffsetMicros = 0;

  // Fires before each boottime read, letting a test inject a suspend
  // at a specific read rather than only between `await` points. This
  // is the only way to reach a code path guarded by two *synchronous*
  // reads with no suspension point between them.
  void Function()? onBoottimeRead;

  @override
  int crateApiNtsNtsBoottimeMicros() {
    onBoottimeRead?.call();
    return _bootSw.elapsedMicroseconds + suspendOffsetMicros;
  }

  // --- Strict clock surface --------------------------------------------
  //
  // The strict read shares `_bootSw` + `suspendOffsetMicros` with the
  // legacy boottime stub so the two timelines agree, and adds the
  // provenance fields the strict contract carries. `strictGeneration`
  // is the mock's stand-in for the Rust core's process-wide counter:
  // it advances on `crateApiNtsNtsClockInvalidate` and never resets.
  static const ffi.NtsClockBackend strictBackend =
      ffi.NtsClockBackend.appleContinuous;
  int strictGeneration = 1;
  int strictReadCalls = 0;
  int clockInvalidateCalls = 0;
  int descriptorCalls = 0;
  // One-shot: thrown by the next strict read, then cleared.
  Object? nextStrictThrow;
  // Pins the next strict reading's micros; `null` reads the stopwatch.
  int? strictMicrosOverride;
  // Reports a backend other than the descriptor's on the next read.
  ffi.NtsClockBackend? strictReadBackendOverride;
  // One-shot: the generation stamped on the next reading, in place of
  // `strictGeneration`. The pre-check above still compares the bound
  // generation against `strictGeneration`, so this models a reading
  // that comes back successfully but from a generation other than the
  // one it was asked for.
  int? strictReadGenerationOverride;
  // Sticky: the descriptor every resolution sees until cleared, so a
  // context can be bound to a foreign coordinate.
  ffi.NtsClockDescriptor? strictDescriptorOverride;
  // Fires before each strict read, the strict counterpart of
  // `onBoottimeRead`: lets a test inject a suspend or arm a fault at a
  // specific read in a sequence with no suspension point between them.
  void Function()? onStrictRead;
  // Generations other than `strictGeneration` that a bound read is
  // still honoured on, stamped with the bound value. A hermetic
  // stand-in for a second process whose Rust counter is independent of
  // this one: the same-boot tests resolve a producer, move
  // `strictGeneration` on, park the producer's generation here and
  // resolve a receiver, so both stay live on different generations
  // without either having been invalidated.
  final Set<int> otherLiveGenerations = <int>{};

  @override
  ffi.NtsClockDescriptor crateApiNtsNtsClockDescriptor() {
    descriptorCalls++;
    return strictDescriptorOverride ??
        const ffi.NtsClockDescriptor(
          backend: strictBackend,
          semanticsVersion: 1,
          conversionVersion: 1,
        );
  }

  @override
  ffi.NtsStrictClockReading crateApiNtsNtsStrictClockRead({
    PlatformInt64? boundGeneration,
  }) {
    strictReadCalls++;
    onStrictRead?.call();
    // Mirrors the native pre-check: a caller on a retired generation
    // is refused before the source — here, the scripted fault — is
    // consulted, so `nextStrictThrow` stays armed.
    final bound = boundGeneration?.toInt();
    final onOtherLive = bound != null && otherLiveGenerations.contains(bound);
    if (bound != null && bound != strictGeneration && !onOtherLive) {
      throw ffi.NtsClockFault.generationChanged(
        expected: PlatformInt64Util.from(bound),
        observed: PlatformInt64Util.from(strictGeneration),
      );
    }
    final pending = nextStrictThrow;
    if (pending != null) {
      nextStrictThrow = null;
      throw pending;
    }
    final micros =
        strictMicrosOverride ??
        _bootSw.elapsedMicroseconds + suspendOffsetMicros;
    strictMicrosOverride = null;
    final backend = strictReadBackendOverride ?? strictBackend;
    strictReadBackendOverride = null;
    final generation =
        strictReadGenerationOverride ??
        (onOtherLive ? bound : strictGeneration);
    strictReadGenerationOverride = null;
    return ffi.NtsStrictClockReading(
      micros: micros,
      backend: backend,
      generation: generation,
    );
  }

  @override
  int crateApiNtsNtsClockInvalidate() {
    clockInvalidateCalls++;
    return ++strictGeneration;
  }

  // --- NtsClient surface ----------------------------------------------
  //
  // `crateApiNtsNtsClientNew` returns a `_FakeFfiNtsClient` so the
  // public `NtsClient` wrapper has a `that:` handle to forward through
  // the four method stubs below. The fake re-routes its own method
  // calls back to this `_RecordingApi` (see `_FakeFfiNtsClient` for the
  // forwarding indirection), giving the mock end-to-end visibility
  // even though no real `RustOpaque` arc exists on the test side.

  @override
  ffi.NtsClient crateApiNtsNtsClientNew() {
    clientNewCalls++;
    final fake = _FakeFfiNtsClient();
    lastClientNew = fake;
    // Default-constructed clients always carry the fallback policy on
    // the Rust side; pin the same view here so a subsequent
    // `client.trustMode` getter forwards through and reads back the
    // documented default rather than tripping the noSuchMethod guard.
    clientTrustModes[fake] = const ffi.TrustMode.platformWithFallback();
    clientCryptoPolicies[fake] = ffi.CryptoPolicy.standard;
    return fake;
  }

  @override
  ffi.NtsClient crateApiNtsNtsClientWithTrustMode({
    required ffi.TrustMode trustMode,
  }) {
    clientWithTrustModeCalls++;
    lastClientWithTrustModeMode = trustMode;
    if (trustMode is ffi.TrustMode_Custom) {
      lastClientWithTrustModeRootsAtCall = Uint8List.fromList(trustMode.field0);
    }
    // Recorded before the throw so a test can inspect what was handed
    // over on the failing path. Kept separate from `nextSyncThrow` so
    // arming it cannot perturb the many tests that construct a client
    // incidentally while exercising another sync endpoint.
    final t = nextWithTrustModeThrow;
    if (t != null) throw t;
    final fake = _FakeFfiNtsClient();
    clientTrustModes[fake] = trustMode;
    clientCryptoPolicies[fake] = ffi.CryptoPolicy.standard;
    return fake;
  }

  @override
  ffi.NtsClient crateApiNtsNtsClientWithBundledRevalidation({
    required ffi.CryptoPolicy cryptoPolicy,
  }) {
    final failure = nextSyncThrow;
    if (failure != null) throw failure;
    final fake = _FakeFfiNtsClient();
    clientTrustModes[fake] = const ffi.TrustMode.bundledOnly();
    clientCryptoPolicies[fake] = cryptoPolicy;
    return fake;
  }

  @override
  ffi.NtsClient crateApiNtsNtsClientWithPolicy({
    required ffi.TrustMode trustMode,
    required ffi.CryptoPolicy cryptoPolicy,
  }) {
    clientWithPolicyCalls++;
    lastClientWithPolicyTrustMode = trustMode;
    lastClientWithPolicyCryptoPolicy = cryptoPolicy;
    if (trustMode is ffi.TrustMode_Custom) {
      lastClientWithPolicyRootsAtCall = Uint8List.fromList(trustMode.field0);
    }
    final t = nextWithPolicyThrow;
    if (t != null) throw t;
    final fake = _FakeFfiNtsClient();
    clientTrustModes[fake] = trustMode;
    clientCryptoPolicies[fake] = cryptoPolicy;
    return fake;
  }

  @override
  ffi.TrustMode crateApiNtsNtsClientTrustMode({required ffi.NtsClient that}) {
    final t = nextSyncThrow;
    if (t != null) throw t;
    return clientTrustModes[that] ?? const ffi.TrustMode.platformWithFallback();
  }

  @override
  ffi.CryptoPolicy crateApiNtsNtsClientCryptoPolicy({
    required ffi.NtsClient that,
  }) {
    final t = nextSyncThrow;
    if (t != null) throw t;
    return clientCryptoPolicies[that] ?? ffi.CryptoPolicy.standard;
  }

  @override
  ffi.NtsTrustStatus crateApiNtsNtsTrustStatus() {
    trustStatusCalls++;
    final t = nextSyncThrow;
    if (t != null) throw t;
    return nextTrustStatus;
  }

  @override
  Future<ffi.NtsTimeSample> crateApiNtsNtsClientQuery({
    required ffi.NtsClient that,
    required ffi.NtsServerSpec spec,
    required int timeoutMs,
    required int dnsConcurrencyCap,
    ffi.VerificationTime? verificationTime,
  }) {
    lastClientQueryThat = that;
    lastClientQueryTimeoutMs = timeoutMs;
    lastClientQueryDnsCap = dnsConcurrencyCap;
    lastClientQueryVerificationTime = verificationTime;
    queryTimeouts.add(timeoutMs);
    return _queryEndpoint();
  }

  @override
  Future<ffi.NtsWarmCookiesOutcome> crateApiNtsNtsClientWarmCookies({
    required ffi.NtsClient that,
    required ffi.NtsServerSpec spec,
    required int timeoutMs,
    required int dnsConcurrencyCap,
    ffi.VerificationTime? verificationTime,
  }) {
    lastClientWarmThat = that;
    lastClientWarmTimeoutMs = timeoutMs;
    lastClientWarmDnsCap = dnsConcurrencyCap;
    lastClientWarmVerificationTime = verificationTime;
    return _asyncEndpoint(() => nextWarm);
  }

  @override
  bool crateApiNtsNtsClientInvalidate({
    required ffi.NtsClient that,
    required ffi.NtsServerSpec spec,
  }) {
    clientInvalidateCalls++;
    lastClientInvalidateThat = that;
    lastClientInvalidateSpec = spec;
    final t = nextSyncThrow;
    if (t != null) throw t;
    return nextInvalidateResult;
  }

  @override
  void crateApiNtsNtsClientClear({required ffi.NtsClient that}) {
    clientClearCalls++;
    lastClientClearThat = that;
    final t = nextSyncThrow;
    if (t != null) throw t;
  }

  @override
  Future<void> crateApiSimpleInitApp() async {}

  @override
  dynamic noSuchMethod(Invocation invocation) =>
      throw UnsupportedError('mock api: ${invocation.memberName} not stubbed');
}

// In-memory stand-in for `ffi.NtsClient`. The public `NtsClient`
// wrapper holds one of these as its `_inner` field whenever
// `_RecordingApi.crateApiNtsNtsClientNew` is the active mock; the
// fake re-routes each `clear` / `invalidate` / `query` / `warmCookies`
// call back through `NtsRustLib.instance.api`, which is the same
// `_RecordingApi` instance, so the mock observes the call exactly as
// the real `NtsClientImpl` would have routed it. `dispose` /
// `isDisposed` track a local flag because the real
// `RustOpaqueInterface` requires them but the test mock has no `Arc`
// to release; the flag lets tests assert that call-scoped clients
// (e.g. `ntsGetTime` with a non-default trust policy) release their
// native handle eagerly.
class _FakeFfiNtsClient implements ffi.NtsClient {
  bool _disposed = false;

  @override
  void clear() => NtsRustLib.instance.api.crateApiNtsNtsClientClear(that: this);

  @override
  bool invalidate({required ffi.NtsServerSpec spec}) => NtsRustLib.instance.api
      .crateApiNtsNtsClientInvalidate(that: this, spec: spec);

  @override
  ffi.TrustMode trustMode() =>
      NtsRustLib.instance.api.crateApiNtsNtsClientTrustMode(that: this);

  @override
  ffi.CryptoPolicy cryptoPolicy() =>
      NtsRustLib.instance.api.crateApiNtsNtsClientCryptoPolicy(that: this);

  @override
  Future<ffi.NtsTimeSample> query({
    required ffi.NtsServerSpec spec,
    required int timeoutMs,
    required int dnsConcurrencyCap,
    ffi.VerificationTime? verificationTime,
  }) => NtsRustLib.instance.api.crateApiNtsNtsClientQuery(
    that: this,
    spec: spec,
    timeoutMs: timeoutMs,
    dnsConcurrencyCap: dnsConcurrencyCap,
    verificationTime: verificationTime,
  );

  @override
  Future<ffi.NtsWarmCookiesOutcome> warmCookies({
    required ffi.NtsServerSpec spec,
    required int timeoutMs,
    required int dnsConcurrencyCap,
    ffi.VerificationTime? verificationTime,
  }) => NtsRustLib.instance.api.crateApiNtsNtsClientWarmCookies(
    that: this,
    spec: spec,
    timeoutMs: timeoutMs,
    dnsConcurrencyCap: dnsConcurrencyCap,
    verificationTime: verificationTime,
  );

  // Mirrors FRB's `Droppable.dispose`, which guards on `isDisposed` so
  // the underlying resource is released at most once. The two counters
  // are what let the idempotency test tell the two failure modes
  // apart: `disposeCalls` counts every forward from the wrapper
  // (including the no-ops), `releaseCount` counts only the calls that
  // got past the guard. A real double-release shows up as
  // `releaseCount == 2`; a wrapper that silently swallowed the second
  // call shows up as `disposeCalls == 1`.
  int disposeCalls = 0;
  int releaseCount = 0;

  @override
  void dispose() {
    disposeCalls++;
    if (_disposed) return;
    releaseCount++;
    _disposed = true;
  }

  @override
  bool get isDisposed => _disposed;
}

ffi.PhaseTimings _zeroFfiPhaseTimings() => _ffiPhaseTimings();

ffi.PhaseTimings _ffiPhaseTimings({
  int dns = 0,
  int connect = 0,
  int tls = 0,
}) => ffi.PhaseTimings(
  dnsMicros: PlatformInt64Util.from(dns),
  connectMicros: PlatformInt64Util.from(connect),
  tlsHandshakeMicros: PlatformInt64Util.from(tls),
  keRecordIoMicros: PlatformInt64Util.from(0),
);

// `recvBoottimeMicros` defaults to 0 — far below any live reading of
// the fake's mocked boottime source — so pre-built fixtures fail the
// `_getTime` epoch-plausibility window and exercise the post-`await`
// fallback path, preserving the pre-7.1 arithmetic these tests were
// written against. Tests targeting the wire-lag path synthesize the
// stamp from the mocked clock at return time via a script factory.
// The 7.1 clock-filter fields likewise default to 0: a zero
// `peerDelayMicros` fails the `(0, roundTrip]` plausibility check, so
// selection and compensation fall back to `roundTripMicros`.
ffi.NtsTimeSample _ffiSample({
  int utcUnixMicros = 0,
  int roundTripMicros = 0,
  int serverStratum = 1,
  int aeadId = 15,
  int freshCookies = 1,
  ffi.PhaseTimings? phaseTimings,
  ffi.TrustBackend trustBackend = ffi.TrustBackend.platform,
  int recvBoottimeMicros = 0,
  int recvClockGeneration = 0,
  ffi.NtsClockBackend recvClockBackend = _RecordingApi.strictBackend,
  int offsetMicros = 0,
  int peerDelayMicros = 0,
  int rootDelayMicros = 0,
  int rootDispersionMicros = 0,
  int serverPrecision = 0,
  Uint16List? keWarnings,
  int? tlsKeyExchangeGroup,
  int? tlsCipherSuite,
}) => ffi.NtsTimeSample(
  utcUnixMicros: PlatformInt64Util.from(utcUnixMicros),
  roundTripMicros: PlatformInt64Util.from(roundTripMicros),
  serverStratum: serverStratum,
  aeadId: aeadId,
  freshCookies: freshCookies,
  phaseTimings: phaseTimings ?? _zeroFfiPhaseTimings(),
  trustBackend: trustBackend,
  recvBoottimeMicros: PlatformInt64Util.from(recvBoottimeMicros),
  recvClockGeneration: PlatformInt64Util.from(recvClockGeneration),
  recvClockBackend: recvClockBackend,
  offsetMicros: PlatformInt64Util.from(offsetMicros),
  peerDelayMicros: PlatformInt64Util.from(peerDelayMicros),
  rootDelayMicros: PlatformInt64Util.from(rootDelayMicros),
  rootDispersionMicros: PlatformInt64Util.from(rootDispersionMicros),
  serverPrecision: serverPrecision,
  keWarnings: keWarnings ?? Uint16List(0),
  tlsKeyExchangeGroup: tlsKeyExchangeGroup,
  tlsCipherSuite: tlsCipherSuite,
);

ffi.NtsWarmCookiesOutcome _ffiWarm(
  int cookies, {
  ffi.PhaseTimings? phaseTimings,
  ffi.TrustBackend trustBackend = ffi.TrustBackend.platform,
  Uint16List? keWarnings,
  int? tlsKeyExchangeGroup,
  int? tlsCipherSuite,
}) => ffi.NtsWarmCookiesOutcome(
  freshCookies: cookies,
  phaseTimings: phaseTimings ?? _zeroFfiPhaseTimings(),
  trustBackend: trustBackend,
  keWarnings: keWarnings ?? Uint16List(0),
  tlsKeyExchangeGroup: tlsKeyExchangeGroup,
  tlsCipherSuite: tlsCipherSuite,
);

ffi.NtsDnsPoolStats _zeroFfiDnsPoolStats() => ffi.NtsDnsPoolStats(
  inFlight: 0,
  highWaterMark: 0,
  recovered: PlatformInt64Util.from(0),
  refused: PlatformInt64Util.from(0),
  spawnFailed: PlatformInt64Util.from(0),
);

ffi.NtsTrustStatus _zeroFfiTrustStatus() => ffi.NtsTrustStatus(
  defaultBackendPlatformCount: PlatformInt64Util.from(0),
  defaultBackendHybridCount: PlatformInt64Util.from(0),
  defaultBackendWebpkiCount: PlatformInt64Util.from(0),
  defaultBackendCustomCount: PlatformInt64Util.from(0),
  androidPlatformInitSucceeded: false,
  androidHybridFallbackCount: PlatformInt64Util.from(0),
);

// Drives the real generated SSE decoders over hand-built byte buffers.
//
// The rest of this suite reaches the wrapper through `_RecordingApi`,
// whose `nextThrow` / `nextSyncThrow` fields let a test *assert* what
// a decode failure looks like. That pins the wrapper's plumbing but
// takes the failure shapes on faith. This subclass closes the gap
// from the other side: the decoders it exposes are the same ones
// `NtsRustLibApiImpl` installs as `decodeSuccessData` /
// `decodeErrorData` on every dispatch, so feeding them a buffer that
// disagrees with the layout they were generated for reproduces
// exactly what a mismatched native library yields — no mismatched
// dylib required.
//
// The decoders are `@protected`, hence the subclass. Nothing here
// dispatches: the wire table is bound to the test process, which
// exports none of the Rust symbols, and every method below stays on
// the Dart side of the boundary.
class _CodecProbe extends NtsRustLibApiImpl {
  _CodecProbe({
    required super.handler,
    required super.wire,
    required super.generalizedFrbRustBinding,
    required super.portManager,
  });

  factory _CodecProbe.forTestProcess() {
    final lib = ExternalLibrary.process(iKnowHowToUseIt: true);
    final binding = GeneralizedFrbRustBinding(lib);
    final handler = BaseHandler();
    return _CodecProbe(
      handler: handler,
      wire: NtsRustLibWire.fromExternalLibrary(lib),
      generalizedFrbRustBinding: binding,
      portManager: PortManager(binding, handler),
    );
  }

  // Only the opaque handle requires native storage. Replace that field
  // with an inert word; the real generated query encoder writes the rest.
  ffi.NtsWorkerBudget? workerBudget;

  @override
  ffi.NtsWorkerBudget crateApiNtsNtsWorkerBudgetNew({required int timeoutMs}) =>
      workerBudget ?? _FrameBudget(this);

  @override
  ffi.NtsClient crateApiNtsNtsClientNew() => _FakeFfiNtsClient();

  @override
  void
  // The override must match the generated codec's spelling.
  // ignore: non_constant_identifier_names
  sse_encode_Auto_Ref_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerNtsWorkerBudget(
    ffi.NtsWorkerBudget self,
    SseSerializer serializer,
  ) => sse_encode_usize(BigInt.zero, serializer);

  // Runs [decode] over [bytes] and returns whatever it threw. Returns
  // `null` if the decode unexpectedly succeeded, which the caller
  // asserts against — a buffer that stops being malformed would
  // silently hollow out the test.
  Object? failureFrom(
    Object? Function(SseDeserializer) decode,
    List<int> bytes,
  ) {
    final deserializer = SseDeserializer(
      Uint8List.fromList(bytes).buffer.asByteData(),
    );
    try {
      decode(deserializer);
      return null;
    } catch (e) {
      return e;
    }
  }

  Object? dnsPoolStatsFailure(List<int> b) =>
      failureFrom(sse_decode_nts_dns_pool_stats, b);
  Object? trustStatusFailure(List<int> b) =>
      failureFrom(sse_decode_nts_trust_status, b);
  Object? trustModeFailure(List<int> b) =>
      failureFrom(sse_decode_trust_mode, b);
  // Unlike `TrustMode`, `TrustBackend` is fieldless: the generated
  // decoder reads an `i32` and indexes `TrustBackend.values` with it.
  Object? trustBackendFailure(List<int> b) =>
      failureFrom(sse_decode_trust_backend, b);
  Object? ntsErrorFailure(List<int> b) => failureFrom(sse_decode_nts_error, b);
  Object? stringFailure(List<int> b) => failureFrom(sse_decode_String, b);

  /// Encodes [value] with the generated `sse_encode_opt_box_autoadd_verification_time`
  /// encoder into a libc-backed `SseSerializer` and returns the exact wire bytes.
  Uint8List encodeVerificationTime(
    ffi.VerificationTime? value,
    _LibcSseBinding binding,
  ) {
    final serializer = SseSerializer(binding);
    sse_encode_opt_box_autoadd_verification_time(value, serializer);
    final raw = serializer.intoRaw();
    try {
      return Uint8List.fromList(raw.ptr.asTypedList(raw.dataLen));
    } finally {
      binding.rustVecU8Free(raw.ptr, raw.rustVecLen);
    }
  }
}

// Script worker admission separately from dispatch completion. Timer tests
// drive the polling intervals with the widget test's virtual clock.
class _ParkedBudget implements ffi.NtsWorkerBudget {
  _ParkedBudget(this.reads);
  final List<Object?> reads;
  final release = Completer<void>();
  int disposals = 0;

  @override
  PlatformInt64? pendingMicros() {
    final next = reads.removeAt(0);
    if (next == null) return null;
    if (next is int) return PlatformInt64Util.from(next);
    throw next;
  }

  @override
  Future<ffi.NtsTimeSample> query({
    required ffi.NtsClient client,
    required ffi.NtsServerSpec spec,
    required int dnsConcurrencyCap,
    ffi.VerificationTime? verificationTime,
  }) => queryDefault(
    spec: spec,
    dnsConcurrencyCap: dnsConcurrencyCap,
    verificationTime: verificationTime,
  );

  @override
  Future<ffi.NtsTimeSample> queryDefault({
    required ffi.NtsServerSpec spec,
    required int dnsConcurrencyCap,
    ffi.VerificationTime? verificationTime,
  }) async {
    await release.future;
    return _ffiSample(utcUnixMicros: 1234);
  }

  @override
  Future<ffi.NtsWarmCookiesOutcome> warmCookies({
    required ffi.NtsClient client,
    required ffi.NtsServerSpec spec,
    required int dnsConcurrencyCap,
    ffi.VerificationTime? verificationTime,
  }) => warmCookiesDefault(
    spec: spec,
    dnsConcurrencyCap: dnsConcurrencyCap,
    verificationTime: verificationTime,
  );

  @override
  Future<ffi.NtsWarmCookiesOutcome> warmCookiesDefault({
    required ffi.NtsServerSpec spec,
    required int dnsConcurrencyCap,
    ffi.VerificationTime? verificationTime,
  }) async {
    await release.future;
    return _ffiWarm(3);
  }

  @override
  void dispose() => disposals++;

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _FrameBudget implements ffi.NtsWorkerBudget {
  _FrameBudget(this.api);
  final _CodecProbe api;

  @override
  Future<ffi.NtsTimeSample> queryDefault({
    required ffi.NtsServerSpec spec,
    required int dnsConcurrencyCap,
    ffi.VerificationTime? verificationTime,
  }) => api.crateApiNtsNtsWorkerBudgetQueryDefault(
    that: this,
    spec: spec,
    dnsConcurrencyCap: dnsConcurrencyCap,
    verificationTime: verificationTime,
  );

  @override
  void dispose() {}

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

typedef _MallocNative = dart_ffi.Pointer<dart_ffi.Uint8> Function(
  dart_ffi.Size,
);
typedef _MallocDart = dart_ffi.Pointer<dart_ffi.Uint8> Function(int);
typedef _ReallocNative = dart_ffi.Pointer<dart_ffi.Uint8> Function(
  dart_ffi.Pointer<dart_ffi.Uint8>,
  dart_ffi.Size,
);
typedef _ReallocDart = dart_ffi.Pointer<dart_ffi.Uint8> Function(
  dart_ffi.Pointer<dart_ffi.Uint8>,
  int,
);
typedef _FreeNative = dart_ffi.Void Function(dart_ffi.Pointer<dart_ffi.Uint8>);
typedef _FreeDart = void Function(dart_ffi.Pointer<dart_ffi.Uint8>);

class _CapturedSseFrame implements Exception {
  final int funcId;
  final Uint8List bytes;
  const _CapturedSseFrame(this.funcId, this.bytes);
}

/// A `GeneralizedFrbRustBinding` backed by the host C allocator (`malloc` /
/// `realloc` / `free`) that lets tests drive the real FRB-generated
/// `NtsRustLibApiImpl` encoders (`SseSerializer` + `pdeFfiDispatcherPrimary`)
/// without loading `libnts_rust`, capturing the exact serialized SSE frame.
class _LibcSseBinding extends GeneralizedFrbRustBinding {
  _LibcSseBinding._(
    super.externalLibrary,
    this._malloc,
    this._realloc,
    this._free,
  );

  factory _LibcSseBinding.forTestProcess() {
    final libc = Platform.isWindows
        ? dart_ffi.DynamicLibrary.open('ucrtbase.dll')
        : dart_ffi.DynamicLibrary.process();
    return _LibcSseBinding._(
      ExternalLibrary.process(iKnowHowToUseIt: true),
      libc.lookupFunction<_MallocNative, _MallocDart>('malloc'),
      libc.lookupFunction<_ReallocNative, _ReallocDart>('realloc'),
      libc.lookupFunction<_FreeNative, _FreeDart>('free'),
    );
  }

  final _MallocDart _malloc;
  final _ReallocDart _realloc;
  final _FreeDart _free;

  @override
  dart_ffi.Pointer<dart_ffi.Uint8> rustVecU8New(int len) =>
      _malloc(len == 0 ? 1 : len);

  @override
  dart_ffi.Pointer<dart_ffi.Uint8> rustVecU8Resize(
    dart_ffi.Pointer<dart_ffi.Uint8> ptr,
    int oldLen,
    int newLen,
  ) => _realloc(ptr, newLen == 0 ? 1 : newLen);

  @override
  void rustVecU8Free(dart_ffi.Pointer<dart_ffi.Uint8> ptr, int len) =>
      _free(ptr);

  @override
  void pdeFfiDispatcherPrimary({
    required int funcId,
    required NativePortType port,
    required PlatformGeneralizedUint8ListPtr ptr,
    required int rustVecLen,
    required int dataLen,
  }) {
    final copy = Uint8List.fromList(ptr.asTypedList(dataLen));
    rustVecU8Free(ptr, rustVecLen);
    throw _CapturedSseFrame(funcId, copy);
  }
}

// A generated implementation — so `NtsBridge.state` reads `native` and
// `StrictClockContext.resolve()` takes the native arm — whose strict
// clock entry points throw [nextThrow] once in place of dispatching.
// Stands in for the generated decoder failing on the way back from a
// mismatched library; like `_CodecProbe`, nothing here crosses the
// boundary.
class _ThrowingNativeApi extends NtsRustLibApiImpl {
  _ThrowingNativeApi({
    required super.handler,
    required super.wire,
    required super.generalizedFrbRustBinding,
    required super.portManager,
  });

  Object? nextThrow;

  Never _throwNext() {
    final error = nextThrow ?? StateError('_ThrowingNativeApi: nothing armed');
    nextThrow = null;
    throw error;
  }

  @override
  ffi.NtsClockDescriptor crateApiNtsNtsClockDescriptor() => _throwNext();

  @override
  ffi.NtsStrictClockReading crateApiNtsNtsStrictClockRead({
    PlatformInt64? boundGeneration,
  }) => _throwNext();
}

// A generated implementation — so `NtsBridge.state` reads `native` and
// `NtsBridge.dispose()` takes the arm that reaches into the entrypoint
// — whose clock-invalidate entry point records each call together with
// whether the entrypoint was still installed when it arrived, instead
// of dispatching. Like `_ThrowingNativeApi`, nothing here crosses the
// boundary.
class _InvalidateSpyNativeApi extends NtsRustLibApiImpl {
  _InvalidateSpyNativeApi({
    required super.handler,
    required super.wire,
    required super.generalizedFrbRustBinding,
    required super.portManager,
  });

  // One entry per invalidate call: `true` if the entrypoint still held
  // this API when the call arrived, `false` if it had been torn down.
  final List<bool> invalidateCallsWhileInstalled = [];

  // Sticky: while set, every invalidate call records itself and then
  // throws this instead of returning a generation.
  Object? invalidateThrow;

  @override
  int crateApiNtsNtsClockInvalidate() {
    invalidateCallsWhileInstalled.add(NtsRustLib.instance.initialized);
    final pending = invalidateThrow;
    if (pending != null) throw pending;
    return invalidateCallsWhileInstalled.length;
  }
}

// A generated implementation — so `NtsBridge.state` reads `native` and
// `StrictClockContext.resolve()` labels its context `native` — whose
// strict clock entry points answer from scripted values instead of
// dispatching. Nothing crosses the boundary. Used to show that the
// hermetic boot-scope provider id is refused on a native context: the
// only production-labelled context this suite can construct.
class _ScriptedNativeApi extends NtsRustLibApiImpl {
  _ScriptedNativeApi({
    required super.handler,
    required super.wire,
    required super.generalizedFrbRustBinding,
    required super.portManager,
  });

  int micros = 1_000_000;
  int generation = 1;

  @override
  ffi.NtsClockDescriptor crateApiNtsNtsClockDescriptor() =>
      const ffi.NtsClockDescriptor(
        backend: ffi.NtsClockBackend.appleContinuous,
        semanticsVersion: 1,
        conversionVersion: 1,
      );

  @override
  ffi.NtsStrictClockReading crateApiNtsNtsStrictClockRead({
    PlatformInt64? boundGeneration,
  }) => ffi.NtsStrictClockReading(
    micros: micros,
    backend: ffi.NtsClockBackend.appleContinuous,
    generation: generation,
  );

  @override
  int crateApiNtsNtsClockInvalidate() => ++generation;
}

// Keep the native clock provenance and the shared mock's boottime.
// Each installation scripts one worker dispatch without crossing the
// native boundary; other calls can wait behind it in the Dart gate.
class _GatedNativeApi extends _ScriptedNativeApi {
  _GatedNativeApi({
    required super.handler,
    required super.wire,
    required super.generalizedFrbRustBinding,
    required super.portManager,
    required this.boottime,
  });

  final int Function() boottime;
  final holderBudget = _ParkedBudget([null]);
  int budgetsCreated = 0;

  @override
  int crateApiNtsNtsBoottimeMicros() => boottime();

  @override
  ffi.NtsClient crateApiNtsNtsClientNew() => _FakeFfiNtsClient();

  @override
  ffi.NtsWorkerBudget crateApiNtsNtsWorkerBudgetNew({required int timeoutMs}) {
    budgetsCreated++;
    return holderBudget;
  }
}

// Scripted `BootScopeProvider`: `current()` answers with the next
// scripted entry (the last one is sticky) and counts its calls, so a
// test can assert the provider was never consulted, or that a change
// mid-bracket was observed. `onCall`, given the 1-based call number,
// runs while the await is in flight, so a test can change the context
// underneath the caller without changing the scope it reports.
class _ScriptedBootScopeProvider implements BootScopeProvider {
  _ScriptedBootScopeProvider(this.providerId, List<BootScope?> responses)
    : _responses = List.of(responses);

  @override
  final String providerId;

  final List<BootScope?> _responses;
  int calls = 0;
  void Function(int call)? onCall;

  @override
  Future<BootScope?> current() async {
    calls++;
    onCall?.call(calls);
    return _responses.length > 1 ? _responses.removeAt(0) : _responses.single;
  }
}

// One tag per `ffi.NtsClockFault` variant, assigned through an
// exhaustive switch so the variant-mapping test is checked on both
// sides: a new variant does not compile until it has an arm and a
// tag, and a tag without a sample fails the `values` comparison.
enum _ClockFaultTag {
  unsupported,
  syscallFailed,
  timebaseUnavailable,
  invalidRaw,
  conversionOverflow,
  regression,
  generationChanged,
  suspendedInFlight;

  static _ClockFaultTag of(ffi.NtsClockFault fault) => switch (fault) {
    ffi.NtsClockFault_Unsupported() => unsupported,
    ffi.NtsClockFault_SyscallFailed() => syscallFailed,
    ffi.NtsClockFault_TimebaseUnavailable() => timebaseUnavailable,
    ffi.NtsClockFault_InvalidRaw() => invalidRaw,
    ffi.NtsClockFault_ConversionOverflow() => conversionOverflow,
    ffi.NtsClockFault_Regression() => regression,
    ffi.NtsClockFault_GenerationChanged() => generationChanged,
    ffi.NtsClockFault_SuspendedInFlight() => suspendedInFlight,
  };
}

// A four-byte little/big-endian `i32` in the codec's native order,
// matching what `sse_decode_i_32` reads back.
List<int> _sseI32(int value) =>
    (ByteData(4)..setInt32(0, value, Endian.host)).buffer.asUint8List();

/// A library that loads but cannot satisfy the bridge, for driving the
/// failure paths of `NtsBridge.ensureInitialized`.
///
/// The test process itself: opening it succeeds, so the failure lands
/// where the tests need it — inside `initImpl`'s content-hash check,
/// which looks up a Rust symbol this process does not export. Omitting
/// `externalLibrary` would not do: a developer machine that has run
/// `cargo build --release` has a real dylib at the default relative
/// path, so the default loader succeeds and the case under test never
/// arises.
ExternalLibrary _failingLibrary() =>
    ExternalLibrary.process(iKnowHowToUseIt: true);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  // `NtsRustLib.initMock` rejects a second call within a single test process,
  // so the mock is wired exactly once and its recording state is cleared
  // between tests instead.
  final api = _RecordingApi();

  setUpAll(() {
    NtsRustLib.initMock(api: api);
  });

  setUp(api.reset);

  group('public API stability layer', () {
    const spec = NtsServerSpec(host: 'time.example', port: 4460);

    test('exported defaults expose the actual numeric values', () {
      // 4.0.0: `kDefaultDnsConcurrencyCap` is the actual numeric
      // default (4) rather than the pre-4.0.0 `0`-as-sentinel that
      // delegated to the Rust-side `DEFAULT_MAX_INFLIGHT_DNS_LOOKUPS`.
      // The numeric value is the same default the Rust side would
      // have substituted, so callers using the constant by name see
      // no behaviour change. The wrapper now rejects literal `0` for
      // either u32 argument with `NtsError.invalidSpec`.
      //
      // Companion assertion: `defaults_match_dart_wrapper_constants`
      // in `rust/src/api/nts/tests.rs` pins the same numerics on the
      // Rust side. The pair catches cross-layer drift: a change to
      // either side without mirroring the other breaks the test on
      // the changed side. The two constants are NOT code-generated
      // from a single source of truth — keep them in sync by hand
      // when bumping the package's tuned defaults.
      expect(kDefaultTimeout, const Duration(milliseconds: 5000));
      expect(kDefaultDnsConcurrencyCap, 4);
    });

    test(
      'ntsQuery applies the package defaults when args are omitted',
      () async {
        await ntsQuery(spec: spec);
        expect(api.lastQueryTimeoutMs, kDefaultTimeout.inMilliseconds);
        expect(api.lastQueryDnsCap, kDefaultDnsConcurrencyCap);
      },
    );

    test('ntsQuery forwards an explicit Duration timeout as whole '
        'milliseconds', () async {
      await ntsQuery(
        spec: spec,
        timeout: const Duration(seconds: 2),
        dnsConcurrencyCap: 32,
      );
      expect(api.lastQueryTimeoutMs, 2000);
      expect(api.lastQueryDnsCap, 32);
    });

    test('ntsQuery ceilings a sub-millisecond Duration remainder up but '
        'rejects sub-millisecond totals at validation', () async {
      // Validation runs on the caller's value: anything below the 1 ms
      // floor is rejected even though the FFI dispatch conversion
      // would ceiling it to 1.
      await expectLater(
        ntsQuery(spec: spec, timeout: const Duration(microseconds: 500)),
        throwsA(
          isA<NtsErrorInvalidSpec>().having(
            (e) => e.message,
            'message',
            contains('1 ms floor'),
          ),
        ),
      );
      expect(api.lastQueryTimeoutMs, isNull);
      // A non-whole-ms Duration above the floor is forwarded with a
      // ceiling so a live budget never rounds down to a dead one.
      await ntsQuery(
        spec: spec,
        timeout: const Duration(milliseconds: 10, microseconds: 1),
      );
      expect(api.lastQueryTimeoutMs, 11);
    });

    test('ntsQuery defaults verificationTime to null (system clock)', () async {
      await ntsQuery(spec: spec);
      expect(api.lastQueryVerificationTime, isNull);
    });

    test('VerificationTime sealed variants expose equality, timestamp, and '
        'exhaustive matching', () {
      final t1 = DateTime.utc(2026, 12, 12);
      final t1Local = t1.toLocal();
      final t2 = DateTime.utc(2027);
      final exact = VerificationTime.exact(t1);
      final exactLocal = VerificationTime.exact(t1Local);
      final atLeast = VerificationTime.atLeast(t1);
      final atLeastLocal = VerificationTime.atLeast(t1Local);

      expect(exact, VerificationTime.exact(t1));
      expect(exact.hashCode, VerificationTime.exact(t1).hashCode);
      expect(exact, exactLocal);
      expect(exact.hashCode, exactLocal.hashCode);
      expect(exact, isNot(VerificationTime.exact(t2)));
      expect(exact, isNot(atLeast));
      expect(exact.timestamp, t1);
      expect(exact.toString(), contains('VerificationTime.exact'));

      expect(atLeast, VerificationTime.atLeast(t1));
      expect(atLeast.hashCode, VerificationTime.atLeast(t1).hashCode);
      expect(atLeast, atLeastLocal);
      expect(atLeast.hashCode, atLeastLocal.hashCode);
      expect(atLeast, isNot(VerificationTime.atLeast(t2)));
      expect(atLeast.timestamp, t1);
      expect(atLeast.toString(), contains('VerificationTime.atLeast'));

      String describe(VerificationTime vt) => switch (vt) {
        VerificationTimeExact(:final instant) => 'exact:${instant.year}',
        VerificationTimeAtLeast(:final floor) => 'atLeast:${floor.year}',
      };
      expect(describe(exact), 'exact:2026');
      expect(describe(atLeast), 'atLeast:2026');
    });

    test('ntsQuery converts VerificationTime.exact and .atLeast to epoch-ms '
        'at the FFI boundary', () async {
      final dt = DateTime.fromMillisecondsSinceEpoch(
        1_700_000_000_000,
        isUtc: true,
      );
      await ntsQuery(spec: spec, verificationTime: VerificationTime.exact(dt));
      expect(
        api.lastQueryVerificationTime,
        ffi.VerificationTime.exact(PlatformInt64Util.from(1_700_000_000_000)),
      );

      await ntsQuery(
        spec: spec,
        verificationTime: VerificationTime.atLeast(dt),
      );
      expect(
        api.lastQueryVerificationTime,
        ffi.VerificationTime.atLeast(PlatformInt64Util.from(1_700_000_000_000)),
      );
    });

    test(
      'ntsQuery truncates sub-ms for exact and ceilings sub-ms for atLeast',
      () async {
        final subMs = DateTime.fromMicrosecondsSinceEpoch(
          1_700_000_000_000_001,
          isUtc: true,
        );
        await ntsQuery(
          spec: spec,
          verificationTime: VerificationTime.exact(subMs),
        );
        expect(
          api.lastQueryVerificationTime,
          ffi.VerificationTime.exact(PlatformInt64Util.from(1_700_000_000_000)),
        );

        await ntsQuery(
          spec: spec,
          verificationTime: VerificationTime.atLeast(subMs),
        );
        expect(
          api.lastQueryVerificationTime,
          ffi.VerificationTime.atLeast(
            PlatformInt64Util.from(1_700_000_000_001),
          ),
        );
      },
    );

    test(
      'generated FRB SSE encoder serializes null, exact, and sub-second '
      'atLeast onto the canonical tagged wire frame through ntsQuery',
      () async {
        // Canonical wire vectors mirrored in Rust's
        // `frb_sse_decode_verification_time_matches_canonical_wire_frames`
        // (`rust/src/api/nts/tests.rs`):
        // - `None`                 -> [0]
        // - `Some(Exact(ms))`      -> [1, i32_le(0), i64_le(ms)]
        // - `Some(AtLeast(ms))`    -> [1, i32_le(1), i64_le(ms)]
        Uint8List expectedTagged(int tag, int ms) {
          final bd = ByteData(13)
            ..setUint8(0, 1)
            ..setInt32(1, tag, Endian.little)
            ..setInt64(5, ms, Endian.little);
          return bd.buffer.asUint8List();
        }

        // 2026-06-01T00:00:00Z = 1_780_272_000_000 ms.
        final exactSubMs = DateTime.fromMicrosecondsSinceEpoch(
          1_780_272_000_999_999,
          isUtc: true,
        );
        final atLeastSubMs = DateTime.fromMicrosecondsSinceEpoch(
          1_780_272_000_000_001,
          isUtc: true,
        );
        final atLeastSubSec = DateTime.fromMillisecondsSinceEpoch(
          1_780_272_000_500,
          isUtc: true,
        );

        final libcBinding = _LibcSseBinding.forTestProcess();
        final probe = _CodecProbe.forTestProcess();

        // 1. Direct generated `sse_encode_opt_box_autoadd_verification_time`
        //    bytes match the canonical vectors Rust's `SseDecode` test decodes.
        expect(probe.encodeVerificationTime(null, libcBinding), <int>[0]);
        expect(
          probe.encodeVerificationTime(
            ffi.VerificationTime.exact(
              PlatformInt64Util.from(1_780_272_000_999),
            ),
            libcBinding,
          ),
          expectedTagged(0, 1_780_272_000_999),
        );
        expect(
          probe.encodeVerificationTime(
            ffi.VerificationTime.atLeast(
              PlatformInt64Util.from(1_780_272_000_001),
            ),
            libcBinding,
          ),
          expectedTagged(1, 1_780_272_000_001),
        );
        expect(
          probe.encodeVerificationTime(
            ffi.VerificationTime.atLeast(
              PlatformInt64Util.from(1_780_272_000_500),
            ),
            libcBinding,
          ),
          expectedTagged(1, 1_780_272_000_500),
        );

        // 2. Drive the public `ntsQuery` wrapper through the real generated
        //    query encoder (only the native budget handle is stubbed) and
        //    capture the frame handed to `pdeFfiDispatcherPrimary`.
        final lib = ExternalLibrary.process(iKnowHowToUseIt: true);
        final handler = BaseHandler();
        final realApi = _CodecProbe(
          handler: handler,
          wire: NtsRustLibWire.fromExternalLibrary(lib),
          generalizedFrbRustBinding: libcBinding,
          portManager: PortManager(libcBinding, handler),
        );

        Future<Uint8List> captureQueryFrame(VerificationTime? vt) async {
          try {
            await ntsQuery(spec: spec, verificationTime: vt);
            fail('expected _CapturedSseFrame sentinel from _LibcSseBinding');
          } on _CapturedSseFrame catch (frame) {
            return frame.bytes;
          }
        }

        NtsRustLib.instance.resetState();
        NtsBridge.debugReset();
        NtsRustLib.initMock(api: realApi);
        try {
          final nullFrame = await captureQueryFrame(null);
          final exactFrame = await captureQueryFrame(
            VerificationTime.exact(exactSubMs),
          );
          final atLeastSubMsFrame = await captureQueryFrame(
            VerificationTime.atLeast(atLeastSubMs),
          );
          final atLeastSubSecFrame = await captureQueryFrame(
            VerificationTime.atLeast(atLeastSubSec),
          );

          // The prefix (budget, spec, dnsConcurrencyCap) is identical; the
          // final argument is `Option<VerificationTime>`.
          final prefixLen = nullFrame.length - 1;
          expect(nullFrame.sublist(prefixLen), <int>[0]);
          expect(
            exactFrame.sublist(prefixLen),
            expectedTagged(0, 1_780_272_000_999),
          );
          expect(
            atLeastSubMsFrame.sublist(prefixLen),
            expectedTagged(1, 1_780_272_000_001),
          );
          expect(
            atLeastSubSecFrame.sublist(prefixLen),
            expectedTagged(1, 1_780_272_000_500),
          );
        } finally {
          NtsRustLib.instance.resetState();
          NtsBridge.debugReset();
          NtsRustLib.initMock(api: api);
        }
      },
    );

    test(
      'ntsQuery normalizes a non-UTC verificationTime via toUtc()',
      () async {
        // A local-zone DateTime carries the same instant; the resolved
        // epoch-ms must be zone-independent for both variants.
        final local = DateTime.fromMillisecondsSinceEpoch(1_700_000_000_000);
        await ntsQuery(
          spec: spec,
          verificationTime: VerificationTime.exact(local),
        );
        expect(
          api.lastQueryVerificationTime,
          ffi.VerificationTime.exact(PlatformInt64Util.from(1_700_000_000_000)),
        );

        await ntsQuery(
          spec: spec,
          verificationTime: VerificationTime.atLeast(local),
        );
        expect(
          api.lastQueryVerificationTime,
          ffi.VerificationTime.atLeast(
            PlatformInt64Util.from(1_700_000_000_000),
          ),
        );
      },
    );

    test('ntsQuery accepts verificationTime at the epoch as valid', () async {
      final epoch = DateTime.fromMillisecondsSinceEpoch(0, isUtc: true);
      await ntsQuery(
        spec: spec,
        verificationTime: VerificationTime.exact(epoch),
      );
      expect(
        api.lastQueryVerificationTime,
        ffi.VerificationTime.exact(PlatformInt64Util.from(0)),
      );
      await ntsQuery(
        spec: spec,
        verificationTime: VerificationTime.atLeast(epoch),
      );
      expect(
        api.lastQueryVerificationTime,
        ffi.VerificationTime.atLeast(PlatformInt64Util.from(0)),
      );
    });

    test('ntsQuery rejects a pre-epoch verificationTime (including -1 µs) '
        'with NtsError.invalidSpec for both variants', () async {
      for (final vt in [
        VerificationTime.exact(
          DateTime.fromMillisecondsSinceEpoch(-1, isUtc: true),
        ),
        VerificationTime.atLeast(
          DateTime.fromMillisecondsSinceEpoch(-1, isUtc: true),
        ),
        VerificationTime.atLeast(
          DateTime.fromMicrosecondsSinceEpoch(-1, isUtc: true),
        ),
      ]) {
        await expectLater(
          ntsQuery(spec: spec, verificationTime: vt),
          throwsA(
            isA<NtsErrorInvalidSpec>().having(
              (e) => e.message,
              'message',
              contains('before the Unix epoch'),
            ),
          ),
        );
        // Rejected before any FFI dispatch.
        expect(api.lastQueryVerificationTime, isNull);
        expect(api.lastQueryTimeoutMs, isNull);
      }
    });

    test(
      'ntsQuery accepts verificationTime at the year-9999 ceiling',
      () async {
        final maxDt = DateTime.fromMillisecondsSinceEpoch(
          253402300799000,
          isUtc: true,
        );
        await ntsQuery(
          spec: spec,
          verificationTime: VerificationTime.exact(maxDt),
        );
        expect(
          api.lastQueryVerificationTime,
          ffi.VerificationTime.exact(PlatformInt64Util.from(253402300799000)),
        );
        await ntsQuery(
          spec: spec,
          verificationTime: VerificationTime.atLeast(maxDt),
        );
        expect(
          api.lastQueryVerificationTime,
          ffi.VerificationTime.atLeast(PlatformInt64Util.from(253402300799000)),
        );
      },
    );

    test('ntsQuery rejects a verificationTime above the year-9999 ceiling '
        'with NtsError.invalidSpec for both variants', () async {
      // Mirrors MAX_VERIFICATION_TIME_MS in rust/src/api/nts.rs so a
      // far-future instant carries a wrapper-authored message instead
      // of a Rust-authored one after a futile FFI hop. For `atLeast`,
      // even 1 µs past the ceiling rounds up past 9999-12-31T23:59:59Z
      // and is rejected.
      for (final vt in [
        VerificationTime.exact(
          DateTime.fromMillisecondsSinceEpoch(253402300799001, isUtc: true),
        ),
        VerificationTime.atLeast(
          DateTime.fromMillisecondsSinceEpoch(253402300799001, isUtc: true),
        ),
        VerificationTime.atLeast(
          DateTime.fromMicrosecondsSinceEpoch(253402300799000001, isUtc: true),
        ),
      ]) {
        await expectLater(
          ntsQuery(spec: spec, verificationTime: vt),
          throwsA(
            isA<NtsErrorInvalidSpec>().having(
              (e) => e.message,
              'message',
              contains('exceeds 253402300799000 (9999-12-31T23:59:59Z)'),
            ),
          ),
        );
        expect(api.lastQueryVerificationTime, isNull);
        expect(api.lastQueryTimeoutMs, isNull);
      }
    });

    test('ntsQuery rejects a blank host with NtsError.invalidSpec', () async {
      for (final host in const ['', '  ']) {
        await expectLater(
          ntsQuery(spec: NtsServerSpec(host: host, port: 4460)),
          throwsA(
            isA<NtsErrorInvalidSpec>().having(
              (e) => e.message,
              'message',
              contains('host must be non-empty'),
            ),
          ),
        );
      }
      expect(api.lastQueryTimeoutMs, isNull);
    });

    test(
      'ntsQuery rejects port outside 1..65535 with NtsError.invalidSpec',
      () async {
        // Port=0 used to fall through to Rust's `port must be non-zero`
        // spec validator; from 4.0.0 the wrapper rejects it before any
        // FFI dispatch, so the returned Future completes with
        // NtsError.invalidSpec carrying a wrapper-authored message and
        // `api.lastQuery*` stay null. `expectLater` is awaited so the
        // assertion order is deterministic and the post-await
        // `api.lastQueryTimeoutMs` check happens after the rejected
        // Future has fully resolved -- not in parallel with it.
        await expectLater(
          ntsQuery(spec: const NtsServerSpec(host: 'h', port: 0)),
          throwsA(
            isA<NtsErrorInvalidSpec>().having(
              (e) => e.message,
              'message',
              contains('port 0 is outside the valid range 1..65535'),
            ),
          ),
        );
        await expectLater(
          ntsQuery(spec: const NtsServerSpec(host: 'h', port: 70000)),
          throwsA(isA<NtsErrorInvalidSpec>()),
        );
        expect(api.lastQueryTimeoutMs, isNull);
      },
    );

    test('ntsQuery rejects timeout outside 1ms..0xFFFFFFFFms with '
        'NtsError.invalidSpec', () async {
      await expectLater(
        ntsQuery(spec: spec, timeout: Duration.zero),
        throwsA(
          isA<NtsErrorInvalidSpec>().having(
            (e) => e.message,
            'message',
            contains('is outside the valid range 1ms..4294967295ms'),
          ),
        ),
      );
      await expectLater(
        ntsQuery(
          spec: spec,
          timeout: const Duration(milliseconds: 0x1_0000_0000),
        ),
        throwsA(isA<NtsErrorInvalidSpec>()),
      );
      expect(api.lastQueryTimeoutMs, isNull);
    });

    test('ntsQuery rejects dnsConcurrencyCap outside 1..0xFFFFFFFF with '
        'NtsError.invalidSpec', () async {
      await expectLater(
        ntsQuery(spec: spec, dnsConcurrencyCap: 0),
        throwsA(
          isA<NtsErrorInvalidSpec>().having(
            (e) => e.message,
            'message',
            contains('dnsConcurrencyCap 0 is outside the valid range'),
          ),
        ),
      );
      await expectLater(
        ntsQuery(spec: spec, dnsConcurrencyCap: 0x1_0000_0000),
        throwsA(isA<NtsErrorInvalidSpec>()),
      );
      expect(api.lastQueryDnsCap, isNull);
    });

    test('ntsWarmCookies applies the same range validation', () async {
      await expectLater(
        ntsWarmCookies(spec: const NtsServerSpec(host: 'h', port: 0)),
        throwsA(isA<NtsErrorInvalidSpec>()),
      );
      await expectLater(
        ntsWarmCookies(spec: spec, timeout: const Duration(milliseconds: -1)),
        throwsA(isA<NtsErrorInvalidSpec>()),
      );
      await expectLater(
        ntsWarmCookies(spec: spec, dnsConcurrencyCap: -5),
        throwsA(isA<NtsErrorInvalidSpec>()),
      );
      expect(api.lastWarmTimeoutMs, isNull);
    });

    test(
      'ntsWarmCookies applies the package defaults when args are omitted',
      () async {
        await ntsWarmCookies(spec: spec);
        expect(api.lastWarmTimeoutMs, kDefaultTimeout.inMilliseconds);
        expect(api.lastWarmDnsCap, kDefaultDnsConcurrencyCap);
      },
    );

    test('ntsWarmCookies forwards explicit overrides verbatim', () async {
      await ntsWarmCookies(
        spec: spec,
        timeout: const Duration(seconds: 9),
        dnsConcurrencyCap: 16,
      );
      expect(api.lastWarmTimeoutMs, 9000);
      expect(api.lastWarmDnsCap, 16);
    });

    test('ntsWarmCookies forwards verificationTime and rejects pre-epoch '
        'instants', () async {
      final dt = DateTime.fromMillisecondsSinceEpoch(
        1_700_000_000_000,
        isUtc: true,
      );
      await ntsWarmCookies(
        spec: spec,
        verificationTime: VerificationTime.exact(dt),
      );
      expect(
        api.lastWarmVerificationTime,
        ffi.VerificationTime.exact(PlatformInt64Util.from(1_700_000_000_000)),
      );
      await ntsWarmCookies(
        spec: spec,
        verificationTime: VerificationTime.atLeast(dt),
      );
      expect(
        api.lastWarmVerificationTime,
        ffi.VerificationTime.atLeast(PlatformInt64Util.from(1_700_000_000_000)),
      );
      api.reset();
      await expectLater(
        ntsWarmCookies(
          spec: spec,
          verificationTime: VerificationTime.atLeast(
            DateTime.fromMillisecondsSinceEpoch(-5, isUtc: true),
          ),
        ),
        throwsA(isA<NtsErrorInvalidSpec>()),
      );
      expect(api.lastWarmVerificationTime, isNull);
    });

    test('ntsDnsPoolStats is synchronous and converts the FFI struct', () {
      api.nextDnsPoolStats = ffi.NtsDnsPoolStats(
        inFlight: 3,
        highWaterMark: 7,
        recovered: PlatformInt64Util.from(42),
        refused: PlatformInt64Util.from(2),
        spawnFailed: PlatformInt64Util.from(5),
      );
      // Sync: the call must return a value, not a Future.
      final stats = ntsDnsPoolStats();
      expect(stats, isA<NtsDnsPoolStats>());
      expect(api.dnsPoolStatsCalls, 1);
      expect(stats.inFlight, 3);
      expect(stats.highWaterMark, 7);
      expect(stats.recovered, 42);
      expect(stats.refused, 2);
      expect(stats.spawnFailed, 5);
    });
  });

  group('FFI -> public conversion', () {
    const spec = NtsServerSpec(host: 'time.example', port: 4460);

    test('ntsQuery surfaces a public NtsTimeSample with int fields', () async {
      api.nextSample = _ffiSample(
        utcUnixMicros: 1_777_334_400_000_000,
        roundTripMicros: 12_500,
        serverStratum: 2,
        aeadId: 30,
        freshCookies: 7,
        phaseTimings: ffi.PhaseTimings(
          dnsMicros: PlatformInt64Util.from(11_111),
          connectMicros: PlatformInt64Util.from(22_222),
          tlsHandshakeMicros: PlatformInt64Util.from(33_333),
          keRecordIoMicros: PlatformInt64Util.from(44_444),
        ),
        recvBoottimeMicros: 987_654_321,
        tlsKeyExchangeGroup: 0x11ec,
        tlsCipherSuite: 0x1302,
      );
      final sample = await ntsQuery(spec: spec);
      expect(sample, isA<NtsTimeSample>());
      // Plain Dart `int`, not `PlatformInt64`. `is int` is the
      // strongest check available because `PlatformInt64`'s native
      // alias also reports as `int`; the contract is "no member that
      // requires a PlatformInt64-shaped wrapper".
      expect(sample.utcUnixMicros, 1_777_334_400_000_000);
      expect(sample.roundTripMicros, 12_500);
      expect(sample.serverStratum, 2);
      expect(sample.aeadId, 30);
      expect(sample.freshCookies, 7);
      expect(sample.phaseTimings.dnsMicros, 11_111);
      expect(sample.phaseTimings.connectMicros, 22_222);
      expect(sample.phaseTimings.tlsHandshakeMicros, 33_333);
      expect(sample.phaseTimings.keRecordIoMicros, 44_444);
      expect(sample.recvBoottimeMicros, 987_654_321);
      expect(sample.tlsKeyExchangeGroup, 0x11ec);
      expect(sample.tlsCipherSuite, 0x1302);
    });

    test('ntsWarmCookies surfaces a public NtsWarmCookiesOutcome', () async {
      api.nextWarm = _ffiWarm(
        8,
        tlsKeyExchangeGroup: 0x001d,
        tlsCipherSuite: 0x1301,
      );
      final outcome = await ntsWarmCookies(spec: spec);
      expect(outcome, isA<NtsWarmCookiesOutcome>());
      expect(outcome.freshCookies, 8);
      expect(outcome.phaseTimings, isA<PhaseTimings>());
      expect(outcome.tlsKeyExchangeGroup, 0x001d);
      expect(outcome.tlsCipherSuite, 0x1301);
    });

    test(
      'ntsQuery converts every FFI NtsError variant to its public twin',
      () async {
        final cases = <(ffi.NtsError, NtsError)>[
          (
            const ffi.NtsError.invalidSpec('bad'),
            const NtsError.invalidSpec(message: 'bad'),
          ),
          (
            const ffi.NtsError.network(message: 'eof'),
            const NtsError.network(message: 'eof'),
          ),
          (
            const ffi.NtsError.keProtocol(message: 'tls'),
            const NtsError.keProtocol(message: 'tls'),
          ),
          (
            const ffi.NtsError.ntpProtocol(message: 'kod', kissCode: 'RATE'),
            const NtsError.ntpProtocol(message: 'kod', kissCode: 'RATE'),
          ),
          (
            const ffi.NtsError.authentication(message: 'mac'),
            const NtsError.authentication(message: 'mac'),
          ),
          (
            const ffi.NtsError.timeout(phase: ffi.TimeoutPhase.ntp),
            const NtsError.timeout(phase: TimeoutPhase.ntp),
          ),
          (
            const ffi.NtsError.timeout(
              phase: ffi.TimeoutPhase.bridgeSaturation,
            ),
            const NtsError.timeout(phase: TimeoutPhase.bridgeSaturation),
          ),
          (
            const ffi.NtsError.timeout(phase: ffi.TimeoutPhase.dnsSaturation),
            const NtsError.timeout(phase: TimeoutPhase.dnsSaturation),
          ),
          (const ffi.NtsError.noCookies(), const NtsError.noCookies()),
          (
            const ffi.NtsError.internal('panic'),
            const NtsError.internal(message: 'panic'),
          ),
        ];
        for (final (ffiErr, publicErr) in cases) {
          api.nextThrow = ffiErr;
          await expectLater(
            ntsQuery(spec: spec),
            throwsA(predicate<Object>((e) => e is NtsError && e == publicErr)),
          );
        }
      },
    );

    test('ntsWarmCookies also converts the FFI NtsError to its public '
        'twin', () async {
      // Symmetric coverage of the `ntsWarmCookies` catch arm. One
      // sample is sufficient because the conversion helper is shared
      // with `ntsQuery` (verified exhaustively by the case above);
      // this test pins the wrapper-level wiring on the warm path.
      api.nextThrow = const ffi.NtsError.timeout(phase: ffi.TimeoutPhase.tls);
      await expectLater(
        ntsWarmCookies(spec: spec),
        throwsA(
          predicate<Object>(
            (e) =>
                e is NtsError &&
                e == const NtsError.timeout(phase: TimeoutPhase.tls),
          ),
        ),
      );
    });
  });

  group('KE warning-code conversion (nts-r11f.6)', () {
    const spec = NtsServerSpec(host: 'time.example', port: 4460);

    test('ntsQuery surfaces the codes as a plain, unmodifiable '
        'List<int>', () async {
      api.nextSample = _ffiSample(
        keWarnings: Uint16List.fromList(const [0x1234, 0x5678]),
      );
      final sample = await ntsQuery(spec: spec);
      expect(sample.keWarnings, const [0x1234, 0x5678]);
      // The FFI field is a `Uint16List`; the public surface must not
      // leak that typed-data view, nor a mutable handle to the
      // boundary allocation.
      expect(sample.keWarnings, isNot(isA<Uint16List>()));
      expect(() => sample.keWarnings.add(9), throwsUnsupportedError);
    });

    test('ntsWarmCookies surfaces the codes the same way', () async {
      api.nextWarm = _ffiWarm(
        8,
        keWarnings: Uint16List.fromList(const [0x0001]),
      );
      final outcome = await ntsWarmCookies(spec: spec);
      expect(outcome.keWarnings, const [0x0001]);
      expect(() => outcome.keWarnings.add(9), throwsUnsupportedError);
    });

    test('the common no-warnings case converts to an empty list', () async {
      api.nextSample = _ffiSample();
      api.nextWarm = _ffiWarm(8);
      expect((await ntsQuery(spec: spec)).keWarnings, isEmpty);
      expect((await ntsWarmCookies(spec: spec)).keWarnings, isEmpty);
    });

    test('u16 codes round-trip at the top of the range without '
        'sign confusion', () async {
      // 0xFFFF would come back as -1 if anything on the path treated
      // the code as signed.
      api.nextSample = _ffiSample(
        keWarnings: Uint16List.fromList(const [0xFFFF, 0x8000]),
      );
      expect((await ntsQuery(spec: spec)).keWarnings, const [0xFFFF, 0x8000]);
    });
  });

  group('ABI-mismatch conversion', () {
    const spec = NtsServerSpec(host: 'time.example', port: 4460);

    // A library built from Rust sources that disagree with these
    // bindings dispatches fine but fails on the way back, inside the
    // generated codec. Those failures arrive as bare Dart `Error`s,
    // not as `ffi.NtsError`, so they bypass the conversion arm; the
    // wrapper widens the catch to name the cause and the rebuild.
    //
    // Coverage here comes in two halves. The tests directly below arm
    // the mock with hand-written failures, which proves each entry
    // point is wrapped but says nothing about whether a genuine
    // mismatch produces those shapes. The
    // `failures produced by the real generated codec` subgroup
    // supplies the other half by driving the real `sse_decode_*`
    // functions over malformed buffers. Neither half loads a
    // mismatched native library — building one in CI is not
    // practical — so the buffers stand in for the drift a rebuilt
    // Rust side would introduce.

    // The two decode-failure shapes the wrapper attributes to a
    // layout disagreement. A bare `ArgumentError` is deliberately not
    // among them — see the negative test below.
    final decodeFailures = <Object>[
      RangeError.range(9, 0, 4, 'byteOffset'),
      UnimplementedError('unreachable tag 11'),
    ];

    for (final failure in decodeFailures) {
      test('async endpoint converts ${failure.runtimeType} to '
          'abiMismatch', () async {
        api.nextThrow = failure;
        await expectLater(
          ntsQuery(spec: spec),
          throwsA(
            isA<NtsErrorAbiMismatch>().having(
              (e) => e.message,
              'names the cause and the rebuild',
              allOf(contains('$failure'), contains('cargo build --release')),
            ),
          ),
        );
      });

      test('sync endpoint converts ${failure.runtimeType} to '
          'abiMismatch', () {
        api.nextSyncThrow = failure;
        expect(ntsDnsPoolStats, throwsA(isA<NtsErrorAbiMismatch>()));
      });
    }

    test('a bare ArgumentError passes through unconverted', () async {
      // Every failure the generated codec actually produces is a
      // `RangeError` or an `UnimplementedError` — pinned by the
      // `failures produced by the real generated codec` subgroup
      // below. So an `ArgumentError` that is not a `RangeError` did
      // not come from the decoder: it is a mock mistake, a future FRB
      // argument bug, or an unrelated throw from inside the call.
      // Converting it would answer a real diagnostic with "rebuild
      // the native library" and send the reader somewhere the fault
      // is not.
      final unrelated = ArgumentError('caller passed something odd');
      expect(unrelated, isNot(isA<RangeError>()));
      api.nextThrow = unrelated;
      await expectLater(
        ntsQuery(spec: spec),
        throwsA(allOf(isA<ArgumentError>(), isNot(isA<NtsErrorAbiMismatch>()))),
      );
    });

    test('sync endpoint lets a bare ArgumentError through unconverted', () {
      api.nextSyncThrow = ArgumentError('caller passed something odd');
      expect(
        ntsDnsPoolStats,
        throwsA(allOf(isA<ArgumentError>(), isNot(isA<NtsErrorAbiMismatch>()))),
      );
    });

    test('StateError from a missed init passes through unconverted', () async {
      // FRB's dispatcher throws `StateError` when `NtsRustLib.init()`
      // was never awaited. That is a bootstrap ordering mistake with
      // its own remediation, and the entry points' dartdoc promises
      // it reaches the caller intact — widening the catch must not
      // swallow it.
      api.nextThrow = StateError('Please call NtsRustLib.init() first.');
      await expectLater(ntsQuery(spec: spec), throwsA(isA<StateError>()));
    });

    test('sync endpoint lets StateError through unconverted', () {
      api.nextSyncThrow = StateError('Please call NtsRustLib.init() first.');
      expect(ntsDnsPoolStats, throwsA(isA<StateError>()));
    });

    test('ffi.NtsError still converts to its public twin, not '
        'abiMismatch', () async {
      // The widened catch sits after the `on ffi.NtsError` arm, so a
      // genuine protocol error must keep its typed identity rather
      // than being reclassified as a layout disagreement.
      api.nextThrow = const ffi.NtsError.noCookies();
      await expectLater(
        ntsQuery(spec: spec),
        throwsA(
          allOf(
            equals(const NtsError.noCookies()),
            isNot(isA<NtsErrorAbiMismatch>()),
          ),
        ),
      );
    });

    test('every synchronous endpoint is guarded', () {
      api.nextSyncThrow = RangeError.range(9, 0, 4, 'byteOffset');
      final client = NtsClient();
      // `crateApiNtsNtsClientNew` does not consult `nextSyncThrow` in
      // `_RecordingApi`, so all six guarded instance/top-level call
      // sites below are still armed. Constructor guards are tested
      // separately below.
      expect(ntsDnsPoolStats, throwsA(isA<NtsErrorAbiMismatch>()));
      expect(ntsTrustStatus, throwsA(isA<NtsErrorAbiMismatch>()));
      expect(() => client.trustMode, throwsA(isA<NtsErrorAbiMismatch>()));
      expect(() => client.cryptoPolicy, throwsA(isA<NtsErrorAbiMismatch>()));
      expect(
        () => client.invalidate(spec),
        throwsA(isA<NtsErrorAbiMismatch>()),
      );
      expect(client.clear, throwsA(isA<NtsErrorAbiMismatch>()));
    });

    test(
      'NtsClient.withPolicy and withTrustMode convert ABI decode failures '
      'to abiMismatch while wiping customRoots and preserving StateError',
      () async {
        // Truncated response from `withPolicy` converts to `abiMismatch`
        // and still wipes the custom-roots buffer in `finally`.
        final roots = [4, 5, 6];
        api.nextWithPolicyThrow = RangeError.range(9, 0, 4, 'byteOffset');
        expect(
          () => NtsClient(
            trustMode: TrustMode.custom,
            customRoots: roots,
            cryptoPolicy: CryptoPolicy.strictPostQuantum,
          ),
          throwsA(isA<NtsErrorAbiMismatch>()),
        );
        expect(
          (api.lastClientWithPolicyTrustMode as ffi.TrustMode_Custom).field0,
          Uint8List.fromList([0, 0, 0]),
        );
        expect(roots, [4, 5, 6]);

        // `ntsGetTime` / `ntsGetTimeStrict` on the strict-policy path
        // propagate `NtsErrorAbiMismatch` rather than leaking `RangeError`.
        await expectLater(
          ntsGetTime(spec: spec, cryptoPolicy: CryptoPolicy.strictPostQuantum),
          throwsA(isA<NtsErrorAbiMismatch>()),
        );
        final ctx = StrictClockContext.resolveForTesting();
        await expectLater(
          ntsGetTimeStrict(
            spec: spec,
            context: ctx,
            cryptoPolicy: CryptoPolicy.strictPostQuantum,
          ),
          throwsA(isA<NtsErrorAbiMismatch>()),
        );

        // `withTrustMode` also converts decode failures to `abiMismatch`.
        api.nextWithTrustModeThrow = UnimplementedError('unreachable tag 9');
        expect(
          () => NtsClient(trustMode: TrustMode.bundledOnly),
          throwsA(isA<NtsErrorAbiMismatch>()),
        );

        // An uninitialized-bridge `StateError` passes through unconverted.
        api.nextWithPolicyThrow = StateError(
          'Please call NtsRustLib.init() first.',
        );
        expect(
          () => NtsClient(cryptoPolicy: CryptoPolicy.strictPostQuantum),
          throwsA(isA<StateError>()),
        );
      },
    );

    group('failures produced by the real generated codec', () {
      // The tests above arm the mock with hand-written `RangeError` /
      // `UnimplementedError` / `ArgumentError` instances, which proves
      // the wrapper converts those three shapes but takes on faith
      // that a genuine layout disagreement produces them. These tests
      // supply the missing half: each one drives a real generated
      // `sse_decode_*` — the same function `NtsRustLibApiImpl`
      // installs as `decodeSuccessData` / `decodeErrorData` on every
      // dispatch — over a buffer that disagrees with the layout the
      // decoder was generated for, captures whatever it actually
      // throws, and feeds that object back through the wrapper.
      //
      // Building a truly mismatched native library in CI is not
      // practical, so the buffers stand in for one. Each shape below
      // corresponds to a concrete way a rebuilt Rust side can drift:
      // a widened or narrowed struct field (short buffer), a variant
      // added to a Rust enum (unknown tag), a variant added to a
      // fieldless enum (out-of-range index), and a length prefix
      // reinterpreted under a different width (nonsense length).

      late _CodecProbe probe;

      setUpAll(() {
        probe = _CodecProbe.forTestProcess();
      });

      // Each entry pairs a description of the drift with the error
      // the real codec throws for it. Resolved lazily inside the
      // test bodies because `probe` is not built until `setUpAll`.
      final shapes = <String, Object? Function()>{
        // `NtsDnsPoolStats` is 4 + 4 + 8 + 8 = 24 bytes. A native
        // side whose fields narrowed sends fewer, and the decoder
        // reads past the end.
        'struct shorter than the layout expects': () =>
            probe.dnsPoolStatsFailure(List.filled(8, 0)),
        // The extreme case: a symbol that returns nothing at all.
        'empty buffer': () => probe.dnsPoolStatsFailure(const []),
        // `NtsTrustStatus` carries an `Option<TrustBackend>`, four
        // `i64` counters, a `bool`, and one more `i64` counter.
        'second struct shorter than its layout': () =>
            probe.trustStatusFailure(List.filled(3, 0)),
        // A variant appended to `TrustMode` on the Rust side lands
        // in the generated `switch`'s `default` arm.
        'unknown enum variant tag': () => probe.trustModeFailure(_sseI32(99)),
        // Same drift on the error enum, which reaches the wrapper
        // through `decodeErrorData` rather than `decodeSuccessData`.
        'unknown error variant tag': () => probe.ntsErrorFailure(_sseI32(42)),
        // A fieldless enum decodes as an index into `.values`, so a
        // variant added Rust-side overruns the Dart list.
        'enum index past the end of values': () =>
            probe.trustBackendFailure(_sseI32(99)),
        // A length prefix read under the wrong width yields a
        // nonsense count before any payload is touched.
        'negative length prefix': () => probe.stringFailure(_sseI32(-5)),
        'length prefix longer than the payload': () =>
            probe.stringFailure([..._sseI32(4), 1, 2]),
      };

      shapes.forEach((description, produce) {
        test('$description is a shape the wrapper converts', () {
          final failure = produce();
          expect(
            failure,
            isNotNull,
            reason:
                'the buffer stopped being malformed for this decoder; '
                'the test no longer proves anything',
          );
          // The wrapper's predicate is `RangeError ||
          // UnimplementedError`. Asserting membership here is what
          // ties the real codec's output to the conversion arm, and
          // what justifies the predicate being no wider than this: a
          // drift shape that started throwing something else would
          // fail here rather than quietly rely on a broader catch.
          expect(failure, anyOf(isA<RangeError>(), isA<UnimplementedError>()));

          // Round-trip the captured object through both guarded paths.
          api.nextSyncThrow = failure;
          expect(ntsDnsPoolStats, throwsA(isA<NtsErrorAbiMismatch>()));

          api.nextThrow = failure;
          expect(
            ntsQuery(spec: spec),
            throwsA(
              isA<NtsErrorAbiMismatch>().having(
                (e) => e.message,
                'names the cause and the rebuild',
                allOf(contains('$failure'), contains('cargo build --release')),
              ),
            ),
          );
        });
      });

      test('a malformed UTF-8 payload is NOT converted', () {
        // Not every codec failure is a layout disagreement. A `String`
        // whose length prefix is honest but whose bytes are not valid
        // UTF-8 throws `FormatException`, which is neither an `Error`
        // nor one of the two shapes — the wrapper rethrows it
        // unchanged. Documented here so a future widening of
        // `_isAbiDecodeFailure` has to confront the case deliberately
        // rather than absorb it by accident.
        final failure = probe.stringFailure([..._sseI32(3), 0xff, 0xfe, 0xfd]);
        expect(failure, isA<FormatException>());
        api.nextSyncThrow = failure;
        expect(
          ntsDnsPoolStats,
          throwsA(
            allOf(isA<FormatException>(), isNot(isA<NtsErrorAbiMismatch>())),
          ),
        );
      });
    });
  });

  group('public DTO value semantics', () {
    test('NtsServerSpec: ==, hashCode, toString', () {
      const a = NtsServerSpec(host: 'time.example', port: 4460);
      const b = NtsServerSpec(host: 'time.example', port: 4460);
      const differentHost = NtsServerSpec(host: 'time.other', port: 4460);
      const differentPort = NtsServerSpec(host: 'time.example', port: 4461);

      // Reflexive + value-based equality.
      expect(a, equals(a));
      expect(a, equals(b));
      expect(a.hashCode, b.hashCode);

      // Each field participates in equality.
      expect(a, isNot(equals(differentHost)));
      expect(a, isNot(equals(differentPort)));

      // Disjoint type comparison returns false rather than throwing.
      // The lint is suppressed because the disjoint check IS the
      // contract under test.
      // ignore: unrelated_type_equality_checks
      expect(a == 'time.example', isFalse);

      expect(a.toString(), 'NtsServerSpec(host: time.example, port: 4460)');
    });

    test('PhaseTimings: ==, hashCode, toString — every field counts', () {
      const base = PhaseTimings(
        dnsMicros: 11,
        connectMicros: 22,
        tlsHandshakeMicros: 33,
        keRecordIoMicros: 44,
      );
      const sameValue = PhaseTimings(
        dnsMicros: 11,
        connectMicros: 22,
        tlsHandshakeMicros: 33,
        keRecordIoMicros: 44,
      );
      expect(base, equals(sameValue));
      expect(base.hashCode, sameValue.hashCode);

      // Perturb one field at a time; each perturbation must break equality.
      const perturbations = <PhaseTimings>[
        PhaseTimings(
          dnsMicros: 99,
          connectMicros: 22,
          tlsHandshakeMicros: 33,
          keRecordIoMicros: 44,
        ),
        PhaseTimings(
          dnsMicros: 11,
          connectMicros: 99,
          tlsHandshakeMicros: 33,
          keRecordIoMicros: 44,
        ),
        PhaseTimings(
          dnsMicros: 11,
          connectMicros: 22,
          tlsHandshakeMicros: 99,
          keRecordIoMicros: 44,
        ),
        PhaseTimings(
          dnsMicros: 11,
          connectMicros: 22,
          tlsHandshakeMicros: 33,
          keRecordIoMicros: 99,
        ),
      ];
      for (final p in perturbations) {
        expect(base, isNot(equals(p)));
      }

      expect(
        base.toString(),
        'PhaseTimings(dnsMicros: 11, connectMicros: 22, '
        'tlsHandshakeMicros: 33, keRecordIoMicros: 44)',
      );
    });

    test('NtsTimeSample: ==, hashCode, toString — every field counts', () {
      const phase = PhaseTimings(
        dnsMicros: 1,
        connectMicros: 2,
        tlsHandshakeMicros: 3,
        keRecordIoMicros: 4,
      );
      const otherPhase = PhaseTimings(
        dnsMicros: 9,
        connectMicros: 2,
        tlsHandshakeMicros: 3,
        keRecordIoMicros: 4,
      );
      const base = NtsTimeSample(
        utcUnixMicros: 1_777_334_400_000_000,
        roundTripMicros: 12_500,
        serverStratum: 2,
        aeadId: 30,
        freshCookies: 7,
        phaseTimings: phase,
        trustBackend: TrustBackend.platform,
        recvBoottimeMicros: 555_000,
        recvClockGeneration: 3,
        recvClockBackend: ClockBackend.linuxBoottime,
        offsetMicros: -250,
        peerDelayMicros: 11_000,
        rootDelayMicros: 3_000,
        rootDispersionMicros: 1_500,
        serverPrecision: -20,
        keWarnings: [1, 2],
        tlsKeyExchangeGroup: 0x11ec,
        tlsCipherSuite: 0x1302,
      );
      const sameValue = NtsTimeSample(
        utcUnixMicros: 1_777_334_400_000_000,
        roundTripMicros: 12_500,
        serverStratum: 2,
        aeadId: 30,
        freshCookies: 7,
        phaseTimings: phase,
        trustBackend: TrustBackend.platform,
        recvBoottimeMicros: 555_000,
        recvClockGeneration: 3,
        recvClockBackend: ClockBackend.linuxBoottime,
        offsetMicros: -250,
        peerDelayMicros: 11_000,
        rootDelayMicros: 3_000,
        rootDispersionMicros: 1_500,
        serverPrecision: -20,
        // Deliberately a *different* list instance with equal
        // contents: `List` is identity-compared, so this is what
        // proves the DTO does element-wise comparison.
        keWarnings: [1, 2],
        tlsKeyExchangeGroup: 0x11ec,
        tlsCipherSuite: 0x1302,
      );
      expect(base, equals(sameValue));
      expect(base.hashCode, sameValue.hashCode);

      // One perturbation per field, including phaseTimings and
      // trustBackend. The builder mirrors `base` so each variant
      // differs in exactly one field.
      NtsTimeSample variant({
        int utcUnixMicros = 1_777_334_400_000_000,
        int roundTripMicros = 12_500,
        int serverStratum = 2,
        int aeadId = 30,
        int freshCookies = 7,
        PhaseTimings phaseTimings = phase,
        TrustBackend trustBackend = TrustBackend.platform,
        int recvBoottimeMicros = 555_000,
        int recvClockGeneration = 3,
        ClockBackend? recvClockBackend = ClockBackend.linuxBoottime,
        int offsetMicros = -250,
        int peerDelayMicros = 11_000,
        int rootDelayMicros = 3_000,
        int rootDispersionMicros = 1_500,
        int serverPrecision = -20,
        List<int> keWarnings = const [1, 2],
        int? tlsKeyExchangeGroup = 0x11ec,
        int? tlsCipherSuite = 0x1302,
      }) => NtsTimeSample(
        utcUnixMicros: utcUnixMicros,
        roundTripMicros: roundTripMicros,
        serverStratum: serverStratum,
        aeadId: aeadId,
        freshCookies: freshCookies,
        phaseTimings: phaseTimings,
        trustBackend: trustBackend,
        recvBoottimeMicros: recvBoottimeMicros,
        recvClockGeneration: recvClockGeneration,
        recvClockBackend: recvClockBackend,
        offsetMicros: offsetMicros,
        peerDelayMicros: peerDelayMicros,
        rootDelayMicros: rootDelayMicros,
        rootDispersionMicros: rootDispersionMicros,
        serverPrecision: serverPrecision,
        keWarnings: keWarnings,
        tlsKeyExchangeGroup: tlsKeyExchangeGroup,
        tlsCipherSuite: tlsCipherSuite,
      );
      expect(base, equals(variant()));
      final perturbations = <NtsTimeSample>[
        variant(utcUnixMicros: 0),
        variant(roundTripMicros: 0),
        variant(serverStratum: 99),
        variant(aeadId: 15),
        variant(freshCookies: 0),
        variant(phaseTimings: otherPhase),
        variant(trustBackend: TrustBackend.webpkiRoots),
        variant(recvBoottimeMicros: 0),
        variant(recvClockGeneration: 0),
        variant(recvClockBackend: ClockBackend.appleContinuous),
        variant(recvClockBackend: null),
        variant(offsetMicros: 0),
        variant(peerDelayMicros: 0),
        variant(rootDelayMicros: 0),
        variant(rootDispersionMicros: 0),
        variant(serverPrecision: 0),
        variant(keWarnings: const []),
        // Same length, different contents.
        variant(keWarnings: const [1, 3]),
        // Prefix of the base list: catches a length-only comparison.
        variant(keWarnings: const [1]),
        variant(tlsKeyExchangeGroup: 0x001d),
        variant(tlsKeyExchangeGroup: null),
        variant(tlsCipherSuite: 0x1301),
        variant(tlsCipherSuite: null),
      ];
      for (final p in perturbations) {
        expect(base, isNot(equals(p)));
      }

      expect(
        base.toString(),
        'NtsTimeSample(utcUnixMicros: 1777334400000000, '
        'roundTripMicros: 12500, serverStratum: 2, aeadId: 30, '
        'freshCookies: 7, phaseTimings: PhaseTimings(dnsMicros: 1, '
        'connectMicros: 2, tlsHandshakeMicros: 3, keRecordIoMicros: 4), '
        'trustBackend: platform, recvBoottimeMicros: 555000, '
        'recvClockGeneration: 3, recvClockBackend: linuxBoottime, '
        'offsetMicros: -250, peerDelayMicros: 11000, '
        'rootDelayMicros: 3000, rootDispersionMicros: 1500, '
        'serverPrecision: -20, keWarnings: [1, 2], '
        'tlsKeyExchangeGroup: 4588, tlsCipherSuite: 4866)',
      );
    });

    test('NtsWarmCookiesOutcome: ==, hashCode, toString', () {
      const phase = PhaseTimings(
        dnsMicros: 1,
        connectMicros: 2,
        tlsHandshakeMicros: 3,
        keRecordIoMicros: 4,
      );
      const base = NtsWarmCookiesOutcome(
        freshCookies: 8,
        phaseTimings: phase,
        trustBackend: TrustBackend.platform,
      );
      const sameValue = NtsWarmCookiesOutcome(
        freshCookies: 8,
        phaseTimings: phase,
        trustBackend: TrustBackend.platform,
      );
      expect(base, equals(sameValue));
      expect(base.hashCode, sameValue.hashCode);

      // Each field participates in equality, including trustBackend.
      const differentCookies = NtsWarmCookiesOutcome(
        freshCookies: 9,
        phaseTimings: phase,
        trustBackend: TrustBackend.platform,
      );
      const differentPhase = NtsWarmCookiesOutcome(
        freshCookies: 8,
        phaseTimings: PhaseTimings(
          dnsMicros: 99,
          connectMicros: 2,
          tlsHandshakeMicros: 3,
          keRecordIoMicros: 4,
        ),
        trustBackend: TrustBackend.platform,
      );
      const differentTrust = NtsWarmCookiesOutcome(
        freshCookies: 8,
        phaseTimings: phase,
        trustBackend: TrustBackend.webpkiRoots,
      );
      // `base` omits keWarnings, so it defaults to const []; this
      // perturbation also pins that default.
      const differentWarnings = NtsWarmCookiesOutcome(
        freshCookies: 8,
        phaseTimings: phase,
        trustBackend: TrustBackend.platform,
        keWarnings: [7],
      );
      const differentKx = NtsWarmCookiesOutcome(
        freshCookies: 8,
        phaseTimings: phase,
        trustBackend: TrustBackend.platform,
        tlsKeyExchangeGroup: 0x11ec,
      );
      const differentCipher = NtsWarmCookiesOutcome(
        freshCookies: 8,
        phaseTimings: phase,
        trustBackend: TrustBackend.platform,
        tlsCipherSuite: 0x1302,
      );
      expect(base, isNot(equals(differentCookies)));
      expect(base, isNot(equals(differentPhase)));
      expect(base, isNot(equals(differentTrust)));
      expect(base, isNot(equals(differentWarnings)));
      expect(base, isNot(equals(differentKx)));
      expect(base, isNot(equals(differentCipher)));

      expect(
        base.toString(),
        'NtsWarmCookiesOutcome(freshCookies: 8, '
        'phaseTimings: PhaseTimings(dnsMicros: 1, connectMicros: 2, '
        'tlsHandshakeMicros: 3, keRecordIoMicros: 4), '
        'trustBackend: platform, keWarnings: [], '
        'tlsKeyExchangeGroup: null, tlsCipherSuite: null)',
      );
    });

    test('NtsDnsPoolStats: ==, hashCode, toString — every field counts', () {
      const base = NtsDnsPoolStats(
        inFlight: 3,
        highWaterMark: 7,
        recovered: 42,
        refused: 2,
        spawnFailed: 5,
      );
      const sameValue = NtsDnsPoolStats(
        inFlight: 3,
        highWaterMark: 7,
        recovered: 42,
        refused: 2,
        spawnFailed: 5,
      );
      expect(base, equals(sameValue));
      expect(base.hashCode, sameValue.hashCode);

      const perturbations = <NtsDnsPoolStats>[
        NtsDnsPoolStats(
          inFlight: 99,
          highWaterMark: 7,
          recovered: 42,
          refused: 2,
          spawnFailed: 5,
        ),
        NtsDnsPoolStats(
          inFlight: 3,
          highWaterMark: 99,
          recovered: 42,
          refused: 2,
          spawnFailed: 5,
        ),
        NtsDnsPoolStats(
          inFlight: 3,
          highWaterMark: 7,
          recovered: 99,
          refused: 2,
          spawnFailed: 5,
        ),
        NtsDnsPoolStats(
          inFlight: 3,
          highWaterMark: 7,
          recovered: 42,
          refused: 99,
          spawnFailed: 5,
        ),
        NtsDnsPoolStats(
          inFlight: 3,
          highWaterMark: 7,
          recovered: 42,
          refused: 2,
          spawnFailed: 99,
        ),
      ];
      for (final p in perturbations) {
        expect(base, isNot(equals(p)));
      }

      expect(
        base.toString(),
        'NtsDnsPoolStats(inFlight: 3, highWaterMark: 7, '
        'recovered: 42, refused: 2, spawnFailed: 5)',
      );
    });
  });

  group('NtsError variant semantics', () {
    // For each variant: factory builds the right subclass; ==/hashCode
    // are value-based; toString carries the payload (or the empty
    // parens for the payload-less NoCookies variant). String-payload
    // variants share a check shape and are exercised in a loop;
    // Timeout (TimeoutPhase payload) and NoCookies (no payload) are
    // checked separately.

    final stringPayloadCases = <(NtsError, NtsError, NtsError, Type, String)>[
      (
        const NtsError.invalidSpec(message: 'a'),
        const NtsError.invalidSpec(message: 'a'),
        const NtsError.invalidSpec(message: 'b'),
        NtsErrorInvalidSpec,
        'NtsError.invalidSpec(a)',
      ),
      (
        const NtsError.network(message: 'a'),
        const NtsError.network(message: 'a'),
        const NtsError.network(message: 'b'),
        NtsErrorNetwork,
        'NtsError.network(a)',
      ),
      (
        const NtsError.keProtocol(message: 'a'),
        const NtsError.keProtocol(message: 'a'),
        const NtsError.keProtocol(message: 'b'),
        NtsErrorKeProtocol,
        'NtsError.keProtocol(a)',
      ),
      (
        const NtsError.ntpProtocol(message: 'a'),
        const NtsError.ntpProtocol(message: 'a'),
        const NtsError.ntpProtocol(message: 'a', kissCode: 'RATE'),
        NtsErrorNtpProtocol,
        'NtsError.ntpProtocol(a)',
      ),
      (
        const NtsError.authentication(message: 'a'),
        const NtsError.authentication(message: 'a'),
        const NtsError.authentication(message: 'b'),
        NtsErrorAuthentication,
        'NtsError.authentication(a)',
      ),
      (
        const NtsError.trustBackendUnavailable(message: 'a'),
        const NtsError.trustBackendUnavailable(message: 'a'),
        const NtsError.trustBackendUnavailable(message: 'b'),
        NtsErrorTrustBackendUnavailable,
        'NtsError.trustBackendUnavailable(a)',
      ),
      (
        const NtsError.internal(message: 'a'),
        const NtsError.internal(message: 'a'),
        const NtsError.internal(message: 'b'),
        NtsErrorInternal,
        'NtsError.internal(a)',
      ),
      (
        const NtsError.abiMismatch(message: 'a'),
        const NtsError.abiMismatch(message: 'a'),
        const NtsError.abiMismatch(message: 'b'),
        NtsErrorAbiMismatch,
        'NtsError.abiMismatch(a)',
      ),
    ];

    test('string-payload variants: factory→subclass, ==, hashCode, '
        'toString', () {
      // Cross-variant inequality probe: a non-trivial NoCookies, used
      // to confirm every payload-bearing variant rejects an unrelated
      // shape rather than falling through to its `message == ...` arm.
      const otherVariant = NtsError.noCookies();
      for (final (a, sameValue, differentPayload, subclass, str)
          in stringPayloadCases) {
        expect(a, isA<NtsError>());
        expect(a.runtimeType, subclass);
        expect(a, isA<Exception>());
        expect(a, equals(a));
        expect(a, equals(sameValue));
        expect(a.hashCode, sameValue.hashCode);
        expect(a, isNot(equals(differentPayload)));
        expect(a, isNot(equals(otherVariant)));
        // Disjoint type — must not throw, must be false. The lint is
        // suppressed because the disjoint check IS the contract under
        // test.
        // ignore: unrelated_type_equality_checks
        expect(a == 'a', isFalse);
        expect(a.toString(), str);
      }
    });

    test('NtsError.timeout: factory→subclass, ==, hashCode, '
        'toString uses .name', () {
      const a = NtsError.timeout(phase: TimeoutPhase.ntp);
      const sameValue = NtsError.timeout(phase: TimeoutPhase.ntp);
      const differentPhase = NtsError.timeout(
        phase: TimeoutPhase.dnsSaturation,
      );

      expect(a.runtimeType, NtsErrorTimeout);
      expect(a, isA<NtsError>());
      expect(a, isA<Exception>());
      expect(a, equals(a));
      expect(a, equals(sameValue));
      expect(a.hashCode, sameValue.hashCode);
      expect(a, isNot(equals(differentPhase)));
      expect(a, isNot(equals(const NtsError.noCookies())));

      // toString uses the enum's `.name`, not its full type path.
      expect(a.toString(), 'NtsError.timeout(ntp)');
      expect(differentPhase.toString(), 'NtsError.timeout(dnsSaturation)');
    });

    test('NtsError.noCookies: factory→subclass, ==, hashCode, toString', () {
      const a = NtsError.noCookies();
      const b = NtsError.noCookies();

      expect(a.runtimeType, NtsErrorNoCookies);
      expect(a, isA<NtsError>());
      expect(a, isA<Exception>());

      // Two distinct instances of a payload-less variant compare equal
      // via the `other is X` branch (no payload to compare).
      expect(a, equals(b));
      expect(a.hashCode, b.hashCode);

      // Cross-variant inequality.
      expect(a, isNot(equals(const NtsError.network(message: 'x'))));
      // ignore: unrelated_type_equality_checks
      expect(a == 'noCookies', isFalse);

      expect(a.toString(), 'NtsError.noCookies()');
    });

    test('non-null trustBackend: ==, hashCode, toString format, '
        'and round-trip through field accessors', () {
      // Pin the new attribution semantics introduced for nts-rqp:
      // every variant that grew the optional `trustBackend` field
      // must (a) participate in equality / hashCode against an
      // identical instance, (b) reject an otherwise-identical
      // instance whose backend differs, and (c) render as
      // `NtsError.<variant>(<payload>, backend: <name>)` in
      // `toString` so log scrapers can pull the attribution back
      // off the formatted line.
      const network = NtsError.network(
        message: 'eof',
        trustBackend: TrustBackend.platformWithHybridFallback,
      );
      const networkSame = NtsError.network(
        message: 'eof',
        trustBackend: TrustBackend.platformWithHybridFallback,
      );
      const networkOtherBackend = NtsError.network(
        message: 'eof',
        trustBackend: TrustBackend.platform,
      );
      const networkNullBackend = NtsError.network(message: 'eof');

      expect(network, equals(networkSame));
      expect(network.hashCode, networkSame.hashCode);
      expect(network, isNot(equals(networkOtherBackend)));
      expect(network, isNot(equals(networkNullBackend)));
      expect(
        network.toString(),
        'NtsError.network(eof, backend: platformWithHybridFallback)',
      );
      // Field accessors expose the backend on the variant subclass.
      expect(
        (network as NtsErrorNetwork).trustBackend,
        TrustBackend.platformWithHybridFallback,
      );
      expect((networkNullBackend as NtsErrorNetwork).trustBackend, isNull);

      // Timeout is the second variant that gained the field; cover
      // it explicitly because it carries `phase` rather than
      // `message`, so the toString format differs.
      const timeout = NtsError.timeout(
        phase: TimeoutPhase.keRecordIo,
        trustBackend: TrustBackend.webpkiRoots,
      );
      const timeoutSame = NtsError.timeout(
        phase: TimeoutPhase.keRecordIo,
        trustBackend: TrustBackend.webpkiRoots,
      );
      const timeoutOtherBackend = NtsError.timeout(
        phase: TimeoutPhase.keRecordIo,
        trustBackend: TrustBackend.platform,
      );
      expect(timeout, equals(timeoutSame));
      expect(timeout.hashCode, timeoutSame.hashCode);
      expect(timeout, isNot(equals(timeoutOtherBackend)));
      expect(
        timeout.toString(),
        'NtsError.timeout(keRecordIo, backend: webpkiRoots)',
      );
      expect(
        (timeout as NtsErrorTimeout).trustBackend,
        TrustBackend.webpkiRoots,
      );

      // NoCookies has no other payload, so the toString reduces to
      // just the backend tag when it is set.
      const noCookies = NtsError.noCookies(trustBackend: TrustBackend.platform);
      expect(noCookies.toString(), 'NtsError.noCookies(backend: platform)');
      expect(
        (noCookies as NtsErrorNoCookies).trustBackend,
        TrustBackend.platform,
      );
    });
  });

  group('NtsClient handle', () {
    const spec = NtsServerSpec(host: 'time.example', port: 4460);

    test('default constructor mints a fresh FFI handle each call', () {
      final c1 = NtsClient();
      final c2 = NtsClient();
      // The mock counts every `crateApiNtsNtsClientNew` invocation; one
      // per public `NtsClient()` call.
      expect(api.clientNewCalls, 2);
      // Pin the surface-level isolation invariant by routing one call
      // through each client and asserting the recorded `that:` handles
      // differ. The Rust-side per-instance `SessionTable` ownership is
      // exercised separately by the `cargo test --lib` cache-layer
      // suite; the wrapper's job is to forward through distinct
      // opaque handles.
      c1.invalidate(spec);
      final firstThat = api.lastClientInvalidateThat;
      c2.invalidate(spec);
      final secondThat = api.lastClientInvalidateThat;
      expect(firstThat, isNotNull);
      expect(secondThat, isNotNull);
      expect(identical(firstThat, secondThat), isFalse);
    });

    test('query forwards spec, defaults, and the FFI sample', () async {
      final client = NtsClient();
      final sample = await client.query(spec: spec);
      expect(api.lastClientQueryThat, isNotNull);
      expect(api.lastClientQueryTimeoutMs, kDefaultTimeout.inMilliseconds);
      expect(api.lastClientQueryDnsCap, kDefaultDnsConcurrencyCap);
      // The wrapper converts the FFI sample to the public DTO; pin
      // both shape and value so a future conversion regression
      // surfaces here as well as in the top-level `ntsQuery` group.
      expect(sample, isA<NtsTimeSample>());
      expect(sample.utcUnixMicros, isA<int>());
    });

    test('query forwards explicit overrides verbatim', () async {
      final client = NtsClient();
      await client.query(
        spec: spec,
        timeout: const Duration(milliseconds: 1234),
        dnsConcurrencyCap: 32,
      );
      expect(api.lastClientQueryTimeoutMs, 1234);
      expect(api.lastClientQueryDnsCap, 32);
    });

    test('query forwards verificationTime and rejects pre-epoch '
        'instants', () async {
      final client = NtsClient();
      final dt = DateTime.fromMillisecondsSinceEpoch(
        1_700_000_000_000,
        isUtc: true,
      );
      await client.query(
        spec: spec,
        verificationTime: VerificationTime.exact(dt),
      );
      expect(
        api.lastClientQueryVerificationTime,
        ffi.VerificationTime.exact(PlatformInt64Util.from(1_700_000_000_000)),
      );
      await client.query(
        spec: spec,
        verificationTime: VerificationTime.atLeast(dt),
      );
      expect(
        api.lastClientQueryVerificationTime,
        ffi.VerificationTime.atLeast(PlatformInt64Util.from(1_700_000_000_000)),
      );
      api.reset();
      await expectLater(
        client.query(
          spec: spec,
          verificationTime: VerificationTime.atLeast(
            DateTime.fromMillisecondsSinceEpoch(-1, isUtc: true),
          ),
        ),
        throwsA(isA<NtsErrorInvalidSpec>()),
      );
      expect(api.lastClientQueryVerificationTime, isNull);
    });

    test('warmCookies forwards spec, defaults, and the FFI outcome', () async {
      final client = NtsClient();
      api.nextWarm = _ffiWarm(7);
      final outcome = await client.warmCookies(spec: spec);
      expect(api.lastClientWarmThat, isNotNull);
      expect(api.lastClientWarmTimeoutMs, kDefaultTimeout.inMilliseconds);
      expect(api.lastClientWarmDnsCap, kDefaultDnsConcurrencyCap);
      expect(outcome.freshCookies, 7);
    });

    test('warmCookies forwards explicit overrides verbatim', () async {
      final client = NtsClient();
      await client.warmCookies(
        spec: spec,
        timeout: const Duration(milliseconds: 9876),
        dnsConcurrencyCap: 8,
      );
      expect(api.lastClientWarmTimeoutMs, 9876);
      expect(api.lastClientWarmDnsCap, 8);
    });

    test('warmCookies forwards verificationTime and rejects pre-epoch '
        'instants', () async {
      final client = NtsClient();
      final dt = DateTime.fromMillisecondsSinceEpoch(
        1_700_000_000_000,
        isUtc: true,
      );
      await client.warmCookies(
        spec: spec,
        verificationTime: VerificationTime.exact(dt),
      );
      expect(
        api.lastClientWarmVerificationTime,
        ffi.VerificationTime.exact(PlatformInt64Util.from(1_700_000_000_000)),
      );
      await client.warmCookies(
        spec: spec,
        verificationTime: VerificationTime.atLeast(dt),
      );
      expect(
        api.lastClientWarmVerificationTime,
        ffi.VerificationTime.atLeast(PlatformInt64Util.from(1_700_000_000_000)),
      );
      api.reset();
      await expectLater(
        client.warmCookies(
          spec: spec,
          verificationTime: VerificationTime.atLeast(
            DateTime.fromMillisecondsSinceEpoch(-1, isUtc: true),
          ),
        ),
        throwsA(isA<NtsErrorInvalidSpec>()),
      );
      expect(api.lastClientWarmVerificationTime, isNull);
    });

    test('invalidate forwards the spec and returns the FFI bool', () {
      final client = NtsClient();
      api.nextInvalidateResult = true;
      expect(client.invalidate(spec), isTrue);
      expect(api.clientInvalidateCalls, 1);
      expect(api.lastClientInvalidateSpec?.host, spec.host);
      expect(api.lastClientInvalidateSpec?.port, spec.port);

      api.nextInvalidateResult = false;
      expect(client.invalidate(spec), isFalse);
      expect(api.clientInvalidateCalls, 2);
    });

    test(
      'invalidate rejects port outside 1..65535 with NtsError.invalidSpec',
      () {
        // Wrapper-side range validation matches the surface PR #34
        // gave the four async wrappers; out-of-range ports throw
        // NtsError.invalidSpec from the wrapper before reaching the
        // FRB u16 encoder, so `api.lastClientInvalidate*` stay null
        // and `api.clientInvalidateCalls` does not advance.
        final client = NtsClient();
        final invalidatesBefore = api.clientInvalidateCalls;
        expect(
          () => client.invalidate(const NtsServerSpec(host: 'h', port: 0)),
          throwsA(
            isA<NtsErrorInvalidSpec>().having(
              (e) => e.message,
              'message',
              contains('port 0 is outside the valid range 1..65535'),
            ),
          ),
        );
        expect(
          () => client.invalidate(const NtsServerSpec(host: 'h', port: 70000)),
          throwsA(
            isA<NtsErrorInvalidSpec>().having(
              (e) => e.message,
              'message',
              contains('port 70000 is outside the valid range 1..65535'),
            ),
          ),
        );
        expect(api.clientInvalidateCalls, invalidatesBefore);
        expect(api.lastClientInvalidateSpec, isNull);
      },
    );

    test('invalidate rejects a blank host with NtsError.invalidSpec', () {
      // A spec that cannot name a server fails closed rather than
      // soft-failing as "no cached entry"; the FFI is never reached.
      final client = NtsClient();
      final invalidatesBefore = api.clientInvalidateCalls;
      for (final host in const ['', '   ']) {
        expect(
          () => client.invalidate(NtsServerSpec(host: host, port: 4460)),
          throwsA(
            isA<NtsErrorInvalidSpec>().having(
              (e) => e.message,
              'message',
              contains('host must be non-empty'),
            ),
          ),
        );
      }
      expect(api.clientInvalidateCalls, invalidatesBefore);
      expect(api.lastClientInvalidateSpec, isNull);
    });

    test('clear delegates to the FFI', () {
      final client = NtsClient();
      client.clear();
      expect(api.clientClearCalls, 1);
      expect(api.lastClientClearThat, isNotNull);
    });

    test('dispose releases the native handle eagerly', () {
      final client = NtsClient();
      final inner = api.lastClientNew!;
      expect(inner.isDisposed, isFalse);
      client.dispose();
      expect(inner.isDisposed, isTrue);
      expect(inner.releaseCount, 1);
    });

    test('dispose is idempotent', () {
      final client = NtsClient();
      client.dispose();
      // The second call must not double-release. The wrapper forwards
      // it unconditionally and relies on FRB's `Droppable.dispose`
      // guard to absorb it, so assert both halves: the wrapper did
      // forward twice, and only one of the two got past the guard.
      client.dispose();
      expect(api.lastClientNew!.disposeCalls, 2);
      expect(api.lastClientNew!.releaseCount, 1);
      expect(api.lastClientNew!.isDisposed, isTrue);
    });

    test('dispose does not empty the session table on the way out', () {
      // `clear` and `dispose` are different operations: one empties a
      // client that stays usable, the other ends the client. Dropping
      // the handle releases the table wholesale on the Rust side, so
      // routing a `clear` through first would be redundant FFI traffic.
      final client = NtsClient();
      client.dispose();
      expect(api.clientClearCalls, 0);
    });

    test(
      'query converts FFI NtsError to the public sealed class with stack',
      () async {
        final client = NtsClient();
        api.nextThrow = const ffi.NtsError.timeout(phase: ffi.TimeoutPhase.tls);
        await expectLater(
          client.query(spec: spec),
          throwsA(
            isA<NtsError>().having(
              (e) => e,
              'is timeout(tls)',
              equals(const NtsError.timeout(phase: TimeoutPhase.tls)),
            ),
          ),
        );
      },
    );

    test(
      'warmCookies converts FFI NtsError to the public sealed class',
      () async {
        final client = NtsClient();
        api.nextThrow = const ffi.NtsError.noCookies();
        await expectLater(
          client.warmCookies(spec: spec),
          throwsA(
            isA<NtsError>().having(
              (e) => e,
              'is noCookies',
              equals(const NtsError.noCookies()),
            ),
          ),
        );
      },
    );

    test('default constructor routes through the FFI default factory', () {
      NtsClient();
      expect(api.clientNewCalls, 1);
      expect(api.clientWithTrustModeCalls, 0);
    });

    test(
      'trustMode override routes through withTrustMode for platformOnly',
      () {
        NtsClient(trustMode: TrustMode.platformOnly);
        // The wrapper short-circuits the explicit call when the caller
        // passed the default mode (covered by the previous test); a
        // non-default mode must round-trip through the FRB factory so
        // the Rust side observes the policy at construction time.
        expect(api.clientNewCalls, 0);
        expect(api.clientWithTrustModeCalls, 1);
        expect(
          api.lastClientWithTrustModeMode,
          const ffi.TrustMode.platformOnly(),
        );
      },
    );

    test('local revalidation has its own bundled-only constructor', () {
      final standard = NtsClient.withBundledRevalidation();
      final strict = NtsClient.withBundledRevalidation(
        cryptoPolicy: CryptoPolicy.strictPostQuantum,
      );
      addTearDown(standard.dispose);
      addTearDown(strict.dispose);
      expect(standard.trustMode, TrustMode.bundledOnly);
      expect(standard.cryptoPolicy, CryptoPolicy.standard);
      expect(strict.trustMode, TrustMode.bundledOnly);
      expect(strict.cryptoPolicy, CryptoPolicy.strictPostQuantum);
      expect(api.clientNewCalls, 0);
      expect(api.clientWithTrustModeCalls, 0);
      expect(api.clientWithPolicyCalls, 0);
    });

    test(
      'revalidation constructor guards decoding but preserves StateError',
      () {
        api.nextSyncThrow = RangeError.range(9, 0, 4, 'byteOffset');
        expect(
          NtsClient.withBundledRevalidation,
          throwsA(isA<NtsErrorAbiMismatch>()),
        );
        api.nextSyncThrow = StateError('not initialized');
        expect(NtsClient.withBundledRevalidation, throwsStateError);
      },
    );

    test('trustMode override routes through withTrustMode for bundledOnly', () {
      NtsClient(trustMode: TrustMode.bundledOnly);
      expect(api.clientNewCalls, 0);
      expect(api.clientWithTrustModeCalls, 1);
      expect(
        api.lastClientWithTrustModeMode,
        const ffi.TrustMode.bundledOnly(),
      );
    });

    test('trustMode override routes through withTrustMode for custom', () {
      final roots = [1, 2, 3];
      NtsClient(trustMode: TrustMode.custom, customRoots: roots);
      expect(api.clientNewCalls, 0);
      expect(api.clientWithTrustModeCalls, 1);
      // Asserted against the snapshot the mock took during the call:
      // the wrapper wipes the copy it owns once the encode has consumed
      // it, so the live payload is zeros by the time we get here.
      expect(api.lastClientWithTrustModeRootsAtCall, Uint8List.fromList(roots));
      expect(api.lastClientWithTrustModeMode, isA<ffi.TrustMode_Custom>());
    });

    test('the intermediate customRoots copy is wiped after the FFI '
        'handoff', () {
      final roots = [1, 2, 3];
      NtsClient(trustMode: TrustMode.custom, customRoots: roots);
      // The Rust side holds its equivalent in a `Zeroizing<Vec<u8>>`;
      // leaving the Dart copy readable until an unpredictable GC would
      // be the weaker end of that. The copy is this package's, so it is
      // ours to wipe.
      final handed = api.lastClientWithTrustModeMode as ffi.TrustMode_Custom;
      expect(handed.field0, Uint8List.fromList([0, 0, 0]));
      // The caller's own list is untouched — the contract the
      // constructor dartdoc promises.
      expect(roots, [1, 2, 3]);
    });

    test('the copy is wiped even when the FFI construction throws', () {
      final roots = [1, 2, 3];
      api.nextWithTrustModeThrow = StateError('withTrustMode blew up');
      expect(
        () => NtsClient(trustMode: TrustMode.custom, customRoots: roots),
        throwsA(isA<StateError>()),
      );
      // The throwing path is where a wipe is most easily lost: without
      // the `finally` the bytes become unreachable *and* unwipeable.
      final handed = api.lastClientWithTrustModeMode as ffi.TrustMode_Custom;
      expect(handed.field0, Uint8List.fromList([0, 0, 0]));
      expect(roots, [1, 2, 3]);
    });

    test('cryptoPolicy defaults to standard and routes strictPostQuantum '
        'through withPolicy', () {
      final standard = NtsClient();
      expect(api.clientNewCalls, 1);
      expect(api.clientWithPolicyCalls, 0);
      expect(standard.cryptoPolicy, CryptoPolicy.standard);

      final strict = NtsClient(cryptoPolicy: CryptoPolicy.strictPostQuantum);
      expect(api.clientWithPolicyCalls, 1);
      expect(
        api.lastClientWithPolicyTrustMode,
        const ffi.TrustMode.platformWithFallback(),
      );
      expect(
        api.lastClientWithPolicyCryptoPolicy,
        ffi.CryptoPolicy.strictPostQuantum,
      );
      expect(strict.trustMode, TrustMode.platformWithFallback);
      expect(strict.cryptoPolicy, CryptoPolicy.strictPostQuantum);
    });

    test(
      'withPolicy wipes intermediate customRoots copy on success and throw',
      () {
        final roots = [9, 8, 7];
        final client = NtsClient(
          trustMode: TrustMode.custom,
          customRoots: roots,
          cryptoPolicy: CryptoPolicy.strictPostQuantum,
        );
        expect(api.clientWithPolicyCalls, 1);
        expect(api.lastClientWithPolicyRootsAtCall, Uint8List.fromList(roots));
        expect(
          (api.lastClientWithPolicyTrustMode as ffi.TrustMode_Custom).field0,
          Uint8List.fromList([0, 0, 0]),
        );
        expect(client.trustMode, TrustMode.custom);
        expect(client.cryptoPolicy, CryptoPolicy.strictPostQuantum);
        expect(roots, [9, 8, 7]);

        api.nextWithPolicyThrow = StateError('withPolicy blew up');
        expect(
          () => NtsClient(
            trustMode: TrustMode.custom,
            customRoots: roots,
            cryptoPolicy: CryptoPolicy.strictPostQuantum,
          ),
          throwsA(isA<StateError>()),
        );
        expect(
          (api.lastClientWithPolicyTrustMode as ffi.TrustMode_Custom).field0,
          Uint8List.fromList([0, 0, 0]),
        );
        expect(roots, [9, 8, 7]);
      },
    );

    test('ntsGetTime routes non-default cryptoPolicy through a call-scoped '
        'client and disposes it eagerly', () async {
      api.nextWarm = _ffiWarm(2);
      api.nextSample = _ffiSample();
      final synced = await ntsGetTime(
        spec: const NtsServerSpec(host: 'pq.example.test', port: 4460),
        cryptoPolicy: CryptoPolicy.strictPostQuantum,
      );
      expect(synced.samplesUsed, greaterThan(0));
      expect(api.clientWithPolicyCalls, 1);
      expect(
        api.lastClientWithPolicyCryptoPolicy,
        ffi.CryptoPolicy.strictPostQuantum,
      );
      final minted = api.clientCryptoPolicies.keys.single as _FakeFfiNtsClient;
      expect(minted.isDisposed, isTrue);
    });

    test('ntsGetTimeStrict routes non-default cryptoPolicy through a '
        'call-scoped client and disposes it eagerly', () async {
      final ctx = StrictClockContext.resolveForTesting();
      api.nextWarm = _ffiWarm(1);
      api.queryScript = [
        () => _ffiSample(
          recvBoottimeMicros: api.crateApiNtsNtsBoottimeMicros(),
          recvClockGeneration: api.strictGeneration,
          recvClockBackend: _RecordingApi.strictBackend,
        ),
      ];
      final synced = await ntsGetTimeStrict(
        spec: const NtsServerSpec(host: 'pq.example.test', port: 4460),
        context: ctx,
        cryptoPolicy: CryptoPolicy.strictPostQuantum,
      );
      expect(synced.samplesUsed, 1);
      expect(api.clientWithPolicyCalls, 1);
      expect(
        api.lastClientWithPolicyCryptoPolicy,
        ffi.CryptoPolicy.strictPostQuantum,
      );
      final minted = api.clientCryptoPolicies.keys.single as _FakeFfiNtsClient;
      expect(minted.isDisposed, isTrue);
    });

    test('trustMode validation throws NtsError.invalidSpec on mismatched '
        'arguments', () {
      expect(
        () => NtsClient(
          trustMode: TrustMode.platformOnly,
          customRoots: [1, 2, 3],
        ),
        throwsA(
          isA<NtsErrorInvalidSpec>().having(
            (e) => e.message,
            'message',
            contains('customRoots can only be set when trustMode is'),
          ),
        ),
      );
      for (final roots in const [null, <int>[]]) {
        expect(
          () => NtsClient(trustMode: TrustMode.custom, customRoots: roots),
          throwsA(
            isA<NtsErrorInvalidSpec>().having(
              (e) => e.message,
              'message',
              contains('customRoots must be provided and non-empty'),
            ),
          ),
        );
      }
    });

    test('trustMode override delegates to the default factory when '
        'platformWithFallback is requested', () {
      NtsClient(trustMode: TrustMode.platformWithFallback);
      // Equivalent to the no-arg form: avoids a redundant FFI hop
      // when the caller's mode matches the singleton's default.
      expect(api.clientNewCalls, 1);
      expect(api.clientWithTrustModeCalls, 0);
    });

    test('client.trustMode getter round-trips the construction choice', () {
      final c1 = NtsClient();
      final c2 = NtsClient(trustMode: TrustMode.platformOnly);
      final c3 = NtsClient(trustMode: TrustMode.bundledOnly);
      final c4 = NtsClient(trustMode: TrustMode.custom, customRoots: [1, 2, 3]);
      expect(c1.trustMode, TrustMode.platformWithFallback);
      expect(c2.trustMode, TrustMode.platformOnly);
      expect(c3.trustMode, TrustMode.bundledOnly);
      expect(c4.trustMode, TrustMode.custom);
    });
  });

  group('ntsTrustStatus', () {
    test('forwards the FFI snapshot and converts every field', () {
      api.nextTrustStatus = ffi.NtsTrustStatus(
        defaultClientBackend: ffi.TrustBackend.platform,
        defaultBackendPlatformCount: PlatformInt64Util.from(11),
        defaultBackendHybridCount: PlatformInt64Util.from(2),
        defaultBackendWebpkiCount: PlatformInt64Util.from(5),
        defaultBackendCustomCount: PlatformInt64Util.from(9),
        androidPlatformInitSucceeded: true,
        androidHybridFallbackCount: PlatformInt64Util.from(7),
      );
      final status = ntsTrustStatus();
      expect(api.trustStatusCalls, 1);
      expect(status.defaultClientBackend, TrustBackend.platform);
      expect(status.defaultBackendPlatformCount, 11);
      expect(status.defaultBackendHybridCount, 2);
      expect(status.defaultBackendWebpkiCount, 5);
      expect(status.defaultBackendCustomCount, 9);
      expect(status.androidPlatformInitSucceeded, isTrue);
      expect(status.androidHybridFallbackCount, 7);
    });

    test('null defaultClientBackend on the FFI side maps to null', () {
      api.nextTrustStatus = ffi.NtsTrustStatus(
        defaultBackendPlatformCount: PlatformInt64Util.from(0),
        defaultBackendHybridCount: PlatformInt64Util.from(0),
        defaultBackendWebpkiCount: PlatformInt64Util.from(0),
        defaultBackendCustomCount: PlatformInt64Util.from(0),
        androidPlatformInitSucceeded: false,
        androidHybridFallbackCount: PlatformInt64Util.from(0),
      );
      final status = ntsTrustStatus();
      expect(status.defaultClientBackend, isNull);
      expect(status.defaultBackendPlatformCount, 0);
      expect(status.defaultBackendHybridCount, 0);
      expect(status.defaultBackendWebpkiCount, 0);
      expect(status.defaultBackendCustomCount, 0);
      expect(status.androidPlatformInitSucceeded, isFalse);
      expect(status.androidHybridFallbackCount, 0);
    });

    test(
      'every TrustBackend variant survives the FFI -> public conversion',
      () {
        for (final variant in const <(ffi.TrustBackend, TrustBackend)>[
          (ffi.TrustBackend.platform, TrustBackend.platform),
          (
            ffi.TrustBackend.platformWithHybridFallback,
            TrustBackend.platformWithHybridFallback,
          ),
          (ffi.TrustBackend.webpkiRoots, TrustBackend.webpkiRoots),
          (ffi.TrustBackend.custom, TrustBackend.custom),
        ]) {
          api.nextTrustStatus = ffi.NtsTrustStatus(
            defaultClientBackend: variant.$1,
            defaultBackendPlatformCount: PlatformInt64Util.from(0),
            defaultBackendHybridCount: PlatformInt64Util.from(0),
            defaultBackendWebpkiCount: PlatformInt64Util.from(0),
            defaultBackendCustomCount: PlatformInt64Util.from(0),
            androidPlatformInitSucceeded: false,
            androidHybridFallbackCount: PlatformInt64Util.from(0),
          );
          expect(ntsTrustStatus().defaultClientBackend, variant.$2);
        }
      },
    );

    test('per-backend counters round-trip through the FFI -> public layer', () {
      // Counter values chosen to be mutually distinct so an off-by-one
      // wiring error (platform → hybrid swap, etc.) on either side of
      // the FFI boundary fails this assertion rather than silently
      // landing on a coincidentally-equal value.
      api.nextTrustStatus = ffi.NtsTrustStatus(
        defaultClientBackend: ffi.TrustBackend.platformWithHybridFallback,
        defaultBackendPlatformCount: PlatformInt64Util.from(13),
        defaultBackendHybridCount: PlatformInt64Util.from(17),
        defaultBackendWebpkiCount: PlatformInt64Util.from(19),
        defaultBackendCustomCount: PlatformInt64Util.from(29),
        androidPlatformInitSucceeded: true,
        androidHybridFallbackCount: PlatformInt64Util.from(23),
      );
      final status = ntsTrustStatus();
      expect(status.defaultBackendPlatformCount, 13);
      expect(status.defaultBackendHybridCount, 17);
      expect(status.defaultBackendWebpkiCount, 19);
      expect(status.defaultBackendCustomCount, 29);
    });
  });

  group('NtsTrustStatus DTO', () {
    test('==, hashCode, toString — every field counts', () {
      const base = NtsTrustStatus(
        defaultClientBackend: TrustBackend.platform,
        defaultBackendPlatformCount: 11,
        defaultBackendHybridCount: 2,
        defaultBackendWebpkiCount: 5,
        defaultBackendCustomCount: 9,
        androidPlatformInitSucceeded: true,
        androidHybridFallbackCount: 3,
      );
      const sameValue = NtsTrustStatus(
        defaultClientBackend: TrustBackend.platform,
        defaultBackendPlatformCount: 11,
        defaultBackendHybridCount: 2,
        defaultBackendWebpkiCount: 5,
        defaultBackendCustomCount: 9,
        androidPlatformInitSucceeded: true,
        androidHybridFallbackCount: 3,
      );
      expect(base, equals(sameValue));
      expect(base.hashCode, sameValue.hashCode);

      // Perturb each independent dimension in turn so a regression
      // that drops one field from `==` / `hashCode` shows up here as
      // a value-equality assertion failure on that specific
      // perturbation rather than a uniform false positive.
      const perturbations = <NtsTrustStatus>[
        NtsTrustStatus(
          defaultClientBackend: TrustBackend.webpkiRoots,
          defaultBackendPlatformCount: 11,
          defaultBackendHybridCount: 2,
          defaultBackendWebpkiCount: 5,
          defaultBackendCustomCount: 9,
          androidPlatformInitSucceeded: true,
          androidHybridFallbackCount: 3,
        ),
        NtsTrustStatus(
          defaultClientBackend: TrustBackend.platform,
          defaultBackendPlatformCount: 12,
          defaultBackendHybridCount: 2,
          defaultBackendWebpkiCount: 5,
          defaultBackendCustomCount: 9,
          androidPlatformInitSucceeded: true,
          androidHybridFallbackCount: 3,
        ),
        NtsTrustStatus(
          defaultClientBackend: TrustBackend.platform,
          defaultBackendPlatformCount: 11,
          defaultBackendHybridCount: 3,
          defaultBackendWebpkiCount: 5,
          defaultBackendCustomCount: 9,
          androidPlatformInitSucceeded: true,
          androidHybridFallbackCount: 3,
        ),
        NtsTrustStatus(
          defaultClientBackend: TrustBackend.platform,
          defaultBackendPlatformCount: 11,
          defaultBackendHybridCount: 2,
          defaultBackendWebpkiCount: 6,
          defaultBackendCustomCount: 9,
          androidPlatformInitSucceeded: true,
          androidHybridFallbackCount: 3,
        ),
        NtsTrustStatus(
          defaultClientBackend: TrustBackend.platform,
          defaultBackendPlatformCount: 11,
          defaultBackendHybridCount: 2,
          defaultBackendWebpkiCount: 5,
          defaultBackendCustomCount: 10,
          androidPlatformInitSucceeded: true,
          androidHybridFallbackCount: 3,
        ),
        NtsTrustStatus(
          defaultClientBackend: TrustBackend.platform,
          defaultBackendPlatformCount: 11,
          defaultBackendHybridCount: 2,
          defaultBackendWebpkiCount: 5,
          defaultBackendCustomCount: 9,
          androidPlatformInitSucceeded: false,
          androidHybridFallbackCount: 3,
        ),
        NtsTrustStatus(
          defaultClientBackend: TrustBackend.platform,
          defaultBackendPlatformCount: 11,
          defaultBackendHybridCount: 2,
          defaultBackendWebpkiCount: 5,
          defaultBackendCustomCount: 9,
          androidPlatformInitSucceeded: true,
          androidHybridFallbackCount: 4,
        ),
        NtsTrustStatus(
          defaultClientBackend: null,
          defaultBackendPlatformCount: 11,
          defaultBackendHybridCount: 2,
          defaultBackendWebpkiCount: 5,
          defaultBackendCustomCount: 9,
          androidPlatformInitSucceeded: true,
          androidHybridFallbackCount: 3,
        ),
      ];
      for (final p in perturbations) {
        expect(base, isNot(equals(p)));
      }
      // Disjoint type — must not throw, must be false.
      // ignore: unrelated_type_equality_checks
      expect(base == 'NtsTrustStatus', isFalse);

      expect(
        base.toString(),
        'NtsTrustStatus(defaultClientBackend: platform, '
        'defaultBackendPlatformCount: 11, '
        'defaultBackendHybridCount: 2, '
        'defaultBackendWebpkiCount: 5, '
        'defaultBackendCustomCount: 9, '
        'androidPlatformInitSucceeded: true, '
        'androidHybridFallbackCount: 3)',
      );
    });

    test(
      'toString renders null defaultClientBackend as the literal "null"',
      () {
        const unset = NtsTrustStatus(
          defaultClientBackend: null,
          defaultBackendPlatformCount: 0,
          defaultBackendHybridCount: 0,
          defaultBackendWebpkiCount: 0,
          defaultBackendCustomCount: 0,
          androidPlatformInitSucceeded: false,
          androidHybridFallbackCount: 0,
        );
        expect(
          unset.toString(),
          'NtsTrustStatus(defaultClientBackend: null, '
          'defaultBackendPlatformCount: 0, '
          'defaultBackendHybridCount: 0, '
          'defaultBackendWebpkiCount: 0, '
          'defaultBackendCustomCount: 0, '
          'androidPlatformInitSucceeded: false, '
          'androidHybridFallbackCount: 0)',
        );
      },
    );
  });

  group('getTime convenience layer', () {
    const spec = NtsServerSpec(host: 'time.example', port: 4460);

    for (final strict in [false, true]) {
      for (final group in [0x11ec, 0x001d, null]) {
        test('winning sample supplies crypto (strict clock: $strict, '
            'group: $group), even when TLS details are absent', () async {
          // Neither the warm-up, the lowest raw RTT, nor the final query
          // describes the session that supplied the lowest peer delay.
          api.nextWarm = _ffiWarm(
            3,
            tlsKeyExchangeGroup: 0x0017,
            tlsCipherSuite: 0x1303,
          );
          final cipher = group == null ? null : 0x1302;
          ffi.NtsTimeSample sample(int rtt, int delay, {bool winner = false}) =>
              _ffiSample(
                roundTripMicros: rtt,
                peerDelayMicros: delay,
                recvBoottimeMicros: api.crateApiNtsNtsBoottimeMicros(),
                recvClockGeneration: api.strictGeneration,
                tlsKeyExchangeGroup: winner ? group : 0x0018,
                tlsCipherSuite: winner ? cipher : 0x1301,
                aeadId: winner ? 17 : 15,
              );
          api.queryScript = [
            () => sample(3000, 2500),
            () => sample(6000, 1000, winner: true),
            () => sample(5000, 4000),
          ];
          if (strict) {
            final time = await ntsGetTimeStrict(
              spec: spec,
              context: StrictClockContext.resolveForTesting(),
            );
            expect(time.tlsKeyExchangeGroup, group);
            expect(time.tlsCipherSuite, cipher);
            expect(time.aeadId, 17);
          } else {
            final time = await ntsGetTime(spec: spec);
            expect(time.tlsKeyExchangeGroup, group);
            expect(time.tlsCipherSuite, cipher);
            expect(time.aeadId, 17);
          }
          expect(api.queryDispatches, 3);
        });
      }
    }

    test('warm + burst happy path picks the lowest-RTT sample and '
        'applies roundTrip/2 compensation', () async {
      api.nextWarm = _ffiWarm(8);
      api.queryScript = [
        _ffiSample(utcUnixMicros: 1_000_000, roundTripMicros: 9000),
        _ffiSample(
          utcUnixMicros: 2_000_000,
          roundTripMicros: 4000,
          trustBackend: ffi.TrustBackend.webpkiRoots,
        ),
        _ffiSample(utcUnixMicros: 3_000_000, roundTripMicros: 7000),
        _ffiSample(utcUnixMicros: 4_000_000, roundTripMicros: 6000),
        _ffiSample(utcUnixMicros: 5_000_000, roundTripMicros: 8000),
        _ffiSample(utcUnixMicros: 6_000_000, roundTripMicros: 5000),
        _ffiSample(utcUnixMicros: 7_000_000, roundTripMicros: 6500),
        _ffiSample(utcUnixMicros: 8_000_000, roundTripMicros: 7500),
      ];
      final synced = await ntsGetTime(spec: spec);
      // The internal burst cap is 8; all eight script entries
      // consumed.
      expect(api.queryDispatches, 8);
      // `utcUnixMicros` is the compensated winning sample plus the
      // anchor-lag advance covering the six queries that ran after
      // it. The mocks complete in microseconds, so bound the lag
      // rather than pin an exact instant.
      expect(synced.utcUnixMicros, greaterThanOrEqualTo(2_000_000 + 2000));
      expect(synced.utcUnixMicros, lessThan(2_000_000 + 2000 + 1_000_000));
      expect(synced.roundTripMicros, 4000);
      expect(synced.samplesUsed, 8);
      expect(synced.trustBackend, TrustBackend.webpkiRoots);
    });

    test('a plausible peer delay drives selection and compensation '
        'instead of the raw round trip', () async {
      api.nextWarm = _ffiWarm(2);
      api.queryScript = [
        // Lower RTT, but the server spent most of it processing:
        // effective delay 5000 (peer delay).
        _ffiSample(
          utcUnixMicros: 1_000_000,
          roundTripMicros: 6000,
          peerDelayMicros: 5000,
        ),
        // Higher RTT, yet a lower peer delay: this one must win, and
        // compensation must use peerDelay/2 (1500), not rtt/2 (3500).
        _ffiSample(
          utcUnixMicros: 2_000_000,
          roundTripMicros: 7000,
          peerDelayMicros: 3000,
        ),
      ];
      final synced = await ntsGetTime(spec: spec);
      expect(synced.roundTripMicros, 7000);
      expect(synced.utcUnixMicros, greaterThanOrEqualTo(2_000_000 + 1500));
      expect(synced.utcUnixMicros, lessThan(2_000_000 + 1500 + 100_000));
    });

    test('a peer delay outside (0, roundTripMicros] falls back to the '
        'round trip', () async {
      api.nextWarm = _ffiWarm(2);
      api.queryScript = [
        // Peer delay above the measured RTT. A forward clock step is one
        // cause, but so are a slew and preemption between T1 and the
        // send — the fallback selects a delay, it does not judge the
        // sample's θ, which keeps half of any pre-send interval either
        // way. Effective delay = rtt = 4000, so this sample still wins
        // and is compensated by rtt/2.
        _ffiSample(
          utcUnixMicros: 1_000_000,
          roundTripMicros: 4000,
          peerDelayMicros: 90_000,
        ),
        _ffiSample(utcUnixMicros: 2_000_000, roundTripMicros: 5000),
      ];
      final synced = await ntsGetTime(spec: spec);
      expect(synced.roundTripMicros, 4000);
      expect(synced.utcUnixMicros, greaterThanOrEqualTo(1_000_000 + 2000));
      expect(synced.utcUnixMicros, lessThan(1_000_000 + 2000 + 100_000));
    });

    test('the synced time carries the winning offset, the burst RMS '
        'jitter, and the root-distance error bound', () async {
      api.nextWarm = _ffiWarm(3);
      api.queryScript = [
        // Winner: lowest effective delay (2000).
        _ffiSample(
          utcUnixMicros: 1_000_000,
          roundTripMicros: 2000,
          peerDelayMicros: 2000,
          offsetMicros: 100,
          rootDelayMicros: 4000,
          rootDispersionMicros: 1000,
        ),
        _ffiSample(
          utcUnixMicros: 2_000_000,
          roundTripMicros: 9000,
          peerDelayMicros: 9000,
          offsetMicros: 400,
        ),
        _ffiSample(
          utcUnixMicros: 3_000_000,
          roundTripMicros: 8000,
          peerDelayMicros: 8000,
          offsetMicros: -300,
        ),
      ];
      final synced = await ntsGetTime(spec: spec);
      expect(synced.offsetMicros, 100);
      // psi = sqrt(((400-100)^2 + (-300-100)^2) / 2) = sqrt(125000)
      expect(synced.jitterMicros, 354);
      // delay/2 + rootDelay/2 + rootDispersion + jitter
      expect(synced.errorBoundMicros, 1000 + 2000 + 1000 + 354);
    });

    test('fixture-shaped samples (all-zero 7.1 fields) degrade the '
        'error bound to roundTrip/2', () async {
      api.nextWarm = _ffiWarm(1);
      api.queryScript = [
        _ffiSample(utcUnixMicros: 1_000_000, roundTripMicros: 4000),
      ];
      final synced = await ntsGetTime(spec: spec);
      expect(synced.offsetMicros, 0);
      expect(synced.jitterMicros, 0);
      expect(synced.errorBoundMicros, 2000);
    });

    test('the compensated UTC is advanced across the burst time that '
        'elapses after the winning sample arrives', () async {
      // Clamp the burst to the four scripted samples via the cookie
      // count so the fallback `nextSample` (RTT 0) can never enter
      // the lowest-RTT selection.
      api.nextWarm = _ffiWarm(4);
      // Every endpoint mock (warm + each query) parks 40ms on the
      // gate. The winning (lowest-RTT) sample is the *first* query,
      // so the three remaining gated queries put >= 120ms between the
      // winning recv and NtsSyncedTime construction — the anchor-lag
      // advance must surface in utcUnixMicros.
      api.asyncGate = () =>
          Future<void>.delayed(const Duration(milliseconds: 40));
      api.queryScript = [
        _ffiSample(utcUnixMicros: 1_000_000, roundTripMicros: 2000),
        _ffiSample(utcUnixMicros: 2_000_000, roundTripMicros: 9000),
        _ffiSample(utcUnixMicros: 3_000_000, roundTripMicros: 8000),
        _ffiSample(utcUnixMicros: 4_000_000, roundTripMicros: 7000),
      ];
      final synced = await ntsGetTime(spec: spec);
      expect(api.queryDispatches, 4);
      expect(synced.roundTripMicros, 2000);
      // Compensated base (1_000_000 + 1000) advanced by at least the
      // three post-winner gate delays; upper bound stays loose to be
      // timer-slop-proof.
      expect(
        synced.utcUnixMicros,
        greaterThanOrEqualTo(1_000_000 + 1000 + 120_000),
      );
      expect(synced.utcUnixMicros, lessThan(1_000_000 + 1000 + 5_000_000));
    });

    for (final wire in [true, false]) {
      test(
        'a pause after compensation advances the ${wire ? 'wire' : 'fallback'} '
        'projection exactly once',
        () async {
          // Freeze real time so only the scripted intervals below count.
          api._bootSw.stop();
          addTearDown(api._bootSw.start);
          api.nextWarm = _ffiWarm(2);
          api.queryScript = [
            () {
              final stamp = api.crateApiNtsNtsBoottimeMicros();
              api.suspendOffsetMicros += 50; // Native receipt to Dart arrival.
              return _ffiSample(
                utcUnixMicros: 1_000_000,
                roundTripMicros: 2000,
                recvBoottimeMicros: wire ? stamp : 0,
              );
            },
            () {
              api.suspendOffsetMicros += 100;
              // This slower sample does not replace the winner. The next read
              // compensates it; suspend before any subsequent anchor or read.
              var reads = 0;
              api.onBoottimeRead = () {
                if (++reads == 2) api.suspendOffsetMicros += 60_000_000;
              };
              return _ffiSample(
                utcUnixMicros: 2_000_000,
                roundTripMicros: 4000,
              );
            },
          ];
          final synced = await ntsGetTime(spec: spec);
          final compensated = 1_001_000 + (wire ? 150 : 100);
          expect(synced.utcUnixMicros, compensated);
          expect(
            synced.utcNow.microsecondsSinceEpoch,
            compensated + 60_000_000,
          );
          expect(synced.elapsedSinceSync, const Duration(seconds: 60));
        },
      );
    }

    test('the anchor-lag advance prefers the wire-level receipt stamp, '
        'recovering scheduling latency after the native recv', () async {
      api.nextWarm = _ffiWarm(1);
      // Park 40ms on each endpoint (warm + query) so the synthetic
      // 50ms scheduling delta below still lands after the burst
      // start on the mocked boottime timeline (stamp >= start).
      api.asyncGate = () =>
          Future<void>.delayed(const Duration(milliseconds: 40));
      api.queryScript = [
        // Stamped at return time from the mocked boottime source,
        // backdated 50ms to simulate FFI-return / event-loop latency
        // between the native recv and the Dart-side observation.
        () => _ffiSample(
          utcUnixMicros: 1_000_000,
          roundTripMicros: 2000,
          recvBoottimeMicros: api.crateApiNtsNtsBoottimeMicros() - 50_000,
        ),
      ];
      final synced = await ntsGetTime(spec: spec);
      expect(api.queryDispatches, 1);
      // The post-`await` approximation would advance by only the
      // sub-ms gap between the query return and construction; the
      // wire stamp must additionally recover the 50ms backdate.
      expect(
        synced.utcUnixMicros,
        greaterThanOrEqualTo(1_000_000 + 1000 + 50_000),
      );
      expect(synced.utcUnixMicros, lessThan(1_000_000 + 1000 + 5_000_000));
    });

    test('an epoch-implausible receipt stamp falls back to the '
        'post-await anchor-lag approximation', () async {
      api.nextWarm = _ffiWarm(1);
      // `_ffiSample`'s default stamp (0) predates the burst start on
      // the mocked boottime timeline, so the wire path is rejected
      // and the compensated UTC advances only by the (tiny)
      // post-`await` lag — not by the huge cross-epoch delta the
      // stamp would imply.
      api.queryScript = [
        _ffiSample(utcUnixMicros: 1_000_000, roundTripMicros: 2000),
      ];
      final synced = await ntsGetTime(spec: spec);
      expect(synced.utcUnixMicros, greaterThanOrEqualTo(1_000_000 + 1000));
      expect(synced.utcUnixMicros, lessThan(1_000_000 + 1000 + 100_000));
    });

    test('burst size is clamped to the handshake cookie count', () async {
      api.nextWarm = _ffiWarm(2);
      await ntsGetTime(spec: spec);
      expect(api.queryDispatches, 2);
    });

    test('the internal tuning is forwarded to the warm and every '
        'burst query', () async {
      api.nextWarm = _ffiWarm(8);
      await ntsGetTime(
        spec: spec,
        verificationTime: VerificationTime.exact(
          DateTime.fromMillisecondsSinceEpoch(42, isUtc: true),
        ),
      );
      // The warm draws from the shared 8000ms budget, so the
      // forwarded deadline is that total minus the (tiny, ceilinged)
      // pre-warm overhead. The concurrency caps are the package
      // defaults, passed explicitly at each call site so the internal
      // tuning cannot drift if the wrapper defaults ever change.
      expect(api.lastWarmTimeoutMs, inInclusiveRange(7900, 8000));
      expect(api.lastWarmDnsCap, kDefaultDnsConcurrencyCap);
      expect(
        api.lastWarmVerificationTime,
        ffi.VerificationTime.exact(PlatformInt64Util.from(42)),
      );
      expect(api.queryDispatches, 8);
      expect(api.lastQueryDnsCap, kDefaultDnsConcurrencyCap);
      expect(
        api.lastQueryVerificationTime,
        ffi.VerificationTime.exact(PlatformInt64Util.from(42)),
      );

      // VerificationTime.atLeast (with sub-ms precision, ceilinged once and
      // forwarded idempotently without double-rounding) reaches warm + burst
      // on both top-level and client getTime / getTimeStrict.
      api.reset();
      api.nextWarm = _ffiWarm(2);
      final floor = VerificationTime.atLeast(
        DateTime.fromMicrosecondsSinceEpoch(42_001, isUtc: true),
      );
      final expectedFfiFloor = ffi.VerificationTime.atLeast(
        PlatformInt64Util.from(43),
      );
      await ntsGetTime(spec: spec, verificationTime: floor);
      expect(api.lastWarmVerificationTime, expectedFfiFloor);
      expect(api.lastQueryVerificationTime, expectedFfiFloor);

      final ctx = StrictClockContext.resolveForTesting();
      final client = NtsClient();
      api.reset();
      api.nextWarm = _ffiWarm(2);
      api.queryScript = [
        () => _ffiSample(
          recvBoottimeMicros: api.crateApiNtsNtsBoottimeMicros(),
          recvClockGeneration: api.strictGeneration,
          recvClockBackend: _RecordingApi.strictBackend,
        ),
        () => _ffiSample(
          recvBoottimeMicros: api.crateApiNtsNtsBoottimeMicros(),
          recvClockGeneration: api.strictGeneration,
          recvClockBackend: _RecordingApi.strictBackend,
        ),
      ];
      await ntsGetTimeStrict(spec: spec, context: ctx, verificationTime: floor);
      expect(api.lastWarmVerificationTime, expectedFfiFloor);
      expect(api.lastQueryVerificationTime, expectedFfiFloor);

      api.reset();
      api.nextWarm = _ffiWarm(2);
      api.queryScript = [
        () => _ffiSample(
          recvBoottimeMicros: api.crateApiNtsNtsBoottimeMicros(),
          recvClockGeneration: api.strictGeneration,
          recvClockBackend: _RecordingApi.strictBackend,
        ),
        () => _ffiSample(
          recvBoottimeMicros: api.crateApiNtsNtsBoottimeMicros(),
          recvClockGeneration: api.strictGeneration,
          recvClockBackend: _RecordingApi.strictBackend,
        ),
      ];
      await client.getTimeStrict(
        spec: spec,
        context: ctx,
        verificationTime: floor,
      );
      expect(api.lastClientWarmVerificationTime, expectedFfiFloor);
      expect(api.lastClientQueryVerificationTime, expectedFfiFloor);
    });

    test('warm and burst draw down one shared total budget', () async {
      api.nextWarm = _ffiWarm(8);
      await ntsGetTime(spec: spec);
      // The warm gets the remaining balance (the whole 8000ms budget
      // minus the ceilinged pre-warm overhead); each query gets only
      // what is left, so no forwarded deadline may exceed its
      // predecessor.
      final warmTimeout = api.lastWarmTimeoutMs!;
      expect(warmTimeout, inInclusiveRange(7900, 8000));
      expect(api.queryTimeouts, hasLength(8));
      var previous = warmTimeout;
      for (final t in api.queryTimeouts) {
        expect(t, lessThanOrEqualTo(previous));
        previous = t;
      }
    });

    test('individual burst failures are tolerated when at least one '
        'sample lands', () async {
      api.nextWarm = _ffiWarm(8);
      api.queryScript = [
        const ffi.NtsError.timeout(phase: ffi.TimeoutPhase.ntp),
        _ffiSample(utcUnixMicros: 5_000_000, roundTripMicros: 2000),
        const ffi.NtsError.network(message: 'eof'),
        for (var i = 0; i < 5; i++)
          const ffi.NtsError.timeout(phase: ffi.TimeoutPhase.ntp),
      ];
      final synced = await ntsGetTime(spec: spec);
      expect(synced.samplesUsed, 1);
      // Compensated sample plus a bounded anchor-lag advance for the
      // six failing queries that ran after it.
      expect(synced.utcUnixMicros, greaterThanOrEqualTo(5_000_000 + 1000));
      expect(synced.utcUnixMicros, lessThan(5_000_000 + 1000 + 1_000_000));
      expect(api.queryDispatches, 8);
    });

    test('an all-fail burst rethrows the last query error as its '
        'public twin', () async {
      api.nextWarm = _ffiWarm(8);
      api.queryScript = [
        const ffi.NtsError.network(message: 'first'),
        for (var i = 0; i < 6; i++)
          const ffi.NtsError.timeout(phase: ffi.TimeoutPhase.ntp),
        const ffi.NtsError.authentication(message: 'mac stripped'),
      ];
      await expectLater(
        ntsGetTime(spec: spec),
        throwsA(
          predicate<Object>(
            (e) =>
                e is NtsError &&
                e == const NtsError.authentication(message: 'mac stripped'),
          ),
        ),
      );
      expect(api.queryDispatches, 8);
    });

    // One set of rules serves four entry points, so every case below runs
    // on each of them.
    for (final (path, viaClient, strict) in [
      ('ntsGetTime', false, false),
      ('ntsGetTimeStrict', false, true),
      ('NtsClient.getTime', true, false),
      ('NtsClient.getTimeStrict', true, true),
    ]) {
      Future<({int samplesUsed, String? kissCode})> burst() async {
        final client = viaClient ? NtsClient() : null;
        if (strict) {
          final context = StrictClockContext.resolveForTesting();
          final time = client == null
              ? await ntsGetTimeStrict(spec: spec, context: context)
              : await client.getTimeStrict(spec: spec, context: context);
          return (samplesUsed: time.samplesUsed, kissCode: time.kissCode);
        }
        final time = client == null
            ? await ntsGetTime(spec: spec)
            : await client.getTime(spec: spec);
        return (samplesUsed: time.samplesUsed, kissCode: time.kissCode);
      }

      Future<int> samplesUsed() async => (await burst()).samplesUsed;

      // Stamped at return time so the strict path accepts it.
      ffi.NtsTimeSample sample({int rtt = 20_000, int dns = 0}) => _ffiSample(
        roundTripMicros: rtt,
        phaseTimings: _ffiPhaseTimings(dns: dns),
        recvBoottimeMicros: api.crateApiNtsNtsBoottimeMicros(),
        recvClockGeneration: api.strictGeneration,
      );

      // A query over a path that needs [exchange] to answer. Like the
      // native receive, it gives up only once its whole timeout is spent.
      ffi.NtsTimeSample answerAfter(
        Duration exchange, {
        ffi.NtsError otherwise = const ffi.NtsError.timeout(
          phase: ffi.TimeoutPhase.ntp,
        ),
      }) {
        final given = Duration(milliseconds: api.queryTimeouts.last);
        if (given < exchange) {
          api.suspendOffsetMicros += given.inMicroseconds;
          throw otherwise;
        }
        api.suspendOffsetMicros += exchange.inMicroseconds;
        return sample(rtt: exchange.inMicroseconds);
      }

      ffi.NtsTimeSample lost() => answerAfter(const Duration(days: 1));

      test('losing any one datagram costs one sample ($path)', () async {
        for (var gap = 0; gap < 8; gap++) {
          api.reset();
          api.nextWarm = _ffiWarm(8);
          api.queryScript = [
            for (var i = 0; i < 8; i++) i == gap ? lost : sample,
          ];
          final started = api.crateApiNtsNtsBoottimeMicros();
          expect(await samplesUsed(), 7, reason: 'lost #$gap');
          expect(api.queryTimeouts, hasLength(8), reason: 'lost #$gap');
          expect(
            api.crateApiNtsNtsBoottimeMicros() - started,
            lessThan(1_500_000),
            reason: 'lost #$gap',
          );
        }
      });

      test('a path slower than the first attempt still gets a sample '
          '($path)', () async {
        const slow = Duration(milliseconds: 3500);
        for (final otherwise in const [
          ffi.NtsError.timeout(phase: ffi.TimeoutPhase.ntp),
          // Junk arrived first, so the expired wait reports that instead.
          ffi.NtsError.ntpProtocol(message: 'packet too short'),
          // Malformed GCM-SIV wire nonce surfaces as non-refusal NtpProtocol.
          ffi.NtsError.ntpProtocol(
            message: 'AEAD: AEAD expects a 12-byte nonce, got 1',
          ),
        ]) {
          api.reset();
          api.nextWarm = _ffiWarm(8);
          api.queryScript = [
            for (var i = 0; i < 8; i++)
              () => answerAfter(slow, otherwise: otherwise),
          ];
          expect(await samplesUsed(), 1, reason: '$otherwise');
          // 1 s and 2 s are too short; the third attempt is long enough.
          expect(api.queryTimeouts.take(3), [1000, 2000, 4000]);
        }
      });

      test('a replacement handshake with slow KE DNS does not inflate UDP '
          'pacing before the first cache-hit sample ($path)', () async {
        const cutShort = ffi.NtsError.timeout(phase: ffi.TimeoutPhase.tls);
        api.reset();
        api.nextWarm = _ffiWarm(4);
        api.queryScript = [
          () {
            api.suspendOffsetMicros += 1_000_000;
            throw cutShort;
          },
          () {
            api.suspendOffsetMicros += 3_060_000;
            return _ffiSample(
              roundTripMicros: 20_000,
              phaseTimings: _ffiPhaseTimings(
                dns: 3_000_000,
                connect: 20_000,
                tls: 20_000,
              ),
              recvBoottimeMicros: api.crateApiNtsNtsBoottimeMicros(),
              recvClockGeneration: api.strictGeneration,
            );
          },
          lost,
          sample,
        ];
        expect(await samplesUsed(), 2);
        expect(api.queryTimeouts[0], 1000);
        expect(api.queryTimeouts[1], inInclusiveRange(6900, 7000));
        // Slow KE DNS must not turn the lost UDP query into a 6 s wait.
        expect(api.queryTimeouts[2], 1000);
        expect(api.queryTimeouts[3], 2000);
      });

      // Another caller of the same client can use up or drop the session
      // the warm-up installed. The next query then runs a handshake.
      test('a repeated handshake gets the whole balance, once '
          '($path)', () async {
        const handshake = Duration(milliseconds: 2500);
        for (final phase in [
          ffi.TimeoutPhase.dnsTimeout,
          ffi.TimeoutPhase.connect,
          ffi.TimeoutPhase.tls,
          ffi.TimeoutPhase.keRecordIo,
        ]) {
          final cutShort = ffi.NtsError.timeout(phase: phase);
          api.reset();
          api.nextWarm = _ffiWarm(4);
          api.queryScript = [
            sample,
            () => answerAfter(handshake, otherwise: cutShort),
            () => answerAfter(handshake, otherwise: cutShort),
            sample,
          ];
          expect(await samplesUsed(), 3, reason: '$phase');
          expect(api.queryTimeouts[1], 500, reason: '$phase');
          expect(api.queryTimeouts[2], inInclusiveRange(7400, 7500));
          expect(api.queryTimeouts[3], 500, reason: '$phase');
        }
      });

      test('a handshake timeout on the last burst iteration still gets its '
          'full-budget recovery ($path)', () async {
        const handshake = Duration(milliseconds: 2500);
        for (final phase in [
          ffi.TimeoutPhase.dnsTimeout,
          ffi.TimeoutPhase.connect,
          ffi.TimeoutPhase.tls,
          ffi.TimeoutPhase.keRecordIo,
        ]) {
          final cutShort = ffi.NtsError.timeout(phase: phase);
          // Single-cookie burst: recovery must not be dropped by the cap.
          api.reset();
          api.nextWarm = _ffiWarm(1);
          api.queryScript = [
            () => answerAfter(handshake, otherwise: cutShort),
            () => answerAfter(handshake, otherwise: cutShort),
          ];
          expect(await samplesUsed(), 1, reason: 'burst=1 $phase');
          expect(api.queryTimeouts[0], 1000, reason: 'burst=1 $phase');
          expect(api.queryTimeouts[1], inInclusiveRange(6900, 7000));

          // Multi-cookie burst failing on its final slot.
          api.reset();
          api.nextWarm = _ffiWarm(2);
          api.queryScript = [
            sample,
            () => answerAfter(handshake, otherwise: cutShort),
            () => answerAfter(handshake, otherwise: cutShort),
          ];
          expect(await samplesUsed(), 2, reason: 'burst=2 $phase');
          expect(api.queryTimeouts[1], 500, reason: 'burst=2 $phase');
          expect(api.queryTimeouts[2], inInclusiveRange(7400, 7500));

          // A failed recovery after the cap still stops after one try.
          api.reset();
          api.nextWarm = _ffiWarm(1);
          api.queryScript = [cutShort, cutShort, sample];
          await expectLater(samplesUsed(), throwsA(isA<NtsErrorTimeout>()));
          expect(api.queryTimeouts, hasLength(2), reason: 'cap $phase');
        }
      });

      test('a UDP rejection on the recovery attempt restores the steady-state '
          'limit ($path)', () async {
        const tls = ffi.NtsError.timeout(phase: ffi.TimeoutPhase.tls);
        const unsync = ffi.NtsError.ntpProtocol(
          message: 'server reports unsynchronized clock',
        );
        api.reset();
        api.nextWarm = _ffiWarm(5);
        api.queryScript = [
          sample,
          () {
            api.suspendOffsetMicros += 500_000;
            throw tls;
          },
          () {
            api.suspendOffsetMicros += 200_000;
            throw unsync;
          },
          lost,
          sample,
        ];
        expect(await samplesUsed(), 2);
        expect(api.queryTimeouts[1], 500);
        expect(api.queryTimeouts[2], inInclusiveRange(7400, 7500));
        // Restored to 500 ms so the lost datagram does not burn the budget.
        expect(api.queryTimeouts[3], 500);
        expect(api.queryTimeouts[4], 500);
      });

      test('a second failure that may be a handshake ends the burst '
          '($path)', () async {
        const tls = ffi.NtsError.timeout(phase: ffi.TimeoutPhase.tls);
        const dns = ffi.NtsError.timeout(phase: ffi.TimeoutPhase.dnsTimeout);
        const network = ffi.NtsError.network(message: 'refused');
        for (final (first, second) in [
          (tls, tls),
          (tls, network),
          (network, tls),
          (network, network),
          (dns, dns),
          (dns, network),
          (network, dns),
        ]) {
          api.reset();
          api.nextWarm = _ffiWarm(8);
          api.queryScript = [first, second, for (var i = 0; i < 6; i++) sample];
          await expectLater(samplesUsed(), throwsA(isA<NtsError>()));
          expect(api.queryTimeouts, hasLength(2), reason: '$first, $second');

          // A sample in between shows the session works again.
          api.reset();
          api.nextWarm = _ffiWarm(5);
          api.queryScript = [first, sample, second, sample, sample];
          expect(await samplesUsed(), 3, reason: '$first, $second');
        }
      });

      test('the handshake sets the first attempt, and the fastest exchange '
          'every later one ($path)', () async {
        Future<List<int>> attempts(
          ffi.PhaseTimings handshake,
          List<ffi.NtsTimeSample Function()> script,
        ) async {
          api.reset();
          api.nextWarm = _ffiWarm(script.length, phaseTimings: handshake);
          api.queryScript = script;
          await samplesUsed();
          return api.queryTimeouts;
        }

        // Twice the handshake's own round trip on a slow path.
        expect(
          await attempts(_ffiPhaseTimings(connect: 1_500_000, tls: 1_600_000), [
            sample,
          ]),
          [3000],
        );
        // A dead first address inflates only the connect time.
        expect(
          await attempts(_ffiPhaseTimings(connect: 4_000_000, tls: 30_000), [
            sample,
          ]),
          [1000],
        );
        // Afterwards the NTP host's lookup counts too, a slower sample does
        // not lengthen the limit, and a short round trip keeps the floor.
        expect(
          await attempts(_ffiPhaseTimings(), [
            () => sample(rtt: 400_000, dns: 300_000),
            () => sample(rtt: 900_000),
            sample,
            sample,
          ]),
          [1000, 1400, 1400, 500],
        );
      });

      test('a refusal ends the burst and is reported ($path)', () async {
        for (final code in ['RATE', 'DENY', 'RSTR', 'NTSN']) {
          final refusal = ffi.NtsError.ntpProtocol(
            message: 'kod',
            kissCode: code,
          );
          api.reset();
          api.nextWarm = _ffiWarm(8);
          api.queryScript = [refusal, for (var i = 0; i < 7; i++) sample];
          await expectLater(
            burst(),
            throwsA(
              isA<NtsErrorNtpProtocol>().having(
                (e) => e.kissCode,
                'kissCode',
                code,
              ),
            ),
          );
          expect(api.queryTimeouts, hasLength(1), reason: code);

          // Samples taken before the refusal are still good, and the
          // caller still learns that the server refused.
          api.reset();
          api.nextWarm = _ffiWarm(8);
          api.queryScript = [
            sample,
            sample,
            refusal,
            for (var i = 0; i < 5; i++) sample,
          ];
          expect(await burst(), (samplesUsed: 2, kissCode: code));
          expect(api.queryTimeouts, hasLength(3), reason: code);
        }
        api.reset();
        api.nextWarm = _ffiWarm(1);
        api.queryScript = [sample];
        expect(await burst(), (samplesUsed: 1, kissCode: null));
      });

      test('every error either ends the burst or costs one sample '
          '($path)', () async {
        // Thrown by the native side. A decode failure stands for the
        // variant that has no native counterpart.
        final failures = <Object>[
          const ffi.NtsError.invalidSpec('spec'),
          const ffi.NtsError.network(message: 'eof'),
          const ffi.NtsError.keProtocol(message: 'ke'),
          const ffi.NtsError.ntpProtocol(message: 'unsynchronized'),
          const ffi.NtsError.authentication(message: 'tag'),
          const ffi.NtsError.timeout(phase: ffi.TimeoutPhase.ntp),
          const ffi.NtsError.noCookies(),
          const ffi.NtsError.trustBackendUnavailable('roots'),
          const ffi.NtsError.internal('rng'),
          RangeError('decode'),
          ffi.NtsError.clockFault(
            stage: ffi.ClockFaultStage.receipt,
            fault: ffi.NtsClockFault.suspendedInFlight(
              boottimeMicros: PlatformInt64Util.from(2),
              monotonicMicros: PlatformInt64Util.from(1),
            ),
            generation: PlatformInt64Util.from(api.strictGeneration),
          ),
        ];
        final seen = <_ErrorKind>{};
        for (final failure in failures) {
          api.reset();
          api.nextWarm = _ffiWarm(1);
          api.queryScript = [failure];
          late final NtsError error;
          try {
            await burst();
            fail('$failure must surface when it is the only result');
          } on NtsError catch (e) {
            error = e;
          }
          final kind = _errorKind(error);
          seen.add(kind);

          api.reset();
          api.nextWarm = _ffiWarm(4);
          api.queryScript = [sample, failure, sample, sample];
          expect(
            await samplesUsed(),
            kind.endsBurst ? 1 : 3,
            reason: '$failure',
          );
        }
        // With the exhaustive switch in `_errorKind`, a new variant fails
        // to compile there and then fails here until it has a case above.
        expect(seen, _ErrorKind.values.toSet());
      });

      test('waiting for a bridge slot does not shorten the attempt '
          '($path)', () async {
        // Park every endpoint call so the test decides the order in which
        // they return: three fillers, the warm-up, then one queued query.
        final parked = <Completer<void>>[];
        api.asyncGate = () {
          final gate = Completer<void>();
          parked.add(gate);
          return gate.future;
        };
        // The gate is shared by the isolate: a failure here must not leave
        // its slots taken for the tests that follow.
        void release() {
          api.asyncGate = null;
          for (final gate in parked) {
            if (!gate.isCompleted) gate.complete();
          }
        }

        addTearDown(release);
        api.nextWarm = _ffiWarm(1);
        api.nextSample = sample();
        final fillers = [for (var i = 0; i < 3; i++) ntsQuery(spec: spec)];
        final used = samplesUsed();
        await pumpEventQueue();
        final queued = ntsQuery(spec: spec);
        await pumpEventQueue();
        expect(parked, hasLength(4));
        parked[3].complete(); // The warm-up returns; `queued` takes its slot.
        await pumpEventQueue();
        expect(parked, hasLength(5));
        api.suspendOffsetMicros += 1_500_000;
        api.queryScript = [sample];
        parked[4].complete(); // `queued` returns; the burst query dispatches.
        await pumpEventQueue();
        expect(api.queryTimeouts.last, 1000);
        release();
        expect(await used, 1);
        await Future.wait([...fillers, queued]);
      });
    }

    test('a warm failure propagates as-is and dispatches no '
        'queries', () async {
      api.nextThrow = const ffi.NtsError.timeout(phase: ffi.TimeoutPhase.tls);
      await expectLater(
        ntsGetTime(spec: spec),
        throwsA(
          predicate<Object>(
            (e) =>
                e is NtsError &&
                e == const NtsError.timeout(phase: TimeoutPhase.tls),
          ),
        ),
      );
      expect(api.queryDispatches, 0);
    });

    test('a budget spent before the handshake fails with timeout(ntp) '
        'and dispatches nothing', () async {
      api.nextWarm = _ffiWarm(8);
      // Suspend on the *second* boottime read — the one backing the
      // pre-warm `remaining()`. The first read anchors `startMicros`,
      // so the whole 8s budget is consumed between the two, with no
      // suspension point in between for a test to hook otherwise.
      var reads = 0;
      api.onBoottimeRead = () {
        if (++reads == 2) api.suspendOffsetMicros += 8_000_000;
      };
      await expectLater(
        ntsGetTime(spec: spec),
        throwsA(
          isA<NtsErrorTimeout>()
              .having((e) => e.phase, 'phase', TimeoutPhase.ntp)
              .having((e) => e.trustBackend, 'trustBackend', isNull),
        ),
      );
      // The point of the fix: no dispatch at all. Rounding the dead
      // balance up to 1ms would have run a handshake here, and a
      // successful one would have replaced the cached session.
      expect(api.lastWarmTimeoutMs, isNull);
      expect(api.lastClientWarmTimeoutMs, isNull);
      expect(api.queryDispatches, 0);
    });

    test('a zero-cookie handshake fails with noCookies before any '
        'query', () async {
      api.nextWarm = _ffiWarm(0, trustBackend: ffi.TrustBackend.custom);
      await expectLater(
        ntsGetTime(spec: spec),
        throwsA(
          isA<NtsErrorNoCookies>().having(
            (e) => e.trustBackend,
            'trustBackend',
            TrustBackend.custom,
          ),
        ),
      );
      expect(api.queryDispatches, 0);
    });

    test('a pre-epoch verificationTime is rejected before any FFI '
        'dispatch on all getTime entry points', () async {
      final client = NtsClient();
      final ctx = StrictClockContext.resolveForTesting();
      final preEpochExact = VerificationTime.exact(
        DateTime.fromMillisecondsSinceEpoch(-1, isUtc: true),
      );
      final preEpochFloor = VerificationTime.atLeast(
        DateTime.fromMillisecondsSinceEpoch(-1, isUtc: true),
      );
      for (final mint in <Future<Object?> Function()>[
        () => ntsGetTime(spec: spec, verificationTime: preEpochExact),
        () => client.getTime(spec: spec, verificationTime: preEpochExact),
        () => ntsGetTime(spec: spec, verificationTime: preEpochFloor),
        () => client.getTime(spec: spec, verificationTime: preEpochFloor),
        () => ntsGetTimeStrict(
          spec: spec,
          context: ctx,
          verificationTime: preEpochFloor,
        ),
        () => client.getTimeStrict(
          spec: spec,
          context: ctx,
          verificationTime: preEpochFloor,
        ),
      ]) {
        await expectLater(
          mint(),
          throwsA(
            isA<NtsErrorInvalidSpec>().having(
              (e) => e.message,
              'message',
              contains('verificationTime'),
            ),
          ),
        );
      }
      expect(api.lastWarmTimeoutMs, isNull);
      expect(api.lastClientWarmTimeoutMs, isNull);
      expect(api.queryDispatches, 0);
    });

    test('an invalid spec is rejected before any FFI dispatch', () async {
      await expectLater(
        ntsGetTime(spec: const NtsServerSpec(host: 'time.example', port: 0)),
        throwsA(
          isA<NtsErrorInvalidSpec>().having(
            (e) => e.message,
            'message',
            contains('port'),
          ),
        ),
      );
      expect(api.lastWarmTimeoutMs, isNull);
      expect(api.queryDispatches, 0);
    });

    test('NtsClient.getTime routes through the client endpoints and '
        'leaves the default client untouched', () async {
      api.nextWarm = _ffiWarm(8);
      final client = NtsClient();
      final synced = await client.getTime(spec: spec);
      expect(synced.samplesUsed, 8);
      expect(api.lastClientWarmThat, isNotNull);
      expect(api.lastClientQueryThat, same(api.lastClientWarmThat));
      // Top-level endpoints never fired.
      expect(api.lastWarmTimeoutMs, isNull);
      expect(api.lastQueryTimeoutMs, isNull);
    });

    test('the default trust policy keeps ntsGetTime on the singleton '
        'path without constructing any client', () async {
      api.nextWarm = _ffiWarm(2);
      await ntsGetTime(spec: spec, trustMode: TrustMode.platformWithFallback);
      expect(api.clientNewCalls, 0);
      expect(api.clientWithTrustModeCalls, 0);
      // The top-level endpoints served the call.
      expect(api.lastWarmTimeoutMs, isNotNull);
      expect(api.lastClientWarmTimeoutMs, isNull);
    });

    test('a non-default trustMode routes ntsGetTime through a '
        'call-scoped client and disposes it', () async {
      api.nextWarm = _ffiWarm(2);
      final synced = await ntsGetTime(
        spec: spec,
        trustMode: TrustMode.platformOnly,
      );
      expect(synced.samplesUsed, 2);
      expect(api.clientWithTrustModeCalls, 1);
      expect(
        api.lastClientWithTrustModeMode,
        const ffi.TrustMode.platformOnly(),
      );
      // The whole warm+burst ran against the call-scoped client; the
      // singleton endpoints never fired.
      expect(api.lastClientWarmThat, isNotNull);
      expect(api.lastClientQueryThat, same(api.lastClientWarmThat));
      expect(api.lastWarmTimeoutMs, isNull);
      expect(api.lastQueryTimeoutMs, isNull);
      // The native handle was released eagerly, not left to the GC
      // finalizer.
      expect(api.lastClientWarmThat!.isDisposed, isTrue);
    });

    test('TrustMode.custom round-trips the caller-supplied roots '
        'through ntsGetTime', () async {
      api.nextWarm = _ffiWarm(1);
      final roots = [1, 2, 3];
      await ntsGetTime(
        spec: spec,
        trustMode: TrustMode.custom,
        customRoots: roots,
      );
      expect(api.clientWithTrustModeCalls, 1);
      // Snapshot taken during the call: the wrapper wipes the copy it
      // owns once the encode has consumed it, so the live payload reads
      // as zeros afterwards. The caller's list is untouched.
      expect(api.lastClientWithTrustModeRootsAtCall, Uint8List.fromList(roots));
      expect(api.lastClientWithTrustModeMode, isA<ffi.TrustMode_Custom>());
      expect(roots, [1, 2, 3]);
    });

    test('ntsGetTime rejects a mismatched trustMode/customRoots pair '
        'before any FFI dispatch', () async {
      await expectLater(
        ntsGetTime(
          spec: spec,
          trustMode: TrustMode.platformOnly,
          customRoots: [1, 2, 3],
        ),
        throwsA(
          isA<NtsErrorInvalidSpec>().having(
            (e) => e.message,
            'message',
            contains('customRoots can only be set when trustMode is'),
          ),
        ),
      );
      for (final roots in const [null, <int>[]]) {
        await expectLater(
          ntsGetTime(
            spec: spec,
            trustMode: TrustMode.custom,
            customRoots: roots,
          ),
          throwsA(
            isA<NtsErrorInvalidSpec>().having(
              (e) => e.message,
              'message',
              contains('customRoots must be provided and non-empty'),
            ),
          ),
        );
      }
      expect(api.clientWithTrustModeCalls, 0);
      expect(api.lastWarmTimeoutMs, isNull);
      expect(api.lastClientWarmTimeoutMs, isNull);
      expect(api.queryDispatches, 0);
    });

    test('the call-scoped client is disposed even when the warm '
        'fails', () async {
      api.nextThrow = const ffi.NtsError.timeout(phase: ffi.TimeoutPhase.tls);
      await expectLater(
        ntsGetTime(spec: spec, trustMode: TrustMode.bundledOnly),
        throwsA(isA<NtsError>()),
      );
      expect(api.clientWithTrustModeCalls, 1);
      expect(api.lastClientWarmThat!.isDisposed, isTrue);
      expect(api.queryDispatches, 0);
    });
  });

  group('NtsSyncedTime model', () {
    test('NtsSyncedTime projects utcNow via its monotonic anchor', () async {
      final synced = NtsSyncedTime(
        utcUnixMicros: 1_700_000_000_000_000,
        roundTripMicros: 4000,
        samplesUsed: 2,
        trustBackend: TrustBackend.platform,
      );
      final first = synced.utcNow;
      expect(first.isUtc, isTrue);
      expect(
        first.microsecondsSinceEpoch,
        greaterThanOrEqualTo(1_700_000_000_000_000),
      );
      await Future<void>.delayed(const Duration(milliseconds: 20));
      final second = synced.utcNow;
      // Monotonic projection: time moved forward by at least the
      // sleep (modulo timer slop, hence the loose lower bound).
      expect(second.isAfter(first), isTrue);
      expect(synced.elapsedSinceSync, greaterThan(Duration.zero));
    });

    test('NtsSyncedTime projection keeps counting across simulated '
        'suspend', () {
      final synced = NtsSyncedTime(
        utcUnixMicros: 1_700_000_000_000_000,
        roundTripMicros: 4000,
        samplesUsed: 2,
        trustBackend: TrustBackend.platform,
      );
      final before = synced.utcNow;
      // Simulate 5 minutes of device deep sleep: the boottime source
      // jumps forward while no Dart timers ran. Also guards the
      // MonotonicClock singleton's source resolution: if instance had
      // been first accessed before initMock, it would be locked onto
      // the Stopwatch fallback and this knob would have no effect.
      api.suspendOffsetMicros += const Duration(minutes: 5).inMicroseconds;
      final after = synced.utcNow;
      expect(
        after.difference(before),
        greaterThanOrEqualTo(const Duration(minutes: 5)),
      );
      expect(
        synced.elapsedSinceSync,
        greaterThanOrEqualTo(const Duration(minutes: 5)),
      );
    });

    test('MonotonicClock construction before bridge init throws '
        'StateError naming NtsBridge.ensureInitialized', () {
      // `initMock` ran in setUpAll, so temporarily reset the FRB
      // entrypoint state to reproduce an uninitialized process. The
      // `NtsBridge` latch is reset alongside it: the two must be
      // cleared together or the wrapper and the entrypoint disagree
      // about what is installed. Only direct construction is
      // exercised: the shared `MonotonicClock.instance` lazy static
      // resolved earlier in this suite and is untouched by the reset.
      NtsRustLib.instance.resetState();
      NtsBridge.debugReset();
      try {
        expect(
          MonotonicClock.new,
          throwsA(
            isA<StateError>().having(
              (e) => e.message,
              'message',
              contains('NtsBridge.ensureInitialized'),
            ),
          ),
        );
      } finally {
        NtsRustLib.initMock(api: api);
      }
    });

    test('MonotonicClock constructed after initMock with a boottime '
        'stub uses the sleep-aware source', () {
      final clock = MonotonicClock();
      final before = clock.nowMicros();
      api.suspendOffsetMicros += const Duration(minutes: 1).inMicroseconds;
      expect(
        clock.elapsedSince(before),
        greaterThanOrEqualTo(const Duration(minutes: 1)),
      );
    });

    test('MonotonicClock with the real generated bridge dispatches '
        'directly with no Stopwatch fallback', () {
      // Install the actual generated `NtsRustLibApiImpl`, backed by
      // the test process itself, which does not export the Rust
      // symbols (FRB resolves them lazily, so construction is safe).
      // This exercises the real-bridge arm of `_resolveSource` and
      // proves the structural gate: a clock-read failure propagates
      // instead of silently switching to a suspend-frozen Stopwatch.
      final lib = ExternalLibrary.process(iKnowHowToUseIt: true);
      final binding = GeneralizedFrbRustBinding(lib);
      final handler = BaseHandler();
      final realApi = NtsRustLibApiImpl(
        handler: handler,
        wire: NtsRustLibWire.fromExternalLibrary(lib),
        generalizedFrbRustBinding: binding,
        portManager: PortManager(binding, handler),
      );
      NtsRustLib.instance.resetState();
      NtsBridge.debugReset();
      try {
        NtsRustLib.initMock(api: realApi);
        // The generated implementation reads as native, which is the
        // arm under test.
        expect(NtsBridge.state, NtsBridgeState.native);
        final clock = MonotonicClock();
        // Direct dispatch resolved with no probe: the read reaches
        // the FFI dispatcher, whose symbol is absent from this test
        // process, and the lookup failure surfaces loudly.
        expect(clock.nowMicros, throwsA(anything));
      } finally {
        NtsRustLib.instance.resetState();
        NtsBridge.debugReset();
        NtsRustLib.initMock(api: api);
      }
    });

    test('the generated FFI implementation satisfies the BaseApiImpl '
        'gate that hand-supplied APIs do not', () {
      // `MonotonicClock._resolveSource` discriminates real bridge from
      // mock on `api is BaseApiImpl` — FRB runtime code, rather than
      // the codegen-named `NtsRustLibApiImpl` whose identifier follows
      // `dart_entrypoint_class_name`. That indirection only holds
      // while the generated implementation still derives from
      // `BaseApiImpl`, so pin both arms here: an FRB upgrade that
      // reshaped the hierarchy would otherwise flip the clock to its
      // suspend-frozen fallback with no test failure.
      final lib = ExternalLibrary.process(iKnowHowToUseIt: true);
      final binding = GeneralizedFrbRustBinding(lib);
      final handler = BaseHandler();
      final realApi = NtsRustLibApiImpl(
        handler: handler,
        wire: NtsRustLibWire.fromExternalLibrary(lib),
        generalizedFrbRustBinding: binding,
        portManager: PortManager(binding, handler),
      );
      expect(realApi, isA<BaseApiImpl>());
      // The suite's own fake implements the API interface directly and
      // extends nothing, which is the shape every hand-supplied mock
      // takes; it must land on the probe-and-fall-back arm.
      expect(api, isNot(isA<BaseApiImpl>()));
    });

    group('NtsBridge', () {
      // Every case here resets the FRB entrypoint, so each restores
      // the suite's shared mock afterwards. `debugReset` is paired
      // with `resetState` throughout: the latch and the entrypoint
      // must agree about what is installed.
      tearDown(() {
        if (NtsBridge.state == NtsBridgeState.uninitialized) {
          NtsRustLib.initMock(api: api);
        }
        // Cases that latch a retained failure must not leak it into the
        // next one; the entrypoint is back to the shared mock, so the
        // latch has to agree.
        NtsBridge.debugReset();
      });

      test('state reports the installed mock', () {
        expect(NtsBridge.state, NtsBridgeState.mock);
      });

      test('state reports uninitialized before anything is installed', () {
        NtsRustLib.instance.resetState();
        NtsBridge.debugReset();
        expect(NtsBridge.state, NtsBridgeState.uninitialized);
      });

      test('ensureInitialized is a no-op over an installed mock', () async {
        // The bridge is already initialized, so this must complete
        // without reaching `NtsRustLib.init()` -- which would throw a
        // StateError, and which has no dylib to load in this process.
        await expectLater(NtsBridge.ensureInitialized(), completes);
        expect(NtsBridge.state, NtsBridgeState.mock);
      });

      test('ensureInitialized latches, so concurrent callers share one '
          'attempt', () async {
        NtsRustLib.instance.resetState();
        NtsBridge.debugReset();
        // Both calls fail (see `_failingLibrary`) -- but the point is
        // that they fail *identically*, from one shared attempt. A
        // hand-written `if (!initialized)` guard races here instead:
        // FRB assigns its state only after awaiting the library load,
        // so both callers enter and the second throws 'Should not
        // initialize flutter_rust_bridge twice'.
        final first = NtsBridge.ensureInitialized(
          externalLibrary: _failingLibrary(),
        );
        final second = NtsBridge.ensureInitialized(
          externalLibrary: _failingLibrary(),
        );
        expect(second, same(first));
        final firstError = await first.then<Object?>(
          (_) => null,
          onError: (Object e) => e,
        );
        final secondError = await second.then<Object?>(
          (_) => null,
          onError: (Object e) => e,
        );
        expect(firstError, isNotNull);
        expect(secondError, same(firstError));
      });

      test('a failed attempt that installed nothing can be retried', () async {
        NtsRustLib.instance.resetState();
        NtsBridge.debugReset();
        final first = NtsBridge.ensureInitialized(
          externalLibrary: _failingLibrary(),
        );
        await expectLater(first, throwsA(anything));
        // Nothing was installed, so the latch was dropped and a later
        // caller gets a fresh attempt rather than a cached failure.
        expect(NtsBridge.state, NtsBridgeState.uninitialized);
        final second = NtsBridge.ensureInitialized(
          externalLibrary: _failingLibrary(),
        );
        // Identity is the assertion that distinguishes a retry from a
        // replay: awaiting a cached failed future would also satisfy
        // `throwsA`, so it alone cannot tell the two apart.
        expect(second, isNot(same(first)));
        await expectLater(second, throwsA(anything));
      });

      test('a failed attempt that left the bridge native is replayed, '
          'not retried', () async {
        NtsRustLib.instance.resetState();
        NtsBridge.debugReset();
        // The real shape of this case is `executeRustInitializers()`
        // throwing: `initImpl` assigns the entrypoint state before
        // awaiting it, so the bridge is installed but half-built and
        // `NtsRustLib.init()` can never succeed again. No hook reaches
        // those initializers from here, so the same ordering is staged
        // instead -- the attempt is started, and state is installed
        // before its failure surfaces. The staged API must be the
        // *generated* one, since that is the only state an attempt of
        // this method could have installed itself.
        //
        // The staging route -- a concurrent `initMock()` supplying that
        // generated API -- is one `ensureInitialized` documents as
        // unsupported, precisely because it is indistinguishable from a
        // self-owned install. That indistinguishability is what makes
        // it usable here as a stand-in for the real ordering.
        final lib = ExternalLibrary.process(iKnowHowToUseIt: true);
        final binding = GeneralizedFrbRustBinding(lib);
        final handler = BaseHandler();
        final realApi = NtsRustLibApiImpl(
          handler: handler,
          wire: NtsRustLibWire.fromExternalLibrary(lib),
          generalizedFrbRustBinding: binding,
          portManager: PortManager(binding, handler),
        );
        try {
          final attempt = NtsBridge.ensureInitialized(
            externalLibrary: _failingLibrary(),
          );
          NtsRustLib.initMock(api: realApi);
          final error = await attempt.then<Object?>(
            (_) => null,
            onError: (Object e) => e,
          );
          expect(error, isNotNull);
          expect(NtsBridge.state, NtsBridgeState.native);
          // The latch was kept, so a later caller replays that error
          // rather than reporting success off the installed state or
          // starting a second attempt.
          final replayed = NtsBridge.ensureInitialized().then<Object?>(
            (_) => null,
            onError: (Object e) => e,
          );
          expect(await replayed, same(error));
        } finally {
          NtsRustLib.instance.resetState();
          NtsBridge.debugReset();
          NtsRustLib.initMock(api: api);
        }
      });

      test('a failed attempt does not shadow a concurrent initMock', () async {
        NtsRustLib.instance.resetState();
        NtsBridge.debugReset();
        // Same staging as the replay case, but the state installed
        // mid-attempt is a hand-written double, which this method could
        // never have installed itself: it forwards no `api:`. So the
        // failure is this attempt's own, the mock is an independent
        // initialization that succeeded, and retaining the error would
        // make every later caller fail over a usable bridge.
        final attempt = NtsBridge.ensureInitialized(
          externalLibrary: _failingLibrary(),
        );
        NtsRustLib.initMock(api: api);
        await expectLater(attempt, throwsA(anything));
        expect(NtsBridge.state, NtsBridgeState.mock);
        // The latch was dropped, so a later caller sees the installed
        // mock and completes rather than replaying the stale error.
        await expectLater(NtsBridge.ensureInitialized(), completes);
        expect(NtsBridge.state, NtsBridgeState.mock);
      });

      test('dispose is a no-op when the bridge was never initialized', () {
        NtsRustLib.instance.resetState();
        NtsBridge.debugReset();
        // The raw entrypoint no-ops here as of FRB 2.13.0; through
        // 2.12.0 it dereferenced the state unconditionally and threw,
        // which is what the wrapper's early return used to shield
        // callers from. Both are asserted so a future upgrade that
        // restores the throw is caught here rather than by a consumer.
        expect(NtsRustLib.dispose, returnsNormally);
        expect(NtsBridge.dispose, returnsNormally);
        expect(NtsBridge.state, NtsBridgeState.uninitialized);
      });

      test('dispose over an installed mock de-initializes the bridge', () {
        expect(NtsBridge.state, NtsBridgeState.mock);
        // FRB clears the entrypoint state as it disposes, so disposal
        // is de-initialization and the latch has to be dropped with it
        // -- otherwise a later `ensureInitialized` reports success over
        // a bridge holding nothing.
        expect(NtsBridge.dispose, returnsNormally);
        expect(NtsBridge.state, NtsBridgeState.uninitialized);
      });

      test('dispose drops the latch, so a later ensureInitialized runs a '
          'fresh attempt', () async {
        // Latch a completed attempt over the installed mock.
        await expectLater(NtsBridge.ensureInitialized(), completes);
        NtsBridge.dispose();
        expect(NtsBridge.state, NtsBridgeState.uninitialized);
        // Were the latch retained, this would hand back that completed
        // future and report success over a bridge holding nothing.
        await expectLater(
          NtsBridge.ensureInitialized(externalLibrary: _failingLibrary()),
          throwsA(anything),
        );
      });

      test('a raw NtsRustLib.dispose bypassing the wrapper strands no '
          'latch', () async {
        NtsRustLib.instance.resetState();
        NtsBridge.debugReset();
        NtsRustLib.initMock(api: api);
        // Latch a completed attempt, then de-initialize behind the
        // wrapper's back. `NtsRustLib` is exported, so this sequence is
        // reachable by consumers; before 2.13.0 it could not strand the
        // latch, because disposal kept the entrypoint state.
        await expectLater(NtsBridge.ensureInitialized(), completes);
        NtsRustLib.dispose();
        expect(NtsBridge.state, NtsBridgeState.uninitialized);
        // The stale latch has to be discarded rather than handed back:
        // returning it would report success over a bridge holding
        // nothing, which is what `dispose` drops the latch to avoid.
        await expectLater(
          NtsBridge.ensureInitialized(externalLibrary: _failingLibrary()),
          throwsA(anything),
        );
      });

      test('a raw NtsRustLib.dispose drops a latch retained to replay a '
          'failure', () async {
        NtsRustLib.instance.resetState();
        NtsBridge.debugReset();
        // Same staging as the replay case above: an attempt that fails
        // with the generated API installed keeps its latch, so later
        // callers replay the error. That is the only latch settled by
        // the completion callback rather than by the already-installed
        // short-circuit, so it is the one that covers the callback.
        final lib = ExternalLibrary.process(iKnowHowToUseIt: true);
        final binding = GeneralizedFrbRustBinding(lib);
        final handler = BaseHandler();
        final realApi = NtsRustLibApiImpl(
          handler: handler,
          wire: NtsRustLibWire.fromExternalLibrary(lib),
          generalizedFrbRustBinding: binding,
          portManager: PortManager(binding, handler),
        );
        try {
          final attempt = NtsBridge.ensureInitialized(
            externalLibrary: _failingLibrary(),
          );
          NtsRustLib.initMock(api: realApi);
          await expectLater(attempt, throwsA(anything));
          expect(NtsBridge.state, NtsBridgeState.native);
          // The state the replay was protecting is what disposal
          // removes, so the retained latch goes with it.
          NtsRustLib.dispose();
          expect(NtsBridge.state, NtsBridgeState.uninitialized);
          final next = NtsBridge.ensureInitialized(
            externalLibrary: _failingLibrary(),
          );
          // Identity again: a replayed failure would satisfy `throwsA`
          // just as a fresh failing attempt does.
          expect(next, isNot(same(attempt)));
          await expectLater(next, throwsA(anything));
        } finally {
          NtsRustLib.instance.resetState();
          NtsBridge.debugReset();
          NtsRustLib.initMock(api: api);
        }
      });
    });

    test('NtsSyncedTime toString carries the diagnostic fields', () {
      final synced = NtsSyncedTime(
        utcUnixMicros: 123,
        roundTripMicros: 456,
        samplesUsed: 2,
        trustBackend: TrustBackend.platformWithHybridFallback,
        offsetMicros: -78,
        jitterMicros: 9,
        errorBoundMicros: 1011,
      );
      expect(
        synced.toString(),
        allOf(
          contains('utcUnixMicros: 123'),
          contains('roundTripMicros: 456'),
          contains('samplesUsed: 2'),
          contains('trustBackend: platformWithHybridFallback'),
          contains('offsetMicros: -78'),
          contains('jitterMicros: 9'),
          contains('errorBoundMicros: 1011'),
        ),
      );
    });

    test('NtsSyncedTime statistics default to fixture-compatible '
        'values, with the error bound falling back to roundTrip/2', () {
      final synced = NtsSyncedTime(
        utcUnixMicros: 123,
        roundTripMicros: 456,
        samplesUsed: 1,
        trustBackend: TrustBackend.platform,
      );
      expect(synced.offsetMicros, 0);
      expect(synced.jitterMicros, 0);
      expect(synced.errorBoundMicros, 228);
      expect(synced.tlsKeyExchangeGroup, isNull);
      expect(synced.tlsCipherSuite, isNull);
      expect(synced.aeadId, isNull);
    });
  });

  group('strict clock (nts-flr8)', () {
    // Every context here is resolved through the shared mock, so it
    // carries `testInjected` provenance; the native arm is covered by
    // the real-bridge cases at the end of the group and by the Rust
    // unit tests. Cases that reset the entrypoint restore the mock.
    tearDown(() {
      if (NtsBridge.state == NtsBridgeState.uninitialized) {
        NtsRustLib.initMock(api: api);
      }
      NtsBridge.debugReset();
    });

    test('resolve() rejects the mock bridge with StrictClockMockOnly '
        'and never reads the clock', () {
      final before = api.strictReadCalls;
      expect(StrictClockContext.resolve, throwsA(isA<StrictClockMockOnly>()));
      expect(api.strictReadCalls, before);
    });

    test('resolve() rejects an uninitialized bridge before any FFI '
        'call', () {
      NtsRustLib.instance.resetState();
      NtsBridge.debugReset();
      final before = api.strictReadCalls;
      expect(
        StrictClockContext.resolve,
        throwsA(isA<StrictClockUninitialized>()),
      );
      expect(api.strictReadCalls, before);
    });

    test('resolveForTesting() refuses anything but a mock bridge', () {
      NtsRustLib.instance.resetState();
      NtsBridge.debugReset();
      expect(StrictClockContext.resolveForTesting, throwsStateError);
    });

    test('resolveForTesting() binds descriptor, generation and '
        'testInjected provenance from one descriptor call and one '
        'read', () {
      final reads = api.strictReadCalls;
      final descs = api.descriptorCalls;
      final ctx = StrictClockContext.resolveForTesting();
      expect(api.strictReadCalls, reads + 1);
      expect(api.descriptorCalls, descs + 1);
      expect(ctx.provenance, StrictClockProvenance.testInjected);
      expect(ctx.generation, api.strictGeneration);
      expect(
        ctx.descriptor,
        const ClockSourceDescriptor(
          backend: ClockBackend.appleContinuous,
          semanticsVersion: 1,
          conversionVersion: 1,
        ),
      );
      expect(ctx.isValid, isTrue);
      expect(ctx.invalidationReason, isNull);
    });

    test('now() returns a reading on the context descriptor and '
        'generation, and equal consecutive readings are valid', () {
      final ctx = StrictClockContext.resolveForTesting();
      // Pinned above the shared stopwatch timeline (which carries the
      // suspend offset accumulated by earlier tests) so the pin is
      // not itself a regression against the resolve-time reading.
      final pinned = api.crateApiNtsNtsBoottimeMicros() + 1_000_000;
      api.strictMicrosOverride = pinned;
      final a = ctx.now();
      api.strictMicrosOverride = pinned;
      final b = ctx.now();
      expect(a.micros, pinned);
      expect(b, a);
      expect(a.generation, ctx.generation);
      expect(a.descriptor, ctx.descriptor);
      expect(ctx.isValid, isTrue);
    });

    test('now() advances across simulated suspend', () {
      final ctx = StrictClockContext.resolveForTesting();
      final before = ctx.now();
      api.suspendOffsetMicros += const Duration(minutes: 3).inMicroseconds;
      expect(
        ctx.elapsedSince(before),
        greaterThanOrEqualTo(const Duration(minutes: 3)),
      );
    });

    test('a typed native fault fails that call and invalidates the '
        'context permanently', () {
      final ctx = StrictClockContext.resolveForTesting();
      api.nextStrictThrow = const ffi.NtsClockFault.syscallFailed(errno: 22);
      expect(
        ctx.now,
        throwsA(
          isA<StrictClockSourceFault>()
              .having((e) => e.kind, 'kind', SourceFaultKind.syscallFailed)
              .having((e) => e.errno, 'errno', 22),
        ),
      );
      expect(ctx.isValid, isFalse);
      expect(ctx.invalidationReason, StrictClockInvalidationReason.sourceFault);
      // The fault was one-shot; the mock would now succeed, but the
      // context must not: there is no repair short of re-resolution.
      final reads = api.strictReadCalls;
      expect(
        ctx.now,
        throwsA(
          isA<StrictClockInvalidated>().having(
            (e) => e.reason,
            'reason',
            StrictClockInvalidationReason.sourceFault,
          ),
        ),
      );
      expect(api.strictReadCalls, reads);
      expect(StrictClockContext.resolveForTesting().isValid, isTrue);
    });

    test('every NtsClockFault variant maps to its StrictClockError', () {
      final cases = <ffi.NtsClockFault, Matcher>{
        const ffi.NtsClockFault.unsupported(): isA<StrictClockUnsupported>(),
        const ffi.NtsClockFault.syscallFailed(
          errno: 22,
        ): isA<StrictClockSourceFault>()
            .having((e) => e.kind, 'kind', SourceFaultKind.syscallFailed)
            .having((e) => e.errno, 'errno', 22),
        const ffi.NtsClockFault.timebaseUnavailable(
          kernReturn: 5,
          numer: 0,
          denom: 1,
        ): isA<StrictClockSourceFault>().having(
          (e) => e.kind,
          'kind',
          SourceFaultKind.timebaseUnavailable,
        ),
        const ffi.NtsClockFault.invalidRaw(): isA<StrictClockSourceFault>()
            .having((e) => e.kind, 'kind', SourceFaultKind.invalidRaw),
        const ffi.NtsClockFault.conversionOverflow():
            isA<StrictClockSourceFault>().having(
              (e) => e.kind,
              'kind',
              SourceFaultKind.conversionOverflow,
            ),
        const ffi.NtsClockFault.regression(
          previous: 10,
          observed: 9,
        ): isA<StrictClockRegression>()
            .having((e) => e.previous, 'previous', 10)
            .having((e) => e.observed, 'observed', 9),
        const ffi.NtsClockFault.generationChanged(
          expected: 1,
          observed: 2,
        ): isA<StrictClockInvalidated>().having(
          (e) => e.reason,
          'reason',
          StrictClockInvalidationReason.nativeGeneration,
        ),
        // Never produced by the strict read export; a bridge that
        // returns it anyway is out of contract and the context fails
        // closed as for any other source fault.
        const ffi.NtsClockFault.suspendedInFlight(
          boottimeMicros: 5000000,
          monotonicMicros: 20000,
        ): isA<StrictClockSuspendedInFlight>()
            .having((e) => e.boottimeMicros, 'boottimeMicros', 5000000)
            .having((e) => e.monotonicMicros, 'monotonicMicros', 20000),
      };
      final seen = <_ClockFaultTag>{};
      for (final entry in cases.entries) {
        seen.add(_ClockFaultTag.of(entry.key));
        final ctx = StrictClockContext.resolveForTesting();
        api.nextStrictThrow = entry.key;
        expect(ctx.now, throwsA(entry.value), reason: '${entry.key}');
        expect(ctx.isValid, isFalse, reason: '${entry.key}');
      }
      // Every variant the exhaustive switch knows has a sample above.
      expect(seen, _ClockFaultTag.values.toSet());
    });

    test('a generationChanged fault names the context\'s own generation, '
        'not the live one the read began under', () {
      final ctx = StrictClockContext.resolveForTesting();
      // A context on generation g while the live generation has moved
      // on to g+1 and moves again mid-read: the FFI fault carries
      // `expected: g+1`, which is not this context's generation.
      api.nextStrictThrow = ffi.NtsClockFault.generationChanged(
        expected: PlatformInt64Util.from(ctx.generation + 1),
        observed: PlatformInt64Util.from(ctx.generation + 2),
      );
      expect(
        ctx.now,
        throwsA(
          isA<StrictClockInvalidated>()
              .having((e) => e.generation, 'generation', ctx.generation)
              .having(
                (e) => e.reason,
                'reason',
                StrictClockInvalidationReason.nativeGeneration,
              ),
        ),
      );
      expect(
        ctx.invalidationReason,
        StrictClockInvalidationReason.nativeGeneration,
      );
      // With no context yet bound, resolution reports the generation
      // the read began under — the only one there is.
      api.nextStrictThrow = ffi.NtsClockFault.generationChanged(
        expected: PlatformInt64Util.from(7),
        observed: PlatformInt64Util.from(8),
      );
      expect(
        StrictClockContext.resolveForTesting,
        throwsA(
          isA<StrictClockInvalidated>().having(
            (e) => e.generation,
            'generation',
            7,
          ),
        ),
      );
    });

    test('an untyped bridge failure is a bridge SourceFault, not a '
        'silent fallback', () {
      final ctx = StrictClockContext.resolveForTesting();
      api.nextStrictThrow = UnsupportedError('symbol missing');
      expect(
        ctx.now,
        throwsA(
          isA<StrictClockSourceFault>()
              .having((e) => e.kind, 'kind', SourceFaultKind.bridge)
              .having((e) => e.message, 'message', contains('symbol missing')),
        ),
      );
      expect(ctx.isValid, isFalse);
    });

    test('on a testInjected context, decoder-shaped throws from the double '
        'are bridge faults, not abiMismatch', () {
      // No generated decoder runs behind a hand-written mock, so a
      // `RangeError` / `UnimplementedError` there is an unstubbed or
      // deliberately failing double. Reporting it as abiMismatch would
      // send the reader to rebuild a native library that is not loaded.
      for (final failure in <Object>[
        RangeError.range(9, 0, 8, 'byteOffset'),
        UnimplementedError('unstubbed'),
      ]) {
        final ctx = StrictClockContext.resolveForTesting();
        api.nextStrictThrow = failure;
        expect(
          ctx.now,
          throwsA(
            isA<StrictClockSourceFault>()
                .having((e) => e.kind, 'kind', SourceFaultKind.bridge)
                .having((e) => e.errno, 'errno', isNull)
                .having(
                  (e) => e.message,
                  'message',
                  allOf(
                    isNot(contains('rebuild the native library')),
                    contains('$failure'),
                  ),
                ),
          ),
          reason: '$failure',
        );
        expect(ctx.isValid, isFalse, reason: '$failure');
        expect(
          ctx.invalidationReason,
          StrictClockInvalidationReason.sourceFault,
          reason: '$failure',
        );
        // Resolution goes through the same classifier.
        api.nextStrictThrow = failure;
        expect(
          StrictClockContext.resolveForTesting,
          throwsA(
            isA<StrictClockSourceFault>().having(
              (e) => e.kind,
              'kind',
              SourceFaultKind.bridge,
            ),
          ),
          reason: '$failure',
        );
      }
    });

    test('on a native context, an FRB decode failure is an abiMismatch '
        'SourceFault with rebuild guidance, not a clock-source fault', () {
      // The generated implementation reads as native; the subclass
      // stands in for its decoder throwing on a wire-layout
      // disagreement, the two shapes the query entry points classify
      // the same way. Anything else on the native arm stays `bridge`.
      final lib = ExternalLibrary.process(iKnowHowToUseIt: true);
      final binding = GeneralizedFrbRustBinding(lib);
      final handler = BaseHandler();
      final throwingApi = _ThrowingNativeApi(
        handler: handler,
        wire: NtsRustLibWire.fromExternalLibrary(lib),
        generalizedFrbRustBinding: binding,
        portManager: PortManager(binding, handler),
      );
      NtsRustLib.instance.resetState();
      NtsBridge.debugReset();
      try {
        NtsRustLib.initMock(api: throwingApi);
        expect(NtsBridge.state, NtsBridgeState.native);
        final cases = <Object, SourceFaultKind>{
          RangeError.range(9, 0, 8, 'byteOffset'): SourceFaultKind.abiMismatch,
          UnimplementedError('unknown discriminant'):
              SourceFaultKind.abiMismatch,
          ArgumentError('not from the decoder'): SourceFaultKind.bridge,
          StateError('not from the decoder'): SourceFaultKind.bridge,
        };
        for (final entry in cases.entries) {
          throwingApi.nextThrow = entry.key;
          expect(
            StrictClockContext.resolve,
            throwsA(
              isA<StrictClockSourceFault>()
                  .having((e) => e.kind, 'kind', entry.value)
                  .having((e) => e.errno, 'errno', isNull)
                  .having(
                    (e) => e.message,
                    'message',
                    allOf(
                      entry.value == SourceFaultKind.abiMismatch
                          ? contains('rebuild the native library')
                          : isNot(contains('rebuild the native library')),
                      contains('${entry.key}'),
                    ),
                  ),
            ),
            reason: '${entry.key}',
          );
        }
      } finally {
        NtsRustLib.instance.resetState();
        NtsBridge.debugReset();
        NtsRustLib.initMock(api: api);
      }
    });

    test('a reading below the previous one is a regression that also '
        'advances the native generation', () {
      final ctx = StrictClockContext.resolveForTesting();
      final high = api.crateApiNtsNtsBoottimeMicros() + 10_000_000;
      api.strictMicrosOverride = high;
      ctx.now();
      final invalidates = api.clockInvalidateCalls;
      api.strictMicrosOverride = high - 1;
      expect(
        ctx.now,
        throwsA(
          isA<StrictClockRegression>()
              .having((e) => e.previous, 'previous', high)
              .having((e) => e.observed, 'observed', high - 1),
        ),
      );
      expect(ctx.invalidationReason, StrictClockInvalidationReason.regression);
      expect(api.clockInvalidateCalls, invalidates + 1);
    });

    test('elapsedSince against a same-generation reading from another '
        'context that is ahead is a regression that invalidates the '
        'receiver and advances the native generation', () {
      // `now()` only guards against this context's own sequence, so a
      // fresh read here succeeds and the comparison against the
      // foreign reading is the only thing that can catch it.
      final receiver = StrictClockContext.resolveForTesting();
      final other = StrictClockContext.resolveForTesting();
      api.strictMicrosOverride =
          api.crateApiNtsNtsBoottimeMicros() + 10_000_000;
      final ahead = other.now();
      final invalidates = api.clockInvalidateCalls;
      final reads = api.strictReadCalls;
      expect(
        () => receiver.elapsedSince(ahead),
        throwsA(
          isA<StrictClockRegression>()
              .having((e) => e.previous, 'previous', ahead.micros)
              .having((e) => e.observed, 'observed', lessThan(ahead.micros)),
        ),
      );
      // The clock was read: this is the post-read branch, not the
      // argument check.
      expect(api.strictReadCalls, reads + 1);
      expect(receiver.isValid, isFalse);
      expect(
        receiver.invalidationReason,
        StrictClockInvalidationReason.regression,
      );
      expect(api.clockInvalidateCalls, invalidates + 1);
      // The generation advance reaches every context on it.
      expect(
        other.now,
        throwsA(
          isA<StrictClockInvalidated>().having(
            (e) => e.reason,
            'reason',
            StrictClockInvalidationReason.nativeGeneration,
          ),
        ),
      );
    });

    test('a native generation change observed on read invalidates '
        'the context', () {
      final ctx = StrictClockContext.resolveForTesting();
      // Another engine invalidated the clock: the mock's counter
      // moves without this context's involvement.
      api.crateApiNtsNtsClockInvalidate();
      expect(
        ctx.now,
        throwsA(
          isA<StrictClockInvalidated>()
              .having((e) => e.generation, 'generation', ctx.generation)
              .having(
                (e) => e.reason,
                'reason',
                StrictClockInvalidationReason.nativeGeneration,
              ),
        ),
      );
      expect(ctx.isValid, isFalse);
      final fresh = StrictClockContext.resolveForTesting();
      expect(fresh.generation, greaterThan(ctx.generation));
    });

    test('a retired context is refused before the source is read, so a '
        'faulting source is reported to it as nativeGeneration and does '
        'not advance the generation again', () {
      final stale = StrictClockContext.resolveForTesting();
      api.crateApiNtsNtsClockInvalidate();
      final live = StrictClockContext.resolveForTesting();
      // The source would fault on the next read; the retired context
      // must not be the one to take that read.
      api.nextStrictThrow = const ffi.NtsClockFault.syscallFailed(errno: 5);
      final generationBefore = api.strictGeneration;
      expect(
        stale.now,
        throwsA(
          isA<StrictClockInvalidated>()
              .having((e) => e.generation, 'generation', stale.generation)
              .having(
                (e) => e.reason,
                'reason',
                StrictClockInvalidationReason.nativeGeneration,
              ),
        ),
      );
      // Not a source fault, and the source was not consulted: the
      // scripted fault is still armed and the generation did not move.
      expect(api.nextStrictThrow, isNotNull);
      expect(api.strictGeneration, generationBefore);
      // The context bound to the live generation is unaffected by the
      // retired one's call; it is the one that meets the source fault.
      expect(live.isValid, isTrue);
      expect(
        live.now,
        throwsA(
          isA<StrictClockSourceFault>().having(
            (e) => e.kind,
            'kind',
            SourceFaultKind.syscallFailed,
          ),
        ),
      );
      expect(api.nextStrictThrow, isNull);
    });

    test('a successful reading stamped with a different generation is '
        'nativeGeneration, without a second native bump', () {
      // The typed `generationChanged` pre-check is the native side's
      // normal refusal; this pins the Dart-side guard behind it, for
      // a source that answers but from a generation other than the
      // bound one (a race with a process-wide invalidation that the
      // pre-check did not see). The reading must be discarded, not
      // returned under the retired generation.
      final ctx = StrictClockContext.resolveForTesting();
      final generationBefore = api.strictGeneration;
      final invalidatesBefore = api.clockInvalidateCalls;
      api.strictReadGenerationOverride = ctx.generation + 1;
      expect(
        ctx.now,
        throwsA(
          isA<StrictClockInvalidated>()
              .having((e) => e.generation, 'generation', ctx.generation)
              .having(
                (e) => e.reason,
                'reason',
                StrictClockInvalidationReason.nativeGeneration,
              ),
        ),
      );
      expect(ctx.isValid, isFalse);
      expect(
        ctx.invalidationReason,
        StrictClockInvalidationReason.nativeGeneration,
      );
      // A lifecycle observation, not a regression: the guard does not
      // bump the generation itself, and the override was consumed.
      expect(api.clockInvalidateCalls, invalidatesBefore);
      expect(api.strictGeneration, generationBefore);
      expect(api.strictReadGenerationOverride, isNull);
    });

    test('a read reporting a different backend is an unknown source', () {
      final ctx = StrictClockContext.resolveForTesting();
      api.strictReadBackendOverride = ffi.NtsClockBackend.linuxBoottime;
      expect(
        ctx.now,
        throwsA(
          isA<StrictClockUnknownSource>()
              .having(
                (e) => e.expected,
                'expected',
                ClockBackend.appleContinuous,
              )
              .having(
                (e) => e.observed,
                'observed',
                ClockBackend.linuxBoottime,
              ),
        ),
      );
      expect(
        ctx.invalidationReason,
        StrictClockInvalidationReason.unknownSource,
      );
    });

    test('resolution refuses to bind when the first read reports a '
        'backend other than the descriptor\'s', () {
      // Sibling of the post-resolution check above: the override is
      // armed before resolution, so the binding-time comparison is
      // the one that fires. Nothing is bound, so there is no context
      // to invalidate and the next resolution starts clean.
      api.strictReadBackendOverride = ffi.NtsClockBackend.linuxBoottime;
      final descriptors = api.descriptorCalls;
      final reads = api.strictReadCalls;
      final invalidates = api.clockInvalidateCalls;
      expect(
        StrictClockContext.resolveForTesting,
        throwsA(
          isA<StrictClockUnknownSource>()
              .having(
                (e) => e.expected,
                'expected',
                ClockBackend.appleContinuous,
              )
              .having(
                (e) => e.observed,
                'observed',
                ClockBackend.linuxBoottime,
              ),
        ),
      );
      expect(api.descriptorCalls, descriptors + 1);
      expect(api.strictReadCalls, reads + 1);
      expect(api.clockInvalidateCalls, invalidates);
      expect(StrictClockContext.resolveForTesting().isValid, isTrue);
    });

    test('elapsedSince rejects a reading from another generation '
        'without reading the clock', () {
      final ctx = StrictClockContext.resolveForTesting();
      final reading = ctx.now();
      api.crateApiNtsNtsClockInvalidate();
      final later = StrictClockContext.resolveForTesting();
      final reads = api.strictReadCalls;
      expect(
        () => later.elapsedSince(reading),
        throwsA(
          isA<StrictClockGenerationIncompatible>()
              .having((e) => e.expected, 'expected', later.generation)
              .having((e) => e.actual, 'actual', reading.generation)
              .having(
                (e) => e.message,
                'message',
                isNot(anyOf(contains('invalid'), contains('resolve'))),
              ),
        ),
      );
      expect(api.strictReadCalls, reads);
      // A cross-generation reading does not poison the context that
      // rejected it, in either direction: the older context handed the
      // newer reading stays valid too, and its own generation is not
      // declared dead by the rejection.
      expect(later.isValid, isTrue);
      final newer = later.now();
      expect(
        () => ctx.elapsedSince(newer),
        throwsA(
          isA<StrictClockGenerationIncompatible>()
              .having((e) => e.expected, 'expected', ctx.generation)
              .having((e) => e.actual, 'actual', newer.generation),
        ),
      );
      expect(ctx.isValid, isTrue);
    });

    test('elapsedSince rejects a same-generation reading from another '
        'coordinate without reading the clock', () {
      // Bind one context to a foreign coordinate: same backend (so
      // resolution's backend check passes) but a different semantics
      // version, which isCompatibleWith treats as a different clock.
      api.strictDescriptorOverride = const ffi.NtsClockDescriptor(
        backend: _RecordingApi.strictBackend,
        semanticsVersion: 2,
        conversionVersion: 1,
      );
      final foreign = StrictClockContext.resolveForTesting();
      final foreignReading = foreign.now();
      api.strictDescriptorOverride = null;
      final ctx = StrictClockContext.resolveForTesting();
      expect(foreignReading.generation, ctx.generation);
      expect(
        foreignReading.descriptor.isCompatibleWith(ctx.descriptor),
        isFalse,
      );
      final reads = api.strictReadCalls;
      expect(
        () => ctx.elapsedSince(foreignReading),
        throwsA(
          isA<StrictClockDescriptorIncompatible>()
              .having((e) => e.expected, 'expected', ctx.descriptor)
              .having((e) => e.actual, 'actual', foreignReading.descriptor),
        ),
      );
      expect(api.strictReadCalls, reads);
      expect(ctx.isValid, isTrue);
      expect(ctx.invalidationReason, isNull);
    });

    test('elapsedSince rejects a reading from an earlier bridge '
        'incarnation even when its generation and descriptor collide', () {
      // A reading outlives a bridge reinstall. The replacement double
      // is a fresh _RecordingApi whose counter is pinned to the old
      // reading's generation and which reports the same descriptor:
      // every number on the old reading matches the new context, only
      // the source differs.
      final stale = StrictClockContext.resolveForTesting().now();
      NtsBridge.dispose();
      final replacement = _RecordingApi()..strictGeneration = stale.generation;
      NtsRustLib.initMock(api: replacement);
      try {
        final ctx = StrictClockContext.resolveForTesting();
        expect(stale.generation, ctx.generation);
        expect(stale.descriptor, ctx.descriptor);
        expect(stale.provenance, ctx.provenance);
        expect(stale, isNot(ctx.now()));
        final reads = replacement.strictReadCalls;
        expect(
          () => ctx.elapsedSince(stale),
          throwsA(
            isA<StrictClockSourceIncompatible>()
                .having(
                  (e) => e.expected,
                  'expected',
                  StrictClockProvenance.testInjected,
                )
                .having(
                  (e) => e.actual,
                  'actual',
                  StrictClockProvenance.testInjected,
                ),
          ),
        );
        expect(replacement.strictReadCalls, reads);
        expect(ctx.isValid, isTrue);
        expect(ctx.invalidationReason, isNull);
      } finally {
        NtsRustLib.instance.resetState();
        NtsBridge.debugReset();
        NtsRustLib.initMock(api: api);
      }
    });

    test('an invalid context reports its stored reason from '
        'elapsedSince before examining the reading', () {
      api.strictDescriptorOverride = const ffi.NtsClockDescriptor(
        backend: _RecordingApi.strictBackend,
        semanticsVersion: 2,
        conversionVersion: 1,
      );
      final foreignReading = StrictClockContext.resolveForTesting().now();
      api.strictDescriptorOverride = null;
      final ctx = StrictClockContext.resolveForTesting();
      final own = ctx.now();
      api.crateApiNtsNtsClockInvalidate();
      final staleGeneration = StrictClockContext.resolveForTesting();
      ctx.invalidate();
      final staleReading = staleGeneration.now();
      final reads = api.strictReadCalls;
      // A foreign descriptor, a foreign generation and the context's
      // own reading all surface the terminal state, not an argument
      // error.
      for (final reading in [foreignReading, staleReading, own]) {
        final before = api.strictReadCalls;
        expect(
          () => ctx.elapsedSince(reading),
          throwsA(
            isA<StrictClockInvalidated>()
                .having((e) => e.generation, 'generation', ctx.generation)
                .having(
                  (e) => e.reason,
                  'reason',
                  StrictClockInvalidationReason.explicit,
                ),
          ),
        );
        expect(api.strictReadCalls, before);
      }
      expect(api.strictReadCalls, reads);
    });

    test('invalidate() is explicit, idempotent and terminal', () {
      final ctx = StrictClockContext.resolveForTesting();
      ctx.invalidate();
      ctx.invalidate();
      expect(ctx.invalidationReason, StrictClockInvalidationReason.explicit);
      expect(
        ctx.now,
        throwsA(
          isA<StrictClockInvalidated>().having(
            (e) => e.reason,
            'reason',
            StrictClockInvalidationReason.explicit,
          ),
        ),
      );
    });

    test('NtsBridge.dispose() invalidates every context resolved '
        'before it, and re-initialization does not revive them', () {
      final ctx = StrictClockContext.resolveForTesting();
      final invalidates = api.clockInvalidateCalls;
      NtsBridge.dispose();
      // The mock arm does not reach into the entrypoint: the double
      // may not stub the invalidate call, and the isolate epoch alone
      // is sufficient to fail this isolate's contexts closed.
      expect(api.clockInvalidateCalls, invalidates);
      NtsRustLib.initMock(api: api);
      expect(NtsBridge.state, NtsBridgeState.mock);
      expect(
        ctx.now,
        throwsA(
          isA<StrictClockInvalidated>().having(
            (e) => e.reason,
            'reason',
            StrictClockInvalidationReason.bridgeReset,
          ),
        ),
      );
      expect(ctx.isValid, isFalse);
      expect(StrictClockContext.resolveForTesting().isValid, isTrue);
    });

    test('NtsBridge.dispose() on a native bridge advances the native '
        'generation exactly once, while the entrypoint still dispatches', () {
      // The mock-arm test above pins that the double is left alone;
      // this pins the other arm, the one the process-wide guarantee
      // rests on: contexts in other isolates and engines fail closed
      // only because this isolate's disposal reaches the Rust counter,
      // and it can do that only while the dispatch still works.
      final lib = ExternalLibrary.process(iKnowHowToUseIt: true);
      final binding = GeneralizedFrbRustBinding(lib);
      final handler = BaseHandler();
      final spy = _InvalidateSpyNativeApi(
        handler: handler,
        wire: NtsRustLibWire.fromExternalLibrary(lib),
        generalizedFrbRustBinding: binding,
        portManager: PortManager(binding, handler),
      );
      NtsRustLib.instance.resetState();
      NtsBridge.debugReset();
      try {
        NtsRustLib.initMock(api: spy);
        expect(NtsBridge.state, NtsBridgeState.native);
        NtsBridge.dispose();
        expect(NtsBridge.state, NtsBridgeState.uninitialized);
        expect(spy.invalidateCallsWhileInstalled, [true]);
        // Disposing an already-disposed bridge is the documented
        // no-op, so it must not bump the counter a second time.
        NtsBridge.dispose();
        expect(spy.invalidateCallsWhileInstalled, [true]);
      } finally {
        NtsRustLib.instance.resetState();
        NtsBridge.debugReset();
        NtsRustLib.initMock(api: api);
      }
    });

    test('NtsBridge.dispose() on a native bridge propagates a failed '
        'native bump and leaves the entrypoint installed', () {
      // The process-wide guarantee is only as good as the bump that
      // carries it, so a dispatch failure must not be swallowed on the
      // way to teardown: the caller sees it, and the bridge is still
      // there to retry against rather than gone with other isolates
      // left on a generation nobody retired.
      final lib = ExternalLibrary.process(iKnowHowToUseIt: true);
      final binding = GeneralizedFrbRustBinding(lib);
      final handler = BaseHandler();
      final spy = _InvalidateSpyNativeApi(
        handler: handler,
        wire: NtsRustLibWire.fromExternalLibrary(lib),
        generalizedFrbRustBinding: binding,
        portManager: PortManager(binding, handler),
      );
      final failure = StateError('invalidate dispatch failed');
      NtsRustLib.instance.resetState();
      NtsBridge.debugReset();
      try {
        NtsRustLib.initMock(api: spy);
        expect(NtsBridge.state, NtsBridgeState.native);
        spy.invalidateThrow = failure;
        expect(NtsBridge.dispose, throwsA(same(failure)));
        // Not torn down: the entrypoint still holds the API and the
        // bridge still classifies it native.
        expect(NtsRustLib.instance.initialized, isTrue);
        expect(NtsBridge.state, NtsBridgeState.native);
        expect(spy.invalidateCallsWhileInstalled, [true]);
        // Once the dispatch works, the retry disposes normally.
        spy.invalidateThrow = null;
        NtsBridge.dispose();
        expect(NtsBridge.state, NtsBridgeState.uninitialized);
        expect(spy.invalidateCallsWhileInstalled, [true, true]);
      } finally {
        NtsRustLib.instance.resetState();
        NtsBridge.debugReset();
        NtsRustLib.initMock(api: api);
      }
    });

    test('a raw NtsRustLib.dispose() + initMock() that bypasses '
        'NtsBridge is still caught', () {
      final ctx = StrictClockContext.resolveForTesting();
      NtsRustLib.dispose();
      NtsRustLib.initMock(api: _RecordingApi());
      try {
        expect(
          ctx.now,
          throwsA(
            isA<StrictClockInvalidated>().having(
              (e) => e.reason,
              'reason',
              StrictClockInvalidationReason.bridgeReset,
            ),
          ),
        );
      } finally {
        NtsRustLib.instance.resetState();
        NtsBridge.debugReset();
        NtsRustLib.initMock(api: api);
      }
    });

    test('a late async completion holding a stale context fails closed '
        'instead of reading the re-initialized bridge', () async {
      final ctx = StrictClockContext.resolveForTesting();
      final anchor = ctx.now();
      // An operation captured `ctx` before the teardown and only
      // resumes after a fresh bridge is installed.
      final pending = Future<void>.delayed(Duration.zero).then((_) {
        return ctx.elapsedSince(anchor);
      });
      NtsBridge.dispose();
      NtsRustLib.initMock(api: api);
      final reads = api.strictReadCalls;
      await expectLater(
        pending,
        throwsA(
          isA<StrictClockInvalidated>().having(
            (e) => e.reason,
            'reason',
            StrictClockInvalidationReason.bridgeReset,
          ),
        ),
      );
      expect(api.strictReadCalls, reads);
    });

    test('debugReset() alone invalidates contexts on this isolate', () {
      final ctx = StrictClockContext.resolveForTesting();
      NtsBridge.debugReset();
      expect(
        ctx.now,
        throwsA(
          isA<StrictClockInvalidated>().having(
            (e) => e.reason,
            'reason',
            StrictClockInvalidationReason.bridgeReset,
          ),
        ),
      );
    });

    test('with the real generated bridge, resolve() takes the native '
        'arm and a dispatch failure surfaces as a StrictClockError', () {
      // Same construction as the MonotonicClock real-bridge case: the
      // generated implementation reads as native, but this test
      // process exports no Rust symbols, so the first FFI call fails.
      final lib = ExternalLibrary.process(iKnowHowToUseIt: true);
      final binding = GeneralizedFrbRustBinding(lib);
      final handler = BaseHandler();
      final realApi = NtsRustLibApiImpl(
        handler: handler,
        wire: NtsRustLibWire.fromExternalLibrary(lib),
        generalizedFrbRustBinding: binding,
        portManager: PortManager(binding, handler),
      );
      NtsRustLib.instance.resetState();
      NtsBridge.debugReset();
      try {
        NtsRustLib.initMock(api: realApi);
        expect(NtsBridge.state, NtsBridgeState.native);
        expect(StrictClockContext.resolveForTesting, throwsStateError);
        expect(
          StrictClockContext.resolve,
          throwsA(
            isA<StrictClockSourceFault>().having(
              (e) => e.kind,
              'kind',
              SourceFaultKind.bridge,
            ),
          ),
        );
      } finally {
        NtsRustLib.instance.resetState();
        NtsBridge.debugReset();
        NtsRustLib.initMock(api: api);
      }
    });

    test('ClockSourceDescriptor compatibility is backend + both '
        'versions, independent of package version', () {
      const a = ClockSourceDescriptor(
        backend: ClockBackend.linuxBoottime,
        semanticsVersion: 1,
        conversionVersion: 1,
      );
      const same = ClockSourceDescriptor(
        backend: ClockBackend.linuxBoottime,
        semanticsVersion: 1,
        conversionVersion: 1,
      );
      const otherBackend = ClockSourceDescriptor(
        backend: ClockBackend.appleContinuous,
        semanticsVersion: 1,
        conversionVersion: 1,
      );
      const otherSemantics = ClockSourceDescriptor(
        backend: ClockBackend.linuxBoottime,
        semanticsVersion: 2,
        conversionVersion: 1,
      );
      const otherConversion = ClockSourceDescriptor(
        backend: ClockBackend.linuxBoottime,
        semanticsVersion: 1,
        conversionVersion: 2,
      );
      expect(a.isCompatibleWith(same), isTrue);
      expect(a, same);
      expect(a.hashCode, same.hashCode);
      expect(a.isCompatibleWith(otherBackend), isFalse);
      expect(a.isCompatibleWith(otherSemantics), isFalse);
      expect(a.isCompatibleWith(otherConversion), isFalse);
      expect(
        a.toString(),
        'ClockSourceDescriptor(backend: linuxBoottime, '
        'semanticsVersion: 1, conversionVersion: 1)',
      );
    });

    test('StrictClockError subtypes render their message via '
        'toString and the hierarchy is exhaustively switchable', () {
      final errors = <StrictClockError>[
        const StrictClockUninitialized(),
        const StrictClockMockOnly(),
        const StrictClockUnsupported(),
        StrictClockSourceFault(kind: SourceFaultKind.invalidRaw, detail: 'd'),
        const StrictClockRegression(previous: 2, observed: 1),
        const StrictClockInvalidated(
          generation: 7,
          reason: StrictClockInvalidationReason.explicit,
        ),
        const StrictClockUnknownSource(
          expected: ClockBackend.linuxBoottime,
          observed: ClockBackend.appleContinuous,
        ),
        const StrictClockDescriptorIncompatible(
          expected: ClockSourceDescriptor(
            backend: ClockBackend.linuxBoottime,
            semanticsVersion: 1,
            conversionVersion: 1,
          ),
          actual: ClockSourceDescriptor(
            backend: ClockBackend.linuxBoottime,
            semanticsVersion: 2,
            conversionVersion: 1,
          ),
        ),
        const StrictClockGenerationIncompatible(expected: 3, actual: 4),
        const StrictClockSourceIncompatible(
          expected: StrictClockProvenance.native,
          actual: StrictClockProvenance.testInjected,
        ),
        const StrictClockSuspendedInFlight(
          boottimeMicros: 5_000_000,
          monotonicMicros: 20_000,
        ),
        const StrictClockMissingReceipt(),
        const StrictClockForeignReceipt(
          expectedGeneration: 3,
          observedGeneration: 2,
          expectedBackend: ClockBackend.linuxBoottime,
          observedBackend: ClockBackend.linuxBoottime,
        ),
        const StrictClockBootScopeUnavailable(
          reason: BootScopeUnavailableReason.providerNotApproved,
          providerId: 'example',
        ),
      ];
      final tags = <String>{};
      for (final e in errors) {
        expect(e, isA<Exception>());
        expect(e.toString(), contains(e.message));
        // Exhaustive: a new subtype fails to compile here.
        tags.add(switch (e) {
          StrictClockUninitialized() => 'uninitialized',
          StrictClockMockOnly() => 'mockOnly',
          StrictClockUnsupported() => 'unsupported',
          StrictClockSourceFault() => 'sourceFault',
          StrictClockRegression() => 'regression',
          StrictClockInvalidated() => 'invalidated',
          StrictClockUnknownSource() => 'unknownSource',
          StrictClockDescriptorIncompatible() => 'incompatible',
          StrictClockGenerationIncompatible() => 'generationIncompatible',
          StrictClockSourceIncompatible() => 'sourceIncompatible',
          StrictClockSuspendedInFlight() => 'suspendedInFlight',
          StrictClockMissingReceipt() => 'missingReceipt',
          StrictClockForeignReceipt() => 'foreignReceipt',
          StrictClockBootScopeUnavailable() => 'bootScopeUnavailable',
        });
      }
      // Two-sided: the switch forces an arm for every subtype, and this
      // forces a sample for every arm, so adding a subtype with its arm
      // but without exercising it fails here rather than passing.
      expect(tags, {
        'uninitialized',
        'mockOnly',
        'unsupported',
        'sourceFault',
        'regression',
        'invalidated',
        'unknownSource',
        'incompatible',
        'generationIncompatible',
        'sourceIncompatible',
        'suspendedInFlight',
        'missingReceipt',
        'foreignReceipt',
        'bootScopeUnavailable',
      });
    });

    test('StrictClockSourceFault carries errno exactly for syscallFailed, '
        'enforced at runtime', () {
      final ok = StrictClockSourceFault(
        kind: SourceFaultKind.syscallFailed,
        detail: 'd',
        errno: 22,
      );
      expect(ok.errno, 22);
      // ArgumentError, not an assert: the check holds with asserts off.
      expect(
        () => StrictClockSourceFault(
          kind: SourceFaultKind.syscallFailed,
          detail: 'd',
        ),
        throwsA(isA<ArgumentError>().having((e) => e.name, 'name', 'errno')),
      );
      for (final kind in SourceFaultKind.values) {
        if (kind == SourceFaultKind.syscallFailed) continue;
        expect(StrictClockSourceFault(kind: kind, detail: 'd').errno, isNull);
        expect(
          () => StrictClockSourceFault(kind: kind, detail: 'd', errno: 22),
          throwsA(isA<ArgumentError>().having((e) => e.name, 'name', 'errno')),
          reason: '${kind.name} must not carry an errno',
        );
      }
    });
  });

  group('same-boot boundary (nts-flr8.5)', () {
    // Hermetic evidence only. Every context here is `testInjected`, the
    // "second process" is the mock honouring a parked generation, and
    // the boot scope comes from a scripted provider under the hermetic
    // id that only a `testInjected` context accepts. What these cases
    // prove is the package's checks — ordering, bracketing, refusal
    // paths, exactness — not any platform's boot identity.
    const hermetic = kHermeticBootScopeProviderId;
    const utcMs = 1_700_000_000_000;
    const descriptor = ClockSourceDescriptor(
      backend: ClockBackend.appleContinuous,
      semanticsVersion: 1,
      conversionVersion: 1,
    );
    BootScope scope([int tag = 1]) =>
        BootScope(providerId: hermetic, token: [0xB0, 0x07, tag]);
    _ScriptedBootScopeProvider provider(List<BootScope?> responses) =>
        _ScriptedBootScopeProvider(hermetic, responses);

    // A scripted coordinate: every strict read returns `clock` until
    // the test advances it. `base` sits above the shared stopwatch
    // timeline (which carries the suspend offset accumulated by earlier
    // tests) and on a whole millisecond, so the fixture's ms-normalised
    // model reference is exact.
    late int base;
    late int clock;
    setUp(() {
      final now = api.crateApiNtsNtsBoottimeMicros();
      base = (now ~/ 1000 + 1) * 1000 + 10_000_000;
      clock = base;
      api.onStrictRead = () => api.strictMicrosOverride = clock;
    });

    StrictSyncedTime acquire(
      StrictClockContext ctx, {
      required int receiptMicros,
      required int anchorMicros,
    }) {
      clock = receiptMicros;
      final receipt = ctx.now();
      clock = anchorMicros;
      final anchor = ctx.now();
      return StrictSyncedTime(
        context: ctx,
        anchor: anchor,
        reference: receipt,
        utcUnixMicros: utcMs * 1000 + (anchorMicros - receiptMicros),
        roundTripMicros: 0,
        samplesUsed: 1,
        trustBackend: TrustBackend.platform,
      );
    }

    SameBootReference reference(int micros, {BootScope? under}) =>
        SameBootReference(
          referenceMicros: micros,
          descriptor: descriptor,
          scope: under ?? scope(),
        );

    Matcher refused(BootScopeUnavailableReason reason, {String? id}) => throwsA(
      isA<StrictClockBootScopeUnavailable>()
          .having((e) => e.reason, 'reason', reason)
          .having((e) => e.providerId, 'providerId', id ?? hermetic),
    );

    test('no boot-scope provider is approved, and the hermetic id is '
        'not an approval', () {
      expect(kApprovedBootScopeProviders, isEmpty);
      expect(
        kApprovedBootScopeProviders.map((p) => p.providerId),
        isNot(contains(hermetic)),
      );
      // Approval is by instance; a caller-built provider is not a
      // member whatever id it claims.
      expect(
        kApprovedBootScopeProviders.contains(provider([scope()])),
        isFalse,
      );
    });

    test('a reference outside the coordinate domain is rejected at '
        'construction, in every build mode', () {
      expect(
        () => SameBootReference(
          referenceMicros: -1,
          descriptor: descriptor,
          scope: scope(),
        ),
        throwsA(
          isA<ArgumentError>().having((e) => e.name, 'name', 'referenceMicros'),
        ),
      );
      expect(reference(0).referenceMicros, 0);
    });

    test('AC1: local strict reads keep working while every transfer '
        'refuses an unavailable scope', () async {
      final ctx = StrictClockContext.resolveForTesting();
      final time = acquire(
        ctx,
        receiptMicros: base + 10,
        anchorMicros: base + 20,
      );
      final absent = provider([null]);
      clock = base + 30;
      await expectLater(
        ctx.exportReference(time, provider: absent),
        refused(BootScopeUnavailableReason.unavailable),
      );
      await expectLater(
        ctx.bindReference(reference(base + 5), provider: absent),
        refused(BootScopeUnavailableReason.unavailable),
      );
      expect(absent.calls, 2);
      // The clock is fine: the refusal is a verdict on the transfer.
      expect(ctx.isValid, isTrue);
      expect(ctx.invalidationReason, isNull);
      clock = base + 40;
      expect(ctx.now().micros, base + 40);
      expect(time.utcNow().microsecondsSinceEpoch, utcMs * 1000 + 30);
    });

    test('AC1: an unapproved provider is refused before it is consulted, '
        'whatever token it would have offered', () async {
      final ctx = StrictClockContext.resolveForTesting();
      final time = acquire(
        ctx,
        receiptMicros: base + 10,
        anchorMicros: base + 20,
      );
      const candidate = 'android.settings.global.boot_count';
      final same = BootScope(providerId: candidate, token: [7]);
      final unapproved = _ScriptedBootScopeProvider(candidate, [same]);
      final reads = api.strictReadCalls;
      await expectLater(
        ctx.exportReference(time, provider: unapproved),
        refused(BootScopeUnavailableReason.providerNotApproved, id: candidate),
      );
      await expectLater(
        ctx.bindReference(
          reference(base + 5, under: same),
          provider: unapproved,
        ),
        refused(BootScopeUnavailableReason.providerNotApproved, id: candidate),
      );
      expect(unapproved.calls, 0);
      expect(api.strictReadCalls, reads);
      expect(ctx.isValid, isTrue);
    });

    test('AC1: the hermetic id is refused on a native context, so a test '
        'provider cannot label production portable', () async {
      final lib = ExternalLibrary.process(iKnowHowToUseIt: true);
      final binding = GeneralizedFrbRustBinding(lib);
      final handler = BaseHandler();
      final nativeApi = _ScriptedNativeApi(
        handler: handler,
        wire: NtsRustLibWire.fromExternalLibrary(lib),
        generalizedFrbRustBinding: binding,
        portManager: PortManager(binding, handler),
      );
      NtsRustLib.instance.resetState();
      NtsBridge.debugReset();
      try {
        NtsRustLib.initMock(api: nativeApi);
        expect(NtsBridge.state, NtsBridgeState.native);
        final ctx = StrictClockContext.resolve();
        expect(ctx.provenance, StrictClockProvenance.native);
        final present = provider([scope()]);
        await expectLater(
          ctx.bindReference(reference(nativeApi.micros - 1), provider: present),
          refused(BootScopeUnavailableReason.providerNotApproved),
        );
        expect(present.calls, 0);
        expect(ctx.isValid, isTrue);
      } finally {
        NtsRustLib.instance.resetState();
        NtsBridge.debugReset();
        NtsRustLib.initMock(api: api);
      }
    });

    test('AC2: a descriptor mismatch is rejected before the provider is '
        'consulted; no conversion is attempted', () async {
      final ctx = StrictClockContext.resolveForTesting();
      final present = provider([scope()]);
      final foreign = <ClockSourceDescriptor>[
        const ClockSourceDescriptor(
          backend: ClockBackend.linuxBoottime,
          semanticsVersion: 1,
          conversionVersion: 1,
        ),
        const ClockSourceDescriptor(
          backend: ClockBackend.appleContinuous,
          semanticsVersion: 2,
          conversionVersion: 1,
        ),
        const ClockSourceDescriptor(
          backend: ClockBackend.appleContinuous,
          semanticsVersion: 1,
          conversionVersion: 2,
        ),
      ];
      final reads = api.strictReadCalls;
      for (final d in foreign) {
        await expectLater(
          ctx.bindReference(
            SameBootReference(
              referenceMicros: base,
              descriptor: d,
              scope: scope(),
            ),
            provider: present,
          ),
          throwsA(
            isA<StrictClockDescriptorIncompatible>()
                .having((e) => e.expected, 'expected', descriptor)
                .having((e) => e.actual, 'actual', d),
          ),
          reason: '$d',
        );
      }
      expect(present.calls, 0);
      expect(api.strictReadCalls, reads);
      expect(ctx.isValid, isTrue);
    });

    test('AC2: a reference issued under another provider is refused '
        'before the provider is consulted', () async {
      final ctx = StrictClockContext.resolveForTesting();
      final present = provider([scope()]);
      final other = BootScope(providerId: 'other', token: [0xB0, 0x07, 1]);
      await expectLater(
        ctx.bindReference(reference(base, under: other), provider: present),
        refused(BootScopeUnavailableReason.providerMismatch),
      );
      expect(present.calls, 0);
    });

    test('AC2: a current scope other than the one the reference was '
        'exported under is refused before the clock is read', () async {
      final ctx = StrictClockContext.resolveForTesting();
      final elsewhere = provider([scope(2)]);
      final reads = api.strictReadCalls;
      await expectLater(
        ctx.bindReference(
          reference(base, under: scope(1)),
          provider: elsewhere,
        ),
        refused(BootScopeUnavailableReason.mismatch),
      );
      expect(elsewhere.calls, 1);
      expect(api.strictReadCalls, reads);
      expect(ctx.isValid, isTrue);
    });

    test('AC2: a scope that changes across the bracket refuses export '
        'and bind alike, and nothing is adopted', () async {
      final ctx = StrictClockContext.resolveForTesting();
      final time = acquire(
        ctx,
        receiptMicros: base + 10,
        anchorMicros: base + 20,
      );
      clock = base + 30;
      for (final script in [
        [scope(1), scope(2)],
        [scope(1), null],
      ]) {
        final changing = provider(script);
        await expectLater(
          ctx.exportReference(time, provider: changing),
          refused(BootScopeUnavailableReason.changed),
          reason: 'export $script',
        );
        expect(changing.calls, 2);
        final changingAgain = provider(script);
        await expectLater(
          ctx.bindReference(
            reference(base, under: scope(1)),
            provider: changingAgain,
          ),
          refused(BootScopeUnavailableReason.changed),
          reason: 'bind $script',
        );
        expect(changingAgain.calls, 2);
      }
      expect(ctx.isValid, isTrue);
    });

    test('AC2: an invalidated producer cannot export — explicitly, after '
        'a fault, or after a bridge reset — and the provider is never '
        'consulted', () async {
      final present = provider([scope()]);

      final explicit = StrictClockContext.resolveForTesting();
      final t1 = acquire(
        explicit,
        receiptMicros: base + 10,
        anchorMicros: base + 20,
      );
      explicit.invalidate();
      await expectLater(
        explicit.exportReference(t1, provider: present),
        throwsA(
          isA<StrictClockInvalidated>().having(
            (e) => e.reason,
            'reason',
            StrictClockInvalidationReason.explicit,
          ),
        ),
      );

      // Each context seeds its watermark from the clock at resolution,
      // so the readings step forward across the three sub-cases.
      final faulted = StrictClockContext.resolveForTesting();
      final t2 = acquire(
        faulted,
        receiptMicros: base + 30,
        anchorMicros: base + 40,
      );
      api.nextStrictThrow = const ffi.NtsClockFault.syscallFailed(errno: 5);
      expect(faulted.now, throwsA(isA<StrictClockSourceFault>()));
      await expectLater(
        faulted.exportReference(t2, provider: present),
        throwsA(
          isA<StrictClockInvalidated>().having(
            (e) => e.reason,
            'reason',
            StrictClockInvalidationReason.sourceFault,
          ),
        ),
      );

      final reset = StrictClockContext.resolveForTesting();
      final t3 = acquire(
        reset,
        receiptMicros: base + 50,
        anchorMicros: base + 60,
      );
      NtsBridge.debugReset();
      await expectLater(
        reset.exportReference(t3, provider: present),
        throwsA(
          isA<StrictClockInvalidated>().having(
            (e) => e.reason,
            'reason',
            StrictClockInvalidationReason.bridgeReset,
          ),
        ),
      );
      expect(present.calls, 0);
    });

    test('AC2: a producer whose generation is retired between the scope '
        'reads fails the export on that read; the reference is not '
        'minted', () async {
      final ctx = StrictClockContext.resolveForTesting();
      final time = acquire(
        ctx,
        receiptMicros: base + 10,
        anchorMicros: base + 20,
      );
      clock = base + 30;
      final present = provider([scope()]);
      // Armed for the liveness read that follows the first scope read.
      api.nextStrictThrow = const ffi.NtsClockFault.generationChanged(
        expected: 1,
        observed: 2,
      );
      await expectLater(
        ctx.exportReference(time, provider: present),
        throwsA(
          isA<StrictClockInvalidated>().having(
            (e) => e.reason,
            'reason',
            StrictClockInvalidationReason.nativeGeneration,
          ),
        ),
      );
      expect(present.calls, 1);
      expect(ctx.isValid, isFalse);
    });

    test('AC2: a producer retired while the second scope read is in '
        'flight fails the export on the read that follows it, and mints '
        'nothing', () async {
      final ctx = StrictClockContext.resolveForTesting();
      final time = acquire(
        ctx,
        receiptMicros: base + 10,
        anchorMicros: base + 20,
      );
      clock = base + 30;
      // The scope is the same on both reads, so the bracket itself is
      // satisfied; the generation advances during the second `current()`
      // await, which only a read after that await can catch.
      final present = provider([scope()])
        ..onCall = (call) {
          if (call == 2) {
            api.nextStrictThrow = const ffi.NtsClockFault.generationChanged(
              expected: 1,
              observed: 2,
            );
          }
        };
      await expectLater(
        ctx.exportReference(time, provider: present),
        throwsA(
          isA<StrictClockInvalidated>().having(
            (e) => e.reason,
            'reason',
            StrictClockInvalidationReason.nativeGeneration,
          ),
        ),
      );
      expect(present.calls, 2);
      expect(ctx.isValid, isFalse);
    });

    test('AC2: a receiver retired while the second scope read is in '
        'flight fails the bind on the read that follows it, and adopts '
        'nothing', () async {
      final ctx = StrictClockContext.resolveForTesting();
      clock = base + 30;
      final present = provider([scope()])
        ..onCall = (call) {
          if (call == 2) {
            api.nextStrictThrow = const ffi.NtsClockFault.generationChanged(
              expected: 1,
              observed: 2,
            );
          }
        };
      await expectLater(
        ctx.bindReference(reference(base), provider: present),
        throwsA(
          isA<StrictClockInvalidated>().having(
            (e) => e.reason,
            'reason',
            StrictClockInvalidationReason.nativeGeneration,
          ),
        ),
      );
      expect(present.calls, 2);
      expect(ctx.isValid, isFalse);
    });

    test('export and bind each read the clock once more after the '
        'second scope read', () async {
      final ctx = StrictClockContext.resolveForTesting();
      final time = acquire(
        ctx,
        receiptMicros: base + 10,
        anchorMicros: base + 20,
      );
      clock = base + 30;
      // Export: the receipt-ordering read, then the post-await read.
      var reads = api.strictReadCalls;
      final exported = await ctx.exportReference(
        time,
        provider: provider([scope()]),
      );
      expect(api.strictReadCalls, reads + 2);
      // Bind: the reference-ordering read, then the post-await read.
      reads = api.strictReadCalls;
      await ctx.bindReference(exported, provider: provider([scope()]));
      expect(api.strictReadCalls, reads + 2);
      expect(ctx.isValid, isTrue);
    });

    test('export carries the bound instance\'s reference reading, not a '
        'reading it takes itself', () async {
      // The public StrictSyncedTime constructor means wire-receipt
      // provenance is the claim of whoever built the instance: export
      // checks the binding and exports that instance's reference,
      // whatever reading was bound as it.
      final ctx = StrictClockContext.resolveForTesting();
      clock = base + 10;
      final bound = ctx.now();
      clock = base + 20;
      final time = StrictSyncedTime(
        context: ctx,
        anchor: ctx.now(),
        reference: bound,
        utcUnixMicros: 1,
        roundTripMicros: 0,
        samplesUsed: 1,
        trustBackend: TrustBackend.platform,
      );
      clock = base + 30;
      final exported = await ctx.exportReference(
        time,
        provider: provider([scope()]),
      );
      expect(exported.referenceMicros, base + 10);
      expect(exported.referenceMicros, time.referenceMicros);
    });

    test('AC2: a receiver whose re-resolution fails does not bind, and '
        'is invalidated as any failed read invalidates', () async {
      final ctx = StrictClockContext.resolveForTesting();
      final present = provider([scope()]);
      api.nextStrictThrow = const ffi.NtsClockFault.syscallFailed(errno: 5);
      await expectLater(
        ctx.bindReference(reference(base), provider: present),
        throwsA(
          isA<StrictClockSourceFault>().having(
            (e) => e.kind,
            'kind',
            SourceFaultKind.syscallFailed,
          ),
        ),
      );
      expect(present.calls, 1);
      expect(ctx.isValid, isFalse);
      // Terminal: the same bind on the same context is refused without
      // touching the provider again.
      await expectLater(
        ctx.bindReference(reference(base), provider: present),
        throwsA(isA<StrictClockInvalidated>()),
      );
      expect(present.calls, 1);
    });

    test('AC2: a foreign, unproven reference — one the coordinate refutes '
        '— is refused even under a vouching provider, and the second '
        'scope read is skipped', () async {
      final ctx = StrictClockContext.resolveForTesting();
      final present = provider([scope()]);
      clock = base + 100;
      await expectLater(
        ctx.bindReference(reference(base + 101), provider: present),
        refused(BootScopeUnavailableReason.referenceAhead),
      );
      expect(present.calls, 1);
      expect(ctx.isValid, isTrue);
      // The boundary is inclusive: a reference at exactly now binds.
      final bound = await ctx.bindReference(
        reference(base + 100),
        provider: provider([scope()]),
      );
      expect(bound.micros, base + 100);
    });

    test('AC2: a receipt that orders after the producer context\'s '
        'current reading is a regression at export, not a reference', () async {
      // Reachable only by a hand-built StrictSyncedTime: the acquisition
      // path anchors after the receipt. Export still refuses to mint it.
      final ctx = StrictClockContext.resolveForTesting();
      clock = base + 50;
      final anchor = ctx.now();
      final other = StrictClockContext.resolveForTesting();
      clock = base + 60;
      final lateReceipt = other.now();
      final time = StrictSyncedTime(
        context: ctx,
        anchor: anchor,
        reference: lateReceipt,
        utcUnixMicros: 1,
        roundTripMicros: 0,
        samplesUsed: 1,
        trustBackend: TrustBackend.platform,
      );
      final present = provider([scope()]);
      clock = base + 55;
      await expectLater(
        ctx.exportReference(time, provider: present),
        throwsA(
          isA<StrictClockRegression>()
              .having((e) => e.previous, 'previous', base + 60)
              .having((e) => e.observed, 'observed', base + 55),
        ),
      );
      expect(ctx.isValid, isFalse);
    });

    test('export is refused for a StrictSyncedTime another context '
        'acquired, even on the same generation and coordinate', () async {
      final producer = StrictClockContext.resolveForTesting();
      final bystander = StrictClockContext.resolveForTesting();
      expect(bystander.generation, producer.generation);
      final time = acquire(
        producer,
        receiptMicros: base + 10,
        anchorMicros: base + 20,
      );
      final present = provider([scope()]);
      await expectLater(
        bystander.exportReference(time, provider: present),
        throwsA(isA<ArgumentError>().having((e) => e.name, 'name', 'time')),
      );
      expect(present.calls, 0);
      expect(bystander.isValid, isTrue);
    });

    test('AC3: equal tokens or an ordered coordinate alone establish '
        'nothing', () async {
      final ctx = StrictClockContext.resolveForTesting();
      final token = [0xB0, 0x07, 1];
      // Identical tokens under an unapproved provider.
      final unapproved = _ScriptedBootScopeProvider('unapproved', [
        BootScope(providerId: 'unapproved', token: token),
      ]);
      await expectLater(
        ctx.bindReference(
          reference(
            base,
            under: BootScope(providerId: 'unapproved', token: token),
          ),
          provider: unapproved,
        ),
        refused(
          BootScopeUnavailableReason.providerNotApproved,
          id: 'unapproved',
        ),
      );
      // Identical tokens under the approved provider, incompatible
      // coordinate.
      await expectLater(
        ctx.bindReference(
          SameBootReference(
            referenceMicros: base,
            descriptor: const ClockSourceDescriptor(
              backend: ClockBackend.linuxBoottime,
              semanticsVersion: 1,
              conversionVersion: 1,
            ),
            scope: scope(),
          ),
          provider: provider([scope()]),
        ),
        throwsA(isA<StrictClockDescriptorIncompatible>()),
      );
      // Ordered coordinate (reference well below now), no scope.
      clock = base + 1_000_000;
      await expectLater(
        ctx.bindReference(reference(base), provider: provider([null])),
        refused(BootScopeUnavailableReason.unavailable),
      );
      expect(ctx.isValid, isTrue);
    });

    test('AC3/AC4 (hermetic evidence only): the C6 fixture — the exact '
        'receipt survives a delayed export and repeated binding on '
        'receivers with different generations, the producer need not '
        'outlive it, and the model projection never resets age', () async {
      // Fixture, offset by `base`: physical receipt 1,234,567 us; the
      // consumer's ms-normalised model reference 1,234,000 us; export
      // at 4,000,111 us; receivers at 5,000,123 us and 6,000,456 us.
      final receipt = base + 1_234_567;
      final model = base + 1_234_000;
      final producer = StrictClockContext.resolveForTesting();
      final time = acquire(
        producer,
        receiptMicros: receipt,
        anchorMicros: base + 1_300_000,
      );
      expect(time.referenceMicros, receipt);

      // Delayed export: the reference is the receipt, not the anchor and
      // not the export instant.
      clock = base + 4_000_111;
      final exported = await producer.exportReference(
        time,
        provider: provider([scope()]),
      );
      expect(exported.referenceMicros, receipt);
      expect(exported.descriptor, descriptor);
      expect(exported.scope, scope());

      // A second process: the producer's generation stays live on its
      // own counter while this side's counter has moved on, so the
      // receiver resolves under a different generation with neither
      // side invalidated.
      api.otherLiveGenerations.add(producer.generation);
      api.strictGeneration += 7;
      clock = base + 5_000_123;
      final receiver = StrictClockContext.resolveForTesting();
      expect(receiver.generation, isNot(producer.generation));
      expect(producer.now().micros, base + 5_000_123);

      final bound = await receiver.bindReference(
        exported,
        provider: provider([scope()]),
      );
      expect(bound.micros, receipt);
      expect(bound.generation, receiver.generation);
      expect(bound.descriptor, descriptor);
      // Consumer-side mapping onto the model reference: exact integer
      // arithmetic on the receiver's own reads, no rounding.
      final age1 =
          receiver.elapsedSince(bound).inMicroseconds + (receipt - model);
      expect(age1, 3_766_123);
      expect(utcMs * 1000 + age1, 1_700_000_003_766_123);

      // Another restore later, on a fresh receiver, after the producer
      // process is gone: its generation is no longer honoured anywhere.
      api.otherLiveGenerations.clear();
      api.strictGeneration += 3;
      clock = base + 6_000_456;
      expect(
        producer.now,
        throwsA(
          isA<StrictClockInvalidated>().having(
            (e) => e.reason,
            'reason',
            StrictClockInvalidationReason.nativeGeneration,
          ),
        ),
      );
      final receiver2 = StrictClockContext.resolveForTesting();
      expect(receiver2.generation, isNot(receiver.generation));
      final bound2 = await receiver2.bindReference(
        exported,
        provider: provider([scope()]),
      );
      expect(bound2.micros, receipt);
      final age2 =
          receiver2.elapsedSince(bound2).inMicroseconds + (receipt - model);
      expect(age2, 4_766_456);
      expect(utcMs * 1000 + age2, 1_700_000_004_766_456);

      // The serialised reference carries no generation to reinstate.
      expect('$exported', isNot(contains('generation')));
    });

    test('BootScope and SameBootReference are value types; the token is '
        'copied and unmodifiable', () {
      final token = [1, 2, 3];
      final a = BootScope(providerId: 'p', token: token);
      token[0] = 9;
      expect(a.token, [1, 2, 3]);
      expect(() => a.token[0] = 0, throwsUnsupportedError);
      final b = BootScope(providerId: 'p', token: [1, 2, 3]);
      expect(a, b);
      expect(a.hashCode, b.hashCode);
      expect(a, isNot(BootScope(providerId: 'q', token: [1, 2, 3])));
      expect(a, isNot(BootScope(providerId: 'p', token: [1, 2])));
      expect('$a', 'BootScope(providerId: p, token: 010203)');
      final r1 = SameBootReference(
        referenceMicros: 5,
        descriptor: descriptor,
        scope: a,
      );
      final r2 = SameBootReference(
        referenceMicros: 5,
        descriptor: descriptor,
        scope: b,
      );
      expect(r1, r2);
      expect(r1.hashCode, r2.hashCode);
      expect(
        r1,
        isNot(
          SameBootReference(
            referenceMicros: 6,
            descriptor: descriptor,
            scope: a,
          ),
        ),
      );
    });

    test('a token element outside 0..=255 is rejected at construction '
        'rather than narrowed to a byte', () {
      for (final bad in [256, -1, 0x1_0000]) {
        expect(
          () => BootScope(providerId: hermetic, token: [bad]),
          throwsA(isA<ArgumentError>().having((e) => e.name, 'name', 'token')),
          reason: '$bad must not alias a byte',
        );
      }
      // The aliasing the check prevents: 256 would have become 0.
      expect(BootScope(providerId: hermetic, token: [0]).token, [0]);
      expect(BootScope(providerId: hermetic, token: [255]).token, [255]);
    });

    test('a provider that returns a scope under another provider id '
        'vouches for nothing: export and bind refuse it and the context '
        'stays valid', () async {
      final foreign = BootScope(providerId: 'nts.other', token: [1]);
      final ctx = StrictClockContext.resolveForTesting();
      final time = acquire(
        ctx,
        receiptMicros: base + 10,
        anchorMicros: base + 20,
      );
      clock = base + 30;
      final exporting = provider([foreign]);
      await expectLater(
        ctx.exportReference(time, provider: exporting),
        refused(BootScopeUnavailableReason.providerMismatch),
      );
      expect(exporting.calls, 1);
      expect(ctx.isValid, isTrue);
      // Bind reaches the same refusal once past the reference's own
      // provider check, which the hermetic-scoped reference passes.
      final binding = provider([foreign]);
      await expectLater(
        ctx.bindReference(reference(base), provider: binding),
        refused(BootScopeUnavailableReason.providerMismatch),
      );
      expect(binding.calls, 1);
      expect(ctx.isValid, isTrue);
      expect(() => ctx.now(), returnsNormally);
    });

    test('an exception from the provider propagates unchanged from '
        'either scope read; nothing is exported, adopted or '
        'invalidated', () async {
      final boom = StateError('provider exploded');
      for (final failingCall in [1, 2]) {
        // The scripted coordinate is shared across iterations, so each
        // one starts above the last one's reads.
        final start = base + failingCall * 1000;
        final ctx = StrictClockContext.resolveForTesting();
        final time = acquire(
          ctx,
          receiptMicros: start + 10,
          anchorMicros: start + 20,
        );
        clock = start + 30;

        final exporting = provider([scope()])
          ..onCall = (call) {
            if (call == failingCall) throw boom;
          };
        var reads = api.strictReadCalls;
        await expectLater(
          ctx.exportReference(time, provider: exporting),
          throwsA(same(boom)),
          reason: 'export, provider throwing on call $failingCall',
        );
        expect(exporting.calls, failingCall);
        // The first call precedes every read; the second follows the
        // receipt-ordering read but precedes the post-await one.
        expect(api.strictReadCalls, reads + failingCall - 1);
        expect(ctx.isValid, isTrue);

        final binding = provider([scope()])
          ..onCall = (call) {
            if (call == failingCall) throw boom;
          };
        reads = api.strictReadCalls;
        await expectLater(
          ctx.bindReference(reference(base), provider: binding),
          throwsA(same(boom)),
          reason: 'bind, provider throwing on call $failingCall',
        );
        expect(binding.calls, failingCall);
        expect(api.strictReadCalls, reads + failingCall - 1);
        expect(ctx.isValid, isTrue);

        // The context is still usable, and a clean transfer still
        // works on it.
        expect(() => ctx.now(), returnsNormally);
        final exported = await ctx.exportReference(
          time,
          provider: provider([scope()]),
        );
        expect(
          await ctx.bindReference(exported, provider: provider([scope()])),
          isA<StrictReading>().having(
            (r) => r.micros,
            'micros',
            time.referenceMicros,
          ),
        );
      }
    });
  });

  group('native worker queue', () {
    const spec = NtsServerSpec(host: 'time.example', port: 4460);
    late _CodecProbe probe;

    setUp(() {
      probe = _CodecProbe.forTestProcess();
      NtsRustLib.instance.resetState();
      NtsRustLib.initMock(api: probe);
    });

    tearDown(() {
      NtsRustLib.instance.resetState();
      NtsRustLib.initMock(api: api);
    });

    testWidgets(
      're-arms for the remaining interval and drains a late error once',
      (tester) async {
        final budget = _ParkedBudget([5000, 0]);
        probe.workerBudget = budget;
        final expired = expectLater(
          ntsWarmCookies(spec: spec),
          throwsA(const NtsError.timeout(phase: TimeoutPhase.bridgeSaturation)),
        );
        await tester.pump(const Duration(milliseconds: 250));
        expect(budget.reads, [0]);
        await tester.pump(const Duration(milliseconds: 5));
        await expired;
        expect(budget.disposals, 0);
        budget.release.completeError(
          const ffi.NtsError.timeout(phase: ffi.TimeoutPhase.bridgeSaturation),
        );
        await tester.pump();
        expect(budget.disposals, 1);
      },
    );

    testWidgets(
      'admitted client calls keep their own result and stop polling',
      (tester) async {
        final client = NtsClient();
        addTearDown(client.dispose);
        for (final warm in [true, false]) {
          final budget = _ParkedBudget([null]);
          probe.workerBudget = budget;
          final result = warm
              ? client.warmCookies(spec: spec).then((o) => o.freshCookies)
              : client.query(spec: spec).then((s) => s.utcUnixMicros);
          await tester.pump(const Duration(milliseconds: 250));
          expect(budget.reads, isEmpty);
          await tester.pump(const Duration(seconds: 1));
          budget.release.complete();
          await tester.pump();
          expect(await result, warm ? 3 : 1234);
          expect(budget.disposals, 1);
        }
      },
    );

    testWidgets('raw entrypoint disposal leaves completion to the worker', (
      tester,
    ) async {
      final budget = _ParkedBudget([null]);
      probe.workerBudget = budget;
      final result = ntsWarmCookies(spec: spec);
      // Bypassing NtsBridge also bypasses its queue reset.
      NtsRustLib.dispose();
      await tester.pump(const Duration(milliseconds: 500));
      budget.release.complete();
      await tester.pump();
      expect((await result).freshCookies, 3);
      expect(budget.reads, [null]);
      expect(budget.disposals, 1);
    });

    testWidgets('polling failures retain the public error mapping', (
      tester,
    ) async {
      for (final (failure, matcher) in <(Object, Matcher)>[
        (
          const ffi.NtsError.clockFault(
            stage: ffi.ClockFaultStage.admission,
            fault: ffi.NtsClockFault.unsupported(),
            generation: 1,
          ),
          isA<NtsErrorClockFault>().having(
            (e) => e.stage,
            'stage',
            ClockFaultStage.admission,
          ),
        ),
        (RangeError('bad frame'), isA<NtsErrorAbiMismatch>()),
        (StateError('bridge gone'), isStateError),
      ]) {
        final budget = _ParkedBudget([failure]);
        probe.workerBudget = budget;
        final failed = expectLater(
          ntsWarmCookies(spec: spec),
          throwsA(matcher),
        );
        await tester.pump(const Duration(milliseconds: 250));
        await failed;
        budget.release.complete();
        await tester.pump();
        expect(budget.disposals, 1);
      }
    });
  });

  group('bridge admission gate', () {
    const spec = NtsServerSpec(host: 'time.example', port: 4460);

    // The gate's `_bridgeInFlight` / `_bridgeQueue` state is
    // isolate-local and shared by every test in this suite's isolate,
    // so every test below drains all its futures before returning; a
    // leaked slot would silently shrink the cap for whichever test
    // runs next.

    test('exported default exposes the actual numeric value', () {
      expect(kDefaultBridgeConcurrencyCap, 4);
    });

    test('rejects bridgeConcurrencyCap outside 1..0xFFFFFFFF with '
        'NtsError.invalidSpec on all four wrappers', () async {
      final client = NtsClient();
      // Each rejected future is minted inside its own `expectLater`
      // so a listener is attached before the next event-loop turn —
      // a batch of pre-created failed futures would surface as
      // unhandled async errors while the first one is awaited.
      // Both invalid values (below-range 0 and above-range 2^32) are
      // exercised on every wrapper, so a wrapper that skipped either
      // bound check would fail this test.
      final rejected = <Future<Object?> Function()>[
        () => ntsQuery(spec: spec, bridgeConcurrencyCap: 0),
        () => ntsQuery(spec: spec, bridgeConcurrencyCap: 0x1_0000_0000),
        () => ntsWarmCookies(spec: spec, bridgeConcurrencyCap: 0),
        () => ntsWarmCookies(spec: spec, bridgeConcurrencyCap: 0x1_0000_0000),
        () => client.query(spec: spec, bridgeConcurrencyCap: 0),
        () => client.query(spec: spec, bridgeConcurrencyCap: 0x1_0000_0000),
        () => client.warmCookies(spec: spec, bridgeConcurrencyCap: 0),
        () =>
            client.warmCookies(spec: spec, bridgeConcurrencyCap: 0x1_0000_0000),
      ];
      for (final mint in rejected) {
        await expectLater(
          mint(),
          throwsA(
            isA<NtsErrorInvalidSpec>().having(
              (e) => e.message,
              'message',
              contains('bridgeConcurrencyCap'),
            ),
          ),
        );
      }
      // All eight rejected before any FFI dispatch.
      expect(api.queryDispatches, 0);
      expect(api.lastWarmTimeoutMs, isNull);
      expect(api.lastClientQueryTimeoutMs, isNull);
      expect(api.lastClientWarmTimeoutMs, isNull);
    });

    test('uncontended calls forward timeout verbatim', () async {
      // The queue-wait deduction must not apply to calls that never
      // queued: bit-for-bit forwarding is the pre-gate behaviour.
      await ntsQuery(spec: spec, timeout: const Duration(milliseconds: 1234));
      expect(api.lastQueryTimeoutMs, 1234);
    });

    test('default cap admits at most 4 concurrent dispatches', () async {
      final gate = Completer<void>();
      api.asyncGate = () => gate.future;
      final futures = <Future<NtsTimeSample>>[
        for (var i = 0; i < 6; i++) ntsQuery(spec: spec),
      ];
      // Admission and mock entry are synchronous up to the gate await,
      // so the first four calls are already in-flight and the other
      // two are queued holding no slot.
      expect(api.asyncInFlight, 4);
      expect(api.queryDispatches, 4);
      api.asyncGate = null;
      gate.complete();
      await Future.wait(futures);
      expect(api.asyncMaxInFlight, 4);
      expect(api.queryDispatches, 6);
    });

    test('a queued call dispatches after a slot frees', () async {
      final gate = Completer<void>();
      api.asyncGate = () => gate.future;
      final first = ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
      final second = ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
      expect(api.queryDispatches, 1);
      api.asyncGate = null;
      gate.complete();
      await Future.wait([first, second]);
      expect(api.queryDispatches, 2);
      expect(api.asyncMaxInFlight, 1);
    });

    test(
      'disposal settles both waiter types before the holder returns',
      () async {
        final ctx = StrictClockContext.resolveForTesting();
        final gate = Completer<void>();
        api.asyncGate = () => gate.future;
        final holder = ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
        final legacy = expectLater(
          ntsQuery(spec: spec, bridgeConcurrencyCap: 1),
          throwsStateError,
        );
        final strict = expectLater(
          ntsQuery(spec: spec, bridgeConcurrencyCap: 1, context: ctx),
          throwsA(
            isA<NtsErrorClockFault>()
                .having((e) => e.stage, 'stage', ClockFaultStage.admission)
                .having(
                  (e) => e.fault,
                  'fault',
                  isA<StrictClockInvalidated>().having(
                    (e) => e.reason,
                    'reason',
                    StrictClockInvalidationReason.bridgeReset,
                  ),
                ),
          ),
        );
        try {
          NtsBridge.dispose();
          await Future.wait([legacy, strict])
              .timeout(const Duration(seconds: 1));
          expect(api.asyncInFlight, 1);
          expect(ctx.isValid, isFalse);
          expect(api.queryDispatches, 1);
        } finally {
          api.asyncGate = null;
          gate.complete();
          try {
            await holder;
          } finally {
            NtsRustLib.initMock(api: api);
          }
        }
        await ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
        expect(api.queryDispatches, 2);
      },
    );

    for (final timer in [false, true]) {
      test('a sweep clock failure on ${timer ? 'timer' : 'release'} '
          'does not mask the active error or strand the queue', () async {
        final gate = Completer<void>();
        api.asyncGate = () => gate.future;
        api.nextThrow = const ffi.NtsError.network(message: 'active error');
        final holder = expectLater(
          ntsQuery(spec: spec, bridgeConcurrencyCap: 1),
          throwsA(isA<NtsErrorNetwork>()),
        );
        final failure = StateError('sweep clock unavailable');
        final waiter = expectLater(
          ntsQuery(
            spec: spec,
            bridgeConcurrencyCap: 1,
            timeout: const Duration(milliseconds: 30),
          ),
          throwsA(same(failure)),
        );
        api.onBoottimeRead = () => throw failure;
        try {
          if (!timer) gate.complete();
          await waiter.timeout(const Duration(seconds: 1));
        } finally {
          api.onBoottimeRead = null;
          if (!gate.isCompleted) gate.complete();
          await holder;
        }
        api.nextThrow = null;
        api.asyncGate = null;
        await ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
        expect(api.queryDispatches, 2);
      });
    }

    test('a slot granted just before disposal fails its waiter, is released '
        'and never dispatches', () async {
      final gate = Completer<void>();
      api.asyncGate = () => gate.future;
      final holder = ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
      final waiter = expectLater(
        ntsQuery(spec: spec, bridgeConcurrencyCap: 1),
        throwsStateError,
      );
      // The releasing sweep reads the clock before it grants the slot, so
      // a microtask scheduled from that read runs ahead of the grantee's
      // continuation: disposal and reinstall land after the grant and
      // before the continuation resumes.
      var reinstalled = false;
      api.onBoottimeRead = () {
        api.onBoottimeRead = null;
        scheduleMicrotask(() {
          NtsBridge.dispose();
          NtsRustLib.initMock(api: api);
          reinstalled = true;
        });
      };
      try {
        gate.complete();
        await holder;
        await waiter.timeout(const Duration(seconds: 1));
      } finally {
        api.onBoottimeRead = null;
        api.asyncGate = null;
        if (!gate.isCompleted) gate.complete();
      }
      expect(reinstalled, isTrue);
      expect(api.queryDispatches, 1);
      expect(api.asyncInFlight, 0);
      // The granted slot was released: a fresh cap-one call is admitted.
      await ntsQuery(
        spec: spec,
        bridgeConcurrencyCap: 1,
      ).timeout(const Duration(seconds: 1));
      expect(api.queryDispatches, 2);
    });

    test('disposal and reinitialization keep the active slot owned until it '
        'returns', () async {
      final gate = Completer<void>();
      api.asyncGate = () => gate.future;
      final holder = ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
      NtsBridge.dispose();
      NtsRustLib.initMock(api: api);
      final next = ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
      try {
        await pumpEventQueue();
        // `asyncInFlight` counts open mock calls and would not notice a
        // reset slot count on its own; the dispatch count does.
        expect(api.queryDispatches, 1);
        expect(api.asyncInFlight, 1);
      } finally {
        api.asyncGate = null;
        gate.complete();
      }
      await holder;
      await next;
      expect(api.queryDispatches, 2);
      expect(api.asyncMaxInFlight, 1);
    });

    for (final timer in [false, true]) {
      test('a sweep clock failure on ${timer ? 'timer' : 'release'} fails a '
          'strict waiter with an admission clock fault', () async {
        final ctx = StrictClockContext.resolveForTesting();
        final gate = Completer<void>();
        api.asyncGate = () => gate.future;
        final holder = ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
        final waiter = expectLater(
          ntsQuery(
            spec: spec,
            bridgeConcurrencyCap: 1,
            timeout: const Duration(milliseconds: 30),
            context: ctx,
          ),
          throwsA(
            isA<NtsErrorClockFault>()
                .having((e) => e.stage, 'stage', ClockFaultStage.admission)
                .having((e) => e.generation, 'generation', ctx.generation)
                .having(
                  (e) => e.fault,
                  'fault',
                  isA<StrictClockSourceFault>()
                      .having((f) => f.kind, 'kind', SourceFaultKind.bridge)
                      .having(
                        (f) => f.message,
                        'message',
                        contains('sweep clock unavailable'),
                      ),
                ),
          ),
        );
        // Only the legacy clock fails; the strict context keeps reading.
        api.onBoottimeRead = () => throw StateError('sweep clock unavailable');
        try {
          if (!timer) gate.complete();
          await waiter.timeout(const Duration(seconds: 1));
        } finally {
          api.onBoottimeRead = null;
          if (!gate.isCompleted) gate.complete();
          await holder;
        }
        expect(ctx.isValid, isTrue);
        api.asyncGate = null;
        await ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
        expect(api.queryDispatches, 2);
      });
    }

    for (final timer in [false, true]) {
      for (final decode in <Object>[
        RangeError('short buffer'),
        UnimplementedError('unknown tag'),
      ]) {
        test('a ${decode.runtimeType} sweep clock failure on '
            '${timer ? 'timer' : 'release'} reaches a legacy waiter as '
            'abiMismatch', () async {
          final gate = Completer<void>();
          api.asyncGate = () => gate.future;
          final holder = ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
          final waiter = expectLater(
            ntsQuery(
              spec: spec,
              bridgeConcurrencyCap: 1,
              timeout: const Duration(milliseconds: 30),
            ),
            throwsA(
              isA<NtsErrorAbiMismatch>().having(
                (e) => e.message,
                'message',
                allOf(contains(decode.toString()), contains('rebuild')),
              ),
            ),
          );
          api.onBoottimeRead = () => throw decode;
          try {
            if (!timer) gate.complete();
            await waiter.timeout(const Duration(seconds: 1));
          } finally {
            api.onBoottimeRead = null;
            if (!gate.isCompleted) gate.complete();
            await holder;
          }
          api.asyncGate = null;
          await ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
          expect(api.queryDispatches, 2);
        });
      }
    }

    _GatedNativeApi gatedNativeApi() {
      final lib = ExternalLibrary.process(iKnowHowToUseIt: true);
      final binding = GeneralizedFrbRustBinding(lib);
      final handler = BaseHandler();
      return _GatedNativeApi(
        handler: handler,
        wire: NtsRustLibWire.fromExternalLibrary(lib),
        generalizedFrbRustBinding: binding,
        portManager: PortManager(binding, handler),
        boottime: api.crateApiNtsNtsBoottimeMicros,
      );
    }

    test('client disposal refuses queued query and warmCookies before '
        'creating a worker budget but lets the holder finish', () async {
      final native = gatedNativeApi();
      NtsRustLib.instance.resetState();
      NtsBridge.debugReset();
      try {
        NtsRustLib.initMock(api: native);
        final client = NtsClient();
        final holder = client.query(spec: spec, bridgeConcurrencyCap: 1);
        final query = client.query(spec: spec, bridgeConcurrencyCap: 1);
        final warm = client.warmCookies(spec: spec, bridgeConcurrencyCap: 1);
        client.dispose();
        expect(native.budgetsCreated, 1);
        final disposed = throwsA(
          isA<FrbException>().having(
            (e) => e.toString(),
            'diagnostic',
            startsWith('DroppableDisposedException:'),
          ),
        );
        final refused = Future.wait([
          expectLater(query, disposed),
          expectLater(warm, disposed),
        ]);
        native.holderBudget.release.complete();
        expect((await holder).utcUnixMicros, 1234);
        await refused.timeout(const Duration(seconds: 2));
        // Even an immediately admitted call must not encode a budget first.
        await expectLater(client.query(spec: spec), disposed);
        await expectLater(client.warmCookies(spec: spec), disposed);
        expect(native.budgetsCreated, 1);
        expect(native.holderBudget.disposals, 1);
      } finally {
        NtsRustLib.instance.resetState();
        NtsBridge.debugReset();
        NtsRustLib.initMock(api: api);
      }
    });

    for (final replaceEarly in [false, true]) {
      testWidgets(
        'disposal stops worker polling and holds the slot until drain '
        '(reinitialize before poll: $replaceEarly)',
        (tester) async {
          final native = gatedNativeApi();
          final budget = native.holderBudget;
          final replacement = gatedNativeApi();
          replacement.holderBudget.release.complete();
          NtsRustLib.instance.resetState();
          NtsBridge.debugReset();
          try {
            NtsRustLib.initMock(api: native);
            final ctx = StrictClockContext.resolve();
            Object? outcome;
            final holder =
                ntsQuery(
                  spec: spec,
                  bridgeConcurrencyCap: 1,
                  context: ctx,
                ).then<void>(
                  (sample) => outcome = sample,
                  onError: (Object error) => outcome = error,
                );
            NtsBridge.dispose();
            // The generated pendingMicros() reads the current entrypoint's
            // API, which throws StateError until a new bridge is installed.
            if (replaceEarly) {
              NtsRustLib.initMock(api: replacement);
            } else {
              budget.reads[0] = StateError('entrypoint cleared');
            }
            await tester.pump(const Duration(milliseconds: 500));
            expect(outcome, isNull);
            expect(budget.reads, hasLength(1));
            expect(budget.disposals, 0);

            if (!replaceEarly) NtsRustLib.initMock(api: replacement);
            final next = ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
            await tester.pump();
            expect(replacement.holderBudget.disposals, 0);
            budget.release.completeError(
              ffi.NtsError.clockFault(
                stage: ffi.ClockFaultStage.admission,
                fault: ffi.NtsClockFault.generationChanged(
                  expected: ctx.generation,
                  observed: native.generation,
                ),
                generation: ctx.generation,
              ),
            );
            await tester.pump();
            await holder;
            expect(
              outcome,
              isA<NtsErrorClockFault>()
                  .having((e) => e.stage, 'stage', ClockFaultStage.admission)
                  .having((e) => e.generation, 'generation', ctx.generation)
                  .having(
                    (e) => e.fault,
                    'fault',
                    isA<StrictClockInvalidated>(),
                  ),
            );
            await next;
            expect(budget.disposals, 1);
            expect(replacement.holderBudget.disposals, 1);
          } finally {
            if (!budget.release.isCompleted) budget.release.complete();
            await tester.pump();
            NtsRustLib.instance.resetState();
            NtsBridge.debugReset();
            NtsRustLib.initMock(api: api);
          }
        },
      );
    }

    test('a decode-shaped sweep clock failure reaches a strict waiter on a '
        'native context as an abiMismatch source fault', () async {
      final nativeApi = gatedNativeApi();
      NtsRustLib.instance.resetState();
      NtsBridge.debugReset();
      try {
        NtsRustLib.initMock(api: nativeApi);
        final ctx = StrictClockContext.resolve();
        expect(ctx.provenance, StrictClockProvenance.native);
        final gate = nativeApi.holderBudget.release;
        final holder = ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
        final waiter = expectLater(
          ntsQuery(spec: spec, bridgeConcurrencyCap: 1, context: ctx),
          throwsA(
            isA<NtsErrorClockFault>()
                .having((e) => e.stage, 'stage', ClockFaultStage.admission)
                .having(
                  (e) => e.fault,
                  'fault',
                  isA<StrictClockSourceFault>()
                      .having(
                        (f) => f.kind,
                        'kind',
                        SourceFaultKind.abiMismatch,
                      )
                      .having((f) => f.message, 'message', contains('rebuild')),
                ),
          ),
        );
        api.onBoottimeRead = () => throw RangeError('short buffer');
        try {
          gate.complete();
          await waiter.timeout(const Duration(seconds: 1));
        } finally {
          api.onBoottimeRead = null;
          if (!gate.isCompleted) gate.complete();
          await holder;
        }
        expect(nativeApi.holderBudget.disposals, 1);
        expect(ctx.isValid, isTrue);
      } finally {
        NtsRustLib.instance.resetState();
        NtsBridge.debugReset();
        NtsRustLib.initMock(api: api);
      }
    });

    test('budget elapsing while queued fails with bridgeSaturation and '
        'never dispatches', () async {
      final gate = Completer<void>();
      api.asyncGate = () => gate.future;
      final holder = ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
      await expectLater(
        ntsQuery(
          spec: spec,
          bridgeConcurrencyCap: 1,
          timeout: const Duration(milliseconds: 40),
        ),
        throwsA(
          isA<NtsErrorTimeout>()
              .having((e) => e.phase, 'phase', TimeoutPhase.bridgeSaturation)
              .having((e) => e.trustBackend, 'trustBackend', isNull),
        ),
      );
      expect(api.queryDispatches, 1);
      api.asyncGate = null;
      gate.complete();
      await holder;
      // The timed-out waiter left no queue residue: a follow-up call
      // is admitted immediately.
      await ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
      expect(api.queryDispatches, 2);
    });

    test('a suspend that consumes a queued budget unparks the waiter '
        'with bridgeSaturation', () async {
      final gate = Completer<void>();
      api.asyncGate = () => gate.future;
      final holder = ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
      // 10s is far beyond this test's real-time duration, so an
      // event-loop `Timer` armed for the whole budget cannot fire
      // here — its clock is suspend-frozen and the simulated sleep
      // costs it nothing. Only a sweep that re-reads the boot clock
      // expires this waiter, which is the behaviour under test.
      final queued = ntsQuery(
        spec: spec,
        bridgeConcurrencyCap: 1,
        timeout: const Duration(seconds: 10),
      );
      api.suspendOffsetMicros += const Duration(seconds: 11).inMicroseconds;
      await expectLater(
        queued,
        throwsA(
          isA<NtsErrorTimeout>()
              .having((e) => e.phase, 'phase', TimeoutPhase.bridgeSaturation)
              .having((e) => e.trustBackend, 'trustBackend', isNull),
        ),
      );
      expect(api.queryDispatches, 1);
      api.asyncGate = null;
      gate.complete();
      await holder;
    });

    test('a sweep expires only the waiters the suspend outlived, and '
        'charges the slept time to the survivor', () async {
      final gate = Completer<void>();
      api.asyncGate = () => gate.future;
      final holder = ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
      final expiring = ntsQuery(
        spec: spec,
        bridgeConcurrencyCap: 1,
        timeout: const Duration(seconds: 10),
      );
      final surviving = ntsQuery(
        spec: spec,
        bridgeConcurrencyCap: 1,
        timeout: const Duration(seconds: 30),
      );
      api.suspendOffsetMicros += const Duration(seconds: 11).inMicroseconds;
      await expectLater(
        expiring,
        throwsA(
          isA<NtsErrorTimeout>().having(
            (e) => e.phase,
            'phase',
            TimeoutPhase.bridgeSaturation,
          ),
        ),
      );
      // The slice cap only bounds how often deadlines are re-read; a
      // waiter whose budget the suspend did not reach stays queued
      // across sweeps rather than being expired with its neighbour.
      expect(api.queryDispatches, 1);
      api.asyncGate = null;
      gate.complete();
      await Future.wait([holder, surviving]);
      expect(api.queryDispatches, 2);
      // The freed slot went to the survivor, and the slept 11s was
      // charged against its 30s budget rather than being ignored.
      expect(api.lastQueryTimeoutMs, lessThan(20000));
      expect(api.lastQueryTimeoutMs, greaterThan(15000));
    });

    test('queue wait is charged against the forwarded timeout', () async {
      final gate = Completer<void>();
      api.asyncGate = () => gate.future;
      final holder = ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
      final queued = ntsQuery(
        spec: spec,
        bridgeConcurrencyCap: 1,
        timeout: const Duration(milliseconds: 5000),
      );
      await Future<void>.delayed(const Duration(milliseconds: 60));
      api.asyncGate = null;
      gate.complete();
      await Future.wait([holder, queued]);
      // `queued` dispatched last, so `lastQueryTimeoutMs` carries its
      // forwarded budget: the original 5000 minus ~60ms of queue wait.
      // The bounds are deliberately loose to stay timer-slop-proof.
      expect(api.lastQueryTimeoutMs, lessThan(5000));
      expect(api.lastQueryTimeoutMs, greaterThanOrEqualTo(4000));
    });

    test('gate is shared across top-level and client entry points', () async {
      final gate = Completer<void>();
      api.asyncGate = () => gate.future;
      final client = NtsClient();
      final holder = ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
      final queued = client.query(spec: spec, bridgeConcurrencyCap: 1);
      // The client call queued behind the top-level call: its FFI
      // dispatch has not happened.
      expect(api.lastClientQueryTimeoutMs, isNull);
      api.asyncGate = null;
      gate.complete();
      await Future.wait([holder, queued]);
      expect(api.lastClientQueryTimeoutMs, isNotNull);
      expect(api.asyncMaxInFlight, 1);
    });

    test('a larger-cap arrival overtakes only waiters its own cap '
        'strands', () async {
      final gates = [Completer<void>(), Completer<void>()];
      var next = 0;
      api.asyncGate = () => gates[next++].future;
      final holder = ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
      final stranded = ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
      final wide = ntsQuery(spec: spec, bridgeConcurrencyCap: 3);
      // `wide`'s cap (3) clears the in-flight count (1), so it is
      // admitted immediately; `stranded`'s cap (1) keeps it queued
      // regardless, so no unfair overtake occurred.
      expect(api.queryDispatches, 2);
      gates[1].complete();
      await wide;
      // `wide` finishing brings in-flight back to 1, which still
      // does not clear `stranded`'s cap.
      expect(api.queryDispatches, 2);
      api.asyncGate = null;
      gates[0].complete();
      await Future.wait([holder, stranded]);
      expect(api.queryDispatches, 3);
    });
  });

  group('strict acquisition (nts-flr8.4)', () {
    const spec = NtsServerSpec(host: 'time.example', port: 4460);

    tearDown(() {
      if (NtsBridge.state == NtsBridgeState.uninitialized) {
        NtsRustLib.initMock(api: api);
      }
    });

    // A sample the strict path attributes to the current context: a
    // receipt stamped on the shared boottime timeline (so it orders
    // above the call's admission reading) under the live generation
    // and the descriptor's backend. Built at return time from inside
    // a `queryScript` factory so the stamp postdates the call start.
    ffi.NtsTimeSample strictSample({
      int utcUnixMicros = 1_000_000,
      int roundTripMicros = 2000,
      int? generation,
      ffi.NtsClockBackend? backend,
      int? stampMicros,
      ffi.TrustBackend trustBackend = ffi.TrustBackend.platform,
    }) => _ffiSample(
      utcUnixMicros: utcUnixMicros,
      roundTripMicros: roundTripMicros,
      trustBackend: trustBackend,
      recvBoottimeMicros: stampMicros ?? api.crateApiNtsNtsBoottimeMicros(),
      recvClockGeneration: generation ?? api.strictGeneration,
      recvClockBackend: backend ?? _RecordingApi.strictBackend,
    );

    Matcher clockFault(
      ClockFaultStage stage,
      Matcher fault, {
      Object? trustBackend = anything,
    }) => isA<NtsErrorClockFault>()
        .having((e) => e.stage, 'stage', stage)
        .having((e) => e.fault, 'fault', fault)
        .having((e) => e.trustBackend, 'trustBackend', trustBackend);

    group('happy path', () {
      test('returns a StrictSyncedTime bound to the context, attributed '
          'by receipt rather than plausibility', () async {
        final ctx = StrictClockContext.resolveForTesting();
        api.nextWarm = _ffiWarm(3, trustBackend: ffi.TrustBackend.webpkiRoots);
        api.queryScript = [
          () => strictSample(utcUnixMicros: 1_000_000, roundTripMicros: 9000),
          () => strictSample(utcUnixMicros: 2_000_000, roundTripMicros: 4000),
          () => strictSample(utcUnixMicros: 3_000_000, roundTripMicros: 7000),
        ];
        final synced = await ntsGetTimeStrict(spec: spec, context: ctx);
        expect(api.queryDispatches, 3);
        expect(synced.samplesUsed, 3);
        expect(synced.roundTripMicros, 4000);
        expect(synced.generation, ctx.generation);
        expect(synced.descriptor, ctx.descriptor);
        expect(synced.isValid, isTrue);
        expect(synced.utcUnixMicros, greaterThanOrEqualTo(2_000_000 + 2000));
        expect(synced.utcUnixMicros, lessThan(2_000_000 + 2000 + 1_000_000));
        // The anchor is a reading on the context, so the projection
        // orders against it and advances through simulated suspend.
        expect(
          synced.anchorMicros,
          greaterThanOrEqualTo(synced.referenceMicros),
        );
        final before = synced.utcNow();
        api.suspendOffsetMicros += const Duration(minutes: 2).inMicroseconds;
        expect(
          synced.utcNow().difference(before),
          greaterThanOrEqualTo(const Duration(minutes: 2)),
        );
        expect(ctx.isValid, isTrue);
      });

      test('NtsClient.getTimeStrict threads the context through the '
          'per-client surface', () async {
        final ctx = StrictClockContext.resolveForTesting();
        final client = NtsClient();
        addTearDown(client.dispose);
        api.nextWarm = _ffiWarm(1);
        api.queryScript = [() => strictSample()];
        final synced = await client.getTimeStrict(spec: spec, context: ctx);
        expect(synced.samplesUsed, 1);
        expect(api.lastClientWarmTimeoutMs, isNotNull);
        expect(api.lastClientQueryTimeoutMs, isNotNull);
      });
    });

    group('AC2: injected faults leave no usable result or budget', () {
      test('a fault on the admission read fails before any dispatch and '
          'no fresh budget is started on a later call', () async {
        final ctx = StrictClockContext.resolveForTesting();
        api.nextWarm = _ffiWarm(8);
        api.nextStrictThrow = const ffi.NtsClockFault.syscallFailed(errno: 5);
        await expectLater(
          ntsGetTimeStrict(spec: spec, context: ctx),
          throwsA(
            clockFault(
              ClockFaultStage.admission,
              isA<StrictClockSourceFault>().having(
                (e) => e.kind,
                'kind',
                SourceFaultKind.syscallFailed,
              ),
              trustBackend: isNull,
            ),
          ),
        );
        expect(api.lastWarmTimeoutMs, isNull);
        expect(api.queryDispatches, 0);
        expect(ctx.isValid, isFalse);
        // The one-shot fault is spent; a legacy clock would now read
        // fine. The strict call must not start over on a fresh budget.
        final reads = api.strictReadCalls;
        await expectLater(
          ntsGetTimeStrict(spec: spec, context: ctx),
          throwsA(
            clockFault(
              ClockFaultStage.admission,
              isA<StrictClockInvalidated>().having(
                (e) => e.reason,
                'reason',
                StrictClockInvalidationReason.sourceFault,
              ),
            ),
          ),
        );
        expect(api.strictReadCalls, reads);
        expect(api.lastWarmTimeoutMs, isNull);
      });

      test('a fault that lands while the handshake is awaited fails the '
          'call at awaitResult and discards the completed handshake', () async {
        final ctx = StrictClockContext.resolveForTesting();
        api.nextWarm = _ffiWarm(8, trustBackend: ffi.TrustBackend.custom);
        api.asyncGate = () async {
          api.asyncGate = null;
          api.nextStrictThrow = const ffi.NtsClockFault.unsupported();
        };
        await expectLater(
          ntsGetTimeStrict(spec: spec, context: ctx),
          throwsA(
            clockFault(
              ClockFaultStage.awaitResult,
              isA<StrictClockUnsupported>(),
              // The handshake ran and resolved its backend before the
              // read faulted; `null` is reserved for "no handshake ran".
              trustBackend: TrustBackend.custom,
            ),
          ),
        );
        // The handshake ran and produced eight cookies, but nothing
        // was built on it: no query dispatched.
        expect(api.lastWarmTimeoutMs, isNotNull);
        expect(api.queryDispatches, 0);
        expect(ctx.isValid, isFalse);
      });

      test('a bridge reset while the call is parked fails the stale '
          'completion instead of reading the re-initialized bridge', () async {
        final ctx = StrictClockContext.resolveForTesting();
        api.nextWarm = _ffiWarm(8);
        final parked = Completer<void>();
        api.asyncGate = () => parked.future;
        final call = ntsGetTimeStrict(spec: spec, context: ctx);
        expect(api.lastWarmTimeoutMs, isNotNull);
        NtsBridge.dispose();
        NtsRustLib.initMock(api: api);
        final reads = api.strictReadCalls;
        api.asyncGate = null;
        parked.complete();
        await expectLater(
          call,
          throwsA(
            clockFault(
              ClockFaultStage.awaitResult,
              isA<StrictClockInvalidated>().having(
                (e) => e.reason,
                'reason',
                StrictClockInvalidationReason.bridgeReset,
              ),
            ),
          ),
        );
        // Failed closed on the context's own state, without a read.
        expect(api.strictReadCalls, reads);
        expect(api.queryDispatches, 0);
      });

      test('a bridge reset while a failing handshake is parked surfaces '
          'as the clock fault, not the handshake error', () async {
        final ctx = StrictClockContext.resolveForTesting();
        api.nextThrow = const ffi.NtsError.network(message: 'eof');
        final parked = Completer<void>();
        api.asyncGate = () => parked.future;
        final call = ntsGetTimeStrict(spec: spec, context: ctx);
        expect(api.lastWarmTimeoutMs, isNotNull);
        NtsBridge.dispose();
        NtsRustLib.initMock(api: api);
        api.asyncGate = null;
        parked.complete();
        await expectLater(
          call,
          throwsA(
            clockFault(
              ClockFaultStage.awaitResult,
              isA<StrictClockInvalidated>().having(
                (e) => e.reason,
                'reason',
                StrictClockInvalidationReason.bridgeReset,
              ),
              trustBackend: isNull,
            ),
          ),
        );
        expect(api.queryDispatches, 0);
      });

      for (final attributed in [true, false]) {
        test(
          'failed warm-up followed by invalidation retains '
          '${attributed ? 'the resolved backend' : 'a null backend'}',
          () async {
            final ctx = StrictClockContext.resolveForTesting();
            api.nextThrow = ffi.NtsError.network(
              message: 'eof',
              trustBackend: attributed ? ffi.TrustBackend.webpkiRoots : null,
            );
            api.asyncGate = () async {
              api.crateApiNtsNtsClockInvalidate();
            };
            await expectLater(
              ntsGetTimeStrict(spec: spec, context: ctx),
              throwsA(
                clockFault(
                  ClockFaultStage.awaitResult,
                  isA<StrictClockInvalidated>(),
                  trustBackend: attributed ? TrustBackend.webpkiRoots : isNull,
                ),
              ),
            );
            expect(api.queryDispatches, 0);
          },
        );
      }

      test('a native generation change while the final query is failing '
          'surfaces as the clock fault, not the query error', () async {
        final ctx = StrictClockContext.resolveForTesting();
        api.nextWarm = _ffiWarm(1);
        api.queryScript = [
          // The only attempt: no further budget read follows it, so
          // the catch's own read is what observes the generation.
          () {
            api.crateApiNtsNtsClockInvalidate();
            throw const ffi.NtsError.network(message: 'reset by peer');
          },
        ];
        await expectLater(
          ntsGetTimeStrict(spec: spec, context: ctx),
          throwsA(
            clockFault(
              ClockFaultStage.awaitResult,
              isA<StrictClockInvalidated>().having(
                (e) => e.reason,
                'reason',
                StrictClockInvalidationReason.nativeGeneration,
              ),
              trustBackend: TrustBackend.platform,
            ),
          ),
        );
        expect(api.queryDispatches, 1);
        expect(ctx.isValid, isFalse);
      });

      test('a native generation change while a query is in flight fails '
          'the call at awaitResult before the sample is attributed, even '
          'for an in-window stamp', () async {
        final ctx = StrictClockContext.resolveForTesting();
        api.nextWarm = _ffiWarm(2);
        api.queryScript = [
          // Stamped under the *new* generation: the receipt is real,
          // numerically fresh, and not this context's. The read owed
          // for the `await` sees the retired generation first, so the
          // call reports the clock event rather than its symptom (a
          // foreign receipt at attribution — see AC5 for that case on
          // a context whose own reads succeed).
          () {
            api.crateApiNtsNtsClockInvalidate();
            return strictSample();
          },
          () => strictSample(),
        ];
        await expectLater(
          ntsGetTimeStrict(spec: spec, context: ctx),
          throwsA(
            clockFault(
              ClockFaultStage.awaitResult,
              isA<StrictClockInvalidated>().having(
                (e) => e.reason,
                'reason',
                StrictClockInvalidationReason.nativeGeneration,
              ),
              trustBackend: TrustBackend.platform,
            ),
          ),
        );
        // Not tolerated as a burst failure: the second query never ran.
        expect(api.queryDispatches, 1);
        expect(ctx.isValid, isFalse);
      });

      test('a fault after a query reports the backend that query ran '
          'against, not the warm-up\'s', () async {
        final ctx = StrictClockContext.resolveForTesting();
        // Another consumer replaced the session between the calls:
        // the warm-up handshook on the platform verifier, the query
        // ran on a re-handshaken custom-roots session.
        api.nextWarm = _ffiWarm(2, trustBackend: ffi.TrustBackend.platform);
        api.queryScript = [
          () {
            api.crateApiNtsNtsClockInvalidate();
            return strictSample(trustBackend: ffi.TrustBackend.custom);
          },
          () => strictSample(),
        ];
        await expectLater(
          ntsGetTimeStrict(spec: spec, context: ctx),
          throwsA(
            clockFault(
              ClockFaultStage.awaitResult,
              isA<StrictClockInvalidated>().having(
                (e) => e.reason,
                'reason',
                StrictClockInvalidationReason.nativeGeneration,
              ),
              trustBackend: TrustBackend.custom,
            ),
          ),
        );
        expect(api.queryDispatches, 1);
      });

      test('a fault after a failing query reports the backend the query '
          'error resolved, not the warm-up\'s', () async {
        final ctx = StrictClockContext.resolveForTesting();
        api.nextWarm = _ffiWarm(1, trustBackend: ffi.TrustBackend.platform);
        api.queryScript = [
          () {
            api.crateApiNtsNtsClockInvalidate();
            throw const ffi.NtsError.network(
              message: 'reset by peer',
              trustBackend: ffi.TrustBackend.webpkiRoots,
            );
          },
        ];
        await expectLater(
          ntsGetTimeStrict(spec: spec, context: ctx),
          throwsA(
            clockFault(
              ClockFaultStage.awaitResult,
              isA<StrictClockInvalidated>().having(
                (e) => e.reason,
                'reason',
                StrictClockInvalidationReason.nativeGeneration,
              ),
              trustBackend: TrustBackend.webpkiRoots,
            ),
          ),
        );
        expect(api.queryDispatches, 1);
      });

      test('a query error that resolved no backend keeps the last one '
          'this call resolved', () async {
        final ctx = StrictClockContext.resolveForTesting();
        api.nextWarm = _ffiWarm(1, trustBackend: ffi.TrustBackend.custom);
        api.queryScript = [
          () {
            api.crateApiNtsNtsClockInvalidate();
            // A re-handshake that failed before resolving a backend.
            throw const ffi.NtsError.timeout(
              phase: ffi.TimeoutPhase.dnsTimeout,
            );
          },
        ];
        await expectLater(
          ntsGetTimeStrict(spec: spec, context: ctx),
          throwsA(
            clockFault(
              ClockFaultStage.awaitResult,
              isA<StrictClockInvalidated>(),
              trustBackend: TrustBackend.custom,
            ),
          ),
        );
      });

      test(
        'a bridge reset while a query is parked is reported at '
        'awaitResult even when the sample it returns has no receipt',
        () async {
          final ctx = StrictClockContext.resolveForTesting();
          api.nextWarm = _ffiWarm(2);
          // An unattributable sample is refused without reading the
          // context; the read owed for the `await` must come first so
          // the lifecycle fault is not hidden behind MissingReceipt.
          api.queryScript = [
            () => strictSample(generation: 0),
            () => strictSample(),
          ];
          var calls = 0;
          api.asyncGate = () async {
            // The handshake passes through; reset the bridge while the
            // first query is parked.
            if (++calls == 2) {
              api.asyncGate = null;
              NtsBridge.dispose();
              NtsRustLib.initMock(api: api);
            }
          };
          await expectLater(
            ntsGetTimeStrict(spec: spec, context: ctx),
            throwsA(
              clockFault(
                ClockFaultStage.awaitResult,
                isA<StrictClockInvalidated>().having(
                  (e) => e.reason,
                  'reason',
                  StrictClockInvalidationReason.bridgeReset,
                ),
                trustBackend: TrustBackend.platform,
              ),
            ),
          );
          expect(api.queryDispatches, 1);
        },
      );

      test('a fault on the projection read fails the call after every '
          'sample was accepted', () async {
        final ctx = StrictClockContext.resolveForTesting();
        api.nextWarm = _ffiWarm(2);
        api.queryScript = [
          () => strictSample(),
          // The second query fails on the wire, so the burst ends with
          // one accepted sample. Two strict reads follow: the
          // post-`await` read owed by the failed query, which must
          // still succeed, and then the projection anchor. Arm the
          // fault for the second one from inside the throw.
          () {
            var reads = 0;
            api.onStrictRead = () {
              if (++reads == 2) {
                api.onStrictRead = null;
                api.nextStrictThrow = const ffi.NtsClockFault.syscallFailed(
                  errno: 22,
                );
              }
            };
            throw const ffi.NtsError.network(message: 'reset by peer');
          },
        ];
        await expectLater(
          ntsGetTimeStrict(spec: spec, context: ctx),
          throwsA(
            clockFault(
              ClockFaultStage.projection,
              isA<StrictClockSourceFault>().having((e) => e.errno, 'errno', 22),
              trustBackend: TrustBackend.platform,
            ),
          ),
        );
        expect(api.queryDispatches, 2);
        expect(ctx.isValid, isFalse);
      });

      test('a native suspendedInFlight verdict is a per-sample failure '
          'the next sample retries, and fails the call only when every '
          'sample carries it', () async {
        final ctx = StrictClockContext.resolveForTesting();
        ffi.NtsError suspended() => ffi.NtsError.clockFault(
          stage: ffi.ClockFaultStage.receipt,
          fault: ffi.NtsClockFault.suspendedInFlight(
            boottimeMicros: PlatformInt64Util.from(3_000_000),
            monotonicMicros: PlatformInt64Util.from(20_000),
          ),
          generation: PlatformInt64Util.from(api.strictGeneration),
          trustBackend: ffi.TrustBackend.platform,
        );
        api.nextWarm = _ffiWarm(2);
        api.queryScript = [suspended(), () => strictSample()];
        final synced = await ntsGetTimeStrict(spec: spec, context: ctx);
        expect(synced.samplesUsed, 1);
        expect(api.queryDispatches, 2);
        expect(ctx.isValid, isTrue);

        api.reset();
        api.nextWarm = _ffiWarm(2);
        api.queryScript = [suspended(), suspended()];
        await expectLater(
          ntsGetTimeStrict(spec: spec, context: ctx),
          throwsA(
            clockFault(
              ClockFaultStage.receipt,
              isA<StrictClockSuspendedInFlight>()
                  .having((e) => e.boottimeMicros, 'boottime', 3_000_000)
                  .having((e) => e.monotonicMicros, 'monotonic', 20_000),
              trustBackend: TrustBackend.platform,
            ),
          ),
        );
        expect(api.queryDispatches, 2);
        // A wire-level verdict says nothing against the context.
        expect(ctx.isValid, isTrue);
      });

      test('any other native clock fault fails the call at once, whether '
          'a sample already landed or another could still be '
          'dispatched', () async {
        final ctx = StrictClockContext.resolveForTesting();
        // The mock does not advance the generation on a scripted
        // fault, so a context read after it would still succeed: the
        // fault has to be refused on its own account, not caught by a
        // later read.
        ffi.NtsError regressed() => ffi.NtsError.clockFault(
          stage: ffi.ClockFaultStage.receipt,
          fault: ffi.NtsClockFault.regression(
            previous: PlatformInt64Util.from(3_000_000),
            observed: PlatformInt64Util.from(2_999_000),
          ),
          generation: PlatformInt64Util.from(api.strictGeneration),
          trustBackend: ffi.TrustBackend.platform,
        );
        final matcher = clockFault(
          ClockFaultStage.receipt,
          isA<StrictClockRegression>()
              .having((e) => e.previous, 'previous', 3_000_000)
              .having((e) => e.observed, 'observed', 2_999_000),
          trustBackend: TrustBackend.platform,
        );

        // A sample already accepted does not outrank the fault.
        api.nextWarm = _ffiWarm(2);
        api.queryScript = [() => strictSample(), regressed()];
        await expectLater(
          ntsGetTimeStrict(spec: spec, context: ctx),
          throwsA(matcher),
        );
        expect(api.queryDispatches, 2);

        // Nor is a later sample dispatched on the failed clock.
        api.reset();
        api.nextWarm = _ffiWarm(2);
        api.queryScript = [regressed(), () => strictSample()];
        await expectLater(
          ntsGetTimeStrict(spec: spec, context: ctx),
          throwsA(matcher),
        );
        expect(api.queryDispatches, 1);
      });

      test('a suspendedInFlight verdict still owes the post-await read, '
          'so a generation advance behind it fails the call as '
          'invalidated rather than as the per-sample verdict', () async {
        final ctx = StrictClockContext.resolveForTesting();
        final suspended = ffi.NtsError.clockFault(
          stage: ffi.ClockFaultStage.receipt,
          fault: ffi.NtsClockFault.suspendedInFlight(
            boottimeMicros: PlatformInt64Util.from(3_000_000),
            monotonicMicros: PlatformInt64Util.from(20_000),
          ),
          generation: PlatformInt64Util.from(api.strictGeneration),
          trustBackend: ffi.TrustBackend.platform,
        );
        api.nextWarm = _ffiWarm(1);
        api.queryScript = [
          () {
            api.crateApiNtsNtsClockInvalidate();
            throw suspended;
          },
        ];
        await expectLater(
          ntsGetTimeStrict(spec: spec, context: ctx),
          throwsA(
            clockFault(
              ClockFaultStage.awaitResult,
              isA<StrictClockInvalidated>().having(
                (e) => e.reason,
                'reason',
                StrictClockInvalidationReason.nativeGeneration,
              ),
              trustBackend: TrustBackend.platform,
            ),
          ),
        );
        expect(api.queryDispatches, 1);
        expect(ctx.isValid, isFalse);
      });

      for (final delta in [-1, 0, 10, 11]) {
        test('strict receipt at $delta µs relative to dispatch with first '
            'return at 10 µs', () async {
          final dispatch = api.crateApiNtsNtsBoottimeMicros();
          final returned = dispatch + 10;
          final stamp = dispatch + delta;
          api.onStrictRead = () => api.strictMicrosOverride = dispatch;
          final ctx = StrictClockContext.resolveForTesting();
          api.nextWarm = _ffiWarm(1);
          api.queryScript = [
            () {
              // A second read would accept even the +11 receipt.
              var now = returned;
              api.onStrictRead = () => api.strictMicrosOverride = now++;
              return strictSample(stampMicros: stamp);
            },
          ];
          final invalidates = api.clockInvalidateCalls;
          final call = ntsGetTimeStrict(spec: spec, context: ctx);
          if (delta == 0 || delta == 10) {
            expect((await call).referenceMicros, stamp);
            expect(ctx.isValid, isTrue);
            expect(api.clockInvalidateCalls, invalidates);
            return;
          }
          await expectLater(
            call,
            throwsA(
              clockFault(
                ClockFaultStage.attribution,
                isA<StrictClockRegression>()
                    .having(
                      (e) => e.previous,
                      'previous',
                      delta < 0 ? dispatch : stamp,
                    )
                    .having(
                      (e) => e.observed,
                      'observed',
                      delta < 0 ? stamp : returned,
                    ),
                trustBackend: TrustBackend.platform,
              ),
            ),
          );
          expect(
            ctx.invalidationReason,
            StrictClockInvalidationReason.regression,
          );
          expect(api.clockInvalidateCalls, invalidates + 1);
        });
      }

      test('a stamp that predates the dispatch of the query returning it '
          'is a Regression, even when it is above the admission '
          'reading', () async {
        final ctx = StrictClockContext.resolveForTesting();
        api.nextWarm = _ffiWarm(2);
        var stale = 0;
        api.queryScript = [
          () {
            // Taken after admission, so it clears `start`; the suspend
            // offset then moves the clock on so the second dispatch's
            // reading is strictly above it.
            stale = api.crateApiNtsNtsBoottimeMicros();
            api.suspendOffsetMicros += 1_000;
            throw const ffi.NtsError.network(message: 'eof');
          },
          () => strictSample(stampMicros: stale),
        ];
        await expectLater(
          ntsGetTimeStrict(spec: spec, context: ctx),
          throwsA(
            clockFault(
              ClockFaultStage.attribution,
              isA<StrictClockRegression>().having(
                (e) => e.observed,
                'observed',
                predicate<int>((v) => v == stale),
              ),
            ),
          ),
        );
        expect(api.queryDispatches, 2);
        expect(ctx.isValid, isFalse);
        expect(
          ctx.invalidationReason,
          StrictClockInvalidationReason.regression,
        );
      });

      test('the returned projection fails closed once the context is '
          'invalidated, and a fresh probe does not revive it', () async {
        final ctx = StrictClockContext.resolveForTesting();
        api.nextWarm = _ffiWarm(1);
        api.queryScript = [() => strictSample()];
        final synced = await ntsGetTimeStrict(spec: spec, context: ctx);
        expect(synced.utcNow(), isA<DateTime>());
        api.crateApiNtsNtsClockInvalidate();
        expect(
          synced.utcNow,
          throwsA(
            isA<StrictClockInvalidated>().having(
              (e) => e.reason,
              'reason',
              StrictClockInvalidationReason.nativeGeneration,
            ),
          ),
        );
        expect(synced.isValid, isFalse);
        // A new context reads fine on the new generation; the old
        // projection stays dead.
        expect(
          StrictClockContext.resolveForTesting().now().micros,
          isNonNegative,
        );
        expect(synced.elapsedSinceSync, throwsA(isA<StrictClockInvalidated>()));
      });
    });

    group('AC3: absent versus foreign receipt', () {
      test('an absent receipt with an in-window numeric stamp is '
          'MissingReceipt on the strict path and accepted by the legacy '
          'path', () async {
        // Generation 0 is the "never stamped" marker. The numeric
        // stamp is fresh, so plausibility alone would accept it.
        api.nextWarm = _ffiWarm(1);
        api.queryScript = [() => strictSample(generation: 0)];
        final legacy = await ntsGetTime(spec: spec);
        expect(legacy.samplesUsed, 1);

        api.reset();
        final ctx = StrictClockContext.resolveForTesting();
        api.nextWarm = _ffiWarm(2);
        api.queryScript = [
          () => strictSample(generation: 0),
          () => strictSample(),
        ];
        await expectLater(
          ntsGetTimeStrict(spec: spec, context: ctx),
          throwsA(
            clockFault(
              ClockFaultStage.attribution,
              isA<StrictClockMissingReceipt>(),
              trustBackend: TrustBackend.platform,
            ),
          ),
        );
        // Fails the call, not the sample: the valid second sample was
        // never requested.
        expect(api.queryDispatches, 1);
        // Attribution said nothing about the clock itself.
        expect(ctx.isValid, isTrue);
      });

      test('an in-window stamp under a stale generation is '
          'ForeignReceipt, distinct from MissingReceipt', () async {
        final ctx = StrictClockContext.resolveForTesting();
        api.nextWarm = _ffiWarm(1);
        final stale = ctx.generation - 1;
        api.queryScript = [() => strictSample(generation: stale)];
        await expectLater(
          ntsGetTimeStrict(spec: spec, context: ctx),
          throwsA(
            clockFault(
              ClockFaultStage.attribution,
              isA<StrictClockForeignReceipt>()
                  .having((e) => e.observedGeneration, 'observed', stale)
                  .having(
                    (e) => e.expectedGeneration,
                    'expected',
                    ctx.generation,
                  )
                  .having(
                    (e) => e.observedBackend,
                    'observedBackend',
                    ctx.descriptor.backend,
                  ),
            ),
          ),
        );
        expect(ctx.isValid, isTrue);
      });

      test('an in-window stamp from another backend on the live '
          'generation is ForeignReceipt naming both backends', () async {
        final ctx = StrictClockContext.resolveForTesting();
        api.nextWarm = _ffiWarm(1);
        api.queryScript = [
          () => strictSample(backend: ffi.NtsClockBackend.linuxBoottime),
        ];
        await expectLater(
          ntsGetTimeStrict(spec: spec, context: ctx),
          throwsA(
            clockFault(
              ClockFaultStage.attribution,
              isA<StrictClockForeignReceipt>()
                  .having(
                    (e) => e.expectedBackend,
                    'expectedBackend',
                    ClockBackend.appleContinuous,
                  )
                  .having(
                    (e) => e.observedBackend,
                    'observedBackend',
                    ClockBackend.linuxBoottime,
                  ),
            ),
          ),
        );
      });

      test('a correctly attributed stamp below the admission reading is '
          'a Regression that invalidates the context', () async {
        final ctx = StrictClockContext.resolveForTesting();
        api.nextWarm = _ffiWarm(1);
        final below = api.crateApiNtsNtsBoottimeMicros() - 1;
        api.queryScript = [() => strictSample(stampMicros: below)];
        final invalidates = api.clockInvalidateCalls;
        await expectLater(
          ntsGetTimeStrict(spec: spec, context: ctx),
          throwsA(
            clockFault(
              ClockFaultStage.attribution,
              isA<StrictClockRegression>().having(
                (e) => e.observed,
                'observed',
                below,
              ),
            ),
          ),
        );
        expect(ctx.isValid, isFalse);
        expect(
          ctx.invalidationReason,
          StrictClockInvalidationReason.regression,
        );
        expect(api.clockInvalidateCalls, invalidates + 1);
      });
    });

    group('AC4: suspend, expiry versus regression, stale completions, '
        'shared gate', () {
      test(
        'a suspend that spends the budget between the admission read '
        'and the handshake is timeout(ntp) with nothing dispatched',
        () async {
          final ctx = StrictClockContext.resolveForTesting();
          api.nextWarm = _ffiWarm(8);
          var reads = 0;
          api.onStrictRead = () {
            if (++reads == 2) api.suspendOffsetMicros += 8_000_000;
          };
          await expectLater(
            ntsGetTimeStrict(spec: spec, context: ctx),
            throwsA(
              isA<NtsErrorTimeout>()
                  .having((e) => e.phase, 'phase', TimeoutPhase.ntp)
                  .having((e) => e.trustBackend, 'trustBackend', isNull),
            ),
          );
          expect(api.lastWarmTimeoutMs, isNull);
          expect(api.queryDispatches, 0);
          // Expired, not regressed: the context is still good.
          expect(ctx.isValid, isTrue);
        },
      );

      test('a suspend during the handshake exhausts the burst budget: '
          'timeout(ntp) attributed to the handshake backend', () async {
        final ctx = StrictClockContext.resolveForTesting();
        api.nextWarm = _ffiWarm(8, trustBackend: ffi.TrustBackend.custom);
        api.asyncGate = () async {
          api.asyncGate = null;
          api.suspendOffsetMicros += 9_000_000;
        };
        await expectLater(
          ntsGetTimeStrict(spec: spec, context: ctx),
          throwsA(
            isA<NtsErrorTimeout>()
                .having((e) => e.phase, 'phase', TimeoutPhase.ntp)
                .having(
                  (e) => e.trustBackend,
                  'trustBackend',
                  TrustBackend.custom,
                ),
          ),
        );
        expect(api.queryDispatches, 0);
        expect(ctx.isValid, isTrue);
      });

      test('a queued strict waiter whose budget a suspend consumed is '
          'timeout(bridgeSaturation) and never dispatches', () async {
        final ctx = StrictClockContext.resolveForTesting();
        final gate = Completer<void>();
        api.asyncGate = () => gate.future;
        final holder = ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
        final queued = ntsQuery(
          spec: spec,
          context: ctx,
          bridgeConcurrencyCap: 1,
          timeout: const Duration(seconds: 10),
        );
        api.suspendOffsetMicros += const Duration(seconds: 11).inMicroseconds;
        await expectLater(
          queued,
          throwsA(
            isA<NtsErrorTimeout>().having(
              (e) => e.phase,
              'phase',
              TimeoutPhase.bridgeSaturation,
            ),
          ),
        );
        expect(api.queryDispatches, 1);
        expect(ctx.isValid, isTrue);
        api.asyncGate = null;
        gate.complete();
        await holder;
      });

      test('a queued strict waiter whose context regresses is '
          'clockFault(admission), not a timeout', () async {
        final ctx = StrictClockContext.resolveForTesting();
        final gate = Completer<void>();
        api.asyncGate = () => gate.future;
        final holder = ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
        final enqueuedAt = api.crateApiNtsNtsBoottimeMicros();
        final queued = ntsQuery(
          spec: spec,
          context: ctx,
          bridgeConcurrencyCap: 1,
          timeout: const Duration(seconds: 10),
        );
        // The next strict read is the sweep's: pin it below the
        // enqueue reading.
        api.strictMicrosOverride = enqueuedAt - 1;
        await expectLater(
          queued,
          throwsA(
            clockFault(
              ClockFaultStage.admission,
              isA<StrictClockRegression>(),
              trustBackend: isNull,
            ),
          ),
        );
        expect(api.queryDispatches, 1);
        expect(ctx.isValid, isFalse);
        api.asyncGate = null;
        gate.complete();
        await holder;
      });

      test('a queued strict waiter whose context faults while parked '
          'fails without dispatching, and the slot goes to a legacy '
          'survivor', () async {
        final ctx = StrictClockContext.resolveForTesting();
        final gate = Completer<void>();
        api.asyncGate = () => gate.future;
        final holder = ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
        final strictWaiter = ntsQuery(
          spec: spec,
          context: ctx,
          bridgeConcurrencyCap: 1,
          timeout: const Duration(seconds: 30),
        );
        final legacyWaiter = ntsQuery(
          spec: spec,
          bridgeConcurrencyCap: 1,
          timeout: const Duration(seconds: 30),
        );
        api.nextStrictThrow = const ffi.NtsClockFault.unsupported();
        await expectLater(
          strictWaiter,
          throwsA(
            clockFault(
              ClockFaultStage.admission,
              isA<StrictClockUnsupported>(),
            ),
          ),
        );
        expect(api.queryDispatches, 1);
        api.asyncGate = null;
        gate.complete();
        await Future.wait([holder, legacyWaiter]);
        expect(api.queryDispatches, 2);
        expect(api.asyncMaxInFlight, 1);
      });

      test('a strict waiter whose context faults on the read that charges '
          'its queue wait releases the slot it was just granted', () async {
        final ctx = StrictClockContext.resolveForTesting();
        final gate = Completer<void>();
        api.asyncGate = () => gate.future;
        final holder = ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
        final strictWaiter = ntsQuery(
          spec: spec,
          context: ctx,
          bridgeConcurrencyCap: 1,
          timeout: const Duration(seconds: 30),
        );
        // Short budget so a leaked slot shows up as this waiter's
        // `timeout(bridgeSaturation)` rather than a hung test.
        final legacyWaiter = ntsQuery(
          spec: spec,
          bridgeConcurrencyCap: 1,
          timeout: const Duration(seconds: 2),
        );
        // The holder's release sweeps the queue: read 1 is the sweep's
        // verdict, which admits the strict waiter and takes the slot on
        // its behalf; read 2 charges the queue wait once admitted.
        var reads = 0;
        api.onStrictRead = () {
          if (++reads == 2) {
            api.nextStrictThrow = const ffi.NtsClockFault.unsupported();
          }
        };
        api.asyncGate = null;
        gate.complete();
        await holder;
        await expectLater(
          strictWaiter,
          throwsA(
            clockFault(
              ClockFaultStage.admission,
              isA<StrictClockUnsupported>(),
            ),
          ),
        );
        expect(reads, 2);
        await legacyWaiter;
        expect(api.queryDispatches, 2);
        expect(api.asyncMaxInFlight, 1);
      });

      test('an already-invalid context fails at enqueue without taking '
          'a queue entry', () async {
        final ctx = StrictClockContext.resolveForTesting()..invalidate();
        final gate = Completer<void>();
        api.asyncGate = () => gate.future;
        final holder = ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
        final reads = api.strictReadCalls;
        await expectLater(
          ntsQuery(spec: spec, context: ctx, bridgeConcurrencyCap: 1),
          throwsA(
            clockFault(
              ClockFaultStage.admission,
              isA<StrictClockInvalidated>().having(
                (e) => e.reason,
                'reason',
                StrictClockInvalidationReason.explicit,
              ),
            ),
          ),
        );
        expect(api.strictReadCalls, reads);
        api.asyncGate = null;
        gate.complete();
        await holder;
        expect(api.queryDispatches, 1);
      });

      test('a legacy holder releasing admits a strict waiter, whose '
          'queue wait is charged on its own context', () async {
        final ctx = StrictClockContext.resolveForTesting();
        final gate = Completer<void>();
        api.asyncGate = () => gate.future;
        final holder = ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
        final queued = ntsWarmCookies(
          spec: spec,
          context: ctx,
          bridgeConcurrencyCap: 1,
          timeout: const Duration(seconds: 30),
        );
        // Slept 5s while queued: strict metering charges it. The
        // forwarded value rounds a live sub-ms remainder up, so the
        // bound is inclusive.
        api.suspendOffsetMicros += const Duration(seconds: 5).inMicroseconds;
        api.asyncGate = null;
        gate.complete();
        await Future.wait([holder, queued]);
        expect(api.lastWarmTimeoutMs, lessThanOrEqualTo(25_000));
        expect(api.lastWarmTimeoutMs, greaterThan(20_000));
        expect(ctx.isValid, isTrue);
      });

      test('a strict call whose context faults while parked does not '
          'disturb a legacy call sharing the gate', () async {
        final ctx = StrictClockContext.resolveForTesting();
        final gate = Completer<void>();
        api.asyncGate = () => gate.future;
        final legacyHolder = ntsQuery(spec: spec, bridgeConcurrencyCap: 1);
        api.nextWarm = _ffiWarm(1);
        final strictCall = ntsGetTimeStrict(spec: spec, context: ctx);
        // `getTime` uses the default cap (4), so its handshake was
        // admitted alongside the cap-1 legacy holder and is parked on
        // the same gate. Fault the context while both are parked.
        api.nextStrictThrow = const ffi.NtsClockFault.unsupported();
        api.asyncGate = null;
        gate.complete();
        await expectLater(
          strictCall,
          throwsA(
            clockFault(
              ClockFaultStage.awaitResult,
              isA<StrictClockUnsupported>(),
            ),
          ),
        );
        await legacyHolder;
        expect(api.queryDispatches, 1);
        expect(api.asyncInFlight, 0);
      });
    });

    group('AC5: a successful probe cannot certify a foreign acquisition', () {
      test('a sample acquired under a previous context is rejected by a '
          'fresh context whose own reads all succeed', () async {
        final old = StrictClockContext.resolveForTesting();
        final acquiredUnder = old.generation;
        // Acquire the receipt under `old`, then retire that generation
        // as a native invalidate would.
        final foreign = strictSample(generation: acquiredUnder);
        api.crateApiNtsNtsClockInvalidate();
        final fresh = StrictClockContext.resolveForTesting();
        expect(fresh.generation, acquiredUnder + 1);
        expect(fresh.now().micros, isNonNegative);
        expect(old.now, throwsA(isA<StrictClockInvalidated>()));

        api.nextWarm = _ffiWarm(1);
        api.queryScript = [foreign];
        await expectLater(
          ntsGetTimeStrict(spec: spec, context: fresh),
          throwsA(
            clockFault(
              ClockFaultStage.attribution,
              isA<StrictClockForeignReceipt>().having(
                (e) => e.observedGeneration,
                'observed',
                acquiredUnder,
              ),
            ),
          ),
        );
        // `fresh` reads fine before and after; the probe is not the
        // certificate, the receipt is.
        expect(fresh.isValid, isTrue);
        expect(fresh.now().micros, isNonNegative);
      });

      test('a StrictSyncedTime cannot be anchored on a reading from a '
          'retired generation', () {
        // The check is provenance, not identity: a reading from another
        // context in the same generation is indistinguishable from one
        // of `b`'s own and is accepted. Retire `a`'s generation so the
        // anchor is genuinely incompatible.
        final a = StrictClockContext.resolveForTesting();
        final anchorA = a.now();
        api.crateApiNtsNtsClockInvalidate();
        final b = StrictClockContext.resolveForTesting();
        final anchorB = b.now();
        expect(anchorB.micros, isNonNegative);
        final foreign = isA<StrictClockGenerationIncompatible>()
            .having((e) => e.expected, 'expected', b.generation)
            .having((e) => e.actual, 'actual', anchorA.generation);
        expect(
          () => StrictSyncedTime(
            context: b,
            anchor: anchorA,
            reference: anchorB,
            utcUnixMicros: 1,
            roundTripMicros: 0,
            samplesUsed: 1,
            trustBackend: TrustBackend.platform,
          ),
          throwsA(foreign),
        );
        // The reference is checked on its own: a valid anchor does not
        // carry a retired receipt through, so an exported reference is
        // always one this context's coordinate attributed.
        expect(
          () => StrictSyncedTime(
            context: b,
            anchor: anchorB,
            reference: anchorA,
            utcUnixMicros: 1,
            roundTripMicros: 0,
            samplesUsed: 1,
            trustBackend: TrustBackend.platform,
          ),
          throwsA(foreign),
        );
        // A foreign anchor or reference is the caller's error, not
        // evidence against the receiving context.
        expect(b.isValid, isTrue);
      });
    });
  });

  group('adversarial cross-layer regressions (nts-flr8.6)', () {
    // Hermetic evidence only, like the groups above: every context is
    // `testInjected` and the boot scope comes from a scripted provider
    // under the hermetic id. Native multi-engine and physical-device
    // evidence is the platform-validation bead's, not this group's.
    const hermetic = kHermeticBootScopeProviderId;
    const descriptor = ClockSourceDescriptor(
      backend: ClockBackend.appleContinuous,
      semanticsVersion: 1,
      conversionVersion: 1,
    );
    BootScope scope() => BootScope(providerId: hermetic, token: const [0x6]);
    _ScriptedBootScopeProvider provider() =>
        _ScriptedBootScopeProvider(hermetic, [scope()]);

    // A scripted coordinate: every strict read returns `clock`. `base`
    // sits above the shared stopwatch timeline and on a whole
    // millisecond, so the fixture's ms-normalised model reference is
    // exact.
    late int base;
    late int clock;
    setUp(() {
      base =
          (api.crateApiNtsNtsBoottimeMicros() ~/ 1000 + 1) * 1000 + 20_000_000;
      clock = base;
      api.onStrictRead = () => api.strictMicrosOverride = clock;
    });

    tearDown(() {
      if (NtsBridge.state == NtsBridgeState.uninitialized) {
        NtsRustLib.initMock(api: api);
      }
      NtsBridge.debugReset();
    });

    test('a zero reading is a value, not an absence', () {
      // The Dart counterpart of the Rust `zero_and_equal_readings_are_valid`
      // case: `0` is the coordinate's origin, and nothing on this
      // surface may read it as a missing sample. Absence is carried by
      // the generation, never by the magnitude.
      clock = 0;
      final ctx = StrictClockContext.resolveForTesting();
      final a = ctx.now();
      final b = ctx.now();
      expect(a.micros, 0);
      expect(b, a);
      expect(ctx.elapsedSince(a), Duration.zero);
      expect(ctx.isValid, isTrue);
      // The origin is an exportable reference too: the domain check is
      // `>= 0`, so `0` is not a sentinel there either.
      expect(
        SameBootReference(
          referenceMicros: 0,
          descriptor: descriptor,
          scope: scope(),
        ).referenceMicros,
        0,
      );
    });

    test('a fault the strict surface reports leaves the legacy clock '
        'handing out values a caller cannot tell apart', () {
      // The Dart statement of the two contracts on one seam, and the
      // reason no strict operation accepts a legacy value: at the
      // moment the strict context fails closed, `MonotonicClock` is
      // still returning bare integers with no provenance and no
      // failure mode, so a caller mixing the two sees nothing wrong.
      final ctx = StrictClockContext.resolveForTesting();
      final legacyBefore = MonotonicClock.instance.nowMicros();
      api.nextStrictThrow = const ffi.NtsClockFault.syscallFailed(errno: 5);
      expect(
        ctx.now,
        throwsA(
          isA<StrictClockSourceFault>()
              .having((e) => e.kind, 'kind', SourceFaultKind.syscallFailed)
              .having((e) => e.errno, 'errno', 5),
        ),
      );
      expect(ctx.isValid, isFalse);
      final legacyAfter = MonotonicClock.instance.nowMicros();
      expect(legacyAfter, greaterThanOrEqualTo(legacyBefore));
      // The refusal is terminal on the strict side while the legacy
      // side keeps going, so the divergence is permanent, not a blip.
      expect(
        ctx.now,
        throwsA(
          isA<StrictClockInvalidated>().having(
            (e) => e.reason,
            'reason',
            StrictClockInvalidationReason.sourceFault,
          ),
        ),
      );
      expect(
        MonotonicClock.instance.nowMicros(),
        greaterThanOrEqualTo(legacyAfter),
      );
    });

    test('C6: the sub-millisecond residue survives every hop, an inexact '
        'consumer mapping is rejected rather than rounded, and a '
        'repeated import on one receiver neither resets nor '
        'double-counts the age', () async {
      // The consumer's ms-normalised model reference (1,234,000 us) is
      // 567 us below the physical receipt (1,234,567 us). The package
      // never learns of that grid: it carries the physical value
      // unrounded through export, bind and ageing, so the residue
      // stays the consumer's to hold and an inexact mapping stays the
      // consumer's to reject — nothing here silently repairs one.
      const utcMicros = 1_700_000_000_000 * 1000;
      final receipt = base + 1_234_567;
      final model = base + 1_234_000;
      final producer = StrictClockContext.resolveForTesting();
      clock = receipt;
      final reference = producer.now();
      clock = base + 1_300_000;
      final time = StrictSyncedTime(
        context: producer,
        anchor: producer.now(),
        reference: reference,
        utcUnixMicros: utcMicros,
        roundTripMicros: 0,
        samplesUsed: 1,
        trustBackend: TrustBackend.platform,
      );

      clock = base + 4_000_111;
      final exported = await producer.exportReference(
        time,
        provider: provider(),
      );
      expect(exported.referenceMicros, receipt);
      expect(exported.referenceMicros - model, 567);

      // The rejection the residue makes possible. A consumer whose
      // model grid is whole milliseconds and which refuses to guess
      // must be able to *see* that the receipt does not sit on it. The
      // package hands over the physical value, so the mapping fails
      // where it should; a surface that had rounded to fit would have
      // made this rejection unreachable and the error silent.
      int toModelMs(int micros) {
        if (micros % 1000 != 0) {
          throw ArgumentError.value(
            micros,
            'micros',
            'not representable on the model millisecond grid',
          );
        }
        return micros ~/ 1000;
      }

      expect(() => toModelMs(exported.referenceMicros), throwsArgumentError);
      expect(toModelMs(model), model ~/ 1000);

      // A second process: the producer's generation stays live on its
      // own counter while this side's has moved on.
      api.otherLiveGenerations.add(producer.generation);
      api.strictGeneration += 5;
      clock = base + 5_000_123;
      final receiver = StrictClockContext.resolveForTesting();
      final first = await receiver.bindReference(
        exported,
        provider: provider(),
      );
      expect(first.micros, receipt);
      // The refusal survives the round trip: binding did not quietly
      // snap the coordinate onto the consumer's grid on the way.
      expect(() => toModelMs(first.micros), throwsArgumentError);
      final age1 =
          receiver.elapsedSince(first).inMicroseconds + (receipt - model);
      expect(age1, 3_766_123);
      expect(utcMicros + age1, 1_700_000_003_766_123);

      // The same reference imported again on the same receiver, at the
      // fixture's second restore instant. The bind is a pure mapping of
      // the exported coordinate, so it yields the same reading and the
      // age advances by exactly the time the clock moved — no reset to
      // zero, no second helping of the span already counted, and the
      // projection lands on the fixture's value rather than near it.
      clock = base + 6_000_456;
      final second = await receiver.bindReference(
        exported,
        provider: provider(),
      );
      expect(second, first);
      final age2 =
          receiver.elapsedSince(second).inMicroseconds + (receipt - model);
      expect(age2 - age1, 6_000_456 - 5_000_123);
      expect(age2, 4_766_456);
      expect(utcMicros + age2, 1_700_000_004_766_456);
    });
  });
}
