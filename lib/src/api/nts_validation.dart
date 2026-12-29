// Input validation and deprecated-parameter resolution.
//
// Part of the nts.dart library; see that file for the imports,
// re-exports, and defaults these declarations rely on.

part of 'nts.dart';

// --- input validation -----------------------------------------------
//
// Run before every wrapper dispatches into the FFI layer. The three
// FFI-bound integer arguments hit FRB-generated `sse_encode_u_16` /
// `sse_encode_u_32` codecs that `RangeError` on out-of-range values
// before the Rust code ever runs, which would escape the wrapper's
// `on ffi.NtsError catch` contract and surface to consumers as a
// non-`NtsError` exception. Validating up front and translating to
// `NtsError.invalidSpec` keeps the wrapper's "single error surface"
// promise honest.
//
// `port` is restricted to the semantically meaningful range `1..65535`
// rather than the encoder's `0..65535`: Rust's spec validator already
// rejects `port == 0` with its own `InvalidSpec("port must be
// non-zero")`, and front-loading the check produces a wrapper-authored
// `NtsError.invalidSpec` on the returned `Future` (the four wrapper
// entry points are `async`, so the error materialises on `await`)
// before any FFI dispatch instead of a Rust-authored one after a
// futile FFI hop. `timeout` (in milliseconds) and `dnsConcurrencyCap`
// are restricted to `1..0xFFFFFFFF`: zero used to be a sentinel for
// "inherit the Rust-side default" in 1.x and 3.0.x, but consumers are
// now steered toward the named `kDefault*` constants which expose the
// actual values. `bridgeConcurrencyCap` never crosses the FFI
// boundary (the gate is pure Dart), but it is held to the same
// `1..0xFFFFFFFF` range so the three cap/budget parameters share one
// validation contract.

const int _kU32Max = 0xFFFFFFFF;

// Upper bound on a resolved verification instant, mirroring
// `MAX_VERIFICATION_TIME_MS` in `rust/src/api/nts.rs`
// (9999-12-31T23:59:59Z). Anything above it cannot denote a real
// instant; front-loading the ceiling keeps far-future values on the
// same wrapper-authored `invalidSpec` surface as the other range
// checks instead of returning a Rust-authored message after a futile
// FFI hop.
const int _kMaxVerificationTimeMs = 253402300799000;

// --- verification-time policy resolution ------------------------------

typedef _ResolvedVerificationTime = ({bool isAtLeast, int ms});

// Validates and collapses the public `VerificationTime?` onto the
// epoch-ms pair the FFI layer carries.
//
// - Pre-epoch timestamps (including sub-millisecond negative instants
//   such as `-1 µs`) are rejected before rounding so ceiling arithmetic
//   for `AtLeast` cannot turn a negative sub-ms instant into `0 ms`.
// - `VerificationTimeExact` truncates sub-millisecond microseconds to
//   whole milliseconds (historic behaviour).
// - `VerificationTimeAtLeast` rounds sub-millisecond microseconds **up**
//   to the next whole millisecond (matching Rust's whole-second ceiling)
//   so the effective lower bound is never weakened below `floor`.
_ResolvedVerificationTime? _resolveVerificationTime(
  VerificationTime? verificationTime,
) {
  if (verificationTime == null) return null;
  final utc = verificationTime.timestamp.toUtc();
  final us = utc.microsecondsSinceEpoch;
  if (us < 0) {
    final ms = utc.millisecondsSinceEpoch;
    throw NtsError.invalidSpec(
      message:
          'verificationTime resolves to $ms ms ($us µs), which is '
          'before the Unix epoch; it must be a non-negative '
          'epoch-milliseconds instant',
    );
  }
  final bool isAtLeast;
  final int ms;
  switch (verificationTime) {
    case VerificationTimeExact():
      isAtLeast = false;
      ms = utc.millisecondsSinceEpoch;
    case VerificationTimeAtLeast():
      isAtLeast = true;
      ms = (us + 999) ~/ 1000;
  }
  if (ms > _kMaxVerificationTimeMs) {
    throw NtsError.invalidSpec(
      message:
          'verificationTime resolves to $ms ms, which '
          'exceeds $_kMaxVerificationTimeMs (9999-12-31T23:59:59Z); it '
          'must be a plausible epoch-milliseconds instant',
    );
  }
  return (isAtLeast: isAtLeast, ms: ms);
}

// --- ABI-mismatch interception ----------------------------------------
//
// A call can dispatch into the native library successfully and still
// fail on the way back: the FRB-generated codec decodes the returned
// bytes against the layout the bindings were generated for, and a
// library built from different Rust sources produces bytes that do
// not match. The failures surface from the codec as bare Dart
// `Error`s rather than as an `ffi.NtsError`, so they escape the
// `on ffi.NtsError catch` arms and reach consumers as a raw
// `RangeError (byteOffset)` naming neither the cause nor the fix.
//
// Two shapes are attributable to a layout disagreement, and the
// `failures produced by the real generated codec` tests pin that both
// are reachable and that nothing outside them is:
//
// - `RangeError` — a fixed-width decoder read past the end of a
//   buffer shorter than the layout expects, or a fieldless-enum index
//   past the end of the generated `values` list.
// - `UnimplementedError` — an enum discriminant the generated
//   `switch` has no arm for (see `sse_decode_nts_error`'s `default`).
//
// Deliberately *not* caught:
//
// - `ArgumentError` other than its `RangeError` subtype. Every decode
//   failure the generated codec actually produces is one of the two
//   shapes above, so a bare `ArgumentError` arriving here did not come
//   from the decoder — it is a mock mistake, a future FRB argument
//   bug, or an unrelated throw from inside the call. Converting it
//   would answer a real diagnostic with "rebuild the native library",
//   which sends the reader somewhere the fault is not.
// - `StateError`, which FRB's dispatcher throws for a missed
//   `NtsRustLib.init()`. That is a bootstrap ordering mistake with its
//   own documented remediation, and the four entry points' dartdoc
//   already promises it passes through unconverted.
//
// The wrapper validates its own arguments up front (via
// `_validateRanges` on the public entry points, or caller-side
// validation plus per-dispatch `_validateSpec` on `*Validated`), so an
// encode-side `RangeError` cannot reach here; anything of these shapes
// crossing this boundary originates in the decode path.
NtsError _abiMismatchError(Object cause) =>
    NtsError.abiMismatch(message: abiMismatchMessage(cause));

// Synchronous entry points dispatch through the same FRB table and
// decode through the same codecs, so they carry the same exposure.
// They have no `on ffi.NtsError catch` to widen — the Rust side
// cannot fail them — so the conversion is all they need.
T _syncGuard<T>(T Function() body) {
  try {
    return body();
  } catch (e, stack) {
    if (!isAbiDecodeFailure(e)) rethrow;
    Error.throwWithStackTrace(_abiMismatchError(e), stack);
  }
}

// One timer per native dispatch, only until the worker takes ownership.
// A timer wake is a hint: only the sleep-aware native clock decides expiry.
class _WorkerQueueWait {
  _WorkerQueueWait(this.budget, Duration timeout, this._fail) {
    _arm(timeout);
  }

  final ffi.NtsWorkerBudget budget;
  final int _epoch = _bridgeEpoch;
  final void Function(Object, StackTrace) _fail;
  final _enqueueTrace = StackTrace.current;
  late Timer _timer;

  void _arm(Duration remaining) {
    _timer = Timer(
      remaining < _kBridgeSweepSliceCap ? remaining : _kBridgeSweepSliceCap,
      _check,
    );
  }

  void _check() {
    // pendingMicros() uses the current entrypoint, not the one that
    // dispatched this call. The epoch catches a fast reinitialization;
    // the state check also covers a raw NtsRustLib.dispose(). Leave the
    // result, budget and slot to the original dispatch in either case.
    if (_epoch != _bridgeEpoch || NtsBridge.state != NtsBridgeState.native) {
      return;
    }
    try {
      final remaining = budget.pendingMicros()?.toInt();
      if (remaining == null) return; // The worker owns the deadline.
      if (remaining > 0) {
        _arm(Duration(microseconds: remaining));
        return;
      }
      _fail(
        const NtsError.timeout(phase: TimeoutPhase.bridgeSaturation),
        _enqueueTrace,
      );
    } on ffi.NtsError catch (error, stack) {
      _fail(_publicError(error), stack);
    } catch (error, stack) {
      _fail(
        isAbiDecodeFailure(error) ? _abiMismatchError(error) : error,
        stack,
      );
    }
  }

  void dispose() {
    _timer.cancel();
    budget.dispose();
  }
}

// Validating entry points for query and warmCookies, paired with their
// `*Validated` counterparts below. The per-client wrappers also pass the
// handle used by `call` so it can be checked after bridge admission.
Future<NtsTimeSample> _dispatchQuery({
  required NtsServerSpec spec,
  required Duration timeout,
  required int dnsConcurrencyCap,
  required int bridgeConcurrencyCap,
  required VerificationTime? verificationTime,
  required StrictClockContext? context,
  ffi.NtsClient? client,
}) async {
  final resolved = _validateRanges(
    spec: spec,
    timeout: timeout,
    dnsConcurrencyCap: dnsConcurrencyCap,
    bridgeConcurrencyCap: bridgeConcurrencyCap,
    verificationTime: verificationTime,
  );
  return _dispatchQueryValidated(
    spec: spec,
    timeout: timeout,
    dnsConcurrencyCap: dnsConcurrencyCap,
    bridgeConcurrencyCap: bridgeConcurrencyCap,
    resolvedVerificationTime: resolved,
    context: context,
    client: client,
  );
}

Future<NtsTimeSample> _dispatchQueryValidated({
  required NtsServerSpec spec,
  required Duration timeout,
  required int dnsConcurrencyCap,
  required int bridgeConcurrencyCap,
  required _ResolvedVerificationTime? resolvedVerificationTime,
  required StrictClockContext? context,
  Duration? attemptLimit,
  ffi.NtsClient? client,
}) => _dispatchValidated(
  spec: spec,
  timeout: timeout,
  caps: (dns: dnsConcurrencyCap, bridge: bridgeConcurrencyCap),
  resolvedVerificationTime: resolvedVerificationTime,
  context: context,
  attemptLimit: attemptLimit,
  client: client,
  call: (ffiSpec, ffiTimeoutMs, ffiVerificationTime, budget) async =>
      _publicSample(
        budget != null
            ? (client != null
                  ? await budget.query(
                      client: client,
                      spec: ffiSpec,
                      dnsConcurrencyCap: dnsConcurrencyCap,
                      verificationTime: ffiVerificationTime,
                    )
                  : await budget.queryDefault(
                      spec: ffiSpec,
                      dnsConcurrencyCap: dnsConcurrencyCap,
                      verificationTime: ffiVerificationTime,
                    ))
            : (client != null
                  ? await client.query(
                      spec: ffiSpec,
                      timeoutMs: ffiTimeoutMs,
                      dnsConcurrencyCap: dnsConcurrencyCap,
                      verificationTime: ffiVerificationTime,
                    )
                  : await ffi.ntsQuery(
                      spec: ffiSpec,
                      timeoutMs: ffiTimeoutMs,
                      dnsConcurrencyCap: dnsConcurrencyCap,
                      verificationTime: ffiVerificationTime,
                    )),
      ),
);

Future<NtsWarmCookiesOutcome> _dispatchWarmCookies({
  required NtsServerSpec spec,
  required Duration timeout,
  required int dnsConcurrencyCap,
  required int bridgeConcurrencyCap,
  required VerificationTime? verificationTime,
  required StrictClockContext? context,
  ffi.NtsClient? client,
}) async {
  final resolved = _validateRanges(
    spec: spec,
    timeout: timeout,
    dnsConcurrencyCap: dnsConcurrencyCap,
    bridgeConcurrencyCap: bridgeConcurrencyCap,
    verificationTime: verificationTime,
  );
  return _dispatchWarmCookiesValidated(
    spec: spec,
    timeout: timeout,
    dnsConcurrencyCap: dnsConcurrencyCap,
    bridgeConcurrencyCap: bridgeConcurrencyCap,
    resolvedVerificationTime: resolved,
    context: context,
    client: client,
  );
}

Future<NtsWarmCookiesOutcome> _dispatchWarmCookiesValidated({
  required NtsServerSpec spec,
  required Duration timeout,
  required int dnsConcurrencyCap,
  required int bridgeConcurrencyCap,
  required _ResolvedVerificationTime? resolvedVerificationTime,
  required StrictClockContext? context,
  ffi.NtsClient? client,
}) => _dispatchValidated(
  spec: spec,
  timeout: timeout,
  caps: (dns: dnsConcurrencyCap, bridge: bridgeConcurrencyCap),
  resolvedVerificationTime: resolvedVerificationTime,
  context: context,
  client: client,
  call: (ffiSpec, ffiTimeoutMs, ffiVerificationTime, budget) async =>
      _publicWarm(
        budget != null
            ? (client != null
                  ? await budget.warmCookies(
                      client: client,
                      spec: ffiSpec,
                      dnsConcurrencyCap: dnsConcurrencyCap,
                      verificationTime: ffiVerificationTime,
                    )
                  : await budget.warmCookiesDefault(
                      spec: ffiSpec,
                      dnsConcurrencyCap: dnsConcurrencyCap,
                      verificationTime: ffiVerificationTime,
                    ))
            : (client != null
                  ? await client.warmCookies(
                      spec: ffiSpec,
                      timeoutMs: ffiTimeoutMs,
                      dnsConcurrencyCap: dnsConcurrencyCap,
                      verificationTime: ffiVerificationTime,
                    )
                  : await ffi.ntsWarmCookies(
                      spec: ffiSpec,
                      timeoutMs: ffiTimeoutMs,
                      dnsConcurrencyCap: dnsConcurrencyCap,
                      verificationTime: ffiVerificationTime,
                    )),
      ),
);

// Shared gate -> convert -> catch scaffolding for already-validated
// query and warmCookies dispatches.
//
// Preconditions: callers have validated `caps`, `timeout`, and
// `resolvedVerificationTime`. `spec` is still revalidated on every
// dispatch here because `NtsServerSpec` is not `final` and a subclass
// getter may mutate between `getTime`'s warm-up await and a burst leg.
//
// `attemptLimit` shortens the budget handed to the native side without
// shortening the wait for a bridge slot, which stays bounded by `timeout`.
// `getTime` uses it so that queueing behind other calls does not eat into
// the time one datagram has to be answered.
Future<T> _dispatchValidated<T>({
  required NtsServerSpec spec,
  required Duration timeout,
  required ({int dns, int bridge}) caps,
  required _ResolvedVerificationTime? resolvedVerificationTime,
  required StrictClockContext? context,
  Duration? attemptLimit,
  required Future<T> Function(
    ffi.NtsServerSpec ffiSpec,
    int ffiTimeoutMs,
    ffi.VerificationTime? ffiVerificationTime,
    ffi.NtsWorkerBudget? budget,
  )
  call,
  ffi.NtsClient? client,
}) async {
  _validateSpec(spec);
  // The caller may finish before FRB dequeues expired work. Only the
  // actual dispatch future releases the gate slot, even on late error.
  final expiry = Completer<T>();
  final operation = _withBridgeSlot<T>(
    bridgeConcurrencyCap: caps.bridge,
    timeout: timeout,
    context: context,
    body: (remainingTimeout) async {
      _WorkerQueueWait? wait;
      try {
        final callTimeout =
            attemptLimit != null && attemptLimit < remainingTimeout
            ? attemptLimit
            : remainingTimeout;
        final ms = _ffiTimeoutMs(callTimeout);
        // Hand-written mock APIs have no shared native worker queue.
        if (NtsBridge.state == NtsBridgeState.native) {
          // A client can be disposed while waiting for this slot. FRB
          // encodes the budget first: if client encoding then throws,
          // Rust never receives the cloned budget reference to drop it.
          // Check here, after admission and before allocating the budget.
          if (client?.isDisposed == true) {
            throw DroppableDisposedException('${RustArc<dynamic>}');
          }
          wait = _WorkerQueueWait(
            ffi.NtsWorkerBudget(timeoutMs: ms),
            callTimeout,
            expiry.completeError,
          );
        }
        return await call(
          _ffiSpec(spec),
          ms,
          _ffiVerificationTime(resolvedVerificationTime),
          wait?.budget,
        );
      } on ffi.NtsError catch (err, stack) {
        // Preserve the original FFI-side stack trace through the
        // conversion so debuggers point at the FRB dispatcher / Rust
        // boundary where the error originated, not at this catch site.
        Error.throwWithStackTrace(_publicError(err), stack);
      } catch (e, stack) {
        // The Rust side returned, but the generated codec could not
        // decode what came back. Preserve the stack for the same
        // reason as above — it points into the codec frame that
        // detected the layout disagreement.
        if (!isAbiDecodeFailure(e)) rethrow;
        Error.throwWithStackTrace(_abiMismatchError(e), stack);
      } finally {
        wait?.dispose();
      }
    },
  );
  return Future.any([operation, expiry.future]);
}

// Reject a spec that cannot name a server before it reaches the FFI
// boundary. Rust's own `validate` rejects an empty host, but only
// after the dispatch; front-loading it keeps the wrapper-authored
// message and, on the synchronous `invalidate` path, fails closed
// instead of soft-failing as "no cached entry".
//
// Whitespace-only hosts are rejected rather than normalised: the
// session key is `host:port` verbatim, so silently trimming here
// would make the wrapper and the Rust-side cache disagree about
// which key a call addresses.
void _validateSpec(NtsServerSpec spec) {
  if (spec.host.trim().isEmpty) {
    throw const NtsError.invalidSpec(message: 'host must be non-empty');
  }
  if (spec.port < 1 || spec.port > 65535) {
    throw NtsError.invalidSpec(
      message: 'port ${spec.port} is outside the valid range 1..65535',
    );
  }
}

// Reject a `trustMode` / `customRoots` pair that does not describe a
// constructible trust policy. Shared by the [NtsClient] factory and
// every entry point that routes through it, so the two surfaces
// cannot drift.
void _validateTrustPolicy({
  required TrustMode trustMode,
  required List<int>? customRoots,
}) {
  if (customRoots != null && trustMode != TrustMode.custom) {
    throw const NtsError.invalidSpec(
      message: 'customRoots can only be set when trustMode is TrustMode.custom',
    );
  }
  if (trustMode == TrustMode.custom &&
      (customRoots == null || customRoots.isEmpty)) {
    throw const NtsError.invalidSpec(
      message:
          'customRoots must be provided and non-empty when trustMode is '
          'TrustMode.custom',
    );
  }
}

_ResolvedVerificationTime? _validateRanges({
  required NtsServerSpec spec,
  required Duration timeout,
  required int dnsConcurrencyCap,
  required int bridgeConcurrencyCap,
  VerificationTime? verificationTime,
}) {
  _validateSpec(spec);
  if (timeout < const Duration(milliseconds: 1) ||
      timeout > const Duration(milliseconds: _kU32Max)) {
    throw NtsError.invalidSpec(
      message:
          'timeout $timeout is outside the valid range '
          '1ms..${_kU32Max}ms — sub-millisecond durations are '
          'rejected (1 ms floor); pass kDefaultTimeout to inherit the '
          'package default',
    );
  }
  if (dnsConcurrencyCap < 1 || dnsConcurrencyCap > _kU32Max) {
    throw NtsError.invalidSpec(
      message:
          'dnsConcurrencyCap $dnsConcurrencyCap is outside the valid '
          'range 1..$_kU32Max; pass kDefaultDnsConcurrencyCap '
          '($kDefaultDnsConcurrencyCap) to inherit the package default',
    );
  }
  if (bridgeConcurrencyCap < 1 || bridgeConcurrencyCap > _kU32Max) {
    throw NtsError.invalidSpec(
      message:
          'bridgeConcurrencyCap $bridgeConcurrencyCap is outside the valid '
          'range 1..$_kU32Max; pass kDefaultBridgeConcurrencyCap '
          '($kDefaultBridgeConcurrencyCap) to inherit the package default',
    );
  }
  return _resolveVerificationTime(verificationTime);
}
