// Owned client handle for package:nts.
//
// Part of the nts.dart library; see that file for the imports,
// re-exports, and defaults these declarations rely on.

part of 'nts.dart';

/// Owned NTS client handle.
///
/// Each [NtsClient] owns its own per-host session table on the Rust
/// side, so two instances never share cookie or key state. The
/// top-level convenience functions [ntsQuery] and [ntsWarmCookies]
/// continue to delegate to a process-wide default client whose state
/// is shared across all callers (the same behaviour as 1.x / 2.x);
/// construct an explicit [NtsClient] when you need:
///
/// - **Test isolation**, so one test's cached sessions do not bleed
///   into another's.
/// - **On-demand cache invalidation** via [invalidate] (per-host) or
///   [clear] (everything), e.g. for diagnostics tools that want to
///   force a fresh NTS-KE handshake.
/// - **Scope-bounded session ownership**, so the cache lives only as
///   long as the owning client and is bounded to the hosts that
///   client is interested in. [dispose] makes that scope explicit:
///   it releases the native handle at a moment you choose rather
///   than whenever the GC finalizer next runs.
///
/// The client is safe to share across same-isolate async callers;
/// the underlying Rust table is mutex-guarded, so concurrent
/// `await`-ed calls on a single client serialize only for the brief
/// window each cache lookup needs.
///
/// The handle wraps a `flutter_rust_bridge` `RustOpaque` that owns
/// a finalizable native `Arc`, which is **not** sendable across
/// isolate boundaries through a `SendPort` — a different isolate
/// must construct its own [NtsClient] (which gets its own
/// independent session table) rather than receiving one minted on
/// the main isolate. The session table is owned by the `NtsClient`
/// handle, not by the isolate; the top-level [ntsQuery] /
/// [ntsWarmCookies] functions delegate to a process-wide default
/// client whose table is shared across every isolate that calls
/// them. There is no clone-as-sendable-token API on the public
/// surface today.
///
/// **Initialization**: `await NtsBridge.ensureInitialized()` must
/// have completed
/// before either [NtsClient] constructor or any of its
/// methods is called — the constructor synchronously dispatches
/// through the FRB bridge to mint the underlying Rust handle, and
/// the methods reach the same dispatch table. This is the same
/// initialization step the top-level [ntsQuery] / [ntsWarmCookies]
/// functions require; see the library-level dartdoc on
/// `package:nts/nts.dart` for the full bootstrap walk-through.
class NtsClient {
  final ffi.NtsClient _inner;

  NtsClient._(this._inner);

  /// Construct a fresh client whose session table starts empty. Two
  /// clients constructed this way never share session state with each
  /// other or with the process-wide default used by the top-level
  /// [ntsQuery] / [ntsWarmCookies] functions.
  ///
  /// `trustMode` selects the trust-anchor policy applied to every
  /// handshake this client initiates; defaults to
  /// [TrustMode.platformWithFallback], which preserves the silent
  /// `webpki-roots` downgrade behaviour matching the top-level
  /// convenience functions and every release prior to 3.0.0. Pass
  /// [TrustMode.platformOnly] to refuse the downgrade and surface
  /// `NtsErrorTrustBackendUnavailable` when the platform verifier
  /// cannot be constructed; appropriate when a pinned corporate CA
  /// or MDM-installed root is the load-bearing trust anchor and a
  /// silent fallback to the static bundle would defeat the
  /// deployment's TLS-inspection posture. Pass [TrustMode.bundledOnly]
  /// to bypass the platform trust store entirely and only trust
  /// the bundled root certificates (`webpki-roots`). Pass [TrustMode.custom]
  /// alongside a non-empty byte sequence in [customRoots] — either a
  /// PEM-encoded certificate bundle (one or more
  /// `-----BEGIN CERTIFICATE-----` blocks, optionally preceded by a
  /// PKCS7-style "Bag Attributes" / "subject=" preamble) or a single
  /// DER-encoded certificate's raw bytes — to trust only those
  /// caller-supplied custom root certificates. The choice is
  /// immutable for the life of the client.
  ///
  /// **`customRoots` ownership.** The list is read, not retained: its
  /// contents are copied on the way to the FFI boundary and the copy
  /// is overwritten with zeros once the native side has consumed it.
  /// Your list is never mutated, and no reference to it outlives this
  /// call — so wiping it afterwards is yours to do if the bytes are
  /// sensitive in your threat model. Do not assume this package wipes
  /// it for you. Trust anchors are public certificates in the common
  /// case; the caution matters for deployments where the anchor set
  /// itself is confidential.
  ///
  /// `cryptoPolicy` selects the cryptographic posture applied to every
  /// handshake this client initiates; defaults to
  /// [CryptoPolicy.standard] (hybrid `X25519MLKEM768` preferred with
  /// classical fallback, all TLS 1.3 suites, and `[17, 31, 15, 30]`).
  /// Pass [CryptoPolicy.strictPostQuantum] to fail closed if a server
  /// cannot negotiate ML-KEM key exchange, a 256-bit TLS 1.3 cipher
  /// suite, and a 256-bit NTS AEAD (`[17, 31]`). The choice is
  /// immutable for the life of the client.
  ///
  /// Synchronous: dispatches through the FRB bridge to mint the
  /// underlying Rust handle in-line. `await
  /// NtsBridge.ensureInitialized()` must
  /// have completed first; calling this before init throws a
  /// `StateError` from FRB's dispatcher rather than an [NtsError].
  /// Apps that mint a long-lived [NtsClient] during startup should
  /// do so after the same `await NtsBridge.ensureInitialized()` they
  /// would do
  /// before calling [ntsQuery].
  factory NtsClient({
    TrustMode trustMode = TrustMode.platformWithFallback,
    List<int>? customRoots,
    CryptoPolicy cryptoPolicy = CryptoPolicy.standard,
  }) {
    _validateTrustPolicy(trustMode: trustMode, customRoots: customRoots);
    if (trustMode == TrustMode.platformWithFallback &&
        cryptoPolicy == CryptoPolicy.standard) {
      return NtsClient._(_syncGuard(ffi.NtsClient.new));
    }
    // `_ffiTrustMode` copies `customRoots` into the `Uint8List` the FFI
    // encoder needs. The encode is synchronous and complete when
    // `withTrustMode` / `withPolicy` returns, so the copy is wiped in a
    // `finally` — including on a throw, when the bytes would otherwise
    // be unreachable and unwipeable.
    final ffiMode = _ffiTrustMode(trustMode, customRoots);
    try {
      if (cryptoPolicy == CryptoPolicy.standard) {
        return NtsClient._(
          _syncGuard(() => ffi.NtsClient.withTrustMode(trustMode: ffiMode)),
        );
      }
      return NtsClient._(
        _syncGuard(
          () => ffi.NtsClient.withPolicy(
            trustMode: ffiMode,
            cryptoPolicy: _ffiCryptoPolicy(cryptoPolicy),
          ),
        ),
      );
    } finally {
      _wipeCustomRoots(ffiMode);
    }
  }

  /// Creates a [TrustMode.bundledOnly] client for successive [query] calls
  /// with advancing [VerificationTime.atLeast] floors. Keep this client
  /// between calls. The ordinary constructor never enables this behaviour.
  ///
  /// If there is no entry for the requested policy, a session for the same
  /// key-exchange host and port with a strictly lower rounded handshake floor
  /// can supply one cookie. Each such draw checks the original certificate
  /// chain and host again against the bundled roots using [cryptoPolicy] at
  /// the later of the live clock and the new rounded floor. It does not
  /// renew the session's idle lifetime. Only complete chains of at most
  /// eight certificates and 64 KiB are retained. Missing evidence or a
  /// rejected check falls back to normal checkout within the same timeout.
  ///
  /// Each [query] records a cutoff just before session lookup. A successful
  /// query does not revoke eligibility for higher floors. The client applies
  /// the cutoff only if NTP authentication fails or a stale-cookie notice
  /// (`NTSN`) matches the request.
  ///
  /// In either case, [query] evicts the failed session and returns the error
  /// without retrying. For the same KE host and port, this client can still
  /// use other sessions installed before the cutoff for their own policies,
  /// but not for higher floors. If another [query] or [warmCookies] installs
  /// an eligible session after the cutoff, it can serve higher floors even
  /// if its handshake finished before the cutoff.
  ///
  /// A local check **does not prove fresh TLS key possession** or detect a
  /// new certificate. [warmCookies], [getTime] and [getTimeStrict] still
  /// request a fresh handshake. As with [NtsClient], await
  /// [NtsBridge.ensureInitialized] first and call [dispose] when finished.
  ///
  /// New in 13.1.
  factory NtsClient.withBundledRevalidation({
    CryptoPolicy cryptoPolicy = CryptoPolicy.standard,
  }) => NtsClient._(
    _syncGuard(
      () => ffi.NtsClient.withBundledRevalidation(
        cryptoPolicy: _ffiCryptoPolicy(cryptoPolicy),
      ),
    ),
  );

  /// Trust-anchor policy this client was constructed with.
  /// Synchronous: backed by a one-byte read on the Rust side.
  ///
  /// Requires `await NtsBridge.ensureInitialized()` to have completed
  /// on the
  /// calling isolate before invocation: the read happens on the Rust
  /// side and dispatches through the FRB v2 dispatch table even
  /// though the call returns synchronously, so a missed
  /// initialization fails with a low-level FRB error rather than a
  /// structured [NtsError]. See the "Initialization has two layers"
  /// section of `README.md` for the full bootstrap contract.
  TrustMode get trustMode =>
      _syncGuard(() => _publicTrustMode(_inner.trustMode()));

  /// Cryptographic policy this client was constructed with.
  /// Synchronous: backed by a one-byte read on the Rust side, with the
  /// same initialization contract as [trustMode].
  CryptoPolicy get cryptoPolicy =>
      _syncGuard(() => _publicCryptoPolicy(_inner.cryptoPolicy()));

  /// Per-client equivalent of the top-level [ntsQuery]. The cookie
  /// pool, AEAD keys, and KE session live in this client's table; on
  /// the first call (or after the cookie pool is exhausted) a full
  /// NTS-KE handshake runs, then subsequent calls reuse the cached
  /// session.
  ///
  /// Parameter semantics for `timeout`, `dnsConcurrencyCap`,
  /// `bridgeConcurrencyCap`, and `verificationTime` are identical
  /// to [ntsQuery]; defaults come from [kDefaultTimeout],
  /// [kDefaultDnsConcurrencyCap], and [kDefaultBridgeConcurrencyCap],
  /// and out-of-range values cause the returned `Future` to complete
  /// with [NtsError.invalidSpec] on the same terms as the top-level
  /// wrapper.
  /// `verificationTime` carries the same [VerificationTime] policy
  /// semantics ([VerificationTime.exact] or [VerificationTime.atLeast])
  /// documented on [ntsQuery]. Only [NtsClient.withBundledRevalidation]
  /// (new in 13.1) can recheck an earlier session's certificate chain at a
  /// higher floor on a miss. That local check counts against [timeout] but
  /// adds no KE network time to the sample.
  /// Concurrent handshakes remain isolated by resolved policy.
  /// See [ntsQuery]'s dartdoc for the raw
  /// protocol primitives the sample exposes and how to apply the
  /// one-way-delay correction, and for the bridge admission gate,
  /// which applies to this method unchanged: the gate is isolate-wide
  /// and shared with the top-level wrappers and every other client in
  /// the calling isolate (per-client tables do not change which FRB
  /// worker pool the call blocks on).
  ///
  /// `context` carries the strict bridge-gate metering described on
  /// [ntsQuery]. New in 10.0.
  ///
  /// Failure handling matches [ntsQuery]. Protocol and timeout failures
  /// throw [NtsError]. Without `context`, disposal while queued throws
  /// [StateError] and the queue clock's original error can propagate.
  /// With `context`, both failures produce [NtsError.clockFault] at
  /// [ClockFaultStage.admission]. A timed-out call can still leave a
  /// successfully established session in the cache.
  Future<NtsTimeSample> query({
    required NtsServerSpec spec,
    Duration timeout = kDefaultTimeout,
    int dnsConcurrencyCap = kDefaultDnsConcurrencyCap,
    int bridgeConcurrencyCap = kDefaultBridgeConcurrencyCap,
    VerificationTime? verificationTime,
    StrictClockContext? context,
  }) => _query(
    spec: spec,
    timeout: timeout,
    dnsConcurrencyCap: dnsConcurrencyCap,
    bridgeConcurrencyCap: bridgeConcurrencyCap,
    verificationTime: verificationTime,
    context: context,
  );

  // [query] with the per-attempt limit `getTime` needs; see `_dispatch`.
  Future<NtsTimeSample> _query({
    required NtsServerSpec spec,
    required Duration timeout,
    required int dnsConcurrencyCap,
    required int bridgeConcurrencyCap,
    required VerificationTime? verificationTime,
    required StrictClockContext? context,
    Duration? attemptLimit,
  }) => _dispatch(
    spec: spec,
    timeout: timeout,
    caps: (dns: dnsConcurrencyCap, bridge: bridgeConcurrencyCap),
    verificationTime: verificationTime,
    context: context,
    attemptLimit: attemptLimit,
    client: _inner,
    call: (ffiSpec, ffiTimeoutMs, ffiVerificationTime, budget) async =>
        _publicSample(
          budget != null
              ? await budget.query(
                  client: _inner,
                  spec: ffiSpec,
                  dnsConcurrencyCap: dnsConcurrencyCap,
                  verificationTime: ffiVerificationTime,
                )
              : await _inner.query(
                  spec: ffiSpec,
                  timeoutMs: ffiTimeoutMs,
                  dnsConcurrencyCap: dnsConcurrencyCap,
                  verificationTime: ffiVerificationTime,
                ),
        ),
  );

  /// Per-client equivalent of the top-level [ntsWarmCookies]. Forces
  /// a fresh NTS-KE handshake and ingests the delivered cookie pool
  /// into this client's table. Only the matching `(spec, verificationTime)`
  /// session is directly replaced. All policies share a 64-entry limit
  /// with least-recently-used eviction, 24-hour idle expiry and retirement
  /// when the clock generation changes.
  ///
  /// All arguments are validated against the FFI encoding
  /// range before dispatch on the same terms as [ntsQuery] /
  /// [ntsWarmCookies]; out-of-range values cause the returned `Future`
  /// to complete with [NtsError.invalidSpec] without reaching the
  /// Rust boundary. `verificationTime` carries the same
  /// [VerificationTime] policy semantics ([VerificationTime.exact] or
  /// [VerificationTime.atLeast]) documented on [ntsQuery], and the
  /// bridge admission gate on [ntsQuery] applies to this method
  /// unchanged (isolate-wide, shared with the top-level wrappers and
  /// every other client in the calling isolate).
  ///
  /// `context` carries the strict bridge-gate metering described on
  /// [ntsQuery]. New in 10.0.
  ///
  /// Failure handling matches [query], including the exceptions for
  /// legacy calls awaiting bridge admission. As on [ntsWarmCookies], a
  /// successful handshake can replace the matching session even when
  /// this caller times out.
  Future<NtsWarmCookiesOutcome> warmCookies({
    required NtsServerSpec spec,
    Duration timeout = kDefaultTimeout,
    int dnsConcurrencyCap = kDefaultDnsConcurrencyCap,
    int bridgeConcurrencyCap = kDefaultBridgeConcurrencyCap,
    VerificationTime? verificationTime,
    StrictClockContext? context,
  }) => _dispatch(
    spec: spec,
    timeout: timeout,
    caps: (dns: dnsConcurrencyCap, bridge: bridgeConcurrencyCap),
    verificationTime: verificationTime,
    context: context,
    client: _inner,
    call: (ffiSpec, ffiTimeoutMs, ffiVerificationTime, budget) async =>
        _publicWarm(
          budget != null
              ? await budget.warmCookies(
                  client: _inner,
                  spec: ffiSpec,
                  dnsConcurrencyCap: dnsConcurrencyCap,
                  verificationTime: ffiVerificationTime,
                )
              : await _inner.warmCookies(
                  spec: ffiSpec,
                  timeoutMs: ffiTimeoutMs,
                  dnsConcurrencyCap: dnsConcurrencyCap,
                  verificationTime: ffiVerificationTime,
                ),
        ),
  );

  /// Per-client equivalent of the top-level [ntsGetTime]: one-call
  /// synchronized clock built on [warmCookies] + a burst of [query]
  /// calls against this client's own session table.
  ///
  /// Behaviour, parameter semantics, internal tuning, error posture,
  /// and validation are identical to [ntsGetTime] — see its dartdoc
  /// for the full contract (fixed 8-sample serial burst clamped to
  /// `freshCookies`, one total 8-second sleep-aware shared budget
  /// that refuses to dispatch once spent, lowest-delay selection with
  /// `delay / 2` compensation, best-effort success when at least one
  /// sample lands). The differences are state scope and trust policy:
  /// the handshake directly replaces only the matching
  /// `(spec, verificationTime)` session in **this client's** table.
  /// All policies share its 64-entry least-recently-used eviction limit,
  /// 24-hour idle expiry and clock-generation retirement. The burst spends
  /// this client's cookies, leaving the process-wide default client
  /// untouched. The handshake runs under this client's construction-time trust
  /// policy — there is no per-call `trustMode` parameter here,
  /// because the policy is already a property of the client
  /// ([ntsGetTime]'s `trustMode` / `customRoots` parameters are the
  /// convenience spelling of constructing such a client for one
  /// call). The legacy disposal exception documented on [ntsGetTime]
  /// applies here unchanged.
  Future<NtsSyncedTime> getTime({
    required NtsServerSpec spec,
    VerificationTime? verificationTime,
  }) =>
      _getTimeFor(spec: spec, verificationTime: verificationTime, client: this);

  /// Per-client equivalent of the top-level [ntsGetTimeStrict]: the
  /// strict warm + burst against this client's own session table,
  /// metered, attributed and anchored on `context`. See
  /// [ntsGetTimeStrict] for the strict contract and [getTime] for the
  /// state-scope and trust-policy differences from the top-level
  /// entry, which apply here unchanged. New in 10.0.
  Future<StrictSyncedTime> getTimeStrict({
    required NtsServerSpec spec,
    required StrictClockContext context,
    VerificationTime? verificationTime,
  }) => _getTimeStrictFor(
    spec: spec,
    context: context,
    verificationTime: verificationTime,
    client: this,
  );

  /// Drop every cached session for `spec`'s `host:port` across all
  /// [VerificationTime] policies, if any. The next [query] or
  /// [warmCookies] for that spec triggers a fresh NTS-KE handshake.
  ///
  /// The return value reports **whether at least one entry existed**,
  /// not whether `spec` names a reachable or otherwise valid NTS
  /// server: `false` means nothing was cached for that host:port — a
  /// host this client never queried, one already invalidated, or one
  /// whose sessions the table evicted — and is an ordinary outcome,
  /// not an error. Nothing is validated against the network, so a
  /// `true` is no evidence the server is good and a `false` is no
  /// evidence it is bad. The post-condition is identical either way:
  /// no session is cached for that host:port under any policy. Callers
  /// wanting idempotent teardown can discard the result.
  ///
  /// Even when this returns `false`, handshakes already in progress for
  /// this endpoint are detached. They may finish for existing callers but
  /// cannot refill the table or satisfy later calls. Other endpoints are
  /// unaffected. Detaching active handshakes is new in 13.0: earlier
  /// releases only removed cached sessions, so a handshake still in
  /// progress could repopulate the table after this call.
  ///
  /// Synchronous; no isolate hop. The wrapper validates `spec` first — a
  /// blank host or a port outside the FRB-encodable range `1..65535`
  /// throws [NtsError.invalidSpec] with a wrapper-authored message
  /// before any FFI dispatch (matching the surface the four async
  /// wrappers expose via [ntsQuery] / [ntsWarmCookies]) rather than
  /// soft-failing as `false`.
  ///
  /// Requires `await NtsBridge.ensureInitialized()` to have completed
  /// on the calling isolate before invocation: the cache and handshake
  /// registry updates happen on the Rust side and dispatch
  /// through the FRB v2 dispatch table even though the call returns
  /// synchronously, so a missed initialization fails with a low-level
  /// FRB error rather than a structured [NtsError]. See the
  /// "Initialization has two layers" section of `README.md` for the
  /// full bootstrap contract.
  bool invalidate(NtsServerSpec spec) {
    _validateSpec(spec);
    return _syncGuard(() => _inner.invalidate(spec: _ffiSpec(spec)));
  }

  /// Drop every cached session in this client's table. Cheap;
  /// intended for test cleanup and for apps that want to release
  /// cached key material at a specific point rather than waiting for
  /// the table's own bounds.
  ///
  /// The table is already bounded on the Rust side — at most 64
  /// sessions, least-recently-used evicted, each dropped once idle
  /// for 24 hours — so [clear] is an eager control, not the only
  /// thing standing between a long-lived process and unbounded
  /// retention of cached keys and cookies.
  ///
  /// Like [invalidate], this detaches active handshakes without cancelling
  /// existing calls, but applies to every endpoint and policy. Later callers
  /// cannot reuse those handshakes. Detaching active handshakes is new in
  /// 13.0: earlier releases only emptied the table, so a handshake still in
  /// progress could repopulate it after this call. Synchronous; no isolate
  /// hop.
  ///
  /// Requires `await NtsBridge.ensureInitialized()` to have completed
  /// on the
  /// calling isolate before invocation: the cache and handshake
  /// registry updates happen on the Rust side and dispatch through
  /// the FRB v2 dispatch table even though the call returns
  /// synchronously, so a missed initialization fails with a
  /// low-level FRB error rather than a structured [NtsError]. See
  /// the "Initialization has two layers" section of `README.md` for
  /// the full bootstrap contract.
  void clear() => _syncGuard(() => _inner.clear());

  /// Release this client's native handle — and with it the session
  /// table, its cached AEAD keys, and its cookie jars — instead of
  /// waiting for the GC finalizer to notice the handle is
  /// unreachable.
  ///
  /// Optional. The finalizer remains the backstop, so a client that
  /// is simply dropped is still reclaimed; [dispose] only makes
  /// *when* deterministic. Reach for it when the timing matters:
  /// a client scoped to a work batch, a screen, or a test, or a
  /// process that mints many short-lived clients faster than GC
  /// pressure builds. A single long-lived client held for the life
  /// of the app needs nothing.
  ///
  /// Distinct from [clear], which empties the session table but
  /// leaves the client usable. [dispose] ends the client.
  ///
  /// Idempotent: the second and later calls are no-ops. Calling any
  /// other method afterwards throws an FRB `FrbException` (concretely
  /// `DroppableDisposedException`, which FRB does not export) rather
  /// than an [NtsError] — the failure is in the handle, not in the
  /// protocol, so it is a usage bug and not a condition to branch on.
  ///
  /// Safe to call with a [query] / [warmCookies] / [getTime] already
  /// executing on the native side: such a call took its own reference
  /// to the native object when its arguments were encoded, so it runs
  /// to completion against the state it started with. A call still
  /// *queued* at the bridge admission gate has not encoded its
  /// arguments yet, so it is refused once admitted, exactly as a call
  /// made after [dispose] is. [getTime] runs a warm plus a burst of
  /// queries, so a [dispose] mid-sequence can refuse a later leg after
  /// earlier ones completed.
  void dispose() => _inner.dispose();
}
