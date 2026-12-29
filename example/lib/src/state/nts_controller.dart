// Action dispatcher between the UI and the nts API.
//
// Funnels every invocation through the live log buffer and translates
// `NtsError` variants into severity-tagged log entries. Kept separate
// from `AppState` so the home page widget can wire button presses
// without reaching into signal mutation logic, and so widget tests can
// stub out individual operations without faking the whole state graph.
//
// Operations are intentionally re-entrant: each call is a fire-and-
// forget `Future` that races independently and posts its own start /
// outcome lines into the log. The user can launch overlapping queries
// against the same or different servers; results interleave in the log
// in completion order, tagged by `host` so they can be told apart.
//
// All success / failure detail goes straight into the log buffer
// rather than into separate result signals — the on-screen log is
// the single canonical surface for query outcomes.

import 'dart:developer' as developer;

import 'package:flutter_rust_bridge/flutter_rust_bridge.dart' show FrbException;
import 'package:nts/nts.dart'
    show
        BootScope,
        BootScopeProvider,
        BootScopeUnavailableReason,
        CryptoPolicy,
        NtsClient,
        NtsError,
        NtsErrorNtpProtocol,
        NtsSyncedTime,
        StrictClockBootScopeUnavailable,
        StrictClockContext,
        StrictClockError,
        StrictClockInvalidationReason,
        StrictSyncedTime,
        TrustBackend,
        TrustMode,
        kDefaultDnsConcurrencyCap;

import '../data/server_entry.dart';
import 'app_state.dart';
import 'log_entry.dart' show HandshakeCryptoSummary;
import 'nts_format.dart';

/// `dart:developer.log` channel name used for every host-tagged
/// signal-update correlation line. Picked so a console reader can
/// filter on the channel name (matched verbatim against the constant
/// below) and pair the result against the unstructured
/// `[log] signal updated: [...]` lines emitted by `package:signals`
/// in debug mode. Signals' own console output carries no host
/// context, so without these companion lines a console-side reader
/// cannot tell which `runQuery` / `warmCookies` invocation produced
/// a given `lastHandshakeBackend` mutation.
const String _kDeveloperLogName = 'nts.example.controller';

/// Per-request timeout. Single global wall-clock budget that spans
/// DNS, NTS-KE (TCP connect, TLS handshake, record I/O) and the
/// AEAD-NTPv4 UDP exchange as one shrinking deadline — see the
/// `ntsQuery` dartdoc in `package:nts/nts.dart` for the full
/// mechanism. Mirrors the value the original example used.
const Duration _kTimeout = Duration(milliseconds: 5000);

/// Boot-scope provider the app wrote itself, offered by
/// [NtsController.exportSameBootReference]. Providers are approved by
/// instance through `kApprovedBootScopeProviders`, which ships empty,
/// so this one is refused before [current] is ever consulted.
final class _AppBootScopeProvider implements BootScopeProvider {
  const _AppBootScopeProvider();

  @override
  String get providerId => 'com.example.nts.boot-scope';

  @override
  Future<BootScope?> current() async => null;
}

class NtsController {
  /// [resolveStrictClock] binds the context the strict and compare
  /// clock modes run on. It defaults to [StrictClockContext.resolve],
  /// which refuses a mock bridge; widget tests pass
  /// `StrictClockContext.resolveForTesting` to bind one through theirs.
  NtsController(
    this.state, {
    this._resolveStrictClock = StrictClockContext.resolve,
  }) {
    _client = _mintClient();
    // Re-mint whenever trust mode, crypto policy, or custom roots change.
    // `subscribe` fires immediately on first listen; `_initialized` skips
    // that initial callback so construction posts no spurious log line.
    _unsubscribes = [
      state.trustMode.subscribe((_) => _onTrustModeChanged()),
      state.cryptoPolicy.subscribe((_) => _onCryptoPolicyChanged()),
      state.customRoots.subscribe((_) => _onCustomRootsChanged()),
    ];
    _initialized = true;
  }

  final AppState state;

  /// Signal-subscription cancellations, invoked by [dispose].
  late final List<void Function()> _unsubscribes;

  /// Set once [dispose] has run. Guards the re-mint paths so a
  /// signal write that races teardown cannot resurrect [_client].
  bool _disposed = false;

  /// Set to `true` at the end of the constructor after subscriptions
  /// are attached.
  bool _initialized = false;

  /// Active per-instance NTS client, or `null` when
  /// [TrustMode.custom] is selected but no root certificate has been
  /// loaded yet. Action methods guard on this being non-null and
  /// post a log warning when it is `null`.
  NtsClient? _client;

  // Remember the first change that retired each in-flight client's handle
  // without keeping it alive or confusing it with a subsequent change.
  final _replacementReason = Expando<String>();

  final StrictClockContext Function() _resolveStrictClock;

  /// Context the strict and compare clock modes run on, or `null`
  /// before the first resolution and after a failed one. Never
  /// replaced behind the user's back: once it is invalid, only
  /// [resolveStrictClock] binds a new one, mirroring the package rule
  /// that re-resolution is explicit.
  StrictClockContext? _strictContext;

  /// Most recent strict Get Time result on [_strictContext], which
  /// [exportSameBootReference] offers for transfer.
  ({StrictSyncedTime time, StrictClockContext context})? _lastStrict;

  /// Construct a fresh [NtsClient] from the current signal values,
  /// or return `null` when [TrustMode.custom] is active but
  /// [AppState.customRoots] has not yet been populated.
  NtsClient? _mintClient() {
    final mode = state.trustMode.value;
    final policy = state.cryptoPolicy.value;
    if (mode == TrustMode.custom) {
      final roots = state.customRoots.value;
      if (roots == null) return null;
      return NtsClient(
        trustMode: mode,
        customRoots: roots,
        cryptoPolicy: policy,
      );
    }
    // customRoots must NOT be passed for non-custom modes — the
    // NtsClient factory throws NtsError.invalidSpec if it is.
    return NtsClient(trustMode: mode, cryptoPolicy: policy);
  }

  /// Swap [_client] for a freshly-minted one, releasing the native
  /// handle behind the superseded client rather than leaving the
  /// session table, cached AEAD keys and cookie jars pinned until the
  /// GC finalizer notices. In-flight calls that already reached the
  /// native side complete against the state they started with; the
  /// [_isCurrent] stale checks in the action methods keep their results
  /// out of `AppState`.
  void _replaceClient(String reason, {required String resetSource}) {
    final previous = _client;
    _client = _mintClient();
    if (previous != null) {
      _replacementReason[previous] = reason;
      previous.dispose();
    }
    _setLastHandshakeBackend(host: null, backend: null, source: resetSource);
    state.lastHandshakeCrypto.value = null;
  }

  /// Whether a call started against `client` may still write to
  /// `AppState`: `client` is the active one and the controller has not
  /// been disposed.
  bool _isCurrent(NtsClient client) => !_disposed && identical(client, _client);

  /// Continuation row appended to the log line of a completion that
  /// [_isCurrent] rejected, naming why its state write was skipped.
  String get _staleNote {
    final cause = _disposed
        ? 'controller disposed'
        : 'from a client superseded by a trust-mode / crypto-policy / '
              'custom-roots change';
    return '\n    \u2514\u2500 ($cause; state intentionally not updated)';
  }

  void _logPolicyChange({
    required String reason,
    required String resetSource,
    required String logMessage,
    required String devMessage,
    TrustMode? trustMode,
  }) {
    _replaceClient(reason, resetSource: resetSource);
    final suffix = _client != null
        ? '(new NtsClient minted; cached sessions dropped)'
        : '(no roots loaded — actions will no-op until roots are applied)';
    state.log.info('system', '$logMessage $suffix', trustMode: trustMode);
    developer.log('$devMessage $suffix', name: _kDeveloperLogName);
  }

  void _onTrustModeChanged() {
    if (!_initialized || _disposed) return;
    final next = state.trustMode.value;
    _logPolicyChange(
      reason: 'trust mode',
      resetSource: 'trust_mode_toggle',
      logMessage: 'TrustMode → ${formatTrustMode(next)}',
      devMessage: 'TrustMode toggled → ${next.name}',
      trustMode: next,
    );
  }

  void _onCryptoPolicyChanged() {
    if (!_initialized || _disposed) return;
    final next = state.cryptoPolicy.value;
    _logPolicyChange(
      reason: 'crypto policy',
      resetSource: 'crypto_policy_toggle',
      logMessage: 'CryptoPolicy → ${formatCryptoPolicy(next)}',
      devMessage: 'CryptoPolicy toggled → ${next.name}',
    );
  }

  void _onCustomRootsChanged() {
    // Roots only participate in client construction under
    // TrustMode.custom (_mintClient does not pass them otherwise).
    if (!_initialized || _disposed) return;
    if (state.trustMode.value != TrustMode.custom) return;
    _replaceClient('custom roots', resetSource: 'custom_roots_changed');
    final roots = state.customRoots.value;
    if (roots == null) {
      state.log.info(
        'system',
        'Custom roots cleared (NtsClient dropped; actions will no-op '
            'until roots are loaded)',
      );
    } else {
      state.log.info(
        'system',
        'Custom roots applied — ${roots.length} bytes '
            '(new NtsClient minted; cached sessions dropped)',
      );
    }
  }

  /// Single mutation point for `state.lastHandshakeBackend`.
  ///
  /// Pairs every signal write with a `dart:developer.log` line that
  /// carries explicit `host=` / `backend=` context, so a console
  /// reader can correlate the otherwise host-less
  /// `[log] signal updated: [N|null] => TrustBackend.<v>` lines that
  /// `package:signals` emits in debug builds with the per-handshake
  /// invocation that produced them. Without this companion trace it
  /// is not possible from the console alone to attribute, e.g., a
  /// `platformWithHybridFallback` reading to a specific host when
  /// two queries fire back-to-back against different servers.
  ///
  /// `host == null` is reserved for resets (TrustMode toggle); the
  /// emitted log line says `host=(reset)` so the trace is still
  /// grep-friendly.
  void _setLastHandshakeBackend({
    required String? host,
    required TrustBackend? backend,
    required String source,
  }) {
    state.lastHandshakeBackend.value = backend;
    developer.log(
      'lastHandshakeBackend := ${backend?.name ?? '(null)'} '
      '[host=${host ?? '(reset)'}] [source=$source]',
      name: _kDeveloperLogName,
    );
  }

  void _recordObservedPostQuantum(String host, bool supported) {
    final current = state.observedPostQuantum.value;
    if (current[host] == supported) return;
    state.observedPostQuantum.value = {...current, host: supported};
  }

  /// Attach the outcome to its own log row, not the selected server or a
  /// previous handshake. A replaced client may log but not update status.
  void _logSuccess({
    required NtsClient client,
    required String source,
    required String message,
    required TrustBackend backend,
    required HandshakeCryptoSummary crypto,
  }) {
    final stale = !_isCurrent(client);
    final host = crypto.host;
    state.log.info(
      source,
      stale ? '$message$_staleNote' : message,
      host: host,
      trustBackend: backend,
      handshakes: stale ? const [] : [crypto],
    );
    if (stale) return;
    _setLastHandshakeBackend(host: host, backend: backend, source: source);
    state.lastHandshakeCrypto.value = crypto;
    // A successful `strictPostQuantum` handshake guarantees ML-KEM key
    // exchange, a 256-bit TLS 1.3 cipher suite, and a 256-bit NTS AEAD.
    if (state.cryptoPolicy.value == CryptoPolicy.strictPostQuantum) {
      _recordObservedPostQuantum(host, true);
      return;
    }
    // Under `standard`, record a PQ observation only when every required
    // dimension is explicitly reported and meets strict-PQ strength.
    // Missing telemetry (null cipher/KX/AEAD) or a weaker `standard`
    // negotiation (e.g. a server preferring AES-128 under Standard that
    // still accepts AES-256 under Strict PQ) must not revoke previously
    // proven capability.
    if (crypto.isPostQuantum &&
        is256BitTlsCipherSuite(crypto.tlsCipherSuite) &&
        is256BitAead(crypto.aeadId)) {
      _recordObservedPostQuantum(host, true);
    }
  }

  NtsClient? _requireClient(String source, String host) {
    final client = _client;
    if (client == null) {
      state.log.warn(
        source,
        'No NtsClient available — load a custom root certificate first.',
        host: host,
      );
    }
    return client;
  }

  /// Run an action against the [NtsClient] captured at action start.
  ///
  /// [onSuccess] receives that captured client rather than reading `_client`
  /// so completions cannot record attribution against a superseded instance.
  /// Only [NtsError] populates `error`; a missing client, [FrbException], or
  /// unhandled failure is logged and returns `(value: null, error: null)`.
  Future<({T? value, NtsError? error})> _runClientAction<T>({
    required String source,
    required String startMessage,
    required NtsServerEntry entry,
    required Future<T> Function(NtsClient client) call,
    required void Function(NtsClient client, T result) onSuccess,
  }) async {
    final client = _requireClient(source, entry.hostname);
    if (client == null) return (value: null, error: null);
    state.log.info(source, startMessage, host: entry.hostname);
    try {
      final result = await call(client);
      onSuccess(client, result);
      return (value: result, error: null);
    } on NtsError catch (err) {
      _logError(source, err, entry.hostname, client);
      return (value: null, error: err);
    } on FrbException catch (err, stack) {
      _logSupersededClient(source, client, entry.hostname, err, stack);
    } catch (err, stack) {
      state.log.error(source, 'Unhandled: $err\n$stack', host: entry.hostname);
    }
    return (value: null, error: null);
  }

  /// Run a single authenticated NTPv4 query against `entry`.
  ///
  /// ### Cold start (first call for a given host:port)
  ///
  /// The first invocation against a previously-unseen `host:port` pair
  /// triggers a full NTS-KE handshake inside the Rust crate before the
  /// NTPv4 exchange runs. That handshake is, in order: a TCP connect to
  /// port 4460, a TLS 1.3 handshake (no session-ticket resumption — the
  /// crate does not cache tickets), and the NTS-KE record exchange that
  /// negotiates the AEAD algorithm and retrieves the initial cookie
  /// pool. Only after the TLS connection is closed does the
  /// authenticated UDP round-trip fire. End-to-end this is roughly
  /// 4 RTTs (TCP + TLS + KE + NTP) and accounts for the "slight delay"
  /// observed on the first button press for a server.
  ///
  /// ### Steady state (cached session, cookies remaining)
  ///
  /// Subsequent calls reuse the cached AEAD keys and spend one stored
  /// cookie on a single authenticated UDP round-trip — ~1 RTT total,
  /// effectively instantaneous on a healthy path. The pool is replenished
  /// in-band: each successful query asks the server for one fresh cookie
  /// in the encrypted reply, so steady state is self-sustaining until
  /// the keys rotate or the pool drains.
  ///
  /// ### Attribution
  ///
  /// The cold-start cost is a property of the NTS protocol (RFC 8915
  /// §4) — it is the price of mutual authentication and forward secrecy,
  /// not bridge overhead. By the time this method is reachable from the
  /// UI, bridge initialization has already been awaited during bootstrap, the
  /// native library is loaded via the Native Assets pipeline, and the
  /// FRB worker pool is up. Per-call FFI overhead is microseconds, well
  /// below user-perceptible latency. This GUI is a protocol-observation
  /// tool: the delay you see is the protocol working as designed.
  ///
  /// ### Production note
  ///
  /// Real-world clients should amortize the KE leg by calling
  /// [ntsWarmCookies] at app startup or in the background ahead of any
  /// time-critical query, populating the cookie jar so the user-visible
  /// path is always the 1-RTT steady state. The CLI sample in
  /// `example/main.dart` demonstrates the pattern: warm first, then
  /// query. This GUI deliberately exposes warm and query as separate
  /// buttons so the protocol cost remains visible — the contrast
  /// between a cold press and a warm press is part of what the demo is
  /// meant to illustrate.
  Future<void> runQuery(NtsServerEntry entry) => _runClientAction(
    source: 'nts_query',
    startMessage: 'Starting query',
    entry: entry,
    call: (client) => client.query(
      spec: entry.spec,
      timeout: _kTimeout,
      // Explicit at its package default (4) to surface the
      // Rust-side bounded DNS resolver pool; refusals when the
      // pool is full fail fast as TimeoutPhase.dnsSaturation.
      dnsConcurrencyCap: kDefaultDnsConcurrencyCap,
    ),
    onSuccess: (client, sample) => _logSuccess(
      client: client,
      source: 'nts_query',
      message: formatQuerySuccess(sample),
      backend: sample.trustBackend,
      crypto: HandshakeCryptoSummary(
        host: entry.hostname,
        tlsKeyExchangeGroup: sample.tlsKeyExchangeGroup,
        tlsCipherSuite: sample.tlsCipherSuite,
        aeadId: sample.aeadId,
      ),
    ),
  );

  Future<void> warmCookies(NtsServerEntry entry) => _runClientAction(
    source: 'nts_warm_cookies',
    startMessage: 'Starting warm',
    entry: entry,
    call: (client) => client.warmCookies(
      spec: entry.spec,
      timeout: _kTimeout,
      // Same bounded-DNS demonstration as `runQuery` above.
      dnsConcurrencyCap: kDefaultDnsConcurrencyCap,
    ),
    onSuccess: (client, outcome) => _logSuccess(
      client: client,
      source: 'nts_warm_cookies',
      message: formatWarmSuccess(outcome),
      backend: outcome.trustBackend,
      crypto: HandshakeCryptoSummary(
        host: entry.hostname,
        tlsKeyExchangeGroup: outcome.tlsKeyExchangeGroup,
        tlsCipherSuite: outcome.tlsCipherSuite,
      ),
    ),
  );

  /// Run the high-level `getTime` flow against `entry`: one warming
  /// handshake followed by a serial burst of authenticated queries,
  /// returning the lowest-RTT sample as a monotonic synchronized
  /// clock.
  ///
  /// Takes no tuning arguments — the package applies its single
  /// internal configuration (8-sample burst, one shared 8 s total
  /// budget, package-default concurrency caps) on every platform.
  /// Contrast with [runQuery] (one raw sample, no selection) and
  /// [warmCookies] (handshake only); this button is the "do the
  /// whole thing for me" path the high-level API exists for.
  Future<void> getTime(NtsServerEntry entry) async {
    await _runGetTime(entry);
  }

  /// [getTime]'s body. Returns the result, stale or not, so
  /// [compareClocks] can project it, along with any server refusal code
  /// so a compare run does not query a refusing server again.
  Future<({NtsSyncedTime? time, String? kissCode})> _runGetTime(
    NtsServerEntry entry,
  ) async {
    final outcome = await _runClientAction(
      source: 'nts_get_time',
      startMessage: 'Starting getTime',
      entry: entry,
      call: (client) => client.getTime(spec: entry.spec),
      onSuccess: (client, synced) => _logSuccess(
        client: client,
        source: 'nts_get_time',
        message: formatGetTimeSuccess(synced),
        backend: synced.trustBackend,
        crypto: HandshakeCryptoSummary.legacy(entry.hostname, synced),
      ),
    );
    return (
      time: outcome.value,
      kissCode:
          outcome.value?.kissCode ??
          (outcome.error is NtsErrorNtpProtocol
              ? (outcome.error! as NtsErrorNtpProtocol).kissCode
              : null),
    );
  }

  /// Run the strict `getTimeStrict` flow against `entry`: the same
  /// warm + burst as [getTime], with the budget metered, every sample
  /// attributed by its native receipt stamp, and the result anchored
  /// on the held [StrictClockContext] instead of `MonotonicClock`.
  ///
  /// Resolves a context first when none is held. On an invalidated one
  /// it refuses to run and points at [resolveStrictClock] instead:
  /// strict failures are outcomes to show, not something to paper over
  /// with a silent re-resolution.
  Future<void> getTimeStrict(NtsServerEntry entry) async {
    await _runGetTimeStrict(entry);
  }

  /// Run [getTime] and then [getTimeStrict] against `entry`, and log
  /// both results projected at the same instant side by side. Each path
  /// still logs its own start and outcome lines; the comparison line is
  /// only posted when both produced a time on the client the run
  /// started with. A run whose client is replaced stops after the leg
  /// in flight, and so does one the controller is disposed during or
  /// one whose legacy leg received a server refusal kiss code.
  Future<void> compareClocks(NtsServerEntry entry) async {
    const source = 'nts_compare_clocks';
    final clientAtStart = _client;
    state.log.info(
      source,
      'Starting legacy getTime, then strict getTimeStrict',
      host: entry.hostname,
    );
    final legacyRun = await _runGetTime(entry);
    if (!_comparisonCurrent(clientAtStart, entry.hostname)) return;
    if (legacyRun.kissCode case final code?) {
      state.log.warn(
        source,
        'Comparison skipped \u2014 server refused legacy getTime with '
        '$code; not starting strict getTimeStrict',
        host: entry.hostname,
      );
      return;
    }
    final legacy = legacyRun.time;
    final strict = await _runGetTimeStrict(entry);
    if (!_comparisonCurrent(clientAtStart, entry.hostname)) return;
    if (legacy == null || strict == null) {
      final failed = [
        if (legacy == null) 'legacy',
        if (strict == null) 'strict',
      ].join(' and ');
      state.log.warn(
        source,
        'Comparison incomplete — the $failed path produced no time; '
        'see the lines above',
        host: entry.hostname,
      );
      return;
    }
    try {
      final legacyBefore = legacy.utcNow;
      final strictUtc = strict.time.utcNow();
      final legacyAfter = legacy.utcNow;
      state.log.info(
        source,
        formatClockComparison(
          legacy: legacy,
          legacyBefore: legacyBefore,
          legacyAfter: legacyAfter,
          strict: strict.time,
          strictUtc: strictUtc,
          provenance: strict.context.provenance,
        ),
        host: entry.hostname,
        handshakes: [
          HandshakeCryptoSummary.legacy(entry.hostname, legacy),
          HandshakeCryptoSummary.strict(entry.hostname, strict.time),
        ],
      );
    } on StrictClockError catch (err) {
      state.log.error(
        source,
        'Strict projection failed: ${err.message}',
        host: entry.hostname,
      );
      _afterStrictCall(strict.context, source, host: entry.hostname);
    }
  }

  /// Whether a [compareClocks] run started on `clientAtStart` may go
  /// on. Logs why it stops when a policy or custom-roots change
  /// replaced the client; stops silently once the controller is
  /// disposed.
  bool _comparisonCurrent(NtsClient? clientAtStart, String host) {
    if (_disposed) return false;
    if (identical(clientAtStart, _client)) return true;
    final reason = clientAtStart == null
        ? 'client availability'
        : _replacementReason[clientAtStart] ?? 'client';
    state.log.warn(
      'nts_compare_clocks',
      'Comparison abandoned — the $reason changed '
          'mid-run, so the two paths would not share a client; see the lines '
          'above',
      host: host,
    );
    return false;
  }

  /// Resolve a fresh strict clock context, replacing any context held,
  /// valid or not, and publish it to [AppState.strictClock]. This is
  /// the recovery action after an invalidation: an invalid context is
  /// never repaired, only replaced. Returns the new context, or `null`
  /// when resolution failed — on a mock bridge, for instance, which
  /// [StrictClockContext.resolve] refuses.
  StrictClockContext? resolveStrictClock() {
    const source = 'strict_clock';
    _lastStrict = null;
    try {
      final context = _resolveStrictClock();
      _strictContext = context;
      _publishStrictClock(context);
      state.log.info(source, 'Resolved ${_describeContext(context)}');
      return context;
    } on StrictClockError catch (err) {
      _strictContext = null;
      state.strictClock.value = StrictClockUnavailable(err);
      final message = formatStrictClockUnavailable(err);
      if (isStrictClockUnavailableWarn(err)) {
        state.log.warn(source, message);
      } else {
        state.log.error(source, message);
      }
    } catch (err, stack) {
      _strictContext = null;
      state.strictClock.value = StrictClockUnavailable(err);
      state.log.error(source, 'Unhandled: $err\n$stack');
    }
    return null;
  }

  /// Invalidate the held strict clock context, so the fail-closed path
  /// and the [resolveStrictClock] recovery can be exercised on demand.
  /// No-op when no context is held.
  void invalidateStrictClock() {
    final context = _strictContext;
    if (context == null) return;
    context.invalidate();
    _publishStrictClock(context);
    state.log.warn(
      'strict_clock',
      'Invalidated ${_describeContext(context)} on request; strict reads '
          'on it now fail closed until it is re-resolved',
    );
  }

  /// Offer the last strict Get Time result for same-boot transfer via
  /// [StrictClockContext.exportReference]. The package approves no
  /// boot-scope provider in this release, so the export ends in
  /// [StrictClockBootScopeUnavailable], which leaves the context valid;
  /// the action exists to show that refusal as an outcome.
  Future<void> exportSameBootReference() async {
    const source = 'strict_clock';
    final last = _lastStrict;
    if (last == null || !identical(last.context, _strictContext)) {
      state.log.warn(
        source,
        'No strict time on the current context to export — run Get Time '
        'in strict or compare mode first',
      );
      return;
    }
    try {
      final reference = await last.context.exportReference(
        last.time,
        provider: const _AppBootScopeProvider(),
      );
      state.log.info(
        source,
        'Exported same-boot reference at ${reference.referenceMicros}\u00b5s '
        'under boot-scope provider "${reference.scope.providerId}"',
      );
    } on StrictClockBootScopeUnavailable catch (err) {
      final hint = err.reason == BootScopeUnavailableReason.providerNotApproved
          ? 'this release approves no boot-scope provider, so an app-written '
                'one is refused before it is consulted'
          : 'the boot scope could not be established';
      state.log.warn(
        source,
        'Same-boot export refused: ${err.message}\n'
        '    \u2514\u2500 $hint; the context stays valid for local strict '
        'reads',
      );
    } on StrictClockError catch (err) {
      state.log.error(source, 'Same-boot export failed: ${err.message}');
    } catch (err, stack) {
      state.log.error(source, 'Unhandled: $err\n$stack');
    } finally {
      _afterStrictCall(last.context, source);
    }
  }

  /// [getTimeStrict]'s body. Returns the result with the context it is
  /// bound to, stale or not, or `null` when no time was produced.
  Future<({StrictSyncedTime time, StrictClockContext context})?>
  _runGetTimeStrict(NtsServerEntry entry) async {
    const source = 'nts_get_time_strict';
    final client = _requireClient(source, entry.hostname);
    if (client == null) return null;
    final context = _strictContext ?? resolveStrictClock();
    if (context == null) return null;
    final reason = context.invalidationReason;
    if (reason != null) {
      state.log.warn(
        source,
        'Strict clock context is invalidated (${reason.name}); tap '
        'Re-resolve to bind a new one',
        host: entry.hostname,
      );
      return null;
    }
    state.log.info(source, 'Starting getTimeStrict', host: entry.hostname);
    final clientAtStart = client;
    try {
      final synced = await clientAtStart.getTimeStrict(
        spec: entry.spec,
        context: context,
      );
      final utcNow = synced.utcNow();
      _logSuccess(
        client: clientAtStart,
        source: source,
        message: formatGetTimeStrictSuccess(
          synced,
          provenance: context.provenance,
          utcNow: utcNow,
        ),
        backend: synced.trustBackend,
        crypto: HandshakeCryptoSummary.strict(entry.hostname, synced),
      );
      if (_isCurrent(clientAtStart) && identical(context, _strictContext)) {
        _lastStrict = (time: synced, context: context);
      }
      return (time: synced, context: context);
    } on NtsError catch (err) {
      _logError(source, err, entry.hostname, clientAtStart);
    } on StrictClockError catch (err) {
      state.log.error(
        source,
        'Strict projection failed: ${err.message}',
        host: entry.hostname,
      );
    } on FrbException catch (err, stack) {
      _logSupersededClient(source, clientAtStart, entry.hostname, err, stack);
    } catch (err, stack) {
      state.log.error(source, 'Unhandled: $err\n$stack', host: entry.hostname);
    } finally {
      _afterStrictCall(context, source, host: entry.hostname);
    }
    return null;
  }

  /// Publish `context`'s state after a strict call on it and, when the
  /// call left it invalidated, explain that and name the recovery. A
  /// context the user has already replaced is left alone, as is every
  /// context once the controller is disposed, and an explicit
  /// invalidation was announced when it was requested.
  void _afterStrictCall(
    StrictClockContext context,
    String source, {
    String? host,
  }) {
    if (_disposed || !identical(context, _strictContext)) return;
    _publishStrictClock(context);
    final reason = context.invalidationReason;
    if (reason == null || reason == StrictClockInvalidationReason.explicit) {
      return;
    }
    state.log.warn(
      source,
      'Strict clock context invalidated (${reason.name}); it refuses every '
      'further read, with no fallback — tap Re-resolve to bind a new one',
      host: host,
    );
  }

  void _publishStrictClock(StrictClockContext context) {
    state.strictClock.value = StrictClockBound(
      provenance: context.provenance,
      descriptor: context.descriptor,
      generation: context.generation,
      invalidation: context.invalidationReason,
      hasSyncedTime: identical(_lastStrict?.context, context),
    );
  }

  static String _describeContext(StrictClockContext context) {
    final clock = formatStrictClock(
      provenance: context.provenance,
      descriptor: context.descriptor,
      generation: context.generation,
    );
    return 'strict clock: $clock';
  }

  void _logError(String source, NtsError err, String host, NtsClient client) {
    final message =
        '${describeError(err)}${_isCurrent(client) ? '' : _staleNote}';
    final backend = errorTrustBackend(err);
    if (isErrorSeverity(err)) {
      state.log.error(source, message, host: host, trustBackend: backend);
    } else {
      state.log.warn(source, message, host: host, trustBackend: backend);
    }
  }

  /// Report an `FrbException` raised because the client the action
  /// started against was disposed before the call reached the native
  /// side.
  ///
  /// `NtsError` implements `FrbException`, so this arm only sees the
  /// handle-level failures the preceding `on NtsError` arm did not
  /// claim. A call already executing natively is unaffected by
  /// [NtsClient.dispose]; the exposed window is a call still queued at
  /// the bridge admission gate, plus the later legs of `getTime`'s
  /// warm-then-burst sequence. That is an expected consequence of a
  /// trust-mode flip or a controller teardown racing an in-flight
  /// action, so it is logged as a warning rather than an error.
  ///
  /// Anything else reaching here — a genuine FRB fault against a
  /// client that is still current — is unexpected, and is logged at
  /// error severity with [err] and [stack], matching what the
  /// catch-all arms emit. The expected refusal names its exception
  /// too, but without the stack: the interesting fact there is *which*
  /// bridge-level refusal fired, not the Dart frames that led to it.
  void _logSupersededClient(
    String source,
    NtsClient client,
    String host,
    Object err,
    StackTrace stack,
  ) {
    if (_isCurrent(client)) {
      state.log.error(
        source,
        'Bridge call failed against the active NtsClient: $err\n$stack',
        host: host,
      );
      return;
    }
    state.log.warn(
      source,
      'Call refused — its NtsClient was disposed (superseded by a '
      'trust-mode / crypto-policy / custom-roots change, or the controller '
      'was torn down) before the call reached the native side: $err',
      host: host,
    );
  }

  /// Release the controller's signal subscriptions and its active
  /// [NtsClient].
  ///
  /// The finalizer would eventually reclaim the client, but the
  /// example is the reference for how the API is meant to be used and
  /// [NtsClient.dispose] exists precisely so the native session table,
  /// cached AEAD keys and cookie jars go away when the app decides
  /// they should, not when GC gets around to it.
  ///
  /// Idempotent. Actions in flight when this runs behave as they do
  /// across a re-mint: whatever already reached the native side
  /// completes and is discarded by the [_isCurrent] stale check, which
  /// rejects every client once this has run, and anything still queued
  /// surfaces through [_logSupersededClient]. Strict calls leave the
  /// strict clock state as it was, and a compare run stops after the
  /// leg in flight.
  void dispose() {
    if (_disposed) return;
    _disposed = true;
    for (final cancel in _unsubscribes) {
      cancel();
    }
    _client?.dispose();
  }
}
