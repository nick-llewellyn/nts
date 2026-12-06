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
        NtsErrorAbiMismatch,
        NtsErrorAuthentication,
        NtsErrorClockFault,
        NtsErrorInternal,
        NtsErrorInvalidSpec,
        NtsErrorKeProtocol,
        NtsErrorNetwork,
        NtsErrorNoCookies,
        NtsErrorNtpProtocol,
        NtsErrorTimeout,
        NtsErrorTrustBackendUnavailable,
        NtsSyncedTime,
        StrictClockBootScopeUnavailable,
        StrictClockContext,
        StrictClockError,
        StrictClockInvalidationReason,
        StrictClockMockOnly,
        StrictClockUninitialized,
        StrictClockUnsupported,
        StrictSyncedTime,
        TrustBackend,
        TrustMode,
        kDefaultDnsConcurrencyCap;

import '../data/server_entry.dart';
import 'app_state.dart';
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
  }) : // Initialize from the same source-of-truth that builds `_client`
       // so the two cannot diverge if the caller starts the app under
       // a non-default trust mode (e.g. a future deeplink that pre-
       // populates `state.trustMode` to `platformOnly` before the
       // controller is constructed).
       _activeMode = state.trustMode.value,
       _activeCryptoPolicy = state.cryptoPolicy.value {
    _client = _mintClient();
    // Re-mint the per-instance NtsClient whenever the user toggles
    // the trust-mode or crypto-policy signal. Both are construction-
    // time parameters on the Rust side; replacing the handle is the
    // only way to switch policies without restarting the app. Losing
    // the previous client's cached cookie pool is intentional — the
    // demo's whole point is to make the cold-start cost of each
    // policy visible.
    _unsubscribeTrustMode = state.trustMode.subscribe(
      (_) => _onTrustModeChanged(),
    );
    _unsubscribeCryptoPolicy = state.cryptoPolicy.subscribe(
      (_) => _onCryptoPolicyChanged(),
    );
    // Re-mint whenever custom roots change so the new roots take
    // effect on the next handshake without requiring a trust-mode
    // toggle. `subscribe` fires immediately with the current value
    // on first listen; `_initialized` guards against that no-op
    // initial call polluting the log before the user has done
    // anything.
    _unsubscribeCustomRoots = state.customRoots.subscribe((_) {
      if (_initialized) _onCustomRootsChanged();
    });
    _initialized = true;
  }

  final AppState state;

  /// Signal-subscription cancellations, invoked by [dispose] so the
  /// callbacks cannot fire against a torn-down controller and re-mint
  /// a client nobody will ever release.
  late final void Function() _unsubscribeTrustMode;
  late final void Function() _unsubscribeCryptoPolicy;
  late final void Function() _unsubscribeCustomRoots;

  /// Set once [dispose] has run. Guards the re-mint paths so a
  /// signal write that races teardown cannot resurrect [_client].
  bool _disposed = false;

  /// Set to `true` at the end of the constructor after subscriptions
  /// are attached. Guards the `customRoots` subscription callback
  /// against the immediate-fire that `subscribe` performs on first
  /// listen, so construction does not post a spurious log line.
  bool _initialized = false;

  /// Active per-instance NTS client, or `null` when
  /// [TrustMode.custom] is selected but no root certificate has been
  /// loaded yet. Action methods guard on this being non-null and
  /// post a log warning when it is `null`.
  NtsClient? _client;

  /// Trust mode the active [_client] was constructed with. Tracked
  /// independently of [AppState.trustMode] so the subscription
  /// callback can short-circuit redundant reconstructions when the
  /// signal fires with the same value (e.g. during initial
  /// listener attachment). Initialized from [AppState.trustMode] so
  /// the two stay in lockstep from construction onward.
  TrustMode _activeMode;
  CryptoPolicy _activeCryptoPolicy;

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
  void _replaceClient() {
    final previous = _client;
    _client = _mintClient();
    previous?.dispose();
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

  void _onTrustModeChanged() {
    if (_disposed) return;
    final next = state.trustMode.value;
    if (next == _activeMode) return;
    _activeMode = next;
    _replaceClient();
    _setLastHandshakeBackend(
      host: null,
      backend: null,
      source: 'trust_mode_toggle',
    );
    state.lastHandshakeCrypto.value = null;
    final clientCreated = _client != null;
    final suffix = clientCreated
        ? '(new NtsClient minted; cached sessions dropped)'
        : '(no roots loaded — actions will no-op until roots are applied)';
    state.log.info(
      'system',
      'TrustMode → ${formatTrustMode(next)} $suffix',
      trustMode: next,
    );
    developer.log(
      'TrustMode toggled → ${next.name} $suffix',
      name: _kDeveloperLogName,
    );
  }

  void _onCryptoPolicyChanged() {
    if (_disposed) return;
    final next = state.cryptoPolicy.value;
    if (next == _activeCryptoPolicy) return;
    _activeCryptoPolicy = next;
    _replaceClient();
    _setLastHandshakeBackend(
      host: null,
      backend: null,
      source: 'crypto_policy_toggle',
    );
    state.lastHandshakeCrypto.value = null;
    final clientCreated = _client != null;
    final suffix = clientCreated
        ? '(new NtsClient minted; cached sessions dropped)'
        : '(no roots loaded — actions will no-op until roots are applied)';
    state.log.info(
      'system',
      'CryptoPolicy → ${formatCryptoPolicy(next)} $suffix',
    );
    developer.log(
      'CryptoPolicy toggled → ${next.name} $suffix',
      name: _kDeveloperLogName,
    );
  }

  void _onCustomRootsChanged() {
    // Roots only participate in client construction under
    // TrustMode.custom (_mintClient does not pass them otherwise).
    // Re-minting here in a non-custom mode would drop cached sessions
    // for no effect and post a misleading "Custom roots applied" log.
    // The change is picked up when the user switches to custom mode,
    // which re-mints via _onTrustModeChanged.
    if (_disposed) return;
    if (state.trustMode.value != TrustMode.custom) return;
    _replaceClient();
    _setLastHandshakeBackend(
      host: null,
      backend: null,
      source: 'custom_roots_changed',
    );
    state.lastHandshakeCrypto.value = null;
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

  void _recordHandshakeCrypto({
    required String host,
    required int? tlsKeyExchangeGroup,
    required int? tlsCipherSuite,
    int? aeadId,
    required CryptoPolicy clientPolicy,
  }) {
    state.lastHandshakeCrypto.value = HandshakeCryptoSummary(
      host: host,
      tlsKeyExchangeGroup: tlsKeyExchangeGroup,
      tlsCipherSuite: tlsCipherSuite,
      aeadId: aeadId,
    );
    // A successful `strictPostQuantum` handshake guarantees ML-KEM key
    // exchange, a 256-bit TLS 1.3 cipher suite, and a 256-bit NTS AEAD.
    if (clientPolicy == CryptoPolicy.strictPostQuantum) {
      _recordObservedPostQuantum(host, true);
      return;
    }
    // Under `standard`, promote to verified PQ only when every required
    // dimension is explicitly reported and meets strict-PQ strength.
    // Missing telemetry (null cipher/KX/AEAD) or a weaker `standard`
    // negotiation (e.g. a server preferring AES-128 under Standard that
    // still accepts AES-256 under Strict PQ) must not revoke previously
    // proven capability.
    if (tlsKeyExchangeGroup != null &&
        tlsCipherSuite != null &&
        aeadId != null &&
        isPostQuantumKeyExchangeGroup(tlsKeyExchangeGroup) &&
        is256BitTlsCipherSuite(tlsCipherSuite) &&
        is256BitAead(aeadId)) {
      _recordObservedPostQuantum(host, true);
    }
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
  Future<void> runQuery(NtsServerEntry entry) async {
    final client = _client;
    if (client == null) {
      state.log.warn(
        'nts_query',
        'No NtsClient available — load a custom root certificate first.',
        host: entry.hostname,
      );
      return;
    }
    state.log.info('nts_query', 'Starting query', host: entry.hostname);
    // Capture the active client identity at start. If the user flips
    // the trust-mode toggle while this query is in-flight,
    // `_onTrustModeChanged` will mint a new `_client`; the in-flight
    // future then completes against a session that has been dropped.
    // Comparing identity on resume lets the success / state-write
    // path tell stale completions apart from live ones.
    final clientAtStart = client;
    try {
      final sample = await clientAtStart.query(
        spec: entry.spec,
        timeout: _kTimeout,
        // Explicit at its package default (4) to surface the
        // Rust-side bounded DNS resolver pool; refusals when the
        // pool is full fail fast as TimeoutPhase.dnsSaturation.
        dnsConcurrencyCap: kDefaultDnsConcurrencyCap,
      );
      final stale = !_isCurrent(clientAtStart);
      state.log.info(
        'nts_query',
        stale
            ? '${formatQuerySuccess(sample)}$_staleNote'
            : formatQuerySuccess(sample),
        host: entry.hostname,
        trustBackend: sample.trustBackend,
      );
      // Per-handshake backend goes straight onto AppState so the
      // trust-status panel's "last handshake" row reflects what the
      // currently-active caller-minted client used. Stale completions
      // skip the write so a dropped client cannot overwrite the
      // active client's attribution.
      if (!stale) {
        _setLastHandshakeBackend(
          host: entry.hostname,
          backend: sample.trustBackend,
          source: 'nts_query',
        );
        _recordHandshakeCrypto(
          host: entry.hostname,
          tlsKeyExchangeGroup: sample.tlsKeyExchangeGroup,
          tlsCipherSuite: sample.tlsCipherSuite,
          aeadId: sample.aeadId,
          clientPolicy: _activeCryptoPolicy,
        );
      }
    } on NtsError catch (err) {
      _logError('nts_query', err, entry.hostname);
    } on FrbException catch (err, stack) {
      _logSupersededClient(
        'nts_query',
        clientAtStart,
        entry.hostname,
        err,
        stack,
      );
    } catch (err, stack) {
      // Anything that escapes `NtsError` is unexpected — surface it
      // loudly in the log so the developer can pair it with a
      // platform-side stack trace.
      state.log.error(
        'nts_query',
        'Unhandled: $err\n$stack',
        host: entry.hostname,
      );
    }
  }

  Future<void> warmCookies(NtsServerEntry entry) async {
    final client = _client;
    if (client == null) {
      state.log.warn(
        'nts_warm_cookies',
        'No NtsClient available — load a custom root certificate first.',
        host: entry.hostname,
      );
      return;
    }
    state.log.info('nts_warm_cookies', 'Starting warm', host: entry.hostname);
    final clientAtStart = client;
    try {
      final outcome = await clientAtStart.warmCookies(
        spec: entry.spec,
        timeout: _kTimeout,
        // Same bounded-DNS demonstration as `runQuery` above.
        dnsConcurrencyCap: kDefaultDnsConcurrencyCap,
      );
      final stale = !_isCurrent(clientAtStart);
      state.log.info(
        'nts_warm_cookies',
        stale
            ? '${formatWarmSuccess(outcome)}$_staleNote'
            : formatWarmSuccess(outcome),
        host: entry.hostname,
        trustBackend: outcome.trustBackend,
      );
      if (!stale) {
        _setLastHandshakeBackend(
          host: entry.hostname,
          backend: outcome.trustBackend,
          source: 'nts_warm_cookies',
        );
        _recordHandshakeCrypto(
          host: entry.hostname,
          tlsKeyExchangeGroup: outcome.tlsKeyExchangeGroup,
          tlsCipherSuite: outcome.tlsCipherSuite,
          clientPolicy: _activeCryptoPolicy,
        );
      }
    } on NtsError catch (err) {
      _logError('nts_warm_cookies', err, entry.hostname);
    } on FrbException catch (err, stack) {
      _logSupersededClient(
        'nts_warm_cookies',
        clientAtStart,
        entry.hostname,
        err,
        stack,
      );
    } catch (err, stack) {
      state.log.error(
        'nts_warm_cookies',
        'Unhandled: $err\n$stack',
        host: entry.hostname,
      );
    }
  }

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
  /// [compareClocks] can project it, or `null` when the call failed.
  Future<NtsSyncedTime?> _runGetTime(NtsServerEntry entry) async {
    final client = _client;
    if (client == null) {
      state.log.warn(
        'nts_get_time',
        'No NtsClient available — load a custom root certificate first.',
        host: entry.hostname,
      );
      return null;
    }
    state.log.info('nts_get_time', 'Starting getTime', host: entry.hostname);
    final clientAtStart = client;
    try {
      final synced = await clientAtStart.getTime(spec: entry.spec);
      final stale = !_isCurrent(clientAtStart);
      state.log.info(
        'nts_get_time',
        stale
            ? '${formatGetTimeSuccess(synced)}$_staleNote'
            : formatGetTimeSuccess(synced),
        host: entry.hostname,
        trustBackend: synced.trustBackend,
      );
      if (!stale) {
        _setLastHandshakeBackend(
          host: entry.hostname,
          backend: synced.trustBackend,
          source: 'nts_get_time',
        );
        state.lastHandshakeCrypto.value = null;
        if (_activeCryptoPolicy == CryptoPolicy.strictPostQuantum) {
          _recordObservedPostQuantum(entry.hostname, true);
        }
      }
      return synced;
    } on NtsError catch (err) {
      _logError('nts_get_time', err, entry.hostname);
    } on FrbException catch (err, stack) {
      _logSupersededClient(
        'nts_get_time',
        clientAtStart,
        entry.hostname,
        err,
        stack,
      );
    } catch (err, stack) {
      state.log.error(
        'nts_get_time',
        'Unhandled: $err\n$stack',
        host: entry.hostname,
      );
    }
    return null;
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
  /// in flight, and so does one the controller is disposed during.
  Future<void> compareClocks(NtsServerEntry entry) async {
    const source = 'nts_compare_clocks';
    final clientAtStart = _client;
    state.log.info(
      source,
      'Starting legacy getTime, then strict getTimeStrict',
      host: entry.hostname,
    );
    final legacy = await _runGetTime(entry);
    if (!_comparisonCurrent(clientAtStart, entry.hostname)) return;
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
  /// on. Logs why it stops when a trust-mode or custom-roots change
  /// replaced the client; stops silently once the controller is
  /// disposed.
  bool _comparisonCurrent(NtsClient? clientAtStart, String host) {
    if (_disposed) return false;
    if (identical(clientAtStart, _client)) return true;
    state.log.warn(
      'nts_compare_clocks',
      'Comparison abandoned — the trust mode or custom roots changed '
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
      final hint = switch (err) {
        StrictClockMockOnly() =>
          'the app is running on the mock bridge, which cannot vouch for '
              'a clock source; legacy mode still works',
        StrictClockUnsupported() =>
          'this build has no supported strict clock backend; legacy mode '
              'still works',
        StrictClockUninitialized() => 'the native bridge is not initialized',
        _ => null,
      };
      final message =
          'Strict clock unavailable: ${err.message}'
          '${hint == null ? '' : '\n    \u2514\u2500 $hint'}';
      if (err is StrictClockMockOnly || err is StrictClockUnsupported) {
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
    final client = _client;
    if (client == null) {
      state.log.warn(
        source,
        'No NtsClient available — load a custom root certificate first.',
        host: entry.hostname,
      );
      return null;
    }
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
      final stale = !_isCurrent(clientAtStart);
      final line = formatGetTimeStrictSuccess(
        synced,
        provenance: context.provenance,
        utcNow: utcNow,
      );
      state.log.info(
        source,
        stale ? '$line$_staleNote' : line,
        host: entry.hostname,
        trustBackend: synced.trustBackend,
      );
      if (!stale) {
        _setLastHandshakeBackend(
          host: entry.hostname,
          backend: synced.trustBackend,
          source: source,
        );
        state.lastHandshakeCrypto.value = null;
        if (_activeCryptoPolicy == CryptoPolicy.strictPostQuantum) {
          _recordObservedPostQuantum(entry.hostname, true);
        }
        if (identical(context, _strictContext)) {
          _lastStrict = (time: synced, context: context);
        }
      }
      return (time: synced, context: context);
    } on NtsError catch (err) {
      _logError(source, err, entry.hostname);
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

  void _logError(String source, NtsError err, String host) {
    final message = describeError(err);
    // Variants whose precondition is "TLS handshake reached config-
    // build time" carry the per-handshake trust-backend; thread it
    // into the log entry so the on-screen log can attribute the
    // failure to the same backend the success path would have shown.
    // Variants that pre-date config construction have a `null`
    // backend; the LogEntry just leaves the field unset.
    final backend = switch (err) {
      NtsErrorNetwork(:final trustBackend) => trustBackend,
      NtsErrorKeProtocol(:final trustBackend) => trustBackend,
      NtsErrorNtpProtocol(:final trustBackend) => trustBackend,
      NtsErrorAuthentication(:final trustBackend) => trustBackend,
      NtsErrorTimeout(:final trustBackend) => trustBackend,
      NtsErrorNoCookies(:final trustBackend) => trustBackend,
      NtsErrorClockFault(:final trustBackend) => trustBackend,
      NtsErrorInvalidSpec() ||
      NtsErrorTrustBackendUnavailable() ||
      NtsErrorInternal() ||
      NtsErrorAbiMismatch() => null,
    };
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
    _unsubscribeTrustMode();
    _unsubscribeCryptoPolicy();
    _unsubscribeCustomRoots();
    _client?.dispose();
  }
}
