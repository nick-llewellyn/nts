// Smoke tests for the nts example shell.
//
// Boot the app under the in-memory MockNtsApi (no native dylib
// needed) with a fixed three-row catalog and an empty favourites
// store, then exercise the search box, the action buttons, and the
// live log. Tests are deliberately content-light and behaviour-heavy:
// they don't assert on the YAML catalog (which is loaded at runtime
// from the asset bundle in production) but on the reactive plumbing
// the refactor introduced.

// ignore_for_file: implementation_imports

import 'dart:async';

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart'
    show PlatformInt64;
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:nts/nts.dart'
    show
        CryptoPolicy,
        NtsRustLib,
        StrictClockContext,
        StrictClockInvalidationReason,
        StrictClockMockOnly,
        StrictClockProvenance,
        TrustBackend,
        TrustMode;
import 'package:nts/src/ffi/api/nts.dart' as ffi;
import 'package:nts_example/clock_probe_main.dart'
    show ProbeRequests, probeHosted;
import 'package:nts_example/main.dart' show BridgeUnavailableApp, NtsExampleApp;
import 'package:nts_example/src/data/server_entry.dart';
import 'package:nts_example/src/home_page.dart';
import 'package:nts_example/src/mock_api.dart';
import 'package:nts_example/src/state/app_state.dart';
import 'package:nts_example/src/state/favorites_store.dart';
import 'package:nts_example/src/state/log_buffer.dart';
import 'package:nts_example/src/state/log_entry.dart';
import 'package:nts_example/src/state/nts_controller.dart';
import 'package:nts_example/src/widgets/server_list_view.dart';

const _testCatalog = <NtsServerEntry>[
  NtsServerEntry(
    hostname: 'time.cloudflare.com',
    location: 'All',
    owner: 'Cloudflare',
    notes: 'Anycast',
  ),
  NtsServerEntry(
    hostname: 'nts.netnod.se',
    location: 'Sweden',
    owner: 'Netnod AB',
  ),
  NtsServerEntry(
    hostname: 'ptbtime1.ptb.de',
    location: 'Germany',
    owner: 'Physikalisch-Technische Bundesanstalt',
  ),
];

/// [resolveStrictClock] defaults to the production resolver, which
/// refuses the mock bridge; strict-path tests pass
/// `StrictClockContext.resolveForTesting` to bind MockNtsApi's clock.
Future<({AppState state, NtsController controller})> _bootHarness({
  StrictClockContext Function() resolveStrictClock = StrictClockContext.resolve,
}) async {
  final favorites = await FavoritesStore.load();
  final state = AppState(
    bridgeMode: 'mock',
    bridgeLoadError: null,
    catalog: _testCatalog,
    favorites: favorites,
    log: NtsLogBuffer(),
  );
  final controller = NtsController(
    state,
    resolveStrictClock: resolveStrictClock,
  );
  // Mirrors what `_NtsExampleAppState.dispose` does in the app: drop
  // the signal subscriptions and release the client so a controller
  // from one test cannot react to a later one's signal writes.
  addTearDown(controller.dispose);
  return (state: state, controller: controller);
}

/// [AppState] carrying the bootstrap diagnostics the shell renders off.
/// Unlike [_bootHarness] this mints no [NtsController] — `NtsExampleApp`
/// owns its own, and disposes it when the widget is torn down.
Future<AppState> _stateWith({
  required String? loadError,
  bool mockFallback = false,
}) async {
  return AppState(
    bridgeMode: mockFallback ? 'mock (load failed)' : 'mock',
    bridgeLoadError: loadError,
    mockFallback: mockFallback,
    catalog: _testCatalog,
    favorites: await FavoritesStore.load(),
    log: NtsLogBuffer(),
  );
}

/// Asserts the text field under [field] still holds focus, still
/// carries [text], and still has the soft keyboard up.
void _expectFieldKept(WidgetTester tester, Finder field, String text) {
  final editable = tester.widget<EditableText>(
    find.descendant(of: field, matching: find.byType(EditableText)),
  );
  expect(editable.focusNode.hasFocus, isTrue);
  expect(editable.controller.text, text);
  expect(tester.testTextInput.isVisible, isTrue);
}

class _FaultingMockApi extends MockNtsApi {
  bool faultNextStrictRead = false;

  @override
  ffi.NtsStrictClockReading crateApiNtsNtsStrictClockRead({
    PlatformInt64? boundGeneration,
  }) {
    if (faultNextStrictRead) {
      faultNextStrictRead = false;
      throw const ffi.NtsClockFault.syscallFailed(errno: 5);
    }
    return super.crateApiNtsNtsStrictClockRead(
      boundGeneration: boundGeneration,
    );
  }
}

class _RefusingMockApi extends MockNtsApi {
  _RefusingMockApi({required this.refuseAfterQueries, required this.code});

  final int refuseAfterQueries;
  final String code;
  int _queries = 0;

  @override
  Future<ffi.NtsTimeSample> crateApiNtsNtsClientQuery({
    required ffi.NtsClient that,
    required ffi.NtsServerSpec spec,
    required int timeoutMs,
    required int dnsConcurrencyCap,
    ffi.VerificationTime? verificationTime,
  }) {
    if (_queries++ >= refuseAfterQueries) {
      throw ffi.NtsError.ntpProtocol(
        message: "kiss-o'-death: $code",
        kissCode: code,
      );
    }
    return super.crateApiNtsNtsClientQuery(
      that: that,
      spec: spec,
      timeoutMs: timeoutMs,
      dnsConcurrencyCap: dnsConcurrencyCap,
      verificationTime: verificationTime,
    );
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  group('second-engine clock probe', () {
    test('offers actions only on mobile hosts with the matching build', () {
      for (final os in ['android', 'ios', 'macos', 'windows', 'linux']) {
        expect(probeHosted(os, debug: true, profile: false), os == 'android');
        expect(probeHosted(os, debug: false, profile: true), os == 'ios');
        expect(probeHosted(os, debug: false, profile: false), isFalse);
      }
    });

    testWidgets('matches concurrent replies once, in either order', (_) async {
      final messages = <List<Object?>>[];
      final probe = ProbeRequests((_, args) async {
        messages.add(args as List<Object?>);
      });
      final first = probe.ask('read');
      final second = probe.ask('resolve');
      final [a, b] = messages;
      expect(a.last, 'read');
      expect(b.last, 'resolve');
      expect(b.first, isNot(a.first));
      probe
        ..receive([b.first, 'resolved'])
        ..receive([b.first, 'duplicate'])
        ..receive([a.first, 'read ok']);
      expect(await first, 'read ok');
      expect(await second, 'resolved');
    });

    testWidgets('late replies cannot complete the next read', (tester) async {
      final ids = <Object?>[];
      final probe = ProbeRequests((_, args) async {
        ids.add((args as List<Object?>).first);
      });
      final expired = expectLater(
        probe.ask('read'),
        throwsA(isA<TimeoutException>()),
      );
      await tester.pump(const Duration(seconds: 5));
      await expired;
      final next = probe.ask('read');
      probe
        ..receive([ids.first, 'stale'])
        ..receive([ids.last, 'fresh']);
      expect(await next, 'fresh');
    });

    testWidgets('bounds stalled dispatch despite a reply', (tester) async {
      final dispatch = Completer<void>();
      final probe = ProbeRequests((_, _) => dispatch.future);
      final expired = expectLater(
        probe.start(),
        throwsA(isA<TimeoutException>()),
      );
      probe.receive([0, 'ready']);
      await tester.pump(const Duration(seconds: 20));
      await expired;
      dispatch.completeError(StateError('late dispatch failure'));
      await tester.pump();
    });

    testWidgets('dispatch failures leave no orphan timeouts', (tester) async {
      final probe = ProbeRequests((_, _) async => throw StateError('offline'));
      await expectLater(probe.start(), throwsStateError);
      await expectLater(probe.ask('read'), throwsStateError);
      await tester.pump(const Duration(seconds: 21));
    });
  });

  final mockApi = _FaultingMockApi();

  setUpAll(() {
    NtsRustLib.initMock(api: mockApi);
  });

  setUp(() {
    // Every harness (including the PQ-only ones) loads favourites. Reset
    // the platform mock and its cached instance before each test.
    SharedPreferences.setMockInitialValues(<String, Object>{});

    // The default 800x600 surface clips the third row of the server
    // list under the action panel + log card stack. Bump to a tall
    // tablet-ish viewport so every test can assert on rows without
    // having to scroll the inner ListView.
    final binding = TestWidgetsFlutterBinding.ensureInitialized();
    binding.platformDispatcher.views.first.physicalSize = const Size(
      1080,
      1800,
    );
    binding.platformDispatcher.views.first.devicePixelRatio = 1.0;
  });

  testWidgets('home page renders the catalog, action buttons and log', (
    tester,
  ) async {
    final h = await _bootHarness();
    await tester.pumpWidget(
      MaterialApp(
        home: HomePage(state: h.state, controller: h.controller),
      ),
    );
    await tester.pump();

    // Client tab is the default landing surface: catalog rows, the
    // two action buttons, the trust-status row, and the new
    // latest-result summary card all live here.
    for (final entry in _testCatalog) {
      expect(find.text(entry.hostname), findsOneWidget);
    }
    expect(find.text('NTS Query'), findsOneWidget);
    expect(find.text('Warm Cookies'), findsOneWidget);
    expect(find.text('Get Time'), findsOneWidget);
    expect(find.text('Latest result'), findsOneWidget);

    // The full live log moved to its own tab so it can claim a full
    // viewport height. Switch over and verify the header renders.
    await tester.tap(find.text('Log'));
    await tester.pumpAndSettle();
    expect(find.text('Live log'), findsOneWidget);
  });

  testWidgets('search filters the visible server list', (tester) async {
    final h = await _bootHarness();
    await tester.pumpWidget(
      MaterialApp(
        home: HomePage(state: h.state, controller: h.controller),
      ),
    );
    await tester.pump();

    await tester.enterText(find.byType(TextField), 'netnod');
    await tester.pump();

    expect(find.text('nts.netnod.se'), findsOneWidget);
    expect(find.text('time.cloudflare.com'), findsNothing);
    expect(find.text('ptbtime1.ptb.de'), findsNothing);
  });

  testWidgets('tapping NTS Query funnels start + OK lines into the log', (
    tester,
  ) async {
    final h = await _bootHarness();
    await tester.pumpWidget(
      MaterialApp(
        home: HomePage(state: h.state, controller: h.controller),
      ),
    );
    await tester.pump();

    // `AppState.selected` defaults to `catalog.first`, so the buttons
    // are enabled out of the gate.
    await tester.tap(find.text('NTS Query'));
    // MockNtsApi sleeps 25-65 ms; pump generously.
    await tester.pump(const Duration(milliseconds: 200));
    await tester.pump();

    final lines = h.state.log.entries.value
        .where((e) => e.source == 'nts_query')
        .toList();
    expect(lines, isNotEmpty);
    expect(lines.any((e) => e.message.startsWith('Starting query')), isTrue);
    final ok = lines.firstWhere((e) => e.message.startsWith('OK '));
    expect(ok.message, contains('stratum='));
    expect(ok.message, contains('aead='));
    // 3.0.0: trust backend rides on the success line so a reader can
    // spot a fallback path without consulting the dartdoc.
    expect(ok.message, contains('trust='));
    // Host context flows through to the structured field so the on-
    // screen log and the share-export both attribute the line to a
    // specific server.
    expect(ok.host, 'time.cloudflare.com');
    // Structured trust-backend metadata is preserved on the entry so
    // log-scrapers / future filters can attribute backend-by-host
    // without re-parsing the prose message.
    expect(ok.trustBackend, isNotNull);
    // Share-export carries the new `[host=...]` and `[backend=...]`
    // tokens in their fixed columns.
    final exported = ok.formatForExport();
    expect(exported, contains('[host=time.cloudflare.com]'));
    expect(exported, contains('[backend=${ok.trustBackend!.name}]'));
  });

  testWidgets('tapping Get Time funnels start + OK lines into the log', (
    tester,
  ) async {
    final h = await _bootHarness();
    await tester.pumpWidget(
      MaterialApp(
        home: HomePage(state: h.state, controller: h.controller),
      ),
    );
    await tester.pump();

    await tester.tap(find.text('Get Time'));
    // getTime = one mock warm (80 ms) + up to 8 serial mock queries
    // (the internal burst cap; the mock handshake delivers 8
    // cookies), each sleeping 25-65 ms; pump generously to cover the
    // worst case.
    await tester.pump(const Duration(milliseconds: 900));
    await tester.pump();

    final lines = h.state.log.entries.value
        .where((e) => e.source == 'nts_get_time')
        .toList();
    expect(lines, isNotEmpty);
    expect(lines.any((e) => e.message.startsWith('Starting getTime')), isTrue);
    final ok = lines.firstWhere((e) => e.message.startsWith('OK '));
    // formatGetTimeSuccess carries the burst size, the projected UTC,
    // the RFC 5905 root-distance error bound, and the trust
    // attribution.
    expect(ok.message, contains('samples='));
    expect(ok.message, contains('utc='));
    expect(ok.message, contains('(root distance)'));
    expect(ok.message, contains('trust='));
    expect(ok.message, contains('kx=X25519(0x001d)'));
    expect(ok.formatForExport(), contains('aead=AES-SIV-CMAC-256(15)'));
    expect(
      find.textContaining('Classical fallback (simulated)'),
      findsOneWidget,
    );
    expect(find.text('Key exchange: X25519(0x001d)'), findsOneWidget);
    expect(find.text('NTS encryption: AES-SIV-CMAC-256(15)'), findsOneWidget);
    expect(ok.host, 'time.cloudflare.com');
    expect(ok.trustBackend, isNotNull);
    // Legacy is the default clock mode and never touches the strict
    // clock.
    expect(h.state.clockMode.value, ClockMode.legacy);
    expect(h.state.strictClock.value, isNull);
    expect(
      h.state.log.entries.value.where(
        (e) => e.source == 'nts_get_time_strict' || e.source == 'strict_clock',
      ),
      isEmpty,
    );
  });

  testWidgets('toggling favourites re-orders the list with pinned first', (
    tester,
  ) async {
    final h = await _bootHarness();
    await tester.pumpWidget(
      MaterialApp(
        home: HomePage(state: h.state, controller: h.controller),
      ),
    );
    await tester.pump();

    h.state.favorites.toggle('ptbtime1.ptb.de');
    await tester.pump();

    final visible = h.state.filtered.value;
    expect(visible.first.hostname, 'ptbtime1.ptb.de');
  });

  testWidgets('TrustMode toggle flips the signal and emits a system log line', (
    tester,
  ) async {
    final h = await _bootHarness();
    await tester.pumpWidget(
      MaterialApp(
        home: HomePage(state: h.state, controller: h.controller),
      ),
    );
    await tester.pump();

    // Default policy is platform-with-fallback.
    expect(h.state.trustMode.value, TrustMode.platformWithFallback);

    // The trust-mode selector is a DropdownButton<TrustMode> inlined
    // in the action row: tap the currently-rendered selection to
    // expand the menu, then tap the alternative.
    await tester.tap(find.text('Platform + fallback'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Platform only').last);
    await tester.pumpAndSettle();

    expect(h.state.trustMode.value, TrustMode.platformOnly);
    // The controller's subscription posts a `system` line that
    // names the new mode and the cookie-pool drop. Asserting on
    // the line rather than just the signal proves the controller
    // is wired to the signal end-to-end.
    final sys = h.state.log.entries.value
        .where((e) => e.source == 'system')
        .toList();
    expect(
      sys.any((e) => e.message.contains('TrustMode → platform-only')),
      isTrue,
    );
  });

  test('a disposed controller stops reacting to trust-mode writes', () async {
    final h = await _bootHarness();
    h.controller.dispose();
    // Idempotent: the second call must not throw.
    h.controller.dispose();

    final before = h.state.log.entries.value.length;
    h.state.trustMode.value = TrustMode.platformOnly;

    // The subscription is cancelled, so no client is re-minted and no
    // system line is posted. Without the cancellation the callback
    // would mint a client that nothing would ever dispose.
    expect(h.state.log.entries.value.length, before);
  });

  testWidgets('TrustStatusPanel renders the last-handshake sentinel before '
      'any per-client handshake has fired', (tester) async {
    final h = await _bootHarness();
    await tester.pumpWidget(
      MaterialApp(
        home: HomePage(state: h.state, controller: h.controller),
      ),
    );
    await tester.pump();

    expect(find.text('Trust status'), findsOneWidget);
    expect(
      find.textContaining('last-handshake-backend: (no per-client'),
      findsOneWidget,
    );
    expect(h.state.lastHandshakeBackend.value, isNull);
  });

  testWidgets(
    'a successful per-client query populates the last-handshake row',
    (tester) async {
      final h = await _bootHarness();
      // Unlike the default mock policy, this has a deterministic backend.
      h.state.trustMode.value = TrustMode.bundledOnly;
      await tester.pumpWidget(
        MaterialApp(
          home: HomePage(state: h.state, controller: h.controller),
        ),
      );
      await tester.pump();

      await tester.tap(find.text('NTS Query'));
      await tester.pump(const Duration(milliseconds: 200));
      await tester.pump();

      expect(h.state.lastHandshakeBackend.value, TrustBackend.webpkiRoots);
      expect(find.text('last-handshake-backend: webpki-roots'), findsOneWidget);
    },
  );

  testWidgets(
    'flipping TrustMode resets lastHandshakeBackend so the panel does '
    'not show stale attribution from the dropped client',
    (tester) async {
      final h = await _bootHarness();
      await tester.pumpWidget(
        MaterialApp(
          home: HomePage(state: h.state, controller: h.controller),
        ),
      );
      await tester.pump();

      // Drive a successful query so the last-handshake row populates.
      await tester.tap(find.text('NTS Query'));
      await tester.pump(const Duration(milliseconds: 200));
      await tester.pump();
      expect(h.state.lastHandshakeBackend.value, isNotNull);

      // Flip the trust mode -- the controller mints a new NtsClient
      // and must clear the now-stale attribution because the backend
      // recorded earlier belongs to a session table that has just
      // been dropped. Dropdown selection requires expanding the menu
      // first since "Platform only" is only painted once open.
      await tester.tap(find.text('Platform + fallback'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Platform only').last);
      await tester.pumpAndSettle();

      expect(h.state.trustMode.value, TrustMode.platformOnly);
      expect(h.state.lastHandshakeBackend.value, isNull);
      expect(
        find.textContaining('last-handshake-backend: (no per-client'),
        findsOneWidget,
      );
    },
  );

  testWidgets('an in-flight query that completes after a TrustMode flip does '
      'not overwrite the new client\'s attribution', (tester) async {
    final h = await _bootHarness();
    await tester.pumpWidget(
      MaterialApp(
        home: HomePage(state: h.state, controller: h.controller),
      ),
    );
    await tester.pump();

    // Kick off a query against the default (PlatformWithFallback)
    // client and immediately flip the toggle while the future is
    // still suspended on the mock's 25-65ms delay. Driving the
    // signal directly here (rather than opening the DropdownButton
    // and tapping the menu item) is deliberate: the dropdown's
    // route-open animation requires `pumpAndSettle`, which would
    // drain enough simulated time for the mock's `Future.delayed`
    // to fire before the flip — defeating the race the test is
    // specifically built to exercise. The controller's
    // `_onTrustModeChanged` subscription runs synchronously off the
    // signal write, so this still funnels through the production
    // path it cares about.
    await tester.tap(find.text('NTS Query'));
    await tester.pump();
    h.state.trustMode.value = TrustMode.platformOnly;
    await tester.pump();

    // Flush the in-flight future.
    await tester.pump(const Duration(milliseconds: 200));
    await tester.pump();

    // Active client is the new (PlatformOnly) one, which has run
    // no handshake of its own; the in-flight query's completion
    // landed against a dropped client, so lastHandshakeBackend
    // must stay at its post-toggle sentinel `null`.
    expect(h.state.trustMode.value, TrustMode.platformOnly);
    expect(h.state.lastHandshakeBackend.value, isNull);
    expect(h.state.lastHandshakeCrypto.value, isNull);
    expect(find.textContaining('Classical fallback'), findsNothing);

    // The success line still rides into the log (the protocol
    // event happened, the user wants to see it) but is annotated
    // so the reader knows the state-write was suppressed.
    final logs = h.state.log.entries.value
        .where((e) => e.source == 'nts_query')
        .toList();
    expect(
      logs.any(
        (e) => e.message.contains(
          'from a client superseded by a trust-mode / crypto-policy / '
          'custom-roots change',
        ),
      ),
      isTrue,
      reason: 'stale completion should be tagged in the log',
    );
  });

  testWidgets('LatestResultPanel shows the empty-state copy before any query '
      'runs, then surfaces the most recent log entry afterwards', (
    tester,
  ) async {
    final h = await _bootHarness();
    await tester.pumpWidget(
      MaterialApp(
        home: HomePage(state: h.state, controller: h.controller),
      ),
    );
    await tester.pump();

    // Empty state: card header + the empty-state hint that names
    // the verb on the action button.
    expect(find.text('Latest result'), findsOneWidget);
    expect(find.textContaining('No queries yet'), findsOneWidget);

    // Fire a query through the mock; the panel should swap to a
    // rendered span tree built from the latest log entry. The
    // span tree carries the `OK ` success marker emitted by
    // `formatQuerySuccess`, so we use a substring assertion
    // rather than pinning the full timestamped line.
    await tester.tap(find.text('NTS Query'));
    await tester.pump(const Duration(milliseconds: 200));
    await tester.pump();
    expect(
      find.textContaining('No queries yet'),
      findsNothing,
      reason: 'empty-state copy should disappear after first entry',
    );
    expect(
      find.textContaining('OK '),
      findsAtLeastNWidgets(1),
      reason: 'latest-result row should render the success line',
    );
  });

  // ── TrustMode expansion tests ────────────────────────────────────────

  testWidgets('dropdown contains all four TrustMode options', (tester) async {
    final h = await _bootHarness();
    await tester.pumpWidget(
      MaterialApp(
        home: HomePage(state: h.state, controller: h.controller),
      ),
    );
    await tester.pump();

    // Open the dropdown.
    await tester.tap(find.text('Platform + fallback'));
    await tester.pumpAndSettle();

    expect(find.text('Platform + fallback'), findsWidgets);
    expect(find.text('Platform only'), findsOneWidget);
    expect(find.text('Bundled only'), findsOneWidget);
    expect(find.text('Custom roots'), findsOneWidget);
  });

  testWidgets('CustomRootsPanel is hidden when TrustMode is not custom', (
    tester,
  ) async {
    final h = await _bootHarness();
    await tester.pumpWidget(
      MaterialApp(
        home: HomePage(state: h.state, controller: h.controller),
      ),
    );
    await tester.pump();

    // Default mode: panel must not be present.
    expect(find.byKey(const Key('custom_roots_text_field')), findsNothing);

    // Switch to bundled-only — panel still hidden.
    h.state.trustMode.value = TrustMode.bundledOnly;
    await tester.pump();
    expect(find.byKey(const Key('custom_roots_text_field')), findsNothing);

    // Switch to custom — panel must now appear.
    h.state.trustMode.value = TrustMode.custom;
    await tester.pump();
    expect(find.byKey(const Key('custom_roots_text_field')), findsOneWidget);
  });

  testWidgets('tapping Apply without PEM text shows a validation error and '
      'leaves customRoots null', (tester) async {
    final h = await _bootHarness();
    await tester.pumpWidget(
      MaterialApp(
        home: HomePage(state: h.state, controller: h.controller),
      ),
    );
    await tester.pump();

    h.state.trustMode.value = TrustMode.custom;
    await tester.pump();

    await tester.tap(find.byKey(const Key('custom_roots_apply_button')));
    await tester.pump();

    expect(find.text('Paste a PEM certificate first.'), findsOneWidget);
    expect(h.state.customRoots.value, isNull);
  });

  testWidgets('pasting PEM and tapping Apply populates customRoots and '
      'customRootsLabel, and shows the status chip', (tester) async {
    final h = await _bootHarness();
    await tester.pumpWidget(
      MaterialApp(
        home: HomePage(state: h.state, controller: h.controller),
      ),
    );
    await tester.pump();

    // Switch to custom — client becomes null until roots are applied.
    h.state.trustMode.value = TrustMode.custom;
    await tester.pump();
    expect(h.state.customRoots.value, isNull);

    // Paste minimal PEM text and apply.
    await tester.enterText(
      find.byKey(const Key('custom_roots_text_field')),
      '-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----',
    );
    await tester.tap(find.byKey(const Key('custom_roots_apply_button')));
    await tester.pump();

    expect(h.state.customRoots.value, isNotNull);
    expect(h.state.customRootsLabel.value, 'pasted PEM');
    // Status chip should appear.
    expect(find.byKey(const Key('custom_roots_status_chip')), findsOneWidget);
  });

  testWidgets('switching custom → platformOnly after roots are loaded '
      'does not throw', (tester) async {
    final h = await _bootHarness();
    await tester.pumpWidget(
      MaterialApp(
        home: HomePage(state: h.state, controller: h.controller),
      ),
    );
    await tester.pump();

    // Load roots under custom mode.
    h.state.trustMode.value = TrustMode.custom;
    await tester.pump();
    await tester.enterText(
      find.byKey(const Key('custom_roots_text_field')),
      '-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----',
    );
    await tester.tap(find.byKey(const Key('custom_roots_apply_button')));
    await tester.pump();
    expect(h.state.customRoots.value, isNotNull);

    // Switch away while roots are still populated. The regression this
    // guards: _mintClient passing customRoots to a non-custom NtsClient
    // constructor, which throws NtsError.invalidSpec.
    h.state.trustMode.value = TrustMode.platformOnly;
    await tester.pump();

    expect(tester.takeException(), isNull);
    // Panel collapses; roots signal retains its value for a later
    // return to custom mode.
    expect(find.byKey(const Key('custom_roots_text_field')), findsNothing);
    expect(h.state.customRoots.value, isNotNull);
  });

  testWidgets('pasting non-ASCII text and tapping Apply shows a validation '
      'error and leaves customRoots null', (tester) async {
    final h = await _bootHarness();
    await tester.pumpWidget(
      MaterialApp(
        home: HomePage(state: h.state, controller: h.controller),
      ),
    );
    await tester.pump();

    h.state.trustMode.value = TrustMode.custom;
    await tester.pump();

    await tester.enterText(
      find.byKey(const Key('custom_roots_text_field')),
      '-----BEGIN CERTIFICATE-----\nfaké\n-----END CERTIFICATE-----',
    );
    await tester.tap(find.byKey(const Key('custom_roots_apply_button')));
    await tester.pump();

    expect(find.textContaining('non-ASCII characters'), findsOneWidget);
    expect(h.state.customRoots.value, isNull);
    expect(h.state.customRootsLabel.value, isEmpty);
  });

  testWidgets('tapping Clear resets customRoots and customRootsLabel and '
      'removes the status chip', (tester) async {
    final h = await _bootHarness();
    await tester.pumpWidget(
      MaterialApp(
        home: HomePage(state: h.state, controller: h.controller),
      ),
    );
    await tester.pump();

    // Arrange: apply pasted PEM so the chip is visible.
    h.state.trustMode.value = TrustMode.custom;
    await tester.pump();
    await tester.enterText(
      find.byKey(const Key('custom_roots_text_field')),
      '-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----',
    );
    await tester.tap(find.byKey(const Key('custom_roots_apply_button')));
    await tester.pump();
    expect(find.byKey(const Key('custom_roots_status_chip')), findsOneWidget);

    // Act: clear.
    await tester.tap(find.byKey(const Key('custom_roots_clear_button')));
    await tester.pump();

    // Assert: signals reset, chip gone, text field emptied.
    expect(h.state.customRoots.value, isNull);
    expect(h.state.customRootsLabel.value, isEmpty);
    expect(find.byKey(const Key('custom_roots_status_chip')), findsNothing);
    expect(
      tester
          .widget<TextField>(find.byKey(const Key('custom_roots_text_field')))
          .controller!
          .text,
      isEmpty,
    );
  });

  testWidgets('compact ClientTab branch renders without a multiple-'
      'PrimaryScrollController assertion under a short body height', (
    tester,
  ) async {
    // Drive the LayoutBuilder dispatch in _ClientTab into its
    // compact branch by handing the test surface a body height
    // below _tightHeightFloorDp (~400dp). The branch wraps the
    // server list + four bottom panels in a SingleChildScrollView,
    // and without `primary: false` on that outer scroller the
    // inner ListView.builder's default primary attachment would
    // collide with it and throw a Flutter assertion the moment a
    // real `Scrollable` instantiates.
    final binding = tester.binding;
    final view = binding.platformDispatcher.views.first;
    // Snapshot the values the outer `setUp` block installed so
    // we can roll back precisely on tearDown, instead of writing
    // hard-coded constants that drift apart from the setUp
    // numbers if either side later changes. Restoring both
    // physicalSize and devicePixelRatio keeps the binding state
    // isolated even if a future test runs after this one and
    // expects the setUp defaults rather than this branch's
    // overrides.
    final previousSize = view.physicalSize;
    final previousDpr = view.devicePixelRatio;
    view.physicalSize = const Size(865, 320);
    view.devicePixelRatio = 1.0;
    addTearDown(() {
      view.physicalSize = previousSize;
      view.devicePixelRatio = previousDpr;
    });

    final h = await _bootHarness();
    await tester.pumpWidget(
      MaterialApp(
        home: HomePage(state: h.state, controller: h.controller),
      ),
    );
    await tester.pump();

    // No exceptions surfaced — the assertion-free pump itself is
    // the load-bearing assertion of this test. Sanity-check that
    // the compact branch actually rendered the catalog rows
    // (i.e. that ServerListView's inner ListView built without
    // tripping the PrimaryScrollController collision). The body is so
    // short that the list claims only its floor height and builds just
    // the rows in view, so check for any row, not a particular one.
    expect(find.byType(ListTile), findsWidgets);
    expect(tester.takeException(), isNull);
  });

  group('keyboard inset', () {
    // A soft keyboard shrinks the Scaffold body by its bottom inset.
    // On a landscape tablet that drops the Client tab below
    // _tightHeightFloorDp, so _ClientTab swaps layout branches while
    // a text field holds focus. 1400 of the 1800-high test surface
    // leaves a body well under the ~400dp floor.
    const keyboardInset = FakeViewPadding(bottom: 1400);
    final compactBranch = find.ancestor(
      of: find.byType(ServerListView),
      matching: find.byType(SingleChildScrollView),
    );

    testWidgets('search field keeps focus, text and the keyboard across '
        'both layout flips', (tester) async {
      final h = await _bootHarness();
      await tester.pumpWidget(
        MaterialApp(
          home: HomePage(state: h.state, controller: h.controller),
        ),
      );
      await tester.pump();

      final search = find.byType(TextField);
      await tester.enterText(search, 'netnod');
      await tester.pump();
      expect(compactBranch, findsNothing);

      tester.view.viewInsets = keyboardInset;
      addTearDown(tester.view.resetViewInsets);
      await tester.pump();

      expect(compactBranch, findsOneWidget);
      _expectFieldKept(tester, search, 'netnod');

      tester.view.resetViewInsets();
      await tester.pump();

      expect(compactBranch, findsNothing);
      _expectFieldKept(tester, search, 'netnod');
      expect(find.text('time.cloudflare.com'), findsNothing);
    });

    testWidgets('pasted PEM text keeps focus and the keyboard when the '
        'inset flips to the compact branch', (tester) async {
      final h = await _bootHarness();
      await tester.pumpWidget(
        MaterialApp(
          home: HomePage(state: h.state, controller: h.controller),
        ),
      );
      await tester.pump();

      h.state.trustMode.value = TrustMode.custom;
      await tester.pump();

      const pasted =
          '-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----';
      final pem = find.byKey(const Key('custom_roots_text_field'));
      await tester.enterText(pem, pasted);
      await tester.pump();

      tester.view.viewInsets = keyboardInset;
      addTearDown(tester.view.resetViewInsets);
      await tester.pump();

      expect(compactBranch, findsOneWidget);
      _expectFieldKept(tester, pem, pasted);
    });
  });

  group('clock mode', () {
    final status = find.byKey(const Key('strict_clock_status'));
    final resolveButton = find.byKey(const Key('strict_clock_resolve_button'));
    final invalidateButton = find.byKey(
      const Key('strict_clock_invalidate_button'),
    );
    final exportButton = find.byKey(const Key('strict_clock_export_button'));

    List<String> messages(AppState state, String source) => [
      for (final e in state.log.entries.value)
        if (e.source == source) e.message,
    ];

    bool enabled(WidgetTester tester, Finder button) =>
        tester.widget<ButtonStyleButton>(button).onPressed != null;

    Future<({AppState state, NtsController controller})> pumpHome(
      WidgetTester tester, {
      required ClockMode mode,
      bool testClock = true,
      StrictClockContext Function()? resolver,
    }) async {
      final h = await _bootHarness(
        resolveStrictClock:
            resolver ??
            (testClock
                ? StrictClockContext.resolveForTesting
                : StrictClockContext.resolve),
      );
      h.state.clockMode.value = mode;
      await tester.pumpWidget(
        MaterialApp(
          home: HomePage(state: h.state, controller: h.controller),
        ),
      );
      await tester.pump();
      return h;
    }

    testWidgets('strict and compare modes raise the compact-layout floor so '
        'the strict clock panel fits', (tester) async {
      final compactBranch = find.ancestor(
        of: find.byType(ServerListView),
        matching: find.byType(SingleChildScrollView),
      );
      final body = find.byType(TabBarView);
      tester.view.physicalSize = const Size(865, 554);
      addTearDown(tester.view.resetPhysicalSize);
      final h = await pumpHome(tester, mode: ClockMode.legacy);
      expect(tester.getSize(body).height, 450);
      expect(compactBranch, findsNothing);

      for (final mode in [ClockMode.strict, ClockMode.compare]) {
        h.state.clockMode.value = mode;
        await tester.pump();
        expect(compactBranch, findsOneWidget, reason: '$mode');
        expect(status, findsOneWidget, reason: '$mode');
      }
      h.state.clockMode.value = ClockMode.legacy;
      await tester.pump();
      expect(compactBranch, findsNothing);

      tester.view.physicalSize = const Size(865, 714);
      h.state.clockMode.value = ClockMode.strict;
      await tester.pump();
      expect(tester.getSize(body).height, 610);
      expect(compactBranch, findsNothing);
      await tester.tap(resolveButton);
      await tester.pump();
      expect(h.state.strictClock.value, isA<StrictClockBound>());
      expect(tester.takeException(), isNull);
    });

    testWidgets('the dropdown offers all three modes and the strict clock '
        'panel shows outside legacy only', (tester) async {
      final h = await pumpHome(tester, mode: ClockMode.legacy);
      expect(status, findsNothing);

      await tester.tap(find.text('Legacy clock'));
      await tester.pumpAndSettle();
      expect(find.text('Compare clocks'), findsOneWidget);
      await tester.tap(find.text('Strict clock').last);
      await tester.pumpAndSettle();

      expect(h.state.clockMode.value, ClockMode.strict);
      expect(
        tester.widget<Text>(status).data,
        startsWith('context: (not resolved yet'),
      );

      h.state.clockMode.value = ClockMode.compare;
      await tester.pump();
      expect(status, findsOneWidget);

      h.state.clockMode.value = ClockMode.legacy;
      await tester.pump();
      expect(status, findsNothing);
    });

    testWidgets('strict mode on the mock bridge reports the clock as '
        'unavailable instead of running', (tester) async {
      final h = await pumpHome(
        tester,
        mode: ClockMode.strict,
        testClock: false,
      );

      await tester.tap(find.text('Get Time'));
      await tester.pump(const Duration(milliseconds: 900));
      await tester.pump();

      expect(tester.takeException(), isNull);
      final snapshot = h.state.strictClock.value;
      expect(snapshot, isA<StrictClockUnavailable>());
      expect(
        (snapshot! as StrictClockUnavailable).error,
        isA<StrictClockMockOnly>(),
      );
      expect(
        messages(h.state, 'strict_clock').single,
        allOf(startsWith('Strict clock unavailable'), contains('mock bridge')),
      );
      expect(messages(h.state, 'nts_get_time_strict'), isEmpty);
      expect(
        tester.widget<Text>(status).data,
        startsWith('context: unavailable'),
      );
    });

    testWidgets('strict mode logs a result attributed to the resolved '
        'context', (tester) async {
      final h = await pumpHome(tester, mode: ClockMode.strict);

      await tester.tap(find.text('Get Time'));
      await tester.pump(const Duration(milliseconds: 900));
      await tester.pump();

      expect(
        messages(h.state, 'strict_clock').single,
        startsWith('Resolved strict clock: testInjected appleContinuous'),
      );
      final lines = messages(h.state, 'nts_get_time_strict');
      expect(lines.first, 'Starting getTimeStrict');
      final ok = lines.firstWhere((m) => m.startsWith('OK '));
      expect(ok, contains('utc='));
      expect(ok, contains('clock=testInjected appleContinuous gen=1'));
      expect(ok, contains('kx=X25519(0x001d)'));
      expect(ok, contains('cipher=TLS_AES_256_GCM_SHA384(0x1302)'));
      expect(ok, contains('aead=AES-SIV-CMAC-256(15)'));
      expect(h.state.lastHandshakeCrypto.value!.tlsKeyExchangeGroup, 0x001d);
      expect(find.textContaining('Classical fallback'), findsOneWidget);
      expect(ok, contains('reference='));
      expect(ok, contains('anchor='));
      // The legacy path did not run.
      expect(messages(h.state, 'nts_get_time'), isEmpty);

      final snapshot = h.state.strictClock.value! as StrictClockBound;
      expect(snapshot.provenance, StrictClockProvenance.testInjected);
      expect(snapshot.generation, 1);
      expect(snapshot.invalidation, isNull);
      expect(snapshot.hasSyncedTime, isTrue);
      expect(
        tester.widget<Text>(status).data,
        endsWith('valid as of the last call'),
      );
      expect(enabled(tester, exportButton), isTrue);
    });

    testWidgets('an unexpected resolver failure drops the held context '
        'instead of leaving it in use', (tester) async {
      var fail = false;
      final h = await pumpHome(
        tester,
        mode: ClockMode.strict,
        resolver: () => fail
            ? throw StateError('resolver failed')
            : StrictClockContext.resolveForTesting(),
      );

      await tester.tap(find.text('Get Time'));
      await tester.pump(const Duration(milliseconds: 900));
      await tester.pump();
      expect(enabled(tester, exportButton), isTrue);

      fail = true;
      await tester.tap(resolveButton);
      await tester.pump();

      expect(tester.takeException(), isNull);
      final snapshot = h.state.strictClock.value;
      expect(snapshot, isA<StrictClockUnavailable>());
      expect((snapshot! as StrictClockUnavailable).error, isA<StateError>());
      expect(
        tester.widget<Text>(status).data,
        'context: unavailable \u2014 Bad state: resolver failed',
      );
      expect(enabled(tester, invalidateButton), isFalse);
      expect(enabled(tester, exportButton), isFalse);
      expect(
        messages(h.state, 'strict_clock').last,
        startsWith('Unhandled: Bad state: resolver failed'),
      );

      // No context is held, so Get Time resolves again rather than
      // reusing the one Re-resolve failed to replace.
      final okBefore = messages(
        h.state,
        'nts_get_time_strict',
      ).where((m) => m.startsWith('OK ')).length;
      await tester.tap(find.text('Get Time'));
      await tester.pump(const Duration(milliseconds: 900));
      await tester.pump();
      expect(
        messages(
          h.state,
          'nts_get_time_strict',
        ).where((m) => m.startsWith('OK ')).length,
        okBefore,
      );
      expect(
        messages(
          h.state,
          'strict_clock',
        ).where((m) => m.startsWith('Unhandled:')).length,
        2,
      );
    });

    testWidgets('compare mode runs both paths and logs them side by side', (
      tester,
    ) async {
      final h = await pumpHome(tester, mode: ClockMode.compare);

      await tester.tap(find.text('Get Time'));
      await tester.pump(const Duration(milliseconds: 2000));
      await tester.pump();

      expect(
        messages(h.state, 'nts_get_time').any((m) => m.startsWith('OK ')),
        isTrue,
      );
      expect(
        messages(
          h.state,
          'nts_get_time_strict',
        ).any((m) => m.startsWith('OK ')),
        isTrue,
      );
      final compare = messages(h.state, 'nts_compare_clocks');
      expect(compare.first, startsWith('Starting legacy getTime'));
      final lines = compare.last.split('\n');
      expect(lines, hasLength(3));
      expect(lines[0], startsWith('Δ(strict−legacy)='));
      expect(lines[1], contains('legacy  utc='));
      expect(lines[1], contains('clock=MonotonicClock (best effort'));
      expect(lines[2], contains('strict  utc='));
      expect(lines[2], contains('clock=testInjected appleContinuous gen=1'));
      expect(lines[2], contains('(fail-closed'));
      expect(find.textContaining('Legacy: Classical fallback'), findsOneWidget);
      expect(find.textContaining('Strict: Classical fallback'), findsOneWidget);
    });

    testWidgets('an invalidated context fails closed until Re-resolve binds '
        'a new one', (tester) async {
      final h = await pumpHome(tester, mode: ClockMode.strict);

      await tester.tap(resolveButton);
      await tester.pump();
      expect(enabled(tester, invalidateButton), isTrue);
      // No strict time on this context yet, so nothing to export.
      expect(enabled(tester, exportButton), isFalse);

      await tester.tap(invalidateButton);
      await tester.pump();
      var snapshot = h.state.strictClock.value! as StrictClockBound;
      expect(snapshot.invalidation, StrictClockInvalidationReason.explicit);
      expect(
        tester.widget<Text>(status).data,
        contains('invalidated (explicit)'),
      );
      expect(enabled(tester, invalidateButton), isFalse);

      await tester.tap(find.text('Get Time'));
      await tester.pump(const Duration(milliseconds: 900));
      await tester.pump();
      expect(messages(h.state, 'nts_get_time_strict'), [
        'Strict clock context is invalidated (explicit); tap Re-resolve to '
            'bind a new one',
      ]);

      await tester.tap(resolveButton);
      await tester.pump();
      snapshot = h.state.strictClock.value! as StrictClockBound;
      expect(snapshot.invalidation, isNull);

      await tester.tap(find.text('Get Time'));
      await tester.pump(const Duration(milliseconds: 900));
      await tester.pump();
      expect(
        messages(
          h.state,
          'nts_get_time_strict',
        ).any((m) => m.startsWith('OK ')),
        isTrue,
      );
      expect(tester.takeException(), isNull);
    });

    testWidgets('a clock fault during a strict call invalidates the context '
        'until Re-resolve binds a new one', (tester) async {
      final h = await pumpHome(tester, mode: ClockMode.strict);
      addTearDown(() => mockApi.faultNextStrictRead = false);

      await tester.tap(resolveButton);
      await tester.pump();
      mockApi.faultNextStrictRead = true;
      await tester.tap(find.text('Get Time'));
      await tester.pump(const Duration(milliseconds: 900));
      await tester.pump();

      expect(mockApi.faultNextStrictRead, isFalse);
      expect(tester.takeException(), isNull);
      final strictEntries = [
        for (final e in h.state.log.entries.value)
          if (e.source == 'nts_get_time_strict') e,
      ];
      expect(strictEntries.any((e) => e.message.startsWith('OK ')), isFalse);
      expect(
        strictEntries.any(
          (e) =>
              e.level == NtsLogLevel.error &&
              e.message.startsWith('ClockFault'),
        ),
        isTrue,
      );
      expect(
        strictEntries.last.message,
        'Strict clock context invalidated (sourceFault); it refuses every '
        'further read, with no fallback — tap Re-resolve to bind a new one',
      );
      var snapshot = h.state.strictClock.value! as StrictClockBound;
      expect(snapshot.invalidation, StrictClockInvalidationReason.sourceFault);
      expect(snapshot.hasSyncedTime, isFalse);
      expect(
        tester.widget<Text>(status).data,
        contains('invalidated (sourceFault)'),
      );
      expect(enabled(tester, invalidateButton), isFalse);
      expect(enabled(tester, exportButton), isFalse);
      expect(enabled(tester, resolveButton), isTrue);

      await tester.tap(resolveButton);
      await tester.pump();
      snapshot = h.state.strictClock.value! as StrictClockBound;
      expect(snapshot.invalidation, isNull);

      await tester.tap(find.text('Get Time'));
      await tester.pump(const Duration(milliseconds: 900));
      await tester.pump();
      expect(
        messages(
          h.state,
          'nts_get_time_strict',
        ).any((m) => m.startsWith('OK ')),
        isTrue,
      );
    });

    testWidgets('Export reference reports the same-boot refusal and leaves '
        'the context valid', (tester) async {
      final h = await pumpHome(tester, mode: ClockMode.strict);

      await tester.tap(find.text('Get Time'));
      await tester.pump(const Duration(milliseconds: 900));
      await tester.pump();
      await tester.tap(exportButton);
      await tester.pump();

      final refusal = messages(h.state, 'strict_clock').last;
      expect(refusal, startsWith('Same-boot export refused'));
      expect(refusal, contains('providerNotApproved'));
      expect(refusal, contains('the context stays valid'));
      final snapshot = h.state.strictClock.value! as StrictClockBound;
      expect(snapshot.invalidation, isNull);
      expect(snapshot.hasSyncedTime, isTrue);
    });

    testWidgets('a strict call that completes after dispose leaves the '
        'state as it was', (tester) async {
      final h = await pumpHome(tester, mode: ClockMode.strict);

      await tester.tap(find.text('Get Time'));
      await tester.pump();
      h.controller.dispose();
      await tester.pump(const Duration(milliseconds: 900));
      await tester.pump();

      final ok = messages(
        h.state,
        'nts_get_time_strict',
      ).firstWhere((m) => m.startsWith('OK '));
      expect(
        ok,
        endsWith('(controller disposed; state intentionally not updated)'),
      );
      expect(h.state.lastHandshakeBackend.value, isNull);
      final snapshot = h.state.strictClock.value! as StrictClockBound;
      expect(snapshot.hasSyncedTime, isFalse);
    });

    testWidgets('a compare run disposed during its legacy leg does not '
        'start the strict leg', (tester) async {
      final h = await pumpHome(tester, mode: ClockMode.compare);

      await tester.tap(find.text('Get Time'));
      await tester.pump();
      h.controller.dispose();
      await tester.pump(const Duration(milliseconds: 2000));
      await tester.pump();

      final ok = messages(
        h.state,
        'nts_get_time',
      ).firstWhere((m) => m.startsWith('OK '));
      expect(
        ok,
        endsWith('(controller disposed; state intentionally not updated)'),
      );
      expect(h.state.lastHandshakeBackend.value, isNull);
      expect(messages(h.state, 'nts_get_time_strict'), isEmpty);
      expect(messages(h.state, 'nts_compare_clocks'), [
        'Starting legacy getTime, then strict getTimeStrict',
      ]);
    });

    testWidgets('a compare run whose client is replaced mid-run is '
        'abandoned instead of mixing two clients', (tester) async {
      final h = await pumpHome(tester, mode: ClockMode.compare);

      // Signal write rather than the dropdown, for the reason given in
      // the TrustMode in-flight test above.
      await tester.tap(find.text('Get Time'));
      await tester.pump();
      h.state.trustMode.value = TrustMode.platformOnly;
      await tester.pump(const Duration(milliseconds: 2000));
      await tester.pump();

      expect(
        messages(h.state, 'nts_get_time').any(
          (m) => m.contains(
            'from a client superseded by a trust-mode / crypto-policy / '
            'custom-roots change',
          ),
        ),
        isTrue,
      );
      expect(messages(h.state, 'nts_get_time_strict'), isEmpty);
      final compare = messages(h.state, 'nts_compare_clocks');
      expect(compare, hasLength(2));
      expect(compare.last, startsWith('Comparison abandoned'));
    });

    testWidgets('a compare run skips the strict leg when legacy ends with a '
        'server refusal kiss code', (tester) async {
      NtsRustLib.dispose();
      NtsRustLib.initMock(
        api: _RefusingMockApi(refuseAfterQueries: 1, code: 'RATE'),
      );
      addTearDown(() {
        NtsRustLib.dispose();
        NtsRustLib.initMock(api: mockApi);
      });

      final h = await pumpHome(tester, mode: ClockMode.compare);

      await tester.tap(find.text('Get Time'));
      await tester.pump(const Duration(milliseconds: 2000));
      await tester.pump();

      final legacyOk = messages(
        h.state,
        'nts_get_time',
      ).firstWhere((m) => m.startsWith('OK '));
      expect(legacyOk, contains('kiss=RATE'));
      expect(messages(h.state, 'nts_get_time_strict'), isEmpty);
      final compare = messages(h.state, 'nts_compare_clocks');
      expect(compare, hasLength(2));
      expect(compare.last, contains('Comparison skipped'));
      expect(compare.last, contains('RATE'));
    });
  });

  group('shell diagnostics', () {
    // The shell renders two independent things off bootstrap state: a
    // MaterialBanner carrying whatever diagnostic bootstrap produced,
    // and a corner Banner claiming the mock stood in for a real bridge
    // that failed. Only the first is a function of `bridgeLoadError` —
    // a catalog-load failure populates that field while leaving the
    // requested bridge in place, so the corner label has to come from
    // `mockFallback` instead.
    final cornerBanner = find.byWidgetPredicate(
      (w) => w is Banner && w.message == 'mock fallback',
    );

    testWidgets('a clean bootstrap renders neither banner', (tester) async {
      final state = await _stateWith(loadError: null);
      await tester.pumpWidget(NtsExampleApp(state: state));
      await tester.pump();

      expect(find.byType(MaterialBanner), findsNothing);
      expect(cornerBanner, findsNothing);
    });

    testWidgets('a diagnostic without a mock fallback reports the error but '
        'does not claim the mock stood in', (tester) async {
      const message = 'Failed to load assets/nts-sources.yml: boom';
      final state = await _stateWith(loadError: message);
      await tester.pumpWidget(NtsExampleApp(state: state));
      await tester.pump();

      expect(find.text(message), findsOneWidget);
      expect(cornerBanner, findsNothing);
    });

    testWidgets('a mock fallback reports the error and labels the corner', (
      tester,
    ) async {
      const message = 'Bridge initialization failed: boom';
      final state = await _stateWith(loadError: message, mockFallback: true);
      await tester.pumpWidget(NtsExampleApp(state: state));
      await tester.pump();

      expect(find.text(message), findsOneWidget);
      expect(cornerBanner, findsOneWidget);
    });

    testWidgets('the bridge-unavailable dead end renders the diagnostic and '
        'builds nothing that would dispatch through the bridge', (
      tester,
    ) async {
      // `main` pumps this instead of `NtsExampleApp` when bootstrap
      // reports `bridgeUsable == false`. That branch cannot be driven
      // from a test — it needs a real entrypoint left half-built by a
      // failed `ensureInitialized()` — so the screen is pumped directly
      // and the two properties `main` relies on are asserted here.
      const message =
          'Bridge initialization failed: DynamicLibrary.open failed: boom';
      await tester.pumpWidget(const BridgeUnavailableApp(message: message));
      await tester.pump();

      expect(find.text('Bridge unavailable'), findsOneWidget);
      expect(find.text(message), findsOneWidget);
      // No AppState, no NtsController, and so no HomePage: every button
      // there dispatches through the bridge that just failed.
      expect(find.byType(HomePage), findsNothing);
      expect(tester.takeException(), isNull);
    });
  });

  group('post-quantum policy, badges, and handshake crypto status', () {
    const pqCatalog = <NtsServerEntry>[
      NtsServerEntry(
        hostname: 'time.cloudflare.com',
        location: 'All',
        owner: 'Cloudflare',
      ),
      NtsServerEntry(
        hostname: 'time.xargs.org',
        location: 'US',
        owner: 'Michael Driscoll',
      ),
    ];

    Future<({AppState state, NtsController controller})> bootPqHarness() async {
      final favorites = await FavoritesStore.load();
      final state = AppState(
        bridgeMode: 'mock',
        bridgeLoadError: null,
        catalog: pqCatalog,
        favorites: favorites,
        log: NtsLogBuffer(),
      );
      final controller = NtsController(state);
      return (state: state, controller: controller);
    }

    testWidgets('PQ badge renders on PQ-capable hosts and PQ filter chip '
        'narrows the catalog', (tester) async {
      final h = await bootPqHarness();
      addTearDown(h.controller.dispose);
      await tester.pumpWidget(
        MaterialApp(
          home: HomePage(state: h.state, controller: h.controller),
        ),
      );
      await tester.pump();

      // Both rows visible initially; only the PQ-capable server has the badge.
      expect(find.text('time.cloudflare.com'), findsOneWidget);
      expect(find.text('time.xargs.org'), findsOneWidget);
      expect(
        find.bySemanticsLabel(RegExp('Post-quantum supported')),
        findsOneWidget,
      );

      // Tap the PQ filter chip: classical-only server disappears.
      await tester.tap(find.widgetWithText(FilterChip, 'PQ'));
      await tester.pump();
      expect(find.text('time.cloudflare.com'), findsNothing);
      expect(find.text('time.xargs.org'), findsOneWidget);

      // Live observation overrides the static seed in either direction.
      h.state.observedPostQuantum.value = {
        'time.cloudflare.com': true,
        'time.xargs.org': false,
      };
      await tester.pump();
      expect(find.text('time.cloudflare.com'), findsOneWidget);
      expect(find.text('time.xargs.org'), findsNothing);
    });

    testWidgets('Standard shows the actual result independently of the PQ '
        'badge and clears the verdict on a non-result', (tester) async {
      final h = await bootPqHarness();
      addTearDown(h.controller.dispose);
      h.state.selected.value = pqCatalog.last;
      await tester.pumpWidget(
        MaterialApp(
          home: HomePage(state: h.state, controller: h.controller),
        ),
      );
      await tester.tap(find.text('Get Time'));
      await tester.pump(const Duration(seconds: 2));
      await tester.pump();
      expect(h.state.cryptoPolicy.value, CryptoPolicy.standard);
      expect(find.textContaining('Post-quantum negotiated'), findsOneWidget);
      expect(find.text('Key exchange: X25519MLKEM768(0x11ec)'), findsOneWidget);
      expect(
        find.text('TLS cipher: TLS_AES_256_GCM_SHA384(0x1302)'),
        findsOneWidget,
      );
      expect(
        h.state.observedPostQuantum.value[pqCatalog.last.hostname],
        isTrue,
      );

      // Selecting another server cannot rewrite a completed result.
      h.state.selected.value = pqCatalog.first;
      h.state.observedPostQuantum.value = {pqCatalog.first.hostname: true};
      await tester.pump();
      expect(find.textContaining('Post-quantum negotiated'), findsOneWidget);
      await tester.tap(find.text('Warm Cookies'));
      await tester.pump(const Duration(milliseconds: 200));
      await tester.pump();
      expect(find.textContaining('Classical fallback'), findsOneWidget);
      expect(find.textContaining('NTS encryption:'), findsNothing);
      expect(h.state.isPostQuantumServer(pqCatalog.first.hostname), isTrue);
      h.state.log.error('nts_query', 'Failed');
      await tester.pump();
      expect(find.textContaining('Classical fallback'), findsNothing);
    });

    testWidgets('the summary does not borrow a prior group when details are '
        'missing or unknown', (tester) async {
      final h = await bootPqHarness();
      addTearDown(h.controller.dispose);
      final host = pqCatalog.last.hostname;
      h.state.lastHandshakeCrypto.value = HandshakeCryptoSummary(
        host: host,
        tlsKeyExchangeGroup: 0x11ec,
      );
      await tester.pumpWidget(
        MaterialApp(
          home: HomePage(state: h.state, controller: h.controller),
        ),
      );
      h.state.log.info(
        'nts_warm_cookies',
        'OK',
        host: host,
        handshakes: [HandshakeCryptoSummary(host: host)],
      );
      await tester.pump();
      expect(
        find.textContaining('Cryptographic details unavailable'),
        findsOneWidget,
      );
      h.state.log.info(
        'nts_get_time',
        'OK',
        host: host,
        handshakes: [
          HandshakeCryptoSummary(
            host: host,
            tlsKeyExchangeGroup: 0xaaaa,
            aeadId: 17,
          ),
        ],
      );
      await tester.pump();
      expect(find.textContaining('Key exchange unavailable'), findsOneWidget);
      expect(find.text('Key exchange: unknown(0xaaaa)'), findsOneWidget);
      expect(find.textContaining('Classical fallback'), findsNothing);
      expect(find.textContaining('Post-quantum negotiated'), findsNothing);
    });

    testWidgets('comparison keeps both outcomes readable on short and narrow '
        'screens', (tester) async {
      final h = await bootPqHarness();
      addTearDown(h.controller.dispose);
      h.state.clockMode.value = ClockMode.compare;
      final host = pqCatalog.last.hostname;
      final legacy = HandshakeCryptoSummary(
        host: host,
        tlsKeyExchangeGroup: 0x11ec,
        tlsCipherSuite: 0x1302,
        aeadId: 17,
      );
      final strict = HandshakeCryptoSummary(
        host: host,
        tlsKeyExchangeGroup: 0x001d,
        tlsCipherSuite: 0x1301,
        aeadId: 15,
      );
      h.state.lastHandshakeCrypto.value = strict;
      h.state.log.info(
        'nts_compare_clocks',
        'comparison\nlegacy\nstrict',
        host: host,
        handshakes: [legacy, strict],
      );
      final view = tester.view;
      final previousSize = view.physicalSize;
      addTearDown(() => view.physicalSize = previousSize);
      await tester.pumpWidget(
        MaterialApp(
          home: HomePage(state: h.state, controller: h.controller),
        ),
      );
      for (final size in [
        const Size(600, 1000),
        const Size(600, 710),
        const Size(320, 600),
      ]) {
        view.physicalSize = size;
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull, reason: '$size');
        final verdict = find.textContaining('Strict: Classical fallback');
        expect(
          find.textContaining('Legacy: Post-quantum negotiated'),
          findsOneWidget,
        );
        await tester.ensureVisible(verdict);
        await tester.pumpAndSettle();
        expect(verdict.hitTestable(), findsOneWidget);
      }
    });

    testWidgets('CryptoPolicy dropdown toggles standard vs strictPostQuantum, '
        'resets handshake status, and enforces strict PQ in mock mode', (
      tester,
    ) async {
      final h = await bootPqHarness();
      addTearDown(h.controller.dispose);
      await tester.pumpWidget(
        MaterialApp(
          home: HomePage(state: h.state, controller: h.controller),
        ),
      );
      await tester.pump();

      expect(
        find.textContaining('last-handshake-crypto: (no per-client'),
        findsOneWidget,
      );

      // 1. Query classical host under Standard → succeeds with Classical KX.
      h.state.selected.value = pqCatalog.first; // time.cloudflare.com
      await tester.tap(find.text('NTS Query'));
      await tester.pump(const Duration(milliseconds: 200));
      await tester.pump();
      expect(
        find.textContaining(
          'last-handshake-crypto: Classical · X25519(0x001d)',
        ),
        findsOneWidget,
      );

      // 2. Flip dropdown to Strict PQ → resets handshake rows & logs toggle.
      await tester.tap(find.text('Standard (PQ preferred)'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Strict PQ (256-bit)').last);
      await tester.pumpAndSettle();

      expect(h.state.cryptoPolicy.value, CryptoPolicy.strictPostQuantum);
      expect(h.state.lastHandshakeBackend.value, isNull);
      expect(h.state.lastHandshakeCrypto.value, isNull);
      expect(
        h.state.log.entries.value.any(
          (e) =>
              e.source == 'system' &&
              e.message.contains('CryptoPolicy → strict-post-quantum'),
        ),
        isTrue,
      );

      // 3. Query classical host under Strict PQ → rejected (warn/error logged).
      await tester.tap(find.text('NTS Query'));
      await tester.pump(const Duration(milliseconds: 200));
      await tester.pump();
      expect(h.state.lastHandshakeCrypto.value, isNull);
      expect(
        h.state.log.entries.value.any(
          (e) =>
              e.source == 'nts_query' &&
              e.host == 'time.cloudflare.com' &&
              e.message.contains('strict post-quantum'),
        ),
        isTrue,
      );

      // 4. Select PQ host under Strict PQ → succeeds with PQ KX + 256-bit AEAD.
      h.state.selected.value = pqCatalog.last; // time.xargs.org
      await tester.pump();
      await tester.tap(find.text('NTS Query'));
      await tester.pump(const Duration(milliseconds: 200));
      await tester.pump();
      expect(
        find.textContaining(
          'last-handshake-crypto: PQ · X25519MLKEM768(0x11ec) · '
          'TLS_AES_256_GCM_SHA384(0x1302) · AES-SIV-CMAC-512(17)',
        ),
        findsOneWidget,
      );
      expect(h.state.observedPostQuantum.value['time.xargs.org'], isTrue);

      // 5. Get Time reports the winning sample, not just the backend.
      await tester.tap(find.text('Get Time'));
      await tester.pump(const Duration(milliseconds: 2000));
      await tester.pump();
      expect(h.state.lastHandshakeBackend.value, isNotNull);
      expect(h.state.lastHandshakeCrypto.value!.tlsKeyExchangeGroup, 0x11ec);
      expect(find.textContaining('Post-quantum negotiated'), findsOneWidget);
      expect(find.text('Key exchange: X25519MLKEM768(0x11ec)'), findsOneWidget);
      expect(find.text('NTS encryption: AES-SIV-CMAC-512(17)'), findsOneWidget);
    });

    testWidgets('narrow 320dp phone viewport renders filter bar without '
        'overflow', (tester) async {
      final view = tester.binding.platformDispatcher.views.first;
      final previousSize = view.physicalSize;
      final previousDpr = view.devicePixelRatio;
      view.physicalSize = const Size(320, 640);
      view.devicePixelRatio = 1.0;
      addTearDown(() {
        view.physicalSize = previousSize;
        view.devicePixelRatio = previousDpr;
      });

      final favorites = await FavoritesStore.load();
      final state = AppState(
        bridgeMode: 'mock',
        bridgeLoadError: null,
        catalog: const [
          NtsServerEntry(
            hostname: 'time.xargs.org',
            location: 'United States of America',
            owner: 'Michael Driscoll',
          ),
          NtsServerEntry(
            hostname: 'time.cloudflare.com',
            location: 'All',
            owner: 'Cloudflare',
          ),
        ],
        favorites: favorites,
        log: NtsLogBuffer(),
      );
      final controller = NtsController(state);
      addTearDown(controller.dispose);
      await tester.pumpWidget(
        MaterialApp(
          home: HomePage(state: state, controller: controller),
        ),
      );
      await tester.pump();

      expect(find.widgetWithText(FilterChip, 'Favourites'), findsOneWidget);
      expect(find.widgetWithText(FilterChip, 'PQ'), findsOneWidget);
      expect(tester.takeException(), isNull);
    });

    test('proven PQ capability is preserved after a weaker Standard '
        'negotiation', () async {
      final h = await bootPqHarness();
      addTearDown(h.controller.dispose);

      // Mark classical mock host as previously proven PQ (e.g. a server that
      // prefers classical under Standard yet supports Strict PQ).
      h.state.observedPostQuantum.value = const {'time.cloudflare.com': true};
      final server = pqCatalog.first;
      for (final (source, run, aead) in [
        ('nts_query', h.controller.runQuery, 15),
        ('nts_warm_cookies', h.controller.warmCookies, null),
        ('nts_get_time', h.controller.getTime, 15),
      ]) {
        final before = h.state.log.entries.value.length;
        h.state.lastHandshakeCrypto.value = null;
        await run(server);

        final success = h.state.log.entries.value
            .skip(before)
            .singleWhere(
              (e) => e.source == source && e.message.startsWith('OK '),
            );
        expect(success.host, server.hostname);
        expect(success.message, contains('kx=X25519(0x001d)'));
        final crypto = h.state.lastHandshakeCrypto.value!;
        expect(crypto.host, server.hostname);
        expect(crypto.tlsKeyExchangeGroup, 0x001d);
        expect(crypto.tlsCipherSuite, 0x1302);
        expect(crypto.aeadId, aead); // Warm does not report the NTS AEAD.
        expect(h.state.observedPostQuantum.value[server.hostname], isTrue);
        expect(h.state.isPostQuantumServer(server.hostname), isTrue);
      }
    });
  });
}
