import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:nts/nts.dart' show NtsRustLib, TrustMode;
import 'package:nts_example/main.dart' show NtsExampleApp;
import 'package:nts_example/src/data/server_entry.dart';
import 'package:nts_example/src/mock_api.dart';
import 'package:nts_example/src/state/app_state.dart';
import 'package:nts_example/src/state/favorites_store.dart';
import 'package:nts_example/src/state/log_buffer.dart';
import 'package:nts_example/src/state/log_entry.dart';
import 'package:nts_example/src/widgets/log_view.dart';
import 'package:share_plus/share_plus.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:signals/signals.dart' show Signal, SignalOptions;

class _TrackedLog extends NtsLogBuffer {
  bool watched = false;

  @override
  Signal<List<NtsLogEntry>> get entries => _entries;

  late final _entries = Signal<List<NtsLogEntry>>(
    const [],
    options: SignalOptions(
      watched: () => watched = true,
      unwatched: () => watched = false,
    ),
  );
}

Future<AppState> _state({NtsLogBuffer? log}) async => AppState(
  bridgeMode: 'mock',
  bridgeLoadError: null,
  catalog: const [
    NtsServerEntry(
      hostname: 'time.cloudflare.com',
      location: 'All',
      owner: 'Cloudflare',
    ),
  ],
  favorites: await FavoritesStore.load(),
  log: log ?? NtsLogBuffer(),
);

Widget _page(
  AppState state, {
  Future<ShareResult> Function(ShareParams)? share,
}) => MaterialApp(
  home: Scaffold(
    body: share == null
        ? LogView(state: state)
        : LogView(state: state, share: share),
  ),
);

void main() {
  setUpAll(() => NtsRustLib.initMock(api: MockNtsApi()));
  setUp(() => SharedPreferences.setMockInitialValues({}));

  testWidgets(
    'follow a burst across frames but respect a user scrolling away',
    (tester) async {
      final state = await _state();
      state.log.info('system', 'initial\n' * 80);
      await tester.pumpWidget(_page(state));
      await tester.pumpAndSettle();
      final scroller = find.byType(SingleChildScrollView);
      final pos = tester
          .widget<SingleChildScrollView>(scroller)
          .controller!
          .position;
      expect(pos.maxScrollExtent, greaterThan(0));
      expect(pos.extentAfter, 0);
      state.log.info('system', 'first\n' * 30);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 20));
      expect(pos.extentAfter, greaterThan(32));
      state.log.info('system', 'second\n' * 30);
      await tester.pumpAndSettle();
      expect(pos.extentAfter, 0);
      await tester.drag(scroller, const Offset(0, 250));
      await tester.pumpAndSettle();
      final paused = pos.pixels;
      expect(pos.extentAfter, greaterThan(32));
      state.log.info('system', 'third\n' * 30);
      await tester.pumpAndSettle();
      expect(pos.pixels, paused);
      await tester.drag(scroller, Offset(0, -pos.maxScrollExtent));
      await tester.pumpAndSettle();
      state.log.info('system', 'last\n' * 20);
      await tester.pumpAndSettle();
      expect(pos.extentAfter, 0);
    },
  );

  for (final outcome in [...ShareResultStatus.values, null]) {
    testWidgets('share outcome: $outcome', (tester) async {
      final state = await _state();
      state.log.info('system', 'ready');
      final exported = state.log.exportAsText();
      final sent = <String?>[];
      await tester.pumpWidget(
        _page(
          state,
          share: (params) async {
            sent.add(params.text);
            if (outcome == null) throw Exception('share unavailable');
            return ShareResult('', outcome);
          },
        ),
      );
      await tester.tap(find.byTooltip('Share log'));
      await tester.pumpAndSettle();
      expect(sent, [exported]);
      expect(tester.takeException(), isNull);
      expect(
        find.textContaining('Could not share'),
        outcome == null ? findsOneWidget : findsNothing,
      );
      expect(state.log.entries.value, hasLength(outcome == null ? 2 : 1));
    });
  }

  testWidgets('LogView releases both prior and final subscriptions', (
    tester,
  ) async {
    final oldLog = _TrackedLog()..info('system', 'old log');
    final newLog = _TrackedLog()..info('system', 'new log');
    await tester.pumpWidget(_page(await _state(log: oldLog)));
    final identity = tester.state(find.byType(LogView));
    expect(oldLog.watched, isTrue);
    await tester.pumpWidget(_page(await _state(log: newLog)));
    await tester.pumpAndSettle();
    expect(tester.state(find.byType(LogView)), same(identity));
    expect(oldLog.watched, isFalse);
    expect(newLog.watched, isTrue);
    oldLog.info('system', 'stale');
    newLog.info('system', 'current\n' * 70);
    await tester.pumpAndSettle();
    expect(find.textContaining('stale'), findsNothing);
    expect(find.textContaining('current'), findsOneWidget);
    final scroll = tester.widget<SingleChildScrollView>(
      find.byType(SingleChildScrollView),
    );
    expect(scroll.controller!.position.extentAfter, 0);
    await tester.tap(find.byTooltip('Clear log'));
    await tester.pumpAndSettle();
    expect(newLog.entries.value, isEmpty);
    expect(oldLog.entries.value, hasLength(2));
    await tester.pumpWidget(const SizedBox.shrink());
    expect(newLog.watched, isFalse);
  });

  testWidgets(
    'replacing app state rebinds actions and disposes the old controller',
    (tester) async {
      tester.view.physicalSize = const Size(1080, 1600);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      final old = await _state();
      final current = await _state();
      await tester.pumpWidget(NtsExampleApp(state: old));
      final identity = tester.state(find.byType(NtsExampleApp));
      await tester.pumpWidget(NtsExampleApp(state: current));
      expect(tester.state(find.byType(NtsExampleApp)), same(identity));
      old.trustMode.value = TrustMode.platformOnly;
      current.trustMode.value = TrustMode.bundledOnly;
      await tester.pump();
      await tester.tap(find.text('NTS Query'));
      await tester.pump(const Duration(milliseconds: 200));
      expect(old.log.entries.value, isEmpty);
      expect(current.log.entries.value.last.message, startsWith('OK '));
      expect(
        current.log.entries.value.last.message,
        contains('trust=webpki-roots'),
      );
      await tester.pumpWidget(const SizedBox.shrink());
      final before = current.log.entries.value;
      current.trustMode.value = TrustMode.platformOnly;
      expect(current.log.entries.value, same(before));
    },
  );
}
