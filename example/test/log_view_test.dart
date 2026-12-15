import 'package:flutter/gestures.dart' show PointerDeviceKind;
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

Future<ScrollPosition> _pumpLog(
  WidgetTester tester,
  AppState state, {
  TargetPlatform? platform,
}) async {
  await tester.pumpWidget(
    MaterialApp(
      theme: platform == null ? null : ThemeData(platform: platform),
      home: Scaffold(body: LogView(state: state)),
    ),
  );
  await tester.pumpAndSettle();
  return tester
      .widget<SingleChildScrollView>(find.byType(SingleChildScrollView))
      .controller!
      .position;
}

// Pages the log through Flutter's own scroll action, the one a page key
// runs, which animates with `moveTo`. A key press cannot reach it here:
// the focused `SelectableText` consumes page intents for itself.
Future<void> _pageLog(
  WidgetTester tester,
  AxisDirection direction, {
  bool settle = true,
}) async {
  final insideScrollable = find
      .descendant(
        of: find.byType(SingleChildScrollView),
        matching: find.byType(Padding),
      )
      .first;
  Actions.invoke(
    tester.element(insideScrollable),
    ScrollIntent(direction: direction, type: ScrollIncrementType.page),
  );
  if (settle) await tester.pumpAndSettle();
}

// Hovers a mouse over the scrollbar track, near the top or the bottom of
// the log, which brings the scrollbar up. A desktop scrollbar pages toward
// a click with `moveTo` as well.
Future<(TestGesture, Offset)> _hoverTrack(
  WidgetTester tester, {
  required bool top,
}) async {
  final rect = tester.getRect(find.byType(SingleChildScrollView));
  final at = Offset(rect.right - 4, top ? rect.top + 8 : rect.bottom - 8);
  final mouse = await tester.createGesture(kind: PointerDeviceKind.mouse);
  await mouse.addPointer(location: at);
  await mouse.moveTo(at + const Offset(0, 1));
  await tester.pump(const Duration(milliseconds: 300));
  return (mouse, at);
}

Future<void> _clickTrack(WidgetTester tester, {required bool top}) async {
  final (mouse, at) = await _hoverTrack(tester, top: top);
  await mouse.down(at);
  await mouse.up();
  await tester.pumpAndSettle();
  await mouse.removePointer();
}

Future<void> _wheel(WidgetTester tester, double dy) async {
  final mouse = TestPointer(1, PointerDeviceKind.mouse);
  final at = tester.getCenter(find.byType(SingleChildScrollView));
  await tester.sendEventToBinding(mouse.hover(at));
  await tester.sendEventToBinding(mouse.scroll(Offset(0, dy)));
  await tester.pumpAndSettle();
}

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

  // Inputs other than a drag. Paging and the scrollbar track move the log
  // with `moveTo`, which reports no user scroll direction.
  final inputs =
      <
        String,
        ({
          TargetPlatform? platform,
          Future<void> Function(WidgetTester) towardTop,
          Future<void> Function(WidgetTester) towardBottom,
        })
      >{
        'paging': (
          platform: null,
          towardTop: (tester) => _pageLog(tester, AxisDirection.up),
          towardBottom: (tester) => _pageLog(tester, AxisDirection.down),
        ),
        'mouse wheel': (
          platform: null,
          towardTop: (tester) => _wheel(tester, -400),
          towardBottom: (tester) => _wheel(tester, 400),
        ),
        'scrollbar track click': (
          platform: TargetPlatform.macOS,
          towardTop: (tester) => _clickTrack(tester, top: true),
          towardBottom: (tester) => _clickTrack(tester, top: false),
        ),
      };
  for (final MapEntry(key: name, value: input) in inputs.entries) {
    testWidgets('$name pauses following and returning to the bottom resumes '
        'it', (tester) async {
      final state = await _state();
      state.log.info('system', 'initial\n' * 80);
      final pos = await _pumpLog(tester, state, platform: input.platform);
      expect(pos.extentAfter, 0);
      await input.towardTop(tester);
      expect(pos.extentAfter, greaterThan(32));
      final paused = pos.pixels;
      state.log.info('system', 'second\n' * 30);
      await tester.pumpAndSettle();
      expect(pos.pixels, paused);
      for (var i = 0; i < 10 && pos.extentAfter > 0; i++) {
        await input.towardBottom(tester);
      }
      expect(pos.extentAfter, 0);
      state.log.info('system', 'third\n' * 30);
      await tester.pumpAndSettle();
      expect(pos.extentAfter, 0);
    });

    testWidgets('$name to the bottom resumes following paused by a drag', (
      tester,
    ) async {
      final state = await _state();
      state.log.info('system', 'initial\n' * 80);
      final pos = await _pumpLog(tester, state, platform: input.platform);
      await tester.drag(
        find.byType(SingleChildScrollView),
        const Offset(0, 250),
      );
      await tester.pumpAndSettle();
      expect(pos.extentAfter, greaterThan(32));
      final paused = pos.pixels;
      state.log.info('system', 'second\n' * 30);
      await tester.pumpAndSettle();
      expect(pos.pixels, paused);
      for (var i = 0; i < 10 && pos.extentAfter > 0; i++) {
        await input.towardBottom(tester);
      }
      expect(pos.extentAfter, 0);
      state.log.info('system', 'third\n' * 30);
      await tester.pumpAndSettle();
      expect(pos.extentAfter, 0);
    });
  }

  testWidgets('paging up while following a burst pauses it', (tester) async {
    final state = await _state();
    state.log.info('system', 'initial\n' * 80);
    final pos = await _pumpLog(tester, state);
    state.log.info('system', 'first\n' * 30);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 20));
    await _pageLog(tester, AxisDirection.up);
    final paused = pos.pixels;
    expect(pos.extentAfter, greaterThan(32));
    state.log.info('system', 'second\n' * 30);
    await tester.pumpAndSettle();
    expect(pos.pixels, paused);
  });

  // The append queues its follow for the end of the frame. A page action
  // that starts before that frame has not yet moved the log or reported a
  // direction, so the queued follow must see it is running and leave it be.
  testWidgets('an append queued before a page-up does not cancel it', (
    tester,
  ) async {
    final state = await _state();
    state.log.info('system', 'initial\n' * 80);
    final pos = await _pumpLog(tester, state);
    state.log.info('system', 'second\n' * 30);
    await _pageLog(tester, AxisDirection.up, settle: false);
    await tester.pumpAndSettle();
    expect(pos.extentAfter, greaterThan(32));
    final paused = pos.pixels;
    state.log.info('system', 'third\n' * 30);
    await tester.pumpAndSettle();
    expect(pos.pixels, paused);
  });

  // The reader's paging belongs to the log they were reading. When the app
  // swaps in another log, that animation is not their intent for the new
  // one, which follows from the bottom like any fresh log, whether the
  // animation was still running when the next entry arrived or not.
  for (final (name, appendBeforeSettle) in [
    ('settles first', false),
    ('an append arrives while it runs', true),
  ]) {
    testWidgets('a page-up still running when the log is replaced does not '
        'stop the new log following: $name', (tester) async {
      final old = await _state();
      old.log.info('system', 'initial\n' * 80);
      final replacement = await _state();
      replacement.log.info('system', 'other\n' * 80);
      await _pumpLog(tester, old);
      await _pageLog(tester, AxisDirection.up, settle: false);
      await tester.pump(const Duration(milliseconds: 16));
      await tester.pumpWidget(_page(replacement));
      final pos = tester
          .widget<SingleChildScrollView>(find.byType(SingleChildScrollView))
          .controller!
          .position;
      if (appendBeforeSettle) {
        replacement.log.info('system', 'appended\n' * 30);
        await tester.pump();
      }
      await tester.pumpAndSettle();
      expect(pos.extentAfter, 0);
      replacement.log.info('system', 'later\n' * 30);
      await tester.pumpAndSettle();
      expect(pos.extentAfter, 0);
    });
  }

  // Clearing the log starts it over, like replacing it: the old entries'
  // scrolling must not decide whether the refilled log is followed, whether
  // the refill lands in the same frame as the clear or a later one.
  for (final (name, frameBetween) in [
    ('in the same frame', false),
    ('a frame later', true),
  ]) {
    testWidgets('clearing and refilling the log $name as a page-up still '
        'runs follows the new entries', (tester) async {
      final state = await _state();
      state.log.info('system', 'initial\n' * 80);
      await _pumpLog(tester, state);
      await _pageLog(tester, AxisDirection.up, settle: false);
      await tester.pump(const Duration(milliseconds: 16));
      state.log.clear();
      if (frameBetween) await tester.pump();
      state.log.info('system', 'refill\n' * 80);
      await tester.pumpAndSettle();
      final pos = tester
          .widget<SingleChildScrollView>(find.byType(SingleChildScrollView))
          .controller!
          .position;
      expect(pos.extentAfter, 0);
      state.log.info('system', 'later\n' * 30);
      await tester.pumpAndSettle();
      expect(pos.extentAfter, 0);
    });
  }

  // A drag still held when the log is replaced is cancelled with the rest of
  // the old log's motion. Letting go afterwards must not throw, and the new
  // log follows.
  testWidgets('a drag held across a log replacement ends cleanly and the new '
      'log follows', (tester) async {
    final old = await _state();
    old.log.info('system', 'initial\n' * 80);
    final replacement = await _state();
    replacement.log.info('system', 'other\n' * 80);
    await _pumpLog(tester, old);
    final drag = await tester.startGesture(
      tester.getCenter(find.byType(SingleChildScrollView)),
    );
    await drag.moveBy(const Offset(0, 120));
    await tester.pump();
    await tester.pumpWidget(_page(replacement));
    await drag.moveBy(const Offset(0, 120));
    await tester.pump();
    await drag.up();
    await tester.pumpAndSettle();
    final pos = tester
        .widget<SingleChildScrollView>(find.byType(SingleChildScrollView))
        .controller!
        .position;
    replacement.log.info('system', 'later\n' * 30);
    await tester.pumpAndSettle();
    expect(pos.extentAfter, 0);
    expect(tester.takeException(), isNull);
  });

  // Paging down mid-burst is the hard case: it also scrolls toward the
  // bottom, so only the interruption of the follow animation gives it
  // away. An append before the reader's own animation finishes must not
  // start another follow animation that takes the log from them.
  testWidgets('paging down while following a burst hands the log over', (
    tester,
  ) async {
    final state = await _state();
    state.log.info('system', 'initial\n' * 80);
    final pos = await _pumpLog(tester, state);
    state.log.info('system', 'first\n' * 120);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 20));
    expect(pos.extentAfter, greaterThan(1000));
    await _pageLog(tester, AxisDirection.down, settle: false);
    await tester.pump(const Duration(milliseconds: 16));
    state.log.info('system', 'second\n' * 30);
    await tester.pumpAndSettle();
    expect(pos.extentAfter, greaterThan(32));
    final paused = pos.pixels;
    state.log.info('system', 'third\n' * 30);
    await tester.pumpAndSettle();
    expect(pos.pixels, paused);
  });

  testWidgets('a track click below the thumb while following a burst hands '
      'the log over', (tester) async {
    final state = await _state();
    state.log.info('system', 'initial\n' * 80);
    final pos = await _pumpLog(tester, state, platform: TargetPlatform.macOS);
    // The scrollbar is already up when the burst arrives, so the click
    // lands while the follow animation is still running.
    final (mouse, at) = await _hoverTrack(tester, top: false);
    state.log.info('system', 'first\n' * 120);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 20));
    expect(pos.extentAfter, greaterThan(1000));
    await mouse.down(at);
    await mouse.up();
    await tester.pump(const Duration(milliseconds: 16));
    state.log.info('system', 'second\n' * 30);
    await tester.pumpAndSettle();
    await mouse.removePointer();
    expect(pos.extentAfter, greaterThan(32));
  });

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
