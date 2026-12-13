import 'package:flutter/rendering.dart' show RenderParagraph;
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:nts/nts.dart' show NtsRustLib, TrustMode;
import 'package:nts_example/src/data/server_entry.dart';
import 'package:nts_example/src/home_page.dart';
import 'package:nts_example/src/mock_api.dart';
import 'package:nts_example/src/state/app_state.dart';
import 'package:nts_example/src/state/favorites_store.dart';
import 'package:nts_example/src/state/log_buffer.dart';
import 'package:nts_example/src/state/nts_controller.dart';
import 'package:nts_example/src/widgets/server_list_view.dart';
import 'package:shared_preferences/shared_preferences.dart';

// The Client tab outside custom roots chooses between a roomy layout
// (`Expanded` server list, no scrolling) and a compact one (a
// `SingleChildScrollView` around a fixed-height server list). The tab's
// scroller is the only `SingleChildScrollView` under `HomePage`, so its
// presence tells the two apart.
final _tabScroller = find.descendant(
  of: find.byType(HomePage),
  matching: find.byType(SingleChildScrollView),
);

// `first` is the scroller's own `Scrollable`: it precedes the server list's
// and the text fields' in the tree.
final _tabScrollable = find
    .descendant(of: _tabScroller, matching: find.byType(Scrollable))
    .first;
final _catalogScrollable = find
    .descendant(of: find.byType(ListView), matching: find.byType(Scrollable))
    .first;

double _offset(WidgetTester tester, Finder scrollable) =>
    tester.state<ScrollableState>(scrollable).position.pixels;

Future<AppState> _pumpHome(
  WidgetTester tester, {
  required double width,
  required double height,
  required double textScale,
  required ClockMode clockMode,
}) async {
  SharedPreferences.setMockInitialValues({});
  tester.view.devicePixelRatio = 1;
  tester.view.physicalSize = Size(width, height);
  addTearDown(tester.view.resetDevicePixelRatio);
  addTearDown(tester.view.resetPhysicalSize);
  final state = AppState(
    bridgeMode: 'mock',
    bridgeLoadError: null,
    catalog: List.generate(
      20,
      (i) => NtsServerEntry(
        hostname: 'server$i.example',
        location: 'Germany',
        owner: 'Example',
      ),
    ),
    favorites: await FavoritesStore.load(),
    log: NtsLogBuffer(),
  );
  state.clockMode.value = clockMode;
  final controller = NtsController(state);
  addTearDown(controller.dispose);
  await tester.pumpWidget(
    MaterialApp(
      // Built from the app's own `MediaQuery`, so later changes to the
      // view's insets still reach the page.
      home: Builder(
        builder: (context) => MediaQuery(
          data: MediaQuery.of(context)
              .copyWith(textScaler: TextScaler.linear(textScale)),
          child: HomePage(state: state, controller: controller),
        ),
      ),
    ),
  );
  await tester.pumpAndSettle();
  return state;
}

// Brings [target] into view the way a user does: by swiping the tab from
// the lower part of the screen. That point sits over the panels, or over a
// catalog laid out in full, never over one that scrolls: that keeps vertical
// drags to itself and does not pass them on to the tab once they hit its
// ends. Every swipe must move the tab.
Future<void> _revealBySwiping(WidgetTester tester, Finder target) async {
  final viewport = tester.getRect(_tabScroller);
  final start = Offset(viewport.center.dx, viewport.bottom - 24);
  for (var i = 0; i < 20 && target.hitTestable().evaluate().isEmpty; i++) {
    final below = tester.getRect(target).center.dy > viewport.center.dy;
    final before = _offset(tester, _tabScrollable);
    await tester.dragFrom(start, Offset(0, below ? -150 : 150));
    await tester.pumpAndSettle();
    expect(
      _offset(tester, _tabScrollable),
      isNot(before),
      reason: 'a swipe from $start did not scroll the tab',
    );
  }
  expect(target.hitTestable(), findsOneWidget);
}

void main() {
  setUpAll(() => NtsRustLib.initMock(api: MockNtsApi()));
  for (final mode in ClockMode.values) {
    for (final (width, scale) in [
      (865, 1.0),
      (451, 1.0),
      (452, 1.0),
      (451, 1.5),
      (452, 1.5),
      (453, 1.5),
    ]) {
      testWidgets('Custom roots at $width×554, $mode, text scale $scale', (
        tester,
      ) async {
        final state = await _pumpHome(
          tester,
          width: width.toDouble(),
          height: 554,
          textScale: scale,
          clockMode: mode,
        );
        state.trustMode.value = TrustMode.custom;
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);

        // The catalog leaves a touch-target-high strip of the tab visible
        // beneath it to swipe on.
        final strip =
            tester.getRect(_tabScroller).bottom -
            tester.getRect(find.byType(ServerListView)).bottom;
        expect(strip, greaterThanOrEqualTo(kMinInteractiveDimension));

        // A swipe that starts on the catalog scrolls the catalog alone.
        await tester.drag(find.byType(ListView), const Offset(0, -210));
        await tester.pumpAndSettle();
        final catalogOffset = _offset(tester, _catalogScrollable);
        expect(catalogOffset, greaterThan(0));
        expect(_offset(tester, _tabScrollable), 0);
        final row = find.byType(ListTile).hitTestable().first;
        await tester.tap(row);
        await tester.pump();
        expect(state.selected.value, isNot(state.catalog.first));

        final input = find.byKey(const Key('custom_roots_text_field'));
        await _revealBySwiping(tester, input);
        await tester.enterText(input, 'non-ASCII é');
        final apply = find.byKey(const Key('custom_roots_apply_button'));
        await _revealBySwiping(tester, apply);
        await tester.tap(apply);
        await tester.pumpAndSettle();
        final error = find.textContaining('non-ASCII characters');
        expect(error, findsOneWidget);
        // The message wraps rather than being cut to one line.
        await _revealBySwiping(tester, error);
        expect(
          tester.renderObject<RenderParagraph>(error).didExceedMaxLines,
          isFalse,
        );
        for (final target in [
          find.byKey(const Key('custom_roots_load_file_button')),
          find.byKey(const Key('custom_roots_clear_button')),
          find.text('NTS Query'),
          find.text('Latest result'),
        ]) {
          await _revealBySwiping(tester, target);
        }
        // None of those swipes touched the catalog.
        expect(_offset(tester, _catalogScrollable), catalogOffset);
        expect(tester.takeException(), isNull);
      });
    }
  }

  // A keyboard that covers most of the screen, with enlarged text, leaves a
  // body too short for the strip beneath the catalog. The catalog then opens
  // out to its full length inside the tab, so any swipe, wherever it starts,
  // scrolls the tab and both the servers and the controls stay reachable
  // while the editor keeps the keyboard up.
  testWidgets('keyboard and enlarged text keep the controls reachable by '
      'swiping with the editor focused', (tester) async {
    tester.view.viewInsets = const FakeViewPadding(bottom: 195);
    addTearDown(tester.view.resetViewInsets);
    final state = await _pumpHome(
      tester,
      width: 451,
      height: 554,
      textScale: 1.5,
      clockMode: ClockMode.legacy,
    );
    state.trustMode.value = TrustMode.custom;
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    final viewport = tester.getRect(_tabScroller);
    expect(viewport.height, 255);
    // The catalog is far taller than the body and takes no strip of it.
    final catalog = tester.getRect(find.byType(ServerListView));
    expect(catalog.height, greaterThan(viewport.height * 2));
    expect(
      viewport.bottom - catalog.bottom,
      lessThan(kMinInteractiveDimension),
    );

    final input = find.byKey(const Key('custom_roots_text_field'));
    await tester.showKeyboard(input);
    bool editorFocused() => tester
        .widget<EditableText>(
          find.descendant(of: input, matching: find.byType(EditableText)),
        )
        .focusNode
        .hasFocus;
    expect(editorFocused(), isTrue);

    // Focusing the editor scrolled the tab down to it. Swiping back to the
    // top leaves the catalog covering the whole body.
    final start = Offset(viewport.center.dx, viewport.bottom - 24);
    for (var i = 0; i < 20 && _offset(tester, _tabScrollable) > 0; i++) {
      final before = _offset(tester, _tabScrollable);
      await tester.dragFrom(start, const Offset(0, 150));
      await tester.pumpAndSettle();
      expect(_offset(tester, _tabScrollable), lessThan(before));
    }
    expect(_offset(tester, _tabScrollable), 0);

    // From there a swipe that starts on the catalog's first row scrolls the
    // tab.
    await tester.dragFrom(
      Offset(viewport.center.dx, viewport.top + 240),
      const Offset(0, -150),
    );
    await tester.pumpAndSettle();
    expect(_offset(tester, _tabScrollable), greaterThan(0));
    expect(_offset(tester, _catalogScrollable), 0);

    // The last server is reachable and selectable by swiping, with the
    // editor still focused.
    final last = state.filtered.value.last;
    await _revealBySwiping(tester, find.text(last.hostname));
    await tester.tap(find.text(last.hostname));
    await tester.pump();
    expect(state.selected.value, last);
    expect(editorFocused(), isTrue);

    final apply = find.byKey(const Key('custom_roots_apply_button'));
    for (final target in [input, apply, find.text('NTS Query')]) {
      await _revealBySwiping(tester, target);
    }
    expect(editorFocused(), isTrue);
    expect(tester.takeException(), isNull);
  });

  // The keyboard can come and go while the editor holds focus, which moves
  // the catalog between its bounded box and its full-length layout in the
  // tab. The editor, its text and the keyboard must survive both ways, and
  // the controls stay reachable in each layout.
  testWidgets('the focused editor survives the keyboard coming and going at '
      'enlarged text', (tester) async {
    final state = await _pumpHome(
      tester,
      width: 451,
      height: 554,
      textScale: 1.5,
      clockMode: ClockMode.legacy,
    );
    state.trustMode.value = TrustMode.custom;
    await tester.pumpAndSettle();
    final viewport = tester.getRect(_tabScroller);
    double catalogHeight() =>
        tester.getSize(find.byType(ServerListView)).height;
    expect(catalogHeight(), lessThan(viewport.height));

    final input = find.byKey(const Key('custom_roots_text_field'));
    final apply = find.byKey(const Key('custom_roots_apply_button'));
    await _revealBySwiping(tester, input);
    const pasted = 'not a certificate';
    await tester.enterText(input, pasted);
    await tester.pumpAndSettle();

    void expectEditorKept() {
      final editable = tester.widget<EditableText>(
        find.descendant(of: input, matching: find.byType(EditableText)),
      );
      expect(editable.focusNode.hasFocus, isTrue);
      expect(editable.controller.text, pasted);
      expect(tester.testTextInput.isVisible, isTrue);
    }

    expectEditorKept();

    tester.view.viewInsets = const FakeViewPadding(bottom: 195);
    addTearDown(tester.view.resetViewInsets);
    await tester.pumpAndSettle();
    expect(tester.getRect(_tabScroller).height, 255);
    expect(catalogHeight(), greaterThan(viewport.height * 2));
    expectEditorKept();
    await _revealBySwiping(tester, apply);
    await _revealBySwiping(tester, find.text('NTS Query'));

    tester.view.resetViewInsets();
    await tester.pumpAndSettle();
    expect(catalogHeight(), lessThan(viewport.height));
    expectEditorKept();
    await _revealBySwiping(tester, apply);
    await _revealBySwiping(tester, find.text('NTS Query'));
    expect(tester.takeException(), isNull);
  });

  // Outside custom roots, with a body tall enough for the roomy layout's
  // height floor in every clock mode, only the width and the text scale
  // can switch the tab to the compact layout.
  for (final mode in ClockMode.values) {
    for (final (width, scale, compact) in [
      (452.0, 1.0, false),
      (865.0, 1.0, false),
      (451.0, 1.0, true),
      (452.0, 1.1, true),
      (865.0, 1.5, true),
    ]) {
      testWidgets(
        '${compact ? 'Compact' : 'Roomy'} layout at $width×1000, $mode, '
        'text scale $scale, platform trust',
        (tester) async {
          final state = await _pumpHome(
            tester,
            width: width,
            height: 1000,
            textScale: scale,
            clockMode: mode,
          );
          expect(state.trustMode.value, isNot(TrustMode.custom));
          expect(tester.takeException(), isNull);
          expect(_tabScroller, compact ? findsOneWidget : findsNothing);
        },
      );
    }
  }
}
