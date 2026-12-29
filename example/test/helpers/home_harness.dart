// Shared HomePage boot harness for example widget tests.

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:nts/nts.dart' show NtsBridgeState, StrictClockContext;
import 'package:nts_example/src/data/server_entry.dart';
import 'package:nts_example/src/home_page.dart';
import 'package:nts_example/src/state/app_state.dart';
import 'package:nts_example/src/state/favorites_store.dart';
import 'package:nts_example/src/state/log_buffer.dart';
import 'package:nts_example/src/state/nts_controller.dart';
import 'package:shared_preferences/shared_preferences.dart';

/// Build an [AppState] + [NtsController] pair (disposed via `addTearDown`).
Future<({AppState state, NtsController controller})> bootAppHarness({
  required List<NtsServerEntry> catalog,
  String bridgeMode = 'mock',
  NtsBridgeState? bridgeState,
  bool mockFallback = false,
  String? bridgeLoadError,
  StrictClockContext Function() resolveStrictClock = StrictClockContext.resolve,
}) async {
  final state = AppState(
    bridgeMode: bridgeMode,
    bridgeState: bridgeState,
    mockFallback: mockFallback,
    bridgeLoadError: bridgeLoadError,
    catalog: catalog,
    favorites: await FavoritesStore.load(),
    log: NtsLogBuffer(),
  );
  final controller = NtsController(
    state,
    resolveStrictClock: resolveStrictClock,
  );
  addTearDown(controller.dispose);
  return (state: state, controller: controller);
}

/// Reset mock prefs, optionally size the viewport, boot [AppState] +
/// [NtsController], and pump [HomePage] inside a [MaterialApp].
Future<({AppState state, NtsController controller})> pumpHomePage(
  WidgetTester tester, {
  required List<NtsServerEntry> catalog,
  Size? viewSize,
  double? textScale,
  String bridgeMode = 'mock',
  NtsBridgeState? bridgeState,
  bool mockFallback = false,
  String? bridgeLoadError,
  StrictClockContext Function() resolveStrictClock = StrictClockContext.resolve,
  void Function(AppState state)? configure,
  bool settle = false,
}) async {
  SharedPreferences.setMockInitialValues({});
  if (viewSize != null) {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = viewSize;
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
  }
  final harness = await bootAppHarness(
    catalog: catalog,
    bridgeMode: bridgeMode,
    bridgeState: bridgeState,
    mockFallback: mockFallback,
    bridgeLoadError: bridgeLoadError,
    resolveStrictClock: resolveStrictClock,
  );
  configure?.call(harness.state);
  final page = HomePage(state: harness.state, controller: harness.controller);
  await tester.pumpWidget(
    MaterialApp(
      home: textScale == null
          ? page
          : Builder(
              builder: (context) => MediaQuery(
                data: MediaQuery.of(context)
                    .copyWith(textScaler: TextScaler.linear(textScale)),
                child: page,
              ),
            ),
    ),
  );
  if (settle) await tester.pumpAndSettle();
  return harness;
}
