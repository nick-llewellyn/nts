import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:nts/nts.dart' show NtsRustLib;
import 'package:nts_example/main.dart' show BridgeUnavailableApp, NtsExampleApp;
import 'package:nts_example/src/home_page.dart';
import 'package:nts_example/src/mock_api.dart';
import 'package:nts_example/src/state/app_state.dart';
import 'package:nts_example/src/state/favorites_store.dart';
import 'package:nts_example/src/state/log_buffer.dart';
import 'package:shared_preferences/shared_preferences.dart';

const _diagnostic =
    'Bridge initialization failed: DynamicLibrary.open failed: '
    'libnts_rust.dylib could not be loaded for this platform.\n'
    'The Native Assets hook (hook/build.dart) should bundle libnts_rust '
    'automatically; check that the host triple is pinned in '
    'rust/rust-toolchain.toml and that `flutter run` was used (not `dart run`). '
    'Pass --dart-define=NTS_BRIDGE=mock to silence this banner.';

void main() {
  setUpAll(() => NtsRustLib.initMock(api: MockNtsApi()));
  for (final size in [const Size(320, 480), const Size(568, 320)]) {
    testWidgets('long fallback and catalog errors leave tabs usable at $size', (
      tester,
    ) async {
      SharedPreferences.setMockInitialValues({});
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = size;
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      const message =
          '$_diagnostic\n\nFailed to load assets/nts-sources.yml: '
          'The asset does not exist or has empty data.';
      final state = AppState(
        bridgeMode: 'mock (load failed)',
        bridgeLoadError: message,
        mockFallback: true,
        catalog: const [],
        favorites: await FavoritesStore.load(),
        log: NtsLogBuffer(),
      );
      await tester.pumpWidget(NtsExampleApp(state: state));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      expect(find.text(message), findsOneWidget);
      expect(
        find.byWidgetPredicate(
          (w) => w is Banner && w.message == 'mock fallback',
        ),
        findsOneWidget,
      );
      final before = tester.getTopLeft(find.text(message)).dy;
      await tester.drag(
        find.ancestor(
          of: find.text(message),
          matching: find.byType(SingleChildScrollView),
        ),
        const Offset(0, -1000),
      );
      await tester.pumpAndSettle();
      expect(tester.getTopLeft(find.text(message)).dy, lessThan(before));
      expect(find.text('Client').hitTestable(), findsOneWidget);
      await tester.tap(find.text('Log'));
      await tester.pumpAndSettle();
      expect(find.text('Live log'), findsOneWidget);
      expect(tester.takeException(), isNull);
    });

    testWidgets(
      'unavailable bridge diagnostics scroll without a client at $size',
      (tester) async {
        tester.view.devicePixelRatio = 1;
        tester.view.physicalSize = size;
        addTearDown(tester.view.resetDevicePixelRatio);
        addTearDown(tester.view.resetPhysicalSize);
        await tester.pumpWidget(
          const BridgeUnavailableApp(message: _diagnostic),
        );
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
        expect(find.byType(HomePage), findsNothing);
        expect(find.text('Bridge unavailable'), findsOneWidget);
        await tester.drag(
          find.byType(SingleChildScrollView),
          const Offset(0, -800),
        );
        await tester.pumpAndSettle();
        expect(
          tester.getBottomLeft(find.text(_diagnostic)).dy,
          lessThanOrEqualTo(size.height),
        );
      },
    );
  }
}
