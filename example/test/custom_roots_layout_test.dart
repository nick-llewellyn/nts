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
import 'package:shared_preferences/shared_preferences.dart';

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
        SharedPreferences.setMockInitialValues({});
        tester.view.devicePixelRatio = 1;
        tester.view.physicalSize = Size(width.toDouble(), 554);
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
        state.clockMode.value = mode;
        final controller = NtsController(state);
        addTearDown(controller.dispose);
        await tester.pumpWidget(
          MaterialApp(
            home: MediaQuery(
              data: MediaQueryData.fromView(tester.view)
                  .copyWith(textScaler: TextScaler.linear(scale)),
              child: HomePage(state: state, controller: controller),
            ),
          ),
        );
        state.trustMode.value = TrustMode.custom;
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
        await tester.drag(find.byType(ListView), const Offset(0, -210));
        await tester.pumpAndSettle();
        final row = find.byType(ListTile).hitTestable().first;
        await tester.tap(row);
        await tester.pump();
        expect(state.selected.value, isNot(state.catalog.first));

        Future<void> reveal(Finder target) async {
          await tester.ensureVisible(target);
          await tester.pumpAndSettle();
          expect(target.hitTestable(), findsOneWidget);
        }

        final input = find.byKey(const Key('custom_roots_text_field'));
        await reveal(input);
        await tester.enterText(input, 'non-ASCII é');
        final apply = find.byKey(const Key('custom_roots_apply_button'));
        await reveal(apply);
        await tester.tap(apply);
        await tester.pumpAndSettle();
        expect(find.textContaining('non-ASCII characters'), findsOneWidget);
        await reveal(find.byKey(const Key('custom_roots_load_file_button')));
        await reveal(find.byKey(const Key('custom_roots_clear_button')));
        await reveal(find.text('NTS Query'));
        await reveal(find.text('Latest result'));
        expect(tester.takeException(), isNull);
      });
    }
  }
}
