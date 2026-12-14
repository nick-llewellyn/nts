// Record the actual bridge calls, not just the visible rows or log text.
// ignore_for_file: implementation_imports, invalid_use_of_internal_member

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:nts/nts.dart' show NtsRustLib;
import 'package:nts/src/ffi/api/nts.dart' as ffi;
import 'package:nts_example/src/data/server_entry.dart';
import 'package:nts_example/src/home_page.dart';
import 'package:nts_example/src/mock_api.dart';
import 'package:nts_example/src/state/app_state.dart';
import 'package:nts_example/src/state/favorites_store.dart';
import 'package:nts_example/src/state/log_buffer.dart';
import 'package:nts_example/src/state/nts_controller.dart';
import 'package:shared_preferences/shared_preferences.dart';

class _RecordingApi extends MockNtsApi {
  final calls = <(String, String)>[];

  @override
  Future<ffi.NtsTimeSample> crateApiNtsNtsClientQuery({
    required ffi.NtsClient that,
    required ffi.NtsServerSpec spec,
    required int timeoutMs,
    required int dnsConcurrencyCap,
    ffi.VerificationTime? verificationTime,
  }) {
    calls.add(('query', spec.host));
    return super.crateApiNtsNtsClientQuery(
      that: that,
      spec: spec,
      timeoutMs: timeoutMs,
      dnsConcurrencyCap: dnsConcurrencyCap,
      verificationTime: verificationTime,
    );
  }

  @override
  Future<ffi.NtsWarmCookiesOutcome> crateApiNtsNtsClientWarmCookies({
    required ffi.NtsClient that,
    required ffi.NtsServerSpec spec,
    required int timeoutMs,
    required int dnsConcurrencyCap,
    ffi.VerificationTime? verificationTime,
  }) {
    calls.add(('warm', spec.host));
    return super.crateApiNtsNtsClientWarmCookies(
      that: that,
      spec: spec,
      timeoutMs: timeoutMs,
      dnsConcurrencyCap: dnsConcurrencyCap,
      verificationTime: verificationTime,
    );
  }
}

void main() {
  final api = _RecordingApi();
  setUpAll(() => NtsRustLib.initMock(api: api));
  const first = 'nts.netnod.se';
  const second = 'time.xargs.org';
  Future<AppState> boot(WidgetTester tester) async {
    SharedPreferences.setMockInitialValues({});
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1080, 1600);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    final state = AppState(
      bridgeMode: 'mock',
      bridgeLoadError: null,
      catalog: const [
        NtsServerEntry(hostname: first, location: 'Sweden', owner: 'Netnod'),
        NtsServerEntry(
          hostname: second,
          location: 'US',
          owner: 'Michael Driscoll',
        ),
      ],
      favorites: await FavoritesStore.load(),
      log: NtsLogBuffer(),
    );
    final controller = NtsController(state);
    addTearDown(controller.dispose);
    await tester.pumpWidget(
      MaterialApp(
        home: HomePage(state: state, controller: controller),
      ),
    );
    return state;
  }

  testWidgets('all actions require a visible selection across filters', (
    tester,
  ) async {
    final state = await boot(tester);
    Future<void> actions(String? host) async {
      await tester.pump();
      for (final label in ['NTS Query', 'Warm Cookies', 'Get Time']) {
        api.calls.clear();
        final target = find.text(label);
        final button = tester.widget<ButtonStyleButton>(
          find.ancestor(
            of: target,
            matching: find.bySubtype<ButtonStyleButton>(),
          ),
        );
        expect(button.onPressed != null, host != null, reason: label);
        await tester.tap(target);
        await tester.pump(const Duration(seconds: 1));
        if (host == null) {
          expect(api.calls, isEmpty, reason: label);
        } else if (label == 'Get Time') {
          expect(api.calls.first, ('warm', host));
          expect(api.calls.skip(1), isNotEmpty);
          expect(api.calls.skip(1), everyElement(('query', host)));
        } else {
          expect(api.calls.single, (
            label == 'NTS Query' ? 'query' : 'warm',
            host,
          ));
        }
      }
    }

    await actions(first);
    final field = find.byType(TextField);
    await tester.enterText(field, 'missing');
    await actions(null);
    await tester.enterText(field, 'xargs');
    await actions(null);
    await tester.tap(find.text(second));
    await actions(second);
    await tester.enterText(field, '');
    state.regionFilter.value = 'Sweden';
    await actions(null);
    state.regionFilter.value = kAllRegions;
    await actions(second);
    state.favoritesOnly.value = true;
    await actions(null);
    state.favorites.toggle(second);
    await actions(second);
    state.favoritesOnly.value = false;
    state.postQuantumOnly.value = true;
    await actions(second);
    state.observedPostQuantum.value = const {second: false};
    await actions(null);
    state.postQuantumOnly.value = false;
    await actions(second);
  });

  testWidgets('search survives unfocused tab switches and clears', (
    tester,
  ) async {
    final state = await boot(tester);
    final field = find.byType(TextField);
    await tester.enterText(field, 'netnod');
    FocusManager.instance.primaryFocus?.unfocus();
    await tester.pumpAndSettle();
    for (final tab in ['Log', 'Client']) {
      await tester.tap(find.text(tab));
      await tester.pumpAndSettle();
    }
    expect(tester.widget<TextField>(field).controller!.text, 'netnod');
    expect(find.text(first), findsOneWidget);
    expect(find.text(second), findsNothing);
    await tester.enterText(field, '');
    await tester.pump();
    expect(find.text(second), findsOneWidget);
    await tester.enterText(field, 'sWeDeN');
    await tester.pump();
    expect(state.filtered.value.single.hostname, first);
    await tester.enterText(field, '');
    state.favorites.toggle(second);
    expect(state.filtered.value.first.hostname, second);
    expect(state.selected.value!.hostname, first);
    state.favorites.toggle(first);
    expect(state.filtered.value.map((e) => e.hostname), [first, second]);
  });
}
