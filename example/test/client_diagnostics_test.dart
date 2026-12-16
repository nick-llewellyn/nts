// Script delayed errors on the generated bridge interface.
// ignore_for_file: implementation_imports, invalid_use_of_internal_member

import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:nts/nts.dart';
import 'package:nts/src/ffi/api/nts.dart' as ffi;
import 'package:nts_example/src/data/server_entry.dart';
import 'package:nts_example/src/home_page.dart';
import 'package:nts_example/src/mock_api.dart';
import 'package:nts_example/src/state/app_state.dart';
import 'package:nts_example/src/state/favorites_store.dart';
import 'package:nts_example/src/state/log_buffer.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:nts_example/src/state/nts_controller.dart';

class _Api extends MockNtsApi {
  Completer<ffi.NtsTimeSample>? pending;

  @override
  Future<ffi.NtsTimeSample> crateApiNtsNtsClientQuery({
    required ffi.NtsClient that,
    required ffi.NtsServerSpec spec,
    required int timeoutMs,
    required int dnsConcurrencyCap,
    ffi.VerificationTime? verificationTime,
  }) =>
      pending?.future ??
      super.crateApiNtsNtsClientQuery(
        that: that,
        spec: spec,
        timeoutMs: timeoutMs,
        dnsConcurrencyCap: dnsConcurrencyCap,
        verificationTime: verificationTime,
      );
}

void main() {
  final api = _Api();
  setUpAll(() => NtsRustLib.initMock(api: api));
  tearDown(() => api.pending = null);
  Future<AppState> boot(
    WidgetTester tester, {
    bool fallback = false,
    bool native = false,
  }) async {
    SharedPreferences.setMockInitialValues({});
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1080, 1600);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    final state = AppState(
      bridgeMode: native ? 'real bridge' : 'mock',
      bridgeState: native ? NtsBridgeState.native : null,
      mockFallback: fallback,
      bridgeLoadError: fallback ? 'Load failed' : null,
      catalog: const [
        NtsServerEntry(
          hostname: 'time.xargs.org',
          location: 'US',
          owner: 'Example',
        ),
        NtsServerEntry(
          hostname: 'time.cloudflare.com',
          location: 'All',
          owner: 'Cloudflare',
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

  for (final mode in ['explicit mock', 'fallback', 'native-equivalent']) {
    testWidgets(
      '$mode PQ provenance follows the bridge, including under filtering',
      (tester) async {
        final native = mode == 'native-equivalent';
        final state = await boot(
          tester,
          native: native,
          fallback: mode == 'fallback',
        );
        Finder badge(String source) =>
            find.byTooltip('Post-quantum ML-KEM + 256-bit ($source)');
        expect(badge('catalog probe'), findsOneWidget);
        await tester.tap(find.text('NTS Query'));
        await tester.pump(const Duration(milliseconds: 200));
        await tester.pump();
        expect(state.observedPostQuantum.value['time.xargs.org'], isTrue);
        expect(find.textContaining('Post-quantum negotiated'), findsOneWidget);
        expect(
          find.textContaining('Post-quantum negotiated (simulated)'),
          native ? findsNothing : findsOneWidget,
        );
        final source = native ? 'verified live' : 'simulated';
        final chip = find.widgetWithText(FilterChip, 'PQ');
        expect(
          tester.widget<FilterChip>(chip).tooltip,
          native
              ? 'PQ: catalog and live observations'
              : 'PQ: catalog and simulated observations',
        );
        await tester.tap(chip);
        await tester.pump();
        expect(badge(source), findsOneWidget);
        expect(
          find.bySemanticsLabel(
            RegExp(RegExp.escape('Post-quantum supported ($source)')),
          ),
          findsOneWidget,
        );
        if (!native) expect(badge('verified live'), findsNothing);
        expect(find.text('time.cloudflare.com'), findsNothing);
      },
    );
  }

  for (final known in [true, false]) {
    testWidgets(
      'superseded typed error in GUI and export, known backend: $known',
      (tester) async {
        final state = await boot(tester);
        final result = api.pending = Completer<ffi.NtsTimeSample>();
        await tester.tap(find.text('NTS Query'));
        await tester.pump();
        state.trustMode.value = TrustMode.bundledOnly;
        api.pending = null;
        await tester.pump();
        await tester.tap(find.text('NTS Query'));
        await tester.pump(const Duration(milliseconds: 200));
        expect(state.lastHandshakeBackend.value, TrustBackend.webpkiRoots);
        result.completeError(
          ffi.NtsError.network(
            message: 'delayed failure',
            trustBackend: known ? ffi.TrustBackend.platform : null,
          ),
        );
        await tester.pumpAndSettle();
        final entry = state.log.entries.value.last;
        expect(entry.host, 'time.xargs.org');
        expect(entry.trustBackend, known ? TrustBackend.platform : isNull);
        expect(state.lastHandshakeBackend.value, TrustBackend.webpkiRoots);
        await tester.tap(find.text('Log'));
        await tester.pumpAndSettle();
        final screen = tester
            .widget<SelectableText>(find.byType(SelectableText))
            .textSpan!
            .toPlainText();
        for (final text in [
          screen.substring(screen.lastIndexOf('nts_query')),
          entry.formatForExport(),
        ]) {
          expect(text, contains('delayed failure'));
          expect(text, contains('client superseded'));
          expect(
            text,
            known
                ? contains('[backend=platform]')
                : isNot(contains('[backend=')),
          );
        }
      },
    );
  }

  testWidgets('comparison names the change that retired its client', (
    tester,
  ) async {
    final state = await boot(tester);
    state.clockMode.value = ClockMode.compare;
    await tester.pump();
    await tester.tap(find.text('Get Time'));
    await tester.pump();
    state.cryptoPolicy.value = CryptoPolicy.strictPostQuantum;
    state.trustMode.value = TrustMode.bundledOnly;
    await tester.pump(const Duration(seconds: 2));
    expect(
      state.log.entries.value.last.message,
      'Comparison abandoned — the crypto policy changed mid-run, so the two paths would not share a client; see the lines above',
    );
    expect(
      state.log.entries.value.where((e) => e.source == 'nts_get_time_strict'),
      isEmpty,
    );
  });
}
