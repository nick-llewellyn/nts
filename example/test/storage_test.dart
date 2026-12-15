import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:nts/nts.dart' show TrustMode;
import 'package:nts_example/src/state/app_state.dart';
import 'package:nts_example/src/state/favorites_store.dart';
import 'package:nts_example/src/state/log_buffer.dart';
import 'package:nts_example/src/widgets/custom_roots_panel.dart';
import 'package:nts_example/src/widgets/log_view.dart';
import 'package:shared_preferences/shared_preferences.dart';

class _FailingPrefs extends Fake implements SharedPreferences {
  _FailingPrefs(this.throws);
  final bool throws;

  @override
  List<String> getStringList(String key) => ['old.example'];

  @override
  Future<bool> setStringList(String key, List<String> value) async {
    if (throws) throw Exception('storage unavailable');
    return false;
  }
}

AppState _state(FavoritesStore favorites, NtsLogBuffer log) => AppState(
  bridgeMode: 'mock',
  bridgeLoadError: null,
  catalog: const [],
  favorites: favorites,
  log: log,
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => SharedPreferences.setMockInitialValues({}));
  for (final failure in ['unavailable', 'malformed', 'false', 'throws']) {
    testWidgets('favourites stay usable and visible in Log: $failure', (
      tester,
    ) async {
      final log = NtsLogBuffer();
      final readFailure = failure == 'unavailable' || failure == 'malformed';
      final store = await FavoritesStore.load(
        open: () async {
          if (failure == 'unavailable') throw Exception('startup');
          if (failure == 'malformed') {
            SharedPreferences.setMockInitialValues({
              'nts_example.favorites': 12,
            });
            return SharedPreferences.getInstance();
          }
          return _FailingPrefs(failure == 'throws');
        },
        onWarning: (message) => log.warn('favourites', message),
      );
      final state = _state(store, log);
      expect(store.contains('old.example'), !readFailure);
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(body: LogView(state: state)),
        ),
      );
      store.toggle('new.example');
      await tester.pumpAndSettle();
      expect(store.contains('new.example'), isTrue);
      expect(log.entries.value.single.source, 'favourites');
      expect(
        find.textContaining(
          readFailure ? 'session-only' : 'Could not save favourites',
        ),
        findsOneWidget,
      );
      expect(tester.takeException(), isNull);
      if (readFailure) {
        // The session-only fallback must leave unreadable preferences as
        // found, not overwrite them with its own pins. A toggle that did
        // persist would have stored a list by now.
        final prefs = await SharedPreferences.getInstance();
        expect(
          prefs.get('nts_example.favorites'),
          failure == 'malformed' ? 12 : isNull,
        );
      }
    });
  }

  for (final choice in ['file', 'paste', 'edit', 'clear', 'mode', 'dispose']) {
    for (final error in [false, true]) {
      testWidgets('$choice wins over pending file, late error: $error', (
        tester,
      ) async {
        final state = _state(await FavoritesStore.load(), NtsLogBuffer());
        state.trustMode.value = TrustMode.custom;
        final reads = <Completer<RootsFile?>>[];
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: CustomRootsPanel(
                state: state,
                readFile: () {
                  final read = Completer<RootsFile?>();
                  reads.add(read);
                  return read.future;
                },
              ),
            ),
          ),
        );
        final load = find.byKey(const Key('custom_roots_load_file_button'));
        final input = find.byKey(const Key('custom_roots_text_field'));
        // Apply is tested with the text already in the field, so its own
        // cancellation of the read is what is under test, not the edit
        // that `enterText` would otherwise make after the read started.
        if (choice == 'paste') await tester.enterText(input, 'new PEM');
        await tester.tap(load);
        await tester.pump();
        expect(reads, hasLength(1));
        switch (choice) {
          case 'file':
            await tester.tap(load);
            reads.last.complete((
              name: 'new.der',
              bytes: Uint8List.fromList([2]),
            ));
          case 'paste':
            await tester.tap(
              find.byKey(const Key('custom_roots_apply_button')),
            );
          case 'edit':
            await tester.enterText(input, 'new PEM');
          case 'clear':
            await tester.tap(
              find.byKey(const Key('custom_roots_clear_button')),
            );
          case 'mode':
            state.trustMode.value = TrustMode.platformOnly;
            state.trustMode.value = TrustMode.custom;
          case 'dispose':
            await tester.pumpWidget(const SizedBox.shrink());
        }
        await tester.pump();
        if (error) {
          reads.first.completeError(Exception('stale failure'));
        } else {
          reads.first.complete((
            name: 'old.der',
            bytes: Uint8List.fromList([1]),
          ));
        }
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
        expect(find.textContaining('stale failure'), findsNothing);
        if (choice == 'file') {
          expect(state.customRoots.value, [2]);
          expect(state.customRootsLabel.value, 'new.der');
        } else if (choice == 'paste') {
          expect(state.customRoots.value, 'new PEM'.codeUnits);
          expect(state.customRootsLabel.value, 'pasted PEM');
        } else {
          expect(state.customRoots.value, isNull);
          expect(state.customRootsLabel.value, isEmpty);
        }
      });
    }
  }
}
