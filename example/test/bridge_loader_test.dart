// Coverage for the CLI bridge loader: the dylib freshness check, and
// the disposition a `--mock` run reaches for the bridge state it
// finds. The tools that use it run under plain `dart run`, outside the
// Native Assets pipeline, so nothing else keeps the loaded library in
// step with `rust/src/**`.
//
// The disposition group tests `bridgeDisposition` rather than
// `initBridge`, because the conflict arm of the latter ends in `exit`,
// which an in-process test cannot observe. The `initBridge` case below
// covers the one arm that returns: an installed mock being reused. Its
// native counterpart awaits `NtsBridge.ensureInitialized()` so a
// retained initialization failure is not reported as success, and that
// arm is out of reach here too — reaching it needs a native bridge in
// this process, and its failure path also ends in `exit`.
//
// That case reads the installed api to prove nothing was replaced,
// which means naming the internal entrypoint.
// ignore_for_file: implementation_imports, invalid_use_of_internal_member

import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
// ignore: depend_on_referenced_packages
import 'package:nts/nts.dart' show NtsBridgeState;
// ignore: depend_on_referenced_packages
import 'package:nts/src/ffi/frb_generated.dart' show NtsRustLib;

import 'package:nts_example/src/cli/bridge_loader.dart'
    show
        BridgeDisposition,
        bridgeDisposition,
        dylibStalenessWarning,
        initBridge;
import 'package:nts_example/src/mock_api.dart' show MockNtsApi;

import '../bin/nts_cli.dart' show CliOutput;

/// Build a throwaway crate layout — `<root>/src/lib.rs`,
/// `<root>/Cargo.toml`, `<root>/target/release/libnts_rust.dylib` —
/// and return the dylib path. Timestamps are set explicitly so the
/// comparison under test does not depend on write ordering.
String _fixture(
  Directory root, {
  required DateTime dylib,
  required DateTime source,
}) {
  final release = Directory('${root.path}/target/release')
    ..createSync(recursive: true);
  final src = Directory('${root.path}/src')..createSync(recursive: true);

  final cargo = File('${root.path}/Cargo.toml')..writeAsStringSync('[package]');
  cargo.setLastModifiedSync(source);
  final lib = File('${src.path}/lib.rs')..writeAsStringSync('// lib');
  lib.setLastModifiedSync(source);

  final path = '${release.path}/libnts_rust.dylib';
  File(path)
    ..writeAsBytesSync(const [0])
    ..setLastModifiedSync(dylib);
  return path;
}

/// Records what a [CliOutput] writes. Only `writeln` is used by the sink.
class _CapturedStdout implements Stdout {
  final lines = <String>[];

  @override
  void writeln([Object? object = '']) => lines.add('$object');

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

/// Run [body] with `stdout` and `stderr` replaced by capturing sinks.
({List<String> out, List<String> err}) _capture(void Function() body) {
  final out = _CapturedStdout();
  final err = _CapturedStdout();
  IOOverrides.runZoned(body, stdout: () => out, stderr: () => err);
  return (out: out.lines, err: err.lines);
}

void main() {
  group('dylibStalenessWarning', () {
    late Directory root;

    setUp(() {
      root = Directory.systemTemp.createTempSync('nts_bridge_loader_test');
    });

    tearDown(() => root.deleteSync(recursive: true));

    test('returns null when the dylib is newer than every source', () {
      final path = _fixture(
        root,
        dylib: DateTime(2026, 7, 25, 12),
        source: DateTime(2026, 7, 20, 12),
      );
      expect(dylibStalenessWarning(path), isNull);
    });

    test('warns and names the newest source when the dylib is older', () {
      final path = _fixture(
        root,
        dylib: DateTime(2026, 7, 20, 12),
        source: DateTime(2026, 7, 25, 12),
      );
      // Push one source past the rest so the "newest" claim is
      // testable; with equal mtimes the first match legitimately wins.
      File('${root.path}/src/lib.rs')
          .setLastModifiedSync(DateTime(2026, 7, 26, 12));
      final warning = dylibStalenessWarning(path);
      expect(warning, isNotNull);
      expect(warning, contains('warning:'));
      expect(warning, contains(path));
      expect(warning, contains('cargo build --release'));
      expect(warning, contains('lib.rs'));
      // The rebuild instruction names the crate the dylib actually
      // came from, not a hard-coded `rust/` — a `--library <path>`
      // can point at a different crate entirely.
      expect(warning, contains(root.path));
    });

    test('detects a stale dylib from a nested source file', () {
      final path = _fixture(
        root,
        dylib: DateTime(2026, 7, 25, 12),
        source: DateTime(2026, 7, 20, 12),
      );
      final nested = Directory('${root.path}/src/api')
        ..createSync(recursive: true);
      File('${nested.path}/nts.rs')
        ..writeAsStringSync('// api')
        ..setLastModifiedSync(DateTime(2026, 7, 26, 12));
      expect(dylibStalenessWarning(path), contains('nts.rs'));
    });

    test('detects a stale dylib from Cargo.toml alone', () {
      final path = _fixture(
        root,
        dylib: DateTime(2026, 7, 25, 12),
        source: DateTime(2026, 7, 20, 12),
      );
      File('${root.path}/Cargo.toml')
          .setLastModifiedSync(DateTime(2026, 7, 26, 12));
      expect(dylibStalenessWarning(path), contains('Cargo.toml'));
    });

    test('stays quiet when the dylib sits outside a crate tree', () {
      // A `--library <path>` pointing at a prebuilt binary has no
      // sibling sources to compare against; that is not an error.
      final loose = File('${root.path}/libnts_rust.dylib')
        ..writeAsBytesSync(const [0]);
      expect(dylibStalenessWarning(loose.path), isNull);
    });

    test('stays quiet when src/ exists but Cargo.toml does not', () {
      // A `<root>/src` without a manifest is some other project's
      // layout, not a crate this dylib could have come from, so the
      // rebuild instruction would name the wrong directory.
      final path = _fixture(
        root,
        dylib: DateTime(2026, 7, 20, 12),
        source: DateTime(2026, 7, 25, 12),
      );
      File('${root.path}/Cargo.toml').deleteSync();
      expect(dylibStalenessWarning(path), isNull);
    });

    test('stays quiet when the dylib itself is missing', () {
      _fixture(
        root,
        dylib: DateTime(2026, 7, 25, 12),
        source: DateTime(2026, 7, 20, 12),
      );
      final absent = '${root.path}/target/release/absent.dylib';
      expect(dylibStalenessWarning(absent), isNull);
    });
  });

  group('nts_cli event streams', () {
    List<Map<String, dynamic>> decode(String stream) => const LineSplitter()
        .convert(stream)
        .map(jsonDecode)
        .cast<Map<String, dynamic>>()
        .toList();

    for (final (key, other, time) in [
      (
        'verification_time',
        'min_verification_time',
        '2002-01-01T00:00:00.000Z',
      ),
      (
        'min_verification_time',
        'verification_time',
        '2099-01-01T00:00:00.000Z',
      ),
    ]) {
      test(
        'simulated $key marks both streams, including failures and stats',
        () async {
          final result = await Process.run('dart', [
            'bin/nts_cli.dart',
            '--mock',
            '--warm',
            '--json',
            '--exit-on-error',
            '--crypto-policy=strict-post-quantum',
            '--trust-mode=bundled-only',
            '--${key.replaceAll('_', '-')}=$time',
            'time.xargs.org',
            'time.cloudflare.com',
          ]);
          expect(result.exitCode, 1);
          final info = decode(result.stdout as String);
          final errors = decode(result.stderr as String);
          expect(info.map((e) => e['event']), [
            'start',
            'start',
            'success',
            'dns_pool_stats',
          ]);
          expect(
            info.where((e) => e['event'] == 'success').single['host'],
            'time.xargs.org',
          );
          expect(errors.single['event'], 'error');
          expect(errors.single['host'], 'time.cloudflare.com');
          expect(errors.single['error_type'], 'KeProtocol');
          expect(errors.single['message'], contains('HandshakeFailure'));
          for (final event in [...info, ...errors]) {
            expect(event['simulated'], isTrue);
            expect(event[key], time);
            expect(event, isNot(contains(other)));
          }
        },
      );
    }

    test(
      'legacy clock successes are simulated and have no KE warning list',
      () async {
        final result = await Process.run('dart', [
          'bin/nts_cli.dart',
          '--mock',
          '--json',
          '--clock-mode=legacy',
          '--trust-mode=bundled-only',
          'clock.example',
        ]);
        expect(result.exitCode, 0);
        final info = decode(result.stdout as String);
        expect(info, everyElement(containsPair('clock_mode', 'legacy')));
        expect(info, everyElement(containsPair('simulated', true)));
        final success = info.where((e) => e['event'] == 'success').single;
        expect(success['source'], 'nts_get_time');
        expect(success, isNot(contains('ke_warnings')));
      },
    );

    // Exercise the real bootstrap without touching a server. Flutter tests
    // build the host native asset; only age a disposable copy, never it.
    // The host here fails by construction, so this pins stream parsing
    // only; the warning's effect on the exit status is pinned by
    // 'nts_cli bridge warning accounting' below.
    final library = File(
      'build/native_assets/${Platform.operatingSystem}/libnts_rust.${Platform.isMacOS ? 'dylib' : 'so'}',
    );
    test(
      'stale but loadable native bridge keeps both streams parseable',
      () async {
        final root = Directory.systemTemp.createTempSync('nts-stale-');
        addTearDown(() => root.deleteSync(recursive: true));
        final path = _fixture(
          root,
          dylib: DateTime(2024),
          source: DateTime(2025),
        );
        library.copySync(path).setLastModifiedSync(DateTime(2024));
        Future<ProcessResult> run({required bool json}) => Process.run('dart', [
          'bin/nts_cli.dart',
          '--library=$path',
          if (json) '--json',
          '--warm',
          'a..b',
        ]);
        final result = await run(json: true);
        expect(result.exitCode, 0, reason: result.stderr as String);
        final events = [
          ...decode(result.stderr as String),
          ...decode(result.stdout as String),
        ];
        expect(events.map((e) => e['event']), [
          'bridge_warning',
          'error',
          'start',
          'dns_pool_stats',
        ]);
        expect(events.first['level'], 'WARN');
        expect(
          events.first['message'],
          contains('older than the Rust sources'),
        );
        expect(events[1]['error_type'], 'InvalidSpec');
        expect(events, everyElement(isNot(contains('simulated'))));
        final text = await run(json: false);
        expect(text.exitCode, 0);
        expect(text.stderr, startsWith('warning: $path is older'));
      },
      skip: !library.existsSync(),
    );
  });

  // `--exit-on-error` exits 1 only when `CliOutput.anyFailed` is set, so
  // this is the whole question of whether a stale library can fail a run.
  // It cannot be asked of a process: a native bridge cannot complete a
  // host offline, so every end-to-end stale run already has a failing
  // host, and exit status 1 there says nothing about the warning.
  group('nts_cli bridge warning accounting', () {
    const warning =
        'warning: /x/libnts_rust.dylib is older than the Rust '
        'sources';

    for (final json in [true, false]) {
      test(
        'a stale-library warning alone is no host failure (json: $json)',
        () {
          final output = CliOutput(json: json);
          final streams = _capture(() => output.bridgeWarning(warning));

          expect(output.anyFailed, isFalse);
          expect(streams.out, isEmpty);
          if (json) {
            final record =
                jsonDecode(streams.err.single) as Map<String, dynamic>;
            expect(record['event'], 'bridge_warning');
            expect(record['level'], 'WARN');
            expect(record['source'], 'nts_bridge');
            expect(record['message'], warning);
          } else {
            expect(streams.err, [warning]);
          }
        },
      );
    }

    test('warnings do not mask or undo a real host failure', () {
      final output = CliOutput(json: true);
      _capture(() {
        output.bridgeWarning(warning);
        output.note(
          level: 'WARN',
          source: 'nts_get_time',
          host: 'h.example',
          event: 'incomplete',
          text: 'incomplete',
          jsonPayload: const {},
        );
        output.bridgeWarning(warning);
      });
      expect(output.anyFailed, isTrue);
    });
  });

  group('bridgeDisposition', () {
    test('nothing installed -> fresh, either way', () {
      for (final useMock in [true, false]) {
        expect(
          bridgeDisposition(NtsBridgeState.uninitialized, useMock: useMock),
          BridgeDisposition.fresh,
        );
      }
    });

    test('the requested kind is already installed -> reuse', () {
      expect(
        bridgeDisposition(NtsBridgeState.mock, useMock: true),
        BridgeDisposition.reuse,
      );
      expect(
        bridgeDisposition(NtsBridgeState.native, useMock: false),
        BridgeDisposition.reuse,
      );
    });

    test('the other kind is installed -> conflict, either way', () {
      // The defect this guards: a bare "is it initialised" bool is
      // true for both, so a `--mock` run would have reused the native
      // bridge and issued real handshakes against real servers. The
      // inverse is just as wrong and quieter, because
      // `NtsBridge.ensureInitialized()` completes over an installed
      // mock: a native run would report success and then dispatch
      // every call to `MockNtsApi`.
      expect(
        bridgeDisposition(NtsBridgeState.native, useMock: true),
        BridgeDisposition.conflict,
      );
      expect(
        bridgeDisposition(NtsBridgeState.mock, useMock: false),
        BridgeDisposition.conflict,
      );
    });
  });

  group('initBridge', () {
    // Installed once for the group and never disposed, so this is the
    // only arm of the mock path it drives: the conflict arm exits, and
    // the fresh arm would consume the `initMock` slot this case needs.
    setUpAll(() => NtsRustLib.initMock(api: MockNtsApi()));

    test('reuses an installed mock instead of re-initialising', () async {
      final before = NtsRustLib.instance.api;
      await expectLater(
        initBridge(useMock: true, libraryPath: null),
        completes,
      );
      // A second `initMock` would throw a `StateError`; the installed
      // instance must also be the same one, not a replacement.
      expect(NtsRustLib.instance.api, same(before));
    });
  });
}
