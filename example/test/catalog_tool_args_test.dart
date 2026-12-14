// Routing coverage for `loadAndProbeCatalog`, the stage both catalog
// tools share between flag parsing and their own output.
//
// The trust flags only reach a handshake if this function turns them
// into a client and forwards that client — plus `requiredBackend` — to
// `probeAll`. Dropping either argument leaves the tools silently on the
// permissive process-wide default path, which no per-unit test of
// `trustPolicyPairingError` or `probeHost` would notice.
//
// The counting bridge deals in the FFI DTOs `NtsRustLibApi` is defined
// over, the same way `lib/src/mock_api.dart` does.
// ignore_for_file: implementation_imports, invalid_use_of_internal_member

import 'dart:io';
import 'dart:math' show Random;
import 'dart:typed_data';

import 'package:args/args.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:nts/nts.dart' as nts show CryptoPolicy, TrustBackend, TrustMode;
import 'package:nts/src/ffi/api/nts.dart'
    as ffi
    show
        CryptoPolicy,
        NtsClient,
        NtsServerSpec,
        NtsTimeSample,
        TrustMode,
        TrustMode_BundledOnly,
        TrustMode_Custom,
        VerificationTime;
import 'package:nts/src/ffi/frb_generated.dart' show NtsRustLib;
import 'package:nts_example/src/cli/catalog_tool_args.dart';
import 'package:nts_example/src/health/server_health.dart';
import 'package:nts_example/src/mock_api.dart';
import 'package:nts_example/src/state/nts_format.dart'
    show registerCustomRootsForWipe, wipeRegisteredCustomRoots;

/// [MockNtsApi] that records which of the two dispatch paths a run took
/// and, for the per-client one, the mode the client was minted with.
class _CountingApi extends MockNtsApi {
  // Seeded so the mock's synthetic-failure and hybrid-fallback dice are
  // fixed for the run rather than flaking one probe in a few hundred.
  _CountingApi() : super(random: Random(20260809));

  int singletonQueries = 0;
  int clientQueries = 0;
  final List<ffi.TrustMode> mintedModes = [];
  final List<ffi.CryptoPolicy> mintedCryptoPolicies = [];

  /// Snapshot of the bytes a `TrustMode.custom` arrived with. Taken at
  /// mint time because `NtsClient` wipes its own FFI-side copy in a
  /// `finally`, so the retained mode reads as zeros afterwards.
  final List<List<int>> mintedCustomRoots = [];

  @override
  Future<ffi.NtsTimeSample> crateApiNtsNtsQuery({
    required ffi.NtsServerSpec spec,
    required int timeoutMs,
    required int dnsConcurrencyCap,
    ffi.VerificationTime? verificationTime,
  }) {
    singletonQueries++;
    return super.crateApiNtsNtsQuery(
      spec: spec,
      timeoutMs: timeoutMs,
      dnsConcurrencyCap: dnsConcurrencyCap,
      verificationTime: verificationTime,
    );
  }

  @override
  ffi.NtsClient crateApiNtsNtsClientWithTrustMode({
    required ffi.TrustMode trustMode,
  }) {
    mintedModes.add(trustMode);
    if (trustMode is ffi.TrustMode_Custom) {
      mintedCustomRoots.add(List<int>.of(trustMode.field0));
    }
    return super.crateApiNtsNtsClientWithTrustMode(trustMode: trustMode);
  }

  @override
  ffi.NtsClient crateApiNtsNtsClientWithPolicy({
    required ffi.TrustMode trustMode,
    required ffi.CryptoPolicy cryptoPolicy,
  }) {
    mintedModes.add(trustMode);
    mintedCryptoPolicies.add(cryptoPolicy);
    if (trustMode is ffi.TrustMode_Custom) {
      mintedCustomRoots.add(List<int>.of(trustMode.field0));
    }
    return super.crateApiNtsNtsClientWithPolicy(
      trustMode: trustMode,
      cryptoPolicy: cryptoPolicy,
    );
  }

  @override
  Future<ffi.NtsTimeSample> crateApiNtsNtsClientQuery({
    required ffi.NtsClient that,
    required ffi.NtsServerSpec spec,
    required int timeoutMs,
    required int dnsConcurrencyCap,
    ffi.VerificationTime? verificationTime,
  }) {
    clientQueries++;
    return super.crateApiNtsNtsClientQuery(
      that: that,
      spec: spec,
      timeoutMs: timeoutMs,
      dnsConcurrencyCap: dnsConcurrencyCap,
      verificationTime: verificationTime,
    );
  }
}

bool _nonEmpty(String segment) => segment.isNotEmpty;

void main() {
  for (final tool in ['nts_cli', 'nts_health', 'nts_manifest']) {
    test('$tool checks timeout and effective caps before probing', () async {
      const max = 4294967295;
      final dir = Directory.systemTemp.createTempSync('probe-bounds-');
      addTearDown(() => dir.deleteSync(recursive: true));
      final input = File('${dir.path}/servers.yml')
        ..writeAsStringSync('servers:\n  - hostname: one.example\n');
      final output = File('${dir.path}/manifest.json');
      final catalog = tool != 'nts_cli';
      Future<ProcessResult> run(List<String> options) => Process.run('dart', [
        'bin/$tool.dart',
        '--mock',
        // Use the deterministic client, not the random singleton failures.
        '--trust-mode=bundled-only',
        ...options,
        if (catalog) '--samples=1',
        if (tool == 'nts_manifest') '--output=${output.path}',
        if (!catalog) '--json',
        catalog ? input.path : 'one.example',
      ]);

      // The catalog runner starts at most one worker per input row.
      final valid = await run([
        '--timeout=$max',
        '--dns-cap=$max',
        if (catalog) '--concurrency=$max',
      ]);
      expect(valid.exitCode, 0, reason: valid.stderr as String);
      if (catalog) {
        expect(valid.stderr, contains('[1/1] one.example: healthy'));
      } else {
        expect(valid.stdout, contains('success'));
      }
      for (final flag in ['timeout', 'dns-cap', if (catalog) 'concurrency']) {
        output.writeAsStringSync('untouched');
        final invalid = await run([
          '--$flag=${max + 1}',
          // A DNS override cannot repair an oversized bridge cap.
          if (flag == 'concurrency') '--dns-cap=1',
        ]);
        expect(invalid.exitCode, 64, reason: '$tool --$flag');
        expect(invalid.stdout, isEmpty);
        expect(invalid.stderr, startsWith('argument error: --$flag'));
        expect(invalid.stderr, isNot(contains('one.example')));
        expect(output.readAsStringSync(), 'untouched');
      }
    });
  }

  group('loadAndProbeCatalog — trust-flag routing', () {
    // The bridge refuses a second `initMock`, so one instance serves
    // the whole group; `initBridge(useMock: true)` sees it installed
    // and reuses it.
    final api = _CountingApi();
    setUpAll(() => NtsRustLib.initMock(api: api));

    late Directory dir;
    late String path;

    setUp(() {
      dir = Directory.systemTemp.createTempSync('nts_catalog_tool_args_test');
      path = '${dir.path}/servers.yml';
      File(path).writeAsStringSync(
        'servers:\n'
        '  - hostname: h.example\n'
        '    stratum: 1\n'
        '    location: Test\n'
        '    owner: Test\n'
        '    vm: false\n',
      );
      api.singletonQueries = 0;
      api.clientQueries = 0;
      api.mintedModes.clear();
      api.mintedCustomRoots.clear();
    });

    tearDown(() => dir.deleteSync(recursive: true));

    CommonProbeArgs args({
      nts.TrustMode trustMode = nts.TrustMode.platformWithFallback,
      nts.TrustBackend? requiredBackend,
    }) => CommonProbeArgs(
      port: 4460,
      timeoutMs: 1000,
      samples: 1,
      concurrency: 1,
      offsetThresholdMs: 1000,
      dnsCap: 1,
      useMock: true,
      libraryPath: null,
      path: path,
      trustMode: trustMode,
      requiredBackend: requiredBackend,
    );

    test('default mode routes through the process-wide default client', () {
      // Minting a client for the default policy would give every
      // pre-existing invocation a lifecycle it never had.
      return loadAndProbeCatalog(args()).then((outcome) {
        expect(api.mintedModes, isEmpty);
        expect(api.clientQueries, 0);
        expect(api.singletonQueries, 1);
        expect(outcome.report.single.verdict, HealthVerdict.healthy);
      });
    });

    test('a non-default mode mints one client and probes through it', () async {
      final outcome = await loadAndProbeCatalog(
        args(trustMode: nts.TrustMode.bundledOnly),
      );
      expect(api.mintedModes, hasLength(1));
      expect(api.mintedModes.single, isA<ffi.TrustMode_BundledOnly>());
      expect(api.clientQueries, 1);
      expect(api.singletonQueries, 0);
      expect(outcome.report.single.verdict, HealthVerdict.healthy);
    });

    test(
      '--custom-roots reaches the FFI mode and the buffer is wiped',
      () async {
        // The other cases construct `CommonProbeArgs` directly, which
        // cannot supply roots, so this one starts at the parser: it is the
        // only coverage of the roots-file read, of the bytes arriving at
        // the FFI boundary as `TrustMode.custom`, and of the caller-side
        // buffer being cleared once the client has copied them.
        final rootsPath = '${dir.path}/roots.pem';
        // Structurally one DER certificate (a 62-byte SEQUENCE): the
        // parser now refuses a roots file that is not, and this test is
        // about where the bytes go, not what they say.
        final rootsBytes = <int>[
          0x30,
          62,
          ...List<int>.generate(62, (i) => i + 1),
        ];
        File(rootsPath).writeAsBytesSync(rootsBytes);

        final parser = ArgParser();
        addCommonProbeOptions(parser);
        addBridgeAndHelpFlags(parser);
        final parsed = parseCommonProbeArgs(
          parser.parse([
            '--mock',
            '--trust-mode',
            'custom',
            '--custom-roots',
            rootsPath,
            '-c',
            '1',
            '-n',
            '1',
            path,
          ]),
          usage: parser.usage,
        );
        expect(parsed.customRoots, rootsBytes);

        final outcome = await loadAndProbeCatalog(parsed);

        expect(api.mintedModes.single, isA<ffi.TrustMode_Custom>());
        expect(api.mintedCustomRoots.single, rootsBytes);
        expect(api.clientQueries, 1);
        expect(api.singletonQueries, 0);
        expect(outcome.report.single.verdict, HealthVerdict.healthy);

        // Same buffer reachable two ways; both must read as zeros.
        expect(parsed.customRoots, everyElement(0));
        expect(outcome.args.customRoots, everyElement(0));
      },
    );

    test('the success-path wipe spares a concurrent call\'s roots', () async {
      // `loadAndProbeCatalog` suspends at `await initBridge`, so a
      // second custom-policy call can register before the first
      // resumes. The first call's wipe must clear only its own buffer;
      // clearing the registry wholesale would hand the second call an
      // all-zero bundle at its constructor.
      final rootsPath = '${dir.path}/concurrent.pem';
      final mine = <int>[0x30, 30, ...List<int>.generate(30, (i) => i + 1)];
      File(rootsPath).writeAsBytesSync(mine);

      final parser = ArgParser();
      addCommonProbeOptions(parser);
      addBridgeAndHelpFlags(parser);
      final parsed = parseCommonProbeArgs(
        parser.parse([
          '--mock',
          '--trust-mode',
          'custom',
          '--custom-roots',
          rootsPath,
          '-c',
          '1',
          '-n',
          '1',
          path,
        ]),
        usage: parser.usage,
      );

      // Stands in for the in-flight second call: registered, not yet
      // consumed by a constructor.
      final theirs = Uint8List.fromList([9, 9, 9, 9]);
      registerCustomRootsForWipe(theirs);
      addTearDown(wipeRegisteredCustomRoots);

      await loadAndProbeCatalog(parsed);

      expect(parsed.customRoots, everyElement(0));
      expect(theirs, [9, 9, 9, 9]);
    });

    test('requiredBackend reaches the probe and can fail the host', () async {
      // A bundled-only client authenticates on webpki-roots under the
      // mock, so demanding `platform` must fail the host. Dropping the
      // argument would report `healthy` instead.
      final outcome = await loadAndProbeCatalog(
        args(
          trustMode: nts.TrustMode.bundledOnly,
          requiredBackend: nts.TrustBackend.platform,
        ),
      );
      final health = outcome.report.single;
      expect(health.verdict, HealthVerdict.nonConforming);
      expect(health.isDropCandidate, isTrue);
      expect(health.dominantErrorType, 'ke:TrustBackendMismatch');
      // The mismatch is caught on the warm, so no sample is dispatched.
      expect(api.clientQueries, 0);
    });

    test('--require-trust-backend reaches the probe from the parser', () async {
      // The case above injects `requiredBackend` into `CommonProbeArgs`
      // directly, so it would still pass if the flag were dropped in
      // `parseCommonProbeArgs`. This one starts at the parser and
      // drives both outcomes, so neither a dropped flag (both healthy)
      // nor a hardcoded assertion (both mismatching) survives.
      Future<ServerHealth> run(String backend) async {
        final parser = ArgParser();
        addCommonProbeOptions(parser);
        addBridgeAndHelpFlags(parser);
        final outcome = await loadAndProbeCatalog(
          parseCommonProbeArgs(
            parser.parse([
              '--mock',
              '--trust-mode',
              'bundled-only',
              '--require-trust-backend',
              backend,
              '-c',
              '1',
              '-n',
              '1',
              path,
            ]),
            usage: parser.usage,
          ),
        );
        return outcome.report.single;
      }

      // A bundled-only client resolves webpki-roots under the mock.
      expect((await run('webpki-roots')).verdict, HealthVerdict.healthy);

      final mismatched = await run('platform');
      expect(mismatched.verdict, HealthVerdict.nonConforming);
      expect(mismatched.dominantErrorType, 'ke:TrustBackendMismatch');
    });

    test('--crypto-policy strict-post-quantum mints a strict client and '
        'enforces PQ on the catalog probe', () async {
      final pqYaml = File('${dir.path}/pq.yml')
        ..writeAsStringSync(
          'servers:\n'
          '  - hostname: TIME.XARGS.ORG\n'
          '    location: US\n'
          '    owner: Michael Driscoll\n'
          '  - hostname: time.cloudflare.com\n'
          '    location: All\n'
          '    owner: Cloudflare\n',
        );
      final parser = ArgParser();
      addCommonProbeOptions(parser);
      addBridgeAndHelpFlags(parser);
      final parsed = parseCommonProbeArgs(
        parser.parse([
          '--mock',
          '--crypto-policy',
          'strict-post-quantum',
          '-c',
          '1',
          '-n',
          '1',
          pqYaml.path,
        ]),
        usage: parser.usage,
      );
      expect(parsed.cryptoPolicy, nts.CryptoPolicy.strictPostQuantum);

      final outcome = await loadAndProbeCatalog(parsed);
      expect(api.singletonQueries, 0);
      expect(api.mintedCryptoPolicies, [ffi.CryptoPolicy.strictPostQuantum]);

      final byHost = {for (final h in outcome.report) h.hostname: h};
      // Mixed-case DNS name matches case-insensitively while preserving spec.
      expect(byHost['TIME.XARGS.ORG']!.verdict, HealthVerdict.healthy);
      expect(byHost['TIME.XARGS.ORG']!.aeadId, 17);
      expect(byHost['TIME.XARGS.ORG']!.tlsKeyExchangeGroup, 0x11ec);
      expect(byHost['time.cloudflare.com']!.verdict, HealthVerdict.notReplying);
    });
  });

  group('replaceFileAtomically', () {
    late Directory dir;
    late File catalog;
    const catalogText = 'servers: []\n';
    const manifest = '{"regions": {}}\n';

    setUp(() {
      dir = Directory.systemTemp.createTempSync('replace-file-');
      addTearDown(() => dir.deleteSync(recursive: true));
      catalog = File('${dir.path}/catalog.yml')..writeAsStringSync(catalogText);
    });

    List<String> names() =>
        dir
            .listSync()
            .map((e) => e.uri.pathSegments.lastWhere(_nonEmpty))
            .toList()
          ..sort();

    test('creates and replaces a file, leaving no staging litter', () {
      // Spaces and a percent sign must survive the uri-based basename.
      final out = '${dir.path}/out %41 file.json';
      replaceFileAtomically(out, 'first');
      expect(File(out).readAsStringSync(), 'first');
      replaceFileAtomically(out, manifest);
      expect(File(out).readAsStringSync(), manifest);
      expect(names(), ['catalog.yml', 'out %41 file.json']);
    });

    test('replaces a symlink at the destination instead of following it', () {
      final link = Link('${dir.path}/alias')..createSync(catalog.path);
      replaceFileAtomically(link.path, manifest, protectedPath: catalog.path);
      expect(catalog.readAsStringSync(), catalogText);
      expect(FileSystemEntity.isLinkSync(link.path), isFalse);
      expect(File(link.path).readAsStringSync(), manifest);
      expect(names(), ['alias', 'catalog.yml']);
    }, skip: Platform.isWindows);

    test('replaces a dangling symlink without creating its target', () {
      final target = '${dir.path}/never-created.json';
      final link = Link('${dir.path}/alias')..createSync(target);
      replaceFileAtomically(link.path, manifest);
      expect(File(target).existsSync(), isFalse);
      expect(File(link.path).readAsStringSync(), manifest);
    }, skip: Platform.isWindows);

    test('replaces a hard link without writing through it', () async {
      final hard = '${dir.path}/hard';
      expect((await Process.run('ln', [catalog.path, hard])).exitCode, 0);
      replaceFileAtomically(hard, manifest, protectedPath: catalog.path);
      expect(catalog.readAsStringSync(), catalogText);
      expect(File(hard).readAsStringSync(), manifest);
      expect(names(), ['catalog.yml', 'hard']);
    }, skip: Platform.isWindows);

    test('refuses the protected file reached through a directory link', () {
      final sub = Directory('${dir.path}/sub')..createSync();
      final through = Link('${dir.path}/through')..createSync(dir.path);
      for (final path in [
        catalog.path,
        '${sub.path}/../catalog.yml',
        '${through.path}/catalog.yml',
      ]) {
        expect(
          () => replaceFileAtomically(
            path,
            manifest,
            protectedPath: catalog.path,
          ),
          throwsA(isA<FileSystemException>()),
          reason: path,
        );
      }
      expect(catalog.readAsStringSync(), catalogText);
      expect(names(), ['catalog.yml', 'sub', 'through']);
    }, skip: Platform.isWindows);

    test('replaces a hard link entry in another directory', () async {
      final sub = Directory('${dir.path}/sub')..createSync();
      final hard = '${sub.path}/catalog.yml';
      expect((await Process.run('ln', [catalog.path, hard])).exitCode, 0);
      replaceFileAtomically(hard, manifest, protectedPath: catalog.path);
      expect(catalog.readAsStringSync(), catalogText);
      expect(File(hard).readAsStringSync(), manifest);
    }, skip: Platform.isWindows);

    test('decides a differently cased spelling by the filesystem', () {
      // `CATALOG.YML` is the catalog's own entry where the filesystem
      // ignores case, and a different file where it does not.
      final probe = File('${dir.path}/Probe.tmp')..writeAsStringSync('');
      final folds = File('${dir.path}/PROBE.TMP').existsSync();
      probe.deleteSync();
      final alias = '${dir.path}/CATALOG.YML';
      if (folds) {
        expect(
          () => replaceFileAtomically(
            alias,
            manifest,
            protectedPath: catalog.path,
          ),
          throwsA(isA<FileSystemException>()),
        );
        expect(names(), ['catalog.yml']);
      } else {
        replaceFileAtomically(alias, manifest, protectedPath: catalog.path);
        expect(File(alias).readAsStringSync(), manifest);
        expect(names(), ['CATALOG.YML', 'catalog.yml']);
      }
      expect(catalog.readAsStringSync(), catalogText);
    });

    test('keeps a symlinked input and the file behind it', () {
      // The input is itself a symlink. The destination is reached through
      // a directory link, as after a re-pointed output directory.
      final sub = Directory('${dir.path}/sub')..createSync();
      final input = Link('${sub.path}/input.yml')..createSync(catalog.path);
      final through = Link('${dir.path}/through')..createSync(sub.path);
      for (final path in [
        input.path,
        '${through.path}/input.yml',
        '${sub.path}/../sub/input.yml',
        catalog.path,
      ]) {
        expect(
          () =>
              replaceFileAtomically(path, manifest, protectedPath: input.path),
          throwsA(isA<FileSystemException>()),
          reason: path,
        );
      }
      expect(FileSystemEntity.isLinkSync(input.path), isTrue);
      expect(input.targetSync(), catalog.path);
      expect(catalog.readAsStringSync(), catalogText);
      expect(sub.listSync().map((e) => e.path), [input.path]);
    }, skip: Platform.isWindows);

    test('names one entry across spellings of one directory', () async {
      final sub = Directory('${dir.path}/sub')..createSync();
      final hard = '${dir.path}/hard';
      expect((await Process.run('ln', [catalog.path, hard])).exitCode, 0);
      final inOther = '${sub.path}/catalog.yml';
      expect((await Process.run('ln', [catalog.path, inOther])).exitCode, 0);
      DirectoryEntry entry(String d, String n) => (dir: d, name: n);
      final plain = entry(dir.path, 'catalog.yml');

      // The same directory reached by a different string, equal names:
      // one entry, so replacing it would replace the catalog itself.
      expect(
        isSameDirectoryEntry(entry('${sub.path}/..', 'catalog.yml'), plain),
        isTrue,
      );
      expect(isSameDirectoryEntry(plain, plain), isTrue);
      // Another hard link, in this directory or another, is its own entry.
      expect(
        isSameDirectoryEntry(entry('${sub.path}/..', 'hard'), plain),
        isFalse,
      );
      expect(
        isSameDirectoryEntry(entry(sub.path, 'catalog.yml'), plain),
        isFalse,
      );
      // A name that does not exist cannot be an existing entry.
      expect(isSameDirectoryEntry(entry(dir.path, 'absent'), plain), isFalse);
    }, skip: Platform.isWindows);

    test('keeps a backslash in a POSIX file name', () {
      final out = '${dir.path}/back\\slash.json';
      replaceFileAtomically(out, manifest);
      expect(File(out).readAsStringSync(), manifest);
      expect(names(), ['back\\slash.json', 'catalog.yml']);
    }, skip: Platform.isWindows);

    test('a failed replacement keeps the destination and cleans up', () {
      final asDir = Directory('${dir.path}/taken')..createSync();
      File('${asDir.path}/keep').writeAsStringSync('keep');
      expect(
        () => replaceFileAtomically(asDir.path, manifest),
        throwsA(isA<FileSystemException>()),
      );
      expect(File('${asDir.path}/keep').readAsStringSync(), 'keep');
      expect(
        () => replaceFileAtomically('${dir.path}/missing/out.json', manifest),
        throwsA(isA<FileSystemException>()),
      );
      for (final bad in ['${dir.path}/', '${dir.path}/..', '${dir.path}/.']) {
        expect(
          () => replaceFileAtomically(bad, manifest),
          throwsA(isA<FileSystemException>()),
          reason: bad,
        );
      }
      expect(names(), ['catalog.yml', 'taken']);
    });
  });
}
