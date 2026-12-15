// Unit coverage for the pure manifest builder (`manifest_builder.dart`)
// and the region mapping (`region.dart`).
//
// Requested in PR #193 review (NTS-59): the selection/mapping logic is
// exercised end-to-end by the `nts_manifest` CLI smoke run, but the
// operator-diversity tiebreak, the single-operator backfill, region
// bucketing, and the null-aware provenance block warrant focused,
// bridge-free tests so regressions surface without a network probe.

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:nts_example/src/data/server_catalog.dart';
import 'package:nts_example/src/data/server_entry.dart';
import 'package:nts_example/src/health/server_health.dart';
import 'package:nts_example/src/manifest/manifest_builder.dart';
import 'package:nts_example/src/manifest/region.dart';

import 'manifest_links.dart';

NtsServerEntry _entry(
  String host, {
  required String location,
  required String owner,
  String? ownerUrl,
  int? stratum,
  bool vm = false,
}) => NtsServerEntry(
  hostname: host,
  location: location,
  owner: owner,
  ownerUrl: ownerUrl,
  stratum: stratum,
  vm: vm,
);

ServerHealth _healthy(
  String host, {
  required int rtt,
  int stratum = 1,
  int aeadId = 15,
  int offset = 0,
}) => ServerHealth(
  hostname: host,
  verdict: HealthVerdict.healthy,
  reasons: const [],
  probes: 3,
  successes: 3,
  medianRttMicros: rtt,
  stratum: stratum,
  aeadId: aeadId,
  offsetMicros: offset,
);

ScoredServer _pair(String host, String owner, int rtt) =>
    (_entry(host, location: 'Germany', owner: owner), _healthy(host, rtt: rtt));

void main() {
  group('regionForLocation', () {
    test('maps known country names to their region', () {
      expect(regionForLocation('Germany'), kRegionEurope);
      expect(regionForLocation('US'), kRegionNorthAmerica);
      expect(regionForLocation('Brazil'), kRegionSouthAmerica);
      expect(regionForLocation('Japan'), kRegionAsia);
      expect(regionForLocation('All'), kRegionGlobal);
    });

    test('is case- and whitespace-insensitive', () {
      expect(regionForLocation('  germany  '), kRegionEurope);
      expect(regionForLocation('UNITED KINGDOM'), kRegionEurope);
    });

    test('unrecognised values fall back to Other', () {
      expect(regionForLocation('Atlantis'), kRegionOther);
      expect(regionForLocation('Distro'), kRegionOther);
      expect(regionForLocation(''), kRegionOther);
    });
  });

  group('selectForRegion', () {
    test('perRegion <= 0 selects nothing', () {
      expect(selectForRegion([_pair('a', 'A', 100)], 0), isEmpty);
      expect(selectForRegion([_pair('a', 'A', 100)], -1), isEmpty);
    });

    test('prefers operator diversity over raw RTT for the 2nd slot', () {
      final candidates = [
        _pair('a1', 'A', 100),
        _pair('a2', 'A', 200),
        _pair('b1', 'B', 250),
      ];
      final picked = selectForRegion(candidates, 2);
      expect(picked.map((p) => p.$1.hostname), ['a1', 'b1']);
    });

    test('backfills a single-operator region up to perRegion by RTT', () {
      final candidates = [
        _pair('a3', 'A', 300),
        _pair('a1', 'A', 100),
        _pair('a2', 'A', 200),
      ];
      final picked = selectForRegion(candidates, 3);
      expect(picked.map((p) => p.$1.hostname), ['a1', 'a2', 'a3']);
    });

    test('equal RTT breaks ties on hostname', () {
      final candidates = [_pair('zeta', 'A', 100), _pair('alpha', 'A', 100)];
      expect(selectForRegion(candidates, 1).single.$1.hostname, 'alpha');
    });
  });

  group('manifest CLI', () {
    late Directory dir;
    late File input;
    const yaml =
        'servers:\n'
        '  - {hostname: a.example, location: Germany}\n'
        '  - {hostname: b.example, location: US}\n';

    setUp(() {
      dir = Directory.systemTemp.createTempSync('manifest-');
      addTearDown(() => dir.deleteSync(recursive: true));
      input = File('${dir.path}/catalog.yml')..writeAsStringSync(yaml);
    });

    Future<ProcessResult> run(List<String> options) => Process.run('dart', [
      'bin/nts_manifest.dart',
      '--mock',
      // Avoid the singleton mock's random authentication failures.
      '--trust-mode=bundled-only',
      '--samples=1',
      ...options,
      input.path,
    ]);

    Future<void> expectRejectedAlias(String path) async {
      final result = await run(['-o', path]);
      expect(input.readAsBytesSync(), utf8.encode(yaml));
      expect(result.exitCode, 64, reason: '$path: ${result.stderr}');
      expect(
        result.stderr,
        contains('--output must not name the input catalog'),
      );
      expect(result.stderr, isNot(contains('[1/2]')));
      expect(File(path).readAsBytesSync(), utf8.encode(yaml));
    }

    test('refuses identical and equivalent outputs before probing', () async {
      Directory('${dir.path}/sub').createSync();
      await expectRejectedAlias(input.path);
      await expectRejectedAlias('${dir.path}/sub/../catalog.yml');
    });

    test('checks a case variant against the actual catalog entry', () async {
      final variant = File('${dir.path}/CATALOG.YML');
      if (variant.existsSync()) {
        await expectRejectedAlias(variant.path);
      } else {
        // On a case-sensitive volume this is an independent output.
        final result = await run(['-o', variant.path]);
        expect(result.exitCode, 0, reason: result.stderr as String);
        expect(
          (jsonDecode(variant.readAsStringSync()) as Map)['regions'],
          isMap,
        );
        expect(input.readAsBytesSync(), utf8.encode(yaml));
      }
    });

    test('refuses a hard link to the catalog before probing', () async {
      final hard = '${dir.path}/hard';
      createHardLink(input.path, hard);
      await expectRejectedAlias(hard);
    });

    test('refuses a symlink to the catalog before probing', () async {
      final link = Link('${dir.path}/alias')..createSync(input.path);
      await expectRejectedAlias(link.path);
      expect(FileSystemEntity.isLinkSync(link.path), isTrue);
    }, skip: skipSymlinks);

    test('replaces an output symlink without changing its target', () async {
      final other = File('${dir.path}/other')..writeAsStringSync('unrelated');
      final link = Link('${dir.path}/out.json')..createSync(other.path);
      final result = await run(['-o', link.path]);
      expect(result.exitCode, 0, reason: result.stderr as String);
      expect(FileSystemEntity.isLinkSync(link.path), isFalse);
      final json = jsonDecode(File(link.path).readAsStringSync()) as Map;
      expect(json['regions'], hasLength(2));
      expect(other.readAsStringSync(), 'unrelated');
      expect(input.readAsBytesSync(), utf8.encode(yaml));
      expect(dir.listSync().map((e) => e.uri).toSet(), {
        input.uri,
        other.uri,
        link.uri,
      });
    }, skip: skipSymlinks);

    test('refuses an alias created while probing and writes nothing', () async {
      // Aliases made after the first probe result, i.e. after the check
      // before probing, which only a check at write time can catch. One
      // host at a time stretches the run to a few seconds.
      final hosts = [
        for (var i = 0; i < 30; i++)
          '  - {hostname: h$i.example, location: Germany}',
      ];
      input.writeAsStringSync('servers:\n${hosts.join('\n')}\n');
      final original = input.readAsStringSync();
      for (final kind in ['symlink', 'hard']) {
        final alias = '${dir.path}/late-$kind';
        final process = await Process.start('dart', [
          'bin/nts_manifest.dart',
          '--mock',
          '--trust-mode=bundled-only',
          '--samples=1',
          '--concurrency=1',
          '-o',
          alias,
          input.path,
        ]);
        final probing = Completer<void>();
        final stderrDone = Completer<void>();
        final stderrText = StringBuffer();
        process.stderr
            .transform(utf8.decoder)
            .listen(
              (chunk) {
                stderrText.write(chunk);
                if (stderrText.toString().contains('[1/30]') &&
                    !probing.isCompleted) {
                  probing.complete();
                }
              },
              onDone: () {
                stderrDone.complete();
                if (!probing.isCompleted) probing.complete();
              },
            );
        final stdoutDone = process.stdout.drain<void>();
        await probing.future;
        if (kind == 'symlink') {
          Link(alias).createSync(input.path);
        } else {
          createHardLink(input.path, alias);
        }
        // The exit code can arrive before the last stderr events do.
        final exitCode = await process.exitCode;
        await Future.wait([stderrDone.future, stdoutDone]);
        expect(exitCode, 64, reason: stderrText.toString());
        expect(stderrText.toString(), contains('input catalog'));
        expect(input.readAsStringSync(), original);
        // Nothing was written through, or over, the alias.
        expect(File(alias).readAsStringSync(), original);
        expect(
          FileSystemEntity.isLinkSync(alias),
          kind == 'symlink',
          reason: kind,
        );
      }
      expect(dir.listSync().map((e) => e.uri).toSet(), {
        input.uri,
        File('${dir.path}/late-symlink').uri,
        File('${dir.path}/late-hard').uri,
      });
    }, skip: skipSymlinks);

    test(
      'exports the probed port in every region on stdout and disk',
      () async {
        final output = File('${dir.path}/out.json');
        for (final port in [4460, 4461]) {
          final result = await run([
            if (port != 4460) ...['--port=$port', '-o', output.path],
          ]);
          expect(result.exitCode, 0, reason: result.stderr as String);
          final json = port == 4460
              ? result.stdout as String
              : output.readAsStringSync();
          final regions = (jsonDecode(json) as Map)['regions'] as Map;
          expect(regions, hasLength(2));
          for (final servers in regions.values.cast<List>()) {
            expect(servers, isNotEmpty);
            expect(servers, everyElement(containsPair('port', port)));
          }
          expect(input.readAsStringSync(), yaml);
        }
      },
    );

    test('reports failed writes without a stack trace', () async {
      final result = await run(['-o', '${dir.path}/missing/out.json']);
      expect(result.exitCode, isNot(0));
      expect(result.stderr, contains('cannot write manifest'));
      expect(result.stderr, isNot(contains('Unhandled exception')));
      expect(input.readAsStringSync(), yaml);
    });

    test('stages the write and leaves nothing but the output behind', () async {
      final output = File('${dir.path}/out.json')..writeAsStringSync('old');
      final result = await run(['-o', output.path]);
      expect(result.exitCode, 0, reason: result.stderr as String);
      expect((jsonDecode(output.readAsStringSync()) as Map)['regions'], isMap);
      expect(input.readAsBytesSync(), utf8.encode(yaml));
      expect(dir.listSync().map((e) => e.uri).toSet(), {input.uri, output.uri});

      // A destination that cannot be replaced keeps its contents and
      // leaves no staging directory next to it.
      final taken = Directory('${dir.path}/taken')..createSync();
      File('${taken.path}/keep').writeAsStringSync('keep');
      final failed = await run(['-o', taken.path]);
      expect(failed.exitCode, 1);
      expect(failed.stderr, contains('cannot write manifest'));
      expect(File('${taken.path}/keep').readAsStringSync(), 'keep');
      expect(dir.listSync().map((e) => e.uri).toSet(), {
        input.uri,
        output.uri,
        taken.uri,
      });
    });
  });

  group('buildManifest', () {
    List<NtsServerEntry> catalog() => [
      _entry('de1', location: 'Germany', owner: 'OpA', ownerUrl: 'https://a'),
      _entry('de2', location: 'Germany', owner: 'OpB'),
      _entry('us1', location: 'US', owner: 'OpC'),
      _entry('down', location: 'US', owner: 'OpD'),
    ];

    List<ServerHealth> health() => [
      _healthy('de1', rtt: 100),
      _healthy('de2', rtt: 200),
      _healthy('us1', rtt: 150),
      ServerHealth(
        hostname: 'down',
        verdict: HealthVerdict.notReplying,
        reasons: const [],
        probes: 3,
        successes: 0,
      ),
    ];

    test('keeps only healthy hosts, grouped in region order', () {
      final m = buildManifest(catalog: catalog(), health: health());
      final regions = m['regions'] as Map<String, Object?>;
      expect(regions.keys, [kRegionNorthAmerica, kRegionEurope]);
      expect((m['totals'] as Map)['servers'], 3);
      final eu = regions[kRegionEurope] as List;
      expect((eu.first as Map)['hostname'], 'de1');
    });

    test('conflicting results and repeated catalog rows never win slots', () {
      final conflict = [
        _healthy('de1', rtt: 100),
        const ServerHealth(
          hostname: 'de1',
          verdict: HealthVerdict.notReplying,
          reasons: [],
          probes: 1,
          successes: 0,
        ),
      ];
      for (final rows in [conflict, conflict.reversed.toList()]) {
        expect(
          () => buildManifest(catalog: catalog(), health: rows),
          throwsA(
            isA<FormatException>().having(
              (e) => e.message,
              'message',
              'duplicate health host: de1',
            ),
          ),
        );
      }
      expect(
        () => buildManifest(
          catalog: [
            ...catalog(),
            _entry('DE1', location: 'US', owner: 'other'),
          ],
          health: health(),
        ),
        throwsFormatException,
      );
    });

    test('VM export retains explicit false separately from GUI default', () {
      final entries = parseServerYaml('''
servers:
  - {hostname: a, location: Germany, vm: true}
  - {hostname: b, location: Germany, vm: false}
  - {hostname: c, location: Germany}
''');
      expect(entries.map((e) => e.vm), [true, false, false]);
      final m = buildManifest(
        catalog: entries,
        health: [for (final e in entries) _healthy(e.hostname, rtt: 100)],
      );
      final rows = ((m['regions'] as Map)[kRegionEurope] as List).cast<Map>();
      expect(rows.map((row) => row['vm']), [true, false, false]);
      expect(rows.map((row) => row['vm_known']), [true, true, false]);
    });

    test('drops healthy hosts with no median RTT', () {
      final noRtt = [
        _healthy('de1', rtt: 100),
        ServerHealth(
          hostname: 'de2',
          verdict: HealthVerdict.healthy,
          reasons: const [],
          probes: 3,
          successes: 3,
        ),
      ];
      final m = buildManifest(catalog: catalog(), health: noRtt);
      final eu = (m['regions'] as Map)[kRegionEurope] as List;
      expect(eu.map((s) => (s as Map)['hostname']), ['de1']);
    });

    test('echoes provenance and elides null-aware entries', () {
      final full = buildManifest(
        catalog: catalog(),
        health: health(),
        samples: 4,
        offsetThresholdMs: 250,
        source: 'nts-sources.yml',
        generatedAt: '2026-01-01T00:00:00Z',
      );
      expect(full['generated_at'], '2026-01-01T00:00:00Z');
      expect(full['source'], 'nts-sources.yml');
      final criteria = full['criteria'] as Map;
      expect(criteria['samples'], 4);
      expect(criteria['offset_threshold_ms'], 250);

      final bare = buildManifest(catalog: catalog(), health: health());
      expect(bare.containsKey('generated_at'), isFalse);
      expect(bare.containsKey('source'), isFalse);
      expect((bare['criteria'] as Map).containsKey('samples'), isFalse);
    });

    test('all selected servers use the measured port', () {
      for (final port in [4460, 4461]) {
        final manifest = port == 4460
            ? buildManifest(catalog: catalog(), health: health())
            : buildManifest(catalog: catalog(), health: health(), port: port);
        final regions = manifest['regions'] as Map;
        final servers = regions.values.cast<List>().expand((rows) => rows);
        expect(servers, hasLength(3));
        expect(servers, everyElement(containsPair('port', port)));
      }
    });

    test('server JSON carries the connect + attribution fields', () {
      final m = buildManifest(catalog: catalog(), health: health());
      final de1 = ((m['regions'] as Map)[kRegionEurope] as List).first as Map;
      expect(de1['port'], kNtsKePort);
      expect(de1['region'], kRegionEurope);
      expect(de1['owner'], 'OpA');
      expect(de1['owner_url'], 'https://a');
      expect(de1['aead_label'], 'AES-SIV-CMAC-256(15)');
      final de2 = ((m['regions'] as Map)[kRegionEurope] as List)[1] as Map;
      expect(de2.containsKey('owner_url'), isFalse);
    });
  });
}
