// Hold each mock handshake until the test explicitly releases it.
// ignore_for_file: implementation_imports, invalid_use_of_internal_member

import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:nts/nts.dart' show NtsRustLib;
import 'package:nts/src/ffi/api/nts.dart' as ffi;
import 'package:nts_example/src/data/server_entry.dart';
import 'package:nts_example/src/health/probe.dart';
import 'package:nts_example/src/health/server_health.dart';
import 'package:nts_example/src/mock_api.dart';

class _GatedApi extends MockNtsApi {
  final calls = <String>[];
  final active = <String, Completer<void>>{};
  int peak = 0;

  @override
  Future<ffi.NtsWarmCookiesOutcome> crateApiNtsNtsWarmCookies({
    required ffi.NtsServerSpec spec,
    required int timeoutMs,
    required int dnsConcurrencyCap,
    ffi.VerificationTime? verificationTime,
  }) async {
    calls.add(spec.host);
    final gate = active[spec.host] = Completer<void>();
    if (active.length > peak) peak = active.length;
    await gate.future;
    active.remove(spec.host);
    // A typed KE failure is a complete probe; no sample timers or network.
    throw const ffi.NtsError.timeout(phase: ffi.TimeoutPhase.dnsTimeout);
  }
}

void main() {
  final api = _GatedApi();
  setUpAll(() => NtsRustLib.initMock(api: api));
  testWidgets(
    'probeAll bounds workers and publishes each completion exactly once',
    (tester) async {
      final catalog = List.generate(
        5,
        (i) => NtsServerEntry(
          hostname: 'server$i.example',
          location: 'All',
          owner: 'Example',
        ),
      );
      final hosts = catalog.map((e) => e.hostname).toList();
      final progress = <(int, int, String)>[];
      final run = probeAll(
        catalog,
        port: 4460,
        timeout: const Duration(seconds: 5),
        samples: 1,
        concurrency: 2,
        dnsConcurrencyCap: 8,
        bridgeConcurrencyCap: 8,
        thresholds: const HealthThresholds(),
        onProgress: (done, total, health) =>
            progress.add((done, total, health.hostname)),
      );
      // Pump microtasks only. A missing worker fails immediately, without
      // blocking on its completer or relying on a wall-clock delay.
      await tester.pump();
      expect(api.active, hasLength(2));
      expect(progress, isEmpty);
      final order = <String>[];
      for (var i = 0; i < hosts.length; i++) {
        expect(api.active, hasLength(i == hosts.length - 1 ? 1 : 2));
        // Hold one worker back. Force a non-input completion order without
        // depending on whether the queue starts at the front or the back.
        final host = i == 0
            ? api.active.keys.firstWhere((h) => h != hosts.first)
            : api.active.keys.last;
        order.add(host);
        api.active[host]!.complete();
        await tester.pump();
        expect(progress, hasLength(i + 1));
        expect(progress.last, (i + 1, hosts.length, host));
      }
      expect(api.active, isEmpty);
      expect(api.peak, 2);
      expect(api.calls, unorderedEquals(hosts));
      expect(catalog.map((e) => e.hostname), hosts);
      final results = await run;
      expect(results.map((e) => e.hostname), order);
      expect(
        results.map((e) => e.verdict),
        everyElement(HealthVerdict.notReplying),
      );
    },
  );
}
