@Tags(['live'])
library;

// Live (real-network) integration suite for `package:nts`'s public
// stability layer (`lib/src/api/nts.dart`). Exercises `ntsQuery`,
// `ntsWarmCookies`, and the per-instance `NtsClient` path against three
// real public NTS-KE endpoints, mirroring the Rust live probes in
// `rust/src/api/nts/tests.rs`.
//
// ## Opt-in by design (path + tag, no env var)
//
// The repo's required `Dart tests gate` runs `flutter test --coverage`,
// which is mock-only: no native dylib, no network. A live probe in that
// gate would couple a required check to public-server reachability and
// to a built release dylib. To keep the gate hermetic, every test here
// carries the `live` tag (the `@Tags(['live'])` library annotation
// above), and the root `dart_test.yaml` marks that tag `skip:` by
// default. So a bare `flutter test` discovers this file but skips its
// tests before the bridge is initialized or any socket is touched.
//
// To run the suite:
//
//   1. Build the native dylib so its FRB content-hash matches the
//      committed bindings:  `cargo build --release -p nts_rust` (from
//      `rust/`). `NtsBridge.ensureInitialized()` loads it from
//      `rust/target/release/`.
//   2. `fvm flutter test --run-skipped test/live/`
//      (`--run-skipped` overrides the default tag skip; pointing at
//      `test/live/` alone still skips, since the tag config applies.)
//
// ## Tolerance
//
// The happy-path probe (sub-test 1) runs all three servers and passes
// when >= 2 of 3 succeed, so a single endpoint being down or flaky does
// not red the suite; every tolerated failure is printed verbatim. The
// remaining sub-tests are single-server (Cloudflare) and must pass.
// Transient `NtsErrorNetwork` / `NtsErrorTimeout` failures are absorbed
// by [_queryWithRetry] (3 attempts, 500/1000ms back-off), mirroring the
// Rust `retry_on_transient`.

import 'dart:async';
import 'dart:io' show InternetAddress, Platform, ServerSocket, Socket, stderr;
import 'dart:isolate';

import 'package:flutter_test/flutter_test.dart';
import 'package:nts/nts.dart';

/// Public NTS-KE endpoints (RFC 8915 §6 default port 4460).
const _cloudflare = NtsServerSpec(host: 'time.cloudflare.com', port: 4460);
const _netnod = NtsServerSpec(host: 'nts.netnod.se', port: 4460);
const _ptb = NtsServerSpec(host: 'ptbtime1.ptb.de', port: 4460);
const _servers = <NtsServerSpec>[_cloudflare, _netnod, _ptb];

/// Per-call budget for the happy-path probes, matching the Rust probes'
/// `10_000`. Wider than [kDefaultTimeout] to tolerate a cold DNS
/// lookup plus the full NTS-KE handshake on a loaded CI runner.
const _timeout = Duration(milliseconds: 10000);

/// Supported IANA AEAD algorithm IDs offered by the native NTS-KE
/// client (`rust/src/nts/ke.rs` `OFFERED_AEAD_IDS`):
/// `15` (`AEAD_AES_SIV_CMAC_256`), `17` (`AEAD_AES_SIV_CMAC_512`),
/// `30` (`AEAD_AES_128_GCM_SIV`), and `31` (`AEAD_AES_256_GCM_SIV`).
const _supportedAeadIds = <int>{15, 17, 30, 31};

void main() {
  // Matches the other suites in this repo (api_smoke_test.dart,
  // ffi_smoke_test.dart): the binding must be live before the bridge
  // loads the dylib over the FFI / Native Assets path.
  TestWidgetsFlutterBinding.ensureInitialized();

  group('live nts', () {
    setUpAll(() async {
      // Initialized through the wrapper rather than `NtsRustLib.init()`
      // so this suite covers the fresh-success branch of
      // `NtsBridge.ensureInitialized()` — the one path no mock-only test
      // can reach, since it needs a real library whose Rust
      // initializers actually run. The mock-only suite covers the
      // already-installed and failed-load branches.
      await NtsBridge.ensureInitialized();
      expect(NtsBridge.state, NtsBridgeState.native);
    });

    test(
      'shared worker queue expires calls without late loopback I/O',
      () async {
        // The bridge initializer itself needs a worker. Finish it in
        // both isolates before deliberately blocking the shared pool.
        final ready = ReceivePort();
        final other = _queueInAnotherIsolate(ready.sendPort);
        final start =
            await ready.first.timeout(const Duration(seconds: 5)) as SendPort;
        ready.close();
        final workers = Platform.numberOfProcessors;
        final cap = workers + 4;
        final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
        final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
        final spec = NtsServerSpec(host: '127.0.0.1', port: server.port);
        final target = NtsServerSpec(host: '127.0.0.1', port: probe.port);
        final full = Completer<void>();
        final held = <Socket>[];
        server.listen((socket) {
          held.add(socket);
          if (held.length == workers) full.complete();
        });
        var connections = 0;
        probe.listen((socket) {
          connections++;
          socket.destroy();
        });
        // Separate tables prevent a singleflight join. Each accepted TCP
        // connection holds a worker in TLS until the test releases it.
        final clients = List.generate(workers, (_) => NtsClient());
        final holders = [
          for (final client in clients)
            expectLater(
              client.warmCookies(
                spec: spec,
                bridgeConcurrencyCap: cap,
                dnsConcurrencyCap: cap,
                timeout: const Duration(seconds: 15),
              ),
              throwsA(isA<NtsError>()),
            ),
        ];
        final expired = throwsA(
          isA<NtsErrorTimeout>()
              .having((e) => e.phase, 'phase', TimeoutPhase.bridgeSaturation)
              .having((e) => e.trustBackend, 'backend', isNull),
        );
        const short = Duration(milliseconds: 60);
        try {
          try {
            await full.future.timeout(const Duration(seconds: 5));
            await Future.wait([
              expectLater(
                ntsQuery(
                  spec: target,
                  timeout: short,
                  bridgeConcurrencyCap: cap,
                ),
                expired,
              ),
              expectLater(
                ntsWarmCookies(
                  spec: target,
                  timeout: short,
                  bridgeConcurrencyCap: cap,
                ),
                expired,
              ),
              expectLater(
                clients.first.query(
                  spec: target,
                  timeout: short,
                  bridgeConcurrencyCap: cap,
                ),
                expired,
              ),
              expectLater(
                clients.first.warmCookies(
                  spec: target,
                  timeout: short,
                  bridgeConcurrencyCap: cap,
                ),
                expired,
              ),
            ]).timeout(const Duration(seconds: 2));
            // A disposed client would fail at dispatch. Expiry at the gate
            // proves the four retired jobs still count until dequeued.
            final disposed = NtsClient()..dispose();
            await expectLater(
              disposed.query(
                spec: target,
                timeout: short,
                bridgeConcurrencyCap: cap,
              ),
              expired,
            );
            start.send(probe.port);
            expect(
              await other.timeout(const Duration(seconds: 3)),
              TimeoutPhase.bridgeSaturation,
            );
            expect(connections, 0);
          } finally {
            await server.close();
            for (final socket in held) {
              socket.destroy();
            }
            await Future.wait(holders);
          }
          // A cap of one forces all late callbacks to drain first. Only
          // this fresh request should ever reach the second listener.
          await expectLater(
            ntsWarmCookies(spec: target, bridgeConcurrencyCap: 1),
            throwsA(isA<NtsError>()),
          );
          expect(connections, 1);
        } finally {
          for (final client in clients) {
            client.dispose();
          }
          await probe.close();
        }
      },
    );

    // Repeats the call the whole suite already depends on, so a
    // regression that dropped the completed latch (and so re-entered
    // `NtsRustLib.init()`, which throws on every call after the first)
    // fails here with a clear cause rather than in `setUpAll`.
    test('ensureInitialized is idempotent over a live native bridge', () async {
      await expectLater(NtsBridge.ensureInitialized(), completes);
      expect(NtsBridge.state, NtsBridgeState.native);
    });

    test(
      'bundled revalidation constructor round-trips native policies offline',
      () {
        for (final policy in CryptoPolicy.values) {
          final client = NtsClient.withBundledRevalidation(
            cryptoPolicy: policy,
          );
          try {
            expect(client.trustMode, TrustMode.bundledOnly);
            expect(client.cryptoPolicy, policy);
            expect(client.invalidate(_cloudflare), isFalse);
          } finally {
            client.dispose();
          }
        }
      },
    );

    // Offline: a loopback listener stands in for a stalled NTS-KE server.
    // Disposing a real native bridge must settle the calls still queued
    // at the admission gate, and the call already running on a native
    // worker must still settle and return its slot once the bridge has
    // been reinitialized.
    test('disposal settles queued calls and the running native call still '
        'releases its slot after reinitialization', () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final held = <Socket>[];
      final accepted = Completer<void>();
      server.listen((socket) {
        held.add(socket);
        if (!accepted.isCompleted) accepted.complete();
      });
      var probed = 0;
      probe.listen((socket) {
        probed++;
        socket.destroy();
      });
      final stalled = NtsServerSpec(host: '127.0.0.1', port: server.port);
      final fresh = NtsServerSpec(host: '127.0.0.1', port: probe.port);
      final ctx = StrictClockContext.resolve();
      try {
        // The accepted connection stays silent, so the worker blocks in
        // the TLS handshake until the test closes the socket.
        final holder = expectLater(
          ntsWarmCookies(
            spec: stalled,
            bridgeConcurrencyCap: 1,
            timeout: const Duration(seconds: 30),
          ),
          throwsA(isA<NtsError>()),
        );
        await accepted.future.timeout(const Duration(seconds: 5));
        var settled = 0;
        final legacy = expectLater(
          ntsQuery(spec: stalled, bridgeConcurrencyCap: 1),
          throwsStateError,
        ).whenComplete(() => settled++);
        final strict = expectLater(
          ntsQuery(spec: stalled, bridgeConcurrencyCap: 1, context: ctx),
          throwsA(
            isA<NtsErrorClockFault>().having(
              (e) => e.stage,
              'stage',
              ClockFaultStage.admission,
            ),
          ),
        ).whenComplete(() => settled++);
        NtsBridge.dispose();
        // Disposal itself settles them. Draining the event queue runs no
        // real timer, so the gate's 250 ms sweep, which would also fail a
        // waiter once the disposed bridge's clock read throws, cannot be
        // what settled them.
        await pumpEventQueue();
        expect(settled, 2);
        await Future.wait([legacy, strict]);
        await NtsBridge.ensureInitialized();
        expect(NtsBridge.state, NtsBridgeState.native);
        expect(probed, 0);
        for (final socket in held) {
          socket.destroy();
        }
        await holder.timeout(const Duration(seconds: 10));
        // The holder's slot came back: a cap-one call is admitted and
        // reaches the second listener, and nothing queued ever did.
        await expectLater(
          ntsWarmCookies(
            spec: fresh,
            bridgeConcurrencyCap: 1,
            timeout: const Duration(seconds: 5),
          ),
          throwsA(isA<NtsError>()),
        );
        expect(probed, 1);
      } finally {
        for (final socket in held) {
          socket.destroy();
        }
        await server.close();
        await probe.close();
      }
    });

    // (1) Happy path across all three servers, >= 2/3 must pass.
    test('ntsQuery happy path (>=2 of 3 public servers)', () async {
      var passed = 0;
      final failures = <String>[];
      for (final spec in _servers) {
        final NtsTimeSample sample;
        try {
          sample = await _queryWithRetry(
            'ntsQuery ${spec.host}',
            () => ntsQuery(spec: spec, timeout: _timeout),
          );
        } on NtsError catch (e) {
          // A reachability / protocol failure on one endpoint is
          // tolerated by the 2/3 rule; record it verbatim and move on.
          failures.add('${spec.host}: $e');
          continue;
        }
        // A malformed *successful* sample is a real shape bug, not
        // weather: let the assertion's TestFailure propagate.
        _assertHealthySample(spec, sample);
        passed++;
      }
      if (failures.isNotEmpty) {
        stderr.writeln('tolerated server failures: $failures');
      }
      expect(
        passed,
        greaterThanOrEqualTo(2),
        reason:
            'fewer than 2 of ${_servers.length} servers passed; '
            'failures: $failures',
      );
    });

    // (2) ntsWarmCookies happy path (Cloudflare only).
    test('ntsWarmCookies harvests cookies (cloudflare)', () async {
      final outcome = await _queryWithRetry(
        'ntsWarmCookies cloudflare',
        () => ntsWarmCookies(spec: _cloudflare, timeout: _timeout),
      );
      expect(
        outcome.freshCookies,
        greaterThan(0),
        reason: 'KE handshake must harvest at least one cookie',
      );
      expect(
        outcome.trustBackend,
        isNot(equals(TrustBackend.custom)),
        reason:
            'warmCookies against a public server (no custom roots) must '
            'not resolve to the custom trust backend',
      );
      expect(
        outcome.tlsKeyExchangeGroup,
        isNotNull,
        reason:
            'live warmCookies must report negotiated TLS key-exchange group',
      );
      expect(
        outcome.tlsCipherSuite,
        isNotNull,
        reason: 'live warmCookies must report negotiated TLS cipher suite',
      );
    });

    // (3) Per-instance NtsClient round-trip (non-singleton path).
    test('NtsClient round-trip (cloudflare, fresh instance)', () async {
      final client = NtsClient();
      final sample = await _queryWithRetry(
        'NtsClient.query cloudflare',
        () => client.query(spec: _cloudflare, timeout: _timeout),
      );
      _assertHealthySample(_cloudflare, sample);
      expect(
        sample.aeadId,
        isIn(_supportedAeadIds),
        reason:
            'Cloudflare must negotiate one of the offered IANA AEAD ids '
            '$_supportedAeadIds; got ${sample.aeadId}',
      );
      expect(
        sample.tlsKeyExchangeGroup,
        isNotNull,
        reason: 'live query must report negotiated TLS key-exchange group',
      );
      expect(
        sample.tlsCipherSuite,
        isNotNull,
        reason: 'live query must report negotiated TLS cipher suite',
      );
    });

    // (4) TrustMode.platformOnly resolves to the platform backend.
    test('NtsClient(platformOnly) resolves platform backend', () async {
      final client = NtsClient(trustMode: TrustMode.platformOnly);
      final sample = await _queryWithRetry(
        'NtsClient.query platformOnly cloudflare',
        () => client.query(spec: _cloudflare, timeout: _timeout),
      );
      expect(
        sample.trustBackend,
        TrustBackend.platform,
        reason:
            'platformOnly must authenticate via the platform store; got '
            '${sample.trustBackend.name}',
      );
    });

    // (5) Cookie reuse: second query on the same client short-circuits KE.
    test('NtsClient reuses cached session (cloudflare)', () async {
      final client = NtsClient();
      final first = await _queryWithRetry(
        'NtsClient.query cloudflare (fresh)',
        () => client.query(spec: _cloudflare, timeout: _timeout),
      );
      _assertHealthySample(_cloudflare, first);

      final second = await _queryWithRetry(
        'NtsClient.query cloudflare (reuse)',
        () => client.query(spec: _cloudflare, timeout: _timeout),
      );
      _assertHealthySample(_cloudflare, second);

      // Cache-hit signal: the cached-session branch skips connect / TLS
      // / KE-record-IO. `dnsMicros` may still be non-zero (the UDP-path
      // NTPv4-host lookup runs), so it is deliberately not asserted.
      expect(second.phaseTimings.connectMicros, 0, reason: 'reuse: connect');
      expect(second.phaseTimings.tlsHandshakeMicros, 0, reason: 'reuse: tls');
      expect(second.phaseTimings.keRecordIoMicros, 0, reason: 'reuse: keIo');
    });

    // (6) Error path: an unreachable host classifies as a typed NtsError.
    test('ntsQuery against unreachable host throws NtsError', () async {
      const dead = NtsServerSpec(host: '127.0.0.1', port: 1);
      Object? caught;
      try {
        await ntsQuery(spec: dead, timeout: const Duration(milliseconds: 2000));
        fail('expected ntsQuery to throw against 127.0.0.1:1');
      } on NtsError catch (e) {
        caught = e;
      }
      stderr.writeln('error-path classification: $caught');
      expect(
        caught,
        anyOf(isA<NtsErrorNetwork>(), isA<NtsErrorTimeout>()),
        reason:
            'connection refused / timeout to 127.0.0.1:1 must surface as '
            'NtsErrorNetwork or NtsErrorTimeout; got $caught',
      );
    });

    // (7) Native FFI round-trip of CryptoPolicy on NtsClient.
    test(
      'NtsClient(strictPostQuantum) round-trips policy over native bridge',
      () {
        final client = NtsClient(
          trustMode: TrustMode.bundledOnly,
          cryptoPolicy: CryptoPolicy.strictPostQuantum,
        );
        addTearDown(client.dispose);
        expect(client.trustMode, TrustMode.bundledOnly);
        expect(client.cryptoPolicy, CryptoPolicy.strictPostQuantum);
      },
    );

    // (8) Native FFI round-trip of `VerificationTime.exact` and
    // `VerificationTime.atLeast` (including sub-second floors) across the
    // real tagged SSE wire frame and `TimeOverrideVerifier`.
    test('native bridge enforces VerificationTime.exact and .atLeast (with '
        'sub-second floor) end-to-end', () async {
      final client = NtsClient(trustMode: TrustMode.bundledOnly);
      addTearDown(client.dispose);

      // (a) `exact(now)` succeeds over the native bridge.
      final exactNowSample = await _queryWithRetry(
        'cloudflare(exact=now)',
        () => client.query(
          spec: _cloudflare,
          timeout: _timeout,
          verificationTime: VerificationTime.exact(DateTime.now().toUtc()),
        ),
      );
      _assertHealthySample(_cloudflare, exactNowSample);

      // (b) `exact(2002-01-01T00:00:00Z)` (1_009_843_200 s) fails TLS
      // certificate validity as not-yet-valid at that exact UNIX timestamp
      // (proving tag 0 decodes as Exact rather than AtLeast, since
      // AtLeast(2002) succeeds against the live clock below). Retry any
      // transient transport error so unrelated network weather cannot
      // falsely fail the negative probe.
      Future<NtsErrorKeProtocol> expectCertFailure(
        String label,
        Future<NtsTimeSample> Function() op,
      ) async {
        const attempts = 3;
        for (var attempt = 1; ; attempt++) {
          try {
            await op();
            fail('$label: expected certificate-validity NtsErrorKeProtocol');
          } on NtsErrorKeProtocol catch (e) {
            if (e.message.contains('invalid peer certificate')) return e;
            fail(
              '$label: expected certificate failure, got protocol error: $e',
            );
          } on NtsErrorNetwork catch (e) {
            if (attempt >= attempts) {
              fail(
                '$label: expected certificate failure, got transport '
                'error: $e',
              );
            }
            stderr.writeln(
              '$label: transient transport error on attempt '
              '$attempt/$attempts: $e; retrying',
            );
            await Future<void>.delayed(Duration(milliseconds: 500 * attempt));
          } on NtsErrorTimeout catch (e) {
            if (attempt >= attempts) {
              fail('$label: timed out waiting for certificate failure: $e');
            }
            stderr.writeln(
              '$label: transient timeout on attempt $attempt/$attempts: '
              '$e; retrying',
            );
            await Future<void>.delayed(Duration(milliseconds: 500 * attempt));
          }
        }
      }

      final notValidYetErr = await expectCertFailure(
        'cloudflare(exact=2002)',
        () => client.query(
          spec: _cloudflare,
          timeout: _timeout,
          verificationTime: VerificationTime.exact(DateTime.utc(2002, 1, 1)),
        ),
      );
      expect(
        notValidYetErr.message,
        allOf(contains('certificate not valid yet'), contains('1009843200')),
      );

      // (c) `atLeast(2002.500s)` (sub-second floor in the past) succeeds
      // because `max(now, floor) == now` (proving tag 1 decodes as AtLeast
      // rather than Exact).
      final atLeastPastSample = await _queryWithRetry(
        'cloudflare(atLeast=2002.5s)',
        () => client.query(
          spec: _cloudflare,
          timeout: _timeout,
          verificationTime: VerificationTime.atLeast(
            DateTime.utc(2002, 1, 1, 0, 0, 0, 500),
          ),
        ),
      );
      _assertHealthySample(_cloudflare, atLeastPastSample);

      // (d) `atLeast(2099-01-01T00:00:00.001Z)` (4_070_908_800.001 s,
      // ceiling-rounded to 4_070_908_801 s) fails TLS certificate validity
      // as expired at that rounded UNIX timestamp (proving the future
      // sub-second floor crosses the tagged wire frame, rounds up, and
      // clamps `verify_server_cert`).
      final expiredErr = await expectCertFailure(
        'cloudflare(atLeast=2099.001s)',
        () => client.query(
          spec: _cloudflare,
          timeout: _timeout,
          verificationTime: VerificationTime.atLeast(
            DateTime.utc(2099, 1, 1, 0, 0, 0, 1),
          ),
        ),
      );
      expect(
        expiredErr.message,
        allOf(contains('certificate expired'), contains('4070908801')),
      );
    });
  });
}

// Keep the closure outside the test so it captures only the port.
Future<TimeoutPhase> _queueInAnotherIsolate(SendPort ready) => Isolate.run(
  () async {
    await NtsBridge.ensureInitialized();
    final start = ReceivePort();
    ready.send(start.sendPort);
    final port = await start.first.timeout(const Duration(seconds: 12)) as int;
    start.close();
    try {
      await ntsWarmCookies(
        spec: NtsServerSpec(host: '127.0.0.1', port: port),
        timeout: const Duration(milliseconds: 60),
      );
      throw StateError('queued call unexpectedly succeeded');
    } on NtsErrorTimeout catch (error) {
      return error.phase;
    }
  },
);

/// `true` for the `NtsError` variants treated as network weather rather
/// than a real failure: [NtsErrorNetwork] (TCP/UDP I/O, connection
/// failure) and [NtsErrorTimeout] (any phase tripped its deadline).
/// Mirrors the Rust `is_transient_nts_error`.
bool _isTransient(NtsError err) =>
    err is NtsErrorNetwork || err is NtsErrorTimeout;

/// Run [op] up to three times, retrying only on [_isTransient] failures
/// with 500ms / 1000ms back-off, emitting a per-attempt stderr notice.
/// Rethrows the final error on exhaustion, and rethrows any
/// non-transient [NtsError] immediately — callers decide whether that
/// throw fails the test (single-server sub-tests) or is tolerated by the
/// 2/3 rule (the multi-server happy path). `label` names the probe in
/// the retry notices.
Future<T> _queryWithRetry<T>(String label, Future<T> Function() op) async {
  const attempts = 3;
  for (var attempt = 1; ; attempt++) {
    try {
      return await op();
    } on NtsError catch (e) {
      if (!_isTransient(e) || attempt >= attempts) rethrow;
      stderr.writeln(
        '$label: transient failure on attempt $attempt/$attempts: $e; '
        'retrying',
      );
      await Future<void>.delayed(Duration(milliseconds: 500 * attempt));
    }
  }
}

/// Assert that a successful [NtsTimeSample] from `spec` has a plausible
/// shape, using the loose cross-server criteria from NTS-13 (the tighter
/// Cloudflare-specific AEAD check lives in the single-server sub-tests):
/// a valid `1..15` stratum, a real round-trip measurement below 500ms, a
/// trust backend other than `custom` (no custom roots are supplied, so a
/// `custom` resolution would be a real bug), and a server clock within
/// ±5 minutes of local time. Failures fail the test (these signal a real
/// protocol or crate-level bug, not network weather).
void _assertHealthySample(NtsServerSpec spec, NtsTimeSample sample) {
  final host = spec.host;
  expect(
    sample.serverStratum,
    inInclusiveRange(1, 15),
    reason: '$host: server stratum ${sample.serverStratum} outside 1..15',
  );
  expect(
    sample.roundTripMicros,
    greaterThan(0),
    reason: '$host: round_trip collapsed to <=0us',
  );
  expect(
    sample.roundTripMicros,
    lessThan(500 * 1000),
    reason:
        '$host: round_trip ${sample.roundTripMicros}us exceeds the 500ms '
        'happy-path budget',
  );
  expect(
    sample.trustBackend,
    isNot(equals(TrustBackend.custom)),
    reason:
        '$host: public server (no custom roots) must not resolve to the '
        'custom trust backend',
  );
  final nowMicros = DateTime.now().toUtc().microsecondsSinceEpoch;
  final skewMicros = (sample.utcUnixMicros - nowMicros).abs();
  expect(
    skewMicros,
    lessThan(5 * 60 * 1000000),
    reason:
        '$host: server time vs local skews ${skewMicros}us (> 5min); '
        'system clock or sample wildly off',
  );
}
