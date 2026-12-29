// Coverage for `lib/src/cli/clock_run.dart`: the clock modes behind
// `nts_cli --clock-mode`, driven in-process against the mock bridge so
// no native library or network is involved.
//
// The runners write through `ClockRunReporter`; a recorder stands in for
// the CLI's output sink, so these tests assert on what would be reported
// (which record, from which source, with what payload) rather than on
// formatted text, with a few text checks where the wording is the point.

// Record the generated bridge inputs, not just the public policy or JSON.
// ignore_for_file: implementation_imports, invalid_use_of_internal_member

import 'dart:convert';
import 'dart:io';
import 'dart:math' show Random;

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart'
    show PlatformInt64, PlatformInt64Util;

import 'package:flutter_test/flutter_test.dart';
import 'package:nts/nts.dart'
    show
        CryptoPolicy,
        NtsClient,
        NtsError,
        NtsErrorClockFault,
        NtsErrorInvalidSpec,
        NtsErrorKeProtocol,
        NtsRustLib,
        NtsServerSpec,
        StrictClockContext,
        StrictClockError,
        StrictClockInvalidationReason,
        TrustBackend,
        VerificationTime,
        VerificationTimeExact;
import 'package:nts/src/ffi/api/nts.dart' as ffi;
import 'package:nts_example/src/cli/clock_run.dart';
import 'package:nts_example/src/mock_api.dart';
import 'package:nts_example/src/state/clock_mode.dart';

/// A [Random] that never lands on the mock's synthetic-failure branches
/// (`nextInt(200) == 0` and the trust-fallback draws all test for 0), so
/// `getTime`'s warm-plus-burst sequence cannot fail by chance.
class _NeverZero implements Random {
  @override
  int nextInt(int max) => max > 1 ? 1 : 0;

  @override
  double nextDouble() => 0.5;

  @override
  bool nextBool() => false;
}

class _PolicyBridge extends MockNtsApi {
  _PolicyBridge() : super(random: _NeverZero());

  final calls = <(String, ffi.VerificationTime?)>[];
  int? refuseAfterQueries;
  String? refuseCode;
  int _queriesRun = 0;
  bool faultNextStrictRead = false;

  @override
  ffi.NtsStrictClockReading crateApiNtsNtsStrictClockRead({
    PlatformInt64? boundGeneration,
  }) {
    if (faultNextStrictRead) {
      faultNextStrictRead = false;
      throw const ffi.NtsClockFault.syscallFailed(errno: 5);
    }
    return super.crateApiNtsNtsStrictClockRead(
      boundGeneration: boundGeneration,
    );
  }

  void resetRefusal() {
    refuseAfterQueries = null;
    refuseCode = null;
    _queriesRun = 0;
  }

  void _maybeRefuse() {
    final limit = refuseAfterQueries;
    final code = refuseCode;
    if (limit == null || code == null) return;
    if (_queriesRun++ >= limit) {
      throw ffi.NtsError.ntpProtocol(
        message: "kiss-o'-death: $code",
        kissCode: code,
      );
    }
  }

  @override
  Future<ffi.NtsWarmCookiesOutcome> crateApiNtsNtsWarmCookies({
    required ffi.NtsServerSpec spec,
    required int timeoutMs,
    required int dnsConcurrencyCap,
    ffi.VerificationTime? verificationTime,
  }) {
    calls.add(('singleton warm', verificationTime));
    return super.crateApiNtsNtsWarmCookies(
      spec: spec,
      timeoutMs: timeoutMs,
      dnsConcurrencyCap: dnsConcurrencyCap,
      verificationTime: verificationTime,
    );
  }

  @override
  Future<ffi.NtsTimeSample> crateApiNtsNtsQuery({
    required ffi.NtsServerSpec spec,
    required int timeoutMs,
    required int dnsConcurrencyCap,
    ffi.VerificationTime? verificationTime,
  }) {
    calls.add(('singleton query', verificationTime));
    _maybeRefuse();
    return super.crateApiNtsNtsQuery(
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
    calls.add(('client warm', verificationTime));
    return super.crateApiNtsNtsClientWarmCookies(
      that: that,
      spec: spec,
      timeoutMs: timeoutMs,
      dnsConcurrencyCap: dnsConcurrencyCap,
      verificationTime: verificationTime,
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
    calls.add(('client query', verificationTime));
    _maybeRefuse();
    return super.crateApiNtsNtsClientQuery(
      that: that,
      spec: spec,
      timeoutMs: timeoutMs,
      dnsConcurrencyCap: dnsConcurrencyCap,
      verificationTime: verificationTime,
    );
  }
}

/// Records every call a runner makes, in order.
class _Recorder implements ClockRunReporter {
  final List<String> events = [];
  final List<
    ({String source, String host, String text, Map<String, Object?> json})
  >
  successes = [];
  final List<({String source, String host, NtsError error})> failures = [];
  final List<({String source, String host, StrictClockError error})>
  strictFailures = [];
  final List<
    ({String source, String host, TrustBackend required, TrustBackend actual})
  >
  mismatches = [];
  final List<({String source, String host, Object error})> unhandledErrors = [];
  final List<
    ({
      String level,
      String source,
      String host,
      String event,
      String text,
      Map<String, Object?> json,
    })
  >
  notes = [];

  @override
  void start(String source, String host, String message) =>
      events.add('start $source $host');

  @override
  void success(
    String source,
    String host, {
    required String text,
    required Map<String, Object?> jsonPayload,
  }) {
    events.add('success $source $host');
    successes.add((source: source, host: host, text: text, json: jsonPayload));
  }

  @override
  void failure(String source, String host, NtsError err) {
    events.add('failure $source $host');
    failures.add((source: source, host: host, error: err));
  }

  @override
  void strictClockFailure(String source, String host, StrictClockError err) {
    events.add('strictFailure $source $host');
    strictFailures.add((source: source, host: host, error: err));
  }

  @override
  void trustMismatch(
    String source,
    String host,
    TrustBackend requiredBackend,
    TrustBackend actualBackend,
  ) {
    events.add('mismatch $source $host');
    mismatches.add((
      source: source,
      host: host,
      required: requiredBackend,
      actual: actualBackend,
    ));
  }

  @override
  void unhandled(String source, String host, Object err) {
    events.add('unhandled $source $host');
    unhandledErrors.add((source: source, host: host, error: err));
  }

  @override
  void note({
    required String level,
    required String source,
    required String host,
    required String event,
    required String text,
    required Map<String, Object?> jsonPayload,
  }) {
    events.add('note:$level $source $event $host');
    notes.add((
      level: level,
      source: source,
      host: host,
      event: event,
      text: text,
      json: jsonPayload,
    ));
  }
}

void main() {
  late _PolicyBridge mockApi;

  setUpAll(() {
    mockApi = _PolicyBridge();
    NtsRustLib.initMock(api: mockApi);
  });

  const pqHost = NtsServerSpec(host: 'time.xargs.org', port: 4460);
  const classicalHost = NtsServerSpec(host: 'time.cloudflare.com', port: 4460);

  group('clock-mode argument checks', () {
    test('parseClockMode accepts exactly the advertised values', () {
      expect(kClockModeFlagValues, ['legacy', 'strict', 'compare']);
      expect(parseClockMode('legacy'), ClockMode.legacy);
      expect(parseClockMode('strict'), ClockMode.strict);
      expect(parseClockMode('compare'), ClockMode.compare);
      expect(parseClockMode('Strict'), isNull);
      expect(parseClockMode(''), isNull);
    });

    test('only strict and compare need a strict clock', () {
      expect(clockModeNeedsStrict(ClockMode.legacy), isFalse);
      expect(clockModeNeedsStrict(ClockMode.strict), isTrue);
      expect(clockModeNeedsStrict(ClockMode.compare), isTrue);
    });

    test('no mode means no restrictions, whatever else was passed', () {
      expect(
        clockModeArgsError(
          mode: null,
          warm: true,
          timeoutGiven: true,
          dnsCapGiven: true,
        ),
        isNull,
      );
    });

    test('a mode alone is valid', () {
      for (final mode in ClockMode.values) {
        expect(
          clockModeArgsError(
            mode: mode,
            warm: false,
            timeoutGiven: false,
            dnsCapGiven: false,
          ),
          isNull,
        );
      }
    });

    test('each flag the clock modes cannot honour is rejected by name', () {
      final warm = clockModeArgsError(
        mode: ClockMode.legacy,
        warm: true,
        timeoutGiven: false,
        dnsCapGiven: false,
      );
      final timeout = clockModeArgsError(
        mode: ClockMode.strict,
        warm: false,
        timeoutGiven: true,
        dnsCapGiven: false,
      );
      final dnsCap = clockModeArgsError(
        mode: ClockMode.compare,
        warm: false,
        timeoutGiven: false,
        dnsCapGiven: true,
      );

      expect(warm, startsWith('--warm cannot be combined with --clock-mode'));
      expect(
        timeout,
        startsWith('--timeout cannot be combined with --clock-mode'),
      );
      expect(
        dnsCap,
        startsWith('--dns-cap cannot be combined with --clock-mode'),
      );
      // The reason names the bound that replaces the flag.
      expect(dnsCap, contains('$kClockModeConcurrency hosts in flight'));
    });

    test('the in-flight bound never exceeds the package defaults', () {
      expect(kClockModeConcurrency, greaterThan(0));
      expect(kClockModeConcurrency, lessThanOrEqualTo(4));
    });

    group('parseVerificationTime', () {
      test('accepts a UTC instant', () {
        final r = parseVerificationTime('2026-06-01T00:00:00Z');
        expect(r.error, isNull);
        expect(r.time, DateTime.utc(2026, 6));
      });

      test('normalises an offset to UTC', () {
        final r = parseVerificationTime('2026-06-01T02:00:00+02:00');
        expect(r.error, isNull);
        expect(r.time, DateTime.utc(2026, 6));
        expect(r.time!.isUtc, isTrue);
      });

      test('rejects an instant that names no zone', () {
        final r = parseVerificationTime('2026-06-01T00:00:00');
        expect(r.time, isNull);
        expect(r.error, contains('names its zone'));
      });

      test('rejects dates and times that do not exist, instead of letting '
          'the parser roll them over', () {
        for (final bad in [
          '2026-13-01T00:00:00Z', // month 13
          '2026-00-10T00:00:00Z', // month 0
          '2026-13-45T00:00:00Z', // would silently become 2027-02-14
          '2026-02-30T00:00:00Z', // February has no 30th
          '2027-02-29T00:00:00Z', // not a leap year
          '2026-06-31T00:00:00Z', // June has 30 days
          '2026-06-01T24:00:00Z', // hour 24
          '2026-06-01T00:60:00Z', // minute 60
          '2026-06-01T00:00:60Z', // second 60
          '2026-06-01T00:00:00+25:00', // offset beyond a day
          '2026-06-01T00:00:00+02:99', // offset minutes 99
        ]) {
          final r = parseVerificationTime(bad);
          expect(r.time, isNull, reason: '"$bad" must not parse');
          expect(r.error, contains('names its zone'), reason: '"$bad"');
        }
      });

      test('accepts a leap day, fractional seconds, and an offset without '
          'a colon', () {
        expect(
          parseVerificationTime('2028-02-29T12:30:45Z').time,
          DateTime.utc(2028, 2, 29, 12, 30, 45),
        );
        expect(
          parseVerificationTime('2026-06-01T00:00:00.250Z').time,
          DateTime.utc(2026, 6, 1, 0, 0, 0, 250),
        );
        expect(
          parseVerificationTime('2026-06-01T02:00:00+0200').time,
          DateTime.utc(2026, 6),
        );
        // Seconds may be omitted, as ISO-8601 allows.
        expect(
          parseVerificationTime('2026-06-01T00:00Z').time,
          DateTime.utc(2026, 6),
        );
      });

      test('rejects an instant outside the range the package accepts, as '
          'one usage error rather than a failure per host', () {
        for (final bad in [
          '1969-12-31T23:59:59Z', // one second before the epoch
          '1969-12-31T23:59:59.999Z', // one millisecond before it
          '0001-01-01T00:00:00Z',
          '1970-01-01T00:00:00+01:00', // 1969-12-31T23:00:00Z
          '9999-12-31T23:59:59.999Z', // one millisecond past the end
          '9999-12-31T23:59:59-01:00', // 10000-01-01T00:59:59Z
        ]) {
          final r = parseVerificationTime(bad);
          expect(r.time, isNull, reason: '"$bad" must not parse');
          expect(
            r.error,
            contains('between 1970-01-01T00:00:00Z and 9999-12-31T23:59:59Z'),
            reason: '"$bad"',
          );
        }
      });

      test('accepts both ends of the range', () {
        expect(
          parseVerificationTime('1970-01-01T00:00:00Z').time,
          DateTime.utc(1970),
        );
        final last = parseVerificationTime('9999-12-31T23:59:59Z').time;
        expect(last, isNotNull);
        expect(last!.millisecondsSinceEpoch, kMaxVerificationTimeMs);
      });

      test('draws its range where the package draws it', () async {
        // `kMaxVerificationTimeMs` mirrors a private constant, so ask the
        // package itself to validate the boundary values and require the
        // CLI to agree with it on every one (both exact and atLeast).
        final client = NtsClient();
        addTearDown(client.dispose);
        Future<NtsError?> verdict(VerificationTime vt) async {
          try {
            await client.query(spec: pqHost, verificationTime: vt);
            return null;
          } on NtsError catch (e) {
            return e;
          }
        }

        DateTime at(int ms) =>
            DateTime.fromMillisecondsSinceEpoch(ms, isUtc: true);
        String iso(DateTime t) => t.toIso8601String();

        for (final (ms, accepted) in [
          (0, true),
          (-1, false),
          (kMaxVerificationTimeMs, true),
          (kMaxVerificationTimeMs + 1, false),
        ]) {
          final t = at(ms);
          final cliExact = parseVerificationTimeArgs(
            exactRaw: iso(t),
            minRaw: null,
          );
          final pkgExact = await verdict(VerificationTime.exact(t));
          expect(cliExact.policy != null, accepted, reason: 'CLI exact $ms ms');
          expect(
            pkgExact == null,
            accepted,
            reason: 'package exact $ms ms: $pkgExact',
          );
          if (!accepted) expect(pkgExact, isA<NtsErrorInvalidSpec>());

          final cliMin = parseVerificationTimeArgs(
            exactRaw: null,
            minRaw: iso(t),
          );
          final pkgMin = await verdict(VerificationTime.atLeast(t));
          expect(cliMin.policy != null, accepted, reason: 'CLI min $ms ms');
          expect(
            pkgMin == null,
            accepted,
            reason: 'package min $ms ms: $pkgMin',
          );
          if (!accepted) expect(pkgMin, isA<NtsErrorInvalidSpec>());
        }

        // Sub-millisecond past the year-9999 ceiling: exact truncates to
        // the ceiling (accepted), whereas atLeast rounds up past it
        // (rejected by both CLI and package).
        const subMsPastMax = '9999-12-31T23:59:59.000001Z';
        final subMsDt = DateTime.parse(subMsPastMax);
        expect(
          parseVerificationTimeArgs(
            exactRaw: subMsPastMax,
            minRaw: null,
          ).policy,
          isA<VerificationTimeExact>(),
        );
        expect(await verdict(VerificationTime.exact(subMsDt)), isNull);
        expect(
          parseVerificationTimeArgs(exactRaw: null, minRaw: subMsPastMax).error,
          contains('--min-verification-time'),
        );
        expect(
          await verdict(VerificationTime.atLeast(subMsDt)),
          isA<NtsErrorInvalidSpec>(),
        );
      });

      test('parseVerificationTimeArgs rejects passing both options and maps '
          'each option to its policy variant', () {
        final none = parseVerificationTimeArgs(exactRaw: null, minRaw: null);
        expect(none.policy, isNull);
        expect(none.error, isNull);

        final exact = parseVerificationTimeArgs(
          exactRaw: '2026-06-01T00:00:00Z',
          minRaw: null,
        );
        expect(exact.error, isNull);
        expect(exact.policy, VerificationTime.exact(DateTime.utc(2026, 6)));

        final min = parseVerificationTimeArgs(
          exactRaw: null,
          minRaw: '2026-06-01T00:00:00Z',
        );
        expect(min.error, isNull);
        expect(min.policy, VerificationTime.atLeast(DateTime.utc(2026, 6)));

        final both = parseVerificationTimeArgs(
          exactRaw: '2026-06-01T00:00:00Z',
          minRaw: '2026-06-01T00:00:00Z',
        );
        expect(both.policy, isNull);
        expect(both.error, contains('cannot be used together'));

        final badMin = parseVerificationTimeArgs(
          exactRaw: null,
          minRaw: '2026-06-01T00:00:00',
        );
        expect(badMin.policy, isNull);
        expect(badMin.error, contains('--min-verification-time'));

        // Sub-microsecond fractional digits (>6 decimals): `DateTime.tryParse`
        // discards them, so `--min-verification-time` must round any non-zero
        // digit past the 6th upward rather than weakening the floor or
        // accepting an instant past the year-9999 ceiling.
        final nanoFloor = parseVerificationTimeArgs(
          exactRaw: null,
          minRaw: '2026-01-01T00:00:00.0000001Z',
        );
        expect(nanoFloor.error, isNull);
        expect(
          nanoFloor.policy,
          VerificationTime.atLeast(DateTime.utc(2026, 1, 1, 0, 0, 0, 1)),
        );

        // Trailing zeros past the 6th decimal do NOT bump the floor.
        final nanoZeroFloor = parseVerificationTimeArgs(
          exactRaw: null,
          minRaw: '2026-01-01T00:00:00.000000000Z',
        );
        expect(nanoZeroFloor.error, isNull);
        expect(
          nanoZeroFloor.policy,
          VerificationTime.atLeast(DateTime.utc(2026)),
        );

        // Sub-microsecond non-zero past the year-9999 ceiling is rejected.
        final nanoPastCeiling = parseVerificationTimeArgs(
          exactRaw: null,
          minRaw: '9999-12-31T23:59:59.0000001Z',
        );
        expect(nanoPastCeiling.policy, isNull);
        expect(
          nanoPastCeiling.error,
          contains('between 1970-01-01T00:00:00Z and 9999-12-31T23:59:59Z'),
        );
      });

      test('rejects date-only values and a space-separated zone', () {
        for (final bad in ['2026-06-01', '2026-06-01T00:00:00 Z']) {
          expect(parseVerificationTime(bad).time, isNull, reason: '"$bad"');
        }
      });

      test('rejects garbage and the empty string', () {
        for (final bad in ['yesterday', '']) {
          final r = parseVerificationTime(bad);
          expect(r.time, isNull, reason: '"$bad"');
          expect(r.error, isNotNull, reason: '"$bad"');
        }
      });
    });
  });

  group('runBounded', () {
    test('never exceeds the limit and still uses all of it', () async {
      var inFlight = 0;
      var peak = 0;
      final jobs = <Future<void> Function()>[
        for (var i = 0; i < 12; i++)
          () async {
            inFlight++;
            if (inFlight > peak) peak = inFlight;
            await Future<void>.delayed(const Duration(milliseconds: 5));
            inFlight--;
          },
      ];

      await runBounded(jobs, limit: 3);

      expect(peak, 3);
      expect(inFlight, 0);
    });

    test('runs every job exactly once', () async {
      final seen = <int>[];
      await runBounded([
        for (var i = 0; i < 9; i++)
          () async {
            await Future<void>.delayed(Duration(milliseconds: (9 - i) % 3));
            seen.add(i);
          },
      ], limit: 4);

      expect(seen..sort(), [for (var i = 0; i < 9; i++) i]);
    });

    test('fewer jobs than slots, and no jobs, both complete', () async {
      var ran = 0;
      await runBounded([() async => ran++], limit: 4);
      expect(ran, 1);
      await runBounded(const [], limit: 4);
    });

    test('an error escaping a job propagates', () async {
      await expectLater(
        runBounded([
          () async => throw StateError('defect'),
          () async {},
        ], limit: 2),
        throwsA(isA<StateError>()),
      );
    });
  });

  group('verification forwarding', () {
    final instant = DateTime.utc(2026, 6, 1, 0, 0, 0, 123, 456);
    final ms = instant.millisecondsSinceEpoch;
    for (final (policy, expected, key, other) in [
      (
        VerificationTime.exact(instant),
        ffi.VerificationTime.exact(PlatformInt64Util.from(ms)),
        'verification_time',
        'min_verification_time',
      ),
      (
        VerificationTime.atLeast(instant),
        ffi.VerificationTime.atLeast(PlatformInt64Util.from(ms + 1)),
        'min_verification_time',
        'verification_time',
      ),
    ]) {
      for (final route in ['singleton', 'client']) {
        for (final mode in ClockMode.values) {
          test('$key $route ${mode.name}: every warm and burst call', () async {
            final out = _Recorder();
            final client = route == 'client' ? NtsClient() : null;
            if (client != null) addTearDown(client.dispose);
            mockApi.calls.clear();
            switch (mode) {
              case ClockMode.legacy:
                await runLegacyHost(
                  pqHost,
                  out,
                  client: client,
                  requiredBackend: null,
                  verificationTime: policy,
                );
              case ClockMode.strict:
                await runStrictHost(
                  pqHost,
                  out,
                  client: client,
                  context: StrictClockContext.resolveForTesting(),
                  requiredBackend: null,
                  verificationTime: policy,
                );
              case ClockMode.compare:
                await runCompareHost(
                  pqHost,
                  out,
                  client: client,
                  context: StrictClockContext.resolveForTesting(),
                  requiredBackend: null,
                  verificationTime: policy,
                );
            }
            expect(out.successes, hasLength(mode == ClockMode.compare ? 3 : 1));
            final burst = [
              ('$route warm', expected),
              for (var i = 0; i < 8; i++) ('$route query', expected),
            ];
            expect(mockApi.calls, [
              ...burst,
              if (mode == ClockMode.compare) ...burst,
            ]);
          });
        }
      }

      test('$key alone appears in the CLI clock records', () async {
        final iso = instant.toIso8601String();
        final result = await Process.run('dart', [
          'bin/nts_cli.dart',
          '--mock',
          '--json',
          '--clock-mode=legacy',
          '--trust-mode=bundled-only',
          '--${key.replaceAll('_', '-')}=$iso',
          pqHost.host,
        ]);
        expect(result.exitCode, 0, reason: result.stderr as String);
        final records = const LineSplitter()
            .convert(result.stdout as String)
            .map(jsonDecode)
            .cast<Map>()
            .toList();
        expect(records.map((r) => r['event']), [
          'start',
          'success',
          'dns_pool_stats',
        ]);
        for (final record in records) {
          expect(record[key], iso);
          expect(record, isNot(contains(other)));
        }
      });
    }
  });

  group('runLegacyHost', () {
    test(
      'reports start then one success, on the default client path',
      () async {
        final out = _Recorder();

        final time = await runLegacyHost(
          pqHost,
          out,
          client: null,
          requiredBackend: null,
          verificationTime: null,
        );

        expect(time, isNotNull);
        expect(out.events, [
          'start nts_get_time time.xargs.org',
          'success nts_get_time time.xargs.org',
        ]);
        final ok = out.successes.single;
        expect(ok.text, startsWith('OK '));
        expect(ok.json['clock'], 'legacy');
        expect(ok.json['trust_backend'], 'platform');
        expect(ok.json['samples_used'], greaterThan(0));
      },
    );

    test('routes through a caller-minted client when given one', () async {
      final out = _Recorder();
      final client = NtsClient();
      addTearDown(client.dispose);

      final time = await runLegacyHost(
        pqHost,
        out,
        client: client,
        requiredBackend: null,
        verificationTime: null,
      );

      expect(time, isNotNull);
      expect(out.successes, hasLength(1));
    });

    test('a failure is reported once and yields no result', () async {
      final out = _Recorder();
      final client = NtsClient(cryptoPolicy: CryptoPolicy.strictPostQuantum);
      addTearDown(client.dispose);

      final time = await runLegacyHost(
        classicalHost,
        out,
        client: client,
        requiredBackend: null,
        verificationTime: null,
      );

      expect(time, isNull);
      expect(out.successes, isEmpty);
      expect(out.failures, hasLength(1));
      expect(out.failures.single.error, isA<NtsErrorKeProtocol>());
      expect(out.failures.single.source, 'nts_get_time');
    });

    test('a backend other than the required one is a mismatch, not a '
        'success', () async {
      final out = _Recorder();

      final time = await runLegacyHost(
        pqHost,
        out,
        client: null,
        requiredBackend: TrustBackend.webpkiRoots,
        verificationTime: null,
      );

      expect(time, isNull);
      expect(out.successes, isEmpty);
      expect(out.mismatches, hasLength(1));
      expect(out.mismatches.single.required, TrustBackend.webpkiRoots);
      expect(out.mismatches.single.actual, TrustBackend.platform);
    });

    test('the required backend passes', () async {
      final out = _Recorder();

      final time = await runLegacyHost(
        pqHost,
        out,
        client: null,
        requiredBackend: TrustBackend.platform,
        verificationTime: null,
      );

      expect(time, isNotNull);
      expect(out.mismatches, isEmpty);
    });
  });

  group('runStrictHost', () {
    test(
      'binds the result to the context and reports its provenance',
      () async {
        final out = _Recorder();
        final context = StrictClockContext.resolveForTesting();

        final run = await runStrictHost(
          pqHost,
          out,
          client: null,
          context: context,
          requiredBackend: null,
          verificationTime: null,
        );

        expect(run, isNotNull);
        expect(identical(run!.context, context), isTrue);
        expect(out.events, [
          'start nts_get_time_strict time.xargs.org',
          'success nts_get_time_strict time.xargs.org',
        ]);
        final ok = out.successes.single;
        expect(ok.json['clock'], 'strict');
        expect(ok.json['clock_provenance'], 'testInjected');
        expect(ok.json['clock_generation'], 1);
        expect(ok.text, contains('clock=testInjected'));
      },
    );

    test('a failed handshake leaves the context valid', () async {
      final out = _Recorder();
      final context = StrictClockContext.resolveForTesting();
      final client = NtsClient(cryptoPolicy: CryptoPolicy.strictPostQuantum);
      addTearDown(client.dispose);

      final run = await runStrictHost(
        classicalHost,
        out,
        client: client,
        context: context,
        requiredBackend: null,
        verificationTime: null,
      );

      expect(run, isNull);
      expect(out.failures.single.error, isA<NtsErrorKeProtocol>());
      expect(context.isValid, isTrue);
    });

    test('an invalidated context fails closed with a clock fault, before '
        'any result', () async {
      final out = _Recorder();
      final context = StrictClockContext.resolveForTesting()..invalidate();

      final run = await runStrictHost(
        pqHost,
        out,
        client: null,
        context: context,
        requiredBackend: null,
        verificationTime: null,
      );

      expect(run, isNull);
      expect(out.successes, isEmpty);
      expect(out.failures.single.error, isA<NtsErrorClockFault>());
    });

    test('a clock fault during the call invalidates the context and is '
        'reported once', () async {
      final out = _Recorder();
      final context = StrictClockContext.resolveForTesting();
      addTearDown(() => mockApi.faultNextStrictRead = false);
      mockApi.faultNextStrictRead = true;

      final run = await runStrictHost(
        pqHost,
        out,
        client: null,
        context: context,
        requiredBackend: null,
        verificationTime: null,
      );

      expect(run, isNull);
      expect(out.successes, isEmpty);
      expect(out.failures.single.error, isA<NtsErrorClockFault>());
      expect(context.isValid, isFalse);

      // The run reports that the context did not survive.
      reportStrictClockState(out, context);
      final state = out.notes.single;
      expect(state.level, 'WARN');
      expect(state.event, 'context_state');
      expect(state.json['valid'], false);
      expect(state.json['invalidation_reason'], isNotNull);
    });

    test('a backend mismatch replaces the success', () async {
      final out = _Recorder();

      final run = await runStrictHost(
        pqHost,
        out,
        client: null,
        context: StrictClockContext.resolveForTesting(),
        requiredBackend: TrustBackend.custom,
        verificationTime: null,
      );

      expect(run, isNull);
      expect(out.mismatches, hasLength(1));
      expect(out.successes, isEmpty);
    });
  });

  group('runCompareHost', () {
    test('reports both halves then the comparison, in order', () async {
      final out = _Recorder();

      await runCompareHost(
        pqHost,
        out,
        client: null,
        context: StrictClockContext.resolveForTesting(),
        requiredBackend: null,
        verificationTime: null,
      );

      expect(out.events, [
        'start nts_compare_clocks time.xargs.org',
        'start nts_get_time time.xargs.org',
        'success nts_get_time time.xargs.org',
        'start nts_get_time_strict time.xargs.org',
        'success nts_get_time_strict time.xargs.org',
        'success nts_compare_clocks time.xargs.org',
      ]);
      final comparison = out.successes.last;
      expect(comparison.text, startsWith('Δ(strict−legacy)='));
      expect(comparison.json['delta_micros'], isA<int>());
      expect(comparison.json['uncertainty_micros'], isA<int>());
      expect(
        (comparison.json['strict']!
            as Map<String, Object?>)['clock_provenance'],
        'testInjected',
      );
    });

    test('when a half fails the comparison is flagged incomplete and the '
        'failing half is still reported', () async {
      final out = _Recorder();
      final client = NtsClient(cryptoPolicy: CryptoPolicy.strictPostQuantum);
      addTearDown(client.dispose);

      await runCompareHost(
        classicalHost,
        out,
        client: client,
        context: StrictClockContext.resolveForTesting(),
        requiredBackend: null,
        verificationTime: null,
      );

      expect(out.successes, isEmpty);
      expect(out.failures.map((f) => f.source), [
        'nts_get_time',
        'nts_get_time_strict',
      ]);
      final note = out.notes.single;
      expect(note.level, 'WARN');
      expect(note.source, 'nts_compare_clocks');
      expect(note.event, 'incomplete');
      expect(note.text, contains('legacy and strict path produced no time'));
      expect(note.json['missing'], ['legacy', 'strict']);
    });

    test('only the strict half missing is named as such', () async {
      final out = _Recorder();
      final context = StrictClockContext.resolveForTesting()..invalidate();

      await runCompareHost(
        pqHost,
        out,
        client: null,
        context: context,
        requiredBackend: null,
        verificationTime: null,
      );

      expect(out.successes.map((s) => s.source), ['nts_get_time']);
      expect(out.notes.single.json['missing'], ['strict']);
    });

    test(
      'skips the strict half when legacy succeeds with a kissCode',
      () async {
        addTearDown(mockApi.resetRefusal);
        mockApi
          ..resetRefusal()
          ..refuseAfterQueries = 1
          ..refuseCode = 'RATE';
        final out = _Recorder();

        await runCompareHost(
          pqHost,
          out,
          client: null,
          context: StrictClockContext.resolveForTesting(),
          requiredBackend: null,
          verificationTime: null,
        );

        expect(out.events, [
          'start nts_compare_clocks time.xargs.org',
          'start nts_get_time time.xargs.org',
          'success nts_get_time time.xargs.org',
          'note:WARN nts_compare_clocks incomplete time.xargs.org',
        ]);
        expect(out.successes.single.text, contains('kiss=RATE'));
        expect(out.successes.single.json['kiss_code'], 'RATE');
        final note = out.notes.single;
        expect(note.level, 'WARN');
        expect(note.event, 'incomplete');
        expect(note.text, contains('RATE'));
        expect(note.json, {
          'missing': ['strict'],
          'kiss_code': 'RATE',
        });
      },
    );

    test('skips the strict half when legacy fails with a kissCode', () async {
      addTearDown(mockApi.resetRefusal);
      mockApi
        ..resetRefusal()
        ..refuseAfterQueries = 0
        ..refuseCode = 'DENY';
      final out = _Recorder();

      await runCompareHost(
        pqHost,
        out,
        client: null,
        context: StrictClockContext.resolveForTesting(),
        requiredBackend: null,
        verificationTime: null,
      );

      expect(out.events, [
        'start nts_compare_clocks time.xargs.org',
        'start nts_get_time time.xargs.org',
        'failure nts_get_time time.xargs.org',
        'note:WARN nts_compare_clocks incomplete time.xargs.org',
      ]);
      expect(out.successes, isEmpty);
      final note = out.notes.single;
      expect(note.level, 'WARN');
      expect(note.event, 'incomplete');
      expect(note.text, contains('DENY'));
      expect(note.json, {
        'missing': ['legacy', 'strict'],
        'kiss_code': 'DENY',
      });
    });
  });

  group('resolveStrictClockForRun', () {
    test('reports the resolved clock and returns the context', () {
      final out = _Recorder();

      final context = resolveStrictClockForRun(
        out,
        resolve: StrictClockContext.resolveForTesting,
      );

      expect(context, isNotNull);
      final note = out.notes.single;
      expect(note.level, 'INFO');
      expect(note.source, 'strict_clock');
      expect(note.event, 'resolved');
      expect(note.host, '-');
      expect(note.text, startsWith('Resolved strict clock: testInjected '));
      expect(note.json['clock_provenance'], 'testInjected');
    });

    test('on the mock bridge the production resolver is refused, with the '
        'reason and the way out', () {
      final out = _Recorder();

      final context = resolveStrictClockForRun(out);

      expect(context, isNull);
      final note = out.notes.single;
      expect(note.level, 'WARN');
      expect(note.event, 'error');
      expect(note.text, startsWith('Strict clock unavailable:'));
      expect(note.text, contains('legacy mode still works'));
      expect(note.json['error_type'], 'StrictClockMockOnly');
      expect(note.json['hint'], isNotNull);
      expect(note.json['severity'], 'warn');
    });

    test('an unexpected failure is reported as unhandled, not swallowed', () {
      final out = _Recorder();

      final context = resolveStrictClockForRun(
        out,
        resolve: () => throw StateError('boom'),
      );

      expect(context, isNull);
      expect(out.unhandledErrors.single.source, 'strict_clock');
      expect(out.notes, isEmpty);
    });

    test('exit status for an unavailable strict clock is EX_UNAVAILABLE', () {
      expect(kExitStrictClockUnavailable, 69);
    });
  });

  group('reportStrictClockState', () {
    test('a context that survived is an INFO record', () {
      final out = _Recorder();

      reportStrictClockState(out, StrictClockContext.resolveForTesting());

      final note = out.notes.single;
      expect(note.level, 'INFO');
      expect(note.json, {'valid': true, 'invalidation_reason': null});
    });

    test('reads the context first, so a failure it has not yet seen is '
        'still caught', () {
      addTearDown(() => mockApi.faultNextStrictRead = false);
      final out = _Recorder();
      final context = StrictClockContext.resolveForTesting();
      // As far as the context knows, nothing has gone wrong: this is the
      // state after a fault lands during the last call without the Dart
      // side reading the clock again.
      expect(context.isValid, isTrue);
      mockApi.faultNextStrictRead = true;

      reportStrictClockState(out, context);

      expect(
        mockApi.faultNextStrictRead,
        isFalse,
        reason: 'the report must read the clock rather than trust the cache',
      );
      final note = out.notes.single;
      expect(note.level, 'WARN');
      expect(note.json['valid'], false);
      expect(note.json['invalidation_reason'], isNotNull);
      expect(context.isValid, isFalse);
    });

    test('a healthy context stays valid after the probe read', () {
      final out = _Recorder();
      final context = StrictClockContext.resolveForTesting();

      reportStrictClockState(out, context);
      reportStrictClockState(out, context);

      expect(out.notes.map((n) => n.level), ['INFO', 'INFO']);
      expect(context.isValid, isTrue);
    });

    test('an explicitly invalidated context names the reason', () {
      final out = _Recorder();
      final context = StrictClockContext.resolveForTesting()..invalidate();

      reportStrictClockState(out, context);

      final note = out.notes.single;
      expect(note.level, 'WARN');
      expect(
        note.json['invalidation_reason'],
        StrictClockInvalidationReason.explicit.name,
      );
      expect(note.text, contains('explicit'));
    });
  });
}
