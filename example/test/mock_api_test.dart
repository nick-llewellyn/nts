// Unit tests for `MockNtsApi`: singleton trust-status accounting and the
// strict post-quantum refusal wording.
// ignore_for_file: implementation_imports, invalid_use_of_internal_member

import 'dart:io';
import 'dart:math';

import 'package:flutter_test/flutter_test.dart';
// ignore: depend_on_referenced_packages
import 'package:nts/src/ffi/api/nts.dart'
    show
        CryptoPolicy,
        NtsError_Authentication,
        NtsError_InvalidSpec,
        NtsError_KeProtocol,
        NtsServerSpec,
        TrustBackend,
        TrustMode;
import 'package:nts_example/src/mock_api.dart' show MockNtsApi;

/// Deterministic [Random] that always returns zero so `nextInt(200) == 0`
/// deterministically triggers `MockNtsApi`'s synthetic AEAD failure branch.
class _FixedZeroRandom implements Random {
  @override
  bool nextBool() => false;

  @override
  double nextDouble() => 0;

  @override
  int nextInt(int max) => 0;
}

/// The text in `rust/src/nts/ke/testdata/strict_pq_alert_refusal.txt`, found
/// by walking up from the working directory (the tests run from `example/`).
String _readSharedAlertRefusal() {
  const relative = ['rust', 'src', 'nts', 'ke', 'testdata'];
  var dir = Directory.current.absolute;
  for (var i = 0; i < 6; i++) {
    final file = File(
      [
        dir.path,
        ...relative,
        'strict_pq_alert_refusal.txt',
      ].join(Platform.pathSeparator),
    );
    if (file.existsSync()) return file.readAsStringSync().trim();
    dir = dir.parent;
  }
  throw StateError(
    'rust/src/nts/ke/testdata/strict_pq_alert_refusal.txt not found above '
    '${Directory.current.path}',
  );
}

void main() {
  group('TLS server names', () {
    for (final policy in [
      null,
      CryptoPolicy.standard,
      CryptoPolicy.strictPostQuantum,
    ]) {
      test(
        '$policy validates before backend selection or peer refusal',
        () async {
          final api = MockNtsApi(random: _FixedZeroRandom());
          final client = policy == null
              ? null
              : api.crateApiNtsNtsClientWithPolicy(
                  trustMode: const TrustMode.platformOnly(),
                  cryptoPolicy: policy,
                );
          for (final host in [
            'a..b',
            '[::1]',
            '::1%lo',
            '::1\x00bad',
            '-bad',
            'bad-',
            'a.123',
            'a.0xFF',
            '127.0.0.01',
            '127.0.0.1.',
            '127.1',
            '256.0.0.1',
            'a b',
            'café.example',
            '${'a' * 64}.test',
            '${'a.' * 126}aa',
          ]) {
            final spec = NtsServerSpec(host: host, port: 4460);
            final invalid = throwsA(
              isA<NtsError_InvalidSpec>().having(
                (e) => e.field0,
                'diagnostic',
                startsWith('host is not a valid TLS server name'),
              ),
            );
            await expectLater(
              client == null
                  ? api.crateApiNtsNtsQuery(
                      spec: spec,
                      timeoutMs: 5000,
                      dnsConcurrencyCap: 4,
                    )
                  : api.crateApiNtsNtsClientQuery(
                      that: client,
                      spec: spec,
                      timeoutMs: 5000,
                      dnsConcurrencyCap: 4,
                    ),
              invalid,
              reason: host,
            );
            await expectLater(
              client == null
                  ? api.crateApiNtsNtsWarmCookies(
                      spec: spec,
                      timeoutMs: 5000,
                      dnsConcurrencyCap: 4,
                    )
                  : api.crateApiNtsNtsClientWarmCookies(
                      that: client,
                      spec: spec,
                      timeoutMs: 5000,
                      dnsConcurrencyCap: 4,
                    ),
              invalid,
              reason: host,
            );
          }
          final status = api.crateApiNtsNtsTrustStatus();
          expect(status.defaultClientBackend, isNull);
          expect(status.defaultBackendPlatformCount.toInt(), 0);
        },
      );
    }

    test(
      'valid DNS and bare IP addresses reach simulated operations',
      () async {
        final api = MockNtsApi(random: _FixedZeroRandom());
        final client = api.crateApiNtsNtsClientWithPolicy(
          trustMode: const TrustMode.bundledOnly(),
          cryptoPolicy: CryptoPolicy.standard,
        );
        for (final host in [
          'clock.example.',
          '_clock.example',
          'localhost',
          '127.0.0.1',
          '::1',
          '2001:db8::42',
        ]) {
          final spec = NtsServerSpec(host: host, port: 4460);
          await api.crateApiNtsNtsWarmCookies(
            spec: spec,
            timeoutMs: 5000,
            dnsConcurrencyCap: 4,
          );
          // The zero draw reaches the synthetic failure only after validation.
          await expectLater(
            api.crateApiNtsNtsQuery(
              spec: spec,
              timeoutMs: 5000,
              dnsConcurrencyCap: 4,
            ),
            throwsA(isA<NtsError_Authentication>()),
          );
          await api.crateApiNtsNtsClientQuery(
            that: client,
            spec: spec,
            timeoutMs: 5000,
            dnsConcurrencyCap: 4,
          );
          await api.crateApiNtsNtsClientWarmCookies(
            that: client,
            spec: spec,
            timeoutMs: 5000,
            dnsConcurrencyCap: 4,
          );
        }
      },
    );
  });

  group('MockNtsApi singleton trust status', () {
    test('records platform backend and increments platform counter before '
        'synthetic AEAD authentication error', () async {
      final api = MockNtsApi(random: _FixedZeroRandom());

      final before = api.crateApiNtsNtsTrustStatus();
      expect(before.defaultClientBackend, isNull);
      expect(before.defaultBackendPlatformCount.toInt(), 0);
      expect(before.defaultBackendHybridCount.toInt(), 0);
      expect(before.defaultBackendWebpkiCount.toInt(), 0);
      expect(before.defaultBackendCustomCount.toInt(), 0);

      await expectLater(
        api.crateApiNtsNtsQuery(
          spec: const NtsServerSpec(host: 'time.cloudflare.com', port: 4460),
          timeoutMs: 5000,
          dnsConcurrencyCap: 4,
        ),
        throwsA(
          isA<NtsError_Authentication>().having(
            (error) => error.trustBackend,
            'backend',
            TrustBackend.platform,
          ),
        ),
      );

      final after = api.crateApiNtsNtsTrustStatus();
      expect(after.defaultClientBackend, TrustBackend.platform);
      expect(after.defaultBackendPlatformCount.toInt(), 1);
      expect(after.defaultBackendHybridCount.toInt(), 0);
      expect(after.defaultBackendWebpkiCount.toInt(), 0);
      expect(after.defaultBackendCustomCount.toInt(), 0);
      expect(after.androidPlatformInitSucceeded, isFalse);
      expect(after.androidHybridFallbackCount.toInt(), 0);
    });
  });

  group('MockNtsApi strict post-quantum refusal', () {
    // The engine's message for a server that turns the strict ClientHello
    // down with a `handshake_failure` alert. It lives in one file that the
    // Rust test `strict_pq_alert_refusal_matches_the_text_the_example_mock_uses`
    // compares the engine's output to, and this group compares the mock's to,
    // so neither side can change the wording without the other's test failing.
    final realAlertRefusal = _readSharedAlertRefusal();

    // Catalog hosts, as the mock classifies them through
    // `kKnownPostQuantumHosts`.
    const classicalHost = 'time.cloudflare.com';
    const pqHost = 'time.xargs.org';

    NtsServerSpec spec(String host) => NtsServerSpec(host: host, port: 4460);

    test('a classical-only host is refused with the engine wording, as '
        'KeProtocol, on both client entry points', () async {
      final api = MockNtsApi(random: _FixedZeroRandom());
      final client = api.crateApiNtsNtsClientWithPolicy(
        trustMode: const TrustMode.platformWithFallback(),
        cryptoPolicy: CryptoPolicy.strictPostQuantum,
      );

      final entryPoints = <String, Future<Object?> Function()>{
        'query': () => api.crateApiNtsNtsClientQuery(
          that: client,
          spec: spec(classicalHost),
          timeoutMs: 5000,
          dnsConcurrencyCap: 4,
        ),
        'warmCookies': () => api.crateApiNtsNtsClientWarmCookies(
          that: client,
          spec: spec(classicalHost),
          timeoutMs: 5000,
          dnsConcurrencyCap: 4,
        ),
      };
      for (final entry in entryPoints.entries) {
        final error = await entry.value().then<Object?>(
          (_) => null,
          onError: (Object e) => e,
        );
        expect(error, isA<NtsError_KeProtocol>(), reason: entry.key);
        final keProtocol = error! as NtsError_KeProtocol;
        expect(keProtocol.message, realAlertRefusal, reason: entry.key);
        // The real engine attributes a post-build failure to the trust
        // backend; the mock does too.
        expect(keProtocol.trustBackend, isNotNull, reason: entry.key);
      }
    });

    test('the refusal carries the substring the guide tells callers to '
        'match on', () async {
      final api = MockNtsApi(random: _FixedZeroRandom());
      final client = api.crateApiNtsNtsClientWithPolicy(
        trustMode: const TrustMode.platformWithFallback(),
        cryptoPolicy: CryptoPolicy.strictPostQuantum,
      );

      await expectLater(
        api.crateApiNtsNtsClientQuery(
          that: client,
          spec: spec(classicalHost),
          timeoutMs: 5000,
          dnsConcurrencyCap: 4,
        ),
        throwsA(
          isA<NtsError_KeProtocol>().having(
            (e) => e.message,
            'message',
            contains('support the strict post-quantum policy'),
          ),
        ),
      );
    });

    test('a known post-quantum host still succeeds under the strict policy, '
        'and the standard policy never refuses', () async {
      final api = MockNtsApi(random: _FixedZeroRandom());
      final strict = api.crateApiNtsNtsClientWithPolicy(
        trustMode: const TrustMode.platformWithFallback(),
        cryptoPolicy: CryptoPolicy.strictPostQuantum,
      );
      final standard = api.crateApiNtsNtsClientWithPolicy(
        trustMode: const TrustMode.platformWithFallback(),
        cryptoPolicy: CryptoPolicy.standard,
      );

      final pq = await api.crateApiNtsNtsClientQuery(
        that: strict,
        spec: spec(pqHost),
        timeoutMs: 5000,
        dnsConcurrencyCap: 4,
      );
      expect(pq.tlsKeyExchangeGroup, 0x11ec);
      expect(pq.aeadId, 17);

      final classical = await api.crateApiNtsNtsClientQuery(
        that: standard,
        spec: spec(classicalHost),
        timeoutMs: 5000,
        dnsConcurrencyCap: 4,
      );
      expect(classical.tlsKeyExchangeGroup, 0x001d);
    });
  });
}
