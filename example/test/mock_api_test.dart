// Unit tests for `MockNtsApi`: singleton trust-status accounting and the
// strict post-quantum refusal wording.
// ignore_for_file: implementation_imports, invalid_use_of_internal_member

import 'dart:math';

import 'package:flutter_test/flutter_test.dart';
// ignore: depend_on_referenced_packages
import 'package:nts/src/ffi/api/nts.dart'
    show
        CryptoPolicy,
        NtsError_Authentication,
        NtsError_Network,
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

void main() {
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
        throwsA(isA<NtsError_Authentication>()),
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
    // The real engine's wording for a server that turns the strict
    // ClientHello down with a `handshake_failure` alert, from
    // `strict_pq_refusal_message` in rust/src/nts/ke.rs. Pinned here as a
    // literal, independently of the mock, so a change to either side has
    // to be made on purpose. The Rust tests pin the same text.
    const realAlertRefusal =
        'server does not appear to support the strict post-quantum policy '
        '(ML-KEM key exchange with a 256-bit TLS 1.3 cipher suite): it '
        'rejected the TLS handshake (received fatal alert: HandshakeFailure)';

    // Catalog hosts, as the mock classifies them through
    // `kKnownPostQuantumHosts`.
    const classicalHost = 'time.cloudflare.com';
    const pqHost = 'time.xargs.org';

    NtsServerSpec spec(String host) => NtsServerSpec(host: host, port: 4460);

    test('a classical-only host is refused with the engine wording, as '
        'Network, on both client entry points', () async {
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
        expect(error, isA<NtsError_Network>(), reason: entry.key);
        final network = error! as NtsError_Network;
        expect(network.message, realAlertRefusal, reason: entry.key);
        // The real engine attributes a post-build failure to the trust
        // backend; the mock does too.
        expect(network.trustBackend, isNotNull, reason: entry.key);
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
          isA<NtsError_Network>().having(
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
