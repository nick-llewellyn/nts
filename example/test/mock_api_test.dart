// Unit tests for `MockNtsApi` singleton trust-status accounting.
// ignore_for_file: implementation_imports, invalid_use_of_internal_member

import 'dart:math';

import 'package:flutter_test/flutter_test.dart';
// ignore: depend_on_referenced_packages
import 'package:nts/src/ffi/api/nts.dart'
    show NtsError_Authentication, NtsServerSpec, TrustBackend;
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
}
