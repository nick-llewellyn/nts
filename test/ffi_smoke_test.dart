// Smoke test for the flutter_rust_bridge codegen pipeline.
//
// Validates that:
//   1. Codegen produced Dart bindings for the NTS surface (`ntsQuery`,
//      `ntsWarmCookies`).
//   2. The bindings carry the expected signatures and that calls dispatch
//      through `NtsRustLibApi` so mock implementations can intercept them.
//   3. The bridge can be initialized in mock mode without loading the
//      native dylib (Native Assets bundling is covered separately).

// This test deliberately exercises the FRB layer directly — it is the
// contract test for the codegen pipeline, not for the hand-written
// wrapper in `lib/src/api/`. All types and functions are imported from
// the FFI module so the signatures asserted here are FRB's, not the
// wrapper's. The companion wrapper-layer smoke test lives in
// `test/api_smoke_test.dart`.
// ignore_for_file: implementation_imports

import 'dart:io' show Directory, File, Platform, Process;
import 'dart:typed_data' show Uint16List;

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart'
    show ExternalLibrary, PlatformInt64Util;
import 'package:flutter_test/flutter_test.dart';
import 'package:nts/src/ffi/api/nts.dart'
    show
        NtsClockBackend,
        NtsError,
        NtsServerSpec,
        NtsTimeSample,
        NtsWarmCookiesOutcome,
        PhaseTimings,
        TimeoutPhase,
        TrustBackend,
        VerificationTime,
        ntsQuery,
        ntsWarmCookies;
import 'package:nts/src/ffi/frb_generated.dart';

class _FakeNtsRustLibApi implements NtsRustLibApi {
  @override
  Future<void> crateApiSimpleInitApp() async {}

  @override
  Future<NtsTimeSample> crateApiNtsNtsQuery({
    required NtsServerSpec spec,
    required int timeoutMs,
    required int dnsConcurrencyCap,
    VerificationTime? verificationTime,
  }) async => NtsTimeSample(
    utcUnixMicros: PlatformInt64Util.from(1_777_334_400 * 1000000),
    roundTripMicros: PlatformInt64Util.from(12_500),
    serverStratum: 1,
    aeadId: 15,
    freshCookies: 1,
    phaseTimings: _zeroPhaseTimings(),
    trustBackend: TrustBackend.platform,
    recvBoottimeMicros: PlatformInt64Util.from(0),
    recvClockGeneration: PlatformInt64Util.from(0),
    recvClockBackend: NtsClockBackend.appleContinuous,
    offsetMicros: PlatformInt64Util.from(0),
    peerDelayMicros: PlatformInt64Util.from(0),
    rootDelayMicros: PlatformInt64Util.from(0),
    rootDispersionMicros: PlatformInt64Util.from(0),
    serverPrecision: 0,
    keWarnings: Uint16List(0),
  );

  @override
  Future<NtsWarmCookiesOutcome> crateApiNtsNtsWarmCookies({
    required NtsServerSpec spec,
    required int timeoutMs,
    required int dnsConcurrencyCap,
    VerificationTime? verificationTime,
  }) async => NtsWarmCookiesOutcome(
    freshCookies: 8,
    phaseTimings: _zeroPhaseTimings(),
    trustBackend: TrustBackend.platform,
    keWarnings: Uint16List(0),
  );

  @override
  Future<PhaseTimings> crateApiNtsPhaseTimingsDefault() async =>
      _zeroPhaseTimings();

  @override
  dynamic noSuchMethod(Invocation invocation) =>
      throw UnsupportedError('mock api: ${invocation.memberName} not stubbed');
}

PhaseTimings _zeroPhaseTimings() => PhaseTimings(
  dnsMicros: PlatformInt64Util.from(0),
  connectMicros: PlatformInt64Util.from(0),
  tlsHandshakeMicros: PlatformInt64Util.from(0),
  keRecordIoMicros: PlatformInt64Util.from(0),
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUpAll(() {
    NtsRustLib.initMock(api: _FakeNtsRustLibApi());
  });

  group('FRB toolchain smoke test', () {
    test('ntsQuery() dispatches through the mock api', () async {
      const spec = NtsServerSpec(host: 'time.example', port: 4460);
      // FFI surface: every parameter is `required` per FRB v2 codegen,
      // so the wrapper-layer omission convenience does not apply here.
      // The literal `4` is an arbitrary in-range non-zero value chosen
      // because `_FakeNtsRustLibApi` ignores the parameter; this file
      // intentionally imports nothing from the public layer (see the
      // file-level comment), so the wrapper's `kDefaultDnsConcurrencyCap`
      // is deliberately not referenced here.
      final sample = await ntsQuery(
        spec: spec,
        timeoutMs: 5000,
        dnsConcurrencyCap: 4,
      );
      expect(sample.aeadId, 15);
      expect(sample.serverStratum, 1);
      expect(sample.freshCookies, 1);
      expect(sample.roundTripMicros.toInt(), 12_500);
    });

    test('ntsWarmCookies() dispatches through the mock api', () async {
      const spec = NtsServerSpec(host: 'time.example', port: 4460);
      // See the comment on the matching ntsQuery test above for why
      // `dnsConcurrencyCap` is hard-coded rather than omitted here.
      final outcome = await ntsWarmCookies(
        spec: spec,
        timeoutMs: 5000,
        dnsConcurrencyCap: 4,
      );
      expect(outcome.freshCookies, 8);
      expect(outcome.phaseTimings, isA<PhaseTimings>());
    });

    test('NtsError variants construct and equality is value-based', () {
      const a = NtsError.timeout(phase: TimeoutPhase.ntp);
      const b = NtsError.timeout(phase: TimeoutPhase.ntp);
      const c = NtsError.invalidSpec('host empty');
      const d = NtsError.timeout(phase: TimeoutPhase.dnsSaturation);
      expect(a, equals(b));
      expect(a, isNot(equals(c)));
      expect(a, isNot(equals(d)));
      expect(c.toString(), contains('host empty'));
    });

    test('NtsRustLib.instance.rustContentHash rotated away from pre-13.0 '
        'wire layout', () {
      // The 12.0.0 bridge content hash (before `Option<i64>` became the
      // tagged `Option<VerificationTime>` enum). Versioning the exported
      // bridge surface rotates `rustContentHash`, so an old native library
      // is rejected at init instead of silently misinterpreting the new
      // SSE argument frame. 13.0 introduced the marker as
      // `nts_bridge_abi_v13`; 14.0 renamed it to `nts_bridge_abi_v14`,
      // then to `nts_bridge_abi_v14_r2` when `cert_reason` was added to
      // `NtsError::KeProtocol`, then to `nts_bridge_abi_v14_r3` when
      // `cause` was added to `NtsError::Network`.
      const pre13ContentHash = -179750661;
      const preCertReason14ContentHash = 239973011;
      const preNetworkCause14ContentHash = -400566969;
      expect(NtsRustLib.instance.rustContentHash, isNot(pre13ContentHash));
      expect(
        NtsRustLib.instance.rustContentHash,
        isNot(preCertReason14ContentHash),
      );
      expect(
        NtsRustLib.instance.rustContentHash,
        isNot(preNetworkCause14ContentHash),
      );
    });

    // Later releases changed the dispatch indices (13.1) and the layouts of
    // `NtsError.NtpProtocol` (14.0), `NtsError.KeProtocol` (`cert_reason`,
    // 14.0-r2), and `NtsError.Network` (`cause`, 14.0-r3). Refuse an
    // otherwise valid older library before dispatching through that table or
    // decoding its frames.
    for (final (version, oldHash) in [
      ('pre-13.0', -179750661),
      ('13.0.0', 990882199),
      ('13.1.0', 1698094137),
      ('14.0-r1', 239973011),
      ('14.0-r2', -400566969),
    ]) {
      test(
        'NtsRustLib.init() rejects a $version native library',
        () async {
          // Compile a 2-line real shared library exporting only the old
          // `frb_get_rust_content_hash` symbol and pass it through the real
          // `ExternalLibrary.open` -> `NtsRustLib.init` path.
          final tmp = Directory.systemTemp.createTempSync('nts_abi_guard_');
          try {
            final src = File('${tmp.path}/old_abi.c')
              ..writeAsStringSync(
                '#include <stdint.h>\n'
                'int32_t frb_get_rust_content_hash(void) { return $oldHash; }\n',
              );
            final libPath = Platform.isMacOS
                ? '${tmp.path}/libold_abi.dylib'
                : '${tmp.path}/libold_abi.so';
            final compile = Process.runSync('cc', [
              if (Platform.isMacOS) '-dynamiclib' else ...['-shared', '-fPIC'],
              '-o',
              libPath,
              src.path,
            ]);
            expect(
              compile.exitCode,
              0,
              reason: 'compiling test shim failed: ${compile.stderr}',
            );

            NtsRustLib.dispose();
            try {
              await expectLater(
                NtsRustLib.init(externalLibrary: ExternalLibrary.open(libPath)),
                throwsA(
                  isA<StateError>().having(
                    (e) => e.message,
                    'message',
                    allOf(
                      contains('Content hash on Dart side'),
                      contains('Rust side ($oldHash)'),
                    ),
                  ),
                ),
              );
              expect(NtsRustLib.instance.initialized, isFalse);
            } finally {
              NtsRustLib.initMock(api: _FakeNtsRustLibApi());
            }
          } finally {
            tmp.deleteSync(recursive: true);
          }
        },
        skip: !Platform.isMacOS && !Platform.isLinux
            ? 'Requires POSIX cc on macOS/Linux to compile temporary shared library'
            : false,
      );
    }
  });
}
