// Pure-function coverage for the formatting helpers shared between
// the on-screen log (`NtsController`) and the CLI (`bin/nts_cli.dart`).

import 'dart:convert';
import 'dart:io';
import 'dart:math' show Random;
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:nts/nts.dart'
    show
        ClockBackend,
        ClockFaultStage,
        ClockSourceDescriptor,
        CryptoPolicy,
        NtsClient,
        NtsDnsPoolStats,
        NtsError,
        NtsErrorAbiMismatch,
        NtsErrorAuthentication,
        NtsErrorClockFault,
        NtsErrorInternal,
        NtsErrorInvalidSpec,
        NtsErrorKeProtocol,
        NtsErrorNetwork,
        NtsErrorNoCookies,
        NtsErrorNtpProtocol,
        NtsErrorTimeout,
        NtsErrorTrustBackendUnavailable,
        NtsRustLib,
        NtsSyncedTime,
        NtsTimeSample,
        NtsWarmCookiesOutcome,
        PhaseTimings,
        StrictClockContext,
        StrictClockInvalidated,
        StrictClockInvalidationReason,
        StrictClockMockOnly,
        StrictClockProvenance,
        StrictClockUninitialized,
        StrictClockUnsupported,
        StrictSyncedTime,
        TimeoutPhase,
        TrustBackend,
        TrustMode;
import 'package:nts_example/src/mock_api.dart';
import 'package:nts_example/src/state/nts_format.dart';

void main() {
  setUpAll(() {
    // `formatGetTimeSuccess` fixtures construct NtsSyncedTime, whose
    // constructor captures a monotonic anchor from
    // MonotonicClock.instance — a StateError without bridge init.
    NtsRustLib.initMock(api: MockNtsApi());
  });

  group('formatRtt', () {
    test('sub-millisecond renders in microseconds', () {
      expect(formatRtt(750), '750µs');
    });

    test('sub-second renders in milliseconds with two decimals', () {
      expect(formatRtt(12_500), '12.50ms');
      expect(formatRtt(226_000), '226.00ms');
    });

    test('one second or more renders in seconds with two decimals', () {
      expect(formatRtt(1_000_000), '1.00s');
      expect(formatRtt(2_345_678), '2.35s');
    });
  });

  group('aeadLabel', () {
    test('known IANA ids resolve to their canonical names', () {
      expect(aeadLabel(15), 'AES-SIV-CMAC-256(15)');
      expect(aeadLabel(17), 'AES-SIV-CMAC-512(17)');
      expect(aeadLabel(30), 'AES-128-GCM-SIV(30)');
      expect(aeadLabel(31), 'AES-256-GCM-SIV(31)');
    });

    test('unknown ids fall back to "unknown(id)"', () {
      expect(aeadLabel(99), 'unknown(99)');
    });
  });

  group('formatTrustBackend', () {
    test('platform → short label', () {
      expect(formatTrustBackend(TrustBackend.platform), 'platform');
    });
    test('platformWithHybridFallback → short label', () {
      // `webpki-fallback` (not the former `platform+hybrid-fallback`):
      // the prior label was ambiguous about which root chain actually
      // authenticated. See the formatTrustBackend dartdoc for the
      // rename rationale (nts-t3p).
      expect(
        formatTrustBackend(TrustBackend.platformWithHybridFallback),
        'webpki-fallback',
      );
    });
    test('webpkiRoots → short label', () {
      expect(formatTrustBackend(TrustBackend.webpkiRoots), 'webpki-roots');
    });
  });

  group('formatCryptoPolicy / parseCryptoPolicy', () {
    test('round-trips every CryptoPolicy variant', () {
      for (final policy in CryptoPolicy.values) {
        expect(parseCryptoPolicy(formatCryptoPolicy(policy)), policy);
      }
      expect(kCryptoPolicyFlagValues, ['standard', 'strict-post-quantum']);
      expect(parseCryptoPolicy('invalid'), isNull);
    });
  });

  group('post-quantum classification & formatHandshakeCrypto', () {
    test(
      'identifies ML-KEM KX groups, 256-bit TLS ciphers, and 256-bit AEADs',
      () {
        for (final pqGroup in [
          0x0200,
          0x0201,
          0x0202,
          0x11eb,
          0x11ec,
          0x11ed,
        ]) {
          expect(isPostQuantumKeyExchangeGroup(pqGroup), isTrue);
        }
        for (final classical in [null, 0x0017, 0x0018, 0x001d, 0x001e]) {
          expect(isPostQuantumKeyExchangeGroup(classical), isFalse);
        }
        expect(is256BitTlsCipherSuite(0x1302), isTrue);
        expect(is256BitTlsCipherSuite(0x1303), isTrue);
        expect(is256BitTlsCipherSuite(0x1301), isFalse);
        expect(is256BitTlsCipherSuite(null), isFalse);
        expect(is256BitAead(17), isTrue);
        expect(is256BitAead(31), isTrue);
        expect(is256BitAead(15), isFalse);
        expect(is256BitAead(30), isFalse);
        expect(is256BitAead(null), isFalse);
      },
    );

    test('a missing or unfamiliar group is not a classical fallback', () {
      for (final group in [null, 0xaaaa]) {
        expect(KeyExchange.fromGroup(group), KeyExchange.unknown);
        final text = formatHandshakeCrypto(
          tlsKeyExchangeGroup: group,
          tlsCipherSuite: 0x1302,
          aeadId: 17,
        );
        expect(text, isNot(contains('Classical')));
        expect(text, isNot(contains('PQ')));
        expect(text, contains(group == null ? 'unavailable' : '0xaaaa'));
        expect(text, contains('AES-SIV-CMAC-512(17)'));
      }
    });

    test('formats PQ, classical, warm-only, and absent telemetry', () {
      expect(
        formatHandshakeCrypto(
          tlsKeyExchangeGroup: 0x11ec,
          tlsCipherSuite: 0x1302,
          aeadId: 17,
        ),
        'PQ · X25519MLKEM768(0x11ec) · TLS_AES_256_GCM_SHA384(0x1302) · '
        'AES-SIV-CMAC-512(17)',
      );
      expect(
        formatHandshakeCrypto(
          tlsKeyExchangeGroup: 0x001d,
          tlsCipherSuite: 0x1302,
          aeadId: 15,
        ),
        'Classical · X25519(0x001d) · TLS_AES_256_GCM_SHA384(0x1302) · '
        'AES-SIV-CMAC-256(15)',
      );
      expect(
        formatHandshakeCrypto(
          tlsKeyExchangeGroup: 0x11ec,
          tlsCipherSuite: 0x1303,
        ),
        'PQ · X25519MLKEM768(0x11ec) · '
        'TLS_CHACHA20_POLY1305_SHA256(0x1303)',
      );
      expect(
        formatHandshakeCrypto(),
        '(negotiated crypto telemetry unavailable)',
      );
    });
  });

  group('formatTrustMode', () {
    test('platformWithFallback → short label', () {
      expect(
        formatTrustMode(TrustMode.platformWithFallback),
        'platform-with-fallback',
      );
    });
    test('platformOnly → short label', () {
      expect(formatTrustMode(TrustMode.platformOnly), 'platform-only');
    });
    test('bundledOnly → short label', () {
      expect(formatTrustMode(TrustMode.bundledOnly), 'bundled-only');
    });
  });

  group('parseTrustMode', () {
    test('round-trips every formatTrustMode label', () {
      for (final mode in TrustMode.values) {
        expect(parseTrustMode(formatTrustMode(mode)), mode);
      }
    });

    test('kTrustModeFlagValues covers exactly the four modes', () {
      expect(
        kTrustModeFlagValues.map(parseTrustMode).toList(),
        TrustMode.values,
      );
    });

    test('unrecognised values return null', () {
      expect(parseTrustMode('platformOnly'), isNull);
      expect(parseTrustMode(''), isNull);
    });
  });

  group('parseTrustBackend', () {
    test('kTrustBackendFlagValues covers exactly the four backends', () {
      expect(
        kTrustBackendFlagValues.map(parseTrustBackend).toList(),
        TrustBackend.values,
      );
    });

    test('accepts the enum name in kebab form, not the display label', () {
      // formatTrustBackend renders this variant as `webpki-fallback`,
      // which names the anchor set that won rather than the mode, so it
      // is deliberately NOT accepted as a flag value.
      expect(
        parseTrustBackend('platform-with-hybrid-fallback'),
        TrustBackend.platformWithHybridFallback,
      );
      expect(parseTrustBackend('webpki-fallback'), isNull);
    });

    test('unrecognised values return null', () {
      expect(parseTrustBackend('webpkiRoots'), isNull);
      expect(parseTrustBackend(''), isNull);
    });
  });

  group('trustPolicyPairingError', () {
    // The helper duplicates the package's own pair validation so the
    // CLIs can reject a bad pairing before `initBridge`, which the
    // constructor runs after. Duplication means drift, so every case
    // below asserts the helper's verdict *and* the constructor's on
    // the same pairing rather than trusting the helper alone.
    for (final mode in TrustMode.values) {
      for (final roots in const [
        null,
        <int>[],
        <int>[1, 2, 3],
      ]) {
        final label = '$mode + ${roots == null ? 'null' : '${roots.length}B'}';
        test('agrees with the NtsClient constructor for $label', () {
          final helperError = trustPolicyPairingError(
            trustMode: mode,
            customRoots: roots,
          );
          NtsClient? client;
          Object? constructorError;
          try {
            client = NtsClient(trustMode: mode, customRoots: roots);
          } catch (e) {
            constructorError = e;
          } finally {
            client?.dispose();
          }
          expect(
            helperError == null,
            constructorError == null,
            reason: 'helper=$helperError constructor=$constructorError',
          );
        });
      }
    }

    test('rejects roots supplied against a non-custom mode', () {
      for (final mode in TrustMode.values.where((m) => m != TrustMode.custom)) {
        expect(
          trustPolicyPairingError(trustMode: mode, customRoots: const [1]),
          contains('--custom-roots can only be set'),
          reason: '$mode',
        );
      }
    });

    test('rejects custom mode with absent or empty roots', () {
      for (final roots in const [null, <int>[]]) {
        expect(
          trustPolicyPairingError(
            trustMode: TrustMode.custom,
            customRoots: roots,
          ),
          contains('requires a non-empty --custom-roots'),
        );
      }
    });
  });

  group('wipeCustomRoots', () {
    test('zeroes a mutable buffer in place, so aliases see the wipe', () {
      final roots = Uint8List.fromList([1, 2, 3, 4]);
      final alias = roots;
      wipeCustomRoots(roots);
      expect(roots, everyElement(0));
      expect(alias, everyElement(0));
      expect(roots, hasLength(4));
    });

    test('tolerates null and an unmodifiable list', () {
      expect(() => wipeCustomRoots(null), returnsNormally);
      expect(() => wipeCustomRoots(const [1, 2, 3]), returnsNormally);
    });
  });

  group('registerCustomRootsForWipe', () {
    // The registry is process-global, so leave it empty for whatever
    // runs next regardless of how a case ends.
    tearDown(wipeRegisteredCustomRoots);

    test('wipes every registered buffer', () {
      final a = Uint8List.fromList([1, 2, 3]);
      final b = Uint8List.fromList([4, 5]);
      registerCustomRootsForWipe(a);
      registerCustomRootsForWipe(b);
      wipeRegisteredCustomRoots();
      expect(a, everyElement(0));
      expect(b, everyElement(0));
    });

    test('deregisters, so a later wipe cannot clear a reused buffer', () {
      final roots = Uint8List.fromList([1, 2, 3]);
      registerCustomRootsForWipe(roots);
      wipeRegisteredCustomRoots();
      roots.setAll(0, [7, 8, 9]);
      wipeRegisteredCustomRoots();
      expect(roots, [7, 8, 9]);
    });

    test('tolerates null and an empty registry', () {
      expect(() => registerCustomRootsForWipe(null), returnsNormally);
      expect(wipeRegisteredCustomRoots, returnsNormally);
    });

    test('re-registering the same buffer does not double-track it', () {
      // `loadAndProbeCatalog` registers defensively, since its args are
      // publicly constructible, so a CLI run registers the same buffer
      // twice. That must not grow the registry per call.
      final roots = Uint8List.fromList([1, 2, 3]);
      registerCustomRootsForWipe(roots);
      registerCustomRootsForWipe(roots);
      expect(registeredCustomRootsCountForTesting, 1);
      wipeRegisteredCustomRoots();
      expect(roots, everyElement(0));
    });
  });

  group('wipeAndDeregisterCustomRoots', () {
    tearDown(wipeRegisteredCustomRoots);

    test('wipes the named buffer and leaves every other one intact', () {
      // The property the concurrent case needs: the entry points
      // suspend at `await initBridge`, so one call's success-path wipe
      // must not reach roots another call has registered but not yet
      // handed to its own NtsClient constructor.
      final mine = Uint8List.fromList([1, 2, 3]);
      final theirs = Uint8List.fromList([4, 5, 6]);
      registerCustomRootsForWipe(mine);
      registerCustomRootsForWipe(theirs);
      wipeAndDeregisterCustomRoots(mine);
      expect(mine, everyElement(0));
      expect(theirs, [4, 5, 6]);
      expect(registeredCustomRootsCountForTesting, 1);
    });

    test('deregisters, so a later blanket wipe cannot clear it again', () {
      final roots = Uint8List.fromList([1, 2, 3]);
      registerCustomRootsForWipe(roots);
      wipeAndDeregisterCustomRoots(roots);
      roots.setAll(0, [7, 8, 9]);
      wipeRegisteredCustomRoots();
      expect(roots, [7, 8, 9]);
    });

    test('wipes an unregistered buffer without disturbing the registry', () {
      // nts_cli holds its roots in a local and registers them, but the
      // helper is not allowed to assume registration.
      final tracked = Uint8List.fromList([1, 2]);
      final loose = Uint8List.fromList([3, 4]);
      registerCustomRootsForWipe(tracked);
      wipeAndDeregisterCustomRoots(loose);
      expect(loose, everyElement(0));
      expect(tracked, [1, 2]);
      expect(registeredCustomRootsCountForTesting, 1);
    });

    test('tolerates null and a repeat call', () {
      final roots = Uint8List.fromList([1, 2, 3]);
      registerCustomRootsForWipe(roots);
      expect(() => wipeAndDeregisterCustomRoots(null), returnsNormally);
      wipeAndDeregisterCustomRoots(roots);
      expect(() => wipeAndDeregisterCustomRoots(roots), returnsNormally);
      expect(registeredCustomRootsCountForTesting, 0);
    });
  });

  group('customRootsFileError', () {
    // Structure is all the check looks at, so a DER SEQUENCE of filler
    // stands in for a certificate. Each case below mirrors a file whose
    // verdict was taken from the real engine.
    List<int> der(int contentLength) => contentLength < 128
        ? [0x30, contentLength, ...List.filled(contentLength, 7)]
        : [
            0x30,
            0x82,
            contentLength >> 8,
            contentLength & 0xff,
            ...List.filled(contentLength, 7),
          ];

    String pem(
      List<int> bytes, {
      int width = 64,
      String nl = '\n',
      bool pad = true,
      String indent = '',
      String begin = '-----BEGIN CERTIFICATE-----',
      String end = '-----END CERTIFICATE-----',
    }) {
      var b64 = base64.encode(bytes);
      if (!pad) b64 = b64.replaceAll('=', '');
      final lines = [
        for (var i = 0; i < b64.length; i += width)
          '$indent${b64.substring(i, i + width > b64.length ? b64.length : i + width)}',
      ];
      return '$begin$nl${lines.join(nl)}$nl$end$nl';
    }

    List<int> utf8Bytes(String text) => utf8.encode(text);
    final cert = der(300); // long-form length, like a real certificate
    final good = pem(cert);

    test('accepts one DER certificate, short and long form', () {
      expect(customRootsFileError(der(20)), isNull);
      expect(customRootsFileError(der(300)), isNull);
    });

    test('accepts every PEM shape the engine accepts', () {
      final shapes = <String, String>{
        'LF': good,
        'CRLF': pem(cert, nl: '\r\n'),
        'no final newline': good.trimRight(),
        'indented body': pem(cert, indent: '   '),
        'unpadded base64': pem(cert, pad: false),
        'one long line': pem(cert, width: 100000),
        'width 76': pem(cert, width: 76),
        'preamble text':
            'Bag Attributes\n  friendlyName: x\nsubject=/CN=x\n$good',
        'text after the last block': '$good\nsome trailing notes\n\x01\x02',
        'other PEM section first':
            '-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n$good',
        'BEGIN line with trailing space': pem(
          cert,
          begin: '-----BEGIN CERTIFICATE----- ',
        ),
        'two certificates': good + good,
        // A line only opens a block when it starts with the marker, so
        // marker text inside prose is just text.
        'marker inside a note after the block':
            '${good}Note: -----BEGIN CERTIFICATE----- identifies a root.\n',
        'marker inside a note before the block':
            'Note: -----BEGIN CERTIFICATE----- identifies a root.\n$good',
        'empty abandoned block before a valid one':
            '-----BEGIN CERTIFICATE-----\n$good',
        'CR-only line endings': good.replaceAll('\n', '\r'),
        'END line with trailing text': good.replaceFirst(
          '-----END CERTIFICATE-----',
          '-----END CERTIFICATE----- trailing',
        ),
        'a well-formed PRIVATE KEY section':
            '$good-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n',
        'an unknown section is skipped, not decoded':
            '$good-----BEGIN FOO-----\n!!!!\n-----END FOO-----\n',
        'valid multibyte UTF-8 before the block': 'Café — trust anchors\n$good',
        // 304 bytes, so the base64 ends in `==`.
        'a body ending in == padded': good,
        'a body ending in == unpadded': pem(cert, pad: false),
      };
      for (final MapEntry(:key, :value) in shapes.entries) {
        expect(customRootsFileError(utf8Bytes(value)), isNull, reason: key);
      }
    });

    test('names the block and says a PEM with no END line looks truncated', () {
      final truncated = good.split('\n').take(3).join('\n');
      expect(
        customRootsFileError(utf8Bytes(truncated)),
        'has a PEM certificate (#1) with no closing '
        '-----END CERTIFICATE----- line; the file looks truncated',
      );
      // The third block is the one cut off.
      final third = good + good + truncated;
      expect(customRootsFileError(utf8Bytes(third)), contains('(#3)'));
      expect(customRootsFileError(utf8Bytes(third)), contains('truncated'));
    });

    test('an END line with a different label does not close the block', () {
      final wrong = pem(cert, end: '-----END TRUSTED CERTIFICATE-----');
      expect(customRootsFileError(utf8Bytes(wrong)), contains('(#1)'));
      expect(customRootsFileError(utf8Bytes(wrong)), contains('truncated'));
    });

    test('a BEGIN inside a section replaces its label but keeps its body, as '
        'in the engine', () {
      // The abandoned block's text is merged into the next one, so the
      // certificate that fails is the one that finally closes (#2, the
      // good block before it being #1), and the message says an earlier
      // header was never closed.
      final nested = '$good-----BEGIN CERTIFICATE-----\nAAAA\n$good';
      final err = customRootsFileError(utf8Bytes(nested))!;
      expect(err, contains('(#2)'));
      expect(err, contains('earlier -----BEGIN line that was never closed'));
      // An abandoned block with an empty body leaves nothing to merge, so
      // the block that follows is fine.
      expect(
        customRootsFileError(utf8Bytes('-----BEGIN CERTIFICATE-----\n$good')),
        isNull,
      );
    });

    test('rejects a PEM block that is not valid base64', () {
      final bad = good.replaceFirst(RegExp(r'\n.'), '\n!');
      expect(
        customRootsFileError(utf8Bytes(bad)),
        'has a PEM certificate (#1) that is not valid base64',
      );
      // A base64 body can never be one character past a whole quantum.
      final oneOver =
          '-----BEGIN CERTIFICATE-----\nAAAAA\n-----END CERTIFICATE-----\n';
      expect(
        customRootsFileError(utf8Bytes(oneOver)),
        contains('not valid base64'),
      );
    });

    test('rejects a PEM block that does not hold a DER certificate', () {
      expect(
        customRootsFileError(utf8Bytes(pem(utf8Bytes('hello world, not DER')))),
        contains('does not begin with a DER SEQUENCE'),
      );
      expect(
        customRootsFileError(utf8Bytes(pem([]))),
        contains('does not hold a DER certificate: it is empty'),
      );
      expect(
        customRootsFileError(utf8Bytes(pem([...cert, 0]))),
        contains('1 unexpected trailing byte after the certificate'),
      );
      // The second block is the bad one.
      expect(
        customRootsFileError(utf8Bytes(good + pem([0x31, 0]))),
        contains('(#2)'),
      );
    });

    test('rejects a DER file that is cut short, padded, or not DER', () {
      expect(
        customRootsFileError(cert.sublist(0, cert.length - 10)),
        contains(
          'cut short: its header declares 304 bytes but only 294 are '
          'present',
        ),
      );
      expect(
        customRootsFileError([...cert, 0]),
        contains('1 unexpected trailing byte'),
      );
      expect(
        customRootsFileError([0x31, ...cert.skip(1)]),
        contains('does not begin with a DER SEQUENCE'),
      );
      // Long-form header promising far more than the file holds.
      expect(
        customRootsFileError([0x30, 0x82, 0xff, 0xff, ...cert.skip(4)]),
        contains('cut short'),
      );
      expect(customRootsFileError([0x30, 0x80, 0, 0]), contains('malformed'));
      expect(
        customRootsFileError([0x30, 0x85, 1, 2, 3, 4, 5]),
        contains('malformed'),
      );
      expect(customRootsFileError([0x30]), contains('cut short'));
      expect(customRootsFileError(const []), contains('it is empty'));
    });

    test('says what it assumed when the file is not PEM', () {
      final text = customRootsFileError(
        utf8Bytes('this is just some text, not a certificate\n'),
      )!;
      expect(
        text,
        startsWith(
          'has no -----BEGIN CERTIFICATE----- line, so it is read as one DER-encoded certificate, and it is not one',
        ),
      );
      expect(
        text,
        endsWith(
          'Pass PEM text with -----BEGIN CERTIFICATE----- blocks, or one DER certificate',
        ),
      );

      // Text that happens to start with 0x30 ('0') still fails: the
      // declared length does not match the file.
      expect(
        customRootsFileError(utf8Bytes('0 certificates here, honest\n' * 8)),
        contains('unexpected trailing bytes'),
      );

      // A PEM with a non-UTF-8 byte is read as DER by the engine, so it is
      // reported as such rather than as a PEM problem.
      final legacy = customRootsFileError([
        0xff,
        0xfe,
        ...utf8Bytes(' legacy preamble\n$good'),
      ])!;
      expect(
        legacy,
        startsWith(
          'is not valid UTF-8 text, so it is read as one DER-encoded certificate',
        ),
      );
      // BEGIN is case-sensitive, so a lowercase marker is not PEM.
      expect(
        customRootsFileError(utf8Bytes(good.toLowerCase())),
        startsWith('has no -----BEGIN CERTIFICATE----- line'),
      );
    });

    test('rejects a section of any recognised kind that is unterminated or '
        'malformed, not just certificates', () {
      expect(
        customRootsFileError(
          utf8Bytes('$good-----BEGIN PRIVATE KEY-----\nAAAA\n'),
        ),
        'has a PEM section (PRIVATE KEY) with no closing '
        '-----END PRIVATE KEY----- line; the file looks truncated',
      );
      expect(
        customRootsFileError(
          utf8Bytes(
            '$good-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n',
          ),
        ),
        'has a PEM section (PRIVATE KEY) that is not valid base64',
      );
      // Unknown sections are skipped when they close, but not at end of
      // input, where the engine rejects any open section.
      expect(
        customRootsFileError(utf8Bytes('$good-----BEGIN FOO-----\nAAAA\n')),
        contains('(FOO)'),
      );
    });

    test('a BEGIN line must end in exactly five dashes and nothing but '
        'spaces', () {
      // Preceded by a good block, so the file is PEM whatever the broken
      // header looks like: with a four-dash header alone there is no
      // BEGIN CERTIFICATE marker, and the engine reads the file as DER.
      for (final header in [
        '-----BEGIN CERTIFICATE----', // four dashes
        '-----BEGIN CERTIFICATE------', // six dashes
        '-----BEGIN CERTIFICATE----- extra',
        '-----BEGIN CERTIFICATE-----\t', // a tab is not a space
      ]) {
        final broken = pem(cert)
            .replaceFirst('-----BEGIN CERTIFICATE-----', header);
        expect(
          customRootsFileError(utf8Bytes('$good$broken')),
          contains('malformed PEM header line (the 2nd -----BEGIN line)'),
          reason: header,
        );
      }
      expect(
        customRootsFileError(utf8Bytes('$good-----BEGIN CERTIFICATE----\n')),
        contains('only spaces may follow them'),
      );
      // Trailing spaces are the one thing the engine allows.
      expect(
        customRootsFileError(
          utf8Bytes(pem(cert, begin: '-----BEGIN CERTIFICATE-----   ')),
        ),
        isNull,
      );
    });

    test('a marker that is not at the start of a line opens no block', () {
      final prose = customRootsFileError(
        utf8Bytes('Note: -----BEGIN CERTIFICATE----- identifies a root.\n'),
      );
      expect(prose, contains('no PEM certificate block'));
      expect(prose, contains('only at the beginning of a line'));
      // Indented, so the line does not start with the marker either.
      expect(
        customRootsFileError(utf8Bytes('  $good')),
        contains('no PEM certificate block'),
      );
      // An END line that is not at the start of a line does not close.
      expect(
        customRootsFileError(
          utf8Bytes(
            good.replaceFirst(
              '-----END CERTIFICATE-----',
              ' -----END CERTIFICATE-----',
            ),
          ),
        ),
        contains('with no closing -----END CERTIFICATE----- line'),
      );
    });

    test('a UTF-8 byte order mark hides the first header, and says so', () {
      final err = customRootsFileError([0xef, 0xbb, 0xbf, ...utf8Bytes(good)])!;
      expect(err, contains('no PEM certificate block'));
      expect(err, contains('byte order mark'));
      expect(err, contains('save it without one'));
      // Without a mark there is no such hint.
      expect(
        customRootsFileError(utf8Bytes('x $good'))!,
        isNot(contains('byte order mark')),
      );
    });

    test('base64 padding follows the engine: a trailing run that fits the '
        'group, or none', () {
      // The body of a 304-byte certificate ends in `==`.
      final b64 = base64.encode(cert);
      expect(b64, endsWith('=='));
      String wrap(String body) =>
          '-----BEGIN CERTIFICATE-----\n$body\n-----END CERTIFICATE-----\n';
      final accepted = {'padded': b64, 'unpadded': b64.replaceAll('=', '')};
      for (final MapEntry(:key, :value) in accepted.entries) {
        expect(
          customRootsFileError(utf8Bytes(wrap(value))),
          isNull,
          reason: key,
        );
      }
      final rejected = {
        'one pad removed from ==': b64.substring(0, b64.length - 1),
        'a pad added to ==': '$b64=',
        'padding in the middle': '${b64.substring(0, 40)}=${b64.substring(40)}',
        'a symbol after the padding': '${b64}AAAA',
        'padding on a body that needs none': '${base64.encode(der(297))}=',
        // 303 bytes encode with no padding; four `=` would otherwise look
        // like a complete group, which is why a run longer than two is
        // refused outright.
        'four pads after a full group': '${base64.encode(der(299))}====',
      };
      for (final MapEntry(:key, :value) in rejected.entries) {
        expect(
          customRootsFileError(utf8Bytes(wrap(value))),
          contains('not valid base64'),
          reason: key,
        );
      }
    });

    test('numbers certificates among certificates, as the engine does', () {
      const key =
          '-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n';
      final bad = pem(utf8Bytes('hello world, not DER'));
      // A section that is not a certificate does not take a number, so a
      // bad certificate behind a private key is still the first one.
      expect(
        customRootsFileError(utf8Bytes('$key$bad')),
        contains('PEM certificate (#1)'),
      );
      expect(
        customRootsFileError(utf8Bytes('$good$key$bad')),
        contains('PEM certificate (#2)'),
      );
      // A truncated one is numbered after the certificates that came whole.
      expect(
        customRootsFileError(
          utf8Bytes('$good$good$key-----BEGIN CERTIFICATE-----\nAAAA\n'),
        ),
        contains('PEM certificate (#3)'),
      );
    });

    test('ordinals read naturally: 1st, 2nd, 3rd, 4th, 11th, 12th, 21st', () {
      // The ordinal is only visible in the malformed-header message, where
      // the broken header is the Nth -----BEGIN line. (A file whose only
      // marker is the broken one is read as DER, so n starts at 2.)
      String nthBegin(int n) {
        final prefix = good * (n - 1);
        return customRootsFileError(
          utf8Bytes('$prefix-----BEGIN CERTIFICATE----\n'),
        )!;
      }

      for (final (n, word) in [
        (2, '2nd'),
        (3, '3rd'),
        (4, '4th'),
        (11, '11th'),
        (12, '12th'),
        (13, '13th'),
        (21, '21st'),
        (22, '22nd'),
        (101, '101st'),
        (111, '111th'),
      ]) {
        expect(
          nthBegin(n),
          contains('the $word -----BEGIN line'),
          reason: '$n',
        );
      }
    });

    test('a certificate whose body began under another label is carried over, '
        'not rejected', () {
      // The engine keeps a section's body when a new BEGIN replaces its
      // label, so a certificate split across a PRIVATE KEY (or unknown)
      // header and a CERTIFICATE one is a whole certificate. The first
      // symbols are not the header of this section's text, and must not be
      // read as if they were.
      final body = base64.encode(cert);
      final prefix = body.substring(0, 40);
      final rest = body.substring(40);
      for (final label in ['PRIVATE KEY', 'FOO']) {
        final split =
            '-----BEGIN $label-----\n$prefix\n'
            '-----BEGIN CERTIFICATE-----\n$rest\n-----END CERTIFICATE-----\n';
        expect(customRootsFileError(utf8Bytes(split)), isNull, reason: label);
      }
      // And the other way round, closing as a section that is skipped.
      final reversed =
          '$good-----BEGIN CERTIFICATE-----\n$prefix\n'
          '-----BEGIN PRIVATE KEY-----\n$rest\n-----END PRIVATE KEY-----\n';
      expect(customRootsFileError(utf8Bytes(reversed)), isNull);
      // A certificate that is split but still starts under its own label
      // is checked as usual.
      final damaged =
          '-----BEGIN CERTIFICATE-----\n$prefix\n'
          '-----BEGIN CERTIFICATE-----\n${rest}AAAA\n-----END CERTIFICATE-----\n';
      expect(customRootsFileError(utf8Bytes(damaged)), contains('(#1)'));
    });

    group('the engine\'s per-section size limit', () {
      String block(String body) =>
          '-----BEGIN CERTIFICATE-----\n$body\n-----END CERTIFICATE-----\n';
      final body = base64.encode(cert); // one valid certificate, one line

      test('is the engine\'s own: 256 MiB', () {
        expect(kMaxPemSectionBytes, 256 * 1024 * 1024);
      });

      test('refuses a section the engine would, and accepts one exactly at '
          'the limit', () {
        // Body bytes count whitespace but not line terminators, and the
        // engine refuses only a section strictly larger than its limit.
        final limit = body.length + 50;
        String padded(int extra) => block('$body\n${' ' * extra}');

        expect(
          customRootsFileError(
            utf8Bytes(padded(50)),
            maxPemSectionBytes: limit,
          ),
          isNull,
          reason: 'exactly at the limit',
        );
        final over = customRootsFileError(
          utf8Bytes(padded(51)),
          maxPemSectionBytes: limit,
        );
        expect(over, contains('PEM certificate (#1) larger than'));
        expect(over, contains('the most the engine reads in one section'));
      });

      test('counts a body carried over when a BEGIN replaces the label', () {
        // 60 bytes in an abandoned block, 60 in the one that follows:
        // 120 in the section the engine sees, over a limit of 100.
        final text =
            '-----BEGIN CERTIFICATE-----\n${'A' * 60}\n'
            '-----BEGIN CERTIFICATE-----\n${'A' * 60}\n'
            '-----END CERTIFICATE-----\n';
        expect(
          customRootsFileError(utf8Bytes(text), maxPemSectionBytes: 100),
          contains('larger than'),
        );
      });

      test('is reported before anything about the section\'s contents', () {
        // The engine measures as it appends, so an over-long section of
        // invalid base64 is "too large", not "not valid base64".
        final err = customRootsFileError(
          utf8Bytes(block('!' * 200)),
          maxPemSectionBytes: 100,
        );
        expect(err, contains('larger than'));
        expect(err, isNot(contains('base64')));
      });

      test('names the limit in MB when it is a whole number of them', () {
        final err = customRootsFileError(
          utf8Bytes(block('A' * (1024 * 1024 + 1))),
          maxPemSectionBytes: 1024 * 1024,
        );
        expect(err, contains('larger than 1 MB'));
        expect(
          customRootsFileError(
            utf8Bytes(block('A' * 101)),
            maxPemSectionBytes: 100,
          ),
          contains('larger than 100 bytes'),
        );
      });
    });

    test('checks structure, not X.509: a SEQUENCE that is not a certificate '
        'is left to the engine', () {
      expect(customRootsFileError([0x30, 3, 2, 1, 5]), isNull);
    });
  });

  group('isValidUtf8', () {
    bool dartAccepts(List<int> bytes) {
      try {
        utf8.decode(bytes);
        return true;
      } on FormatException {
        return false;
      }
    }

    test('agrees with Dart on the boundary sequences of RFC 3629', () {
      const cases = <List<int>>[
        [], [0x00], [0x7f], [0x80], [0xbf], // ASCII, lone continuation bytes
        [0xc0, 0x80], [0xc1, 0xbf], // overlong two-byte forms
        [0xc2, 0x80], [0xdf, 0xbf], [0xc2], [0xc2, 0x41],
        [0xe0, 0x80, 0x80], [0xe0, 0x9f, 0xbf], // overlong three-byte forms
        [0xe0, 0xa0, 0x80], [0xef, 0xbf, 0xbf],
        [0xed, 0x9f, 0xbf],
        [0xed, 0xa0, 0x80],
        [0xed, 0xbf, 0xbf], // surrogates
        [0xe2, 0x82], [0xe2, 0x82, 0x41],
        [0xf0, 0x80, 0x80, 0x80],
        [0xf0, 0x8f, 0xbf, 0xbf], // overlong four-byte
        [0xf0, 0x90, 0x80, 0x80], [0xf4, 0x8f, 0xbf, 0xbf],
        [0xf4, 0x90, 0x80, 0x80], [0xf5, 0x80, 0x80, 0x80], // above U+10FFFF
        [0xf8, 0x88, 0x80, 0x80, 0x80], [0xff], [0xfe, 0xff],
        [0xef, 0xbb, 0xbf], // a byte order mark is valid UTF-8
      ];
      for (final bytes in cases) {
        expect(
          isValidUtf8(bytes),
          dartAccepts(bytes),
          reason: bytes.map((b) => b.toRadixString(16)).join(' '),
        );
      }
    });

    test('agrees with Dart on arbitrary bytes', () {
      // Seeded, biased towards the high bytes where the rules live.
      final random = Random(20261209);
      for (var i = 0; i < 20000; i++) {
        final length = random.nextInt(8);
        final bytes = [
          for (var j = 0; j < length; j++)
            random.nextInt(4) == 0
                ? random.nextInt(0x80)
                : 0x80 + random.nextInt(0x80),
        ];
        expect(
          isValidUtf8(bytes),
          dartAccepts(bytes),
          reason: bytes.map((b) => b.toRadixString(16)).join(' '),
        );
      }
    });
  });

  group('customRootsFileError against the shared engine corpus', () {
    // `rust/src/nts/ke/testdata/custom_roots/` holds files whose engine verdict is
    // pinned by a Rust test (`custom_roots_engine_verdicts_match_the_shared_corpus`)
    // and whose validator verdict is pinned here, from one manifest. Together
    // they hold the Dart port to the engine it mirrors: the validator may
    // accept what the engine rejects (structure is not X.509), never the
    // reverse, and a dependency bump that changes how the engine reads PEM
    // fails the Rust side first.
    Directory corpusDir() {
      var dir = Directory.current.absolute;
      for (var i = 0; i < 6; i++) {
        final candidate = Directory(
          [
            dir.path,
            'rust',
            'src',
            'nts',
            'ke',
            'testdata',
            'custom_roots',
          ].join(Platform.pathSeparator),
        );
        if (candidate.existsSync()) return candidate;
        dir = dir.parent;
      }
      throw StateError(
        'rust/src/nts/ke/testdata/custom_roots not found above '
        '${Directory.current.path}',
      );
    }

    List<({String file, String engine, String validator})> rows(Directory dir) {
      final manifest = File('${dir.path}${Platform.pathSeparator}manifest.tsv')
          .readAsLinesSync();
      return [
        for (final line in manifest)
          if (line.isNotEmpty && !line.startsWith('#'))
            () {
              final cols = line.split('\t');
              expect(cols, hasLength(4), reason: 'bad manifest row: $line');
              for (final verdict in [cols[1], cols[2]]) {
                expect(
                  verdict,
                  anyOf('accept', 'reject'),
                  reason: 'bad verdict in: $line',
                );
              }
              return (file: cols[0], engine: cols[1], validator: cols[2]);
            }(),
      ];
    }

    test('the validator says what the manifest says about every file', () {
      final dir = corpusDir();
      final table = rows(dir);
      expect(table.length, greaterThanOrEqualTo(50));

      final wrong = <String>[];
      for (final row in table) {
        final bytes = File('${dir.path}${Platform.pathSeparator}${row.file}')
            .readAsBytesSync();
        final reason = customRootsFileError(bytes);
        final observed = reason == null ? 'accept' : 'reject';
        if (observed != row.validator) {
          wrong.add(
            '${row.file}: manifest says ${row.validator}, validator '
            'says $observed${reason == null ? '' : ' ($reason)'}',
          );
        }
      }
      expect(wrong, isEmpty, reason: wrong.join('\n'));
    });

    test('never rejects a file the engine accepts', () {
      final table = rows(corpusDir());
      final stricter = [
        for (final r in table)
          if (r.engine == 'accept' && r.validator == 'reject') r.file,
      ];
      expect(stricter, isEmpty);
    });

    test('lists exactly the files that exist, and covers every kind of '
        'verdict pair', () {
      final dir = corpusDir();
      final table = rows(dir);
      final listed = {for (final r in table) r.file};
      final onDisk = {
        for (final e in dir.listSync().whereType<File>())
          e.uri.pathSegments.last,
      }..remove('manifest.tsv');
      expect(listed.length, table.length, reason: 'a file is listed twice');
      expect(onDisk, listed, reason: 'every file needs a row and vice versa');

      for (final (engine, validator) in [
        ('accept', 'accept'),
        ('reject', 'reject'),
        ('reject', 'accept'),
      ]) {
        expect(
          table.any((r) => r.engine == engine && r.validator == validator),
          isTrue,
          reason: 'no row with engine=$engine validator=$validator',
        );
      }
    });

    test('the files the validator leaves to the engine are the ones whose '
        'fault is not structural', () {
      // Each engine-only rejection is a deliberate gap, not an accident, and
      // is described in the manifest. If the validator learns to catch one,
      // update its row; if a new one appears, it needs a reason.
      final dir = corpusDir();
      final gaps = [
        for (final r in rows(dir))
          if (r.engine == 'reject' && r.validator == 'accept') r.file,
      ];
      expect(gaps, [
        '90-pem-block-sequence-not-x509.pem',
        '91-der-sequence-not-x509.der',
        '92-split-key-then-cert-truncated-tail.pem',
      ]);
    });
  });

  group('trustRootsArgsError', () {
    final validRoots = [0x30, 3, 2, 1, 5];

    test('passes when there are no roots and the mode needs none', () {
      expect(
        trustRootsArgsError(
          trustMode: TrustMode.platformWithFallback,
          customRoots: null,
        ),
        isNull,
      );
    });

    test('custom mode with usable roots passes', () {
      expect(
        trustRootsArgsError(
          trustMode: TrustMode.custom,
          customRoots: validRoots,
        ),
        isNull,
      );
    });

    test('the pairing mistake is reported before any file problem', () {
      final junk = utf8.encode('not a certificate');
      expect(
        trustRootsArgsError(
          trustMode: TrustMode.bundledOnly,
          customRoots: junk,
        ),
        '--custom-roots can only be set when --trust-mode is custom',
      );
      expect(
        trustRootsArgsError(trustMode: TrustMode.custom, customRoots: null),
        '--trust-mode custom requires a non-empty --custom-roots',
      );
      expect(
        trustRootsArgsError(trustMode: TrustMode.custom, customRoots: const []),
        '--trust-mode custom requires a non-empty --custom-roots',
      );
    });

    test('an unusable file is one usage error that names the flag', () {
      final err = trustRootsArgsError(
        trustMode: TrustMode.custom,
        customRoots: utf8.encode('not a certificate'),
      );
      expect(err, startsWith('--custom-roots: the file has no '));
      expect(err, contains('-----BEGIN CERTIFICATE-----'));
    });
  });

  group('formatTrustMismatch', () {
    test('renders both backends through the success-line vocabulary', () {
      expect(
        formatTrustMismatch(
          TrustBackend.platform,
          TrustBackend.platformWithHybridFallback,
        ),
        'FAIL  trust backend mismatch: '
        'required=platform  actual=webpki-fallback',
      );
    });

    test('covers every backend on both sides', () {
      for (final requiredBackend in TrustBackend.values) {
        for (final actualBackend in TrustBackend.values) {
          expect(
            formatTrustMismatch(requiredBackend, actualBackend),
            'FAIL  trust backend mismatch: '
            'required=${formatTrustBackend(requiredBackend)}  '
            'actual=${formatTrustBackend(actualBackend)}',
          );
        }
      }
    });
  });

  group('jsonTrustMismatch', () {
    test('carries raw enum names, not the display labels', () {
      expect(
        jsonTrustMismatch(
          TrustBackend.webpkiRoots,
          TrustBackend.platformWithHybridFallback,
        ),
        {
          'error_type': 'TrustBackendMismatch',
          'message':
              'FAIL  trust backend mismatch: '
              'required=webpki-roots  actual=webpki-fallback',
          'severity': 'error',
          'required_trust_backend': 'webpkiRoots',
          'trust_backend': 'platformWithHybridFallback',
        },
      );
    });

    test('error_type does not collide with any NtsError tag', () {
      final variantTags = {for (final err in _allNtsErrors) errorTypeName(err)};
      // Not a sealed-type variant: the CLI's own synthetic tag for a
      // throwable that is not an NtsError (`CliOutput.unhandled` in
      // bin/nts_cli.dart), so it has no switch arm to derive from.
      const syntheticTags = {'Unhandled'};
      // Kept in a separate set deliberately. Folding the synthetic tag
      // in with the variant tags would let a variant that returned
      // 'Unhandled' deduplicate silently, so the collision this test is
      // named for would pass unnoticed.
      expect(variantTags.intersection(syntheticTags), isEmpty);
      final tag =
          jsonTrustMismatch(
                TrustBackend.custom,
                TrustBackend.platform,
              )['error_type']
              as String;
      expect(variantTags, isNot(contains(tag)));
      expect(syntheticTags, isNot(contains(tag)));
    });

    test('is JSON-encodable for every backend pair', () {
      for (final requiredBackend in TrustBackend.values) {
        for (final actualBackend in TrustBackend.values) {
          final decoded = jsonDecode(
            jsonEncode(jsonTrustMismatch(requiredBackend, actualBackend)),
          ) as Map<String, Object?>;
          expect(decoded['required_trust_backend'], requiredBackend.name);
          expect(decoded['trust_backend'], actualBackend.name);
        }
      }
    });
  });

  group('formatQuerySuccess', () {
    test('renders a two-line headline / continuation pair with trust', () {
      final sample = NtsTimeSample(
        utcUnixMicros: 1_777_334_400 * 1000000,
        roundTripMicros: 226_000,
        serverStratum: 1,
        aeadId: 15,
        freshCookies: 2,
        phaseTimings: _zeroPhaseTimings(),
        trustBackend: TrustBackend.platformWithHybridFallback,
        recvBoottimeMicros: 0,
      );
      final out = formatQuerySuccess(sample);
      final lines = out.split('\n');
      expect(lines, hasLength(2));
      expect(lines[0], startsWith('OK '));
      expect(lines[0], contains('rtt='));
      expect(lines[0], contains('stratum=1'));
      expect(lines[0], contains('utc='));
      expect(lines[1], startsWith('    └─ '));
      expect(lines[1], contains('aead=AES-SIV-CMAC-256(15)'));
      expect(lines[1], contains('cookies=2'));
      // Trust backend goes on the continuation row alongside aead /
      // cookies so the headline stays scannable.
      expect(lines[1], contains('trust=webpki-fallback'));
      // No codes on the wire: the segment is omitted rather than
      // rendered empty, since every real server sends zero today.
      expect(lines[1], isNot(contains('ke-warnings')));
    });

    test('appends ke-warnings to the continuation when codes present', () {
      final sample = NtsTimeSample(
        utcUnixMicros: 1_777_334_400 * 1000000,
        roundTripMicros: 226_000,
        serverStratum: 1,
        aeadId: 15,
        freshCookies: 2,
        phaseTimings: _zeroPhaseTimings(),
        trustBackend: TrustBackend.platform,
        keWarnings: const [1, 4097],
      );
      final lines = formatQuerySuccess(sample).split('\n');
      expect(lines, hasLength(2));
      // Trailing position keeps the established columns stable for
      // anything grepping the continuation row.
      expect(lines[1], endsWith('ke-warnings=[1,4097]'));
      expect(lines[0], isNot(contains('ke-warnings')));
    });

    test('renders negotiated TLS kx group and cipher suite when present', () {
      final sample = NtsTimeSample(
        utcUnixMicros: 1_777_334_400 * 1000000,
        roundTripMicros: 226_000,
        serverStratum: 1,
        aeadId: 17,
        freshCookies: 2,
        phaseTimings: _zeroPhaseTimings(),
        trustBackend: TrustBackend.platform,
        tlsKeyExchangeGroup: 0x11ec,
        tlsCipherSuite: 0x1302,
      );
      final lines = formatQuerySuccess(sample).split('\n');
      expect(lines, hasLength(2));
      expect(lines[1], contains('kx=X25519MLKEM768(0x11ec)'));
      expect(lines[1], contains('cipher=TLS_AES_256_GCM_SHA384(0x1302)'));
    });
  });

  group('tlsKeyExchangeGroupLabel / tlsCipherSuiteLabel', () {
    test('maps classical, PQ hybrid, and unknown TLS supported groups', () {
      expect(tlsKeyExchangeGroupLabel(0x001d), 'X25519(0x001d)');
      expect(tlsKeyExchangeGroupLabel(0x0017), 'secp256r1(0x0017)');
      expect(tlsKeyExchangeGroupLabel(0x11ec), 'X25519MLKEM768(0x11ec)');
      expect(tlsKeyExchangeGroupLabel(0x11eb), 'SecP256r1MLKEM768(0x11eb)');
      expect(tlsKeyExchangeGroupLabel(0x00ff), 'unknown(0x00ff)');
    });

    test('maps TLS 1.3 cipher suites and unknown codes', () {
      expect(tlsCipherSuiteLabel(0x1301), 'TLS_AES_128_GCM_SHA256(0x1301)');
      expect(tlsCipherSuiteLabel(0x1302), 'TLS_AES_256_GCM_SHA384(0x1302)');
      expect(
        tlsCipherSuiteLabel(0x1303),
        'TLS_CHACHA20_POLY1305_SHA256(0x1303)',
      );
      expect(tlsCipherSuiteLabel(0x9999), 'unknown(0x9999)');
    });
  });

  group('formatWarmSuccess', () {
    test('renders OK + count + trust backend', () {
      final outcome = NtsWarmCookiesOutcome(
        freshCookies: 8,
        phaseTimings: _zeroPhaseTimings(),
        trustBackend: TrustBackend.platform,
      );
      expect(
        formatWarmSuccess(outcome),
        'OK  recovered 8 fresh cookie(s)  trust=platform',
      );
    });

    test('appends TLS telemetry and ke-warnings when present', () {
      final outcome = NtsWarmCookiesOutcome(
        freshCookies: 8,
        phaseTimings: _zeroPhaseTimings(),
        trustBackend: TrustBackend.platform,
        keWarnings: const [7],
        tlsKeyExchangeGroup: 0x001d,
        tlsCipherSuite: 0x1302,
      );
      expect(
        formatWarmSuccess(outcome),
        'OK  recovered 8 fresh cookie(s)  trust=platform  '
        'kx=X25519(0x001d)  cipher=TLS_AES_256_GCM_SHA384(0x1302)  '
        'ke-warnings=[7]',
      );
    });
  });

  group('keWarningsSegment', () {
    test('empty list renders nothing at all', () {
      expect(keWarningsSegment(const []), '');
    });
    test('single code renders a bracketed one-element list', () {
      expect(keWarningsSegment(const [1]), '  ke-warnings=[1]');
    });
    test('multiple codes are comma-joined without spaces', () {
      // No spaces inside the brackets so the segment stays a single
      // whitespace-delimited token for awk/cut on the log line.
      expect(keWarningsSegment(const [1, 2, 3]), '  ke-warnings=[1,2,3]');
    });
  });

  group('formatGetTimeSuccess', () {
    test('renders headline / continuation with samples, bound, trust', () {
      final synced = NtsSyncedTime(
        utcUnixMicros: 1_777_334_400 * 1000000,
        roundTripMicros: 35_650,
        samplesUsed: 3,
        errorBoundMicros: 21_000,
        trustBackend: TrustBackend.platform,
      );
      final out = formatGetTimeSuccess(synced);
      final lines = out.split('\n');
      expect(lines, hasLength(2));
      expect(lines[0], startsWith('OK '));
      expect(lines[0], contains('rtt='));
      expect(lines[0], contains('samples=3'));
      // `utc=` renders `utcNow` (the monotonic projection), so pin
      // the prefix rather than the exact instant.
      expect(lines[0], contains('utc='));
      expect(lines[1], startsWith('    └─ '));
      // An exact hundredth needs no outward adjustment.
      expect(lines[1], contains('error≤±21.00ms (root distance)'));
      expect(lines[1], contains('trust=platform'));
    });

    test(
      'legacy and strict bounds round outward without changing RTT or JSON',
      () {
        final context = StrictClockContext.resolveForTesting();
        final reading = context.now();
        final utc = DateTime.utc(2026);
        for (final (micros, display) in [
          (999, '999µs'),
          (1000, '1.00ms'),
          (1001, '1.01ms'),
          (17_825, '17.83ms'),
          (999_990, '999.99ms'),
          (999_999, '1.00s'),
          (1_000_000, '1.00s'),
          (1_000_001, '1.01s'),
        ]) {
          final legacy = NtsSyncedTime(
            utcUnixMicros: utc.microsecondsSinceEpoch,
            roundTripMicros: 1001,
            samplesUsed: 1,
            errorBoundMicros: micros,
            trustBackend: TrustBackend.platform,
          );
          final strict = StrictSyncedTime(
            context: context,
            anchor: reading,
            reference: reading,
            utcUnixMicros: utc.microsecondsSinceEpoch,
            roundTripMicros: 1001,
            samplesUsed: 1,
            errorBoundMicros: micros,
            trustBackend: TrustBackend.platform,
          );
          for (final text in [
            formatGetTimeSuccess(legacy),
            formatGetTimeStrictSuccess(
              strict,
              provenance: context.provenance,
              utcNow: utc,
            ),
          ]) {
            expect(text, contains('error≤±$display '), reason: '$micros µs');
            expect(text, contains('rtt=  1.00ms'));
          }
          expect(jsonGetTimeSuccess(legacy)['error_bound_micros'], micros);
          expect(
            jsonGetTimeStrictSuccess(
              strict,
              provenance: context.provenance,
              utcNow: utc,
            )['error_bound_micros'],
            micros,
          );
        }
      },
    );

    test('falls back to RTT/2 when built from a pre-7.1 fixture', () {
      final synced = NtsSyncedTime(
        utcUnixMicros: 1_777_334_400 * 1000000,
        roundTripMicros: 35_650,
        samplesUsed: 1,
        trustBackend: TrustBackend.platform,
      );
      final out = formatGetTimeSuccess(synced);
      // Constructor default: errorBoundMicros = roundTripMicros ~/ 2.
      expect(out, contains('error≤±17.83ms (root distance)'));
      expect(out, isNot(contains('kiss=')));
    });

    test('renders kissCode on the headline when the burst was refused', () {
      final context = StrictClockContext.resolveForTesting();
      final reading = context.now();
      final utc = DateTime.utc(2026);
      final legacy = NtsSyncedTime(
        utcUnixMicros: utc.microsecondsSinceEpoch,
        roundTripMicros: 20_000,
        samplesUsed: 2,
        trustBackend: TrustBackend.platform,
        kissCode: 'RATE',
      );
      final strict = StrictSyncedTime(
        context: context,
        anchor: reading,
        reference: reading,
        utcUnixMicros: utc.microsecondsSinceEpoch,
        roundTripMicros: 20_000,
        samplesUsed: 2,
        trustBackend: TrustBackend.platform,
        kissCode: 'DENY',
      );
      expect(
        formatGetTimeSuccess(legacy).split('\n').first,
        endsWith('  kiss=RATE'),
      );
      expect(
        formatGetTimeStrictSuccess(
          strict,
          provenance: context.provenance,
          utcNow: utc,
        ).split('\n').first,
        endsWith('  kiss=DENY'),
      );
    });
  });

  group('formatSignedMicros', () {
    test('prefixes the sign and keeps formatRtt units', () {
      expect(formatSignedMicros(1_200), '+1.20ms');
      expect(formatSignedMicros(-850), '-850µs');
      expect(formatSignedMicros(0), '+0µs');
      expect(formatSignedMicros(-2_345_678), '-2.35s');
    });
  });

  group('formatStrictClock', () {
    test('names provenance, backend, both descriptor versions and '
        'generation', () {
      expect(
        formatStrictClock(
          provenance: StrictClockProvenance.native,
          descriptor: const ClockSourceDescriptor(
            backend: ClockBackend.linuxBoottime,
            semanticsVersion: 1,
            conversionVersion: 2,
          ),
          generation: 7,
        ),
        'native linuxBoottime (semantics v1, conversion v2) generation 7',
      );
    });
  });

  group('formatClockComparison', () {
    final before = DateTime.utc(2026, 10, 11, 12);

    List<String> compare({required int bracketMicros}) {
      final context = StrictClockContext.resolveForTesting();
      final reading = context.now();
      final strict = StrictSyncedTime(
        context: context,
        anchor: reading,
        reference: reading,
        utcUnixMicros: 1_777_334_400 * 1000000,
        roundTripMicros: 30_000,
        samplesUsed: 4,
        offsetMicros: -250,
        trustBackend: TrustBackend.platform,
      );
      final legacy = NtsSyncedTime(
        utcUnixMicros: 1_777_334_400 * 1000000,
        roundTripMicros: 35_650,
        samplesUsed: 3,
        trustBackend: TrustBackend.platform,
      );
      return formatClockComparison(
        legacy: legacy,
        legacyBefore: before,
        legacyAfter: before.add(Duration(microseconds: bracketMicros)),
        strict: strict,
        strictUtc: before.add(const Duration(microseconds: 1_220)),
        provenance: context.provenance,
      ).split('\n');
    }

    test('keeps the exact centre even when the bracket is narrower than display rounding', () {
      expect(
        compare(bracketMicros: 2).first,
        'Δ(strict−legacy)=+1219µs ±1µs at one instant',
      );
      expect(
        compare(bracketMicros: 2001).first,
        'Δ(strict−legacy)=+220µs ±1.01ms at one instant',
      );
      expect(
        compare(bracketMicros: 35_650).first,
        'Δ(strict−legacy)=-16605µs ±17.83ms at one instant',
      );
    });

    test('takes the legacy projection at the midpoint of its bracket', () {
      final lines = compare(bracketMicros: 40);

      expect(lines, hasLength(3));
      // Midpoint is before + 20µs, so Δ = 1220 − 20 µs, ± half the bracket.
      expect(lines[0], 'Δ(strict−legacy)=+1.20ms ±20µs at one instant');
      expect(lines[1], contains('legacy  utc=2026-10-11T12:00:00.000020Z'));
      expect(lines[2], contains('strict  utc=2026-10-11T12:00:00.001220Z'));
      expect(lines[2], contains('θ=-250µs'));
      expect(lines[2], contains('clock=testInjected appleContinuous gen=1'));
    });

    test('rounds an odd bracket\'s uncertainty up to its far end', () {
      final lines = compare(bracketMicros: 41);

      // Midpoint stays at before + 20µs; the far end is 21µs from it.
      expect(lines[0], 'Δ(strict−legacy)=+1.20ms ±21µs at one instant');
      expect(lines[1], contains('legacy  utc=2026-10-11T12:00:00.000020Z'));
    });
  });

  group('clock-mode JSON payloads', () {
    final before = DateTime.utc(2026, 10, 11, 12);

    StrictSyncedTime strictResult(StrictClockContext context) {
      final reading = context.now();
      return StrictSyncedTime(
        context: context,
        anchor: reading,
        reference: reading,
        utcUnixMicros: 1_777_334_400 * 1000000,
        roundTripMicros: 30_000,
        samplesUsed: 4,
        offsetMicros: -250,
        jitterMicros: 90,
        errorBoundMicros: 21_000,
        trustBackend: TrustBackend.platform,
      );
    }

    NtsSyncedTime legacyResult() => NtsSyncedTime(
      utcUnixMicros: 1_777_334_400 * 1000000,
      roundTripMicros: 35_650,
      samplesUsed: 3,
      offsetMicros: 1_200,
      jitterMicros: 400,
      errorBoundMicros: 17_000,
      trustBackend: TrustBackend.webpkiRoots,
    );

    test('jsonGetTimeSuccess tags the legacy clock and projects utc', () {
      final json = jsonGetTimeSuccess(legacyResult());

      expect(json['clock'], 'legacy');
      expect(json['anchor_utc_unix_micros'], 1_777_334_400 * 1000000);
      expect(json['rtt_micros'], 35_650);
      expect(json['samples_used'], 3);
      expect(json['offset_micros'], 1_200);
      expect(json['jitter_micros'], 400);
      expect(json['error_bound_micros'], 17_000);
      expect(json['trust_backend'], 'webpkiRoots');
      expect(json['kiss_code'], isNull);
      // `utc` is the projected instant and agrees with its micros twin.
      final utc = DateTime.parse(json['utc'] as String);
      expect(utc.isUtc, isTrue);
      expect(utc.microsecondsSinceEpoch, json['utc_unix_micros']);
      expect(() => jsonEncode(json), returnsNormally);
    });

    test(
      'jsonGetTimeSuccess and jsonGetTimeStrictSuccess include kiss_code',
      () {
        final context = StrictClockContext.resolveForTesting();
        final reading = context.now();
        final utc = DateTime.utc(2026);
        final legacy = NtsSyncedTime(
          utcUnixMicros: utc.microsecondsSinceEpoch,
          roundTripMicros: 20_000,
          samplesUsed: 2,
          trustBackend: TrustBackend.platform,
          kissCode: 'RATE',
        );
        final strict = StrictSyncedTime(
          context: context,
          anchor: reading,
          reference: reading,
          utcUnixMicros: utc.microsecondsSinceEpoch,
          roundTripMicros: 20_000,
          samplesUsed: 2,
          trustBackend: TrustBackend.platform,
          kissCode: 'DENY',
        );
        expect(jsonGetTimeSuccess(legacy)['kiss_code'], 'RATE');
        expect(
          jsonGetTimeStrictSuccess(
            strict,
            provenance: context.provenance,
            utcNow: utc,
          )['kiss_code'],
          'DENY',
        );
      },
    );

    test('jsonGetTimeStrictSuccess adds the clock the result is bound to', () {
      final context = StrictClockContext.resolveForTesting();
      final strict = strictResult(context);
      final utcNow = DateTime.utc(2026, 10, 11, 12, 0, 0, 1);

      final json = jsonGetTimeStrictSuccess(
        strict,
        provenance: context.provenance,
        utcNow: utcNow,
      );

      expect(json['clock'], 'strict');
      expect(json['utc'], '2026-10-11T12:00:00.001Z');
      expect(json['utc_unix_micros'], utcNow.microsecondsSinceEpoch);
      expect(json['clock_provenance'], 'testInjected');
      expect(json['clock_backend'], 'appleContinuous');
      expect(json['clock_semantics_version'], 1);
      expect(json['clock_conversion_version'], 1);
      expect(json['clock_generation'], 1);
      expect(json['reference_micros'], strict.referenceMicros);
      expect(json['anchor_micros'], strict.anchorMicros);
      expect(json['error_bound_micros'], 21_000);
      expect(json['kiss_code'], isNull);
      expect(() => jsonEncode(json), returnsNormally);
    });

    test('jsonClockComparison carries the same delta as the text', () {
      final context = StrictClockContext.resolveForTesting();
      final strict = strictResult(context);
      final legacy = legacyResult();
      final after = before.add(const Duration(microseconds: 41));
      final strictUtc = before.add(const Duration(microseconds: 1_220));

      final json = jsonClockComparison(
        legacy: legacy,
        legacyBefore: before,
        legacyAfter: after,
        strict: strict,
        strictUtc: strictUtc,
        provenance: context.provenance,
      );
      final text = formatClockComparison(
        legacy: legacy,
        legacyBefore: before,
        legacyAfter: after,
        strict: strict,
        strictUtc: strictUtc,
        provenance: context.provenance,
      );

      // Odd bracket: midpoint at +20µs, far end 21µs away.
      expect(json['delta_micros'], 1_200);
      expect(json['uncertainty_micros'], 21);
      expect(
        text,
        startsWith(
          'Δ(strict−legacy)=${formatSignedMicros(1_200)} '
          '±${formatRtt(21)} at one instant',
        ),
      );
      final legacyJson = json['legacy']! as Map<String, Object?>;
      final strictJson = json['strict']! as Map<String, Object?>;
      expect(legacyJson['utc'], '2026-10-11T12:00:00.000020Z');
      expect(legacyJson['rtt_micros'], 35_650);
      expect(legacyJson['offset_micros'], 1_200);
      expect(strictJson['utc'], '2026-10-11T12:00:00.001220Z');
      expect(strictJson['offset_micros'], -250);
      expect(strictJson['clock_provenance'], 'testInjected');
    });

    test('clockComparisonDelta is symmetric in the bracket', () {
      final c = clockComparisonDelta(
        legacyBefore: before,
        legacyAfter: before.add(const Duration(microseconds: 40)),
        strictUtc: before.add(const Duration(microseconds: 1_220)),
      );
      expect(c.deltaMicros, 1_200);
      expect(c.uncertaintyMicros, 20);
      expect(c.legacyUtc, before.add(const Duration(microseconds: 20)));
    });
  });

  group('strict clock failures', () {
    test(
      'describeStrictClockError / jsonStrictClockError name the subtype',
      () {
        const err = StrictClockInvalidated(
          generation: 3,
          reason: StrictClockInvalidationReason.explicit,
        );

        expect(describeStrictClockError(err), startsWith('StrictClock: '));
        expect(describeStrictClockError(err), contains('generation 3'));
        final json = jsonStrictClockError(err);
        expect(json['error_type'], 'StrictClockInvalidated');
        expect(json['severity'], 'error');
        expect(json['message'], describeStrictClockError(err));
      },
    );

    test('unavailable: the three known causes carry a hint and warn/error '
        'severity as the GUI classifies them', () {
      for (final (err, warn) in [
        (const StrictClockMockOnly(), true),
        (const StrictClockUnsupported(), true),
        (const StrictClockUninitialized(), false),
      ]) {
        final hint = strictClockUnavailableHint(err);
        expect(hint, isNotNull, reason: '${err.runtimeType}');
        expect(isStrictClockUnavailableWarn(err), warn);
        expect(
          formatStrictClockUnavailable(err),
          'Strict clock unavailable: ${err.message}\n    └─ $hint',
        );
        final json = jsonStrictClockUnavailable(err);
        expect(json['error_type'], err.runtimeType.toString());
        expect(json['hint'], hint);
        expect(json['severity'], warn ? 'warn' : 'error');
      }
    });

    test('unavailable: an error with no known remedy has no hint line', () {
      const err = StrictClockInvalidated(
        generation: 1,
        reason: StrictClockInvalidationReason.explicit,
      );

      expect(strictClockUnavailableHint(err), isNull);
      expect(isStrictClockUnavailableWarn(err), isFalse);
      expect(
        formatStrictClockUnavailable(err),
        'Strict clock unavailable: ${err.message}',
      );
      expect(jsonStrictClockUnavailable(err)['hint'], isNull);
    });

    test('the mock-bridge hint reads sensibly outside the GUI', () {
      final hint = strictClockUnavailableHint(const StrictClockMockOnly())!;
      expect(hint, isNot(contains('the app')));
      expect(hint, contains('legacy mode still works'));
    });
  });

  group('NtsError severity + description', () {
    test('classifies severity for every NtsError shape', () {
      for (final err in _allNtsErrors) {
        expect(
          isErrorSeverity(err),
          _expectedErrorSeverity(_variantKind(err)),
          reason: errorTypeName(err),
        );
      }
    });

    test('describe round-trips the variant payload', () {
      expect(
        describeError(const NtsError.network(message: 'boom')),
        'Network: boom',
      );
      expect(
        describeError(const NtsError.timeout(phase: TimeoutPhase.dnsTimeout)),
        startsWith('Timeout'),
      );
      expect(
        describeError(const NtsError.noCookies()),
        startsWith('NoCookies'),
      );
      expect(
        describeError(
          const NtsError.trustBackendUnavailable(
            message: 'platform CA bundle missing',
          ),
        ),
        'TrustBackendUnavailable: platform CA bundle missing',
      );
    });

    test('describe leads with the variant tag for every NtsError shape', () {
      for (final err in _allNtsErrors) {
        expect(describeError(err), startsWith(errorTypeName(err)));
      }
    });
  });

  group('errorTypeName', () {
    test('returns the stable variant tag for every NtsError shape', () {
      for (final err in _allNtsErrors) {
        expect(errorTypeName(err), _expectedTag(_variantKind(err)));
      }
    });

    test('assigns a distinct tag to every NtsError variant', () {
      expect(
        _allNtsErrors.map(errorTypeName).toSet(),
        hasLength(_allNtsErrors.length),
      );
    });
  });

  test('immediate local DNS refusals are not deadline expiries', () {
    expect(
      describeError(const NtsError.timeout(phase: TimeoutPhase.dnsSaturation)),
      'Timeout (dnsSaturation: local DNS worker limit reached; lookup refused)',
    );
    expect(
      describeError(const NtsError.timeout(phase: TimeoutPhase.dnsSpawnFailed)),
      'Timeout (dnsSpawnFailed: local DNS worker could not start)',
    );
    expect(
      describeError(const NtsError.timeout(phase: TimeoutPhase.dnsTimeout)),
      'Timeout (deadline expired in phase dnsTimeout)',
    );
  });

  group('timeoutPhaseName', () {
    test('returns the phase name for every Timeout phase', () {
      for (final phase in TimeoutPhase.values) {
        expect(timeoutPhaseName(NtsError.timeout(phase: phase)), phase.name);
      }
    });

    test('returns null for every non-Timeout shape', () {
      for (final err in _nonTimeoutErrors) {
        expect(timeoutPhaseName(err), isNull, reason: errorTypeName(err));
      }
    });
  });

  group('errorTrustBackend', () {
    test('reads back the attribution exactly where the shape holds one', () {
      // Driven off `_NtsErrorKind.values` rather than a hand-listed
      // set of carrying variants, so a variant added to the sealed
      // type cannot be omitted from both halves of the property and
      // leave this reading stronger than it is: `_withBackend` and
      // `_carriesAttribution` are each exhaustive over the enum.
      const backend = TrustBackend.webpkiRoots;
      for (final kind in _NtsErrorKind.values) {
        final err = _withBackend(kind, backend);
        expect(
          errorTrustBackend(err),
          _carriesAttribution(kind) ? backend : isNull,
          reason: errorTypeName(err),
        );
      }
    });

    test('returns null for every shape left unattributed', () {
      // `_allNtsErrors` constructs each variant bare. On a carrying
      // one that means the failure fired before the backend was
      // resolved, which is not evidence of a mismatch; on the rest
      // there is no field to read at all.
      for (final err in _allNtsErrors) {
        expect(errorTrustBackend(err), isNull, reason: errorTypeName(err));
      }
    });
  });

  group('jsonQuerySuccess', () {
    test('exposes the raw NtsTimeSample fields plus aead label / utc', () {
      // utc_unix_micros chosen so the ISO rendering is exact and stable;
      // RTT 35.65ms, stratum 3, AEAD 15.
      final micros = DateTime.utc(
        2026,
        4,
        26,
        11,
        5,
        1,
        0,
        916207,
      ).microsecondsSinceEpoch;
      final sample = NtsTimeSample(
        utcUnixMicros: micros,
        roundTripMicros: 35650,
        serverStratum: 3,
        aeadId: 15,
        freshCookies: 2,
        phaseTimings: _zeroPhaseTimings(),
        trustBackend: TrustBackend.platform,
        recvBoottimeMicros: 0,
      );

      expect(jsonQuerySuccess(sample), {
        'utc_unix_micros': micros,
        'utc': '2026-04-26T11:05:01.916207Z',
        'rtt_micros': 35650,
        'stratum': 3,
        'aead_id': 15,
        'aead_label': 'AES-SIV-CMAC-256(15)',
        'cookies': 2,
        'trust_backend': 'platform',
        'tls_kx_group': null,
        'tls_kx_group_label': null,
        'tls_cipher_suite': null,
        'tls_cipher_suite_label': null,
        // Present unconditionally, empty in the common case, so
        // consumers can index the key without a presence branch.
        'ke_warnings': <int>[],
      });
    });

    test('populates TLS telemetry fields and labels when present', () {
      final sample = NtsTimeSample(
        utcUnixMicros: 1_777_334_400 * 1000000,
        roundTripMicros: 750,
        serverStratum: 1,
        aeadId: 17,
        freshCookies: 2,
        phaseTimings: _zeroPhaseTimings(),
        trustBackend: TrustBackend.platform,
        tlsKeyExchangeGroup: 0x11ec,
        tlsCipherSuite: 0x1302,
      );
      final map = jsonQuerySuccess(sample);
      expect(map['tls_kx_group'], 0x11ec);
      expect(map['tls_kx_group_label'], 'X25519MLKEM768(0x11ec)');
      expect(map['tls_cipher_suite'], 0x1302);
      expect(map['tls_cipher_suite_label'], 'TLS_AES_256_GCM_SHA384(0x1302)');
    });

    test('carries the raw ke_warnings codes when the server sent any', () {
      final sample = NtsTimeSample(
        utcUnixMicros: 1_777_334_400 * 1000000,
        roundTripMicros: 750,
        serverStratum: 1,
        aeadId: 15,
        freshCookies: 2,
        phaseTimings: _zeroPhaseTimings(),
        trustBackend: TrustBackend.platform,
        keWarnings: const [1, 4097],
      );
      expect(jsonQuerySuccess(sample)['ke_warnings'], [1, 4097]);
    });

    test('survives jsonEncode round-trip without losing fields', () {
      final sample = NtsTimeSample(
        utcUnixMicros: 1_777_334_400 * 1000000,
        roundTripMicros: 750,
        serverStratum: 1,
        aeadId: 30,
        freshCookies: 8,
        phaseTimings: _zeroPhaseTimings(),
        trustBackend: TrustBackend.platform,
        recvBoottimeMicros: 0,
      );

      final encoded = jsonEncode(jsonQuerySuccess(sample));
      final decoded = jsonDecode(encoded) as Map<String, Object?>;
      expect(decoded['stratum'], 1);
      expect(decoded['aead_label'], 'AES-128-GCM-SIV(30)');
      expect(decoded['cookies'], 8);
      expect(decoded['rtt_micros'], 750);
      expect(decoded['trust_backend'], 'platform');
    });
  });

  group('jsonWarmSuccess', () {
    test('emits the cookie count plus trust-backend variant tag', () {
      final outcome = NtsWarmCookiesOutcome(
        freshCookies: 8,
        phaseTimings: _zeroPhaseTimings(),
        trustBackend: TrustBackend.platformWithHybridFallback,
      );
      expect(jsonWarmSuccess(outcome), {
        'cookies': 8,
        'trust_backend': 'platformWithHybridFallback',
        'tls_kx_group': null,
        'tls_kx_group_label': null,
        'tls_cipher_suite': null,
        'tls_cipher_suite_label': null,
        'ke_warnings': <int>[],
      });
    });

    test('populates TLS telemetry fields and labels when present', () {
      final outcome = NtsWarmCookiesOutcome(
        freshCookies: 8,
        phaseTimings: _zeroPhaseTimings(),
        trustBackend: TrustBackend.platform,
        tlsKeyExchangeGroup: 0x001d,
        tlsCipherSuite: 0x1301,
      );
      final map = jsonWarmSuccess(outcome);
      expect(map['tls_kx_group'], 0x001d);
      expect(map['tls_kx_group_label'], 'X25519(0x001d)');
      expect(map['tls_cipher_suite'], 0x1301);
      expect(map['tls_cipher_suite_label'], 'TLS_AES_128_GCM_SHA256(0x1301)');
    });

    test('carries the raw ke_warnings codes when the server sent any', () {
      final outcome = NtsWarmCookiesOutcome(
        freshCookies: 8,
        phaseTimings: _zeroPhaseTimings(),
        trustBackend: TrustBackend.platform,
        keWarnings: const [7],
      );
      expect(jsonWarmSuccess(outcome)['ke_warnings'], [7]);
    });
  });

  group('jsonError', () {
    test('warn-severity errors carry severity=warn + variant tag', () {
      expect(jsonError(const NtsError.network(message: 'boom')), {
        'error_type': 'Network',
        'message': 'Network: boom',
        'severity': 'warn',
      });
      expect(jsonError(const NtsError.noCookies()), {
        'error_type': 'NoCookies',
        'message': 'NoCookies (server completed KE but issued zero cookies)',
        'severity': 'warn',
      });
    });

    test('Timeout failures expose the phase as a structured field', () {
      // Pinning `phase` exactly (rather than `startsWith('Timeout')`
      // on `message`) is the whole point of carrying the phase tag
      // through to JSON: machine-readable consumers must be able to
      // switch on the attribution without re-parsing the human
      // message. The two probes below cover both a non-default phase
      // (dnsTimeout — chosen because it's a frequent operator-action
      // signal in the field) and the post-bind variant (ntp) so a
      // future edit that hard-codes one phase is caught.
      expect(
        jsonError(const NtsError.timeout(phase: TimeoutPhase.dnsTimeout)),
        {
          'error_type': 'Timeout',
          'message': 'Timeout (deadline expired in phase dnsTimeout)',
          'severity': 'warn',
          'phase': 'dnsTimeout',
        },
      );
      expect(jsonError(const NtsError.timeout(phase: TimeoutPhase.ntp)), {
        'error_type': 'Timeout',
        'message': 'Timeout (deadline expired in phase ntp)',
        'severity': 'warn',
        'phase': 'ntp',
      });
    });

    test('non-Timeout failures do not carry a phase key', () {
      // Guards against an accidental copy-paste that would surface
      // `phase: null` (or a stale phase from a previous error) on a
      // non-Timeout shape. Strict containsPair / isNot ensures the
      // key is *absent*, not just falsy.
      for (final err in _nonTimeoutErrors) {
        expect(
          jsonError(err),
          isNot(contains('phase')),
          reason: errorTypeName(err),
        );
      }
    });

    test('error-severity errors carry severity=error', () {
      expect(
        jsonError(
          const NtsError.authentication(message: 'bad mac'),
        )['severity'],
        'error',
      );
      expect(
        jsonError(const NtsError.keProtocol(message: 'bad alpn'))['severity'],
        'error',
      );
      expect(jsonError(const NtsError.ntpProtocol(message: 'bad pkt')), {
        'error_type': 'NtpProtocol',
        'message': 'NtpProtocol: bad pkt',
        'severity': 'error',
      });
      expect(
        jsonError(
          const NtsError.ntpProtocol(message: 'kod RATE', kissCode: 'RATE'),
        ),
        {
          'error_type': 'NtpProtocol',
          'message': 'NtpProtocol: kod RATE',
          'severity': 'error',
          'kiss_code': 'RATE',
        },
      );
      expect(
        jsonError(const NtsError.internal(message: 'panic'))['severity'],
        'error',
      );
    });
  });

  group('formatDnsPoolStats', () {
    test('renders cumulative counters as a before/after delta', () {
      final text = formatDnsPoolStats(
        _poolStats(recovered: 10, refused: 2, spawnFailed: 1),
        _poolStats(recovered: 14, refused: 5, spawnFailed: 3),
      );
      final lines = text.split('\n');
      expect(lines, hasLength(2));
      expect(lines[0], 'DNS pool  refused=3  spawn-failed=2');
      expect(lines[1], contains('recovered=4'));
    });

    test('renders in-flight and high-water absolutely, not as deltas', () {
      // Subtracting a live gauge or a process-lifetime maximum would
      // produce a number with no meaning, so both stay absolute.
      final text = formatDnsPoolStats(
        _poolStats(inFlight: 1, highWaterMark: 3),
        _poolStats(inFlight: 2, highWaterMark: 7),
      );
      expect(text, contains('in-flight=2'));
      expect(text, contains('high-water=7 (process lifetime)'));
    });
  });

  group('jsonDnsPoolStats', () {
    test('deltas the counters and passes the gauges through', () {
      expect(
        jsonDnsPoolStats(
          _poolStats(
            inFlight: 1,
            highWaterMark: 3,
            recovered: 10,
            refused: 2,
            spawnFailed: 1,
          ),
          _poolStats(
            inFlight: 2,
            highWaterMark: 7,
            recovered: 14,
            refused: 5,
            spawnFailed: 3,
          ),
        ),
        {
          'refused': 3,
          'spawn_failed': 2,
          'recovered': 4,
          'in_flight': 2,
          'high_water_mark': 7,
        },
      );
    });

    test('an untouched pool reports an all-zero delta', () {
      final stats = _poolStats(recovered: 10, refused: 2, spawnFailed: 1);
      final payload = jsonDnsPoolStats(stats, stats);
      expect(payload['refused'], 0);
      expect(payload['spawn_failed'], 0);
      expect(payload['recovered'], 0);
    });

    test('payload survives a jsonEncode round trip', () {
      final payload = jsonDnsPoolStats(_poolStats(), _poolStats(refused: 1));
      expect(jsonDecode(jsonEncode(payload)), payload);
    });
  });

  group('_allNtsErrors', () {
    test('covers every NtsError variant exactly once', () {
      expect(_allNtsErrors.map(_variantKind), _NtsErrorKind.values);
    });
  });
}

NtsDnsPoolStats _poolStats({
  int inFlight = 0,
  int highWaterMark = 0,
  int recovered = 0,
  int refused = 0,
  int spawnFailed = 0,
}) => NtsDnsPoolStats(
  inFlight: inFlight,
  highWaterMark: highWaterMark,
  recovered: recovered,
  refused: refused,
  spawnFailed: spawnFailed,
);

PhaseTimings _zeroPhaseTimings() => const PhaseTimings(
  dnsMicros: 0,
  connectMicros: 0,
  tlsHandshakeMicros: 0,
  keRecordIoMicros: 0,
);

/// One kind per concrete `NtsError` subclass.
///
/// Exists so [_variantKind]'s switch can be exhaustive over the sealed
/// type while [_allNtsErrors]' completeness stays checkable at runtime:
/// the enum is the pivot both halves are compared against.
enum _NtsErrorKind {
  invalidSpec,
  network,
  keProtocol,
  ntpProtocol,
  authentication,
  timeout,
  noCookies,
  trustBackendUnavailable,
  internal,
  abiMismatch,
  clockFault,
}

/// Kind of [err]'s variant.
///
/// Exhaustive over the sealed `NtsError` type with no default or
/// wildcard arm, so adding a variant to `lib/src/api/errors.dart` is a
/// `dart analyze` error here rather than a silently under-checking
/// test.
_NtsErrorKind _variantKind(NtsError err) => switch (err) {
  NtsErrorInvalidSpec() => _NtsErrorKind.invalidSpec,
  NtsErrorNetwork() => _NtsErrorKind.network,
  NtsErrorKeProtocol() => _NtsErrorKind.keProtocol,
  NtsErrorNtpProtocol() => _NtsErrorKind.ntpProtocol,
  NtsErrorAuthentication() => _NtsErrorKind.authentication,
  NtsErrorTimeout() => _NtsErrorKind.timeout,
  NtsErrorNoCookies() => _NtsErrorKind.noCookies,
  NtsErrorTrustBackendUnavailable() => _NtsErrorKind.trustBackendUnavailable,
  NtsErrorInternal() => _NtsErrorKind.internal,
  NtsErrorAbiMismatch() => _NtsErrorKind.abiMismatch,
  NtsErrorClockFault() => _NtsErrorKind.clockFault,
};

/// One sample instance of every `NtsError` variant, for tests that
/// assert a property over the whole sealed hierarchy.
///
/// Dart has no reflection over sealed subtypes, so the instances are
/// constructed by hand. Two guards keep the list honest: [_variantKind]
/// fails analysis when a variant is added to the sealed type, and the
/// `_allNtsErrors` group above fails when a kind has no sample here.
const _allNtsErrors = <NtsError>[
  NtsError.invalidSpec(message: 'x'),
  NtsError.network(message: 'x'),
  NtsError.keProtocol(message: 'x'),
  NtsError.ntpProtocol(message: 'x'),
  NtsError.authentication(message: 'x'),
  NtsError.timeout(phase: TimeoutPhase.ntp),
  NtsError.noCookies(),
  NtsError.trustBackendUnavailable(message: 'x'),
  NtsError.internal(message: 'x'),
  NtsError.abiMismatch(message: 'x'),
  NtsError.clockFault(
    stage: ClockFaultStage.admission,
    fault: StrictClockUninitialized(),
    generation: 0,
  ),
];

/// Every [_allNtsErrors] sample except the `Timeout` variant.
///
/// Derived rather than hand-listed so the "no phase key" assertions
/// pick up new variants automatically; both call sites had already
/// drifted from the hierarchy when they were literal lists.
final _nonTimeoutErrors = _allNtsErrors
    .where((err) => _variantKind(err) != _NtsErrorKind.timeout)
    .toList();

/// Public tag [errorTypeName] must emit for [kind].
///
/// Exhaustive over [_NtsErrorKind] with no default arm, so a new
/// variant cannot reach the CLI without someone pinning the tag its
/// JSON output will carry. The tags are a public contract: consumers
/// match on them, so a rename is a breaking change and is meant to
/// require an edit here.
String _expectedTag(_NtsErrorKind kind) => switch (kind) {
  _NtsErrorKind.invalidSpec => 'InvalidSpec',
  _NtsErrorKind.network => 'Network',
  _NtsErrorKind.keProtocol => 'KeProtocol',
  _NtsErrorKind.ntpProtocol => 'NtpProtocol',
  _NtsErrorKind.authentication => 'Authentication',
  _NtsErrorKind.timeout => 'Timeout',
  _NtsErrorKind.noCookies => 'NoCookies',
  _NtsErrorKind.trustBackendUnavailable => 'TrustBackendUnavailable',
  _NtsErrorKind.internal => 'Internal',
  _NtsErrorKind.abiMismatch => 'AbiMismatch',
  _NtsErrorKind.clockFault => 'ClockFault',
};

/// Whether [kind] holds a `trustBackend` field at all.
///
/// Exhaustive over [_NtsErrorKind] with no default arm, so a new
/// variant forces an explicit decision here rather than defaulting to
/// "carries nothing" and silently narrowing the attribution property.
bool _carriesAttribution(_NtsErrorKind kind) => switch (kind) {
  _NtsErrorKind.network ||
  _NtsErrorKind.keProtocol ||
  _NtsErrorKind.ntpProtocol ||
  _NtsErrorKind.authentication ||
  _NtsErrorKind.timeout ||
  _NtsErrorKind.noCookies ||
  _NtsErrorKind.clockFault => true,
  // These four have no attribution field at all, so their `null` says
  // nothing about when they fired — `internal` and `abiMismatch` can
  // both be raised downstream of a resolved backend.
  _NtsErrorKind.invalidSpec ||
  _NtsErrorKind.trustBackendUnavailable ||
  _NtsErrorKind.internal ||
  _NtsErrorKind.abiMismatch => false,
};

/// Sample of [kind] with [backend] attached where the variant accepts
/// one, and bare where it does not.
///
/// Exhaustive over [_NtsErrorKind], so the attribution property can be
/// driven off the enum instead of a hand-listed set of carrying
/// variants that a new variant would not be added to.
NtsError _withBackend(_NtsErrorKind kind, TrustBackend backend) =>
    switch (kind) {
      _NtsErrorKind.network => NtsError.network(
        message: 'x',
        trustBackend: backend,
      ),
      _NtsErrorKind.keProtocol => NtsError.keProtocol(
        message: 'x',
        trustBackend: backend,
      ),
      _NtsErrorKind.ntpProtocol => NtsError.ntpProtocol(
        message: 'x',
        trustBackend: backend,
      ),
      _NtsErrorKind.authentication => NtsError.authentication(
        message: 'x',
        trustBackend: backend,
      ),
      _NtsErrorKind.timeout => NtsError.timeout(
        phase: TimeoutPhase.ntp,
        trustBackend: backend,
      ),
      _NtsErrorKind.noCookies => NtsError.noCookies(trustBackend: backend),
      _NtsErrorKind.clockFault => NtsError.clockFault(
        stage: ClockFaultStage.admission,
        fault: const StrictClockUninitialized(),
        generation: 0,
        trustBackend: backend,
      ),
      _NtsErrorKind.invalidSpec => const NtsError.invalidSpec(message: 'x'),
      _NtsErrorKind.trustBackendUnavailable =>
        const NtsError.trustBackendUnavailable(message: 'x'),
      _NtsErrorKind.internal => const NtsError.internal(message: 'x'),
      _NtsErrorKind.abiMismatch => const NtsError.abiMismatch(message: 'x'),
    };

/// Whether [kind] is error-severity rather than warn-severity.
///
/// Exhaustive over [_NtsErrorKind] with no default arm, so a new
/// variant forces an explicit severity decision instead of inheriting
/// whatever `isErrorSeverity` happens to fall through to.
bool _expectedErrorSeverity(_NtsErrorKind kind) => switch (kind) {
  // Transient or caller-input conditions: a retry or a corrected
  // argument can resolve them without operator involvement.
  _NtsErrorKind.network ||
  _NtsErrorKind.timeout ||
  _NtsErrorKind.invalidSpec ||
  _NtsErrorKind.noCookies => false,
  // TrustBackendUnavailable is a deliberate caller-side configuration
  // choice (`PlatformOnly`) the runtime cannot honour; classified as
  // error so an operator notices the misconfiguration rather than
  // treating it as a transient network blip.
  _NtsErrorKind.authentication ||
  _NtsErrorKind.keProtocol ||
  _NtsErrorKind.ntpProtocol ||
  _NtsErrorKind.trustBackendUnavailable ||
  _NtsErrorKind.internal ||
  _NtsErrorKind.abiMismatch ||
  _NtsErrorKind.clockFault => true,
};
