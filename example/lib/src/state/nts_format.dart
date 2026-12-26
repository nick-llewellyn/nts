// Pure formatting helpers shared between the on-screen log
// (`NtsController`) and the standalone CLI (`bin/nts_cli.dart`).
//
// Kept presentation-only and dependency-free so both surfaces can
// serialise an `NtsTimeSample` / `NtsError` into the same canonical
// string shapes — the multi-line `OK …` headline, the AEAD label, the
// human-readable error description — without re-implementing them per
// caller. The `json…` helpers carry the same data in `Map`-shaped form
// for `--json` (NDJSON) CLI output and any other machine-readable
// consumer.

import 'package:nts/nts.dart'
    show
        ClockSourceDescriptor,
        CryptoPolicy,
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
        NtsSyncedTime,
        NtsTimeSample,
        NtsWarmCookiesOutcome,
        StrictClockError,
        StrictClockMockOnly,
        StrictClockProvenance,
        StrictClockUninitialized,
        StrictClockUnsupported,
        StrictSyncedTime,
        TimeoutPhase,
        TrustBackend,
        TrustMode;

/// IANA AEAD identifier → human label used in success log lines.
String aeadLabel(int id) => switch (id) {
  15 => 'AES-SIV-CMAC-256(15)',
  17 => 'AES-SIV-CMAC-512(17)',
  30 => 'AES-128-GCM-SIV(30)',
  31 => 'AES-256-GCM-SIV(31)',
  _ => 'unknown($id)',
};

/// IANA TLS Supported Group identifier → human label used in success log lines
/// and machine-readable JSON output.
String tlsKeyExchangeGroupLabel(int id) => switch (id) {
  0x0017 => 'secp256r1(0x0017)',
  0x0018 => 'secp384r1(0x0018)',
  0x0019 => 'secp521r1(0x0019)',
  0x001d => 'X25519(0x001d)',
  0x001e => 'X448(0x001e)',
  0x0200 => 'MLKEM512(0x0200)',
  0x0201 => 'MLKEM768(0x0201)',
  0x0202 => 'MLKEM1024(0x0202)',
  0x11eb => 'SecP256r1MLKEM768(0x11eb)',
  0x11ec => 'X25519MLKEM768(0x11ec)',
  0x11ed => 'SecP384r1MLKEM1024(0x11ed)',
  _ => 'unknown(0x${id.toRadixString(16).padLeft(4, '0')})',
};

/// IANA TLS 1.3 Cipher Suite identifier → human label used in success log lines
/// and machine-readable JSON output.
String tlsCipherSuiteLabel(int id) => switch (id) {
  0x1301 => 'TLS_AES_128_GCM_SHA256(0x1301)',
  0x1302 => 'TLS_AES_256_GCM_SHA384(0x1302)',
  0x1303 => 'TLS_CHACHA20_POLY1305_SHA256(0x1303)',
  _ => 'unknown(0x${id.toRadixString(16).padLeft(4, '0')})',
};

/// Classify only groups we recognise. A future group is not evidence of
/// classical fallback, and neither the cipher nor the AEAD identifies it.
enum KeyExchange {
  postQuantum('Post-quantum negotiated'),
  classical('Classical fallback'),
  unknown('Key exchange unavailable');

  const KeyExchange(this.label);
  final String label;

  static KeyExchange fromGroup(int? id) => switch (id) {
    0x0200 || 0x0201 || 0x0202 || 0x11eb || 0x11ec || 0x11ed => postQuantum,
    0x0017 || 0x0018 || 0x0019 || 0x001d || 0x001e => classical,
    _ => unknown,
  };
}

/// Whether [id] is a recognised ML-KEM or hybrid ML-KEM group.
bool isPostQuantumKeyExchangeGroup(int? id) =>
    KeyExchange.fromGroup(id) == KeyExchange.postQuantum;

/// Whether [id] is a 256-bit IANA TLS 1.3 cipher suite code point admitted by
/// [CryptoPolicy.strictPostQuantum].
bool is256BitTlsCipherSuite(int? id) => switch (id) {
  0x1302 || 0x1303 => true,
  _ => false,
};

/// Whether [id] is a 256-bit-keyed NTS AEAD algorithm admitted by
/// [CryptoPolicy.strictPostQuantum] (`AEAD_AES_SIV_CMAC_512` ID 17 or
/// `AEAD_AES_256_GCM_SIV` ID 31).
bool is256BitAead(int? id) => switch (id) {
  17 || 31 => true,
  _ => false,
};

/// Human-readable summary of the cryptographic parameters negotiated during
/// an NTS-KE handshake, rendered in the status panel below the backend line.
String formatHandshakeCrypto({
  int? tlsKeyExchangeGroup,
  int? tlsCipherSuite,
  int? aeadId,
}) {
  final parts = <String>[];
  if (tlsKeyExchangeGroup != null) {
    final posture = switch (KeyExchange.fromGroup(tlsKeyExchangeGroup)) {
      KeyExchange.postQuantum => 'PQ',
      KeyExchange.classical => 'Classical',
      KeyExchange.unknown => 'Unknown',
    };
    parts.add('$posture · ${tlsKeyExchangeGroupLabel(tlsKeyExchangeGroup)}');
  } else if (tlsCipherSuite != null || aeadId != null) {
    parts.add(KeyExchange.unknown.label);
  }
  if (tlsCipherSuite != null) {
    parts.add(tlsCipherSuiteLabel(tlsCipherSuite));
  }
  if (aeadId != null) {
    parts.add(aeadLabel(aeadId));
  }
  if (parts.isEmpty) {
    return '(negotiated crypto telemetry unavailable)';
  }
  return parts.join(' · ');
}

/// Round-trip time as a human-friendly string with auto-selected
/// units. The width is bounded (≤ 8 chars) so callers can right-pad
/// for column alignment in monospaced renderings.
String formatRtt(int micros) {
  if (micros < 1000) return '$micros\u00b5s';
  if (micros < 1000000) return '${(micros / 1000).toStringAsFixed(2)}ms';
  return '${(micros / 1000000).toStringAsFixed(2)}s';
}

/// One hundredth of the displayed unit, in microseconds. Promote to
/// seconds when rounding up would otherwise produce 1000.00ms.
int _boundStep(int micros) =>
    micros < 1000 ? 1 : (micros <= 999_990 ? 10 : 10_000);

/// Never round an upper limit down. Keep the calculation integral even
/// when the number is too large for a double to retain every microsecond.
String _formatBound(int micros) {
  final step = _boundStep(micros);
  if (step == 1) return '$micros\u00b5s';
  final hundredths = (micros - 1) ~/ step + 1;
  final fraction = (hundredths % 100).toString().padLeft(2, '0');
  return '${hundredths ~/ 100}.$fraction${step == 10 ? 'ms' : 's'}';
}

// Rounding the centre of an interval can shift one end outside it.
String _formatExactDelta(int micros) {
  final magnitude = micros.abs();
  final value = magnitude % _boundStep(magnitude) == 0
      ? _formatBound(magnitude)
      : '$magnitude\u00b5s';
  return '${micros < 0 ? '-' : '+'}$value';
}

/// Trust-anchor backend label used in success log lines and the
/// trust-status panel. Mirrors the [TrustBackend] enum names but
/// substitutes a short human form so a reader scanning the log can
/// spot a fallback path without consulting the dartdoc. Labels are
/// short and self-describing rather than constrained to a fixed
/// character bound; the SelectableText surface that renders the
/// success line wraps gracefully when the continuation row would
/// otherwise overflow.
String formatTrustBackend(TrustBackend backend) => switch (backend) {
  TrustBackend.platform => 'platform',
  // `webpki-fallback` (not `platform+hybrid-fallback`) because this
  // variant means the platform verifier *rejected* the chain and the
  // webpki-roots bundle overrode that verdict for one of the curated
  // fallback-eligible shapes (a non-timeout unavailable revocation
  // check before the deadline, or a post-bootstrap JNI availability
  // failure).
  // The prior label read like "platform plus a possible hybrid fallback"
  // without saying which actually authenticated. Single-token form is
  // safe for awk/grep on the CLI output that bin/nts_cli.dart produces
  // via the same formatQuerySuccess / formatWarmSuccess helpers.
  TrustBackend.platformWithHybridFallback => 'webpki-fallback',
  TrustBackend.webpkiRoots => 'webpki-roots',
  TrustBackend.custom => 'custom',
};

/// Human label for a [TrustMode] used in the toggle, status panel,
/// and any log line that needs to attribute a query to a specific
/// build-time fallback policy.
String formatTrustMode(TrustMode mode) => switch (mode) {
  TrustMode.platformWithFallback => 'platform-with-fallback',
  TrustMode.platformOnly => 'platform-only',
  TrustMode.bundledOnly => 'bundled-only',
  TrustMode.custom => 'custom',
};

/// Human label for a [CryptoPolicy] used in toggles, logs, and CLI flags.
String formatCryptoPolicy(CryptoPolicy policy) => switch (policy) {
  CryptoPolicy.standard => 'standard',
  CryptoPolicy.strictPostQuantum => 'strict-post-quantum',
};

/// Accepted `--crypto-policy` values, in [CryptoPolicy] declaration order.
const List<String> kCryptoPolicyFlagValues = [
  'standard',
  'strict-post-quantum',
];

/// Inverse of [formatCryptoPolicy]; `null` for an unrecognised value.
CryptoPolicy? parseCryptoPolicy(String value) => switch (value) {
  'standard' => CryptoPolicy.standard,
  'strict-post-quantum' => CryptoPolicy.strictPostQuantum,
  _ => null,
};

/// Inclusive package limit for timeout milliseconds and both concurrency
/// caps. Check raw integers before converting milliseconds to a Duration.
const int kMaxProbeValue = 0xffffffff;

/// Accepted `--trust-mode` values, in [TrustMode] declaration order.
///
/// Doubles as the `allowed:` set for the CLI option, so the parser
/// rejects an unknown value with usage text before [parseTrustMode]
/// ever runs.
const List<String> kTrustModeFlagValues = [
  'platform-with-fallback',
  'platform-only',
  'bundled-only',
  'custom',
];

/// Accepted `--require-trust-backend` values, in [TrustBackend]
/// declaration order.
///
/// These are the kebab-cased *enum* names, deliberately not
/// [formatTrustBackend]'s output: that helper renders
/// [TrustBackend.platformWithHybridFallback] as the display label
/// `webpki-fallback`, which reads well in a log line but is a poor
/// flag value because it does not name the mode that produced it.
const List<String> kTrustBackendFlagValues = [
  'platform',
  'platform-with-hybrid-fallback',
  'webpki-roots',
  'custom',
];

/// Inverse of [formatTrustMode]; `null` for an unrecognised value.
TrustMode? parseTrustMode(String value) => switch (value) {
  'platform-with-fallback' => TrustMode.platformWithFallback,
  'platform-only' => TrustMode.platformOnly,
  'bundled-only' => TrustMode.bundledOnly,
  'custom' => TrustMode.custom,
  _ => null,
};

/// Maps a [kTrustBackendFlagValues] entry onto its [TrustBackend];
/// `null` for an unrecognised value.
TrustBackend? parseTrustBackend(String value) => switch (value) {
  'platform' => TrustBackend.platform,
  'platform-with-hybrid-fallback' => TrustBackend.platformWithHybridFallback,
  'webpki-roots' => TrustBackend.webpkiRoots,
  'custom' => TrustBackend.custom,
  _ => null,
};

/// Diagnostic for a `--trust-mode` / `--custom-roots` combination the
/// `NtsClient` constructor would reject, or `null` when the pair
/// describes a constructible policy.
///
/// Mirrors the package's own pair validation in pure Dart so a CLI can
/// fail an invalid invocation as a usage error before loading the
/// bridge — the constructor runs the same check, but only after
/// `initBridge`, which would report a missing dylib first and mask the
/// argument mistake behind a bridge-load exit code.
String? trustPolicyPairingError({
  required TrustMode trustMode,
  required List<int>? customRoots,
}) {
  if (customRoots != null && trustMode != TrustMode.custom) {
    return '--custom-roots can only be set when --trust-mode is custom';
  }
  if (trustMode == TrustMode.custom &&
      (customRoots == null || customRoots.isEmpty)) {
    return '--trust-mode custom requires a non-empty --custom-roots';
  }
  return null;
}

const String _pemBegin = '-----BEGIN CERTIFICATE-----';

// The roots check works on the bytes and never builds a string from them:
// a roots file may be confidential, an immutable string cannot be wiped,
// and the caller wipes only the list it passed in. Only static text and
// counts reach a message.

/// The most body bytes the engine will read into one PEM section: 256 MiB,
/// counted without line terminators. It mirrors `MAX_PEM_SECTION_SIZE` in
/// `rustls-pki-types`, which rejects anything strictly larger; without it
/// a certificate padded past the limit with whitespace would pass the
/// check and then fail at every host. Roots files are kilobytes, so this
/// only matters for a file built to hit it.
const int kMaxPemSectionBytes = 256 * 1024 * 1024;

const int _lf = 0x0a;
const int _cr = 0x0d;
const int _space = 0x20;
const int _dash = 0x2d;
const int _equals = 0x3d;

/// Labels the engine's PEM reader recognises, in `rustls-pki-types`
/// order. Index 0 is the only one that yields a trust anchor, but the
/// reader decodes every recognised section, so a malformed one fails the
/// whole file.
const List<String> _knownPemLabels = [
  'CERTIFICATE',
  'PUBLIC KEY',
  'RSA PRIVATE KEY',
  'PRIVATE KEY',
  'EC PRIVATE KEY',
  'X509 CRL',
  'CERTIFICATE REQUEST',
  'ECHCONFIG',
];

/// Whether [bytes] is well-formed UTF-8 (RFC 3629): the test the engine
/// applies, via `str::from_utf8`, before it will look for a PEM block.
/// Done on the bytes so no string of the file's contents is created.
/// Public so a test can hold it to `utf8.decode` over arbitrary input.
bool isValidUtf8(List<int> bytes) {
  final n = bytes.length;
  var i = 0;
  bool cont(int index) => index < n && (bytes[index] & 0xC0) == 0x80;
  while (i < n) {
    final c = bytes[i];
    if (c < 0x80) {
      i += 1;
    } else if (c >= 0xC2 && c <= 0xDF) {
      if (!cont(i + 1)) return false;
      i += 2;
    } else if (c >= 0xE0 && c <= 0xEF) {
      if (i + 2 >= n || !cont(i + 1) || !cont(i + 2)) return false;
      final second = bytes[i + 1];
      if (c == 0xE0 && second < 0xA0) return false; // overlong
      if (c == 0xED && second > 0x9F) return false; // surrogate
      i += 3;
    } else if (c >= 0xF0 && c <= 0xF4) {
      if (i + 3 >= n || !cont(i + 1) || !cont(i + 2) || !cont(i + 3)) {
        return false;
      }
      final second = bytes[i + 1];
      if (c == 0xF0 && second < 0x90) return false; // overlong
      if (c == 0xF4 && second > 0x8F) return false; // above U+10FFFF
      i += 4;
    } else {
      return false;
    }
  }
  return true;
}

/// Whether [bytes] holds [marker] anywhere.
bool _containsAscii(List<int> bytes, String marker) {
  final m = marker.codeUnits;
  final last = bytes.length - m.length;
  for (var i = 0; i <= last; i++) {
    var j = 0;
    while (j < m.length && bytes[i + j] == m[j]) {
      j++;
    }
    if (j == m.length) return true;
  }
  return false;
}

/// Whether `bytes[from, to)` begins with [prefix].
bool _hasPrefix(List<int> bytes, int from, int to, String prefix) {
  final p = prefix.codeUnits;
  if (to - from < p.length) return false;
  for (var i = 0; i < p.length; i++) {
    if (bytes[from + i] != p[i]) return false;
  }
  return true;
}

/// Why a DER certificate with this [header] (its first bytes, up to six
/// are read) and [total] length cannot be one complete SEQUENCE, or
/// `null` when it is exactly one: tag `0x30`, a length, then that many
/// bytes and nothing after. That is the outer shape of every X.509
/// certificate.
///
/// Works from the header and the length alone, so a caller never needs
/// the whole certificate in memory. Structure only: a SEQUENCE that is
/// not an X.509 certificate passes here and is still refused by the
/// engine at handshake time. The check is deliberately no stricter than
/// the engine: it never rejects what the engine accepts.
String? _derHeaderProblem(List<int> header, int total) {
  if (total == 0) return 'it is empty';
  if (header[0] != 0x30) {
    return 'it does not begin with a DER SEQUENCE (byte 0x30), the start of '
        'every certificate';
  }
  if (total < 2) return 'it is cut short';
  final first = header[1];
  int headerLength;
  int declared;
  if (first < 0x80) {
    headerLength = 2;
    declared = first;
  } else {
    final lengthBytes = first & 0x7f;
    if (lengthBytes == 0 || lengthBytes > 4) {
      return 'its DER length field is malformed';
    }
    headerLength = 2 + lengthBytes;
    if (total < headerLength) return 'it is cut short';
    declared = 0;
    for (var i = 2; i < headerLength; i++) {
      declared = (declared << 8) | header[i];
    }
  }
  final expected = headerLength + declared;
  if (total < expected) {
    return 'it is cut short: its header declares $expected bytes but only '
        '$total are present';
  }
  if (total > expected) {
    final extra = total - expected;
    return 'it has $extra unexpected trailing byte${extra == 1 ? '' : 's'} '
        'after the certificate';
  }
  return null;
}

/// Running state of one PEM section's base64 body, fed a byte at a time.
///
/// Mirrors the decoder the engine uses: whitespace (`\t`..`\r` and space)
/// is skipped, `=` may only appear as a trailing run of at most two, and
/// the run must match the group size. Keeps counts and the first eight
/// symbols (enough to read a DER header), never the body.
class _Base64Scan {
  int symbols = 0;
  int padding = 0;
  bool malformed = false;

  /// Body bytes fed so far, whitespace included, line terminators not:
  /// what the engine measures against [kMaxPemSectionBytes].
  int rawBytes = 0;
  final List<int> head = [];

  /// Set once any of the first eight symbols went uncollected, which
  /// happens when a certificate's body began under another label and
  /// the engine carried it over. The header is then not the start of the
  /// certificate, and must not be read as if it were.
  bool headGap = false;

  bool get isEmpty => symbols == 0 && padding == 0 && !malformed;

  void clear() {
    symbols = 0;
    padding = 0;
    malformed = false;
    rawBytes = 0;
    headGap = false;
    head.clear();
  }

  /// Feed `bytes[from, to)`. [collectHead] is whether the first symbols
  /// are wanted, which only a certificate section needs. Symbols fed
  /// without it still count towards the length, but leave [headGap] set
  /// if they were among the first eight.
  void feed(List<int> bytes, int from, int to, {required bool collectHead}) {
    rawBytes += to - from;
    for (var i = from; i < to; i++) {
      final c = bytes[i];
      if ((c >= 0x09 && c <= 0x0d) || c == _space) continue;
      if (c == _equals) {
        padding++;
        continue;
      }
      final v = _symbolValue(c);
      if (v < 0 || padding > 0) {
        malformed = true; // not base64, or a symbol after padding
        continue;
      }
      if (head.length < 8) {
        if (collectHead && !headGap) {
          head.add(v);
        } else {
          headGap = true;
        }
      }
      symbols++;
    }
  }

  /// Whether the body is valid base64, padded or not.
  bool get isValid {
    if (malformed || padding > 2) return false;
    if (padding > 0) return symbols % 4 == 4 - padding;
    return symbols % 4 != 1;
  }

  /// Length of the bytes the body decodes to.
  int get decodedLength => symbols ~/ 4 * 3 + const [0, 0, 1, 2][symbols % 4];

  /// The first bytes the body decodes to (up to six), from the symbols
  /// collected. Short when fewer symbols were collected than were fed.
  List<int> get header {
    final out = <int>[];
    var acc = 0;
    var bits = 0;
    for (final v in head) {
      acc = (acc << 6) | v;
      bits += 6;
      if (bits >= 8) {
        out.add((acc >> (bits - 8)) & 0xff);
        bits -= 8;
      }
    }
    return out;
  }

  static int _symbolValue(int c) {
    if (c >= 0x41 && c <= 0x5a) return c - 0x41;
    if (c >= 0x61 && c <= 0x7a) return c - 0x61 + 26;
    if (c >= 0x30 && c <= 0x39) return c - 0x30 + 52;
    if (c == 0x2b) return 62;
    if (c == 0x2f) return 63;
    return -1;
  }
}

/// Why a `--custom-roots` file cannot work as a set of trust anchors, or
/// `null` when it looks usable. The reason reads as the end of "the
/// file ...", for the caller to prefix with the flag name.
///
/// The engine only looks at the roots when the first handshake builds its
/// trust store, so without this a file that is present but unusable is
/// reported once per host, with exit 0, while an empty one is a usage
/// error. Checking here makes it one usage error before any host is
/// contacted.
///
/// It is a port of how the engine reads the bytes, not an approximation:
/// PEM when they are valid UTF-8 containing a `-----BEGIN CERTIFICATE-----`
/// line anywhere, one DER certificate otherwise, and for PEM the same line
/// state machine as `rustls-pki-types` (lines end at `\n` or `\r`; a
/// `BEGIN` counts only at the start of a line and must end in exactly five
/// dashes; a second `BEGIN` inside a section replaces its label and keeps
/// its body; every recognised section is decoded; end of input inside any
/// section is an error). It rejects only what the engine is known to
/// reject, and checks structure, not X.509, so a well-formed SEQUENCE that
/// is not a certificate still fails at handshake time.
///
/// Works on the bytes and never builds a string from them, so no copy of
/// the roots exists that [wipeCustomRoots] could not reach.
///
/// [maxPemSectionBytes] is the engine's per-section limit,
/// [kMaxPemSectionBytes]; it is a parameter so a test can exercise the
/// boundary without a quarter-gigabyte buffer.
String? customRootsFileError(
  List<int> bytes, {
  int maxPemSectionBytes = kMaxPemSectionBytes,
}) {
  final utf8Text = isValidUtf8(bytes);
  if (utf8Text && _containsAscii(bytes, _pemBegin)) {
    return _pemRootsError(bytes, maxPemSectionBytes);
  }
  final why = utf8Text
      ? 'has no $_pemBegin line, so it is read as one DER-encoded certificate'
      : 'is not valid UTF-8 text, so it is read as one DER-encoded '
            'certificate';
  final problem = bytes.isEmpty
      ? 'it is empty'
      : _derHeaderProblem(
          bytes.length > 6 ? bytes.sublist(0, 6) : bytes,
          bytes.length,
        );
  if (problem == null) return null;
  return '$why, and it is not one: $problem. Pass PEM text with '
      '$_pemBegin blocks, or one DER certificate';
}

/// Printable form of a PEM label for a message: the label text when it is
/// plain upper-case words, otherwise a placeholder, so arbitrary bytes
/// from the file never reach the output.
String _pemLabelText(List<int> bytes, int from, int to) {
  if (to - from > 40) return 'unnamed';
  for (var i = from; i < to; i++) {
    final c = bytes[i];
    final plain =
        (c >= 0x41 && c <= 0x5a) || (c >= 0x30 && c <= 0x39) || c == _space;
    if (!plain) return 'unnamed';
  }
  return String.fromCharCodes(bytes.sublist(from, to));
}

/// "1st", "2nd", "3rd", "4th", ... "11th", "12th", "13th", "21st".
String _nth(int n) {
  final suffix = (n % 100 >= 11 && n % 100 <= 13)
      ? 'th'
      : switch (n % 10) {
          1 => 'st',
          2 => 'nd',
          3 => 'rd',
          _ => 'th',
        };
  return '$n$suffix';
}

String? _pemRootsError(List<int> b, int maxSectionBytes) {
  final length = b.length;
  var pos = 0;
  var inSection = false;
  var labelFrom = 0;
  var labelTo = 0;
  var kind = -1;
  var block = 0;
  var certificates = 0;
  var merged = false;
  final body = _Base64Scan();

  // Certificates are numbered among certificates, as the engine numbers
  // them in its own messages; other sections are named by their label,
  // since a number that counted them too would disagree with the engine.
  String name() => kind == 0
      ? 'PEM certificate (#${certificates + 1})'
      : 'PEM section (${_pemLabelText(b, labelFrom, labelTo)})';
  String mergedNote() => merged
      ? ' (it includes text from an earlier -----BEGIN line that was never '
            'closed)'
      : '';

  while (pos < length) {
    // One line: up to, not including, the next `\n` or `\r`.
    var lineEnd = pos;
    while (lineEnd < length && b[lineEnd] != _lf && b[lineEnd] != _cr) {
      lineEnd++;
    }
    final lineStart = pos;
    pos = lineEnd < length ? lineEnd + 1 : lineEnd;

    if (_hasPrefix(b, lineStart, lineEnd, '-----BEGIN ')) {
      var trailer = 0;
      var firstDash = lineEnd;
      for (var i = lineEnd - 1; i >= lineStart; i--) {
        final c = b[i];
        if (c == _dash) {
          trailer++;
          firstDash = i;
        } else if (c == _lf || c == _cr || c == _space) {
          continue;
        } else {
          break;
        }
      }
      if (trailer != 5) {
        return 'has a malformed PEM header line (the ${_nth(block + 1)} '
            '-----BEGIN line): it must end with exactly five dashes, and only '
            'spaces may follow them';
      }
      block++;
      if (inSection && !body.isEmpty) merged = true;
      inSection = true;
      labelFrom = lineStart + 11;
      labelTo = firstDash;
      kind = -1;
      for (var k = 0; k < _knownPemLabels.length; k++) {
        final known = _knownPemLabels[k].codeUnits;
        if (known.length != labelTo - labelFrom) continue;
        var same = true;
        for (var j = 0; j < known.length; j++) {
          if (b[labelFrom + j] != known[j]) {
            same = false;
            break;
          }
        }
        if (same) {
          kind = k;
          break;
        }
      }
      continue;
    }

    if (inSection &&
        _closesSection(b, lineStart, lineEnd, labelFrom, labelTo)) {
      if (kind >= 0) {
        if (!body.isValid) {
          return 'has a ${name()} that is not valid base64${mergedNote()}';
        }
        if (kind == 0) {
          final header = body.header;
          // The header is only known when the body's first symbols were
          // all collected. A certificate that began under another label
          // and was carried over by the engine has none (the scan stops
          // collecting at the gap), so its check is skipped.
          if (header.length >=
              (body.decodedLength < 6 ? body.decodedLength : 6)) {
            final problem = _derHeaderProblem(
              header.isEmpty ? const [0] : header,
              body.decodedLength,
            );
            if (problem != null) {
              return 'has a ${name()} that does not hold a DER certificate: '
                  '$problem${mergedNote()}';
            }
          }
          certificates++;
        }
      }
      inSection = false;
      merged = false;
      body.clear();
      continue;
    }

    if (inSection) {
      body.feed(b, lineStart, lineEnd, collectHead: kind == 0);
      // The engine checks as it appends, so an over-long section is
      // reported before anything about its contents.
      if (body.rawBytes > maxSectionBytes) {
        final limit = maxSectionBytes % (1024 * 1024) == 0
            ? '${maxSectionBytes ~/ (1024 * 1024)} MB'
            : '$maxSectionBytes bytes';
        return 'has a ${name()} larger than $limit, the most the engine '
            'reads in one section';
      }
    }
  }

  if (inSection) {
    return 'has a ${name()} with no closing '
        '-----END ${_pemLabelText(b, labelFrom, labelTo)}----- line; the file '
        'looks truncated';
  }
  if (certificates == 0) {
    // A byte order mark ahead of the first header is invisible in an
    // editor and hides that header, since a block starts only at the
    // beginning of a line.
    final bom = length >= 3 && b[0] == 0xef && b[1] == 0xbb && b[2] == 0xbf;
    return 'contains $_pemBegin but no PEM certificate block (a block '
        'starts only at the beginning of a line)'
        '${bom ? '; the file starts with a UTF-8 byte order mark, which '
                  'hides the first header, so save it without one' : ''}';
  }
  return null;
}

/// Whether `bytes[from, to)` is the line that closes the section labelled
/// `bytes[labelFrom, labelTo)`: `-----END `, the label, then five dashes
/// (anything may follow, as in the engine).
bool _closesSection(
  List<int> bytes,
  int from,
  int to,
  int labelFrom,
  int labelTo,
) {
  if (!_hasPrefix(bytes, from, to, '-----END ')) return false;
  final labelLength = labelTo - labelFrom;
  final labelAt = from + 9;
  if (to - labelAt < labelLength + 5) return false;
  for (var i = 0; i < labelLength; i++) {
    if (bytes[labelAt + i] != bytes[labelFrom + i]) return false;
  }
  for (var i = 0; i < 5; i++) {
    if (bytes[labelAt + labelLength + i] != _dash) return false;
  }
  return true;
}

/// First usage problem with a `--trust-mode` / `--custom-roots` pair, or
/// `null` when both are usable: the pairing check
/// ([trustPolicyPairingError]), then, once roots are present and the
/// mode is `custom`, the file check ([customRootsFileError]).
///
/// The file check runs only after the pairing check, so roots passed
/// with the wrong mode are reported as that mistake and not as a problem
/// with a file the run would never have used. Every CLI that accepts
/// `--custom-roots` calls this before it loads the bridge.
String? trustRootsArgsError({
  required TrustMode trustMode,
  required List<int>? customRoots,
}) {
  final pairing = trustPolicyPairingError(
    trustMode: trustMode,
    customRoots: customRoots,
  );
  if (pairing != null || customRoots == null) return pairing;
  final problem = customRootsFileError(customRoots);
  return problem == null ? null : '--custom-roots: the file $problem';
}

/// Overwrite a `--custom-roots` buffer in place once the `NtsClient`
/// constructor has copied it.
///
/// The package zeroises only the copy it makes at the FFI boundary and
/// documents the caller's list as read-but-never-retained, so wiping
/// the caller-side buffer is the caller's job. `--custom-roots` exists
/// to select a private or otherwise non-platform CA; wiping matters for
/// the subset of those deployments where the anchor set is itself
/// confidential, since trust anchors are public certificates in the
/// common case.
///
/// A no-op on a null or unmodifiable list. Fixed length is not the
/// obstacle — `Uint8List` is fixed-length and wipes fine, which is what
/// the CLIs get from `readAsBytesSync`; only a list that rejects element
/// assignment (a `const` list, `List.unmodifiable`, an unmodifiable
/// view) cannot be cleared.
void wipeCustomRoots(List<int>? customRoots) {
  if (customRoots == null) return;
  try {
    customRoots.fillRange(0, customRoots.length, 0);
  } on UnsupportedError {
    // An unmodifiable list cannot be wiped; nothing this helper can do,
    // and no reason to fail the run over it.
  }
}

/// Buffers registered with [registerCustomRootsForWipe] and not yet
/// wiped.
final List<List<int>> _registeredCustomRoots = [];

/// Track [customRoots] so any termination path can clear it through
/// [wipeRegisteredCustomRoots] without the buffer being in scope.
///
/// The CLIs read their roots early, so an unreadable path is an
/// argument error rather than a trust-policy one. That leaves several
/// `exit` sites between the read and the client construction that
/// consumes the bytes — remaining argument validation, catalog load,
/// bridge init — and `exit` terminates the VM without unwinding, so a
/// `finally` cannot cover them. Registering once lets each of those
/// sites wipe without threading the buffer down to it.
///
/// Registering the same buffer twice is a no-op, so an entry point that
/// re-registers defensively cannot grow the list without bound.
void registerCustomRootsForWipe(List<int>? customRoots) {
  if (customRoots == null) return;
  if (_registeredCustomRoots.any((r) => identical(r, customRoots))) return;
  _registeredCustomRoots.add(customRoots);
}

/// How many distinct buffers are currently registered. Exposed so a
/// test can pin the de-duplication in [registerCustomRootsForWipe]
/// without reaching into private state; not part of the CLI surface.
int get registeredCustomRootsCountForTesting => _registeredCustomRoots.length;

/// Wipe every buffer passed to [registerCustomRootsForWipe] and forget
/// it. Idempotent: a second call has nothing left to wipe.
///
/// Reserved for the termination paths, which are about to end the
/// process and so cannot strand another caller's bytes. A caller
/// disposing of its *own* roots after a normal client construction
/// must use [wipeAndDeregisterCustomRoots] instead: this one would
/// also clear a concurrently-registered buffer whose constructor has
/// not run yet, handing that call an all-zero bundle.
void wipeRegisteredCustomRoots() {
  for (final roots in _registeredCustomRoots) {
    wipeCustomRoots(roots);
  }
  _registeredCustomRoots.clear();
}

/// Wipe [customRoots] and drop it from the registry, leaving every
/// other registered buffer intact.
///
/// The registry is process-global and its entry points suspend
/// (`await initBridge`), so two concurrent custom-policy calls can both
/// be registered at once. A blanket [wipeRegisteredCustomRoots] on the
/// first call's success path would zero the second call's bytes before
/// its `NtsClient` constructor reads them. Scoping the wipe to the
/// buffer the caller owns removes that window; the exit paths keep the
/// blanket form, since nothing survives them to be starved.
///
/// A no-op on null, on an unregistered buffer, and on a second call
/// for the same buffer.
void wipeAndDeregisterCustomRoots(List<int>? customRoots) {
  if (customRoots == null) return;
  _registeredCustomRoots.removeWhere((r) => identical(r, customRoots));
  wipeCustomRoots(customRoots);
}

/// Human rendering of a `--require-trust-backend` assertion failure:
/// the call resolved a trust-anchor backend other than the one the run
/// demanded.
///
/// "Resolved", not "authenticated": the attribution is attached once
/// the TLS config is built, so a call that never completed a chain —
/// one that timed out in DNS or connect, say — still names the backend
/// it would have used, and still violates the assertion.
///
/// Both backends render through [formatTrustBackend] so the line reads
/// in the same vocabulary as the `trust=` segment on the success lines
/// it replaces. The machine-readable counterpart
/// ([jsonTrustMismatch]) carries the raw enum names instead.
String formatTrustMismatch(
  TrustBackend requiredBackend,
  TrustBackend actualBackend,
) =>
    'FAIL  trust backend mismatch: '
    'required=${formatTrustBackend(requiredBackend)}  '
    'actual=${formatTrustBackend(actualBackend)}';

/// JSON-shaped payload for a `--require-trust-backend` assertion
/// failure.
///
/// `error_type` shares the namespace with [errorTypeName]'s eleven
/// [NtsError] tags so a consumer switching on the field can tell a
/// policy-assertion failure from a protocol error without a second
/// branch. `trust_backend` reuses the key [jsonQuerySuccess] /
/// [jsonWarmSuccess] already use for the resolved backend.
Map<String, Object?> jsonTrustMismatch(
  TrustBackend requiredBackend,
  TrustBackend actualBackend,
) => {
  'error_type': 'TrustBackendMismatch',
  'message': formatTrustMismatch(requiredBackend, actualBackend),
  'severity': 'error',
  'required_trust_backend': requiredBackend.name,
  'trust_backend': actualBackend.name,
};

/// Trailing `ke-warnings=[…]` segment for a non-empty list of NTS-KE
/// warning codes, or the empty string when there are none.
///
/// Carries its own two-space separator prefix, matching the column
/// spacing the surrounding renderings use, so callers concatenate it
/// directly rather than joining.
///
/// The IANA NTS-KE warning registry has no assignments as of RFC 8915,
/// so every server observed in practice sends zero codes. Rendering
/// `ke-warnings=[]` on every success line would be pure noise, hence
/// the segment is omitted entirely rather than shown empty — the
/// inverse of the JSON payloads, which carry the key unconditionally
/// so machine consumers get a stable schema.
String keWarningsSegment(List<int> codes) =>
    codes.isEmpty ? '' : '  ke-warnings=[${codes.join(',')}]';

/// Optional `  kx=...` / `  cipher=...` continuation segment for
/// [formatQuerySuccess] and [formatWarmSuccess]. Each field is omitted when
/// `null` (for example on synthetic fixtures without TLS telemetry).
String tlsTelemetrySegment(int? kxGroup, int? cipherSuite) {
  final parts = <String>[
    if (kxGroup != null) 'kx=${tlsKeyExchangeGroupLabel(kxGroup)}',
    if (cipherSuite != null) 'cipher=${tlsCipherSuiteLabel(cipherSuite)}',
  ];
  return parts.isEmpty ? '' : '  ${parts.join('  ')}';
}

/// Two-line success rendering of an `ntsQuery` result.
///
/// Headline carries the metrics a user actually scans for (RTT,
/// stratum, server time); the indented continuation carries the
/// crypto/cookie/trust metadata that matters when something is wrong
/// but is noise during normal operation. The leading `OK ` marker is
/// preserved on the headline so the share-export and any external
/// `grep` tooling can still spot success lines on a single-line scan.
///
/// Any NTS-KE warning codes the handshake carried are appended to the
/// continuation via [keWarningsSegment], which stays silent in the
/// (universal, today) empty case.
String formatQuerySuccess(NtsTimeSample sample) {
  final utc = DateTime.fromMicrosecondsSinceEpoch(
    sample.utcUnixMicros,
    isUtc: true,
  );
  final rtt = formatRtt(sample.roundTripMicros).padLeft(8);
  return 'OK  rtt=$rtt  stratum=${sample.serverStratum}  '
      'utc=${utc.toIso8601String()}\n'
      '    \u2514\u2500 aead=${aeadLabel(sample.aeadId)}  '
      'cookies=${sample.freshCookies}  '
      'trust=${formatTrustBackend(sample.trustBackend)}'
      '${tlsTelemetrySegment(sample.tlsKeyExchangeGroup, sample.tlsCipherSuite)}'
      '${keWarningsSegment(sample.keWarnings)}';
}

/// Single-line success rendering of an `ntsWarmCookies` result.
/// Carries the trust backend so a warm-only diagnostic flow surfaces
/// the same backend attribution as a full query, any negotiated TLS
/// key-exchange / cipher-suite telemetry, and any NTS-KE warning codes
/// the handshake produced (omitted when empty, as in
/// [formatQuerySuccess]).
String formatWarmSuccess(NtsWarmCookiesOutcome outcome) =>
    'OK  recovered ${outcome.freshCookies} fresh cookie(s)  '
    'trust=${formatTrustBackend(outcome.trustBackend)}'
    '${tlsTelemetrySegment(outcome.tlsKeyExchangeGroup, outcome.tlsCipherSuite)}'
    '${keWarningsSegment(outcome.keWarnings)}';

String _timeCrypto(int? group, int? cipher, int? aead) =>
    '${tlsTelemetrySegment(group, cipher)}'
    '${aead == null ? '' : '  aead=${aeadLabel(aead)}'}';

String _kissCodeSegment(String? code) => code == null ? '' : '  kiss=$code';

/// Two-line success rendering of a `getTime` result.
///
/// Mirrors the [formatQuerySuccess] headline / continuation shape so
/// the log stays visually uniform. The headline carries the winning
/// sample's RTT, the burst size that fed the lowest-delay selection,
/// the projected current UTC ([NtsSyncedTime.utcNow], not the anchored
/// instant — reading it at format time demonstrates the monotonic
/// projection the type exists for), and `kiss=<code>` when the server
/// refused the rest of the burst ([NtsSyncedTime.kissCode]). The
/// continuation carries the worst-case error bound
/// ([NtsSyncedTime.errorBoundMicros], the RFC 5905 root-distance
/// recipe: half the winning sample's network delay plus the
/// server-reported root delay/dispersion contribution plus burst
/// jitter) and the trust-backend attribution. The bound is rounded up to
/// the displayed precision, never to nearest, so the figure shown is
/// never below the real bound.
String formatGetTimeSuccess(NtsSyncedTime time) {
  final rtt = formatRtt(time.roundTripMicros).padLeft(8);
  final bound = _formatBound(time.errorBoundMicros);
  return 'OK  rtt=$rtt  samples=${time.samplesUsed}  '
      'utc=${time.utcNow.toIso8601String()}'
      '${_kissCodeSegment(time.kissCode)}\n'
      '    \u2514\u2500 error\u2264\u00b1$bound (root distance)  '
      'trust=${formatTrustBackend(time.trustBackend)}'
      '${_timeCrypto(time.tlsKeyExchangeGroup, time.tlsCipherSuite, time.aeadId)}';
}

/// Signed duration in microseconds with [formatRtt]'s unit selection,
/// e.g. `+1.20ms` or `-850µs`.
String formatSignedMicros(int micros) =>
    '${micros < 0 ? '-' : '+'}${formatRtt(micros.abs())}';

/// One-line description of a strict clock coordinate: how the context
/// was resolved, the native source family, the two descriptor versions
/// and the live generation the context is bound to.
String formatStrictClock({
  required StrictClockProvenance provenance,
  required ClockSourceDescriptor descriptor,
  required int generation,
}) =>
    '${provenance.name} ${descriptor.backend.name} '
    '(semantics v${descriptor.semanticsVersion}, '
    'conversion v${descriptor.conversionVersion}) generation $generation';

/// Three-line success rendering for a `getTimeStrict` result: the
/// [formatGetTimeSuccess] headline and error bound, plus the clock the
/// result is bound to and the reference / anchor readings on it.
/// [utcNow] is passed in because [StrictSyncedTime.utcNow] can throw.
String formatGetTimeStrictSuccess(
  StrictSyncedTime time, {
  required StrictClockProvenance provenance,
  required DateTime utcNow,
}) {
  final rtt = formatRtt(time.roundTripMicros).padLeft(8);
  final bound = _formatBound(time.errorBoundMicros);
  final lag = formatRtt(time.anchorMicros - time.referenceMicros);
  return 'OK  rtt=$rtt  samples=${time.samplesUsed}  '
      'utc=${utcNow.toIso8601String()}'
      '${_kissCodeSegment(time.kissCode)}\n'
      '    \u2514\u2500 error\u2264\u00b1$bound (root distance)  '
      'trust=${formatTrustBackend(time.trustBackend)}'
      '${_timeCrypto(time.tlsKeyExchangeGroup, time.tlsCipherSuite, time.aeadId)}\n'
      '    \u2514\u2500 clock=${provenance.name} '
      '${time.descriptor.backend.name} gen=${time.generation}  '
      'reference=${time.referenceMicros}\u00b5s  '
      'anchor=${time.anchorMicros}\u00b5s (+$lag)';
}

/// Three-line comparison of one legacy and one strict result for the
/// same server, projected at the same instant: the difference between
/// the two projections, then each path's UTC, round trip, offset θ and
/// clock, with the guarantee that clock does or does not give.
///
/// [legacyBefore] and [legacyAfter] are legacy projections read just
/// before and just after [strictUtc]. The legacy side is taken at their
/// midpoint, so the order of the reads does not bias the difference,
/// and the `±` after it is half the bracket, rounded up to a whole
/// microsecond: the most the midpoint can be off from the legacy
/// projection at the strict read.
///
/// The `±` is then rendered rounded up to the displayed precision, so it
/// never understates the bracket. The difference is shown in milliseconds
/// or seconds only when that is exact, and in whole microseconds
/// otherwise: rounding the centre of the interval could move one end of
/// it outside the real one.
String formatClockComparison({
  required NtsSyncedTime legacy,
  required DateTime legacyBefore,
  required DateTime legacyAfter,
  required StrictSyncedTime strict,
  required DateTime strictUtc,
  required StrictClockProvenance provenance,
}) {
  final c = clockComparisonDelta(
    legacyBefore: legacyBefore,
    legacyAfter: legacyAfter,
    strictUtc: strictUtc,
  );
  return '\u0394(strict\u2212legacy)=${_formatExactDelta(c.deltaMicros)} '
      '\u00b1${_formatBound(c.uncertaintyMicros)} at one instant\n'
      '    \u2514\u2500 legacy  utc=${c.legacyUtc.toIso8601String()}  '
      'rtt=${formatRtt(legacy.roundTripMicros)}  '
      '\u03b8=${formatSignedMicros(legacy.offsetMicros)}  '
      'clock=MonotonicClock (best effort: unattributed, may degrade '
      'silently)\n'
      '    \u2514\u2500 strict  utc=${strictUtc.toIso8601String()}  '
      'rtt=${formatRtt(strict.roundTripMicros)}  '
      '\u03b8=${formatSignedMicros(strict.offsetMicros)}  '
      'clock=${provenance.name} ${strict.descriptor.backend.name} '
      'gen=${strict.generation} (fail-closed: attributed, no fallback)';
}

/// The numbers behind [formatClockComparison], shared with
/// [jsonClockComparison] so the two renderings cannot disagree.
///
/// The legacy side is taken at the midpoint of [legacyBefore] and
/// [legacyAfter] (reads bracketing [strictUtc]), so the order of the
/// reads does not bias [deltaMicros]; [uncertaintyMicros] is half that
/// bracket rounded up to a whole microsecond, the most the midpoint can
/// be off from the legacy projection at the strict read.
({int deltaMicros, int uncertaintyMicros, DateTime legacyUtc})
clockComparisonDelta({
  required DateTime legacyBefore,
  required DateTime legacyAfter,
  required DateTime strictUtc,
}) {
  final bracket = legacyAfter.difference(legacyBefore).inMicroseconds;
  final legacyUtc = legacyBefore.add(Duration(microseconds: bracket ~/ 2));
  return (
    deltaMicros: strictUtc.difference(legacyUtc).inMicroseconds,
    uncertaintyMicros: (bracket.abs() + 1) ~/ 2,
    legacyUtc: legacyUtc,
  );
}

/// Two-line rendering of the DNS resolver pool counters observed
/// across one batch of probes.
///
/// [NtsDnsPoolStats] is process-global and cumulative, so `recovered`,
/// `refused` and `spawnFailed` are rendered as a [before] → [after]
/// delta: a single post-batch snapshot cannot attribute anything to
/// the invocation that read it. `inFlight` and `highWaterMark` are not
/// counters and are rendered as the [after] value directly — the
/// former is a live gauge, the latter a process-lifetime maximum, and
/// subtracting either would produce a number with no meaning.
///
/// The headline carries the two refusal counters because they are the
/// actionable pair: `refused` climbing means `dnsConcurrencyCap` is
/// the binding constraint and raising it would help, whereas
/// `spawn-failed` climbing means the process is at an OS thread or
/// memory ceiling and raising the cap would make matters worse. Both
/// collapse onto `NtsError.timeout` on the error channel, so the
/// counters are the only way to tell them apart without matching on
/// message text.
String formatDnsPoolStats(NtsDnsPoolStats before, NtsDnsPoolStats after) =>
    'DNS pool  refused=${after.refused - before.refused}  '
    'spawn-failed=${after.spawnFailed - before.spawnFailed}\n'
    '    \u2514\u2500 recovered=${after.recovered - before.recovered}  '
    'in-flight=${after.inFlight}  '
    'high-water=${after.highWaterMark} (process lifetime)';

/// Severity classification for an [NtsError]. Network / timeout / spec
/// errors are routine when probing arbitrary hosts and warrant warn;
/// authentication, KE-/NTP-protocol, internal, ABI-mismatch, clock-
/// fault, and trust-backend errors are genuinely interesting and stay
/// at error. The trust-backend
/// case is a deliberate caller-side configuration choice (`PlatformOnly`)
/// the runtime cannot honour; loud surfacing is appropriate so an
/// operator notices the misconfiguration rather than treating it as a
/// transient network blip. The ABI-mismatch case means the loaded
/// native library does not match these bindings at all, so every
/// subsequent call will fail the same way until it is rebuilt. The
/// clock-fault case means the sleep-aware clock the strict call was
/// bound to could not vouch for the result — a native read failed, the
/// bridge was reset under the call, or a sample's receipt did not
/// match the caller's context — which is a platform or lifecycle
/// condition rather than a network one.
bool isErrorSeverity(NtsError err) =>
    err is NtsErrorAuthentication ||
    err is NtsErrorKeProtocol ||
    err is NtsErrorNtpProtocol ||
    err is NtsErrorTrustBackendUnavailable ||
    err is NtsErrorInternal ||
    err is NtsErrorAbiMismatch ||
    err is NtsErrorClockFault;

/// Human-readable rendering of an [NtsError] suitable for the live log
/// or stderr.
///
/// Cross-variant routing notes that affect how a reader instrumenting
/// against this surface should interpret the strings:
///
/// - **AEAD-algorithm negotiation failures arrive as [NtsErrorKeProtocol],
///   not [NtsErrorAuthentication]**. The AEAD-id round-trip happens
///   inside the NTS-KE record exchange (RFC 8915 §4.1.5) before any
///   authenticated NTPv4 packet is constructed; a server that picks an
///   AEAD identifier this client does not implement is a *negotiation*
///   failure, surfaced via `KeError::UnsupportedAead` in
///   `rust/src/nts/ke.rs::validate_response` and routed to
///   `KeProtocol` by the catch-all arm of the
///   `From<KeError> for NtsError` impl in `rust/src/api/nts.rs`
///   (the defence-in-depth `AeadError::UnsupportedAlgorithm` path
///   lands at the same `KeProtocol` variant via the explicit arm of
///   the `From<AeadError> for NtsError` impl in the same file).
///   [NtsErrorAuthentication] is reserved for
///   cryptographic-verification failures on a fully negotiated AEAD
///   (tag mismatch; pre-tag wire-shape errors such as malformed nonces
///   or short ciphertexts surface as non-refusal [NtsErrorNtpProtocol]
///   instead). A monitoring rule wired
///   to "tag mismatch" alarms must therefore key on
///   [NtsErrorAuthentication] only, not [NtsErrorKeProtocol].
/// - **NTP Kiss-of-Death (KoD) and unsynchronized-server states tunnel
///   through [NtsErrorNtpProtocol]**. The 4-octet KoD reference id
///   (`RATE`, `DENY`, `RSTR`, `NTSN`, …) is in `kissCode`, which is
///   null when the server's clock is not yet steered, so callers can
///   tell "server told me to back off" from that state without reading
///   `message`. The CLI / GUI surfaces here
///   render the message verbatim under the `NtpProtocol:` prefix so a
///   reader sees the raw KoD text for free.
String describeError(NtsError err) => switch (err) {
  NtsErrorInvalidSpec(:final message) => 'InvalidSpec: $message',
  NtsErrorNetwork(:final message) => 'Network: $message',
  NtsErrorKeProtocol(:final message) => 'KeProtocol: $message',
  NtsErrorNtpProtocol(:final message) => 'NtpProtocol: $message',
  NtsErrorAuthentication(:final message) => 'Authentication: $message',
  NtsErrorTimeout(phase: TimeoutPhase.dnsSaturation) =>
    'Timeout (dnsSaturation: local DNS worker limit reached; lookup refused)',
  NtsErrorTimeout(phase: TimeoutPhase.dnsSpawnFailed) =>
    'Timeout (dnsSpawnFailed: local DNS worker could not start)',
  NtsErrorTimeout(:final phase) =>
    'Timeout (deadline expired in phase ${phase.name})',
  NtsErrorNoCookies() =>
    'NoCookies (server completed KE but issued zero cookies)',
  NtsErrorTrustBackendUnavailable(:final message) =>
    'TrustBackendUnavailable: $message',
  NtsErrorInternal(:final message) => 'Internal: $message',
  NtsErrorAbiMismatch(:final message) => 'AbiMismatch: $message',
  NtsErrorClockFault(:final stage, :final fault) =>
    'ClockFault (stage ${stage.name}): ${fault.message}',
};

/// Structured timeout-phase tag for an [NtsError], or `null` for any
/// shape other than [NtsErrorTimeout].
///
/// Mirrors the `phase` key emitted by [jsonError] (`bridgeSaturation`,
/// `dnsSaturation`, `dnsSpawnFailed`, `dnsTimeout`, `connect`, `tls`,
/// `keRecordIo`, `ntp`). The health classifier uses it to tell a
/// *local* resolver refusal (`dnsSaturation` or `dnsSpawnFailed`, both
/// probe-side artifacts) apart from a genuine server-side no-reply,
/// instead of collapsing every timeout onto the bare `Timeout` tag
/// from [errorTypeName].
String? timeoutPhaseName(NtsError err) =>
    err is NtsErrorTimeout ? err.phase.name : null;

/// Per-handshake trust-anchor attribution carried by [err], or `null`
/// when the shape carries none.
///
/// Seven variants carry an optional field, so they report the backend
/// resolved for the handshake when the failure fired downstream of
/// config-build and `null` when it fired before. Carrying the field is
/// not a promise that it is populated: an [NtsErrorTimeout] whose
/// phase is `bridgeSaturation` never reached FFI dispatch at all, so
/// its backend is always `null`, and an [NtsErrorClockFault] raised
/// at the bridge gate (stage `admission`) precedes dispatch the same
/// way. The remaining variants
/// ([NtsErrorInvalidSpec], [NtsErrorTrustBackendUnavailable],
/// [NtsErrorInternal], [NtsErrorAbiMismatch]) have no field to read at
/// all, so their `null` says nothing about when they fired: an
/// `NtsErrorInternal` can be raised after a successful handshake while
/// deriving the AEAD keys, and an [NtsErrorAbiMismatch] after native
/// dispatch. A caller enforcing a required backend therefore cannot
/// attribute those shapes, and must let them keep their own error
/// type.
///
/// Lets a caller enforcing a required backend attribute a *failed*
/// call, not just a successful one — a re-handshake can resolve the
/// wrong anchor set and then fail, which would otherwise be recorded
/// as an ordinary timeout.
///
/// What a non-null result generally establishes is *resolution*, not
/// authentication: `build_tls_config` runs before any DNS, connect, or
/// TLS I/O, and the Rust side attaches the resolved backend to every
/// failure site downstream of it — `dnsSaturation`, `dnsTimeout`,
/// `connect` and `tls` included (see the `NtsError.timeout` dartdoc).
/// So an unreachable host can carry an attribution without ever having
/// presented a chain. That is still the right thing to assert on: the
/// policy under test is which anchor set the call was configured to
/// trust, and a call configured wrongly violated it whether or not it
/// got far enough to use it.
///
/// [TrustBackend.platformWithHybridFallback] is the exception, and
/// only arises on Android: it replaces the initial `platform` value
/// only after the webpki-roots fallback verifier has *accepted* a
/// chain during TLS verification — a failed fallback leaves the
/// initial value in place. A call attributed to it therefore did
/// verify a chain, unlike the three config-build values.
TrustBackend? errorTrustBackend(NtsError err) => switch (err) {
  NtsErrorNetwork(:final trustBackend) => trustBackend,
  NtsErrorKeProtocol(:final trustBackend) => trustBackend,
  NtsErrorNtpProtocol(:final trustBackend) => trustBackend,
  NtsErrorAuthentication(:final trustBackend) => trustBackend,
  NtsErrorTimeout(:final trustBackend) => trustBackend,
  NtsErrorNoCookies(:final trustBackend) => trustBackend,
  NtsErrorClockFault(:final trustBackend) => trustBackend,
  NtsErrorInvalidSpec() ||
  NtsErrorTrustBackendUnavailable() ||
  NtsErrorInternal() ||
  NtsErrorAbiMismatch() => null,
};

/// Stable variant tag for an [NtsError], used as the `error_type`
/// field in machine-readable output. Mirrors the Rust enum names so
/// downstream consumers can switch on a single short string.
String errorTypeName(NtsError err) => switch (err) {
  NtsErrorInvalidSpec() => 'InvalidSpec',
  NtsErrorNetwork() => 'Network',
  NtsErrorKeProtocol() => 'KeProtocol',
  NtsErrorNtpProtocol() => 'NtpProtocol',
  NtsErrorAuthentication() => 'Authentication',
  NtsErrorTimeout() => 'Timeout',
  NtsErrorNoCookies() => 'NoCookies',
  NtsErrorTrustBackendUnavailable() => 'TrustBackendUnavailable',
  NtsErrorInternal() => 'Internal',
  NtsErrorAbiMismatch() => 'AbiMismatch',
  NtsErrorClockFault() => 'ClockFault',
};

/// JSON-shaped success payload for an `ntsQuery` result. Carries
/// the raw numeric fields the GUI / log already display, plus the
/// human AEAD label so consumers don't need to reimplement
/// [aeadLabel] and the trust-backend variant tag so monitoring
/// pipelines can distinguish a platform-store handshake from a
/// hybrid-fallback or webpki-roots one without re-parsing the human
/// message.
///
/// `ke_warnings` is present unconditionally, as an empty list in the
/// common case, so a consumer can index the key without a
/// null-presence branch. The text renderings drop the segment when
/// empty instead; a human log line and a schema have opposite
/// tolerances for a field that is almost always vacuous.
Map<String, Object?> jsonQuerySuccess(NtsTimeSample sample) => {
  'utc_unix_micros': sample.utcUnixMicros,
  'utc': DateTime.fromMicrosecondsSinceEpoch(
    sample.utcUnixMicros,
    isUtc: true,
  ).toIso8601String(),
  'rtt_micros': sample.roundTripMicros,
  'stratum': sample.serverStratum,
  'aead_id': sample.aeadId,
  'aead_label': aeadLabel(sample.aeadId),
  'cookies': sample.freshCookies,
  'trust_backend': sample.trustBackend.name,
  'tls_kx_group': sample.tlsKeyExchangeGroup,
  'tls_kx_group_label': sample.tlsKeyExchangeGroup == null
      ? null
      : tlsKeyExchangeGroupLabel(sample.tlsKeyExchangeGroup!),
  'tls_cipher_suite': sample.tlsCipherSuite,
  'tls_cipher_suite_label': sample.tlsCipherSuite == null
      ? null
      : tlsCipherSuiteLabel(sample.tlsCipherSuite!),
  'ke_warnings': sample.keWarnings,
};

/// JSON-shaped success payload for an `ntsWarmCookies` result.
/// Mirrors the per-handshake trust-backend attribution, negotiated TLS
/// telemetry, and the unconditional `ke_warnings` key carried by
/// [jsonQuerySuccess] so a warm-only diagnostic flow stays
/// machine-readable without a separate code path.
Map<String, Object?> jsonWarmSuccess(NtsWarmCookiesOutcome outcome) => {
  'cookies': outcome.freshCookies,
  'trust_backend': outcome.trustBackend.name,
  'tls_kx_group': outcome.tlsKeyExchangeGroup,
  'tls_kx_group_label': outcome.tlsKeyExchangeGroup == null
      ? null
      : tlsKeyExchangeGroupLabel(outcome.tlsKeyExchangeGroup!),
  'tls_cipher_suite': outcome.tlsCipherSuite,
  'tls_cipher_suite_label': outcome.tlsCipherSuite == null
      ? null
      : tlsCipherSuiteLabel(outcome.tlsCipherSuite!),
  'ke_warnings': outcome.keWarnings,
};

/// JSON-shaped failure payload for an [NtsError]. Pairs the variant
/// tag with the same human-readable description used in text output
/// and the warn/error severity classification.
///
/// `Timeout` failures additionally carry a structured `phase` field
/// holding the [TimeoutPhase] variant name (`bridgeSaturation`,
/// `dnsSaturation`, `dnsSpawnFailed`, `dnsTimeout`, `connect`, `tls`,
/// `keRecordIo`, `ntp`) so machine-readable consumers can switch on
/// the attribution without re-parsing the human message — the whole
/// point of carrying the phase tag through the API surface in the
/// first place.
Map<String, Object?> jsonError(NtsError err) => {
  'error_type': errorTypeName(err),
  'message': describeError(err),
  'severity': isErrorSeverity(err) ? 'error' : 'warn',
  if (err is NtsErrorTimeout) 'phase': err.phase.name,
  if (err case NtsErrorNtpProtocol(:final kissCode?)) 'kiss_code': kissCode,
};

/// JSON-shaped payload for the DNS resolver pool counters observed
/// across one batch of probes. Carries the same delta-vs-gauge split
/// as [formatDnsPoolStats]: the three cumulative counters are
/// [before] → [after] deltas attributable to this invocation, while
/// `in_flight` and `high_water_mark` are absolute readings whose
/// process-lifetime scope is spelled out in the key name.
Map<String, Object?> jsonDnsPoolStats(
  NtsDnsPoolStats before,
  NtsDnsPoolStats after,
) => {
  'refused': after.refused - before.refused,
  'spawn_failed': after.spawnFailed - before.spawnFailed,
  'recovered': after.recovered - before.recovered,
  'in_flight': after.inFlight,
  'high_water_mark': after.highWaterMark,
};

/// JSON-shaped description of a strict clock coordinate: the machine-
/// readable counterpart of [formatStrictClock]. Shared by the resolved-
/// context record and every strict result so a consumer reads the clock
/// the same way everywhere.
Map<String, Object?> jsonStrictClock({
  required StrictClockProvenance provenance,
  required ClockSourceDescriptor descriptor,
  required int generation,
}) => {
  'clock_provenance': provenance.name,
  'clock_backend': descriptor.backend.name,
  'clock_semantics_version': descriptor.semanticsVersion,
  'clock_conversion_version': descriptor.conversionVersion,
  'clock_generation': generation,
};

/// JSON-shaped success payload for an `NtsClient.getTime` result.
///
/// `utc` / `utc_unix_micros` are the *projected current* instant
/// ([NtsSyncedTime.utcNow]), as in [formatGetTimeSuccess]; the instant
/// the sample was anchored to is `anchor_utc_unix_micros`. The legacy
/// clock carries no provenance, so `clock` is the fixed tag `legacy`.
Map<String, Object?> jsonGetTimeSuccess(NtsSyncedTime time) {
  final now = time.utcNow.toUtc();
  return {
    'clock': 'legacy',
    'utc_unix_micros': now.microsecondsSinceEpoch,
    'utc': now.toIso8601String(),
    'anchor_utc_unix_micros': time.utcUnixMicros,
    'rtt_micros': time.roundTripMicros,
    'samples_used': time.samplesUsed,
    'offset_micros': time.offsetMicros,
    'jitter_micros': time.jitterMicros,
    'error_bound_micros': time.errorBoundMicros,
    'trust_backend': time.trustBackend.name,
    'kiss_code': time.kissCode,
  };
}

/// JSON-shaped success payload for an `NtsClient.getTimeStrict` result.
///
/// Same statistics as [jsonGetTimeSuccess], plus the [jsonStrictClock]
/// fields and the two readings the projection is anchored on.
/// [utcNow] is passed in because [StrictSyncedTime.utcNow] can throw.
Map<String, Object?> jsonGetTimeStrictSuccess(
  StrictSyncedTime time, {
  required StrictClockProvenance provenance,
  required DateTime utcNow,
}) {
  final now = utcNow.toUtc();
  return {
    'clock': 'strict',
    'utc_unix_micros': now.microsecondsSinceEpoch,
    'utc': now.toIso8601String(),
    'anchor_utc_unix_micros': time.utcUnixMicros,
    'rtt_micros': time.roundTripMicros,
    'samples_used': time.samplesUsed,
    'offset_micros': time.offsetMicros,
    'jitter_micros': time.jitterMicros,
    'error_bound_micros': time.errorBoundMicros,
    'trust_backend': time.trustBackend.name,
    'kiss_code': time.kissCode,
    ...jsonStrictClock(
      provenance: provenance,
      descriptor: time.descriptor,
      generation: time.generation,
    ),
    'reference_micros': time.referenceMicros,
    'anchor_micros': time.anchorMicros,
  };
}

/// JSON-shaped payload for [formatClockComparison]: the difference
/// between the strict and legacy projections at one instant, and each
/// path's own figures.
Map<String, Object?> jsonClockComparison({
  required NtsSyncedTime legacy,
  required DateTime legacyBefore,
  required DateTime legacyAfter,
  required StrictSyncedTime strict,
  required DateTime strictUtc,
  required StrictClockProvenance provenance,
}) {
  final c = clockComparisonDelta(
    legacyBefore: legacyBefore,
    legacyAfter: legacyAfter,
    strictUtc: strictUtc,
  );
  return {
    'delta_micros': c.deltaMicros,
    'uncertainty_micros': c.uncertaintyMicros,
    'legacy': {
      'utc': c.legacyUtc.toUtc().toIso8601String(),
      'rtt_micros': legacy.roundTripMicros,
      'offset_micros': legacy.offsetMicros,
    },
    'strict': {
      'utc': strictUtc.toUtc().toIso8601String(),
      'rtt_micros': strict.roundTripMicros,
      'offset_micros': strict.offsetMicros,
      ...jsonStrictClock(
        provenance: provenance,
        descriptor: strict.descriptor,
        generation: strict.generation,
      ),
    },
  };
}

/// Human-readable description of a [StrictClockError] raised while
/// projecting or using a strict result (as opposed to failing to
/// resolve a context, which is [formatStrictClockUnavailable]).
String describeStrictClockError(StrictClockError err) =>
    'StrictClock: ${err.message}';

/// JSON-shaped failure payload for a [StrictClockError]. `error_type`
/// is the concrete subtype name (for example `StrictClockInvalidated`),
/// which is what a consumer needs to tell a faulted context from a
/// regression. Always `error` severity: the strict path fails closed
/// and there is no softer reading of it.
Map<String, Object?> jsonStrictClockError(StrictClockError err) => {
  'error_type': err.runtimeType.toString(),
  'message': describeStrictClockError(err),
  'severity': 'error',
};

/// Why a strict clock cannot be used here and what still works, for the
/// three causes with a known remedy; `null` for any other
/// [StrictClockError]. Shared by the GUI log and the CLI so both give
/// the same advice.
String? strictClockUnavailableHint(StrictClockError err) => switch (err) {
  StrictClockMockOnly() =>
    'the mock bridge cannot vouch for a clock '
        'source; legacy mode still works',
  StrictClockUnsupported() =>
    'this build has no supported strict clock backend; legacy mode still '
        'works',
  StrictClockUninitialized() => 'the native bridge is not initialized',
  _ => null,
};

/// Whether a failure to resolve a strict clock is an expected
/// limitation of the build or bridge (`warn`) rather than a fault
/// (`error`).
bool isStrictClockUnavailableWarn(StrictClockError err) =>
    err is StrictClockMockOnly || err is StrictClockUnsupported;

/// Multi-line text for a strict clock that could not be resolved: the
/// error, then the [strictClockUnavailableHint] when there is one.
String formatStrictClockUnavailable(StrictClockError err) {
  final hint = strictClockUnavailableHint(err);
  return 'Strict clock unavailable: ${err.message}'
      '${hint == null ? '' : '\n    \u2514\u2500 $hint'}';
}

/// JSON-shaped payload for a strict clock that could not be resolved.
/// The `hint` key is always present (`null` when there is none) so a
/// consumer can index it without a presence check.
Map<String, Object?> jsonStrictClockUnavailable(StrictClockError err) => {
  'error_type': err.runtimeType.toString(),
  'message': 'Strict clock unavailable: ${err.message}',
  'hint': strictClockUnavailableHint(err),
  'severity': isStrictClockUnavailableWarn(err) ? 'warn' : 'error',
};
