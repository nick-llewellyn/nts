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

import 'dart:convert' show base64, utf8;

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

/// Whether [id] is a post-quantum (ML-KEM or hybrid ML-KEM) IANA TLS 1.3
/// key-exchange group code point.
bool isPostQuantumKeyExchangeGroup(int? id) => switch (id) {
  0x0200 || 0x0201 || 0x0202 || 0x11eb || 0x11ec || 0x11ed => true,
  _ => false,
};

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
    final posture = isPostQuantumKeyExchangeGroup(tlsKeyExchangeGroup)
        ? 'PQ'
        : 'Classical';
    parts.add('$posture · ${tlsKeyExchangeGroupLabel(tlsKeyExchangeGroup)}');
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
  // fallback-eligible shapes (missing-OCSP-AIA chains, R8-stripped
  // AAR classes). The prior label read like "platform plus a
  // possible hybrid fallback" without saying which actually
  // authenticated. Single-token form is safe for awk/grep on the
  // CLI output that bin/nts_cli.dart produces via the same
  // formatQuerySuccess / formatWarmSuccess helpers.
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
const String _pemEnd = '-----END CERTIFICATE-----';

/// Why [bytes] cannot be one complete DER certificate, or `null` when
/// they are exactly one DER SEQUENCE (the outer shape of every X.509
/// certificate: tag `0x30`, a length, then that many bytes and nothing
/// after).
///
/// Structure only. A SEQUENCE that is not an X.509 certificate passes
/// here and is still refused by the engine at handshake time. The check
/// is deliberately no stricter than the engine: it never rejects what
/// the engine accepts.
String? _derCertificateProblem(List<int> bytes) {
  if (bytes.isEmpty) return 'it is empty';
  if (bytes[0] != 0x30) {
    return 'it does not begin with a DER SEQUENCE (byte 0x30), the start of '
        'every certificate';
  }
  if (bytes.length < 2) return 'it is cut short';
  final first = bytes[1];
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
    if (bytes.length < headerLength) return 'it is cut short';
    declared = 0;
    for (var i = 2; i < headerLength; i++) {
      declared = (declared << 8) | bytes[i];
    }
  }
  final total = headerLength + declared;
  if (bytes.length < total) {
    return 'it is cut short: its header declares $total bytes but only '
        '${bytes.length} are present';
  }
  if (bytes.length > total) {
    final extra = bytes.length - total;
    return 'it has $extra unexpected trailing byte${extra == 1 ? '' : 's'} '
        'after the certificate';
  }
  return null;
}

/// Why the body of one PEM CERTIFICATE block (the text between its BEGIN
/// and END lines) cannot hold a certificate, or `null` when it can.
///
/// Whitespace is ignored and trailing `=` padding is optional, matching
/// the engine, which accepts CRLF, indented lines and unpadded base64.
String? _pemBodyProblem(String body) {
  final compact = body.replaceAll(RegExp(r'\s'), '');
  final match = RegExp(r'^([A-Za-z0-9+/]*)={0,2}$').firstMatch(compact);
  if (match == null || match[1]!.length % 4 == 1) {
    return 'is not valid base64';
  }
  final digits = match[1]!;
  final padded = digits + '=' * ((4 - digits.length % 4) % 4);
  final List<int> der;
  try {
    der = base64.decode(padded);
  } on FormatException {
    return 'is not valid base64';
  }
  final problem = _derCertificateProblem(der);
  return problem == null ? null : 'does not hold a DER certificate: $problem';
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
/// It mirrors how the engine reads the bytes: as PEM when they are valid
/// UTF-8 containing a `-----BEGIN CERTIFICATE-----` line anywhere, so
/// attribute lines before the first block and other PEM sections are
/// fine, and as one DER certificate otherwise. Within that it only
/// rejects what the engine is known to reject (a block with no END line,
/// a block that is not valid base64, a block or file that is not exactly
/// one DER SEQUENCE). It does not parse X.509, so a well-formed SEQUENCE
/// that is not a certificate still fails at handshake time.
String? customRootsFileError(List<int> bytes) {
  String? text;
  try {
    text = utf8.decode(bytes);
  } on FormatException {
    text = null;
  }
  if (text != null && text.contains(_pemBegin)) return _pemRootsError(text);
  final why = text == null
      ? 'is not valid UTF-8 text, so it is read as one DER-encoded '
            'certificate'
      : 'has no $_pemBegin line, so it is read as one DER-encoded '
            'certificate';
  final problem = _derCertificateProblem(bytes);
  if (problem == null) return null;
  return '$why, and it is not one: $problem. Pass PEM text with '
      '$_pemBegin blocks, or one DER certificate';
}

String? _pemRootsError(String text) {
  var from = 0;
  var block = 0;
  while (true) {
    final begin = text.indexOf(_pemBegin, from);
    if (begin < 0) return null;
    block++;
    final bodyStart = begin + _pemBegin.length;
    final end = text.indexOf(_pemEnd, bodyStart);
    if (end < 0 || text.substring(bodyStart, end).contains(_pemBegin)) {
      return 'has a PEM certificate (#$block) with no closing $_pemEnd '
          'line; the file looks truncated';
    }
    final problem = _pemBodyProblem(text.substring(bodyStart, end));
    if (problem != null) {
      return 'has a PEM certificate (#$block) that $problem';
    }
    from = end + _pemEnd.length;
  }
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

/// Two-line success rendering of a `getTime` result.
///
/// Mirrors the [formatQuerySuccess] headline / continuation shape so
/// the log stays visually uniform. The headline carries the winning
/// sample's RTT, the burst size that fed the lowest-delay selection,
/// and the projected current UTC ([NtsSyncedTime.utcNow], not the
/// anchored instant — reading it at format time demonstrates the
/// monotonic projection the type exists for). The continuation
/// carries the worst-case error bound
/// ([NtsSyncedTime.errorBoundMicros], the RFC 5905 root-distance
/// recipe: half the winning sample's network delay plus the
/// server-reported root delay/dispersion contribution plus burst
/// jitter) and the trust-backend attribution.
String formatGetTimeSuccess(NtsSyncedTime time) {
  final rtt = formatRtt(time.roundTripMicros).padLeft(8);
  final bound = formatRtt(time.errorBoundMicros);
  return 'OK  rtt=$rtt  samples=${time.samplesUsed}  '
      'utc=${time.utcNow.toIso8601String()}\n'
      '    \u2514\u2500 error\u2264\u00b1$bound (root distance)  '
      'trust=${formatTrustBackend(time.trustBackend)}';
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
  final bound = formatRtt(time.errorBoundMicros);
  final lag = formatRtt(time.anchorMicros - time.referenceMicros);
  return 'OK  rtt=$rtt  samples=${time.samplesUsed}  '
      'utc=${utcNow.toIso8601String()}\n'
      '    \u2514\u2500 error\u2264\u00b1$bound (root distance)  '
      'trust=${formatTrustBackend(time.trustBackend)}\n'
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
  return '\u0394(strict\u2212legacy)=${formatSignedMicros(c.deltaMicros)} '
      '\u00b1${formatRtt(c.uncertaintyMicros)} at one instant\n'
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
///   (tag mismatch, malformed AEAD input). A monitoring rule wired
///   to "tag mismatch" alarms must therefore key on
///   [NtsErrorAuthentication] only, not [NtsErrorKeProtocol].
/// - **NTP Kiss-of-Death (KoD) and unsynchronized-server states tunnel
///   through [NtsErrorNtpProtocol]**. The 4-octet KoD reference id
///   (`RATE`, `DENY`, `RSTR`, `NTSN`, …) and the unsynchronised-leap
///   flag are preserved verbatim in `message`; callers that want to
///   distinguish "server told me to back off" from "server's clock is
///   not yet steered" can substring-match the message rather than
///   needing a dedicated error variant. The CLI / GUI surfaces here
///   render the message verbatim under the `NtpProtocol:` prefix so a
///   reader sees the raw KoD text for free.
String describeError(NtsError err) => switch (err) {
  NtsErrorInvalidSpec(:final message) => 'InvalidSpec: $message',
  NtsErrorNetwork(:final message) => 'Network: $message',
  NtsErrorKeProtocol(:final message) => 'KeProtocol: $message',
  NtsErrorNtpProtocol(:final message) => 'NtpProtocol: $message',
  NtsErrorAuthentication(:final message) => 'Authentication: $message',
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
