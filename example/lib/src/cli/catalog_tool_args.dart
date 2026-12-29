// Shared CLI scaffolding for the example app's catalog probe tools.
//
// `bin/nts_health.dart` and `bin/nts_manifest.dart` both point at a
// server-list YAML, parse the same probe flags, load the FRB bridge, and
// run the shared `probeAll` runner. This module centralises that
// boilerplate — flag definitions, positive-int validation, catalog
// loading, bridge init, and the probe call — so each tool keeps only its
// own output stage. Every unrecoverable usage/IO error exits the process
// (code [kExitUsage]) with a diagnostic on stderr, matching the
// pre-refactor behaviour of both tools.

import 'dart:io';

import 'package:args/args.dart';
import 'package:nts/nts.dart'
    show
        CryptoPolicy,
        NtsClient,
        NtsError,
        TrustBackend,
        TrustMode,
        kDefaultBridgeConcurrencyCap,
        kDefaultDnsConcurrencyCap;

import '../data/server_catalog.dart' show parseServerYaml;
import '../data/server_entry.dart' show NtsServerEntry;
import '../health/probe.dart' show probeAll;
import '../health/server_health.dart' show HealthThresholds, ServerHealth;
import '../state/nts_format.dart'
    show
        describeError,
        kCryptoPolicyFlagValues,
        kMaxProbeValue,
        kTrustBackendFlagValues,
        kTrustModeFlagValues,
        parseCryptoPolicy,
        parseTrustBackend,
        parseTrustMode,
        trustRootsArgsError,
        wipeCustomRoots;
import 'bridge_loader.dart' show initBridge;

const int kDefaultPort = 4460;
const int kDefaultTimeoutMs = 5000;
const int kDefaultSamples = 3;
const int kDefaultConcurrency = 8;
const int kDefaultOffsetThresholdMs = 1000;

/// Exit code for any argument/IO usage failure (mirrors both tools).
const int kExitUsage = 64;

/// Add the trust, crypto, and DNS-cap options shared across all CLI tools.
void addSharedPolicyOptions(
  ArgParser parser, {
  required String dnsCapHelp,
  required String trustModeHelp,
  required String requireTrustBackendHelp,
}) {
  parser
    ..addOption('dns-cap', help: dnsCapHelp)
    ..addOption(
      'trust-mode',
      allowed: kTrustModeFlagValues,
      help: trustModeHelp,
    )
    ..addOption(
      'custom-roots',
      help:
          'Path to a PEM certificate bundle or a single DER-encoded '
          'certificate. Required by --trust-mode=custom, and rejected '
          'with every other mode.',
    )
    ..addOption(
      'crypto-policy',
      allowed: kCryptoPolicyFlagValues,
      help:
          'Cryptographic policy for every handshake this run initiates '
          '(standard: hybrid PQ preferred with classical fallback; '
          'strict-post-quantum: ML-KEM key exchange, 256-bit TLS 1.3 '
          'cipher suites, and 256-bit NTS AEADs [17, 31] only).',
    )
    ..addOption(
      'require-trust-backend',
      allowed: kTrustBackendFlagValues,
      help: requireTrustBackendHelp,
    );
}

/// Resolved policy options parsed from [ArgResults].
typedef CliPolicyArgs = ({
  TrustMode trustMode,
  List<int>? customRoots,
  CryptoPolicy cryptoPolicy,
  TrustBackend? requiredBackend,
});

/// Parse `--trust-mode`, `--crypto-policy`, `--require-trust-backend`, and
/// `--custom-roots`, and validate the trust-mode / custom-roots pairing.
CliPolicyArgs parseCliPolicyArgs(
  ArgResults args, {
  required Never Function(String message) onUsageError,
}) {
  // `allowed:` on the enum options means the parser has already rejected
  // anything outside their value sets; the `??` arms keep locals non-null.
  final trustModeRaw = args['trust-mode'] as String?;
  final trustMode = trustModeRaw == null
      ? TrustMode.platformWithFallback
      : parseTrustMode(trustModeRaw) ?? TrustMode.platformWithFallback;
  final cryptoPolicyRaw = args['crypto-policy'] as String?;
  final cryptoPolicy = cryptoPolicyRaw == null
      ? CryptoPolicy.standard
      : parseCryptoPolicy(cryptoPolicyRaw) ?? CryptoPolicy.standard;
  final requiredBackendRaw = args['require-trust-backend'] as String?;
  final requiredBackend = requiredBackendRaw == null
      ? null
      : parseTrustBackend(requiredBackendRaw);

  final customRootsPath = args['custom-roots'] as String?;
  List<int>? customRoots;
  if (customRootsPath != null) {
    try {
      customRoots = File(customRootsPath).readAsBytesSync();
    } on FileSystemException catch (e) {
      onUsageError('--custom-roots: ${e.message}');
    }
  }
  final pairingError = trustRootsArgsError(
    trustMode: trustMode,
    customRoots: customRoots,
  );
  if (pairingError != null) {
    wipeCustomRoots(customRoots);
    onUsageError(pairingError);
  }

  return (
    trustMode: trustMode,
    customRoots: customRoots,
    cryptoPolicy: cryptoPolicy,
    requiredBackend: requiredBackend,
  );
}

/// Size the DNS and bridge admission caps to [fanOut] so a batch cannot
/// self-saturate the mobile-sized defaults.
({int dnsCap, int bridgeCap}) resolveCliConcurrencyCaps({
  required int fanOut,
  int? dnsCapOverride,
}) => (
  dnsCap:
      dnsCapOverride ??
      (fanOut > kDefaultDnsConcurrencyCap ? fanOut : kDefaultDnsConcurrencyCap),
  bridgeCap: fanOut > kDefaultBridgeConcurrencyCap
      ? fanOut
      : kDefaultBridgeConcurrencyCap,
);

/// Mint a batch-scoped [NtsClient] when the caller asked for a non-default
/// policy, wiping [customRoots] in place once copied. Returns `null` for the
/// default policy so callers stay on the package's singleton client.
NtsClient? mintCliClient({
  required TrustMode trustMode,
  required List<int>? customRoots,
  required CryptoPolicy cryptoPolicy,
}) {
  if (trustMode == TrustMode.platformWithFallback &&
      customRoots == null &&
      cryptoPolicy == CryptoPolicy.standard) {
    return null;
  }
  NtsError? constructionError;
  try {
    return NtsClient(
      trustMode: trustMode,
      customRoots: customRoots,
      cryptoPolicy: cryptoPolicy,
    );
  } on NtsError catch (err) {
    constructionError = err;
  } finally {
    // The constructor has either copied or rejected the bytes; wipe the
    // caller-side buffer before returning or exiting.
    wipeCustomRoots(customRoots);
  }
  stderr.writeln('argument error: ${describeError(constructionError)}');
  exit(kExitUsage);
}

/// Add the probe flags shared by both catalog tools to [parser].
void addCommonProbeOptions(ArgParser parser) {
  parser
    ..addOption(
      'port',
      abbr: 'p',
      defaultsTo: '$kDefaultPort',
      help: 'TCP port for NTS-KE on every host.',
    )
    ..addOption(
      'timeout',
      abbr: 't',
      defaultsTo: '$kDefaultTimeoutMs',
      help: 'Per-request timeout in milliseconds.',
    )
    ..addOption(
      'samples',
      abbr: 'n',
      defaultsTo: '$kDefaultSamples',
      help: 'Probes per host; the median RTT is reported.',
    )
    ..addOption(
      'concurrency',
      abbr: 'c',
      defaultsTo: '$kDefaultConcurrency',
      help: 'Max hosts probed in parallel.',
    )
    ..addOption(
      'offset-threshold-ms',
      defaultsTo: '$kDefaultOffsetThresholdMs',
      help: 'Flag a host non-standard if |clock offset| exceeds this.',
    );
  addSharedPolicyOptions(
    parser,
    dnsCapHelp:
        'Ceiling on the package\'s process-wide pool of in-flight '
        'DNS resolver workers (package default: '
        '$kDefaultDnsConcurrencyCap, sized for mobile). If omitted, '
        'sized up to --concurrency so a probe wave cannot '
        'self-saturate the pool; values below --concurrency can '
        'surface dnsSaturation fast-fails.',
    trustModeHelp:
        'TLS trust-anchor policy for every handshake this run '
        'initiates. Left at platform-with-fallback, whether by '
        'omission or passed explicitly, the run goes through the '
        'package\'s process-wide default client; any non-default '
        'value mints one call-scoped NtsClient for the whole '
        'catalog.',
    requireTrustBackendHelp:
        'Assert that every call resolves this trust-anchor backend. '
        'A host whose call resolved a different one is classified as '
        'a severe KE-stage TrustBackendMismatch failure, making it a '
        'drop candidate. Checked on a success and on any failure '
        'that reports a backend; a failure that fired before the '
        'backend was resolved reports none and keeps its own error '
        'type. The initial backend is resolved before any network '
        'I/O, so an unreachable host can mismatch; on Android '
        'platform-with-hybrid-fallback is the one value observed '
        'later, once the fallback verifier accepts a chain during '
        'TLS.',
  );
}

/// Add the trailing --library / --mock / --help block to [parser].
void addBridgeAndHelpFlags(ArgParser parser) {
  parser
    ..addOption(
      'library',
      abbr: 'l',
      help:
          'Path to a prebuilt nts_rust dylib. If omitted, auto-locates '
          'one under rust/target/release/.',
    )
    ..addFlag(
      'mock',
      negatable: false,
      help: 'Use the in-memory mock bridge (no native dylib required).',
    )
    ..addFlag('help', abbr: 'h', negatable: false, help: 'Show this help.');
}

/// Parse a positive-int option, or null if missing/invalid/out of range.
int? posInt(String? raw, {int min = 1, int? max}) {
  final v = int.tryParse(raw ?? '');
  return (v == null || v < min || (max != null && v > max)) ? null : v;
}

/// Print [message] and [usage] to stderr, wiping [customRoots] if loaded,
/// then exit [kExitUsage].
Never usageError(
  String message, {
  required String usage,
  List<int>? customRoots,
}) {
  wipeCustomRoots(customRoots);
  stderr.writeln('argument error: $message');
  stderr.writeln(usage);
  exit(kExitUsage);
}

/// A directory entry named by the directory holding it and its name.
typedef DirectoryEntry = ({String dir, String name});

String _entryPath(DirectoryEntry entry) {
  final sep = Platform.pathSeparator;
  return entry.dir.endsWith(sep)
      ? '${entry.dir}${entry.name}'
      : '${entry.dir}$sep${entry.name}';
}

/// The last component of [path]; empty when [path] ends in a separator.
/// A backslash separates components on Windows only.
String _baseName(String path) {
  final cut = Platform.isWindows
      ? path.lastIndexOf(RegExp(r'[/\\]'))
      : path.lastIndexOf('/');
  return path.substring(cut + 1);
}

DirectoryEntry _entryOf(File file) =>
    (dir: file.parent.resolveSymbolicLinksSync(), name: _baseName(file.path));

/// Whether [a] and [b] are one directory entry rather than two entries
/// that merely share an inode. Public for `catalog_tool_args_test.dart`.
///
/// Neither the directories nor the names are compared as strings: two
/// spellings can reach one directory (a bind mount, a path that differs
/// only in case), and a case- or normalization-insensitive filesystem
/// resolves `CATALOG.yml` to the entry stored as `catalog.yml`, so
/// identity comes from the filesystem. Entries in one directory (checked
/// without following links) with one inode are one entry when the names
/// are equal, because a directory holds one entry of a given name, and
/// when at least one name is not stored verbatim, because then it is a
/// second spelling of the other. Two different names that are both
/// stored as given are two hard links: replacing one leaves the other,
/// and the inode behind it, untouched.
bool isSameDirectoryEntry(DirectoryEntry a, DirectoryEntry b) {
  if (a.dir == b.dir && a.name == b.name) return true;
  final pathA = _entryPath(a);
  final pathB = _entryPath(b);
  for (final path in [pathA, pathB]) {
    if (FileSystemEntity.typeSync(path, followLinks: false) ==
        FileSystemEntityType.notFound) {
      return false;
    }
  }
  if (!FileSystemEntity.identicalSync(a.dir, b.dir) ||
      !FileSystemEntity.identicalSync(pathA, pathB)) {
    return false;
  }
  if (a.name == b.name) return true;
  final stored = {
    for (final e in Directory(a.dir).listSync(followLinks: false))
      _baseName(e.path),
  };
  return !(stored.contains(a.name) && stored.contains(b.name));
}

/// Replace the file at [path] with [contents] without opening [path].
///
/// A plain `File(path).writeAsStringSync` opens the destination with
/// truncation, which follows a symlink and writes through a hard link:
/// if either appears at [path] after an earlier alias check, the file it
/// names is emptied and overwritten. This stages [contents] in a private
/// directory created next to the destination (`mkdtemp`: exclusive, and
/// never a followed link), then renames the staged file over the
/// destination entry. A rename replaces the directory entry itself, so a
/// link found at [path] is replaced rather than followed and the file it
/// pointed at keeps its bytes. A failed write leaves any existing
/// destination as it was, and the staging directory is removed on every
/// exit path.
///
/// The one thing a rename can still destroy is the protected file's own
/// directory entry, which is what a symlinked directory component
/// re-pointed after the caller's check would aim it at. When
/// [protectedPath] is given, the destination is therefore compared, just
/// before the rename, with both of its entries: the one [protectedPath]
/// names (the input symlink itself, when it is one) and the file it
/// resolves to. Either match throws a [FileSystemException] and nothing
/// is replaced. Another hard link to the same file is a different entry
/// and is replaced like any other destination. The comparison goes by
/// filesystem identity, so differently cased spellings are caught where
/// the filesystem ignores case. A directory component swapped between
/// that comparison and the rename is not covered: that needs the ability
/// to rename directories, not just add links.
///
/// A destination that is a symlink is replaced by a regular file; the
/// link's target is not updated. Throws [FileSystemException] when the
/// directory cannot be resolved, staged in or renamed into.
void replaceFileAtomically(
  String path,
  String contents, {
  String? protectedPath,
}) {
  final destination = File(path).absolute;
  final name = _baseName(destination.path);
  if (name.isEmpty || name == '.' || name == '..') {
    throw FileSystemException('not a file path', path);
  }
  final target = (
    dir: destination.parent.resolveSymbolicLinksSync(),
    name: name,
  );
  final protectedEntries = <DirectoryEntry>[];
  if (protectedPath != null) {
    final input = File(protectedPath).absolute;
    protectedEntries
      ..add(_entryOf(input))
      ..add(_entryOf(File(input.resolveSymbolicLinksSync())));
  }
  final staging = Directory(target.dir).createTempSync('.nts_staged_');
  try {
    final staged = File('${staging.path}${Platform.pathSeparator}staged')
      ..writeAsStringSync(contents, flush: true);
    for (final entry in protectedEntries) {
      if (isSameDirectoryEntry(target, entry)) {
        throw FileSystemException(
          'refusing to replace the input catalog',
          path,
        );
      }
    }
    staged.renameSync(_entryPath(target));
  } finally {
    try {
      staging.deleteSync(recursive: true);
    } on FileSystemException {
      // Best effort: the outcome of the write was already decided.
    }
  }
}

/// The validated probe options shared by both tools.
class CommonProbeArgs {
  final int port;
  final int timeoutMs;
  final int samples;
  final int concurrency;
  final int offsetThresholdMs;

  /// Explicit `--dns-cap` override, or null to auto-size the DNS
  /// resolver cap to `--concurrency` in [loadAndProbeCatalog].
  final int? dnsCap;
  final bool useMock;
  final String? libraryPath;
  final String path;

  /// Resolved `--trust-mode`, defaulting to
  /// [TrustMode.platformWithFallback] when the flag is omitted.
  final TrustMode trustMode;

  /// Bytes read from `--custom-roots`, or null when the flag is omitted.
  ///
  /// Wiped in place by [loadAndProbeCatalog] once the client has copied
  /// them, so this field reads as zeros for the rest of the run. Do not
  /// treat it as a live copy of the anchor set.
  ///
  /// The wipe needs a list that accepts element assignment. That holds
  /// for what `parseCommonProbeArgs` reads (`readAsBytesSync` returns a
  /// `Uint8List`), but this constructor is public: a caller passing a
  /// `const` list, a `List.unmodifiable`, or an unmodifiable view keeps
  /// its own bytes resident, because [wipeCustomRoots] cannot clear
  /// them.
  final List<int>? customRoots;

  /// Resolved `--crypto-policy`, defaulting to [CryptoPolicy.standard]
  /// when the flag is omitted.
  final CryptoPolicy cryptoPolicy;

  /// Resolved `--require-trust-backend`, or null for no assertion.
  final TrustBackend? requiredBackend;
  const CommonProbeArgs({
    required this.port,
    required this.timeoutMs,
    required this.samples,
    required this.concurrency,
    required this.offsetThresholdMs,
    required this.dnsCap,
    required this.useMock,
    required this.libraryPath,
    required this.path,
    this.trustMode = TrustMode.platformWithFallback,
    this.customRoots,
    this.cryptoPolicy = CryptoPolicy.standard,
    this.requiredBackend,
  });
}

/// Validate the common flags and the single positional `<path>` from
/// [args], exiting via [usageError] (with [usage]) on any violation.
CommonProbeArgs parseCommonProbeArgs(ArgResults args, {required String usage}) {
  if (args.rest.length != 1) {
    usageError('expected exactly one <path> to a server list', usage: usage);
  }
  final port = posInt(args['port'] as String, max: 65535);
  final timeoutMs = posInt(args['timeout'] as String, max: kMaxProbeValue);
  final samples = posInt(args['samples'] as String);
  // This drives the bridge cap even when the DNS cap is explicit.
  final concurrency = posInt(
    args['concurrency'] as String,
    max: kMaxProbeValue,
  );
  final offsetMs = posInt(args['offset-threshold-ms'] as String, min: 0);
  if (port == null) {
    usageError('--port must be 1..65535', usage: usage);
  }
  if (timeoutMs == null) {
    usageError('--timeout must be in 1..$kMaxProbeValue', usage: usage);
  }
  if (samples == null) {
    usageError('--samples must be >= 1', usage: usage);
  }
  if (concurrency == null) {
    usageError('--concurrency must be in 1..$kMaxProbeValue', usage: usage);
  }
  if (offsetMs == null) {
    usageError('--offset-threshold-ms must be >= 0', usage: usage);
  }
  final dnsCapRaw = args['dns-cap'] as String?;
  int? dnsCap;
  if (dnsCapRaw != null) {
    dnsCap = posInt(dnsCapRaw, max: kMaxProbeValue);
    if (dnsCap == null) {
      usageError('--dns-cap must be in 1..$kMaxProbeValue', usage: usage);
    }
  }

  final policy = parseCliPolicyArgs(
    args,
    onUsageError: (msg) => usageError(msg, usage: usage),
  );

  return CommonProbeArgs(
    port: port,
    timeoutMs: timeoutMs,
    samples: samples,
    concurrency: concurrency,
    offsetThresholdMs: offsetMs,
    dnsCap: dnsCap,
    useMock: args['mock'] as bool,
    libraryPath: args['library'] as String?,
    path: args.rest.single,
    trustMode: policy.trustMode,
    customRoots: policy.customRoots,
    cryptoPolicy: policy.cryptoPolicy,
    requiredBackend: policy.requiredBackend,
  );
}

/// One catalog load + probe run: the parsed [entries], their [report]
/// (completion order, not input order), and the resolved [args].
class CatalogProbeOutcome {
  final List<NtsServerEntry> entries;
  final List<ServerHealth> report;
  final CommonProbeArgs args;
  const CatalogProbeOutcome({
    required this.entries,
    required this.report,
    required this.args,
  });
}

/// Load the catalog at [common].path, init the FRB bridge, and probe
/// every host through the shared runner. Exits [kExitUsage] on a
/// missing/empty/unparseable file (bridge failures exit via `initBridge`).
Future<CatalogProbeOutcome> loadAndProbeCatalog(CommonProbeArgs common) async {
  Never failUsage(String message) {
    wipeCustomRoots(common.customRoots);
    stderr.writeln(message);
    exit(kExitUsage);
  }

  final file = File(common.path);
  if (!file.existsSync()) {
    failUsage('error: server list not found at ${common.path}');
  }
  final List<NtsServerEntry> entries;
  try {
    entries = parseServerYaml(file.readAsStringSync());
  } catch (e) {
    failUsage('error: failed to parse ${common.path}: $e');
  }
  if (entries.isEmpty) {
    failUsage('error: ${common.path} parsed to zero servers');
  }

  await initBridge(
    useMock: common.useMock,
    libraryPath: common.libraryPath,
    customRoots: common.customRoots,
  );

  final (:dnsCap, :bridgeCap) = resolveCliConcurrencyCaps(
    fanOut: common.concurrency,
    dnsCapOverride: common.dnsCap,
  );
  final client = mintCliClient(
    trustMode: common.trustMode,
    customRoots: common.customRoots,
    cryptoPolicy: common.cryptoPolicy,
  );

  final List<ServerHealth> report;
  try {
    report = await probeAll(
      entries,
      port: common.port,
      // Single conversion point: the CLI surface stays milliseconds.
      timeout: Duration(milliseconds: common.timeoutMs),
      samples: common.samples,
      concurrency: common.concurrency,
      dnsConcurrencyCap: dnsCap,
      bridgeConcurrencyCap: bridgeCap,
      thresholds: HealthThresholds(
        offsetThresholdMicros: common.offsetThresholdMs * 1000,
      ),
      client: client,
      requiredBackend: common.requiredBackend,
      onProgress: (done, total, health) => stderr.writeln(
        '[$done/$total] ${health.hostname}: ${health.verdict.name}',
      ),
    );
  } finally {
    // probeHost swallows every per-host failure, so the only way out
    // here is a defect in the fan-out itself — but the session table
    // this client owns holds cookies and derived keys, so release it on
    // that path too rather than leaving it to process teardown.
    client?.dispose();
  }
  return CatalogProbeOutcome(entries: entries, report: report, args: common);
}
