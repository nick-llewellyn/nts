// Pure, Flutter-free health classification for NTS server probes.
//
// Consumes the outcome of one-or-more `ntsQuery` probes per host (as
// [ProbeResult]s) and produces a single [ServerHealth] verdict used by
// `bin/nts_health.dart` to rank servers and suggest catalog removals.
// Kept dependency-light (only the pure `aeadLabel` helper) so it runs
// under plain `dart run` and is trivially unit-testable without the
// FRB bridge.

import '../state/nts_format.dart' show aeadLabel;

/// Coarse health buckets. [healthy] and [dnsExhausted] are kept; every
/// other verdict is a drop candidate (see [ServerHealth.isDropCandidate]).
///
/// [dnsExhausted] is deliberately *not* a drop candidate: it means no
/// sample succeeded and every failed probe fast-failed inside the
/// probe-side DNS resolver — either `dnsSaturation` (the process-wide
/// pool was full) or `dnsSpawnFailed` (the OS refused a worker thread).
/// These are local measurement failures, not evidence the server is
/// unhealthy. A successful warm-up may already have contacted the server
/// before the failed samples. A burst with any successful sample is
/// judged on its successes instead (`healthy` or `nonStandard`), and the
/// refusals appear only as an `intermittent` note.
enum HealthVerdict {
  healthy,
  nonStandard,
  notReplying,
  nonConforming,
  dnsExhausted,
}

/// Tunable classification limits. Defaults: ±1s clock offset, the four
/// supported RFC 8915 / RFC 8452 AEADs (15 = AES-SIV-CMAC-256 baseline,
/// 17 = AES-SIV-CMAC-512, 30 = AES-128-GCM-SIV, 31 = AES-256-GCM-SIV),
/// and a usable stratum window of 1..15 (0 and ≥16 are unusable).
class HealthThresholds {
  final int offsetThresholdMicros;
  final Set<int> baselineAeadIds;
  final int minStratum;
  final int maxStratum;
  const HealthThresholds({
    this.offsetThresholdMicros = 1000000,
    this.baselineAeadIds = const {15, 17, 30, 31},
    this.minStratum = 1,
    this.maxStratum = 15,
  });
}

/// One probe's outcome: either a successful sample or a failure.
sealed class ProbeResult {
  const ProbeResult();
}

/// A successful `ntsQuery` sample reduced to the classification inputs.
///
/// [offsetMicros] is the sample's RFC 5905 §8 clock offset θ, signed so
/// that positive means the server's clock is ahead of the local one, or
/// `null` when [probeHost] would not stand behind it. θ is derived from
/// two local system-clock readings, T1 and T4, so it is meaningless if
/// the local clock was stepped anywhere between them — a window that
/// opens just before the UDP send, since as of 9.2 T1 follows the
/// socket bind and precedes only the packet build. [probeHost] screens
/// for that and passes `null` rather than a value it cannot trust.
///
/// The screen errs in both directions. It is not a proof of a steady
/// clock: a step too small to disturb the peer delay beyond the setup
/// allowance, and too small to break the burst's agreement, is not
/// detected. Nor is a `null` proof of a stepped one — the peer-delay
/// upper bound also rejects a sample whose worker was merely
/// preempted between T1 and the send. That θ is biased (by half the
/// stall, the same arithmetic the pre-9.2 capture point suffered)
/// rather than corrupt, so the `null` withholds a usable-but-skewed
/// offset on a host whose clock was never in question.
class ProbeOk extends ProbeResult {
  final int rttMicros;
  final int stratum;
  final int aeadId;
  final int? offsetMicros;
  final int? tlsKeyExchangeGroup;
  final int? tlsCipherSuite;
  const ProbeOk({
    required this.rttMicros,
    required this.stratum,
    required this.aeadId,
    required this.offsetMicros,
    this.tlsKeyExchangeGroup,
    this.tlsCipherSuite,
  });
}

/// Which protocol stage a [ProbeFailure] originated in. Each host is
/// probed the way a client uses one: a single NTS-KE handshake
/// (`ntsWarmCookies`) to harvest a cookie pool, then a burst of NTPv4
/// queries (`ntsQuery`) spent against it. [ke] marks any
/// handshake-stage fault — TLS, KE records, zero cookies, a
/// handshake-stage clock fault, or a
/// `--require-trust-backend` violation — wherever it arises, which
/// includes a query that re-handshaked because the warmed pool was
/// spent or its session evicted. [ntp] is the unprefixed query bucket:
/// UDP failures and ambiguous failures such as DNS or generic I/O that
/// do not identify a leg. Separating the two keeps a broken
/// handshake from reading as a flaky NTP server (and vice-versa) in the
/// dominant-error column. See [ProbeFailure.stage] for why a [ke]
/// failure is not necessarily the warm's, and need not be a failed
/// call at all.
enum ProbeStage { ke, ntp }

/// A failed probe, carrying the `errorTypeName` tag and whether it is
/// error-severity (`isErrorSeverity`) — the latter distinguishes a
/// non-conforming server from a merely-unreachable one.
///
/// [phase] holds the `timeoutPhaseName` tag for an `NtsError.timeout`
/// (`bridgeSaturation`, `dnsSaturation`, `dnsSpawnFailed`, `dnsTimeout`,
/// `connect`, `tls`, `keRecordIo`, `ntp`) and is `null` for every non-timeout
/// shape. The classifier
/// uses it to surface a local DNS-pool exhaustion distinctly from a
/// server-side no-reply rather than collapsing both onto `Timeout`.
///
/// [stage] attributes the failure to the KE handshake or the NTP burst;
/// it defaults to [ProbeStage.ntp] (the post-warm queries). A
/// [ProbeStage.ke] failure is not necessarily the warm's: a
/// `--require-trust-backend` violation is attributed to the call that
/// resolved the wrong backend, and a query re-handshakes once the
/// warmed cookie pool is spent or its session was evicted, so a sample
/// can raise one too. Treat [ProbeStage.ke] as "a handshake-stage
/// fault", not "the warm failed" — the violating call need not have
/// failed at all (a warm or a sample that succeeded on the wrong
/// backend raises one), and need not have completed a TLS chain
/// either, since the check is on trust-backend *resolution*.
class ProbeFailure extends ProbeResult {
  final String errorType;
  final bool errorSeverity;
  final String? phase;
  final ProbeStage stage;
  const ProbeFailure({
    required this.errorType,
    required this.errorSeverity,
    this.phase,
    this.stage = ProbeStage.ntp,
  });
}

/// Aggregated verdict for one host across all its probes.
class ServerHealth {
  final String hostname;
  final HealthVerdict verdict;
  final List<String> reasons;
  final String? note;
  final int probes;
  final int successes;
  final int? medianRttMicros;
  final int? stratum;
  final int? aeadId;
  final int? tlsKeyExchangeGroup;
  final int? tlsCipherSuite;
  final int? offsetMicros;
  final String? dominantErrorType;
  const ServerHealth({
    required this.hostname,
    required this.verdict,
    required this.reasons,
    required this.probes,
    required this.successes,
    this.note,
    this.medianRttMicros,
    this.stratum,
    this.aeadId,
    this.tlsKeyExchangeGroup,
    this.tlsCipherSuite,
    this.offsetMicros,
    this.dominantErrorType,
  });

  /// True for anything that should be suggested for removal. Both
  /// [HealthVerdict.healthy] and [HealthVerdict.dnsExhausted] are
  /// excluded: local resolver refusals are not a server fault.
  bool get isDropCandidate =>
      verdict != HealthVerdict.healthy && verdict != HealthVerdict.dnsExhausted;
}

/// Reduce a host's [results] to a single [ServerHealth].
ServerHealth summarizeServer({
  required String hostname,
  required List<ProbeResult> results,
  HealthThresholds thresholds = const HealthThresholds(),
}) {
  final oks = results.whereType<ProbeOk>().toList();
  final fails = results.whereType<ProbeFailure>().toList();
  final probes = results.length;
  final successes = oks.length;

  if (oks.isEmpty) {
    // Phase-aware dominant tag: a timeout's phase is part of its
    // identity, so `Timeout(dnsSaturation)` is distinguishable from a
    // bare `Network` no-reply in the dominant-error column.
    final dominant = _mode(fails.map(_failureTag));
    // Local refusals tell us nothing about the server, even if the
    // warm succeeded. `dnsSpawnFailed` counts alongside `dnsSaturation`: the
    // causes differ (thread/memory ceiling vs. pool cap) and so does
    // the remediation, but both fast-fail before the lookup starts, so
    // neither carries evidence about the server. Stronger than
    // "resolver refusal was the mode": a single non-refusal outcome
    // means we got *some* signal, so we fall back to the ordinary
    // no-reply / non-conforming split below.
    const resolverRefusalPhases = {'dnsSaturation', 'dnsSpawnFailed'};
    final allResolverRefused =
        fails.isNotEmpty &&
        fails.every(
          (f) =>
              f.errorType == 'Timeout' &&
              resolverRefusalPhases.contains(f.phase),
        );
    if (allResolverRefused) {
      return ServerHealth(
        hostname: hostname,
        verdict: HealthVerdict.dnsExhausted,
        reasons: const [
          'each failed probe encountered a local DNS lookup refusal '
              '(pool exhausted or worker thread unavailable; not a server fault)',
        ],
        probes: probes,
        successes: successes,
        dominantErrorType: dominant,
      );
    }
    // One severe failure is enough, even when a timeout is more frequent.
    final decisive = fails
        .where((f) => f.errorSeverity)
        .map(_failureTag)
        .firstOrNull;
    return ServerHealth(
      hostname: hostname,
      verdict: decisive != null
          ? HealthVerdict.nonConforming
          : HealthVerdict.notReplying,
      reasons: [
        ?dominant,
        if (decisive != null && decisive != dominant) 'decisive: $decisive',
      ],
      probes: probes,
      successes: successes,
      dominantErrorType: dominant,
    );
  }

  final rtts = oks.map((o) => o.rttMicros).toList()..sort();
  // Samples with no usable θ are dropped rather than counted as a zero
  // offset, which would drag the median toward "in spec" and mask a
  // genuinely skewed server. If that leaves nothing, there is no offset
  // to judge and the threshold check is skipped: a local clock step is
  // probe-side evidence, so flagging on it would put a healthy host on
  // the suggested-removal list. The gap is reported as a note instead.
  final offsets = oks.map((o) => o.offsetMicros).nonNulls.toList()..sort();
  final stratum = _mode(oks.map((o) => o.stratum))!;
  final aeadId = _mode(oks.map((o) => o.aeadId))!;
  final tlsKeyExchangeGroup = _mode(
    oks.map((o) => o.tlsKeyExchangeGroup).nonNulls,
  );
  final tlsCipherSuite = _mode(oks.map((o) => o.tlsCipherSuite).nonNulls);
  final offset = offsets.isEmpty ? null : _median(offsets);

  final reasons = <String>[];
  if (!thresholds.baselineAeadIds.contains(aeadId)) {
    reasons.add('non-baseline AEAD ${aeadLabel(aeadId)}');
  }
  if (stratum < thresholds.minStratum || stratum > thresholds.maxStratum) {
    reasons.add('unusable stratum $stratum');
  }
  if (offset != null && offset.abs() > thresholds.offsetThresholdMicros) {
    reasons.add('clock offset ${offsetLabel(offset)}');
  }

  final notes = [
    if (successes < probes) 'intermittent ($successes/$probes ok)',
    if (offset == null) 'clock offset unavailable (no corroborated sample)',
  ];

  return ServerHealth(
    hostname: hostname,
    verdict: reasons.isEmpty
        ? HealthVerdict.healthy
        : HealthVerdict.nonStandard,
    reasons: reasons,
    note: notes.isEmpty ? null : notes.join('; '),
    probes: probes,
    successes: successes,
    medianRttMicros: _median(rtts),
    stratum: stratum,
    aeadId: aeadId,
    tlsKeyExchangeGroup: tlsKeyExchangeGroup,
    tlsCipherSuite: tlsCipherSuite,
    offsetMicros: offset,
  );
}

/// Median of a pre-sorted list; even-length lists average the two
/// middle values (rounded). Returns 0 for an empty list.
int _median(List<int> sorted) {
  final n = sorted.length;
  if (n == 0) return 0;
  final mid = n ~/ 2;
  return n.isOdd ? sorted[mid] : ((sorted[mid - 1] + sorted[mid]) / 2).round();
}

/// Phase-aware display tag for a failed probe. A timeout carries its
/// phase (`Timeout(dnsSaturation)`) so the dominant-error column and
/// the report distinguish a local resolver-cap fast-fail from a
/// server-side no-reply; every non-timeout failure renders as its bare
/// variant tag. A KE-stage failure is prefixed `ke:` (`ke:KeProtocol`,
/// `ke:Timeout(tls)`) so a broken handshake is distinguishable from a
/// flaky NTP query in the same column.
String _failureTag(ProbeFailure f) {
  final base = f.phase == null ? f.errorType : '${f.errorType}(${f.phase})';
  return f.stage == ProbeStage.ke ? 'ke:$base' : base;
}

/// Most frequently occurring element, or null for an empty input.
/// First-seen wins ties (insertion order through the iterable).
T? _mode<T>(Iterable<T> xs) {
  final counts = <T, int>{};
  for (final x in xs) {
    counts[x] = (counts[x] ?? 0) + 1;
  }
  T? best;
  var bestN = 0;
  for (final entry in counts.entries) {
    if (entry.value > bestN) {
      bestN = entry.value;
      best = entry.key;
    }
  }
  return best;
}

/// Signed, unit-scaled rendering of a clock offset in microseconds
/// (e.g. `+12.3ms`, `-1.50s`). Shared by the classifier's reason text
/// and the report renderer.
String offsetLabel(int micros) {
  final sign = micros < 0 ? '-' : '+';
  final a = micros.abs();
  if (a < 1000) return '$sign$a\u00b5s';
  if (a < 1000000) return '$sign${(a / 1000).toStringAsFixed(1)}ms';
  return '$sign${(a / 1000000).toStringAsFixed(2)}s';
}
