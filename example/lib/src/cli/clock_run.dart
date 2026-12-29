// Clock-mode runs for `bin/nts_cli.dart`: the legacy, strict and compare
// clock modes the GUI offers, driven from a terminal.
//
// Everything here writes through [ClockRunReporter], which the CLI's
// output sink implements, so the logic can be exercised in-process
// against the mock bridge without spawning the tool. The per-host
// helpers mirror `NtsController` (`_runGetTime`, `_runGetTimeStrict`,
// `compareClocks`) so the two surfaces report the same things in the
// same shapes.

import 'dart:async';
import 'dart:math' show min;

import 'package:nts/nts.dart'
    show
        NtsClient,
        NtsError,
        NtsErrorNtpProtocol,
        NtsServerSpec,
        NtsSyncedTime,
        StrictClockContext,
        StrictClockError,
        StrictSyncedTime,
        TrustBackend,
        VerificationTime,
        kDefaultBridgeConcurrencyCap,
        kDefaultDnsConcurrencyCap,
        ntsGetTime,
        ntsGetTimeStrict;

import '../state/clock_mode.dart' show ClockMode;
import '../state/nts_format.dart';

/// Exit status when a strict clock was requested but cannot be used
/// (`sysexits.h` `EX_UNAVAILABLE`). A precondition failure, like the
/// bridge-load exit: no host was contacted.
const int kExitStrictClockUnavailable = 69;

const Map<ClockMode, String> _clockModeFlags = {
  ClockMode.legacy: 'legacy',
  ClockMode.strict: 'strict',
  ClockMode.compare: 'compare',
};

/// Accepted `--clock-mode` values, in [ClockMode] declaration order.
final List<String> kClockModeFlagValues = List.unmodifiable(
  _clockModeFlags.values,
);

/// Inverse of [kClockModeFlagValues]; `null` for an unrecognised value.
ClockMode? parseClockMode(String value) {
  for (final entry in _clockModeFlags.entries) {
    if (entry.value == value) return entry.key;
  }
  return null;
}

/// Whether [mode] runs the strict path, and so needs a resolved
/// [StrictClockContext].
bool clockModeNeedsStrict(ClockMode mode) => mode != ClockMode.legacy;

/// How many hosts a clock-mode run keeps in flight at once.
///
/// `getTime` / `getTimeStrict` take no concurrency caps: every call runs
/// its warm and burst legs under the package defaults. A fan-out wider
/// than those caps would queue at the bridge admission gate and charge
/// the wait to each host's own fixed budget, or fail fast on DNS
/// saturation, so the run is held to the smaller of the two.
int get kClockModeConcurrency =>
    min(kDefaultBridgeConcurrencyCap, kDefaultDnsConcurrencyCap);

/// Diagnostic for a `--clock-mode` combination that cannot be honoured,
/// or `null` when [mode] is unset or the combination is valid.
///
/// The clock modes call `getTime` / `getTimeStrict`, which warm their
/// own cookies and run on a fixed total budget with fixed concurrency
/// caps, so `--warm`, `--timeout` and `--dns-cap` have nothing to
/// configure. They are rejected rather than accepted and ignored, which
/// would let an operator believe a budget they set was in force.
/// [timeoutGiven] and [dnsCapGiven] mean the flag appeared on the command
/// line, not that it has a value (both have defaults).
String? clockModeArgsError({
  required ClockMode? mode,
  required bool warm,
  required bool timeoutGiven,
  required bool dnsCapGiven,
}) {
  if (mode == null) return null;
  if (warm) {
    return '--warm cannot be combined with --clock-mode: the clock modes '
        'warm their own cookies';
  }
  if (timeoutGiven) {
    return '--timeout cannot be combined with --clock-mode: getTime and '
        'getTimeStrict run on a fixed total budget set by the package';
  }
  if (dnsCapGiven) {
    return '--dns-cap cannot be combined with --clock-mode: getTime and '
        'getTimeStrict use fixed concurrency caps, so a clock-mode run keeps '
        'at most $kClockModeConcurrency hosts in flight';
  }
  return null;
}

/// The shape [parseVerificationTime] accepts: a full date, a time of
/// day and a zone designator, nothing else. Date-only and zone-less
/// forms are excluded on purpose.
/// Upper bound the package accepts for a verification instant:
/// 9999-12-31T23:59:59Z in epoch milliseconds. It mirrors the private
/// `_kMaxVerificationTimeMs` in `lib/src/api/nts_validation.dart`, which
/// the CLI cannot import; `clock_run_test.dart` checks the two agree by
/// asking the package itself to validate the boundary values.
const int kMaxVerificationTimeMs = 253402300799000;

final RegExp _verificationTimeShape = RegExp(
  r'^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d+))?)?'
  r'([Zz]|[+-]\d{2}(?::?\d{2})?)$',
);

/// Parse a `--verification-time` or `--min-verification-time` value: an
/// ISO-8601 instant that names its zone (`2026-06-01T00:00:00Z`,
/// `…+02:00`). A value without a zone is rejected because it would be
/// read in the machine's local zone, which is the ambiguity this option
/// exists to remove. Returns the parsed UTC instant, or the reason it
/// was refused.
///
/// The calendar fields are checked here as well as parsed, because
/// `DateTime.tryParse` rolls an impossible date over silently
/// (`2026-13-45` becomes `2027-02-14`), and a certificate-validation
/// time that quietly differs from the one typed is worse than an error.
/// The instant must also lie within the range the package accepts
/// (the Unix epoch to [kMaxVerificationTimeMs]); checking it here makes
/// a bad value one usage error instead of the same failure from every
/// host in the run. When [ceilingSubMs] is true (`--min-verification-time`),
/// sub-millisecond fractional digits round up to the next millisecond,
/// matching [VerificationTime.atLeast] so even `1 µs` past the year-9999
/// ceiling is caught up front.
({DateTime? time, String? error}) parseVerificationTime(
  String value, {
  String optionName = '--verification-time',
  bool ceilingSubMs = false,
}) {
  final outOfRange = (
    time: null,
    error:
        '$optionName must lie between 1970-01-01T00:00:00Z and '
        '9999-12-31T23:59:59Z',
  );
  final refusal = (
    time: null,
    error:
        '$optionName must be an ISO-8601 instant that names its '
        'zone, for example 2026-06-01T00:00:00Z',
  );
  final m = _verificationTimeShape.firstMatch(value);
  if (m == null) return refusal;
  final year = int.parse(m[1]!);
  final month = int.parse(m[2]!);
  final day = int.parse(m[3]!);
  final hour = int.parse(m[4]!);
  final minute = int.parse(m[5]!);
  final second = m[6] == null ? 0 : int.parse(m[6]!);
  if (month < 1 || month > 12) return refusal;
  // Day 0 of the next month is the last day of this one.
  if (day < 1 || day > DateTime.utc(year, month + 1, 0).day) return refusal;
  if (hour > 23 || minute > 59 || second > 59) return refusal;
  final zone = m[8]!;
  if (zone.length > 1) {
    final digits = zone.substring(1).replaceAll(':', '');
    final offsetHours = int.parse(digits.substring(0, 2));
    final offsetMinutes = digits.length > 2
        ? int.parse(digits.substring(2))
        : 0;
    if (offsetHours > 23 || offsetMinutes > 59) return refusal;
  }
  final parsed = DateTime.tryParse(value);
  if (parsed == null || !parsed.isUtc) return refusal;
  // `DateTime.tryParse` silently discards fractional digits past the 6th
  // (sub-microsecond precision). For `--min-verification-time`
  // (`ceilingSubMs == true`), any non-zero digit past microsecond 6 means
  // the true instant is strictly above `parsed`, so it must round upward
  // rather than weakening the requested floor or slipping past the
  // year-9999 ceiling.
  final frac = m[7];
  final hasSubMicroNonZero =
      frac != null &&
      frac.length > 6 &&
      frac.substring(6).contains(RegExp('[1-9]'));
  // Match the package's exact boundary conversion (truncate sub-ms for
  // exact, ceiling sub-ms for atLeast) so CLI and package agree on
  // every boundary instant.
  final us = parsed.microsecondsSinceEpoch;
  if (us < 0) return outOfRange;
  final ms = ceilingSubMs
      ? (us + 999 + (hasSubMicroNonZero ? 1 : 0)) ~/ 1000
      : parsed.millisecondsSinceEpoch;
  if (ms > kMaxVerificationTimeMs) return outOfRange;
  final result = (ceilingSubMs && hasSubMicroNonZero)
      ? DateTime.fromMillisecondsSinceEpoch(ms, isUtc: true)
      : parsed;
  return (time: result, error: null);
}

/// Parse the mutually exclusive `--verification-time` and
/// `--min-verification-time` options into a [VerificationTime] policy,
/// or return the usage error.
({VerificationTime? policy, String? error}) parseVerificationTimeArgs({
  required String? exactRaw,
  required String? minRaw,
}) {
  if (exactRaw != null && minRaw != null) {
    return (
      policy: null,
      error:
          '--verification-time and --min-verification-time cannot be used '
          'together',
    );
  }
  if (exactRaw != null) {
    final parsed = parseVerificationTime(exactRaw);
    if (parsed.error != null) return (policy: null, error: parsed.error);
    return (policy: VerificationTime.exact(parsed.time!), error: null);
  }
  if (minRaw != null) {
    final parsed = parseVerificationTime(
      minRaw,
      optionName: '--min-verification-time',
      ceilingSubMs: true,
    );
    if (parsed.error != null) return (policy: null, error: parsed.error);
    return (policy: VerificationTime.atLeast(parsed.time!), error: null);
  }
  return (policy: null, error: null);
}

/// Where the clock-mode helpers write. `bin/nts_cli.dart`'s output sink
/// implements it; tests supply a recorder.
abstract interface class ClockRunReporter {
  /// A host's run began.
  void start(String source, String host, String message);

  /// A host's run produced a result.
  void success(
    String source,
    String host, {
    required String text,
    required Map<String, Object?> jsonPayload,
  });

  /// A host's run failed with a package error.
  void failure(String source, String host, NtsError err);

  /// A strict result could not be projected, or the context faulted.
  void strictClockFailure(String source, String host, StrictClockError err);

  /// `--require-trust-backend` demanded [requiredBackend] and the
  /// handshake used [actualBackend].
  void trustMismatch(
    String source,
    String host,
    TrustBackend requiredBackend,
    TrustBackend actualBackend,
  );

  /// Something other than a package error escaped.
  void unhandled(String source, String host, Object err);

  /// A record that is not one host's success or failure: the resolved
  /// strict clock, its state at the end of the run, an incomplete
  /// comparison. [level] is `INFO`, `WARN` or `ERROR`; anything above
  /// `INFO` counts as a failure for `--exit-on-error`.
  void note({
    required String level,
    required String source,
    required String host,
    required String event,
    required String text,
    required Map<String, Object?> jsonPayload,
  });
}

/// A strict result together with the context it is bound to.
typedef StrictRun = ({StrictSyncedTime time, StrictClockContext context});

/// One `getTime` run: [NtsClient.getTime] when the run minted a client,
/// the top-level [ntsGetTime] (hence the package's default client)
/// otherwise. Returns the result, or `null` after reporting why not.
Future<NtsSyncedTime?> runLegacyHost(
  NtsServerSpec spec,
  ClockRunReporter out, {
  required NtsClient? client,
  required TrustBackend? requiredBackend,
  required VerificationTime? verificationTime,
  String source = 'nts_get_time',
}) async => (await _runLegacyHost(
  spec,
  out,
  client: client,
  requiredBackend: requiredBackend,
  verificationTime: verificationTime,
  source: source,
)).time;

Future<({NtsSyncedTime? time, String? kissCode})> _runLegacyHost(
  NtsServerSpec spec,
  ClockRunReporter out, {
  required NtsClient? client,
  required TrustBackend? requiredBackend,
  required VerificationTime? verificationTime,
  String source = 'nts_get_time',
}) async {
  out.start(source, spec.host, 'Starting getTime');
  try {
    final time = client == null
        ? await ntsGetTime(spec: spec, verificationTime: verificationTime)
        : await client.getTime(spec: spec, verificationTime: verificationTime);
    if (requiredBackend != null && time.trustBackend != requiredBackend) {
      out.trustMismatch(source, spec.host, requiredBackend, time.trustBackend);
      return (time: null, kissCode: time.kissCode);
    }
    out.success(
      source,
      spec.host,
      text: formatGetTimeSuccess(time),
      jsonPayload: jsonGetTimeSuccess(time),
    );
    return (time: time, kissCode: time.kissCode);
  } on NtsError catch (err) {
    final kissCode = err is NtsErrorNtpProtocol ? err.kissCode : null;
    if (reportTrustViolation(err, requiredBackend, out, source, spec.host)) {
      return (time: null, kissCode: kissCode);
    }
    out.failure(source, spec.host, err);
    return (time: null, kissCode: kissCode);
  } catch (err) {
    out.unhandled(source, spec.host, err);
  }
  return (time: null, kissCode: null);
}

/// One `getTimeStrict` run bound to [context], with the same client
/// routing and backend assertion as [runLegacyHost]. The projection is
/// read here, inside the guard, because it can throw.
Future<StrictRun?> runStrictHost(
  NtsServerSpec spec,
  ClockRunReporter out, {
  required NtsClient? client,
  required StrictClockContext context,
  required TrustBackend? requiredBackend,
  required VerificationTime? verificationTime,
  String source = 'nts_get_time_strict',
}) async {
  out.start(source, spec.host, 'Starting getTimeStrict');
  try {
    final time = client == null
        ? await ntsGetTimeStrict(
            spec: spec,
            context: context,
            verificationTime: verificationTime,
          )
        : await client.getTimeStrict(
            spec: spec,
            context: context,
            verificationTime: verificationTime,
          );
    if (requiredBackend != null && time.trustBackend != requiredBackend) {
      out.trustMismatch(source, spec.host, requiredBackend, time.trustBackend);
      return null;
    }
    final utcNow = time.utcNow();
    out.success(
      source,
      spec.host,
      text: formatGetTimeStrictSuccess(
        time,
        provenance: context.provenance,
        utcNow: utcNow,
      ),
      jsonPayload: jsonGetTimeStrictSuccess(
        time,
        provenance: context.provenance,
        utcNow: utcNow,
      ),
    );
    return (time: time, context: context);
  } on NtsError catch (err) {
    if (reportTrustViolation(err, requiredBackend, out, source, spec.host)) {
      return null;
    }
    out.failure(source, spec.host, err);
  } on StrictClockError catch (err) {
    out.strictClockFailure(source, spec.host, err);
  } catch (err) {
    out.unhandled(source, spec.host, err);
  }
  return null;
}

/// Legacy then strict against one server, then a one-line comparison of
/// the two projections taken at the same instant, as the GUI's Compare
/// mode does. Both halves report under their own sources, so a consumer
/// reading the stream sees each path's result as well as the comparison.
/// Skips the strict half when the server refused the legacy call with a
/// kiss code.
Future<void> runCompareHost(
  NtsServerSpec spec,
  ClockRunReporter out, {
  required NtsClient? client,
  required StrictClockContext context,
  required TrustBackend? requiredBackend,
  required VerificationTime? verificationTime,
}) async {
  const source = 'nts_compare_clocks';
  out.start(
    source,
    spec.host,
    'Starting legacy getTime, then strict getTimeStrict',
  );
  final legacyRun = await _runLegacyHost(
    spec,
    out,
    client: client,
    requiredBackend: requiredBackend,
    verificationTime: verificationTime,
  );
  if (legacyRun.kissCode case final code?) {
    final missing = [if (legacyRun.time == null) 'legacy', 'strict'];
    out.note(
      level: 'WARN',
      source: source,
      host: spec.host,
      event: 'incomplete',
      text:
          'Comparison skipped \u2014 server refused legacy getTime with '
          '$code; not starting strict getTimeStrict',
      jsonPayload: {'missing': missing, 'kiss_code': code},
    );
    return;
  }
  final legacy = legacyRun.time;
  final strict = await runStrictHost(
    spec,
    out,
    client: client,
    context: context,
    requiredBackend: requiredBackend,
    verificationTime: verificationTime,
  );
  if (legacy == null || strict == null) {
    final missing = [
      if (legacy == null) 'legacy',
      if (strict == null) 'strict',
    ];
    out.note(
      level: 'WARN',
      source: source,
      host: spec.host,
      event: 'incomplete',
      text:
          'Comparison incomplete \u2014 the ${missing.join(' and ')} path '
          'produced no time; see the records above',
      jsonPayload: {'missing': missing},
    );
    return;
  }
  try {
    final legacyBefore = legacy.utcNow;
    final strictUtc = strict.time.utcNow();
    final legacyAfter = legacy.utcNow;
    out.success(
      source,
      spec.host,
      text: formatClockComparison(
        legacy: legacy,
        legacyBefore: legacyBefore,
        legacyAfter: legacyAfter,
        strict: strict.time,
        strictUtc: strictUtc,
        provenance: strict.context.provenance,
      ),
      jsonPayload: jsonClockComparison(
        legacy: legacy,
        legacyBefore: legacyBefore,
        legacyAfter: legacyAfter,
        strict: strict.time,
        strictUtc: strictUtc,
        provenance: strict.context.provenance,
      ),
    );
  } on StrictClockError catch (err) {
    out.strictClockFailure(source, spec.host, err);
  }
}

/// Report a `--require-trust-backend` violation carried by a failure.
/// When the handshake resolved a backend, the assertion applies to the
/// failure as much as to a success, so the violation is reported instead
/// of the symptom it surfaced as. Returns whether it did.
bool reportTrustViolation(
  NtsError err,
  TrustBackend? requiredBackend,
  ClockRunReporter out,
  String source,
  String host,
) {
  final attributed = errorTrustBackend(err);
  if (requiredBackend != null &&
      attributed != null &&
      attributed != requiredBackend) {
    out.trustMismatch(source, host, requiredBackend, attributed);
    return true;
  }
  return false;
}

/// Resolve the strict clock a run will use, or report why it cannot.
///
/// One context serves the whole run, as the GUI holds one for its
/// lifetime. A strict clock is never substituted: when resolution fails
/// (always, under `--mock`) this reports the cause with the same hint
/// the GUI gives and returns `null`, and the caller exits with
/// [kExitStrictClockUnavailable] before contacting any host.
StrictClockContext? resolveStrictClockForRun(
  ClockRunReporter out, {
  StrictClockContext Function() resolve = StrictClockContext.resolve,
}) {
  const source = 'strict_clock';
  try {
    final context = resolve();
    out.note(
      level: 'INFO',
      source: source,
      host: '-',
      event: 'resolved',
      text:
          'Resolved strict clock: ${formatStrictClock(provenance: context.provenance, descriptor: context.descriptor, generation: context.generation)}',
      jsonPayload: jsonStrictClock(
        provenance: context.provenance,
        descriptor: context.descriptor,
        generation: context.generation,
      ),
    );
    return context;
  } on StrictClockError catch (err) {
    out.note(
      level: isStrictClockUnavailableWarn(err) ? 'WARN' : 'ERROR',
      source: source,
      host: '-',
      event: 'error',
      text: formatStrictClockUnavailable(err),
      jsonPayload: jsonStrictClockUnavailable(err),
    );
  } catch (err) {
    out.unhandled(source, '-', err);
  }
  return null;
}

/// Report whether [context] survived the run.
///
/// [StrictClockContext.invalidationReason] only reflects what the
/// context has already seen fail, not whether it is still usable: a
/// native fault, a bridge reset or a generation change can land during
/// the last call without the Dart side reading the clock again. So the
/// context is read once here first. That read either succeeds, and the
/// context really is valid, or fails and records why, which the report
/// then names. An invalid context is never repaired, only replaced by a
/// new run, which is why this is a warning with the reason rather than
/// a silent state.
void reportStrictClockState(ClockRunReporter out, StrictClockContext context) {
  try {
    context.now();
  } on StrictClockError {
    // The failed read has recorded the reason on the context.
  }
  final reason = context.invalidationReason;
  final valid = reason == null;
  out.note(
    level: valid ? 'INFO' : 'WARN',
    source: 'strict_clock',
    host: '-',
    event: 'context_state',
    text: valid
        ? 'Strict clock context still valid'
        : 'Strict clock context invalidated (${reason.name}); a new run '
              'resolves a fresh one',
    jsonPayload: {'valid': valid, 'invalidation_reason': reason?.name},
  );
}

/// Run [jobs] with at most [limit] in flight, starting each as a slot
/// frees, and complete when all have. Jobs report their own failures
/// (the per-host helpers never throw), so an error escaping one is a
/// defect and propagates rather than being swallowed.
Future<void> runBounded(
  Iterable<Future<void> Function()> jobs, {
  required int limit,
}) async {
  assert(limit > 0, 'limit must be positive');
  final queue = jobs.iterator;
  Future<void> worker() async {
    while (queue.moveNext()) {
      await queue.current();
    }
  }

  await Future.wait([for (var i = 0; i < limit; i++) worker()]);
}
