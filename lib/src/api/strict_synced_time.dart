// Strict projection of an authenticated time. Part of strict_clock.dart.
//
// `NtsSyncedTime` (models.dart) anchors on `MonotonicClock.instance`
// and projects through it forever, best-effort. This type is the
// strict counterpart: it is bound to the `StrictClockContext` that
// metered the acquisition and to the reading taken as its anchor, and
// every projection re-reads that context — so a fault, a regression,
// a bridge reset or a native generation change fails the projection
// on that call instead of continuing on a timeline that may have
// stopped counting.

part of 'strict_clock.dart';

/// Authenticated UTC bound to a [StrictClockContext].
///
/// Produced by `ntsGetTimeStrict` / `NtsClient.getTimeStrict`. The
/// compensated [utcUnixMicros] is valid at [anchorMicros] on the
/// context's coordinate; [utcNow] and [elapsedSinceSync] advance it by
/// a fresh read on the same context and therefore throw a
/// [StrictClockError] whenever that read would: the context faulted,
/// regressed, saw a bridge reset, or its native generation moved.
/// There is no fallback to `MonotonicClock`, and the anchor is never
/// re-based onto a later context — resolve a new context and acquire
/// again.
///
/// Like `NtsSyncedTime`, this is a live clock, not a value: no
/// equality, no serialisation, no restore across launches.
final class StrictSyncedTime {
  /// Bind a projection to [context] at [anchor], recording [reference]
  /// as the receipt it was aged from.
  ///
  /// [anchor] and [reference] must be *compatible* with [context]:
  /// taken on the same bridge incarnation, under a compatible
  /// descriptor, in the same generation. That is what a reading
  /// carries, and it is all the constructor can check — a reading from
  /// another context resolved on the same isolate in the same
  /// generation is indistinguishable from one of [context]'s own, and
  /// is accepted. The check is therefore a provenance check, not an
  /// identity check: it rejects a reading from a torn-down bridge, a
  /// different clock source, or a retired generation, each of which
  /// throws [StrictClockSourceIncompatible],
  /// [StrictClockDescriptorIncompatible] or
  /// [StrictClockGenerationIncompatible] synchronously, without
  /// invalidating [context]. [reference] is a [StrictReading] rather
  /// than a bare integer so that [StrictClockContext.exportReference]
  /// can only ever export an instant a strict context attributed —
  /// that it is a *wire* receipt is guaranteed by the acquisition
  /// path, not by the constructor, which cannot tell one compatible
  /// reading from another. [utcUnixMicros] must be the compensated UTC valid at
  /// [anchor]. Intended for the wrapper layer and for test fixtures;
  /// production code receives instances from `ntsGetTimeStrict`, whose
  /// anchor and reference are readings on the very context it binds.
  StrictSyncedTime({
    required StrictClockContext context,
    required StrictReading anchor,
    required StrictReading reference,
    required this.utcUnixMicros,
    required this.roundTripMicros,
    required this.samplesUsed,
    required this.trustBackend,
    this.tlsKeyExchangeGroup,
    this.tlsCipherSuite,
    this.aeadId,
    this.offsetMicros = 0,
    this.jitterMicros = 0,
    int? errorBoundMicros,
    this.kissCode,
  }) : _context = context,
       _anchor = anchor,
       _reference = reference,
       errorBoundMicros = errorBoundMicros ?? roundTripMicros ~/ 2 {
    context._checkReadingBelongs(anchor);
    context._checkReadingBelongs(reference);
  }

  final StrictClockContext _context;
  final StrictReading _anchor;
  final StrictReading _reference;

  /// One-way-delay-compensated server UTC as microseconds since the
  /// Unix epoch, valid at [anchorMicros].
  final int utcUnixMicros;

  /// The reading the compensated UTC was aged from, on the context's
  /// coordinate. On an instance from `ntsGetTimeStrict` it is the
  /// winning sample's wire-level receipt stamp —
  /// `NtsTimeSample.recvBoottimeMicros` as read by the native worker
  /// under [generation] and attributed to the context; on a
  /// hand-built one it is whatever compatible reading the caller bound
  /// as `reference`, since the constructor checks provenance and not
  /// how the reading was obtained. It is exposed so a caller can audit
  /// the lag to [anchorMicros], and it is the value
  /// [StrictClockContext.exportReference] carries into a
  /// [SameBootReference]. Never persist it on its own: outside an
  /// exported reference it is meaningful only under this context.
  int get referenceMicros => _reference.micros;

  /// Round-trip time of the winning sample, in microseconds.
  final int roundTripMicros;

  /// Burst samples that entered the lowest-delay selection. At least
  /// `1`.
  final int samplesUsed;

  /// Winning sample's clock offset θ in microseconds (RFC 5905 §8).
  final int offsetMicros;

  /// Burst sample jitter ψ in microseconds (RFC 5905 §10).
  final int jitterMicros;

  /// Worst-case error bound at the anchor instant, in microseconds.
  /// A snapshot: add oscillator drift over [elapsedSinceSync] for a
  /// current figure.
  final int errorBoundMicros;

  /// Kiss code of the refusal that ended the burst early, or `null` when
  /// the server refused nothing. This time is still good: it uses the
  /// samples taken before the refusal. Act on the code before the next
  /// call, as described on `NtsErrorNtpProtocol.kissCode`. New in 14.0.
  final String? kissCode;

  /// Trust-anchor backend that authenticated the winning sample.
  final TrustBackend trustBackend;

  /// IANA TLS key-exchange group from the winning sample's session, not
  /// the warm-up or the requested policy. A strict clock does not imply
  /// post-quantum key exchange. `null` means not reported. New in 13.0.
  final int? tlsKeyExchangeGroup;

  /// IANA TLS cipher suite from the winning sample's session, or `null`
  /// when not reported. New in 13.0.
  final int? tlsCipherSuite;

  /// IANA NTS AEAD identifier from the winning sample. Always populated by
  /// `getTimeStrict`; defaults to `null` for direct construction. New in 13.0.
  final int? aeadId;

  /// Coordinate the anchor and every projection are on.
  ClockSourceDescriptor get descriptor => _anchor.descriptor;

  /// Generation the acquisition ran under. Every projection
  /// re-validates it.
  int get generation => _anchor.generation;

  /// Reading on [descriptor] at which [utcUnixMicros] is valid.
  int get anchorMicros => _anchor.micros;

  /// Whether the bound context has been observed to be invalid. Once
  /// `false`, every [utcNow] / [elapsedSinceSync] throws
  /// [StrictClockInvalidated], and it never returns to `true`.
  ///
  /// `true` is not a promise that the next projection succeeds: like
  /// [StrictClockContext.isValid] this reflects only invalidations the
  /// context has already seen, and stays `true` after a bridge reset or
  /// a native generation advance from another isolate until the next
  /// projection performs the checks and throws.
  bool get isValid => _context.isValid;

  /// Time elapsed since the anchor on the bound context.
  ///
  /// Throws the [StrictClockError] the context's read raised; a
  /// reading below the anchor is a [StrictClockRegression], never a
  /// zero.
  Duration elapsedSinceSync() => _context.elapsedSince(_anchor);

  /// Authenticated UTC now: [utcUnixMicros] advanced by
  /// [elapsedSinceSync]. Throws on the same terms.
  DateTime utcNow() => DateTime.fromMicrosecondsSinceEpoch(
    utcUnixMicros + elapsedSinceSync().inMicroseconds,
    isUtc: true,
  );

  @override
  String toString() =>
      'StrictSyncedTime(utcUnixMicros: $utcUnixMicros, '
      'referenceMicros: $referenceMicros, anchorMicros: $anchorMicros, '
      'generation: $generation, descriptor: $descriptor, '
      'roundTripMicros: $roundTripMicros, samplesUsed: $samplesUsed, '
      'trustBackend: ${trustBackend.name}, offsetMicros: $offsetMicros, '
      'jitterMicros: $jitterMicros, errorBoundMicros: $errorBoundMicros, '
      'kissCode: $kissCode, '
      'isValid: $isValid)';
}
