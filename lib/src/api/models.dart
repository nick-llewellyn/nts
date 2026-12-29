// Hand-written public DTOs for `package:nts`.
//
// These types form half of the package's stable public contract. The
// other half is `lib/src/api/errors.dart` (`NtsError` sealed class plus
// variants); the wrapper functions in `lib/src/api/nts.dart` accept and
// return only these hand-written types and convert across the
// FRB-generated boundary internally.
//
// Hand-rolling these types -- instead of re-exporting the generated
// equivalents from `lib/src/ffi/api/nts.dart` -- pins the package's
// SemVer surface: a Rust-side struct field rename, reorder, or type
// change no longer becomes a Dart source break for downstream callers.
// In particular, the integer fields here are plain `int` rather than
// `flutter_rust_bridge`'s `PlatformInt64` wrapper. See
// `ARCHITECTURE.md`'s "Public API stability layer" section for the
// rationale.
//
// One deliberate exception to the standalone-DTO posture:
// `NtsSyncedTime` imports the public `MonotonicClock` (via
// `clock.dart`) because it is a live clock, not a value-type DTO --
// its projection needs the package's sleep-aware monotonic timeline.

import 'clock.dart';
import 'strict_clock.dart' show ClockBackend;

/// Address of an NTS-KE endpoint.
class NtsServerSpec {
  /// Hostname for TLS SNI and certificate validation.
  final String host;

  /// TCP port; pass `4460` (the IANA-assigned NTS-KE default,
  /// RFC 8915 §4 / §7.1) unless the deployment overrides it.
  final int port;

  /// Construct a spec for `host:port`.
  const NtsServerSpec({required this.host, required this.port});

  @override
  int get hashCode => Object.hash(host, port);

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is NtsServerSpec && host == other.host && port == other.port);

  @override
  String toString() => 'NtsServerSpec(host: $host, port: $port)';
}

/// Microsecond-resolution wall-clock breakdown of a successful
/// `ntsQuery` or `ntsWarmCookies` call, surfaced on the `phaseTimings`
/// field of [NtsTimeSample] / [NtsWarmCookiesOutcome].
///
/// Every field is a **monotonic elapsed duration measured inside the
/// native call** (Rust `Instant`), not a calendar timestamp and not a
/// sleep-inclusive boottime span: the phases are short blocking
/// operations, and whether a suspend that lands inside one is counted
/// follows the platform's `Instant` (it is not on Linux, Android or
/// Apple platforms; it is on Windows). "Wall-clock" below means
/// elapsed-time-as-observed rather than CPU time; it does not mean
/// calendar time. Summing the fields is sound for the in-call
/// accounting described below; what it cannot promise is a
/// *sleep-inclusive* span, since the addends count suspend only where
/// `Instant` does — use [MonotonicClock] or the `getTime` budget
/// exhaustion signal for that.
///
/// Sum the fields for time spent in the measured network phases before
/// UDP send/receive. [NtsTimeSample.roundTripMicros] measures the UDP
/// exchange separately. Neither includes time queued for bridge admission
/// or a worker, or time waiting for another caller's handshake. Measure
/// around the whole call with [MonotonicClock] for end-to-end latency.
///
/// Phases that did not run are reported as `0` rather than absent --
/// e.g. on a cache-hit query (no KE handshake), [connectMicros],
/// [tlsHandshakeMicros], and [keRecordIoMicros] are all `0` and
/// [dnsMicros] reflects only the UDP-path lookup of the NTPv4 host.
/// That lookup runs only when the KE response named an NTPv4 server
/// (RFC 8915 §4.1.7); otherwise the UDP leg sends to the address the
/// KE connection reached, and it contributes `0`. On a fresh-session
/// query both lookups can run; their costs are summed into a single
/// [dnsMicros] value so callers do not have to reason about which leg
/// contributed.
class PhaseTimings {
  /// Sum of wall-clock microseconds spent in the bounded DNS resolver
  /// across both the KE-host lookup (when a handshake runs) and the
  /// NTPv4-host lookup (when the KE response named an NTPv4 server).
  /// See `ARCHITECTURE.md`'s "Timeout budget and bounded DNS" section
  /// for the resolver semantics.
  final int dnsMicros;

  /// Wall-clock microseconds spent in the per-address
  /// `TcpStream::connect_timeout` loop during the KE handshake.
  /// `0` on cache-hit queries.
  final int connectMicros;

  /// Wall-clock microseconds spent on the rustls handshake during the
  /// KE pipeline (ClientHello/ServerHello/Finished round-trip plus the
  /// initial NTS-KE request write in TLS 1.3). `0` on cache-hit queries.
  final int tlsHandshakeMicros;

  /// Wall-clock microseconds spent in the chunked record-read loop
  /// reading the server's NTS-KE response. `0` on cache-hit queries.
  final int keRecordIoMicros;

  /// Construct a phase-timings snapshot. All four fields are required;
  /// pass `0` for phases that did not run on the call being described.
  const PhaseTimings({
    required this.dnsMicros,
    required this.connectMicros,
    required this.tlsHandshakeMicros,
    required this.keRecordIoMicros,
  });

  @override
  int get hashCode => Object.hash(
    dnsMicros,
    connectMicros,
    tlsHandshakeMicros,
    keRecordIoMicros,
  );

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is PhaseTimings &&
          dnsMicros == other.dnsMicros &&
          connectMicros == other.connectMicros &&
          tlsHandshakeMicros == other.tlsHandshakeMicros &&
          keRecordIoMicros == other.keRecordIoMicros);

  @override
  String toString() =>
      'PhaseTimings(dnsMicros: $dnsMicros, connectMicros: $connectMicros, '
      'tlsHandshakeMicros: $tlsHandshakeMicros, '
      'keRecordIoMicros: $keRecordIoMicros)';
}

/// Successful authenticated NTPv4 sample.
///
/// This is the raw output of one protocol exchange, not a synchronized
/// clock. See `ntsQuery` for the recommended
/// burst-and-delay-compensation pattern callers should layer on top.
class NtsTimeSample {
  /// Server transmit time as microseconds since the Unix epoch, taken
  /// directly from the NTPv4 reply and read in the window from
  /// 1970-01-01 through 2106-02-07 06:28:16 UTC (exclusive), so a small
  /// seconds field denotes a date from 2036 onward, not 1900; dates
  /// outside the window alias into it, because the packet carries no
  /// era number (see the README's "NTP era and supported dates"). No
  /// correction for the one-way network delay between the server and
  /// this caller is applied; add half the network delay —
  /// `peerDelayMicros / 2` when the peer delay falls inside the
  /// selection window `(0, roundTripMicros]`, else
  /// `roundTripMicros / 2` — to estimate the server's clock at the
  /// moment the reply arrived. See [peerDelayMicros] for what the
  /// window admits.
  ///
  /// Changed in 13.0: a small seconds field used to be read as a date
  /// before 1970 and so produced a negative value; it now denotes a
  /// date from 2036 onward.
  final int utcUnixMicros;

  /// Wall-clock microseconds elapsed between the AEAD-NTPv4 UDP send
  /// and the matching recv. This *is* the UDP-phase wall-clock cost --
  /// there is no separate `udpSendRecvMicros` in [PhaseTimings] because
  /// that would publish the same fact in two fields.
  final int roundTripMicros;

  /// NTP stratum reported by the server (RFC 5905 §7.3).
  final int serverStratum;

  /// AEAD algorithm IANA ID negotiated during NTS-KE.
  ///
  /// The native client offers four algorithms (all use 128-bit authentication
  /// tags; the two preferred algorithms use 256-bit AES keys for ~128-bit
  /// Grover key-search margin):
  /// - `17` — `AEAD_AES_SIV_CMAC_512` (RFC 5297, two 256-bit AES subkeys,
  ///   128-bit synthetic IV/tag)
  /// - `31` — `AEAD_AES_256_GCM_SIV` (RFC 8452, 256-bit AES key, 128-bit tag)
  /// - `15` — `AEAD_AES_SIV_CMAC_256` (RFC 5297, two 128-bit AES subkeys,
  ///   128-bit synthetic IV/tag; mandatory-to-implement in RFC 8915)
  /// - `30` — `AEAD_AES_128_GCM_SIV` (RFC 8452, 128-bit AES key, 128-bit tag)
  ///
  /// Since 12.0: offered in preference order `[17, 31, 15, 30]` (AES-256-keyed
  /// algorithms ahead of AES-128-keyed ones, with `31` newly supported), so
  /// servers that previously negotiated `15` or `30` may now negotiate `17` or
  /// `31`. Callers branching on [aeadId] should handle all four values.
  final int aeadId;

  /// Number of fresh cookies recovered from the encrypted reply.
  final int freshCookies;

  /// Network phases measured before the UDP exchange. Even combined
  /// with [roundTripMicros], these exclude queue and shared-handshake
  /// waits. See [PhaseTimings].
  final PhaseTimings phaseTimings;

  /// Trust-anchor backend that authenticated this query's TLS chain.
  /// On the fresh-KE path reflects the just-completed handshake's
  /// resolution; on the steady-state cached-session path reflects the
  /// *original* handshake's value (cached on the underlying session),
  /// so callers always see a concrete per-query attribution rather
  /// than a placeholder for cached queries. New in 3.0.0; mirrors the
  /// per-query observable pattern established by [phaseTimings].
  final TrustBackend trustBackend;

  /// Sleep-aware monotonic reading taken immediately after the
  /// AEAD-NTPv4 UDP recv returned inside the native worker — the
  /// wire-level receipt instant of this sample, before any
  /// FFI-return, worker-thread handoff, or Dart event-loop latency
  /// is incurred.
  ///
  /// A strict read since 10.0: taken under [recvClockGeneration] on
  /// [recvClockBackend], so subtracting it from a later
  /// `StrictClockContext` reading on the same generation and backend
  /// yields the scheduling lag since receipt, and a query whose stamp
  /// read faults fails with `NtsError.clockFault` rather than
  /// returning a sample stamped on another epoch. That provenance
  /// comparison is the only valid way to age the stamp; do not
  /// difference it against `MonotonicClock`, whose best-effort source
  /// latches its process-local fallback for good once it has faulted,
  /// so the two can sit on different epochs even while the native
  /// clock is healthy again. The epoch is arbitrary (per-boot): never
  /// persist this value and never compare it across boots, devices,
  /// or processes. New in 7.1.
  final int recvBoottimeMicros;

  /// Live strict-clock generation [recvBoottimeMicros] was read under
  /// (see `StrictClockContext.generation`). Attribution is by
  /// comparing this with a context's generation, never by judging the
  /// stamp's plausibility: a mismatch means the stamp is foreign and
  /// must not be aged. `0` never occurs on a sample produced by the
  /// native core — the live generation starts at `1` — so the
  /// fixture default `0` means "no strict receipt". New in 10.0.
  final int recvClockGeneration;

  /// Backend [recvBoottimeMicros] was read from, or `null` for a
  /// fixture that carries no strict receipt. New in 10.0.
  final ClockBackend? recvClockBackend;

  /// True clock offset θ = ((T2−T1)+(T3−T4))/2 in microseconds
  /// (RFC 5905 §8), computed from the four on-wire timestamps.
  /// Positive means the server's clock is ahead of the local system
  /// clock. Unlike the `roundTripMicros / 2` approximation, θ
  /// cancels symmetric network delay *and* excludes server
  /// processing time.
  ///
  /// T1 and T4 are local system-clock readings, so θ is only
  /// meaningful if the system clock was not stepped between them. T1
  /// is stamped immediately before the C2S AEAD seal that produces
  /// the request packet, after the UDP socket is bound and connected
  /// (see [peerDelayMicros]), so that window is the round trip plus
  /// the seal rather than the round trip plus the whole UDP setup
  /// interval.
  ///
  /// New in 7.1. Changed in 9.2: T1 was previously stamped ahead of
  /// the packet build *and* the bind, which biased θ upward by half
  /// the setup interval — measured at 1–9% of [roundTripMicros]
  /// against the bundled server catalog — even on a steady clock.
  /// Aligning the capture points removed that bias, so [offsetMicros]
  /// reads slightly lower than on 9.1 and earlier for the same
  /// exchange. Changed in 13.0: all four timestamps are read in the
  /// same era window (see [utcUnixMicros]), so an exchange that
  /// straddles the 2036 seconds-field rollover on one clock no longer
  /// distorts the result by about 2^32 seconds.
  final int offsetMicros;

  /// Peer delay δ = (T4−T1)−(T3−T2) in microseconds (RFC 5905 §8):
  /// the network round trip excluding the server's processing time
  /// between receive and transmit. A non-positive δ cannot be a real
  /// duration and so witnesses an implausible timestamp exchange — a
  /// local clock step between T1 and T4 is one cause, but so is a
  /// server clock stepped between T2 and T3, or server stamps that
  /// are simply inconsistent — and consumers should fall back to
  /// [roundTripMicros].
  ///
  /// δ shares an anchor with [roundTripMicros]: T1 is stamped
  /// immediately before the request is built and sealed, and
  /// [roundTripMicros] starts at the send that follows, so the only
  /// work δ carries that the round trip does not is that request
  /// build — serialising the header, the unique identifier, the cookie
  /// and its placeholders, then sealing them under the C2S key into
  /// the authenticator — plus the socket write-timeout re-arm that
  /// bounds the send against the call's remaining budget. Neither
  /// blocks on I/O — the build and seal are memcpy-scale over a packet
  /// of a few hundred bytes, the re-arm a single non-blocking
  /// syscall — though the seal's cost tracks the negotiated AEAD
  /// algorithm and the host CPU, so this package cannot quote a figure
  /// that holds across targets. δ can therefore sit above
  /// [roundTripMicros] when the server's
  /// T3−T2 is smaller still, and the two are read off different clocks
  /// (T1/T4 wall-clock, the round trip monotonic) so a slew
  /// mid-exchange separates them too. Scheduling separates them as
  /// well: the worker can be preempted between T1 and the send, and δ
  /// carries that loss where the round trip does not, so a loaded host
  /// can push δ above [roundTripMicros] by however long it
  /// spent on the run queue.
  ///
  /// Any interval between T1 and the send biases [offsetMicros] too,
  /// and in the same direction the pre-9.2 setup interval did: an
  /// interval `p` lands inside T2−T1 with nothing offsetting it in
  /// T3−T4, so it adds `p` to δ and `p/2` to θ. The
  /// `(0, roundTripMicros]` window applied
  /// by `ntsGetTime` admits δ on healthy samples under
  /// ordinary scheduling, and selects the [roundTripMicros] fallback
  /// both for the implausible exchanges the lower bound catches and
  /// for healthy ones that lost the pre-send interval to preemption.
  /// The latter is not a wasted rejection: the fallback keeps `p` out
  /// of the delay a caller compensates by. It does not repair θ,
  /// which carries the `p/2` either way — the window is a
  /// delay-selection policy, not a screen on [offsetMicros].
  /// Consumers applying their own upper
  /// bound should size the additive allowance over
  /// [roundTripMicros] from measurement on their own targets,
  /// covering the request build and seal, the re-arm and
  /// the clock-source
  /// difference, plus whatever scheduling headroom their host
  /// warrants; a
  /// ratio-derived ceiling is not needed, and neither is an allowance
  /// sized from [PhaseTimings.dnsMicros], since no DNS lookup falls
  /// between T1 and the send.
  ///
  /// New in 7.1. Changed in 9.2: T1 was previously stamped before the
  /// bind, so δ carried the bind and the NTPv4-host DNS lookup and
  /// ran 1–9% *above* [roundTripMicros] on every healthy sample,
  /// which made the window above select the fallback in practice.
  /// [peerDelayMicros] now reads lower than on 9.1 and earlier for
  /// the same exchange, and consumers that widened their own upper
  /// bound to accommodate the setup interval can tighten it. Changed
  /// in 13.0: all four timestamps are read in the same era window (see
  /// [utcUnixMicros]), so an exchange that straddles the 2036
  /// seconds-field rollover on one clock no longer distorts the delay
  /// by about 2^32 seconds.
  final int peerDelayMicros;

  /// Server-reported root delay in microseconds: total round-trip
  /// delay from the server to the reference clock (RFC 5905 §7.3).
  /// The wire value is signed 16.16 fixed point; a negative on-wire
  /// root delay clamps to `0` in the native worker, so this is never
  /// negative. New in 7.1.
  final int rootDelayMicros;

  /// Server-reported root dispersion in microseconds: total
  /// dispersion accumulated from the server to the reference clock
  /// (RFC 5905 §7.3). New in 7.1.
  final int rootDispersionMicros;

  /// Server clock precision as reported in the reply header: log₂
  /// seconds (RFC 5905 §7.3), e.g. `-20` ≈ 0.95 µs. Negative in
  /// practice for real servers. New in 7.1.
  final int serverPrecision;

  /// Non-fatal NTS-KE warning codes the server sent with the
  /// handshake that established this query's session (RFC 8915
  /// §4.1.4 record type 3), as raw values in the order received.
  ///
  /// Empty for every server observed in practice: the IANA NTS-KE
  /// warning registry has no assignments as of RFC 8915, so a
  /// non-empty list means the peer sent a code this client version
  /// cannot interpret.
  ///
  /// Deliberate deviation from RFC 8915 §4.1.4: the RFC requires
  /// clients to treat unrecognized warning codes as errors. This
  /// client instead logs them at `WARN` and surfaces the codes here
  /// without failing the handshake so callers can inspect or reject
  /// them per their own policy without breaking when servers adopt
  /// future IANA warning codes.
  ///
  /// A warning describes the *handshake*, not this call, so — like
  /// [trustBackend] and unlike [phaseTimings] — the value follows the
  /// original handshake across cached-session queries instead of
  /// resetting to empty once the cookie pool is warm. A caller
  /// polling in steady state therefore cannot miss codes by having
  /// started after the first query. New in 9.0.
  final List<int> keWarnings;

  /// IANA TLS Supported Group ID negotiated for the NTS-KE TLS 1.3
  /// key exchange (for example `0x001d` = `X25519`, `0x0017` =
  /// `secp256r1`, `0x0018` = `secp384r1`, `0x11ec` = `X25519MLKEM768`,
  /// `0x11eb` = `SecP256r1MLKEM768`), or `null` when not reported
  /// (such as a fixture without TLS telemetry).
  ///
  /// Like [trustBackend] and [keWarnings], this describes the
  /// *handshake*, so steady-state cached-session queries report the
  /// original handshake's group rather than `null`. New in 12.0.
  final int? tlsKeyExchangeGroup;

  /// IANA TLS Cipher Suite ID negotiated for the NTS-KE TLS 1.3
  /// handshake (for example `0x1301` = `TLS_AES_128_GCM_SHA256`,
  /// `0x1302` = `TLS_AES_256_GCM_SHA384`, `0x1303` =
  /// `TLS_CHACHA20_POLY1305_SHA256`), or `null` when not reported.
  ///
  /// Like [trustBackend] and [keWarnings], this follows the original
  /// handshake across cached-session queries. New in 12.0.
  final int? tlsCipherSuite;

  /// Construct a sample. Intended for the wrapper-layer conversion
  /// boundary and for test fixtures; production code receives instances
  /// from `ntsQuery`.
  ///
  /// [recvBoottimeMicros] defaults to `0` so pre-7.1 fixture
  /// constructions keep compiling. A zero stamp is epoch-implausible
  /// by construction, so consumers applying the documented
  /// plausibility check (such as `ntsGetTime`'s anchor-lag
  /// arithmetic) treat it as "no wire-level stamp" and fall back.
  /// The 7.1 clock-filter fields ([offsetMicros], [peerDelayMicros],
  /// [rootDelayMicros], [rootDispersionMicros], [serverPrecision])
  /// default to `0` for the same fixture-compatibility reason; a
  /// zero [peerDelayMicros] fails the documented plausibility check,
  /// so consumers fall back to [roundTripMicros]. [keWarnings]
  /// defaults to `const []` for the same reason; an empty list is
  /// also the value every real server produces today.
  /// [recvClockGeneration] defaults to `0` and [recvClockBackend] to
  /// `null` — together "no strict receipt", which the strict
  /// acquisition path rejects and the legacy path ignores.
  /// [tlsKeyExchangeGroup] and [tlsCipherSuite] default to `null`
  /// ("not reported") so existing fixture constructions keep compiling.
  const NtsTimeSample({
    required this.utcUnixMicros,
    required this.roundTripMicros,
    required this.serverStratum,
    required this.aeadId,
    required this.freshCookies,
    required this.phaseTimings,
    required this.trustBackend,
    this.recvBoottimeMicros = 0,
    this.recvClockGeneration = 0,
    this.recvClockBackend,
    this.offsetMicros = 0,
    this.peerDelayMicros = 0,
    this.rootDelayMicros = 0,
    this.rootDispersionMicros = 0,
    this.serverPrecision = 0,
    this.keWarnings = const [],
    this.tlsKeyExchangeGroup,
    this.tlsCipherSuite,
  });

  @override
  int get hashCode => Object.hash(
    utcUnixMicros,
    roundTripMicros,
    serverStratum,
    aeadId,
    freshCookies,
    phaseTimings,
    trustBackend,
    recvBoottimeMicros,
    recvClockGeneration,
    recvClockBackend,
    offsetMicros,
    peerDelayMicros,
    rootDelayMicros,
    rootDispersionMicros,
    serverPrecision,
    Object.hashAll(keWarnings),
    tlsKeyExchangeGroup,
    tlsCipherSuite,
  );

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is NtsTimeSample &&
          utcUnixMicros == other.utcUnixMicros &&
          roundTripMicros == other.roundTripMicros &&
          serverStratum == other.serverStratum &&
          aeadId == other.aeadId &&
          freshCookies == other.freshCookies &&
          phaseTimings == other.phaseTimings &&
          trustBackend == other.trustBackend &&
          recvBoottimeMicros == other.recvBoottimeMicros &&
          recvClockGeneration == other.recvClockGeneration &&
          recvClockBackend == other.recvClockBackend &&
          offsetMicros == other.offsetMicros &&
          peerDelayMicros == other.peerDelayMicros &&
          rootDelayMicros == other.rootDelayMicros &&
          rootDispersionMicros == other.rootDispersionMicros &&
          serverPrecision == other.serverPrecision &&
          _intListEquals(keWarnings, other.keWarnings) &&
          tlsKeyExchangeGroup == other.tlsKeyExchangeGroup &&
          tlsCipherSuite == other.tlsCipherSuite);

  @override
  String toString() =>
      'NtsTimeSample(utcUnixMicros: $utcUnixMicros, '
      'roundTripMicros: $roundTripMicros, '
      'serverStratum: $serverStratum, aeadId: $aeadId, '
      'freshCookies: $freshCookies, phaseTimings: $phaseTimings, '
      'trustBackend: ${trustBackend.name}, '
      'recvBoottimeMicros: $recvBoottimeMicros, '
      'recvClockGeneration: $recvClockGeneration, '
      'recvClockBackend: ${recvClockBackend?.name}, '
      'offsetMicros: $offsetMicros, '
      'peerDelayMicros: $peerDelayMicros, '
      'rootDelayMicros: $rootDelayMicros, '
      'rootDispersionMicros: $rootDispersionMicros, '
      'serverPrecision: $serverPrecision, '
      'keWarnings: $keWarnings, '
      'tlsKeyExchangeGroup: $tlsKeyExchangeGroup, '
      'tlsCipherSuite: $tlsCipherSuite)';
}

/// Element-wise equality for the `List<int>` DTO fields.
///
/// `List` uses identity equality, so relying on `==` would make two
/// otherwise-equal DTOs carrying distinct-but-equal lists compare
/// unequal. Hand-rolled rather than pulling in `package:collection`
/// so these DTOs stay dependency-free.
bool _intListEquals(List<int> a, List<int> b) {
  if (identical(a, b)) return true;
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

/// Successful outcome of `ntsWarmCookies`.
///
/// Pairs the cookie count with the per-phase wall-clock breakdown of
/// the handshake that produced them, mirroring [NtsTimeSample]'s
/// phase-attribution view for the handshake-only path callers use to
/// refill an empty cookie pool.
class NtsWarmCookiesOutcome {
  /// Number of fresh cookies the server delivered with the KE response.
  final int freshCookies;

  /// Microsecond-resolution wall-clock breakdown of the handshake that
  /// produced the cookies. The UDP NTP exchange is not part of this
  /// call, so [PhaseTimings.dnsMicros] reflects only the KE-host lookup.
  /// A caller that waited for another caller's handshake reports zeros.
  final PhaseTimings phaseTimings;

  /// Trust-anchor backend that authenticated this handshake's TLS
  /// chain. `ntsWarmCookies` always runs a fresh KE handshake (no
  /// cached-session short-circuit), so the value is always the
  /// just-completed handshake's resolution. New in 3.0.0.
  final TrustBackend trustBackend;

  /// Non-fatal NTS-KE warning codes the server sent with this
  /// handshake (RFC 8915 §4.1.4 record type 3), as raw values in the
  /// order received.
  ///
  /// Empty for every server observed in practice — the IANA registry
  /// has no assignments as of RFC 8915 — so a non-empty list means
  /// the peer sent a code this client version cannot interpret.
  ///
  /// Deliberate deviation from RFC 8915 §4.1.4: the RFC requires
  /// clients to treat unrecognized warning codes as errors. This
  /// client instead logs them at `WARN` and surfaces the codes here
  /// without failing the handshake so callers can inspect or reject
  /// them per their own policy without breaking when servers adopt
  /// future IANA warning codes.
  ///
  /// Unlike [NtsTimeSample.keWarnings] there is no cached-path nuance:
  /// this call always performs a fresh handshake, so the codes are
  /// always that handshake's own. New in 9.0.
  final List<int> keWarnings;

  /// IANA TLS Supported Group ID negotiated for this handshake's
  /// TLS 1.3 key exchange (for example `0x001d` = `X25519`, `0x11ec`
  /// = `X25519MLKEM768`), or `null` when not reported. A singleflight
  /// waiter reports the leader's value, matching [trustBackend] and
  /// [keWarnings]. New in 12.0.
  final int? tlsKeyExchangeGroup;

  /// IANA TLS Cipher Suite ID negotiated for this handshake's TLS 1.3
  /// connection (for example `0x1301` = `TLS_AES_128_GCM_SHA256`,
  /// `0x1302` = `TLS_AES_256_GCM_SHA384`, `0x1303` =
  /// `TLS_CHACHA20_POLY1305_SHA256`), or `null` when not reported. A
  /// singleflight waiter reports the leader's value. New in 12.0.
  final int? tlsCipherSuite;

  /// Construct an outcome. Intended for the wrapper-layer conversion
  /// boundary and for test fixtures. [keWarnings] defaults to
  /// `const []`, which is also what every real server produces today;
  /// [tlsKeyExchangeGroup] and [tlsCipherSuite] default to `null`.
  const NtsWarmCookiesOutcome({
    required this.freshCookies,
    required this.phaseTimings,
    required this.trustBackend,
    this.keWarnings = const [],
    this.tlsKeyExchangeGroup,
    this.tlsCipherSuite,
  });

  @override
  int get hashCode => Object.hash(
    freshCookies,
    phaseTimings,
    trustBackend,
    Object.hashAll(keWarnings),
    tlsKeyExchangeGroup,
    tlsCipherSuite,
  );

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is NtsWarmCookiesOutcome &&
          freshCookies == other.freshCookies &&
          phaseTimings == other.phaseTimings &&
          trustBackend == other.trustBackend &&
          _intListEquals(keWarnings, other.keWarnings) &&
          tlsKeyExchangeGroup == other.tlsKeyExchangeGroup &&
          tlsCipherSuite == other.tlsCipherSuite);

  @override
  String toString() =>
      'NtsWarmCookiesOutcome(freshCookies: $freshCookies, '
      'phaseTimings: $phaseTimings, trustBackend: ${trustBackend.name}, '
      'keWarnings: $keWarnings, '
      'tlsKeyExchangeGroup: $tlsKeyExchangeGroup, '
      'tlsCipherSuite: $tlsCipherSuite)';
}

/// Trust-anchor backend that authenticated a TLS chain, or that a
/// process-global resolution attempt landed on.
///
/// Carried per-handshake on [NtsTimeSample] / [NtsWarmCookiesOutcome]
/// and process-globally on [NtsTrustStatus]. See `ARCHITECTURE.md`'s
/// "Trust-anchor diagnostics" section for the operational shape.
enum TrustBackend {
  /// OS trust store verified the chain (system roots plus any user
  /// or MDM-installed roots): Android's Conscrypt-backed
  /// `AndroidCertVerifier` on Android, and `rustls-platform-verifier`
  /// on iOS, macOS, Windows, and Linux. Source of truth for
  /// enterprise-managed devices and the only way to honour pinned
  /// corporate CAs.
  platform,

  /// Android-only: the platform verifier ran first, but its result was
  /// overridden by the `webpki-roots` fallback inside the hybrid
  /// verifier for one of the curated platform-failure shapes (a
  /// non-timeout revocation check failure before the call deadline, or
  /// a post-bootstrap JNI availability failure, as listed on
  /// [TrustMode.platformWithFallback]). A stripped
  /// `AndroidCertVerifier` class or unavailable `AndroidCAStore` is
  /// caught at bootstrap and handled via [webpkiRoots] or
  /// `NtsErrorTrustBackendUnavailable` instead. Up to 13.x this mode
  /// retried every `Revoked` verdict. Indicates the platform verifier's
  /// view was rejected and the static bundle was authoritative for this
  /// chain.
  platformWithHybridFallback,

  /// [TrustMode.bundledOnly] was selected, or under
  /// [TrustMode.platformWithFallback] either `build_with_native_verifier`
  /// failed at TLS-config construction time, Android JNI bootstrap had
  /// not succeeded (12.0.0), or a non-null [VerificationTime] was
  /// supplied on Android (13.0.0 — routed to `WebPkiServerVerifier`
  /// because Android's `checkServerTrusted` checks intermediates and
  /// trust anchors against the device clock), so the static
  /// `webpki-roots` bundle authenticated the chain end-to-end. Loses
  /// visibility into MDM / user-installed roots; works against the
  /// major public NTS providers but not against corporate
  /// TLS-inspection appliances. See [TrustMode.platformOnly] for the
  /// opt-in that surfaces build-time platform-verifier unavailability
  /// (and Android non-null [VerificationTime]) as
  /// `NtsErrorTrustBackendUnavailable` instead.
  webpkiRoots,

  /// Caller-supplied custom root certificates authenticated this chain.
  custom,
}

/// Caller-selected policy for which trust-anchor backend an
/// [NtsClient] is willing to run against. Set immutably at client
/// construction and applied to every handshake the client initiates.
///
/// The default singleton client used by the top-level convenience
/// functions ([ntsQuery], [ntsWarmCookies]) is constructed with
/// [TrustMode.platformWithFallback] and never changes, so existing
/// callers see no behaviour change.
///
/// ## Security trade-offs
///
/// NTS derives its per-session AEAD integrity from TLS
/// keying-material exporters: the NTS-KE handshake exports session
/// keys that are used to authenticate every NTPv4 cookie and time
/// response. Those keys are only as strong as the TLS session that
/// produced them.
///
/// In environments that perform TLS inspection — corporate
/// middleboxes or MDM-managed devices that inject a CA into the
/// platform trust store — an inspection appliance holding a cert
/// signed by that injected root can complete a man-in-the-middle
/// TLS handshake and export the same keying material. The client
/// then accepts forged NTP responses as authenticated.
/// [TrustMode.platformOnly] always consults the platform store and
/// is therefore exposed to this threat whenever the handshake runs.
/// [TrustMode.platformWithFallback] is exposed only when the
/// platform backend is successfully constructed (the resolved
/// [TrustBackend] for that handshake is [TrustBackend.platform]); if
/// `build_with_native_verifier` fails at TLS-config construction — or on
/// Android, if the JNI bootstrap has not succeeded or a non-null
/// [VerificationTime] is supplied (13.0.0) — and the client falls back
/// to the bundled `webpki-roots` set, the platform store is not
/// consulted on that handshake and the inspection-CA exposure does not
/// apply.
///
/// High-security callers who must preserve end-to-end integrity
/// against TLS inspection should use [TrustMode.bundledOnly], which
/// limits trust anchors to the library's static `webpki-roots`
/// bundle and refuses any certificate signed by a root outside
/// that set:
///
/// ```dart
/// Future<void> main() async {
///   // Must complete before using NtsClient.
///   await NtsBridge.ensureInitialized();
///   final client = NtsClient(trustMode: TrustMode.bundledOnly);
///   final sample = await client.query(
///     spec: const NtsServerSpec(host: 'time.cloudflare.com', port: 4460),
///   );
/// }
/// ```
///
/// The trade-off is connectivity: `bundledOnly` does not honour
/// pinned corporate CAs or MDM-installed roots, so it will fail
/// against NTS servers that present certificates from a private or
/// enterprise CA. For those deployments use [TrustMode.custom]
/// with the relevant PEM or DER root bundle instead.
///
/// ## Reaching multiple trust domains
///
/// The policy is fixed per client and applies to every host that
/// client queries, so one [NtsClient] cannot apply different
/// per-host trust policies: a [TrustMode.custom] client scoped to a
/// private CA rejects public servers, and a [TrustMode.bundledOnly]
/// client rejects a private-CA certificate. (A platform-mode client
/// is less clear-cut — it accepts a private-CA server only when that
/// CA is installed in the OS trust store.) To enforce distinct trust
/// boundaries for distinct hosts from one app — for example an
/// internal server behind a private CA alongside public servers — do
/// not widen a single client's anchor set. Construct one [NtsClient]
/// per trust domain and route each query to the client whose
/// [TrustMode] matches, which keeps each CA trusted only for the
/// hosts it should authenticate. See the "Reaching multiple trust
/// domains" section of the README for a worked two-client example.
enum TrustMode {
  /// Consults the platform trust store first; silently falls back to
  /// the bundled `webpki-roots` static set if
  /// `build_with_native_verifier` fails at TLS-config construction, if
  /// Android JNI bootstrap has not succeeded (12.0.0), or if a non-null
  /// [VerificationTime] is supplied on Android (13.0.0 — because
  /// Android's `X509TrustManagerExtensions.checkServerTrusted` cannot
  /// enforce a custom timestamp on intermediates or trust anchors).
  /// Default behaviour.
  ///
  /// On Android this mode also retries a chain that the platform
  /// verifier rejected, in two cases:
  ///
  /// - A post-bootstrap JNI availability failure calling
  ///   `AndroidCertVerifier` (for example, R8 kept the class while
  ///   stripping `verifyCertificateChain`; a stripped class or
  ///   unavailable `AndroidCAStore` is caught at bootstrap and handled
  ///   via the build-time path above).
  /// - Since 14.0, Android trusted the chain, no revocation was
  ///   observed, and the revocation check could not obtain a valid CRL
  ///   or OCSP answer before the call deadline (for example, cleartext
  ///   HTTP blocked by `android:networkSecurityConfig`, an HTTP error,
  ///   an unreachable OCSP responder, or a system-rooted leaf with no
  ///   HTTP(S) CRL or OCSP endpoint).
  ///
  /// Confirmed revocation (listed in a verified CRL, reported revoked
  /// by OCSP, or carrying an invalid/stale stapled OCSP response) is
  /// always final ([NtsError.keProtocol]). A revocation check that
  /// exceeds the call deadline is also final and surfaces as
  /// [NtsError.timeout] with [TimeoutPhase.tls]. Earlier releases
  /// retried every `Revoked` verdict. The static bundle does not check
  /// revocation, so an attacker who can immediately break CRL or OCSP
  /// downloads without causing a timeout can still get a revoked
  /// certificate accepted under this mode.
  ///
  /// **Revocation on other platforms:** Active fail-closed revocation
  /// checking is Android-specific. On iOS/macOS (`Security.framework`
  /// default SSL policy without `SecPolicyCreateRevocation`), Windows
  /// (end-entity checks with
  /// `CERT_CHAIN_POLICY_IGNORE_ALL_REV_UNKNOWN_FLAGS`, which soft-fail
  /// unknown/unreachable status), and Linux (`rustls-native-certs` +
  /// `WebPkiServerVerifier`, no CRL or OCSP checking), revoked
  /// certificates are not guaranteed to be rejected. See the README's
  /// "Certificate revocation by platform" table for details.
  ///
  /// **Security note:** Platform-managed trust stores on corporate
  /// or MDM-managed devices routinely include inspection CA
  /// certificates. If one is present, a TLS-inspection appliance
  /// can complete a man-in-the-middle NTS-KE handshake and produce
  /// forged NTPv4 replies that this client will accept as
  /// authenticated. Use [TrustMode.bundledOnly] to eliminate this
  /// exposure when end-to-end integrity is a hard requirement.
  platformWithFallback,

  /// Refuses every silent fallback to the `webpki-roots` static
  /// bundle. Use when a pinned corporate CA or an MDM-installed
  /// root is the load-bearing trust anchor and a silent downgrade
  /// to a static bundle would defeat the deployment's
  /// TLS-inspection posture.
  ///
  /// Two distinct surfaces are gated:
  ///
  /// 1. **Build-time** (3.0.0; extended in 12.0.0 on Android for
  ///    failed JNI bootstrap when `PlatformInit.init` has not
  ///    succeeded — including a stripped `AndroidCertVerifier` class
  ///    or unavailable `AndroidCAStore` — and in 13.0.0 on Android
  ///    whenever a non-null [VerificationTime] is supplied, since
  ///    Android's `checkServerTrusted` ties intermediate/root checks
  ///    to the device clock): each condition surfaces as
  ///    [NtsErrorTrustBackendUnavailable] rather than downgrading to
  ///    the static bundle.
  /// 2. **Per-chain** on Android (4.0.0, BREAKING): the
  ///    platform-side `HybridVerifier` no longer retries against
  ///    `webpki-roots` for either fallback-eligible failure shape
  ///    (an unavailable revocation check before the deadline, or a
  ///    post-bootstrap JNI availability failure). Both arms now
  ///    propagate the platform verifier's error verbatim. As a result,
  ///    a `platformOnly` Android caller will *never* observe
  ///    [TrustBackend.platformWithHybridFallback]; that backend is
  ///    reachable only via [TrustMode.platformWithFallback] (the
  ///    default).
  ///
  /// **Revocation scope:** `platformOnly` prevents silent fallback to
  /// `webpki-roots` (and on Android fails closed when revocation cannot
  /// be checked), but it does **not** guarantee rejecting revoked
  /// certificates on other platforms: iOS and macOS use Apple's default
  /// SSL policy without `SecPolicyCreateRevocation` (iOS was observed
  /// accepting a revoked public CA demo certificate under
  /// `platformOnly`), Windows checks end-entity revocation with
  /// `CERT_CHAIN_POLICY_IGNORE_ALL_REV_UNKNOWN_FLAGS` (soft-failing
  /// unknown/unreachable status), and Linux performs no CRL or OCSP
  /// checking. See the README's "Certificate revocation by platform"
  /// table for details.
  ///
  /// **Security note:** `platformOnly` still consults the platform
  /// trust store and is therefore exposed to TLS-inspection
  /// appliances in the same way as [TrustMode.platformWithFallback].
  /// The distinction is operational — it prevents a silent
  /// downgrade to bundled roots — not a defence against inspection.
  /// Use [TrustMode.bundledOnly] if the goal is to eliminate
  /// platform-store exposure entirely.
  platformOnly,

  /// Validates exclusively against the bundled `webpki-roots`
  /// static set. No platform-store consultation, no revocation
  /// checking (neither CRL nor OCSP), and no silent fallback.
  ///
  /// Because the anchor set is fixed at library build time and
  /// does not include any CA the platform or an MDM profile may
  /// have installed, a TLS-inspection appliance cannot present a
  /// certificate this client will accept. The AEAD keying material
  /// is therefore derived from a TLS session that only a server
  /// holding a `webpki-roots`-chained private key can participate
  /// in, preserving end-to-end integrity against middlebox
  /// inspection.
  ///
  /// The trade-off is that `bundledOnly` rejects certificates from
  /// private or enterprise CAs, including those used by on-premise
  /// NTS servers. For those deployments use [TrustMode.custom].
  bundledOnly,

  /// Validates exclusively against caller-supplied root
  /// certificates (PEM or DER), passed as `customRoots` on the
  /// [NtsClient] constructor. No platform-store or bundled-roots
  /// consultation, and no revocation checking (neither CRL nor OCSP).
  ///
  /// Appropriate for on-premise or private-CA deployments where
  /// neither the platform store nor `webpki-roots` contains the
  /// issuing root. Like [TrustMode.bundledOnly], the anchor set is
  /// fully caller-controlled, so a TLS-inspection appliance
  /// without the matching private key cannot intercept the
  /// exchange.
  custom,
}

/// Caller-selected cryptographic posture applied to every NTS-KE
/// handshake an [NtsClient] (or a call-scoped [ntsGetTime] /
/// [ntsGetTimeStrict] invocation) initiates.
///
/// The choice is immutable for the life of an [NtsClient]; inspect it
/// via [NtsClient.cryptoPolicy]. The process-wide default singleton used
/// by top-level [ntsQuery] and [ntsWarmCookies] always runs with
/// [CryptoPolicy.standard].
enum CryptoPolicy {
  /// Default interoperability posture.
  ///
  /// - **TLS 1.3 key exchange:** offers `X25519MLKEM768` (`0x11ec`)
  ///   first, with automatic fallback to classical `X25519`,
  ///   `secp256r1`, and `secp384r1` when the server does not negotiate
  ///   hybrid ML-KEM.
  /// - **TLS 1.3 cipher suites:** admits all TLS 1.3 suites
  ///   (`TLS_AES_256_GCM_SHA384`, `TLS_AES_128_GCM_SHA256`,
  ///   `TLS_CHACHA20_POLY1305_SHA256`).
  /// - **NTS-KE AEADs:** offers `[17, 31, 15, 30]`
  ///   (`AEAD_AES_SIV_CMAC_512` and `AEAD_AES_256_GCM_SIV` preferred
  ///   ahead of the RFC 8915 128-bit baseline `AEAD_AES_SIV_CMAC_256`
  ///   and `AEAD_AES_128_GCM_SIV`).
  standard,

  /// Fail-closed opt-in policy for deployments that refuse classical
  /// key-exchange or 128-bit symmetric downgrades at handshake time.
  ///
  /// - **TLS 1.3 key exchange:** restricts offered groups to ML-KEM
  ///   only (`X25519MLKEM768`, `SECP256R1MLKEM768`, `MLKEM1024`,
  ///   `MLKEM768`), omitting classical `X25519`, `secp256r1`, and
  ///   `secp384r1`. Servers that do not negotiate ML-KEM fail during
  ///   the TLS 1.3 handshake.
  /// - **TLS 1.3 cipher suites:** restricts offered suites to 256-bit
  ///   ciphers (`TLS_AES_256_GCM_SHA384` and
  ///   `TLS_CHACHA20_POLY1305_SHA256`), omitting
  ///   `TLS_AES_128_GCM_SHA256`.
  /// - **NTS-KE AEADs:** offers only the 256-bit AEADs `[17, 31]`
  ///   (`AEAD_AES_SIV_CMAC_512` and `AEAD_AES_256_GCM_SIV`), omitting
  ///   both 128-bit AEADs (`15` and `30`). Servers that support only
  ///   the RFC 8915 baseline fail with [NtsError.keProtocol].
  ///
  /// **Certificate signature scope:** TLS 1.3 `CertificateVerify` and
  /// provider-backed `rustls-webpki` chain validation
  /// ([TrustMode.bundledOnly], [TrustMode.custom], and Linux platform
  /// modes) continue to accept classical WebPKI signature schemes
  /// alongside `ML-DSA-{44,65,87}`; on Android, Apple, and Windows
  /// platform trust modes, X.509 certificate-chain validation remains
  /// delegated to the OS verifier and depends on host-OS algorithm
  /// support. This mode enforces post-quantum key exchange and 256-bit
  /// symmetric cryptography so it interoperates with current
  /// ML-KEM-capable NTS servers presenting classically signed
  /// certificates, rather than requiring ML-DSA-only certificate
  /// chains.
  strictPostQuantum,
}

/// Policy controlling the timestamp against which the NTS-KE TLS server
/// certificate's validity window (`notBefore`/`notAfter`) is checked.
/// New in 13.0.0 (replaces the bare `DateTime? verificationTime`
/// parameter).
///
/// Pass `null` (the default on every entry point) to use rustls's live
/// system clock with no override or floor. Supply one of the two
/// variants when the device's real-time clock cannot be trusted:
///
/// - [VerificationTime.exact] — replaces rustls's live `now`
///   unconditionally with a fixed UTC instant (cold-start clock-skew
///   rescue when a skewed RTC rejects an in-window certificate).
/// - [VerificationTime.atLeast] — clamps rustls's live `now` up to at
///   least a verified UTC lower bound (`max(system_now, floor)`) inside
///   TLS certificate verification, defending against RTC rollback
///   without freezing the upper bound across DNS/TCP connect.
///
/// The wrapped [DateTime] is interpreted in UTC (non-UTC values are
/// converted via `toUtc()`). The lower bound (`>= 1970-01-01T00:00:00Z`)
/// is checked **before** rounding, so any pre-epoch instant (even `-1 µs`
/// under [VerificationTime.atLeast]) is rejected. The upper bound
/// (`<= 9999-12-31T23:59:59.000Z`) is checked on the rounded millisecond
/// value: because [VerificationTime.exact] truncates sub-millisecond
/// fractions, instants up to `9999-12-31T23:59:59.000999Z` truncate into
/// the bound and are accepted, whereas [VerificationTime.atLeast] rounds
/// sub-millisecond fractions up so any instant strictly after
/// `9999-12-31T23:59:59.000Z` (even by 1 µs) is rejected. Out-of-range
/// values fail before FFI dispatch with [NtsError.invalidSpec].
///
/// **Verifier scope and platform behaviour:**
/// - `WebPkiServerVerifier` ([TrustMode.bundledOnly], [TrustMode.custom],
///   and Linux platform modes) strictly enforces the resolved timestamp
///   on the end-entity leaf and all intermediate certificates. Per
///   RFC 5280 §6.1, `rustls-webpki` does **not** check trust-anchor
///   validity windows: bundled `webpki-roots` are pre-parsed trust
///   anchors and caller-supplied `customRoots` are reduced to
///   subject/SPKI/name constraints without `notBefore`/`notAfter`, so
///   an expired custom root anchor is not rejected by [VerificationTime].
/// - On Apple (`SecTrustSetVerifyDate`) and Windows (`FILETIME` on
///   `CertGetCertificateChain`), the resolved timestamp is forwarded to
///   the OS full-chain verifier, while OS-level OCSP/revocation caching
///   remains OS-dependent. On Apple platform modes
///   ([TrustMode.platformWithFallback] and [TrustMode.platformOnly]),
///   upstream `rustls-platform-verifier` rejects effective times before
///   `2001-01-01T00:00:00Z` with `FailedToGetCurrentTime` (surfaced as
///   [NtsError.keProtocol] since 14.0; [NtsError.network] in 13.x)
///   before OS chain evaluation, with no
///   construction-time fallback — so an `exact` instant before 2001 (or
///   an `atLeast` floor before 2001 on a pre-2001 clock) passes
///   argument validation but fails in both platform modes; use
///   [TrustMode.bundledOnly] or [TrustMode.custom] for earlier dates.
///   On Windows platform modes, timestamps after
///   `2185-07-21T23:34:33Z` fail closed before reaching the OS verifier
///   to avoid an upstream `u64` `FILETIME` overflow (use
///   [TrustMode.bundledOnly] or [TrustMode.custom] for later dates).
/// - On Android (new in 13.0.0),
///   `X509TrustManagerExtensions.checkServerTrusted` has no
///   verification-time parameter and checks intermediates and trust
///   anchors against the device clock (only the leaf is checked against
///   the supplied timestamp). Therefore, whenever a non-null
///   [VerificationTime] is supplied on Android,
///   [TrustMode.platformWithFallback] routes the handshake to
///   `WebPkiServerVerifier` (`webpki-roots`, reporting
///   [TrustBackend.webpkiRoots]) so leaf and intermediate verification
///   honours the requested timestamp, and [TrustMode.platformOnly] fails
///   closed with [NtsError.trustBackendUnavailable] rather than silently
///   leaving intermediate validation tied to the device clock.
///
/// Pre-1970 system clocks are handled without panicking inside rustls's
/// time provider: with a non-null [VerificationTime], pre-epoch readings
/// clamp to Unix epoch `0` so [VerificationTime.exact] /
/// [VerificationTime.atLeast] still run; with `null`, pre-epoch readings
/// fail cleanly with a TLS time error (surfaced as
/// [NtsError.keProtocol] since 14.0; [NtsError.network] in 13.x)
/// instead of panicking. Neither policy disables certificate, hostname
/// or signature checks. On Android, the verifier and trusted roots can
/// change as described above; use [TrustMode.custom] with the private
/// CA if a time override must work with a private chain.
///
/// **Default session-cache and singleflight isolation:** cached sessions and
/// in-flight singleflight handshakes are partitioned by exact
/// `(host:port, verificationTime)` equality over the **resolved
/// whole-second policy after rounding** (`exact` truncated to whole
/// seconds; `atLeast` rounded up to whole seconds): neither an unpinned
/// (`null`), an [VerificationTime.exact], a lower whole-second floor,
/// nor a higher whole-second floor reuses a session established under a
/// different resolved policy (a higher floor could accept a certificate
/// whose `notBefore` is not yet valid at a lower floor under a
/// rolled-back clock), and concurrent incompatible leaders never
/// overwrite each other's cached cookies. Distinct sub-second inputs
/// that round to the same whole-second policy (for example
/// `atLeast(100 ms)` and `atLeast(900 ms)`, which both resolve to
/// `atLeast(1 s)`) share the same cache entry and singleflight slot,
/// because TLS certificate verification operates on whole-second
/// `UnixTime` and evaluates identical checks for both. Advancing an
/// `atLeast` floor to new whole seconds over time allocates a separate
/// cache entry per distinct resolved floor within the 64-entry LRU /
/// 24-hour TTL table; call `NtsClient.invalidate(spec)` to eagerly
/// clear all policy entries for a host.
///
/// `NtsClient.withBundledRevalidation()` (new in 13.1) adds a query-only
/// exception. If the requested entry is absent and the rounded `atLeast`
/// floor is strictly higher than the original handshake's floor, the client
/// can use one cookie after rechecking the original chain and host at
/// `max(system_now, floor)`.
/// This neither shares handshakes across policies nor caches the verdict
/// or extends the session's idle lifetime.
sealed class VerificationTime {
  const VerificationTime._();

  /// Pin certificate verification unconditionally to [instant]
  /// (interpreted in UTC), replacing the system clock.
  ///
  /// Sub-second precision is truncated to whole seconds at the TLS
  /// verifier (`UnixTime`).
  const factory VerificationTime.exact(DateTime instant) =
      VerificationTimeExact;

  /// Enforce a lower-bound floor on certificate verification: uses
  /// `max(system_now, floor)` inside TLS verification, with [floor]
  /// interpreted in UTC.
  ///
  /// Sub-second precision is rounded **up** (to whole milliseconds at
  /// FFI dispatch and to whole seconds at the TLS verifier's `UnixTime`)
  /// so the effective verification instant is never earlier than
  /// [floor].
  const factory VerificationTime.atLeast(DateTime floor) =
      VerificationTimeAtLeast;

  /// The timestamp carried by this policy ([VerificationTimeExact.instant]
  /// or [VerificationTimeAtLeast.floor]).
  DateTime get timestamp;
}

/// Variant of [VerificationTime]: replaces rustls's live `now`
/// unconditionally with [instant].
final class VerificationTimeExact extends VerificationTime {
  /// The fixed timestamp (interpreted in UTC) substituted for the
  /// system clock during TLS certificate verification.
  final DateTime instant;

  /// Pin TLS certificate verification to [instant].
  const VerificationTimeExact(this.instant) : super._();

  @override
  DateTime get timestamp => instant;

  @override
  int get hashCode =>
      Object.hash(VerificationTimeExact, instant.microsecondsSinceEpoch);

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is VerificationTimeExact &&
          instant.isAtSameMomentAs(other.instant));

  @override
  String toString() => 'VerificationTime.exact($instant)';
}

/// Variant of [VerificationTime]: enforces `max(system_now, floor)` at
/// TLS certificate-verification time.
final class VerificationTimeAtLeast extends VerificationTime {
  /// The verified UTC lower bound enforced during TLS certificate
  /// verification.
  final DateTime floor;

  /// Clamp TLS certificate verification to at least [floor].
  const VerificationTimeAtLeast(this.floor) : super._();

  @override
  DateTime get timestamp => floor;

  @override
  int get hashCode =>
      Object.hash(VerificationTimeAtLeast, floor.microsecondsSinceEpoch);

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is VerificationTimeAtLeast && floor.isAtSameMomentAs(other.floor));

  @override
  String toString() => 'VerificationTime.atLeast($floor)';
}

/// Process-global trust-anchor diagnostic snapshot returned by
/// `ntsTrustStatus()`.
///
/// The fields combine one overwrite-on-store event marker (the resolved
/// session backend the default singleton client *most recently* recorded on
/// a completed session checkout or warm-cookies result), four cumulative
/// counters that partition those recorded backend events by resolved
/// session backend, a static flag indicating whether the Android JNI
/// bootstrap succeeded, and one Android-only fallback counter. Fields not
/// relevant to the current platform are reported with the documented
/// sentinel value (`null` / `false` / `0`) rather than omitted, so the
/// snapshot has the same shape on every host.
class NtsTrustStatus {
  /// Resolved session trust backend most recently recorded by a
  /// default-singleton session checkout or warm-cookies result.
  ///
  /// Checkout means session acquisition inside `ntsQuery` (including cache
  /// hits) and finishes before the UDP NTP exchange, so a query that later
  /// fails in NTP still updates this marker and the matching counter below;
  /// `ntsWarmCookies` (including singleflight waiters) updates it when warm
  /// completes, and high-level `ntsGetTime` / `ntsGetTimeStrict` calls that
  /// use the default singleton can contribute multiple recorded events via
  /// their warm + burst sequence. These are recorded backend events, not
  /// successful-query counts.
  ///
  /// `null` until the first default-singleton session checkout or
  /// warm-cookies result completes (process just started, or all calls so
  /// far went through caller-minted [NtsClient] instances or failed before
  /// checkout / warm succeeded). This is an overwrite-on-store event
  /// marker, not a steady-state signal: prefer the four
  /// `defaultBackend*Count` fields below for dashboard panels that need
  /// trend visibility across the singleton's recorded backend events.
  /// Custom-client callers should read the per-handshake
  /// [NtsTimeSample.trustBackend] / [NtsWarmCookiesOutcome.trustBackend]
  /// for accurate per-client attribution.
  final TrustBackend? defaultClientBackend;

  /// Cumulative count of recorded default-singleton backend events
  /// (completed session checkouts and warm-cookies results) whose resolved
  /// session backend was [TrustBackend.platform] since process start.
  ///
  /// Incremented in lock-step with each `platform` store on
  /// [defaultClientBackend] on every completed default-client session
  /// checkout (including cache hits, before the UDP NTP exchange — so a
  /// query that later fails in NTP still increments it) and warm-cookies
  /// result (including waiters), and not incremented on failed KE attempts.
  /// A single default-singleton `ntsGetTime` / `ntsGetTimeStrict` call can
  /// contribute multiple events via its warm + burst sequence; these are
  /// recorded backend events, not successful-query counts. Never reset;
  /// weakly monotonic across consecutive snapshots, with the same
  /// per-counter monotonicity contract as [androidHybridFallbackCount].
  final int defaultBackendPlatformCount;

  /// Cumulative count of recorded default-singleton backend events
  /// (completed session checkouts and warm-cookies results) whose resolved
  /// session backend was [TrustBackend.platformWithHybridFallback] since
  /// process start.
  ///
  /// Incremented on every completed default-client session checkout
  /// (including cache hits, before NTP) and warm-cookies result (including
  /// waiters) backed by [TrustBackend.platformWithHybridFallback], and not
  /// incremented on failed KE attempts. Always zero on non-Android
  /// platforms (the per-chain `HybridVerifier` fallback only exists on
  /// Android; build-time fallback to [TrustBackend.webpkiRoots] exists on
  /// all platforms). Same accounting and monotonicity contract as
  /// [defaultBackendPlatformCount].
  final int defaultBackendHybridCount;

  /// Cumulative count of recorded default-singleton backend events
  /// (completed session checkouts and warm-cookies results) whose resolved
  /// session backend was [TrustBackend.webpkiRoots] since process start.
  ///
  /// Incremented on every completed default-client session checkout
  /// (including cache hits, before NTP) and warm-cookies result (including
  /// waiters) backed by `webpki-roots` — for example after
  /// platform-verifier configuration failed at build time or, on Android,
  /// when the JNI bootstrap had not succeeded on a
  /// [TrustMode.platformWithFallback] singleton — and not incremented on
  /// failed KE attempts. Same accounting and monotonicity contract as
  /// [defaultBackendPlatformCount].
  final int defaultBackendWebpkiCount;

  /// Cumulative count of recorded default-singleton backend events
  /// (completed session checkouts and warm-cookies results) whose resolved
  /// session backend was [TrustBackend.custom] since process start.
  ///
  /// Incremented on every completed default-client session checkout
  /// (including cache hits, before NTP) and warm-cookies result (including
  /// waiters) backed by [TrustBackend.custom], and not incremented on
  /// failed KE attempts. The default singleton uses
  /// [TrustMode.platformWithFallback], so this stays zero in practice; it
  /// completes the per-backend partition for symmetry. Same accounting and
  /// monotonicity contract as [defaultBackendPlatformCount].
  final int defaultBackendCustomCount;

  /// On Android: `true` iff the JNI bootstrap has reported success
  /// at least once. `false` on every other platform (no JNI
  /// bootstrap step exists). A `false` value on Android means the
  /// platform verifier is unavailable: [TrustMode.platformWithFallback]
  /// falls back to the `webpki-roots` static bundle,
  /// [TrustMode.platformOnly] fails with
  /// [NtsError.trustBackendUnavailable], and [TrustMode.bundledOnly] /
  /// [TrustMode.custom] are unaffected.
  final bool androidPlatformInitSucceeded;

  /// Cumulative count of TLS chains the Android hybrid verifier has
  /// accepted via the `webpki-roots` fallback path since process
  /// start. Always zero on non-Android platforms (no hybrid verifier
  /// exists). Non-zero on Android indicates at least one chain
  /// arrived whose only platform-side failure was a curated
  /// fallback-eligible shape (a non-timeout unavailable revocation
  /// check before the deadline, or a post-bootstrap JNI availability
  /// failure).
  final int androidHybridFallbackCount;

  /// Construct a snapshot. Intended for the wrapper-layer conversion
  /// boundary and for test fixtures.
  const NtsTrustStatus({
    required this.defaultClientBackend,
    required this.defaultBackendPlatformCount,
    required this.defaultBackendHybridCount,
    required this.defaultBackendWebpkiCount,
    required this.defaultBackendCustomCount,
    required this.androidPlatformInitSucceeded,
    required this.androidHybridFallbackCount,
  });

  @override
  int get hashCode => Object.hash(
    defaultClientBackend,
    defaultBackendPlatformCount,
    defaultBackendHybridCount,
    defaultBackendWebpkiCount,
    defaultBackendCustomCount,
    androidPlatformInitSucceeded,
    androidHybridFallbackCount,
  );

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is NtsTrustStatus &&
          defaultClientBackend == other.defaultClientBackend &&
          defaultBackendPlatformCount == other.defaultBackendPlatformCount &&
          defaultBackendHybridCount == other.defaultBackendHybridCount &&
          defaultBackendWebpkiCount == other.defaultBackendWebpkiCount &&
          defaultBackendCustomCount == other.defaultBackendCustomCount &&
          androidPlatformInitSucceeded == other.androidPlatformInitSucceeded &&
          androidHybridFallbackCount == other.androidHybridFallbackCount);

  @override
  String toString() =>
      'NtsTrustStatus(defaultClientBackend: '
      '${defaultClientBackend?.name ?? "null"}, '
      'defaultBackendPlatformCount: $defaultBackendPlatformCount, '
      'defaultBackendHybridCount: $defaultBackendHybridCount, '
      'defaultBackendWebpkiCount: $defaultBackendWebpkiCount, '
      'defaultBackendCustomCount: $defaultBackendCustomCount, '
      'androidPlatformInitSucceeded: $androidPlatformInitSucceeded, '
      'androidHybridFallbackCount: $androidHybridFallbackCount)';
}

/// Internal constructor for the acquisition layer. The anchor must be the
/// exact reading used to compensate the winning sample, not a later read.
const anchoredSyncedTime = NtsSyncedTime._anchored;

/// Synchronized clock produced by `ntsGetTime` / `NtsClient.getTime`.
///
/// Wraps the burst's lowest-delay sample — already compensated for the
/// one-way network delay (`utc + delay / 2`, where the delay is the
/// RFC 5905 peer delay δ when it falls inside the selection window
/// `(0, roundTripMicros]`, else the locally measured
/// round trip) — and anchors it to a process-local **sleep-aware
/// monotonic clock** reading used for the final compensation
/// (`CLOCK_BOOTTIME` on Android/Linux, `mach_continuous_time` on
/// iOS/macOS, interrupt time on Windows — see [MonotonicClock]).
/// [utcNow] projects the authenticated instant forward using that
/// monotonic elapsed time, so the projection keeps counting across
/// device deep sleep as well as being immune to system clock steps,
/// slew, and user adjustment after the sync.
///
/// **Anchoring differs by construction path (13.0).** An instance from
/// `ntsGetTime` / `NtsClient.getTime` has anchored on the very reading
/// that compensated the winning sample since 13.0, so a process pause
/// between that reading and the return cannot shorten later
/// projections. In 12.x and earlier the anchor was captured at
/// construction, after the compensation reading, and any pause in
/// between was lost from every projection. An instance built directly
/// with the public constructor, as fixtures do, still anchors at
/// construction in every release.
///
/// The projection does **not** correct for local oscillator drift:
/// a typical crystal drifts on the order of tens of parts per
/// million, so the projected time accumulates roughly a millisecond
/// of error per minute-to-hour of wall-clock age depending on
/// hardware. Re-run `getTime` when tighter bounds are needed;
/// [elapsedSinceSync] exposes the age so callers can decide when.
///
/// Constructing an instance before `NtsBridge.ensureInitialized()`
/// (or `NtsRustLib.initMock()`, in tests) throws a [StateError] from
/// the [MonotonicClock.instance] anchor capture. In mock mode with an
/// API that does not stub the boottime call, the anchor degrades to
/// a plain monotonic source that freezes during suspend
/// (test-fixture path); production instances come from `ntsGetTime`,
/// which only runs after bridge init.
///
/// Unlike the value-type DTOs in this library, [NtsSyncedTime] is a
/// live clock with identity semantics: two instances are never equal
/// even when constructed from identical samples, because each anchors
/// its own clock.
///
/// **Do not persist and restore.** The monotonic anchor is bound to
/// the current boot session and process: after a reboot the native
/// clock starts a fresh epoch, so a monotonic anchor captured in a
/// previous boot would silently project garbage. There is no
/// `toJson` / `fromJson` on this class because no safe restore is
/// possible — call `getTime` again on app start instead of caching
/// an instance across launches.
class NtsSyncedTime {
  /// One-way-delay-compensated server UTC as microseconds since the
  /// Unix epoch, valid at the monotonic anchor. Use [utcNow] for the
  /// projected current time rather than reading this directly.
  final int utcUnixMicros;

  /// Round-trip time of the winning (lowest-delay) burst sample, in
  /// microseconds. Bounds the sample's worst-case one-way-delay
  /// error: the true instant lies within `± roundTripMicros / 2` of
  /// the compensated value.
  final int roundTripMicros;

  /// Number of burst samples that completed successfully and entered
  /// the lowest-delay selection. At least `1` (a `getTime` call with
  /// zero successful samples throws instead of returning).
  final int samplesUsed;

  /// True clock offset θ of the winning sample in microseconds
  /// (RFC 5905 §8): how far the server's clock was ahead (positive)
  /// or behind (negative) the local system clock at the sync
  /// instant. Informational — [utcNow] already incorporates it via
  /// the compensated [utcUnixMicros]. `0` when constructed from a
  /// pre-7.1 fixture. New in 7.1.
  final int offsetMicros;

  /// Sample jitter ψ in microseconds: the RMS of the offset
  /// differences between the winning sample and every other burst
  /// sample (RFC 5905 §10). `0` when the burst produced a single
  /// sample. Large values indicate unstable network delay; consider
  /// re-syncing or increasing the burst size. New in 7.1.
  final int jitterMicros;

  /// Worst-case error bound in microseconds, following the RFC 5905
  /// root-distance recipe: half the winning sample's network delay,
  /// plus half the server-reported root delay, plus the
  /// server-reported root dispersion, plus [jitterMicros]. The true
  /// UTC instant at the sync moment lies within
  /// `± errorBoundMicros` of [utcUnixMicros] under the NTP
  /// symmetric-delay assumption.
  ///
  /// **This is a snapshot taken at the anchor, not a current bound.**
  /// The value is fixed for the lifetime of the instance, while
  /// [utcNow] keeps projecting forward, so it is *not* the maximum
  /// error of the time [utcNow] returns hours later. The true bound at
  /// projection time is this value plus the oscillator drift accrued
  /// over [elapsedSinceSync] — on the order of tens of parts per
  /// million (see class doc). A caller who wants a current figure must
  /// age it themselves, e.g.
  /// `errorBoundMicros + (elapsedSinceSync.inMicroseconds * ppm / 1e6)`
  /// for a hardware-appropriate `ppm`; the package does not pick a
  /// drift rate on the caller's behalf. Falls back to
  /// `roundTripMicros / 2` when constructed from a pre-7.1 fixture.
  /// New in 7.1.
  final int errorBoundMicros;

  /// Trust-anchor backend that authenticated the winning sample's
  /// TLS chain. Same per-handshake attribution semantics as
  /// [NtsTimeSample.trustBackend].
  final TrustBackend trustBackend;

  /// IANA TLS key-exchange group from the winning sample's session, not
  /// the warm-up or the requested policy. For example, `0x11ec` is hybrid
  /// X25519MLKEM768 and `0x001d` is classical X25519. `null` means not
  /// reported, not classical fallback. New in 13.0.
  final int? tlsKeyExchangeGroup;

  /// IANA TLS cipher suite from the winning sample's session, or `null`
  /// when not reported. New in 13.0.
  final int? tlsCipherSuite;

  /// IANA NTS AEAD identifier from the winning sample. Always populated
  /// by `getTime`; defaults to `null` for direct construction. New in 13.0.
  final int? aeadId;

  /// Kiss code of the refusal that ended the burst early, or `null` when
  /// the server refused nothing. This time is still good: it uses the
  /// samples taken before the refusal. Act on the code before the next
  /// call, as described on [NtsErrorNtpProtocol.kissCode]. New in 14.0.
  final String? kissCode;

  final int _anchorMicros;

  /// Construct a synchronized clock anchored at the current instant.
  ///
  /// [utcUnixMicros] must be the compensated UTC valid *now*: the
  /// monotonic anchor is captured from [MonotonicClock.instance]
  /// inside this constructor, so this projection shares one
  /// consistent monotonic timeline with consumer code that reads the
  /// same instance. Intended for the wrapper layer and for test
  /// fixtures; production code receives instances from `ntsGetTime`.
  /// Unlike those instances, which have anchored on their compensation
  /// reading since 13.0, a directly constructed one anchors here, at
  /// construction, and always has.
  ///
  /// The anchor uses the package's sleep-aware monotonic clock.
  /// Constructing before `NtsBridge.ensureInitialized()` (or
  /// `NtsRustLib.initMock()`, in tests) throws a [StateError] from
  /// [MonotonicClock.instance]. Under a mock API
  /// without a boottime stub the anchor permanently resolves to a
  /// plain monotonic [Stopwatch] source, which does not count time
  /// the device spends suspended.
  ///
  /// The 7.1 statistics parameters are optional for fixture
  /// compatibility: [offsetMicros] and [jitterMicros] default to
  /// `0`, and [errorBoundMicros] defaults to `roundTripMicros ~/ 2`
  /// (the pre-7.1 worst-case bound).
  NtsSyncedTime({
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
  }) : errorBoundMicros = errorBoundMicros ?? roundTripMicros ~/ 2,
       _anchorMicros = MonotonicClock.instance.nowMicros();

  NtsSyncedTime._anchored({
    required this._anchorMicros,
    required this.utcUnixMicros,
    required this.roundTripMicros,
    required this.samplesUsed,
    required this.trustBackend,
    required this.tlsKeyExchangeGroup,
    required this.tlsCipherSuite,
    required this.aeadId,
    required this.offsetMicros,
    required this.jitterMicros,
    required this.errorBoundMicros,
    required this.kissCode,
  });

  /// Current authenticated UTC time, projected from the anchor via
  /// the sleep-aware monotonic clock. Unaffected by system clock
  /// changes after the sync; subject to local oscillator drift as
  /// described on the class doc.
  ///
  /// [errorBoundMicros] bounds the anchor instant, not this one: the
  /// uncertainty of the value returned here is that bound *plus* the
  /// drift accrued over [elapsedSinceSync]. See [errorBoundMicros].
  DateTime get utcNow => DateTime.fromMicrosecondsSinceEpoch(
    utcUnixMicros + (MonotonicClock.instance.nowMicros() - _anchorMicros),
    isUtc: true,
  );

  /// Monotonic wall-clock time elapsed since the anchor instant.
  /// Use to decide when the projection has aged enough to warrant a
  /// fresh `getTime` call.
  Duration get elapsedSinceSync =>
      MonotonicClock.instance.elapsedSince(_anchorMicros);

  @override
  String toString() =>
      'NtsSyncedTime(utcUnixMicros: $utcUnixMicros, '
      'roundTripMicros: $roundTripMicros, '
      'samplesUsed: $samplesUsed, trustBackend: ${trustBackend.name}, '
      'offsetMicros: $offsetMicros, jitterMicros: $jitterMicros, '
      'errorBoundMicros: $errorBoundMicros, kissCode: $kissCode, '
      'elapsedSinceSync: $elapsedSinceSync)';
}

/// Snapshot of the bounded DNS resolver pool counters.
///
/// All counters are process-wide and include workers spawned by every
/// concurrent caller, including those that passed a different
/// `dnsConcurrencyCap` (the underlying pool is shared by design -- see
/// the `nts::dns` module docs for the global-counter rationale). The
/// snapshot is racy by construction: each counter is read with an
/// independent atomic Relaxed load, so combinations across counters
/// can be slightly stale -- e.g. [inFlight] lagging [recovered] by one
/// bump, or `inFlight > highWaterMark` for the few-nanosecond window
/// between a worker's admission (the compare-and-swap that increments
/// `in_flight`) and the subsequent `fetch_max` on `high_water_mark`. A
/// refused attempt never increments `in_flight`, so it cannot occupy a
/// slot another caller could have used. The actual guarantee is
/// per-counter monotonicity in each counter's natural direction
/// (cumulative counters and [highWaterMark] never decrease across
/// consecutive snapshots; every loaded value is one the counter
/// actually held at some real moment), not a cross-counter invariant
/// within a single snapshot. The snapshot does not reset cumulative
/// counters; callers that want windowed measurements snapshot at `t0`
/// and `t1` and subtract.
///
/// Operators can use the five counters to distinguish four failure
/// modes that all collapse onto `NtsError.timeout` in the hot-path
/// error contract:
///
/// - **Healthy resolver, occasional bursts** -- [inFlight] oscillates
///   below the cap, [highWaterMark] plateaus a few steps above steady
///   state, [recovered] climbs in lockstep with traffic, [refused]
///   stays flat.
/// - **Cap-bound deployment** -- [refused] is climbing; raising the
///   `dnsConcurrencyCap` argument on `ntsQuery` / `ntsWarmCookies`
///   would lower the timeout error rate.
/// - **libc-level resolver wedge** -- [inFlight] is pinned at the cap,
///   [recovered] is flat, [refused] is climbing. The system resolver
///   is not making progress; raising the cap would only push more
///   threads into the same wedge.
/// - **Thread or memory ceiling** -- [spawnFailed] is climbing while
///   [refused] stays flat: admission succeeded but the operating system
///   refused the worker thread. The cap was not the binding constraint,
///   so raising it would make matters worse; shed concurrent load
///   elsewhere instead.
class NtsDnsPoolStats {
  /// Live count of resolver workers currently pinned in the system
  /// resolver. The next admission decision will compare its `cap`
  /// argument against this number.
  final int inFlight;

  /// Largest value [inFlight] has reached since process start.
  /// Non-decreasing across consecutive snapshots, but not a
  /// cross-counter invariant within a single snapshot: see the
  /// class-level note on the transient window where
  /// `inFlight > highWaterMark` between a worker's admission
  /// increment and the subsequent `fetch_max`.
  final int highWaterMark;

  /// Cumulative count of detached workers that have completed and
  /// released their slot since process start. Backed by an unsigned
  /// 64-bit counter because it grows monotonically over a process
  /// lifetime and a 32-bit wraparound would be visible on
  /// long-running CLI / server builds with a saturated resolver.
  /// Published as a signed `int`, saturating at 2^63 - 1 so the
  /// sequence stays non-decreasing; reaching that clamp needs 2^63
  /// completed lookups.
  final int recovered;

  /// Cumulative count of admission attempts that were refused because
  /// the cap was reached since process start. The expected delta when
  /// the resolver is healthy is zero.
  final int refused;

  /// Cumulative count of admitted lookups the operating system then
  /// refused to spawn a worker thread for (`EAGAIN` / `ENOMEM`) since
  /// process start.
  ///
  /// Disjoint from [refused], and the pair carries the actionable
  /// distinction: [refused] climbing means the cap is the binding
  /// constraint and raising `dnsConcurrencyCap` would help, whereas
  /// this counter climbing means the process is at a thread or memory
  /// ceiling and raising the cap would make matters worse. Not counted
  /// in [recovered] either, since no worker ran. Pairs with
  /// [TimeoutPhase.dnsSpawnFailed] on the error channel. Same 64-bit
  /// backing as [recovered].
  final int spawnFailed;

  /// Construct a snapshot. Intended for the wrapper-layer conversion
  /// boundary and for test fixtures.
  const NtsDnsPoolStats({
    required this.inFlight,
    required this.highWaterMark,
    required this.recovered,
    required this.refused,
    required this.spawnFailed,
  });

  @override
  int get hashCode =>
      Object.hash(inFlight, highWaterMark, recovered, refused, spawnFailed);

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is NtsDnsPoolStats &&
          inFlight == other.inFlight &&
          highWaterMark == other.highWaterMark &&
          recovered == other.recovered &&
          refused == other.refused &&
          spawnFailed == other.spawnFailed);

  @override
  String toString() =>
      'NtsDnsPoolStats(inFlight: $inFlight, highWaterMark: $highWaterMark, '
      'recovered: $recovered, refused: $refused, spawnFailed: $spawnFailed)';
}
