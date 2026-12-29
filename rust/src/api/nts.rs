//! NTS public API surface (RFC 8915).
//!
//! Two top-level convenience functions exercise the protocol across the
//! FRB v2 worker pool:
//!
//! - `nts_query` (`ntsQuery` on the Dart side) runs a full
//!   Authenticated NTPv4 exchange and returns a `NtsTimeSample`. It
//!   performs an NTS-KE handshake on demand if no cached session
//!   exists or the cookie pool is exhausted.
//! - `nts_warm_cookies` (`ntsWarmCookies` on the Dart side) forces a
//!   fresh NTS-KE handshake and ingests the delivered cookie pool
//!   without sending any NTP traffic.
//!
//! Neither function is `#[frb(sync)]` — `sync` is reserved for
//! atomic reads, constructors, and cache mutators — so neither can
//! jank the UI isolate. Each call does, however, occupy one FRB
//! worker-pool thread for its full blocking duration (up to
//! `timeout_ms`). The default pool holds one thread per logical CPU,
//! so distinct-host fan-out wide enough to fill the pool delays
//! other bridge calls until a worker frees; same-host storms are
//! collapsed onto one handshake by the per-key singleflight in
//! `SessionTable::checkout`. The caller-facing guideline for
//! bounding distinct-host fan-out lives on the public Dart wrappers
//! (`lib/src/api/nts.dart`, `ntsQuery`'s dartdoc).
//!
//! Both convenience functions delegate to a process-wide default
//! `NtsClient` via a private `default_nts_client()` accessor; callers
//! that need scoped session ownership construct their own `NtsClient`
//! and call its `query` / `warm_cookies` methods directly. The
//! `NtsClient` handle additionally exposes a synchronous default
//! constructor (`NtsClient()` on the Dart side) plus synchronous
//! `invalidate(spec)` / `clear()` cache mutators marked
//! `#[flutter_rust_bridge::frb(sync)]` so callers can drop sessions
//! without paying an isolate-hop round-trip. Each `NtsClient` owns
//! one private `SessionTable` — a `Mutex<HashMap<SessionKey, Session>>`
//! keyed by `(host:port, verification_time)` — and that table is the
//! only persistent NTS-protocol state the bridge maintains. Two
//! `NtsClient` instances never share table state with each other or
//! with the process-wide default. The table is bounded: at most
//! `SESSION_TABLE_CAP` (64) entries across all hosts and policies,
//! evicted least-recently-used, and each entry dropped once idle for
//! `SESSION_TABLE_IDLE_TTL` (24 hours), so a long-lived process that
//! rotates through many servers or advancing `AtLeast` floors stays
//! memory-bounded. `invalidate` (which removes all policy entries for
//! a host) and `clear` remain the eager controls.
//!
//! `nts_dns_pool_stats` (`ntsDnsPoolStats` on the Dart side) is also
//! exposed from this module as a synchronous diagnostic snapshot of
//! the bounded DNS resolver counters in `crate::nts::dns`; it is
//! orthogonal to the per-host session table that `NtsClient` owns
//! and is unaffected by the per-client refactor.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use rustls::pki_types::{ServerName, UnixTime};
use zeroize::Zeroizing;

use crate::nts::aead::{AeadError, AeadKey};
use crate::nts::boottime::{
    generation, suspended_in_flight, AwakeInstant, BootInstant, ClockFault, SequentialReader,
    SharedHistory,
};
use crate::nts::cookies::CookieJar;
use crate::nts::dns::{
    resolve_with_global, system_lookup, DEFAULT_MAX_INFLIGHT_DNS_LOOKUPS, SPAWN_FAILED_PREFIX,
};
use crate::nts::hybrid_verifier::VerificationTimePolicy;
#[cfg(test)]
use crate::nts::ke::OFFERED_AEAD_IDS;
use crate::nts::ke::{
    perform_handshake, BundledFloorVerifier, KeCryptoPolicy, KeError, KeFailure, KeOutcome,
    KePhaseTimings, KeRequest, KeTimeoutPhase, KeTrustMode, PeerChain, PhaseReporter,
};
use crate::nts::ntp::{build_client_request, parse_server_response, ClientRequest, NtpError};

/// IANA-assigned NTS-KE port (RFC 8915 §4 / §7.1).
pub const DEFAULT_KE_PORT: u16 = 4460;

/// Default UDP/TLS timeout when the caller passes 0.
const DEFAULT_TIMEOUT_MS: u32 = 5_000;

/// Per-packet Unique Identifier length (RFC 8915 §5.3 recommends 32).
const UID_LEN: usize = 32;

/// Request one fresh cookie back per query so the pool stays topped off.
const PLACEHOLDERS_PER_QUERY: usize = 1;

/// Difference between the NTP epoch (1900-01-01) and the Unix epoch (1970-01-01).
const NTP_TO_UNIX_EPOCH_SECS: u64 = 2_208_988_800;

/// Defensive ceiling for a caller-supplied [`VerificationTime`] instant
/// (epoch milliseconds), set to `9999-12-31T23:59:59Z`. Any plausible
/// clock-skew override or lower-bound floor lands far below this; values
/// above it cannot denote a real instant and are rejected before reaching
/// the `UnixTime` conversion in `validate_verification_time`, keeping the
/// security-relevant time path away from implausible inputs.
const MAX_VERIFICATION_TIME_MS: i64 = 253_402_300_799_000;

/// Address of an NTS-KE endpoint.
#[derive(Debug, Clone)]
pub struct NtsServerSpec {
    /// Hostname for TLS SNI and certificate validation.
    pub host: String,
    /// TCP port; pass `4460` (the IANA-assigned NTS-KE default,
    /// RFC 8915 §4 / §7.1) unless the deployment overrides it.
    pub port: u16,
}

/// Phase of an `nts_query` (Dart: `ntsQuery`) or `nts_warm_cookies`
/// (Dart: `ntsWarmCookies`) call whose wall-clock budget elapsed.
///
/// Carried as the payload of [`NtsError`]'s `Timeout` variant so
/// callers can attribute a failure to a specific pre-NTP step
/// instead of inspecting free-form diagnostic strings. The
/// Rust-side KE-pipeline taxonomy (`KeTimeoutPhase`, internal to
/// the crate) maps onto this enum via `From`; the `Ntp` variant
/// is added at this layer for the UDP send/recv phase, and the
/// three `Dns*` variants distinguish saturation (cap full) from
/// spawn refusal (OS would not create the worker) from timeout
/// (resolver slow). See `ARCHITECTURE.md`'s "Phase
/// attribution and timings" section for the full diagnostic
/// shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeoutPhase {
    /// Bounded DNS resolver pool was already at capacity when the call
    /// arrived, so admission was refused without spawning a worker.
    /// Distinct from `DnsTimeout`: raising
    /// `dns_concurrency_cap` or waiting for the in-flight pool to
    /// drain is the appropriate remediation, not lengthening
    /// `timeout_ms`.
    DnsSaturation,
    /// A pool slot was granted, but the OS refused to create the
    /// resolver worker thread (`EAGAIN` / `ENOMEM`). Distinct from
    /// `DnsSaturation`: the cap was *not* the limiting factor, so
    /// raising `dns_concurrency_cap` would make matters worse. The
    /// process is at a thread or memory ceiling — reducing concurrent
    /// load elsewhere, or raising the process thread limit, are the
    /// appropriate remediations. Counted by
    /// [`NtsDnsPoolStats::spawn_failed`] (Dart:
    /// `NtsDnsPoolStats.spawnFailed`).
    DnsSpawnFailed,
    /// DNS resolution exceeded the remaining budget. Since 13.0, time
    /// spent starting the resolver worker reduces the time left to wait
    /// for its result. Earlier releases used the budget measured before
    /// startup.
    ///
    /// Lengthening `timeout_ms` *or* swapping in a faster recursive
    /// resolver are the appropriate remediations; raising the
    /// concurrency cap would only allow more threads to wedge in the
    /// same lookup.
    DnsTimeout,
    /// Per-address `TcpStream::connect_timeout` budget elapsed before
    /// any KE-host candidate accepted, or the global deadline expired
    /// before the connect loop could try the next address.
    Connect,
    /// TLS handshake / initial NTS-KE request write tripped the
    /// deadline. In TLS 1.3 the first write is what completes the
    /// ClientHello/ServerHello/Finished round-trip. Since 13.0, the client
    /// sets the socket timeout to the remaining call budget before each
    /// read, write and flush. Earlier releases could exceed the deadline
    /// within a single TLS stream call if a message arrived in fragments.
    Tls,
    /// Read of the NTS-KE response records exceeded the remaining
    /// budget — the server completed TLS but is now drip-feeding (or
    /// has stalled completely on) the record exchange. Also reported to
    /// a caller whose own handshake finished at or after its deadline:
    /// a late success is a timeout for that caller only, and callers
    /// sharing the handshake keep their own deadlines. New in 13.0;
    /// earlier releases could return such a late success.
    KeRecordIo,
    /// AEAD-NTPv4 UDP `send` / `recv` exceeded the remaining budget.
    /// Either the destination is unreachable or the wire round-trip
    /// time was too long for the configured budget. Also reported for
    /// a reply received at or after the deadline: a late reply is a
    /// timeout, not a sample. New in 13.0; earlier releases could
    /// return such a late sample.
    Ntp,
    /// The shared bridge worker queue consumed the call's budget before admission.
    BridgeSaturation,
}

impl From<KeTimeoutPhase> for TimeoutPhase {
    fn from(p: KeTimeoutPhase) -> Self {
        match p {
            KeTimeoutPhase::DnsSaturation => Self::DnsSaturation,
            KeTimeoutPhase::DnsSpawnFailed => Self::DnsSpawnFailed,
            KeTimeoutPhase::DnsTimeout => Self::DnsTimeout,
            KeTimeoutPhase::Connect => Self::Connect,
            KeTimeoutPhase::Tls => Self::Tls,
            KeTimeoutPhase::KeRecordIo => Self::KeRecordIo,
        }
    }
}

/// Microsecond-resolution wall-clock breakdown of a successful
/// `nts_query` (Dart: `ntsQuery`) or `nts_warm_cookies`
/// (Dart: `ntsWarmCookies`) call, surfaced on the `phase_timings`
/// field of [`NtsTimeSample`] / [`NtsWarmCookiesOutcome`] (Dart:
/// `phaseTimings`).
///
/// Field semantics match the internal `KePhaseTimings` for the
/// four KE-pipeline phases. The UDP send/recv phase has no field
/// of its own; `round_trip_micros` (Dart: `roundTripMicros`) on
/// [`NtsTimeSample`] already covers it (kept for
/// backward-compatibility on the Dart side and to avoid
/// publishing the same fact in two fields). Callers who want a
/// "preNtp" wall-clock view can sum
/// `dns_micros + connect_micros + tls_handshake_micros +
/// ke_record_io_micros`; the per-call total wall-clock is that sum
/// plus `round_trip_micros`.
///
/// Phases that did not run are reported as `0` rather than absent —
/// e.g. on a cache-hit query (no KE handshake), `connect_micros`,
/// `tls_handshake_micros`, and `ke_record_io_micros` are all `0` and
/// `dns_micros` reflects only the UDP-path lookup of the NTPv4 host.
/// That lookup runs only when the KE response named an NTPv4 server
/// (RFC 8915 §4.1.7); otherwise the UDP leg sends to the address the
/// KE connection reached, and it contributes `0`. On a fresh-session
/// query both lookups can run; their costs are summed into a single
/// `dns_micros` value so callers do not have to reason about which
/// path contributed.
#[derive(Debug, Clone, Copy, Default)]
pub struct PhaseTimings {
    /// Sum of wall-clock microseconds spent in the bounded DNS
    /// resolver across both the KE-host lookup (when a handshake
    /// runs) and the NTPv4-host lookup (when the KE response named an
    /// NTPv4 server). Combined into a single
    /// field because callers diagnosing slow DNS care about the
    /// host-level cost regardless of which leg consumed it. See
    /// `ARCHITECTURE.md`'s "Timeout budget and bounded DNS"
    /// section for the resolver semantics.
    pub dns_micros: i64,
    /// Wall-clock microseconds spent in the per-address
    /// `TcpStream::connect_timeout` loop during the KE handshake.
    /// `0` on cache-hit queries.
    pub connect_micros: i64,
    /// Wall-clock microseconds spent on the rustls
    /// `Stream::write_all` + `flush` window during the KE handshake.
    /// In TLS 1.3 this includes the ClientHello/ServerHello/Finished
    /// round-trip plus the initial NTS-KE request write. `0` on
    /// cache-hit queries.
    pub tls_handshake_micros: i64,
    /// Wall-clock microseconds spent in the chunked record-read loop
    /// reading the server's NTS-KE response. `0` on cache-hit queries.
    pub ke_record_io_micros: i64,
}

impl From<KePhaseTimings> for PhaseTimings {
    fn from(t: KePhaseTimings) -> Self {
        Self {
            dns_micros: t.dns_micros,
            connect_micros: t.connect_micros,
            tls_handshake_micros: t.tls_handshake_micros,
            ke_record_io_micros: t.ke_record_io_micros,
        }
    }
}

/// Successful authenticated NTPv4 sample.
///
/// This is the raw output of one protocol exchange, not a synchronized
/// clock. See `nts_query` (Dart: `ntsQuery`) for the recommended
/// burst-and-delay-compensation pattern callers should layer on top.
#[derive(Debug, Clone)]
pub struct NtsTimeSample {
    /// Server transmit time as microseconds since the Unix epoch, taken
    /// directly from the NTPv4 reply and read in the window from
    /// 1970-01-01 through 2106-02-07 06:28:16 UTC (exclusive), so a small
    /// seconds field denotes a date from 2036 onward, not 1900; dates
    /// outside the window alias into it, because the packet carries no
    /// era number (see the README's "NTP era and supported dates"). No
    /// correction for the one-way network delay between the server and
    /// this caller is applied; add half the network delay —
    /// `peer_delay_micros / 2` when the peer delay falls inside the
    /// selection window `(0, round_trip_micros]`, else
    /// `round_trip_micros / 2` — to estimate the server's clock at the
    /// moment the reply arrived. See
    /// `peer_delay_micros` for what the window admits.
    ///
    /// Changed in 13.0: a small seconds field used to be read as a date
    /// before 1970 and so produced a negative value; it now denotes a
    /// date from 2036 onward.
    pub utc_unix_micros: i64,
    /// Wall-clock microseconds elapsed between the AEAD-NTPv4 UDP
    /// `send` and the matching `recv`. This *is* the UDP-phase
    /// wall-clock cost — there is no separate `udp_send_recv_micros`
    /// in [`PhaseTimings`] because that would publish the same fact
    /// in two fields.
    pub round_trip_micros: i64,
    /// NTP stratum reported by the server (RFC 5905 §7.3).
    pub server_stratum: u8,
    /// AEAD algorithm IANA ID negotiated during NTS-KE.
    pub aead_id: u16,
    /// Number of fresh cookies recovered from the encrypted reply.
    pub fresh_cookies: u32,
    /// Microsecond-resolution wall-clock breakdown of the pre-NTP
    /// phases of this call. Combined with `round_trip_micros`
    /// (Dart: `roundTripMicros`) it accounts for the entire
    /// wall-clock cost of `nts_query` (Dart: `ntsQuery`).
    pub phase_timings: PhaseTimings,
    /// Trust-anchor backend that authenticated this query's TLS
    /// chain. On the fresh-KE path reflects the just-completed
    /// handshake's resolution; on the steady-state cached-session
    /// path reflects the *original* handshake's value (cached on
    /// the underlying `Session`), so callers always see a concrete
    /// per-query attribution rather than a placeholder for cached
    /// queries. New in 3.0.0; mirrors the per-query observable
    /// pattern established by `phase_timings`.
    pub trust_backend: TrustBackend,
    /// Strict sleep-aware reading taken immediately after the
    /// AEAD-NTPv4 UDP `recv` returned — the wire-level receipt
    /// instant of this sample, before any FFI-return, worker-thread
    /// handoff, or Dart event-loop latency is incurred.
    ///
    /// Since 10.0 this is a strict reading on the coordinate described
    /// by [`NtsClockDescriptor`], never the process-local fallback: a
    /// query whose receipt read faults fails with
    /// [`NtsError::ClockFault`] at [`ClockFaultStage::Receipt`] rather
    /// than returning a sample stamped on a different epoch.
    /// Subtracting it from a later strict reading taken under the same
    /// `recv_clock_generation` on the same `recv_clock_backend` yields
    /// the scheduling lag since receipt; that provenance comparison is
    /// the only valid way to age the stamp. Do not difference it
    /// against [`nts_boottime_micros`]: that export's fallback is
    /// sticky, so once it has latched the process-local timeline it
    /// stays there even after the native source recovers, while this
    /// stamp remains on the native coordinate. The epoch is arbitrary
    /// (per-boot): never persist this value and never compare it
    /// across boots, devices, or processes.
    pub recv_boottime_micros: i64,
    /// Live strict-clock generation `recv_boottime_micros` was read
    /// under (see [`NtsStrictClockReading::generation`]). A consumer
    /// attributes the stamp by comparing this with its own context's
    /// generation instead of judging the number's plausibility; a
    /// mismatch means the stamp is foreign and must not be aged. `0`
    /// never occurs on a sample produced by this crate — the live
    /// generation starts at `1` — so it is free for Dart-side fixtures
    /// to mean "no receipt stamp".
    pub recv_clock_generation: i64,
    /// Backend the receipt stamp was read from.
    pub recv_clock_backend: NtsClockBackend,
    /// True clock offset θ = ((T2−T1)+(T3−T4))/2 in microseconds
    /// (RFC 5905 §8), computed from the four on-wire timestamps:
    /// T1 client transmit, T2 server receive, T3 server transmit,
    /// T4 client receive. Positive means the server's clock is ahead
    /// of the local system clock. Unlike the `round_trip_micros / 2`
    /// approximation, θ cancels symmetric network delay *and*
    /// excludes server processing time.
    ///
    /// T1 and T4 are local system-clock readings, so θ is only
    /// meaningful if the system clock was not stepped between them.
    /// T1 is stamped immediately before the C2S AEAD seal that
    /// produces the request packet, after the UDP socket is bound and
    /// connected (see `peer_delay_micros`), so that window is the
    /// round trip plus the seal rather than the round trip plus the
    /// whole UDP setup interval.
    ///
    /// New in 7.1. Changed in 9.2: T1 was previously stamped ahead of
    /// the packet build *and* the bind, which biased θ upward by half
    /// the setup interval — measured at 1–9% of `round_trip_micros`
    /// against the bundled server catalog — even on a steady clock.
    /// Aligning the capture points removed that bias, so
    /// `offset_micros` reads slightly lower than on 9.1 and earlier
    /// for the same exchange. Changed in 13.0: all four timestamps are
    /// read in the same era window (see `utc_unix_micros`), so an
    /// exchange that straddles the 2036 seconds-field rollover on one
    /// clock no longer distorts the result by about 2^32 seconds.
    pub offset_micros: i64,
    /// Peer delay δ = (T4−T1)−(T3−T2) in microseconds (RFC 5905
    /// §8): the network round trip excluding the server's processing
    /// time between receive and transmit. A non-positive δ cannot be
    /// a real duration and so witnesses an implausible timestamp
    /// exchange — a local clock step between T1 and T4 is one cause,
    /// but so is a server clock stepped between T2 and T3, or server
    /// stamps that are simply inconsistent — and consumers should
    /// fall back to `round_trip_micros`.
    ///
    /// δ shares an anchor with `round_trip_micros`: T1 is stamped
    /// immediately before the request is built and sealed, and
    /// `round_trip_micros` starts at the `send` that follows, so the
    /// only work δ carries that the round trip does not is that
    /// request build — serialising the header, the unique identifier,
    /// the cookie and its placeholders, then sealing them under the
    /// C2S key into the authenticator — plus the socket write-timeout
    /// re-arm that bounds the `send` against the call's remaining
    /// budget. Neither blocks on I/O — the build and seal are
    /// memcpy-scale over a packet of a few hundred bytes, the re-arm a
    /// single non-blocking syscall — though the seal's cost tracks the
    /// negotiated AEAD algorithm and the host CPU, so this crate
    /// cannot quote a figure that holds across targets. δ can
    /// therefore sit above `round_trip_micros` when the server's
    /// T3−T2 is smaller still, and the two are read off different
    /// clocks (T1/T4 wall-clock, the round trip monotonic) so a slew
    /// mid-exchange separates them too. Scheduling separates them as
    /// well: the worker can be preempted between T1 and the send, and
    /// δ carries that loss where the round trip does not, so a loaded
    /// host can push δ above `round_trip_micros` by however long it
    /// spent on the run queue.
    ///
    /// Any interval between T1 and the send biases `offset_micros`
    /// too, and in the same direction the pre-9.2 setup interval did:
    /// an interval `p` lands inside T2−T1 with nothing offsetting it
    /// in T3−T4, so it adds `p` to δ and `p/2` to θ. The
    /// `(0, round_trip_micros]` window applied by `nts_get_time`
    /// (Dart: `ntsGetTime`) admits δ on healthy samples under
    /// ordinary scheduling, and selects the `round_trip_micros`
    /// fallback both for the implausible exchanges the lower bound
    /// catches and for healthy ones that lost the pre-send interval
    /// to preemption. The latter is not a wasted rejection: the
    /// fallback keeps `p` out of the delay a caller compensates by.
    /// It does not repair θ, which carries the `p/2` either way — the
    /// window is a delay-selection policy, not a screen on
    /// `offset_micros`. Consumers applying their own upper bound
    /// should size the additive allowance over `round_trip_micros`
    /// from measurement on their own targets, covering the request
    /// build and seal, the re-arm and the clock-source difference,
    /// plus whatever scheduling headroom their host warrants; a
    /// ratio-derived ceiling is not needed, and neither is an
    /// allowance sized from `phase_timings.dns_micros` (Dart:
    /// `phaseTimings.dnsMicros`), since no DNS lookup falls between
    /// T1 and the send.
    ///
    /// New in 7.1. Changed in 9.2: T1 was previously stamped before
    /// the bind, so δ carried the bind and the NTPv4-host DNS lookup
    /// and ran 1–9% *above* `round_trip_micros` on every healthy
    /// sample, which made the window above select the fallback in
    /// practice. `peer_delay_micros` now reads lower than on 9.1 and
    /// earlier for the same exchange, and consumers that widened
    /// their own upper bound to accommodate the setup interval can
    /// tighten it. Changed in 13.0: all four timestamps are read in
    /// the same era window (see `utc_unix_micros`), so an exchange that
    /// straddles the 2036 seconds-field rollover on one clock no longer
    /// distorts the delay by about 2^32 seconds.
    pub peer_delay_micros: i64,
    /// Server-reported root delay in microseconds: total round-trip
    /// delay from the server to the reference clock (RFC 5905 §7.3,
    /// converted from the wire's *signed* 16.16 fixed-point seconds;
    /// a negative on-wire value clamps to `0` — see
    /// [`ntp_short_signed_to_micros`]). New in 7.1.
    pub root_delay_micros: i64,
    /// Server-reported root dispersion in microseconds: total
    /// dispersion accumulated from the server to the reference clock
    /// (RFC 5905 §7.3, converted from the wire's 16.16 fixed-point
    /// seconds). New in 7.1.
    pub root_dispersion_micros: i64,
    /// Server clock precision as reported in the reply header:
    /// log₂ seconds (RFC 5905 §7.3), e.g. `-20` ≈ 0.95 µs. Always
    /// negative in practice for real servers. New in 7.1.
    pub server_precision: i8,
    /// Non-fatal NTS-KE warning codes the server sent with the
    /// handshake that established this query's session (RFC 8915
    /// §4.1.4 record type 3), as raw `u16` values in the order
    /// received. Empty for every server observed in practice: the
    /// IANA NTS-KE warning registry has no assignments as of RFC
    /// 8915, so a non-empty list today means the peer sent a code
    /// this client cannot interpret.
    ///
    /// Deliberate deviation from RFC 8915 §4.1.4: the RFC requires
    /// clients to treat unrecognized warning codes as errors. This
    /// client instead logs them at `WARN` and surfaces the codes here
    /// without failing the handshake so callers can inspect or reject
    /// them per their own policy without breaking when servers adopt
    /// future IANA warning codes.
    ///
    /// A warning is a property of the *handshake*, not of this call,
    /// so — like `trust_backend` and unlike `phase_timings` — the
    /// value follows the original handshake across cached-session
    /// queries rather than resetting to empty. Every sample drawn
    /// from a session whose KE response carried warnings reports
    /// them, so a caller polling in steady state cannot miss them by
    /// having started after the cookie pool went warm. New in 9.0.
    pub ke_warnings: Vec<u16>,
    /// IANA TLS Supported Group ID negotiated for the NTS-KE TLS 1.3
    /// key exchange (for example `0x001d` = `X25519`, `0x0017` =
    /// `secp256r1`, `0x11ec` = `X25519MLKEM768`), or `None` when not
    /// reported (such as a fixture without TLS telemetry).
    ///
    /// Like `trust_backend` and `ke_warnings`, this describes the
    /// *handshake*, so steady-state cached-session queries report the
    /// original handshake's group rather than `None`. New in 12.0.
    pub tls_key_exchange_group: Option<u16>,
    /// IANA TLS Cipher Suite ID negotiated for the NTS-KE TLS 1.3
    /// handshake (for example `0x1301` = `TLS_AES_128_GCM_SHA256`,
    /// `0x1302` = `TLS_AES_256_GCM_SHA384`, `0x1303` =
    /// `TLS_CHACHA20_POLY1305_SHA256`), or `None` when not reported.
    ///
    /// Like `trust_backend` and `ke_warnings`, this follows the
    /// original handshake across cached-session queries. New in 12.0.
    pub tls_cipher_suite: Option<u16>,
}

/// Successful outcome of `nts_warm_cookies` (Dart: `ntsWarmCookies`).
///
/// Replaces the prior bare `u32` return so the same phase-attribution
/// view available on [`NtsTimeSample`] is also available for the
/// handshake-only path callers use to refill an empty cookie pool.
#[derive(Debug, Clone)]
pub struct NtsWarmCookiesOutcome {
    /// Number of fresh cookies the server delivered with the KE response.
    pub fresh_cookies: u32,
    /// Microsecond-resolution wall-clock breakdown of the handshake
    /// that produced the cookies. The UDP NTP exchange is not part
    /// of this call, so `dns_micros` (Dart: `dnsMicros`) reflects
    /// only the KE-host lookup.
    pub phase_timings: PhaseTimings,
    /// Trust-anchor backend that authenticated this handshake's TLS
    /// chain. `nts_warm_cookies` always runs a fresh KE handshake
    /// (no cached-session short-circuit), so the value is always
    /// the just-completed handshake's resolution. New in 3.0.0.
    pub trust_backend: TrustBackend,
    /// Non-fatal NTS-KE warning codes the server sent with this
    /// handshake (RFC 8915 §4.1.4 record type 3), as raw `u16`
    /// values in the order received. Empty for every server observed
    /// in practice — the IANA registry has no assignments as of RFC
    /// 8915 — so a non-empty list means the peer sent a code this
    /// client cannot interpret.
    ///
    /// Deliberate deviation from RFC 8915 §4.1.4: the RFC requires
    /// clients to treat unrecognized warning codes as errors, whereas
    /// this client logs them at `WARN` and surfaces them here without
    /// failing the handshake.
    ///
    /// Unlike [`NtsTimeSample::ke_warnings`] there is no cached-path
    /// nuance to state: this call always performs a fresh handshake,
    /// so the codes are always that handshake's own. A singleflight
    /// *waiter* that collapsed onto a concurrent leader reports the
    /// leader's codes, matching how `fresh_cookies` and
    /// `trust_backend` already cross that boundary. New in 9.0.
    pub ke_warnings: Vec<u16>,
    /// IANA TLS Supported Group ID negotiated for this handshake's
    /// TLS 1.3 key exchange (for example `0x001d` = `X25519`, `0x11ec`
    /// = `X25519MLKEM768`), or `None` when not reported. A singleflight
    /// waiter reports the leader's value, matching `trust_backend` and
    /// `ke_warnings`. New in 12.0.
    pub tls_key_exchange_group: Option<u16>,
    /// IANA TLS Cipher Suite ID negotiated for this handshake's TLS 1.3
    /// connection (for example `0x1301` = `TLS_AES_128_GCM_SHA256`,
    /// `0x1302` = `TLS_AES_256_GCM_SHA384`, `0x1303` =
    /// `TLS_CHACHA20_POLY1305_SHA256`), or `None` when not reported. A
    /// singleflight waiter reports the leader's value. New in 12.0.
    pub tls_cipher_suite: Option<u16>,
}

/// Snapshot of the bounded DNS resolver pool counters.
///
/// All counters are process-wide and include workers spawned by every
/// concurrent caller, including those that passed a different
/// `dns_concurrency_cap` (the underlying pool is shared by design — see
/// the `nts::dns` module docs for the global-counter rationale). The
/// snapshot is racy by construction: each counter is read with an
/// independent atomic `Relaxed` load, so combinations across counters
/// can be slightly stale — e.g. `in_flight` lagging `recovered` by one
/// bump, or `in_flight > high_water_mark` for the few-nanosecond
/// window between a worker's admission (the compare-and-swap that
/// increments `in_flight`) and the subsequent `fetch_max` on
/// `high_water_mark` in `try_acquire_slot`. A refused attempt never
/// increments `in_flight`, so it cannot occupy a slot another caller
/// could have used. The actual guarantee is per-counter
/// monotonicity in each counter's natural direction (cumulative
/// counters and `high_water_mark` never decrease across consecutive
/// snapshots; every loaded value is one the counter actually held at
/// some real moment), not a cross-counter invariant within a single
/// snapshot. The snapshot does not reset cumulative counters; callers
/// that want windowed measurements snapshot at `t0` and `t1` and
/// subtract.
///
/// Operators can use the five counters to distinguish four failure
/// modes that all collapse onto `NtsError::Timeout` in the hot-path
/// error contract:
///
/// - **Healthy resolver, occasional bursts** — `in_flight` oscillates
///   below the cap, `high_water_mark` plateaus a few steps above
///   steady state, `recovered` climbs in lockstep with traffic,
///   `refused` stays flat.
/// - **Cap-bound deployment** — `refused` is climbing; raising the
///   `dns_concurrency_cap` argument on `nts_query` /
///   `nts_warm_cookies` would lower the timeout error rate.
/// - **libc-level resolver wedge** — `in_flight` is pinned at the
///   cap, `recovered` is flat, `refused` is climbing. The system
///   resolver is not making progress; raising the cap would only push
///   more threads into the same wedge.
/// - **Thread or memory ceiling** — `spawn_failed` is climbing while
///   `refused` stays flat: admission succeeded but the OS refused the
///   worker thread. The cap was not the binding constraint, so raising
///   it would make matters worse; shed concurrent load elsewhere
///   instead.
#[derive(Debug, Clone)]
pub struct NtsDnsPoolStats {
    /// Live count of resolver workers currently pinned in the system
    /// resolver. The next admission decision will compare its `cap`
    /// argument against this number.
    pub in_flight: u32,
    /// Largest value `in_flight` has reached since process start, as
    /// published by the `fetch_max` in `try_acquire_slot` after each
    /// successful admission. Non-decreasing across consecutive
    /// snapshots, but **not** a cross-counter invariant within a
    /// single snapshot: see the struct-level note on the transient
    /// window where `in_flight > high_water_mark` between a worker's
    /// admission increment and the subsequent `fetch_max`.
    pub high_water_mark: u32,
    /// Cumulative count of detached workers that have completed and
    /// released their slot since process start. 64-bit because the
    /// counter grows monotonically over a process lifetime and a
    /// 32-bit wraparound would be visible on long-running CLI / server
    /// builds with a saturated resolver.
    ///
    /// Declared `i64` (not `u64`) so FRB maps it to `PlatformInt64` —
    /// a plain Dart `int` on all supported non-web targets — instead
    /// of `BigInt`; same rationale as [`nts_boottime_micros`]. The
    /// backing store is an `AtomicU64`, so the projection is
    /// range-narrowing and saturates at `i64::MAX`; see
    /// [`counter_to_i64`]. The clamp is unreachable in practice,
    /// since reaching it needs 2^63 completed lookups.
    pub recovered: i64,
    /// Cumulative count of admission attempts that were refused
    /// because the cap was reached since process start. The expected
    /// delta when the resolver is healthy is zero. `i64` for the same
    /// binding reason as [`Self::recovered`].
    pub refused: i64,
    /// Cumulative count of admitted lookups the OS then refused to
    /// spawn a worker thread for (`EAGAIN` / `ENOMEM`) since process
    /// start. Disjoint from [`Self::refused`], and the actionable
    /// distinction between them: `refused` climbing means the cap is
    /// the binding constraint and raising `dns_concurrency_cap` would
    /// help, whereas this counter climbing means the process is at a
    /// thread or memory ceiling and raising the cap would make it
    /// worse. Not counted in [`Self::recovered`] either, since no
    /// worker ran. Pairs with [`TimeoutPhase::DnsSpawnFailed`] (Dart:
    /// `TimeoutPhase.dnsSpawnFailed`) on the error channel. `i64` for
    /// the same binding reason as [`Self::recovered`].
    pub spawn_failed: i64,
}

/// Snapshot the bounded DNS resolver pool counters. Reads five atomics
/// with `Relaxed` ordering; the snapshot is intended for
/// human / dashboard consumption, not for synchronisation. See
/// [`NtsDnsPoolStats`] for the diagnostic signatures and
/// `ARCHITECTURE.md`'s "Timeout budget and bounded DNS" section for
/// the operational shape.
///
/// Marked `#[frb(sync)]` so reading five atomics does not pay the
/// future-marshalling overhead a default FRB binding would impose;
/// the function is cheap enough to call from a UI poll loop without
/// thinking about isolate hops.
#[flutter_rust_bridge::frb(sync)]
pub fn nts_dns_pool_stats() -> NtsDnsPoolStats {
    let snap = crate::nts::dns::pool_snapshot();
    NtsDnsPoolStats {
        in_flight: snap.in_flight as u32,
        high_water_mark: snap.high_water_mark as u32,
        recovered: counter_to_i64(snap.recovered),
        refused: counter_to_i64(snap.refused),
        spawn_failed: counter_to_i64(snap.spawn_failed),
    }
}

/// Project a `u64` cumulative counter onto the `i64` the bridge-facing
/// diagnostic structs publish.
///
/// The counters are backed by `AtomicU64`, but the FFI structs declare
/// `i64` so FRB binds them as `PlatformInt64` — a plain Dart `int` —
/// rather than `BigInt`. That makes the projection range-narrowing, so
/// the overflow policy is explicit: **saturate at [`i64::MAX`]**.
/// A plain `as` cast would wrap to a negative value and break the
/// per-counter monotonicity these snapshots promise; clamping keeps
/// the sequence non-decreasing, which is the property dashboards
/// actually consume.
///
/// The clamp is unreachable in practice — each counter advances at most
/// once per recorded diagnostic event (a DNS pool event, a
/// default-singleton session checkout or warm-cookies result including
/// cache hits and waiters, or an Android hybrid-fallback chain
/// acceptance), so reaching 2^63 would take longer than any process
/// lifetime — but a saturating floor is cheaper than reasoning about
/// that bound at each call site.
fn counter_to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// Snapshot the process-global trust-anchor diagnostic state.
///
/// Returns seven observables that callers cannot recover from a
/// per-query [`NtsTimeSample`] alone:
///
/// 1. `default_client_backend` — resolved session trust backend most
///    recently recorded by a *default singleton* [`NtsClient`] session
///    checkout (session acquisition in [`nts_query`], including cache
///    hits) or warm-cookies result (via [`nts_warm_cookies`], including
///    singleflight waiters). Checkout finishes before the UDP NTP
///    exchange, so a query that later fails in NTP still updates this
///    marker (and its counter below); these are recorded backend events,
///    not successful-query counts. `None` until the first default-singleton
///    session checkout or warm-cookies result completes (process just
///    started, or all calls so far went through caller-minted clients or
///    failed before checkout / warm succeeded). This is an
///    overwrite-on-store event marker, not a steady-state signal: callers
///    that want trend visibility should read the four counters in (2)–(5)
///    instead, since a transient `WebpkiRoots`-backed event will latch
///    this field until a different backend is recorded. Custom-client
///    callers should read the per-handshake `trust_backend` field on
///    [`NtsTimeSample`] / [`NtsWarmCookiesOutcome`] for accurate
///    per-client attribution instead.
/// 2. `default_backend_platform_count` — cumulative count of recorded
///    default-singleton backend events (completed session checkouts
///    before NTP, including cache hits, plus warm-cookies results,
///    including waiters) whose resolved session backend was
///    [`TrustBackend::Platform`]; failed KE attempts do not increment it,
///    and queries that fail after checkout still do.
/// 3. `default_backend_hybrid_count` — cumulative count of recorded
///    default-singleton backend events (same accounting as
///    `default_backend_platform_count`) whose resolved session backend was
///    [`TrustBackend::PlatformWithHybridFallback`]. Always zero on
///    non-Android platforms (the per-chain `HybridVerifier` fallback path
///    only exists on Android; build-time fallback to
///    [`TrustBackend::WebpkiRoots`] exists on all platforms).
/// 4. `default_backend_webpki_count` — cumulative count of recorded
///    default-singleton backend events (same accounting as
///    `default_backend_platform_count`) whose resolved session backend was
///    [`TrustBackend::WebpkiRoots`].
/// 5. `default_backend_custom_count` — cumulative count of recorded
///    default-singleton backend events (same accounting as
///    `default_backend_platform_count`) whose resolved session backend was
///    [`TrustBackend::Custom`]. The default singleton is constructed with
///    [`TrustMode::PlatformWithFallback`] and never resolves to `Custom`,
///    so in practice this stays zero; it completes the per-backend
///    partition for symmetry.
/// 6. `android_platform_init_succeeded` — `true` iff
///    `com.nllewellyn.nts.PlatformInit.nativeInit` reported success
///    at least once. `false` on every other platform. A `false` value
///    on Android means the platform verifier is unavailable:
///    [`TrustMode::PlatformWithFallback`] falls back to `webpki-roots`,
///    [`TrustMode::PlatformOnly`] fails with
///    [`NtsError::TrustBackendUnavailable`], and
///    [`TrustMode::BundledOnly`] / [`TrustMode::Custom`] are unaffected.
/// 7. `android_hybrid_fallback_count` — cumulative count of TLS
///    chains the Android `HybridVerifier` has accepted via the
///    `webpki-roots` fallback path. Always zero on non-Android
///    platforms. The curated fallback-eligible failure shapes are
///    documented on the `HybridVerifier` Rust source.
///
/// Reads seven atomics with `Relaxed` ordering. The snapshot is
/// intended for human / dashboard consumption, not for cross-thread
/// synchronisation; per-counter monotonicity holds, but cross-counter
/// invariants within a single snapshot do not — e.g. the sum of the
/// four `default_backend_*_count` fields can be observed to lag the
/// `default_client_backend` pointer by a single store-pair across
/// concurrent snapshots.
///
/// Marked `#[frb(sync)]` for the same reason as
/// [`nts_dns_pool_stats`]: the underlying state read is cheap enough
/// that paying isolate-hop overhead would dominate the call.
#[flutter_rust_bridge::frb(sync)]
pub fn nts_trust_status() -> NtsTrustStatus {
    let snap = crate::nts::trust_state::TRUST_STATE.snapshot();
    NtsTrustStatus {
        default_client_backend: snap.default_backend.map(TrustBackend::from),
        default_backend_platform_count: counter_to_i64(snap.default_backend_platform_count),
        default_backend_hybrid_count: counter_to_i64(snap.default_backend_hybrid_count),
        default_backend_webpki_count: counter_to_i64(snap.default_backend_webpki_count),
        default_backend_custom_count: counter_to_i64(snap.default_backend_custom_count),
        android_platform_init_succeeded: snap.android_platform_init_succeeded,
        android_hybrid_fallback_count: counter_to_i64(snap.android_hybrid_fallback_count),
    }
}

/// Sleep-aware monotonic clock reading in microseconds
/// (`ntsBoottimeMicros` on the Dart side).
///
/// Reads a suspend-inclusive monotonic source: `CLOCK_BOOTTIME` on
/// Android/Linux, `mach_continuous_time` (scaled by the cached
/// timebase) on iOS/macOS, `QueryInterruptTimePrecise` on Windows.
/// Unlike Dart's `Stopwatch` (CLOCK_MONOTONIC / mach_absolute_time),
/// the value keeps counting while the device is in deep sleep, so
/// projections and timeout budgets anchored to it remain correct
/// across suspend/resume cycles.
///
/// The epoch is arbitrary (per-boot); only differences between two
/// readings from the same process are meaningful.
///
/// **Legacy, best-effort, nonportable.** This is the pre-strict
/// contract kept for source compatibility: on targets outside the
/// five supported platforms, and on any native read or conversion
/// fault on a supported one, the value silently degrades to a plain
/// monotonic elapsed-since-process-anchor counter (suspend-frozen,
/// on a different epoch). A caller cannot tell the two apart from
/// the integer. Strict consumers use [`nts_strict_clock_read`], which
/// reports the fault on that call instead; no strict operation reads
/// this function.
///
/// Marked `#[frb(sync)]` for the same reason as
/// [`nts_dns_pool_stats`]: a single clock read is cheap enough that
/// paying isolate-hop overhead would dominate the call, and the Dart
/// wrapper reads it inside hot getters (`NtsSyncedTime.utcNow`).
///
/// Returns `i64` (not `u64`) so FRB maps it to `PlatformInt64`
/// (a plain `int` on all supported non-web targets) instead of
/// `BigInt`.
#[flutter_rust_bridge::frb(sync)]
pub fn nts_boottime_micros() -> i64 {
    crate::nts::boottime::boottime_micros()
}

/// Native suspend-inclusive clock source family, as reported on a
/// [`NtsStrictClockReading`] and in the [`NtsClockDescriptor`].
///
/// Identifies the backend a reading actually came from, not the
/// bridge's native/mock classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NtsClockBackend {
    /// `clock_gettime(CLOCK_BOOTTIME)` — Android, Linux.
    LinuxBoottime,
    /// `mach_continuous_time` scaled by `mach_timebase_info` — iOS,
    /// macOS.
    AppleContinuous,
    /// `QueryInterruptTimePrecise` — Windows.
    WindowsInterruptTime,
}

impl From<crate::nts::boottime::ClockBackend> for NtsClockBackend {
    fn from(b: crate::nts::boottime::ClockBackend) -> Self {
        use crate::nts::boottime::ClockBackend as B;
        match b {
            B::LinuxBoottime => Self::LinuxBoottime,
            B::AppleContinuous => Self::AppleContinuous,
            B::WindowsInterruptTime => Self::WindowsInterruptTime,
        }
    }
}

/// Why a strict clock call failed. Thrown from
/// [`nts_strict_clock_read`] and [`nts_clock_descriptor`], and carried
/// by [`NtsError::ClockFault`] when a query, warm-up or projection
/// observed one mid-operation.
///
/// Not every variant is reachable from every export:
///
/// - [`nts_clock_descriptor`] throws only [`Unsupported`], a
///   compile-time fact that does not touch the live generation.
/// - [`nts_strict_clock_read`] throws [`Unsupported`],
///   [`SyscallFailed`], [`TimebaseUnavailable`], [`InvalidRaw`],
///   [`ConversionOverflow`] and [`GenerationChanged`]. It is
///   stateless — each call is one raw read with no memory of the
///   previous one — so it never produces [`Regression`]; the Dart
///   `StrictClockContext` compares consecutive readings itself.
/// - [`Regression`] is produced by the crate-internal sequential
///   reader that a query, warm-up or projection binds for the whole
///   operation, and reaches Dart through [`NtsError::ClockFault`].
/// - [`SuspendedInFlight`] is produced only by the AEAD-NTPv4
///   round-trip bracket, also through [`NtsError::ClockFault`].
///
/// Every variant is reported on the call that observed it, and none
/// is accompanied by a substitute reading. A read that faults has
/// already advanced the live generation (see
/// [`NtsStrictClockReading::generation`]) — [`GenerationChanged`]
/// reports an advance that happened before or during the read and
/// does not advance it again — so contexts bound before the fault
/// fail closed on their next call. [`SuspendedInFlight`] does not
/// touch the generation at all: the clock was sound, the interval it
/// measured was not.
///
/// [`Unsupported`]: NtsClockFault::Unsupported
/// [`SyscallFailed`]: NtsClockFault::SyscallFailed
/// [`TimebaseUnavailable`]: NtsClockFault::TimebaseUnavailable
/// [`InvalidRaw`]: NtsClockFault::InvalidRaw
/// [`ConversionOverflow`]: NtsClockFault::ConversionOverflow
/// [`Regression`]: NtsClockFault::Regression
/// [`GenerationChanged`]: NtsClockFault::GenerationChanged
/// [`SuspendedInFlight`]: NtsClockFault::SuspendedInFlight
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NtsClockFault {
    /// The compile target has no supported suspend-inclusive source.
    /// Web and every platform outside the five documented ones.
    Unsupported,
    /// `clock_gettime(CLOCK_BOOTTIME)` returned non-zero; `errno` was
    /// read immediately afterwards.
    SyscallFailed { errno: i32 },
    /// `mach_timebase_info` returned a non-success `kern_return`, or
    /// a zero numerator / denominator. Not cached: the next read
    /// probes again.
    TimebaseUnavailable {
        kern_return: i32,
        numer: u32,
        denom: u32,
    },
    /// A raw native field was outside its documented domain.
    InvalidRaw,
    /// The checked scale or narrowing to `i64` microseconds failed.
    ConversionOverflow,
    /// A sequential reader observed a value strictly below its
    /// previous one. Not produced by [`nts_strict_clock_read`], which
    /// keeps no previous value; see the enum docs.
    Regression { previous: i64, observed: i64 },
    /// The live generation advanced while the read was in flight, so
    /// the sample cannot be stamped with the generation it was taken
    /// under.
    GenerationChanged { expected: i64, observed: i64 },
    /// The sleep-aware clock advanced materially more than the
    /// awake-only clock that measures the round trip across the
    /// AEAD-NTPv4 `send` / `recv` bracket: the process was suspended
    /// while the request was in flight. `round_trip_micros` is measured
    /// on that awake-only clock (`Instant`, except unbiased interrupt
    /// time on Windows, where `Instant` counts sleep) and would
    /// under-state the real round trip — making the
    /// sample look *better* to delay-based selection than it is — so
    /// the sample is rejected. `boottime_micros` is the sleep-aware
    /// span, `monotonic_micros` the span the round trip would have
    /// reported; the sample is rejected when the former exceeds the
    /// latter by strictly more than `SUSPEND_IN_FLIGHT_TOLERANCE_MICROS`
    /// (50 ms) — a difference of exactly the tolerance is accepted.
    /// Retry the query.
    SuspendedInFlight {
        boottime_micros: i64,
        monotonic_micros: i64,
    },
}

/// Slack allowed between the sleep-aware and monotonic spans of one UDP
/// round trip before the sample is rejected as
/// [`NtsClockFault::SuspendedInFlight`]. The two spans bracket the same
/// `send`/`recv` pair (the sleep-aware reads sit just outside the
/// monotonic ones), so on an awake system they differ only by the cost
/// of the reads themselves and any preemption that lands between the
/// paired reads — microseconds to a few milliseconds. A suspend is
/// tens of milliseconds at the very least. 50 ms therefore separates
/// the two populations with margin on both sides, and a doze shorter
/// than that under-states a round trip by less than the burst-selection
/// noise floor.
pub const SUSPEND_IN_FLIGHT_TOLERANCE_MICROS: i64 = 50_000;

/// Where in an operation a strict clock fault was observed. Carried by
/// [`NtsError::ClockFault`] so a caller can tell a failed budget anchor
/// from a failed receipt stamp without parsing text.
///
/// The first five stages are raised by this crate; `Await`, `Return`
/// and `Projection` are raised by the Dart strict context on its side
/// of the bridge and share this vocabulary so one error type covers
/// the whole operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClockFaultStage {
    /// Binding the operation's call-wide budget on entry (Rust), or
    /// admitting the call through the bridge gate (Dart).
    Admission,
    /// Inside the NTS-KE handshake's own deadline: DNS, connect, TLS
    /// or record I/O.
    Handshake,
    /// Session-table work: the singleflight budget or wait, the idle
    /// TTL check, the LRU prune, or the access-time refresh.
    Session,
    /// Arming the UDP setup or `send`/`recv` deadlines against the
    /// call-wide budget.
    Udp,
    /// Stamping the wire receipt, bracketing the round trip, deriving
    /// a pre-epoch stand-in for T1 or T4, or recording the replay-guard
    /// entry.
    Receipt,
    /// Dart: awaiting the bridge result under the strict budget.
    Await,
    /// Dart: attributing a returned sample to the strict context.
    Return,
    /// Dart: projecting a synced time from a strict anchor.
    Projection,
}

impl From<crate::nts::boottime::ClockFault> for NtsClockFault {
    fn from(f: crate::nts::boottime::ClockFault) -> Self {
        use crate::nts::boottime::ClockFault as F;
        match f {
            F::Unsupported => Self::Unsupported,
            F::SyscallFailed { errno } => Self::SyscallFailed { errno },
            F::TimebaseUnavailable {
                kern_return,
                numer,
                denom,
            } => Self::TimebaseUnavailable {
                kern_return,
                numer,
                denom,
            },
            F::InvalidRaw => Self::InvalidRaw,
            F::ConversionOverflow => Self::ConversionOverflow,
            F::Regression { previous, observed } => Self::Regression { previous, observed },
            F::GenerationChanged { expected, observed } => {
                Self::GenerationChanged { expected, observed }
            }
        }
    }
}

/// A successful strict clock reading (`ntsStrictClockRead` on the
/// Dart side).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtsStrictClockReading {
    /// Microseconds on the coordinate described by
    /// [`NtsClockDescriptor`]: arbitrary per-boot origin, floored to
    /// whole microseconds, range `0..=i64::MAX`. `0` is a valid
    /// reading.
    pub micros: i64,
    /// Source the raw sample came from.
    pub backend: NtsClockBackend,
    /// Live generation the reading was taken under. An in-process
    /// invalidation token: it advances on every strict fault and on
    /// [`nts_clock_invalidate`]. Two readings are only comparable when
    /// their generations are equal. It is **not** a boot or device
    /// identity — independently started processes on the same boot
    /// hold unrelated generations.
    pub generation: i64,
}

/// Versioned description of the strict clock coordinate on this
/// build (`ntsClockDescriptor` on the Dart side).
///
/// Two descriptors are compatible iff `backend`, `semantics_version`
/// and `conversion_version` are all equal. The package version is not
/// an input to that decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NtsClockDescriptor {
    /// Compile-time backend for this target.
    pub backend: NtsClockBackend,
    /// Coordinate semantics version: origin rule, unit, range and
    /// comparison rules. Currently `1`.
    pub semantics_version: u32,
    /// Raw-to-microsecond conversion rule version (flooring, scaling).
    /// Currently `1`.
    pub conversion_version: u32,
}

/// Strict sleep-aware clock read.
///
/// Returns a provenance-attributed reading or throws an
/// [`NtsClockFault`] **on this call**. Unlike [`nts_boottime_micros`]
/// it never substitutes a process-local `Instant` counter, never
/// clamps, and uses checked arithmetic for the native-unit conversion.
/// A source or conversion fault advances the live generation before it
/// is reported; `GenerationChanged` reports an advance that already
/// happened and does not advance it again.
///
/// `bound_generation` is the generation the caller is bound to, when
/// it has one. A bound call whose generation is no longer live throws
/// `GenerationChanged` **before touching the source**: the caller is
/// terminal, and a read whose fault advanced the generation again
/// would be reported in place of the mismatch and would retire every
/// context still live. The generation is checked after the read as
/// well, for an invalidation that raced it. An unbound call (`None`)
/// reads under whatever generation is live and stamps the reading
/// with it; the Dart strict context resolves this way and then binds
/// to the generation it was given.
///
/// Performs no I/O beyond the single clock read. Marked
/// `#[frb(sync)]` because the Dart strict context calls it from
/// synchronous hot getters.
#[flutter_rust_bridge::frb(sync)]
pub fn nts_strict_clock_read(
    bound_generation: Option<i64>,
) -> Result<NtsStrictClockReading, NtsClockFault> {
    let r = match bound_generation {
        Some(expected) => crate::nts::boottime::strict_read_bound(expected)?,
        None => crate::nts::boottime::strict_read()?,
    };
    Ok(NtsStrictClockReading {
        micros: r.micros,
        backend: r.backend.into(),
        generation: r.generation,
    })
}

/// Describe the strict clock coordinate for this build.
///
/// Throws [`NtsClockFault::Unsupported`] on targets without a
/// supported backend; a successful result is a compile-time fact and
/// does not prove that a read will succeed.
#[flutter_rust_bridge::frb(sync)]
pub fn nts_clock_descriptor() -> Result<NtsClockDescriptor, NtsClockFault> {
    let backend = crate::nts::boottime::platform_backend().ok_or(NtsClockFault::Unsupported)?;
    Ok(NtsClockDescriptor {
        backend: backend.into(),
        semantics_version: crate::nts::boottime::SEMANTICS_VERSION,
        conversion_version: crate::nts::boottime::CONVERSION_VERSION,
    })
}

/// Advance the strict clock's live generation and return the new
/// value.
///
/// Called by the Dart bridge lifecycle on disposal so every strict
/// context bound under the old generation fails closed on its next
/// read instead of continuing across a bridge reset. Cheap (one
/// atomic increment); never fails.
#[flutter_rust_bridge::frb(sync)]
pub fn nts_clock_invalidate() -> i64 {
    crate::nts::boottime::invalidate_generation()
}

/// Trust-anchor backend that authenticated a TLS chain, or that a
/// process-global resolution attempt landed on.
///
/// Carried per-handshake on [`NtsTimeSample`] / [`NtsWarmCookiesOutcome`]
/// and process-globally on [`NtsTrustStatus`]. See `ARCHITECTURE.md`'s
/// "Trust-anchor diagnostics" section for the operational shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrustBackend {
    /// OS trust store verified the chain (system roots plus any user
    /// or MDM-installed roots): Android's Conscrypt-backed
    /// `AndroidCertVerifier` on Android, and `rustls-platform-verifier`
    /// on iOS, macOS, Windows, and Linux. Source of truth for
    /// enterprise-managed devices and the only way to honour pinned
    /// corporate CAs.
    Platform,
    /// Android-only: the platform verifier ran first, but its result
    /// was overridden by the `webpki-roots` fallback inside
    /// `HybridVerifier` for one of the curated platform-failure shapes
    /// documented there (a non-timeout revocation check failure before
    /// the call deadline — e.g. cleartext CRL downloads blocked by
    /// `android:networkSecurityConfig`, an unreachable OCSP responder,
    /// or an endpoint-less system-rooted leaf — or a post-bootstrap
    /// JNI availability failure). A missing `AndroidCertVerifier`
    /// class or unavailable `AndroidCAStore` is caught during
    /// bootstrap and handled via the build-time path
    /// ([`TrustBackend::WebpkiRoots`] /
    /// [`NtsError::TrustBackendUnavailable`]) instead. Up to 13.x this
    /// mode retried every `Revoked` verdict. Indicates the platform
    /// verifier's view was rejected and the static bundle was
    /// authoritative for this chain.
    PlatformWithHybridFallback,
    /// [`TrustMode::BundledOnly`] was selected, or
    /// `build_with_native_verifier` failed at TLS-config construction
    /// time (or, on Android, the JNI bootstrap had not succeeded) under
    /// [`TrustMode::PlatformWithFallback`], so the static
    /// `webpki-roots` bundle authenticated the chain end-to-end. Loses
    /// visibility into MDM / user-installed roots; works against the
    /// major public NTS providers but not against corporate
    /// TLS-inspection appliances. See [`TrustMode::PlatformOnly`] for
    /// the opt-in that surfaces build-time platform-verifier
    /// unavailability as [`NtsError::TrustBackendUnavailable`] instead.
    WebpkiRoots,
    /// Caller-supplied custom root certificates authenticated this chain.
    Custom,
}

/// Caller-selected policy for which trust-anchor backend [`NtsClient`]
/// is willing to run against. Set immutably at client construction and
/// applied to every handshake the client initiates.
///
/// The default singleton client used by the top-level convenience
/// functions ([`nts_query`], [`nts_warm_cookies`]) is constructed with
/// [`TrustMode::PlatformWithFallback`] and never changes, so existing
/// callers see no behaviour change.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum TrustMode {
    /// Platform store is the primary source of truth; on
    /// `build_with_native_verifier` failure — or, starting in 12.0.0 on
    /// Android, when the JNI bootstrap has not succeeded — the client
    /// silently downgrades to the `webpki-roots` static bundle. Default
    /// mode for the top-level convenience functions and for
    /// [`NtsClient::new`].
    ///
    /// On Android this mode also retries a chain that the platform
    /// verifier rejected, in two cases:
    ///
    /// - A post-bootstrap JNI availability failure calling
    ///   `AndroidCertVerifier` (for example, R8 kept the class while
    ///   stripping `verifyCertificateChain`; a stripped class or
    ///   unavailable `AndroidCAStore` is caught at bootstrap and
    ///   handled via the build-time path above).
    /// - Since 14.0, the certificate chain was trusted by Android, no
    ///   revocation was observed, and the revocation check could not
    ///   obtain a valid CRL or OCSP answer before the call deadline
    ///   (for example, cleartext HTTP blocked by
    ///   `android:networkSecurityConfig`, an HTTP error, an
    ///   unreachable OCSP responder, or a system-rooted leaf with no
    ///   HTTP(S) CRL or OCSP endpoint).
    ///
    /// Confirmed revocation (listed in a verified CRL, reported
    /// revoked by OCSP, or carrying an invalid/stale stapled OCSP
    /// response) is always final (`NtsError::KeProtocol`). A
    /// revocation check that exceeds the call deadline is also final
    /// and surfaces as `NtsError::Timeout(TimeoutPhase::Tls)`. Earlier
    /// releases retried every `Revoked` verdict. The static bundle
    /// does not check revocation, so an attacker who can immediately
    /// break CRL or OCSP downloads without causing a timeout can still
    /// get a revoked certificate accepted under this mode.
    ///
    /// Active fail-closed revocation checking is Android-specific. On
    /// iOS/macOS (`Security.framework` default SSL policy without
    /// `SecPolicyCreateRevocation`), Windows (end-entity checks with
    /// `CERT_CHAIN_POLICY_IGNORE_ALL_REV_UNKNOWN_FLAGS`, soft-failing
    /// unknown/unreachable status), and Linux (`rustls-native-certs` +
    /// `WebPkiServerVerifier`, no CRL or OCSP checking), revoked
    /// certificates are not guaranteed to be rejected.
    PlatformWithFallback,
    /// Refuses every silent fallback to the `webpki-roots` static
    /// bundle. Use when a pinned corporate CA or an MDM-installed
    /// root is the load-bearing trust anchor and a silent downgrade
    /// to a static bundle would defeat the deployment's
    /// TLS-inspection posture.
    ///
    /// Two distinct surfaces are gated:
    ///
    /// 1. **Build-time** (3.0.0; extended in 12.0.0 on Android to also
    ///    cover failed JNI bootstrap when `PlatformInit.init` has not
    ///    succeeded — including a stripped `AndroidCertVerifier` class
    ///    or unavailable `AndroidCAStore`):
    ///    `build_with_native_verifier` failure or missing Android JNI
    ///    bootstrap surfaces as [`NtsError::TrustBackendUnavailable`]
    ///    rather than constructing a `webpki-roots` config.
    /// 2. **Per-chain** on Android (4.0.0, BREAKING): the
    ///    `HybridVerifier` no longer retries against `webpki-roots`
    ///    for either fallback-eligible shape (an unavailable
    ///    revocation check before the deadline, or a post-bootstrap
    ///    JNI availability failure). Both arms now propagate the
    ///    platform verifier's error verbatim. As a result, a
    ///    `PlatformOnly` Android caller will *never* observe
    ///    [`TrustBackend::PlatformWithHybridFallback`]; that backend
    ///    is reachable only via [`TrustMode::PlatformWithFallback`]
    ///    (the default).
    ///
    /// `PlatformOnly` prevents silent fallback to `webpki-roots` (and
    /// on Android fails closed when revocation cannot be checked), but
    /// does not guarantee rejecting revoked certificates on other
    /// platforms: iOS and macOS use Apple's default SSL policy without
    /// `SecPolicyCreateRevocation`, Windows soft-fails unknown
    /// revocation status via
    /// `CERT_CHAIN_POLICY_IGNORE_ALL_REV_UNKNOWN_FLAGS`, and Linux
    /// performs no CRL or OCSP checking.
    PlatformOnly,
    /// Webpki-roots static bundle only; no platform-store consultation
    /// and no revocation checking (neither CRL nor OCSP).
    BundledOnly,
    /// Caller-supplied custom root certificates in PEM or DER format;
    /// no revocation checking (neither CRL nor OCSP).
    Custom(Vec<u8>),
}

impl std::fmt::Debug for TrustMode {
    /// Manual `Debug` that redacts the `Custom` root bytes.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PlatformWithFallback => f.write_str("PlatformWithFallback"),
            Self::PlatformOnly => f.write_str("PlatformOnly"),
            Self::BundledOnly => f.write_str("BundledOnly"),
            Self::Custom(bytes) => {
                write!(f, "Custom(<REDACTED: {} bytes>)", bytes.len())
            }
        }
    }
}

impl From<TrustMode> for crate::nts::ke::KeTrustMode {
    fn from(m: TrustMode) -> Self {
        match m {
            TrustMode::PlatformWithFallback => Self::PlatformWithFallback,
            TrustMode::PlatformOnly => Self::PlatformOnly,
            TrustMode::BundledOnly => Self::BundledOnly,
            // One-time `Vec<u8>` → `CustomRootsBytes` conversion at the
            // public-API boundary.
            TrustMode::Custom(bytes) => Self::Custom(crate::nts::ke::CustomRootsBytes::new(bytes)),
        }
    }
}

/// Caller-selected cryptographic posture applied to every NTS-KE
/// handshake an [`NtsClient`] initiates. Set immutably at client
/// construction via [`NtsClient::with_policy`]; the default singleton
/// client and [`NtsClient::new`] / [`NtsClient::with_trust_mode`] use
/// [`CryptoPolicy::Standard`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CryptoPolicy {
    /// Default interoperability posture: prefers hybrid post-quantum
    /// `X25519MLKEM768` with classical fallback (`X25519`, `secp256r1`,
    /// `secp384r1`), admits all TLS 1.3 cipher suites, and offers
    /// 256-bit NTS AEADs ahead of the RFC 8915 128-bit baseline
    /// (`[17, 31, 15, 30]`).
    Standard,
    /// Fail-closed opt-in policy requiring ML-KEM key exchange
    /// (`X25519MLKEM768`, `SECP256R1MLKEM768`, `MLKEM1024`, `MLKEM768`;
    /// no classical fallback), 256-bit TLS 1.3 cipher suites
    /// (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`; no
    /// `TLS_AES_128_GCM_SHA256`), and 256-bit NTS AEADs (`[17, 31]`).
    /// Certificate signature verification continues to accept classical
    /// WebPKI schemes alongside `ML-DSA-{44,65,87}`.
    StrictPostQuantum,
}

impl From<CryptoPolicy> for KeCryptoPolicy {
    fn from(p: CryptoPolicy) -> Self {
        match p {
            CryptoPolicy::Standard => Self::Standard,
            CryptoPolicy::StrictPostQuantum => Self::StrictPostQuantum,
        }
    }
}

impl From<KeCryptoPolicy> for CryptoPolicy {
    fn from(p: KeCryptoPolicy) -> Self {
        match p {
            KeCryptoPolicy::Standard => Self::Standard,
            KeCryptoPolicy::StrictPostQuantum => Self::StrictPostQuantum,
        }
    }
}

/// Caller-selected timestamp policy for NTS-KE TLS server-certificate
/// validity-window (`notBefore`/`notAfter`) checks.
///
/// Passed as `Option<VerificationTime>` on [`nts_query`],
/// [`nts_warm_cookies`], [`NtsClient::query`], and
/// [`NtsClient::warm_cookies`]. `None` uses rustls's live system clock
/// unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VerificationTime {
    /// Replace rustls's live `now` unconditionally with the supplied
    /// epoch-milliseconds instant (cold-start clock-skew rescue).
    /// Sub-second milliseconds are truncated to whole seconds when
    /// converted to `UnixTime`.
    Exact(i64),
    /// Enforce a lower-bound floor on rustls's live `now` at TLS
    /// certificate-verification time (`max(system_now, floor)`). Defends
    /// against RTC rollback without freezing the upper bound across
    /// DNS/TCP connect. Sub-second milliseconds are rounded **up** to
    /// the next whole second so `effective_now >= floor` always holds.
    AtLeast(i64),
}

/// Internal bundle pairing a client's immutable trust-anchor and
/// cryptographic policies for plumbing into `establish_session`.
#[derive(Clone, Debug)]
struct HandshakePolicy {
    trust_mode: KeTrustMode,
    crypto_policy: KeCryptoPolicy,
    retain_peer_chain: bool,
}

impl HandshakePolicy {
    #[cfg(test)]
    fn standard(trust_mode: KeTrustMode) -> Self {
        Self {
            trust_mode,
            crypto_policy: KeCryptoPolicy::Standard,
            retain_peer_chain: false,
        }
    }
}

impl From<crate::nts::ke::KeTrustMode> for TrustMode {
    fn from(m: crate::nts::ke::KeTrustMode) -> Self {
        match m {
            crate::nts::ke::KeTrustMode::PlatformWithFallback => Self::PlatformWithFallback,
            crate::nts::ke::KeTrustMode::PlatformOnly => Self::PlatformOnly,
            crate::nts::ke::KeTrustMode::BundledOnly => Self::BundledOnly,
            // `CustomRootsBytes` → `Vec<u8>` materialization for the public
            // FRB-marshaled wire type. Only the `NtsClient::trust_mode`
            // getter calls this; the per-`query`/per-handshake hot
            // paths stay on `KeTrustMode` and never reach here.
            crate::nts::ke::KeTrustMode::Custom(bytes) => Self::Custom(bytes.as_slice().to_vec()),
        }
    }
}

impl From<crate::nts::ke::KeTrustBackend> for TrustBackend {
    fn from(b: crate::nts::ke::KeTrustBackend) -> Self {
        match b {
            crate::nts::ke::KeTrustBackend::Platform => Self::Platform,
            crate::nts::ke::KeTrustBackend::PlatformWithHybridFallback => {
                Self::PlatformWithHybridFallback
            }
            crate::nts::ke::KeTrustBackend::WebpkiRoots => Self::WebpkiRoots,
            crate::nts::ke::KeTrustBackend::Custom => Self::Custom,
        }
    }
}

impl From<TrustBackend> for crate::nts::trust_state::InternalTrustBackend {
    fn from(b: TrustBackend) -> Self {
        match b {
            TrustBackend::Platform => Self::Platform,
            TrustBackend::PlatformWithHybridFallback => Self::PlatformWithHybridFallback,
            TrustBackend::WebpkiRoots => Self::WebpkiRoots,
            TrustBackend::Custom => Self::Custom,
        }
    }
}

impl From<crate::nts::trust_state::InternalTrustBackend> for TrustBackend {
    fn from(b: crate::nts::trust_state::InternalTrustBackend) -> Self {
        match b {
            crate::nts::trust_state::InternalTrustBackend::Platform => Self::Platform,
            crate::nts::trust_state::InternalTrustBackend::PlatformWithHybridFallback => {
                Self::PlatformWithHybridFallback
            }
            crate::nts::trust_state::InternalTrustBackend::WebpkiRoots => Self::WebpkiRoots,
            crate::nts::trust_state::InternalTrustBackend::Custom => Self::Custom,
        }
    }
}

/// Process-global trust-anchor diagnostic snapshot returned by
/// [`nts_trust_status`] (Dart: `ntsTrustStatus`).
///
/// The fields combine one overwrite-on-store event marker (which
/// resolved session backend the default singleton client *most recently*
/// recorded on a completed session checkout or warm-cookies result), four
/// cumulative counters that partition those recorded backend events by
/// resolved session backend
/// (`default_backend_platform_count`,
/// `default_backend_hybrid_count`, `default_backend_webpki_count`,
/// `default_backend_custom_count`), a static flag indicating
/// whether the Android JNI bootstrap succeeded, and one
/// Android-only fallback counter. Fields not relevant to the
/// current platform are reported with the documented "n/a"
/// sentinel rather than omitted, so the snapshot has the same
/// shape on every host.
#[derive(Debug, Clone)]
pub struct NtsTrustStatus {
    /// Resolved session trust backend most recently recorded by a
    /// default-singleton session checkout (session acquisition in
    /// [`nts_query`], including cache hits) or warm-cookies result (via
    /// [`nts_warm_cookies`], including singleflight waiters). Checkout
    /// finishes before the UDP NTP exchange, so a query that later fails
    /// in NTP still updates this marker (and the matching counter below);
    /// these are recorded backend events, not successful-query counts.
    /// `None` until the first default-singleton session checkout or
    /// warm-cookies result completes (e.g. process just started, or all
    /// calls so far went through caller-minted [`NtsClient`] instances
    /// or failed before checkout / warm succeeded). This is an
    /// overwrite-on-store event marker, not a steady-state signal:
    /// prefer the four `default_backend_*_count` fields below for
    /// dashboard panels that need trend visibility across the
    /// singleton's recorded backend events. Custom-client callers should
    /// read the per-handshake `trust_backend` field on [`NtsTimeSample`] /
    /// [`NtsWarmCookiesOutcome`] for accurate per-client attribution.
    pub default_client_backend: Option<TrustBackend>,
    /// Cumulative count of recorded default-singleton backend events
    /// (completed session checkouts and warm-cookies results) whose
    /// resolved session backend was [`TrustBackend::Platform`] since
    /// process start. Incremented in lock-step with each `Platform`
    /// store on `default_client_backend` on every completed
    /// default-client session checkout (including cache hits, before the
    /// UDP NTP exchange — so a query that later fails in NTP still
    /// increments it) and warm-cookies result (including waiters), and
    /// not incremented on failed KE attempts. These are recorded backend
    /// events, not successful-query counts. Never reset; weakly monotonic
    /// across consecutive snapshots, with the same per-counter
    /// monotonicity contract as `android_hybrid_fallback_count`.
    ///
    /// Declared `i64` (not `u64`) so FRB maps it to `PlatformInt64` —
    /// a plain Dart `int` on all supported non-web targets — instead
    /// of `BigInt`; same rationale as [`nts_boottime_micros`]. The
    /// backing store is an `AtomicU64`, so the projection is
    /// range-narrowing and saturates at `i64::MAX`; see
    /// [`counter_to_i64`]. The clamp is unreachable in practice,
    /// since reaching it needs 2^63 recorded events.
    pub default_backend_platform_count: i64,
    /// Cumulative count of recorded default-singleton backend events
    /// (completed session checkouts and warm-cookies results) whose
    /// resolved session backend was
    /// [`TrustBackend::PlatformWithHybridFallback`] since process
    /// start. Incremented on every completed default-client session
    /// checkout (including cache hits, before NTP) and warm-cookies
    /// result (including waiters) backed by
    /// `PlatformWithHybridFallback`, and not incremented on failed KE
    /// attempts. Always zero on non-Android platforms (the per-chain
    /// `HybridVerifier` fallback path only exists on Android; build-time
    /// fallback to [`TrustBackend::WebpkiRoots`] exists on all platforms).
    /// Same monotonicity contract as
    /// `default_backend_platform_count`. `i64` for the same binding
    /// reason as `default_backend_platform_count`.
    pub default_backend_hybrid_count: i64,
    /// Cumulative count of recorded default-singleton backend events
    /// (completed session checkouts and warm-cookies results) whose
    /// resolved session backend was [`TrustBackend::WebpkiRoots`] since
    /// process start. Incremented on every completed default-client
    /// session checkout (including cache hits, before NTP) and
    /// warm-cookies result (including waiters) backed by `webpki-roots`
    /// — for example after `build_with_native_verifier` failed at
    /// TLS-config construction time or, on Android, when the JNI
    /// bootstrap had not succeeded on a
    /// [`TrustMode::PlatformWithFallback`] singleton — and not
    /// incremented on failed KE attempts. Same monotonicity contract as
    /// `default_backend_platform_count`. `i64` for the same binding
    /// reason as `default_backend_platform_count`.
    pub default_backend_webpki_count: i64,
    /// Cumulative count of recorded default-singleton backend events
    /// (completed session checkouts and warm-cookies results) whose
    /// resolved session backend was [`TrustBackend::Custom`] since
    /// process start. Incremented on every completed default-client
    /// session checkout (including cache hits, before NTP) and
    /// warm-cookies result (including waiters) backed by `Custom`, and
    /// not incremented on failed KE attempts. The default singleton
    /// uses [`TrustMode::PlatformWithFallback`], so this stays zero in
    /// practice; it completes the per-backend partition for symmetry.
    /// Same monotonicity contract as `default_backend_platform_count`,
    /// and `i64` for the same binding reason.
    pub default_backend_custom_count: i64,
    /// On Android: `true` iff
    /// `Java_com_nllewellyn_nts_PlatformInit_nativeInit` has been
    /// invoked at least once and reported success. `false` on every
    /// other platform (no JNI bootstrap step exists). A `false`
    /// value on Android means the platform verifier is unavailable:
    /// [`TrustMode::PlatformWithFallback`] falls back to the
    /// `webpki-roots` static bundle, [`TrustMode::PlatformOnly`]
    /// fails with [`NtsError::TrustBackendUnavailable`], and
    /// [`TrustMode::BundledOnly`] / [`TrustMode::Custom`] are
    /// unaffected.
    pub android_platform_init_succeeded: bool,
    /// Cumulative count of TLS chains the Android `HybridVerifier`
    /// has accepted via the `webpki-roots` fallback path since
    /// process start. Always zero on non-Android platforms (no
    /// `HybridVerifier` exists). Non-zero on Android indicates at
    /// least one chain arrived whose only platform-side failure was
    /// a curated fallback-eligible shape (a non-timeout unavailable
    /// revocation check before the deadline, or a post-bootstrap JNI
    /// availability failure). `i64` for the same binding reason as
    /// `default_backend_platform_count`.
    pub android_hybrid_fallback_count: i64,
}

/// Failure modes for `nts_query` (Dart: `ntsQuery`) and
/// `nts_warm_cookies` (Dart: `ntsWarmCookies`).
///
/// Variants whose precondition is "the TLS handshake had at least
/// reached config-build time" carry an optional `trust_backend`
/// field with the per-handshake trust-anchor backend resolved by
/// `build_tls_config` (a crate-internal helper in
/// `crate::nts::ke`; rendered as inline code rather than as a
/// rustdoc intra-doc link to match the convention spelled out on
/// the `Authentication` variant below — crate-internal Rust items
/// are not navigable from a Dart reader's vantage point), and on
/// Android upgraded to [`TrustBackend::PlatformWithHybridFallback`]
/// when the hybrid verifier's per-instance fallback counter
/// incremented during the handshake. `None` on those variants
/// means the backend was not yet resolved when the failure fired
/// (typically a pre-build error that was wrapped by a later
/// layer). Variants whose precondition rules out backend
/// attribution (`InvalidSpec`, `TrustBackendUnavailable`,
/// `Internal`) do not carry the field at all. New in 3.0.0.
#[derive(Debug, Clone)]
pub enum NtsError {
    /// `spec` was rejected before any I/O happened.
    InvalidSpec(String),
    /// TCP/UDP I/O error or connection failure.
    Network {
        message: String,
        trust_backend: Option<TrustBackend>,
    },
    /// TLS handshake or NTS-KE record exchange failed.
    KeProtocol {
        message: String,
        trust_backend: Option<TrustBackend>,
    },
    /// NTPv4 packet parsing or extension validation failed.
    NtpProtocol {
        message: String,
        trust_backend: Option<TrustBackend>,
        /// Kiss code when the server refused service (RFC 5905 §7.4),
        /// `None` for every other failure. `NTSN` is not authenticated
        /// when the server could not read the cookie (RFC 8915 §5.7).
        kiss_code: Option<String>,
    },
    /// AEAD seal/open failed (tag mismatch).
    ///
    /// Reserved for cryptographic-verification failures of the AEAD
    /// primitive itself on a fully negotiated algorithm — i.e. the
    /// `aes_siv` / `aes_gcm_siv` `decrypt` / `encrypt` call returned
    /// an error against a key derived from the TLS exporter. Pre-tag
    /// wire-shape errors (malformed nonce lengths, or ciphertexts
    /// shorter than the authentication tag) surface as non-refusal
    /// `NtsError::NtpProtocol` instead and retain the session. A
    /// monitoring rule wired to "tag mismatch" alarms should key on
    /// this variant only.
    ///
    /// AEAD-algorithm *negotiation* failures during NTS-KE — a
    /// server picking an AEAD identifier this client does not
    /// implement — route to `NtsError::KeProtocol` instead (Dart:
    /// `NtsError.keProtocol`). The primary path is
    /// `KeError::UnsupportedAead` raised inside
    /// `crate::nts::ke::validate_response`, mapped to `KeProtocol`
    /// by the catch-all arm of the `From<KeError>` impl below;
    /// the defence-in-depth path (`AeadError::UnsupportedAlgorithm`,
    /// only reached if validation is bypassed) is mapped to the
    /// same `KeProtocol` variant by the explicit arm of the
    /// `From<AeadError>` impl. The Dart-side mirror of this
    /// routing lives on `NtsError.authentication` in
    /// `lib/src/api/errors.dart`.
    ///
    /// Names like `KeError::UnsupportedAead`,
    /// `crate::nts::ke::validate_response`, and
    /// `AeadError::UnsupportedAlgorithm` refer to crate-internal
    /// Rust items and are intentionally rendered as inline code
    /// rather than rustdoc intra-doc links: this rustdoc is mirrored
    /// into Dart via FRB, and broken cross-language links would
    /// surface as dead references on the Dart side. A Rust reader
    /// can find them via crate-internal navigation; a Dart reader
    /// has the parallel dartdoc on `NtsError.authentication` in
    /// `lib/src/api/errors.dart`.
    Authentication {
        message: String,
        trust_backend: Option<TrustBackend>,
    },
    /// Wall-clock budget elapsed inside one of the call's pre-NTP or
    /// NTP phases. The [`TimeoutPhase`] payload identifies which
    /// phase tripped the deadline so callers can choose the right
    /// remediation (raise the resolver cap on `DnsSaturation`,
    /// lengthen `timeout_ms` on `DnsTimeout` / `Connect` / `Tls` /
    /// `KeRecordIo` / `Ntp`, etc.). See [`TimeoutPhase`] for the full
    /// taxonomy.
    Timeout {
        phase: TimeoutPhase,
        trust_backend: Option<TrustBackend>,
    },
    /// Cookie jar empty after a handshake (server delivered none).
    NoCookies { trust_backend: Option<TrustBackend> },
    /// Caller selected [`TrustMode::PlatformOnly`] and
    /// `build_with_native_verifier` could not construct a
    /// platform-backed `ClientConfig` (or, on Android, the JNI
    /// bootstrap had not succeeded). Surfaced instead of silently
    /// downgrading to the `webpki-roots` static bundle. The payload
    /// carries the underlying setup or construction-failure diagnostic.
    /// New in 3.0.0; consumers using exhaustive `switch` on `NtsError`
    /// must add an arm for this variant.
    TrustBackendUnavailable(String),
    /// The strict sleep-aware clock faulted while this operation was
    /// using it, at `stage`. The operation is invalid as a whole: no
    /// fresh budget is issued, no earlier reading is substituted, and
    /// a sample is never returned alongside this error. `generation`
    /// is the strict-clock generation the operation was bound to when
    /// it started (see [`NtsStrictClockReading::generation`]); a Dart
    /// strict context compares it against its own to decide whether
    /// the context itself is still valid. New in 10.0.0; consumers
    /// using exhaustive `switch` on `NtsError` must add an arm for
    /// this variant.
    ClockFault {
        stage: ClockFaultStage,
        fault: NtsClockFault,
        generation: i64,
        trust_backend: Option<TrustBackend>,
    },
    /// Bug guard for unreachable internal states.
    Internal(String),
}

impl NtsError {
    /// Override the per-handshake trust-anchor backend on a freshly
    /// constructed `NtsError`. No-op for variants whose precondition
    /// rules out a backend; for the variants that do carry the field,
    /// replaces whatever the constructing site set (typically `None`
    /// from the `From<X>` impls). Used by `From<KeFailure> for
    /// NtsError` to attach the resolution computed inside
    /// `perform_handshake` after construction has already chosen the
    /// variant.
    ///
    /// `pub(crate)` rather than `pub` to keep the FRB-generated Dart
    /// class clean of helper-method boilerplate that would clash with
    /// the per-variant `trustBackend` fields freezed already emits.
    /// Dart consumers read the attribution off the per-variant field
    /// directly via the hand-written wrapper in
    /// `lib/src/api/errors.dart`.
    #[must_use]
    pub(crate) fn with_trust_backend(mut self, next: Option<TrustBackend>) -> Self {
        match &mut self {
            Self::InvalidSpec(_) | Self::TrustBackendUnavailable(_) | Self::Internal(_) => {}
            Self::Network { trust_backend, .. }
            | Self::KeProtocol { trust_backend, .. }
            | Self::NtpProtocol { trust_backend, .. }
            | Self::Authentication { trust_backend, .. }
            | Self::Timeout { trust_backend, .. }
            | Self::ClockFault { trust_backend, .. }
            | Self::NoCookies { trust_backend } => {
                *trust_backend = next;
            }
        }
        self
    }

    /// Build a [`ClockFault`](Self::ClockFault) for `stage` from the
    /// reader an operation is bound to. Returned as a closure so call
    /// sites can `map_err` a strict read in one expression.
    pub(crate) fn clock_fault(
        stage: ClockFaultStage,
        clock: &SequentialReader,
    ) -> impl Fn(ClockFault) -> Self + '_ {
        move |fault| Self::ClockFault {
            stage,
            fault: fault.into(),
            generation: clock.generation(),
            trust_backend: None,
        }
    }
}

impl std::fmt::Display for NtsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidSpec(m) => write!(f, "invalid NtsServerSpec: {m}"),
            Self::Network { message, .. } => write!(f, "network: {message}"),
            Self::KeProtocol { message, .. } => write!(f, "NTS-KE: {message}"),
            Self::NtpProtocol { message, .. } => write!(f, "NTPv4: {message}"),
            Self::Authentication { message, .. } => write!(f, "AEAD: {message}"),
            Self::Timeout { phase, .. } => write!(f, "operation timed out in phase {phase:?}"),
            Self::NoCookies { .. } => f.write_str("server delivered no cookies"),
            Self::TrustBackendUnavailable(m) => write!(f, "trust backend unavailable: {m}"),
            Self::ClockFault {
                stage,
                fault,
                generation,
                ..
            } => write!(
                f,
                "strict clock fault at {stage:?} (generation {generation}): {fault:?}"
            ),
            Self::Internal(m) => write!(f, "internal: {m}"),
        }
    }
}

impl std::error::Error for NtsError {}

impl From<KeError> for NtsError {
    fn from(e: KeError) -> Self {
        match e {
            // Phase-tagged timeouts surface verbatim so callers can
            // distinguish DNS saturation from a slow record read
            // without parsing the diagnostic string. Non-timeout I/O
            // failures (NXDOMAIN, ECONNREFUSED, …) reach Dart as
            // `Network` with the underlying message preserved.
            KeError::PhaseTimeout(p) => Self::Timeout {
                phase: p.into(),
                trust_backend: None,
            },
            KeError::Io(io) => Self::Network {
                message: io.to_string(),
                trust_backend: None,
            },
            KeError::Tls(t) => Self::KeProtocol {
                message: format!("TLS: {t}"),
                trust_backend: None,
            },
            KeError::NoCookies => Self::NoCookies {
                trust_backend: None,
            },
            KeError::ClockFault { fault, generation } => Self::ClockFault {
                stage: ClockFaultStage::Handshake,
                fault: fault.into(),
                generation,
                trust_backend: None,
            },
            // `TrustBackendUnavailable` only fires on the
            // `TrustMode::PlatformOnly` strict path; surface it as the
            // dedicated typed variant rather than collapsing onto
            // `KeProtocol` so callers can distinguish a platform-store
            // construction failure from a genuine TLS / KE protocol
            // failure without inspecting free-form diagnostic strings.
            KeError::TrustBackendUnavailable(m) => Self::TrustBackendUnavailable(m),
            // A host the TLS layer cannot use as a server name is bad
            // caller input, the same class as an empty host. `validate`
            // catches it before any I/O on every public entry point;
            // this arm keeps the classification the same for a caller
            // that reaches the handshake without it.
            KeError::InvalidServerName => Self::InvalidSpec(INVALID_HOST_MESSAGE.into()),
            other => Self::KeProtocol {
                message: other.to_string(),
                trust_backend: None,
            },
        }
    }
}

/// Conversion from the wrapped failure type returned by
/// [`crate::nts::ke::perform_handshake`]. Delegates the variant
/// dispatch to `From<KeError> for NtsError` and then attaches the
/// per-handshake trust-backend attribution from
/// `KeFailure.trust_backend` to the resulting `NtsError` (when
/// applicable). Variants that have no `trust_backend` field
/// (`InvalidSpec`, `TrustBackendUnavailable`, `Internal`) silently
/// drop the attribution — by construction those variants either fire
/// before any backend is resolved or describe the backend itself
/// being unusable, so attribution would be meaningless anyway.
impl From<KeFailure> for NtsError {
    fn from(f: KeFailure) -> Self {
        let public_backend = f.trust_backend.map(|b| match b {
            crate::nts::ke::KeTrustBackend::Platform => TrustBackend::Platform,
            crate::nts::ke::KeTrustBackend::PlatformWithHybridFallback => {
                TrustBackend::PlatformWithHybridFallback
            }
            crate::nts::ke::KeTrustBackend::WebpkiRoots => TrustBackend::WebpkiRoots,
            crate::nts::ke::KeTrustBackend::Custom => TrustBackend::Custom,
        });
        Self::from(f.error).with_trust_backend(public_backend)
    }
}

impl From<NtpError> for NtsError {
    fn from(e: NtpError) -> Self {
        if let NtpError::Aead(a) = &e {
            match a {
                AeadError::OpenFailed | AeadError::SealFailed => {
                    return Self::Authentication {
                        message: a.to_string(),
                        trust_backend: None,
                    };
                }
                AeadError::UnsupportedAlgorithm(_) => {
                    return Self::KeProtocol {
                        message: a.to_string(),
                        trust_backend: None,
                    };
                }
                // Pre-tag input-shape failures (such as a malformed wire
                // nonce length on GCM-SIV) do not evict the session and
                // must surface as non-refusal `NtpProtocol`, like
                // `EmptyNonce` and `MalformedAuthenticator`, so callers
                // (and `_BurstPacer`) do not treat them as terminal tag
                // mismatches.
                AeadError::InvalidNonceLength { .. } | AeadError::InvalidKeyLength { .. } => {}
            }
        }
        // Server refusals keep their code as data, so a caller can back
        // off without parsing `message`. An unauthenticated NTSN carries
        // it too: the reply echoed the request's Unique Identifier but no
        // Authenticator, so it is correlated with the request, not
        // attested by the server. Its eviction side effect is handled in
        // `nts_query_inner_using` (see `evict_on_rekey_signal`).
        let kiss_code = match &e {
            NtpError::KissOfDeath(code) => Some(code.clone()),
            NtpError::StaleCookie => Some("NTSN".to_owned()),
            _ => None,
        };
        Self::NtpProtocol {
            message: e.to_string(),
            trust_backend: None,
            kiss_code,
        }
    }
}

impl From<AeadError> for NtsError {
    fn from(e: AeadError) -> Self {
        match e {
            // Algorithm-negotiation failures originate in the KE layer
            // (`validate_response`'s aead-id check) and only ever reach
            // `from_keying_material` as a defence-in-depth path. Routing
            // them to `KeProtocol` keeps the Dart-side error taxonomy
            // honest: `Authentication` is reserved for tag mismatches
            // and other cryptographic verification failures, not for
            // "this server picked an algorithm we don't implement".
            AeadError::UnsupportedAlgorithm(_) => Self::KeProtocol {
                message: e.to_string(),
                trust_backend: None,
            },
            other => Self::Authentication {
                message: other.to_string(),
                trust_backend: None,
            },
        }
    }
}

/// `?`-driven conversion used by the AEAD-NTPv4 UDP exchange in
/// [`nts_query`] (`socket.send` / `socket.recv` propagate
/// `io::Error` directly). The KE pipeline never reaches this impl —
/// it routes through `From<KeError>` which carries
/// `KeTimeoutPhase` via `KeError::PhaseTimeout` — and
/// `bind_connected_udp_using` does its own phase-aware translation
/// for the UDP setup leg, so the only `io::Error` shapes that
/// actually flow through here are the NTP `send`/`recv` ones. That
/// makes [`TimeoutPhase::Ntp`] the correct (and only) timeout tag
/// at this conversion site.
impl From<std::io::Error> for NtsError {
    fn from(e: std::io::Error) -> Self {
        match e.kind() {
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => Self::Timeout {
                phase: TimeoutPhase::Ntp,
                trust_backend: None,
            },
            _ => Self::Network {
                message: e.to_string(),
                trust_backend: None,
            },
        }
    }
}

/// Where the UDP leg sends NTP, decided once from the KE handshake
/// that established the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NtpAddress {
    /// The KE response carried no NTPv4 Server record, so RFC 8915
    /// §4.1.7 puts the NTP server at the IP address the KE connection
    /// reached. The UDP leg uses it without a lookup, so it cannot
    /// pick a different address of the same host — for example one in
    /// a family the server does not answer on. The whole peer address
    /// is kept, not just its IP, so a link-local IPv6 peer keeps its
    /// interface scope; only the port is replaced.
    KePeer(SocketAddr),
    /// Look up `ntpv4_host`. Addresses in `ke_peer`'s family are tried
    /// first, since §4.1.7 asks a server that names an NTP host to
    /// name one reachable in the KE session's family. `ke_peer` is
    /// `None` when the KE connection's peer address is unknown.
    /// `from_server_record` is `true` when `ntpv4_host` came from an
    /// RFC 8915 §4.1.7 Server Negotiation record, in which case domain
    /// names are resolved with a trailing `.` so OS resolver search
    /// lists cannot redirect them.
    Lookup {
        ke_peer: Option<IpAddr>,
        from_server_record: bool,
    },
}

impl NtpAddress {
    fn from_handshake(ke_peer: Option<SocketAddr>, ntpv4_server_record: bool) -> Self {
        match ke_peer {
            Some(peer) if !ntpv4_server_record => Self::KePeer(peer),
            _ => Self::Lookup {
                ke_peer: ke_peer.map(|p| p.ip()),
                from_server_record: ntpv4_server_record,
            },
        }
    }
}

/// Cached per-(KE host:port) session built from a successful handshake.
struct Session {
    /// Process-wide unique identifier for *this* handshake instance,
    /// assigned at installation. Zero means not yet installed.
    ///
    /// NTS cookies are cryptographically bound to the C2S/S2C keys
    /// negotiated during the KE that produced them (RFC 8915 §6). The
    /// session table is keyed by endpoint and time policy, so a
    /// concurrent `nts_warm_cookies` (or a `checkout` that triggered
    /// its own re-handshake) can replace the entry while an in-flight
    /// `nts_query` is still waiting on the wire. When that query
    /// returns, its fresh cookies belong to the *old* keys; stuffing
    /// them into the new session's jar would cause every subsequent
    /// query to fail authentication. The generation is captured into
    /// `QueryContext` at checkout and re-checked at deposit time so
    /// stale cookies are dropped instead of poisoning the cache.
    generation: u64,
    aead_id: u16,
    c2s_key: AeadKey,
    s2c_key: AeadKey,
    /// NTPv4 host the KE response pointed at (often the same as the KE host).
    ntpv4_host: String,
    ntpv4_port: u16,
    /// How the UDP leg turns `ntpv4_host` into an address.
    ntp_address: NtpAddress,
    /// Cookie pool for this session's server. A single unkeyed queue
    /// rather than a host-keyed map: a `Session` is 1:1 with a
    /// negotiated `host:port`, so the key was redundant with
    /// `ntpv4_host` and its only effect was to admit a mismatch —
    /// depositing under the KE host and drawing under the NTPv4 host
    /// (which diverge on a Server-record redirect) would strand the
    /// cookies silently (bd nts-r11f.9).
    jar: CookieJar,
    /// Trust-anchor backend the original KE handshake authenticated
    /// against. Cached on the `Session` so steady-state cached-session
    /// queries can populate `NtsTimeSample::trust_backend` /
    /// `NtsWarmCookiesOutcome::trust_backend` with the same value the
    /// fresh-KE path would have surfaced. Mirrors the
    /// "`phase_timings` zeros for cached paths but `trust_backend`
    /// carries the original handshake's value" pattern so callers
    /// always see a concrete attribution rather than `None` /
    /// "n/a" for cached samples.
    trust_backend: TrustBackend,
    /// Non-fatal warning codes the KE response that established this
    /// session carried, as raw `u16`. Cached here for the same reason
    /// as `trust_backend` immediately above: a warning describes the
    /// handshake, so every sample drawn from this session should
    /// report it rather than only the one query that happened to run
    /// the handshake. Stored pre-converted from
    /// [`crate::nts::WarningCode`] so the hot cached path clones a
    /// plain `Vec<u16>` instead of re-mapping typed codes per query.
    ke_warnings: Vec<u16>,
    /// IANA TLS Supported Group ID from the KE handshake that
    /// established this session. Cached here alongside `trust_backend`
    /// and `ke_warnings` so steady-state cached-session queries report
    /// the original handshake's key exchange group.
    tls_key_exchange_group: Option<u16>,
    /// IANA TLS Cipher Suite ID from the KE handshake that established
    /// this session. Same cached-value provenance as
    /// `tls_key_exchange_group`.
    tls_cipher_suite: Option<u16>,
    /// Last install or exact-policy draw. A locally revalidated draw
    /// does not extend the lifetime. Drives both eviction policies in
    /// [`prune_sessions`]: the [`SESSION_TABLE_IDLE_TTL`] age check
    /// and the [`SESSION_TABLE_CAP`] least-recently-used ordering.
    ///
    /// A [`BootInstant`] rather than `std::time::Instant` so an idle
    /// session keeps ageing while the device is suspended — under
    /// `Instant` a table populated before a long sleep would retain
    /// its keys and cookies for the sleep duration plus the TTL.
    atime: BootInstant,
    /// `true` iff this session was established on Android under
    /// `TrustMode::PlatformWithFallback` before the JNI bootstrap
    /// succeeded, causing a build-time fallback to `webpki-roots`.
    /// Once `TRUST_STATE.android_platform_init_succeeded()` latches
    /// `true`, `checkout_with_android_init` retires any session marked
    /// here so active pre-bootstrap sessions retry platform trust on
    /// the next query rather than staying pinned to bundled roots via
    /// cookie replenishment. Always `false` for `BundledOnly`, `Custom`,
    /// non-Android targets, and sessions established after JNI
    /// bootstrap.
    retire_on_android_platform_init: bool,
    /// Certificate verification-time policy under which this session's
    /// NTS-KE TLS handshake was established (`None` = live system clock,
    /// `Some(Exact(t))` = pinned override, `Some(AtLeast(f))` = floor
    /// clamp). Ordinary hits require [`verification_time_satisfies`]. A
    /// cross-floor draw needs a fresh, independent certificate check.
    verification_time: Option<VerificationTimePolicy>,
    /// Public evidence from this specific KE, never shared across clients.
    peer_chain: Option<PeerChain>,
}

/// Whether a cached session established under `established` may safely
/// satisfy a caller requesting `required`.
///
/// Requires exact policy equality (`established == required`):
/// - `None` (live system clock) matches only `None`.
/// - `Some(Exact(t))` matches only `Some(Exact(t))`.
/// - `Some(AtLeast(floor))` matches only `Some(AtLeast(floor))`.
///
/// Neither a lower floor nor a higher floor satisfies a different
/// `AtLeast` floor: a lower floor could accept a certificate expired at
/// the higher floor, and a higher floor could accept a certificate whose
/// `notBefore` is not yet valid at the lower floor under a rolled-back
/// clock (for example, RTC in 2020 with a cert valid starting in 2024:
/// `AtLeast(2025)` accepts it, whereas `AtLeast(2021)` would reject it
/// as `NotValidYet`). Exact-policy matching keeps Phase A cache lookup
/// O(1) and aligned with the `SessionKey` singleflight partition.
fn verification_time_satisfies(
    established: Option<VerificationTimePolicy>,
    required: Option<VerificationTimePolicy>,
) -> bool {
    established == required
}

/// Cache and singleflight key for [`SessionTable`]. Partitioning both
/// `SessionTable::map` and `SessionTable::inflight` by
/// `(host:port, verification_time)` — where `verification_time` is the
/// **resolved whole-second** `Option<VerificationTimePolicy>` after
/// rounding (`Exact` truncated to whole seconds; `AtLeast` rounded up to
/// whole seconds) — guarantees that:
///
/// - Concurrent handshakes with distinct resolved policies (e.g. an
///   unpinned caller vs an `AtLeast` caller, or two distinct whole-second
///   `AtLeast` floors) never coalesce onto the same singleflight slot —
///   preventing weak-leader satisfaction, cross-floor `NotValidYet`
///   leakage, and cross-policy failure propagation.
/// - Two concurrent incompatible leaders finishing out of order never
///   overwrite each other's freshly harvested cookie pool in
///   `SessionTable::map`, so a delayed waiter always finds its own leader's
///   session on wake.
/// - Concurrent callers resolving to the same `(host:port,
///   verification_time)` — including distinct sub-second inputs that round
///   to the same whole-second policy, which evaluate identical whole-second
///   `UnixTime` checks — collapse onto one handshake and hit cache in O(1).
///
/// Note on capacity: by default a caller advancing its `AtLeast` floor on every
/// sync against the same host installs a new entry per distinct floor,
/// leaving older floor entries in the shared 64-entry `SessionTable`
/// until idle expiry (24 h), LRU eviction, or an explicit
/// `NtsClient::invalidate(spec)` (which clears every policy entry for
/// that host). Older entries are intentionally retained until then so
/// in-flight queries and delayed waiters on those floors do not lose
/// their sessions or cookie deposits.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct SessionKey {
    host_port: String,
    verification_time: Option<VerificationTimePolicy>,
}

impl SessionKey {
    fn new(host_port: String, verification_time: Option<VerificationTimePolicy>) -> Self {
        Self {
            host_port,
            verification_time,
        }
    }

    #[cfg(test)]
    fn unpinned(host_port: &str) -> Self {
        Self {
            host_port: host_port.to_owned(),
            verification_time: None,
        }
    }
}

impl Session {
    fn cookies_remaining(&self) -> usize {
        self.jar.count()
    }

    /// Stamp both leader paths under the map lock. A handshake can pause
    /// between returning from KE and publishing its session. Only the
    /// install decides which side of a query's rekey cutoff it belongs to.
    fn for_install(mut self, now: BootInstant) -> Self {
        self.atime = now;
        // Synthetic handshakes can supply a fixed generation for tests.
        if self.generation == 0 {
            self.generation = next_session_generation();
        }
        self
    }
}

/// Session installs and opted-in query cutoffs share one total order.
/// `Relaxed` suffices: the read-modify-writes order the IDs, not session
/// contents, which are published and read under the session map lock.
fn next_session_generation() -> u64 {
    static GEN: AtomicU64 = AtomicU64::new(1);
    GEN.fetch_add(1, Ordering::Relaxed)
}

/// Success payload published on the singleflight slot. Carries the
/// leader's freshly-harvested cookie count and resolved trust-anchor
/// backend so waiters on the warm-cookies path can return the
/// "delivered with the KE response" value (per the documented
/// `NtsWarmCookiesOutcome.fresh_cookies` contract) rather than a
/// post-publish snapshot of the cache that a concurrent query waiter
/// could have already drained by one cookie. The query waiter side
/// ignores the payload because its own contract is to pop a cookie
/// out of the cache anyway.
#[derive(Clone, Debug)]
struct HandshakeSlotOk {
    fresh_cookies: u32,
    trust_backend: TrustBackend,
    /// Warning codes from the leader's KE response, so a warm-cookies
    /// waiter reports the handshake it actually collapsed onto rather
    /// than an empty list. Same rationale as `trust_backend` above.
    ke_warnings: Vec<u16>,
    /// Negotiated TLS 1.3 key-exchange group from the leader's KE
    /// handshake, carried to singleflight warm-cookies waiters.
    tls_key_exchange_group: Option<u16>,
    /// Negotiated TLS 1.3 cipher suite from the leader's KE handshake,
    /// carried to singleflight warm-cookies waiters.
    tls_cipher_suite: Option<u16>,
    /// Whether the installed session was marked for post-bootstrap retirement
    /// on Android (true only for a pre-bootstrap `PlatformWithFallback`
    /// handshake that resolved to `TrustBackend::WebpkiRoots`). Carried on
    /// the slot payload so post-bootstrap `warm_cookies` and `checkout`
    /// waiters retry only when the leader actually produced a retirable
    /// pre-bootstrap session, never for `BundledOnly`, `Custom`, or post-init
    /// fallback sessions.
    retire_on_android_platform_init: bool,
}

/// Failure payload published on the singleflight slot. Carries the cloned
/// [`NtsError`] plus provenance flags so post-bootstrap Android waiters know
/// whether to retry through a shared successor slot, and whether an expired
/// successor failed before attempting a handshake and may be replaced.
#[derive(Clone, Debug)]
struct HandshakeSlotErr {
    error: NtsError,
    /// `true` only when the leader's handshake failed under a
    /// platform-dependent trust policy before Android JNI bootstrap had
    /// succeeded with an error shape that missing JNI bootstrap can cause
    /// (`KeError::TrustBackendUnavailable` under `PlatformOnly`, or an
    /// `UnknownIssuer` certificate rejection attributed to `WebpkiRoots`
    /// under `PlatformWithFallback`).
    retry_on_android_platform_init: bool,
    /// `true` whenever the leader's handshake ran under Android's
    /// uninitialized-JNI fallback/refusal path (`due_to_uninit_android_jni`
    /// or `fallback_due_to_uninit_android_jni`), regardless of whether the
    /// error itself is retriable for waiters already parked on the slot.
    /// Prevents a completed pre-bootstrap failure (for example, a pre-init
    /// `Connect` timeout on a drained-cache follow-up) from being reused as
    /// a shared post-bootstrap retry outcome once JNI initialization finishes.
    pre_android_init: bool,
    /// `true` when the leader exhausted its own per-call deadline *before*
    /// invoking the handshake (`DnsTimeout` with zero handshake attempt). A
    /// successor slot that completed with this flag set did not run a retry
    /// handshake, so an eligible sibling waiter with remaining budget may
    /// replace `post_init_successor` instead of inheriting the expired
    /// caller's timeout.
    no_attempt_deadline: bool,
}

impl HandshakeSlotErr {
    fn non_retriable(error: NtsError) -> Self {
        Self {
            error,
            retry_on_android_platform_init: false,
            pre_android_init: false,
            no_attempt_deadline: false,
        }
    }

    fn with_pre_android_init(mut self, pre_android_init: bool) -> Self {
        self.pre_android_init = pre_android_init;
        self
    }

    fn no_attempt_deadline(error: NtsError) -> Self {
        Self {
            error,
            retry_on_android_platform_init: false,
            pre_android_init: false,
            no_attempt_deadline: true,
        }
    }
}

/// Result returned by [`SessionTable::warm_cookies_with`] and
/// [`SessionTable::warm_cookies`]. Named fields replace the legacy
/// positional tuple as handshake telemetry grows.
#[derive(Clone, Debug)]
struct WarmCookiesResult {
    fresh_cookies: u32,
    ke_timings: KePhaseTimings,
    trust_backend: TrustBackend,
    ke_warnings: Vec<u16>,
    tls_key_exchange_group: Option<u16>,
    tls_cipher_suite: Option<u16>,
}

impl WarmCookiesResult {
    fn from_slot_ok(payload: HandshakeSlotOk, ke_timings: KePhaseTimings) -> Self {
        Self {
            fresh_cookies: payload.fresh_cookies,
            ke_timings,
            trust_backend: payload.trust_backend,
            ke_warnings: payload.ke_warnings,
            tls_key_exchange_group: payload.tls_key_exchange_group,
            tls_cipher_suite: payload.tls_cipher_suite,
        }
    }
}

/// Recover the inner `MutexGuard` from a poisoned mutex instead of
/// panicking. Every mutex in this module protects a cache or
/// singleflight registry — `SessionTable.map` (a `HashMap<SessionKey,
/// Session>` keyed by `(host:port, verification_time)`),
/// `SessionTable.inflight` (a `HashMap<SessionKey, Arc<HandshakeSlot>>`
/// registering in-flight leaders), and `HandshakeSlot.result` (an
/// holding the leader's publish slot). None of these data structures
/// carry an invariant whose violation by a mid-update panic could
/// produce silently-wrong NTS behaviour: at worst the cache holds a
/// stale entry that the next cache-invalidation or eviction path
/// reaps, and the singleflight registry self-cleans through
/// [`LeaderGuard::drop`] which already publishes an `Internal` error
/// to waiters on the leader-aborted-mid-handshake path.
///
/// Without recovery, the first `.lock().expect("…")` site that ever
/// fires (during a panic on any other thread) poisons the mutex
/// permanently and every subsequent FRB-boundary call from any
/// thread panics deterministically — a single recoverable failure
/// turns into a permanent "this `NtsClient` is dead forever" mode
/// across the Dart bridge. Recovering the inner guard preserves the
/// availability guarantee: the next caller observes the same cache
/// state the panicking thread was working against and proceeds.
///
/// Exposed as a free function rather than an extension method on
/// `Mutex` so FRB's `api/` scanner does not surface a placeholder
/// `LockExt` abstract Dart class and a `MutexGuardT` opaque
/// pointer — `#[frb(ignore)]` on a trait function suppresses the
/// function but not the trait shell, but a private free function
/// is invisible to FRB by construction (the same path that hides
/// every other private helper in this module). The `#[cfg(test)]`
/// submodule reaches it through Rust's "descendant modules see
/// private items" rule, which is all the recovery-regression
/// tests need.
fn lock_recover<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Per-key singleflight slot. One slot exists per `host:port` while a
/// leader is mid-handshake, so concurrent `checkout` calls against the
/// same key park on the slot rather than each running their own
/// duplicate KE handshake. The leader publishes a
/// `Result<SlotSuccess, HandshakeSlotErr>` when it finishes; waiters
/// receive a `Clone` of that result. Errors propagate to every waiter
/// so a leader's KE failure does not silently retry — followers see
/// the same error semantics they would have observed had they run the
/// handshake themselves.
///
/// On the warm-cookies path the success payload carries enough state
/// that waiters can return the leader's harvested count without
/// re-acquiring `SessionTable::map`. On the query path the leader
/// still installs the `Session` into `map`; query waiters loop back
/// to phase A, look up the freshly installed session, and pop a
/// cookie of their own. This naturally handles the "cookie pool
/// exhausted" case for query waiters: if more wake than the pool
/// has cookies, the extras simply re-enter the role-election loop
/// and elect a new leader for the next handshake. Each successful KE
/// handshake adds N fresh cookies (typically 8 per RFC 8915) so the
/// loop converges in `ceil(waiters / N)` handshake rounds, not
/// infinitely.
struct HandshakeSlot {
    /// `None` while the leader is mid-handshake; `Some(...)` once the
    /// leader publishes a result. Waiters block on `cv` until this is
    /// non-empty or their per-call deadline elapses.
    result: Mutex<Option<Result<SlotSuccess, HandshakeSlotErr>>>,
    cv: Condvar,
    /// Advisory live-phase the leader is currently inside, shared with
    /// the leader's handshake via a [`PhaseReporter`] clone. A waiter
    /// that times out parked on this slot reads it (via
    /// [`waiter_timeout_phase`](Self::waiter_timeout_phase)) to
    /// attribute its `Timeout` to the phase the leader was actually in,
    /// rather than a blanket `KeRecordIo`. See [`PhaseReporter`] for the
    /// `Relaxed`, monotonic, advisory semantics.
    phase: PhaseReporter,
    /// Set before detaching this slot from the registry. Only existing
    /// participants retain it; no per-endpoint tombstone survives them.
    retired: AtomicBool,
    /// Shared successor slot linked on demand under `SessionTable::inflight`
    /// when a waiter wakes from a retirable pre-bootstrap outcome and starts
    /// (or adopts) a follow-up handshake — either for post-bootstrap Android
    /// recovery or across a drained pre-bootstrap cache miss in case JNI
    /// initialization completes after Phase A. In-flight successors are always
    /// joined; already-completed successors are reused only when
    /// `can_reuse_completed()` reports that Android JNI bootstrap is ready and
    /// the completed result is a genuine post-bootstrap outcome — excluding
    /// `retire_on_android_platform_init` successes, `pre_android_init`
    /// failures, and `no_attempt_deadline` failures (see
    /// [`Self::can_join_as_successor`]) — so delayed post-bootstrap siblings
    /// share one outcome without inheriting pre-bootstrap outcomes, expired
    /// no-attempt timeouts, or (in a never-ready process) a shorter-deadline
    /// sibling's completed error. A slot that completed as a non-retirable
    /// cache-only success ran no handshake, so the forced-refresh successor
    /// linked on it is shared by every sibling parked on it and its completed
    /// outcome is reused regardless of readiness (the same exclusions apply,
    /// and a completed `Timeout` or `ClockFault` is not shared without
    /// readiness, so a sibling with budget left runs its own handshake).
    post_init_successor: Mutex<Option<Arc<HandshakeSlot>>>,
    /// Whether this slot was minted as a retry successor (from a
    /// `retry_origin` in `SessionTable::elect_or_join`). Preserving this
    /// provenance lets a caller that joined this slot directly via
    /// `inflight[key]` (with no `retry_origin` of its own) use the slot as its
    /// retry origin if the retry leader hits `no_attempt_deadline`, without
    /// broadening retry eligibility to unrelated non-retry slots.
    retry_successor: bool,
}

#[derive(Clone, Debug)]
enum SlotSuccess {
    Fresh(HandshakeSlotOk),
    /// The newly elected query leader found a usable session. Queries
    /// may draw from it; forced warm-ups still need a real handshake.
    /// The session's retirement flag travels with the outcome so a
    /// retirable pre-bootstrap session keeps the Android retry origin
    /// that a `Fresh` retirable outcome would have kept.
    CacheHit {
        retire_on_android_platform_init: bool,
    },
}

impl SlotSuccess {
    fn retire_on_android_platform_init(&self) -> bool {
        match self {
            Self::Fresh(ok) => ok.retire_on_android_platform_init,
            Self::CacheHit {
                retire_on_android_platform_init,
            } => *retire_on_android_platform_init,
        }
    }
}

impl HandshakeSlot {
    fn new() -> Self {
        Self::with_retry_successor(false)
    }

    fn new_retry_successor() -> Self {
        Self::with_retry_successor(true)
    }

    fn with_retry_successor(retry_successor: bool) -> Self {
        Self {
            result: Mutex::new(None),
            cv: Condvar::new(),
            phase: PhaseReporter::new(),
            retired: AtomicBool::new(false),
            post_init_successor: Mutex::new(None),
            retry_successor,
        }
    }

    fn is_retry_successor(&self) -> bool {
        self.retry_successor
    }

    /// Park until the leader publishes a result or `deadline` elapses.
    /// Returns `Ok(Some(result_clone))` when a result is available,
    /// `Ok(None)` on deadline expiry, and `Err` when the waiter's
    /// strict clock faulted on a wake — the waiter is then failed by
    /// the caller rather than re-parked against a budget it can no
    /// longer measure. Each waiter receives an independent `Clone` of
    /// the leader's `Result`.
    ///
    /// Every pass, including the one that finds a published result,
    /// reads the clock before anything is returned. The warm-cookies
    /// waiter hands the payload straight back without re-entering a
    /// clock-reading cache path, so this read is the only place a
    /// generation change during the park, or a result published after
    /// the waiter's own deadline, can fail or expire the waiter
    /// instead of being returned as a success.
    fn wait_until(
        &self,
        clock: &SequentialReader,
        deadline: BootInstant,
    ) -> Result<Option<Result<SlotSuccess, HandshakeSlotErr>>, ClockFault> {
        let mut g = lock_recover(&self.result);
        loop {
            // Sleep-aware remaining: a waiter parked across device
            // suspend must unpark against the caller's wall-clock
            // budget, not an `Instant` budget that froze while the
            // device slept. `Condvar::wait_timeout` itself is
            // suspend-frozen, hence the surrounding loop re-reads the
            // boot clock on every wake and re-parks for whatever is
            // genuinely left.
            let remaining = clock.remaining_until(deadline)?;
            if remaining.is_zero() {
                return Ok(None);
            }
            if let Some(r) = g.as_ref() {
                return Ok(Some(r.clone()));
            }
            let (next_g, _) = self
                .cv
                .wait_timeout(g, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            g = next_g;
        }
    }

    /// Publish the leader's result and wake every parked waiter. Idempotent;
    /// a second `complete` is silently ignored so the LeaderGuard's Drop
    /// path can fire after a normal explicit completion without
    /// clobbering the published value.
    fn complete(&self, result: Result<SlotSuccess, HandshakeSlotErr>) {
        let mut g = lock_recover(&self.result);
        if g.is_none() {
            *g = Some(result);
            self.cv.notify_all();
        }
    }

    /// Returns `true` if a waiter consulting `post_init_successor` may join
    /// this slot:
    /// - Any in-flight (`None`) successor is always joinable.
    /// - A completed successor is joinable only when it is a genuine
    ///   post-bootstrap outcome (not `retire_on_android_platform_init` on
    ///   `Ok`, and neither `no_attempt_deadline` nor `pre_android_init` on
    ///   `Err`) *and* `can_reuse_completed()` reports that Android JNI
    ///   bootstrap is ready. The `result` guard is dropped before invoking
    ///   `can_reuse_completed`.
    fn can_join_as_successor(&self, can_reuse_completed: impl FnOnce() -> bool) -> bool {
        let completed_post_init = {
            let g = lock_recover(&self.result);
            match g.as_ref() {
                None => return true,
                Some(Ok(SlotSuccess::Fresh(ok))) => !ok.retire_on_android_platform_init,
                Some(Ok(SlotSuccess::CacheHit { .. })) => false,
                Some(Err(err)) => !err.no_attempt_deadline && !err.pre_android_init,
            }
        };
        completed_post_init && can_reuse_completed()
    }

    /// Whether this slot completed by serving an already-installed session
    /// that is not retirable on Android JNI bootstrap. No handshake ran on
    /// it, so a retry successor linked here is a forced refresh that every
    /// sibling parked on this slot may share, whether or not Android
    /// bootstrap has completed (see [`Self::can_join_as_successor`] for the
    /// outcomes a completed successor still never shares, and
    /// [`Self::completed_outcome_is_caller_independent`] for the further
    /// condition on the readiness bypass).
    fn completed_cache_only(&self) -> bool {
        matches!(
            lock_recover(&self.result).as_ref(),
            Some(Ok(SlotSuccess::CacheHit {
                retire_on_android_platform_init: false
            }))
        )
    }

    /// Whether this slot's completed result says nothing about the leader's
    /// own time budget or clock reader: a success, or a failure other than
    /// `Timeout` and `ClockFault`. A `Timeout` reflects the leader's deadline
    /// (a longer-budget sibling still has time to run its own handshake) and
    /// a `ClockFault` reflects the leader's reader, so neither is handed to a
    /// sibling that only resumes after the leader has finished. Server-side
    /// failures are, since a retry moments later would most likely repeat
    /// them. An in-flight slot has no outcome yet and reports `false`.
    fn completed_outcome_is_caller_independent(&self) -> bool {
        match lock_recover(&self.result).as_ref() {
            None => false,
            Some(Ok(_)) => true,
            Some(Err(err)) => !matches!(
                err.error,
                NtsError::Timeout { .. } | NtsError::ClockFault { .. }
            ),
        }
    }

    /// The phase the leader was most recently observed in, mapped onto
    /// the public [`TimeoutPhase`] taxonomy, for a waiter whose per-call
    /// deadline expired while parked on this slot. Reads the leader's
    /// advisory [`PhaseReporter`] (`Relaxed`, monotonic) and routes it
    /// through the existing `KeTimeoutPhase → TimeoutPhase` mapping. A
    /// leader still in (or stuck on) DNS yields `DnsTimeout`; one in the
    /// connect loop yields `Connect`; in the TLS handshake `Tls`; in the
    /// record exchange `KeRecordIo`.
    fn waiter_timeout_phase(&self) -> TimeoutPhase {
        self.phase.current().into()
    }
}

/// RAII cleanup for the leader path. Removes its own `inflight` slot
/// when the leader finishes (success or failure), but only while that
/// slot is still the one registered for the key: `invalidate` and
/// `clear` detach a slot, and a replacement leader may have registered
/// since. If the leader's `establish_session` panics or the leader
/// returns early without calling `complete`, the guard signals waiters
/// with an `Internal` error so they unpark and surface a meaningful
/// failure rather than blocking against the slot until their per-call
/// deadline elapses.
struct LeaderGuard<'a> {
    table: &'a SessionTable,
    key: SessionKey,
    slot: Arc<HandshakeSlot>,
    completed: bool,
}

impl<'a> LeaderGuard<'a> {
    fn new(table: &'a SessionTable, key: SessionKey, slot: Arc<HandshakeSlot>) -> Self {
        Self {
            table,
            key,
            slot,
            completed: false,
        }
    }

    /// Atomically (with respect to phase-B role election) publish
    /// `result` to the slot and remove the inflight registration, if it
    /// is still this slot's (a detached slot leaves a replacement's
    /// registration alone). After this call the `Drop` impl is a no-op,
    /// so the leader can safely return without re-completing.
    ///
    /// The publish-then-remove sequence runs under one critical
    /// section on `inflight` so no new caller arriving in phase B can
    /// observe the transient state where the slot has *already been
    /// published* but the inflight entry is *still registered*. If
    /// that observation were possible the new caller would become a
    /// waiter on the now-stale slot, immediately receive the
    /// published result, loop back to phase A, find the cookie pool
    /// already drained by faster siblings, re-enter phase B, and find
    /// the same stale slot still there — busy-spinning until the
    /// leader's `inflight.remove` finally lands. Holding `inflight`
    /// across the slot publish (`HandshakeSlot::complete`'s own slot
    /// mutex is acquired briefly inside) collapses both transitions
    /// into a single atomic step against any phase-B observer. Lock
    /// order is `inflight` outer → slot mutex inner; no other call
    /// site acquires both, so this is the only site that fixes the
    /// ordering and there is no deadlock risk against the waiter
    /// path (which releases `inflight` before parking on the slot).
    fn complete(&mut self, result: Result<HandshakeSlotOk, HandshakeSlotErr>) {
        self.publish(result.map(SlotSuccess::Fresh));
    }

    fn publish(&mut self, result: Result<SlotSuccess, HandshakeSlotErr>) {
        let mut g = lock_recover(&self.table.inflight);
        self.slot.complete(result);
        // Invalidation may already have detached us and elected a replacement.
        if g.get(&self.key)
            .is_some_and(|slot| Arc::ptr_eq(slot, &self.slot))
        {
            g.remove(&self.key);
        }
        self.completed = true;
    }
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            // Leader path aborted before publishing (panic in
            // `establish_session`, early `?` propagation, etc.). Clean
            // up the inflight slot and surface a sentinel error so
            // waiters can unpark immediately rather than spinning on
            // their per-call deadline against a stale slot.
            //
            // Same publish-then-remove-under-`inflight` discipline as
            // `complete` above: the two transitions must be atomic
            // against any phase-B observer or a new caller could
            // become a waiter on a slot whose result is already
            // published-but-not-yet-cleared and busy-spin until the
            // remove lands.
            self.complete(Err(HandshakeSlotErr::non_retriable(NtsError::Internal(
                "singleflight leader aborted before publishing a result".into(),
            ))));
        }
    }
}

/// Time-to-live for an entry in the [`SeenUidCache`]. An accepted
/// response's Unique Identifier is remembered for this long as a
/// defense-in-depth replay guard (NTS-40 / Finding #2); once it
/// elapses the entry is pruned and that UID would be accepted again.
/// Sized to comfortably exceed any plausible request/response round
/// trip — the per-call `timeout_ms` ceiling is far smaller — while
/// keeping the cache "short-lived" so it cannot grow without bound.
const SEEN_UID_TTL: Duration = Duration::from_secs(300);

/// Hard ceiling on the number of Unique Identifiers retained in the
/// [`SeenUidCache`]. Bounds worst-case memory under sustained
/// high query rates: once the cache is full the oldest entry is
/// evicted FIFO to make room, shrinking the replay-detection window
/// for the least-recently-seen UID rather than growing without
/// bound. 4096 × a 32-octet UID ≈ a few hundred KiB.
const SEEN_UID_CAP: usize = 4096;

/// Short-lived in-memory set of Unique Identifiers from server
/// responses this table has already accepted.
///
/// Layered above the per-request UID echo check in
/// [`parse_server_response`] and the AEAD seal as a defense-in-depth
/// replay guard (NTS-40 / Finding #2). The post-AEAD replay
/// protection otherwise rests entirely on two *echo* checks — the
/// response must echo the request's Unique Identifier (RFC 8915 §5.3)
/// and its `origin_timestamp` must echo the request's
/// `transmit_timestamp` (RFC 5905 §8) — neither of which keeps any
/// cross-request state. Their replay resistance therefore *assumes*
/// the client mints a unique UID per request but does not *enforce*
/// it: a CSPRNG failure or caller bug that reused a UID (alongside a
/// reused transmit timestamp) could let a previously-captured
/// response pass both echoes. Remembering accepted UIDs converts that
/// assumption into an enforced invariant within the TTL window — a
/// response whose UID was already accepted is rejected before its
/// (necessarily stale) cookies are deposited.
///
/// The AEAD remains the primary guarantee: a replay must still verify
/// under the session's S2C key, so this cache is strictly additive.
/// It is keyed on the raw UID bytes (globally unique 32-octet random
/// values per RFC 8915 §5.3) and is intentionally *not* partitioned
/// by host — a UID collision across hosts is exactly as unlikely as
/// within one, and a single global set is both simpler and strictly
/// more conservative than a per-host one.
struct SeenUidCache {
    /// UIDs in insertion order paired with their insertion instant,
    /// for age-based (TTL) and capacity-based (FIFO) pruning. The
    /// front is always the oldest entry. The UID bytes are held behind
    /// an `Arc<[u8]>` shared with `seen`, so each UID is heap-allocated
    /// once and both collections only carry a refcount bump.
    ///
    /// Timestamps are [`BootInstant`] readings rather than
    /// `std::time::Instant` so entries keep ageing while the device is
    /// suspended. Under `Instant` a cache populated before a long sleep
    /// retained its UIDs for the sleep duration plus the TTL, holding
    /// memory that the ceiling below only bounds in the worst case.
    order: VecDeque<(Arc<[u8]>, BootInstant)>,
    /// Membership index over the same UIDs for O(1) duplicate
    /// detection. Kept in lockstep with `order` and sharing its
    /// backing allocation via `Arc<[u8]>`.
    seen: HashSet<Arc<[u8]>>,
}

impl SeenUidCache {
    fn new() -> Self {
        Self {
            order: VecDeque::new(),
            seen: HashSet::new(),
        }
    }

    /// Drop entries older than [`SEEN_UID_TTL`] relative to `now`, and
    /// entries stamped under a generation other than `now`'s. Entries
    /// are pushed in non-decreasing `now` order (generation first, then
    /// micros), so the front is always the oldest and a single
    /// front-to-back walk that stops at the first still-live entry
    /// suffices.
    ///
    /// This pass is TTL-only: the [`SEEN_UID_CAP`] ceiling is enforced
    /// separately, on the insertion path in [`note`](Self::note), so a
    /// rejected duplicate never evicts an unrelated UID (which would
    /// silently shrink the replay-detection window).
    ///
    /// A *foreign* entry — stamped before a clock fault or a bridge
    /// reset retired its generation — cannot be aged, only retired, so
    /// it is dropped like an expired one. A front entry stamped *later*
    /// than `now` under the same generation is a clock regression:
    /// `note` samples `now` under the same lock that guards insertion,
    /// so the two readings are in program order and a reversed pair
    /// means the source went backwards. That is reported, not
    /// tolerated, and the caller fails the operation.
    fn prune(&mut self, now: BootInstant) -> Result<(), ClockFault> {
        while let Some((_, inserted)) = self.order.front() {
            match now.checked_duration_since(*inserted) {
                Ok(age) if age >= SEEN_UID_TTL => {}
                Ok(_) => break,
                Err(ClockFault::GenerationChanged { .. }) => {}
                Err(fault) => return Err(fault),
            }
            if let Some((uid, _)) = self.order.pop_front() {
                self.seen.remove(&uid);
            }
        }
        Ok(())
    }

    /// Record `uid` as seen at `now`, returning `Ok(true)` if it was
    /// newly recorded (accept the response) or `Ok(false)` if it was
    /// already present within the TTL window (replay — reject the
    /// response). `Err` means `now` could not be ordered against the
    /// cache — it regressed below the newest entry — and nothing was
    /// inserted; the caller fails the operation.
    ///
    /// TTL pruning runs first so an expired prior sighting does not
    /// spuriously flag a replay. The [`SEEN_UID_CAP`] ceiling is
    /// enforced only once the UID is confirmed new and about to be
    /// inserted, so a rejected duplicate leaves the existing window
    /// untouched. The UID is heap-allocated once as an `Arc<[u8]>` and
    /// shared between `seen` and `order`.
    fn note(&mut self, uid: &[u8], now: BootInstant) -> Result<bool, ClockFault> {
        self.prune(now)?;
        // Preserve the non-decreasing-`now` invariant `prune` relies on
        // against the newest entry, not just the oldest: `prune` stops
        // at the first live entry, so a `now` behind the back would
        // otherwise be pushed unnoticed. After `prune` every surviving
        // entry shares `now`'s generation, so the only error here is a
        // regression.
        if let Some((_, newest)) = self.order.back() {
            now.checked_duration_since(*newest)?;
        }
        if self.seen.contains(uid) {
            return Ok(false);
        }
        while self.order.len() >= SEEN_UID_CAP {
            if let Some((evicted, _)) = self.order.pop_front() {
                self.seen.remove(&evicted);
            }
        }
        let shared: Arc<[u8]> = Arc::from(uid);
        self.seen.insert(Arc::clone(&shared));
        self.order.push_back((shared, now));
        Ok(true)
    }
}

/// Hard ceiling on the number of cached sessions a single
/// [`SessionTable`] retains. Once the table is full, installing a new
/// session evicts the least-recently-used entry (by [`Session::atime`])
/// to make room.
///
/// Without a ceiling the process-wide default client retains every
/// `host:port` ever queried until process death; the AEAD keys and
/// cookie jars are individually small, but a caller that rotates
/// through many servers (or that derives host strings from untrusted
/// input) accumulates them without bound. 64 entries comfortably
/// exceeds any plausible working set — the documented usage pattern is
/// a handful of NTS servers — while keeping worst-case retention
/// bounded and predictable.
const SESSION_TABLE_CAP: usize = 64;

/// Idle time-to-live for a cached session. An entry not drawn from by
/// a successful checkout within this window is dropped on the next
/// table mutation, releasing its AEAD keys and cookie jar.
///
/// Complements [`SESSION_TABLE_CAP`]: the cap bounds a table under
/// churn, the TTL bounds one that went quiet. 24 hours is long enough
/// that a normally-scheduled periodic sync never pays a re-handshake
/// it would not otherwise have paid, and short enough that a
/// backgrounded app does not hold key material across days of
/// inactivity.
const SESSION_TABLE_IDLE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Enforce the [`SESSION_TABLE_IDLE_TTL`] and [`SESSION_TABLE_CAP`]
/// bounds on `map`, relative to `now`.
///
/// Runs in two passes. The first drops every entry whose
/// [`Session::atime`] is at least [`SESSION_TABLE_IDLE_TTL`] old. The
/// second, only if the table is still at or above the cap, repeatedly
/// removes the entry with the oldest `atime` until `cap_headroom`
/// slots remain free — `1` when the caller's insert will grow the
/// table, `0` when it replaces an existing key or only needs the
/// table brought back within bounds. Install sites derive that from
/// `contains_key` rather than passing `1` unconditionally: an
/// overwrite leaves the length unchanged, so reserving a slot for it
/// would evict an unrelated entry and hold the table one below the
/// cap for no gain.
///
/// Dropping the [`Session`] releases its AEAD keys (`ZeroizeOnDrop`)
/// and its [`CookieJar`], so eviction is also the secret-retention
/// bound, not merely a memory one.
///
/// The LRU pass is a linear scan per eviction rather than an
/// order-maintaining structure. With [`SESSION_TABLE_CAP`] at 64 and
/// evictions occurring only on the (already handshake-bound) install
/// path, an O(n) scan under a lock already held is far cheaper than
/// the bookkeeping a `VecDeque` shadow order would add to every cache
/// hit — and it cannot desynchronise from the map.
///
/// This full sweep is install-only for that reason. The TTL is also
/// enforced per-key on the cache-hit path in `checkout_with`, which
/// costs one comparison against the entry already looked up: without
/// it a table that went quiet past the TTL would serve the stale
/// session and refresh its `atime`, so the entry would never age out.
///
/// Ages are strict: an entry whose `atime` was stamped under a
/// generation other than `now`'s is *foreign* — it cannot be aged, only
/// retired — and is dropped in the first pass like an expired one. An
/// `atime` later than `now` under the same generation is a clock
/// regression: callers sample `now` under the same `map` lock that
/// guards every `atime` write, so the pair is in program order and a
/// reversed pair means the source went backwards. Such entries are
/// dropped too, and the fault is returned so the caller aborts its
/// install (the harvested session is dropped, zeroizing its keys)
/// rather than stamping a new entry on a clock that just failed.
fn prune_sessions(
    map: &mut HashMap<SessionKey, Session>,
    now: BootInstant,
    cap_headroom: usize,
) -> Result<(), ClockFault> {
    let mut regression = None;
    map.retain(|_, s| match now.checked_duration_since(s.atime) {
        Ok(age) => age < SESSION_TABLE_IDLE_TTL,
        Err(ClockFault::GenerationChanged { .. }) => false,
        Err(fault) => {
            regression.get_or_insert(fault);
            false
        }
    });
    if let Some(fault) = regression {
        return Err(fault);
    }
    let limit = SESSION_TABLE_CAP.saturating_sub(cap_headroom);
    while map.len() > limit {
        let Some(oldest) = map
            .iter()
            .min_by_key(|(_, s)| s.atime)
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        map.remove(&oldest);
    }
    Ok(())
}

/// Per-host, policy-scoped session table keyed by `(host:port,
/// verification_time)` so two specs with different KE ports — or calls
/// with distinct [`VerificationTime`] policies — stay isolated even when
/// they share a hostname. Only an opted-in query may draw from an earlier
/// floor, and only after a new check, without changing the cache key.
///
/// Bounded: at most [`SESSION_TABLE_CAP`] (64) entries total across all
/// hosts and verification-time policies, each dropped once idle for
/// [`SESSION_TABLE_IDLE_TTL`] (24 hours). See [`prune_sessions`] for the
/// eviction policy. By default, advancing an `AtLeast` floor creates new
/// keys per floor until old entries age out, are LRU-evicted, or are
/// cleared via [`invalidate`](Self::invalidate) (which drops all policy
/// entries for a host) or [`clear`](Self::clear).
///
/// Each [`NtsClient`] owns one `SessionTable`; the convenience
/// top-level entry points ([`nts_query`], [`nts_warm_cookies`])
/// delegate to a process-wide default client, and the cache-layer
/// unit tests in this module reach that same default table through
/// a `#[cfg(test)]`-gated `default_session_table()` shim (private to
/// the crate; not part of the documented surface). The `Mutex`
/// provides interior mutability so client methods take `&self`
/// rather than `&mut self` and concurrent calls against the same
/// client serialize only for the brief window each cache lookup
/// needs.
///
/// `pub(crate)` so the FRB-generated dispatcher in
/// `rust/src/frb_generated.rs` (a sibling module of `crate::api::nts`)
/// can name the type, but not `pub` so downstream Rust crates do not
/// see it. Marked `#[flutter_rust_bridge::frb(ignore)]` so FRB does
/// not emit a public Dart binding for the type — without the ignore,
/// the private `NtsClient.table` field is enough to make FRB's parser
/// pull `SessionTable` into the bindable surface.
#[flutter_rust_bridge::frb(ignore)]
pub(crate) struct SessionTable {
    floor_verifier: Option<BundledFloorVerifier>,
    map: Mutex<HashMap<SessionKey, Session>>,
    /// Per-key singleflight registry. Holds an `Arc<HandshakeSlot>` for
    /// every `(host:port, verification_time)` whose handshake is
    /// currently in flight, so concurrent `checkout` / `warm_cookies`
    /// calls against the same key and verification-time policy park on
    /// the existing slot instead of each running their own duplicate KE
    /// handshake, while distinct verification-time policies stay
    /// isolated. The inflight slot is removed atomically with the
    /// leader's `complete` step (see `LeaderGuard`); the `map` and
    /// `inflight` mutexes are deliberately *not* held simultaneously
    /// to avoid lock-order discipline.
    inflight: Mutex<HashMap<SessionKey, Arc<HandshakeSlot>>>,
    /// Short-lived replay guard over accepted-response Unique
    /// Identifiers (NTS-40 / Finding #2). See [`SeenUidCache`] for the
    /// threat model. Its mutex is independent of `map` / `inflight`
    /// and is taken alone, briefly, in [`note_unique_id`](Self::note_unique_id),
    /// never while either of the others is held — so it adds no
    /// lock-ordering obligation.
    seen_uids: Mutex<SeenUidCache>,
}

impl SessionTable {
    fn new() -> Self {
        Self {
            floor_verifier: None,
            map: Mutex::new(HashMap::new()),
            inflight: Mutex::new(HashMap::new()),
            seen_uids: Mutex::new(SeenUidCache::new()),
        }
    }
}

/// Owned NTS client handle.
///
/// Each `NtsClient` owns its own session table, so two instances never
/// share cookie or key state. The handle is safe to use from multiple
/// threads concurrently — the inner table is mutex-guarded — and
/// methods take `&self`, so a single `NtsClient` can be shared by
/// reference (or via `Arc`) across the application.
///
/// The convenience top-level functions `nts_query` and
/// `nts_warm_cookies` (`ntsQuery` / `ntsWarmCookies` on the Dart
/// side) delegate to a process-wide default client. Construct an
/// explicit `NtsClient` when you need test isolation, the ability
/// to drop cached sessions on demand via `invalidate` / `clear`,
/// or scope-bounded session ownership.
///
/// `Default` is intentionally not derived so FRB does not surface a
/// `default_()` static factory in the generated Dart bindings;
/// `new` (which becomes the synchronous `NtsClient()` default
/// constructor on the Dart side) is the canonical constructor on
/// both sides.
pub struct NtsClient {
    table: SessionTable,
    /// Trust-anchor policy applied to every handshake this client
    /// initiates. Set immutably at construction; the only way to
    /// change it is to mint a new client. Plumbed down through
    /// `query`/`warm_cookies` → `nts_*_inner` → `SessionTable::checkout`
    /// → `establish_session` → `KeRequest::trust_mode` →
    /// `build_tls_config`. New in 3.0.0.
    ///
    /// Stored as the internal `KeTrustMode` (a crate-internal type
    /// with no Dart-side counterpart, distinct from the public
    /// `TrustMode` which is the wire-facing enum) so the per-`query`
    /// / per-`warm_cookies` plumbing clones a `KeTrustMode`
    /// — whose `Custom` variant holds the roots bundle behind an
    /// `Arc<[u8]>` — instead of the public `Vec<u8>` variant.
    /// Per-call cost is therefore O(1) atomic refcount bump
    /// regardless of bundle size. The single `Vec<u8>` → `Arc<[u8]>`
    /// materialization happens once, at construction time, inside
    /// the `From<TrustMode> for KeTrustMode` impl. The reverse
    /// conversion runs only when the public [`NtsClient::trust_mode`]
    /// getter (`NtsClient.trustMode` on Dart) is called, which is a
    /// diagnostics path rather than a hot loop.
    trust_mode: KeTrustMode,
    /// Cryptographic posture applied to every handshake this client
    /// initiates. Set immutably at construction; defaults to
    /// [`KeCryptoPolicy::Standard`].
    crypto_policy: KeCryptoPolicy,
    /// `true` for the process-wide default singleton client returned
    /// by [`default_nts_client`]; `false` for every caller-minted
    /// client. Drives whether the resolved session trust-backend value
    /// from completed session checkouts (before the NTP exchange) and
    /// warm-cookies results is recorded into the process-global trust
    /// state for [`nts_trust_status`] to surface — only the singleton's
    /// recorded backend events contribute to that observable, so
    /// multi-client deployments can distinguish singleton-path
    /// attribution from custom-client attribution.
    is_default: bool,
}

impl NtsClient {
    /// Construct a fresh client with an empty session table and the
    /// default trust-anchor policy ([`TrustMode::PlatformWithFallback`])
    /// and cryptographic policy ([`CryptoPolicy::Standard`]).
    ///
    /// Marked `#[flutter_rust_bridge::frb(sync)]` so the generated
    /// Dart side exposes this as the `NtsClient()` default
    /// constructor (synchronous; no isolate hop) rather than as an
    /// `await NtsClient.newInstance()` static factory.
    ///
    /// Use [`NtsClient::with_trust_mode`] or [`NtsClient::with_policy`]
    /// to opt into stricter trust or cryptographic policies. The
    /// top-level convenience functions ([`nts_query`],
    /// [`nts_warm_cookies`]) always go through a default-mode singleton
    /// and are unaffected.
    #[flutter_rust_bridge::frb(sync)]
    pub fn new() -> Self {
        Self {
            table: SessionTable::new(),
            trust_mode: KeTrustMode::PlatformWithFallback,
            crypto_policy: KeCryptoPolicy::Standard,
            is_default: false,
        }
    }

    /// Construct a fresh client with the caller-selected
    /// [`TrustMode`] policy and [`CryptoPolicy::Standard`]. Equivalent
    /// to [`NtsClient::new`] when
    /// `trust_mode == TrustMode::PlatformWithFallback`; produces a
    /// strict-mode client when `trust_mode ==
    /// TrustMode::PlatformOnly`.
    ///
    /// Marked `#[flutter_rust_bridge::frb(sync)]` so the generated
    /// Dart side exposes this as a synchronous factory rather than
    /// an `await` constructor — `NtsClient.withTrustMode(TrustMode...)`
    /// (the wrapper layer further smooths this into a named-parameter
    /// optional on the Dart `NtsClient` constructor).
    #[flutter_rust_bridge::frb(sync)]
    pub fn with_trust_mode(trust_mode: TrustMode) -> Self {
        Self::with_policy(trust_mode, CryptoPolicy::Standard)
    }

    /// Construct a fresh client with caller-selected [`TrustMode`] and
    /// [`CryptoPolicy`]. Both choices are immutable for the life of the
    /// client.
    #[flutter_rust_bridge::frb(sync)]
    pub fn with_policy(trust_mode: TrustMode, crypto_policy: CryptoPolicy) -> Self {
        Self {
            table: SessionTable::new(),
            trust_mode: trust_mode.into(),
            crypto_policy: crypto_policy.into(),
            is_default: false,
        }
    }

    /// Opt in to checking the original bundled certificate chain locally on
    /// queries with a higher AtLeast floor. Warm-ups still perform fresh KE.
    #[flutter_rust_bridge::frb(sync)]
    pub fn with_bundled_revalidation(crypto_policy: CryptoPolicy) -> Self {
        let mut client = Self::with_policy(TrustMode::BundledOnly, crypto_policy);
        // If construction fails, leave the optimisation off. Normal KE still
        // requires the same bundled verifier and reports construction failures.
        client.table.floor_verifier = BundledFloorVerifier::new(client.crypto_policy).ok();
        client
    }

    /// Trust-anchor policy this client was constructed with. Useful
    /// for diagnostics and for callers that round-trip a client
    /// handle through their own configuration layer and need to
    /// re-derive the policy without keeping a parallel record.
    ///
    /// The returned `TrustMode::Custom` (`TrustMode.custom` on Dart)
    /// re-materializes the roots bundle as a `Vec<u8>` for the FRB
    /// wire shape, so this call is O(bundle size). It is intended
    /// for diagnostics only; the per-handshake hot path stays on
    /// the internal `KeTrustMode` (crate-internal) and never reaches
    /// this getter.
    #[flutter_rust_bridge::frb(sync)]
    pub fn trust_mode(&self) -> TrustMode {
        self.trust_mode.clone().into()
    }

    /// Cryptographic policy this client was constructed with.
    #[flutter_rust_bridge::frb(sync)]
    pub fn crypto_policy(&self) -> CryptoPolicy {
        self.crypto_policy.into()
    }

    fn handshake_policy(&self) -> HandshakePolicy {
        HandshakePolicy {
            trust_mode: self.trust_mode.clone(),
            crypto_policy: self.crypto_policy,
            retain_peer_chain: self.table.floor_verifier.is_some(),
        }
    }

    /// Per-client equivalent of the top-level `nts_query`
    /// (`ntsQuery` on the Dart side).
    pub fn query(
        &self,
        spec: NtsServerSpec,
        timeout_ms: u32,
        dns_concurrency_cap: u32,
        verification_time: Option<VerificationTime>,
    ) -> Result<NtsTimeSample, NtsError> {
        nts_query_inner(
            &self.table,
            spec,
            timeout_ms,
            dns_concurrency_cap,
            self.handshake_policy(),
            self.is_default,
            verification_time,
        )
    }

    /// Per-client equivalent of the top-level `nts_warm_cookies`
    /// (`ntsWarmCookies` on the Dart side).
    pub fn warm_cookies(
        &self,
        spec: NtsServerSpec,
        timeout_ms: u32,
        dns_concurrency_cap: u32,
        verification_time: Option<VerificationTime>,
    ) -> Result<NtsWarmCookiesOutcome, NtsError> {
        nts_warm_cookies_inner(
            &self.table,
            spec,
            timeout_ms,
            dns_concurrency_cap,
            self.handshake_policy(),
            self.is_default,
            verification_time,
        )
    }

    /// Drop every cached session for `spec`'s `host:port` across all
    /// [`VerificationTime`] policies, if any. Returns `true` if at least
    /// one entry was removed, `false` if no session was cached for that
    /// host:port. The next `query` or `warm_cookies` (`query` /
    /// `warmCookies` on the Dart side) for that spec triggers a fresh
    /// NTS-KE handshake.
    ///
    /// Does not validate `spec`. An invalid spec (empty host or zero
    /// port) trivially has no cached session and returns `false`.
    ///
    /// Marked `#[flutter_rust_bridge::frb(sync)]` so cache
    /// invalidation does not pay an isolate-hop round-trip. Active
    /// handshakes for this endpoint may finish for existing callers,
    /// but cannot refill the cache or satisfy later callers.
    #[flutter_rust_bridge::frb(sync)]
    pub fn invalidate(&self, spec: NtsServerSpec) -> bool {
        self.table.invalidate(&spec)
    }

    /// Drop every cached session. Cheap; intended for test cleanup
    /// and for apps that want to release cached key material at a
    /// specific point rather than waiting for the table's own bounds.
    ///
    /// The table is already bounded — at most 64 sessions,
    /// least-recently-used evicted, each dropped once idle for 24
    /// hours — so `clear` is an eager control, not the only thing
    /// standing between a long-lived process and unbounded retention
    /// of cached keys and cookies.
    ///
    /// Marked `#[flutter_rust_bridge::frb(sync)]` for the same
    /// reason as `invalidate`. Retires active handshakes across all
    /// endpoints without cancelling calls already using them.
    #[flutter_rust_bridge::frb(sync)]
    pub fn clear(&self) {
        self.table.clear()
    }
}

/// Process-wide default `NtsClient`. Used by the top-level convenience
/// functions so existing `nts_query` / `nts_warm_cookies` callers keep
/// working unchanged after the per-client refactor.
///
/// Constructed with `is_default = true` so its successful checkouts and
/// warm-cookies calls record their resolved session trust backend into
/// the process-global trust state surfaced by [`nts_trust_status`];
/// caller-minted clients (which go through [`NtsClient::new`] /
/// [`NtsClient::with_trust_mode`] with `is_default = false`) do not
/// contribute to that observable so a multi-client deployment can
/// distinguish singleton-path attribution from custom-client
/// attribution.
fn default_nts_client() -> &'static NtsClient {
    static C: OnceLock<NtsClient> = OnceLock::new();
    C.get_or_init(|| NtsClient {
        table: SessionTable::new(),
        trust_mode: KeTrustMode::PlatformWithFallback,
        crypto_policy: KeCryptoPolicy::Standard,
        is_default: true,
    })
}

/// Cache-layer test accessor for the default client's table. Used by
/// the `#[cfg(test)]` `sessions` / `deposit_cookies` / `evict_session`
/// compatibility shims so the pre-refactor cache-layer unit tests in
/// this module keep operating on the same process-wide table the
/// top-level [`nts_query`] / [`nts_warm_cookies`] reach via
/// `default_nts_client().table`.
#[cfg(test)]
fn default_session_table() -> &'static SessionTable {
    &default_nts_client().table
}

/// Cache-layer test compatibility shim. The pre-refactor cache-layer
/// tests in this module poke the process-wide table directly via
/// `sessions().lock()`; rather than rewrite every test site, expose
/// the default client's inner mutex under the original name. Gated to
/// `#[cfg(test)]` so it is dead-stripped from release builds.
#[cfg(test)]
fn sessions() -> &'static Mutex<HashMap<SessionKey, Session>> {
    &default_session_table().map
}

fn session_key(spec: &NtsServerSpec) -> String {
    format!("{}:{}", spec.host, spec.port)
}

/// Text of the `InvalidSpec` raised for a host the TLS layer cannot use
/// as a server name. One constant so the up-front check in [`validate`]
/// and the handshake-time mapping in `From<KeError>` cannot drift apart.
const INVALID_HOST_MESSAGE: &str = "host is not a valid TLS server name: use a DNS name \
     (letters, digits, hyphens and dots; punycode for non-ASCII names) or an IP address";

fn validate(spec: &NtsServerSpec) -> Result<(), NtsError> {
    if spec.host.is_empty() {
        return Err(NtsError::InvalidSpec("host must be non-empty".into()));
    }
    if spec.port == 0 {
        return Err(NtsError::InvalidSpec("port must be non-zero".into()));
    }
    // The host doubles as the TLS server name (SNI and certificate
    // matching), and the handshake refuses one that does not parse. That
    // is a problem with the caller's input, not with the server's
    // protocol behaviour, so it is reported here as `InvalidSpec`, before
    // any DNS or network work, rather than surfacing later as a
    // `KeProtocol` failure. It is checked with the same parser the
    // handshake uses, so this rejects exactly the hosts the handshake
    // would have refused and no others.
    if ServerName::try_from(spec.host.as_str()).is_err() {
        return Err(NtsError::InvalidSpec(INVALID_HOST_MESSAGE.into()));
    }
    Ok(())
}

/// Validate and resolve a caller-supplied [`VerificationTime`] into the
/// crate-internal [`VerificationTimePolicy`] used by TLS certificate
/// verification, singleflight partitioning, and session-cache checks.
///
/// Both [`VerificationTime::Exact`] and [`VerificationTime::AtLeast`]
/// carry an epoch-milliseconds count that must lie in
/// `0..=MAX_VERIFICATION_TIME_MS` (`1970-01-01T00:00:00Z` through
/// `9999-12-31T23:59:59Z`). Negative or above-ceiling values fail up
/// front with [`NtsError::InvalidSpec`].
///
/// `rustls_pki_types::UnixTime` stores whole seconds:
/// - `Exact(ms)` truncates sub-second milliseconds (`ms / 1000`),
///   matching the historic `verificationTimeMs` behaviour.
/// - `AtLeast(ms)` rounds **up** to the next whole second
///   (`ms.div_ceil(1000)`) so `effective_now >= floor` always holds and
///   a sub-second floor is never silently weakened. Because
///   `MAX_VERIFICATION_TIME_MS` is an exact multiple of 1000, the
///   ceiling never exceeds `9999-12-31T23:59:59Z`.
fn validate_verification_time(
    verification_time: Option<VerificationTime>,
) -> Result<Option<VerificationTimePolicy>, NtsError> {
    let Some(vt) = verification_time else {
        return Ok(None);
    };
    let (label, ms, is_at_least) = match vt {
        VerificationTime::Exact(ms) => ("verificationTime (exact)", ms, false),
        VerificationTime::AtLeast(ms) => ("verificationTime (atLeast)", ms, true),
    };
    if ms < 0 {
        return Err(NtsError::InvalidSpec(format!(
            "{label} {ms} ms is negative; it must be a non-negative \
             count of milliseconds since the Unix epoch"
        )));
    }
    if ms > MAX_VERIFICATION_TIME_MS {
        return Err(NtsError::InvalidSpec(format!(
            "{label} {ms} ms exceeds the maximum of \
             {MAX_VERIFICATION_TIME_MS} (9999-12-31T23:59:59Z); it must be \
             a plausible count of milliseconds since the Unix epoch"
        )));
    }
    let ms_u64 = ms as u64;
    let policy = if is_at_least {
        VerificationTimePolicy::AtLeast(UnixTime::since_unix_epoch(Duration::from_secs(
            ms_u64.div_ceil(1000),
        )))
    } else {
        VerificationTimePolicy::Exact(UnixTime::since_unix_epoch(Duration::from_millis(ms_u64)))
    };
    Ok(Some(policy))
}

/// Single-use admission shared by the Dart timer and the native worker.
/// The synchronous constructor runs before FRB enqueues the blocking call.
#[flutter_rust_bridge::frb(opaque)]
pub struct NtsWorkerBudget {
    started: BootInstant,
    timeout: Duration,
    // Every reading taken for this call, from construction through each
    // timer poll to worker admission, as one sequence. A fresh reader per
    // poll would accept a backwards step that stays above `started`.
    history: SharedHistory,
    // Orders a poll's claim check and its read against the worker's claim
    // and read. Held across both halves of each, so no poll can pass the
    // check, lose the race to admission, and then read after the hand-off,
    // where the worker's own reader would never see that reading.
    handoff: Mutex<()>,
    claimed: AtomicBool,
}

impl NtsWorkerBudget {
    /// Anchor on the same sleep-aware coordinate used by the network pipeline.
    #[flutter_rust_bridge::frb(sync)]
    pub fn new(timeout_ms: u32) -> Result<Self, NtsError> {
        let clock = SequentialReader::bind();
        let started = clock
            .instant()
            .map_err(NtsError::clock_fault(ClockFaultStage::Admission, &clock))?;
        Ok(Self {
            started,
            timeout: effective_timeout(timeout_ms),
            history: SharedHistory::starting_at(started),
            handoff: Mutex::new(()),
            claimed: AtomicBool::new(false),
        })
    }

    /// Budget left at a fresh reading taken through `clock` and recorded in
    /// the call-wide history, so a reading below an earlier poll's or
    /// below the anchor is a clock fault, never a longer remainder.
    ///
    /// Every fault here is attributed to the generation the call started
    /// under, not to `clock`'s: a poll or worker that binds after a bridge
    /// reset holds a newer one.
    fn remaining(&self, clock: &SequentialReader) -> Result<Duration, NtsError> {
        let anchored = self.started.generation();
        let fault = |fault: ClockFault| NtsError::ClockFault {
            stage: ClockFaultStage::Admission,
            fault: fault.into(),
            generation: anchored,
            trust_backend: None,
        };
        // A job queued across an invalidation is refused before anything is
        // read. `clock` is bound to the live generation, so reading would
        // touch the source for a call that can no longer use the result, and
        // a source fault on that read would retire the new generation and
        // every context resolved under it.
        let live = generation();
        if live != anchored {
            return Err(fault(ClockFault::GenerationChanged {
                expected: anchored,
                observed: live,
            }));
        }
        let elapsed = self
            .history
            .read(clock)
            .and_then(|now| now.checked_duration_since(self.started))
            .map_err(fault)?;
        Ok(self.timeout.saturating_sub(elapsed))
    }

    /// None hands responsibility to the worker. Zero retires this queued
    /// call atomically, so even a later clock regression cannot revive it.
    #[flutter_rust_bridge::frb(sync)]
    pub fn pending_micros(&self) -> Result<Option<i64>, NtsError> {
        // Admission cannot claim between the check and the read below, so a
        // poll that finds the call unclaimed finishes reading before the
        // worker takes over, and no poll reads afterwards.
        let _handoff = lock_recover(&self.handoff);
        if self.claimed.load(Ordering::Acquire) {
            return Ok(None);
        }
        let remaining = self.remaining(&SequentialReader::bind());
        if !matches!(remaining, Ok(d) if !d.is_zero()) {
            self.claimed.store(true, Ordering::Release);
        }
        // Bounded by u32 milliseconds.
        remaining.map(|d| Some(d.as_micros() as i64))
    }

    /// Dispatch a query on the process-wide default client.
    pub fn query_default(
        &self,
        spec: NtsServerSpec,
        dns_concurrency_cap: u32,
        verification_time: Option<VerificationTime>,
    ) -> Result<NtsTimeSample, NtsError> {
        self.query(
            default_nts_client(),
            spec,
            dns_concurrency_cap,
            verification_time,
        )
    }

    /// Dispatch a query on the selected client.
    pub fn query(
        &self,
        client: &NtsClient,
        spec: NtsServerSpec,
        dns_concurrency_cap: u32,
        verification_time: Option<VerificationTime>,
    ) -> Result<NtsTimeSample, NtsError> {
        nts_query_inner(
            &client.table,
            spec,
            CallBudget::Queued(self),
            dns_concurrency_cap,
            client.handshake_policy(),
            client.is_default,
            verification_time,
        )
    }

    /// Dispatch a warm-up on the process-wide default client.
    pub fn warm_cookies_default(
        &self,
        spec: NtsServerSpec,
        dns_concurrency_cap: u32,
        verification_time: Option<VerificationTime>,
    ) -> Result<NtsWarmCookiesOutcome, NtsError> {
        self.warm_cookies(
            default_nts_client(),
            spec,
            dns_concurrency_cap,
            verification_time,
        )
    }

    /// Dispatch a warm-up on the selected client.
    pub fn warm_cookies(
        &self,
        client: &NtsClient,
        spec: NtsServerSpec,
        dns_concurrency_cap: u32,
        verification_time: Option<VerificationTime>,
    ) -> Result<NtsWarmCookiesOutcome, NtsError> {
        nts_warm_cookies_inner(
            &client.table,
            spec,
            CallBudget::Queued(self),
            dns_concurrency_cap,
            client.handshake_policy(),
            client.is_default,
            verification_time,
        )
    }
}

// Direct Rust calls start at entry; the public Dart wrappers already
// anchored the call before dispatch. Both feed the same absolute deadline.
enum CallBudget<'a> {
    Direct(u32),
    Queued(&'a NtsWorkerBudget),
}

impl From<u32> for CallBudget<'_> {
    fn from(ms: u32) -> Self {
        Self::Direct(ms)
    }
}

impl CallBudget<'_> {
    fn admit(self, clock: &SequentialReader) -> Result<(BootInstant, Duration), NtsError> {
        match self {
            Self::Direct(ms) => {
                let started = clock
                    .instant()
                    .map_err(NtsError::clock_fault(ClockFaultStage::Admission, clock))?;
                Ok((started, effective_timeout(ms)))
            }
            Self::Queued(budget) => {
                // Released on leaving this arm, before any network work.
                let _handoff = lock_recover(&budget.handoff);
                if budget.claimed.swap(true, Ordering::AcqRel) || budget.remaining(clock)?.is_zero()
                {
                    return Err(NtsError::Timeout {
                        phase: TimeoutPhase::BridgeSaturation,
                        trust_backend: None,
                    });
                }
                Ok((budget.started, budget.timeout))
            }
        }
    }
}

fn effective_timeout(timeout_ms: u32) -> Duration {
    let ms = if timeout_ms == 0 {
        DEFAULT_TIMEOUT_MS
    } else {
        timeout_ms
    };
    Duration::from_millis(ms.into())
}

/// Compute the budget left for the UDP-setup leg of [`nts_query`]
/// given the call-wide `total` and the wall-clock already consumed by
/// the KE phases (`elapsed`). Returns
/// `NtsError::Timeout { phase: TimeoutPhase::Ntp, trust_backend: None }` when the call-wide budget
/// has already been exhausted, since the next blocking syscall after
/// this point is the AEAD-NTPv4 `send`/`recv` round-trip — the same
/// phase tag `bind_connected_udp_using` would emit post-DNS once it
/// detected a zero remaining slice.
///
/// Extracted from the inline subtraction in [`nts_query`] purely so
/// the saturating arithmetic is unit-testable without standing up a
/// live KE responder; the regression this guards against is the
/// fresh-`timeout` re-arm that allowed a cold query's wall-clock to
/// reach ~2x the caller's budget before returning a timeout.
fn remaining_budget_or_ntp_timeout(
    total: Duration,
    elapsed: Duration,
) -> Result<Duration, NtsError> {
    total
        .checked_sub(elapsed)
        .filter(|d| !d.is_zero())
        .ok_or(NtsError::Timeout {
            phase: TimeoutPhase::Ntp,
            trust_backend: None,
        })
}

/// Re-arm a connected UDP socket's write timeout against the
/// call-wide wall-clock budget anchored at the start of
/// [`nts_query`], immediately before the `send`.
///
/// The companion to [`arm_recv_against_call_deadline`] on the
/// outbound leg. The bind-time write timeout written by
/// [`bind_connected_udp_using`] is anchored at bind completion, and
/// since 9.2 the T1 stamp and the C2S AEAD seal both sit between
/// that anchor and the `send`. The seal does no I/O, but the worker
/// can be preempted across it, so the bind-time value is stale by
/// an unbounded amount by the time the `send` is reached: without
/// this re-arm a blocking `send` could run for that full bind-time
/// budget on top of the time already spent, overshooting the single
/// wall-clock budget `timeout_ms` documents. Re-checking here also
/// means an already-lapsed budget fails with `Timeout(Ntp)` instead
/// of putting a packet on the wire the caller has stopped waiting
/// for.
///
/// Same contract as the recv-side helper: returns the re-armed
/// remaining budget, short-circuits with `Timeout(Ntp)` on an
/// exhausted budget without touching the socket, and surfaces a
/// failure to apply the timeout as `NtsError::Network`.
fn arm_send_against_call_deadline(
    socket: &UdpSocket,
    total: Duration,
    elapsed: Duration,
) -> Result<Duration, NtsError> {
    let remaining = remaining_budget_or_ntp_timeout(total, elapsed)?;
    socket
        .set_write_timeout(Some(remaining))
        .map_err(|e| NtsError::Network {
            message: format!("set_write_timeout for send: {e}"),
            trust_backend: None,
        })?;
    Ok(remaining)
}

/// Re-arm a connected UDP socket's read timeout against the
/// call-wide wall-clock budget anchored at the start of
/// [`nts_query`]. The bind-time timeout written by
/// [`bind_connected_udp_using`] is anchored at bind completion, so
/// without this re-arm a slow `send` or scheduling delay between
/// bind and the blocking `recv` lets the `recv` block for that
/// full bind-time budget on top of the time already spent —
/// overshooting the caller's `timeout_ms` contract even though the
/// `recv` itself respects its own (now stale) socket-level value.
///
/// Returns the re-armed remaining budget on success (also written
/// onto the socket) so callers can reuse it for diagnostics.
/// Short-circuits with `Timeout(Ntp)` when the call-wide budget has
/// already been consumed before `recv` even starts; surfaces a
/// failure to apply the timeout (extremely rare on a bound, connected
/// UDP socket) as `NtsError::Network`. On the short-circuit arm the
/// socket is left untouched so the caller-visible failure carries
/// the same phase tag whether the budget was exhausted just before
/// or just after the syscall would have been made.
fn arm_recv_against_call_deadline(
    socket: &UdpSocket,
    total: Duration,
    elapsed: Duration,
) -> Result<Duration, NtsError> {
    let remaining = remaining_budget_or_ntp_timeout(total, elapsed)?;
    socket
        .set_read_timeout(Some(remaining))
        .map_err(|e| NtsError::Network {
            message: format!("set_read_timeout for recv: {e}"),
            trust_backend: None,
        })?;
    Ok(remaining)
}

/// Resolve the FFI `dns_concurrency_cap` argument into a `usize`,
/// substituting [`DEFAULT_MAX_INFLIGHT_DNS_LOOKUPS`] when the caller
/// passes `0`. The default is sized for mobile (see the constant's
/// rustdoc); 0-as-default mirrors the convention `effective_timeout`
/// uses for `timeout_ms`.
fn effective_dns_concurrency_cap(dns_concurrency_cap: u32) -> usize {
    if dns_concurrency_cap == 0 {
        DEFAULT_MAX_INFLIGHT_DNS_LOOKUPS
    } else {
        dns_concurrency_cap as usize
    }
}

/// Whether a typed [`KeFailure`] should trigger a post-bootstrap retry for
/// waiters that wake after Android's JNI bootstrap succeeds.
///
/// Inspected *before* [`From<KeFailure>`] converts the error into [`NtsError`],
/// using the exact `due_to_uninit_android_jni` provenance recorded by
/// `build_tls_config_with_policy` (eliminating any race between an earlier
/// readiness sample and TLS-config construction):
/// - `PlatformOnly`: [`KeError::TrustBackendUnavailable`] with
///   `due_to_uninit_android_jni == true`.
/// - `PlatformWithFallback`: [`KeError::is_unknown_issuer_error`] attributed
///   to `KeTrustBackend::WebpkiRoots` with `due_to_uninit_android_jni == true`
///   (`phase_io_to_ke` unwraps `InvalidCertificate(UnknownIssuer)` into
///   `KeError::Tls`, which maps to `NtsError::KeProtocol`). Non-issuer
///   certificate errors (`Expired`, `NotValidForName`, etc.) and unrelated KE
///   protocol / I/O errors never trigger a retry.
/// - `BundledOnly`, `Custom`, and post-bootstrap native-verifier failures
///   never trigger a retry.
#[cfg(any(target_os = "android", test))]
fn should_retry_ke_failure_on_android_init(trust_mode: &KeTrustMode, failure: &KeFailure) -> bool {
    if !failure.due_to_uninit_android_jni {
        return false;
    }
    match trust_mode {
        KeTrustMode::PlatformOnly => matches!(failure.error, KeError::TrustBackendUnavailable(_)),
        KeTrustMode::PlatformWithFallback => {
            failure.trust_backend == Some(crate::nts::ke::KeTrustBackend::WebpkiRoots)
                && failure.error.is_unknown_issuer_error()
        }
        KeTrustMode::BundledOnly | KeTrustMode::Custom(_) => false,
    }
}

/// Convert a typed [`KeFailure`] into a [`HandshakeSlotErr`] while preserving
/// whether a post-bootstrap Android waiter should retry on it.
fn classify_ke_failure(trust_mode: &KeTrustMode, failure: KeFailure) -> HandshakeSlotErr {
    #[cfg(any(target_os = "android", test))]
    let retry_on_android_platform_init =
        should_retry_ke_failure_on_android_init(trust_mode, &failure);
    #[cfg(not(any(target_os = "android", test)))]
    let retry_on_android_platform_init = {
        let _ = trust_mode;
        false
    };
    let pre_android_init = failure.due_to_uninit_android_jni;
    HandshakeSlotErr {
        error: NtsError::from(failure),
        retry_on_android_platform_init,
        pre_android_init,
        no_attempt_deadline: false,
    }
}

/// Returns whether Android's JNI platform-verifier bootstrap has succeeded
/// (`false` on every non-Android platform).
fn android_platform_init_ready() -> bool {
    #[cfg(target_os = "android")]
    {
        crate::nts::trust_state::TRUST_STATE.android_platform_init_succeeded()
    }
    #[cfg(not(target_os = "android"))]
    {
        false
    }
}

/// Drive a complete NTS-KE handshake and convert its outcome into a [`Session`].
///
/// The KE driver offers AES-256-keyed AEADs ahead of AES-128-keyed ones:
/// AES-SIV-CMAC-512 (IANA ID 17, 64-byte key = two AES-256 subkeys, 128-bit
/// synthetic IV/tag), AES-256-GCM-SIV (IANA ID 31, 32-byte AES-256 key,
/// 128-bit tag), AES-SIV-CMAC-256 (IANA ID 15, the RFC 8915 §5.1 mandatory
/// baseline — 32-byte key split into two AES-128 subkeys, 128-bit tag), and
/// AES-128-GCM-SIV (IANA ID 30, 16-byte AES-128 key, 128-bit tag). Preferring
/// 256-bit AES keys provides ~128-bit Grover key-search margin (while
/// authentication remains bounded by each algorithm's 128-bit tag) on servers
/// that honour client preference, while keeping ID 15 in the offer list
/// preserves full RFC 8915 interoperability. The offered set
/// lives in [`OFFERED_AEAD_IDS`] (in `crate::nts::ke`) — adding or removing an
/// algorithm requires a single-site edit there, and the cross-surface invariant
/// tests in that module catch any drift between the offered list, the
/// `aead_key_len` lookup table, and the `AeadKey::from_keying_material`
/// constructor at CI time.
///
/// Returns the `Session` together with the per-phase wall-clock
/// breakdown reported by [`perform_handshake`] so callers
/// ([`checkout`], [`nts_warm_cookies`]) can fold the KE timings into
/// the [`PhaseTimings`] surface without re-instrumenting the
/// handshake.
///
/// `clock` is the operation's reader: the handshake deadline reads
/// through it, so the readings before, inside and after the
/// handshake form one sequence and a source that steps backwards
/// across the boundary is a [`ClockFault::Regression`] rather than
/// two separately-monotonic runs. `deadline` is the operation's
/// absolute endpoint on that reader, passed through to the KE driver
/// unchanged so the handshake's budget ends where the caller's does.
fn establish_session(
    clock: &SequentialReader,
    spec: &NtsServerSpec,
    deadline: BootInstant,
    dns_concurrency_cap: usize,
    policy: HandshakePolicy,
    verification_time: Option<VerificationTimePolicy>,
    reporter: Option<&PhaseReporter>,
) -> Result<(Session, KePhaseTimings), HandshakeSlotErr> {
    establish_session_with_handshake(
        clock,
        spec,
        deadline,
        dns_concurrency_cap,
        policy,
        verification_time,
        reporter,
        perform_handshake,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal test seam mirroring `establish_session` plus the handshake runner"
)]
fn establish_session_with_handshake<F>(
    clock: &SequentialReader,
    spec: &NtsServerSpec,
    deadline: BootInstant,
    dns_concurrency_cap: usize,
    policy: HandshakePolicy,
    verification_time: Option<VerificationTimePolicy>,
    reporter: Option<&PhaseReporter>,
    run_handshake: F,
) -> Result<(Session, KePhaseTimings), HandshakeSlotErr>
where
    F: FnOnce(&KeRequest, &SequentialReader) -> Result<KeOutcome, KeFailure>,
{
    let req = KeRequest {
        host: spec.host.clone(),
        port: spec.port,
        aead_algorithms: policy.crypto_policy.offered_aead_ids().to_vec(),
        deadline: Some(deadline),
        dns_concurrency_cap,
        trust_mode: policy.trust_mode,
        crypto_policy: policy.crypto_policy,
        verification_time_override: verification_time,
        retain_peer_chain: policy.retain_peer_chain,
        phase_reporter: reporter.cloned(),
    };
    let outcome: KeOutcome = run_handshake(&req, clock)
        .map_err(|failure| classify_ke_failure(&req.trust_mode, failure))?;
    let pre_android_init = outcome.fallback_due_to_uninit_android_jni;
    let trust_backend: TrustBackend = outcome.trust_backend.into();
    let c2s_key =
        AeadKey::from_keying_material(outcome.aead_id, &outcome.c2s_key).map_err(|e| {
            HandshakeSlotErr::non_retriable(NtsError::Internal(format!(
                "KE produced unusable C2S key: {e}"
            )))
            .with_pre_android_init(pre_android_init)
        })?;
    let s2c_key =
        AeadKey::from_keying_material(outcome.aead_id, &outcome.s2c_key).map_err(|e| {
            HandshakeSlotErr::non_retriable(NtsError::Internal(format!(
                "KE produced unusable S2C key: {e}"
            )))
            .with_pre_android_init(pre_android_init)
        })?;
    let mut jar = CookieJar::new();
    if outcome.cookies.is_empty() {
        // Handshake itself succeeded — the empty cookie pool is the
        // server's choice, so the failure carries the same trust-
        // backend attribution a successful sample would have shown.
        return Err(HandshakeSlotErr::non_retriable(NtsError::NoCookies {
            trust_backend: Some(trust_backend),
        })
        .with_pre_android_init(pre_android_init));
    }
    jar.put_many(outcome.cookies);
    // Flatten the typed `WarningCode`s to their raw `u16` wire values
    // once, here, rather than at each per-query read: the KE layer
    // keeps the typed representation so a future IANA assignment can
    // become a named variant without touching consumers, while the
    // API surface publishes the code numbers a caller can match
    // against that registry.
    let ke_warnings: Vec<u16> = outcome.warnings.iter().map(|w| w.as_u16()).collect();
    if !ke_warnings.is_empty() {
        // Deliberate deviation from RFC 8915 §4.1.4 (nts-lge4.10 /
        // NTS-264): §4.1.4 says unrecognized warning codes MUST be
        // treated as errors, whereas this client keeps the handshake,
        // logs at `warn`, and surfaces the raw codes on `keWarnings`.
        // The handshake succeeded despite these, so this is not an
        // error path. Logged at `warn` because an unrecognised code
        // means the peer is signalling something this client version
        // cannot interpret, which is worth an operator's attention.
        //
        // The warnings came from the KE peer, so the attributed host is
        // `spec.host` — the endpoint TLS was spoken to — under the same
        // `host=` key the "KE handshake ok" line and the `nts::query` /
        // `nts::warm` sites already use. `outcome.ntpv4_host` is the
        // *redirect target* whenever the response carried a Server
        // record (RFC 8915 §4.1.7), which is a different machine that
        // emitted nothing. It is appended under `ntp_host=`, again
        // matching the handshake-ok line, but only when it diverges, so
        // an operator can correlate the warning with the endpoint the
        // subsequent samples will name without the common non-redirect
        // case printing the same host twice.
        let redirect_note = ke_warning_redirect_note(&spec.host, &outcome.ntpv4_host);
        log::warn!(
            target: "nts::ke",
            "NTS-KE server sent {} warning record(s): host={}{} codes={:?}",
            ke_warnings.len(),
            spec.host,
            redirect_note,
            ke_warnings,
        );
    }
    let retire_on_android_platform_init = outcome.fallback_due_to_uninit_android_jni;
    let session = Session {
        generation: 0, // Assigned with `atime` by `Session::for_install`.
        aead_id: outcome.aead_id,
        c2s_key,
        s2c_key,
        ntpv4_host: outcome.ntpv4_host,
        ntpv4_port: outcome.ntpv4_port,
        ntp_address: NtpAddress::from_handshake(outcome.ke_peer, outcome.ntpv4_server_record),
        jar,
        trust_backend,
        ke_warnings,
        tls_key_exchange_group: outcome.tls_key_exchange_group,
        tls_cipher_suite: outcome.tls_cipher_suite,
        // Not a reading: the singleflight leader stamps `atime` from
        // the operation's strict reader under the `map` lock at
        // install. A legacy `BootInstant::now()` here would be a
        // best-effort read on a strict path — its fault would latch
        // the fallback and move the generation, and the outer reader
        // would report only the later `GenerationChanged`. The
        // foreign placeholder reads nothing and, if ever aged, is
        // retired rather than served.
        atime: BootInstant::UNSTAMPED,
        retire_on_android_platform_init,
        verification_time,
        peer_chain: outcome.peer_chain,
    };
    Ok((session, outcome.phase_timings))
}

/// Suffix appended to the `nts::ke` warning log identifying the NTP
/// endpoint when a Server record (RFC 8915 §4.1.7) redirected the
/// query phase away from the KE host, and the empty string otherwise.
///
/// Extracted from the inline conditional in [`establish_session`]
/// purely so the attribution is unit-testable without a log-capture
/// harness: the regression this guards against is naming
/// `ntpv4_host` under the `host=` key, which labels the warning with
/// the redirect target — a machine that emitted nothing (52d9cb7).
fn ke_warning_redirect_note(ke_host: &str, ntpv4_host: &str) -> String {
    if ntpv4_host == ke_host {
        String::new()
    } else {
        format!(" ntp_host={ntpv4_host}")
    }
}

/// Snapshot of the data a single NTPv4 exchange needs once the lock is released.
struct QueryContext {
    /// Generation of the [`Session`] this cookie/key tuple was drawn from.
    /// The deposit-side cookie writer compares it against the live session
    /// to refuse stale writes; see [`deposit_cookies`].
    session_generation: u64,
    /// Spent cookie carried across the `CookieJar` → outbound packet
    /// pipeline. Wrapped in [`Zeroizing`] so the cookie bytes are
    /// wiped from RAM when the context drops (after
    /// [`build_client_request`] has serialised the cookie onto the
    /// wire) — the residual-memory-scrape surface the in-jar
    /// zeroize-on-eviction/drop discipline does not cover on its
    /// own. Mirrors the wrapper on `Session::c2s_key`/`s2c_key`.
    cookie: Zeroizing<Vec<u8>>,
    c2s_key: AeadKey,
    s2c_key: AeadKey,
    ntpv4_host: String,
    ntpv4_port: u16,
    ntp_address: NtpAddress,
    aead_id: u16,
    /// Trust-anchor backend the [`Session`] this context was checked
    /// out from authenticated against. Carried verbatim from the
    /// session's cached value (set at handshake time) so per-query
    /// `NtsTimeSample::trust_backend` /
    /// `NtsWarmCookiesOutcome::trust_backend` reflects the original
    /// handshake's backend on cached-session paths and the
    /// just-completed handshake's backend on fresh-KE paths.
    trust_backend: TrustBackend,
    /// Warning codes carried verbatim from the [`Session`] this
    /// context was checked out from, so a cached-session sample
    /// reports the original handshake's codes. Same cached-value
    /// provenance as `trust_backend` above.
    ke_warnings: Vec<u16>,
    /// Negotiated TLS 1.3 key-exchange group carried verbatim from the
    /// [`Session`] this context was checked out from.
    tls_key_exchange_group: Option<u16>,
    /// Negotiated TLS 1.3 cipher suite carried verbatim from the
    /// [`Session`] this context was checked out from.
    tls_cipher_suite: Option<u16>,
}

/// Outcome of `checkout`'s role-election step. The leader will run the
/// handshake and publish its result; the waiter parks on the slot
/// bounded by its own per-call deadline. See `checkout_with` for the
/// full state machine.
enum Role {
    Leader(Arc<HandshakeSlot>),
    Waiter(Arc<HandshakeSlot>),
}

/// Classified handshake callback invoked from the leader path of
/// [`SessionTable::checkout_with_android_init`] and
/// [`SessionTable::warm_cookies_with_android_init`]. Mirrors
/// [`establish_session`]'s signature: production callers
/// ([`SessionTable::checkout`] and [`SessionTable::warm_cookies`]) bind it to
/// [`establish_session`], while cache-layer unit tests pass a controllable
/// closure (count invocations, block until released, fail deterministically)
/// so the singleflight role-election state machine is exercisable without a
/// faux NTS-KE responder.
///
/// Returning [`HandshakeSlotErr`] preserves typed `KeFailure` provenance
/// (such as pre-bootstrap Android JNI fallback classification) across the
/// singleflight slot before `NtsError` conversion.
///
/// The trailing `Option<&PhaseReporter>` is the leader's live-phase
/// channel to its parked waiters: the leader path passes
/// `Some(&slot.phase)`, the production `establish_session` forwards it
/// into the `KeRequest`, and a waiter reads the reported phase on
/// timeout. Tests that drive the leader path can advance it to assert
/// the waiter observes a specific phase.
///
/// The [`BootInstant`] is the operation's absolute deadline on that
/// reader — the same endpoint the leader checked before electing to
/// handshake — so the KE driver binds to it rather than re-anchoring
/// a relative remainder from a later reading.
///
/// The lifetime is the borrow of the operation's [`SequentialReader`]:
/// the production closure captures it so the handshake deadline reads
/// in the operation's sequence, and a `'static` object type would
/// refuse that capture.
type ClassifiedHandshakeFn<'a> = dyn Fn(
        &NtsServerSpec,
        BootInstant,
        usize,
        Option<&PhaseReporter>,
    ) -> Result<(Session, KePhaseTimings), HandshakeSlotErr>
    + 'a;

/// Test-only adapter callback returning plain [`NtsError`], wrapped into
/// [`HandshakeSlotErr::non_retriable`] by [`SessionTable::checkout_with`] and
/// [`SessionTable::warm_cookies_with`]. Carries the same deadline, phase, and
/// reader-lifetime contract as [`ClassifiedHandshakeFn`].
#[cfg(test)]
type HandshakeFn<'a> = dyn Fn(
        &NtsServerSpec,
        BootInstant,
        usize,
        Option<&PhaseReporter>,
    ) -> Result<(Session, KePhaseTimings), NtsError>
    + 'a;

/// Build a [`QueryContext`] from a session and a freshly-popped cookie.
/// Extracted so both the cache-hit and post-handshake branches in
/// `checkout_with` share the same construction shape.
///
/// The `cookie` parameter is a [`Zeroizing<Vec<u8>>`] (the return
/// shape of [`CookieJar::take`]) so the spent bytes ride through
/// the cache → `QueryContext` → [`ClientRequest`] → packet pipeline
/// inside the same wrapper from the jar boundary to the wire — no
/// intermediate bare `Vec<u8>` exists for a residual-memory-scrape
/// attacker to recover post-send.
fn build_query_context(s: &Session, cookie: Zeroizing<Vec<u8>>) -> QueryContext {
    QueryContext {
        session_generation: s.generation,
        cookie,
        c2s_key: s.c2s_key.clone(),
        s2c_key: s.s2c_key.clone(),
        ntpv4_host: s.ntpv4_host.clone(),
        ntpv4_port: s.ntpv4_port,
        ntp_address: s.ntp_address,
        aead_id: s.aead_id,
        trust_backend: s.trust_backend,
        ke_warnings: s.ke_warnings.clone(),
        tls_key_exchange_group: s.tls_key_exchange_group,
        tls_cipher_suite: s.tls_cipher_suite,
    }
}

impl SessionTable {
    /// On an opted-in query miss, check at most one earlier floor for this
    /// KE endpoint. Never re-key the entry, copy a jar, cache a verdict or
    /// refresh the source's idle lifetime. The original generation remains
    /// the owner of deposits and evictions. No singleflight slot is involved.
    fn revalidated_draw(
        &self,
        clock: &SequentialReader,
        deadline: BootInstant,
        spec: &NtsServerSpec,
        target: &SessionKey,
    ) -> Result<Option<QueryContext>, NtsError> {
        let (Some(verifier), Some(VerificationTimePolicy::AtLeast(floor))) =
            (&self.floor_verifier, target.verification_time)
        else {
            return Ok(None);
        };
        let fault = NtsError::clock_fault(ClockFaultStage::Session, clock);
        // Sample under the map lock on both sides of verification. Even a
        // rejection or a racing install must not grant a new time budget.
        let checked_now = || {
            let now = clock.instant().map_err(&fault)?;
            if now
                .checked_remaining_until(deadline)
                .map_err(&fault)?
                .is_zero()
            {
                // Same attribution as the ordinary pre-handshake check.
                return Err(NtsError::Timeout {
                    phase: TimeoutPhase::DnsTimeout,
                    trust_backend: None,
                });
            }
            Ok(now)
        };
        let live = |now: BootInstant, s: &Session| match now.checked_duration_since(s.atime) {
            Ok(age) => Ok(age < SESSION_TABLE_IDLE_TTL),
            Err(ClockFault::GenerationChanged { .. }) => Ok(false),
            Err(e) => Err(fault(e)),
        };
        let (key, generation, chain) = {
            let map = lock_recover(&self.map);
            let now = checked_now()?;
            if map.contains_key(target) {
                return Ok(None);
            }
            // Compare with the floor of the original KE, not the last query.
            let mut best: Option<(u64, &SessionKey, u64, &PeerChain)> = None;
            for (key, s) in map.iter() {
                let (Some(VerificationTimePolicy::AtLeast(previous)), Some(chain)) =
                    (key.verification_time, &s.peer_chain)
                else {
                    continue;
                };
                if key.host_port == target.host_port
                    && previous.as_secs() < floor.as_secs()
                    && s.verification_time == key.verification_time
                    && s.cookies_remaining() > 0
                    && s.trust_backend == TrustBackend::WebpkiRoots
                    && !s.retire_on_android_platform_init
                    && live(now, s)?
                    && best.is_none_or(|(at, ..)| previous.as_secs() > at)
                {
                    best = Some((previous.as_secs(), key, s.generation, chain));
                }
            }
            let Some((_, key, generation, chain)) = best else {
                return Ok(None);
            };
            (key.clone(), generation, Arc::clone(chain))
        };
        // No locks during certificate verification. The host is the KE name,
        // not a potentially redirected NTP endpoint.
        let accepted = verifier.accepts(&chain, &spec.host, floor);
        #[cfg(test)]
        tests::AFTER_FLOOR_CHECK.with(|hook| {
            if let Some(run) = hook.take() {
                run();
            }
        });
        let mut map = lock_recover(&self.map);
        let now = checked_now()?;
        if !accepted || map.contains_key(target) {
            return Ok(None);
        }
        let Some(s) = map.get_mut(&key) else {
            return Ok(None);
        };
        // A rekey signal on a sibling can revoke this chain while the
        // verifier is outside the lock, without evicting this generation.
        if s.generation != generation || s.peer_chain.is_none() || !live(now, s)? {
            return Ok(None);
        }
        Ok(s.jar.take().map(|cookie| build_query_context(s, cookie)))
    }

    /// Elect a singleflight leader or join an active slot for `key`.
    ///
    /// When `retry_origin` is `Some(prev)` (a waiter waking from a retirable
    /// pre-bootstrap slot, either for post-bootstrap recovery or after a
    /// drained pre-bootstrap cache miss), walks the `post_init_successor`
    /// chain starting from `prev` under `self.inflight`:
    /// - If any slot along the chain is still in-flight — or already completed
    ///   with a genuine post-bootstrap outcome (not
    ///   `retire_on_android_platform_init`, `pre_android_init`, or
    ///   `no_attempt_deadline`) and `can_reuse_completed()` reports that
    ///   Android JNI bootstrap is ready — flattens every visited node onto
    ///   that slot and joins it directly, so delayed waiters from earlier
    ///   pre-bootstrap rounds (`S0 → S1 → S2`) still share `S2` instead of
    ///   launching duplicate handshakes. A successor linked directly on a
    ///   non-retirable cache-only origin ([`HandshakeSlot::completed_cache_only`])
    ///   is joinable under the same outcome exclusions without waiting for
    ///   Android readiness, so a sibling delayed past a completed forced
    ///   refresh shares it instead of starting another handshake. A completed
    ///   `Timeout` or `ClockFault` is the exception: it reflects the
    ///   leader's own budget or reader, so it still needs Android readiness
    ///   to be shared and a delayed sibling otherwise runs its own handshake.
    /// - Otherwise (no joinable successor along the chain), adopts an
    ///   already-active `inflight[key]` slot if present or mints a fresh slot
    ///   as `Role::Leader` in `inflight[key]`, and flattens every visited node
    ///   onto that resolved target.
    ///
    /// Lock order is strictly `self.inflight` outer → at most one leaf lock at
    /// a time (`node.post_init_successor` or `successor.result`, never two
    /// node locks simultaneously), consistent with `LeaderGuard::complete`'s
    /// `self.inflight` → `slot.result`.
    fn elect_or_join(
        &self,
        key: &SessionKey,
        retry_origin: Option<&Arc<HandshakeSlot>>,
        mut can_reuse_completed: impl FnMut() -> bool,
    ) -> Role {
        let mut g = lock_recover(&self.inflight);
        if let Some(prev) = retry_origin {
            let mut visited: Vec<Arc<HandshakeSlot>> = vec![Arc::clone(prev)];
            let mut cursor = Arc::clone(prev);
            let mut reusable: Option<Arc<HandshakeSlot>> = None;
            let mut init_ready: Option<bool> = None;
            loop {
                let next = lock_recover(&cursor.post_init_successor).clone();
                let Some(successor) = next else {
                    break;
                };
                // A cache-only origin ran no handshake, so a successor linked
                // directly on it is a forced refresh shared by every sibling
                // parked on the origin; its completed outcome does not wait
                // for Android readiness, unless it is a timeout or clock fault
                // that only the leader's own budget or reader explains. Those,
                // and later hops, keep the readiness rule.
                let cache_only_origin = cursor.completed_cache_only();
                if successor.can_join_as_successor(|| {
                    (cache_only_origin && successor.completed_outcome_is_caller_independent())
                        || *init_ready.get_or_insert_with(&mut can_reuse_completed)
                }) {
                    reusable = Some(successor);
                    break;
                }
                if visited.iter().any(|v| Arc::ptr_eq(v, &successor)) {
                    break;
                }
                visited.push(Arc::clone(&successor));
                cursor = successor;
            }
            let (target, role) = if let Some(successor) = reusable {
                (Arc::clone(&successor), Role::Waiter(successor))
            } else if let Some(active) = g.get(key) {
                (Arc::clone(active), Role::Waiter(Arc::clone(active)))
            } else {
                let slot = Arc::new(HandshakeSlot::new_retry_successor());
                g.insert(key.clone(), Arc::clone(&slot));
                (Arc::clone(&slot), Role::Leader(slot))
            };
            for node in visited {
                if !Arc::ptr_eq(&node, &target) {
                    *lock_recover(&node.post_init_successor) = Some(Arc::clone(&target));
                }
            }
            return role;
        }
        if let Some(slot) = g.get(key) {
            Role::Waiter(Arc::clone(slot))
        } else {
            let slot = Arc::new(HandshakeSlot::new());
            g.insert(key.clone(), Arc::clone(&slot));
            Role::Leader(slot)
        }
    }

    /// Acquire (or establish) a session and pop one cookie. The returned
    /// context owns the cookie and key clones so the network exchange runs
    /// lock-free.
    ///
    /// Also returns the per-phase wall-clock breakdown of the KE
    /// handshake when one ran. On a cache-hit (the common case once the
    /// session is warm) every phase is reported as `0` because no
    /// handshake was performed; the same `0` is reported to a *waiter*
    /// that parked on a concurrent leader's singleflight slot — only
    /// the leader observes its own handshake's phase timings.
    ///
    /// Concurrent cold queries against the same `(host:port,
    /// verification_time)` collapse onto one `establish_session` call:
    /// the first caller becomes the singleflight leader, runs the
    /// handshake without holding any lock, and publishes the result;
    /// concurrent callers park on the slot bounded by their own
    /// per-call `deadline`, then re-enter the cookie-take phase against
    /// the freshly installed session. A newly elected leader first
    /// rechecks the cache for its own resolved key, because another
    /// leader may have installed a session between the caller's cache
    /// miss and its election; if a usable session is there the leader
    /// serves it (reporting cache-hit timings) and publishes a
    /// cache-only outcome instead of handshaking. Concurrent callers
    /// against *different* `host:port` keys or *different*
    /// `verification_time` policies remain fully parallel and isolated.
    fn checkout(
        &self,
        clock: &SequentialReader,
        spec: &NtsServerSpec,
        deadline: BootInstant,
        dns_concurrency_cap: usize,
        policy: HandshakePolicy,
        verification_time: Option<VerificationTimePolicy>,
    ) -> Result<(QueryContext, KePhaseTimings), NtsError> {
        self.checkout_with_policy_and_android_init(
            clock,
            spec,
            deadline,
            dns_concurrency_cap,
            verification_time,
            &|s, d, c, reporter| {
                establish_session(clock, s, d, c, policy.clone(), verification_time, reporter)
            },
            &android_platform_init_ready,
        )
    }

    /// Singleflight-aware checkout parameterised over the handshake
    /// callback. Production callers go through `checkout`, which binds
    /// the callback to the real `establish_session`; cache-layer unit
    /// tests pass a controllable closure so they can drive the leader
    /// path (count invocations, block until released, fail
    /// deterministically) without standing up a faux NTS-KE responder.
    /// The closure signature mirrors `establish_session`.
    ///
    /// `clock` is the calling operation's strict reader: every budget
    /// check, idle-TTL check, access-time stamp and waiter wake on
    /// this path reads through it, so a clock fault anywhere in the
    /// checkout fails the operation as
    /// `NtsError::ClockFault { stage: Session, .. }` instead of serving
    /// a session whose age could not be established or re-arming a
    /// budget that could not be measured. Expiry is still `Timeout`.
    ///
    /// `deadline` is the operation's absolute endpoint, anchored by
    /// the caller from its own admission reading. It is carried
    /// unchanged to the leader's pre-handshake check, into the
    /// handshake closure and to the waiter's park, so no layer
    /// re-anchors a relative remainder from a later reading and
    /// credits back the time between the two.
    #[cfg(test)]
    fn checkout_with(
        &self,
        clock: &SequentialReader,
        spec: &NtsServerSpec,
        deadline: BootInstant,
        dns_concurrency_cap: usize,
        do_handshake: &HandshakeFn<'_>,
    ) -> Result<(QueryContext, KePhaseTimings), NtsError> {
        self.checkout_with_policy_and_android_init(
            clock,
            spec,
            deadline,
            dns_concurrency_cap,
            None,
            &|s, d, c, reporter| {
                do_handshake(s, d, c, reporter).map_err(HandshakeSlotErr::non_retriable)
            },
            &android_platform_init_ready,
        )
    }

    /// Test helper delegating to [`Self::checkout_with_policy_and_android_init`]
    /// with `verification_time = None`.
    #[cfg(test)]
    fn checkout_with_android_init(
        &self,
        clock: &SequentialReader,
        spec: &NtsServerSpec,
        deadline: BootInstant,
        dns_concurrency_cap: usize,
        do_handshake: &ClassifiedHandshakeFn<'_>,
        is_android_init_ready: &dyn Fn() -> bool,
    ) -> Result<(QueryContext, KePhaseTimings), NtsError> {
        self.checkout_with_policy_and_android_init(
            clock,
            spec,
            deadline,
            dns_concurrency_cap,
            None,
            do_handshake,
            is_android_init_ready,
        )
    }

    /// Inner implementation of [`Self::checkout`], parameterised over the
    /// verification-time policy, classified handshake callback, and
    /// `is_android_init_ready` probe so host unit tests can drive
    /// verification-time isolation and post-bootstrap singleflight
    /// behaviour without mutating process-global `TRUST_STATE`.
    ///
    /// When `is_android_init_ready()` is `true`, any cached session marked
    /// `retire_on_android_platform_init` is dropped on checkout, and any
    /// waiter that wakes from a retirable pre-bootstrap outcome (either a
    /// `retire_on_android_platform_init` success or a policy-eligible
    /// `retry_on_android_platform_init` error) retries within its original
    /// `deadline` through a shared successor slot retained on the completed
    /// slot (`post_init_successor`). If a retry leader expires before
    /// attempting a handshake (`no_attempt_deadline`), eligible waiters with
    /// remaining budget replace that successor rather than inheriting the
    /// expired caller's timeout.
    #[expect(
        clippy::too_many_lines,
        reason = "linear singleflight role-election loop: phase A cache hit \
                  (`map` lock briefly), phase B leader/waiter election \
                  (`inflight` lock briefly), phase C lock-free leader body \
                  with publish-then-remove discipline, plus the per-iteration \
                  waiter park/wake/loop. Splitting across helpers obscures \
                  the lock-order discipline (the `map` and `inflight` mutexes \
                  are deliberately never held simultaneously) and the \
                  per-call deadline anchoring; the loop is kept in a single \
                  body so reviewers can verify the discipline at the call \
                  site"
    )]
    #[expect(
        clippy::too_many_arguments,
        reason = "internal singleflight checkout driver parameterised over \
                  verification-time policy and test seams"
    )]
    fn checkout_with_policy_and_android_init(
        &self,
        clock: &SequentialReader,
        spec: &NtsServerSpec,
        deadline: BootInstant,
        dns_concurrency_cap: usize,
        verification_time: Option<VerificationTimePolicy>,
        do_handshake: &ClassifiedHandshakeFn<'_>,
        is_android_init_ready: &dyn Fn() -> bool,
    ) -> Result<(QueryContext, KePhaseTimings), NtsError> {
        let key = session_key(spec);
        let cache_key = SessionKey::new(key.clone(), verification_time);
        let session_fault = NtsError::clock_fault(ClockFaultStage::Session, clock);
        let mut retry_from_slot: Option<Arc<HandshakeSlot>> = None;
        // A waiter can revisit phase A. Bound local verification to one
        // attempt for the whole checkout, not one per election.
        let local_floor = self.floor_verifier.is_some()
            && matches!(verification_time, Some(VerificationTimePolicy::AtLeast(_)));
        let mut try_local = local_floor;
        loop {
            // Phase A: try the cache. Return immediately on a hit with
            // at least one cookie. Sample Android JNI readiness before
            // taking `self.map` so the probe never runs under the map lock,
            // and drop the `map` lock before any singleflight work so a slow
            // leader cannot serialize unrelated cache hits behind itself.
            let android_init_ready = is_android_init_ready();
            let take_cached = |android_init_ready: bool| {
                let mut g = lock_recover(&self.map);
                // One strict reading under the lock serves both the
                // TTL check and the access-time refresh below, so a
                // fault is reported before a cookie is drawn and the
                // refreshed stamp is in program order with every other
                // `atime` written under this lock.
                let now = clock.instant().map_err(&session_fault)?;
                // Enforce the idle TTL and post-JNI-bootstrap retirement
                // before serving, scoped O(1) to the looked-up `cache_key`
                // (`(host:port, verification_time)`). `prune_sessions` runs
                // only on installs, so without this check a table that went
                // quiet past the TTL would serve the stale session on the
                // next draw and refresh its `atime`. An entry stamped under
                // a retired generation is foreign — its age cannot be
                // established — and is removed the same way, never served;
                // an `atime` ahead of `now` under the same generation is a
                // regression and fails the checkout.
                let retire = match g.get(&cache_key) {
                    Some(s) => match now.checked_duration_since(s.atime) {
                        Ok(age) => {
                            age >= SESSION_TABLE_IDLE_TTL
                                || (s.retire_on_android_platform_init && android_init_ready)
                        }
                        Err(ClockFault::GenerationChanged { .. }) => true,
                        Err(fault) => return Err(session_fault(fault)),
                    },
                    None => false,
                };
                if retire {
                    g.remove(&cache_key);
                }

                if let Some(s) = g.get_mut(&cache_key) {
                    if s.cookies_remaining() > 0
                        && verification_time_satisfies(s.verification_time, verification_time)
                    {
                        // For opted-in AtLeast queries, enforce the original
                        // deadline on every exact-key draw: initial lookup,
                        // waiter retry and post-election leader recheck. This
                        // includes installs that race a local check. On expiry,
                        // leave the cookie and atime untouched and let the
                        // miss path report the timeout.
                        if local_floor
                            && now
                                .checked_remaining_until(deadline)
                                .map_err(&session_fault)?
                                .is_zero()
                        {
                            return Ok(None);
                        }
                        // `cookies_remaining > 0` implies `take` returns
                        // `Some` (both read the same queue under the
                        // same `map` lock), so this should not surface
                        // in practice. Defend against the invariant
                        // being silently violated by a future
                        // `CookieJar` refactor: return `NoCookies`
                        // rather than panicking with `expect`. The
                        // pre-singleflight code surfaced the same
                        // shape on this path.
                        match s.jar.take() {
                            Some(cookie) => {
                                // Successful draw: refresh the LRU
                                // stamp so an actively-used session is
                                // never the eviction victim and never
                                // ages out under the idle TTL.
                                s.atime = now;
                                let ctx = build_query_context(s, cookie);
                                return Ok(Some((ctx, s.retire_on_android_platform_init)));
                            }
                            // Cache hit but the jar is unexpectedly empty —
                            // the cached session had completed a handshake,
                            // so the failure carries that session's backend.
                            None => {
                                return Err(NtsError::NoCookies {
                                    trust_backend: Some(s.trust_backend),
                                });
                            }
                        }
                    }
                }
                Ok(None)
            };
            if let Some((ctx, _)) = take_cached(android_init_ready)? {
                return Ok((ctx, KePhaseTimings::default()));
            }
            if try_local {
                try_local = false;
                if let Some(ctx) = self.revalidated_draw(clock, deadline, spec, &cache_key)? {
                    return Ok((ctx, KePhaseTimings::default()));
                }
            }

            #[cfg(test)]
            tests::BEFORE_QUERY_ELECTION.with(|hook| {
                if let Some(run) = hook.take() {
                    run();
                }
            });

            // Phase B: leader-or-waiter election. Holding only the
            // `inflight` lock; never the `map` lock at the same time.
            // Recheck `is_android_init_ready()` inside `elect_or_join` if
            // Phase A sampled `false` and a completed post-bootstrap successor
            // is already published, so a `false -> true` flip plus retry
            // completion between Phase A and election still shares that retry.
            let retry_origin = retry_from_slot.take();
            let role = self.elect_or_join(&cache_key, retry_origin.as_ref(), || {
                android_init_ready || is_android_init_ready()
            });

            match role {
                Role::Leader(slot) => {
                    drop(retry_origin);
                    let mut guard = LeaderGuard::new(self, cache_key.clone(), slot);
                    // A leader can install and retire between our miss and
                    // election. Probe only this resolved key, and release
                    // the map before sampling readiness or publishing.
                    let candidate = lock_recover(&self.map)
                        .get(&cache_key)
                        .is_some_and(|s| s.cookies_remaining() > 0);
                    if candidate {
                        match take_cached(android_init_ready || is_android_init_ready()) {
                            Ok(Some((ctx, retire_on_android_platform_init))) => {
                                guard.publish(Ok(SlotSuccess::CacheHit {
                                    retire_on_android_platform_init,
                                }));
                                return Ok((ctx, KePhaseTimings::default()));
                            }
                            Ok(None) => {}
                            Err(err) => {
                                guard.complete(Err(HandshakeSlotErr::non_retriable(err.clone())));
                                return Err(err);
                            }
                        }
                    }
                    // Check the caller's wall-clock budget before this
                    // handshake attempt. Re-leader cases — a thread that
                    // wakes as a waiter, finds the cookie pool drained,
                    // and elects itself as the next leader — must not
                    // start a fresh full-length window; the absolute
                    // `deadline` is handed to the handshake as-is, so
                    // every round ends where the caller's budget does.
                    // If the budget is already exhausted, surface
                    // `DnsTimeout`: at this point no record I/O has
                    // happened on this thread, and the next phase that
                    // *would* have run is DNS. This matches the
                    // convention [`UdpDeadline::remaining_or_timeout`]
                    // uses for pre-DNS budget exhaustion on the UDP
                    // path. This is the leader's *own* pre-handshake
                    // exhaustion (operator remediation: raise
                    // `dnsConcurrencyCap` or `timeoutMs`); it is
                    // distinct from the parked-waiter case below, which
                    // now reports the phase the leader was actually in
                    // via the slot's `PhaseReporter` (NTS-43).
                    // Provenance: bd nts-r54, nts-tk2t. A strict clock
                    // fault on the check is neither: it is published to
                    // the waiters and returned as
                    // `ClockFault { Session }`, so no handshake starts
                    // on a budget that could not be measured.
                    match clock.remaining_until(deadline) {
                        Ok(d) if !d.is_zero() => {}
                        Ok(_) => {
                            let err = NtsError::Timeout {
                                phase: TimeoutPhase::DnsTimeout,
                                trust_backend: None,
                            };
                            guard.complete(Err(HandshakeSlotErr::no_attempt_deadline(err.clone())));
                            return Err(err);
                        }
                        Err(fault) => {
                            let err = session_fault(fault);
                            guard.complete(Err(HandshakeSlotErr::non_retriable(err.clone())));
                            return Err(err);
                        }
                    }
                    let outcome =
                        do_handshake(spec, deadline, dns_concurrency_cap, Some(&guard.slot.phase));
                    match outcome {
                        Ok((session, ke_timings)) => {
                            // Capture the freshly-resolved backend before
                            // `session` moves into the table below; both
                            // `NoCookies` exit paths and the install-time
                            // clock faults in this branch attach it so
                            // post-handshake failures are attributable to
                            // the same backend a successful sample on this
                            // session would surface.
                            let session_backend = session.trust_backend;
                            let install_fault = |fault| {
                                session_fault(fault).with_trust_backend(Some(session_backend))
                            };
                            // Refuse to install a 0-cookie session: the
                            // leader plus every waiter would immediately
                            // fall through to NoCookies, and the next
                            // round of leaders would loop on the same
                            // (still useless) handshake outcome. Drop the
                            // session, signal NoCookies, return NoCookies
                            // — same observable shape as the pre-singleflight
                            // path, which already collapsed this case onto
                            // NoCookies for every concurrent caller.
                            if session.cookies_remaining() == 0 {
                                let err = NtsError::NoCookies {
                                    trust_backend: Some(session_backend),
                                };
                                guard.complete(Err(HandshakeSlotErr::non_retriable(err.clone())
                                    .with_pre_android_init(
                                        session.retire_on_android_platform_init,
                                    )));
                                return Err(err);
                            }
                            // Capture the leader's freshly-harvested
                            // cookie count *before* the pop below.
                            // This is the "delivered with the KE
                            // response" value warm-cookies waiters
                            // surface as `NtsWarmCookiesOutcome.
                            // fresh_cookies`; capturing here lets the
                            // waiter return that value verbatim
                            // without re-acquiring `map` and without
                            // racing a query waiter that might pop
                            // a cookie before the warm waiter wakes.
                            let harvested_cookies = session.cookies_remaining() as u32;
                            // Snapshot before the move below, for the
                            // same reason as `harvested_cookies`: the
                            // warm-cookies waiter reads this off the
                            // slot payload rather than re-acquiring
                            // `map`.
                            let session_warnings = session.ke_warnings.clone();
                            let session_tls_kx = session.tls_key_exchange_group;
                            let session_tls_cipher = session.tls_cipher_suite;
                            let session_retire = session.retire_on_android_platform_init;
                            // Same defensive `take`-shape as the
                            // cache-hit branch: the leader's
                            // `cookies_remaining() == 0` check above
                            // guarantees the just-installed jar is
                            // non-empty, so `take` should return
                            // `Some` here. Defend against a future
                            // `CookieJar` refactor silently breaking
                            // that invariant by surfacing
                            // `NoCookies` (and signalling the
                            // singleflight slot with the same shape
                            // so waiters fail-fast on the same
                            // error) rather than panicking with
                            // `expect`.
                            let (installed_at, cookie_opt) = {
                                let mut g = lock_recover(&self.map);
                                // The install stamp is read under the
                                // `map` lock through the operation's
                                // strict reader, so it is in program
                                // order with every other `atime` and
                                // with the prune below. A fault here
                                // aborts the install: `session` drops
                                // (zeroizing its keys) and the fault is
                                // published to the waiters, carrying the
                                // handshake's backend.
                                let now = match clock.instant() {
                                    Ok(now) => now,
                                    Err(fault) => {
                                        let err = install_fault(fault);
                                        guard.complete(Err(HandshakeSlotErr::non_retriable(
                                            err.clone(),
                                        )));
                                        return Err(err);
                                    }
                                };
                                // Check under the cache lock. If invalidation
                                // races after this check, its sweep must follow
                                // our insert. Otherwise finish against a private
                                // one-call table, never pruning or replacing a
                                // newer session. Only detached calls allocate it.
                                let mut detached;
                                let g = if guard.slot.retired.load(Ordering::Acquire) {
                                    drop(g);
                                    detached = HashMap::new();
                                    &mut detached
                                } else {
                                    &mut *g
                                };
                                // Bound the table before the insert.
                                // Ask for a free slot only when the
                                // insert will actually grow the map:
                                // re-handshaking a key already cached
                                // replaces in place, and demanding
                                // headroom there would evict an
                                // unrelated LRU entry for nothing.
                                let headroom = usize::from(!g.contains_key(&cache_key));
                                if let Err(fault) = prune_sessions(g, now, headroom) {
                                    let err = install_fault(fault);
                                    guard.complete(Err(HandshakeSlotErr::non_retriable(
                                        err.clone(),
                                    )));
                                    return Err(err);
                                }
                                g.insert(cache_key.clone(), session.for_install(now));
                                let s =
                                    g.get_mut(&cache_key).expect("just inserted under this key");
                                // A late leader cannot use a cookie. Leave it
                                // available to waiters with longer budgets.
                                let ctx = if now.micros() < deadline.micros() {
                                    s.jar.take().map(|cookie| build_query_context(s, cookie))
                                } else {
                                    None
                                };
                                (now, ctx)
                            };
                            if installed_at.micros() < deadline.micros() && cookie_opt.is_none() {
                                let err = NtsError::NoCookies {
                                    trust_backend: Some(session_backend),
                                };
                                guard.complete(Err(HandshakeSlotErr::non_retriable(err.clone())
                                    .with_pre_android_init(session_retire)));
                                return Err(err);
                            }
                            guard.complete(Ok(HandshakeSlotOk {
                                fresh_cookies: harvested_cookies,
                                trust_backend: session_backend,
                                ke_warnings: session_warnings,
                                tls_key_exchange_group: session_tls_kx,
                                tls_cipher_suite: session_tls_cipher,
                                retire_on_android_platform_init: session_retire,
                            }));
                            return cookie_opt.map(|ctx| (ctx, ke_timings)).ok_or(
                                NtsError::Timeout {
                                    phase: TimeoutPhase::KeRecordIo,
                                    trust_backend: Some(session_backend),
                                },
                            );
                        }
                        Err(slot_err) => {
                            let err = slot_err.error.clone();
                            guard.complete(Err(slot_err));
                            return Err(err);
                        }
                    }
                }
                Role::Waiter(slot) => {
                    // Bound the wait by the caller's per-call wall-clock
                    // budget. `deadline` is the caller's own endpoint, so
                    // even if a slow leader runs longer, the waiter
                    // unparks once *its own* budget elapses and surfaces
                    // a Timeout. The phase it
                    // reports is read from the leader's advisory
                    // `PhaseReporter` at timeout time (see the `None` arm
                    // below), so a leader and a waiter now agree on the
                    // phase for the same slow operation instead of the
                    // waiter always guessing `KeRecordIo` (NTS-43).
                    // Distinct from the leader's pre-handshake
                    // budget-exhaustion path above, which surfaces
                    // `DnsTimeout` directly because no handshake has
                    // started on that thread. Provenance: bd nts-r54,
                    // nts-tk2t. A strict fault on a wake fails this
                    // waiter alone as `ClockFault { Session }`; the
                    // leader and the other waiters are unaffected.
                    match slot.wait_until(clock, deadline).map_err(&session_fault)? {
                        // Leader installed a session, or served one a
                        // concurrent leader had installed (`CacheHit`); loop
                        // back to phase A and pop a cookie. If the slot was
                        // marked `retire_on_android_platform_init` (either
                        // way, so a cache-only leader that reused a retirable
                        // pre-bootstrap session keeps the same origin),
                        // preserve it as `retry_from_slot` unconditionally: a
                        // Phase A cache hit returns immediately and drops it,
                        // whereas any Phase A cache miss (whether from
                        // post-bootstrap retirement or a drained
                        // pre-bootstrap cookie jar) links the next handshake
                        // onto `slot`'s shared `post_init_successor` even if
                        // JNI initialization completes after Phase A.
                        Some(Ok(success)) => {
                            if success.retire_on_android_platform_init() {
                                retry_from_slot = Some(slot);
                            }
                        }
                        // A retry successor expired before attempting a
                        // handshake; because `wait_until` verified our own
                        // deadline has not expired, loop back to replace
                        // that successor on `retry_origin` (or on `slot`
                        // itself when we joined a retry successor directly
                        // via `inflight[key]` with no prior `retry_origin`).
                        Some(Err(err))
                            if err.no_attempt_deadline
                                && (retry_origin.is_some() || slot.is_retry_successor()) =>
                        {
                            retry_from_slot = retry_origin.or(Some(slot));
                        }
                        // A post-bootstrap waiter must not inherit a
                        // policy-eligible pre-bootstrap failure (e.g.
                        // `TrustBackendUnavailable` under `PlatformOnly`
                        // or bundled-roots certificate rejection under
                        // `PlatformWithFallback`). Link onto `slot`'s
                        // shared successor so delayed siblings collapse
                        // onto one retry outcome within their original
                        // `deadline`.
                        Some(Err(err))
                            if err.retry_on_android_platform_init && is_android_init_ready() =>
                        {
                            retry_from_slot = Some(slot);
                        }
                        Some(Err(err)) => return Err(err.error),
                        None => {
                            // Our own per-call budget elapsed while the
                            // leader is still handshaking. Attribute the
                            // timeout to the phase the leader is actually
                            // in (read from the slot's advisory
                            // `PhaseReporter`) rather than a blanket
                            // `KeRecordIo` guess (NTS-43). A leader stuck
                            // in DNS yields `DnsTimeout`, in connect
                            // `Connect`, in TLS `Tls`, in the record
                            // exchange `KeRecordIo` — so leader and
                            // waiter agree on the phase for the same slow
                            // operation.
                            return Err(NtsError::Timeout {
                                phase: slot.waiter_timeout_phase(),
                                trust_backend: None,
                            });
                        }
                    }
                }
            }
        }
    }

    /// Singleflight-aware forced KE handshake. Same per-key role
    /// election as [`checkout_with`], but always runs the leader's
    /// handshake (skips the cache-hit fast-path) and returns the
    /// fresh-cookie count plus the resolved [`TrustBackend`] instead
    /// of a [`QueryContext`]. Production callers go through
    /// [`Self::warm_cookies`], which binds the handshake closure to
    /// the real [`establish_session`]; cache-layer unit tests pass
    /// a controllable closure so the singleflight role-election
    /// state machine is exercisable without standing up a faux
    /// NTS-KE responder.
    ///
    /// Concurrent forced refreshes against the same `host:port`
    /// collapse onto one KE handshake: the first arrival becomes
    /// the singleflight leader, runs the handshake without holding
    /// any lock, installs the freshly-handshaken session under the
    /// `map` lock, then publishes its harvested cookie count and
    /// resolved [`TrustBackend`] on the singleflight slot via
    /// [`HandshakeSlotOk`]; concurrent callers park on the slot
    /// bounded by their own per-call `timeout` budget and, on
    /// success, return the leader's payload verbatim without
    /// re-acquiring the session map. Waiters report
    /// `KePhaseTimings::default()` because they did not perform KE
    /// work themselves — same convention [`checkout_with`] uses for
    /// cache-hit and waiter-wake paths.
    ///
    /// Shares the singleflight key space with [`checkout_with`]:
    /// concurrent `nts_query` and `nts_warm_cookies` against the
    /// same `host:port` collapse onto one handshake, with whichever
    /// caller arrived first becoming the leader. A `nts_query`
    /// waiter ignores the slot's `HandshakeSlotOk` payload and loops
    /// back to the cache to pop a cookie of its own; a
    /// `nts_warm_cookies` waiter returns `payload.fresh_cookies`,
    /// `payload.trust_backend`, and `payload.ke_warnings` directly.
    /// The warm waiter never
    /// re-reads the cache, so a concurrent `nts_query` waiter that
    /// pops one cookie out of the freshly installed jar between the
    /// leader's install and the warm waiter's wake cannot reduce the
    /// "delivered with the KE response" count surfaced as
    /// [`NtsWarmCookiesOutcome::fresh_cookies`].
    ///
    /// The exception is a `nts_query` leader that only served a session
    /// another leader had installed (`SlotSuccess::CacheHit`): no
    /// handshake ran, so a warm waiter parked on that slot has nothing
    /// to return and retries through the slot's `post_init_successor`.
    /// The first such waiter leads one forced refresh and its siblings
    /// share it, even one that completed before they resumed.
    ///
    /// The fourth tuple element is the KE response's warning codes as
    /// raw `u16`, surfaced as [`NtsWarmCookiesOutcome::ke_warnings`].
    /// Unlike the timings it is *not* defaulted to empty on the
    /// waiter path: a waiter collapsed onto a real handshake, so
    /// reporting the leader's codes is the accurate answer, matching
    /// how `fresh_cookies` and `trust_backend` already cross that
    /// boundary.
    #[cfg(test)]
    fn warm_cookies_with(
        &self,
        clock: &SequentialReader,
        spec: &NtsServerSpec,
        deadline: BootInstant,
        dns_concurrency_cap: usize,
        do_handshake: &HandshakeFn<'_>,
    ) -> Result<WarmCookiesResult, NtsError> {
        self.warm_cookies_with_policy_and_android_init(
            clock,
            spec,
            deadline,
            dns_concurrency_cap,
            None,
            &|s, d, c, reporter| {
                do_handshake(s, d, c, reporter).map_err(HandshakeSlotErr::non_retriable)
            },
            &android_platform_init_ready,
        )
    }

    /// Test helper delegating to
    /// [`Self::warm_cookies_with_policy_and_android_init`] with
    /// `verification_time = None`.
    #[cfg(test)]
    fn warm_cookies_with_android_init(
        &self,
        clock: &SequentialReader,
        spec: &NtsServerSpec,
        deadline: BootInstant,
        dns_concurrency_cap: usize,
        do_handshake: &ClassifiedHandshakeFn<'_>,
        is_android_init_ready: &dyn Fn() -> bool,
    ) -> Result<WarmCookiesResult, NtsError> {
        self.warm_cookies_with_policy_and_android_init(
            clock,
            spec,
            deadline,
            dns_concurrency_cap,
            None,
            do_handshake,
            is_android_init_ready,
        )
    }

    /// Inner implementation of [`Self::warm_cookies`], parameterised over the
    /// verification-time policy, classified handshake callback, and
    /// `is_android_init_ready` probe so host tests can exercise
    /// verification-time singleflight isolation and post-bootstrap waiters
    /// collapsing behind an in-flight pre-bootstrap leader without mutating
    /// process-global `TRUST_STATE`.
    ///
    /// A post-bootstrap waiter (`is_android_init_ready() == true`) that wakes
    /// from a retirable pre-bootstrap outcome (`retire_on_android_platform_init`
    /// on `Ok` or policy-eligible `retry_on_android_platform_init` on `Err`)
    /// retries within its original `deadline` through the completed slot's
    /// shared `post_init_successor` (replacing a `no_attempt_deadline`
    /// successor if the prior retry leader expired before attempting a
    /// handshake), rather than returning stale pre-bootstrap results or
    /// rejecting valid `BundledOnly`/`Custom` outcomes.
    #[expect(
        clippy::too_many_lines,
        reason = "singleflight forced-handshake role election and waiter retry \
                  loop on pre-bootstrap Android slots; mirrors \
                  `checkout_with_policy_and_android_init` so lock ordering \
                  (`inflight` and `map` never held simultaneously) and \
                  per-call deadline anchoring stay auditable at one site"
    )]
    #[expect(
        clippy::too_many_arguments,
        reason = "internal singleflight warm-cookies driver parameterised over \
                  verification-time policy and test seams"
    )]
    fn warm_cookies_with_policy_and_android_init(
        &self,
        clock: &SequentialReader,
        spec: &NtsServerSpec,
        deadline: BootInstant,
        dns_concurrency_cap: usize,
        verification_time: Option<VerificationTimePolicy>,
        do_handshake: &ClassifiedHandshakeFn<'_>,
        is_android_init_ready: &dyn Fn() -> bool,
    ) -> Result<WarmCookiesResult, NtsError> {
        let key = session_key(spec);
        let cache_key = SessionKey::new(key, verification_time);
        let session_fault = NtsError::clock_fault(ClockFaultStage::Session, clock);
        let mut retry_from_slot: Option<Arc<HandshakeSlot>> = None;
        let mut observed_android_init_ready = false;
        loop {
            // `deadline` is the caller's absolute endpoint, anchored from
            // its admission reading (`nts_warm_cookies_inner`); as in
            // `checkout_with` it is carried unchanged to the leader's
            // check, the handshake closure and the waiter's park. Table
            // work from here on is `Session`.
            //
            // Phase B: leader-or-waiter election. No Phase A — the
            // contract is "force a fresh handshake," so the cache is
            // intentionally bypassed on the leader path. Waiters
            // receive the leader's harvested cookie count and
            // trust-backend via the singleflight slot's `Ok` payload
            // (`HandshakeSlotOk`), so they never re-acquire the session
            // map. A warm waiter retries through the slot's shared
            // `post_init_successor` when the elected query only reused the
            // cache (siblings then share one refresh, even a completed one,
            // whether or not Android bootstrap has completed), or when a
            // post-bootstrap Android waiter wakes from a retirable
            // pre-bootstrap outcome (or replaces a `no_attempt_deadline`
            // successor, including when a caller joined a retry successor
            // directly via `inflight[cache_key]`).
            let retry_origin = retry_from_slot.take();
            #[cfg(test)]
            if retry_origin.is_some() {
                tests::BEFORE_RETRY_ELECTION.with(|hook| {
                    if let Some(run) = hook.take() {
                        run();
                    }
                });
            }
            let role = self.elect_or_join(&cache_key, retry_origin.as_ref(), || {
                observed_android_init_ready || is_android_init_ready()
            });

            match role {
                Role::Leader(slot) => {
                    drop(retry_origin);
                    let mut guard = LeaderGuard::new(self, cache_key.clone(), slot);
                    // Pre-handshake budget exhaustion surfaces `DnsTimeout`,
                    // not `KeRecordIo`: no record I/O has happened on this
                    // thread yet, and the next phase that *would* have run
                    // is DNS. Mirrors the matching site in `checkout_with`
                    // and the convention
                    // [`UdpDeadline::remaining_or_timeout`] uses for
                    // pre-DNS budget exhaustion. The waiter case below now
                    // reports the phase the leader was actually in via the
                    // slot's `PhaseReporter` (NTS-43), rather than a blanket
                    // `KeRecordIo`. Provenance: bd nts-r54, nts-tk2t. A
                    // strict clock fault on the check is published to the
                    // waiters and returned as `ClockFault { Session }`.
                    match clock.remaining_until(deadline) {
                        Ok(d) if !d.is_zero() => {}
                        Ok(_) => {
                            let err = NtsError::Timeout {
                                phase: TimeoutPhase::DnsTimeout,
                                trust_backend: None,
                            };
                            guard.complete(Err(HandshakeSlotErr::no_attempt_deadline(err.clone())));
                            return Err(err);
                        }
                        Err(fault) => {
                            let err = session_fault(fault);
                            guard.complete(Err(HandshakeSlotErr::non_retriable(err.clone())));
                            return Err(err);
                        }
                    }
                    match do_handshake(spec, deadline, dns_concurrency_cap, Some(&guard.slot.phase))
                    {
                        Ok((session, ke_timings)) => {
                            let session_backend = session.trust_backend;
                            let install_fault = |fault| {
                                session_fault(fault).with_trust_backend(Some(session_backend))
                            };
                            // Refuse to install a 0-cookie session;
                            // same defensive shape as `checkout_with`.
                            if session.cookies_remaining() == 0 {
                                let err = NtsError::NoCookies {
                                    trust_backend: Some(session_backend),
                                };
                                guard.complete(Err(HandshakeSlotErr::non_retriable(err.clone())
                                    .with_pre_android_init(
                                        session.retire_on_android_platform_init,
                                    )));
                                return Err(err);
                            }
                            // Snapshot the freshly-handshaken cookie
                            // count *before* the move. Deriving it
                            // from the post-insert lookup would
                            // either need an `expect` (the `get`
                            // immediately following an `insert` under
                            // the same lock cannot return `None`) or
                            // an `unwrap_or(0)` that would silently
                            // mask an invariant break as a misleading
                            // "warm succeeded with 0 cookies" — the
                            // exact shape the pre-handshake
                            // `cookies_remaining() == 0` guard above
                            // exists to suppress.
                            let count = session.cookies_remaining() as u32;
                            // Snapshot before the move, same as `count`.
                            let session_warnings = session.ke_warnings.clone();
                            let session_tls_kx = session.tls_key_exchange_group;
                            let session_tls_cipher = session.tls_cipher_suite;
                            let session_retire = session.retire_on_android_platform_init;
                            let installed_at = {
                                let mut g = lock_recover(&self.map);
                                // Same install discipline as the
                                // `checkout_with` leader path: one strict
                                // reading under the `map` lock stamps the
                                // install and bounds the prune, and a
                                // fault aborts the install (dropping
                                // `session`, zeroizing its keys) and is
                                // published to the waiters carrying the
                                // handshake's backend. Headroom included:
                                // only a growing insert needs a slot freed
                                // for it.
                                let now = match clock.instant() {
                                    Ok(now) => now,
                                    Err(fault) => {
                                        let err = install_fault(fault);
                                        guard.complete(Err(HandshakeSlotErr::non_retriable(
                                            err.clone(),
                                        )));
                                        return Err(err);
                                    }
                                };
                                // As on checkout, only an active slot can
                                // publish to the shared cache. A detached
                                // warm-up can still report its own result.
                                let mut detached;
                                let g = if guard.slot.retired.load(Ordering::Acquire) {
                                    drop(g);
                                    detached = HashMap::new();
                                    &mut detached
                                } else {
                                    &mut *g
                                };
                                let headroom = usize::from(!g.contains_key(&cache_key));
                                if let Err(fault) = prune_sessions(g, now, headroom) {
                                    let err = install_fault(fault);
                                    guard.complete(Err(HandshakeSlotErr::non_retriable(
                                        err.clone(),
                                    )));
                                    return Err(err);
                                }
                                g.insert(cache_key.clone(), session.for_install(now));
                                now
                            };
                            // Publish the leader's harvested count
                            // and trust-backend on the singleflight
                            // slot so warm-cookies waiters can return
                            // the "delivered with the KE response"
                            // value verbatim, independent of any
                            // cookie pops a concurrent query waiter
                            // might race in between this install and
                            // the warm waiter's wake.
                            let payload = HandshakeSlotOk {
                                fresh_cookies: count,
                                trust_backend: session_backend,
                                ke_warnings: session_warnings,
                                tls_key_exchange_group: session_tls_kx,
                                tls_cipher_suite: session_tls_cipher,
                                retire_on_android_platform_init: session_retire,
                            };
                            guard.complete(Ok(payload.clone()));
                            // Only the leader owns this deadline. Waiters
                            // validate their own budgets before accepting.
                            if installed_at.micros() >= deadline.micros() {
                                return Err(NtsError::Timeout {
                                    phase: TimeoutPhase::KeRecordIo,
                                    trust_backend: Some(session_backend),
                                });
                            }
                            return Ok(WarmCookiesResult::from_slot_ok(payload, ke_timings));
                        }
                        Err(slot_err) => {
                            let err = slot_err.error.clone();
                            guard.complete(Err(slot_err));
                            return Err(err);
                        }
                    }
                }
                Role::Waiter(slot) => {
                    match slot.wait_until(clock, deadline).map_err(&session_fault)? {
                        // The elected query only served a session, so no
                        // refresh has run for this caller. Retry through the
                        // cache-only slot's shared successor so siblings
                        // parked on it collapse onto one forced refresh,
                        // including one that completes before they resume.
                        Some(Ok(SlotSuccess::CacheHit { .. })) => {
                            retry_from_slot = Some(slot);
                        }
                        Some(Ok(SlotSuccess::Fresh(payload))) => {
                            if payload.retire_on_android_platform_init && is_android_init_ready() {
                                observed_android_init_ready = true;
                                retry_from_slot = Some(slot);
                                continue;
                            }
                            // Return the leader's harvested count
                            // verbatim from the slot payload — never
                            // re-snapshot from `map`, because a
                            // concurrent query waiter that wakes from
                            // the same slot may have already popped
                            // a cookie between the leader's install
                            // and our wake. `KePhaseTimings::default()`
                            // because we did not perform KE work
                            // ourselves (matches the convention
                            // `checkout_with` already established for
                            // its waiter and cache-hit paths).
                            return Ok(WarmCookiesResult::from_slot_ok(
                                payload,
                                KePhaseTimings::default(),
                            ));
                        }
                        Some(Err(err))
                            if err.no_attempt_deadline
                                && (retry_origin.is_some() || slot.is_retry_successor()) =>
                        {
                            retry_from_slot = retry_origin.or(Some(slot));
                        }
                        Some(Err(err))
                            if err.retry_on_android_platform_init && is_android_init_ready() =>
                        {
                            observed_android_init_ready = true;
                            retry_from_slot = Some(slot);
                        }
                        Some(Err(err)) => return Err(err.error),
                        // Parked-waiter timeout: attribute to the phase the
                        // leader is actually in (read from the slot's
                        // advisory `PhaseReporter`) rather than a blanket
                        // `KeRecordIo` guess (NTS-43). Distinct from the
                        // leader's pre-handshake budget-exhaustion path
                        // above, which surfaces `DnsTimeout` directly because
                        // no handshake has started on that thread. Mirrors
                        // the matching `checkout_with` waiter site.
                        // Provenance: bd nts-r54, nts-tk2t.
                        None => {
                            return Err(NtsError::Timeout {
                                phase: slot.waiter_timeout_phase(),
                                trust_backend: None,
                            });
                        }
                    }
                }
            }
        }
    }

    /// Production wrapper around
    /// [`Self::warm_cookies_with_policy_and_android_init`] that binds the
    /// handshake closure to the real [`establish_session`].
    fn warm_cookies(
        &self,
        clock: &SequentialReader,
        spec: &NtsServerSpec,
        deadline: BootInstant,
        dns_concurrency_cap: usize,
        policy: HandshakePolicy,
        verification_time: Option<VerificationTimePolicy>,
    ) -> Result<WarmCookiesResult, NtsError> {
        self.warm_cookies_with_policy_and_android_init(
            clock,
            spec,
            deadline,
            dns_concurrency_cap,
            verification_time,
            &|s, d, c, reporter| {
                establish_session(clock, s, d, c, policy.clone(), verification_time, reporter)
            },
            &android_platform_init_ready,
        )
    }

    /// Record the Unique Identifier echoed by an accepted server
    /// response in the short-lived [`SeenUidCache`], returning
    /// `Ok(true)` if it was newly seen (the caller should accept the
    /// response) or `Ok(false)` if it was already recorded within the
    /// TTL window (a replay — the caller must reject the response
    /// before depositing its now-stale cookies). `Err` is a strict
    /// clock fault: the sighting could not be stamped, nothing was
    /// recorded, and the caller must reject the response rather than
    /// accept one it cannot later recognise as replayed. See
    /// [`SeenUidCache`] for the full threat model. Defense-in-depth
    /// layered above the AEAD; NTS-40 / Finding #2.
    ///
    /// Takes the `seen_uids` mutex alone for the duration of the
    /// lookup-and-insert; it is never held alongside `map` or
    /// `inflight`, so it imposes no lock-ordering discipline.
    ///
    /// `now` is read through the operation's strict `clock` *after*
    /// the lock is acquired so the timestamp written into the cache is
    /// ordered consistently with the insertion itself: under
    /// contention, the thread that wins the lock both samples the
    /// later instant and pushes the later entry, keeping
    /// [`SeenUidCache`]'s non-decreasing-`now` invariant intact.
    fn note_unique_id(&self, clock: &SequentialReader, uid: &[u8]) -> Result<bool, ClockFault> {
        let mut cache = lock_recover(&self.seen_uids);
        let now = clock.instant()?;
        cache.note(uid, now)
    }

    /// Deposit fresh cookies harvested from a verified server reply.
    ///
    /// The cookies are AEAD-sealed by the server with the C2S/S2C key pair
    /// from `expected_generation`. If a concurrent `nts_warm_cookies` (or
    /// another `checkout` that ran its own re-handshake) replaced the
    /// session under `spec_key` while this query was on the wire, the
    /// cached entry now holds an unrelated key pair and these cookies
    /// would be unusable against it — every future query that spent one
    /// would round-trip through `NtsError::Authentication` and force yet
    /// another KE handshake. Drop the cookies on the floor in that case;
    /// the next query will simply re-handshake and refill the jar from
    /// scratch, which is strictly cheaper than poisoning the cache.
    ///
    /// The cookies arrive pre-wrapped in [`Zeroizing`] from the parse
    /// site ([`crate::nts::ntp::ServerResponse::fresh_cookies`]), so
    /// both discard paths — stale generation here and the missing-entry
    /// fall-through below — wipe the bytes on drop instead of leaving
    /// them recoverable in freed `Vec<u8>` allocations (bd nts-wpvd /
    /// NTS-61). This closes the last plain-bytes transit the KE-side
    /// end-to-end wrap (bd nts-8ey) left open.
    fn deposit_cookies(
        &self,
        spec_key: &str,
        expected_generation: u64,
        cookies: Vec<Zeroizing<Vec<u8>>>,
    ) {
        if cookies.is_empty() {
            return;
        }
        let mut guard = lock_recover(&self.map);
        if let Some((_, session)) = guard
            .iter_mut()
            .find(|(k, s)| k.host_port == spec_key && s.generation == expected_generation)
        {
            session.jar.put_many(cookies);
        }
    }

    /// Drop the cached session for `spec_key` when the in-flight query that
    /// produced the rekey signal was drawn from generation
    /// `expected_generation`.
    ///
    /// Called by [`nts_query_inner`] on either rekey signal: `NtpError::Aead`
    /// (tag mismatch in `parse_server_response`, typically after the
    /// server rotated its master key out from under our cookie pool) or
    /// `NtpError::StaleCookie` (RFC 8915 §5.7 unauthenticated `NTSN`
    /// Kiss-of-Death with a matching Unique Identifier). Removing the
    /// entry rather than just clearing the jar ensures the now-unusable
    /// C2S/S2C keys are also released. For opted-in clients, withdraw the
    /// evidence for cross-floor draws from every other KE at this endpoint
    /// that predates the query. Otherwise the next miss could simply draw
    /// from another old pool. Those sessions remain usable at their own
    /// policies; only a fresh KE can supply new evidence.
    ///
    /// The generation guard is symmetric with
    /// [`deposit_cookies`](Self::deposit_cookies): if a concurrent
    /// `nts_warm_cookies` (or another `checkout` that triggered its own
    /// re-handshake) installed a fresh session under the same key while
    /// this query was on the wire, the failure belongs to the old keys
    /// and the new session must not be evicted. Without the guard a
    /// single transient auth error would force every concurrent caller
    /// for the same host through a redundant re-handshake.
    fn evict_session(&self, spec_key: &str, expected_generation: u64, rekey_cutoff: Option<u64>) {
        lock_recover(&self.map).retain(|key, session| {
            if key.host_port != spec_key {
                return true;
            }
            if session.generation == expected_generation {
                return false;
            }
            if rekey_cutoff.is_some_and(|cutoff| session.generation < cutoff) {
                session.peer_chain = None;
            }
            true
        });
    }

    /// Replace any existing entry for `(spec's host:port,
    /// session.verification_time)` with `session`.
    #[cfg(test)]
    fn install(&self, spec: &NtsServerSpec, session: Session) {
        // `prune_sessions` compares each cached `Session::atime` against
        // a fresh `BootInstant::now()` and retires entries from an older
        // generation, so callers must hold `test_sync::shared()` (or
        // `exclusive()`) across the fixture.
        crate::nts::boottime::test_sync::assert_held_for("SessionTable::install");
        let key = SessionKey::new(session_key(spec), session.verification_time);
        let mut g = lock_recover(&self.map);
        let headroom = usize::from(!g.contains_key(&key));
        prune_sessions(&mut g, BootInstant::now(), headroom).expect("test install clock");
        g.insert(key, session);
    }

    /// Drop every cached session for `spec`'s `host:port` (across all
    /// verification-time policies) and detach any in-flight handshake
    /// for it, so that handshake can neither refill the cache nor be
    /// joined by a later caller. Returns whether at least one *cached*
    /// entry was actually removed.
    fn invalidate(&self, spec: &NtsServerSpec) -> bool {
        let host_port = session_key(spec);
        // Detach first, then sweep the cache. Never nest the registry
        // and cache locks or wait for a network operation.
        lock_recover(&self.inflight).retain(|key, slot| {
            if key.host_port != host_port {
                return true;
            }
            slot.retired.store(true, Ordering::Release);
            false
        });
        let mut g = lock_recover(&self.map);
        let before = g.len();
        g.retain(|k, _| k.host_port != host_port);
        g.len() < before
    }

    /// Drop every cached session and detach every in-flight handshake,
    /// as [`Self::invalidate`] does for one endpoint.
    fn clear(&self) {
        for (_, slot) in lock_recover(&self.inflight).drain() {
            slot.retired.store(true, Ordering::Release);
        }
        lock_recover(&self.map).clear();
    }
}

/// Cache-layer test compatibility shims. Pre-refactor cache-layer
/// tests in this module call `deposit_cookies` / `evict_session` as
/// free functions; preserve those names against the default client's
/// table so the test bodies stay untouched. Gated to `#[cfg(test)]`
/// so they are dead-stripped from release builds.
#[cfg(test)]
fn deposit_cookies(spec_key: &str, expected_generation: u64, cookies: Vec<Zeroizing<Vec<u8>>>) {
    default_session_table().deposit_cookies(spec_key, expected_generation, cookies);
}

#[cfg(test)]
fn evict_session(spec_key: &str, expected_generation: u64) {
    default_session_table().evict_session(spec_key, expected_generation, None);
}

#[cfg(test)]
thread_local! {
    /// Ordering marker for the capture-point guard (nts-362p /
    /// NTS-153), stamped by [`bind_connected_udp_using`] the moment
    /// `connect` succeeds.
    ///
    /// The T1 stamp must follow the *whole* UDP bind, not merely the
    /// name resolution that precedes it: `UdpSocket::bind`, both
    /// `set_*_timeout` calls, and `connect` all run after the lookup
    /// returns, so a T1 placed anywhere in that interval would put
    /// bind cost back into δ. Anchoring the guard on the resolver's
    /// return cannot see that; anchoring it here can.
    ///
    /// Thread-local rather than a global, so a test reads only the
    /// stamp its own call produced and the guard stays correct under
    /// the parallel test harness. `#[cfg(test)]` on both the storage
    /// and the call site keeps it out of release builds entirely.
    static LAST_UDP_CONNECT_NTP64: std::cell::Cell<Option<u64>> =
        const { std::cell::Cell::new(None) };
}

/// Record the wall-clock instant `connect` returned, on the same clock
/// that produces T1 so the two are directly comparable. Overwrites any
/// previous value: a query binds once, and a test reads the stamp
/// immediately after the call it belongs to.
#[cfg(test)]
fn record_udp_connect_stamp(clock: &SequentialReader) {
    let now = system_time_to_ntp64(clock).expect("UDP connect stamp");
    LAST_UDP_CONNECT_NTP64.with(|c| c.set(Some(now)));
}

/// Take the stamp recorded by the most recent successful UDP connect on
/// this thread, clearing it so a later read cannot silently reuse it.
#[cfg(test)]
fn take_udp_connect_stamp() -> Option<u64> {
    LAST_UDP_CONNECT_NTP64.with(std::cell::Cell::take)
}

/// Find the NTP server's address and return a UDP socket bound to the
/// local wildcard address of the matching family, already
/// `connect()`ed to the first remote candidate that accepts the
/// binding.
///
/// For [`NtpAddress::KePeer`] the only candidate is the KE server's IP
/// and nothing is resolved (RFC 8915 §4.1.7). For
/// [`NtpAddress::Lookup`], resolution honours whatever `getaddrinfo`
/// (or its platform equivalent) returns through [`ToSocketAddrs`] — on
/// Apple, glibc, and musl that already implements the RFC 6724
/// destination-address selection rules. The one reordering applied
/// here moves addresses in the KE connection's family to the front: a
/// UDP `connect` sends nothing, so a dead address is not detected
/// until the `recv` times out, and the family the KE connection
/// reached is the one known to work. The wildcard bind is the
/// idiomatic way to pick an ephemeral source port; a bound socket whose
/// family does not match the destination would emit
/// `AddrNotAvailable` / `Network is unreachable` on `connect`, which is
/// the exact failure mode this helper exists to eliminate.
///
/// The first remote address whose `bind` + `connect` pair both succeed
/// wins. Per-address failures are accumulated into a single
/// `NtsError::Network` so the caller (and therefore the Dart side via
/// FRB) sees the full picture rather than just the last error.
///
/// `deadline` is enforced as a single global deadline that spans every
/// blocking phase of the UDP setup — bounded DNS lookup when there is
/// one (via the resolver in [`crate::nts::dns`]), the per-address `bind`+`connect`
/// loop, and the read/write timeouts written onto the returned socket
/// (which then bound the subsequent `send`/`recv` in [`nts_query`]).
/// It is the call-wide endpoint, bound via [`UdpDeadline::at`], and the
/// remaining budget is consulted before the lookup and again before
/// `set_read_timeout`/`set_write_timeout` so the wall-clock cost of
/// the UDP phase cannot run past it regardless of how time is
/// distributed across DNS and I/O. Either an elapsed budget or a
/// resolver that exceeded its slice surfaces as `NtsError::Timeout`
/// rather than as a generic network error so the Dart side can
/// distinguish a stalled `getaddrinfo` from a true reachability
/// failure.
///
/// Empty resolution (e.g. NXDOMAIN) maps to
/// `NtsError::Network("no addresses resolved for host:port")`.
///
/// Single wall-clock budget shared across the UDP setup phase — the
/// bounded DNS lookup *and* the read/write timeouts written onto the
/// returned socket. Bound at the top of [`bind_connected_udp_using`]
/// to the call-wide endpoint the caller anchored at admission, so the
/// budget shrinks monotonically as DNS consumes time, in place of the
/// prior pattern where the caller's `timeout` was passed verbatim to
/// both phases and the wall-clock cost of one UDP setup could
/// overshoot it by up to 2x. The endpoint is not re-anchored from a
/// relative remainder: that would credit back whatever elapsed between
/// the caller's last reading and this one.
///
/// Anchored on the sleep-aware [`BootInstant`] for the same reason as
/// the KE-side `Deadline`: `std::time::Instant` can freeze across device
/// suspend, so a UDP leg interrupted by sleep would resume with a
/// budget the caller's wall clock no longer has. Every reading goes
/// through the operation's [`SequentialReader`], so a clock fault
/// while arming a step fails the call as
/// `NtsError::ClockFault { stage: Udp, .. }` instead of arming a
/// socket timeout from a budget that could not be measured; an
/// elapsed budget is still `Timeout`.
///
/// This is the UDP companion to the `Deadline` newtype private to
/// [`crate::nts::ke`]; the two intentionally do not share an
/// implementation because `apply_to` must be socket-type-aware
/// (`TcpStream` vs `UdpSocket`) and the duplicated surface is small.
#[derive(Debug)]
struct UdpDeadline<'c> {
    clock: &'c SequentialReader,
    at: BootInstant,
}

impl<'c> UdpDeadline<'c> {
    /// Bind the call-wide endpoint `at` to `clock` without reading it.
    /// Subsequent steps consult [`UdpDeadline::remaining_or_timeout`]
    /// before issuing any blocking syscall or arming a socket-level
    /// timeout.
    fn at(clock: &'c SequentialReader, at: BootInstant) -> Self {
        Self { clock, at }
    }

    /// Anchor a deadline `total` from a fresh strict reading.
    /// Test-only: the deadline unit tests have no call-wide endpoint
    /// to bind.
    #[cfg(test)]
    fn new(clock: &'c SequentialReader, total: Duration) -> Result<Self, NtsError> {
        let at = clock
            .instant()
            .and_then(|now| now.checked_add(total))
            .map_err(NtsError::clock_fault(ClockFaultStage::Udp, clock))?;
        Ok(Self { clock, at })
    }

    /// Time left before the deadline expires, zero once it has passed,
    /// so callers can branch on `is_zero()` without handling a
    /// negative-duration case. A clock fault is reported, never
    /// collapsed to zero.
    fn remaining(&self) -> Result<Duration, NtsError> {
        self.clock
            .remaining_until(self.at)
            .map_err(NtsError::clock_fault(ClockFaultStage::Udp, self.clock))
    }

    /// Convenience wrapper that yields the remaining budget when there
    /// is still time on the clock and `NtsError::Timeout { phase, trust_backend: None }` once
    /// the deadline has elapsed. Callers use this immediately before a
    /// blocking step so an already-blown budget short-circuits cleanly
    /// instead of re-arming a zero-length socket timeout (which the
    /// platform may reject with `EINVAL`) or making a doomed
    /// `resolve_with_global` call. The `phase` argument identifies
    /// which step *would* have consumed the elapsed window — the
    /// pre-DNS callsite tags `DnsTimeout`, the post-DNS / pre-NTP
    /// callsite tags `Ntp` (the next blocking step is the AEAD-NTPv4
    /// `send`/`recv` round-trip).
    fn remaining_or_timeout(&self, phase: TimeoutPhase) -> Result<Duration, NtsError> {
        let remaining = self.remaining()?;
        if remaining.is_zero() {
            return Err(NtsError::Timeout {
                phase,
                trust_backend: None,
            });
        }
        Ok(remaining)
    }
}

/// UDP socket plus the wall-clock microseconds the bounded DNS lookup
/// consumed during setup (`0` for [`NtpAddress::KePeer`], which does
/// not look anything up). Returned by [`bind_connected_udp_using`] so
/// callers can fold the UDP-path DNS cost into [`PhaseTimings`]
/// without re-instrumenting the resolver.
#[derive(Debug)]
struct UdpBindOutcome {
    socket: UdpSocket,
    dns_micros: i64,
}

/// Bind a connected UDP socket to the NTP server `ntp_address`
/// selects, taking a caller-supplied lookup closure for
/// [`NtpAddress::Lookup`].
///
/// Production callers reach this through [`nts_query_inner`], which
/// forwards [`system_lookup`]; the `nts-6ka` slow-DNS regression test
/// injects a closure that `thread::sleep`s past the budget so the
/// `ErrorKind::TimedOut → NtsError::Timeout` mapping can be exercised
/// deterministically without standing up an adversarial nameserver,
/// and the nts-362p capture-point test injects one that sleeps a known
/// interval so the T1 stamp's position relative to this bind is
/// observable on the wire.
///
/// `deadline` is the call-wide endpoint the caller anchored at
/// admission; the same single deadline spans the DNS lookup and the
/// UDP I/O, so the post-bind socket timeouts are armed from what
/// remains after the lookup rather than from a fresh budget.
fn bind_connected_udp_using<F>(
    clock: &SequentialReader,
    host: &str,
    port: u16,
    ntp_address: NtpAddress,
    deadline: BootInstant,
    dns_concurrency_cap: usize,
    lookup: F,
) -> Result<UdpBindOutcome, NtsError>
where
    F: FnOnce(&str, u16) -> std::io::Result<Vec<SocketAddr>> + Send + 'static,
{
    let deadline = UdpDeadline::at(clock, deadline);
    let (candidates, dns_micros) = match ntp_address {
        NtpAddress::KePeer(mut peer) => {
            peer.set_port(port);
            (vec![peer], 0)
        }
        NtpAddress::Lookup {
            ke_peer,
            from_server_record,
        } => {
            let (mut candidates, dns_micros) = resolve_ntp_host(
                &deadline,
                host,
                port,
                from_server_record,
                dns_concurrency_cap,
                lookup,
            )?;
            if let Some(peer) = ke_peer {
                // Stable, so the resolver's order holds within each family.
                candidates.sort_by_key(|a| a.is_ipv6() != peer.is_ipv6());
            }
            (candidates, dns_micros)
        }
    };
    let mut errors: Vec<String> = Vec::with_capacity(candidates.len());
    for addr in &candidates {
        // `[::]:0` works as a dual-stack bind on most modern stacks but
        // causes `connect` to fail when the kernel has IPV6_V6ONLY
        // forced on (Linux with `net.ipv6.bindv6only=1`, OpenBSD by
        // default). Always pairing the bind family with the destination
        // family avoids that whole class of failure.
        let local: SocketAddr = match addr {
            SocketAddr::V4(_) => "0.0.0.0:0".parse().expect("constant is valid"),
            SocketAddr::V6(_) => "[::]:0".parse().expect("constant is valid"),
        };
        let socket = match UdpSocket::bind(local) {
            Ok(s) => s,
            Err(e) => {
                errors.push(format!("bind {local} for {addr}: {e}"));
                continue;
            }
        };
        // Set socket timeouts to the *remaining* budget rather than the
        // caller's original `timeout`. The subsequent `send`/`recv` in
        // `nts_query` inherit these values, so the only blocking
        // post-bind syscall (`recv`) trips no later than the global
        // deadline. Re-arming the original `timeout` here is exactly
        // the regression nts-zf2 fixes — it allowed the UDP phase to
        // overshoot the caller's budget by up to 2x.
        //
        // Tag a post-DNS budget exhaustion as `Ntp` because the next
        // blocking syscall after this point is the NTP `send`/`recv`.
        let socket_budget = deadline.remaining_or_timeout(TimeoutPhase::Ntp)?;
        if let Err(e) = socket.set_read_timeout(Some(socket_budget)) {
            errors.push(format!("set_read_timeout for {addr}: {e}"));
            continue;
        }
        if let Err(e) = socket.set_write_timeout(Some(socket_budget)) {
            errors.push(format!("set_write_timeout for {addr}: {e}"));
            continue;
        }
        match socket.connect(addr) {
            Ok(()) => {
                #[cfg(test)]
                record_udp_connect_stamp(clock);
                return Ok(UdpBindOutcome { socket, dns_micros });
            }
            Err(e) => errors.push(format!("connect {addr}: {e}")),
        }
    }
    Err(NtsError::Network {
        message: format!(
            "failed to bind/connect any of {} resolved addresses for {host}:{port}: [{}]",
            candidates.len(),
            errors.join("; "),
        ),
        trust_backend: None,
    })
}

/// Normalize an NTP host for DNS resolution.
///
/// RFC 8915 §4.1.7 states that when an NTPv4 Server Negotiation record
/// contains a domain name, "the recipient MUST treat it as a FQDN, e.g.,
/// by making sure it ends with a dot" so OS resolver search lists cannot
/// redirect it. When `from_server_record` is `true` and `host` is a
/// non-empty domain name (not an IPv4/IPv6 literal and not already
/// ending in `.`), this appends a trailing `.` for DNS lookup only,
/// leaving stored/logged `ntpv4_host` values unchanged.
fn ntp_lookup_host(host: &str, from_server_record: bool) -> Cow<'_, str> {
    if from_server_record
        && !host.is_empty()
        && !host.ends_with('.')
        && host.parse::<IpAddr>().is_err()
    {
        Cow::Owned(format!("{host}."))
    } else {
        Cow::Borrowed(host)
    }
}

/// Bounded lookup of the NTP host for [`bind_connected_udp_using`]'s
/// [`NtpAddress::Lookup`] case. Returns the resolved candidates, never
/// empty, and the wall-clock microseconds the lookup took.
fn resolve_ntp_host<F>(
    deadline: &UdpDeadline<'_>,
    host: &str,
    port: u16,
    from_server_record: bool,
    dns_concurrency_cap: usize,
    lookup: F,
) -> Result<(Vec<SocketAddr>, i64), NtsError>
where
    F: FnOnce(&str, u16) -> std::io::Result<Vec<SocketAddr>> + Send + 'static,
{
    // Pre-DNS budget exhaustion is tagged as `DnsTimeout` because
    // that is the next phase the call would have entered — see the
    // `remaining_or_timeout` rustdoc.
    deadline.remaining_or_timeout(TimeoutPhase::DnsTimeout)?;
    let dns_started = Instant::now();
    let dns_error = |e: std::io::Error| {
        // Distinguish saturation (pool already full, no worker
        // dispatched) from spawn refusal (slot granted, but the
        // OS would not create the worker) from a slow resolver
        // (worker dispatched but `recv_timeout` fired) so
        // callers can pick the right remediation. Other I/O
        // kinds are real lookup failures and surface as
        // `Network` with the diagnostic preserved.
        //
        // The spawn-refusal arm keys off the message prefix
        // rather than the kind: a refused spawn is `EAGAIN`
        // (→ `WouldBlock`, indistinguishable from saturation)
        // or `ENOMEM` (→ `OutOfMemory`, which would otherwise
        // fall through to `Network` and reach callers labelled
        // as a lookup failure). The resolver normalises the
        // kind so both arrive here as `WouldBlock`.
        match e.kind() {
            std::io::ErrorKind::WouldBlock if e.to_string().starts_with(SPAWN_FAILED_PREFIX) => {
                NtsError::Timeout {
                    phase: TimeoutPhase::DnsSpawnFailed,
                    trust_backend: None,
                }
            }
            std::io::ErrorKind::WouldBlock => NtsError::Timeout {
                phase: TimeoutPhase::DnsSaturation,
                trust_backend: None,
            },
            std::io::ErrorKind::TimedOut => NtsError::Timeout {
                phase: TimeoutPhase::DnsTimeout,
                trust_backend: None,
            },
            _ => NtsError::Network {
                message: format!("DNS lookup failed for {host}:{port}: {e}"),
                trust_backend: None,
            },
        }
    };
    let lookup_host = ntp_lookup_host(host, from_server_record);
    let pending =
        resolve_with_global(&lookup_host, port, dns_concurrency_cap, lookup).map_err(dns_error)?;
    let candidates = pending
        .wait(deadline.remaining_or_timeout(TimeoutPhase::DnsTimeout)?)
        .map_err(dns_error)?;
    let dns_micros = dns_started.elapsed().as_micros() as i64;
    if candidates.is_empty() {
        return Err(NtsError::Network {
            message: format!("no addresses resolved for {host}:{port}"),
            trust_backend: None,
        });
    }
    Ok((candidates, dns_micros))
}

/// Run a complete authenticated NTPv4 exchange against `spec`.
///
/// On the first call (or after the cookie pool is exhausted) this performs a
/// full NTS-KE handshake before sending the NTPv4 request; subsequent calls
/// reuse the cached AEAD keys and spend a stored cookie. `timeout_ms` is a
/// single global wall-clock budget that spans DNS, NTS-KE (TCP connect, TLS
/// handshake, record I/O) and the AEAD-NTPv4 UDP exchange as one shrinking
/// deadline; pass `0` for the built-in `5000` ms default.
///
/// `dns_concurrency_cap` is a per-call ceiling on the process-wide bounded
/// DNS resolver (see the module docs in `nts::dns`): if the global in-flight
/// counter has already reached this value when the call attempts a lookup,
/// the call short-circuits with `NtsError::Timeout` instead of spawning
/// another worker thread. The cap defaults (when `0` is passed) to a
/// mobile-friendly value chosen to bound the worst-case stack-leak from a
/// blackholed resolver to a few MB. Server-side callers that legitimately
/// need higher fan-out can override it per call. Because the cap compares
/// against a global counter, two concurrent callers with different caps
/// share the same in-flight pool: the effective ceiling at any moment is
/// whichever caller is currently being admitted.
///
/// `verification_time`, when `Some`, adjusts the `now` timestamp the
/// certificate verifier reads:
/// - [`VerificationTime::Exact`] pins it unconditionally to the supplied
///   epoch-milliseconds instant (cold-start clock-skew rescue).
/// - [`VerificationTime::AtLeast`] clamps rustls's live `now` up to at
///   least the supplied epoch-milliseconds floor (`max(now, floor)`),
///   defending against RTC rollback without freezing the upper bound.
///
/// Both variants require a non-negative instant at or below
/// `9999-12-31T23:59:59Z`; out-of-range values return
/// [`NtsError::InvalidSpec`]. `None` uses the live system clock.
///
/// The returned [`NtsTimeSample`] exposes the raw protocol primitives, not a
/// finished synchronized clock. `utc_unix_micros` is the server transmit
/// timestamp exactly as it appeared on the wire; it does not include any
/// compensation for the one-way network delay between the server and this
/// caller. To approximate the server's clock at the moment the reply
/// arrived, callers should add half the network delay to
/// `utc_unix_micros` (the standard NTP assumption of a symmetric path).
/// The best delay estimate is `peer_delay_micros` (the RFC 5905 peer
/// delay δ, which excludes server processing time) when it falls inside
/// the selection window `(0, round_trip_micros]`, falling back to
/// `round_trip_micros` otherwise; see [`NtsTimeSample::peer_delay_micros`]
/// for what that window admits. For high-precision
/// synchronization, take a burst of samples and pick the one with the
/// smallest such delay before applying that adjustment; this is exactly
/// what the one-call `ntsGetTime` convenience does.
pub fn nts_query(
    spec: NtsServerSpec,
    timeout_ms: u32,
    dns_concurrency_cap: u32,
    verification_time: Option<VerificationTime>,
) -> Result<NtsTimeSample, NtsError> {
    default_nts_client().query(spec, timeout_ms, dns_concurrency_cap, verification_time)
}

/// Implementation shared by [`nts_query`] (which delegates to the
/// process-wide default client's table) and [`NtsClient::query`]
/// (which operates on the caller's own table). Parameterising on
/// `&SessionTable` keeps both paths bit-identical except for which
/// cache the cookies and keys live in.
///
/// Production source of the per-request 32-octet Unique Identifier
/// and AEAD nonce. The single funnel through which `nts_query_inner`
/// pulls request-scoped randomness, exposed at module scope so the
/// regression tests
/// [`tests::consecutive_request_uids_from_helper_are_distinct`] and
/// [`tests::consecutive_request_nonces_from_helper_are_distinct`] can
/// drive the same code path the production query uses (rather than
/// reimplementing the `getrandom`-then-pack-into-`ClientRequest`
/// flow inline, which would let `nts_query_inner` drift to a
/// different RNG without the test catching it).
///
/// Both byte-buffers are filled from `getrandom::fill`, which
/// the `getrandom` crate maps to the OS CSPRNG (`getentropy(2)` on
/// macOS/iOS, `getrandom(2)` on Linux/Android, `BCryptGenRandom` on
/// Windows). RFC 8915 §5.3 and §5.7 require the UID to be
/// unpredictable; a regression that swapped this call site for a
/// constant-bytes stub during debugging — or `getrandom` itself
/// selecting a broken backend at build time — would silently lose
/// §5.3/§5.7 replay protection because the UID echo check in
/// `parse_server_response` would still match.
///
/// Returns `NtsError::Internal` (with the underlying `getrandom`
/// diagnostic preserved verbatim) on the unreachable-in-practice
/// case where the OS CSPRNG itself fails.
fn fresh_request_uid_and_nonce(nonce_len: usize) -> Result<([u8; UID_LEN], Vec<u8>), NtsError> {
    let mut uid = [0u8; UID_LEN];
    let mut nonce = vec![0u8; nonce_len];
    getrandom::fill(&mut uid)
        .map_err(|e| NtsError::Internal(format!("RNG failed for UID: {e}")))?;
    getrandom::fill(&mut nonce)
        .map_err(|e| NtsError::Internal(format!("RNG failed for nonce: {e}")))?;
    Ok((uid, nonce))
}

/// Warn when the server issued cookies outside the accepted length bounds
/// ([`crate::nts::ntp::MIN_REQUEST_COOKIE_LEN`]..=[`crate::nts::cookies::MAX_COOKIE_LEN`]).
///
/// `parse_server_response` filters oversized and undersized cookies rather
/// than failing the packet: the sample is AEAD-authenticated and sound,
/// and discarding it would trade a real synchronisation for cookies the
/// client is free to ignore. The trade-off is that the pool refills slower
/// than the placeholder count implies (and may drain to empty, forcing
/// fresh NTS-KE handshakes), so both aggregate counts are logged per
/// response without ever logging cookie bytes.
fn log_cookie_drops(response: &crate::nts::ntp::ServerResponse, host: &str, port: u16) {
    if response.oversized_cookies_dropped > 0 {
        log::warn!(
            target: "nts::ntp",
            "server sent {} cookie(s) over the {}-byte cap; dropped: host={host} port={port} kept={}",
            response.oversized_cookies_dropped,
            crate::nts::cookies::MAX_COOKIE_LEN,
            response.fresh_cookies.len(),
        );
    }
    if response.undersized_cookies_dropped > 0 {
        log::warn!(
            target: "nts::ntp",
            "server sent {} cookie(s) below the {}-byte minimum; dropped: host={host} port={port} kept={}",
            response.undersized_cookies_dropped,
            crate::nts::ntp::MIN_REQUEST_COOKIE_LEN,
            response.fresh_cookies.len(),
        );
    }
}

/// How long a query keeps listening after a reply that asks for a new
/// session but is not authenticated: an NTSN notice or a failed tag.
///
/// Anyone who saw the request can forge either one, so the genuine reply
/// may still be on its way (RFC 8915 §5.7 asks a client to wait for a
/// valid response before it rekeys). A genuine NTSN is unauthenticated
/// too and nothing follows it, so waiting for the whole deadline would
/// charge every real key rotation the caller's full timeout.
///
/// Half a second covers the round trip to a distant server, but not every
/// path. On a slower one, such as a satellite link, an observer who forges
/// a signal early still makes the client drop its session. It cannot make
/// the client accept a wrong time.
const REKEY_SIGNAL_GRACE: Duration = Duration::from_millis(500);

/// Winsock's error for a datagram larger than the receive buffer. Unix
/// truncates such a datagram instead of failing the call.
const WSAEMSGSIZE: i32 = 10_040;

/// A request on the wire, with everything its reply is checked against.
struct SentRequest<'a> {
    clock: &'a SequentialReader,
    socket: &'a UdpSocket,
    /// Call-wide anchor and budget; `deadline` is their sum.
    started: BootInstant,
    timeout: Duration,
    deadline: BootInstant,
    /// Sleep-aware and awake-only readings taken just before the send.
    sent_at: BootInstant,
    send_at: AwakeInstant,
    uid: &'a [u8],
    transmit_timestamp: u64,
    s2c_key: &'a AeadKey,
}

/// An authenticated reply and the stamps taken when it arrived.
struct VerifiedReply {
    response: crate::nts::ntp::ServerResponse,
    rtt_micros: i64,
    destination_timestamp: u64,
    receipt: crate::nts::boottime::StrictReading,
}

/// Why [`SentRequest::receive`] returned without a usable reply.
enum NoReply {
    /// A reply arrived and was refused. Kept as [`NtpError`] so the
    /// caller can tell a rekey signal from any other refusal.
    Rejected(NtpError),
    /// No reply was accepted for a local reason: the budget ran out, the
    /// socket failed, or a clock reading could not be trusted.
    Failed(NtsError),
}

impl NoReply {
    /// Outcome of a receive that ended with `error`. When time ran out
    /// after something had been discarded, what was discarded says more
    /// about the cause than a bare timeout does.
    fn after(error: NtsError, discarded: Option<NtpError>) -> Self {
        match (error, discarded) {
            (NtsError::Timeout { .. }, Some(rejection)) => Self::Rejected(rejection),
            (error, _) => Self::Failed(error),
        }
    }
}

impl From<NtsError> for NoReply {
    fn from(e: NtsError) -> Self {
        Self::Failed(e)
    }
}

impl SentRequest<'_> {
    /// Receive until an authenticated reply arrives or the budget ends.
    ///
    /// RFC 8915 §5.7: a packet whose Unique Identifier or authentication
    /// check fails MUST be discarded without further processing, and so
    /// must an unprotected response to a protected request. Anything that
    /// can reach the socket can cause those failures, so none of them may
    /// end the query while the genuine reply can still arrive. A refusal
    /// the server authenticated is final.
    ///
    /// The stamps belong to the datagram that is accepted: each one is
    /// stamped on arrival, before it is parsed.
    fn receive(&self) -> Result<VerifiedReply, NoReply> {
        let mut buf = [0u8; 2048];
        let mut listen_for = self.timeout;
        let mut listen_deadline = self.deadline;
        let mut discarded: Option<NtpError> = None;
        loop {
            // Re-arm the read timeout against the call-wide deadline
            // before every blocking receive. The bind-time value was
            // anchored at bind completion, so a slow `send`, a scheduling
            // delay or an earlier discarded datagram would otherwise let
            // this `recv` run past the documented single budget. See
            // `arm_recv_against_call_deadline`.
            let elapsed = self
                .clock
                .elapsed_since(self.started)
                .map_err(NtsError::clock_fault(ClockFaultStage::Udp, self.clock))?;
            if let Err(e) = arm_recv_against_call_deadline(self.socket, listen_for, elapsed) {
                return Err(NoReply::after(e, discarded));
            }
            let n = match self.socket.recv(&mut buf) {
                Ok(n) => n,
                // A signal, or on Windows an oversized datagram, which no
                // genuine reply to this request can be.
                Err(e)
                    if e.kind() == std::io::ErrorKind::Interrupted
                        || (cfg!(windows) && e.raw_os_error() == Some(WSAEMSGSIZE)) =>
                {
                    continue
                }
                Err(e) => return Err(NoReply::after(e.into(), discarded)),
            };
            let rtt = self.send_at.elapsed();
            // T4 (destination timestamp, RFC 5905 §8): wall-clock reading
            // at packet arrival, on the same system clock that produced
            // T1. Taken immediately after `recv` — before the boottime
            // stamp below and before parsing/validation — so the
            // microsecond-sensitive offset/peer-delay arithmetic sees the
            // least-biased T4; the boottime stamp only feeds
            // millisecond-scale anchor-lag arithmetic and tolerates the
            // extra clock-read cost. Same pre-epoch substitute as T1, on
            // the same reader.
            let destination_timestamp = system_time_to_ntp64(self.clock)
                .map_err(NtsError::clock_fault(ClockFaultStage::Receipt, self.clock))?;
            // Wire-level receipt stamp: taken here, before
            // parsing/validation and long before the FFI return, so
            // downstream anchor-lag arithmetic excludes scheduling
            // latency. A strict reading on the same reader as every other
            // stamp in this call; a fault here fails the query rather than
            // returning a sample stamped on the fallback epoch. It doubles
            // as the closing sleep-aware read of the suspend-in-flight
            // bracket opened at `sent_at`.
            let receipt = self
                .clock
                .read()
                .map_err(NtsError::clock_fault(ClockFaultStage::Receipt, self.clock))?;
            // Socket timeout rounding and wake-up delays can deliver a
            // packet after either the call deadline or a shortened rekey
            // grace deadline. Use the same generation-bound stamp, not a
            // new read.
            if receipt.micros >= listen_deadline.micros() {
                return Err(NoReply::after(
                    NtsError::Timeout {
                        phase: TimeoutPhase::Ntp,
                        trust_backend: None,
                    },
                    discarded,
                ));
            }
            let rtt_micros = i64::try_from(rtt.as_micros()).unwrap_or(i64::MAX);
            // Both readings came from `clock` in program order, so the
            // difference cannot be negative or foreign; `saturating_sub`
            // only guards the arithmetic. A suspend also covers every
            // later datagram, so there is nothing left to wait for.
            let sleep_aware_span_micros = receipt.micros.saturating_sub(self.sent_at.micros());
            if suspended_in_flight(
                sleep_aware_span_micros,
                rtt_micros,
                SUSPEND_IN_FLIGHT_TOLERANCE_MICROS,
            ) {
                return Err(NoReply::Failed(NtsError::ClockFault {
                    stage: ClockFaultStage::Receipt,
                    fault: NtsClockFault::SuspendedInFlight {
                        boottime_micros: sleep_aware_span_micros,
                        monotonic_micros: rtt_micros,
                    },
                    generation: self.clock.generation(),
                    trust_backend: None,
                }));
            }
            let rejection = match parse_server_response(
                &buf[..n],
                self.uid,
                self.transmit_timestamp,
                self.s2c_key,
            ) {
                Ok(response) => {
                    return Ok(VerifiedReply {
                        response,
                        rtt_micros,
                        destination_timestamp,
                        receipt,
                    })
                }
                Err(e) if e.is_authenticated() => return Err(NoReply::Rejected(e)),
                Err(e) => e,
            };
            log::debug!(target: "nts::ntp", "discarded a datagram: {rejection}");
            // Report the first rejection, except that a rekey signal
            // outranks the rest because it changes the session. Only the
            // first signal starts the grace period, so repeating it cannot
            // hold the query open.
            if rejection.is_rekey_signal() {
                if !discarded.as_ref().is_some_and(NtpError::is_rekey_signal) {
                    let arrived =
                        Duration::from_micros(receipt.micros.abs_diff(self.started.micros()));
                    let grace = self.timeout.min(arrived.saturating_add(REKEY_SIGNAL_GRACE));
                    listen_for = grace;
                    if let Ok(grace_deadline) = self.started.checked_add(grace) {
                        if grace_deadline.micros() < listen_deadline.micros() {
                            listen_deadline = grace_deadline;
                        }
                    }
                    discarded = Some(rejection);
                }
            } else if discarded.is_none() {
                discarded = Some(rejection);
            }
        }
    }
}

/// `trust_mode` is the caller's [`TrustMode`] policy (the default
/// singleton uses `PlatformWithFallback`; caller-minted clients use
/// whatever they were constructed with). `is_default_client` selects
/// whether the resolved session trust-backend value from a successful
/// checkout (including cache hits) contributes to the process-global
/// state surfaced by [`nts_trust_status`] — only singleton-path calls
/// contribute.
fn nts_query_inner<'a>(
    table: &SessionTable,
    spec: NtsServerSpec,
    budget: impl Into<CallBudget<'a>>,
    dns_concurrency_cap: u32,
    policy: HandshakePolicy,
    is_default_client: bool,
    verification_time: Option<VerificationTime>,
) -> Result<NtsTimeSample, NtsError> {
    nts_query_inner_using(
        table,
        spec,
        budget,
        dns_concurrency_cap,
        policy,
        is_default_client,
        verification_time,
        system_lookup,
    )
}

/// Test-friendly variant of [`nts_query_inner`] that takes a
/// caller-supplied lookup closure for the NTPv4-host resolution the
/// UDP bind performs, mirroring [`bind_connected_udp_using`].
///
/// The seam exists so the T1 capture point can be pinned *on the
/// production path* rather than only in the arithmetic: a closure that
/// sleeps before returning a loopback address makes the UDP setup
/// interval large and known, so a test can read T1 off the wire and
/// compare it against the delay it injected. Stamping T1 above the
/// bind — the pre-9.2 ordering this release fixes — puts the injected
/// interval inside δ, which such a test observes directly. Injecting
/// at the lookup rather than faking the clock keeps
/// [`system_time_to_ntp64`] and the bind in their production
/// positions, so the ordering itself is what is under test.
#[expect(
    clippy::too_many_arguments,
    reason = "the eight parameters are `nts_query_inner`'s seven plus the \
              lookup seam; grouping them into a struct would exist only to \
              satisfy the lint and would obscure that the seam adds exactly \
              one injected dependency"
)]
#[expect(
    clippy::too_many_lines,
    reason = "one linear exchange whose ordering is the contract: anchor, \
              checkout, UDP setup, T1 stamp and seal, send re-arm, the \
              strict send/recv bracket, the receive loop, then replay \
              guard and deposit. The capture points are \
              documented relative to each other, and splitting the body \
              would hide which reads sit on either side of which syscall"
)]
fn nts_query_inner_using<'a, F>(
    table: &SessionTable,
    spec: NtsServerSpec,
    budget: impl Into<CallBudget<'a>>,
    dns_concurrency_cap: u32,
    policy: HandshakePolicy,
    is_default_client: bool,
    verification_time: Option<VerificationTime>,
    lookup: F,
) -> Result<NtsTimeSample, NtsError>
where
    F: FnOnce(&str, u16) -> std::io::Result<Vec<SocketAddr>> + Send + 'static,
{
    validate(&spec)?;
    let verification_time = validate_verification_time(verification_time)?;
    let cap = effective_dns_concurrency_cap(dns_concurrency_cap);
    let key = session_key(&spec);

    // Anchor the call-wide wall-clock budget *before* `checkout` so a
    // KE handshake that consumes most of `timeout` cannot re-arm a
    // fresh `timeout`-long window for the UDP setup leg below. Without
    // this anchor a cold query could overshoot the caller's budget by
    // up to 2x (KE: ~`timeout` then UDP: another fresh `timeout`),
    // which contradicts the documented "single global wall-clock
    // budget" contract on `timeout_ms`. Anchored on the sleep-aware
    // clock so the budget keeps elapsing across device suspend.
    //
    // One strict reader is bound here and threaded through the whole
    // call — checkout, UDP setup, the send/recv re-arms, the receipt
    // stamp and the replay guard — so every reading is in program
    // order on one generation and a fault anywhere fails this call as
    // `ClockFault` at the stage that observed it. Nothing on this
    // path reads the legacy best-effort clock.
    //
    // `deadline` is the one absolute endpoint for the call. Checkout,
    // the KE handshake and the UDP bind all bind to it rather than
    // re-anchoring a relative remainder from a later reading, which
    // would credit back any preemption or suspend between the two
    // readings and let the documented single deadline overshoot.
    let clock = SequentialReader::bind();
    let admission_fault = NtsError::clock_fault(ClockFaultStage::Admission, &clock);
    let (started, timeout) = budget.into().admit(&clock)?;
    let deadline = started.checked_add(timeout).map_err(&admission_fault)?;
    // Neither floor order nor the failed session's generation identifies
    // every old pool. Preserve other sessions installed during this query.
    let rekey_cutoff = policy.retain_peer_chain.then(next_session_generation);
    let (ctx, ke_timings) =
        table.checkout(&clock, &spec, deadline, cap, policy, verification_time)?;
    let session_generation = ctx.session_generation;
    if is_default_client {
        crate::nts::trust_state::TRUST_STATE.record_default_backend(ctx.trust_backend.into());
    }

    // Fail-fast recovery: treat any rekey signal as a reason to replace
    // the session, not as proof that the server rotated its keys.
    // Draining a stale pool through repeated failures and per-source
    // exponential backoff has stalled recovery for hours downstream.
    //
    // 1. `NtpError::Aead(AeadError::SealFailed | AeadError::OpenFailed)` —
    //    the local C2S seal in `build_client_request` or the S2C tag check
    //    in `parse_server_response` failed. This can happen when the
    //    server rotates its master key. Pre-tag input errors (such as
    //    `InvalidNonceLength` on GCM-SIV) are excluded so malformed wire
    //    packets are discarded without evicting a valid session.
    //
    // 2. `NtpError::StaleCookie` — RFC 8915 §5.7 unauthenticated NTSN
    //    Kiss-of-Death with a matching Unique Identifier (UID). A server
    //    that cannot validate the cookie has no session keys to
    //    authenticate NTSN. The UID correlates the reply with the request
    //    but cannot rule out a forged notice from a peer that observed the
    //    UID. This affects availability only: NTSN never yields a time
    //    sample, and NTP time responses still require AEAD authentication.
    //
    // 3. `NtpError::KissOfDeath("NTSN")` — an authenticated NTSN that
    //    passed the AEAD check. Unlike the two unauthenticated signals
    //    above, `SentRequest::receive` treats it as final and returns it
    //    immediately without waiting for `REKEY_SIGNAL_GRACE`, so it
    //    evicts the session at once.
    //
    // Signals 1 (on receive) and 2 are not acted on while a genuine reply
    // can still arrive; see `SentRequest::receive`.
    //
    // Any of these signals evicts the generation used by this query. On an
    // opted-in client, other sessions cached at this KE endpoint before
    // checkout lose cross-floor eligibility but keep their own-policy
    // cookies. A fresh eligible KE can restore cross-floor reuse. This
    // includes a KE whose session was installed during this query.
    //
    // The closure operates on `NtpError` rather than the converted
    // `NtsError` because `From<NtpError>` collapses both rekey
    // signals onto distinct `NtsError` variants and we need to
    // distinguish them from sibling `NtpProtocol` shapes
    // (`UnexpectedMode`, `MissingAuthenticator`, etc.) that must
    // *not* trigger an eviction.
    //
    // Eviction is gated on `session_generation`, the snapshot
    // captured at `checkout` time, symmetric to the guard in
    // [`SessionTable::deposit_cookies`]. If a concurrent
    // `nts_warm_cookies` (or another `checkout` that triggered its
    // own re-handshake) installed a fresh session under the same key
    // while this query was on the wire, the in-flight failure belongs
    // to the old keys and the new session must survive untouched.
    // Post-handshake attribution helper. The handshake that produced
    // `ctx` already resolved its trust-backend (recorded in
    // `ctx.trust_backend`); every error fired on this leg should carry
    // that attribution so a Dart-side failure log can pair an
    // `NtsError.network`/`keProtocol`/`timeout` with the same
    // `TrustBackend` a successful sample would have surfaced.
    // Variants whose precondition rules out a backend
    // (`InvalidSpec`, `TrustBackendUnavailable`, `Internal`) silently
    // drop the attribution — see `NtsError::with_trust_backend`.
    let attribute_post_handshake =
        |e: NtsError| -> NtsError { e.with_trust_backend(Some(ctx.trust_backend)) };
    let evict_on_rekey_signal = |err: NtpError| -> NtsError {
        if err.is_rekey_signal() {
            table.evict_session(&key, session_generation, rekey_cutoff);
        }
        attribute_post_handshake(NtsError::from(err))
    };
    // Strict elapsed time since the call-wide anchor, attributed to
    // the UDP stage: this is what the send/recv re-arms and the UDP
    // setup slice are measured from.
    let udp_elapsed = || -> Result<Duration, NtsError> {
        clock
            .elapsed_since(started)
            .map_err(NtsError::clock_fault(ClockFaultStage::Udp, &clock))
            .map_err(attribute_post_handshake)
    };

    let (uid, nonce) = fresh_request_uid_and_nonce(ctx.c2s_key.nonce_len())?;

    // RFC 5905 is address-family agnostic; bind a local socket that matches
    // the family of whichever resolved address actually accepts a UDP
    // connection. The previous hard-coded `0.0.0.0:0` bind silently broke
    // every IPv6-only NTS endpoint (Netnod and several PTB hosts).
    //
    // The UDP-setup leg binds to the same call-wide `deadline` as
    // `checkout` did (DNS + connect + TLS + KE record I/O on a cold
    // query, microseconds on a warm cache hit), so what it has left is
    // whatever the handshake did not spend. A budget that is already
    // elapsed short-circuits with `Timeout(Ntp)` here — the next
    // blocking syscall after this point is the AEAD-NTPv4
    // `send`/`recv`, which is the same phase `bind_connected_udp_using`
    // would tag post-DNS (see its `remaining_or_timeout` comment).
    remaining_budget_or_ntp_timeout(timeout, udp_elapsed()?).map_err(attribute_post_handshake)?;
    let UdpBindOutcome {
        socket,
        dns_micros: udp_dns_micros,
    } = bind_connected_udp_using(
        &clock,
        &ctx.ntpv4_host,
        ctx.ntpv4_port,
        ctx.ntp_address,
        deadline,
        cap,
        lookup,
    )
    .map_err(attribute_post_handshake)?;

    // T1 (client transmit timestamp, RFC 5905 §8) is stamped after the
    // bind so that it and `send_at` — the monotonic anchor of
    // `round_trip_micros` — share a start point. Two pieces of work sit
    // between them: the whole `build_client_request` call, which
    // serialises the header, the unique identifier, the cookie and its
    // placeholders before sealing them under the C2S key into the
    // authenticator; and the `set_write_timeout` re-arm in
    // `arm_send_against_call_deadline` below. Neither blocks on I/O —
    // the build and seal are memcpy-scale over a packet of a few hundred
    // bytes, the re-arm is a single non-blocking syscall — so the peer
    // delay δ = (T4−T1)−(T3−T2) no longer carries the UDP setup interval
    // (bind plus the NTPv4-host DNS lookup) that the round trip
    // excludes, and θ no longer carries half of it as apparent offset.
    // T1 cannot move below the build: it is an authenticated field of
    // the packet the seal covers. It could in principle move below the
    // re-arm, but the re-arm has to be the last thing before the `send`
    // to bound it against the freshest budget reading. A pre-epoch
    // system clock substitutes a token read on `clock`, so it fails the
    // query like any other strict read rather than falling back.
    let transmit_timestamp = system_time_to_ntp64(&clock)
        .map_err(NtsError::clock_fault(ClockFaultStage::Receipt, &clock))
        .map_err(attribute_post_handshake)?;
    let req = ClientRequest {
        unique_id: uid.to_vec(),
        cookie: ctx.cookie,
        placeholder_count: PLACEHOLDERS_PER_QUERY,
        nonce,
        transmit_timestamp,
    };
    let packet = build_client_request(&req, &ctx.c2s_key).map_err(evict_on_rekey_signal)?;

    // Re-arm the socket's write timeout against the call-wide
    // deadline before the send. The bind-time value was anchored at
    // bind completion, and the T1 stamp and the seal above sit
    // between that anchor and here — the seal does no I/O, but the
    // worker can be preempted across it, so the bind-time value is
    // stale by an unbounded amount. Short-circuits to `Timeout(Ntp)`
    // rather than putting a packet on the wire once the budget is
    // spent. See `arm_send_against_call_deadline`.
    arm_send_against_call_deadline(&socket, timeout, udp_elapsed()?)
        .map_err(attribute_post_handshake)?;

    // Suspend-in-flight bracket. `round_trip_micros` is measured on
    // the awake-only clock (`AwakeInstant`), so a process suspended
    // between `send` and `recv` would report a round trip shorter
    // than the one that actually happened and the sample would look
    // *better* to delay-based selection than it is. A strict
    // sleep-aware reading is taken just outside each monotonic one
    // (`sent_at` before `send_at`, the receipt stamp after
    // `recv_at`), so the sleep-aware span covers the monotonic span
    // and the two differ only by read cost and any preemption between
    // the paired reads on an awake system. The comparison happens
    // once both spans exist, in `SentRequest::receive`.
    let sent_at = clock
        .instant()
        .map_err(NtsError::clock_fault(ClockFaultStage::Receipt, &clock))
        .map_err(attribute_post_handshake)?;
    let send_at = AwakeInstant::now();
    socket
        .send(&packet)
        .map_err(NtsError::from)
        .map_err(attribute_post_handshake)?;

    let VerifiedReply {
        response,
        rtt_micros,
        destination_timestamp,
        receipt,
    } = SentRequest {
        clock: &clock,
        socket: &socket,
        started,
        timeout,
        deadline,
        sent_at,
        send_at,
        uid: &uid,
        transmit_timestamp,
        s2c_key: &ctx.s2c_key,
    }
    .receive()
    .map_err(|e| match e {
        NoReply::Rejected(e) => evict_on_rekey_signal(e),
        NoReply::Failed(e) => attribute_post_handshake(e),
    })?;
    let recv_boottime_micros = receipt.micros;

    // NTS-40 / Finding #2: defense-in-depth replay guard above the
    // AEAD. `parse_server_response` already verified the response
    // echoes this request's Unique Identifier (RFC 8915 §5.3) and
    // `transmit_timestamp` (RFC 5905 §8) and that it seals under the
    // session's S2C key — but those are stateless *echo* checks whose
    // replay resistance assumes per-request UID uniqueness without
    // enforcing it. Reject (before depositing the response's
    // now-stale cookies) if this UID was already accepted inside the
    // short-lived window; the AEAD stays the primary guarantee and
    // this only closes the residual UID-reuse gap the finding names.
    // The session is *not* evicted — a replay is not a rekey signal,
    // so the cached keys and remaining cookies stay valid for the
    // next query. A strict fault while stamping the sighting rejects
    // the response too: a sample whose UID could not be recorded is
    // one a later replay of it could not be recognised against.
    let newly_seen = table
        .note_unique_id(&clock, &response.unique_id)
        .map_err(NtsError::clock_fault(ClockFaultStage::Receipt, &clock))
        .map_err(attribute_post_handshake)?;
    if !newly_seen {
        return Err(attribute_post_handshake(NtsError::NtpProtocol {
            message: format!(
                "replayed Unique Identifier: response UID already accepted \
                 within the {}s replay-guard window",
                SEEN_UID_TTL.as_secs()
            ),
            trust_backend: None,
            kiss_code: None,
        }));
    }

    log_cookie_drops(&response, &ctx.ntpv4_host, ctx.ntpv4_port);

    let fresh_count = response.fresh_cookies.len() as u32;
    table.deposit_cookies(&key, session_generation, response.fresh_cookies);

    // Combine KE-path DNS time (zero on cache hits) with the UDP-path
    // DNS time so the surface field reflects the full DNS cost of
    // this call, not just one leg. See `PhaseTimings::dns_micros` for
    // the rationale.
    let mut phase_timings = PhaseTimings::from(ke_timings);
    phase_timings.dns_micros = phase_timings.dns_micros.saturating_add(udp_dns_micros);

    log::info!(
        target: "nts::query",
        "NTP sample: host={} stratum={} aead_id={} fresh_cookies={} rtt_us={} trust_backend={:?}",
        spec.host,
        response.header.stratum,
        ctx.aead_id,
        fresh_count,
        rtt_micros,
        ctx.trust_backend,
    );

    let (t3_micros, offset_micros, peer_delay_micros) =
        on_wire_statistics(transmit_timestamp, destination_timestamp, &response.header);

    Ok(NtsTimeSample {
        utc_unix_micros: t3_micros,
        round_trip_micros: rtt_micros,
        server_stratum: response.header.stratum,
        aead_id: ctx.aead_id,
        fresh_cookies: fresh_count,
        phase_timings,
        trust_backend: ctx.trust_backend,
        recv_boottime_micros,
        recv_clock_generation: receipt.generation,
        recv_clock_backend: receipt.backend.into(),
        offset_micros,
        peer_delay_micros,
        root_delay_micros: ntp_short_signed_to_micros(response.header.root_delay),
        root_dispersion_micros: ntp_short_to_micros(response.header.root_dispersion),
        server_precision: response.header.precision,
        ke_warnings: ctx.ke_warnings,
        tls_key_exchange_group: ctx.tls_key_exchange_group,
        tls_cipher_suite: ctx.tls_cipher_suite,
    })
}

/// Bridge ABI epoch marker for the 14.0 wire layout, which adds
/// `kiss_code` to [`NtsError::NtpProtocol`].
///
/// FRB's `FLUTTER_RUST_BRIDGE_CODEGEN_CONTENT_HASH` hashes exported
/// function names, not parameter, struct or enum layouts, so a field
/// added in place leaves the hash unchanged. An older native library
/// would then pass `NtsRustLib.init()` and send a frame the bindings
/// misread. Renaming this symbol rotates the generated `rustContentHash`,
/// so `NtsRustLib.init()` (and `NtsBridge.ensureInitialized()`) rejects
/// such a library at initialization time. Rename it again whenever a
/// type that crosses the bridge changes layout and no exported function
/// is added, removed or renamed. It was first exported in 13.0, when the
/// verification timestamps became the tagged [`VerificationTime`] enum.
#[flutter_rust_bridge::frb(sync)]
pub fn nts_bridge_abi_v14() -> u32 {
    14
}

/// Force a fresh NTS-KE handshake against `spec` and return the
/// cookie count along with the per-phase wall-clock breakdown.
/// Replaces any cached session for `spec` under the matching
/// `verification_time` policy (sessions cached under other
/// verification-time policies for the same host stay isolated).
///
/// `timeout_ms` and `dns_concurrency_cap` carry the same semantics
/// as on `nts_query` (Dart: `ntsQuery`); pass `0` for either to
/// inherit the built-in default.
///
/// The returned `phase_timings` (Dart: `phaseTimings`) on
/// [`NtsWarmCookiesOutcome`] only covers the KE handshake (DNS,
/// connect, TLS, KE record I/O) — there is no UDP NTP exchange on
/// this path, so the `Ntp` phase is implicitly zero and not
/// represented.
///
/// `verification_time` carries the identical semantics as on
/// [`nts_query`]: `Exact(ms)` pins the certificate validity-window check
/// unconditionally, `AtLeast(ms)` enforces `max(now, floor)` at
/// verification time, and `None` uses the live system clock.
pub fn nts_warm_cookies(
    spec: NtsServerSpec,
    timeout_ms: u32,
    dns_concurrency_cap: u32,
    verification_time: Option<VerificationTime>,
) -> Result<NtsWarmCookiesOutcome, NtsError> {
    default_nts_client().warm_cookies(spec, timeout_ms, dns_concurrency_cap, verification_time)
}

/// Implementation shared by [`nts_warm_cookies`] (default-client
/// table) and [`NtsClient::warm_cookies`] (per-client table).
///
/// `trust_mode` is the caller's [`TrustMode`] policy; `is_default_client`
/// selects whether the resolved session trust-backend value from a
/// successful warm-cookies call (including waiters) contributes to the
/// process-global state surfaced by [`nts_trust_status`]. See
/// [`nts_query_inner`] for the symmetric plumbing on the query path.
fn nts_warm_cookies_inner<'a>(
    table: &SessionTable,
    spec: NtsServerSpec,
    budget: impl Into<CallBudget<'a>>,
    dns_concurrency_cap: u32,
    policy: HandshakePolicy,
    is_default_client: bool,
    verification_time: Option<VerificationTime>,
) -> Result<NtsWarmCookiesOutcome, NtsError> {
    validate(&spec)?;
    let verification_time = validate_verification_time(verification_time)?;
    let cap = effective_dns_concurrency_cap(dns_concurrency_cap);
    // Route through `SessionTable::warm_cookies` so concurrent forced
    // refreshes against the same `(host:port, verification_time)`
    // collapse onto one KE handshake via the singleflight machinery
    // shared with `checkout`.
    // The leader runs a fresh handshake, installs its session, and
    // publishes its harvested cookie count + resolved trust-backend +
    // KE warning codes
    // on the singleflight slot via `HandshakeSlotOk`; waiters return
    // those values verbatim from the slot payload (no cache re-read)
    // and report `KePhaseTimings::default()` because they did not
    // perform KE work themselves. See `SessionTable::warm_cookies_with`
    // for the full state-machine documentation. The strict reader is
    // bound per call, as on the query path, so the singleflight budget
    // and the install stamp share one generation. The entry read checks
    // the pre-dispatch anchor (or establishes it on direct calls). A
    // fault here is `Admission`, table work is `Session`. The original
    // deadline is carried unchanged through the leader's check,
    // the handshake and the waiter's park.
    let clock = SequentialReader::bind();
    let admission_fault = NtsError::clock_fault(ClockFaultStage::Admission, &clock);
    let (started, timeout) = budget.into().admit(&clock)?;
    let deadline = started.checked_add(timeout).map_err(&admission_fault)?;
    let WarmCookiesResult {
        fresh_cookies: count,
        ke_timings,
        trust_backend,
        ke_warnings,
        tls_key_exchange_group,
        tls_cipher_suite,
    } = table.warm_cookies(&clock, &spec, deadline, cap, policy, verification_time)?;
    if is_default_client {
        crate::nts::trust_state::TRUST_STATE.record_default_backend(trust_backend.into());
    }
    log::info!(
        target: "nts::warm",
        "warm cookies: host={} cookies_in_jar={} trust_backend={:?} tls_kx={:?} tls_cipher={:?}",
        spec.host,
        count,
        trust_backend,
        tls_key_exchange_group,
        tls_cipher_suite,
    );
    Ok(NtsWarmCookiesOutcome {
        fresh_cookies: count,
        phase_timings: PhaseTimings::from(ke_timings),
        trust_backend,
        ke_warnings,
        tls_key_exchange_group,
        tls_cipher_suite,
    })
}

/// Convert `std::time::SystemTime::now()` to an NTPv4 64-bit timestamp.
///
/// This is used as the request's transmit timestamp (T1) and, on the
/// return leg, as the destination timestamp (T4). The server echoes T1
/// back as `origin_timestamp`; the round-trip is measured locally with
/// `AwakeInstant`, so a clock that is wildly wrong here does not affect
/// accuracy.
///
/// A clock reading before the Unix epoch (a device whose RTC reset to
/// 1970-or-earlier) falls back to [`pre_epoch_fallback_ntp64`] rather
/// than returning zero. Both call sites take the same branch on such a
/// device, so T4 − T1 remains a real elapsed duration.
/// T1 / T4 wall-clock stamp in NTP64 format. A system clock before
/// the Unix epoch is substituted by [`pre_epoch_fallback_ntp64`] on
/// `clock`, which is why this can fault: the substitute is a strict
/// reading like every other stamp in the operation, not a best-effort
/// one.
fn system_time_to_ntp64(clock: &SequentialReader) -> Result<u64, ClockFault> {
    let now = std::time::SystemTime::now();
    match now.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => Ok(unix_duration_to_ntp64(d)),
        Err(_) => pre_epoch_fallback_ntp64(clock),
    }
}

/// Non-zero stand-in timestamp for a system clock reading before the
/// Unix epoch.
///
/// Packs a strict reading on the operation's [`SequentialReader`] —
/// the sleep-aware boot clock ([`crate::nts::boottime`]), on the
/// generation the operation is bound to — into the NTP64 wire *format*
/// via [`pre_epoch_token_ntp64`]. Taking it on `clock` rather than on
/// the legacy `boottime_micros` keeps the strict path's no-fallback
/// contract on this branch too: a fault is reported, never papered
/// over with the process-local `Instant` timeline, so a healthy strict
/// reader never coexists with a T1 / T4 pair on a substitute epoch.
/// The value is effectively unique per query, which is all the call
/// site needs.
fn pre_epoch_fallback_ntp64(clock: &SequentialReader) -> Result<u64, ClockFault> {
    Ok(pre_epoch_token_ntp64(clock.read()?.micros))
}

/// Encode a boot-clock reading as the pre-epoch T1 / T4 token: 32 bits
/// of whole seconds, 32 bits of binary fraction, with elapsed-since-
/// boot substituted for the usual seconds-since-1900. The result is
/// therefore a well-formed NTP64 field but not a timestamp relative to
/// any epoch: it advances monotonically at microsecond resolution with
/// its input. A returned zero is impossible: the raw encoding is
/// clamped up to 1, so a reading of zero still yields a non-zero
/// origin-echo token.
///
/// This is an origin-echo token, not a date. Small seconds fields look
/// like the 1900s in raw era zero and like 2036 onward in the supported
/// window. Neither interpretation gives a meaningful offset from these
/// T1/T4 substitutes; the emitted sample time comes from the server's T3.
fn pre_epoch_token_ntp64(micros: i64) -> u64 {
    let micros = micros.max(0) as u64;
    let secs = micros / 1_000_000;
    let frac = ((micros % 1_000_000) << 32) / 1_000_000;
    let raw = ((secs & 0xFFFF_FFFF) << 32) | (frac & 0xFFFF_FFFF);
    raw.max(1)
}

fn unix_duration_to_ntp64(d: Duration) -> u64 {
    let secs_unix = d.as_secs();
    let secs_ntp = secs_unix.saturating_add(NTP_TO_UNIX_EPOCH_SECS);
    // NTP fraction: 32-bit fixed point of seconds (2^32 ticks per second).
    let frac = ((d.subsec_nanos() as u64) << 32) / 1_000_000_000u64;
    ((secs_ntp & 0xFFFF_FFFF) << 32) | (frac & 0xFFFF_FFFF)
}

/// Convert an NTP "short format" value (16.16 fixed-point seconds,
/// RFC 5905 §6 — the wire encoding of `root_delay` and
/// `root_dispersion`) to microseconds.
///
/// The maximum representable input (~65536 s) converts to ~6.6e10 µs,
/// far inside `i64`, so the conversion is exact up to the wire
/// format's own ~15 µs quantisation.
fn ntp_short_to_micros(short: u32) -> i64 {
    let secs = i64::from(short >> 16);
    let frac = i64::from(short & 0xFFFF);
    secs * 1_000_000 + (frac * 1_000_000) / 65_536
}

/// Signed variant of [`ntp_short_to_micros`] for `root_delay`, which
/// the RFC 5905 reference implementation types as *signed* 16.16
/// fixed point (`s_fp rootdelay`, Appendix A.1.1) — unlike
/// `root_dispersion`, which is unsigned (`u_fp rootdisp`). A negative
/// on-wire root delay is rare but representable; since a negative
/// delay is not physically meaningful for the error-bound math, it
/// clamps to `0` instead of misdecoding as a huge positive value.
fn ntp_short_signed_to_micros(short: u32) -> i64 {
    if (short as i32) < 0 {
        return 0;
    }
    ntp_short_to_micros(short)
}

/// RFC 5905 §8 on-wire arithmetic for a completed client/server
/// exchange: returns `(t3_micros, offset_micros, peer_delay_micros)`
/// where T1 is the client transmit timestamp, T4 the client receive
/// (destination) timestamp, and T2/T3 come from the reply `header`.
///
/// Each timestamp has exactly one representative in the 2^32 seconds
/// starting at the Unix epoch. Unfold all four before subtracting: even
/// a short exchange can straddle the February 2036 wire rollover on
/// just one clock. Neither local wall time nor the certificate policy
/// is a trusted era reference. Dates outside the window alias into it.
fn on_wire_statistics(
    transmit_timestamp: u64,
    destination_timestamp: u64,
    header: &crate::nts::ntp::NtpHeader,
) -> (i64, i64, i64) {
    const ERA_MICROS: i64 = (1_i64 << 32) * 1_000_000;
    let unfold = |stamp| ntp64_to_unix_micros(stamp).rem_euclid(ERA_MICROS);
    let t1_micros = unfold(transmit_timestamp);
    let t2_micros = unfold(header.receive_timestamp);
    let t3_micros = unfold(header.transmit_timestamp);
    let t4_micros = unfold(destination_timestamp);
    // θ = ((T2−T1)+(T3−T4))/2
    let offset_micros = t2_micros
        .saturating_sub(t1_micros)
        .saturating_add(t3_micros.saturating_sub(t4_micros))
        / 2;
    // δ = (T4−T1)−(T3−T2)
    let peer_delay_micros = t4_micros
        .saturating_sub(t1_micros)
        .saturating_sub(t3_micros.saturating_sub(t2_micros));
    (t3_micros, offset_micros, peer_delay_micros)
}

/// Raw era-zero conversion, flooring the binary fraction to microseconds.
/// Small seconds fields produce negative Unix times here; era selection
/// for an actual exchange belongs to [`on_wire_statistics`].
fn ntp64_to_unix_micros(ntp: u64) -> i64 {
    let secs_ntp = (ntp >> 32) & 0xFFFF_FFFF;
    let frac = ntp & 0xFFFF_FFFF;
    // Convert NTP seconds (epoch 1900) to Unix seconds (epoch 1970).
    let secs_unix = (secs_ntp as i64) - (NTP_TO_UNIX_EPOCH_SECS as i64);
    // Fraction → microseconds: frac * 1_000_000 / 2^32.
    let micros = (frac.saturating_mul(1_000_000)) >> 32;
    secs_unix
        .saturating_mul(1_000_000)
        .saturating_add(micros as i64)
}

// Compile-time pin that the FFI-bridged trust enums implement
// `Hash`. See the matching pin in `crate::nts::records` for
// rationale, including the `_`-prefix-vs-`#[expect]` choice for
// the const name.
const _ASSERT_HASH_DERIVES: fn() = || {
    fn requires_hash<T: std::hash::Hash>() {}
    requires_hash::<TrustMode>();
    requires_hash::<TrustBackend>();
};

#[cfg(test)]
mod tests;
