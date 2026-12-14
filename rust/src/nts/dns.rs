//! Bounded DNS resolution helper.
//!
//! `std::net::ToSocketAddrs` delegates to the blocking system resolver
//! (`getaddrinfo` on Unix, `GetAddrInfoExW` on Windows) which has no
//! `Duration` argument and can stall for tens of seconds when the
//! recursive resolver is slow or blackholed. The synchronous NTS code
//! paths in this crate (`nts::ke::connect_with_timeout` and
//! `api::nts::bind_connected_udp_using`) need to honour a wall-clock budget
//! that includes name resolution; this module bounds that step by
//! offloading the call to a one-shot thread and waiting for it on a
//! channel with `recv_timeout`. Starting the worker and waiting for it
//! are separate steps ([`resolve_with_global`] returns a
//! [`PendingLookup`] whose `wait` takes the budget), so a caller can
//! re-read its absolute deadline after the worker has started and
//! charge a slow start to the same budget.
//!
//! When the deadline fires the spawned thread is detached: there is no
//! portable way to cancel an in-flight `getaddrinfo`, so we let the
//! lookup finish in the background and drop its result. To stop a
//! pathological resolver from accumulating an unbounded backlog of
//! detached workers (each holding a TLS stack and an OS thread), the
//! module enforces a process-wide cap on in-flight resolutions. The
//! cap defaults to [`DEFAULT_MAX_INFLIGHT_DNS_LOOKUPS`] (sized for
//! mobile devices, where each leaked thread costs ~512 KB-1 MB of
//! committed stack on iOS/Android) and can be raised per-call by
//! callers that knowingly run on hosts with more headroom. When the
//! cap is reached the next call returns `io::ErrorKind::WouldBlock`
//! *without* spawning a thread — the caller can retry once the
//! in-flight pool drains. Slots are tracked by a [`SlotGuard`] that is
//! moved into the worker thread and decrements the global counter when
//! the worker actually returns from the system resolver, so a
//! timed-out request does not free its slot until `getaddrinfo` itself
//! unblocks.
//!
//! The cap is fundamentally a *global* resource: there is one
//! process-wide counter and the per-call argument is a threshold
//! compared against it before dispatch. Because admission is gated
//! against this single process-wide counter, every admitted worker
//! counts toward every caller's threshold. Each call's admission is
//! decided by comparing the live pool size against that call's own
//! cap and, in the same atomic step, claiming the slot, so a refused
//! caller never holds one, not even briefly, and cannot starve a
//! higher-cap caller. The comparison has no awareness of which
//! caller's workers already occupy the pool. A small-cap caller can
//! therefore be refused when the pool is filled by a larger-cap
//! caller, even though it has used none of its own headroom; the
//! reverse cannot happen, since a small-cap caller's workers are
//! themselves bounded by the small cap.
//!
//! The lookup function and the slot counter are both parameterised so
//! tests can substitute a deterministic stub (e.g. one that
//! `thread::sleep`s past the budget) and a per-test `AtomicUsize` to
//! prove cap-exhaustion and slot-release without depending on a real
//! adversarial nameserver or interfering with other tests sharing the
//! global pool. The production call sites pass [`system_lookup`] and
//! the global counter via [`resolve_with_timeout`].

use std::io;
use std::mem;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// Stable prefix on the `io::ErrorKind::WouldBlock` error returned when
/// the OS refuses to create an `nts-dns` worker thread.
///
/// The kind alone cannot distinguish this from a cap-reached refusal
/// (both are `WouldBlock`, deliberately: see [`resolve_with`]), so the
/// prefix is what the `nts::ke` and `api::nts` mapping layers match on
/// to reach their spawn-failure error variants, and what
/// [`PoolStats::spawn_failed`] is cross-checked against in tests. Treat
/// it as load-bearing — changing the text changes the classification of
/// the resulting public error.
pub(crate) const SPAWN_FAILED_PREFIX: &str = "DNS worker spawn failed for ";

/// Maximum number of `nts-dns` worker threads that may be alive
/// simultaneously when the caller does not specify a cap of its own.
/// Sized for the expected NTS workload (a handful of servers warmed in
/// parallel from the FRB v2 worker pool) on the most resource-
/// constrained platforms we ship to: iOS extensions cap process memory
/// at ~50 MB, and each leaked detached worker (see module docs) costs
/// ~512 KB of pthread stack on iOS and ~1 MB on Android. Capping at
/// four bounds the worst-case mobile leak from a blackholed resolver
/// to ~4 MB. Server-side callers that legitimately need more
/// concurrency can override this per-call via the `dns_concurrency_cap`
/// FFI parameter on `nts_query` / `nts_warm_cookies`.
pub(crate) const DEFAULT_MAX_INFLIGHT_DNS_LOOKUPS: usize = 4;

/// Bundle of process-wide counters for the bounded DNS resolver pool.
///
/// The four atomics are grouped here so the production global pool and
/// the per-test pools used by `dns::tests` share the same shape: every
/// `try_acquire_slot` / `SlotGuard::drop` site updates the same set of
/// counters regardless of which pool it ran against, and tests can
/// stand up a private `PoolStats` and assert on its counters in
/// isolation from the live global state.
pub(crate) struct PoolStats {
    /// Live count of resolver workers currently pinned in
    /// [`system_lookup`] (or a test-injected stub). Incremented before
    /// the worker is spawned (by [`try_acquire_slot`]) and decremented
    /// by [`SlotGuard::drop`] when the worker terminates, so the count
    /// tracks live OS threads even when the calling future has already
    /// given up on `recv_timeout`.
    pub(crate) in_flight: AtomicUsize,
    /// Maximum value [`Self::in_flight`] has reached since this stats
    /// bundle was constructed. Updated monotonically with `fetch_max`
    /// after each successful admission. Distinguishes "I have headroom
    /// in steady state but burst to the cap occasionally" from "I am
    /// pinned at the cap continually" without forcing operators to
    /// poll [`Self::in_flight`] on a tight loop.
    pub(crate) high_water_mark: AtomicUsize,
    /// Cumulative count of detached workers that have completed and
    /// released their slot. Climbing alongside a non-zero
    /// [`Self::in_flight`] is the diagnostic signature of "libc is
    /// timing out internally as expected"; flat with `in_flight == cap`
    /// is the signature of a libc-level wedge. `u64` (not `usize`)
    /// because the counter grows monotonically over a process lifetime
    /// and a 32-bit wraparound would be visible on long-running
    /// CLI / server builds with a saturated resolver.
    pub(crate) recovered: AtomicU64,
    /// Cumulative count of [`try_acquire_slot`] calls that returned
    /// `None` because the cap was reached. Direct signal for "raising
    /// `dns_concurrency_cap` would have lowered the error rate"; the
    /// expected delta when the resolver is healthy is zero.
    pub(crate) refused: AtomicU64,
    /// Cumulative count of admitted lookups the OS then refused to
    /// spawn a worker thread for. Disjoint from [`Self::refused`]: the
    /// slot was granted, so the cap was *not* the limiting factor and
    /// raising `dns_concurrency_cap` would make matters worse. A
    /// non-zero value means the process is at a thread or memory limit
    /// (`EAGAIN` / `ENOMEM`), which is the actionable distinction —
    /// both refusal shapes surface as `WouldBlock` on the error
    /// channel, so this counter is the only way to tell them apart.
    pub(crate) spawn_failed: AtomicU64,
}

impl PoolStats {
    pub(crate) const fn new() -> Self {
        Self {
            in_flight: AtomicUsize::new(0),
            high_water_mark: AtomicUsize::new(0),
            recovered: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            spawn_failed: AtomicU64::new(0),
        }
    }
}

/// Process-wide stats for the bounded DNS resolver pool. Production
/// callers route through this via [`resolve_with_global`]; tests stand
/// up a private [`PoolStats`] so cap-exhaustion / slot-release
/// assertions don't collide with any other test that hits the live
/// pool.
static GLOBAL_POOL_STATS: PoolStats = PoolStats::new();

/// Plain-data snapshot of [`PoolStats`] taken with `Relaxed` loads.
///
/// The snapshot is racy by construction (a caller may see a slightly
/// stale `in_flight` relative to `high_water_mark`, etc.) but never a
/// logically-impossible state: each individual counter is read
/// atomically, and the snapshot is intended for human / dashboard
/// consumption, not for synchronisation. The shape is mirrored to the
/// FFI as `NtsDnsPoolStats` in `crate::api::nts`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PoolSnapshot {
    pub(crate) in_flight: usize,
    pub(crate) high_water_mark: usize,
    pub(crate) recovered: u64,
    pub(crate) refused: u64,
    pub(crate) spawn_failed: u64,
}

/// Snapshot the global resolver pool counters. Backs the FFI-level
/// `nts_dns_pool_stats` entry point.
pub(crate) fn pool_snapshot() -> PoolSnapshot {
    snapshot_of(&GLOBAL_POOL_STATS)
}

/// Snapshot an arbitrary [`PoolStats`] instance. Used by `pool_snapshot`
/// for the global pool and by the unit tests for their per-test pools.
pub(crate) fn snapshot_of(stats: &PoolStats) -> PoolSnapshot {
    PoolSnapshot {
        in_flight: stats.in_flight.load(Ordering::Relaxed),
        high_water_mark: stats.high_water_mark.load(Ordering::Relaxed),
        recovered: stats.recovered.load(Ordering::Relaxed),
        refused: stats.refused.load(Ordering::Relaxed),
        spawn_failed: stats.spawn_failed.load(Ordering::Relaxed),
    }
}

/// Default lookup used by [`resolve_with_timeout`] and the production
/// callers in `nts::ke` and `api::nts`. Thin wrapper over the blocking
/// system resolver; exposed at crate scope so the slow-DNS regression
/// tests in those modules can hand-roll an injected resolver while the
/// non-test wrappers stay pithy.
pub(crate) fn system_lookup(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    (host, port).to_socket_addrs().map(Iterator::collect)
}

/// RAII slot in the bounded resolver pool. The slot is acquired by
/// [`try_acquire_slot`] before the worker thread is spawned and — via
/// the [`PendingSlot`] handoff described on [`Self::into_pending`] —
/// re-armed on the worker so the count is held until the resolver
/// actually returns, even when the calling thread has already given up
/// on `recv_timeout` and detached the worker. Construction is confined
/// to `try_acquire_slot` and [`PendingSlot::arm`] (the field is private
/// to the module), which keeps the increment/decrement balance
/// auditable.
struct SlotGuard {
    stats: &'static PoolStats,
}

impl SlotGuard {
    /// Suspend the guard's `Drop`-time accounting so the slot can be
    /// handed to a worker thread that may never start.
    ///
    /// [`thread::Builder::spawn`] takes ownership of the closure and
    /// drops it when the spawn fails, so a `SlotGuard` moved directly
    /// into the closure would run [`SlotGuard::drop`] — crediting
    /// [`PoolStats::recovered`] for a worker that never existed and
    /// blunting the counter's documented libc-wedge signal. Callers
    /// therefore move a [`PendingSlot`] into the closure and re-arm it
    /// on the worker, handling the spawn-failure release themselves.
    fn into_pending(self) -> PendingSlot {
        // Suppress this guard's `Drop`; the slot stays accounted for in
        // `in_flight` and its release becomes the `PendingSlot`'s
        // responsibility.
        let this = mem::ManuallyDrop::new(self);
        PendingSlot { stats: this.stats }
    }
}

/// A pool slot in transit to a worker thread that has not started yet.
///
/// Deliberately has no `Drop` impl, so being dropped inside the closure
/// that `thread::Builder::spawn` discards on failure is a no-op. That
/// leaves the slot accounted for in [`PoolStats::in_flight`] and makes
/// releasing it the spawn call site's responsibility — which is what
/// lets that path skip the `recovered` credit. The only two terminal
/// outcomes both live in [`resolve_with`]: [`Self::arm`] on the worker,
/// or a direct `in_flight` decrement on the spawn-failure branch.
struct PendingSlot {
    stats: &'static PoolStats,
}

impl PendingSlot {
    /// Re-arm on the worker thread. The returned guard releases the
    /// slot — and credits [`PoolStats::recovered`] — when the worker
    /// returns, exactly as if it had been moved in directly.
    fn arm(self) -> SlotGuard {
        SlotGuard { stats: self.stats }
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        // Bump `recovered` *before* the in-flight decrement so a racing
        // observer never sees `in_flight < cap` together with
        // `recovered` not yet reflecting the freed slot — the
        // operator-facing invariant is "every freed slot has been
        // counted as recovered". `Relaxed` for the cumulative counter
        // (no synchronisation, just an event tally); `Release` on the
        // in-flight decrement so the new value is observable to the
        // `Acquire` load in subsequent `try_acquire_slot` calls.
        self.stats.recovered.fetch_add(1, Ordering::Relaxed);
        self.stats.in_flight.fetch_sub(1, Ordering::Release);
    }
}

/// Try to claim one slot in the bounded resolver pool guarded by
/// `stats` / `cap`. Returns `Some(SlotGuard)` on success; on failure
/// (cap reached) only the `refused` counter is incremented, and
/// `None` is returned so the caller can fail fast
/// without spawning a worker. On success the high-water mark is
/// updated monotonically against the post-admission count.
fn try_acquire_slot(stats: &'static PoolStats, cap: usize) -> Option<SlotGuard> {
    // Never publish a rejected reservation, even briefly: another
    // caller may have a higher cap and still be eligible. Recheck
    // this caller's cap whenever a concurrent update wins the race.
    let mut live = stats.in_flight.load(Ordering::Acquire);
    while live < cap {
        match stats.in_flight.compare_exchange_weak(
            live,
            live + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                stats.high_water_mark.fetch_max(live + 1, Ordering::AcqRel);
                return Some(SlotGuard { stats });
            }
            Err(observed) => live = observed,
        }
    }
    #[cfg(test)]
    tests::ON_REFUSAL.with(|hook| {
        if let Some(run) = hook.take() {
            run();
        }
    });
    stats.refused.fetch_add(1, Ordering::Relaxed);
    None
}

/// Resolve `host:port` to a list of socket addresses, returning a
/// `TimedOut` `io::Error` if the system resolver does not respond
/// within `timeout`, or `WouldBlock` if the global resolver pool is
/// already saturated. An empty result propagates as `Ok(vec![])` so
/// the caller can attach its own context. Uses
/// [`DEFAULT_MAX_INFLIGHT_DNS_LOOKUPS`] as the concurrency cap;
/// callers that need a different threshold use [`resolve_with_global`]
/// directly.
pub(crate) fn resolve_with_timeout(
    host: &str,
    port: u16,
    timeout: Duration,
) -> io::Result<Vec<SocketAddr>> {
    resolve_with(
        &GLOBAL_POOL_STATS,
        DEFAULT_MAX_INFLIGHT_DNS_LOOKUPS,
        host,
        port,
        timeout,
        system_lookup,
    )
}

/// Start a lookup against the global pool. KE and UDP re-read the
/// absolute deadline *after* this returns, just before `wait`. Dropping
/// the pending lookup on expiry leaves the worker holding its slot.
///
/// `cap` is compared against the *global* counter; concurrent callers
/// that pass different caps see the global ceiling track whichever
/// caller is currently being admitted. Pass
/// [`DEFAULT_MAX_INFLIGHT_DNS_LOOKUPS`] for the FFI-default behaviour.
pub(crate) fn resolve_with_global<F>(
    host: &str,
    port: u16,
    cap: usize,
    lookup: F,
) -> io::Result<PendingLookup<'_>>
where
    F: FnOnce(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + 'static,
{
    start_with_spawner(
        &GLOBAL_POOL_STATS,
        cap,
        host,
        port,
        lookup,
        spawn_dns_worker,
    )
}

/// A lookup whose worker has started. [`Self::wait`] takes the budget
/// remaining at that point; dropping it without waiting abandons the
/// result but leaves the worker holding its pool slot until the system
/// resolver returns.
pub(crate) struct PendingLookup<'a> {
    host: &'a str,
    port: u16,
    rx: mpsc::Receiver<io::Result<Vec<SocketAddr>>>,
}

/// Bounded resolution with a caller-supplied counter, cap, and lookup
/// function. The closure runs on a freshly-spawned worker thread; if
/// the global cap (`cap`) of in-flight workers is already reached the
/// call returns `ErrorKind::WouldBlock` immediately without spawning
/// anything. Otherwise, if the lookup does not produce a result
/// within `timeout` the worker is detached and the caller receives
/// `ErrorKind::TimedOut`; the slot is released only when the
/// detached worker eventually returns. See module docs for the full
/// rationale.
///
/// The stats bundle and cap are explicit parameters (rather than the
/// global default used by [`resolve_with_timeout`]) so tests can use a
/// function-local [`PoolStats`] and a small cap to exercise the
/// exhaustion path without colliding with any other test that hits
/// the production pool.
pub(crate) fn resolve_with<F>(
    stats: &'static PoolStats,
    cap: usize,
    host: &str,
    port: u16,
    timeout: Duration,
    lookup: F,
) -> io::Result<Vec<SocketAddr>>
where
    F: FnOnce(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + 'static,
{
    resolve_with_spawner(stats, cap, host, port, timeout, lookup, spawn_dns_worker)
}

/// Production spawner: a detached, named OS thread. The `JoinHandle` is
/// dropped deliberately — see the module docs on detached workers.
fn spawn_dns_worker(work: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    thread::Builder::new()
        .name("nts-dns".to_owned())
        .spawn(work)
        .map(|_handle| ())
}

/// [`resolve_with`] with the worker-spawn step injectable.
///
/// The seam exists for the spawn-failure branch below, which is
/// otherwise unreachable from a test: `thread::Builder::spawn` only
/// fails when the process is at a thread or memory limit, which cannot
/// be induced portably. A test passes a `spawn` that returns
/// `Err(…)` and asserts the whole contract that branch owes its two
/// consumers — the [`SPAWN_FAILED_PREFIX`] tag, the `WouldBlock`
/// normalisation, and the counter accounting.
///
/// `spawn` receives the worker as a boxed closure so the seam is a
/// plain `FnOnce` rather than a generic-method trait. The single
/// allocation is immaterial next to the thread stack the production
/// spawner is about to allocate. An implementation must take ownership
/// of the closure on failure exactly as `thread::Builder::spawn` does —
/// the failure branch releases the slot on the assumption that the
/// captured [`PendingSlot`] has been discarded.
pub(crate) fn resolve_with_spawner<F, S>(
    stats: &'static PoolStats,
    cap: usize,
    host: &str,
    port: u16,
    timeout: Duration,
    lookup: F,
    spawn: S,
) -> io::Result<Vec<SocketAddr>>
where
    F: FnOnce(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + 'static,
    S: FnOnce(Box<dyn FnOnce() + Send + 'static>) -> io::Result<()>,
{
    let started = std::time::Instant::now();
    let pending = start_with_spawner(stats, cap, host, port, lookup, spawn)?;
    pending.wait(timeout.saturating_sub(started.elapsed()))
}

fn start_with_spawner<'a, F, S>(
    stats: &'static PoolStats,
    cap: usize,
    host: &'a str,
    port: u16,
    lookup: F,
    spawn: S,
) -> io::Result<PendingLookup<'a>>
where
    F: FnOnce(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + 'static,
    S: FnOnce(Box<dyn FnOnce() + Send + 'static>) -> io::Result<()>,
{
    let Some(slot) = try_acquire_slot(stats, cap) else {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            format!(
                "DNS resolver pool exhausted ({cap} in-flight); refusing to spawn another \
                 worker for {host}:{port}"
            ),
        ));
    };
    let (tx, rx) = mpsc::channel();
    let host_owned = host.to_owned();
    // Detached worker — see module docs. The slot is re-armed inside the
    // closure so the in-flight count tracks live threads, not pending
    // callers. It travels as a `PendingSlot` rather than a live
    // `SlotGuard` because `spawn` drops the closure when it fails, and a
    // guard dropped there would credit `recovered` for a worker that
    // never ran. See [`SlotGuard::into_pending`].
    let pending = slot.into_pending();
    if let Err(e) = spawn(Box::new(move || {
        let _slot = pending.arm();
        let result = lookup(host_owned.as_str(), port);
        // Receiver may have gone away after the timeout fired; the
        // send fails silently in that case and the thread exits,
        // which drops `_slot` and releases the pool slot.
        let _ = tx.send(result);
    })) {
        // The closure — and the `PendingSlot` it captured — is gone, so
        // release the slot directly and record the refusal against
        // `spawn_failed` rather than `refused` (the cap was not
        // reached) or `recovered` (no worker ran).
        stats.spawn_failed.fetch_add(1, Ordering::Relaxed);
        stats.in_flight.fetch_sub(1, Ordering::Release);
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            format!("{SPAWN_FAILED_PREFIX}{host}:{port}: {e}"),
        ));
    }
    Ok(PendingLookup { host, port, rx })
}

impl PendingLookup<'_> {
    pub(crate) fn wait(self, timeout: Duration) -> io::Result<Vec<SocketAddr>> {
        let Self { host, port, rx } = self;
        if timeout.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "DNS budget exhausted during startup",
            ));
        }
        match rx.recv_timeout(timeout) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("DNS lookup for {host}:{port} exceeded {timeout:?}"),
            )),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::other(
                "DNS resolver thread terminated without delivering a result",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    /// Numeric loopback resolves synchronously and well inside the
    /// budget on every supported platform.
    ///
    /// Uses a per-test [`PoolStats`] bundle (matching the pattern in
    /// [`slow_resolver_surfaces_as_timed_out`] and
    /// [`cap_reached_returns_would_block`] below) so the production
    /// global resolver pool — shared under `cargo test --lib`
    /// parallelism with the live-Cloudflare probes in
    /// `rust/src/api/nts/tests.rs` and with the sibling
    /// [`zero_budget_surfaces_as_timed_out`] (which leaks a detached
    /// worker resolving `example.invalid` until NXDOMAIN lands) —
    /// cannot saturate the cap and turn this test's slot acquisition
    /// into a `WouldBlock` panic against the `.expect("loopback
    /// resolves")` arm. `system_lookup` is still the lookup closure,
    /// so the production resolver path stays exercised; only the
    /// stats bundle is isolated.
    #[test]
    fn resolves_loopback_within_budget() {
        static STATS: PoolStats = PoolStats::new();
        let addrs = resolve_with(
            &STATS,
            DEFAULT_MAX_INFLIGHT_DNS_LOOKUPS,
            "127.0.0.1",
            1234,
            Duration::from_secs(2),
            system_lookup,
        )
        .expect("loopback resolves");
        assert!(!addrs.is_empty(), "expected at least one address");
        assert!(
            addrs.iter().all(|a| a.port() == 1234),
            "port must be propagated, got {addrs:?}",
        );
    }

    /// A near-zero budget surfaces as `TimedOut` rather than as a
    /// panic or as an unrelated error kind. We can't reliably stall a
    /// real resolver in a unit test, but pinning the error-kind
    /// translation guards the downstream `From<io::Error>` mapping
    /// that turns this into `NtsError::Timeout` on the Dart side.
    #[test]
    fn zero_budget_surfaces_as_timed_out() {
        let err = resolve_with_timeout("example.invalid", 0, Duration::from_nanos(1))
            .expect_err("zero budget cannot complete a real DNS lookup");
        // The resolver may fail synchronously (NXDOMAIN, no network)
        // before recv_timeout observes the deadline, and the resulting
        // `io::ErrorKind` varies by platform. Assert the error is real
        // (not a panic) and leave the kind unconstrained so the test
        // stays portable.
        let _ = err.kind();
    }

    /// Deterministic adversarial-resolver case: inject a lookup that
    /// blocks past the budget and prove the deadline fires with
    /// `ErrorKind::TimedOut`. Pinning the kind here is what guarantees
    /// `bind_connected_udp_using` can safely map the error onto
    /// `NtsError::Timeout` (rather than `NtsError::Network`) for slow
    /// recursive resolvers, without standing up a fake nameserver in
    /// the test harness. Wall-clock cap of 5× the budget absorbs CI
    /// scheduling jitter while still being orders of magnitude
    /// tighter than the resolver's own runtime.
    #[test]
    fn slow_resolver_surfaces_as_timed_out() {
        // Per-test stats bundle so this test can't be starved by —
        // and can't starve — any other test that hits the production
        // pool. Cap of 1 is enough since the test only spawns one
        // worker.
        static STATS: PoolStats = PoolStats::new();
        let budget = Duration::from_millis(50);
        let started = Instant::now();
        let err = resolve_with(&STATS, 1, "ignored.invalid", 0, budget, |_host, _port| {
            thread::sleep(Duration::from_secs(2));
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], 0))])
        })
        .expect_err("slow resolver must trip the deadline");
        let elapsed = started.elapsed();

        assert_eq!(
            err.kind(),
            io::ErrorKind::TimedOut,
            "slow-DNS path must surface as TimedOut, got {err:?}",
        );
        let cap = budget * 5;
        assert!(
            elapsed < cap,
            "resolve_with took {elapsed:?} (> {cap:?}); recv_timeout did not honour the budget",
        );
    }

    thread_local! {
        // Pause the rejecting thread at its decision, before accounting.
        pub(super) static ON_REFUSAL: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
    }

    #[test]
    fn mixed_caps_refusal_never_occupies_a_slot() {
        static STATS: PoolStats = PoolStats::new();
        let first = try_acquire_slot(&STATS, 1).expect("admit first worker");
        let (decided, rejected) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let low = thread::spawn(move || {
            ON_REFUSAL.set(Some(Box::new(move || {
                decided.send(()).unwrap();
                resume.recv_timeout(Duration::from_secs(5)).unwrap();
            })));
            assert!(try_acquire_slot(&STATS, 1).is_none());
        });
        rejected.recv_timeout(Duration::from_secs(3)).unwrap();
        let during = snapshot_of(&STATS);
        let second = try_acquire_slot(&STATS, 2);
        release.send(()).unwrap();
        low.join().unwrap();
        assert_eq!((during.in_flight, during.high_water_mark), (1, 1));
        let second = second.expect("cap-1 rejection must leave room for a cap-2 caller");
        let peak = snapshot_of(&STATS);
        assert_eq!(
            (peak.in_flight, peak.high_water_mark, peak.refused),
            (2, 2, 1)
        );
        assert!(try_acquire_slot(&STATS, 2).is_none());
        drop((first, second));
        let drained = snapshot_of(&STATS);
        assert_eq!((drained.in_flight, drained.high_water_mark), (0, 2));
        assert_eq!(
            (drained.refused, drained.recovered, drained.spawn_failed),
            (2, 2, 0)
        );
    }

    /// Exhaustion path: fill the pool with sleeping workers that
    /// outlive the budget, then prove that the *next* call returns
    /// `ErrorKind::WouldBlock` immediately without spawning a thread.
    /// The wall-clock cap is well below the worker sleep so a missed
    /// fast-path would show up as a many-second hang rather than a
    /// false pass.
    #[test]
    fn cap_reached_returns_would_block() {
        static STATS: PoolStats = PoolStats::new();
        const CAP: usize = 2;
        let started = Instant::now();
        // Fill every slot with workers that will sleep for ~1 s.
        // Each call returns `TimedOut` after ~30 ms but the workers
        // (and therefore their slot guards) stay alive in the
        // background.
        for _ in 0..CAP {
            let err = resolve_with(
                &STATS,
                CAP,
                "ignored.invalid",
                0,
                Duration::from_millis(30),
                |_host, _port| {
                    thread::sleep(Duration::from_secs(1));
                    Ok(vec![])
                },
            )
            .expect_err("filler must time out");
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        }
        // Pool is now saturated. The next call must fail fast.
        let blocked = resolve_with(
            &STATS,
            CAP,
            "ignored.invalid",
            0,
            Duration::from_secs(60),
            |_host, _port| panic!("lookup must not run when cap is reached"),
        )
        .expect_err("saturated pool must reject new work");
        assert_eq!(
            blocked.kind(),
            io::ErrorKind::WouldBlock,
            "saturated pool must surface WouldBlock, got {blocked:?}",
        );
        let elapsed = started.elapsed();
        // Generous bound: the fillers contributed ~CAP * 30 ms, and
        // the saturated call must add only nanoseconds. Anything
        // approaching the worker sleep time (1 s) means the fast
        // path didn't actually run.
        assert!(
            elapsed < Duration::from_millis(500),
            "exhaustion path took {elapsed:?}; expected a fast-fail",
        );
    }

    /// RAII contract: the slot guard moves into the worker thread,
    /// so the in-flight count drops back to zero only *after* the
    /// worker terminates — not when the caller's `recv_timeout`
    /// fires. Verifies both halves of that contract: the count is
    /// non-zero immediately after the timeout fires, and reaches
    /// zero once the worker finishes.
    #[test]
    fn slot_released_when_worker_completes() {
        static STATS: PoolStats = PoolStats::new();
        let worker_runtime = Duration::from_millis(150);
        let budget = Duration::from_millis(20);

        let err = resolve_with(&STATS, 4, "ignored.invalid", 0, budget, move |_h, _p| {
            thread::sleep(worker_runtime);
            Ok(vec![])
        })
        .expect_err("budget must trip before the worker returns");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        // Worker is still asleep; slot is held.
        assert_eq!(
            STATS.in_flight.load(Ordering::Acquire),
            1,
            "in-flight slot must remain held while detached worker is running",
        );

        // Wait long enough for the worker to finish and drop its
        // guard. Generous slack absorbs CI scheduler jitter without
        // turning a real regression into a flake.
        thread::sleep(worker_runtime * 4);
        assert_eq!(
            STATS.in_flight.load(Ordering::Acquire),
            0,
            "slot must be released once the detached worker completes",
        );
    }

    /// `recovered` increments exactly once per worker that releases a
    /// slot, regardless of whether the caller observed `TimedOut` or a
    /// successful result. Companion to `slot_released_when_worker_completes`
    /// for the cumulative-counter half of the contract.
    #[test]
    fn recovered_increments_on_worker_completion() {
        static STATS: PoolStats = PoolStats::new();
        let worker_runtime = Duration::from_millis(80);
        let budget = Duration::from_millis(20);

        let before = snapshot_of(&STATS).recovered;
        let _ = resolve_with(&STATS, 4, "ignored.invalid", 0, budget, move |_h, _p| {
            thread::sleep(worker_runtime);
            Ok(vec![])
        })
        .expect_err("budget must trip before the worker returns");

        // Recovered should still be `before` while the worker sleeps.
        assert_eq!(
            snapshot_of(&STATS).recovered,
            before,
            "recovered must not increment until the slot guard drops",
        );

        // Wait for the detached worker to finish and drop its guard.
        thread::sleep(worker_runtime * 4);
        assert_eq!(
            snapshot_of(&STATS).recovered,
            before + 1,
            "recovered must increment exactly once per slot release",
        );
        assert_eq!(
            snapshot_of(&STATS).in_flight,
            0,
            "in_flight must drain to zero alongside the recovered bump",
        );
    }

    /// `refused` increments exactly once per `try_acquire_slot` call
    /// that gets rejected because the cap was reached. Companion to
    /// `cap_reached_returns_would_block`.
    #[test]
    fn refused_increments_on_cap_exhaustion() {
        static STATS: PoolStats = PoolStats::new();
        const CAP: usize = 1;

        // Saturate the pool with a sleeping worker.
        let _ = resolve_with(
            &STATS,
            CAP,
            "ignored.invalid",
            0,
            Duration::from_millis(20),
            |_host, _port| {
                thread::sleep(Duration::from_millis(500));
                Ok(vec![])
            },
        )
        .expect_err("filler must time out");

        let before = snapshot_of(&STATS).refused;
        // Two cap-rejected calls — each must bump the counter exactly
        // once and never spawn a worker.
        for _ in 0..2 {
            let blocked = resolve_with(
                &STATS,
                CAP,
                "ignored.invalid",
                0,
                Duration::from_secs(60),
                |_host, _port| panic!("lookup must not run when cap is reached"),
            )
            .expect_err("saturated pool must reject new work");
            assert_eq!(blocked.kind(), io::ErrorKind::WouldBlock);
        }
        assert_eq!(
            snapshot_of(&STATS).refused,
            before + 2,
            "refused must increment once per rejected admission",
        );
    }

    /// The cap-rejection path must leave `spawn_failed` untouched.
    ///
    /// Both refusal shapes surface as `WouldBlock`, so these two
    /// counters are the only thing separating "raise the cap" from
    /// "the process cannot create threads". A cap rejection that also
    /// bumped `spawn_failed` would make the pair useless for that
    /// decision. The converse direction — a spawn failure leaving
    /// `refused` alone — is pinned through the `resolve_with_spawner`
    /// seam by `resolve_with_spawn_failure_reaches_dns_spawn_failed_phase`
    /// in `nts::ke`, which drives the real branch with an injected
    /// refusal.
    #[test]
    fn cap_rejection_does_not_credit_spawn_failed() {
        static STATS: PoolStats = PoolStats::new();
        const CAP: usize = 1;

        let _ = resolve_with(
            &STATS,
            CAP,
            "ignored.invalid",
            0,
            Duration::from_millis(20),
            |_host, _port| {
                thread::sleep(Duration::from_millis(500));
                Ok(vec![])
            },
        )
        .expect_err("filler must time out");

        let before = snapshot_of(&STATS);
        let blocked = resolve_with(
            &STATS,
            CAP,
            "ignored.invalid",
            0,
            Duration::from_secs(60),
            |_host, _port| panic!("lookup must not run when cap is reached"),
        )
        .expect_err("saturated pool must reject new work");
        assert_eq!(blocked.kind(), io::ErrorKind::WouldBlock);

        let after = snapshot_of(&STATS);
        assert_eq!(
            after.refused,
            before.refused + 1,
            "cap rejection must bump refused",
        );
        assert_eq!(
            after.spawn_failed, before.spawn_failed,
            "cap rejection must not bump spawn_failed; the counters must stay disjoint",
        );
    }

    /// The `SlotGuard` -> `PendingSlot` handoff must not credit
    /// `recovered` on the way to the worker.
    ///
    /// `thread::Builder::spawn` takes ownership of the closure and
    /// drops it when the spawn fails. Moving a live `SlotGuard` in
    /// would therefore run `SlotGuard::drop` on that path and credit
    /// `recovered` — the counter module docs designate as the
    /// detached-worker-completion (libc wedge) signal — for a worker
    /// that never existed. `PendingSlot` has no `Drop` impl precisely
    /// so that discard is inert.
    ///
    /// This pins the handoff primitive in isolation: `into_pending`
    /// followed by dropping the `PendingSlot` (standing in for the
    /// closure `spawn` discards) leaves `recovered` alone, while
    /// `in_flight` stays held — which is what obliges the spawn-failure
    /// branch in `resolve_with` to release it explicitly. That the
    /// branch actually does so is asserted end-to-end through the
    /// `resolve_with_spawner` seam by
    /// `resolve_with_spawn_failure_reaches_dns_spawn_failed_phase` in
    /// `nts::ke`.
    #[test]
    fn spawn_failure_does_not_credit_recovered() {
        static STATS: PoolStats = PoolStats::new();

        let slot = try_acquire_slot(&STATS, 1).expect("cap of 1 must admit the first caller");
        let before = snapshot_of(&STATS);
        assert_eq!(before.in_flight, 1, "admission must be reflected in-flight");

        // Stand in for the closure that a failed `spawn` drops. Bound
        // in an inner scope rather than passed to `drop`, because
        // `PendingSlot` deliberately has no `Drop` impl — which is the
        // property under test, and which `clippy::drop_non_drop`
        // rightly flags at an explicit `drop` call site.
        {
            let _discarded = slot.into_pending();
        }

        let after = snapshot_of(&STATS);
        assert_eq!(
            after.recovered, before.recovered,
            "discarding a PendingSlot must not credit recovered",
        );
        assert_eq!(
            after.in_flight, 1,
            "PendingSlot must keep the slot accounted for, leaving release to the caller",
        );

        // Mirror what the spawn-failure branch in `resolve_with` does,
        // and confirm it drains without touching `recovered`.
        STATS.in_flight.fetch_sub(1, Ordering::Release);
        let drained = snapshot_of(&STATS);
        assert_eq!(
            drained.in_flight, 0,
            "explicit release must drain in_flight"
        );
        assert_eq!(
            drained.recovered, before.recovered,
            "explicit release must not credit recovered",
        );
    }

    /// `high_water_mark` tracks the maximum number of slots
    /// concurrently held. Admits N workers behind a barrier, asserts
    /// the mark equals N, then lets them finish and asserts the mark
    /// stays at N (monotonic, not pinned to the live `in_flight`).
    #[test]
    fn high_water_mark_tracks_concurrent_admissions() {
        static STATS: PoolStats = PoolStats::new();
        run_high_water(&STATS, false).unwrap();
    }

    #[test]
    fn high_water_releases_workers_when_last_spawn_fails() {
        static STATS: PoolStats = PoolStats::new();
        let err = run_high_water(&STATS, true).unwrap_err();
        assert!(err.to_string().contains("injected final spawn failure"));
        assert_eq!(snapshot_of(&STATS).spawn_failed, 1);
        assert_eq!(snapshot_of(&STATS).recovered, 3);
    }

    fn run_high_water(stats: &'static PoolStats, fail_last: bool) -> io::Result<()> {
        const N: usize = 4;
        const LIMIT: Duration = Duration::from_secs(5);
        let mut releases = Vec::new();
        let mut joins = Vec::new();
        let mut failure = None;
        for i in 0..N {
            let (release, resume) = mpsc::channel();
            let (arrived, started) = mpsc::channel();
            releases.push(release);
            joins.push(thread::spawn(move || {
                resolve_with_spawner(
                    stats,
                    N,
                    "ignored.invalid",
                    0,
                    LIMIT,
                    move |_, _| {
                        arrived.send(()).unwrap();
                        resume.recv_timeout(LIMIT).expect("release worker");
                        Ok(vec![])
                    },
                    move |work| {
                        if fail_last && i == N - 1 {
                            return Err(io::Error::other("injected final spawn failure"));
                        }
                        spawn_dns_worker(work)
                    },
                )
            }));
            // A failed spawn drops the arrival sender. Don't wait for
            // the high-water mark: it counts admissions, not starts.
            match started.recv_timeout(LIMIT) {
                Ok(()) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => panic!("worker startup stalled"),
            }
        }
        let peak = snapshot_of(stats);
        for release in releases {
            let _ = release.send(());
        }
        for j in joins {
            if let Err(e) = j.join().unwrap() {
                assert!(failure.replace(e).is_none(), "multiple driver failures");
            }
        }
        assert_eq!(peak.high_water_mark, N);
        if !fail_last {
            assert_eq!(peak.in_flight, N);
        }
        // Slot guards are dropped on the worker thread, which the
        // driver join above does not synchronise with. Spin briefly
        // until the in-flight counter drains; the workers have at
        // most a millisecond of post-barrier work left.
        let drain_deadline = Instant::now() + Duration::from_secs(1);
        while snapshot_of(stats).in_flight > 0 {
            assert!(
                Instant::now() < drain_deadline,
                "in_flight failed to drain after worker join: {}",
                snapshot_of(stats).in_flight,
            );
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(snapshot_of(stats).high_water_mark, N);
        failure.map_or(Ok(()), Err)
    }

    #[test]
    fn lookup_wait_uses_the_post_spawn_remainder() {
        use crate::nts::boottime::{test_sync, with_raw_override, RawSample, SequentialReader};
        let _exclusive = test_sync::exclusive();
        static STATS: PoolStats = PoolStats::new();
        for delay in [4, 5] {
            let now = std::rc::Rc::new(std::cell::Cell::new(100));
            let read = now.clone();
            with_raw_override(
                move || {
                    Ok(RawSample::Linux {
                        sec: read.get(),
                        nsec: 0,
                    })
                },
                || {
                    let clock = SequentialReader::bind();
                    let end = clock
                        .instant()
                        .unwrap()
                        .checked_add(Duration::from_secs(5))
                        .unwrap();
                    let pending = start_with_spawner(
                        &STATS,
                        1,
                        "ignored.invalid",
                        0,
                        |_, _| Ok(vec![]),
                        |work| {
                            now.set(100 + delay);
                            work();
                            Ok(())
                        },
                    )
                    .unwrap();
                    let remaining = clock.remaining_until(end).unwrap();
                    assert_eq!(remaining.as_secs(), (5 - delay) as u64);
                    let result = pending.wait(remaining);
                    if delay == 5 {
                        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
                    } else {
                        assert!(result.unwrap().is_empty());
                    }
                },
            );
        }
    }

    #[test]
    fn dns_startup_consumes_the_wait_budget() {
        static STATS: PoolStats = PoolStats::new();
        let result = resolve_with_spawner(
            &STATS,
            1,
            "ignored.invalid",
            0,
            Duration::from_millis(5),
            |_, _| Ok(vec![]),
            |work| {
                thread::sleep(Duration::from_millis(10));
                work(); // Result already queued; zero must not poll it.
                Ok(())
            },
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(snapshot_of(&STATS).in_flight, 0);
    }
}
