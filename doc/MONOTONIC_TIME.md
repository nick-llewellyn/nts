# Monotonic Time in `package:nts`

This document is the technical deep-dive behind the sleep-aware
monotonic clock introduced in
[PR #231](https://github.com/nick-llewellyn/nts/pull/231), first
shipping in v7.0. It explains why the package moved away from
system-clock-dependent timing, which platform primitives back the new
clock, and how developers building custom NTS logic can share the
package's monotonic timeline.

## Why not the system clock?

A time-synchronization package has an unusual constraint: it cannot
trust the very clock it exists to correct. Metering timeouts or
measuring network delays with `DateTime.now()` (or any other
wall-clock read) couples those measurements to a clock that can move
underneath them:

- **NTP slews and steps.** The OS time daemon continuously adjusts
  the system clock. A step during an in-flight operation makes an
  elapsed-time measurement wrong by the step size — in either
  direction.
- **Manual adjustments.** A user (or MDM policy, or timezone-fix
  script) can set the clock at any moment. A timeout anchored to
  wall-clock time can fire immediately or never.
- **The bootstrapping problem.** On first launch after a dead
  battery, the system clock may be off by months. The package must
  produce correct measurements *before* the device's clock is fixed.

The standard answer is a monotonic clock — a counter that only moves
forward, at a steady rate, regardless of what the system clock does.
Dart's `Stopwatch` and Rust's `std::time::Instant` both provide one.
Monotonic does not specify what happens in deep sleep. Rust's
[`Instant`](https://doc.rust-lang.org/std/time/struct.Instant.html#underlying-system-calls)
uses awake time on Linux/Android and Apple platforms, but on Windows
it uses `QueryPerformanceCounter` (QPC), which
[includes standby and hibernation](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps).
Using a clock that stops during sleep for all purposes breaks two things:

1. A synchronized-clock projection (`NtsSyncedTime.utcNow`) silently
   falls behind real UTC by however long the device slept.
2. An in-flight `getTime` budget stalls during suspend instead of
   expiring, so a call that should have failed fast resumes as if no
   time had passed.

The fix is the *suspend-inclusive* monotonic source each platform
also provides — the "boottime" clock family.

## Platform sources

`rust/src/nts/boottime.rs` exposes one function, `boottime_micros()`,
compiled per-platform via `cfg` gates:

| Platform | Syscall / API | Crate | Notes |
|---|---|---|---|
| Android / Linux | `clock_gettime(CLOCK_BOOTTIME)` | [`libc`](https://github.com/rust-lang/libc) | Counts across suspend since Linux 2.6.39. |
| iOS / macOS | `mach_continuous_time` | [`mach2`](https://github.com/JohnTitor/mach2) | Scaled to microseconds by the cached `mach_timebase_info`; `libc`'s mach time bindings are deprecated, hence the dedicated crate. |
| Windows | `QueryInterruptTimePrecise` | [`windows-sys`](https://github.com/microsoft/windows-rs) | Interrupt time includes sleep/hibernation; 100 ns units; available since Windows 10. |
| Other targets | `Instant` elapsed since a process anchor | — | Best-effort fallback: suspend behaviour is platform-dependent. |

All three crates are platform-gated dependencies of the Rust core and
carry license attributions in the [`NOTICE`](../NOTICE) file
(`windows-sys` — Windows only; `libc` — Android and Linux only;
`mach2` — iOS and macOS only).

The reading crosses the FFI bridge as `ntsBoottimeMicros()`, a
synchronous call (`#[frb(sync)]`) returning `i64` — a single clock
read is cheap enough that async isolate-hop overhead would dominate
it, and `i64` maps to a plain Dart `int` rather than `BigInt`.

### Epoch semantics

The epoch is arbitrary (per-boot on the native sources). Only
differences between two readings from the same process are
meaningful. Never persist a raw reading and reinterpret it later: a
reboot resets the native epoch, so a stored reading from a previous
boot session is meaningless. This is why `NtsSyncedTime` deliberately
has no `toJson`/`fromJson` — no safe restore across launches is
possible.

The fallback row above applies to `MonotonicClock` only. The strict
clock (`StrictClockContext`, new in 10.0) reads the same native
sources with no fallback: a target without one fails `resolve()` with
`StrictClockUnsupported`, and a faulting read throws instead of
latching the `Instant` counter. Its portability limits — including
why iOS has no boot continuity and Android's is conditional — are in
the README's [Strict clock](../README.md#strict-clock) section.

## The Dart-side `Stopwatch` replacement: `MonotonicClock`

`MonotonicClock` (`lib/src/api/clock.dart`, exported from
`package:nts/nts.dart`) is the public Dart wrapper. It behaves like a
`Stopwatch` that keeps counting through deep sleep, and is immune to
NTP slews, NTP steps, and manual system-clock adjustments by
construction — it never reads the wall clock at all.

Each instance resolves its time source exactly once, at
construction. Constructing an instance — or first accessing
`MonotonicClock.instance` — while `NtsBridge.state` is
`NtsBridgeState.uninitialized` throws a `StateError` naming the
missing init call; a production build can never silently degrade to a
clock that freezes during device sleep. After init, the resolution
switches on that same state: `NtsBridgeState.native` (the generated
FFI implementation, which ordinary initialization installs) gets a
direct dispatch to `ntsBoottimeMicros()` with no probe and no catch,
so any failure of the clock read propagates loudly rather than being
masked. Only `NtsBridgeState.mock` runs a single probe call, and a
throw (an API that does not stub the boottime call) permanently selects
a plain `Stopwatch` fallback. That state means an API that is not a
generated FFI dispatch implementation — in practice a hand-written
double supplied to `initMock()` or to `init()`. The split is
structural, so handing the *generated* implementation to `initMock()`
reads as `native` and takes the direct-dispatch arm above. Because the
source never changes for the
instance's lifetime, readings from one instance are always mutually
comparable and never mix epochs.

The shared `MonotonicClock.instance` singleton is the same timeline
the package uses internally, so consumer code reading it stays on
one consistent clock with the package. It is per-isolate (like all
Dart statics); do not compare raw readings across isolates.

## Where the package uses it

### `NtsSyncedTime.utcNow` — the projection

`ntsGetTime` returns an `NtsSyncedTime` anchored at
`MonotonicClock.instance.nowMicros()`. Since 13.0 the anchor is the
same reading that compensated the winning sample for the time elapsed
since its receipt, so a pause between that reading and the return
is not lost from later projections; in 12.x and earlier the constructor
took a second reading afterwards. A directly constructed
`NtsSyncedTime` still anchors in its constructor. Every subsequent
`utcNow` read projects the authenticated server time forward by the
monotonic time elapsed since the anchor. The projection is therefore unaffected
by anything that happens to the system clock after the sync, and it
stays correct across suspend/resume — the anchor delta includes the
time the device spent asleep.

### The `getTime` wall-clock budget

`ntsGetTime`'s total budget (handshake plus the whole query burst) is
metered by one sleep-aware clock read taken before the first
dispatch; every underlying call receives only the remaining balance.
Because the budget keeps depleting across device suspend, a mid-call
sleep surfaces promptly as a timeout on resume rather than as a call
that silently overshoots its budget by the length of the nap.

### The bridge admission gate

Each call pays for its own queue wait out of `timeout`. Legacy calls
use `MonotonicClock`; calls with a `StrictClockContext` use that
context to check expiry and calculate the remaining budget. A strict
read failure produces `NtsError.clockFault` at `ClockFaultStage.admission`.
A budget that expires in this queue fails with
`TimeoutPhase.bridgeSaturation` before network dispatch.

A call the gate has admitted can still wait for a shared native worker,
and that wait is charged to the same budget. Before the call is
posted, Dart creates a budget anchored on the strict boot clock, and
both a Dart timer and the worker consult it. Whichever reaches it first
decides: a timer that finds the budget spent fails the call as
`bridgeSaturation` and the worker later refuses the request, while a
worker that dequeues it in time carries the original endpoint into the
handshake. Either way an expired request starts no network work.
Readings taken for one budget by the timer and by the worker form a
single sequence, so a clock that steps backwards between them is a
clock fault rather than extra time.

`MonotonicClock` schedules a single queue-wide timer, capped at 250 ms
per arming. It tells the gate when to check, not whether a strict
waiter's budget has expired. A plain `Timer` armed
for the whole budget would not do: it runs on the event loop's
suspend-frozen clock, so a device that slept through a waiter's budget
would resume with the timer still owing its full remaining slice. The
cap bounds how late a resume unparks a waiter to one slice, and never
delays a deadline nearer than the cap — which is every deadline while
awake.

## Reliability inside the Rust core

The Rust pipeline was already monotonic before PR #231 — and stays
so. Two mechanisms matter:

### Accurate RTT measurement

`ntsQuery` measures `roundTripMicros` from immediately before UDP
`send` to immediately after `recv` using an awake-only clock. Starting
in 13.0, the client uses [`QueryUnbiasedInterruptTimePrecise`](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-queryunbiasedinterrupttimeprecise)
on Windows to exclude sleep and hibernation. Earlier releases compared
QPC with `QueryInterruptTimePrecise` and could miss sleep because both
include it. Other supported platforms still use `Instant`.

A reply received at or after the deadline times out. For a reply received
before the deadline, the query rejects the sample if the sleep-aware
interval exceeds the awake round trip by more than 50 ms. Dart reports
`NtsErrorClockFault` at `ClockFaultStage.receipt` with a
`StrictClockSuspendedInFlight` fault. Retry the query on the same
context; only the sample was rejected. The test is a heuristic:
scheduling pauses between paired reads can also widen the gap.

A monotonic measurement cannot be corrupted by an NTP slew or
clock step landing mid-round-trip — which matters doubly here,
because RTT is not just a diagnostic: it is the selection ceiling
for the RFC 5905 peer delay that drives `ntsGetTime`'s burst
selection (and the fallback delay when the peer delay falls outside
`(0, roundTripMicros]`), and `delay / 2` is the symmetric-path
compensation applied to the final offset (RFC 5905 §8). A
wall-clock-contaminated RTT would corrupt the synchronized time itself.

Falling outside that window is not the same as being implausible. A
non-positive δ genuinely is — no real duration is negative — but the
upper bound is a selection policy rather than a verdict. δ carries the
fixed pre-send work the round trip does not (building and sealing the
request, and the socket write-timeout re-arm), so it can exceed the
round trip whenever the server's own T3−T2 is smaller still; and
because δ is read off the wall clock while the round trip is monotonic,
a slew or a preemption between T1 and the send inflates δ too. Taking
the fallback in those cases is what keeps that inflation out of the
delay the offset is compensated by: an interval `p` before the send
lands inside T2−T1 with nothing offsetting it in T3−T4, so it adds `p`
to δ and `p/2` to θ. The fallback excludes the `p` from the delay term;
it cannot remove the `p/2` already in θ, which no selection here
repairs.

### NTS-KE handshake deadlines

The whole NTS-KE handshake — DNS lookup, per-address TCP connect
attempts, the TLS handshake, and the chunked record-exchange read
loop — runs under a single shrinking deadline: a `Deadline` newtype
bound to the call's one absolute endpoint, anchored on the sleep-aware
boot clock at admission and carried unchanged through the session
checkout into the handshake rather than re-derived from a fresh
reading at each layer (which would credit back any preemption or
suspend between two readings). Each phase consults `remaining()`
(saturating at zero) before issuing any blocking syscall. Once
connected, a socket adapter below the TLS library re-arms the socket's
read/write timeout from what remains before every underlying read,
write and flush, so neither a slow trickle from the server nor a TLS
message delivered in fragments can stretch the total wall-clock cost
past the caller's budget. The DNS step reads the deadline again after
the resolver worker has started, so a slow start is charged to the
same budget. The same pattern (`UdpDeadline`, bound to
the same endpoint) covers the UDP setup and the final `recv`.

Anchoring these deadlines to a monotonic source is what makes
timeouts *neither premature nor delayed*: a backwards clock step
cannot grant a handshake extra time, and a forwards step cannot fire
a timeout early on a healthy connection. Budget exhaustion surfaces
as a phase-attributed `NtsError.timeout` (`TimeoutPhase.dnsTimeout`,
`connect`, `tls`, `keRecordIo`, `ntp`, …) rather than as an opaque
failure.

The deadline also decides when a result is accepted, not only when a
wait ends (new in 13.0; earlier releases could accept a late
completion). A handshake that completes at or after its caller's deadline
is a `keRecordIo` timeout for that caller, never a late success; other
callers sharing the handshake judge it against their own deadlines, so a
caller with a longer budget can still use it. A successful handshake
can install or replace the matching cached session even when the
initiating caller times out. A UDP reply whose strict
receipt stamp is at or after the deadline is an `ntp` timeout, and is
rejected before it is parsed.

### The layering, end to end

```
Dart caller
  └─ Dart budget, queue wait and synchronized time anchor:
     MonotonicClock.instance (legacy) or StrictClockContext (strict)
        └─ FFI: the remaining budget in milliseconds initializes
           NtsWorkerBudget before the call enters the native queue
             └─ Rust: Deadline / UdpDeadline (BootInstant)
                meter DNS, TCP, TLS, KE record I/O, UDP send/recv;
                RTT measured separately with AwakeInstant
```

Both layers use *suspend-inclusive* deadlines. The strict boot clock
counts time spent waiting for a native worker, and each network phase
checks the remaining budget. Sleep counts against that budget even
inside a blocking network call. The awake-only round-trip measurement
never sets the deadline.

## Developer integration

Developers building custom NTS logic on the manual primitives
(`ntsQuery` / `ntsWarmCookies` / `NtsClient`) can share the package's
exact monotonic timeline instead of maintaining a parallel
`Stopwatch`.

### Use `MonotonicClock` (recommended)

The supported surface is the exported `MonotonicClock`:

```dart
import 'package:nts/nts.dart';

final clock = MonotonicClock.instance;
const server = NtsServerSpec(host: 'time.cloudflare.com', port: 4460);

// Meter a protocol-level budget across several primitive calls.
const budget = Duration(seconds: 4);
final start = clock.nowMicros();

await ntsWarmCookies(spec: server, timeout: budget);

final remaining = budget - clock.elapsedSince(start);
// The public primitives reject timeouts shorter than 1 ms.
if (remaining >= const Duration(milliseconds: 1)) {
  final result = await ntsQuery(spec: server, timeout: remaining);
  // result.roundTripMicros was measured monotonically in Rust.
}
```

Because `MonotonicClock.instance` is the same instance the package
reads internally (for `NtsSyncedTime.utcNow`, the `getTime` budget,
and legacy bridge-gate queue accounting), measurements taken this way are
directly comparable with the package's own timing behaviour — no
cross-clock skew.

Rules to respect:

- **Initialize the bridge first.** Constructing an instance — or
  first accessing `MonotonicClock.instance` — before
  `NtsBridge.ensureInitialized()` throws a `StateError`. (The lazy
  static is not poisoned by the throw: the first access after init
  resolves normally.)
- **Compare readings from one instance only.** Epochs differ between
  instances, isolates, processes, and boots.
- **Never persist raw readings.** They are meaningless after a
  reboot.

### The raw FFI primitive

`MonotonicClock` wraps a lower-level call in the generated FFI layer
(`lib/src/ffi/api/nts.dart`): `ntsBoottimeMicros()`, a synchronous
bridge function returning the raw microsecond reading as an `int`.
The FFI layer is an internal surface — it is not exported from
`package:nts/nts.dart`, its signatures follow the Rust core, and it
throws `StateError` when called before the bridge is initialized. Prefer
`MonotonicClock`, which locks the source once so readings never mix
epochs; reach for the FFI call only if you are already importing the
FFI layer for other reasons (e.g. a custom mock harness) and can
accept its stability terms.

## Related reading

- [`ARCHITECTURE.md`](../ARCHITECTURE.md) — "Sleep-aware monotonic
  clock" section: module-level notes on `boottime.rs` and the FRB
  plumbing.
- [`README.md`](../README.md) — "Manual control (advanced
  primitives)": the burst-filter-compensate recipe the RTT
  measurement feeds.
- [`README.md`](../README.md#strict-clock) — "Strict clock": the
  fail-closed alternative to `MonotonicClock`, its errors, recovery
  and platform evidence.
- [`NOTICE`](../NOTICE) — license attribution for `windows-sys`,
  `libc`, and `mach2`.
- [RFC 5905 §8](https://datatracker.ietf.org/doc/html/rfc5905) — the
  symmetric-path delay compensation that consumes the RTT.
- [RFC 8915](https://datatracker.ietf.org/doc/html/rfc8915) — Network
  Time Security.
