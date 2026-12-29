# Architecture

Internal layering of the `nts` package. This document is for contributors
and integrators who want to understand how the Dart surface, the FFI
bridge, and the Rust crate fit together. Day-to-day API users only need
the [README](README.md).

## Design principles

Four properties shape every decision recorded below:

1. **Protocol isolation.** All cryptographic and protocol work lives
   in the Rust crate; the Dart side is a thin veneer that adds
   ergonomics (defaults, sealed error types, the admission gate) but
   never touches key material or wire bytes. The boundary is not a
   style preference — it is forced by the TLS keying-material
   exporter gap documented in "Why the Rust core" below.
2. **Secrets are zeroized.** AEAD keys, NTS cookies, TLS exporter
   outputs, and caller-supplied root-certificate bytes are held in
   `Zeroizing` containers constructed growth-free (no reallocation
   history), so dropping them — including on an early `?` or a
   panic — wipes the backing allocation. Secret-bearing types carry
   redacted `Debug` impls so accidental `{:?}` formatting cannot
   leak bytes into logs or panic messages.
3. **Bounded resource usage.** Every blocking path is governed by a
   single per-call wall-clock budget (`timeout`), and the two
   thread pools a call can occupy — the OS DNS resolver workers and
   the FRB bridge workers — are capped independently
   (`dnsConcurrencyCap`, `bridgeConcurrencyCap`). This document is
   the authoritative description of both mechanisms; see "Timeout
   budget and bounded DNS" and "Bridge admission gate" below.
4. **A stable public surface over regenerable internals.** The
   hand-written stability layer in `lib/src/api/` insulates
   consumers from FRB codegen churn; see "Public API stability
   layer" below.

## Layering

The Dart side is intentionally thin. All cryptographic work lives in a
Rust crate that implements the protocol directly across `records.rs`
(NTS-KE wire format), `ke.rs` (TLS 1.3 + ALPN handshake driver),
`aead.rs` (SIV-CMAC / GCM-SIV authenticators), `ntp.rs` (AEAD-protected
NTPv4 packets), `cookies.rs` (cookie jar), `dns.rs` (bounded resolver
shared by the KE TCP and NTPv4 UDP paths), `hybrid_verifier.rs`
(Android trust-store fallback), and `boottime.rs` (sleep-aware
monotonic clock readings; see "Sleep-aware monotonic clock" below).

Two mechanisms connect the halves:

- **Native Assets (build time).** `hook/build.dart` compiles the
  crate via `cargo` during `flutter run` / `flutter build` and hands
  Flutter an absolute path to the resulting dynamic library. The
  toolchain and cross-compile targets are pinned by
  `rust/rust-toolchain.toml` and resolved through rustup, so no
  manual `cargo` invocation is required from consumers.
- **`flutter_rust_bridge` v2 (runtime).**
  `NtsBridge.ensureInitialized()` loads the dylib and wires the FRB v2
  dispatch table on the calling isolate; every subsequent call
  marshals through that table onto a bounded FRB worker-thread pool.

```
Dart  : ntsQuery() / ntsWarmCookies()
        ├─ Admission gate (bridgeConcurrencyCap; Dart-side FIFO queue)
        └─ FRB v2 stub  (timeoutMs, dnsConcurrencyCap)
Rust  : nts_query()
        ├─ Bounded DNS resolver (timeout-respecting, configurable cap, default 4)
        ├─ NTS-KE handshake (rustls + aws-lc-rs, TLS 1.3, X25519MLKEM768 preferred, ALPN ntske/1, port 4460)
        ├─ AEAD-protected NTPv4 over UDP/123 (AES-SIV-CMAC-512 / AES-256-GCM-SIV preferred; AES-SIV-CMAC-256 baseline)
        └─ Cookie store (RAM, optional persisted blob)
```

## Why the Rust core: RFC 8915 §4.3 and the TLS exporter gap

The package has a Rust core because RFC 8915 §4.3 mandates that the
C2S and S2C AEAD keys be derived from the live TLS 1.3 session via
the keying-material exporter (RFC 5705, profiled for TLS 1.3 by
RFC 8446 §7.5), and `dart:io.SecureSocket` does not expose that
exporter to Dart code. This is not a performance preference or a
historical artefact: a pure-Dart implementation on top of `dart:io`
cannot produce keys that an RFC-conformant NTPv4-NTS server will
accept. The constraint shapes every other layering decision in the
project, so it is recorded here adjacent to the rest of the
architectural reasoning rather than deferred to a sibling document.

The seven load-bearing observations:

1. **RFC 8915 §5.1 fixes the exporter inputs.** C2S and S2C keys
   are produced by calling the TLS 1.3 keying-material exporter
   with label `"EXPORTER-network-time-security"` and a five-octet
   context `[0x00, 0x00, aead_hi, aead_lo, direction]` where
   `direction` is `0x00` for C2S and `0x01` for S2C. The output
   length is determined by the negotiated AEAD (32 octets for
   `AEAD_AES_SIV_CMAC_256` and `AEAD_AES_256_GCM_SIV`, 64 octets for
   `AEAD_AES_SIV_CMAC_512`, 16 octets for `AEAD_AES_128_GCM_SIV`).
   Our derivation is pinned by
   `rust/src/nts/ke.rs::EXPORTER_LABEL` and the
   `exporter_context(aead_id, s2c)` helper, with the
   `exporter_context_matches_rfc_8915` regression test asserting
   the byte layout against worked examples for the supported IANA
   AEAD IDs.

2. **The exporter is the only legitimate source of these keys.**
   TLS 1.3's `exporter_master_secret` (RFC 8446 §7.5) is derived
   inside the TLS state machine from the handshake transcript and
   never appears on the wire. Reproducing the exporter output
   without access to that secret is a TLS-1.3 break, not an
   engineering shortcut. The threat model RFC 8915 §3 invokes —
   that passive observers cannot mint authenticated NTPv4 packets —
   collapses if the keys come from anywhere else.

3. **`dart:io.SecureSocket` does not surface the exporter.** The
   underlying TLS implementations all support it: BoringSSL's
   `SSL_export_keying_material` (Android NDK / Linux / Windows),
   the JVM's `SSLSession.exportKeyingMaterial` (JDK 12+,
   accessible from Conscrypt-backed Android sockets), and Apple's
   `sec_protocol_metadata_create_secret` (Network framework). None
   of the three is exposed through Dart's `SecureSocket` /
   `RawSecureSocket` API; as of this writing no shipped Dart SDK
   has a `SecureSocket.exportKeyingMaterial(...)` method. This is
   a `dart:io` API gap, not a platform-TLS limitation.

4. **`package:cryptography` cannot bridge the gap.** It supplies
   pure-Dart AEAD / KDF / hash primitives but does not implement
   TLS, has no concept of a TLS session, and cannot reach into
   `dart:io`'s underlying TLS state to retrieve exporter bytes.
   Once exporter output exists it could in principle perform the
   AEAD work above the protocol layer, but the keys must come
   from the TLS session first.

5. **`rustls::ClientConnection::export_keying_material` is the
   first-class entry point.** `rustls` exposes RFC 5705 directly
   on the live connection. After `validate_response` accepts the
   server's NTS-KE record list, `perform_handshake`
   (`rust/src/nts/ke.rs`) calls the exporter twice — once per
   direction — and wraps both results in `Zeroizing<Vec<u8>>` on
   receipt so an early `?` between the call and the final
   `KeOutcome` cannot leak secret bytes back to the heap with
   their contents intact:

   ```rust
   let c2s_key = Zeroizing::new(
       conn.export_keying_material(vec![0u8; key_len], EXPORTER_LABEL, Some(&c2s_ctx))
           .map_err(KeError::from)
           .map_err(attribute)?,
   );
   let s2c_key = Zeroizing::new(
       conn.export_keying_material(vec![0u8; key_len], EXPORTER_LABEL, Some(&s2c_ctx))
           .map_err(KeError::from)
           .map_err(attribute)?,
   );
   ```

   The two `Vec<u8>` outputs cross the FFI boundary into
   `rust/src/api/nts.rs::establish_session`, which converts them
   to in-process `AeadKey` handles and discards the raw
   allocations.

6. **The three non-options.**
   - **Pure-Dart NTS on `dart:io`.** Cannot derive RFC-compliant
     keys; conformant servers will reject every authenticated
     NTPv4 packet, and a server that accepts non-exporter keys
     offers no cryptographic guarantee in the first place. Not
     NTS in any meaningful sense.
   - **Pure-Dart TLS 1.3.** Possible in principle, an order of
     magnitude more work than the rest of the package combined,
     and carries adversarial-review obligations (Bleichenbacher,
     Lucky-13, padding-oracle, timing-side-channel) that a small
     maintainer team cannot reasonably meet.
   - **Wait for `dart:io` to expose the exporter.** The right
     long-term answer; no shipped timeline; would still require
     every supported Dart SDK version to land it before the Rust
     core could be removed.

7. **Where this draws the Rust-vs-Dart boundary.** The Rust crate
   covers TLS 1.3, the exporter, and everything below. The
   protocol layers *above* the exporter — the NTS-KE record codec
   (`rust/src/nts/records.rs`), the AEAD-protected NTPv4 wire
   format (`rust/src/nts/ntp.rs`), the cookie jar
   (`rust/src/nts/cookies.rs`), KoD handling, and replay
   protection — are in Rust today because they live next to the
   layer that *has* to be Rust. If `dart:io` ever exposes the
   exporter, the layers above it could in principle be ported to
   Dart on top of `package:cryptography`, shrinking the Rust
   surface to just the TLS + exporter shim. Until then, the
   architecture is shaped by the API surface available, not by a
   Rust preference.

## Cryptographic posture and post-quantum readiness

The Rust core uses `rustls` 0.23 with the `aws_lc_rs` and
`prefer-post-quantum` Cargo features (`rust/Cargo.toml`), replacing
the earlier `ring` provider:

- **TLS 1.3 provider (`aws-lc-rs` + `prefer-post-quantum`).**
  Every `ClientConfig` and `WebPkiServerVerifier` builder in
  `rust/src/nts/ke.rs` (and the Android `HybridVerifier` fallback in
  `rust/src/nts/hybrid_verifier.rs`) explicitly passes the shared
  `KeCryptoPolicy::crypto_provider()` (`rustls::crypto::aws_lc_rs::default_provider()`)
  instead of relying on the process-global default provider slot, so a
  Rust host with a classical-only default provider cannot silently
  downgrade NTS-KE. With `prefer-post-quantum` enabled, `kx_groups`
  places `NamedGroup::X25519MLKEM768` (`0x11ec`) first ahead of
  classical `X25519`, `secp256r1`, and `secp384r1`, so hybrid
  ML-KEM-768 key exchange is negotiated with PQ-capable NTS-KE servers
  that select it (servers that prefer classical groups or lack ML-KEM
  support complete via standard TLS 1.3 fallback). The provider's
  signature verification table also includes `ML_DSA_44`, `ML_DSA_65`,
  and `ML_DSA_87` for TLS 1.3 `CertificateVerify` and `rustls-webpki`
  chain validation (`TrustMode.bundledOnly`, `TrustMode.custom`, and
  Linux platform modes, where `rustls-platform-verifier` loads OS
  roots and verifies chains through provider-backed `rustls-webpki`);
  on Android, Apple platforms, and Windows in platform trust modes,
  X.509 chain validation remains delegated to the OS verifier and
  depends on host-OS algorithm support.
  TLS 1.2 remains compiled out (`tls12` feature omitted) and blocked
  in code (`TLS_PROTOCOL_VERSIONS = &[&TLS13]`).
- **Build model (`cc` builder + `prebuilt-nasm`).** `rustls`'s
  `aws_lc_rs` feature forwards `aws-lc-rs/aws-lc-sys` and
  `aws-lc-rs/prebuilt-nasm`. Because `aws-lc-sys` compiles via its
  `cc` builder with universal pregenerated Rust bindings on all
  standard Apple, Android, Linux, and Windows targets, consumers do
  not need `cmake`, `bindgen`, or `nasm` on those platforms — only
  the platform C compiler (`clang` / `gcc` / MSVC, plus `clang-cl`
  on Windows ARM64). See [README.md](README.md#prerequisites) for the
  per-platform table.
- **AEAD preference (`OFFERED_AEAD_IDS = [17, 31, 15, 30]`).**
  `rust/src/nts/aead.rs` implements `AEAD_AES_SIV_CMAC_512` (17),
  `AEAD_AES_256_GCM_SIV` (31), `AEAD_AES_SIV_CMAC_256` (15), and
  `AEAD_AES_128_GCM_SIV` (30). Offering the two 256-bit-keyed AEADs
  ahead of the 128-bit baseline gives ~128-bit Grover key-search
  margin when the server negotiates a 256-bit AEAD (a server may still
  select the offered AES-128 baseline, preserving RFC 8915
  interoperability).
- **Response selection.** `validate_response` accepts a reply only if
  its single critical Next Protocol record lists exactly `[0]` (NTPv4,
  the only protocol offered) and its single AEAD Algorithm record
  lists exactly one ID the client offered; that record's Critical bit
  is optional. An extra or repeated ID, an unoffered ID, or a
  duplicate or missing record fails as `KeError` (`NtsError.keProtocol`),
  under both crypto policies. An empty AEAD list is reported as
  `AeadNegotiationRefused`, distinct from `MissingAead`. The README's
  "NTS-KE response selection" bullet states the policy and its RFC 8915
  basis.
- **Telemetry.** `perform_handshake` reads
  `conn.negotiated_key_exchange_group()` and
  `conn.negotiated_cipher_suite()` after the TLS handshake completes
  and stores both raw IANA `u16` code points on `KeOutcome` and
  `Session`, surfacing them through FRB on `NtsTimeSample` and
  `NtsWarmCookiesOutcome`. In Dart, `nts_get_time.dart` copies
  `tlsKeyExchangeGroup`, `tlsCipherSuite` and `aeadId` from the
  winning query sample into `NtsSyncedTime` and `StrictSyncedTime`.
  These describe the session that produced the selected sample, not
  necessarily the warm-up or the last handshake on the client.
- **Opt-in strict post-quantum policy (`KeCryptoPolicy` /
  `CryptoPolicy`).** Every `NtsClient` binds a construction-time
  `KeCryptoPolicy` alongside its `TrustMode` (bundled as private
  `HandshakePolicy` inside `rust/src/api/nts.rs` and threaded through
  `SessionTable` and `KeRequest`). `Standard` (the default) uses
  `aws_lc_rs::default_provider()` and `OFFERED_AEAD_IDS`
  (`[17, 31, 15, 30]`). `StrictPostQuantum` caches a dedicated
  `Arc<CryptoProvider>` via `OnceLock` with `kx_groups` restricted to
  `[X25519MLKEM768, SECP256R1MLKEM768, MLKEM1024, MLKEM768]` (zero
  classical fallback), `cipher_suites` restricted to
  `[TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256]`
  (omitting `TLS13_AES_128_GCM_SHA256`), and NTS-KE AEADs restricted
  to `STRICT_256BIT_AEAD_IDS` (`[17, 31]`). TLS 1.3
  `CertificateVerify` and provider-backed `rustls-webpki` chain
  validation (`TrustMode.bundledOnly`, `TrustMode.custom`, and Linux
  platform modes) keep
  `aws_lc_rs::default_provider().signature_verification_algorithms`
  (classical WebPKI + `ML-DSA-{44,65,87}`), while Android, Apple, and
  Windows platform trust modes continue to delegate X.509 chain
  validation to the OS verifier. As defense in depth,
  `perform_handshake` also filters `req.aead_algorithms` against
  `STRICT_256BIT_AEAD_IDS` before connecting and fails closed with
  `KeError::MissingAead` if no allowed AEAD remains.

## Timeout budget and bounded DNS

The caller's `timeout` (a millisecond `timeout_ms` once across the
FFI boundary) is treated as a single wall-clock budget anchored at
the start of each `nts_query` invocation, not as a per-phase timer.
Through the Dart wrappers the anchor is taken earlier, before the
call is posted to the shared worker pool, so time spent queued counts
against the same budget (see "Bridge admission gate (Dart side)").
Two
private newtypes carry the resulting deadline through the blocking
I/O paths:

- `nts::ke::Deadline` (TCP) wraps a `BootInstant` and exposes
  `remaining()` plus `apply_to(&TcpStream)`. `perform_handshake`
  builds one `Deadline` at the top of the call and threads it through
  DNS resolution, TCP connect, and the TLS stream. The connect step
  (`connect_resolved`) tries the resolved addresses one at a time,
  alternating IPv6 and IPv4 (RFC 8305 §4), and gives each attempt an
  equal share of the time left rather than all of it, so an address
  that never answers cannot use up the budget before the other family
  is tried. Once connected, the socket is wrapped in `DeadlineTransport`,
  which sits *below* rustls and calls `apply_to` before every underlying
  read, write and flush. A single rustls call can perform several
  partial reads and writes (the handshake, a record that arrives in
  fragments, `close_notify`), so refreshing only before each rustls call
  would let a server that drip-feeds the NTS-KE response stretch one
  call past the global deadline. A budget that has run out surfaces as
  the phase's `KeError::PhaseTimeout`. A strict clock fault raised while
  re-arming crosses rustls's `io::Result` boundary wrapped in an
  `io::Error`; `phase_io_to_ke` downcasts it, so it stays a typed
  `KeError::ClockFault` carrying the reader's generation and is not
  reported as a generic I/O failure. The transport keeps the first such
  fault and returns it from every later operation: rustls's
  `Stream::write` discards the error of the transport write it attempts
  after buffering application data, and a retired generation would
  otherwise make the next flush report only `GenerationChanged`. The
  closing `close_notify` flush goes through the same wrapper: its I/O
  errors are best effort and dropped, but a clock fault there fails the
  handshake with the original fault instead of surfacing later as an
  unattributed generation change at install time.
- `api::nts::UdpDeadline` mirrors the helper for `UdpSocket` with a
  `remaining_or_timeout()` accessor that short-circuits to
  `NtsError::Timeout` once the budget is exhausted (rather than
  feeding `Duration::ZERO` into `set_read_timeout`, which is `EINVAL`
  on some platforms). `bind_connected_udp_using` anchors one
  `UdpDeadline` and threads it through DNS resolution and the UDP
  socket-timeout setup so the downstream `socket.send` / `socket.recv`
  in `nts_query` trip no later than the global deadline. The DNS step
  runs only when the KE response carried an NTPv4 Server record;
  without one, RFC 8915 §4.1.7 puts the NTP server at the IP address
  the KE connection reached, and the UDP leg sends there directly.
  After a Server record, addresses in the KE connection's family are
  tried first, because a UDP `connect` sends nothing and cannot tell a
  dead address from a live one.

The receive step is a loop (`SentRequest::receive`). RFC 8915 §5.7
requires a packet that fails the Unique Identifier or authentication
check to be discarded, so such a packet is dropped and the socket is
re-armed with what is left of the deadline. The stamps are taken on every
arrival and only those of the accepted packet are used. When the deadline
passes, the call reports what it discarded rather than a bare timeout: the
first rekey signal if there was one, otherwise the first packet. Two kinds
of rejection do not wait that long:

- **Authenticated rejections** (a Kiss-o'-Death, an unsynchronized reply
  or a wrong origin timestamp, each past the AEAD check) are final.
  Nothing better will follow. An authenticated `NTSN` also evicts the
  session immediately.
- **Unauthenticated rekey signals** (an unauthenticated `NTSN` notice with
  a matching Unique Identifier, or a failed AEAD tag) shorten the wait to
  `REKEY_SIGNAL_GRACE`, 500 ms. An
  observer can forge either, so the genuine reply gets time to arrive. A
  genuine `NTSN` is also unauthenticated and nothing follows it, so
  waiting for the whole deadline would charge every key rotation the
  caller's full timeout. Only the first signal starts the period. On a
  path slower than that, an early forgery still costs the session.
  In December 2026, one of 1,687 NTP round trips from a Pixel 6 and an
  iPhone 13 in the UK took longer (555 ms, over LTE to Japan). They
  covered Wi-Fi and mobile data, and servers in Europe, the Americas
  and Asia, but no congested or satellite link.

Both newtypes anchor on `nts::boottime::BootInstant`, the sleep-aware
counterpart to `std::time::Instant` described in the clock section
below. On platforms where `Instant` stops during sleep, an
`Instant`-anchored budget silently extends by the duration of any
device sleep that interrupts the query — a `timeout_ms` of 5000 that
suspends mid-handshake would resume with most of its budget intact
even though the caller's wall clock had long since passed it. The
same reasoning covers the two other long-lived timestamps on this
path: the `HandshakeSlot` condvar waiter's deadline (which re-reads
the boot clock on each wake, because `Condvar::wait_timeout` is not
guaranteed to count sleep) and the `SeenUidCache` TTL stamps (so replay-cache
entries keep ageing while the device is asleep instead of pinning
memory for suspend-time plus the TTL). Per-phase durations reported in
`NtsDiagnostics` stay on `Instant`. The client-side RTT bracket uses
`AwakeInstant`: `Instant` except on Windows, where unbiased interrupt
time excludes sleep. A boot span more than 50 ms longer than the RTT
rejects the sample; the awake clock never meters the deadline.

`nts::dns` provides the resolver shared by both paths. It offloads
`getaddrinfo` to a detached worker and bounds the wait via
`mpsc::Receiver::recv_timeout`, returning `DnsError::Timeout` once the
remaining budget is exhausted (and preserving lookup-returned
`io::ErrorKind::TimedOut` in the same variant). The lookup is split into a
start and a wait: `resolve_with_global` only admits the lookup and
starts the worker, returning a `PendingLookup`, and the KE and UDP
callers re-read the absolute deadline *after* it returns before calling
`PendingLookup::wait`. A slow worker start (a thread spawn that blocks)
is therefore charged to the same budget instead of being credited back
as a fresh wait, and a budget already spent during startup fails as
`DnsTimeout` without waiting. A global atomic counter caps
in-flight resolver workers; cap exhaustion surfaces as
`DnsError::Saturation` from the resolver entry point (which also
preserves lookup-returned `io::ErrorKind::WouldBlock`) and is
mapped to `NtsError::Timeout` at both KE and UDP call sites. The
detached-worker pattern intentionally leaks the OS thread on timeout
because `getaddrinfo` is not cancellable on any major libc — the cap
bounds the steady-state cost under pathological conditions.

The cap is **configurable per call** via the `dnsConcurrencyCap` FFI
parameter on `ntsQuery` / `ntsWarmCookies`. Passing `0` selects the
built-in default of **4**, sized for mobile (worst case ~512 KB-1 MB
of pthread stack per leaked worker on iOS/Android). Server-side
callers that legitimately need higher fan-out can pass a larger cap
per invocation. Because admission is gated against a single
process-wide counter, every admitted worker counts toward every
caller's threshold. Each call's admission is decided by comparing the
live pool size against that call's own cap, with no awareness of which
caller's workers already occupy the pool. The comparison and the
claim of a slot are one atomic compare-and-swap, retried against the
newly observed count if another caller wins the race, so a refused
call never holds a slot, even for an instant, and counts as one
`refused` only once its refusal is decided. A small-cap caller can
therefore be refused when the pool is filled by a larger-cap caller,
even though it has used none of its own headroom; the reverse cannot
happen, since a small-cap caller's workers are themselves bounded by
the small cap. Saturation in either path returns `NtsError::Timeout`
so callers see a single uniform "would-block / try-later" signal
rather than having to distinguish DNS-pool exhaustion from a true
`getaddrinfo` stall.

The synchronous `ntsDnsPoolStats()` entry point exposes five
process-wide counters from the resolver pool — `inFlight`,
`highWaterMark`, `recovered`, `refused`, and `spawnFailed` — so
operators can distinguish, *outside* the hot-path error contract, the
failure modes that all collapse onto `NtsError::Timeout`. The snapshot
is backed by relaxed-atomic loads (cheap enough to call from a UI poll
loop) and does not reset cumulative counters; windowed measurements
are obtained by snapshotting at `t0` and `t1` and subtracting.
`recovered` climbing alongside a non-zero `inFlight` is the signature
of "libc is timing out internally as expected"; flat `recovered` with
`inFlight == cap` and `refused` climbing is the saturation signature
operators should alert on (the system resolver is wedged and raising
the cap would only push more threads into the same wedge).
`spawnFailed` climbing is the opposite signal and is deliberately
disjoint from `refused`: admission succeeded, so the cap was not the
binding constraint and raising it would make matters worse — the
process is at a thread or memory ceiling. It is also disjoint from
`recovered`, which counts only detached workers that actually ran, so a
spawn that never happened must not inflate the wedge signature above.

Test-side isolation: tests under `rust/src/nts/dns.rs::tests` that
assert on pool counters or expect to acquire a slot construct their
own private `PoolStats::new()` rather than routing through the
process-wide `GLOBAL_POOL_STATS`. Parallel test execution
(`cargo test --lib` without `--test-threads=1`) can saturate the
global pool with genuine concurrent lookups from sibling tests, so
a counter assertion or a slot-acquisition expectation against the
global instance would flake on parallel-execution timing alone.
Per-test pools keep cap-exhaustion, slot-release, and recovery
assertions deterministic without serialising the suite or depending
on a real adversarial nameserver. `zero_budget_surfaces_as_timed_out`
is the deliberate exception: it routes through the production
`resolve_with_global` entry point and therefore the global pool,
but its assertion is on the zero-budget error shape rather than on
pool state, so global-pool saturation has no effect on its outcome.

### Bridge admission gate (Dart side)

The DNS pool bounds resolver threads, but the *whole* blocking call —
DNS wait, TCP connect, TLS handshake, KE record I/O, UDP exchange —
runs on a `flutter_rust_bridge` worker thread from a separate fixed
pool (one thread per logical CPU by default). Each call occupies its
worker until it returns. Cold calls on one client can share a handshake
for the same `host:port` and resolved verification-time policy (see
"Singleflight: collapsing concurrent cold queries" below). Each waiter
still holds a worker, and distinct keys can start separate handshakes.

The public wrapper (`lib/src/api/nts_bridge_gate.dart`) uses a
pure-Dart admission gate in front of all four async entry points.
`bridgeConcurrencyCap` (default `kDefaultBridgeConcurrencyCap = 4`,
per-call overridable like `dnsConcurrencyCap`) bounds how many of the
package's calls occupy bridge workers at once; excess calls queue on
the Dart side holding no worker thread. Admission compares the live
isolate-wide in-flight count against each call's own cap, giving
mixed-cap bursts the same asymmetric semantics as the DNS pool, with
one FIFO refinement: the queue is walked in arrival order on every
release and a waiter is only overtaken by a later arrival whose
larger cap admits it while the waiter's own cap does not.

Only the remainder after the Dart queue crosses the FFI boundary.
Before posting the blocking call to the shared worker pool, Dart
synchronously creates an `NtsWorkerBudget` on the strict boot clock.
The worker checks the original endpoint before session checkout. A
Dart timer can retire a still-queued call on that same clock; an atomic
claim lets only the timer or the worker win. The caller can therefore
receive `TimeoutPhase.bridgeSaturation` before the worker dequeues the
request. The bridge slot is held until that request actually returns.
Expiry in either queue starts no network work and carries no backend.

Every reading the budget takes, at creation, in each timer poll and at
worker admission, joins one sequence kept under a lock, whichever
thread reads. A reading below an earlier one fails the call with
`NtsError.clockFault` at `admission` even when it stays above the
anchor, so a regressed clock cannot lengthen the remainder or start
queued work. A job whose clock generation was retired while it sat in the
queue is refused before any read, so a source fault cannot retire the new
generation on its behalf, and the fault names the generation the call
started under. Either failure retires the call, so the worker cannot
revive it later.

In the Dart queue, `MonotonicClock` schedules one timer for all waiters.
The timer is armed only while the queue is non-empty, for at most 250 ms
at a time, so resuming from sleep does not leave a full timeout still
on the event loop's timer. Scheduling a sweep and deciding expiry are
separate operations:

- Legacy waiters compare their deadline with the sweep's shared
  `MonotonicClock` reading.
- Strict waiters measure from their enqueue reading on their own
  `StrictClockContext`. A failed read is an admission clock fault,
  not a timeout.

The sweep checks expiry and admits waiters in one O(n) pass. After a
slot is granted, the continuation deducts the wait on the same clock
that determined expiry. Less than 1 ms remaining means
`TimeoutPhase.bridgeSaturation`, not a dispatch.

**Disposal and clock failures settle the queue (13.0).**
`NtsBridge.dispose()` fails every parked waiter without dispatching it:
a legacy waiter with a `StateError`, a strict waiter (one given a
`StrictClockContext`) with `NtsError.clockFault` at
`ClockFaultStage.admission`. A legacy waiter whose slot was granted just
before disposal but whose continuation had not yet run is failed the
same way, because the gate keeps an epoch that disposal advances (a
strict waiter's retired context fails its own re-read instead). The raw
`NtsRustLib.dispose()` does not reach the gate.
Disposal never touches the in-flight count: a dispatched call owns its
slot until it returns, and a call made after reinitialization queues
behind it. The gate's own clock can fail too (a timer or release sweep
cannot read it): every parked waiter is then settled instead of left
to hang. A legacy waiter receives the original error, with a
decode-shaped failure (`RangeError`, `UnimplementedError`) converted to
`NtsError.abiMismatch` and a `StateError` passed through; a strict
waiter always receives an admission clock fault, even when its own
context still reads. In 12.x and earlier none of this settled the
queue, so a waiter could hang. Catching only `NtsError` on a legacy
call misses disposal and any unconverted scheduling error.

Gate state is confined to the
calling isolate and every mutation is synchronous between suspension
points, so no locking is involved. Each isolate therefore gates only
its own calls; the FRB worker pool being bounded is shared
process-wide, so a multi-isolate app's combined occupancy is bounded
by the sum of each isolate's cap, not by one cap.

The gate composes with, and does not replace, the DNS pool cap: the
two bounds guard different resources with different lifetimes and
failure modes (Dart-side queueing versus Rust-side fail-fast
refusal). Matching the caps limits demand from one isolate, but other
isolates and detached lookups can still occupy resolver slots. Sharing
a handshake reduces KE lookups for the same key, not the number of
workers or necessarily the NTP-host lookups. For high fan-out, size
both caps together.

## Sleep-aware monotonic clock

Monotonicity alone does not guarantee suspend behaviour. Rust's
`Instant` uses QPC on Windows, which includes sleep, but stops during
suspend on Linux/Android and Apple platforms. A clock that stops
counting while the device is in deep sleep breaks two things a
time-sync package cares about — the `NtsSyncedTime.utcNow` projection
silently falls behind real UTC by however long the device slept, and
an in-flight `getTime` budget stalls rather than expiring.

`rust/src/nts/boottime.rs` closes this with one function,
`boottime_micros()`, reading the suspend-inclusive counterpart on each
platform: `clock_gettime(CLOCK_BOOTTIME)` on Android/Linux (via
`libc`), `mach_continuous_time` scaled by the cached
`mach_timebase_info` on iOS/macOS (via `mach2`; `libc`'s mach time
bindings are deprecated), and `QueryInterruptTimePrecise` on Windows
(via `windows-sys`; 100 ns units, available since Windows 10). A
`cfg`-gated fallback for unsupported targets degrades to
`Instant`-elapsed-since-process-anchor. The same fallback is taken on
a native fault on a supported target, and that decision is latched
process-wide: once `boottime_micros()` has served a fallback value it
serves fallback for the rest of the process even if the source
recovers, so the legacy path crosses epochs at most once (native →
fallback, at the first fault) rather than on every recovery. The
function is therefore infallible by construction — a fault is masked,
not reported — which is why it is documented as best-effort and why
no strict operation reads it. The reading crosses the bridge
as the synchronous `ntsBoottimeMicros()` (`#[frb(sync)]`, `i64` so FRB
maps it to a plain `int` rather than `BigInt`; same rationale as
`ntsDnsPoolStats`).

The Dart-side consumer is `MonotonicClock` (`lib/src/api/clock.dart`),
a small public wrapper exported from `lib/nts.dart`. Construction while
`NtsBridge.state` is `NtsBridgeState.uninitialized` throws a
`StateError` (fail-fast: a production process can never silently
degrade to a suspend-frozen clock). After init, each instance resolves
its source exactly once at construction, switching on that same state:
`NtsBridgeState.native` dispatches directly with no probe and no catch,
so a bridge-dispatch failure propagates — a fault in the native
*source* never reaches this arm, because `ntsBoottimeMicros()` is
infallible by construction and masks it with the latched fallback
described above; `NtsBridgeState.mock` is probed,
and a throw (no boottime stub) permanently selects a `Stopwatch`
fallback. The split is structural, on `api is BaseApiImpl`, not on the
initialization route: a hand-written double supplied to `initMock()` or
to `init()` reads as `mock`, while the *generated* implementation reads
as `native` however it was installed. Locking
the source per instance means the Dart side never re-resolves; it
does not make readings from one instance epoch-safe, because the
native side's latched fallback (above) can move a live `native`
instance from the boot-time epoch to the process-local one exactly
once, at the first native fault, and the raw readings carry no
marker of which side of that switch they are on. A consumer that
needs a source guaranteed not to change under it uses
`StrictClockContext` (`lib/src/api/strict_clock.dart`), which fails
closed instead of degrading. `MonotonicClock.instance` supplies the
`NtsSyncedTime` anchor and projection, the legacy `getTime` budget,
legacy queue metering and scheduling for the shared queue timer. It
does not decide strict queue expiry or meter the strict burst.

Trade-off: statics keyed on process lifetime (the Apple timebase
cache, the resolved Dart singleton) mean a mock-mode process whose
probe threw keeps the fallback for its lifetime. This is deliberate —
re-probing on later reads would switch epochs mid-instance and
corrupt every outstanding anchor difference. The pre-init `StateError`
does not poison the singleton: Dart re-runs a throwing lazy-static
initializer, so the first access after init resolves normally.

### Epoch resets & why there is no boot ID

The only event that resets the native monotonic epoch is a reboot (or
power cycle). On every supported platform, a reboot also unconditionally
terminates the process, destroying every `NtsSyncedTime` anchor with it.
No code path exists where an anchor from boot session N is compared against
a clock reading from boot session N+1 — the failure mode that `trusted_time`
guards against with a persisted `bootId` is therefore unreachable in
`package:nts`.

`trusted_time` needs a boot ID because it persists its sync anchor to disk
and validates it on restore in a later process (possibly after a reboot).
`NtsSyncedTime` has no serialisation surface — the anchor lives only in
process memory — so the hazard does not exist and no boot-session identifier
is needed.

The one latent risk is user-side persistence: a consumer could extract
`utcUnixMicros` and `MonotonicClock.instance.nowMicros()`, persist them, and attempt
to reconstruct a projection after a reboot. The existing dartdoc on
`MonotonicClock` and `NtsSyncedTime` explicitly prohibits this (readings are
not meaningful across reboots; the class must not be reconstructed from
persisted parts). If a future API adds anchor persistence — e.g.
`NtsSyncedTime.toJson` / `restore` for faster cold starts — a boot-session
identifier becomes mandatory at that point; `trusted_time`'s implementation
is the reference (`/proc/sys/kernel/random/boot_id` on Android/Linux,
`kern.bootsessionuuid` sysctl on iOS/macOS, boot-time-derived ID on
Windows).

The strict clock's `SameBootReference` is the first surface that
crosses a process boundary, and it is gated on exactly that
identifier: `exportReference` / `bindReference` require a
`BootScopeProvider` from `kApprovedBootScopeProviders`, which ships
empty, so every native transfer is refused in 10.0. No
`trusted_time`-style source is substituted. iOS no longer exposes
`kern.bootsessionuuid` to apps (iOS 18 and later), so iOS has no
provider planned; `Settings.Global.BOOT_COUNT` on Android is a
candidate that has not been validated. The strict generation is not a
substitute either: it is an in-process invalidation token, and
independent processes on one boot hold unrelated generations.

## Phase attribution and timings

The shared deadline accounts for *when* a budget elapses but not for
*which step inside the call* consumed it. `NtsError::Timeout` and
`NtsTimeSample` close that gap by carrying a per-phase tag on the
failure side and a microsecond-resolution wall-clock breakdown on the
success side, so a caller diagnosing a slow or refused query can
distinguish DNS saturation from a slow record exchange without
inspecting free-form diagnostic strings.

`NtsError::Timeout { phase, trust_backend }` carries an optional trust
backend and a `TimeoutPhase` identifying one of
`DnsSaturation`, `DnsSpawnFailed`, `DnsTimeout`, `Connect`, `Tls`,
`KeRecordIo`, `Ntp`, or `BridgeSaturation`. `BridgeSaturation` is not a
step of the pipeline: the budget ran out in the Dart admission gate or
while waiting in the shared native worker queue, so no network work
started (see "Bridge admission gate"). The three `Dns*` variants intentionally split
the bounded resolver pool's three refusal modes, each with a different
remediation — `DnsSaturation` is the `DnsError::Saturation` path
published by `try_acquire_slot` (cap reached, no worker dispatched; also
preserved for lookup-returned `io::ErrorKind::WouldBlock`) and
points operators at raising `dns_concurrency_cap`; `DnsSpawnFailed` is
the `DnsError::SpawnFailed` slot-granted-but-`thread::Builder::spawn`-refused
path (`EAGAIN` / `ENOMEM`) and points the opposite way, since the cap was
not the binding constraint and raising it would admit more work the process
cannot service — the process is at a thread or memory ceiling; whereas
`DnsTimeout` is the `DnsError::Timeout` / `recv_timeout` shape (worker
dispatched, resolver slow; also preserved for lookup-returned
`io::ErrorKind::TimedOut`) and points operators at lengthening `timeout_ms`
or replacing the recursive resolver.

Because a refused spawn is reported by the OS as either `EAGAIN`
(→ `WouldBlock`, indistinguishable from cap saturation) or `ENOMEM`
(→ `OutOfMemory`, which would otherwise fall through the phase mapping
and reach callers mislabelled as a plain `Network` lookup failure),
the bounded resolver returns typed `DnsError::SpawnFailed` rather than
`DnsError::Saturation`, and `NtsDnsPoolStats.spawnFailed` counts those
occurrences separately from `refused` so the cap-vs-ceiling distinction
is observable without parsing error strings. `Connect`, `Tls`, and
`KeRecordIo` correspond one-for-one
with the three blocking phases inside `perform_handshake` — the
per-address `connect_timeout` loop, the rustls `Stream::write_all` /
`flush` window (which in TLS 1.3 contains the
ClientHello/ServerHello/Finished round-trip), and the chunked record
read loop. `Ntp` is added at the `api/nts.rs` layer for the
AEAD-NTPv4 UDP `send` / `recv` round-trip; the KE pipeline never
reaches it. Mapping to a phase happens at the I/O boundary inside
`nts::ke` (via `dns_error_to_ke`, `connect_error_to_ke`, and
`phase_io_to_ke`) and the `From<KeError> for NtsError` conversion,
so deeper callers do not need to know about the taxonomy.

`PhaseTimings` is the success-side surface, exposed on
`NtsTimeSample::phase_timings` and `NtsWarmCookiesOutcome::phase_timings`.
Four `i64` microsecond fields cover the pre-NTP phases —
`dns_micros`, `connect_micros`, `tls_handshake_micros`,
`ke_record_io_micros`. The UDP send/recv phase has no field of its
own because the existing `NtsTimeSample::round_trip_micros` already
covers it; publishing the same fact twice would be a documentation
hazard, so the doc on `round_trip_micros` calls out that it *is*
the UDP-phase wall-clock cost. `dns_micros` is summed across both
the KE-host lookup (when a handshake runs) and the NTPv4-host
lookup (when the KE response named an NTPv4 server), because callers
diagnosing slow DNS care about the
host-level cost regardless of which leg consumed it. Phases that
did not run in this call are reported as `0` rather than absent —
e.g. on a cache-hit query (no KE handshake), `connect_micros`,
`tls_handshake_micros`, and `ke_record_io_micros` are all zero and
`dns_micros` reflects only the UDP-path lookup, which is also zero
when the session has no Server record.

The four fields sum to the measured network phases before UDP, not
elapsed time before dispatching the packet. A warm-up waiter that uses
another caller's handshake reports zero for all four fields. A query
waiter can still incur its own NTP-host lookup. Neither the phase sum
nor `round_trip_micros` includes waiting for Dart admission, a native
worker or the shared handshake. For end-to-end latency, measure around
the call on the caller's clock.

## RFC 5905 statistics: split between native worker and Dart

The 7.1 clock-filter statistics are computed on the side of the
bridge that owns the raw inputs, so nothing timing-sensitive
crosses the FFI boundary before it is measured.

The per-sample quantities live in the native worker
(`on_wire_statistics` in `rust/src/api/nts.rs`). Immediately after
the UDP `recv` returns, the worker stamps T4 on the system clock
(the same clock that produced T1 at send) and then the wire-level
receipt instant on the boottime clock (`recv_boottime_micros`, same
source as `nts_boottime_micros` by construction — see the
sleep-aware clock section above). It first unfolds each of the four
on-wire timestamps into the one date it can denote in the window from
1970-01-01 through 2106-02-07 06:28:16 UTC (exclusive), so that an
exchange can straddle the 2036 seconds-field rollover on a single
clock; neither the device clock nor the verification policy selects an
era (README, "NTP era and supported dates"). From the unfolded
timestamps it computes the true offset θ = ((T2−T1)+(T3−T4))/2 and the
peer delay δ = (T4−T1)−(T3−T2) with saturating arithmetic, and converts
the server-reported root delay / root dispersion from 16.16 fixed
point to microseconds. All of these ride out on `NtsTimeSample` as
plain `i64` fields; the FFI return, worker-thread handoff, and Dart
event-loop latency happen *after* every measurement is frozen.

The cross-sample quantities live in Dart (`_getTime` in
`lib/src/api/nts.dart`), because only the burst orchestrator sees
all samples. It selects the winning sample by lowest network delay
(δ inside the selection window `(0, roundTripMicros]`, else the
measured round trip; T1 is stamped immediately before the request is
built and sealed, which the send follows, so δ and the round trip share
an anchor and the
window normally admits δ rather than rejecting it on ordinary setup
cost — before 9.2 T1 preceded the bind, so δ ran 1–9% above the round
trip and the fallback was the branch taken on every healthy sample. It
is a selection policy, not an exhaustive diagnosis: the pre-send
overhead δ still carries (the request build and seal, and the socket
write-timeout re-arm, neither blocking on I/O), a clock step, a slew,
or preemption of the
worker between T1 and the send all put δ out of range. Taking the
fallback there excludes the pre-send bias rather than discarding a
clean measurement — by the same arithmetic that made the pre-9.2
ordering a bias, an interval `p` before the send adds `p` to δ and
`p/2` to θ, and the fallback keeps the `p` out of the delay the
compensation halves. The `p/2` stays in θ; nothing selects it away),
computes the
burst RMS jitter ψ from
the
per-sample θ values, derives the worst-case `errorBoundMicros`
via the RFC 5905 root-distance recipe (delay/2 + rootDelay/2 +
rootDispersion + ψ), and applies the `delay / 2` symmetric-path
compensation. The orchestrator also paces the burst (`_BurstPacer`),
because a query waits out its whole timeout when its packet is lost. Each
query gets a limit derived from the handshake's round trip, then from the
fastest exchange so far, and the limit doubles after a timeout until a
sample lands. The limit applies from dispatch, so time spent queued at the
bridge gate counts against the 8-second total but not against the
attempt. The pacer also decides when to stop. A refusal or a failed tag
ends the burst. If another caller has used up the session, a query runs a
handshake; one that the server rejects ends the burst. Handshake-phase
timeouts (`dnsTimeout`, `connect`, `tls`, `keRecordIo`) and `Network`
errors share one suspected-handshake allowance until a sample lands: a
timeout gets one full-budget recovery attempt when it is the first such
failure since the last sample, and any second such failure (timeout or
`Network`, in either order) without a sample in between ends the burst.
The receipt stamp closes the anchor gap: advancing
the compensated UTC by `now − recvBoottimeMicros` (when the stamp
passes an epoch-plausibility window; otherwise the post-`await`
approximation) excludes scheduling latency that the pre-7.1
arithmetic silently absorbed into the offset. Since 13.0 that `now` is
also the reading `NtsSyncedTime` anchors on, instead of a second reading
taken when the constructor runs: in 12.x and earlier a pause between the
two readings was lost from every projection. A directly constructed
`NtsSyncedTime` still anchors in its constructor.

The strict path orders each receipt stamp against two readings of the
caller's `StrictClockContext`: one taken before the query is dispatched
and the first one taken on its return, equality accepted at both ends.
Since 13.0 the upper bound is that first reading. Earlier releases
compared the stamp with a second, later reading, so a stamp ahead of
the return reading was accepted once that later reading caught up. A
stamp outside the bounds is a `StrictClockRegression` at
`ClockFaultStage.attribution` and invalidates the context.

## Session ownership and the `NtsClient` handle

Per-host, policy-scoped session state — the negotiated AEAD keys,
NTPv4 destination, and cookie jar handed back by an NTS-KE handshake —
lives in a `SessionTable` keyed by `SessionKey`
(`(host:port, Option<VerificationTimePolicy>)`). The table is the only
persistent state the bridge maintains; everything else is derived from
it on demand.

Two ways to own a `SessionTable`:

1. **Process-wide default.** The top-level convenience entry points
   (`nts_query` / `nts_warm_cookies` on the Rust side, `ntsQuery` /
   `ntsWarmCookies` on the Dart side) delegate to a singleton
   `NtsClient` initialised lazily via `OnceLock`, whose `SessionTable`
   is shared by every caller in the process. This is the historical
   shape (1.x / 2.x) and remains the recommended default for apps
   with one steady set of NTS servers.
2. **Owned `NtsClient`.** Construct an explicit `NtsClient` (Rust:
   `NtsClient::new()`; Dart: `NtsClient()`) to mint a fresh client
   whose `SessionTable` is empty and shares no state with the default
   client or with any other `NtsClient`. The handle exposes the same
   `query` / `warm_cookies` operations plus `invalidate(spec)`
   (drops every cached session for `spec`'s `host:port` across all
   `VerificationTime` policies, returns `bool`) and `clear()` (drops
   every cached session). Both also detach handshakes already in
   flight (new in 13.0; see "Singleflight: collapsing concurrent cold
   queries" below), so those handshakes cannot refill the cache or
   serve later calls. On the Dart side the handle also exposes
   `dispose()`, which releases the underlying `RustOpaque` — and with
   it the whole `SessionTable` — at a caller-chosen moment instead of
   whenever the GC finalizer notices. It has no Rust-side counterpart:
   Rust drops the `NtsClient` at end of scope already.

Use cases for the per-instance shape:

- Test isolation, so one test's cached sessions cannot bleed into
  another's. Pre-3.1, the only escape was a fresh process.
- Diagnostics tools that want to force a fresh NTS-KE handshake on
  demand (`invalidate(spec)` followed by the next `query` / `warm`
  triggers a re-handshake).
- Apps that want a clear scope-bounded lifetime for cached
  sessions, e.g. discarding the cache between work batches via
  `clear()` rather than waiting for the automatic bounds described
  under "Bounded retention" below to reclaim them.

Internally, the per-client and process-wide-default code paths
share their bodies through internal `*_inner` helpers parameterised
on `&SessionTable`, so a behaviour change to the cache layer
applies to both surfaces without duplication. The `SessionTable`
itself is `pub(crate)` and FRB-ignored — Dart only ever sees
`NtsClient`.

### Bounded retention

Every `SessionTable` — the process-wide default included — is
bounded on two axes:

- **Capacity.** At most `SESSION_TABLE_CAP` (64) entries across all
  `(host:port, verification_time)` keys. Installing a *new* key into a
  full table evicts the least-recently-used entry, ranked by the
  `Session::atime` stamp that each successful exact-policy draw refreshes.
  Re-installing a `(host:port, verification_time)` key already cached
  — the re-handshake that follows cookie exhaustion under the same
  policy — replaces in place and evicts nothing. By default, a caller that
  advances an `AtLeast` floor on every sync against the same host
  allocates a new key per distinct floor; older floor entries remain
  in the shared 64-entry table (preserving delayed waiters and
  generation-matched cookie deposits) until idle expiry, LRU eviction,
  or an explicit `invalidate(spec)` (which clears every policy entry
  for that host).
- **Idle TTL.** An entry without an exact-policy draw within
  `SESSION_TABLE_IDLE_TTL` (24 hours) is dropped. The stamp is a
  `BootInstant`, so idle time keeps accruing while the device is
  suspended rather than freezing for the duration of the sleep.

`prune_sessions` applies both on each install — a full sweep, kept
off the hot path because its LRU pass is a linear scan. The TTL is
additionally checked per-key on the cache-hit path (O(1) lookup on
`SessionKey`, one comparison against the entry looked up). Without that
second check the TTL would not bind the case it exists for: a
process that goes quiet past the TTL and then queries the same host
performs no install, so it would draw from the stale session and
refresh its `atime`, and the entry would never age out. On Android,
the same check retires a session after JNI bootstrap only when
`retire_on_android_platform_init` is set: `PlatformWithFallback` used
bundled roots because JNI was not ready. A non-null `VerificationTime`
selects bundled roots independently of JNI readiness and leaves this
flag clear. Bootstrap does not retire those sessions.

Eviction drops the `Session`, which releases its AEAD keys
(`ZeroizeOnDrop`) and its cookie jar — so this is a
secret-retention bound, not only a memory one. Without it, a
long-lived process that rotates through many `host:port` values
(or derives them from untrusted input) retained key material for
every server it had ever queried until process exit.

`invalidate(spec)` and `clear()` remain the eager controls for
callers that need a session gone at a specific moment rather than
whenever the bounds next require it. Because they also detach
in-flight handshakes, a session such a handshake was about to install
does not reappear a moment later. Dart's `dispose()` is the
coarsest of the three: it releases the table by dropping the handle
that owns it, so the same `ZeroizeOnDrop` teardown runs, but the
client does not survive the call.

## Singleflight: collapsing concurrent cold queries

Each `SessionTable` carries a per-key singleflight registry
(`inflight: Mutex<HashMap<SessionKey, Arc<HandshakeSlot>>>`) alongside
the policy-scoped session map (`map: Mutex<HashMap<SessionKey, Session>>`).
`SessionKey` stores the **resolved whole-second**
`Option<VerificationTimePolicy>` (after truncation for `Exact` /
ceiling rounding for `AtLeast`, matching the whole-second `UnixTime`
granularity TLS verification evaluates). When `SessionTable::checkout`
and `SessionTable::warm_cookies` need a handshake, the registry collapses
concurrent attempts for the same `(host:port, verification_time)` key onto
one in-flight `establish_session` call. Distinct resolved policies never
share a handshake, propagate its failure across slots or overwrite each
other's cache entries. Sub-second inputs that round to the same whole-second
policy share a slot and cache entry.

The role-election loop in `checkout_with_policy_and_android_init` (the
production loop invoked by `checkout`, with `checkout_with` and
`checkout_with_android_init` as test-only wrappers) runs three phases
per iteration:

1. **Cache hit (`map` lock briefly).** Look up the exact `SessionKey`
   (`(host:port, verification_time)`). A hit requires a cookie and a
   session neither expired by the idle TTL nor retired by late Android
   JNI bootstrap. Exact policy matching prevents both weaker-policy reuse
   and higher-floor `NotValidYet` leakage onto lower-floor callers on a
   rolled-back clock. The `map` lock is dropped before any singleflight
   bookkeeping so a slow leader on another key cannot serialise
   unrelated cache hits behind itself.

   For `AtLeast` queries on `NtsClient.withBundledRevalidation`, every
   exact-key draw also requires time left on the original deadline. This
   applies to the initial lookup, a waiter retry and the leader's recheck
   after election, even if no local certificate check ran. An expired
   budget turns the lookup into a miss without spending a cookie or
   refreshing `atime`. On a hit, pop one cookie, refresh `atime` and return.

   Only these opted-in queries can try local verification, at most once
   per query, never on a warm-up. If the requested `AtLeast` entry is
   absent, look for the highest strictly lower **handshake** floor
   with cookies and evidence for the same KE host and port. A KE at F
   can serve F+3 then F+1, each with its own check, but never F−1.
   The bounded scan snapshots only the key, generation and shared public
   chain (complete DER, at most eight certificates and 64 KiB). The
   bundled WebPKI verifier uses the client's crypto provider to check
   that chain and the KE name, not the UDP destination, at
   `max(system_now, rounded_floor)` outside both locks.

   Under the map lock, check the original deadline and strict clock again,
   require the target still absent and the source generation still live
   with its chain retained, and take one cookie if available. Do not
   refresh `atime`, move the entry, copy the pool or cache the verdict.
   Deposits and evictions still follow the original generation. Missing
   or rejected evidence and races fall through to ordinary checkout with
   the remaining budget; clock faults and timeout stop the call. A local
   draw incurs no KE network timings. It proves neither fresh TLS key
   possession nor that the server still presents this chain.

   An opted-in query reserves a generation number as its cutoff before
   checkout. Query and warm-up leaders assign generations under the map
   lock when they install a session, not when the handshake returns.
   Only installation makes the session visible to other queries.

   On an authenticated `KissOfDeath("NTSN")` (immediately), or on a
   failed `Aead` seal/open or a matching unauthenticated `StaleCookie`
   that no genuine reply followed within the grace period, return the
   error without retrying and evict the failed generation regardless of
   its age. On the same client and
   KE endpoint, clear the retained chains of other sessions installed
   before the cutoff. They can still serve their own policies. A
   different session installed after the cutoff retains its chain, even
   if it replaced the failed generation. This holds even when the new
   handshake finished before the cutoff. Checking chain presence again
   under the lock keeps a verification already in progress from drawing
   after revocation.
2. **Leader-or-waiter election (`inflight` lock briefly).** Insert
   a fresh `Arc<HandshakeSlot>` keyed by `SessionKey` to become the
   leader; on a colliding key, clone the existing slot and become a
   waiter. For a waiter waking from a retirable pre-bootstrap slot,
   `elect_or_join` walks and path-compresses the `post_init_successor`
   chain under `inflight` (joining any in-flight successor, adopting an
   already-active slot, or — rechecking Android JNI readiness under
   `inflight` if Phase 1 sampled `false` — reusing a completed genuine
   post-bootstrap outcome while traversing past and flattening any
   completed pre-bootstrap outcomes or `no_attempt_deadline` timeouts so
   delayed waiters from earlier pre-bootstrap rounds share the latest
   post-bootstrap retry; a never-ready process does not reuse a
   completed sibling error and instead attempts its own handshake). The
   `map` and
   `inflight` mutexes are deliberately *not* held simultaneously to
   avoid lock-order discipline.
3. **Lock-free body.** The leader runs `establish_session` (with no
   locks held) — whose TLS-config builder (`build_tls_config_with_policy`)
   records exact uninitialized-Android-JNI provenance on both
   `KeOutcome.fallback_due_to_uninit_android_jni` and
   `KeFailure.due_to_uninit_android_jni` — installs the session under
   `map`, then re-takes `inflight` (via the `LeaderGuard` RAII handle)
   to remove the slot and publish the outcome along with its
   `retire_on_android_platform_init` / `retry_on_android_platform_init`
   / `no_attempt_deadline` flags. Waiters park on the slot's `Condvar`
   bounded by their own per-call wall-clock budget; on wake they loop
   back to phase 1 to try to draw their own cookie (preserving any
   retirable pre-bootstrap slot across phase 1 on every cache miss —
   even if readiness is still `false` during phase 1 — so a subsequent
   `false -> true` bootstrap flip before the next handshake still links
   the attempt onto `post_init_successor`). A post-bootstrap Android
   waiter that wakes
   from a retirable pre-bootstrap outcome — a
   `retire_on_android_platform_init` session under
   `PlatformWithFallback`, or a policy-eligible pre-bootstrap failure
   classified from the typed `KeFailure` before `NtsError` conversion
   (`KeError::TrustBackendUnavailable` under `PlatformOnly`, or an
   `UnknownIssuer` certificate rejection attributed to `WebpkiRoots`
   under `PlatformWithFallback`) — retries within its original
   deadline through `post_init_successor`, so even delayed siblings
   that wake after the retry completes share one post-bootstrap
   outcome instead of launching duplicate handshakes. If a retry
   leader exhausts its own deadline before attempting a handshake
   (`no_attempt_deadline`), eligible waiters with remaining budget —
   including fresh callers that joined the retry-successor slot directly
   via `inflight` with no prior `retry_origin`, using the joined slot's
   retry-successor provenance as their retry origin without broadening
   unrelated non-retry slots — replace that successor rather than
   inheriting the expired caller's timeout. `BundledOnly`, `Custom`, post-bootstrap native-verifier
   failures, and trust-source-independent failures (including
   non-issuer certificate errors such as `Expired` or
   `NotValidForName`) never trigger this retry.

**Cache-only leaders.** The cache miss in phase 1 and the election in
phase 2 are not one atomic step: another leader can install a session,
and even finish and leave the registry, in between. A newly elected
*query* leader therefore rechecks the cache for its own resolved key
before it handshakes, through the same TTL and retirement rules as
phase 1. If a usable session is there it draws a cookie, publishes
`SlotSuccess::CacheHit` (carrying that session's
`retire_on_android_platform_init` flag), and returns cache-hit timings
with no handshake. A forced warm-up never rechecks, since its contract
is a fresh handshake. Waiters on a `CacheHit` slot react to what they
need:

- Query waiters loop back to phase 1 like any other. A retirable
  `CacheHit` keeps the slot as their retry origin exactly as a retirable
  fresh handshake does, so a sibling that resumes after another
  waiter's failed post-bootstrap retry shares that failure instead of
  starting another handshake.
- Warm-up waiters cannot use the cached session, so they retry through
  the slot's `post_init_successor`: the first becomes the leader of one
  forced refresh and the rest join it, whether it is still in flight or
  already complete. No handshake ran on a non-retirable cache-only
  origin, so a completed refresh on its successor is reused without
  waiting for Android readiness. The exclusions above still apply
  (retirable, `pre_android_init` and `no_attempt_deadline` outcomes are
  never shared). So is a completed `Timeout` or `ClockFault`, which
  reflects the leader's own budget or clock reader: a sibling with
  budget left runs its own handshake rather than inheriting it. Later
  hops in a successor chain, and processes where Android bootstrap is
  ready, keep the ordinary readiness rule. A waiter still parked on the
  in-flight refresh receives its result, as with any shared handshake.

Three invariants make the loop converge:

- **Bounded cookie pool.** A successful KE handshake delivers
  `~POOL_SIZE` cookies (typically 8 per RFC 8915 §4.1.6 / §5.7); if `N > POOL_SIZE`
  waiters wake against a freshly installed session, `N - POOL_SIZE`
  fall through to phase 2 and elect a new leader for the next
  handshake. Worst case is `ceil(N / POOL_SIZE)` handshake rounds,
  not infinite.
- **Refuse-to-install-empty.** A handshake that delivers zero
  cookies returns `NtsError::NoCookies` immediately to the leader
  *and* propagates the same error to every waiter — never installs
  a useless session that would force the next round of leaders to
  loop on the same outcome.
- **Per-call deadline.** `CallBudget::admit` preserves the start and
  timeout recorded before worker dispatch for queued calls. Direct Rust
  calls start at entry. Both query and warm-up pass an absolute deadline
  into the session table; joining a handshake never restarts the budget.
  `HandshakeSlot::wait_until` checks the waiter's remaining time on each
  wake **before** accepting a published result. An expired waiter reports
  the leader's last observed phase via `waiter_timeout_phase` (`DnsTimeout`,
  `Connect`, `Tls` or `KeRecordIo`) with no trust backend.

  Since 13.0, completion at or after the caller's deadline is too late.
  A successful late handshake can still populate the cache and serve
  waiters with longer budgets. Its leader reports `KeRecordIo` after
  publishing the result; a late query leader takes no cookie. A UDP
  receipt stamped at or after the deadline reports `Ntp` before parsing.

Things explicitly *not* coalesced:

- **Concurrent calls against different `host:port` keys or different
  `VerificationTime` policies** keep running fully in parallel. The
  singleflight registry keys off `SessionKey` (`(host:port,
  verification_time)`), so distinct hosts and distinct verification-time
  policies each elect their own leader; both `checkout` and
  `warm_cookies` share the same `inflight` key space so concurrent calls
  with the *same* `(host:port, verification_time)` collapse onto one
  handshake.
- **Per-`NtsClient` scoping** is preserved end-to-end. The
  singleflight registry lives on `SessionTable`, not globally, so
  two `NtsClient` instances never share leader-election state with
  each other or with the process-wide default client.

`LeaderGuard` is the RAII safety net: even when the leader's
`establish_session` panics or the leader returns early without an
explicit `complete`, the guard's `Drop` signals waiters with
`NtsError::Internal("singleflight leader aborted before publishing a
result")` so they unpark immediately rather than blocking against a
stale slot until their per-call deadline elapses, and removes the slot
from `inflight` — but only while it is still the slot registered for
the key (see below).

**Invalidation detaches in-flight handshakes.** `invalidate(spec)` and
`clear()` act in a fixed order. First they *detach*: under the
`inflight` lock they mark each matching slot `retired` and drop it from
the registry (every policy for `spec`'s `host:port`, or every slot for
`clear()`). Then they sweep `map`. The two locks are never held
together, and neither call waits on the network. Nothing is cancelled:
the leader of a detached slot keeps running and its own caller still
gets its result, as do warm-up waiters already parked on the slot,
while a query waiter wakes, finds nothing in the shared cache and
elects again. What a detached slot can no longer do is leave anything
behind:

- A caller that arrives after the invalidation does not find the slot,
  so it elects a fresh leader instead of joining the old handshake.
- When the detached leader finishes, it checks `retired` under the
  `map` lock and, if set, finishes against a private one-call table
  rather than the shared one. It therefore neither inserts into, prunes
  nor replaces anything in the shared cache, including a newer session
  installed after the invalidation. If the invalidation lands just
  after that check, its sweep of `map` follows the leader's insert and
  removes it.
- `LeaderGuard` removes its slot from `inflight` only while that slot
  is still the registered one, so a late completion, or a panic during
  unwind, cannot evict a replacement leader that registered after the
  invalidation.

Detaching in-flight handshakes is new in 13.0; earlier releases only
removed cached sessions, so a handshake still in progress could
repopulate the table after the call.

## Trust-anchor diagnostics

TLS chain validation runs against one of four anchor sources, and
the resolution is reported on two axes: per-handshake on the public
DTOs, and process-globally via a snapshot accessor. On failure, a
reported backend identifies the verifier selected; it does not prove
that the certificate was accepted.

The four resolutions (`TrustBackend`):

- **`platform`** — the OS trust store verified the chain (Android's
  Conscrypt-backed `AndroidCertVerifier` on Android;
  `rustls-platform-verifier` on iOS, macOS, Windows, and Linux), which
  can include enterprise roots. To trust a private CA independently of
  OS configuration, use `TrustMode.custom`.
- **`platformWithHybridFallback`** — Android-only. The platform
  verifier ran first and rejected the chain, but the rejection matched
  a curated platform-failure shape (a non-timeout unavailable revocation
  check before the call deadline, or a post-bootstrap JNI availability
  failure; see "Per-chain fallback and Conscrypt revocation on Android"
  below). The `webpki-roots` static bundle was then consulted and
  accepted the chain. The decision is made inside `HybridVerifier`
  (`rust/src/nts/hybrid_verifier.rs`); the curated failure shapes are
  documented at the call site there. Indicates the platform verifier's
  view was rejected and the static bundle was authoritative for this
  chain.
- **`webpkiRoots`** — `TrustMode.bundledOnly` was selected, or under
  `TrustMode.platformWithFallback` either `build_with_native_verifier`
  failed at TLS-config construction time, Android JNI bootstrap had not
  succeeded (12.0.0 — including when `AndroidCertVerifier` was stripped
  by R8 or `AndroidCertVerifier.isAvailable()` reported `AndroidCAStore`
  unavailable), or a non-null `VerificationTime` was supplied on
  Android (13.0.0 — routed to `WebPkiServerVerifier` because Android's
  `checkServerTrusted` checks intermediates and trust anchors against
  the device clock). This backend uses the static bundle, not roots
  installed by the user or an MDM policy.
- **`custom`** — the verifier uses a caller-supplied root bundle
  passed as `customRoots` on the
  `NtsClient` constructor. The anchor set is fully caller-controlled;
  no platform-store or `webpki-roots` consultation occurs.

The four trust-mode policies (`TrustMode`, set at `NtsClient`
construction):

- **`platformWithFallback`** (default) — pre-3.0 behaviour (extended
  in 12.0.0 on Android for missing JNI bootstrap, and in 13.0.0 on
  Android when a non-null `VerificationTime` is supplied). If
  `build_with_native_verifier` fails at TLS-config construction, if
  Android JNI bootstrap has not succeeded, or if a non-null
  `VerificationTime` is supplied on Android (where
  `X509TrustManagerExtensions.checkServerTrusted` ties intermediate and
  root checks to the device clock), fall back silently to the
  `webpki-roots` static bundle and surface the resolution as
  `TrustBackend.webpkiRoots` on the next handshake. Once Android's JNI
  bootstrap later succeeds, cached pre-bootstrap unpinned sessions are
  retired on their next checkout — even when cookies remain — triggering
  a fresh KE handshake that retries platform verification (sessions
  routed to `webpki-roots` because of a non-null `VerificationTime` are
  not retired on JNI init). No new error variant is reachable.
  Appropriate for the broadest connectivity, including corporate/MDM
  networks where the platform store contains privately-installed roots.
  On Android this mode also retries two kinds of per-chain failure; see
  "Per-chain fallback and Conscrypt revocation on Android" below.
  **Security note:** the platform store is also the vector through
  which TLS-inspection appliances present intercepting
  certificates; see the trust-anchor selection guidance below.
- **`platformOnly`** — refuses the silent fallback. If
  `build_with_native_verifier` fails at TLS-config construction, if
  Android JNI bootstrap has not succeeded (12.0.0), or if a non-null
  `VerificationTime` is supplied on Android (13.0.0), the handshake is
  aborted with `NtsError::TrustBackendUnavailable` carrying the
  underlying diagnostic text. Appropriate when
  a pinned corporate CA or MDM-installed root is the load-bearing
  trust anchor and a silent downgrade to the public-CA bundle
  would defeat the deployment intent. `platformOnly` also disables
  Android's per-chain fallback: both retry branches in `HybridVerifier`
  require `KeTrustMode::PlatformWithFallback`. A platform rejection
  therefore stays a rejection. This mode still trusts TLS-inspection
  CAs accepted by the platform.
- **`bundledOnly`** — bypasses the platform store entirely. TLS
  chain validation runs exclusively against the `webpki-roots`
  static bundle compiled into the library. No platform-store
  consultation and no silent fallback. Because the anchor set is
  fixed at library build time and does not include any CA an MDM
  profile or policy may have installed, a TLS-inspection appliance
  cannot present a certificate this client will accept. Use this
  mode when end-to-end NTS-KE integrity against middlebox
  inspection is a hard requirement. The trade-off is that
  `bundledOnly` will reject certificates from private or enterprise
  CAs; use `custom` for those deployments.
- **`custom`** — validates exclusively against a caller-supplied
  root bundle (PEM or DER bytes passed as `customRoots` on the
  `NtsClient` constructor). No platform-store or bundled-roots
  consultation. Appropriate for on-premise or private-CA
  deployments. Like `bundledOnly`, the anchor set is fully
  caller-controlled, so a TLS-inspection appliance without the
  matching private key cannot intercept the exchange.

**Per-chain fallback and Conscrypt revocation on Android.** On Android,
`PlatformInit.nativeInit` eagerly resolves
`com.nllewellyn.nts.AndroidCertVerifier` and calls `isAvailable()` to
confirm `AndroidCAStore` and `X509TrustManagerExtensions` can initialize
at bootstrap; if either fails, bootstrap returns `false` and the
build-time `TrustMode` path handles it (`TrustBackend.webpkiRoots` under
`platformWithFallback`, `NtsError.trustBackendUnavailable` under
`platformOnly`).

Per handshake, `AndroidPlatformVerifier` (`rust/src/android_init.rs`)
checks DER framing and hostname/SAN matching in Rust
(`rustls::client::verify_server_name`) before invoking
`AndroidCertVerifier` + `RevocationCheck` (Kotlin) over JNI.
`AndroidCertVerifier` anchors one suspend-inclusive deadline at entry
(`SystemClock.elapsedRealtime`, matching Rust's `Deadline` across deep
sleep), delegates chain building and trust-anchor validation to
Conscrypt's `X509TrustManagerExtensions.checkServerTrusted` initialized
directly with `AndroidCAStore` (honouring all system and user/MDM roots
in `AndroidCAStore`, matching upstream `rustls-platform-verifier`;
`android:networkSecurityConfig` cleartext rules govern `HttpURLConnection`
CRL/OCSP fetches, while `<trust-anchors>` overrides in
`networkSecurityConfig` are not applied to `AndroidCertVerifier`),
enforces leaf validity, `id-kp-serverAuth` EKU, and `digitalSignature`
KeyUsage (when present), and checks revocation against the same
remaining deadline without calling OpenJDK's `CertPathValidator` CRL
path (which routes every CRL through `X509Factory.intern(X509CRL)`
under a process-wide static synchronized lock and expands
multi-megabyte CRLs into hundreds of megabytes of Java heap):

- **Positively identified user/MDM roots without a stapled OCSP
  response** (`isUserAddedCertificate` or `user:` keystore alias) skip
  revocation checks. System anchors and any unclassified anchor
  conservatively check revocation (fail closed).
- **Stapled OCSP responses** are verified via Android's
  `PKIXRevocationChecker` / `CertPathValidator` with `NO_FALLBACK` on a
  single-leaf `CertPath` (no `SOFT_FAIL`, no network I/O, no CRL
  fallback; `ONLY_END_ENTITY` is omitted so CA-flagged TLS leaves are
  checked too). Any revoked, stale, mismatched, `UNKNOWN`, or invalid
  staple returns `CertificateError::Revoked` and is final
  (`NtsError.keProtocol` in both trust modes).
- **Unstapled leaves with HTTP(S) CRL distribution points** download
  CRLs over `HttpURLConnection` bounded by the shared suspend-inclusive
  deadline (from `ke.rs::DeadlineTransport` via `DeadlineBudget`),
  capped at 16 MiB (with a 64 KiB initial buffer cap), with bounded
  redirects, per-URL singleflight, and a bounded in-memory LRU cache
  (16 entries / 24 MiB, 5-minute TTL on `SystemClock.elapsedRealtime`
  capped by `nextUpdate`). CRLs are parsed via Conscrypt's
  `OpenSSLX509CRL` (`CertificateFactory.getInstance("X.509").generateCRL`)
  and validated per RFC 5280 §6.3.3 (issuer DN, `cRLSign` key usage,
  weak-algorithm and RSASSA-PSS hash/MGF1 parameter validation,
  cryptographic signature verification, `nextUpdate` enforcement with a
  15-minute `thisUpdate` clock-skew tolerance, critical-extension
  enforcement, and `IssuingDistributionPoint` matching to prevent
  partition-substitution attacks). If CRL retrieval or validation fails
  before the deadline and the leaf also names an HTTP(S) OCSP
  responder, live OCSP is tried with the remaining budget before
  reporting unavailable.
- **Unstapled leaves with HTTP(S) OCSP responders** (either OCSP-only
  leaves or CRL-to-OCSP fallback) issue cancellable, deadline-bounded
  RFC 6960 §4.1.1 HTTP `POST` requests (SHA-1 `CertID`, no OCSP nonce)
  on a dedicated OCSP worker pool (isolated from the CRL pool so OCSP
  stalls cannot starve CRL checks) and verify the returned DER bytes via
  zero-network `PKIXRevocationChecker` (`NO_FALLBACK`, no `SOFT_FAIL`,
  single-leaf `CertPath`, using the platform `CertPathValidator`'s
  built-in clock-skew handling). Only `BasicReason.REVOKED` is final
  (`CertificateError::Revoked`); unreachable responders and stale,
  `UNKNOWN`, or invalid live responses yield
  `RevocationUnavailableError` (matching invalid/expired CRLs).
- **System-rooted or unclassified-anchor leaves with neither an HTTP(S)
  CRL distribution point nor an HTTP(S) OCSP responder** (endpoint-less
  certificates) return `RevocationUnavailableError` (rejected as
  `NtsError.keProtocol` under `platformOnly`; retried against
  `webpki-roots` under `platformWithFallback`).

The JNI boundary returns explicit status codes so `HybridVerifier` does
not have to guess from an opaque `Revoked` error:

- **Confirmed revocation** (`CertificateError::Revoked`) is always final
  (`NtsError.keProtocol`) in both `platformWithFallback` and
  `platformOnly`.
- **Deadline expiry** (`VerifierTimedOut`) is always final in both modes
  and surfaces as `NtsError.timeout(phase: TimeoutPhase.tls)` — the
  platform certificate check can no longer outlast the caller's timeout.
- **Unavailable revocation before the deadline**
  (`RevocationUnavailableError`, e.g. cleartext HTTP blocked by a host
  app's `android:networkSecurityConfig`, HTTP 4xx/5xx, CRL over 16 MiB,
  invalid/expired CRL, unreachable or stale/invalid live OCSP response,
  or an endpoint-less system-rooted/unclassified leaf) propagates
  verbatim as `NtsError.keProtocol` under `platformOnly`, and under
  `platformWithFallback` retries against `webpki-roots` (reporting
  `TrustBackend.platformWithHybridFallback` and logging at `WARN`).
  Post-bootstrap JNI availability/linkage failures (excluding Java
  exceptions thrown inside the verifier, which fail closed) use the same
  `TrustMode`-gated fallback.

An attacker who can immediately break CRL and OCSP downloads (without
causing a timeout) can still cause `platformWithFallback` to fall back
to `webpki-roots`, which does not check revocation; `platformOnly`
closes that gap.

**Revocation behaviour on non-Android platforms.** On iOS, macOS,
Windows, and Linux, both `platformWithFallback` and `platformOnly`
delegate certificate verification to `rustls-platform-verifier`
(verified against `0.7.1` in `rust/Cargo.lock`). `platformOnly` prevents
construction-time fallback to `webpki-roots`, but it does not tighten OS
revocation policy on these platforms:

- **iOS and macOS (`apple.rs`):** builds a `SecTrust` evaluation with
  `SecPolicyCreateSSL` (`SslProtocolSide::SERVER`) only, passes any
  stapled OCSP response via `SecTrustSetOCSPResponse`, calls
  `SecTrustEvaluateWithError`, and maps `errSecCertificateRevoked` to
  `CertificateError::Revoked`. It does **not** attach a
  `SecPolicyCreateRevocation` policy (such as
  `kSecRevocationRequirePositiveResponse`). Revocation therefore follows
  Apple's default SSL policy (stapled OCSP when present plus OS-managed
  revocation data/heuristics) and does **not** guarantee rejecting
  revoked certificates — on iOS, `platformOnly` was observed accepting a
  revoked public CA demo certificate that Android rejected.
- **Windows (`windows.rs`):** attaches any stapled OCSP response via
  `CERT_OCSP_RESPONSE_PROP_ID`, calls `CertGetCertificateChain` with
  `CERT_CHAIN_REVOCATION_CHECK_END_CERT |
  CERT_CHAIN_REVOCATION_ACCUMULATIVE_TIMEOUT |
  CERT_CHAIN_CACHE_END_CERT` (end-entity certificate only, not
  intermediates, with a 10 s `dwUrlRetrievalTimeout` that is not
  bounded by the caller's NTS `timeout`), and calls
  `CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, ...)` with
  `CERT_CHAIN_POLICY_IGNORE_ALL_REV_UNKNOWN_FLAGS`. A confirmed
  end-entity revocation (`CRYPT_E_REVOKED`) maps to
  `CertificateError::Revoked` and fails the handshake in both modes, but
  unreachable, offline, or unknown revocation status soft-fails and
  accepts the chain in **both** `platformWithFallback` and
  `platformOnly`.
- **Linux (`others.rs`):** loads OS trust anchors via
  `rustls-native-certs` into `rustls`'s `WebPkiServerVerifier` without
  supplying CRLs (`with_crls` is never called); `WebPkiServerVerifier`
  does not validate stapled or live OCSP responses. Neither
  `platformWithFallback` nor `platformOnly` performs any revocation
  checking on Linux.

Paths that never ask the platform do not check revocation on any
platform: `bundledOnly`, `custom`, and the `webpkiRoots` /
`platformWithHybridFallback` fallbacks listed above.

**Trust-anchor selection guidance:** prefer `platformWithFallback`
for general-purpose use; switch to `bundledOnly` when the threat
model requires protection against TLS-inspection middleboxes; use
`custom` when the NTS server presents a certificate from a private
CA that is not in `webpki-roots`.

Per-handshake reporting:

- `NtsTimeSample.trustBackend` and `NtsWarmCookiesOutcome.trustBackend`
  carry the resolution that authenticated this handshake's chain.
- On the cached-session fast path the field reflects the
  *original* handshake's resolution (cached on the underlying
  `Session`), so callers always see a concrete per-query
  attribution rather than a placeholder for cached queries.
  `nts_warm_cookies` always runs a fresh handshake, so its
  outcome's value is always the just-completed resolution.

Process-global snapshot (`nts_trust_status() -> NtsTrustStatus`):

- `defaultClientBackend` — the resolved session trust backend the
  *default singleton* `NtsClient` most recently recorded on a
  completed session checkout (session acquisition before the UDP NTP
  exchange, including cache hits) or warm-cookies result (including
  singleflight waiters). `null` until that client completes its first
  session checkout or warm-cookies result. Because checkout finishes
  before NTP, a query that later fails in NTP still updates this
  marker (and the matching counter below), and default-singleton
  `ntsGetTime` / `ntsGetTimeStrict` calls can contribute multiple
  events via their warm + burst sequence. Caller-minted `NtsClient`
  instances are intentionally not reflected here; the snapshot is for
  callers using the top-level convenience functions.
- `defaultBackendPlatformCount`, `defaultBackendHybridCount`,
  `defaultBackendWebpkiCount`, `defaultBackendCustomCount` — four
  cumulative per-backend counters of recorded default-singleton
  backend events incremented in lock-step with `defaultClientBackend`
  on every completed session checkout (before NTP, including cache
  hits) and warm-cookies result (including waiters), and not
  incremented on failed KE attempts. These count recorded backend
  events, not successful queries or total calls. Per-counter monotonic
  across consecutive snapshots.
- `androidPlatformInitSucceeded` — `true` once
  `Java_com_nllewellyn_nts_PlatformInit_nativeInit` has been
  invoked at least once and reported success. Loading `libnts_rust.so`
  alone is not enough: the JVM can still throw `UnsatisfiedLinkError`
  on the first call to `nativeInit`. `PlatformInit.init` catches that
  error at either step and leaves its success flag unset, so a later
  engine attachment can retry. `false` on every other platform (no JNI
  bootstrap step exists). A `false` value
  on Android means the platform verifier is unavailable:
  `TrustMode.platformWithFallback` falls back to the static bundle,
  `TrustMode.platformOnly` fails with
  `NtsError.trustBackendUnavailable`, and `TrustMode.bundledOnly` /
  `TrustMode.custom` are unaffected.
- `androidHybridFallbackCount` — cumulative count of TLS chains
  the Android `HybridVerifier` has accepted via the `webpki-roots`
  fallback path since process start. Always zero on non-Android
  platforms. Non-zero on Android indicates at least one chain
  arrived whose only platform-side failure was a curated
  fallback-eligible shape.

State tracking lives in `rust/src/nts/trust_state.rs`. Diagnostic
counters use `Relaxed` atomics, while `android_platform_init_succeeded`
uses `Release` on store and `Acquire` on the Android TLS-config gate so
`build_tls_config_android_with` establishes a happens-before edge with
`PlatformInit.nativeInit` (which populates the `AndroidCertVerifier` JNI
bridge). The snapshot itself
is intended for human / dashboard consumption, not for cross-thread
synchronisation; reads are wait-free.

## Public API stability layer

`lib/nts.dart` is the package's stable public contract. It is a thin,
hand-written file that re-exports a wrapper layer in
`lib/src/api/nts.dart` plus the bridge lifecycle (`NtsBridge`, and the
raw generated `NtsRustLib` beneath it). The underlying FRB-generated
bindings in `lib/src/ffi/` are an internal implementation detail.

The wrapper has three jobs:

1. **Function signatures** — `flutter_rust_bridge` v2 codegen emits
   every Rust `pub fn` argument as a `required` named parameter on
   the Dart side, with no support for optional / defaulted
   parameters. Without an intermediate layer, every internal
   Rust-side signature change — even a strict superset like adding a
   new optional knob — would propagate as a source-level break for
   every consumer (see the 1.2.0 release notes for the concrete
   `dnsConcurrencyCap` episode that motivated the refactor). The
   wrapper exposes idiomatic Dart signatures with named optional
   parameters and defaults (`kDefaultTimeout`,
   `kDefaultDnsConcurrencyCap`); future Rust-side additions land as
   new optional arguments with package defaults that preserve
   pre-existing behaviour. Since 5.2 the wrapper also owns the
   time-type translation: the public surface takes `Duration`
   (`timeout`) and the sealed `VerificationTime` policy
   (`VerificationTime.exact(DateTime)` /
   `VerificationTime.atLeast(DateTime)`) and converts to the
   FFI's millisecond integers at the dispatch boundary, ceiling both
   `timeout` (so a live sub-millisecond remainder never rounds down to
   a dead budget) and `VerificationTime.atLeast` (so the floor is never
   weakened below the caller's instant). The `int` twins (`timeoutMs`,
   `verificationTimeMs`, `kDefaultTimeoutMs`) were `@Deprecated`
   through the 5.x–7.x lines and removed in 8.0.0; the bare `DateTime?`
   parameter was replaced by `VerificationTime?` in 13.0.0.
2. **DTOs** — `lib/src/api/models.dart` hand-writes the public DTOs
   (`NtsServerSpec`, `NtsTimeSample`, `NtsWarmCookiesOutcome`,
   `NtsDnsPoolStats`, `NtsTrustStatus`, `PhaseTimings`) with plain
   Dart `int` fields instead of FRB's `PlatformInt64` wrapper. The
   wrapper converts from the FFI shapes at the call boundary. A
   Rust-side struct field rename or reorder no longer becomes a Dart
   source break for downstream callers; it surfaces as a compile
   error in the conversion layer instead.

   The cumulative counters on `NtsDnsPoolStats` and `NtsTrustStatus`
   are declared `i64` on the Rust side of the bridge, rather than
   matching their backing `AtomicU64`, purely so FRB binds them as
   `PlatformInt64` rather than `BigInt` — same rationale as
   `ntsBoottimeMicros`. That projection is range-narrowing, so
   `counter_to_i64` saturates at `i64::MAX` instead of wrapping,
   preserving the non-decreasing sequence the snapshots promise. The
   clamp needs 2^63 events to reach and is unreachable in practice.
3. **Errors** — `lib/src/api/errors.dart` hand-writes `NtsError` as a
   Dart 3 `sealed class implements Exception` with eleven final
   variant subclasses (including `NtsErrorClockFault`)
   and the `TimeoutPhase` enum. The wrapper catches the FFI-side
   `NtsError` and rethrows the public twin via an exhaustive
   conversion `switch`, so the FFI's freezed-generated shape is
   contained at the boundary. `NtsErrorAbiMismatch` is the one
   variant with no FFI-side counterpart: it is synthesised by the
   wrapper when the generated codec cannot decode what the native
   library returned, which signals that the library and these
   bindings were built from different Rust sources. The pre-3.0
   underscore-prefixed
   variant names (`NtsError_InvalidSpec`, …) survived as
   `@Deprecated` typedef aliases through the 3.x–5.x lines and were
   removed, together with the `@Deprecated` `field0` getter aliases,
   in 6.0.0.

The wrapper's default constants (`kDefaultTimeout`,
`kDefaultDnsConcurrencyCap`) are pinned against their Rust
counterparts (`DEFAULT_TIMEOUT_MS` in `rust/src/api/nts.rs`,
`DEFAULT_MAX_INFLIGHT_DNS_LOOKUPS` in `rust/src/nts/dns.rs`) by
paired tests: `defaults_match_dart_wrapper_constants` in
`rust/src/api/nts/tests.rs` asserts the Rust literals, and
`'exported defaults expose the actual numeric values'` in
`test/api_smoke_test.dart` asserts the Dart literals. Either side
shifting silently — a Rust bump that forgets the Dart wrapper, or
a Dart-side type or literal change — fails one of the paired
assertions before the drift can reach a release. Both sites carry
cross-references in their doc comments so a future maintainer who
trips one assertion has a direct pointer to the other.

The deprecation policy for future Rust-side removals is symmetric:
when an underlying Rust parameter or field is dropped, its public
Dart counterpart survives in the wrapper as a deprecated no-op for
at least one minor release before being removed at the next major
bump. This gives consumers a window to migrate without a breaking
change.

The split between `lib/src/api/` (hand-written, stable) and
`lib/src/ffi/` (generated, regenerable) also pins the contract for
contributors: Rust signature changes that don't surface in
`lib/src/api/` are by definition non-public and free to land at any
release type.

## Repository layout

| Path | Role |
|------|------|
| `lib/nts.dart` | Public Dart API; explicit re-export of the stability-layer wrapper plus `NtsBridge` and `NtsRustLib`. |
| `lib/src/api/bridge.dart` | Hand-written bridge lifecycle: `NtsBridge.ensureInitialized()` (idempotent, concurrency-safe), the `NtsBridgeState` predicate, and a safe `dispose()`. Keeps FRB's `@internal` entrypoint members out of consumer code. |
| `lib/src/api/nts.dart` | Hand-written wrapper functions plus the FFI↔public conversion layer. Carries the consumer-facing dartdoc on the entry points. |
| `lib/src/api/models.dart` | Hand-written public DTOs (`NtsServerSpec`, `NtsTimeSample`, `NtsWarmCookiesOutcome`, `NtsDnsPoolStats`, `PhaseTimings`). |
| `lib/src/api/errors.dart` | Hand-written public `NtsError` sealed class plus `TimeoutPhase`. |
| `lib/src/ffi/` | Generated `flutter_rust_bridge` bindings — do not edit by hand. Internal implementation detail. |
| `rust/src/api/` | Rust entry points exposed through FRB (`nts.rs`, `simple.rs`). |
| `rust/src/nts/` | Protocol implementation (records, KE driver, AEAD, NTP, cookies, bounded DNS). |
| `hook/build.dart` | Native Assets build hook; invokes `cargo build` for the active target. |
| `tool/check_bindings.dart` | Canonical entry point for regenerating the bindings (codegen + post-codegen patches), and the CI drift check over the result. |
| `example/` | Showcase apps (Flutter GUI + Dart CLI) and `example/main.dart`. |

See [DEVELOPMENT.md](DEVELOPMENT.md) for the toolchain, codegen, and
verbose-logging workflows.
