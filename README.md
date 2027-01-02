# nts

[![CI](https://github.com/nick-llewellyn/nts/actions/workflows/ci.yml/badge.svg)](https://github.com/nick-llewellyn/nts/actions/workflows/ci.yml)
[![Fuzzing Status](https://github.com/nick-llewellyn/nts/actions/workflows/fuzz.yml/badge.svg)](https://github.com/nick-llewellyn/nts/actions/workflows/fuzz.yml)
[![CodeQL](https://github.com/nick-llewellyn/nts/actions/workflows/codeql.yml/badge.svg)](https://github.com/nick-llewellyn/nts/actions/workflows/codeql.yml)
[![Cargo Audit](https://github.com/nick-llewellyn/nts/actions/workflows/audit.yml/badge.svg)](https://github.com/nick-llewellyn/nts/actions/workflows/audit.yml)
[![Dependabot](https://img.shields.io/badge/dependabot-enabled-blue.svg?logo=dependabot&logoColor=white)](https://github.com/nick-llewellyn/nts/network/updates)
[![codecov](https://codecov.io/gh/nick-llewellyn/nts/graph/badge.svg)](https://codecov.io/gh/nick-llewellyn/nts)
[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=nick-llewellyn_nts&metric=alert_status)](https://sonarcloud.io/dashboard?id=nick-llewellyn_nts)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/nick-llewellyn/nts/badge)](https://scorecard.dev/viewer/?uri=github.com/nick-llewellyn/nts)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/13137/badge)](https://www.bestpractices.dev/projects/13137)
[![Pub Version](https://img.shields.io/pub/v/nts.svg)](https://pub.dev/packages/nts)
[![MIT License](https://img.shields.io/badge/license-MIT-purple.svg)](https://opensource.org/licenses/MIT)

---

Tamper-proof, post-quantum-ready time synchronization for Dart and Flutter.

## Why NTS?

Most apps trust whatever time their device reports, and that time
ultimately comes from plain NTP — an unauthenticated protocol that any
attacker on the network path can forge or replay. Shifting a client's
clock breaks anything anchored to it: TLS certificate validity, JWT
expiry, TOTP codes, OAuth refresh windows, license checks, audit logs.

[Network Time Security (NTS)](https://datatracker.ietf.org/doc/html/rfc8915)
fixes this by authenticating the time server with TLS and
cryptographically signing every time response. A forged or modified
reply is rejected; a hijacked NTP server is detected. The result is a
clock you can trust as much as you trust the operator's TLS
certificate, rather than as much as you trust the network between you
and an anonymous UDP listener.

This package gives Dart and Flutter apps a single async call
(`ntsGetTime`) that returns an authenticated, sleep-aware
monotonic-anchored UTC clock, with the protocol details delegated to a bundled native
implementation. Lower-level primitives remain available for callers
who need manual control. See [ARCHITECTURE.md][architecture] for
the underlying RFC 8915 layering and cryptographic specifics.

## Post-quantum ready by default

`nts` ships with hybrid post-quantum NTS-KE and 256-bit NTPv4
authentication enabled out of the box — with full RFC 8915 fallback to
classical servers and an opt-in strict policy for regulated deployments:

- **Hybrid ML-KEM TLS 1.3 key exchange (`X25519MLKEM768`):** offered
  first on every NTS-KE handshake (`rustls` + `aws-lc-rs`) to protect
  exported NTPv4 AEAD keys against harvest-now-decrypt-later attacks,
  with classical fallback when the peer does not yet support ML-KEM.
- **Post-quantum signature verification (`ML-DSA-{44,65,87}`):**
  advertised for TLS 1.3 `CertificateVerify` and `rustls-webpki`
  certificate-chain validation (`bundledOnly`, `custom`, and Linux
  platform modes; OS-dependent on Android, Apple, and Windows platform
  modes).
- **256-bit AEAD preference (`[17, 31, 15, 30]`):** offers
  `AEAD_AES_SIV_CMAC_512` and `AEAD_AES_256_GCM_SIV` ahead of the
  AES-128 baseline for ~128-bit Grover key-search margin.
- **Opt-in fail-closed strict policy (`CryptoPolicy.strictPostQuantum`):**
  restricts NTS-KE to ML-KEM key exchange, 256-bit TLS 1.3 cipher
  suites, and 256-bit NTS AEADs (`[17, 31]`) with zero classical
  key-exchange fallback.
- **Wire-level negotiation telemetry:** check `tlsKeyExchangeGroup` on a
  query, warm-up or synchronized time result to see whether the session
  used post-quantum key exchange or classical fallback.

See [Post-quantum cryptography](#post-quantum-cryptography) below for
configuration examples, exact algorithm lists, and platform-verifier
caveats.

## Getting Started

### Prerequisites

- **Flutter ≥ 3.47.0** (Dart ≥ 3.13). The package depends on the
  Flutter SDK and ships a Flutter plugin module on Android, so it
  must be consumed from a Flutter app — `dart pub add nts` from a
  pure-Dart project will not resolve.
- **`rustup` on your `PATH`.** The protocol core ships as Rust
  source and is compiled on your machine by the package's Native
  Assets build hook (`hook/build.dart`). On every supported SDK
  (build hooks are stable from Dart 3.10 / Flutter 3.38) the hook
  runs on `flutter run`, `flutter build`, `flutter test` and
  `dart run` in any project that depends on this package. It reads
  `rust/rust-toolchain.toml` via rustup, which automatically
  installs the pinned toolchain (currently Rust 1.100.1) and the
  cross-compile target for the platform being built. In a Flutter
  app no manual `cargo` invocation, dylib copying, or build
  configuration is needed — but without rustup installed each of
  those commands fails at the hook step, including test runs that
  never load the native library. Outside a Flutter app the compiled
  library is not loaded for you; see
  [Non-Flutter Dart callers](#non-flutter-dart-callers-must-pass-externallibrary-explicitly).

  New to Rust? Installing rustup is a one-time step; see the
  [official install page](https://rustup.rs/) (or the longer-form
  [rust-lang.org guide](https://www.rust-lang.org/tools/install)):

  - **macOS / Linux:** run the `curl … | sh` one-liner from
    [rustup.rs](https://rustup.rs/), or `brew install rustup` on
    Homebrew.
  - **Windows:** download and run `rustup-init.exe` from
    [rustup.rs](https://rustup.rs/). It will prompt you to install
    the Visual Studio C++ Build Tools if they are missing —
    accept, as the MSVC linker is required to build the crate.

  Restart your terminal (or IDE) afterwards so the updated `PATH`
  is picked up, and verify with `rustup --version`.

  The same mechanism covers toolchain *upgrades*: when a release of
  this package bumps the pin in `rust/rust-toolchain.toml`, the next
  command that runs the hook auto-downloads the new version —
  no `rustup update` or other manual step is needed. The superseded
  toolchain stays on disk; reclaim the space with
  `rustup toolchain uninstall <old-version>` if you like.
- **Android NDK r28 or newer** in your Android SDK, on Android only.
  Android 15+ requires 64-bit native libraries to be 16 KB page
  aligned, and the NDK clang driver only defaults to that from r28 —
  r27 and earlier produce a 4 KB-aligned `libnts_rust.so` that Google
  Play rejects. Nothing to do on a current setup, since every Flutter
  this package supports installs an r28 NDK; if the newest NDK in your
  SDK is older, the build hook fails with a message naming the
  revision it found. Note that this is the NDK *installed in the SDK*,
  not the `ndkVersion` your app's Gradle script pins — the Native
  Assets build resolves its toolchain from the SDK independently, so
  raising or lowering `ndkVersion` does not change which NDK compiles
  the Rust library.
- **Native C toolchain (for `aws-lc-sys`).** The Rust TLS stack uses
  `rustls` backed by `aws-lc-rs`, which compiles AWS-LC's C and
  assembly primitives from source via `aws-lc-sys`'s `cc` builder with
  universal pregenerated bindings. `cmake`, `bindgen`, and `nasm` are
  **not** required on standard targets — each platform uses the C
  compiler Flutter already expects, with one Windows ARM64 addition:

  | Target platform | Required native C toolchain | `cmake` / `nasm` needed? |
  |-----------------|-----------------------------|--------------------------|
  | **macOS** (`aarch64` / `x86_64`) | Xcode or Xcode Command Line Tools (`clang`) | No (`cc` builder + universal bindings) |
  | **iOS** (`aarch64` device / simulator, `x86_64` simulator) | Xcode with the iOS SDK (`clang`; Command Line Tools alone do not include iOS SDKs) | No (`cc` builder + universal bindings) |
  | **Android** (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`) | Android NDK r28+ (`clang`, already required above) | No (`cc` builder + universal bindings) |
  | **Linux** (`x86_64`, `aarch64`) | C compiler (`gcc` or `clang`, e.g. `build-essential`) | No (`cc` builder + universal bindings) |
  | **Windows x86_64** (`x86_64-pc-windows-msvc`) | Visual Studio C++ Build Tools (MSVC) | No (`rustls/aws_lc_rs` enables `prebuilt-nasm`; install `nasm` on `PATH` to assemble from source instead — setting `AWS_LC_SYS_PREBUILT_NASM=0` disables prebuilt objects and requires `nasm` to be installed) |
  | **Windows ARM64** (`aarch64-pc-windows-msvc`) | Visual Studio C++ Build Tools **plus** C++ Clang Compiler for Windows (`clang-cl`) | No `cmake`/`nasm`, but `clang-cl` is required by `aws-lc-sys` on ARM64 Windows (per upstream `aws-lc-sys` guidance; not yet CI-verified in this repository) |

  Custom/non-standard targets or opting into
  `AWS_LC_SYS_CMAKE_BUILDER=1` require `cmake` (and `libclang` if
  regenerating bindings via `bindgen`).

### Install

```bash
flutter pub add nts
```

### Platform support

Supported on **Android, iOS, macOS, Linux, and Windows**. On every
platform, integration is `flutter pub add nts` plus one
`await NtsBridge.ensureInitialized()` during application startup
before the first `ntsGetTime` / `ntsQuery` / `ntsWarmCookies` call — no
per-platform bootstrap code. See "Initialization has two layers"
below for the rationale.

On Android the native bootstrap is automatic via the bundled
`NtsPlugin` on the default Flutter/Gradle setup. The `:nts` plugin
module declares no external Gradle dependencies and no project-level
repositories, so it requires no custom Maven entry and works offline
once standard Flutter/Android dependencies are cached. Stock Flutter
builds still fail under `RepositoriesMode.FAIL_ON_PROJECT_REPOS`
because the Flutter Gradle Plugin itself declares a project-level
engine repository (even though `:nts` supports that mode). Under
`RepositoriesMode.PREFER_SETTINGS`, Gradle ignores Flutter's
project-level declaration, so `settings.gradle.kts` must declare
`google()`, `mavenCentral()`, and the Flutter engine repository
(`https://storage.googleapis.com/download.flutter.io` or a mirror); no
repository entry is needed for `:nts`.

The plugin's manifest is merged into your app's. It sets
`android:networkSecurityConfig="@xml/network_security_config"` to a
bundled config (`android/src/main/res/xml/network_security_config.xml`)
that keeps cleartext traffic disabled by default and permits cleartext
HTTP app-wide only to the 393 listed CCADB certificate revocation list
(CRL) hosts and their subdomains (`includeSubdomains="true"`), so
revocation checks can download CRLs on Android 9+. Because Android's
`networkSecurityConfig` is app-wide, any code in the consuming app may
reach those listed hosts over cleartext HTTP unless you replace the
config. The plugin does
**not** merge `android.permission.INTERNET` — declare
`<uses-permission android:name="android.permission.INTERNET" />` in your
app's own `android/app/src/main/AndroidManifest.xml` for release builds
(Flutter's debug and profile manifests include it automatically; an app
missing `INTERNET` still builds and installs cleanly and fails only at
runtime in release builds with network errors such as `NtsError.network`).
If your app sets its own `android:networkSecurityConfig`, the manifest
merge fails until you add `tools:replace="android:networkSecurityConfig"` to
your `<application>` element. Your config then applies instead: unless
it permits cleartext HTTP to those hosts, CRL downloads are blocked and
revocation status cannot be checked before the call deadline. The same
unavailable-revocation path applies when an OCSP responder is
unreachable (live OCSP checks do not soft-fail) or when a system-rooted
server certificate carries neither an HTTP(S) CRL distribution point nor
an HTTP(S) OCSP responder (endpoint-less certificates fail closed under
`TrustMode.platformOnly`). Under `TrustMode.platformWithFallback`, the
client falls back to the bundled `webpki-roots` store (which does not
check revocation) and reports `TrustBackend.platformWithHybridFallback`.
Confirmed revocations and deadline timeouts never fall back.
`TrustMode.platformOnly` fails closed (`NtsError.keProtocol`) whenever
revocation cannot be checked, so permit the CRL hosts (and ensure
servers publish reachable CRL or OCSP endpoints, or staple OCSP) if you
use it. If `AndroidCertVerifier` is stripped by R8 or `AndroidCAStore`
is unavailable during bootstrap, `platformWithFallback` downgrades at
build time (`TrustBackend.webpkiRoots`) and `platformOnly` raises
`NtsError.trustBackendUnavailable`. A config of your own named
`network_security_config.xml` replaces the plugin's without a merge
conflict. That active CRL/OCSP check is Android-specific; see
[Certificate revocation by platform](#certificate-revocation-by-platform)
for iOS, macOS, Windows, and Linux.

Web and WebAssembly are unsupported: NTS-KE needs a raw TCP socket
on `:4460` and NTPv4 needs a raw UDP socket on `:123`, neither of
which is reachable from a browser tab.

The strict clock selects a native backend on all five platforms, but
how much of its behaviour has been observed differs by platform; see
[Platform evidence](#platform-evidence).

### Quick start

For most applications, `ntsGetTime` is the whole integration: one
call that performs the NTS-KE handshake, takes a burst of up to 8
authenticated samples under a single 8-second total budget, picks
the sample with the lowest network delay — the RFC 5905 peer delay
when it falls inside the selection window `(0, roundTripMicros]`,
which healthy samples normally do, else the measured round trip —
applies the standard `delay / 2` compensation, and returns a
synchronized clock with offset, jitter, and worst-case error-bound
statistics.

```dart
import 'package:nts/nts.dart';

Future<void> main() async {
  // 1. Initialize the FRB bridge before anything else in this
  //    package. This loads the bundled Rust binary that does the
  //    actual NTS-KE handshake and AEAD-NTP exchange and wires the
  //    Dart-side dispatch table. Required on every platform, and safe
  //    to call from more than one bootstrap path.
  await NtsBridge.ensureInitialized();

  // 2. Pick an RFC 8915 NTS-KE endpoint. Port 4460 is the IANA default.
  const spec = NtsServerSpec(host: 'time.cloudflare.com', port: 4460);

  // 3. Synchronize. Handshake + 8-sample burst + lowest-delay
  //    selection + delay/2 compensation, all automatic under one
  //    8-second total budget.
  final synced = await ntsGetTime(spec: spec);

  // 4. Read the clock. `utcNow` projects the authenticated instant
  //    forward on a sleep-aware monotonic anchor (keeps counting
  //    through device deep sleep), so it stays correct even if the
  //    user or OS steps the system clock after the sync.
  print('authenticated utc = ${synced.utcNow}');
  print('winning sample rtt = ${synced.roundTripMicros}µs '
      '(${synced.samplesUsed} samples used)');
  print('offset = ${synced.offsetMicros}µs, '
      'jitter = ${synced.jitterMicros}µs, '
      'error ≤ ${synced.errorBoundMicros}µs at sync');
}
```

Keep the returned `NtsSyncedTime` and read `utcNow` on demand rather
than re-querying per read; `elapsedSinceSync` reports the age of the
sync so you can decide when a refresh is worth it. Local oscillator
drift accumulates roughly a millisecond per minute-to-hour of age
depending on hardware.

`ntsGetTime`'s tuning is deliberately fixed (8-sample burst, one
8-second total budget, package-default concurrency caps): a
zero-decision
call sized to serve phones and desktops alike. If you need different
numbers, compose the primitives yourself — see
[Manual control](#manual-control-advanced-primitives) below.

**Initialization has two layers.** Get them straight before deciding
what your host code needs to do.

1. **Native platform bootstrap** (Android only, automatic). On Android
   the bundled `NtsPlugin` captures the `JavaVM` + application
   `Context` that `AndroidCertVerifier` needs to reach the system
   `X509TrustManager`. It runs from `GeneratedPluginRegistrant` before
   Dart `main()` executes, so adding `nts` to your `pubspec.yaml` is
   enough — there is no `MainActivity` shim, JNI symbol, or
   `app/build.gradle.kts` Maven entry to maintain. iOS, macOS, Linux,
   and Windows have no equivalent step. Hosts that bypass the standard
   Flutter activity lifecycle (custom embeddings, isolates spawned ahead
   of plugin registration, integration tests driving the dylib directly)
   can call `com.nllewellyn.nts.PlatformInit.init(context)` from
   Kotlin directly; see the KDoc on that class.

   If the library loads but the JNI method `nativeInit` cannot link,
   the plugin logs the error and lets registration continue. A later
   engine attachment or explicit `PlatformInit.init(context)` call can
   retry. Until bootstrap succeeds, `TrustMode.platformWithFallback`
   uses bundled roots and `TrustMode.platformOnly` reports
   `NtsError.trustBackendUnavailable` at handshake time. This does not
   remove the need for a working native library in step 2.

2. **Dart/FRB initialization** (`await NtsBridge.ensureInitialized()`,
   every platform, manual). This loads the bundled Rust dylib through
   the Native Assets pipeline and wires the
   [`flutter_rust_bridge`](https://pub.dev/packages/flutter_rust_bridge)
   v2 dispatch table on the calling isolate. The Android plugin does
   *not* subsume this step: it mutates Dart isolate state, and the
   plugin runs on the Android platform thread before the Dart isolate
   exists. Calling `ntsGetTime`, `ntsQuery`, or `ntsWarmCookies` before
   it resolves raises an error. In a Flutter app, do it right after
   `WidgetsFlutterBinding.ensureInitialized()` in `main()`; while the
   bridge stays initialized, repeated and concurrent calls converge on
   the first one rather than re-initializing, so it is safe to call
   from a shared bootstrap path. A call after a disposal starts a
   fresh attempt instead.

   The underlying `NtsRustLib.init()` is exported too, for callers
   that need to drive the generated entrypoint directly (supplying
   their own `api:`, for instance). It rejects a call made while the
   entrypoint holds state, throwing a `StateError`; either
   `NtsBridge.dispose()` or the raw `NtsRustLib.dispose()` clears that
   state, so outside a deliberate teardown the first call is the only
   one that succeeds. Prefer
   `NtsBridge.ensureInitialized()` unless you specifically need the
   raw entrypoint.

For a runnable example using the lower-level primitives and an exhaustive
`NtsError` switch, see [`example/main.dart`][minimal]. For valid hostnames
to plug into `NtsServerSpec`, see the community-maintained
[NTS server list](https://github.com/jauderho/nts-servers).

### Upgrading

If you ship `libnts_rust` separately, rebuild it from the same release
as the Dart bindings and deploy both together. The 13.1 bindings change
native dispatch indices. `NtsBridge.ensureInitialized()` rejects a 13.0.0
library with `StateError` even if you never use the new constructor.

Upgrading from 12.x? Wrap a `DateTime` override in
`VerificationTime.exact(instant)` or use `VerificationTime.atLeast(floor)`
for a lower bound. Use the same policy when warming and querying to
reuse the session. Check [Android trust selection](#trust-anchor-selection)
before using either policy with private roots.

See [CHANGELOG.md][changelog] for migration notes by release.
Releases up to and including `5.2.4` — among them the `5.0.0`
`RustLib` → `NtsRustLib` rename and the `1.4.0` Android bootstrap
rework (JNI symbol rename plus auto-init plugin) — are in
[CHANGELOG_ARCHIVE.md](https://github.com/nick-llewellyn/nts/blob/main/CHANGELOG_ARCHIVE.md),
which is kept in the repository but not shipped in the package.

## Manual control (advanced primitives)

`ntsGetTime` is the packaged implementation of the standard
NTP-hygiene recipe. When its fixed tuning does not fit — a different
burst size, a tighter or looser budget, handshake timing decoupled
from sampling, custom filtering — the same protocol primitives it is
built from are public:

- **`ntsQuery`** — one authenticated NTPv4 round-trip. Returns the
  raw protocol output (`NtsTimeSample`): the server's transmit
  timestamp plus the locally measured RTT. The first call handshakes
  implicitly; later calls reuse the cached session. Exposes the
  `timeout`, `dnsConcurrencyCap`, and `bridgeConcurrencyCap` knobs
  that `ntsGetTime` fixes internally.
- **`ntsWarmCookies`** — force a fresh NTS-KE handshake without
  sampling, e.g. to front-load the TLS cost at app startup or on a
  known-good network window. The returned
  `NtsWarmCookiesOutcome.freshCookies` reports how many single-use
  cookies the server delivered (RFC 8915 §4.1.6 requires at least one
  and recommends eight), which bounds how many `ntsQuery` calls can
  follow before the next implicit handshake.
- **`NtsClient`** — an owned client with its own session table and
  trust policy, for callers who need isolation from the default
  singleton or non-default `TrustMode`s. Carries per-client `query`
  / `warmCookies` / `getTime` twins plus `invalidate` / `clear`
  session management. See
  [Security considerations](#security-considerations) below.

A hand-rolled synchronized clock adds two layers on top of raw
samples — the same two `ntsGetTime` automates:

1. **Burst sampling.** A single NTPv4 reply carries whatever jitter
   the network and the server's queueing happened to introduce on
   that one packet. Calling `ntsWarmCookies` once and then `ntsQuery`
   several times in quick succession — one query per delivered
   cookie — produces a small distribution you can reason about
   statistically. Pick the sample with the smallest network delay
   (`peerDelayMicros` when it falls inside `(0, roundTripMicros]`, else
   `roundTripMicros`); on a low-delay path the symmetric-path assumption
   below holds tightest, so that sample carries the smallest residual
   offset error. T1 shares an anchor with `roundTripMicros` (stamped
   immediately before the request is built and sealed, which the send
   follows), so the
   window normally admits δ rather than rejecting it on the ordinary
   setup cost it carried before 9.2. What δ still carries that the
   round trip does not is that request build and seal plus the socket
   write-timeout re-arm before the send — neither
   blocking on I/O, but
   enough to put δ outside the window when the server's own T3−T2 is
   smaller still. Beyond that overhead, a δ outside the window is
   a clock step, a slew, or — on a loaded host — the worker being
   preempted between T1 and the send. Any such interval `p` adds `p`
   to δ and `p/2` to `offsetMicros`, so taking the fallback keeps `p`
   out of the delay halved below; it does not undo the `p/2` in the
   offset. See the `peerDelayMicros` dartdoc for the
   allowance to measure when applying a bound of your own. More
   sophisticated callers can median-filter,
   score by `serverStratum`, or run Marzullo's algorithm across multiple
   servers.

2. **Symmetric-path delay compensation.** `utcUnixMicros` is the moment
   the server stamped the reply, not the moment it landed locally. The
   reply then spent roughly half the network delay travelling back to
   the client, so the server's clock at the moment of arrival is best
   approximated as `utcUnixMicros` plus half the delay selected above.
   This is the standard NTP correction (RFC 5905 §8); it assumes the
   outbound and return paths are symmetric, which is why filtering on
   the lowest-delay sample matters — short paths are more likely to be
   symmetric.

Each sample also carries the fully computed RFC 5905 §8 statistics —
`offsetMicros` (the true clock offset θ, from all four on-wire
timestamps) and `peerDelayMicros` (the round trip minus the server's
processing time) — plus the server-reported `rootDelayMicros`,
`rootDispersionMicros`, and `serverPrecision`, so a custom filter can
implement the full RFC 5905 clock-filter and root-distance recipes
without re-deriving anything. Persist the winning offset and apply it
on top of the device's monotonic clock rather than calling `ntsQuery`
on every read; a few-second jitter floor on cellular networks makes
per-call queries strictly worse than one well-filtered offset reused
across many reads. (`ntsGetTime` does exactly this, returning the
projection as `NtsSyncedTime.utcNow` alongside the winning offset,
the burst's RMS jitter, and a worst-case `errorBoundMicros`.)

**NTP era and supported dates.** The 32-bit seconds field wraps at
2036-02-07 06:28:16 UTC. For sample UTC and the four timestamps used
in offset and delay, the client chooses the unique date in the 2³²-second
window from 1970-01-01 00:00:00 UTC (inclusive) to 2106-02-07 06:28:16 UTC
(exclusive). This preserves post-1970 dates before the rollover and lets
an exchange cross it. Neither the device clock nor `verificationTime`
selects the server's era, so a reset clock cannot move server UTC back
to 1900. The tradeoff is that dates outside this window alias dates
inside it: the packet carries no era number. Offset still depends on
the client's clock and is not meaningful for pre-1970 substitute stamps;
a clock step during the exchange can also distort peer delay.

### Lost packets, refusals and retries

NTP runs over UDP, so packets get lost and nothing resends them. The
package handles that inside `ntsGetTime`, but it never retries a failed
call. That part is yours.

- **Give each `ntsQuery` in a burst its own short `timeout`.** A query
  whose packet is lost waits for all of it. `ntsGetTime` starts at one
  second, or twice the handshake's round trip if that is longer. It
  doubles that after a timeout, and once a sample has landed allows twice
  the fastest exchange, with a floor of half a second.
- **Stop when the server refuses.** `NtsErrorNtpProtocol.kissCode` is
  set when it does. If `ntsGetTime` already had samples, it returns them
  and sets `kissCode` on the result instead. `RATE` means query less
  often. `DENY` and `RSTR` mean stop using this server. `NTSN` means the
  server could not read the cookie; the session is dropped, and the next
  call runs a new handshake.
- **Leave time between calls to one server.** Many servers ignore excess
  requests without saying so, and the call then times out or returns
  fewer samples. In our tests, some public servers answered about ten
  quick requests and then ignored most of the rest. One `ntsGetTime` call
  sends up to eight, so wait about two minutes before the next.
- **Back off between failed calls.** Every `ntsGetTime` call, and every
  `ntsQuery` without a usable session, runs a full key exchange.
  [RFC 8915 §4.2](https://www.rfc-editor.org/rfc/rfc8915.html#section-4.2)
  requires clients to limit how often they repeat a failed one. It
  suggests waiting 10 seconds after the first failure and multiplying the
  wait by 1.5 each time, up to 5 days, until a key exchange and a query
  with its keys have both succeeded.
- **Keep a second server for paths that drop NTS-sized UDP packets.**
  NTS-protected NTPv4 requests carry extension fields (cookie, unique
  identifier, placeholder, and authenticator) and are much larger than
  classic 48-byte NTP packets. Some networks or middleboxes on the path
  appear to drop oversized UDP port 123 packets. You can recognise this
  when the TCP key exchange succeeds (for example `ntsWarmCookies` works,
  or `ntsQuery` / `ntsGetTime` finishes the handshake) yet every NTP
  query times out with `NtsError.timeout(phase: TimeoutPhase.ntp)`, and
  the result changes with the network (for example, queries fail over
  cellular/LTE while working over Wi-Fi, or other servers still answer
  on the same network). The library cannot distinguish this from packet
  loss or work around it on the wire, so configure at least a second
  independent NTS server and fail over to it when one server
  consistently times out in the NTP phase despite a working key
  exchange.

`NTSN` is normally not authenticated, because a server that cannot read
the cookie has no keys to sign it with. Someone who can see your traffic
can forge one. A query ignores an unauthenticated `NTSN` if the genuine
reply follows within half a second; otherwise it drops the session and
costs you a handshake, but it can never produce a wrong time. If a server
sends an authenticated `NTSN`, the client treats it as final and drops the
session immediately.

Below `ntsGetTime`, the package stops at protocol primitives by
design: the right filter (lowest-delay, median, Marzullo across
multiple servers, weighted by stratum), the right resampling cadence,
and the right way to project the offset onto `DateTime.now()` are all
workload specific. The
[`example/main.dart`][minimal] snippet shows the minimum
burst-filter-compensate flow described above built from the
primitives.

## Monotonic Time & Measurement Accuracy

A time-synchronization package cannot trust the clock it exists to
correct, so `package:nts` never meters a timeout or measures a
network delay against the system clock. All internal timing runs on
monotonic sources:

- **Sleep-aware on the Dart side.** Budgets and projections read the
  suspend-inclusive "boottime" clock family through the Rust core
  (`CLOCK_BOOTTIME` on Android/Linux, `mach_continuous_time` on
  iOS/macOS, `QueryInterruptTimePrecise` on Windows), exposed
  publicly as `MonotonicClock`. Unlike Dart's `Stopwatch`, readings
  keep advancing while the device is in deep sleep, so the
  `NtsSyncedTime.utcNow` projection stays correct across
  suspend/resume and an in-flight `getTime` budget expires on
  schedule instead of stalling.
- **Monotonic deadlines in the Rust core.** The NTS-KE handshake
  (DNS, TCP connect, TLS, record exchange) and the UDP exchange run
  under one shrinking deadline anchored on the sleep-aware boot clock.
  Waiting for a native worker and device sleep both count against the
  budget. NTP slews, clock steps and manual clock adjustments do not
  move the deadline.
- **Trustworthy RTT.** `roundTripMicros` measures the UDP round trip on
  an awake-only clock. On Windows, this uses unbiased interrupt time
  starting in 13.0. A late reply times out. For an on-time reply, if the
  sleep-aware interval exceeds the round trip by more than 50 ms, the
  query fails with `NtsErrorClockFault` at `ClockFaultStage.receipt`.
  Its `fault` is `StrictClockSuspendedInFlight`. Retry the query; this
  verdict does not invalidate a strict context.
  The RTT sets the ceiling for peer delay. When the peer delay falls
  outside that bound, `ntsGetTime` uses the RTT instead for burst
  selection and `delay / 2` compensation.
  A contaminated RTT would corrupt the synchronized time itself.

For the platform syscall mappings, epoch semantics, the
bridge-initialization requirement, and how to synchronize your own
protocol-level timeouts with the package's clock, see
[doc/MONOTONIC_TIME.md](https://github.com/nick-llewellyn/nts/blob/main/doc/MONOTONIC_TIME.md).

`MonotonicClock` is best effort. Callers that need every reading to
be attributable to the native clock, or to fail, should use the
[strict clock](#strict-clock) instead.

## Strict clock

New in 10.0. `MonotonicClock` and the `NtsSyncedTime` it anchors are
best effort: if the platform clock cannot be read, the native core
can latch a process-local counter that may not count device sleep,
and nothing on the reading says so. The strict path removes that
fallback. A `StrictClockContext` names the clock it reads, and every
read either returns a reading attributed to that clock or throws on
that call.

### Legacy versus strict

| | Legacy: `MonotonicClock`, `ntsGetTime`, `NtsSyncedTime` | Strict: `StrictClockContext`, `ntsGetTimeStrict`, `StrictSyncedTime` |
|---|---|---|
| Native read fails | May latch a fallback counter that may not count sleep, with no signal | Fails that call: context methods and `StrictSyncedTime` projections throw a `StrictClockError`, and `ntsGetTimeStrict` throws `NtsError.clockFault` carrying it as `fault`; the context is invalid from then on |
| Provenance | None | Every `StrictReading` carries `descriptor`, `generation` and `provenance` |
| Sample attribution | Not attributed | Each sample is matched to the context by its native receipt stamp, which must lie between the dispatch reading and the first reading on return; an unattributable or out-of-order sample fails the call |
| Synced clock reads | `utcNow` / `elapsedSinceSync` getters | `utcNow()` / `elapsedSinceSync()` methods that re-read the context and throw once it is invalid |
| Mock bridge | Falls back to `Stopwatch` | `resolve()` throws `StrictClockMockOnly`; tests use `resolveForTesting()` |

The legacy entry points are not untouched in 10.0: the native core
now runs its own deadline, session and receipt clock reads strictly
for every caller, so `ntsGetTime`, `ntsQuery` and `ntsWarmCookies`
can also fail with `NtsError.clockFault`. See the `## 10.0.0` entry in
[CHANGELOG.md][changelog].

### Resolve, read and sync

`StrictClockContext.resolve()` needs an initialized native bridge. It
is synchronous, never cached, and fails distinctly:
`StrictClockUninitialized` before `NtsBridge.ensureInitialized()`,
`StrictClockMockOnly` on a hand-written mock bridge,
`StrictClockUnsupported` when the build has no supported backend,
a source fault, a regression or `StrictClockUnknownSource` when the
binding read cannot be trusted, and `StrictClockInvalidated` with
reason `nativeGeneration` when a process-wide invalidation races that
read. `now()` performs the bridge-state checks and one synchronous
native read; it does no I/O.

```dart
import 'package:nts/nts.dart';

Future<void> main() async {
  await NtsBridge.ensureInitialized();

  final StrictClockContext clock;
  try {
    clock = StrictClockContext.resolve();
  } on StrictClockError catch (e) {
    // Fail closed: do not substitute MonotonicClock or DateTime.now().
    print('strict clock unavailable: $e');
    return;
  }

  const spec = NtsServerSpec(host: 'time.cloudflare.com', port: 4460);
  try {
    final start = clock.now();
    print('${start.descriptor}, generation ${start.generation}');

    final synced = await ntsGetTimeStrict(spec: spec, context: clock);
    print('authenticated utc = ${synced.utcNow()}');
    print('sync age = ${synced.elapsedSinceSync()}');
    print('since start = ${clock.elapsedSince(start)}');
  } on NtsErrorClockFault catch (e) {
    print('clock could not vouch at ${e.stage.name}: ${e.fault}');
  } on NtsError catch (e) {
    print('sync failed: $e');
  } on StrictClockError catch (e) {
    // Raised by now(), utcNow(), elapsedSinceSync() and elapsedSince().
    // `clock` is now invalid; resolve a new context to continue.
    print('strict clock failed: $e');
  }
}
```

Network calls report a clock failure as `NtsError.clockFault`, whose
`stage` names where the read served and whose `fault` is the
underlying `StrictClockError`. Context methods and the
`StrictSyncedTime` projections throw a failed clock read's
`StrictClockError` directly. The transfer methods can also fail in
other ways: `exportReference` throws `ArgumentError` for a
`StrictSyncedTime` bound to another context, and once a provider is
consulted, `exportReference` and `bindReference` propagate whatever its
`current()` throws.

### Errors and invalidation

- **A failing read invalidates.** A source fault or a regression on
  `now()` or `elapsedSince()` throws that error and leaves the
  context permanently invalid.
- **Lifecycle events invalidate.** After `NtsBridge.dispose()`, a raw
  `NtsRustLib.dispose()` / `init()`, an explicit `invalidate()`, or
  an advance of the native generation, the next `now()` /
  `elapsedSince()` throws `StrictClockInvalidated` with the matching
  `reason`. The generation is process-wide: a native fault, or the
  disposal of a native bridge, on any isolate or engine in the
  process advances it, and every context in the process fails on its
  next read.
- **Foreign readings are rejected without invalidating.**
  `elapsedSince()` given a reading from another bridge incarnation,
  coordinate or generation throws `StrictClockSourceIncompatible`,
  `StrictClockDescriptorIncompatible` or
  `StrictClockGenerationIncompatible` without reading the clock, and
  the context stays valid.
- **`isValid` is not a liveness probe.** `isValid` and
  `invalidationReason` report only failures this context has already
  observed. A reset or generation advance elsewhere shows up on the
  next read, so call `now()` to learn the current state.

### Recovery

An invalid context is never repaired. Resolve a new one with
`StrictClockContext.resolve()`, which itself fails if the clock is
still unusable, and re-sync with `ntsGetTimeStrict` on the new
context. Discard the old context's readings and `StrictSyncedTime`
rather than carrying them over: the old `StrictSyncedTime` keeps
throwing, and a new context rejects readings from an earlier bridge
incarnation or generation.

### Ownership and scope

- A reading means nothing outside the process that took it. The
  generation is a per-process lifecycle token, so equal generations
  in two processes prove nothing. Do not persist raw `micros` or
  compare them across processes or reboots.
- `ClockSourceDescriptor` values can be persisted and compared with
  `isCompatibleWith`. Compatibility says two coordinates use the same
  source and conversion rules; it does not say two readings share a
  counter epoch.
- Same-boot transfer between processes (`exportReference` /
  `bindReference`) is unavailable as shipped. No boot-scope provider
  is approved, so a native context refuses with
  `StrictClockBootScopeUnavailable` and reason
  `BootScopeUnavailableReason.providerNotApproved`. Local strict
  reads do not depend on it.

### Portability limits

- **One device, one counter.** A strict reading is a position on
  one device's boot-time counter. Compare readings only within one
  boot of one device. A restored backup or a migrated install is a
  different counter, and nothing in the package maps between them.
- **Engines own their contexts; disposal is process-wide.** Every
  engine calls `NtsBridge.ensureInitialized()` and resolves its own
  contexts; contexts are not shared between isolates. Because the
  generation is process-wide, `NtsBridge.dispose()` on a native
  bridge in one engine invalidates the contexts of every engine in
  the process. A raw `NtsRustLib.dispose()` followed by
  `initMock(api:)` with the same object is not detected; use
  `NtsBridge.dispose()` when a reset must be observed.
- **Raw readings cannot be upgraded.** A stored `micros` integer, a
  `MonotonicClock` reading or an `NtsSyncedTime` anchor has no export
  provenance, and wrapping it in the public `SameBootReference`
  constructor does not give it any. That constructor exists to rebuild
  a reference the consumer exported and kept in storage it
  authenticates. `exportReference` accepts only a `StrictSyncedTime`
  bound to the exporting context.
- **Reference time is not export time.** A `SameBootReference`
  carries the instant its `StrictSyncedTime` was referenced to (the
  winning sample's wire receipt), not the instant it was exported,
  stored or bound, and binding maps it without conversion. A receipt
  at 1,234,567 µs exported at 4,000,111 µs and bound when the
  receiver reads 5,000,123 µs is 3,765,556 µs old, not 1,000,012 µs.
- **Comparable is not trusted.** Same-boot comparability, once a
  provider exists, says only that two readings are on one counter.
  It does not authenticate a stored reference, prove that it is the
  latest one (rollback freshness), make its UTC trustworthy after the
  fact, or bound drift or real-time error. Those stay with the
  consumer.
- **iOS boot continuity is unsupported.** iOS exposes no
  cold-restore boot identity to apps (`kern.bootsessionuuid` is no
  longer available to apps as of iOS 18). The package does not
  substitute boot time, uptime comparisons, stored identifiers or
  hashes of them, so transfer on iOS stays unavailable with no
  provider planned. Local strict reads are unaffected.
- **Android scope is conditional.** `Settings.Global.BOOT_COUNT`
  (API 24 and later) is a candidate boot-scope provider only. Its
  reset behaviour has not been validated and it is not approved, so
  Android refuses transfer like every other platform until a
  reviewed release approves it. Linux, macOS and Windows have no
  evaluated provider.

### Platform evidence

Every platform selects a suspend-inclusive source, but what has been
observed differs. This table is what the
[strict clock evidence matrix](https://github.com/nick-llewellyn/nts/blob/main/tool/clock_evidence/evidence_matrix.md)
records today; anything not listed is unverified. Floors follow the
package's: Android API 24 (the plugin's `minSdk`), Windows 10
(`QueryInterruptTimePrecise`), and the Flutter SDK's deployment
targets on iOS and macOS.

| Platform | Backend | Recorded | Not yet recorded |
|---|---|---|---|
| Android | `linuxBoottime` (`CLOCK_BOOTTIME`) | Source review; compilation; Rust unit tests (CI and on a device); hermetic Dart tests; on a Pixel Tablet: native read, multiple engines, bridge teardown, relaunch and descriptor stability, suspend, locked reads, clock change, process death, reboot, uptime after boot | Locked reads from a foreground service (observed from the foreground app only) |
| iOS | `appleContinuous` (`mach_continuous_time`) | Source review; compilation; Rust unit tests on a device; hermetic Dart tests; on an iPad mini: native read, multiple engines, bridge teardown, relaunch and descriptor stability, suspend, locked reads, clock change, OS memory kill (jetsam), reboot, uptime after boot | A launch before first unlock (the device is unreachable until then) |
| macOS | `appleContinuous` (`mach_continuous_time`) | Source review; compilation; Rust unit tests; hermetic Dart tests; native read on a Mac | Multiple engines, bridge teardown across engines, relaunch, descriptor stability across relaunch, suspend, clock change, process death, reboot, uptime after boot |
| Linux | `linuxBoottime` (`CLOCK_BOOTTIME`) | Source review; compilation; Rust unit tests; hermetic Dart tests | Native read on a host; all runtime behaviour |
| Windows | `windowsInterruptTime` (`QueryInterruptTimePrecise`) | Source review; hermetic Dart tests | Compilation and Rust unit tests; native read on a host; all runtime behaviour |

Only Android and iOS have recorded evidence that strict readings
advance correctly across a real suspend, stay put across a
wall-clock change, and behave as specified across process death,
reboot and multiple engines, each on one physical device. Hermetic
tests and simulators do not count as that evidence.

## Security considerations

The package handles authentication and replay protection on its own
side of the wire (RFC 8915 NTS over TLS 1.3, AEAD on every NTPv4
exchange, single-use cookies, UID and origin-timestamp echo checks,
strict `TrustMode.platformOnly` available for callers who want the
platform CA store with no static-bundle downgrade). What it does
*not* do — and structurally cannot do, because the whole point of
the API is "take a caller-supplied host and connect to it" — is
constrain *which* hosts a caller is allowed to reach.

If your app accepts hostnames from untrusted input (e.g. a user-
entered NTS server URL, a remotely-fetched server list, a deep-link
parameter) and passes them through to `ntsQuery` / `ntsWarmCookies`
/ `NtsClient`, treat those call sites as a server-side-request-
forgery (SSRF) surface and apply the validation your threat model
requires *before* dispatching into this library. Reasonable
controls include:

- **Allowlist trusted NTS servers** — pin the set of acceptable
  servers at the application layer (e.g. against a curated catalog like
  the one the [Flutter showcase](https://github.com/nick-llewellyn/nts/blob/main/example/assets/nts-sources.yml)
  ships). Most consumer-facing apps that need authenticated time can
  ship with a fixed allowlist and never contact attacker-controlled
  hosts at all. You must trust the NTS-KE server itself, not only its
  initial address: after completing TLS, an NTS-KE server can send
  RFC 8915 `Server` (§4.1.7) and `Port` (§4.1.8) negotiation records
  that redirect the subsequent UDP NTP exchange to *any* syntactically
  valid hostname or IP address (including private RFC 1918 / RFC 4193,
  loopback, or link-local addresses) and *any* UDP port `1..65535`.
- **Pre-resolving a hostname does not prevent SSRF or DNS rebinding** —
  resolving a caller-supplied hostname beforehand, checking that the
  result is public, and then passing the hostname into this library is
  *not* sufficient. The library resolves the hostname again for TCP
  NTS-KE (and resolves any redirected `Server` record again for UDP
  NTP), so an attacker-controlled DNS zone can return a public address
  to your pre-check and a private or loopback address to the library's
  lookup (DNS rebinding). Passing an IP literal only works when the
  server's TLS certificate carries an IP SAN, and still cannot stop an
  untrusted KE server from redirecting the UDP phase via its `Server`
  and `Port` records.
- **Enforce egress controls at the host and network layers (operator-
  controlled hosts)** — on servers, containers, and managed desktop or
  MDM devices where you control the host network policy and your threat
  model requires accepting untrusted or semi-trusted NTS hosts, block
  forbidden destination ranges (loopback, RFC 1918, RFC 4193,
  link-local, and cloud metadata ranges) and ports across *all*
  outbound traffic the library initiates: TCP NTS-KE, UDP NTP, and —
  when the selected `TrustMode` and OS verifier perform online
  revocation checks (`TrustMode.platformOnly` /
  `TrustMode.platformWithFallback`, not `TrustMode.custom` or
  `TrustMode.bundledOnly`) — HTTP(S) certificate-revocation requests
  (CRL downloads, OCSP requests, and any HTTP redirects followed during
  revocation checks, such as Android's `RevocationCheck`). Blocking
  loopback destinations (`127.0.0.0/8`, `::1`, and IPv4-mapped
  `::ffff:127.0.0.0/104`) requires **host-local** firewall or OS
  network-policy enforcement — VPC or network-edge rules cannot see
  traffic sent to the process's own loopback interface and are only a
  supplemental control for non-loopback private, link-local, and
  metadata egress. Allowlisting trusted KE hosts alone does not
  guarantee destination isolation: both the initial KE hostname and any
  hostname returned in a trusted server's `Server` record are resolved
  via the system resolver on each lookup, so a poisoned or
  attacker-controlled DNS response can still direct outbound TCP or UDP
  packets to loopback or private addresses (TLS verification catches KE
  impersonation only after TCP connects, and AEAD rejects spoofed NTP
  replies only after UDP is sent). Hard destination isolation therefore
  requires trusted DNS resolution plus host-local/network destination
  enforcement — controls that unmanaged consumer mobile apps (iOS and
  Android) generally cannot provide, so allowlisting removes
  attacker-chosen hostnames rather than isolating network destinations. This library cannot block
  private ranges on your behalf because legitimate on-premise
  deployments routinely point at RFC 1918 NTS/NTP hosts (for example,
  a stratum-1 GPS receiver on a corporate VLAN) and the library cannot
  distinguish those from an exploited callsite.
- **Malformed names are refused for you (syntax only)** — empty or
  whitespace-only caller-supplied hosts, and non-blank hosts that
  cannot be a TLS server name (whitespace, control characters, a URL
  or `host:port`, a non-ASCII name that is not punycode, a bracketed
  IPv6 literal, or an IPv6 zone identifier), are rejected as
  `NtsError.invalidSpec` before any DNS lookup or connection (malformed
  non-blank names moved from `NtsError.keProtocol` to
  `NtsError.invalidSpec` in 13.0; blank hosts already returned
  `NtsError.invalidSpec`). A server-sent `Server` redirect record is
  validated with the same DNS/IP syntax rules (also permitting valid
  254-byte absolute FQDNs with a trailing root dot): invalid redirects
  are rejected as `NtsError.keProtocol` before the redirect value is
  logged or NTP I/O starts (without echoing raw server bytes), and a
  `Port` redirect of `0` is rejected as `NtsError.keProtocol`. That is
  syntax only: valid redirects are accepted, and syntax checks say
  nothing about *which* valid names or addresses are acceptable. When a
  valid `Server` record carries a domain name (rather than an IP
  literal), DNS resolution treats it as an FQDN per RFC 8915 §4.1.7
  by appending a trailing root dot if absent so OS resolver search
  lists cannot redirect the NTP leg (servers targeting a static or
  loopback endpoint should advertise an IP literal or an FQDN
  resolvable without search expansion).
- **Port checks gate only the KE handshake** — the wrapper rejects
  caller-supplied ports outside `1..65535` as `NtsError.invalidSpec`,
  and gating the port at the application layer constrains only the
  initial TCP NTS-KE connection. An untrusted KE server can still
  redirect the UDP NTP exchange to any port `1..65535` via its `Port`
  record.

The bounded DNS worker pool (`kDefaultDnsConcurrencyCap = 4`, see
the [API summary](#api-summary) section) bounds the *amplification*
exposure of a saturated hostname-resolution path, but does not gate
*destinations* — that gate is the caller's responsibility.

### Post-quantum cryptography

The package is configured for hybrid post-quantum NTS-KE and
256-bit-keyed NTPv4 authentication by default, while preserving full
RFC 8915 interoperability with classical servers:

- **Hybrid post-quantum TLS 1.3 key exchange (`X25519MLKEM768`).**
  NTS-KE runs on `rustls` backed by `aws-lc-rs` with the
  `prefer-post-quantum` feature enabled. `X25519MLKEM768` (IANA
  `0x11ec`) is offered first in the TLS 1.3 `ClientHello`, protecting
  NTS-KE sessions — and the exported C2S/S2C AEAD keys derived from
  them — against harvest-now-decrypt-later attacks when the peer
  negotiates `X25519MLKEM768` (a server that supports both may still
  select a classical group). Classical groups (`X25519`, `secp256r1`,
  `secp384r1`) remain offered as fallbacks for servers that have not
  deployed ML-KEM yet.
- **Post-quantum signature verification schemes (`ML-DSA`).** The
  `aws-lc-rs` provider advertises `ML_DSA_44` (`0x0904`),
  `ML_DSA_65` (`0x0905`), and `ML_DSA_87` (`0x0906`) for TLS 1.3
  handshake `CertificateVerify` and `rustls-webpki` certificate-chain
  validation (`TrustMode.bundledOnly`, `TrustMode.custom`, and Linux
  platform modes, which load OS roots and verify chains through
  provider-backed `rustls-webpki`). On Android, Apple platforms
  (iOS/macOS), and Windows in platform trust modes
  (`TrustMode.platformWithFallback` and `TrustMode.platformOnly`),
  X.509 certificate-chain validation is delegated to the OS trust
  backend (`rustls-platform-verifier`), so whether an ML-DSA-signed
  chain is accepted depends on the host OS's algorithm support
  (Android's per-chain hybrid fallback does not retry
  unsupported-algorithm failures).
- **256-bit AEAD preference.** NTS-KE offers AEAD algorithms in the
  order `[17, 31, 15, 30]` (`AEAD_AES_SIV_CMAC_512` and
  `AEAD_AES_256_GCM_SIV` ahead of `AEAD_AES_SIV_CMAC_256` and
  `AEAD_AES_128_GCM_SIV`), providing ~128-bit Grover key-search margin
  when the server negotiates a 256-bit AEAD (a server may still select
  the offered AES-128 baseline, which remains available for RFC 8915
  interoperability).
- **NTS-KE response selection (both policies).** [RFC 8915 §4.1.2](https://www.rfc-editor.org/rfc/rfc8915.html#section-4.1.2)
  requires a subset of the offered protocols. This client offers only
  NTPv4, so success requires one critical Next Protocol record listing
  only ID `0`, once. [Section 4.1.5](https://www.rfc-editor.org/rfc/rfc8915.html#section-4.1.5)
  requires one AEAD Algorithm record for NTPv4. Its Critical bit is
  optional; the server may choose any **one** algorithm actually offered.
  A list of IDs (even repeats), an unoffered ID, a duplicate record or
  a missing required record fails negotiation with `NtsError.keProtocol`.
  An empty list is reported as refusal, not a missing record, even when
  the server was required to accept the offered baseline (ID `15`).
  **Warning records (deliberate deviation from [RFC 8915 §4.1.4](https://www.rfc-editor.org/rfc/rfc8915.html#section-4.1.4)):**
  Section 4.1.4 defines no warning codes and states that clients MUST
  treat unrecognized warning codes as errors. This client instead logs
  received warning codes at `WARN` and surfaces them in `keWarnings`
  (`NtsTimeSample.keWarnings` and `NtsWarmCookiesOutcome.keWarnings`)
  without failing the handshake, so callers can inspect or reject them
  per their own policy without breaking when servers adopt future IANA
  warning codes.
- **Checking what was negotiated.** On a successful `ntsGetTime` or
  `ntsGetTimeStrict` call (or the corresponding `NtsClient` method), read
  `tlsKeyExchangeGroup` on the result. For example, `0x11ec` means hybrid
  `X25519MLKEM768`, `0x001d` means classical `X25519`, and `null` means
  **not reported**, not classical fallback. Neither a 256-bit cipher nor
  the selected clock mode proves post-quantum key exchange.
  Since 13.0, `NtsSyncedTime` and `StrictSyncedTime` carry this group,
  `tlsCipherSuite` and `aeadId` from the **winning sample's session**,
  not the warm-up or the last query in the burst. These are the same IANA
  identifiers as on `NtsTimeSample`. `NtsWarmCookiesOutcome` reports the
  TLS group and cipher suite only.
- **Opt-in strict post-quantum & 256-bit-only policy
  (`CryptoPolicy.strictPostQuantum`).** Managed or regulated
  deployments that must fail closed rather than silently falling back
  to classical key exchange or 128-bit ciphers can pass
  `cryptoPolicy: CryptoPolicy.strictPostQuantum` to `NtsClient(...)`,
  `ntsGetTime(...)`, or `ntsGetTimeStrict(...)`. Under
  `strictPostQuantum`, NTS-KE offers only ML-KEM key-exchange groups
  (`X25519MLKEM768`, `SECP256R1MLKEM768`, `MLKEM1024`, `MLKEM768` —
  zero classical fallback), only 256-bit TLS 1.3 cipher suites
  (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`), and only
  256-bit-keyed NTS AEADs (`[17, 31]`). TLS 1.3 `CertificateVerify`
  and provider-backed `rustls-webpki` chain validation
  (`TrustMode.bundledOnly`, `TrustMode.custom`, and Linux platform
  modes) retain classical WebPKI algorithms alongside
  `ML-DSA-{44,65,87}`, while Android, Apple, and Windows platform
  trust modes continue to delegate X.509 chain validation to the OS
  verifier (it is therefore *not* an ML-DSA-only / full CNSA 2.0
  certificate profile, and servers presenting classical X.509
  certificates remain reachable). Expect `strictPostQuantum` to
  fail against most public internet NTS servers until operators deploy
  both ML-KEM TLS 1.3 and 256-bit NTS AEADs. When a server cannot meet
  the policy, the error says so and keeps the underlying detail at the
  end. Three cases name the policy, and all three contain `support the
  strict post-quantum policy`: a `handshake_failure` or
  `insufficient_security` alert produces an `NtsError.keProtocol` that
  begins `server does not appear to support …`; a bare connection
  close or reset during the handshake produces an `NtsError.network`
  that begins `server may not support …`, because a dropped connection
  looks identical; and a server that completes the ML-KEM handshake
  but offers no 256-bit NTS AEAD produces an `NtsError.keProtocol`
  that begins `server does not appear to support …`. Other failures
  keep their own messages: a `protocol_version` alert, a timeout, a
  certificate failure. A host
  that only speaks TLS 1.2 can fail under `standard` as well, so the
  message cannot tell "no ML-KEM" from "no TLS 1.3"; compare with
  `CryptoPolicy.standard`.

```dart
import 'package:nts/nts.dart';

Future<void> main() async {
  await NtsBridge.ensureInitialized();
  final client = NtsClient(cryptoPolicy: CryptoPolicy.strictPostQuantum);
  try {
    final sample = await client.query(
      spec: const NtsServerSpec(host: 'time.xargs.org', port: 4460),
    );
    print(
      'kx=0x${sample.tlsKeyExchangeGroup?.toRadixString(16)} '
      'cipher=0x${sample.tlsCipherSuite?.toRadixString(16)} '
      'aead=${sample.aeadId}',
    );
  } finally {
    client.dispose();
  }
}
```

### Trust-anchor selection

The default `TrustMode.platformWithFallback` uses the platform trust
store when available. It can therefore honour corporate or MDM-installed
roots trusted by the OS. The bundled public roots used for fallback
cannot replace a private CA.

On Android, a non-null `VerificationTime` bypasses the platform store:
`platformWithFallback` uses bundled public roots and `platformOnly`
fails with `NtsError.trustBackendUnavailable`. To trust a private CA
with a time override, use `TrustMode.custom` and pass its certificate
in `customRoots`.

The security trade-off is that platform-managed stores on corporate
or MDM-managed devices often include an inspection CA installed by
policy. An appliance holding a certificate signed by that CA can
complete a man-in-the-middle NTS-KE handshake and derive the same
AEAD keying material the client derives. Because NTS authenticates
time responses using those keys, a middlebox with a platform-trusted
cert can forge NTPv4 replies that the client accepts as authentic.

If your threat model requires end-to-end integrity against TLS
inspection, construct the client explicitly with
`TrustMode.bundledOnly`:

```dart
import 'package:nts/nts.dart';

Future<void> main() async {
  await NtsBridge.ensureInitialized(); // before using NtsClient
  final client = NtsClient(trustMode: TrustMode.bundledOnly);
  final sample = await client.query(
    spec: const NtsServerSpec(host: 'time.cloudflare.com', port: 4460),
    bridgeConcurrencyCap: 4, // built-in default, shown for visibility
  );
}
```

`bundledOnly` limits trust anchors to the library's static
`webpki-roots` bundle. An inspection appliance cannot present a
certificate this client will accept, because the bundle contains
only public CAs and no CA injected via MDM or policy. The
trade-off is that `bundledOnly` will reject certificates from
private or enterprise CAs, so it is unsuitable for NTS servers
that present private-CA-issued certificates. For those deployments,
use `TrustMode.custom` with the relevant root bundle supplied via
`customRoots`. See the `TrustMode` API documentation and
[ARCHITECTURE.md](https://github.com/nick-llewellyn/nts/blob/main/ARCHITECTURE.md#trust-anchor-diagnostics) for the
full decision matrix.

#### Certificate revocation by platform

Do not assume that `TrustMode.platformOnly` rejects revoked certificates
on every platform. `platformOnly` prevents silent fallback to the
bundled `webpki-roots` store (and on Android fails closed when a
revocation check cannot complete); whether a revoked certificate is
actually rejected depends on what the platform verifier asks of each OS:

| Platform | Verifier (`platformWithFallback` / `platformOnly`) | What is requested for revocation | Revoked-certificate outcome |
|---|---|---|---|
| **Android** | Package `AndroidCertVerifier` + `RevocationCheck` over JNI (Conscrypt chain validation + deadline-bounded CRL/OCSP) | End-entity leaf only (not intermediates). Stapled OCSP is checked offline (`NO_FALLBACK`, no `SOFT_FAIL`). Unstapled leaves under system or unclassified roots fetch HTTP(S) CRLs and/or query HTTP(S) OCSP within the call deadline; unstapled leaves under positively identified user/MDM roots skip revocation. | Confirmed revocation (or an invalid/stale stapled OCSP response) is **always rejected** (`NtsError.keProtocol`) in both modes, and deadline expiry fails as `NtsError.timeout(phase: TimeoutPhase.tls)`. Unavailable revocation before the deadline fails closed (`NtsError.keProtocol`) under `platformOnly`, and retries against `webpki-roots` (no revocation check, reporting `TrustBackend.platformWithHybridFallback`) under `platformWithFallback`. When a non-null `VerificationTime` is supplied on Android, `platformWithFallback` routes to `webpki-roots` (no revocation check) and `platformOnly` fails with `NtsError.trustBackendUnavailable`. |
| **iOS & macOS** | `rustls-platform-verifier` (`Security.framework`: `SecPolicyCreateSSL` + `SecTrustEvaluateWithError`) | Forwards stapled OCSP via `SecTrustSetOCSPResponse` when present and maps `errSecCertificateRevoked` to a rejection, but does **not** add `SecPolicyCreateRevocation` (such as `kSecRevocationRequirePositiveResponse`). | Relies on Apple's default SSL trust policy (stapled OCSP if sent, plus OS-managed revocation data and heuristics). **Revoked certificates are not guaranteed to be rejected**, even under `TrustMode.platformOnly` (observed on iOS, where `platformOnly` accepted a revoked public CA demo certificate). |
| **Windows** | `rustls-platform-verifier` (CryptoAPI: `CertGetCertificateChain` + `CertVerifyCertificateChainPolicy`) | Forwards stapled OCSP (`CERT_OCSP_RESPONSE_PROP_ID`) and requests end-entity revocation (`CERT_CHAIN_REVOCATION_CHECK_END_CERT`, not intermediates) with a 10 s accumulative URL retrieval timeout (not bounded by the caller's NTS `timeout`), then verifies policy with `CERT_CHAIN_POLICY_IGNORE_ALL_REV_UNKNOWN_FLAGS`. | Confirmed end-entity revocation (`CRYPT_E_REVOKED`) is rejected in both modes, but unreachable, offline, or unknown revocation status **soft-fails (accepts the chain)** in **both** `platformWithFallback` and `platformOnly`. |
| **Linux** | `rustls-platform-verifier` (`rustls-native-certs` + `rustls` `WebPkiServerVerifier`) | Loads OS root CAs into `WebPkiServerVerifier` with **no** CRLs and **no** OCSP validation (stapled or live). | **No revocation checking at all** in either `platformWithFallback` or `platformOnly`. Revoked certificates whose chain and validity window still validate are accepted. |

Paths that bypass the platform verifier never check revocation on any
platform: `TrustMode.bundledOnly`, `TrustMode.custom`, and any fallback
to `TrustBackend.webpkiRoots` or `TrustBackend.platformWithHybridFallback`
all verify with `WebPkiServerVerifier` without CRLs or OCSP validation.

### Reaching multiple trust domains

A single client applies one trust policy to *every* host it
queries — the `TrustMode` is fixed at construction and immutable
per client. You cannot route different per-host trust policies
through one client. A `TrustMode.custom` client built around a
private CA accepts only certificates that chain to that CA, so it
rejects `time.cloudflare.com`; a `bundledOnly` client trusts only
the public `webpki-roots` bundle, so it rejects a server
presenting a private-CA certificate. (A platform-mode client is
the awkward middle case: whether it accepts a private-CA server
depends on whether that CA is installed in the OS trust store, so
it does not give a clean, predictable boundary either way.)

When an app must enforce distinct boundaries for distinct hosts —
say an internal NTS server behind a private CA *and* public
servers — mint one client per trust domain and route each query to
the matching client:

```dart
import 'dart:io';
import 'package:nts/nts.dart';

Future<void> main() async {
  await NtsBridge.ensureInitialized(); // before using NtsClient

  // Trusts only the private CA, so it authenticates only the
  // internal server; public hosts are rejected.
  final privateRoots = File('/etc/nts/internal-ca.pem').readAsBytesSync();
  final internalClient = NtsClient(
    trustMode: TrustMode.custom,
    customRoots: privateRoots,
  );

  // Trusts only the public webpki-roots bundle, so an MDM-injected
  // root or the private CA above cannot authenticate these hosts.
  final publicClient = NtsClient(trustMode: TrustMode.bundledOnly);

  // Both clients share one isolate-wide bridge admission gate, so the
  // explicit `bridgeConcurrencyCap` (the built-in default of 4) bounds
  // their combined worker occupancy, not each client's separately.
  final internal = await internalClient.query(
    spec: const NtsServerSpec(host: 'ntp.internal.example', port: 4460),
    bridgeConcurrencyCap: 4,
  );
  final external = await publicClient.query(
    spec: const NtsServerSpec(host: 'time.cloudflare.com', port: 4460),
    bridgeConcurrencyCap: 4,
  );
}
```

Per-client scoping is the security point, not just an ergonomic
convenience: it keeps the private CA trusted *only* for the internal
server. Merging both anchor sets into one client would let the
private CA authenticate a public hostname (and vice-versa), widening
every server's trusted-issuer set to the union — the exact exposure
the per-client boundary exists to prevent. Each client also owns its
own session table, so cookies and AEAD keys never cross the domain
boundary.

### Non-Flutter Dart callers must pass `externalLibrary` explicitly

The automatic library resolution described under
[Prerequisites](#prerequisites) is a Flutter-app feature. On every
supported SDK (Dart ≥ 3.13, Flutter ≥ 3.47) the Native Assets build
hook runs under each command below and compiles the Rust crate, but
only a Flutter app build puts the resulting dynamic library where
bridge initialization looks for it:

| Command | Runs `hook/build.dart` (needs rustup) | Bridge loads the hook's library |
|---|---|---|
| `flutter run` / `flutter build` | Yes | Yes — bundled into the app |
| `flutter test` | Yes, without printing progress | No |
| `dart run` | Yes | No |

Pure Dart environments — a `dart run` CLI such as the bundled
[`example/bin/nts_cli.dart`](https://github.com/nick-llewellyn/nts/blob/main/example/bin/nts_cli.dart), a
server-side script, an integration-test harness — therefore get the
crate compiled but no load path for it: the hook's output stays in
the build cache under `.dart_tool/`, which the FRB-generated default
loader never reads. Without an explicit path, that loader falls back
to resolving the *relative* directory `rust/target/release/` against
the current working directory, so the library has to be built there
separately (`cargo build --release` in `rust/`).

That fallback is a security problem, not just a convenience gap.
Initializing with no `externalLibrary:` argument from a working
directory an attacker can influence is a
library-hijack surface: a malicious
`rust/target/release/libnts_rust.dylib` (or `.so` / `.dll`) dropped
there yields arbitrary code execution under the calling process's
privileges — before any of this package's TLS / NTS code is even
reached.

Outside Flutter, therefore, always resolve an absolute path to the
compiled library (`.so` on Linux, `.dylib` on macOS, `.dll` on
Windows) from a trusted source — a packaged install location, an
environment variable owned by the deploying operator, a
command-line argument — and pass it through the `externalLibrary`
parameter:

```dart
import 'package:nts/nts.dart';
import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart'
    show ExternalLibrary;

await NtsBridge.ensureInitialized(
  externalLibrary: ExternalLibrary.open('/absolute/path/to/libnts_rust.dylib'),
);
```

Flutter callers can keep using the bare
`await NtsBridge.ensureInitialized()` form: the Native Assets pipeline
supplies the load path before the relative fallback can fire.

Note that `externalLibrary` configures the *first* initialization
only. A later `ensureInitialized()` call passing a different library
*ignores* it, because the bridge is already initialized — so the call
site that owns the trusted path must be the one that runs first.
A disposal — `NtsBridge.dispose()`, or the raw `NtsRustLib.dispose()`
— does clear that state, and a call after it is a fresh first
initialization, but disposal is a teardown rather than a
reconfiguration hook: it invalidates everything the disposed bridge
was serving. Since 13.0 `NtsBridge.dispose()` also fails calls still
waiting at the bridge admission gate without dispatching them, as
described in the API table below; the raw `NtsRustLib.dispose()` does
not touch the gate.

Ignored is not the same as harmless. `ExternalLibrary.open` maps the
library synchronously, in its own constructor, so writing

```dart
import 'package:nts/nts.dart';
import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart'
    show ExternalLibrary;

final String untrustedPath = '/some/path/libnts_rust.dylib';

await NtsBridge.ensureInitialized(
  externalLibrary: ExternalLibrary.open(untrustedPath),
);
```

executes that library's load-time initializers even when the call
turns out to be a no-op — the argument is evaluated before
`ensureInitialized` runs at all. The hijack surface described above
is therefore closed by controlling where the *path* comes from, not
by relying on a later call being ignored: nominate one call site as
the initialization owner, and construct an `ExternalLibrary` only
there.

`NtsBridge.state` is not a substitute for that. It rules out a
completed initialization, not an in-flight one — an attempt that is
still awaiting its library load has not installed entrypoint state
yet, so `state` reads `uninitialized` for the whole of that window and
a second call site guarding on it maps its library anyway.

## Local checks for advancing verification floors

If you advance a trusted lower bound on each sync, keep one
`NtsClient.withBundledRevalidation()` and call `query` with
`VerificationTime.atLeast(floor)`. This constructor fixes trust to
`TrustMode.bundledOnly` and accepts either `cryptoPolicy`. The ordinary
`NtsClient(trustMode: TrustMode.bundledOnly)` does **not** opt in.

Exact cache hits still win. If the requested entry is absent, the client
can use a session for the same key-exchange host and port whose original
`atLeast` floor is strictly lower after rounding up to whole seconds.
A handshake at F can serve F+3 then F+1, but each draw needs a separate
check of the original chain and host against the bundled roots at
`max(system_now, floor)`. No check authorizes a draw below F.

The client keeps only complete chains of up to eight certificates and
64 KiB of DER per eligible session. A local draw does not renew the
24-hour idle lifetime. Missing evidence, an empty pool or a failed check
falls back to normal checkout within the original timeout. A local check
adds no key-exchange network time to `phaseTimings`; DNS for the UDP
exchange can still contribute. Measure around the call for total latency.

Each `query` on this client records a cutoff just before session lookup.
A successful query does not revoke eligibility for higher floors.
The client applies the cutoff **only if NTP authentication fails or a
stale-cookie notice (`NTSN`) matches the request**: immediately for an
authenticated `NTSN`, or after half a second with no genuine reply for a
failed tag or the usual unauthenticated `NTSN`.

In either case, `query` drops the failed session and returns an error
without retrying. For other sessions on the same client and key-exchange
endpoint, **installation order** determines the effect of that failure:

- Sessions installed before the cutoff can still serve their own policies,
  but no longer serve higher floors.
- Sessions installed after the cutoff remain eligible for higher floors
  if they pass the usual checks. For example, a concurrent warm-up can
  finish its handshake before the cutoff and install its session afterward.

**A local check does not prove fresh possession of the TLS key or detect
certificate rotation.** Use `warmCookies` for a fresh key exchange.
`getTime` and `getTimeStrict` also start with a warm-up. Live-clock and
`exact` queries, other trust modes and handshake sharing are unchanged.

## API summary

| Symbol | Purpose |
|--------|---------|
| `NtsBridge.ensureInitialized({externalLibrary, handler, forceSameCodegenVersion})` | **Recommended bootstrap.** Load the native dylib and wire the FRB v2 dispatch table on the calling isolate, or complete immediately when that is already done. Await before any other call, on every platform; safe to call repeatedly and concurrently, so it can live in a shared bootstrap path. Arguments configure the first initialization only. (Android-side `AndroidCertVerifier` JNI bootstrap is handled separately by the bundled `NtsPlugin` before `main()`; see "Initialization has two layers" above.) |
| `NtsBridge.state` | Which of `NtsBridgeState.uninitialized` / `.mock` / `.native` the bridge holds on this isolate. The split is *structural*, on the installed API's type, not by initialization route or by who supplied it: `.native` means a generated FFI dispatch implementation (a `BaseApiImpl`) is installed, so calls cross into the Rust core — including when a caller passed that generated implementation to `NtsRustLib.initMock()`. `.mock` means the installed API is not one, in practice a hand-written double. |
| `NtsBridge.dispose()` | Release the bridge's Dart-side resources, or do nothing when it was never initialized. Optional — the bridge is torn down with the process. It *is* a de-init: `NtsBridge.state` reads `.uninitialized` afterwards, and a later `NtsBridge.ensureInitialized()` runs a fresh attempt. New in 13.0: calls still awaiting bridge admission fail without dispatching, a legacy call with a `StateError` and a strict call (one given a `context`) with `NtsError.clockFault` at `ClockFaultStage.admission`; in 12.x and earlier they stayed parked and could hang. Calls already dispatched keep their slots until they return. |
| `NtsRustLib.init()` | Raw generated entrypoint, for callers that must supply their own `api:` or otherwise drive it directly. Rejects a call made while the entrypoint holds state, throwing a `StateError`; either `NtsBridge.dispose()` or the raw `NtsRustLib.dispose()` clears that state, so a call after disposal succeeds. Prefer `NtsBridge.ensureInitialized()`. |
| `ntsGetTime({required spec, trustMode, customRoots, cryptoPolicy, verificationTime})` | **Recommended entry point.** One-call convenience: fresh handshake + serial burst of up to `min(8, freshCookies)` queries, lowest-delay selection (the RFC 5905 peer delay when it falls inside the selection window `(0, roundTripMicros]`, which healthy samples normally do, else the measured round trip), `delay / 2` compensation. Returns `NtsSyncedTime`. Succeeds when at least one burst sample lands. A lost packet costs one sample, and a refusal ends the burst (both since 14.0; see [Lost packets, refusals and retries](#lost-packets-refusals-and-retries)). Tuning is fixed and internal: an 8-sample burst and one 8-second **total** budget shared across the handshake and every query; deployments needing different numbers compose `ntsWarmCookies` + `ntsQuery` directly. Passing a non-default `trustMode`, `customRoots`, or `cryptoPolicy` runs the warm+burst on a private, call-scoped `NtsClient` and disposes it before returning. |
| `ntsGetTimeStrict({required spec, required context, trustMode, customRoots, cryptoPolicy, verificationTime})` | Strict counterpart of `ntsGetTime`: the same warm + burst and budget, with every clock decision made on the supplied `StrictClockContext` and no fallback at any of them — the budget is metered on it, each sample is attributed by its native receipt stamp rather than by plausibility, and the result is anchored on it. A stamp must lie between the reading taken before the query was dispatched and the first reading taken on its return, equality allowed at both ends; since 13.0 a stamp ahead of that first reading fails the call at `attribution` even if a later reading would have caught up with it (10.0 through 12.x compared it with that later reading). Returns `StrictSyncedTime`. A clock decision that cannot be made fails the call with `NtsError.clockFault`. Requires a `StrictClockProvenance.native` context in production. |
| `ntsQuery({required spec, timeout = kDefaultTimeout, dnsConcurrencyCap = kDefaultDnsConcurrencyCap, bridgeConcurrencyCap = kDefaultBridgeConcurrencyCap, verificationTime, context})` | Advanced primitive: one authenticated NTPv4 exchange. Returns `NtsTimeSample`. `verificationTime` (optional `VerificationTime`) adjusts TLS certificate validity-window checks: `VerificationTime.exact(instant)` pins them to a fixed UTC instant (cold-start clock-skew rescue), while `VerificationTime.atLeast(floor)` enforces `max(system_now, floor)` at verification time (RTC-rollback defence without freezing expiry across DNS/TCP connect). `context` (optional `StrictClockContext`) meters the bridge queue wait on that context instead of `MonotonicClock`, so a fault there fails the call as `NtsError.clockFault` rather than falling back. |
| `ntsWarmCookies({required spec, timeout = kDefaultTimeout, dnsConcurrencyCap = kDefaultDnsConcurrencyCap, bridgeConcurrencyCap = kDefaultBridgeConcurrencyCap, verificationTime, context})` | Advanced primitive: force a fresh NTS-KE handshake. Returns `NtsWarmCookiesOutcome`. `verificationTime` and `context` carry the same semantics as on `ntsQuery`. |
| `ntsDnsPoolStats()` | Synchronous snapshot of the bounded DNS resolver pool counters (`inFlight`, `highWaterMark`, `recovered`, `refused`, `spawnFailed`). See ARCHITECTURE.md for the saturation signature. |
| `ntsTrustStatus()` | Synchronous snapshot (`NtsTrustStatus`) of the process-global trust-anchor diagnostic state. Seven observables: `defaultClientBackend` (resolved session backend most recently recorded by a default-singleton session checkout — session acquisition before NTP — or warm-cookies result; `null` until the first such event completes), four cumulative counters partitioning those recorded backend events by backend (`defaultBackendPlatformCount`, `defaultBackendHybridCount`, `defaultBackendWebpkiCount`, `defaultBackendCustomCount`; includes cache hits, waiters, and queries that fail after checkout, excludes failed KE attempts, and default-singleton `ntsGetTime` / `ntsGetTimeStrict` calls can contribute multiple events via their warm + burst sequence — not successful-query counts), `androidPlatformInitSucceeded` (static JNI bootstrap flag), and `androidHybridFallbackCount` (Android-only). Platform-irrelevant fields report sentinel values (`null` / `false` / `0`). Cheap enough for a UI poll loop. |
| `NtsClient({trustMode = TrustMode.platformWithFallback, customRoots, cryptoPolicy = CryptoPolicy.standard})` | Owned client with its own policy-scoped `(host:port, verificationTime)` session table — cookies, AEAD keys, and KE sessions are isolated from the default singleton and from other clients. Methods: `query` / `warmCookies` / `getTime` / `getTimeStrict` (per-client equivalents of the top-level functions, taking `VerificationTime?` for exact or floor-clamped checks and `StrictClockContext?`; `warmCookies`/`getTime` replace only the matching `verificationTime` policy's cached session), `invalidate(spec)` (drop every cached session for `spec`'s `host:port` across all `VerificationTime` policies) / `clear()` (drop all; both calls also detach handshakes already in flight, new in 13.0, which may finish for their current callers but cannot refill the table or serve later calls), `dispose()` (release the native handle and the whole session table eagerly instead of waiting for the GC finalizer — optional, idempotent, and distinct from `clear()` in that it ends the client rather than emptying it), and the `trustMode` and `cryptoPolicy` getters. `customRoots` is required (and only valid) when `trustMode` is `TrustMode.custom`. |
| `NtsClient.withBundledRevalidation({cryptoPolicy = CryptoPolicy.standard})` | Bundled-only client with [local checks for advancing verification floors](#local-checks-for-advancing-verification-floors) on `query`. New in 13.1. |
| `kDefaultTimeout` | Package default for `timeout` (`Duration(milliseconds: 5000)`). |
| `kDefaultDnsConcurrencyCap` | Package default for `dnsConcurrencyCap` (`4`, sized for mobile pthread-stack budgets — see the constant's dartdoc). |
| `kDefaultBridgeConcurrencyCap` | Package default for `bridgeConcurrencyCap` (`4`, sized to the smallest common mobile FRB worker pool — see the constant's dartdoc). |
| `NtsServerSpec({required host, required port})` | NTS-KE endpoint. Pass `port: 4460` for the standard NTS-KE port. |
| `NtsSyncedTime` | Synchronized clock returned by `getTime`: `utcUnixMicros` (compensated best sample at the anchor; since 13.0 `getTime` anchors on the very reading that compensated the sample, so a process pause before the call returns is not lost from `utcNow`, whereas 12.x and earlier anchored at construction, after that reading, and a directly constructed instance still does), `roundTripMicros` (winning sample), `samplesUsed`, `trustBackend`, `tlsKeyExchangeGroup`, `tlsCipherSuite`, `aeadId`, `offsetMicros` (winning sample's RFC 5905 θ), `jitterMicros` (burst RMS jitter ψ), `errorBoundMicros` (worst-case error at the anchor, root-distance recipe), `kissCode` (new in 14.0; nullable refusal kiss code when the server refused the rest of the burst), `utcNow` (sleep-aware monotonic projection immune to system clock changes and device suspend), `elapsedSinceSync`. Identity semantics — a live clock, not a value-type DTO. |
| `StrictSyncedTime` | Synchronized clock returned by `getTimeStrict`, bound to the `StrictClockContext` the call ran on. Same sample statistics and session details as `NtsSyncedTime` (`utcUnixMicros`, `roundTripMicros`, `samplesUsed`, `trustBackend`, `tlsKeyExchangeGroup`, `tlsCipherSuite`, `aeadId`, `offsetMicros`, `jitterMicros`, `errorBoundMicros`, `kissCode` — new in 14.0) plus the anchor's coordinate: `descriptor`, `generation`, `anchorMicros`. `utcNow()` / `elapsedSinceSync()` re-read the bound context and throw the `StrictClockError` that read raises — `StrictClockInvalidated` once the context has been retired — instead of falling back. `isValid` reports only invalidations already observed, as on `StrictClockContext`. |
| `MonotonicClock` | General-purpose sleep-aware monotonic time source: readings keep advancing across device deep sleep, unlike `Stopwatch` (`CLOCK_BOOTTIME` on Android/Linux, `mach_continuous_time` on iOS/macOS, `QueryInterruptTimePrecise` on Windows). The shared `MonotonicClock.instance` singleton is the same timeline the package uses internally; constructing an instance (or first accessing `MonotonicClock.instance`) while `NtsBridge.state` is `NtsBridgeState.uninitialized` throws a `StateError`. `nowMicros()`, `elapsedSince(startMicros)`. |
| `StrictClockContext` | **Preferred strict sleep-aware clock.** Where `MonotonicClock` is best-effort and carries no provenance, `StrictClockContext.resolve()` binds one explicit `ClockSourceDescriptor` and one live `generation` on the native bridge, with `provenance` `StrictClockProvenance.native`. `now()` returns a `StrictReading` on that coordinate; `elapsedSince(reading)` returns a `Duration` from any reading taken through the same bridge incarnation on the same coordinate and generation, rejecting a foreign one (`StrictClockSourceIncompatible` / `StrictClockDescriptorIncompatible` / `StrictClockGenerationIncompatible`) without reading the clock. A source fault or a regression throws a `StrictClockError` on that call and leaves the context permanently invalid; a lifecycle event (bridge reset, native generation advance, explicit `invalidate()`) makes the next `now()` / `elapsedSince()` throw `StrictClockInvalidated` — there is no `Stopwatch` fallback and no repair short of resolving a new context. `isValid` and `invalidationReason` report only invalidations the context has already observed — an explicit `invalidate()`, or a call that threw — not liveness: a bridge reset or generation advance not yet seen by a read leaves them unchanged until the next call fails. `resolve()` fails distinctly on an uninitialized bridge (`StrictClockUninitialized`), a hand-written mock (`StrictClockMockOnly`; tests use `resolveForTesting()`, whose contexts carry `testInjected` provenance) and an unsupported platform (`StrictClockUnsupported`). `exportReference(time, provider:)` / `bindReference(reference, provider:)` are the same-boot transfer surface: they carry a `StrictSyncedTime`'s reference reading — the winning sample's wire receipt, on an instance from `getTimeStrict` — between engines or processes of one boot as a `SameBootReference`. `exportReference` checks that the instance is bound to the exporting context; the public `StrictSyncedTime` constructor means wire-receipt provenance is the claim of whoever built the instance, so what is exported is its reference reading, which is always an instant that context attributed and that orders at or before a read taken during the export. `bindReference` first refuses a reference whose coordinate is not exactly compatible with `StrictClockDescriptorIncompatible` — an inexact mapping is never converted — and an unprovable boot scope is then refused with `StrictClockBootScopeUnavailable`; both leave the context valid, while a lifecycle or read failure invalidates it as any failed read does. Both are **explicitly unavailable as shipped** — `kApprovedBootScopeProviders` is empty, so a native context refuses with `BootScopeUnavailableReason.providerNotApproved` every call that reaches the provider step; the checks that precede it still fire first, so a `time` bound to another context is an `ArgumentError` and an incompatible reference a `StrictClockDescriptorIncompatible`. Local strict reads are unaffected. |
| `StrictClockError` | Sealed hierarchy every strict clock failure belongs to, for exhaustive `switch`ing. Thrown by `StrictClockContext.resolve()`, `now()`, `elapsedSince()`, `exportReference()` and `bindReference()` and by the `StrictSyncedTime` projections (`resolveForTesting()` throws the same errors once past its mock-only precondition; violating that precondition is a test-setup `StateError` outside the hierarchy): `StrictClockUninitialized`, `StrictClockMockOnly`, `StrictClockUnsupported`, `StrictClockSourceFault(kind: SourceFaultKind, detail: String, errno?)` (`errno` present exactly for `SourceFaultKind.syscallFailed`; the constructor throws `ArgumentError` on any other pairing, at runtime in every build mode), `StrictClockRegression(previous, observed)`, `StrictClockInvalidated(generation, reason: StrictClockInvalidationReason)`, `StrictClockUnknownSource`, `StrictClockSourceIncompatible`, `StrictClockDescriptorIncompatible`, `StrictClockGenerationIncompatible`, `StrictClockBootScopeUnavailable(reason: BootScopeUnavailableReason, providerId)` (raised only by `exportReference` / `bindReference`; it reports that same-boot scope could not be proven, not that the clock failed, so — like the three `Incompatible` subtypes before it, which are likewise raised without reading the clock — it leaves the context valid). Three further subtypes arise only while a call acquires a sample and reach the caller as the `fault` of an `NtsError.clockFault`, never from a context method: `StrictClockSuspendedInFlight` (the native core's per-sample verdict at `ClockFaultStage.receipt` that the device slept between send and receive — checked for every caller, so `ntsQuery` surfaces it with or without a `context`), and `StrictClockMissingReceipt` / `StrictClockForeignReceipt` (a sample with no native receipt stamp, or one from another generation or backend, at `ClockFaultStage.attribution` — raised only by the strict `getTimeStrict` surfaces, which are the only ones that attribute). A failure is only ever thrown, never returned in place of a reading. Two failures on the transfer surface sit outside the hierarchy, so an exhaustive `StrictClockError` catch does not cover them: the `ArgumentError` `exportReference` throws for a `StrictSyncedTime` bound to another context, and whatever `BootScopeProvider.current()` throws, which propagates unchanged — the transfer is abandoned and nothing is exported, adopted or invalidated. |
| `ClockSourceDescriptor` | The coordinate a `StrictClockContext` is bound to: `backend` (`ClockBackend.linuxBoottime` / `appleContinuous` / `windowsInterruptTime`), `semanticsVersion`, `conversionVersion`. Two descriptors are compatible when all three match, independent of package version. |
| `NtsTimeSample` | `utcUnixMicros`, `roundTripMicros`, `serverStratum`, `aeadId`, `freshCookies`, `phaseTimings`, `trustBackend`, `recvBoottimeMicros` (sleep-aware wire-level receipt stamp, taken as a strict read immediately after the UDP recv in the native worker; per-boot epoch, never persist), `recvClockGeneration` and `recvClockBackend` (the strict-clock generation and backend that read took — a stamp is attributed by comparing them with a `StrictClockContext`'s own, not by its numeric plausibility and not by assuming it shares `MonotonicClock`'s coordinate, since the best-effort clock can latch its `Instant` fallback while strict receipts stay on the native clock; `0` / `null` mark a fixture with no strict receipt), plus the RFC 5905 statistics `offsetMicros` (θ), `peerDelayMicros` (δ), `rootDelayMicros`, `rootDispersionMicros`, `serverPrecision`, plus `keWarnings` (non-fatal NTS-KE warning codes from the establishing handshake, RFC 8915 §4.1.4 record type 3, as raw `int` values — empty for every server observed in practice, since the IANA registry has no assignments as of RFC 8915; deliberately logged and surfaced rather than treated as fatal errors, deviating from §4.1.4), plus `tlsKeyExchangeGroup` and `tlsCipherSuite` (raw IANA TLS 1.3 code points negotiated during NTS-KE — e.g. `0x11ec` for `X25519MLKEM768`, `0x001d` for `X25519`, `0x1302` for `TLS_AES_256_GCM_SHA384` — or `null` in fixtures/mocks). `roundTripMicros` is the UDP-phase wall-clock cost; the four pre-NTP phases live on `phaseTimings`; `trustBackend` records which trust-anchor backend the post-handshake TLS verification chose. `keWarnings`, `tlsKeyExchangeGroup`, and `tlsCipherSuite` describe the handshake rather than the call, so like `trustBackend` — and unlike `phaseTimings` — they follow the session across cached-session queries instead of resetting. |
| `NtsWarmCookiesOutcome` | `freshCookies`, `phaseTimings`, `trustBackend`, `keWarnings`, `tlsKeyExchangeGroup`, `tlsCipherSuite`. The UDP phase does not run on this path, so only KE-pipeline timings are populated; `trustBackend`, `keWarnings`, `tlsKeyExchangeGroup`, and `tlsCipherSuite` carry the same per-handshake attribution as on `NtsTimeSample` (singleflight waiters inherit the leader's handshake values). |
| `PhaseTimings` | `dnsMicros`, `connectMicros`, `tlsHandshakeMicros`, `keRecordIoMicros`. Microsecond-resolution wall-clock breakdown of the four pre-NTP phases of an `ntsQuery` / `ntsWarmCookies` call. Phases this call did not run report `0`. Even with `roundTripMicros`, the sum excludes queueing and waiting for another call's handshake. Measure around the call for end-to-end latency. |
| `TimeoutPhase` | `bridgeSaturation`, `dnsSaturation`, `dnsSpawnFailed`, `dnsTimeout`, `connect`, `tls`, `keRecordIo`, `ntp`. Carried as the payload of `NtsError.timeout` so callers can attribute a budget exhaustion to a specific phase without parsing diagnostic strings. `bridgeSaturation` means the budget elapsed in the Dart gate or shared native worker queue before network work began and always carries a `null` `trustBackend`. |
| `NtsDnsPoolStats` | `inFlight`, `highWaterMark`, `recovered`, `refused`, `spawnFailed`. Process-wide pool counters; relaxed-atomic snapshot. `refused` counts admissions refused at the cap (`TimeoutPhase.dnsSaturation`); `spawnFailed` counts admitted lookups the OS then refused a worker thread for (`TimeoutPhase.dnsSpawnFailed`). |
| `NtsTrustStatus` | `defaultClientBackend`, `defaultBackendPlatformCount`, `defaultBackendHybridCount`, `defaultBackendWebpkiCount`, `defaultBackendCustomCount`, `androidPlatformInitSucceeded`, `androidHybridFallbackCount`. Returned by `ntsTrustStatus()`; the four `defaultBackend*Count` fields partition recorded default-singleton backend events (completed session checkouts before NTP, including cache hits, plus warm-cookies results, including waiters; failed KE attempts do not increment them, while queries failing after checkout still do, and default-singleton `ntsGetTime` / `ntsGetTimeStrict` can contribute multiple events). Per-counter monotonic across consecutive snapshots. |
| `TrustMode` | `platformWithFallback` (default; falls back to the `webpki-roots` static bundle on `build_with_native_verifier` failure, on Android when JNI bootstrap has not succeeded since 12.0.0, or on Android when a non-null `VerificationTime` is supplied since 13.0.0), `platformOnly` (refuses the silent fallback; each of those conditions surfaces as `NtsError.trustBackendUnavailable`), `bundledOnly` (validates only against the bundled `webpki-roots` static set — no platform-store consultation, eliminating TLS-inspection exposure at the cost of rejecting private/enterprise-CA certificates), `custom` (validates only against caller-supplied roots passed as `customRoots` on the `NtsClient` constructor, PEM or DER). Caller-selected at `NtsClient` construction; immutable for the life of the client. See the per-variant dartdoc for the Android `HybridVerifier`'s separate per-chain interaction. |
| `CryptoPolicy` | `standard` (default; offers hybrid `X25519MLKEM768` first with classical fallbacks, all TLS 1.3 cipher suites, and NTS AEADs `[17, 31, 15, 30]`), `strictPostQuantum` (fail-closed ML-KEM-only key exchange `X25519MLKEM768` / `SECP256R1MLKEM768` / `MLKEM1024` / `MLKEM768`, 256-bit-only TLS 1.3 cipher suites `TLS_AES_256_GCM_SHA384` / `TLS_CHACHA20_POLY1305_SHA256`, and 256-bit-only NTS AEADs `[17, 31]`; TLS 1.3 `CertificateVerify` and `rustls-webpki` chain validation still admit classical WebPKI + `ML-DSA-{44,65,87}`, while Android/Apple/Windows platform modes remain OS-dependent). Caller-selected at `NtsClient` construction (or per-call on `ntsGetTime` / `ntsGetTimeStrict`); immutable for the life of an `NtsClient`. |
| `VerificationTime` | Sealed policy (`VerificationTime.exact(DateTime)` / `VerificationTime.atLeast(DateTime)`, new in 13.0.0) controlling the timestamp used for TLS certificate validity-window checks (`null` uses the live system clock). `exact` replaces `now` unconditionally (cold-start clock-skew rescue; sub-second precision truncated); `atLeast` clamps `max(system_now, floor)` inside `verify_server_cert` (RTC-rollback defence; sub-second precision rounded up to whole seconds so `effective_now >= floor` holds). Pre-1970 system clocks are handled without panicking inside rustls's time provider (with `null`, pre-epoch readings fail cleanly as `NtsError.keProtocol`). Strictly honoured on leaf and intermediate certificates by `WebPkiServerVerifier` (`bundledOnly`, `custom`, Linux platform — note that `rustls-webpki` does not check trust-anchor validity windows, including for `customRoots`), and forwarded to full-chain OS verifiers on Apple (`SecTrustSetVerifyDate`, where upstream `rustls-platform-verifier` rejects effective times before `2001-01-01T00:00:00Z` with `FailedToGetCurrentTime` / `NtsError.keProtocol` in both platform modes without construction-time fallback — use `bundledOnly` or `custom` for earlier dates) and Windows (`FILETIME`, failing closed past `2185-07-21T23:34:33Z` to guard against upstream `u64` overflow — use `bundledOnly` or `custom` for later dates), where OS-level revocation/OCSP caching remains OS-dependent. On Android (new in 13.0.0), because `X509TrustManagerExtensions.checkServerTrusted` ties intermediate/root checks to the device clock, a non-null `VerificationTime` routes `platformWithFallback` to `WebPkiServerVerifier` (reporting `TrustBackend.webpkiRoots`) and fails closed on `platformOnly` with `NtsError.trustBackendUnavailable`. By default the cache and singleflight require exact `(host:port, verificationTime)` matching after rounding. Sub-second inputs that round to the same policy share a slot and entry. Only `NtsClient.withBundledRevalidation` can recheck an earlier floor for a query; handshakes remain separate across policies. |
| `TrustBackend` | `platform` (OS trust store: Conscrypt-backed `AndroidCertVerifier` on Android; `rustls-platform-verifier` on iOS, macOS, Windows, and Linux), `platformWithHybridFallback` (Android-only — platform verifier's view was overridden by the `webpki-roots` fallback because a non-timeout revocation check could not obtain a valid CRL/OCSP answer before the call deadline — including blocked CRLs, unreachable OCSP responders, or endpoint-less system-rooted leaves — or because a post-bootstrap JNI availability failure occurred as documented on `TrustMode.platformWithFallback`; up to 13.x this mode retried every `Revoked` verdict), `webpkiRoots` (`bundledOnly`, or `platformWithFallback` fallback on verifier construction failure, failed Android JNI bootstrap — including a stripped `AndroidCertVerifier` class or unavailable `AndroidCAStore` — since 12.0.0, or non-null `VerificationTime` on Android since 13.0.0; loses visibility into MDM / user-installed roots), `custom` (caller-supplied custom root certificates authenticated the chain). Carried per-handshake on `NtsTimeSample.trustBackend` / `NtsWarmCookiesOutcome.trustBackend`, also exposed process-globally via `NtsTrustStatus.defaultClientBackend`. |
| `NtsError` | Sealed class: `invalidSpec`, `network`, `keProtocol`, `ntpProtocol`, `authentication`, `timeout(TimeoutPhase)`, `noCookies`, `trustBackendUnavailable`, `internal`, `abiMismatch`, `clockFault(stage: ClockFaultStage, fault: StrictClockError, generation, trustBackend?)`. For `clockFault`, `trustBackend` identifies the backend attributed to the fault, when available. An admission fault can lack it even after a successful warm-up. `network` carries a `cause` (`NetworkErrorCause`, new in 14.0; diagnostic hint only — does not prove the device is offline). `keProtocol` carries a nullable `certReason` (`CertificateRejectionReason`, new in 14.0), set when `rustls` rejected the server certificate and `null` for other `keProtocol` failures; treat it as an unauthenticated diagnostic hint only, never as evidence of the current time. `ntpProtocol` carries a nullable `kissCode` (new in 14.0), set when the server refused the request. `clockFault` means the clock the call was bound to could not vouch for the result; every entry point can raise it, with or without a `context`, because the native core runs its own clock reads strictly for every caller. |
| `NetworkErrorCause` | `dnsFailure`, `unreachable`, `refused`, `connectionLost`, `other`. Carried on `NtsError.network` (new in 14.0); mapped from the failing step (`dnsFailure` for DNS errors or empty address lists) and `std::io::ErrorKind`, never from message text. On both TCP and UDP, when a multi-address host fails differently across candidates, the winning cause follows `connectionLost` > `refused` > `unreachable` > `other` (ties take the final attempt; `dnsFailure` runs before the address loop). On mixed multi-address TCP attempts, the winning candidate's diagnostic message is returned, and a final `TimedOut` yields `NtsError.timeout(phase: TimeoutPhase.connect)` when the shared call deadline is exhausted (otherwise an earlier non-timeout `NtsError.network` is surfaced). Diagnostic hint only — does not prove the device is offline: DNS failures can reflect a missing domain or broken resolver, and an on-path attacker or firewall can induce any of these causes. |
| `CertificateRejectionReason` | `expired`, `notYetValid`, `unknownIssuer`, `nameMismatch`, `revoked`, `other`. Carried as the nullable `certReason` of `NtsError.keProtocol` (new in 14.0) when `rustls` rejects the server certificate; mapped from the typed `CertificateError`, never from message text. `bundledOnly`, `custom`, and Linux platform mode use `webpki`, which distinguishes validity (`expired`, `notYetValid`), issuer (`unknownIssuer`), hostname (`nameMismatch`), and `other`; these modes do not check revocation and do not emit `revoked`. Android's package verifier (plus Rust hostname checking) checks leaf revocation in addition to chain validity, issuer, and hostname, and can emit all six variants (a non-null `VerificationTime` on Android routes `platformWithFallback` to `webpki`, without revocation checking). Apple (`Security.framework` via `rustls-platform-verifier` 0.7.1) does not separate expiry or not-yet-valid verdicts and reports `other`; Windows and other OS verifiers report what they distinguish and `other` otherwise. A rejected certificate is unauthenticated — anyone on the path can present one — so treat this value strictly as a diagnostic hint, never as evidence of the current time. |
| `ClockFaultStage` | `admission`, `handshake`, `session`, `udp`, `receipt`, `awaitResult`, `attribution`, `projection`. Carried on `NtsError.clockFault` to name where in the call the read that faulted served. The first five are native stages any call can report; the last three are Dart-authored and fire only on the strict surfaces (`ntsGetTimeStrict`, `NtsClient.getTimeStrict`, or `ntsQuery` / `ntsWarmCookies` given `context`). |

`ntsGetTime`, `ntsQuery`, and `ntsWarmCookies` ship as a hand-written
wrapper around the bundled FFI surface; consumers can omit `timeout`,
`dnsConcurrencyCap`, `bridgeConcurrencyCap`, and `verificationTime`
to inherit the package defaults, and future internal-only Rust
signature changes do not propagate as breaking call-site edits. See
[ARCHITECTURE.md][architecture]'s "Public API
stability layer" section for the contract.

Three tuning parameters deserve a short orientation here; the full
mechanics live in [ARCHITECTURE.md][architecture] ("Timeout
budget and bounded DNS", "Bridge admission gate") and in each
constant's dartdoc.

- **`timeout`** is a single wall-clock budget anchored at the
  start of the call: DNS, TCP connect, TLS handshake, KE record
  I/O, and the UDP exchange all draw from one shrinking deadline,
  so no phase can stretch the total cost past the caller's budget.
  The anchor is taken before the call is posted to the worker pool, so
  time spent queued, in the Dart gate or for a shared native worker,
  counts against the same budget.
  Exhaustion at any phase surfaces as `NtsError.timeout` carrying
  the `TimeoutPhase` that ran out, and a result that arrives at or
  after the deadline counts as exhaustion too: a handshake that
  completes then reports `keRecordIo`, a UDP reply `ntp`, never a late
  success (new in 13.0; earlier releases could accept a late
  completion). A timeout does not roll back a successful handshake:
  the session can still be cached for later calls and shared with
  callers whose deadlines have not expired.
  Timeouts below 1 ms are rejected. For valid timeouts, the FFI boundary
  rounds a fractional millisecond up to the next whole millisecond.
  `VerificationTime.exact`
  truncates sub-second precision (to whole milliseconds at FFI dispatch
  and whole seconds at the TLS verifier), and `VerificationTime.atLeast`
  rounds sub-second precision **up** (to whole milliseconds at FFI
  dispatch and whole seconds at the TLS verifier) so the effective
  lower bound is never earlier than the supplied floor — microseconds do
  not round-trip through either parameter.
- **`dnsConcurrencyCap`** (default **4**) bounds in-flight
  `getaddrinfo` worker threads process-wide. `getaddrinfo` is
  non-cancellable, so a stalled lookup is detached rather than
  killed; the cap bounds thread-stack accumulation when a resolver
  blackholes traffic. Values must lie in `1..4294967295` (`0` is
  rejected as `NtsError.invalidSpec`); saturation surfaces as
  `NtsError.timeout`.
- **`bridgeConcurrencyCap`** (default **4**) bounds how many of
  this package's calls occupy `flutter_rust_bridge` worker threads
  at once. Excess calls queue on the Dart side holding no worker;
  queue wait is charged against `timeout`, and a budget that
  expires in either the Dart gate or the shared native worker queue
  fails with `TimeoutPhase.bridgeSaturation` without starting network
  work. A timed-out native request still occupies its gate slot until
  a worker drains it. Same validation range as the DNS cap;
  the gate is isolate-local, while the DNS counter is process-wide.
  Since 13.0, `NtsBridge.dispose()` fails queued legacy calls with a
  `StateError`. If the clock that schedules queue checks fails, legacy
  waiters receive the original error (`NtsError.abiMismatch` for a
  recognised decoder failure). Catching only `NtsError` will not cover
  every legacy failure. In either case strict waiters receive
  `NtsError.clockFault` at `ClockFaultStage.admission`. Already dispatched
  calls keep their slots until they return.

The two caps compose rather than conflict: with the bridge cap at or
below the DNS cap (the defaults are both **4**), live calls alone
can never saturate the DNS pool. For high distinct-host fan-out,
raise both caps together; ARCHITECTURE.md covers the mixed-cap
admission semantics and the skewed-cap trade-offs.

## Running the examples

Everything above covers integrating `nts` as a library dependency in
your own app. The repository additionally ships runnable reference
surfaces under [`example/`](https://github.com/nick-llewellyn/nts/tree/main/example):

- **[`example/main.dart`][minimal]** — warms the session, runs a burst
  of authenticated queries and compensates the lowest-RTT sample.
  Includes an exhaustive `NtsError` switch.
- **Flutter GUI** (`example/lib/`) — visual showcase with a server
  catalog, favourites, region and post-quantum (`PQ`) filtering,
  `CryptoPolicy` and trust-mode selectors, negotiated handshake crypto
  status, and a unified live log:

  ```bash
  cd example
  flutter run -d macos -t lib/main.dart
  ```

  The GUI drives the real Rust bridge by default and falls back to
  an in-memory mock (with an explanatory banner) if the dylib cannot
  be loaded; pass `--dart-define=NTS_BRIDGE=mock` to opt into the
  mock explicitly. See the [GUI User Manual](https://github.com/nick-llewellyn/nts/blob/main/example/GUI_GUIDE.md)
  for navigation, the **NTS Query** / **Warm Cookies** / **Get Time**
  actions, the crypto-policy and legacy / strict / compare clock modes,
  and how to read the status banners.
- **Dart CLI** (`example/bin/nts_cli.dart`) — scriptable companion
  for batched probing, cron jobs, and CI smoke checks. See the
  [CLI User Manual](https://github.com/nick-llewellyn/nts/blob/main/example/CLI_GUIDE.md) for the positional host
  arguments and the `--port` / `--timeout` / `--crypto-policy` /
  `--trust-mode` / `--warm` / `--mock` / `--json` / `--exit-on-error`
  flags.

The GUI and CLI share formatting helpers as well as the Rust-backed
bridge; see the [example README](https://github.com/nick-llewellyn/nts/blob/main/example/README.md) for
the internal wiring.

## Version compatibility

`nts` depends on `flutter_rust_bridge` with an **exact** pin rather
than a caret range. The Dart code generated into `lib/src/ffi/` and
the Rust runtime crate linked into `libnts_rust` share a wire format
that upstream does not guarantee to be stable across minor versions.
A mismatched pair does not fail to compile or throw — it misreads
each other's memory layout, so the failure mode is silent memory
corruption. The pin makes the mismatch a resolution error instead.

The consequence is that your app's `flutter_rust_bridge` constraint
must admit exactly the version `nts` pins:

| `nts` version | Required `flutter_rust_bridge` |
|---|---|
| 9.3.x – 13.x | `2.13.0` |
| 9.2.x and earlier | `2.12.0` |

If your app does not depend on `flutter_rust_bridge` directly there
is nothing to do — pub resolves the transitive pin for you. If it
does, and resolution fails, match the constraint to the row above
rather than adding a `dependency_overrides` entry: an override
silences the resolver but reintroduces the corruption the pin exists
to prevent.

Matching `flutter_rust_bridge` pins across `nts` versions does **not**
make prebuilt `libnts_rust` binaries interchangeable: any release that
changes the FFI wire layout is incompatible with older binaries, and FRB
does not automatically rotate its content hash for every parameter-layout
change (for example, `nts` 13.0's tagged `VerificationTime` layout
explicitly rotates the bridge content hash via a versioned marker symbol
so mismatched binaries are rejected at startup). Non-Flutter callers
supplying a prebuilt library via `ExternalLibrary.open` must always
rebuild `libnts_rust` from the matching `nts` release's Rust sources
(when the content hash differs, loading a mismatched binary fails the
FRB content-hash check during `NtsBridge.ensureInitialized()` with a
`StateError` — catching `NtsError.abiMismatch` will not handle that
startup failure, as `abiMismatch` only wraps post-init codec decode
errors).

## Technical reference

For internals, contribution workflow, and operational tuning:

- **[CONTRIBUTING.md](https://github.com/nick-llewellyn/nts/blob/main/CONTRIBUTING.md)** — prerequisites, the branch
  and pull request loop, the quality gates a change must clear, and
  the code conventions this repository enforces.
- **[ARCHITECTURE.md][architecture]** — Dart ↔ FRB ↔ Rust layering,
  module-by-module breakdown of the Rust crate, and the repository
  layout.
- **[DEVELOPMENT.md](https://github.com/nick-llewellyn/nts/blob/main/DEVELOPMENT.md)** — Rust toolchain, regenerating
  FRB bindings via `check_bindings.dart` (which also serves as the
  drift gate), running Rust / Dart tests, and the `verbose_logs`
  Native Assets user-define for enabling `rustls` trace output.
- **[RFC 8915](https://datatracker.ietf.org/doc/html/rfc8915)** —
  Official IETF specification for Network Time Security.

## Contact

Maintainer: Nicholas Llewellyn — `nllewelln@gmail.com`. For bugs and
feature requests, prefer
[GitHub issues](https://github.com/nick-llewellyn/nts/issues); for
private security reports, see [`SECURITY.md`](https://github.com/nick-llewellyn/nts/blob/main/SECURITY.md).

## License

MIT. See [`LICENSE`](https://github.com/nick-llewellyn/nts/blob/main/LICENSE).

[architecture]: https://github.com/nick-llewellyn/nts/blob/main/ARCHITECTURE.md
[changelog]: https://github.com/nick-llewellyn/nts/blob/main/CHANGELOG.md
[minimal]: https://github.com/nick-llewellyn/nts/blob/main/example/main.dart
