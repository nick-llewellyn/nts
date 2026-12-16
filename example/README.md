# nts_example

The [`nts`](../) RFC 8915 example app and command-line tools share the
same Rust-backed bridge:

- `example/main.dart` — warms a session, runs a serial burst of
  authenticated queries and compensates the lowest-RTT sample.
  Includes an exhaustive `NtsError` switch.
- a Flutter GUI (`lib/`) — the visual showcase, with a server catalog,
  favourites, region and post-quantum (`PQ`) filtering, `CryptoPolicy`
  and trust-mode selectors, and a unified terminal-style live log;
- a Dart CLI (`bin/nts_cli.dart`) — a scriptable companion for batched
  probing, cron jobs, and CI smoke checks;
- a Dart CLI (`bin/nts_health.dart`) — a catalog health auditor that
  probes every entry in a server-list file and prints an aggregated,
  removal-oriented report (usage in
  [CLI: `bin/nts_health.dart`](#cli-binnts_healthdart));
- a Dart CLI ([`bin/nts_manifest.dart`](#cli-binnts_manifestdart)) —
  exports a JSON manifest of healthy servers grouped by region.

The GUI and `nts_cli` render the same multi-line `ntsQuery` results
using `lib/src/state/nts_format.dart` (see [Shared formatting](#shared-formatting)).
`nts_health` and `nts_manifest` aggregate probes instead.

## Project layout

A single Dart package (`nts_example`) lets the GUI, the three CLIs and
their tests reuse the mock bridge and formatting helpers. The GUI and
both catalog tools also share a YAML parser. Two constraints explain why
the CLI tools are not a separate package and why their logic lives
*beside* the GUI's rather than next to the `bin/` scripts:

- A `bin/` entry point can only import support code via
  `package:nts_example/…`, which resolves to `lib/`. Logic shared by two
  binaries and the test suite therefore has to live under `lib/`, not in
  `bin/`.
- pub.dev renders exactly one `example/` per package. Splitting the CLIs
  out would drop them from the package page (or force the shared core
  into a third package both sides depend on).

The Dart code (asset, native-build, and platform-runner directories
omitted) sorts into CLI-only, GUI-only, and shared:

```text
bin/
  nts_cli.dart      — CLI entry: probe hosts passed on the command line
  nts_health.dart   — CLI entry: audit a server-list file, rank by health
  nts_manifest.dart — CLI entry: export healthy regional endpoints as JSON
lib/
  main.dart         — GUI entry (flutter run -t lib/main.dart)
  src/
    cli/            — CLI-only:  bridge_loader (dylib / mock wiring),
                                 clock_run (nts_cli --clock-mode),
                                 catalog_tool_args (load and probe a catalog)
    health/         — CLI-only:  probes, verdicts and health reports
    manifest/       — CLI-only:  regional selection and JSON construction
    data/           — shared:    server_entry, server_catalog (parseServerYaml),
                                 post_quantum_hosts (kKnownPostQuantumHosts)
                      GUI-only:  server_loader (Flutter asset wrapper)
    state/          — GUI state; nts_format.dart is the shared format layer,
                      clock_mode.dart is the shared (pure-Dart) clock enum
    mock_api.dart   — shared:    in-memory bridge (GUI + all three CLIs)
    theme/  widgets/  home_page.dart  — GUI-only
main.dart           — top-level warm-then-burst sample (example.md)
```

`bin/nts_health.dart` and `bin/nts_manifest.dart` both call
`loadAndProbeCatalog` in `lib/src/cli/catalog_tool_args.dart`. They use
`lib/src/health/` and the shared catalog parser and formatting helpers;
nothing under `theme/`, `widgets/`, or `home_page.dart` is on the CLI
path. `bin/nts_cli.dart` is the same minus `health/` and the catalog
parser, plus `lib/src/cli/clock_run.dart` and
`lib/src/state/clock_mode.dart`. Those two stay free of Flutter on
purpose: `app_state.dart` pulls Flutter in, which a plain `dart run`
cannot compile, so the CLI never imports it.

## User Documentation

If you just want to use the app or the CLI rather than read about how
they're put together, two task-focused manuals strip the implementation
detail out and walk through the user-facing behaviour:

- [GUI User Manual](GUI_GUIDE.md) — navigating the server catalog,
  searching / filtering (including `PQ`) / favouriting, selecting a
  crypto policy and clock mode, driving the **NTS Query**,
  **Warm Cookies**, and **Get Time** actions, reading the live log, and
  interpreting the status banners.
- [CLI User Manual](CLI_GUIDE.md) — invoking `bin/nts_cli.dart`, the
  positional host arguments, the `--port` / `--timeout` / `--dns-cap` /
  `--warm` / `--mock` / `--json` / `--exit-on-error` flags, the
  `--crypto-policy` flag, the `--trust-mode` / `--custom-roots` /
  `--require-trust-backend` trust-anchor flags, and how to read the
  round-trip, AEAD, and TLS key-exchange / cipher fields in the
  terminal output.

The remainder of this README is the developer-facing reference:
architecture, bridge modes, dylib loading, and toolchain notes.

## Default Server Catalog

The server list is loaded dynamically from the bundled YAML asset
`assets/nts-sources.yml` at startup — there is no hard-coded fallback
list anywhere in the Dart sources. Edit, replace, or extend that file
to change the catalog the GUI offers; if it fails to load or contains
zero usable rows, the app surfaces an empty-catalog state and the
action buttons stay disabled rather than silently reverting to a
preset.

Each hostname must be unique across the entire catalog, even across
regions. The parser takes the visible label of a Markdown link and ignores
surrounding whitespace, DNS case and a final root dot for comparison.
For example, `Time.Example.` and `[time.example](https://example.org)`
conflict. Remove the duplicate rather than relying on row order:
`nts_health` and `nts_manifest` exit `64` before probing.

In `nts_manifest` JSON, `vm` remains a boolean for existing readers. The
GUI still marks only explicitly listed VMs. Read both fields to tell a
negative answer from missing information:

| Catalog `vm`          | Manifest `vm` | Manifest `vm_known` |
| --------------------- | ------------- | ------------------- |
| `true`                | `true`        | `true`              |
| `false`               | `false`       | `true`              |
| Missing or non-boolean | `false`      | `false`             |

If an older manifest omits `vm_known`, `vm: false` alone is inconclusive.

The bundled file is a curated subset of the community-maintained
[jauderho/nts-servers](https://github.com/jauderho/nts-servers) list,
not a mirror of it. Its header comment records the upstream commit it
was last reviewed against, the rules for leaving servers out
(distro-only servers, pool names, and servers that fail
[`nts_health`](#cli-binnts_healthdart)), and the upstream BSD 3-Clause licence.
Check new upstream entries against those rules rather than copying the
upstream file over it.

A few representative entries from the bundled file, useful as
copy-paste targets when you're driving the CLI directly:

| Host                  | Port | Operator                              |
| --------------------- | ---- | ------------------------------------- |
| `time.cloudflare.com` | 4460 | Cloudflare, Inc.                      |
| `nts.netnod.se`       | 4460 | Netnod AB (Stockholm)                 |
| `ptbtime1.ptb.de`     | 4460 | Physikalisch-Technische Bundesanstalt |

All three speak NTS-KE on TCP/4460 and AEAD-NTP on UDP/123 with
`aead-aes-siv-cmac-256` (IANA AEAD id 15). Any other RFC 8915 host
can be added to the YAML (or, for the CLI, passed straight on the
command line) without code changes.

---

## Flutter GUI

### Architecture

```text
main.dart        → bootstrap (bridge init, catalog load, favourites hydrate;
                   unreadable preferences become a Log warning, not a crash)
                   ↓
src/state/       → AppState + NtsController + LogBuffer (signals-based)
                   ↓
src/widgets/     → ServerListView, ActionPanel, LogView, FilterBar
```

State is mediated through the `signals` package: the log buffer, the
filter chips, and the favourites set are all `Signal`s, so widgets
rebuild reactively without any manual `setState` plumbing. The
`NtsController` is re-entrant — concurrent `ntsQuery` /
`ntsWarmCookies` / `getTime` calls overlap freely and stream results
into the log as they complete, in completion order rather than
dispatch order.

The controller holds one `NtsClient` and re-mints it whenever the trust
mode, crypto policy, or custom roots change, since all three are
construction-time parameters on the Rust side. Each superseded client is passed to
`NtsClient.dispose()` rather than left to the GC finalizer, and
`NtsController.dispose()` — called from the `State` that owns the
controller in `main.dart` — cancels the signal subscriptions and
releases the final one. An action whose client is disposed before its
bridge call is admitted surfaces as a `WARN` log line naming the
supersession; calls already executing natively complete normally and
are discarded by the controller's staleness check. If the app widget is
handed a different `AppState`, its `State` disposes the old controller,
builds one for the new state and keys the home page by it, so the Log
view rebinds to the new log instead of following the old one.

### Visual identity

The Material 3 theme is seeded from the indigo brand colour (`0xFF3F51B5`)
and explicitly pins the `AppBar` and the filled / elevated button
backgrounds to that raw seed so the brand colour reads as saturated
royal blue rather than the desaturated tonal variant M3 would otherwise
generate. Amber (`Colors.amber.shade400/600/800`) is reserved for the
favourite stars and `WARN`-level log entries — the two-temperature
palette is deliberate.

### Bridge modes

The Rust dylib is built and bundled automatically by the package's
Native Assets build hook (`../hook/build.dart`), which invokes `cargo
build --release` for the active target via `native_toolchain_rust`.
The hook resolves the toolchain through rustup from the pin in
`rust/rust-toolchain.toml` (currently Rust 1.100.0), auto-installing
it and the platform's cross-compile target on first use — so the
only setup is having `rustup` on your `PATH`, per the root README's
[Prerequisites](../README.md#prerequisites). No manual `cargo build`
is required when running through `flutter run`.

Default boot is the **real bridge** — `NtsBridge.ensureInitialized()`
resolves `libnts_rust` through the bundled native asset and the
buttons drive the actual RFC 8915 client against the chosen NTS-KE
server. Pass `-t lib/main.dart` so Flutter targets the GUI entry point
rather than the top-level `main.dart` (the warm-then-burst example):

```bash
fvm flutter run -d macos -t lib/main.dart
# or, for Linux / Android / iOS:
fvm flutter run -d linux -t lib/main.dart
```

The same target spelled from the repo root is
`-t example/lib/main.dart`.

To exercise the UI without network, switch to the in-memory fake via
the `NTS_BRIDGE` dart-define:

```bash
fvm flutter run -d macos -t lib/main.dart --dart-define=NTS_BRIDGE=mock
```

The dart-define selects the bridge at runtime only; it does not skip
the build hook. A missing rustup, or a host triple not pinned in
`rust/rust-toolchain.toml`, fails the hook in either mode, so
`flutter run` stops with a build error before the app starts.

If bridge initialization throws at startup instead, what happens
depends on how far it got:

* **Failed before installing anything** — the library failed to load
  or its codegen version did not match. The app falls back to the mock
  so the rest of the UI stays usable: a banner reports the load error
  and the header label switches to `mock (load failed)`. A long error
  scrolls inside the banner, which takes at most a third of the height.
* **Failed after installing** — a Rust-side initializer threw once FRB
  had already taken the entrypoint. That state cannot be replaced in
  the process and no mock can stand in for it, so the app renders a
  scrollable `Bridge unavailable` screen carrying the error rather than a
  UI whose every action would throw.

Passing `--dart-define=NTS_BRIDGE=mock` selects the mock up front
instead — no banner, plain `mock` label.

### Verbose Rust logs

By default the build hook compiles the crate in release mode with the
`log-strip` Cargo feature active, so only `warn!` / `error!` events
survive in the binary. To see `rustls` handshake traces and the
crate's `info!` / `debug!` events, flip the `verbose_logs` Native
Assets user-define in this app's `pubspec.yaml` to `true`, run
`flutter clean`, and rebuild; restore `false` before committing. The
full mechanics — the profile / feature matrix and per-platform log
sinks — live in
[DEVELOPMENT.md](../DEVELOPMENT.md#rust-log-verbosity).

### Tests

```bash
fvm flutter test
```

Covers the catalog loader, region filtering, the format helpers, and a
widget smoke test that boots the home page under `MockNtsApi` and
asserts the log funnel behaviour.

---

## CLI: `bin/nts_cli.dart`

Standalone Dart entry point that drives the same `nts`
surface as the GUI but renders to stdout/stderr. Useful for batched
probing, cron jobs, CI checks, or quick smoke tests in environments
where launching Flutter is overkill.

The CLI does **not** consult the GUI's bundled YAML catalog and has no
built-in server list of its own — every host you want to probe is a
positional argument. Any RFC 8915 NTS-KE endpoint is fair game; the
hosts in the [Default Server Catalog](#default-server-catalog) above
are convenient starting points but in no way special.

### Prerequisite — build the host-arch dylib

`dart run` runs the Native Assets build hook just as `flutter run`
does (on every supported SDK, Dart ≥ 3.13 / Flutter ≥ 3.47), so
rustup must be on your `PATH` even for `--mock` runs. Only a Flutter
app build, though, bundles the library the hook compiles where the
bridge can load it. The CLI instead loads the dylib explicitly via
`ExternalLibrary.open(path)`, so the binary must exist on disk before
the first non-mock invocation:

```bash
cd ../rust
cargo build --release
```

Run it from inside `rust/` so cargo picks up the
`rust-toolchain.toml` pin — rustup resolves and auto-installs the
pinned toolchain (currently Rust 1.100.0), so no manual toolchain
selection is needed, the same as the GUI path.

The build drops `libnts_rust.{dylib|so|dll}` into
`rust/target/release/`. The CLI auto-locates that path when invoked
either from `example/` or from the repo root; pass `--library
<absolute-path>` to override, or `--mock` to skip dylib loading
entirely (the build hook still runs).

### Usage

```text
Usage: nts_cli [options] <host> [<host>...]
-p, --port                    TCP port for NTS-KE on every host (default: 4460).
                              (defaults to "4460")
-t, --timeout                 Per-request timeout in milliseconds. Single global
                              wall-clock budget that spans DNS, NTS-KE (TCP
                              connect, TLS handshake, record I/O) and the
                              AEAD-NTPv4 UDP exchange as one shrinking deadline.
                              (defaults to "5000")
-l, --library                 Path to a prebuilt nts_rust dylib. If
                              omitted, falls back to rust/target/release/.
    --dns-cap                 Ceiling on the package's process-wide pool of
                              in-flight DNS resolver workers (package default:
                              4, sized for mobile). If omitted, sized up to the
                              host fan-out so a multi-host run cannot
                              self-saturate the pool; values below the fan-out
                              can surface dnsSaturation fast-fails.
    --trust-mode              TLS trust-anchor policy for every handshake this
                              run initiates. Left at platform-with-fallback,
                              whether by omission or passed explicitly, the
                              run goes through the package's process-wide
                              default client; any non-default value mints
                              one call-scoped NtsClient for the batch.
                              [platform-with-fallback, platform-only,
                              bundled-only, custom]
    --custom-roots            Path to a PEM certificate bundle or a single
                              DER-encoded certificate. Required by
                              --trust-mode=custom, and rejected with every
                              other mode.
    --crypto-policy           Cryptographic policy for every handshake this
                              run initiates (standard: hybrid PQ preferred
                              with classical fallback; strict-post-quantum:
                              ML-KEM key exchange, 256-bit TLS 1.3 cipher
                              suites, and 256-bit NTS AEADs [17, 31] only).
                              [standard, strict-post-quantum]
    --require-trust-backend   Assert that every call resolves this
                              trust-anchor backend. A host whose call
                              resolved a different one reports
                              TrustBackendMismatch instead of its success
                              or of the failure that reported the
                              backend, which counts as a failure for
                              --exit-on-error. A failure that fired
                              before resolution reports no backend and
                              keeps its own error type.
                              [platform, platform-with-hybrid-fallback,
                              webpki-roots, custom]
    --clock-mode              Run getTime / getTimeStrict instead of a raw
                              query. legacy: NtsClient.getTime on the
                              best-effort MonotonicClock. strict:
                              getTimeStrict bound to one resolved strict
                              clock, failing closed (exit 69 if none can be
                              resolved, which is always the case under
                              --mock). compare: both against each host,
                              plus a one-line comparison of the two
                              projections. Cannot be combined with --warm,
                              --timeout or --dns-cap: these calls warm
                              their own cookies and run on a fixed budget
                              with fixed concurrency caps.
                              [legacy, strict, compare]
    --verification-time       ISO-8601 instant, with a zone (for example
                              2026-06-01T00:00:00Z), to pin certificate
                              validation to instead of the device clock
                              (VerificationTime.exact). Applies to every
                              mode. Cannot be combined with
                              --min-verification-time.
    --min-verification-time   ISO-8601 instant, with a zone (for example
                              2026-06-01T00:00:00Z), enforcing a lower
                              bound max(device_clock, floor) during
                              certificate validation
                              (VerificationTime.atLeast). Applies to every
                              mode. Cannot be combined with
                              --verification-time.
-w, --warm                    Run ntsWarmCookies instead of ntsQuery.
    --mock                    Use the in-memory mock bridge (no native dylib
                              required).
    --json                    Emit NDJSON (one JSON object per line) instead of
                              human log lines. Success goes to stdout, failures
                              to stderr.
    --exit-on-error           Exit with status 1 if any host produced a warn or
                              error result. Default exits 0 regardless of
                              per-host outcomes.
-h, --help                    Show this help.
```

### Examples

All examples assume the working directory is `example/` at the repo
root.

Single-host query against the real bridge:

```bash
fvm dart run bin/nts_cli.dart time.cloudflare.com
```

Concurrent query against several hosts — results stream in completion
order (typically reflecting RTT):

```bash
fvm dart run bin/nts_cli.dart nts.netnod.se time.cloudflare.com ptbtime1.ptb.de
```

Check NTS-KE and the number of fresh cookies without querying time.
The session ends with the process; a later invocation cannot reuse it:

```bash
fvm dart run bin/nts_cli.dart --warm nts.netnod.se
```

Tighter timeout budget (default `5000` ms) — a single shrinking
wall-clock deadline across DNS, NTS-KE, and the NTP exchange (see
["Timeout budget and bounded
DNS"](../ARCHITECTURE.md#timeout-budget-and-bounded-dns)) — useful
when you want a fast-fail probe in CI:

```bash
fvm dart run bin/nts_cli.dart --timeout 2000 time.cloudflare.com
```

Non-default port (some operators expose NTS-KE on a non-standard
listener):

```bash
fvm dart run bin/nts_cli.dart --port 4461 nts.example.test
```

Use `--mock` to skip loading the dylib and contacting hosts. The Native
Assets build hook still needs `rustup`. Simulated queries and warm-ups
check TLS host syntax before choosing a backend: use a DNS name or bare
IP address (`::1`, not `[::1]`). A malformed host such as `a..b` yields
`InvalidSpec`, not a simulated negotiation failure.

```bash
fvm dart run bin/nts_cli.dart --mock nts.netnod.se time.cloudflare.com
```

Pin to a custom dylib location (overrides the auto-locator):

```bash
fvm dart run bin/nts_cli.dart \
    --library /opt/nts/libnts_rust.dylib \
    nts.netnod.se
```

CI-friendly probe — NDJSON to stdout, non-zero exit on any host
failure:

```bash
fvm dart run bin/nts_cli.dart --json --exit-on-error \
    nts.netnod.se time.cloudflare.com
```

Probe under a non-default trust-anchor policy and assert the backend
each call resolved. A non-default `--trust-mode` mints one
call-scoped `NtsClient` for the batch instead of routing through the
package's default client:

```bash
fvm dart run bin/nts_cli.dart --exit-on-error \
    --trust-mode bundled-only --require-trust-backend webpki-roots \
    time.cloudflare.com
```

Against a private CA, pass the roots explicitly:

```bash
fvm dart run bin/nts_cli.dart \
    --trust-mode custom --custom-roots /etc/nts/internal-ca.pem \
    nts.internal.example
```

Require strict post-quantum ML-KEM key exchange and 256-bit ciphers
(fail closed against classical-only servers):

```bash
fvm dart run bin/nts_cli.dart --exit-on-error \
    --crypto-policy strict-post-quantum \
    time.xargs.org
```

Take an attributed, fail-closed reading from the strict clock and compare
it with the best-effort legacy clock at the same instant (`legacy` and
`strict` run one of the two; see
[CLI_GUIDE.md](CLI_GUIDE.md#clock-modes)):

```bash
fvm dart run bin/nts_cli.dart --clock-mode compare time.cloudflare.com
```

### Sample output

With `--mock time.cloudflare.com` (simulated, not a live handshake):

```text
2026-12-16T09:21:29.893170Z INFO  nts_query [time.cloudflare.com]  Starting query
2026-12-16T09:21:29.945278Z INFO  nts_query [time.cloudflare.com]  OK  rtt= 40.00ms  stratum=1  utc=2026-12-16T09:21:29.942947Z
    └─ aead=AES-SIV-CMAC-256(15)  cookies=1  trust=platform  kx=X25519(0x001d)  cipher=TLS_AES_256_GCM_SHA384(0x1302)
2026-12-16T09:21:29.945756Z INFO  nts_dns_pool [-]  DNS pool  refused=0  spawn-failed=0
    └─ recovered=0  in-flight=0  high-water=0 (process lifetime)
```

`INFO` lines go to stdout; `WARN` (network / timeout / spec / no-cookies
errors) and `ERROR` (authentication / KE protocol / NTP protocol /
internal errors) go to stderr.

### DNS pool report

Every run ends with a `nts_dns_pool` record summarising the bounded DNS
resolver pool over the batch. The `host` field is `-` because the
counters are process-global and belong to the run, not to any one host.

`refused` and `spawn-failed` are the pair worth reading. Both collapse
onto `NtsError.timeout` on the error channel (as
`TimeoutPhase.dnsSaturation` and `TimeoutPhase.dnsSpawnFailed`). The
error text names the phase and calls it a local refusal rather than a
missed deadline; the counters say how often each happened:

| Counter climbing | Meaning                                           | Action                        |
| ---------------- | ------------------------------------------------- | ----------------------------- |
| `refused`        | `--dns-cap` is the binding constraint             | Raise `--dns-cap`             |
| `spawn-failed`   | The OS refused a worker thread (`EAGAIN`/`ENOMEM`) | Raising the cap makes it worse |

`refused`, `spawn-failed` and `recovered` are reported as a delta
against a snapshot taken before the fan-out — the underlying counters
are cumulative since process start, so a single post-batch reading
could not attribute anything to this invocation. `in-flight` (a live
gauge) and `high-water` (a process-lifetime maximum) are reported
absolutely instead; differencing either would produce a number with no
meaning.

### Exit codes

| Code | Meaning                                                                  |
| ---- | ------------------------------------------------------------------------ |
| `0`  | Bridge initialised; every host completed (success or failure)            |
| `1`  | `--exit-on-error` was passed and at least one host produced warn / error, including a `--require-trust-backend` mismatch |
| `64` | Argument error (bad `--port`, `--timeout`, `--dns-cap`, `--crypto-policy`, `--clock-mode`, `--verification-time` or `--min-verification-time`, both verification-time flags together, missing hosts, unreadable or unusable `--custom-roots`, an invalid `--trust-mode` / `--custom-roots` pairing, or `--clock-mode` combined with `--warm`, `--timeout` or `--dns-cap` — checked before the bridge loads, so it wins over `70`) |
| `69` | `--clock-mode strict` or `compare` was requested and no strict clock could be resolved (always the case under `--mock`); no host was contacted |
| `70` | Bridge load failure (no dylib found, `NtsRustLib.init` threw)               |

By default the exit code does **not** reflect per-host failures — a
run where every host produced a `WARN` still exits `0` provided the
bridge itself initialised. Pass `--exit-on-error` to opt into the
stricter "any failure is a failure" semantics commonly expected by CI
runners.

### JSON output

`--json` swaps the human log format for newline-delimited JSON
(NDJSON). Once the run starts, each line is an object with a stable envelope
(`ts`, `level`, `source`, `host`, `event`) plus event-specific
fields. `success` events for `nts_query` carry the parsed sample;
`error` events carry the `error_type` variant tag (`Network`,
`Timeout`, `Authentication`, …), the human `message`, and the
`severity`. Stdout also contains starts for failed hosts and pool
statistics. Filter with `jq -r 'select(.event == "success") | .host'`;
filter `source` too when comparing clocks. A stale but usable library
produces one `bridge_warning` event on stderr, not a failed host. Usage
and fatal setup errors remain text.

Only `nts_query` and `nts_warm_cookies` successes include `ke_warnings`,
the raw NTS-KE warning codes (RFC 8915 §4.1.4), empty if none. Clock-mode
JSON omits that field and the negotiated TLS and AEAD details, even
though text mode can display the winning sample's `kx=`, `cipher=` and
`aead=`. Use a raw `nts_query` for those fields in JSON. See
[event schemas](CLI_GUIDE.md#json-output).

The corresponding flags add `trust_mode`, `crypto_policy`,
`required_trust_backend`, `clock_mode`, `verification_time` or
`min_verification_time` to every record, including `dns_pool_stats`.
The last two are mutually exclusive requested inputs, not evidence of
verification. `--mock` marks every JSON event on both streams with
`"simulated": true`; simulated results involve no TLS or certificate
checks. Native events omit that key.

A `--require-trust-backend`
mismatch arrives as an `error` event whose `error_type` is
`TrustBackendMismatch` — distinct from every `NtsError` tag — carrying
the resolved `trust_backend` alongside the demanded
`required_trust_backend`. A call that resolved the wrong backend and
*then* failed reports the mismatch rather than the `NtsError` it
surfaced as, since the attribution rides on the error too. The initial
backend is resolved before any DNS, connect, or TLS I/O, so this
asserts which anchor set the call was configured with, not that a chain
was verified against it — an unreachable host can mismatch. On native Android,
`platform-with-hybrid-fallback` is the one value resolved later, when
the fallback verifier accepts a chain during TLS, so that one does
evidence a verified chain.

The trailing DNS pool report cannot be a human-readable block in this
mode without corrupting the one-object-per-line stream, so it is
emitted as one more record with `event` set to `dns_pool_stats`,
carrying the same counters described under
[DNS pool report](#dns-pool-report).

```text
{"ts":"…","level":"INFO","source":"nts_query","host":"nts.netnod.se","event":"start"}
{"ts":"…","level":"INFO","source":"nts_query","host":"nts.netnod.se","event":"success","utc_unix_micros":…,"utc":"…","rtt_micros":68570,"stratum":1,"aead_id":15,"aead_label":"AES-SIV-CMAC-256(15)","cookies":2,"trust_backend":"platform","tls_kx_group":29,"tls_kx_group_label":"X25519(0x001d)","tls_cipher_suite":4866,"tls_cipher_suite_label":"TLS_AES_256_GCM_SHA384(0x1302)","ke_warnings":[]}
{"ts":"…","level":"INFO","source":"nts_dns_pool","host":"-","event":"dns_pool_stats","refused":0,"spawn_failed":0,"recovered":2,"in_flight":0,"high_water_mark":2}
```

---

## CLI: `bin/nts_health.dart`

A catalog **health auditor**. Where `nts_cli` probes hosts you name on
the command line and streams a per-host log, `nts_health` is pointed at
a *server-list file* — the same YAML schema as
`assets/nts-sources.yml` — probes **every** entry, and prints one
aggregated report designed to weed the catalog. Servers that don't
reply, fail the NTS/NTP protocol checks, or answer with non-standard
parameters (a non-baseline AEAD, an unusable stratum, or a wildly-off
clock) are bucketed and surfaced as a **Suggested removals** list;
healthy servers are ranked by median round-trip time.

The core `nts` library ships no server list — this is example-app
tooling only. It only *reads* the file it is given and never mutates the
curated catalog.

### Prerequisite — the host-arch dylib (same as `nts_cli`)

Identical to `nts_cli`: `dart run` runs the Native Assets build hook
(so rustup is required), but the tool does not load the library the
hook builds, so the dylib must exist on disk before the first
non-mock invocation. Build it once with `cargo build --release` from
`rust/` (full detail in the
[`nts_cli` prerequisite](#prerequisite--build-the-host-arch-dylib)
above), or pass `--mock` to skip dylib loading entirely.

### Usage

```text
Usage: nts_health [options] <path-to-server-list.yml>
-p, --port                  TCP port for NTS-KE on every host.
                            (default: 4460)
-t, --timeout               Per-request timeout in milliseconds (one
                            global deadline). (default: 5000)
-n, --samples               Probes per host; the median RTT is reported.
                            (default: 3)
-c, --concurrency           Max hosts probed in parallel. (default: 8)
    --offset-threshold-ms   Flag a host as non-standard if |clock offset|
                            exceeds this. (default: 1000)
    --dns-cap               Ceiling on the package's process-wide pool
                            of in-flight DNS resolver workers (package
                            default: 4, sized for mobile). If omitted,
                            sized up to --concurrency so a probe wave
                            cannot self-saturate the pool; values below
                            --concurrency can surface dnsSaturation
                            fast-fails.
    --trust-mode            TLS trust-anchor policy for every handshake
                            this run initiates. Left at
                            platform-with-fallback, whether by omission
                            or passed explicitly, the run goes through
                            the package's process-wide default client;
                            any non-default value mints one call-scoped
                            NtsClient for the whole catalog.
                            [platform-with-fallback, platform-only,
                            bundled-only, custom]
    --custom-roots          Path to a PEM certificate bundle or a single
                            DER-encoded certificate. Required by
                            --trust-mode=custom, and rejected with every
                            other mode.
    --crypto-policy         Cryptographic policy for every handshake this
                            run initiates (standard: hybrid PQ preferred
                            with classical fallback; strict-post-quantum:
                            ML-KEM key exchange, 256-bit TLS 1.3 cipher
                            suites, and 256-bit NTS AEADs [17, 31] only).
                            [standard, strict-post-quantum]
    --require-trust-backend Assert that every call resolves this
                            trust-anchor backend. A host whose call
                            resolved a different one is a severe
                            KE-stage TrustBackendMismatch failure,
                            making it a drop candidate. Checked on a
                            success and on any failure that reports a
                            backend; a failure that fired before the
                            backend was resolved reports none and keeps
                            its own error type. The initial backend is
                            resolved before any network I/O, so an
                            unreachable host can mismatch; on Android
                            platform-with-hybrid-fallback is the one
                            value observed later, once the fallback
                            verifier accepts a chain during TLS.
                            [platform,
                            platform-with-hybrid-fallback, webpki-roots,
                            custom]
-f, --format                Output format. [text (default), json, csv]
-l, --library               Path to a prebuilt nts_rust dylib file. If
                            omitted, auto-locates one under
                            rust/target/release/.
    --mock                  Use the in-memory mock bridge (no native
                            dylib required).
    --fail-on-drops         Exit 1 if any host is a drop candidate.
-h, --help                  Show this help.
```

Exactly one positional argument is required: the path to the server-list
YAML. `--port` must be `1..65535`, `--samples` must be at least 1 and
`--offset-threshold-ms` must be non-negative. Both catalog tools require
`--timeout` (milliseconds), `--concurrency` and any explicit `--dns-cap`
to be in `1..4294967295`. The bridge cap is at least 4 and grows with
`--concurrency` even if `--dns-cap` is set separately. Invalid options
exit `64` before bridge setup.
Per-host progress (`[done/total] host: verdict`) streams to stderr so a
long run shows liveness without polluting the report on stdout.

`--library` is the **full path to the dylib file**, not its directory —
the loader checks the path with `File(path).existsSync()`, so pointing it
at `rust/target/release/` fails with a "dylib not found" error. The value
is resolved relative to your working directory: from `example/` (the
working dir these examples assume) pass
`../rust/target/release/libnts_rust.dylib`; from the repo root pass
`rust/target/release/libnts_rust.dylib`. Omit `--library` to auto-locate
the host-arch `libnts_rust` dylib — the loader probes both
`rust/target/release/` and `../rust/target/release/`, so auto-location
works from either directory — or pass `--mock` to skip dylib loading
entirely.

### Examples

All examples assume the working directory is `example/` at the repo
root.

Audit the bundled catalog against the real bridge:

```bash
fvm dart run bin/nts_health.dart assets/nts-sources.yml
```

Five probes per host, machine-readable JSON:

```bash
fvm dart run bin/nts_health.dart --samples 5 --format json assets/nts-sources.yml
```

CSV for a spreadsheet or `awk` pipeline:

```bash
fvm dart run bin/nts_health.dart --format csv assets/nts-sources.yml > health.csv
```

Exercise the health report without contacting servers (the build hook
still needs `rustup`):

```bash
fvm dart run bin/nts_health.dart --mock assets/nts-sources.yml
```

Tighter clock-offset tolerance (flag anything off by more than 250 ms):

```bash
fvm dart run bin/nts_health.dart --offset-threshold-ms 250 assets/nts-sources.yml
```

CI gate — non-zero exit if any server is a drop candidate:

```bash
fvm dart run bin/nts_health.dart --fail-on-drops assets/nts-sources.yml
```

Vet the whole catalog under a stricter trust policy, condemning any
host whose calls did not resolve the bundled `webpki-roots` backend:

```bash
fvm dart run bin/nts_health.dart --fail-on-drops \
    --trust-mode bundled-only --require-trust-backend webpki-roots \
    assets/nts-sources.yml
```

Audit the catalog under the strict post-quantum policy (flagging hosts
that do not negotiate ML-KEM + 256-bit TLS 1.3 + 256-bit NTS AEAD):

```bash
fvm dart run bin/nts_health.dart --samples 1 \
    --crypto-policy strict-post-quantum \
    assets/nts-sources.yml
```

### Verdict buckets

Each host is reduced to one verdict across all its probes:

| Verdict          | Kept? | Meaning                                                                                 |
| ---------------- | ----- | --------------------------------------------------------------------------------------- |
| `healthy`        | ✅    | Replied, and no parameter that could be assessed is out of range. Not the same as "every parameter passed": a host whose samples all failed the plausibility screens below is `healthy` with the clock offset never judged, and says so in its `note`. |
| `nonStandard`    | ❌    | Replied, but non-baseline AEAD, unusable stratum, or median clock offset over threshold. |
| `notReplying`    | ❌    | No successful sample; only timeouts / no-reply (no protocol-level error).                |
| `nonConforming`  | ❌    | No successful sample, with at least one error-severity (`isErrorSeverity`) failure — authentication, KE-protocol, NTP-protocol, internal, ABI-mismatch, trust-backend-unavailable, or clock-fault — or a `--require-trust-backend` mismatch on any call the host was probed with — any call that reported a differing resolved backend, whether it went on to succeed or to fail, including one that failed before reaching TLS. A failure that reports no backend — because it fired before resolution, or because its shape carries no attribution field at all — keeps its own error type. |
| `dnsExhausted`   | ✅    | No sample succeeded, and every failure was a local DNS refusal: a full pool (`dnsSaturation`) or the OS refusing to start a worker (`dnsSpawnFailed`). Neither is a server fault. A successful warm-up may already have contacted the server. A burst with any successful sample is judged on its successes instead, with the refusals shown as an `intermittent` note. |

A `ke:` prefix marks a warm-up failure or a known key-establishment
failure, including connect, TLS, KE record and handshake-stage clock
failures during a later query. A `--require-trust-backend` mismatch stops
that host's run and is reported on its own as `ke:TrustBackendMismatch`,
even after a successful sample. Unprefixed query failures include UDP
errors and ambiguous cases such as DNS or generic network errors.

With no successful samples, `error_type` in JSON and CSV shows the most
frequent failure, not necessarily the one that determined the verdict.
For example, two NTP timeouts and one KE protocol error give `nonConforming`
with `error_type` set to `Timeout(ntp)`. Look for `decisive: ke:KeProtocol`
in `reasons` or the text report to see why.

The default thresholds are ±1 s clock offset, the four supported RFC 8915 /
RFC 8452 AEADs (15 = AES-SIV-CMAC-256 baseline, 17 = AES-SIV-CMAC-512,
30 = AES-128-GCM-SIV, 31 = AES-256-GCM-SIV), and a usable stratum window of
`1..15`. Aggregation across `--samples` probes uses
the **median** RTT and offset and the **mode** stratum / AEAD. Tied
modes use the value seen first. **Suggested removals** is
every drop candidate (`❌` above) — i.e. all verdicts except `healthy`
and `dnsExhausted`.

The offset reported is the sample's RFC 5905 §8 clock offset θ, taken
from the four NTP exchange timestamps — T1 and T4 are read from the
local clock, and only T2 and T3 are the server's. (T1 does travel: the
client sends it as the request's transmit timestamp and the server
echoes it back as the originate timestamp, but θ is computed from the
locally captured copy.) That is what the screens below exist for. θ is
only meaningful if the *local* clock
was not stepped between T1 and T4 — a window that opens just before the
UDP send, since as of 9.2 T1 is stamped after the socket bind and the
NTPv4-host lookup, immediately before the request is built and sealed —
so a
sample that fails either of two plausibility screens is excluded from
the median rather than counted as a zero offset.

The first screen is the sample's own peer delay. A sufficiently large
backwards step drives it to a non-positive value, which no real delay
can be; a sufficiently large forward step inflates it, so delays beyond
the round trip plus a few milliseconds are rejected too. That flat
allowance covers the whole pre-send interval — building and sealing the
request packet, and the socket write-timeout re-arm that bounds the
send — neither of which blocks on I/O. It is additive rather than a
multiple of the round trip so that a LAN-local server is held to the
same absolute tolerance as a distant one, and it is sized from that
interval rather than derived from the verdict threshold so that the
undetectable step stays at the scale of the pre-send cost. Before 9.2
T1 preceded the bind and the lookup, so the allowance also had to claim
the sample's own `dnsMicros` — gated on whether the query had
re-handshaked, since that field sums both lookups a query can make and
only the NTPv4-host one fell inside the pre-send interval. No lookup
falls there now, so both the term and the gate are gone.

The second screen is corroboration across the burst. A lone survivor of
the first screen is used without a peer, even in a multi-sample burst.
With two or more survivors, a θ is kept only if another agrees within half
the sum of the two samples' round trips. Asymmetry is the honest source
of disagreement, and it can displace a sample's θ by at most half that
sample's own round trip, so that sum is what a pair of honest readings
can differ by; a step displaces one sample's θ by half its size, so a
step too small for the first screen still fails the second once it
exceeds the pair's summed round trips. The window is per pair rather
than one figure for the burst, because a retransmit or a queued reply
makes one sample far slower than its neighbours and a burst-wide
minimum would then suppress a pair for jitter neither is at fault for —
and suppressing everything is not the safe default, since a host left
with no θ is judged without the clock check at all. The scale comes
from the round trip rather than the peer delay because the round trip
is measured on a monotonic clock — no step of either direction can
widen it, whereas the peer delay is derived from the wall-clock T1/T4
pair and a slew mid-exchange moves it. (Before 9.2 the round trip also
excluded the setup cost that the peer delay carried; the two share an
anchor now, so that is no longer the distinguishing property.) Neither
screen is a proof of a steady clock: a step small
enough to disturb neither is not detected.

A host with no usable sample left is not judged on an offset it never
produced: the offset column is blank and the host carries a `clock
offset unavailable (no corroborated sample)` note, which is also
emitted in the `note` column of `--format csv` and the `note` field of
`--format json`. The suppression is independent of the other checks, so
the note appears on a `nonStandard` host too — flagged on its AEAD or
stratum, with the offset still unjudged.

### Sample output

```text
NTS server health report
========================
source: assets/nts-sources.yml   probed: 4 host(s) × 3 sample(s)

Healthy (2), ranked by median RTT:
    35.65ms  stratum=3   AES-SIV-CMAC-256(15)     +1.2ms  time.cloudflare.com
    68.57ms  stratum=1   AES-SIV-CMAC-256(15)     -0.4ms  nts.netnod.se

Non-standard (1):
  nts.skewed.test  clock offset +3.41s

Not replying (1):
  nts.dead.test    Timeout(ntp)

Non-conforming (0):
  (none)

DNS-exhausted (local resolver; not a server fault) (0):
  (none)

Summary: 2 healthy, 1 non-standard, 1 not replying, 0 non-conforming, 0 dns-exhausted (4 total)

Suggested removals (2):
  nts.dead.test
  nts.skewed.test
```

### Exit codes

| Code | Meaning                                                                       |
| ---- | ----------------------------------------------------------------------------- |
| `0`  | Report produced (default — per-host verdicts do not affect the code)          |
| `1`  | `--fail-on-drops` was passed and at least one host is a drop candidate        |
| `64` | Usage error (bad option including `--crypto-policy`, file not found, parse failure, zero servers, unreadable or unusable `--custom-roots`, or an invalid `--trust-mode` / `--custom-roots` pairing — checked before the bridge loads, so it wins over `70`) |
| `70` | Bridge-load failure (no dylib found, `--library` path missing, or Rust init threw) — non-`--mock` runs only, before any probing |

Unlike `nts_cli`, the exit code never reflects individual host outcomes
unless you opt in with `--fail-on-drops`, which makes the auditor usable
as a CI gate that fails the build when the catalog has decayed. The `70`
bridge-load failure is shared with `nts_cli` (both route dylib loading
through `initBridge`) and fires before any host is probed.

---

## CLI: `bin/nts_manifest.dart`

From `example/`, run `fvm dart run bin/nts_manifest.dart --port 4461 servers.yml`
with your catalog. The tool selects up to `--per-region` healthy servers
(default 3) per region, preferring distinct operators, then lower median
round-trip times. Each entry records the NTS-KE port used for probing
(default 4460). JSON goes to stdout unless you pass `-o manifest.json`.

The tool checks `--output` before probing and again before writing. If
either check finds an alias of the input catalog (including a symlink or
hard link), it exits `64`. It stages the manifest beside the destination and renames
it into place. **A symlink to an unrelated file is replaced with a regular
file; its target is not updated.** Choose the target path itself if that
is the file you want to update.

At replacement time the tool also protects the catalog's own directory
entry and the input symlink, including case variants on case-insensitive
filesystems. Keep the parent directories stable during the run. A failed
staging write leaves the previous output untouched. Write and replacement
errors report the destination on stderr and exit `1`.

## Shared formatting

The terminal-style log line shape — the right-padded `rtt=` column, the
`└─` continuation, the `aead=AES-SIV-CMAC-256(15)` label, the human-
readable `NtsError` rendering — lives in a single dependency-free
module:

```text
lib/src/state/nts_format.dart
  ├─ aeadLabel(int)            → IANA AEAD id → human label
  ├─ formatRtt(int micros)     → auto-selects µs / ms / s units
  ├─ keWarningsSegment(codes)  → ke-warnings=[…] segment, '' when empty
  ├─ formatQuerySuccess(...)   → two-line OK headline + continuation
  ├─ formatWarmSuccess(...)    → single-line OK + cookie count
  ├─ formatDnsPoolStats(...)   → two-line DNS pool before/after delta
  ├─ isErrorSeverity(NtsError) → severity classification (warn vs err)
  └─ describeError(NtsError)   → human-readable error rendering
```

Upper limits, the worst-case error bound and the `±` of a clock
comparison, go through a private helper that rounds up to the displayed
precision instead of to nearest, so a shown bound is never below the
real one. `formatRtt` keeps rounding measured durations to nearest.

`NtsController` (in the GUI) and `bin/nts_cli.dart` both consume these
helpers, which is why a query result rendered into the on-screen
`LogView` is byte-for-byte identical to the same query rendered to
stdout. The helpers are covered by `test/nts_format_test.dart`.
