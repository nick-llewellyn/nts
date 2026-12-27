# Development

Toolchain, codegen, and logging workflows for contributors to the `nts`
package. API consumers do not need any of this — `flutter pub add nts`
plus the [Getting Started](README.md#getting-started) snippet is the
full integration path. See [ARCHITECTURE.md](ARCHITECTURE.md) for the
layering this document operates on.

## Toolchain

Contributor setup is the consumer setup — rustup plus Flutter, per
the README's [Prerequisites](README.md#prerequisites) — with nothing
else mandatory. The load-bearing facts:

- **Rust is pinned to 1.100.1** by `rust/rust-toolchain.toml`. Both
  the Native Assets hook (`hook/build.dart`) and any `cargo`
  invocation from inside `rust/` resolve the pin through rustup,
  which auto-installs the toolchain and cross-compile targets on
  first use — never install or select a toolchain manually. The pin
  is distinct from two neighbouring version numbers: the MSRV in
  `rust/Cargo.toml` (`rust-version = "1.89"`, the floor the crate
  promises to compile on) and the nightly toolchain used only by
  cargo-fuzz (see [Fuzzing the Rust
  parsers](#fuzzing-the-rust-parsers-cargo-fuzz)). Toolchain bumps
  follow the upgrade checklist in `rust-toolchain.toml`'s comments
  and land as their own PR. When a bump lands on `main`, nothing
  manual is needed after pulling: rustup resolves
  `rust-toolchain.toml` on the next hook build or `cargo`
  invocation inside `rust/` and auto-installs the new pin, exactly
  as on first use — `rustup update` is not part of the flow.
  Optionally reclaim disk from the superseded pin with
  `rustup toolchain uninstall <old-version>`.
- **Flutter tracks the `stable` channel** (see `.fvmrc`); CI also
  runs an old-SDK leg (3.47.9 — latest patch of the declared
  `flutter: '>=3.47.0'` floor line) as a second matrix leg.
- **Native C compiler (`aws-lc-sys`).** `rustls` uses `aws-lc-rs`,
  whose `aws-lc-sys` crate builds via its `cc` builder with universal
  pregenerated bindings on every target listed in
  `rust/rust-toolchain.toml` (`rustls/aws_lc_rs` also enables
  `aws-lc-rs/prebuilt-nasm` for Windows x86_64 MSVC). Standard local
  builds and macOS/iOS/Android cross-checks therefore need only the
  platform C compiler (`clang` / `gcc` / MSVC, plus `clang-cl` on
  Windows ARM64) — not `cmake`, `bindgen`, or `nasm`. See the
  per-platform table in
  [README.md](README.md#prerequisites) for consumer details; `cmake`
  is only needed if you explicitly opt into
  `AWS_LC_SYS_CMAKE_BUILDER=1` or target a non-standard platform.
- **Native dylib for local testing:** on every supported SDK
  (Flutter ≥ 3.47, Dart ≥ 3.13), `flutter test`, `flutter run`,
  `flutter build` and `dart run` all run the Native Assets hook, so
  each needs rustup — even the mock-mode suite and the example
  CLIs' `--mock` runs, which load no dylib. Only `flutter run` and
  `flutter build` bundle the hook's library where the bridge loads
  it; under `flutter test` and `dart run` the FRB default loader
  reads `rust/target/release/` instead. Most Dart-side work still
  needs no manual build; the one manual step is the opt-in live Dart
  suite, which needs
  `(cd rust && cargo build --release -p nts_rust)` first; see
  [Live Dart integration suite](#live-dart-integration-suite-testlive).

## Working with the Rust bridge

Six tools, distinct roles.

| Tool | Purpose | When to run |
|------|---------|-------------|
| `cargo` (in `rust/`) | Manage Rust deps, run unit tests | During Rust development |
| `tool/check_bindings.dart` | Regenerate, patch, and verify the Dart and Rust bindings | Before pushing changes to `rust/src/api/**`, `lib/src/ffi/**`, `rust/src/frb_generated.rs` or the checker itself |
| `flutter_rust_bridge_codegen` | Underlying generator, invoked by the script above — not run directly | Never on its own; see [Regenerate bindings](#regenerate-bindings) |
| `hook/build.dart` (Native Assets) | Compile the dylib; Flutter app builds also bundle it | Automatically on `flutter run`, `flutter build`, `flutter test` and `dart run` |
| `tool/check_doc_snippets.dart` | Validate Dart code snippets in documentation | Before pushing changes that touch docs or public API |
| `tool/clock_evidence/` | Record and audit the strict clock's platform evidence | After collecting device evidence; see [Strict clock evidence harness](#strict-clock-evidence-harness-toolclock_evidence) |


### Regenerate bindings

Run after changes to `rust/src/api/**`, `lib/src/ffi/**`,
`rust/src/frb_generated.rs` or `tool/check_bindings.dart`. Install the
[matching generator](CONTRIBUTING.md#prerequisites) even for verification:
the script regenerates, patches and verifies both outputs in one pass.

```bash
dart run tool/check_bindings.dart
```

Commit the regenerated `lib/src/ffi/**` and `rust/src/frb_generated.rs`.
A second run should report `FRB bindings are in sync`; every patch pass
is idempotent, so re-running is safe.

> **Do not run `flutter_rust_bridge_codegen generate` directly.** Bare
> codegen emits unpatched output and therefore *reverts* the five
> post-codegen patch passes described below. The result fails the drift
> gate, and committing it would regress the generated bindings. The
> script invokes the generator itself, after checking that the
> generator version matches the exact `flutter_rust_bridge` pin in
> `pubspec.yaml` (currently `2.13.0`) and that `pubspec.yaml` and
> `rust/Cargo.toml` agree on it — codegen and runtime are
> version-locked.

### Verify bindings are in sync

The drift gate is the same command; there is no separate verify-only
mode:

```bash
dart run tool/check_bindings.dart
```

Mirrors CI's `Verify FRB bindings are in sync` job: regenerates
bindings, applies the post-codegen patches FRB cannot emit on its own
(see below), analyzes the patched output, runs `dart format` on it,
flags orphaned generated modules (see `_checkForOrphanedApiModules`),
then checks the watched paths two ways -- `git status --porcelain` for
generated files that exist on disk but are not yet tracked by git (a
bare `git diff` cannot see those), and `git diff --exit-code` for
changes to tracked files. Exits non-zero with the same error message CI
emits when `lib/src/ffi/` or `rust/src/frb_generated.rs` differ from
the committed state.

#### Post-codegen patches

FRB's output needs five mutations that the generator cannot emit
itself. All five run on every invocation of the script, and all five
are idempotent — re-running applies nothing new. This is why bare
codegen is not a substitute: it produces the unpatched form, which the
drift gate then rejects.

| Pass | Target | Purpose |
|------|--------|---------|
| `_lintIgnorePatches` (via `_addLintsToIgnoreForFile`) | `lib/src/ffi/**` | Appends lint names to each file's `// ignore_for_file:` directive. |
| `_patchFrbGeneratedUnimplementedMessages` | `rust/src/frb_generated.rs` | Gives the `unimplemented!("")` catch-all arms a diagnostic message. |
| `_patchDartFrbGeneratedUnimplementedMessages` | `lib/src/ffi/frb_generated.dart` | Same for the SSE codec's `UnimplementedError('')` arms, including the offending `$tag_`. |
| `_patchDartIntraDocLinks` | `lib/src/ffi/api/*.dart` | Rewrites Rust intra-doc links into their Dart equivalents; fails the run on an unresolvable link. |
| `_patchDartFrbGeneratedDcoUnreachableMessages` | `lib/src/ffi/frb_generated.dart` | Same for the DCO codec's `Exception('unreachable')` arms, including `${raw[0]}`. |

**Lint suppression.** `flutter_rust_bridge_codegen` does not propagate
Rust struct/enum docstrings to its synthesized freezed sealed class
wrappers and auto-generated default constructors. With
`public_member_api_docs` enabled in `analysis_options.yaml` and
`lib/src/ffi/**` left in the analyzed file set (so the published
surface stays in lockstep with what downstream consumers' analyzers
see), every undocumented public member in those positions fires the
lint -- ~120 hits in `lib/src/ffi/api/nts.dart` alone. Since the
underlying lints cannot be fixed at the Rust source, the script appends
the offending rule names to the file-level directive. If FRB ever emits
the missing docs natively, remove the corresponding entry from
`_lintIgnorePatches`.

**Diagnostic messages.** FRB emits empty-message panic and throw sites
for the defensive catch-all arms in its generated codecs. They are
unreachable for the exhaustive enums in `crate::api::*`, but an empty
message means a future wire-format mismatch fails with no context. The
three message patchers substitute a greppable form naming the codec and
the unexpected tag, without changing the runtime semantics.

**Intra-doc links.** Rustdoc paths like `[`CookieJar`]` carried through
from `rust/src/api/*.rs` have no meaning in Dart. The patcher resolves
each against a symbol table built across all generated modules and
rewrites it; an unresolvable link exits non-zero naming the originating
Rust line, so the docstring is fixed at source rather than shipping a
dead reference.

### Rust unit tests (no Flutter required)

```bash
cd rust && cargo test
```

### Smoke test the Dart bindings

```bash
flutter test
```

This runs the mock-mode suite (e.g. `test/ffi_smoke_test.dart`,
`test/api_smoke_test.dart`), which exercises the generated FRB API
contract without a native dylib or network. Live Dart→Rust→network
round-trips run from the example app (`example/`) and from the
opt-in Dart suite under `test/live/` (see [Live Dart integration
suite](#live-dart-integration-suite-testlive) below); the underlying
Rust crate ships live integration probes against `time.cloudflare.com`
that run as part of `cargo test --lib`. The `retry_on_transient`
helper in `rust/src/api/nts/tests.rs` makes at most three attempts
with 500 / 1000 ms back-off. Before each retry it prints a notice
to stderr
(`<label>: transient failure on attempt N/3: <error>; retrying`),
and exhaustion after three transient failures panics with the full
transient-error trail (every transient error observed across the
three attempts, in attempt order). Rust's test harness captures
stderr on passing tests, so the per-attempt notices are visible
under exhaustion (a failing test) or when the developer passes
`-- --nocapture` to `cargo test`; CI's `cargo test --lib --locked`
invocation does not pass `--nocapture`, so on a green run the
notices stay captured. The exhaustion panic itself always surfaces
because the test harness reports the panic message regardless of
capture. Compare the three errors when investigating a failure;
matching errors alone do not establish an outage.

The `nts_query_live_ipv6_ptb` probe remains `#[ignore]`d
(also `nts::ke::tests::live_integration::ke_live_cloudflare`);
from `rust/`, a broad `cargo test -- --ignored` runs both
(`--ignored` is a libtest flag, not a cargo flag, so the `--`
separator is required), so target the IPv6 probe directly when
only that probe is wanted:

```bash
cd rust && cargo test -p nts_rust nts_query_live_ipv6_ptb -- --ignored --nocapture
```

GHA Linux runners have inconsistent IPv6 connectivity by Azure
region, which is the reason the IPv6 probe stays gated.

### Triage a live Rust probe failure in required CI

Keep live interoperability in the required `Rust build + tests +
coverage` check. When the job runs, both `cargo test --lib --locked`
and `cargo tarpaulin --lib` exercise four Cloudflare probes: query
and cookie warm-up, each through the default and per-client APIs.
Both operations need DNS and TCP/4460; queries also need UDP/123.
The weekly cross-platform workflow is advisory, not a replacement.

1. Record the PR run link, commit, failing step, test name and the
   error classes and phases in attempt order. Only `Network` and
   `Timeout` retry. Exhaustion can indicate a connectivity or
   provider problem. Investigate assertion failures,
   non-transient errors and failures outside these probes as potential
   regressions rather than rerunning until green.
2. Isolate the rest of the suite locally from `rust/` at the same SHA:

   ```bash
   cargo test --lib --locked -- --skip nts_query_live_cloudflare --skip nts_warm_cookies_live_cloudflare
   ```

   The two filters should exclude exactly four tests, retaining parser,
   loopback and session checks. Investigate any remaining failures
   independently. A pass does **not** clear the live paths or satisfy CI.
3. Compare the failure with runs on unchanged code at the same time and
   check runner connectivity and provider status. If the evidence points
   to a transient outage, rerun the failed job at the same SHA after
   recovery and record the result. Persistent failure warrants a bug
   report, not a flake tally. Keep the PR blocked until the required
   check passes, including the live probes.

NTS-15 owns any fallback decision. Count a flake only when the same
probe fails a PR run for reasons other than a protocol regression and
passes on retry. Two or more such runs for **one probe** in a rolling
30 days trigger consideration of a multi-server quorum first (A).
Do not count individual attempts or multiple steps of one run. Escalate
to a local `ntpd-rs` daemon if the broader pool still flakes without an
obvious upstream resolution in about two weeks. Go directly to that
daemon only for a publishing or consumer requirement for zero external
network dependencies (B), or a specific protocol path Cloudflare cannot
exercise (C). This procedure does not enable either fallback.

### Live Dart integration suite (`test/live/`)

`test/live/nts_live_test.dart` is the Dart-level analogue of the Rust
`ke_live_*` probes: it drives the public stability layer (`ntsQuery`,
`ntsWarmCookies`, and the per-instance `NtsClient`) against three real
public NTS-KE endpoints — `time.cloudflare.com`, `nts.netnod.se`, and
`ptbtime1.ptb.de`. The happy-path probe tolerates one endpoint being
down (passes when ≥ 2 of 3 succeed). The other public-server checks use
Cloudflare for warm-up, a fresh client, `TrustMode.platformOnly`,
cached-session reuse and `VerificationTime` policies. `_queryWithRetry`
retries transient `NtsErrorNetwork` and `NtsErrorTimeout` failures
(3 attempts, 500/1000 ms back-off).

The suite also checks bridge initialisation and the strict post-quantum
policy round-trip without querying a server. The unreachable-host case
uses `127.0.0.1:1`, not a public endpoint. Two more tests use local
listeners to exercise queueing with real native workers.

The suite is **opt-in** and never runs in the required `flutter test`
gate. Every test carries the `live` tag (via the file's
`@Tags(['live'])` library annotation), and the root `dart_test.yaml`
marks that tag `skip:` by default. A bare `flutter test` therefore
discovers the file but skips the whole suite at the suite level —
`NtsRustLib.init()` and every socket stay untouched, so the gate
remains hermetic with no CI-invocation change. (`flutter test`
honours this tag skip even though it ignores `dart_test.yaml`'s
`paths:` key, which is why path placement alone is insufficient.)

To run it, build the native release dylib so its FRB content-hash
matches the committed bindings, then opt in with `--run-skipped`:

```bash
(cd rust && cargo build --release -p nts_rust)
flutter test --run-skipped test/live/
```

`--run-skipped` is required: pointing `flutter test test/live/` at the
directory without it still skips, because the tag-skip config applies
regardless of the path selector.

To run just the listener tests against that build, append one of these
filters to the `flutter test` command above:

- `--plain-name "shared worker queue"` stalls all shared workers. Calls
  on all four wrappers and one from a second isolate must expire with
  `TimeoutPhase.bridgeSaturation` without connecting to a second listener.
  A fresh call must dispatch once the queue drains.
- `--plain-name "disposal settles queued calls"` stalls a native call
  while the bridge is disposed. Queued calls must settle and the running
  call must release its slot after reinitialisation.

### Strict clock evidence harness (`tool/clock_evidence/`)

The strict clock (`lib/src/api/strict_clock.dart`,
`rust/src/nts/boottime.rs`) makes platform claims that no hermetic test
can settle: that the coordinate survives a device suspend, that it
resets across a reboot, that an RTC change does not move it. The
harness under `tool/clock_evidence/` is where those claims are recorded
and audited.

| File | Role |
|------|------|
| `evidence_matrix.md` | The record: one row per platform × dimension, each with a status, the method used, the evidence, and — for anything not yet settled — a next action. |
| `check_evidence_matrix.dart` | Structural validator over that file. Fails on a missing platform or dimension, a duplicated row, an unknown status, a `pass` with no evidence, an outstanding row with no next action, or any line outside the narrow format described below. |
| `native_lifecycle_probe_test.dart` | Opt-in probes over a real native bridge. Settles `native-runtime-read`; narrows `descriptor-compatibility` and `bridge-teardown`, which also need a relaunch and a second engine respectively. |

`evidence_matrix.md` is a UTF-8 file written in a deliberately narrow
Markdown subset. The validator reads one line at a time so no construct
can hide a later row or section. It reports malformed UTF-8 and lines
outside the subset as `tool/clock_evidence/evidence_matrix.md:<line>: <reason>`.

The file holds blank lines; before the first section, a `# title`, prose and
tables of any width; and then `## android`, `## ios`, `## macos`,
`## linux` and `## windows`, each exactly once and followed by its one
table: the header `| dimension | status | method | evidence | next-action |`,
a `|---|` delimiter row, and rows of exactly five cells. A second heading
for a platform, a section with no table and a table with no delimiter row
are each rejected on their own line. Text is plain text and
code spans (a run of backticks closed by an equal run on the same line).
Outside a code span, `<`, `>`, `[`, `]`, `\`, `&`, `*`, `_`, `~`, `$` and
`|` are rejected in text, which leaves no HTML (comments included), links,
images, emphasis, math or escapes. Indentation, list markers, quotes and
fences are rejected as well. In a table, every pipe separates cells, even
inside backticks or after a backslash. A line holds printable ASCII and
the symbols `µ ° ± × · – — − … ‘ ’ “ ” ← → ≈ ≤ ≥` only; any other character (tabs,
invisible characters and non-ASCII spaces included) is rejected, in a
code span too, so a cell cannot look filled in while showing nothing. The
header of `check_evidence_matrix.dart` is the full specification.

```bash
dart run tool/clock_evidence/check_evidence_matrix.dart
(cd rust && cargo build --release -p nts_rust)
flutter test --run-skipped tool/clock_evidence/
```

That build+run pair is **host-only** (macOS, Linux, Windows): the
explicit `cargo build --release` places a host-target dylib where
`NtsRustLib.init()` looks (`rust/target/release/`). `flutter test`
does run the Native Assets hook (`hook/build.dart`), but only for
the host, and the bridge never loads that copy; building for a
device takes `flutter run`, below. It settles the
`macos`/`linux`/`windows` device-independent rows the matrix marks
`method: host`.

The matrix's `android`/`ios` rows (`method: device`) come from
`example/lib/clock_probe_main.dart` instead: the same probes, run
inside the example app on a physical device, plus the relaunch,
process-death and reboot comparisons a single test run cannot
express. `flutter run` invokes the Native Assets hook
([`hook/build.dart`](hook/build.dart)), so the native library is
built for the device:

```bash
cd example
flutter run -t lib/clock_probe_main.dart -d <device>            # debug
flutter run -t lib/clock_probe_main.dart -d <device> --profile  # relaunchable
```

`MainActivity.kt` and `AppDelegate.swift` host the second engine for
`multi-engine` and `bridge-teardown` in Android debug builds and iOS
profile builds only; a second JIT engine faults on code signing on
iOS. iOS debug builds cannot be relaunched from the Home Screen, so
every iOS row after a first launch uses a profile build. Each launch
is persisted and its history printed again on the next one, so the
row's physical step (suspend, lock, time change, kill, reboot) can
happen with no tool attached.

Both probes print `evidence:` lines naming the host they ran on. Before
marking a row `pass`, wrap text such as `ntsClockInvalidate -> 2` or a
Linux host string containing `_` or `~` in backticks in the evidence
cell. Reword any text containing a pipe: backticks do not protect it.
Run the validator after pasting to check the row.

The host test runs all four phases in sequence because the context from
the first phase has to survive until teardown. The teardown phase
disposes the bridge, which retires the process-wide generation, checks
that the retired context stays retired after
`NtsBridge.ensureInitialized()` and that a fresh one resolves, then
disposes again. Separate tests would depend on a declaration order the
runner may randomize.

The validator's parser and coverage rules are covered hermetically by
`test/check_evidence_matrix_test.dart`, which runs in the normal gate.
The matrix's *contents* are not, and cannot be.

Neither command is in CI, and that is deliberate. A green CI run is not
evidence that a physical device did anything, so wiring the matrix into
a required check would make it satisfiable by editing a Markdown file.
`--require-complete` turns every outstanding `android` or `ios` row
into an error; that is the `nts-flr8.9` matrix gate, run by hand when
the evidence is in. Outstanding `macos`, `linux` and `windows` rows are
still listed but do not fail it. The bead's other release criteria,
such as the post-`4d3f42b` Android NTS query, are recorded on the bead
and not checked by it.

The host probe test does not cover `multi-engine`, `process-relaunch`
or any physical row from `suspend-resume` down, and does not
approximate them: those rows come from the device probe on a physical
device, and stay outstanding on platforms it does not run on. A thread
sleep is not a suspend, a simulator is not a device, and an in-process
teardown is not a process death. Per the `nts-flr8` delivery policy an unavailable proof stays
`pending` or `blocked` with a next action; it is never promoted to
`pass` on the strength of a substitute.

### Windows manifest replacement

`.github/workflows/windows-manifest.yml` runs on relevant PRs and manual
dispatches, independently of the live probes. It uses `windows-2025`,
NTFS and disposable `--mock` catalogs. A directory junction must not
bypass the catalog check. A destination opened without delete sharing
must survive a failed write, then accept the same command after close.

To reproduce on Windows, run `flutter pub get` from `example/`, then
`../tool/test_windows_manifest.ps1` in PowerShell 7.3 or later and
`flutter test --no-pub test/catalog_tool_args_test.dart test/manifest_builder_test.dart`.
For local symlink coverage, enable Developer Mode or run elevated and set
`$env:NTS_TEST_WINDOWS_LINKS = '1'`. GitHub Actions requires symlinks;
only the POSIX backslash filename test is inapplicable on the runner.

### Cross-platform live probes (weekly, advisory)

`.github/workflows/cross-platform.yml` runs both live suites — the Rust
probes in `rust/src/api/nts/tests.rs` and the Dart suite above — on
`ubuntu-latest` and `windows-latest`, weekly (Mondays 07:00 UTC, offset
an hour from `fuzz.yml`'s daily 06:00 so the two do not start together)
plus `workflow_dispatch`. The offset is not a hard guarantee against
overlap — a fuzz run configured past an hour would still run into this
window — but the cron default is 60 s per target, so in practice fuzz
has long finished by 07:00. A `pull_request` trigger scoped to the
workflow file itself allows an edit to be validated before its first
scheduled run, mirroring `fuzz.yml`'s idiom.

The workflow is intentionally **not** in branch protection's required
status checks on `main`. Every step in it can go red because
Cloudflare, Netnod, or PTB is unreachable rather than because the tree
is broken, so a red run is a signal to triage, not a merge blocker.
`fail-fast: false` keeps a Windows-only break from hiding the Linux
result.

The Windows leg builds and exercises the `windows-sys` clocks in
`nts::boottime` for sleep-aware deadlines and awake-only UDP round
trips. The hosted VM does not verify physical sleep, hibernation or
recovery after resume. Before Flutter setup, the Windows job installs
`unzip` via Chocolatey only if it is missing from `PATH`.

Both legs run the Dart live suite with `--run-skipped` because
`dart_test.yaml` skips the `live` tag by default. The four Rust
Cloudflare probes in `rust/src/api/nts/tests.rs` are plain `#[test]`,
so `ci.yml` already runs them on Linux on every Rust-touching PR.

Two implementation constraints worth not re-breaking:

- **No `--ignored` on the cargo invocation.** The two `#[ignore]`d live
  tests should stay ignored: `nts_query_live_ipv6_ptb` because GHA
  runners have inconsistent IPv6 by Azure region (its semantics are
  "skip gracefully on network failure", not "retry then fail", so under
  `--ignored` it becomes a per-region coin-flip), and
  `ke_live_cloudflare` because it is a KE-only probe already subsumed by
  the four `api/nts` probes.
- **The release dylib must be built before the Dart step.**
  `NtsRustLib.init()` loads from `rust/target/release/`. `flutter
  test` runs the Native Assets hook, but the bridge does not load the
  library the hook builds, so without the explicit
  `cargo build --release --locked` the Dart suite fails at load.

Reproduce a leg locally with the same commands the workflow runs:

```bash
(cd rust && cargo test --lib --locked -- --nocapture)
flutter pub get
(cd rust && cargo build --release --locked)
flutter test --run-skipped test/live/
```

Out of scope: macOS runners (the dev box's own platform, and GHA macOS
minutes are 10× Linux), coverage upload (network-dependent coverage
would make the Codecov dashboard drift with Cloudflare's uptime), and
promoting the workflow to a required check.

### Fuzzing the Rust parsers (cargo-fuzz)

The Rust crate ships a `cargo-fuzz` workspace under `rust/fuzz/` that
targets the parser surfaces directly exposed to attacker-controlled
network bytes (`parse_extensions`, `parse_message`,
`validate_response`, `parse_authenticator_body`, and
`parse_server_response`). The workspace is a
separate Cargo workspace so the parent `cargo test` / `cargo clippy`
invocations remain on stable toolchain — `libfuzzer-sys` itself
builds on stable, but `cargo fuzz {build,run}` enables sanitizer
coverage instrumentation (`-Zsanitizer`, etc.) that only the nightly
compiler accepts.

One-time setup:

```bash
rustup toolchain install nightly
cargo install cargo-fuzz
```

Run a target locally (5 minutes is a reasonable spot-check; longer for
overnight):

```bash
cd rust/fuzz
cargo +nightly fuzz run parse_extensions -- -max_total_time=300
```

Each target has a committed seed corpus under
`rust/fuzz/corpus/<target>/` (e.g. `parse_extensions/` contains three
minimised reproducers ported from `ntpd-rs`'s `should_not_crash` tests
— see PR #45 / bd nts-1qb; `parse_server_response/` contains a fully
authenticated canonical reply sealed under the harness's fixed key).
New crashes land in `rust/fuzz/artifacts/<target>/` (gitignored);
promote any minimised crash into the seed corpus or pin it as a
unit-test fixture in the parent crate's regression module.

The `nts_rust` crate exposes the parsers to the harness via the
`__internal-fuzz` Cargo feature (re-exports under
`nts_rust::__internal_fuzz::*`; the Cargo feature uses the
canonical hyphenated form per the `ntpd-rs` `__internal-` convention,
and the Rust module substitutes underscore because Rust identifiers
cannot contain hyphens). That feature must only ever be enabled by
fuzz / coverage crates that are themselves excluded from the
published artefact (see `.pubignore`). Never enable it from
`hook/build.dart` or the FRB codegen.

CI integration: `.github/workflows/fuzz.yml` runs each of the five
targets nightly (06:00 UTC) for a 60-second wall-clock budget per
target, in a per-target matrix so a crash on one target does not
short-circuit the others. Crash reproducers from a red run are
uploaded as `fuzz-crashes-<target>-<run-id>` artefacts with 30-day
retention. `workflow_dispatch` accepts a `max_total_time` input
override for ad-hoc longer runs. The workflow is intentionally NOT
in branch protection's required status checks on `main` — a red
nightly fuzz signal is an actionable finding to triage, not a
per-commit merge blocker. It is also a sibling workflow to
`ci.yml`, not a job within it, so the per-toolchain split is
clean: `ci.yml` stays on stable, `fuzz.yml` installs nightly.
The workflow's `matrix-parity` job mechanically enforces that the
`[[bin]]` targets in `rust/fuzz/Cargo.toml` and the workflow's
`matrix.target` list stay in lockstep: it diffs `cargo fuzz list`
against the matrix and fails on any mismatch, in either direction,
so a new fuzz target that is not mirrored into the matrix (or a
stale matrix entry) fails red instead of drifting silently.

## Rust log verbosity

The Rust crate is compiled in one of two configurations, selected by
the `verbose_logs` Native Assets user-define in the consuming app's
`pubspec.yaml`:

| `verbose_logs` | Cargo profile | `log-strip` feature | Visible log levels |
|----------------|---------------|---------------------|--------------------|
| `false` (default) | `--release` | active | `warn!` / `error!` only |
| `true` | debug | dropped (`--no-default-features`) | all (`trace!` upward, incl. `rustls`) |

The default produces a stripped binary: `release_max_level_warn` is
compiled in via the `log-strip` Cargo feature, eliding `info!` /
`debug!` / `trace!` call sites at compile time. On iOS / Android the
shipped binary is also obfuscated by IXGuard / DexGuard; the strip is
the load-bearing protection on **desktop and future web** targets,
where those obfuscators are not in play.

### Enabling verbose logs locally

To see `rustls` handshake traces and the crate's own `info!` / `debug!`
events on iOS Console.app (subsystem `com.nllewellyn.nts`) or
Android `logcat`, edit the example app's pubspec and rebuild:

```yaml
# example/pubspec.yaml
hooks:
  user_defines:
    nts:
      verbose_logs: true   # <- flip this
```

```bash
cd example
flutter clean              # drop the Native Assets hook cache
flutter run                # rebuilds rust/ without --release and
                           # without log-strip default features
```

Restore `verbose_logs: false` before committing or shipping. The
default-off posture means any pipeline that does not explicitly opt
in (CI, app-store builds, downstream embedders) still gets the
stripped release binary.

`hook/build.dart` is the authoritative wiring; the toggle is
deliberately a manual pubspec edit rather than a separate Flutter
flavor so the production-vs-developer split is visible at the call
site.

## Continuous integration

`.github/workflows/ci.yml` defines eleven jobs total. `changes` runs
on every PR to `main` and every non-filtered push to `main`.
`build`, `rust`, `rust-bridge-sync`, `cargo-deny`, and
`android-kgp-gate` skip when only the `docs` filter matches (skips
count as passing for branch protection). `doc-snippets` runs for
Markdown, including files under `example/` that also trigger `build`.
`build-gate` is an always-on aggregator that collapses the `build`
matrix into a single status-check name so
branch protection can require it cleanly even when matrix expansion
is suppressed by a skip. `hooks-syntax` and `hooks-behaviour` are
both gated on changes under `tool/hooks/` or `.github/workflows/`
(or a `workflow_dispatch` invocation, for branch-protection
drills) and skip otherwise; they cover separate regression shapes
(parse versus runtime) and run as parallel siblings rather than a
chain.
`dependency-review` is PR-only because it requires a base..head diff
that push events don't have:

| Job | Cost | Purpose |
|-----|------|---------|
| `changes` | ~5 s | Classifies the diff via `dorny/paths-filter`; outputs `rust`, `bindings`, `dart`, `ci`, `docs`, `hooks`, and `android` flags consumed by the gates below (`docs` gates `doc-snippets`; `hooks` gates the two git-hook jobs; `android` and `rust` both trigger the KGP gate matrix). Always runs. |
| `build` | ~3–5 min × 2 | Dart format / analyze / `flutter test --coverage` on the floor SDK line (3.47.9 — latest patch of `>=3.47.0`; see the comment on the `build` job) and the latest `stable` channel (matches `.fvmrc`). Also resolves, analyzes, and tests the example app, then smoke-runs the three `example/bin/` CLI scripts under `dart run` with `--mock` — those are the package's only non-Flutter consumers, so running them through `dart` rather than `flutter` is what catches a `dart:ui` import leaking back into the library surface, and the step also pins `nts_cli`'s no-host exit code at 64 so that invocation cannot become a silent success. It does not reach the native-reuse latch path, which needs a real dylib and a failing initialization. Gated on `dart`/`rust`/`bindings`/`ci` or manual dispatch. The stable leg uploads `coverage/lcov.info` as a workflow artifact and to Codecov via OIDC for `dart`, `ci` or manual runs. |
| `build-gate` | ~5 s | Single-name aggregator (`Dart tests gate`) over the `build` matrix. `needs: [changes, build]` + `if: always()` so it runs whether the matrix executed, was skipped, or failed. Passes when `needs.changes.result == 'success'` AND `needs.build.result` is `success` or `skipped`; fails otherwise. The `changes`-success precondition discriminates a legitimate doc-only matrix skip from a `changes`-failure cascade-skip — without it, a transient paths-filter failure would silently green-light branch protection. Required-status-check entry on `main` for the Dart side. |
| `rust` | ~7–10 min | `cargo build --locked` + `cargo test --lib --locked` + `cargo tarpaulin --lib` on Linux. Uploads `rust/coverage/lcov.info` as a workflow artifact and to Codecov via OIDC. Gated on `rust`/`ci`. |
| `rust-bridge-sync` | ~5–10 min | Runs `tool/check_bindings.dart` to assert the committed bindings match what the generator produces. Gated on `rust`/`bindings`/`ci`. |
| `doc-snippets` | ~1–2 min | Runs `tool/check_doc_snippets.dart`, which extracts fenced `dart` blocks from the Markdown docs, wraps fragments in a harness, and runs `dart analyze` over them. It needs Flutter to resolve package imports, but does not require the Rust toolchain or FRB code generator. Gated on `docs`/`ci`/`workflow_dispatch`. Not a required status check on `main`. |
| `cargo-deny` | ~1 min | Rust supply-chain policy gate (NTS-72): the `bans`, `licenses`, and `sources` checks from `rust/deny.toml` against the full dependency tree. `advisories` is deliberately excluded — RustSec coverage comes from the daily `cargo-audit` job in `audit.yml`, and running both would mean two independently-drifting ignore lists for the same advisories. `[licenses].allow` is kept in lockstep with the `dependency-review` SPDX allow-list. Gated on `rust`/`ci`/`workflow_dispatch`. Not a required status check on `main` — advisory until it has demonstrated stability; promote deliberately via the branch-protection table above. |
| `dependency-review` | ~10 s | PR-only supply-chain gate via `actions/dependency-review-action`; fails on `moderate`-or-higher advisories across pubspec + Cargo.toml. Also enforces the NTS-72 SPDX `allow-licenses` list, kept in lockstep with `[licenses].allow` in `rust/deny.toml`. That list is a *distribution* policy — what may be linked into the published package or the `nts_rust` cdylib. Because this action also walks the workflow dependency graph (`pkg:githubactions/...`), which `cargo-deny` never sees, build-time actions are exempted individually via `allow-dependencies-licenses` rather than by widening `allow-licenses`: an action runs on an ephemeral runner and is never conveyed to a user, so its licence imposes no obligation on anything shipped. Currently two such entries: `Swatinem/rust-cache` (LGPL-3.0) and `SonarSource/sonarqube-scan-action` (LGPL-3.0, added for the `github-actions` group bump in Dependabot PR #362). The list carries pub.dev entries too (`flutter_rust_bridge`, `code_assets`, `file_picker`, `cupertino_icons`, `hooks`, `material_ui`, `meta`, `native_toolchain_rust`, `share_plus`, `shared_preferences`, and `yaml`) for a different reason than the action entries: none needs a licence exception, since all are MIT or BSD-3-Clause and already allowed, but pub.dev publishes the field as a lowercase non-SPDX string (`mit`, `bsd-3-clause`) or omits it from GitHub's dependency graph, which the action cannot validate and so fails closed on. Each entry is hand-verified against the published `LICENSE` file on every bump. Note that `allow-dependencies-licenses` is package-scoped, not error-scoped: a listed package is dropped from licence evaluation entirely, so any licence a future release declares would pass unexamined — re-verify by hand on each exact-pin bump. Adding to that carve-out is not a reason to touch `allow-licenses` or `deny.toml`. Required-status-check entry on `main`: it runs on every PR, doc-only included, and judges only the dependency versions the PR introduces, so an advisory published later against an existing dependency does not block unrelated PRs (that case belongs to `audit.yml`; see [Dependency audit](#dependency-audit-audityml)). |
| `hooks-syntax` | ~5 s | POSIX-shell syntax (`sh -n`), presence, and exec-bit check for the repo-tracked git hooks under `tool/hooks/` (`pre-commit`, `pre-merge-commit`, `pre-push`). The validation step enumerates the required hooks explicitly rather than globbing — git treats missing or non-executable hook files as no-ops, so a glob would silently pass on a PR that deletes, renames, or chmod-strips a hook, and the explicit list fails closed for that shape. A second drift check then loops over `tool/hooks/*`, skips `test_hooks.sh`, and fails CI if any file matching a recognised git client-hook name (per `git help hooks`) is missing from `required_hooks`, so the list cannot silently fall behind when a new hook is added to the directory. Gated on `hooks`/`ci`/`workflow_dispatch`. Required-status-check entry on `main`. |
| `hooks-behaviour` | ~10 s | Runtime functional check that complements `hooks-syntax`. Runs `tool/hooks/test_hooks.sh`, which provisions a throwaway repo, points `core.hooksPath` at `tool/hooks/`, stages real commits and real merges, and invokes `pre-push` with synthetic ref updates. It also exercises the printed recovery steps: switching branches with staged, unstaged and untracked work and two unrelated stashes, then pushing a branch other than the checkout to a local bare remote and checking the PR head and base with a stub `gh`. Gated on `hooks`/`ci`/`workflow_dispatch`. Required-status-check entry on `main`. |
| `android-kgp-gate` | ~8 min | Runs `tool/test_android_kgp_gate.sh`, which configures the `:nts` Android module standalone (no app project, no Flutter Gradle Plugin) across the `android.newDsl` / `android.builtInKotlin` matrix under `RepositoriesMode.FAIL_ON_PROJECT_REPOS` and asserts both the configuration outcome and whether the standalone Kotlin Gradle Plugin ended up applied. The `newDsl=true` legs cannot be covered by the example app: `:app` fails to configure under the new DSL because the Flutter Gradle Plugin resolves the legacy `BaseExtension` with a non-null assertion (flutter/flutter#180137). The standalone matrix runs `:nts:tasks` plus checks that resolve `:nts`'s runtime classpath with only `google()` and `mavenCentral()` (under both `RepositoriesMode.FAIL_ON_PROJECT_REPOS` and Flutter's `allprojects` layout) to assert that no `rustls-platform-verifier` AAR is pulled in, and parses `AndroidManifest.xml` and `network_security_config.xml` against the pinned domain-policy fixture (with negative self-tests for missing wiring, `INTERNET` injection, flipped cleartext defaults, unpinned trust elements, and removed domains). Installs a JDK and Gradle — the example app's `gradlew` and wrapper jar are gitignored, so the version is parsed out of the tracked `gradle-wrapper.properties` and installed on PATH; the harness prefers the wrapper when a local Flutter build has materialised it. Also runs `tool/test_android_kgp_gate.sh --test-startup` (which validates the Rust ↔ Kotlin ↔ `android/consumer-rules.pro` JNI contract via `tool/check_android_jni_contract.py` and exercises JNI registration retry plus real JVM `GetStaticMethodID` lookups and invocations generated from `rust/src/android_init.rs` against unmodified `PlatformInit.kt`, `AndroidCertVerifier.kt`, and `RevocationCheck.kt`), runs `tool/test_revocation_check.sh` (the Kotlin verifier and CRL/OCSP check on the JVM, with generated certificates and a local HTTP server), and builds the R8-minified, resource-shrunk example arm64 release APK (`isMinifyEnabled = true`, `isShrinkResources = true`) with Flutter, running `tool/check_android_jni_contract.py check-apk` to confirm R8 actually ran, `libnts_rust.so` exports `Java_com_nllewellyn_nts_PlatformInit_nativeInit`, the exact kept DEX `.method` modifiers and JNI descriptors for `PlatformInit.nativeInit`, `AndroidCertVerifier.{isAvailable,verifyCertificateChain}`, and `NtsPlugin` survived R8, `org.rustls.platformverifier.*` classes are absent, and the merged manifest's resolved `android:networkSecurityConfig` resource matches the source XML 1-to-1. Gated on `android`/`rust`/`ci`/`workflow_dispatch`. Required-status-check entry on `main`. |

The workflow declares a top-level `permissions: contents: read` token
baseline and grants `id-token: write` only to `build` and `rust` (the
two jobs that mint a Codecov OIDC JWT). Codecov uses tokenless OIDC
authentication (`use_oidc: true`, `codecov-action` v7.1.1), so no shared
secret is required and uploads work on PRs from forks. A
`concurrency:` block cancels superseded PR runs while letting
post-merge runs on `main` always complete.

### Refreshing Android `network_security_config.xml`

`android/src/main/res/xml/network_security_config.xml` ships the CCADB
cleartext-HTTP CRL allow-list directly inside the `:nts` plugin so
Android builds do not fetch a third-party binary AAR from GitHub:

- **Pinned source:**
  `rustls/rustls-platform-verifier`,
  `android/rustls-platform-verifier/src/main/res/xml/network_security_config.xml`
  (currently the 393-host sorted union of upstream commit
  `3394da20674614b1d4b6f9c872e010d9cb3adb14` — 2026-12-17, 382 CCADB
  hosts — and the v0.7.1 / AAR 0.2.0 snapshot
  `252e25161a91af476cbea620e29d277592d27ec7`, retaining 11 older CRL
  hosts so unexpired chains under those intermediates do not regress).
  Upstream generates that file from Mozilla's CCADB via
  `tests/codegen.rs`, keeping `<base-config cleartextTrafficPermitted="false" />`
  with no `<trust-anchors>` or `<debug-overrides>` and permitting
  cleartext HTTP (`includeSubdomains="true"`) only for hosts serving
  CA CRLs.
- **Refresh cadence:** check for upstream updates whenever bumping
  `rustls-platform-verifier` or cutting a minor/major release (or
  immediately if a public NTS server's CA rotates onto a new HTTP CRL
  host).
- **Procedure:**
  1. Fetch the target upstream commit's
     `network_security_config.xml`, verify the diff adds only
     legitimate CCADB CRL hostnames, confirm that any host being
     retired no longer serves CRLs for unexpired chains under trusted
     Android roots (or retain it until confirmed), and keep the full
     upstream MIT copyright and permission notice plus the updated
     commit SHA and date in the XML header comment (and in `NOTICE`).
  2. Update `EXPECTED_DOMAIN_COUNT` and `EXPECTED_DOMAIN_SHA256` in
     `tool/test_android_kgp_gate.sh` to match the refreshed sorted
     `(domain, includeSubdomains)` set, update the host-count references
     in `DEVELOPMENT.md` and `README.md`, and record any added or
     removed app-wide cleartext destinations in `CHANGELOG.md`.
  3. Run `sh tool/test_android_kgp_gate.sh`, build a fresh arm64 release
     APK (`cd example && flutter build apk --release --target-platform
     android-arm64`), and inspect it with
     `python3 tool/check_android_jni_contract.py check-apk --apk example/build/app/outputs/flutter-apk/app-release.apk --apkanalyzer "$ANDROID_HOME/cmdline-tools/latest/bin/apkanalyzer" --aapt2 <path-to-aapt2>`
     (matching the `android-kgp-gate` step in `.github/workflows/ci.yml`).

### Dependency audit (`audit.yml`)

`.github/workflows/audit.yml` runs `cargo audit` daily, on pushes to
`main`, and on pull requests that change a Rust manifest or lockfile.
It has one job per lockfile:

| Job | Lockfile | On an advisory |
|-----|----------|----------------|
| `audit` | `rust/Cargo.lock`, which ships with the package | Fails. On `main` it also opens an issue per advisory and closes it once the advisory is gone; on a same-repo PR, `post-audit` posts the report as a sticky comment. |
| `audit-fuzz` | `rust/fuzz/Cargo.lock`, resolved separately because `rust/fuzz` is its own workspace | Fails, and opens no issues. |

Only one job may open issues: `actions-rust-lang/audit` closes every
open `RUSTSEC-` issue missing from its own results, so a second
issue-opening job would close the first one's issues on every run.
The action also ignores the API response when it opens an issue,
which is why `audit` needs `issues: write`: without it the issues are
refused and nothing reports it. Each run reconciles against one
snapshot of the open issues, so the workflow's `concurrency:` group
queues runs on `main` instead of letting two overlap; superseded PR
runs are cancelled, as in `ci.yml`.

Neither job is a required status check on `main`. The workflow runs
only on pull requests that touch those paths, so a required check
would leave every other pull request waiting for it, and a newly
published advisory would block pull requests that did not introduce
it. Advisories a pull request introduces are caught by the required
`dependency-review` job in `ci.yml`; this workflow catches advisories
published after a dependency landed.

### Coverage outputs

| Source | File | Codecov flag | Local reproduction |
|--------|------|--------------|--------------------|
| Dart   | `coverage/lcov.info` | `dart` | `flutter test --coverage` |
| Rust   | `rust/coverage/lcov.info` | `rust` | `cd rust && cargo tarpaulin --lib --locked --skip-clean --out Lcov --output-dir coverage` |

Both files are also published as workflow artifacts
(`coverage-dart-lcov`, `coverage-rust-lcov`, 14-day retention) so
contributors without Codecov access can download the raw `lcov.info`
directly from the run.

### Coverage exclusion policy

Three layers can filter a file out of the coverage signal: inline
directives in the source, tool-level flags at the collection step,
and the centralized `.codecov.yml` `ignore:` block. The right layer
depends on who emits the file and which consumers (the local
`lcov.info` artifacts, IDE coverage gutters, the Codecov dashboard)
need to agree.

| Layer | Used for | Reach |
|-------|----------|-------|
| Inline directive (`// coverage:ignore-file`, tarpaulin attributes) | Generators that emit the directive themselves (Freezed: `*.freezed.dart`) | Local artifact + IDE + dashboard |
| Tool-level filter (`rust/tarpaulin.toml` `exclude_files`, `tarpaulin --exclude-files`) | FRB-generated Rust and platform init shims — the source can't carry a directive and the filter must propagate into the local lcov artifact | Local artifact + dashboard |
| Repo-level (`.codecov.yml` `ignore:`) | Same set as tool-level, plus FRB-generated Dart (where no equivalent CLI filter is wired up) | Dashboard only |

Concrete partitioning today:

- **Inline (generator-emitted):** `lib/src/ffi/api/nts.freezed.dart`
  carries `// coverage:ignore-file` from `freezed_generator`. Honour
  it; never duplicate it elsewhere.
- **Tool-level + repo-level (belt-and-braces):**
  `rust/src/frb_generated.rs`, `rust/src/android_init.rs`,
  `rust/src/ios_init.rs`, and `rust/src/api/simple.rs` (which holds
  only the `#[frb(init)]` lifecycle hook `init_app`, fired on dylib
  load and unreachable from `cargo test --lib`). Listed in
  `rust/tarpaulin.toml`'s `exclude_files` so local `cargo tarpaulin`
  matches CI, and in `.codecov.yml` `ignore:` so the dashboard agrees
  with the artifact.
- **Repo-level only:** `lib/src/ffi/frb_generated.dart`,
  `lib/src/ffi/frb_generated.io.dart`,
  `lib/src/ffi/frb_generated.web.dart`, and
  `lib/src/ffi/api/nts.dart`. All four are FRB-emitted Dart bindings,
  but the rationale for excluding them differs by file:
  - The three `frb_generated*.dart` files contain the
    `NtsRustLibApiImpl` class — the FFI dispatch that loads the dylib
    and marshals every `crateApi*` call across the bridge.
    `NtsRustLib.initMock()` substitutes the entire `NtsRustLibApi`
    instance via `instance.initMockImpl(api: api)`, so this impl
    class is never constructed in mock mode and its method bodies
    are genuinely unreachable from the test suite.
  - `lib/src/ffi/api/nts.dart` holds the public-facing forwarders
    (e.g.
    `ntsQuery(...) => NtsRustLib.instance.api.crateApiNtsNtsQuery(...)`).
    These bodies *are* reached when the smoke tests call `ntsQuery`
    / `ntsWarmCookies`; the mock intercepts at the
    `NtsRustLib.instance.api` level, one frame deeper. The exclusion
    is therefore on **low-signal grounds** — single-expression
    `=>` dispatchers that only forward arguments add line count
    without measuring authored logic — not on unreachability.

  No `flutter test --coverage` filter is wired (would require an
  extra `lcov --remove` step and `apt-get install lcov` on the
  runner); the Dart lcov artifact still contains all four files,
  but the dashboard does not.

When adding a new file that should be excluded, follow this
decision tree:

1. **Generated, and the generator can emit
   `// coverage:ignore-file` itself?** Configure the generator;
   do nothing else.
2. **Generated, but the generator cannot emit a directive
   (e.g. FRB)?** Add to `.codecov.yml` `ignore:`. If it is Rust,
   also add to `rust/tarpaulin.toml`'s `exclude_files` so the
   local artifact matches.
3. **Hand-written but globally untestable on the CI runner**
   (e.g. JNI / Obj-C++ init shims)? Same as case 2. Do not gate
   the module behind `#[cfg(target_os = "...")]` solely to remove
   it from coverage — that would also remove it from the Linux
   `cargo check` type-checking pass and let signature drift in.

The Rust-side duplication between `rust/tarpaulin.toml` and
`.codecov.yml` is intentional: tarpaulin filters the local artifact
so contributors running `cd rust && cargo tarpaulin` get the same
denominator as CI, and Codecov filters the dashboard so the
displayed percentage agrees with the artifact. The explicit
`--exclude-files` flags in `.github/workflows/ci.yml` are redundant
with `rust/tarpaulin.toml` (tarpaulin picks the file up
automatically) but kept as in-workflow documentation; the comment
block above the step calls out the synchronization requirement.

### Filter-driven gating

The Dart matrix, expensive Rust jobs, and Dart coverage upload are
skipped unless the diff actually requires them. Filters and gates:

| Filter | Watches | Gates |
|--------|---------|-------|
| `rust` | `rust/**`, `hook/**`, `flutter_rust_bridge.yaml`, `pubspec.yaml` | `build`, `rust`, `rust-bridge-sync`, `cargo-deny`, `android-kgp-gate` |
| `bindings` | `lib/src/ffi/**`, `tool/check_bindings.dart` | `build`, `rust-bridge-sync` |
| `dart` | `lib/**`, `test/**`, `example/**`, `pubspec.yaml`, `analysis_options.yaml`, `sonar-project.properties`, `tool/**/*.dart`, `dart_test.yaml` | `build` (whole job), Dart coverage upload step |
| `ci` | `.github/workflows/**` | `build`, `rust`, `rust-bridge-sync`, `hooks-syntax`, `hooks-behaviour`, `android-kgp-gate`, `doc-snippets`, `cargo-deny`, Dart coverage upload |
| `hooks` | `tool/hooks/**` | `hooks-syntax`, `hooks-behaviour` |
| `android` | `android/**`, `example/android/**`, `example/pubspec.yaml`, `tool/check_android_jni_contract.py`, `tool/test_android_kgp_gate.sh`, `tool/test_revocation_check.sh` | `android-kgp-gate` |
| `docs` | `**.md`, `tool/check_doc_snippets.dart` | `doc-snippets` |

`pubspec.yaml` lives in the `rust` filter because the
`flutter_rust_bridge: 2.13.0` exact pin sits there; bumping it must
trigger a full Rust + drift run. Filters overlap. Both `bindings`
patterns also match `dart` (`lib/**` or `tool/**/*.dart`), so either
runs the Dart matrix **and** the binding check. The stable build uploads
Dart coverage as an artifact and to Codecov for `dart` or `ci` matches
and manual runs. A `rust`-only change runs the matrix without those Dart
uploads. A change matching only `docs` runs `doc-snippets` without the
Rust toolchain or FRB code generator.
Starting a new run with `workflow_dispatch` bypasses the path filters.
`dependency-review` still requires a pull request.

GitHub treats skipped jobs as passing for branch-protection purposes,
so the eight required checks (`Detect changed paths`, `Dart tests
gate`, `Verify FRB bindings are in sync`, `Rust build + tests +
coverage`, `Hooks shell-syntax check`, `Hooks behaviour check`,
`Android KGP gate matrix`, `Dependency review`) resolve green on
diffs matching only `docs` even though `build`, `rust`, `rust-bridge-sync`,
`hooks-syntax`, `hooks-behaviour`, and `android-kgp-gate` all skip.

### Trigger-level skips

`paths-ignore` applies **only to pushes** to `main`. Never add a
path filter to `pull_request` or use a commit-message skip directive
such as `[skip ci]` on a PR to `main`. Skipping the entire workflow
leaves required checks pending, unlike skipping individual jobs.

When workflows change, `changes` also runs the pinned matcher on a
staged fixture diff. It checks the exact matches for Dart tools at
multiple depths, Markdown and Rust, excluding assets and non-Dart
tool paths. This tests job selection, not GitHub's event delivery.

### When to use each layer

| Change | Behaviour |
|--------|-----------|
| Markdown matching only `docs` (`README.md`, `ARCHITECTURE.md`, …) | `doc-snippets` runs; runtime, hook and Android jobs skip. Codecov inherits the parent's report via `.codecov.yml` carryforward flags. |
| `example/README.md` or `example/CLI_GUIDE.md` | `docs` and `dart` both match: `doc-snippets` and `build` run. |
| Only `LICENSE`, `.gitignore`, `.beads/**` or `screenshots/**` | PR: `changes`, `build-gate` and `dependency-review` run; other jobs skip unless another filter matches. Push: workflow skipped. |
| Dart change matching only `dart` (e.g. `lib/src/api/**`) | `build` runs; `rust`, `rust-bridge-sync`, and `cargo-deny` skip. |
| `hook/**`, `rust/**` or `flutter_rust_bridge.yaml` | `build`, `rust`, `rust-bridge-sync`, `cargo-deny` and `android-kgp-gate` run. The Native Assets hook is not a git hook. |
| `lib/src/ffi/**` or `tool/check_bindings.dart` | `build` and `rust-bridge-sync` run. Regenerate bindings with `dart run tool/check_bindings.dart` rather than hand-editing. |
| `tool/check_doc_snippets.dart` | `build` and `doc-snippets` run. |
| `pubspec.yaml` edit | All three runtime jobs run, plus `cargo-deny` and `android-kgp-gate` (FRB pin sits there, in the `rust` filter). |
| Workflow file edit | All three runtime jobs plus `hooks-syntax`, `hooks-behaviour`, `android-kgp-gate`, `doc-snippets`, and `cargo-deny` run (validates the change end-to-end and re-asserts the hook-enforcement layer still parses *and* still enforces, since every gate trips on `ci`). |
| Hook script change (`tool/hooks/**`) | `hooks-syntax` and `hooks-behaviour` run; the runtime jobs skip. |
| Android change (`android/**`, `example/android/**`, `example/pubspec.yaml`, `tool/check_android_jni_contract.py`, `tool/test_android_kgp_gate.sh`, `tool/test_revocation_check.sh`) | `android-kgp-gate` runs; an `example/**` diff (`example/android/**`, `example/pubspec.yaml`) also trips the `dart` filter, so `build` runs alongside it. |

## Contribution workflow

[CONTRIBUTING.md](CONTRIBUTING.md) is the short-form entry point for
third-party contributors; this section remains authoritative for the
detail it summarises.

Direct pushes to `main` are not permitted, and direct *commits* to
local `main` are blocked by the repo-tracked git hooks under
`tool/hooks/` once `core.hooksPath` has been activated for the
clone (see [Local hook setup](#local-hook-setup) below). On a
fresh checkout that has not run the opt-in, the local commit
itself is not blocked — the GitHub-side rule only refuses the
later push or PR merge, so the commit lands locally and has to be
reset out of the reflog before the workflow recovers.
Every change — including those authored by maintainers — lands
through a pull request that has cleared the CI gates above.
Required approvals are deliberately set to **zero**: the bar is
that CI is green, not that a second human signed off. Self-merging
your own PR is the expected default.

Primary maintainer: Nicholas Llewellyn (`nllewelln@gmail.com`).
**Maintainer-only**: when the primary maintainer authors commits or
files Beads issues from this repo, the local `git config user.email`
should be `nllewelln@gmail.com` (matching the global default) so
Beads issue `owner` fields stay consistent across new
issues. This is solo-maintainer hygiene, not a contributor policy
— third-party contributors should commit under their own identity;
attribution is not rewritten on merge.

### Required `main` branch protection settings

Configure these on GitHub as an active Repository Ruleset at
*Settings → Rules → Rulesets* targeting `~DEFAULT_BRANCH` (with an
empty `bypass_actors` list so administrators cannot bypass the rules;
inspect the active rules with
`gh api /repos/<owner>/<repo>/rules/branches/main`):

| Setting | Value | Why |
|---------|-------|-----|
| Require a pull request before merging (`pull_request`) | **on** | Forces every change through the CI pipeline and creates a reviewable diff. `allowed_merge_methods` is restricted to `["squash"]`, reinforcing the repo-level squash-only policy below. |
| Required number of approvals before merging (`required_approving_review_count`) | **0** | Solo-maintainer repo; CI is the gate, not a second pair of eyes. |
| Dismiss stale pull request approvals when new commits are pushed (`dismiss_stale_reviews_on_push`) | **off** | No-op at 0 approvals; explicitly off so the setting is unambiguous. |
| Require extra approval for unattributed changes (`require_extra_approval_for_unattributed_changes`) | **off** | Explicitly off so automated or solo-maintainer PRs cannot unexpectedly require a non-author approval under the 0-approvals policy. |
| Require status checks to pass before merging (`required_status_checks`) | **on** | Required checks (all pinned to GitHub Actions, `integration_id: 15368`, with `do_not_enforce_on_create: false`): `Detect changed paths`, `Dart tests gate`, `Verify FRB bindings are in sync`, `Rust build + tests + coverage`, `Hooks shell-syntax check`, `Hooks behaviour check`, `Android KGP gate matrix`, `Dependency review`. Every PR to `main` triggers the workflow regardless of paths; irrelevant jobs skip via `if:` (skipped → passing for branch protection). `Detect changed paths` is required directly so a `changes`-job failure (transient paths-filter error, network blip) surfaces as a hard fail rather than cascading into "skipped → passing" on every dependent gate. The `Dart tests gate` aggregator job resolves a matrix-skip naming quirk: when the `build` job is skipped via `if:`, GitHub collapses both Flutter-version matrix legs into one check using the unexpanded template name, so the per-leg names cannot be required directly; the aggregator reports one stable name regardless of expansion, and additionally requires `needs.changes.result == 'success'` for defense-in-depth so a `changes` failure cannot leak through as a skip. `Hooks shell-syntax check` and `Hooks behaviour check` are both required so the local-enforcement layer fails closed on two separate regression shapes — parse / presence / exec-bit (caught by the syntax job) and runtime policy logic (caught by the behaviour job, which is the only check that would catch a recurrence of the round-9 unquoted-heredoc bug). The surrounding `rust`/`dart`/`bindings` filters don't cover `tool/hooks/`, so without these two gates a hook regression could merge unnoticed. `Android KGP gate matrix` is required for the same fail-closed reason on the Android side: the `newDsl` / `builtInKotlin` gate in `android/build.gradle.kts` is only exercised by `tool/test_android_kgp_gate.sh`, which no other job runs, so a regression in that gate would otherwise merge unnoticed. `Dependency review` is required so a PR cannot introduce a Dart or Rust dependency version with a moderate-or-higher advisory, which is what `SECURITY.md` promises; it is PR-only, runs on every PR, and judges only what the PR introduces. `Audit Rust dependencies` is deliberately not required; see [Dependency audit](#dependency-audit-audityml). Codecov keeps reporting on doc-only commits via `.codecov.yml` carryforward flags. |
| Require branches to be up to date before merging (`strict_required_status_checks_policy`) | **on** | Catches semantic conflicts CI would miss when `main` advances mid-PR. |
| Require conversation resolution before merging (`required_review_thread_resolution`) | **on** | Self-applied: forces the author to mark their own follow-ups as addressed. |
| Require linear history (`required_linear_history`) | **on** | Pairs with the squash-only merge policy below; matches the `vX.Y.Z` tag-driven release flow. |
| Block force pushes (`non_fast_forward`) | **on** | Protected refs should never rewrite history. |
| Restrict deletions (`deletion`) | **on** | `main` is the canonical ref. |
| Copilot code review (`copilot_code_review`) | **on** (`review_on_push: true`, drafts off) | Automatically triggers a Copilot review on each push to a ready-for-review PR targeting `main`. |
| Bypass list (`bypass_actors`) | **empty (`[]`)** | Subjects the maintainer/admin account to every rule configured above (required status checks, linear history, pull-request workflow) — the ruleset equivalent of classic `enforce_admins: true`. Without an empty bypass list, admins can bypass each rule with a single `git push` or web-UI merge, making the PR-only policy advisory for the role most likely to violate it. Repository Rulesets are also readable by OpenSSF Scorecard without an admin PAT, whereas classic branch protection is not. |

The following three settings live under *Settings → General → Pull
Requests* (repo-level, not branch-scoped) but are listed here because
they are part of the same merge-policy contract. They are also
mirrored on the GitHub API and can be re-applied with `gh api -X
PATCH /repos/<owner>/<repo> -F allow_squash_merge=true -F
allow_merge_commit=false -F allow_rebase_merge=false`.

| Setting | Value | Why |
|---------|-------|-----|
| Allow squash merging | **on** | The only permitted merge strategy; collapses every PR into a single commit on `main`, keeping history linear and `git log --oneline` readable. |
| Allow merge commits | **off** | Disabled to prevent the noisy two-parent commits that arise from the GitHub UI's default "Create a merge commit" button; conflicts with `Require linear history` above. |
| Allow rebase merging | **off** | Disabled because per-commit rebases bypass the squash policy and replay potentially unsquashed WIP commits onto `main`. |

`Required pull request reviews` with `Require review from Code
Owners` is left **off**: no `CODEOWNERS` file is committed, and
adding one would just re-introduce a blocking approval requirement
that contradicts the 0-approvals policy above.

### Local hook setup

The repo ships `pre-commit`, `pre-merge-commit`, and `pre-push`
hooks under `tool/hooks/` that refuse direct work on `main`/
`master`. They are tracked in-tree (not under `.git/hooks/`,
which git deliberately does not version) and require a one-time
opt-in per clone:

```bash
git config core.hooksPath tool/hooks
```

Verify with:

```bash
git config --get core.hooksPath   # MUST print 'tool/hooks'
```

The hooks are POSIX shell and depend only on `git` itself.

- `pre-commit` keys on the *current* branch (the value of
  `git symbolic-ref --short HEAD`) and refuses plain commits on
  `main`/`master`. It falls through to `exit 0` on detached HEAD
  so interactive rebases of feature-branch history and `git
  bisect` are unaffected; the consequence is that any rebase
  that *rewrites local `main`* (typically `git pull --rebase` on
  `main`, or `git rebase upstream/main` while checked out on
  `main`) replays each commit with HEAD detached and is **not**
  caught at commit time. Such a rebased `main` cannot reach the
  remote without tripping `pre-push` and layer 2, but the gap
  exists locally.
- `pre-merge-commit` exists because `git merge` does not fire
  `pre-commit`. It applies the same current-branch check and
  refuses any `git merge` performed while on `main`/`master`
  before the merge commit is recorded; the message it prints is
  scoped to merges (recovery via `git merge --abort` and a fresh
  branch) rather than reusing the plain-commit recipe. The hook
  fires only when git is about to record an actual merge commit:
  `git merge feature/foo` while local `main` has no commits
  beyond the merge base is a fast-forward (no commit recorded,
  no hook fired), so this is a second commit-time bypass alongside
  the rebase case above. Both bypasses are caught at push time by
  `pre-push` and layer 2.
- `pre-push` keys on the *destination* ref reported by `git` on
  stdin, so it refuses any push that updates `refs/heads/main` or
  `refs/heads/master` regardless of which local branch is being
  pushed — including `git push origin HEAD:main` from a feature
  branch.

All three hooks honour the standard `--no-verify` escape; pair
this layer with the ruleset's empty `bypass_actors` list above so the
bypass loses its second line of defence.

The functional test suite for these hooks lives at
`tool/hooks/test_hooks.sh` and can be run locally without arguments
(it provisions a throwaway repo via `mktemp -d` and cleans up on
exit). CI runs the same script in the `hooks-behaviour` job. Use
it after any change to `tool/hooks/` to confirm the policy logic
still fires; `sh -n` syntax checking alone is not sufficient (the
round-9 unquoted-heredoc bug parsed cleanly but aborted the hook
with `m: unbound variable` under `set -u` before the recovery
recipe could print).

This layer exists because the remote layer can only act after the
commit already exists locally: the default-branch Repository Ruleset
rejects the push when `refs/heads/main` is updated, and the
required-check / PR-only merge rules reject the merge when a PR is
squashed on GitHub. Either way, a plain or merge commit on local `main` is
recoverable but it consumes a `git reflog` window and reorders the
natural workflow; the commit-time hooks close that window for the
two common shapes (plain commit, merge commit). Rebases that
rewrite local `main` and fast-forward merges remain known
commit-time gaps and are caught downstream by `pre-push` plus the
remote layer.

### Local quality gates before opening a PR

Mirrors what CI runs; failing locally is faster than waiting for
the runner. The local Flutter SDK tracks the `stable` channel (see
`.fvmrc`).
The hook commands below mirror the `Hooks shell-syntax check` and
`Hooks behaviour check` CI jobs and are required for any change
under `tool/hooks/**` so a hook-only PR does not rely on CI as the
first signal.

Dart string literals use single quotes: `prefer_single_quotes` is
enabled in both `analysis_options.yaml` and
`example/analysis_options.yaml`, so `dart analyze` flags any
double-quoted literal (unless the string itself contains a single
quote). FRB-generated bindings comply automatically — the codegen
pipeline runs `dart fix` against the project's analysis options, so
the emitted Dart is already single-quoted (see the note in
`tool/check_bindings.dart`).

```bash
# Dart side
dart format --output=none --set-exit-if-changed .
dart analyze .
flutter test --coverage

# Example app (any Dart change touching the public surface)
(cd example && flutter pub get && flutter analyze && flutter test)

# Example CLI scripts (any change to example/bin/ or the public
# surface they consume); `dart`, not `flutter`, is the point
(cd example \
  && dart run bin/nts_cli.dart --help > /dev/null \
  && dart run bin/nts_cli.dart --mock nts.example.test \
  && dart run bin/nts_health.dart --mock assets/nts-sources.yml \
  && dart run bin/nts_manifest.dart --mock -o /tmp/nts-manifest.json \
       assets/nts-sources.yml)

# Same run, no hosts: must exit with the usage code 64, not 0
(cd example && dart run bin/nts_cli.dart --mock > /dev/null 2>&1
 [ $? -eq 64 ])

# Rust side (any rust/** change)
(cd rust && cargo build --locked && cargo test --lib --locked)
(cd rust && cargo clippy --lib --tests --locked -- -D warnings)
(cd rust && cargo tarpaulin --lib --locked --skip-clean \
            --out Lcov --output-dir coverage)

# Rust dependency audit (any rust/Cargo.toml or rust/Cargo.lock change; mirrors CI)
(cd rust && cargo audit)
# Same for the fuzz workspace (any rust/fuzz/Cargo.toml or rust/fuzz/Cargo.lock change)
(cd rust/fuzz && cargo audit)

# FRB drift gate (any change to rust/src/api/** or lib/src/ffi/**)
dart run tool/check_bindings.dart

# Documentation snippet validation
dart run tool/check_doc_snippets.dart

# Hooks side (any change to tool/hooks/**); mirrors CI exactly
sh -n tool/hooks/pre-commit tool/hooks/pre-merge-commit tool/hooks/pre-push
sh tool/hooks/test_hooks.sh
```

Note: The local `cargo audit` command requires the `cargo-audit` tool to be installed on your machine (`cargo install cargo-audit --locked`).

The PR template (`.github/pull_request_template.md`) carries the
canonical checklist; tick the boxes you actually ran rather than
the full set.

### Copilot code review configuration

Copilot code review is configured from tracked files plus three
settings-side requirements (enumerated below). The tracked half:

| Path | Role |
|---|---|
| `.github/copilot-instructions.md` | Repository-wide review guidance. Applies to every review. |
| `.github/skills/code-review/SKILL.md` | The review protocol: reporting threshold, procedure, MCP usage. |
| `.github/skills/code-review/architecture.md` | Architecture-specific checks — FFI boundary, sealed `NtsError`, `TrustMode` fallback paths, zeroization, versioning. |
| `.github/skills/code-review/output-format.md` | The mandatory summary-comment format. |
| `.github/instructions/dart.instructions.md` | Applies to `**/*.dart`. |
| `.github/instructions/rust.instructions.md` | Applies to `rust/**/*.rs`. |

Two behaviours worth knowing:

- **Copilot reads these from the PR head branch, not the base
  branch.** A change to the review configuration is testable in the
  same PR that introduces it — request a review from `@copilot` on
  that PR and the new instructions apply immediately.
- **The skill directory name matters.** Copilot code review is more
  likely to load a skill whose directory has a review-focused name.
  Keep it `code-review`; renaming it makes the skill less likely to be
  picked up for review tasks.

The settings-side half is **not** a tracked file. MCP servers are
configured per repository under **Settings → Copilot → MCP servers**,
as a JSON object. The configuration is shared by Copilot code review
and Copilot cloud agent — there is no review-only server list.

That object holds only the servers added for this repository, and is
empty on a fresh one. The built-in GitHub and Playwright servers are
applied implicitly and do not appear in it, so there is nothing to
preserve when pasting a first entry.

Three requirements. The first two are stated as requirements rather
than as observed defaults, since GitHub's defaults are outside this
repository's control and may change:

1. **The built-in GitHub MCP server must stay enabled.** It is the
   server the review protocol depends on for CI check results and prior
   PR history. Nothing here needs Playwright.
2. **"Allow Copilot to use MCP tools when reviewing pull requests"
   must stay enabled**, under **Settings → Copilot → Code review**.
   Disabling it restricts MCP to the cloud agent, which would make the
   MCP-dependent checks in `SKILL.md` silently unavailable — the
   reviewer reports them as not-performed under `## Review Status`
   rather than failing loudly, so the loss is easy to miss.
3. **The `linear` MCP server must be added** to that JSON object, per
   the subsection below. `SKILL.md`'s acceptance-criteria check depends
   on it.

The first two are GitHub defaults at the time of writing, so a fresh
repository typically needs no action on them. Verify rather than
assume. The third is not a default and has to be added by hand.

#### Grounding the reviewer in Linear

`.github/skills/code-review/SKILL.md` instructs the reviewer to fetch
the `NTS-` issue named in the branch and check its acceptance criteria
against the diff, so this server is a prerequisite for that check
rather than an optional extra. Without it the lookup fails and the
reviewer falls back to the criteria the PR itself restates, reporting
the fallback under `## Review Status`.

The GitHub MCP server cannot read Linear, so Linear needs its own entry
in that JSON object. Copilot does not support remote MCP servers that
authenticate via OAuth, which is Linear's default, so the connection
has to go through the `mcp-remote` stdio bridge with a bearer token:

```jsonc
{
  "mcpServers": {
    "linear": {
      "type": "local",
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote@0.1.38",
        "https://mcp.linear.app/mcp",
        "--header",
        "Authorization: Bearer $LINEAR_API_KEY"
      ],
      "env": { "LINEAR_API_KEY": "$COPILOT_MCP_LINEAR_API_KEY" },
      "tools": ["get_issue", "list_issues", "list_comments"]
    }
  }
}
```

The `-y` is not decoration. `mcp-remote` is not preinstalled on the
review runner, and `npx` prompts before fetching a package it does not
have. MCP startup is non-interactive, so without it the server can hang
at that prompt and never come up.

Two things this needs beyond the JSON:

- **An Agents secret** named `COPILOT_MCP_LINEAR_API_KEY` (the
  `COPILOT_MCP_` prefix is mandatory; the remainder is what `env`
  refers to). Use a **new, read-only** Linear API key, not the
  read-write `LINEAR_API_KEY` that `bd linear sync` uses. Copilot
  invokes configured tools autonomously without asking for approval,
  so a read-only key is what bounds the damage from a prompt-injected
  review.
- **An enumerated `tools` list.** Unlike VS Code, the repository
  configuration requires the key. `["*"]` grants the reviewer Linear's
  write tools as well, which the autonomy note above makes the wrong
  default.

No firewall allowlisting is needed, and this cuts against the intuition
that the egress has to be opened. Copilot's firewall — configured under
**Settings → Copilot → Internet access** — applies only to processes
the agent starts through its Bash tool, explicitly *not* to MCP
servers. So neither the `npx` fetch nor the connection to
`mcp.linear.app` is subject to it. The corollary is that adding an MCP
server widens the review's network reach past whatever the firewall
allows, which is the reason to keep `tools` enumerated and the key
read-only.

The standing cost is the bridge itself. `mcp-remote` is a third-party
npm shim fetched at review time into a session holding a Linear token,
which is a supply-chain surface on every review, outside the firewall
per the paragraph above. Keep the version pinned, as above, rather than
tracking `@latest`, and re-read the diff when moving the pin.

This is unrelated to the "Integrate cloud agent with Linear" feature in
GitHub's documentation, which delegates Linear issues *to* Copilot
rather than grounding a review in them.

To confirm which skill or MCP server a given review actually used,
check the attribution line at the bottom of each review comment, or
open the review session from the PR timeline and read the session logs.

Requesting a review:

```bash
gh api -X POST repos/<owner>/<repo>/pulls/<number>/requested_reviewers \
  -f 'reviewers[]=copilot-pull-request-reviewer[bot]'
```

`gh pr edit --add-reviewer` does not work for this. It resolves the
reviewer through GraphQL, which rejects the bot login with `Could not
resolve user`; the REST endpoint above accepts it. A `@copilot review`
issue comment is the other option, but it is unreliable — it silently
produced no review at least once.

## Lint suppression policy

The Rust crate runs the curated `[lints.clippy]` set declared in
`rust/Cargo.toml` (see the table introduced by bd nts-hdx). When a
lint fires on a real change, the resolution order is:

1. **Default — fix at the call site.** Clippy is calibrated on
   ntpd-rs's hardening surface; most findings are real and the
   suggestion in the diagnostic is usually the right answer.
2. **Local suppression — `#[expect(lint, reason = "...")]`.** Use
   when the lint is wrong for this specific call site. *Never*
   `#[allow(...)]` in hand-written code (the singleton on
   `mod frb_generated;` in `rust/src/lib.rs` is the documented
   carve-out for generated content; see "Generated-code
   carve-out" below).
3. **Crate-wide suppression — drop the lint from
   `[lints.clippy]`.** Use when the lint is wrong *everywhere* in
   this codebase (e.g. a server-daemon-shaped lint reaching a
   library client). Document the decision with an inline comment
   on the dropped line. Per-call-site `#[expect]` is preferred
   over crate-wide drop unless the lint is wrong everywhere.

### Why `#[expect]` and not `#[allow]`

`#[expect]` was stabilised in Rust 1.81 (see the [release
notes](https://blog.rust-lang.org/2024/09/05/Rust-1.81.0.html#new-expect-attribute)).
Unlike `#[allow]`, which silently suppresses a lint regardless of
whether the lint would actually fire, `#[expect]` *requires* the
lint to fire — if a later refactor resolves the underlying issue,
the compiler emits an `unfulfilled_lint_expectations` warning that
the suppression is now dead code. Stale suppressions are flagged
automatically; they do not silently outlive the condition that
justified them. The MSRV declared in `rust/Cargo.toml`
(`rust-version = "1.89"`) covers the `reason` field syntax.

### `reason = "..."` content

The `reason` field is required, not optional. It must answer two
questions for the next reviewer:

- **Why is the lint wrong *here*?** What property of the call site
  makes the lint's general-purpose check inapplicable?
- **What would change that?** What future edit would invalidate
  the reason and force the suppression to be reconsidered?

Examples of reasons that meet the bar (lifted from current
sites): "linear handshake driver: deadline-threading and
Zeroizing-wrap invariants are visible at the call site rather
than scattered across helpers"; "test-local: `budget` is the
locally-constructed 500 ms timeout from the prior assertion
block, well above the 50 ms slack subtrahend; underflow is
impossible by construction".

Avoid reasons of the shape "this is fine", "intentional", "see
comment" — they convey no information that a future reviewer can
act on.

### Reusable boilerplate

Wrap long `reason` strings with `\` line continuations so the
literal does not embed newlines and indentation spaces into the
diagnostic that downstream tooling consumes; existing `#[expect]`
sites under `rust/src/` follow this shape (see e.g.
`rust/src/api/nts.rs::From<NtpError> for NtsError`).

```rust
#[expect(
    clippy::too_many_lines,
    reason = "Test bodies are intentionally long to exercise the \
              full positive/negative input matrix; splitting would \
              obscure the relationship between cases."
)]
```

### Generated-code carve-out

`rust/src/lib.rs` carries a single `#[allow(...)]` on the
`mod frb_generated;` declaration. `frb_generated.rs` is
`flutter_rust_bridge_codegen` output and gets regenerated
wholesale by `dart run tool/check_bindings.dart` (which drives the
cargo-installed generator on `PATH`; see "Regenerate bindings"
above); lint findings against it are not actionable from this
repository.
The suppression is durable, not temporary, so `#[expect]`'s "fail
on resolution" semantics actively work against the maintainer
intent here — a regeneration that happens to satisfy a
previously-suppressed lint would emit
`unfulfilled_lint_expectations` warnings that nobody can fix
without re-adding the lint shape elsewhere.

This is the *only* `#[allow]` site in hand-written code. New
sites must use `#[expect]`; the PR template
(`.github/pull_request_template.md`) carries a checklist item
flagging `#[allow]` introductions for conversion.
