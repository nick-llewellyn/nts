# `nts` example — CLI user manual

A walkthrough of `nts_cli`, the terminal companion to the `nts`
desktop application. The CLI runs the same Network Time Security
exchanges as the GUI but prints results to your shell so you can script
checks, pipe output into other tools, or run probes from a server that
has no display. This guide covers what to type and how to read the
output; for installation and prerequisites see the
[main README](README.md).

## Quick start

From the `example/` directory at the repo root, point the tool at any
RFC 8915 server:

```bash
fvm dart run bin/nts_cli.dart time.cloudflare.com
```

A successful single-host run prints five lines: `Starting query`, an
`OK` line with round-trip time, stratum and server UTC, an indented
line with session details, then a two-line DNS pool report. Add `--mock`
to try the same output format without contacting a server.

Pass several hostnames at once to probe them concurrently — results land
in completion order, which usually mirrors response time:

```bash
fvm dart run bin/nts_cli.dart nts.netnod.se time.cloudflare.com ptbtime1.ptb.de
```

## Hosts

Hostnames are positional arguments. The CLI does **not** ship with a
built-in server list and does not consult the GUI's catalog — every
host you want to probe is supplied on the command line. Any RFC 8915
NTS-KE endpoint will work; Cloudflare, Netnod, and PTB are convenient
starting points but in no way special.

Supply a DNS name or bare IP address (`::1`, not `[::1]`). With or
without `--mock`, an invalid TLS name such as `a..b` produces a per-host
`InvalidSpec` for a query or warm-up, before backend selection. This is
not a command-line usage error. Pass `--exit-on-error` if a per-host
failure should fail the run.

## Options

| Flag                       | Purpose                                                                                                                                                              | Default |
| -------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------- |
| `-p`, `--port <n>`         | TCP port the key-establishment handshake speaks on. Most public NTS servers use the IANA-assigned 4460; only override when an operator publishes a different port.   | 4460    |
| `-t`, `--timeout <ms>`     | Per-request timeout, in milliseconds. Single global wall-clock budget shared across DNS, NTS-KE, and the AEAD-NTPv4 UDP exchange as one shrinking deadline — worst-case wall time tracks the value, not a multiple.                                                              | 5000    |
| `--dns-cap <n>`            | Maximum in-flight DNS lookups. Defaults to the larger of 4 and the host count. When the pool is full, excess lookups fail immediately instead of waiting.             | auto    |
| `--trust-mode <mode>`      | Which root certificates the TLS handshake is allowed to trust: `platform-with-fallback`, `platform-only`, `bundled-only`, or `custom`. See [Trust modes](#trust-modes).                                                                                                          | platform-with-fallback |
| `--custom-roots <path>`    | A PEM certificate bundle or a single DER-encoded certificate to trust. Required by `--trust-mode=custom`, and rejected with every other mode.                        | —       |
| `--crypto-policy <policy>` | Cryptographic policy for every handshake: `standard` (hybrid PQ preferred with classical fallback) or `strict-post-quantum` (ML-KEM key exchange, 256-bit TLS 1.3 cipher suites, and 256-bit NTS AEADs `[17, 31]` only). See [Crypto policy](#crypto-policy).                        | standard |
| `--require-trust-backend <b>` | Assert that calls resolve this backend (not proof of authentication): `platform`, `platform-with-hybrid-fallback`, `webpki-roots`, or `custom`. A host that used a different one is reported as a failure instead of a success.                                              | —       |
| `--clock-mode <mode>`      | Run the package's time calls instead of a raw query: `legacy` (`getTime`), `strict` (`getTimeStrict` on one resolved strict clock) or `compare` (both, plus a comparison line). Cannot be combined with `--warm`, `--timeout` or `--dns-cap`. See [Clock modes](#clock-modes). | off (raw query) |
| `--verification-time <t>`  | An ISO-8601 instant that names its zone (for example `2026-06-01T00:00:00Z`) to pin certificate validation to instead of the device clock (`VerificationTime.exact`). Applies to every mode. Cannot be combined with `--min-verification-time`. See [Verification time](#verification-time). | device clock |
| `--min-verification-time <t>` | An ISO-8601 instant that names its zone (for example `2026-06-01T00:00:00Z`) enforcing a lower bound `max(device_clock, floor)` during certificate validation (`VerificationTime.atLeast`). Applies to every mode. Cannot be combined with `--verification-time`. See [Verification time](#verification-time). | device clock |
| `-w`, `--warm`             | Run NTS-KE instead of a time query. The session does not survive process exit.                                           | off     |
| `--mock`                   | Skip the real network and run against an in-memory simulator. Handy for trying the tool out, smoke-testing a script, or running where the engine isn't installed.    | off     |
| `--json`                   | Emit one self-contained JSON object per line (NDJSON) instead of the human-readable log format. Successes go to stdout, failures to stderr, same as text mode.       | off     |
| `--exit-on-error`          | Return exit code `1` if any host produced a warn or error result. Default exits `0` once every host has completed, regardless of per-host outcomes.                  | off     |
| `-l`, `--library <path>`   | Point at a specific copy of the native engine. Almost never needed in normal use — the tool finds the standard build automatically.                                  | auto    |
| `-h`, `--help`             | Print the same option list to the terminal and exit.                                                                                                                 | —       |

`--timeout` (milliseconds) and `--dns-cap` must each be in 1..4294967295.
The same range applies to `--concurrency` in `nts_health` and `nts_manifest`.
The bridge cap is the larger of 4 and the host count (`nts_cli` raw runs)
or 4 and `--concurrency` (catalog tools). An explicit `--dns-cap` changes
only the DNS limit. Out-of-range values exit `64` before bridge setup,
not as per-host failures.

### Examples

A faster-fail probe (handy in CI checks where you'd rather move on than
wait the default five seconds for an unresponsive host):

```bash
fvm dart run bin/nts_cli.dart --timeout 2000 time.cloudflare.com
```

Test the handshake alone. `--warm` reports fresh cookies, the trust
backend and any TLS details and warnings, not a time sample. It cannot
warm a later CLI invocation:

```bash
fvm dart run bin/nts_cli.dart --warm nts.netnod.se
```

For a warm-up and burst in one process, use `--clock-mode legacy` instead.

A scripted smoke test that doesn't require network access:

```bash
fvm dart run bin/nts_cli.dart --mock nts.netnod.se time.cloudflare.com
```

A CI-friendly probe that fails the job when any host can't be reached
or returns a bad answer:

```bash
fvm dart run bin/nts_cli.dart --exit-on-error --json \
    nts.netnod.se time.cloudflare.com
```

Check that a host authenticates without leaning on the operating
system's trust store, and fail the run if it silently used something
else:

```bash
fvm dart run bin/nts_cli.dart --exit-on-error \
    --trust-mode bundled-only --require-trust-backend webpki-roots \
    time.cloudflare.com
```

Require post-quantum ML-KEM key exchange, a 256-bit TLS 1.3 cipher
suite, and a 256-bit NTS AEAD (failing closed against classical-only
servers):

```bash
fvm dart run bin/nts_cli.dart --exit-on-error \
    --crypto-policy strict-post-quantum \
    time.xargs.org
```

Take an attributed, fail-closed reading from the strict clock, and see
how far it sits from the best-effort legacy clock at the same instant:

```bash
fvm dart run bin/nts_cli.dart --clock-mode compare time.cloudflare.com
```

See what a server's certificate looks like on a given date, for example
to check whether it will still validate after a planned renewal:

```bash
fvm dart run bin/nts_cli.dart --verification-time 2027-01-01T00:00:00Z \
    time.cloudflare.com
```

## Trust modes

By default the tool asks the operating system's trust store to vouch
for the server's certificate, and quietly falls back to the engine's
own bundled root list along either of two paths: when the OS verifier
cannot be constructed at all (or on Android when JNI bootstrap has not
succeeded or a verification-time flag is passed), which is decided once
at TLS-config construction and is independent of the server's
certificate, and on Android only (after JNI initialization and with
neither verification-time flag supplied) per-chain for a few
known-awkward certificate shapes. That is the most
permissive setting, and it is what every run does when `--trust-mode`
is omitted. Both paths are silent, which is what makes
`--require-trust-backend` worth passing: the resolved backend is the
only way to tell from the outside which one was taken.

| Mode | Trusts |
| ---- | ------ |
| `platform-with-fallback` | The OS trust store, falling back to the bundled roots when the OS verifier cannot be built at all, on Android when JNI bootstrap has not succeeded or when `--verification-time` / `--min-verification-time` is passed, and on Android only (after JNI initialization and without either verification-time flag) per-chain for a narrow set of known shapes. |
| `platform-only` | The OS trust store, and nothing else. Fails (`TrustBackendUnavailable`) rather than falling back (including on Android when `--verification-time` or `--min-verification-time` is passed). |
| `bundled-only` | Only the roots shipped inside the engine. Ignores the OS store entirely, including any corporate CA installed on the machine. |
| `custom` | Only the certificates in the file you pass to `--custom-roots`. |

Two consequences worth knowing before you reach for the stricter
modes:

- `bundled-only` cannot verify a chain that requires a private CA absent
  from the bundled roots. Use `--trust-mode custom --custom-roots <path>`
  and include that CA in the file. These roots **replace** the OS and
  bundled sets; the server certificate must still match the hostname.
- `platform-only` can fail before any network traffic happens, on a
  platform where the OS verifier cannot be constructed at all (or on
  Android when `--verification-time` / `--min-verification-time` is
  passed). That case reports `TrustBackendUnavailable`.

`--require-trust-backend` is a separate question: not "what may this
run trust?" but "which backend did the call resolve?". It is worth
pairing with `platform-with-fallback`, which is the one mode that can
resolve several different ways, so you can detect a silent fallback
rather than assuming it didn't happen.

Contradictory combinations are allowed on purpose — asking for
`--trust-mode bundled-only --require-trust-backend platform` is a
reasonable way to prove to yourself that it cannot succeed, and the
resulting message says exactly what happened.

Both flags work with `--mock` for offline scripts. The CLI still checks
the roots file as described below, but the simulated backend never
verifies a server certificate.

### The roots file

`--custom-roots` takes PEM text, with any number of
`-----BEGIN CERTIFICATE-----` blocks, or one DER-encoded certificate.
The engine reads the bytes as PEM when they are valid UTF-8 containing a
`-----BEGIN CERTIFICATE-----` line anywhere, and as a single DER
certificate otherwise. So attribute lines before a block, other PEM
sections such as a private key, trailing notes, CRLF line endings,
indented bodies and unpadded base64 are all fine. A PEM file with even
one non-UTF-8 byte is not: it is read as DER, which it is not.

The file is checked before any host is contacted, so one that cannot
work is a single usage error (exit `64`) instead of the same failure
repeated for every host:

```text
argument error: --custom-roots: the file has a PEM certificate (#1) with no closing -----END CERTIFICATE----- line; the file looks truncated
```

The check follows the engine's own reader, so it agrees with it. A PEM
block starts only with a `-----BEGIN …-----` line that begins at the very
start of a line, so text mentioning the marker in prose is ignored, and so
is anything outside a block. It catches a block with no closing line
(certificates are numbered in the order they appear, as in the engine's own
messages, so `#2` is the second certificate; other sections are named by
their label), a header that does not end in exactly five
dashes, a block that is not valid base64 (padding included), and a block or
DER file that is not exactly one DER certificate (cut short, with trailing
bytes, or not starting with a DER sequence). It also catches a file that is
not PEM and not DER (plain text, random bytes). Every recognised section is
checked, not only certificates, because the engine decodes them all: an
unterminated or malformed `PRIVATE KEY` section next to a good certificate
makes the file unusable. A section larger than 256 MB is refused, because
the engine refuses it. A UTF-8 byte order mark (some Windows editors add
one) hides the first header and is called out by name.

It checks structure, not X.509: a well-formed sequence that is not a
certificate passes here and fails at the first handshake as
`TrustBackendUnavailable`, with a message that names the block, for example
`Failed to add custom root certificate #2: its PEM block does not hold a
valid DER-encoded X.509 certificate (BadEncoding)`. `nts_health` and
`nts_manifest` apply the same check to their `--custom-roots`.

The CLI checks bytes without making a text copy and wipes its input
buffer after attempting to construct the client. That does not erase
all copies: the native client keeps its own input until the last owner
releases it, the PEM parser's temporary certificate buffers are not
wiped, and parsed trust anchors live with the TLS configuration. Supply
certificates only; a private key is neither required nor appropriate.

## Crypto policy

`--crypto-policy` selects the cryptographic requirements for every
handshake in the run:

| Policy                | Negotiates                                                                                                                |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| `standard` (default)  | Hybrid `X25519MLKEM768` preferred with classical fallback, all TLS 1.3 cipher suites, and NTS AEADs `[17, 31, 15, 30]`.   |
| `strict-post-quantum` | Fail-closed ML-KEM key exchange only, 256-bit TLS 1.3 cipher suites only, and 256-bit NTS AEADs `[17, 31]` only.          |

Under `strict-post-quantum`, servers that cannot satisfy the policy
fail closed rather than silently downgrading. The reported error
variant depends on which stage rejected the handshake:

- **TLS negotiation failure** (classical-only key exchange or a
  128-bit-only TLS 1.3 cipher suite) reports the cause and keeps the
  underlying text at the end. A server that rejects the handshake with a
  `handshake_failure` or `insufficient_security` alert surfaces as
  `KeProtocol` and reads `server does not appear to support the strict
  post-quantum policy (ML-KEM key exchange with a 256-bit TLS 1.3 cipher
  suite): it rejected the TLS handshake (received fatal alert:
  HandshakeFailure)`. Some servers simply hang up on a ClientHello they
  cannot serve, and a dropped connection looks the same, so a bare close
  or reset surfaces as `Network` and is worded as a likely cause rather
  than a fact: `server may not support the strict post-quantum policy
  (…): it closed the connection during the TLS handshake, which a
  transient network drop also causes (unexpected end of file)`. A retry
  that succeeds is consistent with a drop, but it is not proof of one:
  each new handshake resolves the hostname again, so a DNS pool or load
  balancer can send the retry to a different backend that does support
  the policy.
- **NTS-KE AEAD rejection** (TLS 1.3 succeeded with ML-KEM and a
  256-bit cipher, but the server supports none of the offered 256-bit
  NTS AEADs `[17, 31]`, or answers with a 128-bit one) surfaces as
  `KeProtocol`. The message reads `server does not appear to support
  the strict post-quantum policy (256-bit NTS AEAD: AES-SIV-CMAC-512 or
  AES-256-GCM-SIV): the TLS handshake succeeded with ML-KEM, but …`,
  followed by the server's original answer.

The three messages above (an alert, a bare close, an AEAD refusal) all
contain `support the strict post-quantum policy`; match on that rather
than on the full text. Other failures keep their own messages: a
`protocol_version` alert, a timeout, a certificate failure.

A host that only speaks TLS 1.2, or is not an NTS server at all, can
fail under `standard` as well, possibly at a different stage: a
classical-only TLS server may complete the `standard` handshake and
then fail the NTS protocol check. So the strict message cannot tell "no
ML-KEM" from "no TLS 1.3": rerun with `--crypto-policy standard` to
compare.

Under `--mock`, host validation comes before the simulated policy check.
For valid names, known PQ catalog hosts succeed with `X25519MLKEM768` and
`AES-SIV-CMAC-512(17)`, while other hosts fail with `KeProtocol`
under `strict-post-quantum`, using the same message the real engine
gives for a server that rejects the handshake with an alert (so the
substring above matches). The simulator reproduces only that first
case. It never produces the hedged `Network` (`server may not support …`)
wording for a bare close, and never the AEAD-refusal `KeProtocol`
wording, so those two need a real server to see.

## Clock modes

By default the tool takes one raw sample per host (`nts_query`).
`--clock-mode` runs the package's higher-level time calls instead: the
same three the app's Get Time button offers.

| Mode      | Runs                                                              | Clock it reads |
| --------- | ----------------------------------------------------------------- | -------------- |
| `legacy`  | `getTime`: a warming handshake, then a burst of samples, keeping the lowest-delay one | The best-effort `MonotonicClock`. It carries no provenance and can switch to a suspend-frozen counter without telling the caller. |
| `strict`  | `getTimeStrict`, bound to one resolved strict clock               | An attributed native clock. It fails closed and never falls back. |
| `compare` | Both against each host, then one line comparing the two projections taken at the same instant | Both. |

A `legacy` result looks like the query's `OK` line, with the burst size
and the worst-case error bound in place of the stratum. When the server
ended the burst early with a refusal kiss code after earlier samples
landed, the headline appends `kiss=<code>` (for example `kiss=RATE`). Both
`legacy` and `strict` text results include the winning sample's `kx=`,
`cipher=` and `aead=` when reported. Read `kx=` to distinguish hybrid
`X25519MLKEM768` from classical `X25519`, not the requested crypto policy.
These fields appear in **text** output, not in
[clock-mode JSON](#json-output):

```text
… INFO  nts_get_time [time.cloudflare.com]  OK  rtt=  3.16ms  samples=8  utc=…
    └─ error≤±10.08ms (root distance)  trust=platform  kx=X25519(0x001d)  cipher=TLS_AES_256_GCM_SHA384(0x1302)  aead=AES-SIV-CMAC-256(15)
```

The bound is an upper limit, so it is rounded up to the displayed
precision rather than to nearest: 17,825 µs prints as `17.83ms`, never
`17.82ms`. Round-trip times are still rounded to nearest, and the JSON
fields carry the exact microseconds.

`strict` adds the clock the result is bound to and the two readings the
projection is anchored on (`clock=native appleContinuous gen=1
reference=…µs anchor=…µs (+14.14ms)`). `compare` prints both results,
then `Δ(strict−legacy)=+346µs ±38µs at one instant` with each path's UTC,
round trip, offset θ and clock below it. The `±` is rounded up like the
error bound. The Δ prints in milliseconds or seconds only when that is
exact and in whole microseconds otherwise, so rounding it cannot move an
end of the interval outside the real one. If the legacy leg receives a
server refusal kiss code (whether it failed or returned partial samples),
`compare` skips the strict leg rather than querying a refusing server
again and logs `Comparison skipped`. For any other failure on either half,
the other half is still reported and the comparison is flagged
`Comparison incomplete`.

**What changes compared with a raw query.** `getTime` and `getTimeStrict`
warm their own cookies and run on one fixed total budget with fixed
concurrency caps, set by the package. So:

- `--warm`, `--timeout` and `--dns-cap` are rejected with exit `64`
  alongside `--clock-mode`. They are refused rather than accepted and
  ignored, which would let you believe a budget you set was in force.
- At most four hosts are in flight at once; the rest wait their turn.
  Results still print in completion order. Without the bound, a wider
  fan-out would queue behind the engine's own limit and charge the wait
  to each host's budget.
- Every other flag applies: `--trust-mode`, `--custom-roots`,
  `--crypto-policy`, `--require-trust-backend`, `--verification-time`,
  `--min-verification-time`, `--port`, `--json` and `--exit-on-error`.

**The strict clock.** `strict` and `compare` resolve one strict clock
per run, before any host is contacted, and print it:

```text
… INFO  strict_clock [-]  Resolved strict clock: native appleContinuous (semantics v1, conversion v1) generation 1
```

If none can be resolved, the run says why and exits `69` without
touching the network. Under `--mock` that is always the case, because
the mock bridge cannot vouch for a clock source; `--clock-mode legacy`
still works there. The tool never substitutes the legacy clock for a
strict one that was asked for.

Every strict result belongs to that one context. A failure that makes
the clock untrustworthy invalidates it: a failed native read, a reading
that goes backwards, a native generation change, or a bridge reset. That
call fails with a `ClockFault`, and so does every later strict call in
the run, because an invalid context is never repaired, only replaced by
running again. A missing or foreign receipt stamp fails the current
call but leaves the context valid. `StrictClockSuspendedInFlight`
rejects only that sample: the burst can continue within its budget and
succeed if another sample is usable.

The run ends by reading the context once more, because the context only
knows about failures it has already seen and a retirement that landed
during the last call would otherwise go unnoticed. It then reports
`Strict clock context still valid`, or a warning naming the reason if it
did not survive.

## Verification time

Two mutually exclusive flags control the timestamp the native engine
uses to judge certificate validity in every mode. Neither changes the
time the server reports. Under `--mock` they record requests only; the
simulated run does not check certificates.

- **`--verification-time <t>`** (`VerificationTime.exact`) replaces the
  device clock unconditionally with `<t>`. Use it when the device clock
  cannot be trusted yet (cold-start rescue) or when checking a
  certificate's validity on a chosen date.
- **`--min-verification-time <t>`** (`VerificationTime.atLeast`) enforces
  `max(device_clock, <t>)` at TLS certificate-verification time. If the
  device clock was rolled back behind `<t>`, validation clamps up to
  `<t>`; if the device clock is already at or past `<t>`, live expiry
  checks still run against the real clock without freezing it across
  DNS/TCP connect. Passing both flags is a usage error (exit `64`).

Each value must be a full ISO-8601 instant that names its zone
(`2026-06-01T00:00:00Z`, `2026-06-01T02:00:00+02:00`). A value without
a zone is refused, because it would be read in the machine's local zone,
and so is a date that does not exist (`2026-02-30…`), rather than being
rolled over to a different one. The lower bound
(`>= 1970-01-01T00:00:00Z`) is checked before rounding, so any pre-epoch
instant (even `-1 µs` under `--min-verification-time`) is refused. The
upper bound (`<= 9999-12-31T23:59:59.000Z`) is checked on the rounded
millisecond value: `--verification-time` truncates sub-millisecond
fractions (so instants up to `9999-12-31T23:59:59.000999Z` truncate into
the bound and are accepted), whereas `--min-verification-time` rounds
sub-second precision up (to whole milliseconds at FFI dispatch and whole
seconds at TLS verification) so the floor is never weakened, which means
any instant strictly past `9999-12-31T23:59:59.000Z` (even by 1 µs) is
refused. All of these are exit `64`, reported once rather than once per
host.

`bundled-only` and `custom` modes (`WebPkiServerVerifier`), as well as
Linux platform mode, strictly honour the resolved timestamp on the leaf
and all intermediate certificates (`rustls-webpki` does not check
trust-anchor validity windows, including for `--custom-roots`). On Apple
and Windows platform modes the resolved timestamp is forwarded to the OS
full-chain verifier, while OS-level OCSP or revocation caching remains
OS-dependent. On Apple platform modes (`platform-with-fallback` and
`platform-only`), effective times before `2001-01-01T00:00:00Z` fail in
`rustls-platform-verifier` (`FailedToGetCurrentTime`, surfaced as a
`KeProtocol` error at `ERROR` level) without construction-time
fallback; on Windows platform
modes, effective times after `2185-07-21T23:34:33Z` fail closed before
reaching the OS verifier to avoid an upstream `u64` `FILETIME` overflow
(use `--trust-mode bundled-only` or `--trust-mode custom` for dates
outside either OS bound). On Android, because
`X509TrustManagerExtensions.checkServerTrusted` checks intermediates and
roots against the device clock, passing `--verification-time` or
`--min-verification-time` routes `platform-with-fallback` to
`WebPkiServerVerifier` (reporting `webpkiRoots`) and fails closed on
`platform-only` with `TrustBackendUnavailable`.

A date outside the certificate's validity is reported as a certificate
failure. The operating system's verifier words a not-yet-valid
certificate as `certificate is expired` followed by a negative number of
seconds, which means "that many seconds before it became valid".

## Reading the output

Each host gets a start notice. A successful result has a headline with
`[host]` and an indented continuation for the same host. Results can
arrive in any order. For example, with `--mock nts.netnod.se time.cloudflare.com`
(the reported handshakes are simulated):

```text
2026-12-16T09:21:51.997355Z INFO  nts_query [nts.netnod.se]  Starting query
2026-12-16T09:21:52.005915Z INFO  nts_query [time.cloudflare.com]  Starting query
2026-12-16T09:21:52.037095Z INFO  nts_query [nts.netnod.se]  OK  rtt= 26.00ms  stratum=1  utc=2026-12-16T09:21:52.034875Z
    └─ aead=AES-SIV-CMAC-256(15)  cookies=1  trust=platform  kx=X25519(0x001d)  cipher=TLS_AES_256_GCM_SHA384(0x1302)
2026-12-16T09:21:52.071347Z INFO  nts_query [time.cloudflare.com]  OK  rtt= 63.00ms  stratum=1  utc=2026-12-16T09:21:52.070596Z
    └─ aead=AES-SIV-CMAC-256(15)  cookies=1  trust=platform  kx=X25519(0x001d)  cipher=TLS_AES_256_GCM_SHA384(0x1302)
2026-12-16T09:21:52.071797Z INFO  nts_dns_pool [-]  DNS pool  refused=0  spawn-failed=0
    └─ recovered=0  in-flight=0  high-water=0 (process lifetime)
```

### Round-trip time (`rtt=`)

The tool auto-selects units so the column stays compact and comparable:

- `µs` — sub-millisecond, typical for a server on the same local network.
- `ms` — milliseconds, the normal range for a public internet probe.
- `s` — seconds, only seen when something is genuinely slow.

Left padding aligns the round-trip times within the field so
you can eyeball outliers at a glance.

### Stratum (`stratum=`)

A standard Network Time Protocol concept: a stratum-1 server is directly
attached to a hardware reference clock, stratum-2 derives its time from
a stratum-1 peer, and so on. Lower is closer to the source of truth;
most public NTS servers report stratum 1 or 2.

### Cryptographic line (`aead=`, `cookies=`, `kx=`, `cipher=`)

The indented continuation reports the negotiated cryptographic and session details:

- `aead=` — the authenticated-encryption algorithm the server negotiated
  during the handshake. `AES-SIV-CMAC-256(15)` is the RFC 8915 mandatory
  baseline; the parenthesised number is the algorithm's IANA id.
- `cookies=` — fresh cookies in this response, not the remaining pool size.
- `trust=` — the resolved trust backend, not the requested trust mode.
- `kx=` / `cipher=` — the IANA TLS 1.3 Supported Group (for example
  `X25519(0x001d)` or `X25519MLKEM768(0x11ec)`) and Cipher Suite (for
  example `TLS_AES_256_GCM_SHA384(0x1302)`) negotiated during NTS-KE
  (omitted when not reported).
- `ke-warnings=` — NTS-KE warning codes, omitted when empty.

### DNS pool line (`nts_dns_pool`)

Every run finishes with one extra pair of lines summarising the pool of
DNS lookups the run used. It is not attributed to a host — the pool is
shared across the whole run — so the bracketed field reads `-`.

```text
2026-04-26T11:05:02.091902Z INFO  nts_dns_pool [-]  DNS pool  refused=0  spawn-failed=0
    └─ recovered=2  in-flight=0  high-water=2 (process lifetime)
```

A lookup that never got to run is reported as a `Timeout` that names
the phase and says the refusal was local, not a server that missed its
deadline: `dnsSaturation: local DNS worker limit reached; lookup refused`
or `dnsSpawnFailed: local DNS worker could not start`. The two numbers on
the headline add how many of each the run hit, which is what points at
the remedy:

- **`refused` above zero** — the run hit its own `--dns-cap` ceiling.
  Raise it.
- **`spawn-failed` above zero** — the operating system would not give
  the process another thread. Raising `--dns-cap` here makes things
  worse, not better; the fix is fewer hosts per run, or a process with
  more headroom.

Both at zero is the healthy case, and what you should normally see.

`refused`, `spawn-failed` and `recovered` count only what this run did.
`in-flight` and `high-water` are readings rather than counts, so they
cover the whole process: `in-flight` is how many lookups were still
outstanding at the end (normally zero), and `high-water` is the busiest
the pool ever got.

### Warning and error lines

If something goes wrong, the line carries `WARN` or `ERROR` instead of
`INFO` and is written to standard error rather than standard output.
Common variants:

- `Network` / `Timeout` (warn) — the handshake or time leg didn't
  complete in time, or the network refused the connection. A `Timeout`
  that names `dnsSaturation` or `dnsSpawnFailed` is a local DNS refusal,
  not the server (see [DNS pool line](#dns-pool-line-nts_dns_pool)).
- `NoCookies` (warn) — the server reported no available cookies for the
  request, often after a cold start.
- `Authentication` / `KeProtocol` / `NtpProtocol` (error) — the peer
  responded, or local TLS verification failed, without passing the
  cryptographic, certificate, or protocol checks. `KeProtocol` covers
  NTS-KE record violations as well as TLS certificate rejections,
  TLS-time errors (such as Apple's pre-2001 `FailedToGetCurrentTime` or
  a pre-1970 system clock), and `strict-post-quantum` handshake alerts;
  check the local clock, trust roots (`--trust-mode` /
  `--custom-roots`), and `--crypto-policy` before treating a
  `KeProtocol` error as a server fault.

### Trust backend mismatch

If a call resolves a backend different from `--require-trust-backend`,
the mismatch replaces the usual success or an attributed failure:

```text
2026-04-26T11:05:02.091473Z ERROR nts_query [nts.netnod.se]  FAIL  trust backend mismatch: required=platform  actual=webpki-fallback
```

This is a failed local assertion, not proof the handshake worked. The
initial backend can be resolved before DNS, TCP or TLS. Even an unreachable
host can mismatch. A failure with no attributed backend keeps its original
error. On Android the native hybrid fallback is reported only after the
fallback verifier accepts a chain; that still does not prove a completed
NTS exchange. A mismatch counts as a failure for `--exit-on-error`.

`actual=` uses the same short labels as the `trust=` field on a success
line, so `platform-with-hybrid-fallback` appears as `webpki-fallback`
there. The flag itself takes the longer spelling.

### Stale native library

Before contacting any host, the CLI can warn that the native library
is older than its sources:

```text
warning: .../libnts_rust.<ext> is older than the Rust sources
         that produced it (newest: .../rust/src/api/nts.rs).
```

`<ext>` is whatever your platform uses — `.dylib` on macOS, `.so` on
Linux, `.dll` on Windows (without the `lib` prefix).

The warning alone does not stop the run. With `--json` it is one
`bridge_warning` event on stderr. A library that no longer matches the
Dart bindings can fail at two different points:

- If the bridge cannot initialise, the CLI prints a plain-text setup
  error, even under `--json`, and exits `70` before probing hosts.
- If a query or warm-up dispatches but the bridge recognises a result
  decoding failure, the host reports `AbiMismatch` (`error_type` in JSON).
  Per-host errors affect the exit code only with `--exit-on-error`.

Run `cargo build --release` in `rust/` and retry. If using `--library`,
check that it points to the rebuilt library.

## JSON output

Pass `--json` to swap the human format for newline-delimited JSON
(NDJSON). For a run that starts successfully, every line on either
stream is a self-contained JSON object with a stable envelope. Help,
usage errors and fatal setup diagnostics (exits 64 and 70) remain text.

| Field    | Type   | Meaning                                              |
| -------- | ------ | ---------------------------------------------------- |
| `ts`     | string | UTC ISO-8601 timestamp the event was emitted        |
| `level`  | string | `INFO`, `WARN`, or `ERROR`                          |
| `source` | string | `nts_query`, `nts_warm_cookies`, `nts_dns_pool`, `nts_bridge`, or under `--clock-mode` `nts_get_time`, `nts_get_time_strict`, `nts_compare_clocks`, `strict_clock` |
| `host`   | string | The hostname this event relates to (`-` when none)  |
| `event`  | string | `start`, `success`, `error`, `dns_pool_stats`, `bridge_warning`, or under `--clock-mode` `resolved`, `context_state`, `incomplete` |

`success` events for `nts_query` carry the parsed sample (`utc`,
`utc_unix_micros`, `rtt_micros`, `stratum`, `aead_id`, `aead_label`,
`cookies`, `trust_backend`, `tls_kx_group`, `tls_kx_group_label`,
`tls_cipher_suite`, `tls_cipher_suite_label`, `ke_warnings`); `success`
events for `nts_warm_cookies` carry `cookies`, `trust_backend`, the same
`tls_kx_group*` / `tls_cipher_suite*` fields, and `ke_warnings`. `error`
events add `error_type` (the variant tag —
`Network`, `Timeout`, `Authentication`, …), `message` (the same
human-readable description text mode prints), and `severity` (`warn`
or `error`); `Timeout` errors add `phase`, and `NtpProtocol` refusals add
`kiss_code`.

Run options add fields to **every** event, including pool statistics,
starts, warnings and errors. `trust_mode` appears only
when `--trust-mode` was passed, `crypto_policy` only when
`--crypto-policy` was passed, `required_trust_backend` only when
`--require-trust-backend` was, `clock_mode` only when `--clock-mode`
was, `verification_time` only when `--verification-time` was, and
`min_verification_time` only when `--min-verification-time` was. The two
time fields are mutually exclusive and record the **requested** instant
or floor, not the time a verifier actually used.

`--mock` adds `"simulated": true` to every JSON record on both streams.
No TLS or certificate check occurred, even if the event reports a backend,
a success or the same strict-policy refusal message as the native engine.
Native records omit `simulated`; older simulated logs lack the marker too.

Under `--clock-mode`, JSON successes omit `ke_warnings` and the negotiated
TLS and AEAD fields, even when the text formatter can show them. For
machine-readable negotiation details use a raw query without `--clock-mode`.
Clock-mode events carry these fields:

- `nts_get_time` and `nts_get_time_strict`: `clock` (`legacy` or
  `strict`), `utc` and `utc_unix_micros` (the *projected current*
  instant), `anchor_utc_unix_micros` (the instant the sample was
  anchored to), `rtt_micros`, `samples_used`, `offset_micros`,
  `jitter_micros`, `error_bound_micros`, `trust_backend` and `kiss_code`
  (`null` when the server refused nothing). Strict
  results add `clock_provenance`, `clock_backend`,
  `clock_semantics_version`, `clock_conversion_version`,
  `clock_generation`, `reference_micros` and `anchor_micros`.
- `nts_compare_clocks`: `delta_micros` (strict minus legacy),
  `uncertainty_micros`, and a `legacy` and a `strict` object with each
  path's `utc`, `rtt_micros` and `offset_micros` (plus the `clock_*`
  fields for `strict`). In `compare` mode the two halves also report
  under their own sources, so a consumer can filter on `source`.
- `strict_clock`, host `-`: `resolved` carries the `clock_*` fields;
  `context_state` carries `valid` and `invalidation_reason`; a failure
  to resolve arrives as an `error` event with `error_type` set to the
  subtype (`StrictClockMockOnly`, …), `message`, `hint` and `severity`.
- A strict failure that is not a package error (a projection that could
  not be read) arrives as an `error` event whose `error_type` is the
  `StrictClock…` subtype.
- `incomplete` (`nts_compare_clocks`): a `compare` half produced no
  time or was skipped; `missing` lists which (`legacy`, `strict`), and
  `kiss_code` is included when the strict leg was skipped after a legacy
  server refusal.

A `--require-trust-backend` mismatch arrives as an `error` event with
`error_type` set to `TrustBackendMismatch`, alongside the resolved
`trust_backend`. The tag sits in the same namespace as the protocol
error tags and does not collide with any of them, so `jq` can tell a
policy assertion failure from a server-side one:

```bash
… --json --require-trust-backend platform 2>&1 \
  | jq -r 'select(.error_type == "TrustBackendMismatch") | .host'
```

The trailing DNS pool lines cannot appear as a block here without
breaking the one-object-per-line rule, so they arrive as a final
`dns_pool_stats` event carrying the same figures described under
[DNS pool line](#dns-pool-line-nts_dns_pool): `refused`, `spawn_failed`
and `recovered` for the run, `in_flight` and `high_water_mark` for the
process.

```text
{"ts":"…","level":"INFO","source":"nts_query","host":"nts.netnod.se","event":"start"}
{"ts":"…","level":"INFO","source":"nts_query","host":"nts.netnod.se","event":"success","utc_unix_micros":…,"utc":"…","rtt_micros":68570,"stratum":1,"aead_id":15,"aead_label":"AES-SIV-CMAC-256(15)","cookies":2,"trust_backend":"platform","tls_kx_group":29,"tls_kx_group_label":"X25519(0x001d)","tls_cipher_suite":4866,"tls_cipher_suite_label":"TLS_AES_256_GCM_SHA384(0x1302)","ke_warnings":[]}
{"ts":"…","level":"INFO","source":"nts_dns_pool","host":"-","event":"dns_pool_stats","refused":0,"spawn_failed":0,"recovered":2,"in_flight":0,"high_water_mark":2}
```

Stdout includes `start` even for failed hosts, plus pool statistics and
other informational events. Select `success` explicitly. For example,
this mixed simulated run prints only `time.xargs.org`:

```bash
fvm dart run bin/nts_cli.dart --mock --warm --json \
  --crypto-policy=strict-post-quantum time.xargs.org time.cloudflare.com 2>&1 \
  | jq -r 'select(.event == "success" and .source == "nts_warm_cookies") | .host'
```

For legacy clock results, select `.event == "success" and .source == "nts_get_time"`.
In compare mode filter by source to avoid counting the two halves and their
comparison as three hosts.

## Streams and exit codes

`INFO` lines go to **stdout**; `WARN` and `ERROR` go to **stderr**, so
you can pipe a successful run into another tool while still seeing
problem reports separately. The split applies in both text and `--json`
mode.

| Code | Meaning                                                                  |
| ---- | ------------------------------------------------------------------------ |
| `0`  | The engine started and every host completed (success or fail)            |
| `1`  | `--exit-on-error` was passed and at least one host produced warn / error, including a trust-backend mismatch |
| `64` | Argument problem (bad `--port`, `--timeout`, `--dns-cap`, `--crypto-policy`, `--clock-mode`, `--verification-time` or `--min-verification-time`, both verification-time flags given together, no hosts given, an unreadable or unusable `--custom-roots` file, a `--trust-mode` / `--custom-roots` pairing that cannot be honoured, or `--clock-mode` combined with `--warm`, `--timeout` or `--dns-cap`) |
| `69` | `--clock-mode strict` or `compare` was requested and no strict clock could be resolved (always the case under `--mock`); no host was contacted |
| `70` | The engine itself failed to start                                        |

By default, a run where every host produced a `WARN` still exits `0`
provided the engine itself initialised — the CLI treats per-host
failures as information, not as an overall command failure. Pass
`--exit-on-error` to fail the run on a host failure. A `bridge_warning`
alone never changes the exit code, so use the exit code rather than the
presence of stderr output in CI.
