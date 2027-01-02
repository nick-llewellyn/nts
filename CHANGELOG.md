# Changelog

Entries for `5.2.4` and earlier live in
[CHANGELOG_ARCHIVE.md](https://github.com/nick-llewellyn/nts/blob/main/CHANGELOG_ARCHIVE.md),
which is kept in the repository but excluded from the published
tarball.

## 14.0

### Breaking

- **`ntsGetTime` and `ntsGetTimeStrict` (including the `NtsClient`
  methods) no longer spend the whole budget on one lost packet.** Each
  burst query now has its own limit: one second at first, or twice the
  handshake's round trip if that is longer, doubling after a timeout;
  then twice the fastest exchange so far, and at least half a second.
  Losing a packet costs one sample. Before, it ended the burst: the call
  took the full 8 seconds, and failed if no sample had landed yet. On a
  path whose round trip varies widely, a reply slower than the limit is
  now dropped, so `samplesUsed` can be lower than before
  ([#531](https://github.com/nick-llewellyn/nts/pull/531)).
- **The burst ends when the server refuses.** It stops as soon as a query
  fails with a kiss code or a failed authentication tag. If a query has to
  repeat the handshake, a rejected handshake ends the burst.
  Handshake-phase timeouts (`dnsTimeout`, `connect`, `tls`, `keRecordIo`)
  and `NtsError.network` share one suspected-handshake allowance per
  sample: a timeout gets one full-budget recovery attempt when it is the
  first such failure since the last sample, and any second such failure
  (timeout or `Network`, in either order) without a sample in between ends
  the burst. Samples already taken are used; otherwise that error is
  thrown. Before, the remaining queries were still sent, and after an
  `NTSN` or a failed tag each of them ran a new handshake
  ([#531](https://github.com/nick-llewellyn/nts/pull/531)).
- **Queries discard invalid UDP packets instead of failing on the first
  one.** `ntsQuery` and `NtsClient.query` keep waiting for a genuine reply
  until `timeout` runs out, as RFC 8915 §5.7 requires. Before, any host
  that could reach the socket could end a query with one packet, and one
  that could see the request could also make the client drop its session.
  If no genuine reply arrives, the call still reports why the packet was
  rejected, but only once the timeout has passed. Malformed wire nonces
  (such as a wrong-length GCM-SIV nonce) and ciphertexts shorter than the
  authentication tag now surface as non-refusal `NtsError.ntpProtocol`
  without dropping the session, rather than `NtsError.authentication`. An
  unauthenticated stale-cookie notice (`NTSN`) or a failed tag is acted on
  after half a second; an authenticated `NTSN` now evicts the session
  immediately (previously it returned an error without dropping the
  session)
  ([#531](https://github.com/nick-llewellyn/nts/pull/531)).
- **TLS certificate rejections and TLS protocol failures now surface as
  `NtsError.keProtocol` instead of `NtsError.network`.** `rustls`'s
  stream wraps `rustls::Error` inside an `io::Error`, which previously
  fell through to `NtsError.network`, so callers that retry network
  errors treated an untrusted, expired, mismatched, or revoked
  certificate (or a TLS alert) as a connection problem. `phase_io_to_ke`
  now unwraps `rustls::Error` into `KeError::Tls` (`NtsError.keProtocol`,
  with the `TLS: ` message prefix already used by other TLS errors).
  This covers certificate rejections, TLS alerts (including
  `handshake_failure` and `insufficient_security` refusals under
  `CryptoPolicy.strictPostQuantum`, which keep their exact policy
  message), post-handshake TLS record errors, and TLS time errors such
  as `FailedToGetCurrentTime`. Plain socket I/O failures (DNS errors,
  connection refused, resets, and bare closes without an alert —
  including under `strictPostQuantum`) remain `NtsError.network`.
  `MockNtsApi` and `nts_cli --mock` now throw `NtsError.keProtocol` for
  simulated strict post-quantum alert refusals to match
  ([#533](https://github.com/nick-llewellyn/nts/pull/533)).

  **Caller impact / migration:**
  - Retry loops that catch `NtsError.network` no longer retry TLS
    certificate rejections, TLS alerts, post-handshake TLS record
    errors, or TLS-time errors; handle `NtsError.keProtocol` explicitly,
    and check the local clock, trust roots (`TrustMode` /
    `customRoots`), and `CryptoPolicy` before treating a `keProtocol`
    failure as a server fault.
  - `ntsGetTime` and `ntsGetTimeStrict` bursts now stop immediately on
    these TLS failures rather than spending the suspected-handshake
    retry allowance reserved for `NtsError.network`.
  - Non-strict-PQ TLS error messages now begin with `TLS: ` (substring
    checks such as `invalid peer certificate` continue to match;
    exact-string comparisons do not).
  - The example CLI and probe tools now log these failures at `ERROR`
    level with `error_type: "KeProtocol"` (instead of `WARN` /
    `Network`), and `nts_health` classifies them as `nonConforming`
    (instead of `notReplying`).
- **On Android, the default trust mode no longer overrides a certificate
  that the platform reports as revoked, and `platformOnly` fails closed
  on unreachable OCSP responders and endpoint-less certificates.** Under
  `TrustMode.platformWithFallback` every `Revoked` result was previously
  retried against the bundled roots, which do not check revocation, so a
  revoked server certificate was accepted and reported as
  `TrustBackend.platformWithHybridFallback`. The key exchange now fails
  with `NtsError.keProtocol` (as do all TLS certificate rejections in
  14.0) whenever a verified CRL, OCSP response, or invalid/stale stapled
  OCSP response rejects the certificate. Fallback to `webpki-roots` now
  runs only when the revocation check could not obtain a valid CRL or
  OCSP answer before the call deadline (for example, when a custom
  `android:networkSecurityConfig` blocks cleartext CRL downloads, an
  OCSP responder is unreachable, or a system-rooted leaf has neither an
  HTTP(S) CRL nor an HTTP(S) OCSP endpoint) or on a post-bootstrap JNI
  availability failure (a stripped `AndroidCertVerifier` class or
  unavailable `AndroidCAStore` is caught at bootstrap, reporting
  `TrustBackend.webpkiRoots` under `platformWithFallback` or
  `NtsError.trustBackendUnavailable` under `platformOnly`). Because the
  new live-OCSP path omits `SOFT_FAIL` (the previous Android checker
  soft-failed unreachable OCSP responders) and endpoint-less
  system-rooted certificates also report unavailable revocation,
  `TrustMode.platformOnly` on Android now rejects previously working
  OCSP-only servers whose responder is unreachable — as well as
  endpoint-less certificates — with `NtsError.keProtocol`. A stalled
  revocation fetch never falls back and surfaces as
  `NtsError.timeout(phase: TimeoutPhase.tls)`. An attacker who can
  immediately break CRL and OCSP downloads without causing a timeout can
  still get a revoked certificate accepted under `platformWithFallback`;
  `platformOnly` fails closed. Handshakes that use the bundled roots
  from the start, for example with a `VerificationTime` on Android,
  still do not check revocation. `TrustMode.bundledOnly`,
  `TrustMode.custom`, and non-Android platforms are unchanged
  ([#532](https://github.com/nick-llewellyn/nts/pull/532),
  [#534](https://github.com/nick-llewellyn/nts/pull/534)).
- **Android: the plugin no longer bundles the `rustls-platform-verifier`
  AAR or merges `android.permission.INTERNET` into consuming apps.**
  Because Android TLS verification now uses `AndroidCertVerifier`
  directly, `android/build.gradle.kts` no longer injects upstream's
  GitHub `maven-archive` repository or fetches
  `org.rustls:rustls-platform-verifier@aar`, and
  `rustls-platform-verifier` is now gated off Android targets in
  `rust/Cargo.toml`. The CCADB cleartext-CRL `network_security_config.xml`
  is now shipped directly in the plugin under
  `android/src/main/res/xml/network_security_config.xml` and wired in
  `android/src/main/AndroidManifest.xml`, preserving the existing
  override behaviour. Compared to the previous AAR's 376-host policy,
  the bundled allow-list expands to 393 hosts (+17 newly added CCADB
  CRL hosts, 0 removed) while keeping
  `<base-config cleartextTrafficPermitted="false" />`. Because Android's
  `android:networkSecurityConfig` applies app-wide, cleartext HTTP to
  those 393 listed CRL hosts and their subdomains
  (`includeSubdomains="true"`) is permitted from any code in the
  consuming app, not only CRL downloads; review
  `android/src/main/res/xml/network_security_config.xml` or supply your
  own config with `tools:replace="android:networkSecurityConfig"` if you
  need a stricter app-wide policy. Release Android apps that previously
  relied on the upstream AAR's manifest to merge `INTERNET` must now
  declare
  `<uses-permission android:name="android.permission.INTERNET" />` in
  their own `android/app/src/main/AndroidManifest.xml` (Flutter debug
  and profile builds already include it). An app missing `INTERNET`
  still builds and installs cleanly, so omitting it causes release-only
  runtime failures (typically `NtsError.network` on DNS or socket calls)
  that can look like a network outage rather than a manifest problem.
  Host apps using `RepositoriesMode.PREFER_SETTINGS` no longer need a
  custom `org.rustls` Maven entry for `:nts`
  ([#535](https://github.com/nick-llewellyn/nts/pull/535)).
- **Native ABI change for separately built libraries.** The new
  `kissCode` field on `NtsError.ntpProtocol`, `certReason` field on
  `NtsError.keProtocol`, and `cause` field on `NtsError.network` change
  the layout of errors that cross the bridge. With the 14.0 Dart
  bindings, `NtsBridge.ensureInitialized()` rejects an older native
  library with a `StateError`. If you ship `libnts_rust` separately,
  rebuild it from the matching 14.0 sources and deploy both together
  ([#531](https://github.com/nick-llewellyn/nts/pull/531),
  [#562](https://github.com/nick-llewellyn/nts/pull/562),
  [#563](https://github.com/nick-llewellyn/nts/pull/563)).
- **NTS-KE now rejects malformed RFC 8915 §4.1.7 `Server` redirect
  records as `NtsError.keProtocol` before the redirect value is logged
  or NTP I/O starts.** Previously, `validate_response` checked only
  that a `Server` record was non-empty, so `ntsWarmCookies` and
  `NtsClient.warmCookies` accepted non-empty malformed redirects (such
  as control characters, newlines, whitespace, non-ASCII UTF-8,
  bracketed IPv6 literals, zone identifiers, URLs, or non-standard
  numeric strings like `1.2.3`) and cached a session, while query calls
  could either succeed on platforms whose resolver accepted a
  non-standard form or later fail with `NtsError.network` or
  `NtsError.timeout` after logging the raw value. Non-empty `Server`
  records are now validated with the same `ServerName::try_from` DNS/IP
  rules used for the caller's host (also permitting valid 254-byte
  absolute FQDNs with a trailing root dot): invalid redirects fail
  immediately with `NtsError.keProtocol` (using a fixed message that
  never echoes raw server bytes) without caching a session or starting
  NTP I/O ([#541](https://github.com/nick-llewellyn/nts/pull/541)).

  **Caller impact / migration:**
  - `ntsWarmCookies` and `NtsClient.warmCookies` now fail with
    `NtsError.keProtocol` instead of succeeding and caching a session
    when a peer sends a non-empty malformed `Server` record.
  - `ntsQuery`, `ntsGetTime`, `ntsGetTimeStrict`, and the corresponding
    `NtsClient` methods (`query`, `getTime`, `getTimeStrict`) now fail
    with `NtsError.keProtocol` on invalid `Server` redirects rather
    than proceeding to DNS resolution (where non-standard forms such as
    `1.2.3` might previously have resolved and succeeded, and other
    malformed values surfaced as `NtsError.network` or
    `NtsError.timeout`).
  - Adjacent `EmptyServer`, `DuplicateServer`, `ZeroPort`, and
    `DuplicatePort` diagnostic messages now cite RFC 8915 §4.1.7
    (Server) and §4.1.8 (Port) consistently.
- **NTS-KE `Server`-record domain names are now resolved as FQDNs with
  a trailing dot (RFC 8915 §4.1.7).** Previously, domain names returned
  in NTPv4 `Server` negotiation records were passed to DNS lookup as
  received, allowing OS resolver search lists to expand or redirect
  them. When a `Server` record carries a domain name (not an IPv4/IPv6
  literal) without a trailing `.`, a trailing `.` is now appended at
  DNS lookup time while leaving stored/logged `ntpv4_host` values
  unchanged; IP literals and non-`Server`-record fallback lookups pass
  through verbatim
  ([#545](https://github.com/nick-llewellyn/nts/pull/545)).

  **Caller impact / migration:**
  - Private or test deployments whose NTS-KE `Server` record relied on
    the client's DNS search list or an unqualified hosts-file alias
    (for example `ntp` or `localhost` instead of an IP literal) can now
    fail with `NtsError.network` or
    `NtsError.timeout(phase: TimeoutPhase.dnsTimeout)`. Configure the
    NTS-KE server to advertise a domain name that resolves without
    search-list expansion or a literal IPv4/IPv6 address.

### Added

- `NtsErrorNetwork.cause` holds a typed `NetworkErrorCause`
  (`dnsFailure`, `unreachable`, `refused`, `connectionLost`, `other`)
  mapped from the failing step (`dnsFailure` for DNS errors or empty
  address lists) and `std::io::ErrorKind` rather than message text.
  Single-address, single-cause, and UDP joined diagnostic messages are
  preserved unchanged. On both TCP and UDP, when a host with multiple
  addresses fails differently across candidates, the winning cause
  follows `connectionLost > refused > unreachable > other` (ties take
  the final attempt; `dnsFailure` runs before the address loop). On
  mixed multi-address TCP attempts, `connect_resolved` now returns the
  winning candidate's diagnostic message rather than always the final
  candidate's, and a final `TimedOut` that does not exhaust the shared
  call deadline surfaces an earlier non-timeout `NtsError.network`
  instead of `NtsError.timeout(phase: TimeoutPhase.connect)` (exhausting
  the shared deadline still returns
  `NtsError.timeout(phase: TimeoutPhase.connect)`). Diagnostic hint only
  — does not prove the device is offline
  ([#563](https://github.com/nick-llewellyn/nts/pull/563)).
- `NtsErrorKeProtocol.certReason` holds a typed
  `CertificateRejectionReason` (`expired`, `notYetValid`,
  `unknownIssuer`, `nameMismatch`, `revoked`, `other`) when `rustls`
  rejected the server certificate during NTS-KE, and `null` for other
  `keProtocol` failures. Mapped from `rustls::Error::InvalidCertificate`
  rather than message text. `webpki`-backed modes (`bundledOnly`,
  `custom`, Linux platform) distinguish validity, issuer, hostname, and
  `other` (they do not check revocation and do not emit `revoked`);
  Android's package verifier checks leaf revocation too and can emit all
  six variants (when a non-null `VerificationTime` is supplied on
  Android, `platformWithFallback` routes to `webpki`). Apple's
  `Security.framework` via `rustls-platform-verifier` 0.7.1 does not
  separate expiry or not-yet-valid verdicts and reports `other`. Because
  a rejected certificate is unauthenticated, `certReason` is a
  diagnostic hint only and never evidence of the current time
  ([#562](https://github.com/nick-llewellyn/nts/pull/562)).
- `NtsErrorNtpProtocol.kissCode` holds the server's kiss code (`RATE`,
  `DENY`, `RSTR`, `NTSN` and others) when it refused the request, and is
  `null` otherwise. `NtsSyncedTime.kissCode` and
  `StrictSyncedTime.kissCode` hold it when the refusal came after enough
  samples to return a time. The README has a new section on refusals and
  on how long to wait before retrying
  ([#531](https://github.com/nick-llewellyn/nts/pull/531)).

### Fixed

- **Android: multi-megabyte CRLs no longer stall key exchanges or block
  concurrent handshakes, and platform certificate verification now
  honours the call deadline.** Previously, Android's OpenJDK
  `PKIXCertPathValidator` routed CRLs through
  `X509Factory.intern(X509CRL)` under a process-wide static lock with no
  read timeout, expanding a 9.5 MB DigiCert CRL (e.g. `ntp1.cam.ac.uk`)
  into ~256 MB of Java heap on every call, outlasting servers' ~2 s idle
  close and stalling concurrent key exchanges to unrelated CAs. Android
  verification now verifies `AndroidCAStore` availability during
  bootstrap, delegates chain trust to Conscrypt's
  `X509TrustManagerExtensions.checkServerTrusted`, checks hostname/SAN
  matching in Rust before any outbound fetch, skips unstapled revocation
  only for positively identified user/MDM roots, validates stapled OCSP
  with `PKIXRevocationChecker` (`NO_FALLBACK` on a single-leaf
  `CertPath`),
  fetches/validates CRLs directly via Conscrypt's `OpenSSLX509CRL` with
  strict RFC 5280 §6.3.3 checks (including RSASSA-PSS parameter
  validation and `IssuingDistributionPoint` matching), a 16 MiB size cap
  (with a 64 KiB initial buffer cap), per-URL singleflight, and a
  bounded in-memory LRU cache, and falls back to cancellable,
  deadline-bounded RFC 6960 live OCSP `POST` requests on an isolated
  OCSP worker pool when a leaf has only OCSP or its CRL is unavailable
  before the deadline. All waits and cache TTLs use Android's
  suspend-inclusive `SystemClock.elapsedRealtime()` clock bound to the
  call's remaining `Deadline`, returning
  `NtsError.timeout(phase: TimeoutPhase.tls)` when a CRL or OCSP host
  stalls past the deadline
  ([#534](https://github.com/nick-llewellyn/nts/pull/534)).
- The README now accurately describes how custom
  `android:networkSecurityConfig` policies, unreachable OCSP responders,
  and endpoint-less certificates interact with revocation checks under
  `TrustMode.platformWithFallback` and `TrustMode.platformOnly`
  ([#532](https://github.com/nick-llewellyn/nts/pull/532),
  [#534](https://github.com/nick-llewellyn/nts/pull/534)).
- `README.md`'s untrusted-host security guidance no longer recommends
  pre-resolving hostnames to block private ranges (which does not stop
  DNS rebinding), explains how an untrusted NTS-KE server or poisoned
  DNS response can redirect TCP/UDP destinations even with an
  allowlist, and documents platform-aware egress controls covering TCP
  NTS-KE, UDP NTP, and online HTTP(S) certificate-revocation traffic
  ([#541](https://github.com/nick-llewellyn/nts/pull/541)).
- **NTS-KE now finishes reading at End of Message (RFC 8915 §4 /
  §4.1.1) instead of waiting for TLS stream close, and wipes decrypted
  KE and NTP extension buffers on every path.** Previously,
  `read_to_end_capped` kept reading until TLS `close_notify` EOF, so a
  server that dropped TCP without `close_notify` after End of Message
  failed with `NtsError.network` and a server that held TLS open failed
  with `NtsError.timeout(phase: TimeoutPhase.keRecordIo)`; the KE wire
  accumulator also grew from 4 KiB without `Zeroizing`, and partially
  parsed encrypted NTP extensions dropped earlier cookie copies unwiped
  on error. The KE reader now frames records incrementally and stops
  immediately once End of Message completes: trailing bytes already
  buffered in the same read as End of Message, non-empty End of
  Message, and clean-EOF truncated messages are still rejected as
  `NtsError.keProtocol` (and abrupt mid-message drops as
  `NtsError.network`), whereas any extra bytes sent in later reads
  after End of Message are no longer read or validated. The KE reader
  also pre-allocates its `Zeroizing` accumulator once at
  `NTS_KE_READ_BUDGET` alongside a `Zeroizing` stack read chunk, and
  `parse_server_response` validates encrypted NTP extension headers
  directly over borrowed slices from `Zeroizing` plaintext before
  copying accepted cookies into `Zeroizing<Vec<u8>>`
  ([#542](https://github.com/nick-llewellyn/nts/pull/542)).
- **NTP reply parsing now accepts short encrypted extension fields
  (RFC 8915 §5.6) and ignores unauthenticated trailing extension fields
  after the Authenticator (RFC 8915 §5.7).** Previously, authenticated
  replies containing an encrypted extension field shorter than 16
  octets or any unauthenticated extension field after the NTS
  Authenticator were discarded (causing queries to wait out the
  remaining budget and fail with `NtsError.ntpProtocol`). Decrypted
  extension fields now use a 4-octet minimum (multiple of 4) while
  unencrypted outer extension fields keep the 16-octet RFC 7822
  minimum (encrypted cookies shorter than 12 octets are skipped without
  rejecting the time sample, counted on
  `ServerResponse::undersized_cookies_dropped`, and logged as an
  aggregate warning per response since RFC 7822 outer padding on the
  next request would alter them), and well-formed unauthenticated
  extension fields following the Authenticator are ignored without
  affecting Unique Identifier matching, AAD coverage, or harvested
  cookies. The `nts::ntp` cookie-drop warning (both oversized and
  undersized) now attributes drops to the NTP endpoint using separate
  `host=<ntpv4_host> port=<ntpv4_port>` fields rather than the previous
  `host=<KE host:port>` layout, so log filters matching the old
  `host=<KE host:port>` format should be updated
  ([#543](https://github.com/nick-llewellyn/nts/pull/543)).
- **NTS-KE now accepts responses up to 64 KiB (RFC 8915 §4) and
  documents Warning-record acceptance as a deliberate deviation from
  RFC 8915 §4.1.4.** Previously, the KE streaming reader
  (`NTS_KE_READ_BUDGET`) rejected valid responses between 16 KiB and
  64 KiB. `NTS_KE_READ_BUDGET` now matches `MAX_MESSAGE_BYTES` (the
  64 KiB / `65_536`-octet codec ceiling that meets RFC 8915 §4's
  minimum acceptance floor), and `README.md` plus the public and
  internal `keWarnings` API docs (`NtsTimeSample.keWarnings`,
  `NtsWarmCookiesOutcome.keWarnings`) record that accepting, logging,
  and surfacing unrecognized Warning codes rather than failing the
  handshake is an intentional deviation from RFC 8915 §4.1.4
  ([#545](https://github.com/nick-llewellyn/nts/pull/545)).
- **Documented per-platform certificate revocation behaviour, paths
  that drop NTS-sized UDP packets, and corrected RFC 8915 section
  citations.** `README.md`, `ARCHITECTURE.md`, and `TrustMode` API docs
  now state what each supported platform's verifier actually asks of the
  OS for certificate revocation (Android checks end-entity CRL/OCSP
  actively within the call deadline; iOS/macOS use Apple's default SSL
  policy without `SecPolicyCreateRevocation` and do not guarantee
  rejecting revoked certificates even under `TrustMode.platformOnly`;
  Windows checks end-entity revocation with
  `CERT_CHAIN_POLICY_IGNORE_ALL_REV_UNKNOWN_FLAGS`, soft-failing unknown
  or unreachable status in both platform modes; Linux loads OS roots
  into `WebPkiServerVerifier` with no CRL or OCSP checking;
  `bundledOnly` and `custom` do not check revocation on any platform).
  `README.md` also documents how to recognise networks that drop
  NTS-sized NTP packets (key exchange succeeds while every NTP query
  times out with `TimeoutPhase.ntp`, varying by network) and advises
  configuring a second server, and inaccurate RFC 8915 section numbers
  across API docs, code comments, and `ARCHITECTURE.md` have been
  corrected ([#546](https://github.com/nick-llewellyn/nts/pull/546)).

### Changed

- **Native Assets build hook (`hook/build.dart`) now passes `--locked`
  to `cargo build`.** Consumer builds fail fast if `rust/Cargo.toml` and
  the shipped `rust/Cargo.lock` ever diverge, instead of resolving
  unpinned crate versions on the consumer's machine.

## 13.1.0

### Breaking

- **Native ABI change for separately built libraries.** Adding
  `NtsClient.withBundledRevalidation()` changes the generated dispatch
  table. With the 13.1 Dart bindings, `NtsBridge.ensureInitialized()`
  rejects a 13.0.0 native library with a `StateError`, even if you only
  use existing APIs. As in 13.0.0, the Dart bindings and native library
  must come from the same release. If you ship `libnts_rust` separately,
  rebuild it from the matching 13.1 sources and deploy both together
  ([#522](https://github.com/nick-llewellyn/nts/pull/522)).

### Added

- `NtsClient.withBundledRevalidation()` lets a long-lived bundled-only
  client reuse a session for a higher `VerificationTime.atLeast` floor.
  Each such `query` rechecks the original chain and host at the later of
  the live clock and the rounded floor, without renewing the idle lifetime.
  This is not fresh TLS proof of possession. Each query records a cutoff
  before session lookup. Successful queries do not apply it. Only an NTP
  authentication failure or a matching stale-cookie notice (`NTSN`) makes
  the cutoff relevant: the client evicts the failed session and limits
  other sessions installed before the cutoff at that key-exchange endpoint
  to their own policies. A different session installed after the cutoff can
  still serve higher floors even if its handshake finished earlier.
  Ordinary clients and forced warm-ups are unchanged
  ([#522](https://github.com/nick-llewellyn/nts/pull/522)).

## 13.0.0

### Breaking

- **`ntsGetTime` and `ntsGetTimeStrict` (including the `NtsClient` methods)
  now use the original clock readings for compensation and receipt checks.**
  Legacy `utcNow` and `elapsedSinceSync` no longer lose time if the process
  pauses between compensation and construction. Direct `NtsSyncedTime`
  construction is unchanged. Strict acquisition now rejects a receipt later
  than the first reading on return, even if a subsequent reading would
  have caught up. This raises `NtsErrorClockFault` at `attribution` with
  a `StrictClockRegression` fault and invalidates the context; resolve a
  new context before retrying. A clock fault after a failed warm-up also
  retains any resolved `trustBackend`.
  ([#478](https://github.com/nick-llewellyn/nts/pull/478))

- **Sealed `VerificationTime` policy replaces `DateTime? verificationTime` and adds `VerificationTime.atLeast` floor-clamping.**
  The `verificationTime` parameter on all eight public entry points
  (`ntsQuery`, `ntsWarmCookies`, `ntsGetTime`, `ntsGetTimeStrict`, and the
  four `NtsClient` equivalents) now takes the sealed `VerificationTime?`
  policy type (Rust FFI: `Option<VerificationTime>` replacing
  `Option<i64>`):
  - `VerificationTime.exact(DateTime)` (`VerificationTimeExact`) pins TLS
    certificate validity checks unconditionally to the supplied UTC instant
    (existing cold-start clock-skew rescue behaviour; sub-second precision
    truncated).
  - `VerificationTime.atLeast(DateTime)` (`VerificationTimeAtLeast`)
    enforces `max(system_now, floor)` inside TLS certificate verification,
    so consumers defending against RTC rollback can clamp a rolled-back
    clock up to a verified UTC lower bound without freezing upper-bound
    expiry across DNS/TCP connect. Sub-second precision rounds up (to whole
    milliseconds at FFI dispatch and whole seconds at `UnixTime`) so the
    effective instant is never earlier than the floor.
  - Omitting `verificationTime` (`null`) preserves the default live-clock
    behaviour for normal post-1970 clocks within platform bounds; on a
    pre-1970 clock, a fresh handshake now fails cleanly with
    `NtsError.network` instead of panicking inside rustls, and on Windows
    platform modes, clocks past `2185-07-21T23:34:33Z` fail closed.

  Both the session cache and in-flight singleflight registry are
  policy-scoped (`(host:port, verificationTime)`) with exact matching
  over the **resolved whole-second policy after rounding** (`exact`
  truncated to whole seconds; `atLeast` rounded up to whole seconds):
  neither an unpinned (`null`), an `exact`, a lower whole-second floor,
  nor a higher whole-second floor reuses a session established under a
  different resolved policy (preventing both weaker-policy reuse and
  higher-floor `NotValidYet` leakage onto lower-floor callers under a
  rolled-back clock), and concurrent incompatible leaders never overwrite
  each other's cached cookies (distinct sub-second inputs that round to
  the same whole-second policy share a slot/entry because TLS verification
  runs on whole-second `UnixTime`). `warmCookies` / `getTime` directly
  replace only the matching policy's entry. All policies share a 64-entry
  least-recently-used limit, 24-hour idle expiry and retirement on a clock
  generation change. `invalidate(spec)` now also detaches active handshakes
  for that host and port, even if no entry was cached. `clear()` does the
  same for every endpoint. Those handshakes may finish for existing callers
  but cannot refill the cache or satisfy later calls.
  ([#502](https://github.com/nick-llewellyn/nts/pull/502))
  Pre-1970 system clocks are handled without panicking inside rustls's
  time provider. `WebPkiServerVerifier` (`bundledOnly`, `custom`, Linux
  platform) strictly honours the resolved timestamp on leaf and
  intermediate certificates (`rustls-webpki` does not check trust-anchor
  validity windows, including for `customRoots`); Apple
  (`SecTrustSetVerifyDate`, where upstream `rustls-platform-verifier`
  rejects effective times before `2001-01-01T00:00:00Z` with
  `FailedToGetCurrentTime` / `NtsError.network` in both platform modes
  without construction-time fallback — use `bundledOnly` or `custom` for
  earlier dates) and Windows (`FILETIME`, failing closed past
  `2185-07-21T23:34:33Z` to guard against upstream `u64` overflow — use
  `bundledOnly` or `custom` for later dates) receive it for full-chain
  evaluation while OS-level revocation/OCSP caching remains OS-dependent.
  On Android, because `X509TrustManagerExtensions.checkServerTrusted`
  ties intermediate and root validity checks to the device clock,
  supplying a non-null `VerificationTime` routes `platformWithFallback`
  to `WebPkiServerVerifier` (reporting `TrustBackend.webpkiRoots`) and
  fails closed on `platformOnly` with `NtsError.trustBackendUnavailable`.
  The bridge ABI content hash is rotated (`nts_bridge_abi_v13`) so
  `NtsRustLib.init()` rejects pre-13.0 native libraries at initialization
  time.

  `example/bin/nts_cli.dart` adds `--min-verification-time <t>` (mutually
  exclusive with `--verification-time`, exit `64`), emitting
  `min_verification_time` in `--json` records.

  **Caller impact / migration:**
  - **Affected:**
    - Callers that pass a non-null `verificationTime:` argument (source
      break: `DateTime` is no longer accepted directly), and direct Rust
      callers of `crate::api::nts::{nts_query, nts_warm_cookies}` or
      `NtsClient::{query, warm_cookies}`.
    - Android callers using a non-null `VerificationTime`: under
      `TrustMode.platformWithFallback`, handshakes now authenticate via
      `webpki-roots` (`TrustBackend.webpkiRoots`, losing platform/MDM
      roots); under `TrustMode.platformOnly`, handshakes now fail closed
      with `NtsError.trustBackendUnavailable` instead of leaving
      intermediate checks tied to the device clock.
    - Callers that previously mixed pinned and unpinned (`null`) calls on
      the same client and relied on sharing one cached session (for
      example warming with `verificationTime` then querying with `null`):
      each policy now maintains its own cache entry, so follow-up calls
      must pass the same `VerificationTime` to reuse that session.
  - **Not affected:** callers that omit `verificationTime` (or pass
    `null`) on clients that never mix pinned and unpinned policies for
    the same host, with normal post-1970 clocks within Windows's
    `2185-07-21T23:34:33Z` ceiling (pre-1970 clocks now surface
    `NtsError.network` instead of a rustls panic, and Windows platform
    handshakes past `2185-07-21T23:34:33Z` now fail closed).
  - **Migration:** wrap existing `DateTime` overrides in
    `VerificationTime.exact(dt)` (or switch RTC-rollback callers to
    `VerificationTime.atLeast(floor)`). On Android with a non-null
    `VerificationTime`, use `TrustMode.custom` with `customRoots` when
    private/enterprise CAs must be trusted (never `TrustMode.bundledOnly`,
    which trusts only public `webpki-roots` and rejects private CAs); use
    `TrustMode.bundledOnly` (or `TrustMode.platformWithFallback`, which
    resolves to `TrustBackend.webpkiRoots`) for publicly trusted chains.
    Pass the same `VerificationTime` to follow-up queries that should
    reuse a warmed session.
  ([#470](https://github.com/nick-llewellyn/nts/pull/470))

- **Native results must arrive before the deadline.** A handshake that
  finishes at or after the caller's deadline now returns a record-I/O
  timeout to that caller. A successful handshake can still install or
  replace the cached session. Other callers sharing it keep their own deadlines.
  A late UDP reply now returns an NTP timeout instead of a time sample.
  ([#483](https://github.com/nick-llewellyn/nts/pull/483))

- **Windows queries can now reject samples spanning sleep.** The UDP
  round trip uses unbiased interrupt time, which excludes sleep. For
  replies received before the deadline, a sleep-aware span more than
  50 ms longer than the round trip raises `NtsErrorClockFault` at
  `receipt` with a `StrictClockSuspendedInFlight` fault. Retry the query
  without replacing the context. Sleep still counts against the timeout.
  ([#506](https://github.com/nick-llewellyn/nts/pull/506))

- **A host that is not a valid TLS server name is now `NtsError.invalidSpec`,
  not `NtsError.keProtocol`.** A host the TLS layer cannot use as a server
  name (whitespace, a URL, `host:port`, a bracketed IPv6 literal such as
  `[::1]`, a non-ASCII name that is not punycode, `a..b`, a leading hyphen, a
  label over 63 characters) used to fail during handshake setup as
  `NtsError.keProtocol` (`hostname is not a valid TLS SNI value`), while an
  empty host was `NtsError.invalidSpec`. Neither says anything about the
  server's protocol behaviour; both are bad caller input. The host is now
  checked with the TLS layer's own parser at the top of `ntsQuery`,
  `ntsWarmCookies`, `NtsClient.query` and `NtsClient.warmCookies` (and so
  `getTime` and `getTimeStrict`), before the session cache or any DNS or
  network work, and the message says how to fix it: use a DNS name or an IP
  address, with punycode for non-ASCII names. Exactly the hosts the handshake
  would have refused are refused, so nothing that connected before is newly
  rejected.

  **Caller impact / migration:**
  - Code that handles `NtsErrorKeProtocol` for a malformed host now receives
    `NtsErrorInvalidSpec`. Handle it where `invalidSpec` is handled (a
    problem with the input, not worth retrying) rather than as a server or
    protocol fault.
  - A comparison or match against the old text, `hostname is not a valid TLS
    SNI value`, no longer matches.
  - The example app and CLIs now show it as a warning (`invalidSpec`) instead
    of an error (`keProtocol`).
  - Unchanged: every host that was accepted before, and the errors for
    hosts that are unreachable, refuse the connection, or do not resolve.
  ([#468](https://github.com/nick-llewellyn/nts/pull/468))

- **Concurrent cold queries avoid a redundant handshake.** If a matching
  session becomes available between a cache miss and the decision to
  start a handshake, a query now uses its cookies and reports cache-hit
  timings. Forced warm-ups still require a handshake, and warm-ups that
  queued behind such a query share one refresh.
  ([#495](https://github.com/nick-llewellyn/nts/pull/495))

- **NTP timestamps now cross the February 2036 rollover.** Sample UTC,
  offset and peer delay interpret all four timestamps in a fixed window
  from 1970-01-01 through 2106-02-07 06:28:16 UTC (exclusive), without
  using the device clock to choose the server's era. Small seconds fields
  now represent dates from 2036 onward rather than pre-1970 dates.
  Dates outside the window cannot be distinguished on the wire.
  ([#508](https://github.com/nick-llewellyn/nts/pull/508))

- **The error messages for an unusable custom-roots buffer are reworded.** A
  truncated PEM no longer prints its missing label as a byte vector
  (`[67, 69, 82, …]`) and now names the missing `-----END CERTIFICATE-----`
  line, a bad root no longer reads `invalid peer certificate: BadEncoding`
  (a root has no peer), a failing certificate is numbered among the
  certificates in the file, a failure on the DER path states what was
  assumed, and bytes taken from the file (a section label) appear escaped,
  never raw. The variant is unchanged: it is still
  `NtsErrorTrustBackendUnavailable`.
  ([#467](https://github.com/nick-llewellyn/nts/pull/467))

  **Caller impact / migration:**
  `NtsErrorTrustBackendUnavailable.message` is part of the error's `==` and
  `hashCode`, so the new wording is observable even though the variant is
  unchanged.
  - **Affected:** callers that build `NtsClient` with `TrustMode.custom` from
    an unusable roots buffer, and compare, match the start of, or alert on
    the exact old message
    (`Failed to add custom root certificate: invalid peer certificate: BadEncoding`,
    `Failed to parse PEM certificate: missing section end marker: [67, …]`).
  - **Not affected:** the error variant, valid roots, every other trust mode,
    and matches on the leading `Failed to parse PEM certificate` or
    `Failed to add custom root certificate` text, which still begins the
    messages.
  - **Migration:** match on the variant, or on those two leading phrases,
    rather than on the full message.

- **DNS startup and partial TLS transfers now consume the same timeout.**
  Queries and warm-ups can time out sooner when starting a resolver worker
  is slow or a TLS message arrives in fragments. Neither step restarts the
  remaining budget. ([#489](https://github.com/nick-llewellyn/nts/pull/489))

- **Clear errors when a server does not support `CryptoPolicy.strictPostQuantum`.**
  A server that cannot do ML-KEM key exchange or a 256-bit TLS 1.3 cipher
  suite either closes the connection after the ClientHello or sends a
  `handshake_failure` or `insufficient_security` alert, and a server that
  completes the ML-KEM handshake can still refuse every 256-bit NTS AEAD.
  These reached callers as bare protocol or transport text (`unexpected
  end of file`, `received fatal alert: HandshakeFailure`, `server returned
  empty AEAD Algorithm record`)
  that reads like a network fault. Under the strict policy the message now
  names the policy and keeps the underlying text at the end:
  - A `handshake_failure` or `insufficient_security` alert:
    `NtsError.network`, beginning `server does not appear to support the
    strict post-quantum policy`.
  - A bare connection close during the handshake: `NtsError.network`,
    beginning `server may not support the strict post-quantum policy` and
    noting that a transient network drop looks the same. It is hedged because
    a dropped connection is indistinguishable from a server that hangs up on
    a ClientHello it cannot serve.
  - A server that passes the ML-KEM handshake but returns an empty AEAD
    Algorithm record, or selects a 128-bit AEAD: `NtsError.keProtocol`,
    beginning `server does not appear to support the strict post-quantum
    policy (256-bit NTS AEAD: ...)`.

  The network labels apply only while the TLS handshake is in progress, so a
  failure while sending the request afterwards keeps its original message.
  ([#459](https://github.com/nick-llewellyn/nts/pull/459),
  [#465](https://github.com/nick-llewellyn/nts/pull/465))

  **Caller impact / migration:** `NtsErrorNetwork.message` and
  `NtsErrorKeProtocol.message` are part of those errors' `==` and `hashCode`,
  so the new wording is observable even though the variants are unchanged.
  - **Affected:** callers that opted into `CryptoPolicy.strictPostQuantum`
    and reach a server that cannot meet it. An exact comparison with the old
    message, a `startsWith` check, an equality test against a hard-coded
    `NtsError.network(message: ...)` or `NtsError.keProtocol(message: ...)`,
    or alerting keyed on the exact string stops matching.
  - **Not affected:** the error variants and `trustBackend`, the `standard`
    policy, timeouts, certificate failures, other TLS alerts (for example
    `protocol_version`), a transport failure while sending the request once
    the TLS handshake has completed (the AEAD refusals above also come after
    the handshake, but they are the server's answer to the request, not a
    send failure, and are relabelled), and substring checks for the old text,
    which is still contained in the new message.
  - **Migration:** match on the variant, or on the substring `support the
    strict post-quantum policy`, which each of the three messages above contains,
    rather than on the full message.

- **`NtsBridge.dispose()` now fails calls waiting for bridge admission.**
  Legacy waiters receive `StateError`; strict waiters receive a clock fault
  at `admission`. Previously a waiter could hang and a queue sweep could
  replace the result of an already dispatched call. Await outstanding
  calls before disposing if they should finish normally. The `StateError`
  is an exception to the `NtsError`-only contract of `ntsQuery`,
  `ntsWarmCookies`, `NtsClient.query` and `NtsClient.warmCookies`, and
  `ntsGetTime` / `NtsClient.getTime` let it propagate, so handle it where
  those calls can race a disposal. A scheduling clock that fails while
  calls are queued now settles them too: legacy waiters receive the
  original error (`NtsError.abiMismatch` for a decode failure), strict
  waiters a clock fault at `admission`.
  ([#482](https://github.com/nick-llewellyn/nts/pull/482))

- **Native worker queue time now counts toward `timeout`.** Queries and
  warm-ups on either client surface can now fail with `bridgeSaturation`
  while waiting for a shared worker, even below the isolate's bridge cap.
  No network work starts for expired requests. Reduce concurrent fan-out
  rather than raising the cap to handle shared pool saturation. A clock
  reading below an earlier one taken for the same call, even above its
  start, fails it as `NtsError.clockFault` at `admission`. The caller can
  return before a worker drains an expired request, which keeps its
  bridge-gate slot until then. Rebuild the native library together with
  the regenerated bindings.
  ([#496](https://github.com/nick-llewellyn/nts/pull/496))

- **Rejected DNS lookups no longer occupy a worker slot.** With one lookup
  active, a caller limited to one worker is refused without preventing a
  concurrent caller limited to two from starting its lookup. The live
  count excludes rejected attempts, which still count as refusals.
  ([#505](https://github.com/nick-llewellyn/nts/pull/505))

- **NTS-KE no longer accepts extra selection IDs.** A server must select
  only NTPv4 and exactly one offered AEAD. A list containing the expected
  protocol or starting with an acceptable algorithm no longer suffices;
  repeated IDs also fail with `NtsError.keProtocol`. An unoffered protocol
  is now identified separately from an empty refusal. Servers returning
  multiple IDs must send a single selection instead.
  ([#510](https://github.com/nick-llewellyn/nts/pull/510))

### Added

- **Get Time reports the winning sample's negotiated crypto.**
  `NtsSyncedTime` and `StrictSyncedTime` now expose `tlsKeyExchangeGroup`,
  `tlsCipherSuite` and `aeadId`. The new constructor arguments are optional.
  If you implement `NtsSyncedTime` yourself, add the three nullable getters.
  The example's **Latest result** distinguishes post-quantum key exchange
  from classical fallback without guessing when the group is unavailable.
  ([#514](https://github.com/nick-llewellyn/nts/pull/514))

- **The example app's server search matches locations and its actions never
  retarget.** Search now also matches a server's location, and the search
  text and filter survive a switch to the Log tab and back. NTS Query, Warm
  Cookies and Get Time run only against the selected server while it is
  visible in the list: a filter that hides it disables all three until you
  select a visible row or clear the filter, instead of silently acting on a
  different server. `example/GUI_GUIDE.md` now also says that the first
  catalog entry is selected at launch and that pinned servers sort above the
  rest, each group alphabetical by hostname, not in pin order. The package
  and the Rust crate are unchanged.
  ([#487](https://github.com/nick-llewellyn/nts/pull/487))

- **`nts_cli --clock-mode legacy|strict|compare` and `--verification-time`.**
  The example CLI could only take a raw sample (`ntsQuery`) or warm cookies,
  so the clock API the app exposes was unreachable from a terminal.
  `--clock-mode` runs `getTime` (`legacy`), `getTimeStrict` on one resolved
  strict clock (`strict`), or both with a one-line comparison (`compare`),
  with the app's output shapes and JSON records for each. These calls warm
  their own cookies and run on a fixed budget with fixed concurrency caps, so
  `--warm`, `--timeout` and `--dns-cap` are rejected alongside the option
  rather than accepted and ignored, and a clock-mode run keeps at most four
  hosts in flight. The strict modes resolve one clock before any host is
  contacted; if none can be resolved (always, under `--mock`) the run says why
  and exits `69` without touching the network, and the legacy clock is never
  substituted. `--verification-time` sets the instant used to judge
  certificate validity for every mode; it must name its zone, and a date that
  does not exist is refused rather than rolled over to a different one.
  `example/CLI_GUIDE.md` documents the modes, the new JSON records and the
  exit code. The app's strict-clock-unavailable hint now reads "the mock
  bridge cannot vouch for a clock source" instead of naming the app, since
  the CLI shares it.
  ([#466](https://github.com/nick-llewellyn/nts/pull/466))

- **The example app labels simulated post-quantum results and attributes
  late failures.** On the mock bridge, chosen or reached by fallback, the PQ
  filter's tooltip and each badge's tooltip and accessibility label now call
  post-quantum observations simulated instead of verified live; only the
  native bridge reports live verification. A `WARN` or `ERROR` log entry
  names the trust backend its call was configured with when one is known
  (`[backend=…]`, which does not mean a certificate was verified). A failure
  that arrives after a trust-mode, crypto-policy or custom-roots change
  replaced its client is marked superseded, as a success already was, and an
  abandoned Compare clocks run says which change stopped it. A local DNS
  refusal (`dnsSaturation`, `dnsSpawnFailed`) is worded as a refusal, not a
  missed deadline, in the app and in `nts_cli` text and JSON `message`
  fields. `example/GUI_GUIDE.md`, `example/CLI_GUIDE.md` and
  `example/README.md` describe it. The package and the Rust crate are
  unchanged.
  ([#493](https://github.com/nick-llewellyn/nts/pull/493))

### Fixed

- **Architecture and contributor guides** now explain Android trust
  fallback, queue timing and shared handshake deadlines, and document
  how to run the native loopback tests and binding checks.
  ([#517](https://github.com/nick-llewellyn/nts/pull/517))

- **The iOS and macOS example builds use Swift Package Manager alone.**
  The example enables SwiftPM locally and no longer links CocoaPods
  frameworks alongside the Flutter plugin package. This does not change
  how `nts` bundles its Rust library in your app.
  ([#512](https://github.com/nick-llewellyn/nts/pull/512))

- **The example CLIs reject oversized timeouts and concurrency caps.**
  `nts_cli`, `nts_health` and `nts_manifest` check `--timeout` in milliseconds
  and `--dns-cap` against `1..4294967295`. Both catalog tools also check
  `--concurrency` even when `--dns-cap` is set. Invalid values exit `64`
  before bridge setup instead of producing per-host failures.
  ([#486](https://github.com/nick-llewellyn/nts/pull/486))

- **The example rounds clock error bounds up.** A bound of 17,825 µs
  now displays as 17.83 ms instead of 17.82 ms. Clock comparisons keep
  the exact difference between projections, even for a narrow bracket.
  Round-trip times and JSON values are unchanged.
  ([#499](https://github.com/nick-llewellyn/nts/pull/499))

- **The example app ignores stale custom-roots file reads and survives
  favourites storage failures.** A file read that finished late could
  overwrite a newer choice, or show its error over it. Editing the paste
  field, Apply, Clear, picking another file, switching trust mode and closing
  the panel now cancel a pending read, its error included. If the saved
  favourites cannot be read, including malformed stored data, the app keeps
  them in memory for the session without overwriting what is stored, and a
  save that fails or is rejected leaves the current pins usable. Each case
  adds a `favourites` warning to the Log instead of failing silently.
  `example/GUI_GUIDE.md` describes both. The package and the Rust crate are
  unchanged.
  ([#497](https://github.com/nick-llewellyn/nts/pull/497))

- **An unusable `--custom-roots` file is one usage error.** A roots file that
  was present but unusable (random bytes, a text file, a truncated PEM) was
  only noticed when the first handshake built its trust store, so every host
  reported the same failure and the run exited `0`, while an empty file was a
  usage error. `nts_cli`, `nts_health` and `nts_manifest` now check the file
  before any host is contacted and fail once with exit `64`, naming what is
  wrong with it. The check follows how the engine reads the bytes (PEM when
  they are valid UTF-8 containing a `-----BEGIN CERTIFICATE-----` line, one
  DER certificate otherwise, with the engine's own PEM line rules) and was
  verified against the engine on 62 file variants; it rejects only what the
  engine rejects, and checks structure, not X.509.
  ([#467](https://github.com/nick-llewellyn/nts/pull/467))

- **The example catalog rejects duplicate hosts.** The same DNS name
  can no longer occupy multiple rows under different case, a trailing
  dot or a Markdown link. `nts_health` and `nts_manifest` exit `64`
  before probing a duplicate catalog. Manifest entries keep the boolean
  `vm` and add `vm_known` so readers can distinguish an explicit `false`
  from missing or non-boolean metadata.
  ([#488](https://github.com/nick-llewellyn/nts/pull/488))

- **Simulated queries and warm-ups reject malformed TLS host names.**
  The example mock reports `InvalidSpec` for inputs such as `a..b` and
  `[::1]` before selecting a backend or simulating negotiation. Use bare
  IPv6 addresses such as `::1`.
  ([#498](https://github.com/nick-llewellyn/nts/pull/498))

- **`nts_cli --json` keeps stale-library warnings machine-readable.**
  A nonfatal library warning is now one `bridge_warning` event on stderr.
  It does not trigger `--exit-on-error`. With `--mock`, every JSON event
  on either stream includes `"simulated": true`; native events omit the
  field. Help, usage errors and fatal setup diagnostics remain text.
  ([#501](https://github.com/nick-llewellyn/nts/pull/501))

- **The example app's Log keeps following bursts and lets you stop it.** The
  Log view keeps following entries that arrive in separate frames while it is
  still animating, stops following as soon as you scroll away by dragging,
  the mouse wheel or the scrollbar (thumb or track), and resumes when you
  reach the bottom or clear the log. Sharing the log now reports a failed
  share call as a Log warning and treats a dismissed sheet, or a platform
  that reports no result, as normal. When the app is given a different state,
  its controller is replaced and the Log rebinds to the new log. Replacing or
  clearing the log drops any scrolling still in flight on the old entries, so
  the new ones are followed.
  `example/GUI_GUIDE.md` and `example/README.md` describe it. The package and
  the Rust crate are unchanged.
  ([#500](https://github.com/nick-llewellyn/nts/pull/500))

- **The example mock refuses strict-policy hosts with the engine's wording.**
  Under `--mock --crypto-policy strict-post-quantum`, a valid host outside the
  known post-quantum set was refused with `mock: peer <host> does not support
  strict post-quantum ML-KEM / 256-bit policy`, so mock demos and tests did
  not show what a real server produces, and a script matching on `support the
  strict post-quantum policy` missed it. The refusal now reads as the real
  one does for a server that rejects the handshake with an alert, still a
  `Network` error. The mock covers only that case, not the bare-close or
  `KeProtocol` AEAD refusals; `example/CLI_GUIDE.md` says so. The package and
  the Rust crate are unchanged.
  ([#469](https://github.com/nick-llewellyn/nts/pull/469))

- **`nts_manifest` exports the port it probed and no longer overwrites its
  own input.** Every exported server carried port `4460` whatever `--port`
  was probed; each entry now records the port used. An `-o` that names the
  input catalog, by the same path, a symlink or a hard link, is refused with
  exit `64` instead of replacing the catalog, checked before the probe run
  and again before the write. The manifest is staged in a private directory
  beside the output and renamed over it, so the output is never opened for
  truncation: a link that appears at the output path after the check is
  replaced rather than written through, and a failed write leaves any
  earlier file untouched and exits `1` with a one-line diagnostic instead of
  a stack trace. Behaviour change: an `-o` that is a symlink is now replaced
  by a regular file, where it used to be written through to its target. The
  package and the Rust crate are unchanged.
  ([#480](https://github.com/nick-llewellyn/nts/pull/480))

- **The example app's Client tab keeps custom roots and the controls reachable
  on compact displays.** With a narrow window, enlarged text or the Custom
  roots editor open, the Client tab could clip the editor and its validation
  message or leave the Apply and query controls out of reach, and an open
  keyboard made that worse. The tab now scrolls as one: swipe the controls
  below the server list to reach the editor, the error message and the query
  controls, and swipe the list itself to browse servers. When the keyboard and
  large text leave no room for that, the list opens out to full length inside
  the tab so every server and control stays reachable while the editor keeps
  focus. Validation messages wrap instead of being cut to one line. This
  affects the example app only; the package and the Rust crate are unchanged,
  and `example/GUI_GUIDE.md` describes the gestures.
  ([#490](https://github.com/nick-llewellyn/nts/pull/490))

- **`nts_health` explains why a host is `nonConforming`.** When the
  most frequent failure differs from the severe one that determined the
  verdict, the report shows both. Known handshake failures during a query
  now carry the `ke:` prefix even after a successful warm-up. Ties for
  the most frequent value go to the first one seen.
  ([#491](https://github.com/nick-llewellyn/nts/pull/491))

- **The example app's startup error banner and `Bridge unavailable` screen
  scroll instead of overflowing.** A long bridge or catalog diagnostic could
  crowd the tabs out of the window or overflow the `Bridge unavailable`
  screen on a small display. The banner now takes at most a third of the
  height and scrolls on its own, and the `Bridge unavailable` screen scrolls,
  so the whole error stays readable. `example/GUI_GUIDE.md` and
  `example/README.md` describe it, and the guide now states the log's
  500-entry limit. The package and the Rust crate are unchanged.
  ([#503](https://github.com/nick-llewellyn/nts/pull/503))

- **Android plugin registration can retry a missing JNI method.** If the
  native library loads but `nativeInit` cannot link, registration now logs
  the failure instead of aborting startup. A later engine attachment can
  retry. Until then, `TrustMode.platformWithFallback` can use bundled roots
  and `TrustMode.platformOnly` reports `NtsError.trustBackendUnavailable`.
  ([#507](https://github.com/nick-llewellyn/nts/pull/507))

### Changed

- The Native Assets build now uses Rust `1.100.1` instead of `1.100.0`.
  The crate's minimum supported Rust version remains `1.89`.
  ([#519](https://github.com/nick-llewellyn/nts/pull/519))

- **Example guides** now distinguish one-off CLI handshakes from reusable
  GUI sessions, explain private CA trust and show where to read negotiated
  crypto in text and JSON output.
  ([#516](https://github.com/nick-llewellyn/nts/pull/516))

- Native builds now use `rustls` `0.23.49` and `aws-lc-rs` `1.20.0`.
  The main and fuzz Cargo lockfiles use the same versions of all shared
  dependencies. The minimum supported Rust version remains `1.89`.
  ([#520](https://github.com/nick-llewellyn/nts/pull/520))

- **The Android example uses Android Gradle Plugin 9.3.1 with built-in
  Kotlin.** Apps consuming `nts` can still use the standalone Kotlin
  Gradle Plugin. The example's tool versions are not new requirements
  for consumers.
  ([#513](https://github.com/nick-llewellyn/nts/pull/513))

- Raised the example's minimum versions of `file_picker` to `13.6.3`
  and `material_ui` to `1.14.0`, and the development dependency
  `build_runner` to `2.17.2`. These changes do not affect apps using `nts`.
  ([#521](https://github.com/nick-llewellyn/nts/pull/521))

### Documentation

- Clarified Android trust selection, shared handshake deadlines, queue
  errors and phase timings. Fixed links from the generated API reference
  and guarded the manual timeout example against sub-millisecond budgets.
  ([#515](https://github.com/nick-llewellyn/nts/pull/515))

## 12.0.0

### Breaking

- **NTS-KE now prefers AES-256-keyed AEADs (`[17, 31, 15, 30]`).**
  `OFFERED_AEAD_IDS` previously offered `[15, 17, 30]`, placing the
  AES-128-keyed mandatory baseline (`AEAD_AES_SIV_CMAC_256`, ID 15)
  first. It now offers `AEAD_AES_SIV_CMAC_512` (ID 17) and the newly
  added `AEAD_AES_256_GCM_SIV` (ID 31) — both using 256-bit AES keys
  (~128-bit Grover key-search margin) with 128-bit authentication tags
  — ahead of ID 15 and `AEAD_AES_128_GCM_SIV` (ID 30).

  **Caller impact / migration:** `NtsTimeSample.aeadId` can now return a
  different value for servers whose negotiated AEAD changes:
  - Servers that honour client preference and previously selected `15`
    (or `30`) will now resolve to `17` or `31` if they support either
    AES-256-keyed algorithm.
  - Servers that enforce server-side preference and prefer the newly
    offered `31` over `15`, `17`, or `30` will now resolve to `31`.
  - Servers that only support `15` (or only `30`, or whose server-side
    preference already pinned `15`/`30` above `17` and `31`) keep
    their existing selection unchanged.

  Callers, tests, or monitoring rules that hard-code `aeadId == 15` or
  `aeadId == 30` (or accept only `{15, 30}`) must widen their allow-list
  to `{15, 17, 30, 31}`.
  ([#441](https://github.com/nick-llewellyn/nts/pull/441))

- **Native FFI / FRB wire-layout ABI change for `NtsTimeSample` and
  `NtsWarmCookiesOutcome`.** Adding `tls_key_exchange_group: Option<u16>`
  and `tls_cipher_suite: Option<u16>` grows `NtsTimeSample` from 16 to 18
  wire fields and `NtsWarmCookiesOutcome` from 4 to 6 wire fields across
  both the DCO and SSE codecs. Dart callers constructing fixtures remain
  source-compatible (the new named parameters default to `null`), but
  deployments shipping a separately built native library (`libnts_rust`)
  must rebuild the native artifact against the matching 12.0 bindings;
  loading an older native binary fails the FRB content-hash check at
  `NtsBridge.ensureInitialized()` with a `StateError` before any call
  can run (`NtsError.abiMismatch` covers only post-initialization
  decoder failures).
  ([#442](https://github.com/nick-llewellyn/nts/pull/442))

- **TLS crypto provider switched from `ring` to `aws-lc-rs`
  (`prefer-post-quantum`).** On macOS, iOS, Android (NDK r28+),
  Linux, and Windows x86_64 MSVC, `aws-lc-sys` compiles via its `cc`
  builder with universal pregenerated bindings and `prebuilt-nasm`
  (enabled automatically by `rustls/aws_lc_rs`), requiring no `cmake`
  or `nasm` beyond the platform C toolchain Flutter already expects.
  **Windows ARM64 (`aarch64-pc-windows-msvc`) build prerequisite:**
  consumers building for Windows ARM64 now need the Visual Studio
  **C++ Clang Compiler for Windows (`clang-cl`)** component installed
  alongside the MSVC Build Tools. See `README.md` → Prerequisites for
  the full per-platform toolchain matrix.
  ([#443](https://github.com/nick-llewellyn/nts/pull/443))

### Security

- **Hybrid post-quantum TLS 1.3 (`X25519MLKEM768`) and `ML-DSA`
  verification via `aws-lc-rs`.** Switched `rustls` from `ring` to
  `aws_lc_rs` + `prefer-post-quantum`, placing `X25519MLKEM768`
  (`0x11ec`) first in offered TLS 1.3 key-exchange groups (with
  automatic fallback to classical `X25519` / `secp256r1` /
  `secp384r1` against classical-only servers) and enabling
  `ML_DSA_44`, `ML_DSA_65`, and `ML_DSA_87` for TLS 1.3
  `CertificateVerify` and `rustls-webpki` chain validation
  (`TrustMode.bundledOnly`, `TrustMode.custom`, and Linux platform
  modes; Android, Apple, and Windows platform trust modes continue to
  depend on OS verifier support). `ring` is no longer in
  the active compiled dependency graph (and the stale `getrandom
  0.2.17` / `windows-sys 0.52.0` skips and `Apache-2.0 WITH
  LLVM-exception` license entry were removed from `rust/deny.toml` and
  CI `dependency-review`).
  ([#443](https://github.com/nick-llewellyn/nts/pull/443))

### Added

- **Example app & CLI post-quantum policy selector, handshake crypto
  status, and PQ server badges.** The example Flutter app now exposes
  a `CryptoPolicy` selector (`Standard (PQ preferred)` vs.
  `Strict PQ (256-bit)`) in `ActionPanel`, shows the last handshake's
  negotiated key-exchange posture, TLS 1.3 cipher suite, and AEAD in
  `TrustStatusPanel`, and highlights post-quantum-capable servers in
  the catalog with a live-updatable `PQ` badge and `PQ` filter chip
  (seeded from the 10 verified PQ servers in `nts-sources.yml` without
  changing the YAML schema). The example CLIs (`bin/nts_cli.dart`,
  `bin/nts_health.dart`, `bin/nts_manifest.dart`) now accept
  `--crypto-policy standard|strict-post-quantum`.
  ([#452](https://github.com/nick-llewellyn/nts/pull/452))

- **Opt-in `CryptoPolicy.strictPostQuantum` for `NtsClient`,
  `ntsGetTime`, and `ntsGetTimeStrict`.** Added `CryptoPolicy`
  (`standard`, `strictPostQuantum`), `NtsClient(cryptoPolicy:)` /
  `NtsClient.cryptoPolicy` (backed by FRB `NtsClient::with_policy` and
  `NtsClient::crypto_policy`), and optional `cryptoPolicy:` on
  `ntsGetTime` and `ntsGetTimeStrict`. Under
  `CryptoPolicy.strictPostQuantum`, NTS-KE fails closed unless the
  server negotiates an ML-KEM key-exchange group (`X25519MLKEM768`,
  `SECP256R1MLKEM768`, `MLKEM1024`, or `MLKEM768` — no classical
  fallback), a 256-bit TLS 1.3 cipher suite
  (`TLS_AES_256_GCM_SHA384` or `TLS_CHACHA20_POLY1305_SHA256`), and a
  256-bit-keyed NTS AEAD (`[17, 31]`). TLS 1.3 `CertificateVerify` and
  provider-backed `rustls-webpki` chain validation
  (`TrustMode.bundledOnly`, `TrustMode.custom`, and Linux platform
  modes) retain classical WebPKI algorithms alongside
  `ML-DSA-{44,65,87}`; Android, Apple, and Windows platform trust
  modes continue to delegate X.509 chain validation to the host OS
  verifier.
  ([#444](https://github.com/nick-llewellyn/nts/pull/444))

- **Negotiated TLS 1.3 key-exchange group and cipher-suite telemetry.**
  `KeOutcome` now captures `conn.negotiated_key_exchange_group()` and
  `conn.negotiated_cipher_suite()` as raw IANA code points
  (`tls_key_exchange_group: Option<u16>` and
  `tls_cipher_suite: Option<u16>`), threaded through `Session`, the FRB
  bindings, `NtsTimeSample` (`tlsKeyExchangeGroup`, `tlsCipherSuite`),
  and `NtsWarmCookiesOutcome` (cached-session queries preserve the
  original handshake's values; singleflight warm-cookies waiters inherit
  the leader's values). The example CLI formatter and health auditor now
  surface human-readable labels (`kx=...`, `cipher=...`, and
  `tls_kx_group*` / `tls_cipher_suite*` JSON fields) so post-quantum
  hybrid group negotiation (`X25519MLKEM768` = `0x11ec`, etc.) is
  verifiable end-to-end.
  ([#442](https://github.com/nick-llewellyn/nts/pull/442))

- **`AEAD_AES_256_GCM_SIV` (IANA ID 31, RFC 8452).** The Rust NTS core
  now implements `AEAD_AES_256_GCM_SIV` (256-bit AES key, 96-bit nonce,
  128-bit tag) alongside `AEAD_AES_SIV_CMAC_512` (17),
  `AEAD_AES_SIV_CMAC_256` (15), and `AEAD_AES_128_GCM_SIV` (30). The
  example formatter (`aeadLabel`) and health classifier
  (`HealthThresholds.baselineAeadIds`) now recognize all four supported
  AEADs.
  ([#441](https://github.com/nick-llewellyn/nts/pull/441))

### Fixed

- **Android: fall back instead of panicking when JNI bootstrap did not run.**
  On Android, `rustls_platform_verifier::Verifier::new` succeeds even when
  `PlatformInit.init` never ran or its `nativeInit` returned `false`, and the
  first certificate check then panicked inside upstream
  `rustls-platform-verifier`.
  `nts/ke.rs::build_tls_config_with_policy` now checks the `Release`/`Acquire`
  `TRUST_STATE.android_platform_init_succeeded()` flag before constructing
  the Android platform verifier, honouring the documented contract with no
  panic: `TrustMode.platformWithFallback` falls back to `webpki-roots`
  (preserving `CryptoPolicy`) and `TrustMode.platformOnly` surfaces
  `NtsError.trustBackendUnavailable`. `TrustMode.bundledOnly` and
  `TrustMode.custom` remain unaffected. Any `TrustMode.platformWithFallback`
  session cached before JNI bootstrap succeeded is automatically retired on
  the next checkout once `PlatformInit.init` later succeeds so active
  sessions retry platform trust instead of remaining pinned to bundled roots
  (and post-bootstrap singleflight waiters retry within their original
  deadline rather than inheriting a pre-bootstrap leader's retirable
  `webpki-roots` session or `UnknownIssuer` certificate rejection under
  `TrustMode.platformWithFallback`, or its
  `NtsError.trustBackendUnavailable` refusal under `TrustMode.platformOnly`;
  trust-source-independent failures such as timeouts or expired certificates
  are still shared with waiters).
  ([#453](https://github.com/nick-llewellyn/nts/pull/453))

- **iOS / macOS: forward Apple deployment targets to Cargo in
  `hook/build.dart`.** `native_toolchain_rust` does not propagate
  `CodeConfig.iOS.deploymentVersion` or `CodeConfig.macOS.deploymentVersion`
  to `cargo build`. Without `IPHONEOS_DEPLOYMENT_TARGET`, `rustc` linked
  `aarch64-apple-ios` against iOS 10.0 while `aws-lc-sys` compiled against
  the installed Xcode SDK and referenced `___chkstk_darwin`, failing iOS
  device builds at link time. The build hook now passes
  `IPHONEOS_DEPLOYMENT_TARGET` and `MACOSX_DEPLOYMENT_TARGET` via
  `RustBuilder.extraCargoEnvironmentVariables` unless already set in the
  environment.
  ([#454](https://github.com/nick-llewellyn/nts/pull/454))

### Changed

- **Raise Flutter/Dart package floors to current releases.** Bumped
  `native_toolchain_rust` to `^1.1.2` (picking up the extended Windows
  path-to-URI fix) in `pubspec.yaml`, and updated the example app's
  `material_ui` (`^1.13.0`) and `file_picker` (`^13.5.0`) floors so
  all direct Flutter/Dart dependencies track their latest stable
  releases.
  ([#456](https://github.com/nick-llewellyn/nts/pull/456))

### Documentation

- **Highlight post-quantum readiness and sync example / notice docs.**
  Promoted post-quantum NTS-KE (`X25519MLKEM768`, `ML-DSA`, 256-bit
  AEADs, `CryptoPolicy.strictPostQuantum`, and wire telemetry) to the
  top of `README.md` and `pubspec.yaml`, added a `strictPostQuantum`
  example snippet, documented `--crypto-policy`, the GUI `CryptoPolicy`
  selector, `PQ` server badges/filter, and `last-handshake-crypto` in
  `example/README.md`, `example/CLI_GUIDE.md`, and
  `example/GUI_GUIDE.md`, and synced `NOTICE` with the current direct
  Dart (`code_assets`, `meta`) and iOS-only Rust (`tracing*`)
  dependencies.
  ([#456](https://github.com/nick-llewellyn/nts/pull/456))

- **Clarify `NtsTrustStatus` backend counter and marker accounting.**
  Aligned the Rust, Dart, `ARCHITECTURE.md`, and `README.md` docs for
  `NtsTrustStatus.defaultClientBackend` and the four
  `defaultBackend*Count` fields (`platform`, `hybrid`, `webpki`,
  `custom`) to state that they record default-singleton backend events —
  completed session checkouts (before the UDP NTP exchange, including
  cache hits and queries that later fail in NTP) and warm-cookies results
  (including singleflight waiters) — rather than handshakes or successful
  queries, that failed KE attempts do not increment them, and that a
  default-singleton `ntsGetTime` / `ntsGetTimeStrict` call can contribute
  multiple events via its warm + burst sequence. Documentation only —
  runtime behaviour is unchanged.
  ([#455](https://github.com/nick-llewellyn/nts/pull/455))

### Packaging

- **Refresh the pub.dev example-app screenshot.** Updated
  `screenshots/example_gui_overview.webp` to reflect the 12.0 example
  app (PQ filter chip and server badges, `Strict PQ (256-bit)` policy
  selector, trust status, and strict-clock result), downscaled to
  1440×1299 lossy WebP with lossless alpha (96 KB, down from 185 KB)
  and updated the `screenshots:` description in `pubspec.yaml`. No code
  change.
  ([#457](https://github.com/nick-llewellyn/nts/pull/457))

## 11.0.0

### Security

- GHSA-qwgh-2vcv-g2f7 does not affect this package. The 10.1.0 entry
  lists it as the one advisory remaining, against `block-buffer`
  0.10.4. On 2026-10-30 GitHub narrowed the advisory to releases from
  0.11.0 up to, but not including, 0.12.1: the flaw is in how 0.11
  stores a buffer's position inside the buffer, and 0.10.4 keeps it in
  a separate field. `rust/Cargo.lock` was already clear, since its
  0.10.4 is outside that range and its 0.12.1 is the fixed release.
  Documentation only — no change to the package.
  ([#405](https://github.com/nick-llewellyn/nts/pull/405))

### Fixed

- A server whose IPv6 address does not answer is now reached over
  IPv4. The NTS-KE connection tried the resolved addresses one at a
  time and gave the first, usually IPv6, the whole timeout, so IPv4
  was never tried and the query failed with `NtsError.timeout`
  (`TimeoutPhase.connect`). Addresses are now tried alternating
  between IPv6 and IPv4, and each attempt gets an equal share of the
  time left; the last gets everything that remains, so the timeout
  still bounds the whole query.
  ([#415](https://github.com/nick-llewellyn/nts/pull/415))

- When the NTS-KE response names no NTPv4 server, the NTP request now
  goes to the IP address the NTS-KE connection reached, as RFC 8915
  §4.1.7 requires, instead of a fresh lookup of the host. The lookup
  took the first address, which could be in a family the server does
  not answer on: a query could complete the handshake over IPv4 and
  then time out sending NTP over IPv6. When the response does name an
  NTPv4 server, its addresses in the NTS-KE connection's family are
  tried first.
  ([#415](https://github.com/nick-llewellyn/nts/pull/415))

  What callers see: queries that timed out against such servers now
  succeed, after spending part of the timeout on the address that
  does not answer. If the last address refuses the connection, the
  query now fails with `NtsError.network` instead of a timeout.
  `PhaseTimings.dnsMicros` no longer includes a lookup of the NTP
  host when the response named no NTPv4 server. The API is
  unchanged.

### Changed

- The minimum supported SDK is raised to **Flutter ≥ 3.47.0 / Dart
  ≥ 3.13.0** (from Flutter ≥ 3.38.0 / Dart ≥ 3.10.0), matching the
  N-1 stable line (`3.47.9` alongside `stable` in CI). Package
  dependency floors rise accordingly: `meta` `^1.18.3`, `hooks`
  `^2.2.0`, `native_toolchain_rust` `^1.1.1`, `code_assets` `^2.2.0`,
  `freezed` `^4.0.3`, and `build_runner` `^2.17.1`. In the example
  app, the `share_plus` `<13.2.0` cap is lifted (`^13.3.1`),
  `cupertino_icons` moves to `^2.0.0`, `shared_preferences`,
  `file_picker` and `yaml` move to their current patches, and the
  twelve UI files migrate from deprecated `package:flutter/material.dart`
  to `package:material_ui` (`^1.11.1`).
  ([#433](https://github.com/nick-llewellyn/nts/pull/433))

- The example app's server catalog (`example/assets/nts-sources.yml`)
  has been reviewed against the community list it is curated from,
  [jauderho/nts-servers](https://github.com/jauderho/nts-servers). It
  drops 9 servers and adds 15, for 88 in total, all of which passed a
  live probe with `bin/nts_health.dart` on 2026-11-07. The 9 removed
  are 7 that failed two probes (no DNS record, port 4460 closed, or a
  reset during the NTS-KE handshake) and TimeNL's `ntppool1` and
  `ntppool2.time.nl`, which are pool members. The 15 added are in
  France, Germany, Spain, the UK, the US, Japan and Singapore; the last
  two replace the catalog's only Asian server, which no longer
  answers. A header comment in the file now records the upstream
  commit, the rules for leaving servers out, and the upstream BSD
  3-Clause licence, which the copy did not carry before. Comments that
  named a different list as the source are corrected, and
  `example/assets/reliable-servers.json` is regenerated from the new
  catalog. Example app only; the library ships no server list.
  ([#407](https://github.com/nick-llewellyn/nts/pull/407))

- The example app's server catalog also drops `ntp3.ipv6.fau.de`,
  which answers over IPv6 only and so cannot be reached from an
  IPv4-only network. This applies the rule the review above set for
  new servers, which left out two IPv6-only ones, to a server the
  catalog already had. 87 servers remain. Example app only.
  ([#413](https://github.com/nick-llewellyn/nts/pull/413))

- The example app's server catalog adds `time.dfm.dk`, run by DFM,
  Denmark's national metrology institute, and `nts.dogporkcow.com` in
  the US, for 89 servers. Both were held back because their IPv6
  addresses do not answer, which the IPv4 fallback under "Fixed" above
  now handles. `nts.dogporkcow.com` answers some NTS time requests over
  IPv4 and drops others, so expect occasional timeouts from it.
  `example/assets/reliable-servers.json` is unchanged. Example app
  only. ([#417](https://github.com/nick-llewellyn/nts/pull/417))

- The example app's reliable-server manifest
  (`example/assets/reliable-servers.json`) is regenerated against the
  89-server catalog with `bin/nts_manifest.dart -n 5` on 2026-11-26
  (86 healthy, 3 not replying, including `nts.dogporkcow.com`). All
  five regions keep the same 12 server slots and operator diversity;
  South America re-orders `time.bolha.one` ahead of `c.st1.ntp.br`,
  and Europe swaps to sibling UK hosts `ntp3.cam.ac.uk` and
  `ntp1.dmz.terryburton.co.uk`. Example app only; the library ships
  no server list.
  ([#430](https://github.com/nick-llewellyn/nts/pull/430))

- Both Rust lockfiles take 21 compatible updates. The native library is
  built from the `rust/Cargo.lock` this package ships, so apps pick
  them up when they upgrade. The notable ones:
  - `cc` 1.4.0 → 1.11.1. It compiles the C and assembly code in
    `ring`, the cryptography library under `rustls`, for every target.
  - `cpufeatures` 0.3.0 → 0.3.1, which fixes detection of the x86 AVX
    feature that `aes` and `polyval` check.
  - `ctutils` 0.4.6 → 0.4.8. Its constant-time hardening applies to
    Cortex-M0 and 32-bit RISC-V, which this package does not build for.

  None fixes a known advisory, and `rust/Cargo.toml` is unchanged.
  Held back because they need more than a lockfile change: `aes` 0.9.4
  and `backtrace` 0.3.77, which need Rust 1.89 and 1.88 against the
  declared minimum of 1.87, and the `futures`, `thiserror`,
  `delegate-attr` and `wasm-bindgen` updates, which bring in `syn` 3
  alongside the `syn` 2 that `flutter_rust_bridge_macros` and others
  still need.
  ([#409](https://github.com/nick-llewellyn/nts/pull/409))

- Both Rust lockfiles take 15 further updates (keeping
  `rust-version = "1.87"` and a single `syn` 2 tree). The notable ones:
  - `webpki-roots` and `webpki-root-certs` 1.0.11 → 1.0.12, removing
    six roots from Mozilla's CA bundle: Buypass Class 2 Root CA,
    Buypass Class 3 Root CA, DigiCert Trusted Root G4, QuoVadis Root CA
    1 G3, QuoVadis Root CA 3 G3 (now email-only), and Certigna Root CA.
  - `rustls-pki-types` 1.15.1 → 1.16.0: `DnsName` now rejects hostnames
    whose final label is a hex number (such as `0x7f000001` or
    `example.0x1`), and `DnsName` / `ServerName` strip a trailing dot
    when canonicalizing.
  - `rustls-webpki` 0.103.16 → 0.103.17 (backported SPKI and SCT
    accessors; unused by this crate).
  - `zeroize` 1.9.1 → 1.9.2 (adds `zeroize_bytes` and extends the
    `asm!` barrier to the slice `Zeroize` impl).

  What callers see: `query` and `warmCookies` for hostnames whose final
  label is a hex number (such as `example.0x1` or `0x7f000001`) now
  fail before DNS with `NtsError.keProtocol` (invalid server name)
  rather than proceeding to DNS/connect; hostnames with a trailing dot
  have it stripped when canonicalizing `ServerName` for TLS SNI and
  certificate verification. Servers chaining only to one of the six
  removed Mozilla roots fail TLS verification under
  `TrustMode.bundledOnly` (or when `TrustMode.platformWithFallback`
  falls back to the bundled roots). The Dart API is unchanged.

  None fixes a known advisory, and `rust/Cargo.toml` is unchanged.
  `aes` 0.9.4, `backtrace` 0.3.77 and the `syn` 3 group remain held
  back for the same reasons as above.
  ([#432](https://github.com/nick-llewellyn/nts/pull/432))

- The Rust crate's declared minimum supported Rust version (`rust-version`
  in `rust/Cargo.toml` and `msrv` in `rust/clippy.toml`) rises from
  `1.87` to `1.89` (the pinned build toolchain remains `1.98.0`),
  unblocking the remaining non-`syn`-3 lockfile updates across both
  `rust/Cargo.lock` and `rust/fuzz/Cargo.lock`:
  - `aes` 0.9.2 → 0.9.4 (requires Rust 1.89; enables VAES on x86 by
    default and updates the software backend's round-key layout).
  - `backtrace` 0.3.76 → 0.3.77 (requires Rust 1.88) together with
    `addr2line` 0.25.1 → 0.27.1, `gimli` 0.32.3 → 0.34.0, `object`
    0.37.3 → 0.40.0, and `miniz_oxide` 0.8.9 → 0.9.1.
  - `arbitrary` 1.4.2 → 1.5.0 (`rust/fuzz/Cargo.lock` only; excluded
    from the published package).

  The `futures`, `thiserror`, `delegate-attr` and `wasm-bindgen`
  updates remain held back until proc-macro dependencies consolidate
  off `syn` 2.
  ([#434](https://github.com/nick-llewellyn/nts/pull/434))

### Internal

- The Rust dependency audit now also checks `rust/fuzz/Cargo.lock`,
  and on `main` it opens an issue for each advisory it finds in
  `rust/Cargo.lock`, closing it once the advisory is fixed. The audit
  action already tried to open those issues, but the job's token could
  not create them and the action does not report the refusal, so the
  daily failures in late October 2026 showed only in the Actions tab.
  `Dependency review` becomes the ninth required status check, so a
  pull request that introduces a Dart or Rust dependency version with
  a moderate-or-higher advisory can no longer merge. `SECURITY.md` now
  says which checks block a merge and which only flag. No package
  surface is affected.
  ([#406](https://github.com/nick-llewellyn/nts/pull/406))

- Bump the pinned Rust toolchain in `rust/rust-toolchain.toml` from
  `1.98.0` to `1.100.0` (released 2026-11-12)
  ([#436](https://github.com/nick-llewellyn/nts/pull/436)). The MSRV in
  `rust/Cargo.toml` (`1.89`) and the `[lints.clippy]` table are
  unchanged (`cargo clippy -- -D warnings` is clean under the new pin).
  `tracing` moves from unconditional `[dependencies]` into
  `[target.'cfg(target_os = "ios")'.dependencies]` alongside
  `tracing-oslog`, `tracing-subscriber`, and `tracing-log`: Cargo
  `1.100.0`'s `cargo::unused_dependencies` lint flags it on non-iOS
  targets because `src/ios_init.rs` is its only call site (`log-strip`
  still routes `tracing/release_max_level_warn` on iOS, and both
  lockfiles are unchanged). `lib/src/ffi/api/nts.dart` is refreshed via
  `tool/check_bindings.dart` because Rust `1.100.0`'s `#[derive(Eq)]`
  expansion emits fewer `assert_fields_are_eq` helpers (9 → 5); only
  the generated header comment line changes, with no Dart API or
  wire-format change.

## 10.1.0

### Security

- Five Rust dependencies move to patched releases, clearing five
  RustSec advisories. The native library is built from the
  `rust/Cargo.lock` this package ships, so an app on 10.0.1 keeps the
  affected versions until it upgrades. The fix is lockfile-only: the
  version constraints in `rust/Cargo.toml` already admitted every
  patched release.
  ([#402](https://github.com/nick-llewellyn/nts/pull/402))
  - RUSTSEC-2026-0385: `ctutils` 0.4.2 → 0.4.6. Before 0.4.4 its mask
    generation could compile to a branch on common platforms, and its
    `u128` comparisons branched on 32-bit targets, so operations meant
    to run in constant time did not. `aes-siv` and `aes-gcm-siv`, which
    encrypt and authenticate NTS packets, build on it.
  - RUSTSEC-2026-0381 (CVE-2026-111943), RUSTSEC-2026-0382 and
    RUSTSEC-2026-0383: `webpki-roots` and `webpki-root-certs` 1.0.9 →
    1.0.11, `rustls-webpki` 0.103.15 → 0.103.16. The bundled roots
    included `emSign ECC Root CA - G3`, and certificate verification
    could accept chains through emSign intermediates whose private
    keys are now public. NTS-KE trusts the bundled `webpki-roots` set
    under `TrustMode.bundledOnly` and whenever the default
    `TrustMode.platformWithFallback` falls back to it. The new
    releases drop that root, and `rustls-webpki` rejects chains
    through those intermediates whatever the trust anchors.
    `webpki-roots` 1.0.11 also drops `emSign Root CA - C1` and
    `emSign ECC Root CA - C3`, two further eMudhra roots removed from
    the Mozilla-derived root list it tracks.
  - RUSTSEC-2026-0386: `tokio` 1.53.1 → 1.54.1. Its `AsyncFd`
    constructors accepted any raw file descriptor, violating I/O
    safety. This package cannot reach them: `tokio` arrives through
    `flutter_rust_bridge` without the `net` feature, so `AsyncFd` is
    not compiled.

  One advisory remains: GHSA-qwgh-2vcv-g2f7 against `block-buffer`
  0.10.4, which has no fixed 0.10.x release. It reaches the build only
  through the `flutter_rust_bridge_macros` procedural macro, so it runs
  inside the compiler and is not part of the native library.

### Changed

- On the verification paths that use the bundled roots or
  `rustls-webpki`, NTS-KE no longer accepts some certificate chains
  that 10.0.1 accepted: chains ending at one of the three removed
  emSign roots, and chains through the distrusted emSign
  intermediates. This is the security fix above, and it ships in a
  minor rather than a major release so that apps on a `^10`
  constraint receive it. The handshakes that now fail certificate
  verification:
  - Under `TrustMode.bundledOnly`, a server whose chain ends at
    `emSign ECC Root CA - G3`, `emSign Root CA - C1` or
    `emSign ECC Root CA - C3`. The same applies to
    `TrustMode.platformWithFallback` whenever it uses the bundled
    roots: after a TLS configuration build failure on any platform,
    and in the per-chain fallback on Android.
  - Under any mode that verifies with `rustls-webpki`, a chain through
    the distrusted intermediates, whatever the trust anchors. That
    covers the bundled-root paths above, `TrustMode.custom`, and both
    platform modes on Linux, where the platform verifier checks the
    chain with `rustls-webpki` against the system store.

  Platform verification on Apple platforms, Windows and Android is
  done by the OS, so this release does not change what it accepts:
  those paths keep accepting such chains for as long as the OS trusts
  them.

  Only servers with certificates from emSign are affected. On
  2026-10-29, 55 of the 82 servers in the example app's server list
  (`example/assets/nts-sources.yml`) completed a TLS handshake, and
  none had emSign in its chain.
  ([#403](https://github.com/nick-llewellyn/nts/pull/403))

## 10.0.1

### Security

- `rustls` moves to 0.23.46, clearing four advisories against the TLS
  stack that performs the NTS-KE handshake. None of them can be
  triggered through this package's TLS configuration: it uses the
  `ring` provider with its default key exchange groups and the
  built-in session cache, and enables neither Encrypted Client Hello
  nor the `brotli` feature. The release still matters because the
  native library is built from the `rust/Cargo.lock` this package
  ships, so an app on 10.0.0 keeps building with 0.23.45 until it
  upgrades.
  - RUSTSEC-2026-0346 (GHSA-c8m5-c952-6cm4): the `Debug` output of
    client session values included the TLS 1.2 master secret or the
    TLS 1.3 resumption PSK. Only custom `ClientSessionStore`
    implementations that format those values are affected; the
    built-in session cache redacts them.
  - RUSTSEC-2026-0347 (GHSA-vp88-798v-h67f): when a server rejected
    Encrypted Client Hello, application data written before the
    handshake completed was sent to the client-facing server. Only
    clients using `EchMode::Enable` are affected.
  - RUSTSEC-2026-0348 (GHSA-h2v8-394m-p7vv): the certificate
    decompressor behind the non-default `brotli` feature could be made
    to allocate 1 GiB before the peer was authenticated.
  - RUSTSEC-2026-0349 (GHSA-w44r-93j7-qv28): the client recorded the
    server's chosen key exchange group before authenticating the
    server, so a network attacker could make later connections to
    that server name offer only a classical key share instead of a
    hybrid post-quantum one. The `ring` provider offers no hybrid
    group, so there is no post-quantum exchange here to downgrade.

  Lockfile-only — the declared `0.23` constraint already admitted the
  fix, so no manifest or source change was needed.
  ([#388](https://github.com/nick-llewellyn/nts/pull/388))

### Documentation

- The docs now describe correctly when the Native Assets build hook
  runs. They said `dart run` and `flutter test` skip
  `hook/build.dart` and that it runs only under `flutter run` and
  `flutter build`. On every supported SDK (Dart 3.10 / Flutter 3.38
  and later) all four commands run it, so each needs rustup — mock-mode
  test runs and the example CLIs' `--mock` mode included, although
  they load no native library. The advice for non-Flutter callers is
  unchanged, but the stated reason is corrected: the hook does compile
  the crate, yet only a Flutter app build puts the library where the
  bridge loads it, so a `dart run` script still needs
  `cargo build --release` in `rust/` or an explicit path
  (`externalLibrary:`, or `--library` for the example CLIs). The
  example app's troubleshooting no longer presents a missing rustup or
  an unpinned host triple as recoverable through the runtime mock
  fallback or `--dart-define=NTS_BRIDGE=mock`: both fail the hook, so
  the build stops before the app starts whichever bridge is selected.
  Documentation only — no behavioural change.
  ([#391](https://github.com/nick-llewellyn/nts/pull/391))

### Packaging

- The pub.dev screenshot now shows the current example app, including
  the strict-clock mode selector and status panel added since the
  previous capture in 5.2.4. It replaces `screenshot_gui_example.webp`
  with `example_gui_overview.webp` (lossy WebP, 2184×2088, alpha
  kept). No code change.
  ([#392](https://github.com/nick-llewellyn/nts/pull/392))

## 10.0.0

### Breaking

- The sealed `NtsError` gains a `clockFault` variant
  (`NtsErrorClockFault`, carrying `stage`, `fault`, `generation` and
  the usual `trustBackend`). Exhaustive `switch` expressions over
  `NtsError` — the pattern the package recommends — stop compiling
  until they handle it. It means the clock a call was bound to could
  not vouch for the result: a native read faulted, the bridge was
  reset or the native generation moved under the call, or a sample's
  receipt did not match the caller's context. `ClockFaultStage` names
  where the read served, and `fault` is the underlying
  `StrictClockError`.

  Every entry point can raise it, not only the strict ones. The
  native core now runs each security-relevant clock read — the call
  budget, the handshake deadline, the session-table TTL and access
  stamps, the UDP deadlines, the wire receipt — strictly for every
  caller, because that timeline is shared process-wide state and
  cannot run strict for some callers and best-effort for others; a
  fault at those stages (`admission`, `handshake`, `session`, `udp`,
  `receipt`) surfaces to `ntsQuery`, `ntsWarmCookies`, `ntsGetTime`
  and the `NtsClient` equivalents without any `context:`. In
  practice that is one of three things: a fault of the platform
  clock itself, which previously latched a silent fallback; a
  generation change from a bridge reset on another isolate while
  the call was in flight; or, at `receipt`, a device suspend during
  the exchange (`StrictClockSuspendedInFlight`).
  The remaining stages —
  `awaitResult`, `attribution`, `projection` — are Dart-authored and
  fire only on the strict surfaces (`ntsGetTimeStrict`,
  `NtsClient.getTimeStrict`, or `ntsQuery` / `ntsWarmCookies` given
  `context:`), where the `StrictClockContext` metering the call
  faulted or a returned sample could not be attributed to it. Do not
  treat the new arm as unreachable on the legacy entry points.

  `NtsTimeSample` gains `recvClockGeneration` and `recvClockBackend`,
  the strict provenance of `recvBoottimeMicros`. Both are optional on
  the constructor (`0` / `null`), so hand-built fixtures still compile;
  the value-semantics contract (`==`, `hashCode`, `toString`) now
  covers them. A sample from a real bridge always carries a non-zero
  generation. ([#354](https://github.com/nick-llewellyn/nts/pull/354))

- Two lifecycle outcomes of existing APIs change without a compile
  error. `NtsBridge.dispose()` on a native bridge now advances the
  process-wide strict-clock generation, and if that dispatch throws it
  propagates the error and leaves the bridge installed instead of
  completing silently. The calling isolate's `StrictClockContext`s are
  invalidated even then, so a caller that catches the error must
  resolve new ones. `MonotonicClock` now stays on its process-local
  fallback after a first native fault on every platform; Linux and
  Android previously returned to `clock_gettime` on a later success.
  ([#353](https://github.com/nick-llewellyn/nts/pull/353))

- Android builds fetch the `rustls-platform-verifier` companion AAR
  from upstream's GitHub-hosted Maven repository, because the
  `rustls-platform-verifier` 0.7.1 crate now in `rust/Cargo.lock` no
  longer bundles one. The first build needs network access to
  github.com, or a mirror of that repository, and the AAR's group
  changes from `rustls` to `org.rustls`. Hosts that declare their
  repositories in `settings.gradle.kts` under
  `RepositoriesMode.PREFER_SETTINGS` replace the on-disk repository
  there with
  `https://github.com/rustls/rustls-platform-verifier/raw/maven-archive/android-release-support/maven/`,
  scoped with `includeGroup("org.rustls")`.
  `RepositoriesMode.FAIL_ON_PROJECT_REPOS` is not supported, despite
  earlier README guidance: Gradle rejects the project-level
  repositories that both this plugin and the Flutter Gradle Plugin
  declare.

  The AAR's manifest is now merged into the app's. It adds the
  `INTERNET` permission and sets `android:networkSecurityConfig` to a
  config that permits cleartext HTTP only to the certificate
  revocation list (CRL) hosts upstream lists, so revocation checks can
  download CRLs instead of soft-failing. An app that sets its own
  `android:networkSecurityConfig` under another resource name fails
  the manifest merge until it adds
  `tools:replace="android:networkSecurityConfig"` to its
  `<application>` element. The 0.7.1 crate also fixes an infinite loop
  on Android when the user has disabled a system trust anchor, and
  Windows verification of hostnames with a trailing `.`.
  ([#374](https://github.com/nick-llewellyn/nts/pull/374))

These changes alter the runtime and error outcomes of existing public
APIs and the Android build requirements, so the release is a major
one (`10.0.0`), not a `9.x` minor.

### Migrating from 9.x

1. **Handle `NtsError.clockFault` everywhere you handle `NtsError`.**
   Add an `NtsErrorClockFault(:final stage, :final fault)` arm to
   every exhaustive `switch`, including those around `ntsGetTime`,
   `ntsQuery`, `ntsWarmCookies` and the `NtsClient` methods. Treat it
   as a failed call, and diagnose by the type of `fault`.
   `StrictClockInvalidated` with reason `nativeGeneration` means a
   bridge reset or another generation advance moved under the call.
   `StrictClockSuspendedInFlight` means the device slept during the
   exchange; retry. A `StrictClockSourceFault` of kind `abiMismatch`
   or `bridge` points to the native library or the bridge, not the
   clock. Only a `StrictClockRegression`, or a
   `StrictClockSourceFault` of kind `syscallFailed`,
   `timebaseUnavailable`, `invalidRaw` or `conversionOverflow`,
   repeated at the `admission`, `handshake`, `session`, `udp` or
   `receipt` stage means the platform clock itself is failing.
2. **Do not rely on `NtsBridge.dispose()` being infallible.** Let its
   error propagate, or catch it and treat the bridge as still
   installed. Either way, resolve new contexts in the calling isolate:
   its contexts are invalidated even when `dispose()` throws. Contexts
   in every isolate of the process fail on their next read after a
   successful native `dispose()`.
3. **Expect a `MonotonicClock` epoch change at most once.** After a
   native fault the clock stays on its fallback counter, which may not
   count device sleep. If that matters, use the strict clock, which
   throws instead.
4. **Check Android repository and network security settings.** The
   default Flutter/Gradle setup needs only network access to
   github.com on the first build. Under
   `RepositoriesMode.PREFER_SETTINGS`, declare upstream's Maven
   repository in `settings.gradle.kts` as described above. If your
   app sets its own `android:networkSecurityConfig` under another
   resource name, add `tools:replace="android:networkSecurityConfig"`
   to its `<application>` element.
5. **Fixtures need no change.** Hand-built `NtsTimeSample` values still
   compile; `recvClockGeneration` and `recvClockBackend` default to
   `0` and `null` and now take part in `==` and `hashCode`.
6. **Opting in to the strict clock is optional.** Resolve a context
   with `StrictClockContext.resolve()` after
   `NtsBridge.ensureInitialized()`, call `ntsGetTimeStrict` or
   `NtsClient.getTimeStrict` instead of `ntsGetTime`, and call
   `utcNow()` / `elapsedSinceSync()` on the result as methods, catching
   `StrictClockError`. Recover by resolving a new context; tests use
   `StrictClockContext.resolveForTesting()` against a mock bridge.
   Same-boot transfer (`exportReference` / `bindReference`) refuses on
   every platform in this release, and iOS has no boot identity to
   support it. The README's
   [Strict clock](https://github.com/nick-llewellyn/nts#strict-clock)
   section covers usage, recovery, portability limits and what has
   been verified on each platform.
   ([#375](https://github.com/nick-llewellyn/nts/pull/375))

### Added

- Strict acquisition: `ntsGetTimeStrict` and `NtsClient.getTimeStrict`
  take a `StrictClockContext` and return a `StrictSyncedTime`, and
  `ntsQuery`, `ntsWarmCookies`, `NtsClient.query` and
  `NtsClient.warmCookies` accept an optional `context:`. On the strict
  path every clock decision is made on the caller's context with no
  fallback at any of them. The Rust core binds one strict reader per
  `ntsQuery` / `ntsWarmCookies` call and threads it through the call
  budget, the NTS-KE handshake deadline, the session singleflight,
  idle-TTL, access-time and LRU-prune arithmetic, the replay-guard
  stamp, the UDP deadlines, the wire receipt and the stand-in T1 / T4
  token used when the system clock reads before the Unix epoch
  (previously taken on the legacy best-effort boot clock, which can
  fall back to the process-local `Instant` timeline); a fault at any of
  them fails that call as `NtsError.clockFault` with the matching
  stage instead of substituting a value, and a session entry stamped
  under a retired generation is dropped rather than served
  ([#354](https://github.com/nick-llewellyn/nts/pull/354)). The
  call's `timeout` is now one absolute deadline on that reader,
  anchored at admission and carried unchanged into the session
  checkout, the NTS-KE handshake and the UDP bind; previously each
  layer re-anchored a relative remainder from a fresh reading, so a
  preemption or device suspend between two readings was credited back
  to the budget and the documented single deadline could overshoot. The
  send/recv pair is additionally bracketed by strict readings, and a
  sample whose sleep-aware span exceeds its monotonic round trip by
  more than 50 ms is rejected as `StrictClockSuspendedInFlight`
  (stage `receipt`) — a per-sample verdict the next burst sample
  retries — rather than shipped with an under-measured delay. On the
  Dart side the bridge admission gate meters a strict waiter's queue
  wait on its own context (a spent budget is still
  `timeout(bridgeSaturation)`; a reading that regresses or faults is
  `clockFault(admission)` and never dispatches); `getTimeStrict`
  meters its 8-second budget on the context, re-reads it after every
  `await` so a bridge reset or native generation change that lands
  while the call was parked fails the stale completion, fails at once
  on any native `clockFault` a query returns other than the per-sample
  `suspendedInFlight` verdict — an earlier accepted sample does not
  outrank it, and no later sample is dispatched — and
  attributes each sample by `recvClockGeneration` / `recvClockBackend`
  rather than by numerical plausibility: a sample with no stamp is
  `StrictClockMissingReceipt`, one stamped under another generation
  or backend — including an in-window numeric stamp — is
  `StrictClockForeignReceipt`, and either fails the whole call at
  stage `attribution`, since a later successful read could not
  certify the sample after the fact. The returned `StrictSyncedTime`
  is anchored on a final reading of the context and its `utcNow()` /
  `elapsedSinceSync()` re-read that context, throwing
  `StrictClockInvalidated` once it is invalid; it cannot be
  constructed on a reading whose coordinate the context does not
  share — another bridge incarnation, an incompatible descriptor, or
  a retired generation (a check of the reading's provenance, not of
  which context object took it) — and a fresh context that reads
  successfully certifies nothing acquired under a previous one. The legacy `ntsGetTime` / `NtsSyncedTime` path is unchanged
  and still tolerates an implausible stamp by falling back to a
  Dart-side arrival time; it does not gain strict guarantees.

- A strict, provenance-attributed read of the sleep-aware native clock
  at the FFI layer: `ntsStrictClockRead()` returns an
  `NtsStrictClockReading` (`micros`, `backend`, `generation`) or throws
  an `NtsClockFault` on that call — no `Instant` fallback, no clamping,
  checked native-unit conversion. `ntsClockDescriptor()` reports the
  compile-time `NtsClockBackend` plus coordinate `semanticsVersion` /
  `conversionVersion` (both `1`), and `ntsClockInvalidate()` advances
  the process-wide generation for the bridge lifecycle.
  `ntsStrictClockRead()` throws `unsupported`, `syscallFailed(errno)`,
  `timebaseUnavailable`, `invalidRaw`, `conversionOverflow` or
  `generationChanged`; `ntsClockDescriptor()` throws only
  `unsupported`. `NtsClockFault` also carries a `regression` variant
  that **no export produces**: the read is stateless — one raw sample,
  no memory of the previous one — so it cannot detect a sequential
  regression, and a direct FFI consumer must compare consecutive
  readings itself, as `StrictClockContext` does. The variant exists so
  the mirror of the crate-internal fault type stays total. A
  strict-read fault in the source or the conversion advances the
  generation so contexts bound before it fail closed on their next
  read; `generationChanged` is the exception, reporting an advance
  that already happened — before the read, for a call bound to a
  retired generation, or while the reading was being taken — so the
  reading is refused rather than stamped with the retired value, and
  `ntsClockDescriptor()`'s `unsupported` is a compile-time fact that
  leaves the generation alone. `ntsStrictClockRead()` takes an
  optional `boundGeneration`: a bound call whose generation is no
  longer live is refused before the source is touched, so a caller
  that is already terminal cannot make a faulting source advance the
  generation again under the contexts still bound to it. On the strict
  path a failed Apple timebase probe is no longer cached as permanent.
  The legacy `ntsBoottimeMicros()` returns the same native values
  while the source succeeds and is now documented as best-effort and
  nonportable. After a first fault it now stays on the process-local
  fallback on every platform (previously Apple only; Linux and Android
  re-probed `clock_gettime` and could return to native, while Windows'
  `QueryInterruptTimePrecise` has no failure status and never entered
  fallback), so a `MonotonicClock` changes epoch at most once, at that
  fault, instead of on any later recovery — the jump at the fault
  itself remains, which is the reason no strict path reads it.
  Foundation for the public Dart strict-clock contexts that follow in
  this release.
  ([#353](https://github.com/nick-llewellyn/nts/pull/353))

- `StrictClockContext`, the public strict sleep-aware clock. Where
  `MonotonicClock` is best-effort and carries no provenance,
  `StrictClockContext.resolve()` binds one explicit
  `ClockSourceDescriptor` (`backend`, `semanticsVersion`,
  `conversionVersion`) and one live `generation`. `now()` returns a
  `StrictReading` on that coordinate and `elapsedSince(reading)` a
  `Duration` from it. A source fault, a regression or a lifecycle
  event throws a `StrictClockError` on that call and leaves the
  context permanently invalid — there is no `Stopwatch` or `Instant`
  fallback and no repair short of resolving a new context.
  `elapsedSince` accepts a reading from any context resolved on the
  same bridge incarnation, coordinate and generation; a reading from
  another incarnation (a mock replaced by the native bridge or by a
  fresh mock, even one whose generation and descriptor happen to
  match), coordinate or generation is rejected
  (`StrictClockSourceIncompatible` / `StrictClockDescriptorIncompatible`
  / `StrictClockGenerationIncompatible`) without reading the clock and
  without invalidating the receiving context — a foreign reading is
  the caller's error, not a verdict on either generation.
  `StrictReading` exposes its `provenance` for the same reason. `isValid` and
  `invalidationReason` report only invalidations the context has
  already observed; a reset not yet seen by a read leaves them
  unchanged until the next call fails. `resolve()` fails
  distinctly on an uninitialized bridge (`StrictClockUninitialized`), a
  hand-written mock (`StrictClockMockOnly`; tests use
  `resolveForTesting()`, whose contexts carry `testInjected`
  provenance and can never be labelled native) and an unsupported
  platform (`StrictClockUnsupported`). Native faults map to
  `StrictClockSourceFault(kind, detail, errno)` (`errno` present exactly
  for `SourceFaultKind.syscallFailed`; the public constructor rejects
  any other pairing with `ArgumentError` in every build mode, not
  under `assert`) — including
  `SourceFaultKind.abiMismatch` when the generated decoder rejects
  the loaded library's wire layout, a classification reserved for
  native contexts since no decoder runs behind a test double —
  backwards readings to `StrictClockRegression`, and lifecycle events
  to `StrictClockInvalidated(reason)`. `NtsBridge.dispose()` and
  `debugReset()` now invalidate every context on the isolate, and
  `dispose()` on a native bridge also advances the process-wide
  generation so contexts in other isolates fail closed on their next
  read — and that bump is not best-effort: if the invalidate dispatch
  throws, `dispose()` propagates the error and leaves the entrypoint
  installed rather than tear it down with other isolates still on
  the old generation; a raw `NtsRustLib.dispose()` + `init()` that bypasses
  `NtsBridge` is caught by the context's api-identity check because
  `init()` builds a fresh API object. A raw `dispose()` followed by
  `initMock(api:)` with the *same* object is not detectable — the
  entrypoint exposes no per-installation token — and a context
  resolved before it keeps reading through the reinstalled double;
  use `NtsBridge.dispose()` when a reset should be observed.
  `ClockSourceDescriptor.isCompatibleWith` is semantic compatibility
  only (backend + versions); `generation` equality is a same-process
  lifecycle token and proves nothing across processes. No I/O on the
  read path. ([#353](https://github.com/nick-llewellyn/nts/pull/353))

- The same-boot compatibility boundary, delivered as explicitly
  unavailable. `StrictClockContext.exportReference(time, provider:)`
  turns a `StrictSyncedTime` bound to this context into a
  `SameBootReference` — that instance's reference reading
  (`StrictSyncedTime.referenceMicros`, the wire receipt on an instance
  from `getTimeStrict`, never the anchor or the export instant), the
  context's `ClockSourceDescriptor`, and the `BootScope`
  a `BootScopeProvider` reported — and
  `bindReference(reference, provider:)` on a context in another
  engine or process of the same boot returns a `StrictReading` on the
  receiver's own coordinate and generation that `elapsedSince` can
  age, so a receipt outlives the process that took it without an age
  reset, a re-anchor or any rounding. Neither side's `generation` is
  an input: it is a per-process lifecycle token and equality would
  prove nothing. Both calls check, in order, the context's lifecycle;
  then the one argument check each has — `exportReference` that `time`
  is bound to this context (`ArgumentError` otherwise),
  `bindReference` that the reference's descriptor is compatible
  (`StrictClockDescriptorIncompatible` otherwise — an inexact mapping
  is refused, never converted); then that the provider *instance* is in
  `kApprovedBootScopeProviders` — approval is by instance, never by
  the `providerId` a caller's implementation claims — and, on bind,
  issued the reference's scope — both before the provider is
  consulted; a first
  `provider.current()`, which must be non-null and, on bind, equal to
  the reference's scope; a strict read on the context (a receipt the
  producer's clock has fallen below is a `StrictClockRegression`; a
  reference ahead of the receiver's clock is refused); a second
  `current()` equal to the first; and a final strict read after that
  await. A refusal at any scope step is
  `StrictClockBootScopeUnavailable(reason, providerId)` with a
  `BootScopeUnavailableReason` (`providerNotApproved`,
  `providerMismatch`, `unavailable`, `mismatch`, `changed`,
  `referenceAhead`) and leaves the context valid; a lifecycle or read
  failure is the usual `StrictClockError` and invalidates it.
  `kApprovedBootScopeProviders` ships **empty**: no boot-identity
  source has been evidenced for any supported platform (Android
  `Settings.Global.BOOT_COUNT` is a candidate pending validation; iOS
  exposes no cold-restore identity to apps), so every native context
  refuses with `providerNotApproved` every export and bind that
  reaches the provider step — the two argument checks above still
  refuse their own cases first — and local strict reads are
  unaffected. Approval is a reviewed addition to
  that constant, not a runtime registration; a caller-supplied
  boolean, a stored identifier, an uptime comparison or a hashed
  counter is not accepted as scope. `SameBootReference`'s public
  constructor, which exists so a consumer can rebuild one from
  storage it has authenticated, rejects a `referenceMicros` outside
  the coordinate's `0..=2^63-1` domain with `ArgumentError` in every
  build mode, so a corrupt record cannot be bound as a reading no
  clock could have produced. Tests exercise the path against
  a mock bridge through `kHermeticBootScopeProviderId`, which only a
  `testInjected` context accepts. `StrictSyncedTime`'s constructor
  now takes `reference:` as a `StrictReading` rather than a bare
  `referenceMicros:` integer, so only an attributed receipt can be
  exported. ([#355](https://github.com/nick-llewellyn/nts/pull/355))

- The example app's Client tab gains a clock-mode selector beside the
  trust-mode dropdown. It picks what **Get Time** runs: the legacy
  `NtsClient.getTime`, the strict `NtsClient.getTimeStrict` on a
  resolved `StrictClockContext`, or both against the same server,
  logged side by side. In the strict modes a panel shows the held
  context's provenance, clock source and generation, with actions to
  re-resolve it, invalidate it, and attempt a same-boot export of the
  last strict result. Strict failures are logged as outcomes rather
  than crashing the app. Under the mock bridge the strict modes report
  the clock as unavailable, and the legacy mode is unchanged. Example
  app only; no package API change.
  ([#384](https://github.com/nick-llewellyn/nts/pull/384))

### Fixed

- The build hook returns without building when the invocation does
  not request code assets. It previously read the code config
  unconditionally for the Android NDK floor check and threw, which
  ended `flutter run` sessions once the app had launched.
  ([#375](https://github.com/nick-llewellyn/nts/pull/375))

- The example app's Client tab no longer closes the soft keyboard the
  moment a text field gains focus. On a landscape tablet the keyboard
  shrinks the tab below the height at which it switches to its compact,
  scrollable layout, and that switch rebuilt the server list and the
  panels below it. The focused search field (or the pasted-PEM field in
  Custom trust mode) was disposed, its input connection closed, and the
  keyboard hid; the search field also lost its text while the filter
  stayed applied. Both subtrees now keep their state across the switch.
  ([#376](https://github.com/nick-llewellyn/nts/pull/376))

## 9.4.0

### Security

- `rustls` moves to 0.23.45, clearing RUSTSEC-2026-0285
  (GHSA-2mjx-qc3c-rqvc). Versions `>= 0.23.13, < 0.23.45` accepted a
  TLS 1.3 handshake message sent at the wrong encryption level when it
  followed a key-changing message in the same record — a plaintext
  `EncryptedExtensions` packed in alongside the `ServerHello`, for
  instance. RFC 8446 §5.1 requires handshake messages not to span a key
  change, and requires an `unexpected_message` alert when they do. The
  transcript stays authenticated, so this is not a handshake-forgery or
  message-alteration path; the effect is that a peer could send in
  plaintext handshake messages that should have been encrypted without
  the connection being refused. It matters here because `rustls` is the
  TLS stack that performs the NTS-KE handshake. Lockfile-only — the
  declared `0.23` constraint already admitted the fix, so no manifest or
  source change was needed.
  ([#358](https://github.com/nick-llewellyn/nts/pull/358))

### Internal

- The Dolt bead store now syncs to DoltHub automatically in Auggie
  sessions ([#344](https://github.com/nick-llewellyn/nts/pull/344)).
  Hooks under `.augment/hooks/` run `bd dolt commit` + `bd dolt push`
  after any command the scanner classifies as a bead write, and again
  at session end, under a lock with a pending-marker so concurrent
  invocations and the hook timeout cannot lose a write or double-push;
  `bd prime` is injected at session start. The scanner parses each
  command with `shfmt --to-json` rather than pattern-matching its text.
  A new `auggie-hooks` CI matrix (ubuntu + macOS `/bin/bash` 3.2) runs
  the three test suites behind a separate `auggie_hooks` path filter,
  with an `Auggie hook tests gate` aggregator as the eighth required
  status check. `core.hooksPath` stays `tool/hooks`; the manual
  pull-then-push sequence remains the fallback and the session-close
  verification, since the hook has no `pull` step. Ported verbatim from
  `chronoshield`; no package surface is affected and `.augment/` is
  not in the published tarball.

- CI now smoke-runs the three example CLI scripts under `example/bin/`
  through `dart run` with `--mock`
  ([#337](https://github.com/nick-llewellyn/nts/pull/337)). They had no
  execution coverage: the root `dart analyze .` and `flutter test`
  never reach `example/`, and the example app's own gates run its
  tests, which cover `example/lib/`. `dart` rather than `flutter` is
  the point — these scripts are the package's only non-Flutter
  consumers, so this is the only place a `dart:ui` import leaking back
  into the library surface would fail. `--mock` binds the in-memory
  fake, so no dylib and no network are involved. The step also pins
  `nts_cli`'s no-host exit code at 64 so that invocation cannot become
  a silent success; it does not reach the native-reuse bridge path,
  which needs a real dylib and a failing initialization.


## 9.3.0

### Changed

- The Native Assets build hook now refuses to build for Android
  against an NDK below r28
  ([#335](https://github.com/nick-llewellyn/nts/pull/335)).
  Android 15+ requires 64-bit native
  libraries to be 16 KB page aligned; that alignment comes entirely
  from the NDK clang driver's default `-z max-page-size`, which was
  4 KB through r27 and became 16 KB in r28. `native_toolchain_rust`
  validates only to r27, so an older toolchain previously produced a
  silently 4 KB-aligned `libnts_rust.so` that Google Play rejects.
  The revision checked is the one the Native Assets build resolves
  from the Android SDK, which is not the `ndkVersion` the app's Gradle
  script pins; current setups are unaffected, since every supported
  Flutter installs an r28 NDK. The check fails open when the toolchain
  cannot be identified, so an unrecognised layout does not break the
  build.

- Bump the exact `flutter_rust_bridge` pin from `2.12.0` to `2.13.0` in
  both `pubspec.yaml` and `rust/Cargo.toml`, and regenerate
  `lib/src/ffi/**` and `rust/src/frb_generated.rs` against
  `flutter_rust_bridge_codegen 2.13.0`
  ([#320](https://github.com/nick-llewellyn/nts/issues/320)). Apps on
  `flutter_rust_bridge: ^2.13.0` could not resolve against the old pin.
  The pin stays exact — the Dart codegen output and the Rust runtime
  crate share a wire format whose stability across minors upstream does
  not guarantee, and a mismatch corrupts memory silently rather than
  failing loudly.
- `NtsBridge.dispose()` is now a de-initialization
  ([#321](https://github.com/nick-llewellyn/nts/pull/321)).
  `flutter_rust_bridge` 2.13.0 clears the entrypoint's state before
  disposing it, where 2.12.0 disposed in place and kept it. So
  `NtsBridge.state` reads `NtsBridgeState.uninitialized` after a
  disposal rather than being unchanged. `NtsBridge.dispose()` now drops
  its own initialization
  latch to match: without that, a later
  `NtsBridge.ensureInitialized()` would hand back the latched completed
  future and report success over a bridge holding nothing. Callers that
  dispose and then re-initialize get a genuine second attempt; callers
  that never dispose are unaffected. (The wrapper's early return for an
  uninitialized bridge is unchanged and predates this. Under 2.12.0 it
  shielded callers from the `StateError` the raw `NtsRustLib.dispose()`
  threw in that case; 2.13.0 made that raw call a no-op when nothing is
  installed, so the two now agree.) The dartdoc also now states that
  disposing while an `ensureInitialized()` is in flight is unsupported,
  and names the two windows in which it misbehaves.
- The raw `NtsRustLib.dispose()` is a de-initialization too, and
  `NtsBridge.ensureInitialized()` now recovers from one
  ([#321](https://github.com/nick-llewellyn/nts/pull/321)). The
  entrypoint is exported, so a caller can clear its state without going
  through `NtsBridge.dispose()` — harmless under 2.12.0, where disposal
  kept the state, but under 2.13.0 it strands the wrapper's latch over
  a bridge
  holding nothing. The stale latch is detected and discarded, so the
  next call runs a fresh attempt. Disposal *during* an unawaited
  `ensureInitialized()` remains unsupported, as it is for
  `NtsBridge.dispose()`.

### Internal

- The generated bindings pick up two upstream codegen changes
  ([#321](https://github.com/nick-llewellyn/nts/pull/321)), both
  cosmetic: the `Result::<_, ()>::Ok(...)` construction is now written
  `Ok::<_, ()>(...)` with the return qualified as
  `std::result::Result::Ok`, and `frb_generated.rs` carries a new
  `mismatched_lifetime_syntaxes` allow. `rustContentHash` is unchanged
  as well, but that is not evidence of wire-format stability: codegen
  derives it from the sorted bridged function names and nothing else,
  so it guards against a Dart/Rust function-set mismatch rather than
  against a signature, codec, or runtime-behaviour change.
- `native_toolchain_rust` stays at `^1.0.4`
  ([#321](https://github.com/nick-llewellyn/nts/pull/321)). From 1.0.5
  onward it requires `hooks ^2.1.0`, which pulls `record_use ^1.0.0`
  and therefore `meta ^1.19.0`. Flutter pinned `meta` exactly through
  the 3.44 line — 3.38.0, the oldest release this package supports, at
  1.17.0, and 3.44.6 at 1.18.0 — so on any of those the bump makes
  version solving fail outright. Current stable 3.47.1 relaxed the pin
  to `^1.18.3`, which does admit 1.19.0, and the bump resolves there;
  the constraint stays because the `flutter: '>=3.38.0'` floor keeps
  the exactly-pinned releases in scope. Revisit once that floor moves
  past 3.44. The pubspec records the constraint inline.
- `code_assets: ^1.2.1` is now a direct dependency
  ([#335](https://github.com/nick-llewellyn/nts/pull/335)). It was
  already in the graph transitively via `hooks` and
  `native_toolchain_rust`, but `hook/build.dart` reads
  `CodeConfig.targetOS` and `CodeConfig.cCompiler` from it for the
  Android NDK floor check and neither of those packages re-exports it.
  No new package enters a consumer's dependency graph.
- `rust/fuzz/Cargo.lock` moved to 2.13.0 alongside the main workspace
  lock ([#321](https://github.com/nick-llewellyn/nts/pull/321)). The
  fuzz workspace is standalone and depends on `nts_rust` by path, so
  the new exact constraint would have failed the nightly
  `--locked` fuzz build against the stale 2.12.0 resolution.
- Two CI gates needed adjusting for the bump
  ([#321](https://github.com/nick-llewellyn/nts/pull/321)). The
  `rust-bridge-sync` codegen install now passes `--force`: its cache
  key is version-scoped, but `Swatinem/rust-cache` restores
  `~/.cargo/bin`
  wholesale and can put the previous pin's binary back first, so cargo
  refused with "binary already exists in destination" on the first run
  after a bump. And `dependency-review` gained a
  `pkg:pub/flutter_rust_bridge` carve-out — the motivation is not a
  licence exception, since the package is MIT and already allowed, but
  pub.dev publishes the field as the lowercase non-SPDX string `mit`,
  which the action cannot validate and so fails closed on.
  `allow-dependencies-licenses` is package-scoped, though, so the entry
  drops FRB from licence evaluation entirely and any licence a future
  release declares would pass unexamined; the workflow comment records
  that blind spot and requires a manual re-check on each pin bump. The
  duplicate-casing entries in that list also went away: purl matching
  became case-insensitive in v4.9.0, which the pinned v5.0.0 includes.
- `DEVELOPMENT.md`'s CI job inventory said `ci.yml` defines eight jobs
  when it defines eleven
  ([#321](https://github.com/nick-llewellyn/nts/pull/321)), and the
  table below it had no rows for `doc-snippets` or `cargo-deny`. Count
  corrected, both rows written, and the doc-only skip list in the
  lead-in prose extended to
  `cargo-deny` and `android-kgp-gate`.
- Add two rules to the versioning policy in `AGENTS.md`
  ([#323](https://github.com/nick-llewellyn/nts/pull/323)). A runtime
  behaviour change to a public Dart API — existing callers still
  compile and still resolve, but observe a different return value,
  post-condition, error, or lifecycle outcome — now requires a major
  bump, and neither "an upstream dependency forced it" nor a narrow
  affected surface is an exemption. Shipping one as a minor is still
  permitted but becomes an explicit deviation: reasoned in the release
  PR, described by blast radius in the changelog, and recorded in an
  issue. A tightened dependency constraint that only breaks resolution
  is excluded — it fails at solve time before any code runs. This
  release's `dispose()` change is named in the policy as the founding
  case for the deviation, since cutting `10.0.0` here would strand
  every consumer on a `^9` constraint behind the resolution bug this
  release exists to fix. The reviewer-facing mirrors in
  `.github/copilot-instructions.md` and
  `.github/skills/code-review/architecture.md` carry the check too, so
  it applies on release PRs rather than living only in the policy
  document.
- Bump the pinned Rust toolchain in `rust/rust-toolchain.toml` from
  `1.97.1` to `1.98.0` (released 2026-08-20)
  ([#324](https://github.com/nick-llewellyn/nts/pull/324)). The FRB
  bindings are in sync under the new pin with no regeneration needed,
  and the MSRV in `rust/Cargo.toml` is unchanged.
  `clippy::from_iter_instead_of_collect`
  was dropped from the lint table in `rust/Cargo.toml` — 1.98.0 removes
  the lint upstream, and leaving the key emits a
  `renamed_and_removed_lints` warning that `-D warnings` promotes to a
  hard error. Allowing that lint instead would silence the same
  diagnostic for every future rename, so the stale key was removed
  rather than muted. Nothing replaces it — the retained
  `format_collect` flags
  `map(format!(..)).collect::<String>()`, not the explicit
  `FromIterator::from_iter(..)` calls the removed lint checked. The
  crate has no such call sites, so the removal costs no coverage here.
- Cap the example app's `share_plus` constraint at `>=13.1.0 <13.2.0`
  ([#327](https://github.com/nick-llewellyn/nts/pull/327)).
  From `13.2.0` the plugin's Android build script configures
  `KotlinAndroidProjectExtension` unconditionally and skips applying the
  Kotlin Gradle Plugin whenever AGP is 9 or newer, so it depends on
  Flutter's Built-in Kotlin to register that extension. The example pins
  AGP `9.2.1`, and Built-in Kotlin only arrived in Flutter `3.44`, but
  `share_plus` still declares `flutter: '>=3.38.1'` — so pub resolves it
  on the example's `3.38.x` floor and Gradle then fails to configure
  with `Extension of type 'KotlinAndroidProjectExtension' does not
  exist`. CI never saw it: the `3.38.10` matrix leg runs only `pub get`,
  `analyze`, and `test`, and `android-kgp-gate` configures the `:nts`
  module standalone without a Flutter SDK. The cost of the cap is that
  the Built-in Kotlin deprecation warning returns for `share_plus` on
  current stable; keeping the floor buildable takes priority, and the
  cap lifts once the floor reaches `3.44` — or sooner, if `share_plus`
  corrects its declared `environment.flutter` so the incompatibility
  becomes solver-visible rather than a Gradle-time failure.
  `shared_preferences_android` needed no cap — it raised its own floor
  to `3.44` in `2.4.24`, so pub correctly holds it at `2.4.23` on the
  old SDK and takes `2.4.27` on stable, which clears its half of the
  warning. Example app only; no package API change.
- Accept the Flutter 3.47 analyzer migration in `analysis_options.yaml`
  and `example/analysis_options.yaml`
  ([#328](https://github.com/nick-llewellyn/nts/pull/328)). Flutter
  3.47's `pub get` inserts an `analyzer.exclude` block covering `build/`
  and every platform directory, and re-applies it unconditionally on
  every run — declining it leaves a permanently dirty working tree for
  anyone who runs `pub get` before `analyze`. Once accepted it is
  idempotent. No `.dart` files live under any excluded path in either
  package, so the analyzed file set is unchanged and both packages still
  report no issues. The generated blocks are repositioned so they do not
  split the `include:` comment from `include:` in the example, or sit
  directly beneath the root file's note about what is deliberately *not*
  excluded.
- Accept the Flutter 3.47 Xcode project regeneration in the example app
  ([#329](https://github.com/nick-llewellyn/nts/pull/329)). Building
  the example on a physical iOS device or on macOS under 3.47.1 raises
  `IPHONEOS_DEPLOYMENT_TARGET` from 14.0 to 15.0 and
  `MACOSX_DEPLOYMENT_TARGET` from 10.15 to 12.0 across all three build
  configurations, and adds the standard `Pods/Pods.xcodeproj` reference
  to the iOS workspace. The new floors are Flutter 3.47's own minimums,
  so declining them leaves the tree dirty after every Apple-platform
  build, and the generated (gitignored) `example/macos/Podfile` already
  carried the 12.0 floor, so the `.pbxproj` files were the stale side of
  the inconsistency. Example-only: the package ships no podspec — Apple
  support goes through Native Assets — so nothing in the published
  package declares or inherits these floors.
- Declare `lib.name` explicitly in `rust/Cargo.toml`
  ([#330](https://github.com/nick-llewellyn/nts/pull/330)).
  `native_toolchain_rust` 1.0.6 reads `lib.name` from the manifest and,
  when it is absent, logs the failed lookup at SEVERE with a full stack
  trace before falling back to `package.name`; the fallback itself logs
  at FINE and is invisible, so every native-assets build printed one
  `type 'Null' is not a subtype of type 'String'` trace per target
  triple — six on an Android build — for a non-event. Cargo already
  defaulted the library name to `package.name`, so the declared value is
  identical and the emitted artefacts are unchanged: verified by
  rebuilding the example with the hook cache cleared, which emits the
  same `libnts_rust.so` for all three Android ABIs and the same
  `nts_rust.framework` on macOS.
- Raise the example app's Kotlin Gradle Plugin floor from 2.2.20 to
  2.3.20 ([#331](https://github.com/nick-llewellyn/nts/pull/331)).
  Flutter's `DependencyVersionChecker` pins `errorKGPVersion` at 2.2.20
  and `warnKGPVersion` at 2.3.20, so the example sat exactly on the
  error floor and every Android build printed "Flutter support for your
  project's Kotlin version (2.2.20) will soon be dropped". 2.3.20 clears
  the warning and stays within Flutter's documented compatibility range
  for AGP 9.2.1. Example-only: the published package pins no KGP
  version — `android/build.gradle.kts` resolves whatever the host app
  puts on the classpath. `tool/test_android_kgp_gate.sh` reads the
  version off `example/android/settings.gradle.kts`, so the CI gate
  matrix follows without a second edit; all eight assertions still pass.
- Move release notes for `5.2.4` and earlier into
  `CHANGELOG_ARCHIVE.md`, leaving `6.0.0` onwards in `CHANGELOG.md`
  ([#333](https://github.com/nick-llewellyn/nts/pull/333)).
  The published changelog had grown back to 212 KB — pub.dev renders
  the whole of it on the package page, and it was again the largest
  file in the tarball. The cut halves it to 108 KB. This is the second
  pass of the same exercise the `9.0.0` release performed at the
  `1.4.0` boundary; the archive is tracked in git and excluded from
  the tarball via `.pubignore`, so nothing is deleted — the entries
  only move. `6.0.0` is the boundary because it is the oldest release
  whose breaking change (the removal of the pre-3.0 `NtsError` typedef
  aliases) a consumer on a supported constraint could still be
  migrating past. The preambles in both files, the README's
  "Upgrading" section, and the `.pubignore` rationale comment record
  the new cutoff, and both files stay covered by the doc-snippet
  validator on the same terms as before.

### Documentation

- Add a "Version compatibility" section to `README.md`
  ([#326](https://github.com/nick-llewellyn/nts/pull/326)) recording
  why the `flutter_rust_bridge` dependency is an exact pin — the
  generated Dart and the Rust runtime crate share a wire format that
  upstream
  does not guarantee across minors, and a mismatch corrupts memory
  silently rather than failing loudly — plus the version mapping
  (`nts` 9.3.x requires `2.13.0`; 9.2.x and earlier require `2.12.0`)
  and the guidance to match the constraint rather than reach for
  `dependency_overrides`.

## 9.2.1

### Fixed

- The plugin's Android module gated application of the standalone
  Kotlin Gradle Plugin on `android.builtInKotlin` alone, which is not a
  free variable once `android.newDsl=true`
  ([#316](https://github.com/nick-llewellyn/nts/issues/316), follow-up
  to [#313](https://github.com/nick-llewellyn/nts/issues/313)). Under
  the new DSL, AGP does not register the legacy
  `com.android.build.gradle.BaseExtension`, and KGP casts the `android`
  extension to exactly that type as it applies itself — so a host with
  `android.newDsl=true` and `android.builtInKotlin=false` got a
  `ClassCastException` pointing at this package's build script. AGP only
  warns about that combination, so the cast failure was the first hard
  signal. `android.newDsl` is now read alongside
  `android.builtInKotlin`, and the unsupported pairing is rejected up
  front with a message naming both properties and the fix. The example
  app's `android/app/build.gradle.kts` carries the same gate.

### Internal

- `tool/test_android_kgp_gate.sh` configures the plugin's Android module
  standalone — no app project, no Flutter Gradle Plugin — across the
  `android.newDsl` / `android.builtInKotlin` matrix, asserting both the
  configuration outcome and whether the standalone Kotlin plugin ended
  up applied. The example app cannot cover the `newDsl=true` legs: its
  `:app` project fails to configure under the new DSL because the
  Flutter Gradle Plugin resolves the legacy `BaseExtension` with a
  non-null assertion (flutter/flutter#180137), so isolating the module
  is what makes those legs testable ahead of that upstream work. Wired
  into CI as the `android-kgp-gate` job behind a new `android` path
  filter (`android/**`, `example/android/**`, and the harness itself).

## 9.2.0

### Added

- `NtsBridge` (`lib/src/api/bridge.dart`, exported from
  `lib/nts.dart`) — a safe, idempotent lifecycle wrapper over the
  FRB-generated entrypoint, and the recommended bootstrap from now on:
  - `NtsBridge.ensureInitialized({externalLibrary, handler,
    forceSameCodegenVersion})` initialises the bridge if it is not
    already initialised and completes once it is. Safe to call
    repeatedly and from more than one code path, which
    `NtsRustLib.init()` is not — that throws a `StateError` on every
    call after the first, and there is no de-init. It is also safe
    *concurrently*: FRB's `initImpl` assigns its state only after
    awaiting the external library load, so the guard a consumer would
    otherwise write by hand (`if (!initialized) await init()`) races —
    two callers both observe `false`, both enter, and the second
    throws. `NtsBridge` latches on the in-flight future instead. An
    initialisation performed directly (including
    `NtsRustLib.initMock()`) is recognised rather than fought.
    Arguments configure the attempt a call actually starts; a call that
    joins a latched attempt, or finds the bridge already initialised,
    ignores them.
  - `NtsBridge.state` reports `NtsBridgeState.uninitialized`, `.mock`,
    or `.native`. This is the discrimination consumers previously had
    to reach into FRB's `@internal` `instance` / `api` members to
    obtain — `MonotonicClock` and the example CLI loader both did, each
    with an `invalid_use_of_internal_member` ignore, and both now
    switch on the enum instead. The mock/native split is structural, on
    `api is BaseApiImpl`, not on the initialisation route: a
    hand-written double reads as `.mock` however it was installed, and
    the generated implementation reads as `.native` even when supplied
    to `initMock()`.
  - Public member dartdocs that stated the initialisation requirement
    as `NtsRustLib.init()` now name `NtsBridge.ensureInitialized()`
    (`NtsClient` and its synchronous members, `ntsDnsPoolStats`,
    `ntsTrustStats`, the `TrustMode` example). `NtsRustLib.init()` is
    still exported and still described where the underlying step is the
    point.
  - `NtsBridge.dispose()` releases the bridge's Dart-side resources, or
    does nothing when it was never initialised. `NtsRustLib.dispose()`
    throws in that case. Disposal is not de-initialisation: `state` is
    unchanged afterwards.
  - A failed `ensureInitialized` attempt retains its latch — replaying
    the error to every later caller — only when the attempt itself took
    ownership of the entrypoint, which it can only ever do by
    installing the generated API. A `.mock` observed after the failure
    can only have come from an independent `NtsRustLib.initMock()`,
    which is an initialisation that *succeeded*; the latch is dropped
    in that case so a later caller completes over the usable mock
    instead of failing on a stale native-load error.
  - `ensureInitialized`'s dartdoc states that driving the raw
    entrypoint *concurrently* with it is unsupported in either
    direction, and why neither case is detectable. A concurrent
    `NtsRustLib.init()`: FRB installs the entrypoint state before
    awaiting its Rust initializers, so the wrapper can see `.native`
    and complete while the direct call is still running, and a failure
    it then suffers is invisible; FRB exposes no way to await someone
    else's attempt. A concurrent `NtsRustLib.initMock()` supplying the
    *generated* implementation: that also reads as `.native`, hence is
    indistinguishable from state the wrapper installed itself, so a
    failure of the wrapper's own attempt would be replayed over a
    bridge that is in fact usable. (A hand-written double is not
    affected — it reads `.mock`, which is attributable to someone
    else.) The dartdoc also records the one case a *completed* direct
    call leaves behind: an `init()` that threw from its Rust
    initializers leaves the entrypoint installed and permanently
    unusable, and `ensureInitialized` reports success over it, because
    FRB records nothing about the failure and the attempt was never
    latched. That error is the direct caller's to keep.
  - The live suite (`test/live/nts_live_test.dart`) bootstraps through
    `ensureInitialized()` rather than `NtsRustLib.init()`, and asserts a
    repeat call completes with `state == .native`. That covers the
    fresh-success branch, which no mock-only test can reach: it needs a
    real library whose Rust initializers actually run. The mock-only
    suite covers the already-installed and failed-load branches.
- `CONTRIBUTING.md` — the GitHub-surfaced entry point for third-party
  contributors. Covers prerequisites, the one-time
  `git config core.hooksPath tool/hooks` opt-in, the branch and pull
  request loop, the quality gates, the code conventions, and the
  changelog and release-only versioning policy. It also states
  explicitly that the maintainer's issue-tracking services (Beads,
  Dolt, Linear) are not contributor prerequisites: `.beads/` is inert
  without `bd` installed, and no hook or CI job invokes any of the
  three. SonarCloud does run as a CI step, but it skips itself when
  `SONAR_TOKEN` is absent, as it always is on fork pull requests, and
  it is not a required check. `DEVELOPMENT.md` remains authoritative
  for the toolchain and CI detail.

### Changed

- **Behavioural: `offsetMicros` and `peerDelayMicros` read lower than
  on 9.1 for the same exchange.** T1, the RFC 5905 client transmit
  timestamp, is now stamped immediately before the C2S AEAD seal that
  builds the request packet, after the UDP socket is bound and
  connected. It previously preceded both the packet build and the
  bind, while `roundTripMicros` was anchored at the `send` that
  follows the bind, so the two intervals had different start points:
  the peer delay δ = (T4−T1)−(T3−T2) carried the bind and the
  NTPv4-host DNS lookup that the round trip excluded, and θ carried
  half of that interval as apparent offset. Measured against the
  bundled server catalog, δ ran 1–9% *above* `roundTripMicros` on
  every healthy sample — enough that the `(0, roundTripMicros]`
  selection window `ntsGetTime` applies rejected δ in practice and the
  `roundTripMicros` fallback was the branch always taken. δ and the
  round trip now share an anchor, separated only by the request build
  and seal and the
  socket write-timeout re-arm that bounds the send against the call's
  remaining budget — the build and seal memcpy-scale over a packet of a
  few hundred bytes, the re-arm a single
  non-blocking syscall, neither waiting on I/O; the window admits δ on
  healthy samples under ordinary scheduling. It is not reserved solely for implausible exchanges: the
  worker can still be preempted between T1 and the send, so a loaded
  host can select the fallback on a healthy sample. That selection
  excludes a real bias rather than discarding a clean measurement —
  any interval `p` between T1 and the send adds `p` to δ and `p/2` to
  `offsetMicros`, the same arithmetic that made the pre-9.2 ordering a
  bias, and the fallback keeps the `p` out of the delay the
  compensation halves. It does not undo the `p/2` in θ. Callers
  that recorded absolute `offsetMicros` or `peerDelayMicros` values
  from 9.1 or earlier should expect a small downward shift, and any
  consumer that widened its own δ upper bound to accommodate the setup
  interval — as the example health prober did — can tighten it to an
  allowance measured on its own targets. `ntsGetTime`'s synchronized
  UTC is unaffected in direction: it compensates by half the selected
  delay either way, but now selects the tighter of the two estimates.
- The example health prober's per-sample θ gate
  (`example/lib/src/health/probe.dart`) tightened accordingly: the
  allowance over `roundTripMicros` is now a flat 5 ms ceiling covering
  the whole pre-send interval — building and sealing the request packet,
  and the socket
  write-timeout re-arm, neither of which blocks on I/O. It previously
  added the sample's own
  `phaseTimings.dnsMicros`, gated on an inference about whether the
  query had re-handshaked (since that field sums both lookups a query
  can make and only the NTPv4-host one fell inside the pre-send
  interval). No lookup falls between T1 and the send now, so both the
  DNS term and the inference are gone.

### Fixed

- Android hosts on AGP 9 / Kotlin 2.2+ toolchains failed to compile
  `android/build.gradle.kts` (the plugin's Android module) with a
  script-compilation error rather than a warning
  ([#313](https://github.com/nick-llewellyn/nts/issues/313)). Three
  deprecations landed as hard errors: the classic `android { ... }`
  extension-function accessor is deprecated once
  `android.newDsl=true`, the AGP 9 default; `kotlinOptions { jvmTarget
  = ... }` had its deprecation level raised to `ERROR` in Kotlin
  2.2.0; and `AndroidSourceDirectorySet.srcDirs(...)` is deprecated in
  favor of the `directories` mutable set. The module now applies
  `org.jetbrains.kotlin.android` only when built-in Kotlin is not in
  effect. Gating on the resolved AGP major version alone is not
  sufficient, since AGP 9 still supports `android.builtInKotlin=false`
  (and this package's Flutter 3.38 floor has no fallback that applies
  KGP on that compatibility path), so the effective
  `android.builtInKotlin` Gradle property is checked too. The module
  also configures the `android` extension via
  `configure<LibraryExtension> { ... }`, moves `jvmTarget` to
  `kotlin.compilerOptions` behind a
  `plugins.withId("org.jetbrains.kotlin.android")` guard, and adds to
  `java.directories` instead of calling `srcDirs(...)`. Verified
  against both AGP 8.11.1 (the example app's previous pin, unaffected)
  and AGP 9.2.1 with `android.builtInKotlin=false` (Flutter 3.44's
  current forced default). The `android.newDsl=true` /
  `android.builtInKotlin=true` combination was verified for the plugin's
  Android module in isolation, not end to end through an app build: no
  Flutter app can configure under `android.newDsl=true` today, because
  the Flutter Gradle Plugin itself resolves the legacy `BaseExtension`
  with a non-null assertion (flutter/flutter#180137). The example app's own
  `android/app/build.gradle.kts` follows the same pattern, and its AGP
  pin moved to 9.2.1 with the Gradle wrapper on 9.7.1.
- The UDP socket's write timeout is now re-armed against the call-wide
  deadline immediately before the `send`, matching the re-arm the
  `recv` already had. The bind-time value is anchored at bind
  completion, and the T1 stamp and the C2S seal now sit between that
  anchor and the `send`; the seal does no I/O, but the worker can be
  preempted across it, so the bind-time value was stale by an
  unbounded amount. A blocking `send` could therefore run for the full
  bind-time budget on top of the time already spent, overshooting the
  single wall-clock budget `timeout` documents. An already-lapsed
  budget now fails with `NtsError.timeout(TimeoutPhase.ntp)` instead of
  putting a packet on the wire the caller has stopped waiting for.
- The AES-SIV-CMAC paths (AEAD IDs 15 and 17) migrated to the
  `aes-siv` 0.8 API, completing the move of both SIV families onto the
  RustCrypto `hybrid-array` traits line. The crate dropped its
  `aead::generic_array` re-export, so `SivKey::cipher` and
  `SivKey512::cipher` construct the key array via the infallible
  `&[u8; N]` conversion instead of `GenericArray::from_slice`, and the
  `aes_gcm_siv::KeyInit` import is no longer needed now that
  `aes_siv::KeyInit` is the same trait. The dependency also gains an
  explicit `zeroize` feature: 0.7 wiped `Siv::encryption_key` in
  `Drop` unconditionally, 0.8 gates that wipe behind an optional
  dependency absent from `default`, so a `default-features = false`
  build that carried the old feature list forward would have dropped
  the wipe of the key copy each `cipher()` call makes — silently, with
  nothing failing to flag it. A new compile-time assertion pins
  `Aes128Siv` and `Aes256Siv` as `ZeroizeOnDrop` so removing the
  feature again fails to build. With that in place there is no
  behavioural change: key handling, the zeroization derives, and the
  wire format are untouched. With `aes-siv` off the old line, the
  `multiple-versions` gate in `cargo deny` sheds six version-pinned skips
  (`aead`, `aes`, `cipher`, `cpufeatures`, `ctr`, `inout`); the
  remaining duplicates — `block-buffer`, `crypto-common`, and now
  `digest` — are held by `flutter_rust_bridge_macros -> md-5 ->
  digest 0.10` and expire when that chain moves.
- The documentation no longer claims that bridge initialisation is a
  no-op after the first call. `NtsRustLib.init()` throws a `StateError`
  instead, so the claim was wrong everywhere it appeared, and the
  README went further and drew an operational conclusion from it
  ("safe to call from a shared bootstrap path") that described
  precisely the usage that throws. The library dartdoc in
  `lib/nts.dart`, the README's two-layer initialisation section, quick
  start, platform support, non-Flutter loader guidance and API summary,
  `example/main.dart`, `example/example.md`, and `ARCHITECTURE.md` now
  document `NtsBridge.ensureInitialized()` as the bootstrap and
  describe `NtsRustLib.init()` accurately as the single-shot raw
  entrypoint. The `NtsSyncedTime` class and constructor dartdoc in
  `lib/src/api/models.dart` state their initialisation prerequisite the
  same way, keeping `NtsRustLib.initMock()` as the test alternative.
  (The `no-op` wording in
  `android/.../PlatformInit.kt` is correct and unchanged — that
  bootstrap really is idempotent.)
- The README's non-Flutter loader guidance no longer describes a later
  `ensureInitialized()` call passing a different library as a "no-op",
  and both it and the `ensureInitialized` dartdoc now warn that
  *ignored* is not *unloaded*. `ExternalLibrary.open` maps the library
  synchronously inside its own constructor, so the argument's load-time
  initializers have already run by the time `ensureInitialized` is
  entered and can decide to discard it. The library-hijack surface the
  section exists to describe is closed by nominating one call site as
  the initialization owner and constructing the library only there, not
  by a later call being ignored, and the guidance says so. It also says
  what `NtsBridge.state` is not: a way to tell whether a call will be
  the one that initializes. The getter rules out a *completed*
  initialization only — a latched attempt still awaiting its library
  load has installed no entrypoint state, so `state` reads
  `uninitialized` for that whole window.
- The CI matrix's old-SDK leg is no longer documented as exercising the
  declared SDK floor. It runs Flutter 3.38.10, which is ten patches
  above the `flutter: '>=3.38.0'` constraint and is not the oldest
  release satisfying it — earlier 3.38.x patches do not build native
  dependencies through the Native Assets build hook reliably, so a leg
  pinned to the literal floor would fail for reasons unrelated to this
  package's sources. The pin is deliberate and unchanged; what moved is
  the claim attached to it in `ci.yml`, `pubspec.yaml`,
  `DEVELOPMENT.md` (both the bullet and the workflow table), and the
  pull request template, all of which described 3.38.10 as the declared
  floor. The declared floor is a dependency-resolution bound, not a
  build-verified one, and the comments now say which is which.
- The pull request template no longer asks every contributor to bump
  `pubspec.yaml` `version:` following semver. That instruction
  contradicted the release-only bumping policy, under which version
  fields move only in a dedicated release commit. The checklist item
  now asks for the field to be left untouched, with an explicit
  carve-out so a release PR can tick the same box truthfully.
- The pull request template illustrates the issue-reference
  convention with a placeholder (`NTS-<num>`) rather than a real,
  long-closed issue identifier, so the example cannot be pasted
  through into a pull request that has nothing to do with it.
- The example CLI loader rejects a bridge of the wrong kind in both
  directions rather than only one. `mockBridgeDisposition` becomes
  `bridgeDisposition(state, useMock:)`, and a native run that finds an
  installed mock now exits with the same diagnostic shape as a `--mock`
  run that finds an installed native bridge. Previously that direction
  fell through to `NtsBridge.ensureInitialized()`, which completes for
  any installed state, so the run reported success and then dispatched
  every call to `MockNtsApi`. Example app only; no package API change.
- The example app's GUI bootstrap installs its fallback mock only when
  the failed `ensureInitialized()` left the bridge uninitialized. A
  Rust-initializer failure leaves it `native` but half-built, and the
  unconditional `initMock` threw a second `StateError` over the top of
  the real error, so the banner never rendered. Example app only; no
  package API change.
- That other arm now aborts to a `Bridge unavailable` screen rather
  than proceeding into the normal UI. No mock can stand in for a
  half-built entrypoint, so bootstrap carries a `bridgeUsable` flag and
  `main()` short-circuits on it: no `AppState`, no `NtsController`, and
  so no `NtsClient` minted over a bridge every call would throw
  through. Previously the arm fell through, and the UI then misreported
  itself — the corner banner reads `mock fallback` off any non-null
  load error, and `AppState.bridgeLoadError` was documented as implying
  one had been installed. `AppState` gains a `mockFallback` flag that
  says whether it actually was, the corner banner is driven off that
  rather than off the error, and `bridgeLoadError` is described as what
  it is: a bootstrap diagnostic that a catalog failure also populates.
  A `shell diagnostics` group covers the resulting three-way split
  through the public `NtsExampleApp`: no diagnostic renders neither
  banner, a diagnostic without a fallback renders the error banner
  alone, and a fallback renders both. The middle case is the one the
  old condition got wrong, and it fails against it. The dead-end screen
  is public as `BridgeUnavailableApp` so a fourth case can pump it
  directly; `main()`'s branch into it cannot be driven from a test,
  since reaching it needs a real half-built entrypoint. Example app
  only; no package API change.
- That arm now returns from bootstrap immediately, via a
  `_Boot.bridgeUnavailable` variant, instead of setting a flag and
  falling through the remaining steps. Loading the server catalog and
  hydrating `SharedPreferences` for a UI that will never be built was
  wasted at best, and at worst lost the bridge error: the catalog arm
  prefixes rather than replaces, but an uncaught `FavoritesStore.load()`
  failure propagated out of bootstrap and `BridgeUnavailableApp` never
  rendered. `_Boot.favorites` is now nullable, non-null exactly when
  `bridgeUsable` is true. Example app only; no package API change.
- The example CLI loader awaits `NtsBridge.ensureInitialized()` on the
  native *reuse* arm rather than returning immediately. A retained
  initialisation failure lives on the wrapper's latch, so returning
  there converted an installed-but-half-built bridge into apparent
  success; awaiting it surfaces the original error and exits 70 like
  every other load failure. Mock reuse still returns directly — a mock
  is usable the moment `initMock()` returns, and routing it through the
  wrapper would latch a completed future over state the wrapper never
  installed. Example app only; no package API change.
- The example app moves from `file_picker` `^12.0.0-beta.7` to the
  `^12.0.0` stable release. `FilePicker.pickFiles()` now returns
  `List<PlatformFile>` rather than a nullable result object, so
  `CustomRootsPanel._pickFile` calls the single-file
  `FilePicker.pickFile()` instead, which returns `PlatformFile?` and
  matches what the panel wants. The macOS generated plugin registrant
  follows the plugin's split into federated packages
  (`file_picker` → `file_picker_darwin`). Example app only; no package
  API change.
- `AGENTS.md` and `CLAUDE.md` now say which of their sections are
  maintainer workflow. Both open with a short note on who the file is
  for, and every section covering the maintainer's issue tracking
  (Beads, DoltHub, Linear, the assignee convention) carries a
  `Maintainer-only` marker naming the tooling it presumes. The
  contributor-relevant material — pull request workflow, branch
  protection, shell conventions, the doc-snippet validator, versioning,
  and the zeroization policy — is deliberately unmarked.


## 9.1.0

### Added

- Copilot code review now follows a review protocol tracked in the
  repository. A `code-review` agent skill
  (`.github/skills/code-review/`) carries the protocol, the
  architecture-specific checks, and a mandatory summary-comment
  format; `.github/copilot-instructions.md` holds the repository-wide
  guidance, and `.github/instructions/` adds path-specific guidance for
  `**/*.dart` and `rust/**/*.rs`. MCP server availability is a
  repository-settings concern rather than a tracked file, and is
  documented in `DEVELOPMENT.md`.

  The checks are grounded in the surfaces where this repository's
  defects actually appear: generated-binding drift across the FRB
  boundary, hand-maintained lists mirroring the sealed `NtsError`
  hierarchy that the analyzer cannot see, the two distinct
  `TrustMode` fallback paths in `ke.rs` and `hybrid_verifier.rs`, the
  zeroization rules, and release-only version bumping. The protocol
  also instructs the reviewer to report every finding rather than
  suppressing low-confidence ones — on PR #292 four suppressed
  comments were all valid and two were substantive. Repository
  tooling only; no package or example change. (NTS-149)

- The example CLI (`example/bin/nts_cli.dart`) can now select a
  trust-anchor policy and assert the backend the call resolved.
  `--trust-mode` takes `platform-with-fallback`
  (default), `platform-only`, `bundled-only`, or `custom`;
  `--custom-roots <path>` supplies the PEM bundle or DER certificate
  the `custom` mode requires; `--require-trust-backend` asserts that
  every call resolved a named `TrustBackend`, reporting
  `TrustBackendMismatch` instead of success when it did not and
  counting that as a failure for `--exit-on-error`. The assertion
  reads the attribution off failures too, so a mismatch replaces
  either a success or an attributed failure: a call that resolved the
  wrong anchor set and only then lost the NTP leg reports the mismatch
  rather than the timeout it surfaced as.

  This is a backend-*resolution* assertion, not evidence that a chain
  was verified. Rust attaches the initial backend once
  `build_tls_config` returns, which is before any DNS, connect, or TLS
  I/O, so a DNS or connect failure on an attributed variant carries
  one too and an unreachable host can be reported as mismatching. That
  is the intended scope — the policy under test is which anchor set
  the call was configured to trust. The one value not fixed at
  config-build time is Android's `platformWithHybridFallback`, which
  replaces the initial `platform` only after the webpki-roots fallback
  verifier accepted a chain during TLS verification, so that
  attribution does evidence a verified chain. Four variants
  (`invalidSpec`, `trustBackendUnavailable`, `internal`,
  `abiMismatch`) have no attribution field, so they keep their own
  error type even when raised downstream of config-build.

  Previously every run went through the top-level `ntsQuery` /
  `ntsWarmCookies` and therefore the process-wide default client, whose
  mode is fixed at `TrustMode.platformWithFallback` — the most
  permissive policy the package offers — so the tool could neither
  probe under a stricter policy nor detect a silent `webpki-roots`
  fallback. A non-default mode now mints one call-scoped `NtsClient`
  for the batch and disposes it after the fan-out; the default path is
  unchanged and constructs no client. Under `--json`, `trust_mode` and
  `required_trust_backend` are emitted only when their flag was passed,
  so a flagless run's records are unchanged. Example app only; no
  package API change. (NTS-146)

- The two catalog tools (`example/bin/nts_health.dart`,
  `example/bin/nts_manifest.dart`) accept the same `--trust-mode`,
  `--custom-roots`, and `--require-trust-backend` flags, so a whole
  server list can be vetted under a stricter trust policy rather than
  only the hostnames passed to `nts_cli`. The flags live on the shared
  `addCommonProbeOptions` block, so both tools gain them together.

  A non-default policy mints one call-scoped `NtsClient` for the whole
  catalog and disposes it after the probe wave; the default path
  constructs no client and keeps routing through the top-level
  functions, so a flagless run is unchanged. `--require-trust-backend`
  is asserted on the NTS-KE warm *and* on every sample's own
  attribution, since a query re-handshakes once the warmed cookie pool
  is spent or its session was evicted, and on the attribution carried
  by a *failed* call, which is what a wrong-backend re-handshake that
  then fails looks like; the first mismatch abandons the
  rest of the host's run and is classified as a severe
  `TrustBackendMismatch` KE-stage failure, which makes the host
  `nonConforming` and therefore a drop candidate for
  `--fail-on-drops` and an exclusion from the generated manifest.

  All three CLIs validate the `--trust-mode` / `--custom-roots`
  pairing during argument parsing rather than leaving it to the
  `NtsClient` constructor. The constructor runs after `initBridge`, so
  on a machine with no loadable dylib an invalid pairing previously
  exited with the bridge-load code instead of the usage code both
  README exit-code tables document.

  The `--custom-roots` buffer is wiped in place once the client has
  copied it. The package zeroises only the copy it makes at the FFI
  boundary and documents the caller's list as read-but-never-retained,
  so wiping the caller-side bytes is the caller's job — and the buffer
  was otherwise reachable for the rest of the run. Because the roots are
  read early (so an unreadable path is an argument error rather than a
  trust-policy one), several terminations sit between that read and the
  wipe: the remaining flag validation, `nts_manifest`'s `--per-region`
  check, the catalog load, and every `initBridge` failure. `exit`
  terminates the VM without unwinding, so a `finally` cannot cover them;
  the buffer is instead registered on read and cleared at each of those
  sites, with the client construction keeping a `finally` for the
  success and non-`NtsError` paths. `loadAndProbeCatalog` re-registers
  on entry, since its argument object is publicly constructible and can
  therefore carry roots the parser never saw.
  Example app only; no package API change. (NTS-147)

- RFC 8452 known-answer vectors for AEAD ID 30 (the §8 worked example
  and a §C.1 case with a multi-block AAD), driven through
  `seal_packet` / `open_packet`, plus an open-path counterpart to the
  existing GCM-SIV nonce-length rejection test.

- The example package's hand-built list of `NtsError` samples
  (`example/test/nts_format_test.dart`) is now guarded by a
  `_NtsErrorKind` enum and an exhaustive `_variantKind` switch. Dart
  has no reflection over sealed subtypes, so the list is written out by
  hand and had no way to notice a new variant; every property asserted
  over "every `NtsError` shape" was therefore only as complete as that
  list. Adding a variant to the sealed type is now a `dart analyze`
  error in the switch, and omitting its sample from the list fails a
  test. The tag, severity, `timeoutPhaseName`, and `errorTrustBackend`
  assertions are driven off the same pivot rather than hand-enumerated
  — two of those lists had already drifted, missing `abiMismatch` and
  `trustBackendUnavailable`. Example tests only; no package or example
  behaviour change. (NTS-148)

### Security

- `aes-gcm-siv` is now pinned to 0.12 with its `zeroize` feature
  requested explicitly. 0.11 depended on `zeroize` unconditionally;
  0.12 made it an optional feature that is absent from `default`, so
  this crate's `default-features = false` build would otherwise have
  silently stopped wiping the derived POLYVAL and AES subkeys and the
  per-message counter block that `AesGcmSiv` allocates on the stack
  per operation. The resolved `zeroize` remains 1.9, above the ≥ 1.8
  floor the project's zeroization policy requires.

### Changed

- The example health prober (`example/lib/src/health/probe.dart`) now
  reports each sample's clock offset from `NtsTimeSample.offsetMicros`
  — the RFC 5905 §8 offset θ computed natively from the four NTP
  exchange timestamps — instead of deriving one as
  `utcUnixMicros + roundTripMicros / 2 − DateTime.now()`. That
  derivation carried two error terms θ does not, pulling in opposite
  directions: half the round trip includes the server's own processing
  time between recv and send, which overstates the offset, while the
  local reading was taken on the Dart event loop — after the FFI
  return and worker-thread handoff — and is subtracted, so scheduling
  lag understates it. Neither cancels the other, and their sum is a
  function of load rather than of the remote clock. Against a machine
  measured at +83 ms by `sntp`, the catalog tools were reporting
  +90–100 ms. θ has been on `NtsTimeSample` since 7.1; the prober
  predated it.

  θ is only meaningful if the local clock was not stepped between the
  T1 and T4, and unlike `ntsGetTime` — which reports θ as a
  statistic — this module feeds it into a verdict that decides whether
  a host stays in the catalog. Samples are therefore screened on the
  peer delay: a value that is not a positive duration cannot be a real
  delay, so θ is suppressed rather than trusted.
  `ProbeOk.offsetMicros` is now nullable to carry that, suppressed
  samples are excluded from the median instead of counting as a zero
  offset that would mask a real skew, and a host with no usable sample
  is not flagged on an offset it never observed — it reports a
  `clock offset unavailable (no corroborated sample)` note. The CSV
  report gains a trailing `note` column, and the text report renders
  the note in the non-standard section as well as the healthy one, so
  that explanation reaches every output format and every bucket a host
  with a suppressed offset can land in.

  The upper bound is tolerant rather than strict, since a forward step
  adds to the peer delay instead of subtracting and would otherwise
  slip past a lower bound alone. The bound `ntsGetTime` applies
  (`peerDelayMicros <= roundTripMicros`) does not hold on this client:
  T1 is captured before the request packet is built and the UDP socket
  bound, while `roundTripMicros` starts at the send, so the peer delay
  legitimately includes a pre-send interval the round trip excludes.
  Measured across the bundled catalog it exceeds the round trip by
  1–9% on every healthy server, so asserting that bound would suppress
  every real sample; the prober admits up to
  `roundTripMicros + phaseTimings.dnsMicros + 5 ms` instead. That
  allowance is additive rather than a multiple of the round trip
  because the pre-send interval includes the NTPv4-host DNS lookup,
  whose latency is unrelated to the round trip — a ratio-derived
  ceiling would reject a healthy sample from a nearby server behind a
  slow resolver. It is measured from the sample rather than derived
  from the verdict threshold: on a sample that ran no handshake
  `dnsMicros` is that lookup alone, and the remaining 5 ms covers the
  packet build and the bind, which do no I/O. A threshold-derived
  allowance would have bounded the undetected step at the threshold and
  so the undetected corruption of θ at half of it, which is enough to
  move a host whose true offset is non-zero across the verdict line.
  The lookup term is claimed only where it is attributable: the burst
  runs against a pre-warmed pool, but an exhausted pool or an evicted
  session makes a sample re-handshake, and `dnsMicros` then also
  carries a KE-host lookup that completed before T1. Such a sample is
  allowed the flat 5 ms only.

  A second screen corroborates θ across the burst: a surviving sample's
  θ is kept only if some other surviving sample agrees with it to
  within half the sum of the two samples' round trips. Asymmetry is the
  honest source of disagreement and displaces a sample's θ by at most
  half its own round trip, so that sum bounds what an honest pair can
  differ by, while a step of S displaces one sample's θ by S/2 and so
  escapes the window once S exceeds the sum. The window is per pair
  rather than one figure for the burst: a retransmit or a queued reply
  makes one sample far slower than its neighbours, and a burst-wide
  minimum would suppress such a pair over jitter neither is at fault
  for — which is not the safe direction to err, since a host left with
  no surviving θ is judged without the clock check at all. The scale is
  drawn from `roundTripMicros` rather than the peer delay because the
  round trip is measured on a monotonic clock, so no step can widen the
  window in either direction, and because it excludes the pre-send
  interval, which is not a property of the path. This is what rejects a
  step small enough to pass the per-sample bound but large enough to
  move the median across the threshold. Neither screen proves the clock
  was steady: a step that disturbs neither the peer delay beyond the
  setup cost nor the burst's agreement is not detected.
  Example app only; no package change. (NTS-152)

- **Docs:** `NtsTimeSample.offsetMicros` described θ's vulnerable
  window as spanning the UDP send and recv. It actually opens at T1,
  which precedes the packet build and the socket bind, so a step
  during that setup corrupts θ too — and the same early T1 biases θ
  upward by half the setup interval even on a steady clock
  (sub-millisecond to a few milliseconds, from the 1–9% measurement
  above). The rustdoc, generated bindings, and wrapper dartdoc now
  say so and point at NTS-153. Documentation only; no behaviour
  change.

- **Docs:** `NtsTimeSample.peerDelayMicros` documented δ as always
  `<= roundTripMicros` on a steadily-running clock, and a value
  outside `(0, roundTripMicros]` as a clock-step signal. The upper
  half of that is false on this client for the capture-point reason
  above — δ measured above the round trip on every healthy sample
  across the bundled catalog — so the `(0, roundTripMicros]` window
  `ntsGetTime` applies is a selection policy rather than a verdict on
  the sample: it takes the `roundTripMicros` branch in practice rather
  than distinguishing stepped samples, and only its lower bound is
  diagnostic. That the round trip wins is an empirical result, not an
  identity: δ = setup + roundTrip − serverProcessing, so δ clears the
  ceiling only while the pre-send setup cost outweighs the server's
  T3−T2, which held across every catalog server measured.
  A non-positive δ is also no longer attributed to a *local* step
  specifically: it witnesses an implausible timestamp exchange, which
  a server clock stepped between T2 and T3, or inconsistent server
  stamps, produce just as well. The tolerant upper bound the field
  recommends to consumers now points at `phaseTimings.dnsMicros` as
  the measurable part of the pre-send interval. The field's rustdoc,
  the generated bindings, and the wrapper dartdoc now say so, and
  point at NTS-153 for aligning the capture points. `README.md`,
  `ARCHITECTURE.md`, and `example/GUI_GUIDE.md` carried the same
  superseded claim — each described `ntsGetTime` as selecting the peer
  delay — and now all three lead with the round-trip branch taken in
  practice, scoped to the catalog measurement, citing the window as
  the condition rather than as a plausibility judgement. The remaining
  API-doc sites that still called an in-window δ "plausible"
  (`nts_query` and `NtsTimeSample::utc_unix_micros` in the rustdoc and
  their generated and wrapper counterparts, plus `NtsSyncedTime`) now
  use the same selection-window framing, so the public API surface no
  longer contradicts the prose. Documentation only; no behaviour
  change.

- The AES-128-GCM-SIV path (AEAD ID 30) migrated to the `aes-gcm-siv`
  0.12 API. The crate moved to the RustCrypto `hybrid-array` traits
  line, so `KeyInit` now comes from `aes_gcm_siv` rather than
  `aes_siv`, and the deprecated `Array::from_slice` constructors are
  replaced by the infallible `&[u8; 16]` conversion for the key and a
  `TryFrom` conversion for the nonce. The nonce conversion subsumes
  the hand-written length check in `seal_packet` / `open_packet`,
  which now maps its failure to the same `InvalidNonceLength` error —
  no behavioural change on either path. `aes-siv` (AEAD IDs 15 and
  17) is still on the older `generic-array` line because its 0.8
  release is release-candidate only, so `cargo deny`'s
  `multiple-versions` gate carries version-pinned skips for the eight
  duplicated RustCrypto crates. Six of them expire when `aes-siv` 0.8
  ships; `block-buffer` and `crypto-common` are additionally held by
  `flutter_rust_bridge_macros -> md-5 -> digest 0.10` and will remain
  needed until that chain also moves.

## 9.0.0

### Breaking

- The cumulative counters on `NtsDnsPoolStats` and `NtsTrustStatus`
  changed from `BigInt` to `int`: `recovered`, `refused`,
  `spawnFailed`, `defaultBackendPlatformCount`,
  `defaultBackendHybridCount`, `defaultBackendWebpkiCount`,
  `defaultBackendCustomCount`, and `androidHybridFallbackCount`.

  These were the last `BigInt` fields on the public surface. They
  were `BigInt` only because the Rust structs behind the bridge
  declared them `u64`, which FRB binds to `BigInt`; the stated
  rationale on the fields — that a 32-bit wraparound would be visible
  on long-running builds — justifies the 64-bit *backing* store, not
  the `BigInt` *binding*. The backing counters remain `AtomicU64`;
  only the bridge-facing struct fields are redeclared as `i64`, which
  FRB binds as `PlatformInt64` and the conversion layer narrows to a
  plain `int`. This matches what `PhaseTimings` and
  `ntsBoottimeMicros` already did, and removes the split inside
  `NtsDnsPoolStats`, whose `inFlight` / `highWaterMark` were already
  plain `int`.

  `u64` → `i64` is range-narrowing, so the overflow policy is
  explicit: the projection saturates at `i64::MAX` rather than
  wrapping, keeping the published sequence non-decreasing. The clamp
  is unreachable in practice — a counter bumped once per DNS lookup
  or per handshake would need 2^63 events to reach it. Web remains
  unsupported (NTS-KE needs a raw TCP socket), so the 53-bit
  JavaScript integer limit is not a consideration.

  Migration: drop `BigInt.from(...)` at construction sites and
  compare against plain integer literals. `stats.refused >
  BigInt.zero` becomes `stats.refused > 0`. Both DTOs are now
  `const`-constructible with literal counters. The wire layout is
  unchanged — the counters still cross the boundary as 8 bytes each —
  so no native rebuild is required beyond the regenerated bindings.

### Security

- NTS cookies are now capped at 512 octets and client NTP requests at
  1200 octets. RFC 8915 deliberately leaves the cookie opaque and
  unbounded (§4.1.6, §5.4) because only the issuing server needs to
  interpret it; deployed servers issue roughly 100 octets. The client
  previously accepted whatever a KE server sent, bounded only by the
  overall KE message budget. That mattered beyond the one allocation
  because `build_client_request` sizes each cookie placeholder to the
  cookie it is standing in for, so a single oversized cookie inflated
  *every subsequent* NTP request by roughly twice its length — a
  KE-side input silently driving UDP datagram growth on the query path,
  past the point of IP fragmentation and into MTU black-holing.

  Oversized cookies are rejected at two points, with deliberately
  different policies. During KE record decoding the whole message
  fails with the new `CodecError::CookieTooLarge`, checked before the
  body is copied, so the handshake stays atomic — a partial harvest
  would silently degrade the pool. In an AEAD-authenticated NTP
  response the oversized entries are *filtered* instead: the time
  sample is sound, and discarding it would trade a real
  synchronisation for cookies the client is free to ignore.
  Conforming cookies in the same packet are still deposited, the drop
  count is reported on `ServerResponse::oversized_cookies_dropped`,
  and a `nts::ntp` warning is logged so the slower-than-expected pool
  refill is observable rather than silent.

  `build_client_request` also projects the full on-wire packet size —
  header, unique identifier, cookie, placeholders, and authenticator,
  each padded to the 4-octet extension alignment — and refuses with
  the new `NtpError::PacketTooLarge` before allocating. The cookie cap
  alone does not bound the packet, because `placeholder_count` is
  caller-supplied and each placeholder is sized to the cookie. The
  1200-octet limit is the RFC 8200 §5 minimum MTU less headers, with
  margin for tunnel encapsulation. The projection doubles as the
  allocation hint, replacing a fixed guess. (NTS-125)

- The per-client session table is now bounded, so cached AEAD keys and
  cookie jars are no longer retained for the life of the process.
  `SessionTable` previously held every `host:port` it had ever
  handshaken with until an explicit `invalidate` / `clear` or a rekey
  signal for that exact key — a caller that rotated through many
  servers, or that derived host strings from untrusted input,
  accumulated key material without limit and had only manual `clear()`
  as a remedy.

  Two bounds now apply. A hard ceiling of 64 entries evicts the
  least-recently-used session to make room for a new host, ranked by a
  per-session stamp that each successful cookie draw refreshes so an
  actively-used session is never the victim; re-handshaking a host
  already cached replaces it in place and evicts nothing.
  Independently, any session idle for 24 hours is dropped. That stamp
  is a `BootInstant` rather than an `Instant`, so idle time keeps
  accruing across device suspend — under `Instant` a table populated
  before a long sleep would hold its keys for the sleep duration on
  top of the TTL, which is exactly the backgrounded-app case the TTL
  exists to cover.

  Both bounds are swept whenever a session is installed, and the TTL
  is additionally checked when a cached session is drawn from. The
  second check is what makes the TTL bind for a process that goes
  quiet and then queries the same host again: that path installs
  nothing, so without it the stale session would be served and its
  stamp refreshed, and the entry would never age out.

  Eviction drops the `Session`, releasing its `ZeroizeOnDrop` AEAD
  keys and its cookie jar, so the bound is on secret retention and not
  merely on memory. `invalidate(spec)` and `clear()` are unchanged and
  remain the eager controls for callers that need a session gone at a
  specific moment. No public API changes; the bounds are internal
  policy. (NTS-124)

### Added

- `NtsClient.dispose()` releases the client's native handle — and with
  it the session table, its cached AEAD keys, and its cookie jars — at
  a moment the caller chooses, instead of leaving it to the GC
  finalizer. The method existed internally (only `ntsGetTime`'s
  call-scoped client used it) and is now public.

  Optional, not required: the finalizer remains the backstop, so a
  client that is simply dropped is still reclaimed. What was missing
  was any way to make the timing deterministic — a client scoped to a
  work batch, a screen, or a test could pin native state well past the
  point the app considered it dead, and an app minting many
  short-lived clients had no lever at all short of GC pressure.

  Distinct from `clear()`, which empties the session table and leaves
  the client usable; `dispose()` ends the client. Idempotent, and safe
  to call with a `query` / `warmCookies` / `getTime` already executing
  on the native side: such a call took its own reference to the native
  object when its arguments were encoded, and runs to completion. A
  call still queued at the bridge admission gate has not encoded its
  arguments yet, so it is refused once admitted, as is any method
  called *after* `dispose()`; the refusal is an FRB `FrbException`
  rather than an `NtsError`, since the failure is in the handle rather
  than in the protocol. (NTS-114)

- `TimeoutPhase.dnsSpawnFailed` distinguishes "the OS refused to create
  a DNS worker thread" from the pool-cap refusal already reported as
  `TimeoutPhase.dnsSaturation`. Additive enum growth: `switch`
  statements over `TimeoutPhase` that were previously exhaustive will
  now need a case for it (or a `default`).

- `NtsDnsPoolStats.spawnFailed` counts those refusals, disjoint from
  both `refused` (admission blocked by the cap) and `recovered` (a
  detached worker that actually ran). The pair `refused` vs
  `spawnFailed` is what makes the cap-vs-ceiling distinction observable
  without parsing error strings, since both refusals surface as
  `WouldBlock` internally. Callers constructing `NtsDnsPoolStats`
  directly — test fixtures, chiefly — must pass the new required
  field.

- `NtsTimeSample.keWarnings` and `NtsWarmCookiesOutcome.keWarnings`
  expose the non-fatal NTS-KE warning codes a server sent with the
  handshake (RFC 8915 §4.1.4 record type 3) as `List<int>` raw code
  values, in the order received. Previously the KE layer parsed these
  records but discarded them, so a server signalling a warning was
  indistinguishable from one that sent none. Empty for every server
  observed in practice — the IANA NTS-KE warning registry has no
  assignments as of RFC 8915 — so a non-empty list means the peer sent
  a code this client version cannot interpret. Codes are surfaced, not
  acted on: nothing here fails a query, since by definition a warning
  did not stop the handshake. A non-empty list is also logged once per
  handshake at `warn` on target `nts::ke`.

  A warning describes the *handshake*, so on `NtsTimeSample` the value
  follows the session across cached-session queries rather than
  resetting to empty like `phaseTimings` — matching how `trustBackend`
  already behaves. A caller polling in steady state therefore cannot
  miss codes by having started after the cookie pool went warm. On
  `NtsWarmCookiesOutcome` there is no cached-path nuance, since that
  call always runs a fresh handshake; a singleflight waiter that
  collapsed onto a concurrent leader reports the leader's codes, as
  `freshCookies` and `trustBackend` already do.

  Additive and source-compatible: both fields default to `const []`,
  so existing constructor calls and `NtsTimeSample` fixtures compile
  unchanged. Callers that destructure exhaustively or compare DTOs
  against hand-built expected values will observe the new field in
  `==`, `hashCode`, and `toString`. (NTS-127)

- New advisory CI workflow `.github/workflows/cross-platform.yml` runs
  the Rust live probes and the `test/live/` Dart suite on both
  `ubuntu-latest` and `windows-latest`, weekly (Mondays 07:00 UTC) and
  on manual dispatch. It adds the first CI coverage of the
  Windows-conditional `windows-sys` arm behind `nts::boottime`, and the
  first CI run of the Dart live suite on any platform. The workflow is
  not a required status check: its steps depend on public NTS server
  reachability, so a red run is a signal to triage rather than a merge
  blocker. Repository infrastructure only — no packaged code changed.
  (NTS-12)

- The `dependency-review` job now carries an `allow-dependencies-licenses`
  carve-out for build-time GitHub Actions, separating them from the
  NTS-72 SPDX `allow-licenses` list. That list is a distribution policy
  governing what may be linked into the published package or the
  `nts_rust` cdylib, which is why it is kept in lockstep with
  `[licenses].allow` in `rust/deny.toml`; actions are a different
  population, executed on an ephemeral runner and never conveyed to a
  user. Exemptions are named per-action rather than per-licence so a
  future copyleft action must be added deliberately. One entry today:
  `Swatinem/rust-cache` (LGPL-3.0), already used by `ci.yml` and
  `fuzz.yml` and surfaced only because the new workflow above
  introduced it "newly" from the diff's perspective. Repository
  infrastructure only — no packaged code changed, and the distribution
  policy is unchanged. (NTS-12)

### Fixed

- NTS-KE handshakes against servers that clear the Critical bit on the
  AEAD Algorithm record now succeed instead of failing with
  `NtsError.keProtocol`. RFC 8915 §4.1.5 states that the Critical bit
  on this record *MAY* be set — it is the deliberate exception to the
  *MUST* imposed on EndOfMessage (§4.1.1), Next Protocol (§4.1.2),
  Error (§4.1.3), and Warning (§4.1.4). The parser enforced the bit by
  false symmetry with the Next Protocol check, making every conforming
  server that clears it permanently unreachable; members of the public
  `ntp.br` pool do exactly this, and because `gps.ntp.br` resolves to
  two addresses that disagree, the failure presented as intermittent.

  A cleared bit is now recorded at `debug` level under the `nts::ke`
  log target and the handshake continues, matching the treatment
  already given to unknown non-critical records (§4.1.4). No downgrade
  surface is introduced: the record is carried inside the TLS channel,
  so an on-path attacker can alter neither the bit nor the algorithm
  identifier, and the returned identifier is still validated against
  the client's offered list. The Critical-bit requirement on the Next
  Protocol record is unchanged — §4.1.2 genuinely says *MUST*.
  (NTS-138)

- The Dart-side copy of `customRoots` is now wiped after the FFI
  handoff instead of being left readable until the GC runs. The
  `NtsClient` constructor copies the caller's `List<int>` into the
  `Uint8List` the FFI encoder requires; the Rust side holds its
  equivalent in a `Zeroizing<Vec<u8>>` (`CustomRootsBytes`), so the
  intermediate Dart copy was the weaker end of that story for
  deployments where the anchor set itself is confidential. The copy is
  overwritten with zeros in a `finally`, so it is cleared on the
  throwing path too — the case where the bytes would otherwise be both
  unreachable and unwipeable.

  Bounded, not total, and the constructor dartdoc now says so. Two
  copies stay outside the package's reach: the caller's own list, which
  is theirs to manage and is never mutated, and the FRB serializer
  buffer the encoder writes into, which is upstream-owned — the same
  class of residue the Rust-side `CustomRootsBytes` docs already record
  for the PEM parse path.

- The ABI-mismatch conversion no longer rewrites a bare
  `ArgumentError` as `NtsError.abiMismatch`. The wrapper widens its
  catch around the FFI call to convert codec decode failures — bytes
  the generated codec cannot read against the layout it was built for
  — into an error naming the rebuild. The predicate matched
  `ArgumentError` alongside `RangeError` and `UnimplementedError`,
  which is the widest of the three: it swept in throws that have
  nothing to do with the wire layout, answering an unrelated
  diagnostic with "rebuild the native library from the Rust sources"
  and sending the reader somewhere the fault is not.

  Driving the real generated `sse_decode_*` functions over malformed
  buffers shows every drift shape they produce is a `RangeError` (a
  short buffer, or a fieldless-enum index past the end of `values`) or
  an `UnimplementedError` (an unrecognised variant tag). No shape
  yields a bare `ArgumentError`, so matching it bought no coverage.
  The predicate is now those two shapes; `RangeError` remains matched
  in its own right rather than via its `ArgumentError` supertype.
  Anything else thrown from inside the call — a bare `ArgumentError`,
  a `FormatException`, the `StateError` FRB raises for a missed
  `NtsRustLib.init()` — reaches the caller unchanged. The
  codec-driven tests now assert membership in exactly those two
  shapes, so a decoder that started throwing something else fails the
  suite rather than quietly relying on a broader catch.

- A system clock reading before the Unix epoch no longer produces an
  all-zero NTP transmit timestamp. On a device whose RTC has reset to
  1970-or-earlier, `SystemTime::now().duration_since(UNIX_EPOCH)` fails
  and the conversion returned `0`, so every query on that device sent
  an identical T1. The server echoes T1 back as `origin_timestamp`, and
  the client checks the echo — a constant makes that check pass for any
  captured response, not just the one it was sent for, weakening it as
  an anti-spoof signal precisely on the devices whose clocks are least
  trustworthy.

  The pre-epoch branch now derives a non-zero, microsecond-resolution
  value from the sleep-aware boot clock, so successive queries differ.
  The boot clock is packed into the NTP64 wire format rather than being
  offset onto any epoch, so a reader interpreting it as a timestamp
  lands in the 1900s. That is deliberate: it is a uniqueness and echo
  token rather than a time, and an implausible year keeps it from being
  read as a genuine clock value in a packet capture. The offset computed
  from such an exchange remains meaningless, exactly as it was when the
  value was zero: T1 and T4 sit in the 1900s while T2 and T3 carry real
  server time. Peer-delay, by contrast, becomes sound — T1 and T4 come
  from the same fallback source, so T4−T1 is a true elapsed duration
  where previously it was zero. The emitted sample time still comes from
  the server's T3, and round-trip time is still measured locally.

- DNS worker-thread spawn failure is no longer misreported as a network
  error. When the bounded resolver pool granted a slot but the OS then
  refused to create the `nts-dns` worker thread, the `io::Error` from
  `thread::Builder::spawn` escaped through the same path as a genuine
  lookup failure. Because the two mapping sites keyed only off
  `ErrorKind`, an `ENOMEM` refusal (`ErrorKind::OutOfMemory`) surfaced
  as `NtsError.network` with the message `DNS lookup failed for
  host:port: …`, pointing operators at the network or the server when
  the actual cause was a process-local thread or memory ceiling. An
  `EAGAIN` refusal (`ErrorKind::WouldBlock`) was silently conflated with
  cap saturation instead.

  Spawn refusal now reports as the new `TimeoutPhase.dnsSpawnFailed`
  (see Added). It is kept distinct from `dnsSaturation` because the
  remediations are opposed: saturation means the cap is the binding
  constraint and raising `dnsConcurrencyCap` helps, whereas a spawn
  refusal means admission already succeeded, so raising the cap would
  admit more work the process cannot service.

- The DNS pool's `recovered` counter no longer credits workers that
  never started. `thread::Builder::spawn` takes ownership of the closure
  and drops it when the spawn fails, so the `SlotGuard` moved into the
  closure ran its `Drop` on that path — incrementing the counter that
  `ARCHITECTURE.md` designates as the "libc is wedged" signal for a
  thread that never ran, and blunting exactly the signal operators are
  told to alert on. The slot now travels to the worker as a
  `Drop`-free `PendingSlot` and is re-armed there, leaving the
  spawn-failure branch to release the slot explicitly.

- A call queued behind the bridge admission gate now surfaces its
  timeout after a device suspend instead of parking past it. Queue wait
  was already charged on the sleep-aware monotonic clock, so the budget
  crossing the FFI boundary stayed honest, but cancellation of a
  still-queued waiter was a `Timer` armed for the full timeout. `Timer`
  runs on the event loop's suspend-frozen clock, so a device that slept
  through the budget resumed with the timer still owing its whole
  remaining slice — the waiter kept parking for an outcome already
  decided, and only unparked once a slot happened to free or the frozen
  timer eventually caught up.

  Deadlines are now absolute readings on the same sleep-aware clock,
  swept by one queue-wide timer rather than one full-length timer per
  waiter. Each arming is capped at 250 ms, so a resume re-evaluates
  every deadline against the boot clock within one slice; the cap never
  delays a nearer deadline, which is every deadline while awake, and
  the sweeper is only armed while the queue is non-empty. Expiry now
  happens in the same single-pass compaction that performs admission,
  so the existing O(n) cost under a mass-timeout burst is unchanged and
  a freed slot goes to a waiter that can still use it rather than to
  one the dispatch-side residual check would reject again. No public
  API changes. (NTS-111)

- KE responses that redirect the NTP phase are now validated before
  any post-handshake I/O. `validate_response` in `nts::ke` took the
  NTPv4 Server and Port records raw: an empty Server body reached the
  resolver as an empty host, and `Port(0)` reached the UDP socket as an
  unroutable destination. Both surfaced as an opaque `Network` failure
  or timeout well after the handshake had succeeded, even though the
  same host/port shape is rejected up front when it arrives from the
  caller via `NtsServerSpec`. A KE peer that completes TLS — a buggy
  server, or one whose certificate an attacker holds — could therefore
  steer the client into failing I/O rather than being refused as a
  protocol violation. Both now fail the handshake with new `KeError`
  variants `EmptyServer` / `ZeroPort`, surfacing to callers as
  `NtsError::KeProtocol` with a stable RFC-citing message. Only the
  *redirected* values are checked: an absent Server record still falls
  back to the already-validated request host, and an absent Port record
  to `DEFAULT_NTPV4_PORT` (123). (NTS-123)

- Duplicate NTPv4 Server and Port records in a KE response are now
  rejected. `validate_response` already refused duplicate NextProtocol
  and AEAD Algorithm records, but Server and Port still resolved via a
  first-match `find_map` — so an ambiguous response silently pinned one
  endpoint with no signal that the response was malformed, the same
  pre-hardening pattern deliberately removed for the other two records.
  New `KeError::DuplicateServer` / `DuplicatePort` variants are raised
  from the existing duplicate-detection loop, ahead of the walks that
  would otherwise mask the violation. (NTS-128)

- Per-call timeout budgets now keep elapsing while the device is
  asleep. The KE handshake deadline (`nts::ke::Deadline`), the UDP
  setup deadline (`api::nts::UdpDeadline`), the singleflight
  leader/waiter budgets in `checkout_with` and `warm_cookies_with`, the
  `HandshakeSlot` condvar waiter, and the call-wide anchor in
  `nts_query` were all anchored on `std::time::Instant`, which is
  suspend-frozen on every platform this package targets
  (`CLOCK_MONOTONIC` / `mach_absolute_time` / QPC). A mobile call with
  `timeoutMs: 5000` that suspended mid-handshake resumed after wake
  with most of its original budget still nominally unspent, while wall
  clock had already blown past the caller's limit — and the Dart layer,
  which charges residual against a sleep-aware clock, disagreed with
  the native side about how much budget was left. All six now anchor on
  the new `nts::boottime::BootInstant`, an `Instant`-shaped wrapper
  around the existing suspend-inclusive `boottime_micros` reading
  (`CLOCK_BOOTTIME` / `mach_continuous_time` /
  `QueryInterruptTimePrecise`). The condvar waiter additionally
  re-reads the boot clock on every wake, because `wait_timeout` is
  itself suspend-frozen and would otherwise under-count a suspend that
  spanned a park. Short in-call measurements — the per-phase durations
  reported in `NtsDiagnostics` and the RTT bracket around a single
  `send`/`recv` — deliberately stay on `Instant`. (NTS-122)

- `SeenUidCache` entries now age across device suspend. The replay
  guard's 5-minute TTL stamped `Instant` readings, so a cache populated
  before a long sleep retained its Unique Identifiers for the sleep
  duration plus the TTL rather than the TTL alone. The behaviour was
  conservative for replay detection (the window stayed open longer than
  documented) and bounded by the existing `SEEN_UID_CAP` ceiling, but
  it pinned memory across suspend and put the cache on a different
  clock from the budgets above. Timestamps are now `BootInstant`.
  (NTS-129, landed with NTS-122 so the clock abstraction was reviewed
  against both a deadline consumer and a TTL consumer at once)

- The Dart wrapper now rejects a `verificationTime` above the year-9999
  ceiling before dispatch. `_validateRanges` checked only for negatives,
  so a far-future instant crossed the FFI boundary and came back with a
  Rust-authored `invalidSpec` message from
  `validate_verification_time_ms`. The Dart side now mirrors
  `MAX_VERIFICATION_TIME_MS` (`253402300799000`, 9999-12-31T23:59:59Z)
  and authors its own message, restoring the front-loaded single error
  surface the port, timeout, and concurrency caps already use. The
  ceiling is inclusive on both sides. (NTS-107)

- A blank `NtsServerSpec.host` is now rejected on the Dart boundary.
  Only `port` was range-checked; an empty host was left to Rust's
  `validate`, costing an FFI hop for a Rust-authored message, and
  `NtsClient.invalidate` soft-failed such a spec as `false` rather than
  failing closed. `_validateSpec` now rejects `host.trim().isEmpty` with
  a wrapper-authored `NtsError.invalidSpec` across the four async
  wrappers, `getTime`, and `invalidate`. Whitespace-only hosts are
  rejected rather than normalised, since the session key is `host:port`
  verbatim. (NTS-108)

- `getTime` no longer inflates an already-spent budget to dispatch the
  handshake. The warm phase clamped its share of the shared 8-second
  budget up to 1ms when the balance had fallen below the `timeout >= 1ms`
  floor the lower-level wrappers enforce, so a call whose budget was
  gone still ran a full KE handshake — extending the documented total
  budget, and, when that handshake succeeded, replacing the cached
  session for `spec` (the process-wide one on the default-client path)
  on a call that should never have reached protocol work. The balance
  is now checked before dispatch and a spent one fails immediately with
  the same synthetic `NtsError.timeout(phase: TimeoutPhase.ntp)` the
  post-handshake exhaustion path already used, dispatching nothing. The
  1ms floor is now a single `_kMinDispatchBudget` constant shared with
  the burst loop, which already broke on the same threshold. Only
  reachable when a device suspend lands between the budget starting and
  the handshake dispatching — the budget is metered on a sleep-aware
  clock, which is what makes that window observable at all. (NTS-110)

- The `ntsGetTime` dartdoc now describes the budget it actually
  enforces. It documented the 8-second total as plain wall-clock and
  listed only post-handshake exhaustion under its failure modes,
  omitting that the budget is sleep-aware (so a suspended call resumes
  with the suspended interval already charged), that a spent balance is
  refused rather than rounded up, and that an exhausted call therefore
  leaves the cached session untouched. `NtsClient.getTime`, which
  delegates to the same helper and defers to that dartdoc for its
  contract, gains a matching one-line pointer. Documentation only.
  (NTS-119)

- The example app's iOS deployment target is raised from `13.0` to
  `14.0` across all three build configurations, meeting the floor
  declared by `file_picker`. Example app only; no package API change.

### Changed

- The example app's `NtsController` now calls `NtsClient.dispose()` on
  the client it supersedes when a trust-mode flip or a custom-roots
  change re-mints one, and gains its own `dispose()` that cancels the
  two signal subscriptions and releases the final client. `main.dart`
  owns the controller from a `StatefulWidget` so that teardown has a
  place to run. The controller previously dropped every superseded
  client for the GC finalizer to reclaim — the exact pattern
  `dispose()` was added in 9.0 to replace — leaving the native session
  table, cached AEAD keys and cookie jars pinned well past the point
  the app considered the client dead. The three action methods gain an
  `on FrbException` arm ahead of their catch-all: a call already
  executing natively is unaffected by a `dispose()`, but one still
  queued at the bridge admission gate is refused, as are the later legs
  of `getTime`'s warm-then-burst sequence. Those are logged as warnings
  against the superseded client; a bridge failure against the *active*
  client stays an error. Example app only; no package API change.
  (NTS-143)

- The example CLI (`example/bin/nts_cli.dart`) now reports the DNS pool
  counters, snapshotting `ntsDnsPoolStats()` either side of the query
  run so the cumulative fields read as a per-run delta. `refused`
  (admission blocked by `dnsConcurrencyCap`) and `spawnFailed` (the OS
  refused the worker thread) are the pair 9.0 added to make that
  distinction observable, and the CLI was the reference consumer with
  no way to show it. Human mode gets a two-line trailing block; `--json`
  gets a `{"event":"dns_pool_stats"}` NDJSON record. Example app only;
  no package API change. (NTS-144)

- The example app's log renderings now surface `keWarnings`. The text
  form appends a trailing `ke-warnings=[1,4097]` token to the
  continuation row only when the list is non-empty — the IANA registry
  has no assignments as of RFC 8915, so every server observed in
  practice sends none and an always-present `ke-warnings=[]` would be
  pure noise. The JSON payloads carry `ke_warnings` unconditionally,
  empty list included, so a machine consumer can index the key without
  a presence branch. Both surfaces route through `nts_format`, so the
  GUI log view and the CLI pick it up without a per-caller change.
  Example app only; no package API change. (NTS-142)

- The internal cookie store is now a single FIFO queue rather than a
  map keyed by host. Its only owner, a cached session, is 1:1 with a
  negotiated `host:port`, so the key duplicated a value the session
  already held and every call site passed `session.ntpv4_host` to get
  it back. What the key did add was a way to get it wrong: the KE
  endpoint and the NTPv4 host diverge whenever a KE response carries a
  Server record (RFC 8915 §4.1.7), so a deposit filed under one and a
  draw made under the other would strand the cookies behind a second
  key and present an empty jar — no type error, no panic, just a
  session that re-handshakes on every query. Removing the key makes
  that mismatch unrepresentable. Internal only; no public API or
  observable behaviour changes. (NTS-130)

- The internal cookie store's capacity is now a `NonZeroUsize` rather
  than a `usize` validated by a runtime assertion. A zero capacity is
  degenerate rather than merely invalid — every insertion would evict
  what it had just stored, so the jar would read as permanently empty
  and each query would report having no cookies. The old constructor
  caught that with an `assert!`, which turns a caller's mistake into a
  process abort at the moment the jar is built. Encoding the bound in
  the parameter type rejects it at the call site instead, and removes
  the only panic on the path. Internal only; no public API or
  observable behaviour changes. (NTS-132)

- The host attribution in the NTS-KE warning log moved out of
  `establish_session` into a small named helper. The warnings come
  from the KE peer, but a KE response carrying a Server record
  (RFC 8915 §4.1.7) redirects the NTP phase to a different machine
  that emitted nothing — so labelling the warning with the redirect
  target names the wrong host. That misattribution was previously
  caught only by review; the helper makes it directly testable
  without a log-capture harness. Record-level coverage was also added
  for `validate_response`, pinning that Warning records reach the
  caller in wire order and that the redirect host stays distinct from
  the KE host. Internal only; the emitted log line, the public API,
  and all observable behaviour are unchanged. (NTS-133)

- The bounded DNS resolver's worker-spawn step is now injectable via an
  internal `resolve_with_spawner`, so the spawn-failure branch has
  direct test coverage. That branch normalises both libc shapes
  (`EAGAIN`, `ENOMEM`) to `WouldBlock` and tags the message with a
  stable prefix, which is the only thing distinguishing a refused spawn
  from a saturated pool at the two mapping sites that classify the
  error. The prefix contract was previously pinned only against a
  hand-built error, so a refactor that dropped or reformatted it would
  have silently regressed the reported phase back to DNS saturation
  with no test failure. The new test drives the real branch and follows
  the resulting error through to its phase tag, exercising producer and
  consumer together. The production path still resolves to a single
  monomorphised call to the real thread builder. Internal only; no
  public API or observable behaviour changes. (NTS-134)

- **Breaking (error type):** the `trustMode` / `customRoots` pair
  validation now throws `NtsError.invalidSpec` instead of
  `ArgumentError`. Both violations — a non-null `customRoots` without
  `TrustMode.custom`, and `TrustMode.custom` without non-empty roots —
  previously escaped the documented "single structured failure type"
  contract, so a caller with only an `on NtsError catch` arm missed them
  on the async `ntsGetTime` path. The checks move to
  `_validateTrustPolicy` in `nts_validation.dart` so the `NtsClient`
  factory and every entry point routing through it share one
  implementation. Messages are unchanged; only the thrown type differs.
  Callers catching `ArgumentError` for these two cases must switch to
  `NtsError` (or `NtsErrorInvalidSpec`). (NTS-109)

- `ntsGetTime` and `NtsClient.getTime` now share one preamble and one
  closure binding. Both previously repeated the same three-step
  verification-instant conversion, validation, and re-wrap, then bound a
  structurally identical `warm` / `query` closure pair forwarding five
  arguments apiece — the only difference between the two blocks being
  whether the closures called the top-level functions or the client
  methods. Both now delegate to a shared `_getTimeFor` helper that
  selects the endpoint pair by tear-off and binds the arguments once, so
  the forwarded arguments cannot drift between the two surfaces. The
  burst-orchestration engine is unchanged, as is the `ntsGetTime` branch
  that runs a non-default trust policy against a private, call-scoped
  client. Internal only — both public signatures and all observable
  behaviour, including the promise that validation failures arrive as a
  rejected future rather than a synchronous throw, are unchanged.
  (NTS-77)

- Rust intra-doc links in the generated Dart bindings are now rewritten
  into Dart form. FRB copies `rust/src/api/nts.rs` doc comments verbatim
  into `lib/src/ffi/api/nts.dart`, so the Dart mirror documented Dart
  APIs using Rust paths: 59 links across the file used `::`, Rust
  casing, or `Self`, none of which name anything on the Dart side, so
  every one rendered as a dead reference. A new post-codegen pass in
  `tool/check_bindings.dart` resolves each path against a symbol table
  *derived from the generated Dart* rather than from a casing rule,
  because FRB treats the shapes differently — a plain enum variant
  becomes a lowerCamelCase value, a freezed sealed-class variant a named
  factory, a `#[frb(sync)]` `new` the unnamed constructor, a free
  function a camelCase top-level. A uniform lowercasing rule would emit
  confidently wrong targets for three of those. References to items FRB
  excludes from the bindings are downgraded to inline code, matching
  what the Rust source already does by hand for crate-internal names,
  and anything that resolves to nothing fails the check with the
  originating `rust/src/api/*.rs` line rather than passing through
  Rust-shaped. The Rust source is untouched, so Rust readers keep
  working intra-doc links. Documentation only. (NTS-135)

- `MonotonicClock` no longer names a generated class when deciding
  whether the installed bridge API is the real FFI dispatch
  implementation. The gate tested `api is NtsRustLibApiImpl`, an
  identifier derived from `dart_entrypoint_class_name` in
  `flutter_rust_bridge.yaml`; renaming the entrypoint broke the file
  loudly, but a codegen template change that reshaped the class
  hierarchy could have left it compiling while selecting the opposite
  arm — silently demoting a real bridge to the suspend-frozen
  `Stopwatch` fallback that v7.0.0 removed for production builds. The
  test is now against `BaseApiImpl`, hand-written flutter_rust_bridge
  runtime code that every generated implementation extends, and
  `test/api_smoke_test.dart` pins both arms of the relationship so an
  FRB upgrade that broke it fails a test instead. Internal only; no
  public API or observable behaviour changes. (NTS-115)

- Three dartdoc clarifications on the public API, no code change.
  `NtsSyncedTime.errorBoundMicros` now states outright that it is a
  snapshot bounding the *anchor* instant and stays fixed while
  `utcNow` keeps projecting, so it is not the current maximum error;
  it sketches how to age it with a caller-supplied drift rate, and
  `utcNow` cross-links back to it. `PhaseTimings` now says its fields
  are monotonic elapsed durations measured inside the native call
  rather than calendar timestamps or sleep-inclusive spans, and points
  suspend-inclusive budgeting at `MonotonicClock` / the `getTime`
  budget — summing phases stays sound for in-call accounting, but no
  addend counts suspend, so the sum cannot yield one.
  `NtsClient.invalidate` now distinguishes "no entry was cached" from
  "the spec is invalid": the `false` return reports only the former, an
  invalid spec throws, and nothing is checked against the network in
  either direction.
  (NTS-116, NTS-118, NTS-120)

### Documentation

- `dart run tool/check_bindings.dart` is now documented as the
  canonical way to regenerate the FRB bindings. The docs previously
  gave `flutter_rust_bridge_codegen generate` as the regeneration
  step, which emits the unpatched form and so reverts the five
  post-codegen patch passes the script applies — lint suppression,
  the three diagnostic-message rewrites on the SSE and DCO codec
  catch-all arms, and the Rust-to-Dart intra-doc link rewriting. The
  result fails the drift gate, and the gate's own error message
  pointed back at the command that caused it, so a contributor
  following it verbatim stayed red. That message now names the script
  and says why bare codegen is not a substitute, `DEVELOPMENT.md`
  tabulates all five passes rather than only the lint-suppression
  one, and the remaining references across the PR template, the FRB
  config, `.gitignore`, `pubspec.yaml`, `rust/src/lib.rs`, and the
  ABI-mismatch error text were updated to match. Tooling and docs
  only — no behavioural change. (NTS-136)

- Release notes for `1.4.0` and earlier moved to a new
  `CHANGELOG_ARCHIVE.md`, which is tracked in git but excluded from
  the published tarball. `CHANGELOG.md` had reached 221 KB — the
  largest file in the package and 39% of its uncompressed payload —
  and pub.dev renders the whole of it on the package page. `2.0.0`
  onwards stays in `CHANGELOG.md` (157 KB); the archive carries the
  rest, is linked from the top of `CHANGELOG.md` and from the
  README's "Upgrading" section, and is covered by the doc-snippet
  validator on the same terms as `CHANGELOG.md`. No entries were
  edited or dropped. (NTS-137)


## 8.0.0

### Breaking

- `NtsError` gains an `abiMismatch` variant. The class is `sealed`, so
  any exhaustive `switch` over it must add an arm; a `switch` with a
  `default` or wildcard is unaffected. Nothing else about the existing
  nine variants changed.

- Removed the deprecated millisecond-valued parameters and the constant
  aliasing them, deprecated since 5.2 in favour of the `Duration` /
  `DateTime` spellings. Gone: the `kDefaultTimeoutMs` constant; the
  `timeoutMs` parameter on `ntsQuery`, `ntsWarmCookies`,
  `NtsClient.query`, and `NtsClient.warmCookies`; and the
  `verificationTimeMs` parameter on those four plus `ntsGetTime` and
  `NtsClient.getTime`. Migration is mechanical:
  `timeoutMs: n` becomes `timeout: Duration(milliseconds: n)`,
  `verificationTimeMs: n` becomes
  `verificationTime: DateTime.fromMillisecondsSinceEpoch(n, isUtc: true)`,
  and `kDefaultTimeoutMs` becomes `kDefaultTimeout.inMilliseconds`.
  The `NtsError.invalidSpec` failures raised when a caller supplied
  both spellings of a parameter are gone with them — the conflict is
  no longer representable. (NTS-99)

### Added

- Failures that originate in the FFI *decode* path are now converted to
  `NtsError.abiMismatch` instead of escaping as raw Dart errors. A
  native library built from Rust sources that disagree with these
  bindings dispatches successfully and only fails on the way back,
  inside the generated codec — and because those failures are bare
  `Error`s rather than `NtsError`s, they bypassed the wrapper's
  conversion arm entirely. The result was a `RangeError (byteOffset)`
  naming neither the cause nor the fix. All four asynchronous entry
  points and all five synchronous ones (`ntsDnsPoolStats`,
  `ntsTrustStatus`, `NtsClient.trustMode`, `NtsClient.invalidate`,
  `NtsClient.clear`) now surface a typed error whose message names the
  rebuild (`cargo build --release` in `rust/`, plus
  `flutter_rust_bridge_codegen generate` if the Rust API changed).
  Three decode-failure shapes are attributed to a layout disagreement:
  `RangeError`, `UnimplementedError` (an enum discriminant the
  generated `switch` has no arm for), and `ArgumentError`. `StateError`
  is deliberately excluded — it signals a missed `NtsRustLib.init()`,
  a bootstrap ordering mistake with its own remediation, and continues
  to reach callers unconverted as the entry points' dartdoc promises.
  This complements the CLI loader warning below, which catches the
  common case ahead of the call but cannot fire for a library loaded
  from outside a crate tree, a prebuilt binary shipped without sources,
  or one built for another architecture. (NTS-98)

  The three attributed shapes are no longer taken on faith. Alongside
  the mock-driven tests that prove each entry point is wrapped, a
  second set drives the real generated `sse_decode_*` functions over
  hand-built buffers that disagree with the layout they were generated
  for — a short struct, an unknown enum tag, an out-of-range fieldless
  enum index, a nonsense length prefix — and feeds whatever they throw
  back through the wrapper. Building a genuinely mismatched native
  library in CI is not practical, so the buffers stand in for one. One
  case is pinned as deliberately *not* converted: a `String` whose
  length prefix is honest but whose bytes are not valid UTF-8 throws
  `FormatException`, which reaches callers unchanged. (NTS-101)

### Fixed

- The example package's CLI tools (`nts_cli`, `nts_health`,
  `nts_manifest`) now warn when the native library they load predates
  the Rust sources it was built from. These tools run under plain
  `dart run`, outside the Native Assets pipeline, so nothing kept the
  dylib in step with `rust/src/**`: `autoLocateDylib` resolved the
  build path by existence alone and opened whatever file was there. A
  library built before a subsequent Rust change was loaded silently
  against newer bindings, and the resulting ABI mismatch surfaced as
  an untyped `RangeError (byteOffset)` on every host — including
  known-good ones — with nothing pointing at the real cause. The
  loader now compares the library's mtime against `rust/src/**` and
  `rust/Cargo.toml`, and prints a stderr warning naming `cargo build
  --release` and the crate directory the library came from (derived
  from its path, so a `--library <path>` pointing at another crate is
  named correctly) when it is older. The check stays silent unless
  both `Cargo.toml` and `src/` sit at the derived crate root, so a
  library outside a crate tree is not reported. The run proceeds, since
  the mismatch is not certain. Maintainer/contributor-facing only:
  `rust/target/` is gitignored and pubignored, and package consumers
  build through `hook/build.dart`, whose cargo invocation tracks
  freshness itself. Note the check is one-directional — checking out an
  *older* Rust revision leaves a newer library that is equally wrong
  but indistinguishable by mtime. (NTS-97)

### Changed

- Refreshed both Rust lockfiles ahead of the major, moving 36 packages
  to their latest compatible versions — `tokio` 1.52.3 to 1.53.1,
  `regex` 1.12.3 to 1.13.1, `cc` 1.2.63 to 1.4.0, `memchr` 2.8.1 to
  2.8.3, `webpki-root-certs` 1.0.7 to 1.0.9, plus `anyhow`, `bytes`,
  and the `futures` and `wasm-bindgen` families. Two packages
  (`wasip2`, `wit-bindgen`) drop out of the fuzz lockfile, no longer
  reachable once `jobserver` moved from `getrandom` 0.3 to 0.4. No
  manifest constraint moved; `rust/Cargo.toml` is untouched. Three
  crates are deliberately held back, each pinning rather than loosening
  the gate that rejected the update, per the guidance in the
  `dependency-review` job's own comment block:

  - `thiserror` stays at 2.0.18 in both lockfiles. 2.0.19 switches
    `thiserror-impl` to `syn 3.0.3` while the rest of the graph is on
    `syn 2.0.119`, tripping `multiple-versions = "deny"` in
    `rust/deny.toml`. (NTS-102)
  - `tokio` stays at 1.52.3 in `rust/fuzz/Cargo.lock` only; the
    production lockfile carries 1.53.1. `rustc 1.99.0-nightly` ICEs in
    `rustc_codegen_ssa` compiling 1.53.1 under the sanitizer flag set
    `cargo-fuzz` passes. Stable compiles the same version cleanly, so
    only the fuzz jobs are affected, and the fuzz harness never ships.
    (NTS-103)
  - `rustc-demangle` stays at 0.1.27 in both lockfiles. 0.1.28 declares
    the legacy slash form `MIT/Apache-2.0` rather than the SPDX
    expression `MIT OR Apache-2.0`; `dependency-review` cannot parse it
    and synthesizes a `LicenseRef-bad-*` placeholder that can never
    match the allow-list. The license terms are unchanged and
    acceptable — this is a metadata-format defect upstream.
    `cargo deny` normalizes the slash form and stays green either way.
    (NTS-104)

  `generic-array` also stays at 0.14.7, constrained transitively by the
  RustCrypto AEAD stack rather than by anything this crate declares.


## 7.1.0

### Fixed

- Fixed the example package's `nts_format_test.dart` failing with
  `Bad state: MonotonicClock requires the nts bridge`: the
  `formatGetTimeSuccess` fixture constructs `NtsSyncedTime`, whose
  constructor captures a monotonic anchor from
  `MonotonicClock.instance`, but the test never initialized the mock
  bridge. The test now calls `NtsRustLib.initMock` in `setUpAll`. CI
  additionally runs `flutter test` for the example package (it was
  previously only analyzed), so example-test regressions fail the
  build. (NTS-95)

### Added

- New RFC 5905 §8 clock-filter fields on `NtsTimeSample`, computed in
  the native worker from the four on-wire timestamps (T1 client
  transmit, T2 server receive, T3 server transmit, T4 client
  receive — T4 is now captured immediately after the UDP recv):
  `offsetMicros` (true clock offset θ = ((T2−T1)+(T3−T4))/2, which
  cancels symmetric network delay and excludes server processing
  time, unlike the `roundTrip / 2` approximation), `peerDelayMicros`
  (peer delay δ = (T4−T1)−(T3−T2), the round trip minus server
  processing time), `rootDelayMicros` / `rootDispersionMicros` (the
  reply header's 16.16 fixed-point root metrics converted to
  microseconds — root delay is decoded as *signed* per RFC 5905, with
  negative on-wire values clamped to `0` since a negative delay is
  not physically meaningful), and `serverPrecision` (log₂-seconds
  clock precision
  from the reply header). All five Dart constructor parameters are
  optional and default to `0`, so existing hand-built fixtures and
  mocks keep compiling unchanged; a zero `peerDelayMicros` is treated
  as "not available" by the plausibility check below. (NTS-78)
- New RFC 5905 statistics on `NtsSyncedTime`: `offsetMicros` (the
  winning sample's θ), `jitterMicros` (sample jitter ψ — the RMS of
  the offset differences between the winning sample and every other
  burst sample, RFC 5905 §10; `0` for a single-sample burst), and
  `errorBoundMicros` (worst-case error at the anchor instant,
  following the root-distance recipe: half the winning sample's
  network delay + half the server's root delay + the server's root
  dispersion + the sample jitter). The constructor parameters are
  optional: the statistics default to `0` and the error bound falls
  back to the pre-7.1 `roundTripMicros ~/ 2` worst case. (NTS-78)
- New `NtsTimeSample.recvBoottimeMicros` field: a sleep-aware
  monotonic reading (same clock source and epoch as
  `ntsBoottimeMicros` / `MonotonicClock`) taken inside the native
  worker immediately after the AEAD-NTPv4 UDP recv returned — the
  wire-level receipt instant of the sample, before any FFI-return,
  worker-thread handoff, or Dart event-loop latency. Subtracting it
  from a later `MonotonicClock` reading in the same process yields
  the scheduling lag since receipt. The epoch is arbitrary
  (per-boot): never persist the value or compare it across boots,
  devices, or processes. The public Dart constructor parameter is
  optional and defaults to `0` (an epoch-implausible sentinel that
  triggers the anchor-lag fallback below), so existing hand-built
  fixtures and mocks keep compiling unchanged. (NTS-94)

### Changed

- `ntsGetTime` / `NtsClient.getTime` now select the winning burst
  sample by lowest network delay — the RFC 5905 peer delay δ when it
  is plausible (within `(0, roundTripMicros]`), falling back to the
  locally measured round trip when it is not (pre-7.1-shaped
  fixtures, or a local clock step mid-exchange) — and compensate the
  one-way delay with that same value (`utc + delay / 2` instead of
  `utc + roundTrip / 2`). On real servers δ excludes server
  processing time, so the compensated instant no longer counts the
  server's receive-to-transmit gap as network transit. (NTS-78)
- `ntsGetTime` / `NtsClient.getTime` now anchor the constructed
  `NtsSyncedTime` on the winning sample's wire-level receipt stamp
  instead of a post-`await` Dart-side observation, removing the
  FFI-return / event-loop scheduling latency that previously made
  the compensated UTC lag true time by that (unmeasured) delta.
  Samples whose stamp fails an epoch-plausibility window (hand-built
  fixtures, mock-mode fallback clocks) fall back to the previous
  post-`await` approximation. (NTS-94)

## 7.0.0

### Added

- New public `MonotonicClock` class (exported from `package:nts/nts.dart`):
  a sleep-aware monotonic time source whose readings keep advancing
  while the device is in deep sleep, unlike `Stopwatch`. Reads
  `CLOCK_BOOTTIME` on Android/Linux, `mach_continuous_time` on
  iOS/macOS, and `QueryInterruptTimePrecise` on Windows through a new
  synchronous bridge call (`ntsBoottimeMicros`). Each instance
  resolves its source once at construction, so readings from one
  instance never mix epochs; construction before bridge init throws
  (see the breaking `NtsSyncedTime` entry below for the exact
  contract). The shared `MonotonicClock.instance` is the same
  timeline the package now uses internally. (NTS-90)

### Changed

- **Breaking:** constructing an `NtsSyncedTime` before the bridge is
  initialized now throws a `StateError` (naming `NtsRustLib.init()`
  as the fix). In 6.0.0 the constructor anchored on a plain
  `Stopwatch` and worked without the bridge; it now captures its
  anchor from `MonotonicClock.instance`, which — like direct
  `MonotonicClock` construction — fails fast when neither
  `NtsRustLib.init()` nor `NtsRustLib.initMock()` has run. A
  production build can therefore never silently degrade to a clock
  that freezes during device sleep. The `Stopwatch` fallback exists
  only for mock mode (`NtsRustLib.initMock()`, or a hand-supplied API
  passed to `NtsRustLib.init(api: ...)`, when the API does not stub
  `crateApiNtsNtsBoottimeMicros`) and is gated structurally:
  a real bridge (the generated FFI implementation installed by
  `NtsRustLib.init()`) dispatches the clock read directly with no
  probe and no catch, so any failure propagates instead of silently
  switching the instance to a suspend-frozen source. Migration:
  `await NtsRustLib.init()` (or `NtsRustLib.initMock(...)` in tests)
  before touching `MonotonicClock`, `NtsSyncedTime`, or `ntsGetTime`;
  downstream mocks should stub `crateApiNtsNtsBoottimeMicros` to keep
  the sleep-aware source in tests. The throwing lazy static is not
  poisoned: the first `MonotonicClock.instance` access after init
  resolves normally. (NTS-93)

- `NtsSyncedTime.utcNow` / `elapsedSinceSync`, the `getTime` total
  timeout budget, and the bridge admission gate's queue-wait metering
  now run on the sleep-aware `MonotonicClock.instance` timeline
  instead of per-call `Stopwatch`es. A device that sleeps mid-session
  no longer silently freezes the projected clock or stalls an
  in-flight budget: `utcNow` stays correct across suspend/resume, and
  a budget that elapses during sleep surfaces as `timeout(ntp)` on
  resume. Pure-Dart tests keep working through
  `NtsRustLib.initMock()`, which retains the `Stopwatch` fallback for
  mocks that do not stub the boottime call (see the breaking entry
  above). (NTS-90)

- The top-level `ntsGetTime` now accepts optional `trustMode` and
  `customRoots` parameters, so a one-call synchronized clock can run
  under a non-default trust-anchor policy without hand-constructing
  an `NtsClient`. The default (`TrustMode.platformWithFallback`, no
  custom roots) keeps the existing process-wide singleton path
  byte-for-byte unchanged; any other policy routes the whole
  warm+burst flow through a private call-scoped client whose native
  handle is disposed before the call returns. This is sound on this
  path specifically because `ntsGetTime` always forces a fresh
  handshake and spends only the cookies that handshake minted — no
  cache-reuse window exists in which a session established under a
  different policy could be served. Pair validation matches the
  `NtsClient` constructor (`customRoots` requires `TrustMode.custom`
  and vice versa, rejected with `ArgumentError` before any FFI
  dispatch). `ntsQuery` / `ntsWarmCookies` are deliberately
  unchanged: their value is the warm session cache, and a per-call
  policy there requires session-table re-keying tracked separately.
  (NTS-89)

## 6.0.0

### Breaking changes

- Removed the eight deprecated underscore-prefixed typedef aliases
  for the pre-3.0 `NtsError` variant names (`NtsError_InvalidSpec`,
  `NtsError_Network`, `NtsError_KeProtocol`, `NtsError_NtpProtocol`,
  `NtsError_Authentication`, `NtsError_Timeout`, `NtsError_NoCookies`,
  `NtsError_Internal`) and the `@Deprecated` `field0` getter aliases
  on the variant subclasses. Both surfaces had been deprecated since
  3.0.0; removal was scheduled for 4.0.0, deferred, and missed again
  at 5.0.0. Migration is mechanical: drop the underscore
  (`NtsError_X` → `NtsErrorX`) and switch `field0` reads /
  `:final field0` pattern matches to the named field (`message` on
  every string-payload variant, `phase` on `NtsErrorTimeout`).
  (NTS-87)
