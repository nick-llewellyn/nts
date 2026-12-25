# `nts` example — GUI user manual

A walkthrough of the `nts` example desktop / mobile application: what each
panel does, how to drive a query, and what the on-screen feedback means.
This guide assumes the app is already installed and launches successfully;
for setup notes see the [main README](README.md).

## Visual identity

The app uses the indigo brand colour (`#3F51B5`) for the title
bar text, primary action buttons, and selection highlights. The chrome
itself sits on a clean light or dark surface that follows your operating
system's theme — the brand colour is meant to read as an accent, not as a
dominant background. Amber is reserved for two specific things:

- **Favourite stars** in the server list.
- **Warning entries** in the live log (timeouts, network errors,
  no-cookies responses).

These are the only colour codes you need to interpret at a glance.

## Layout

The **Client** tab shows the server list, actions, trust and clock
controls, and latest result. On compact screens, with enlarged text, or
when **Custom roots** is selected, the tab scrolls: swipe up from the
controls just below the server list to reach the editor, validation
messages and remaining controls. A swipe that starts on the server list
scrolls only the list, so browse more servers there and swipe the
controls below it to scroll the tab. When the on-screen keyboard and
enlarged text leave no room for those controls beside the list, the list
opens out to its full length inside the tab instead, and a swipe anywhere
scrolls the tab past every server to the controls below. The
**Log** tab shows the full history.

## Server list

The list is loaded from a curated catalog of public NTS-KE servers
maintained as part of the app. Each row shows the server hostname, the
operator (e.g. Cloudflare, Netnod, PTB), the geographic region, and —
where the operator publishes it — the NTP stratum. Servers known or
observed during the session to negotiate post-quantum key exchange and
256-bit symmetric crypto carry a green **`PQ`** badge on the right.

### Searching

Type any substring into the **Search** field at the top of the panel:
hostname, location (a country or zone), operator name, or any free-form
note attached to the server. Matching is case-insensitive and updates as
you type. Switching to **Log** and back keeps the search text and filter.
Clear the field to remove the search filter.

### Filtering by region

Use the **Region** dropdown to narrow the list to servers physically
located in a particular country or zone. Global entries (`All`) remain
visible in every region. Choosing **All regions** clears this filter.

### Post-quantum servers

Toggle the **`PQ`** chip next to the region dropdown to show only
servers that support `CryptoPolicy.strictPostQuantum` (ML-KEM key
exchange, a 256-bit TLS 1.3 cipher suite, and a 256-bit NTS AEAD):

- At launch, badges and the **`PQ`** filter are seeded from the catalog
  hosts verified to negotiate post-quantum NTS-KE (without altering the
  upstream `nts-sources.yml` schema).
- With an explicit mock or automatic mock fallback, observations are
  **simulated** from the catalog. The PQ filter includes them, but the
  badge tooltip and accessibility label never call them verified live.
- On the native bridge, live badge updates are positive-only: a successful
  **Strict PQ (256-bit)** query, warm-up or Get Time promotes the host
  to a live-verified **`PQ`** badge. A **Standard (PQ preferred)** query
  or Get Time promotes it only when all three dimensions (`kx=`, `cipher=`,
  and `aead=`) are reported and meet strict-PQ strength (`Standard`
  warm-ups do not carry `aeadId` and therefore cannot promote a host).
- A weaker `Standard` negotiation or missing telemetry does not revoke
  a seeded or previously proven **`PQ`** badge (hovering or
  long-pressing a badge says whether it is verified live, simulated, or
  catalog-seeded). Because a retained badge reflects known
  capability rather than guaranteeing the latest call's parameters,
  check `last-handshake-crypto:` in the **Trust status** panel (or the
  live log) to verify what the most recent handshake actually
  negotiated.

### Favourites

Tap the star icon on the left of a row to pin a server. Pinned servers:

- Persist between launches (saved to local app preferences — no account
  or cloud sync involved).
- Sort above unpinned servers. Each group is alphabetical by hostname,
  regardless of pin order.
- Can be the only servers shown by toggling the **Favourites** chip
  next to the region dropdown.

To unpin, tap the gold star a second time. If local preferences cannot
be read, the app starts with an empty, session-only set of favourites.
A failed save leaves the current pins usable but they may not survive a
restart. Check **Log** for a `favourites` warning in either case.

### Selecting a server

Tap any row to mark it as the active target. The row is highlighted and
the action buttons become enabled. Only one server is active at a time;
tapping a different row reassigns the selection.

At launch the first catalog entry is selected, even if a favourite sorts
above it. If the catalog is empty or a filter hides the selected server,
all three actions are disabled. Select a visible row or clear the filter
to use the previous selection again. Filtering never picks a substitute.

## Actions

Three buttons sit between the server list and the log. Each runs against
the selected server and only while that server is visible in the list
(see [Selecting a server](#selecting-a-server)):

- **NTS Query** — requests one authenticated time sample with round-trip
  latency and stratum. The client reuses a matching session with usable
  cookies when possible. Otherwise it first runs a key-establishment
  handshake (NTS-KE).
- **Warm Cookies** — runs NTS-KE without asking for time. The log's
  `recovered N fresh cookie(s)` counts cookies returned by that handshake.
  Use this before **NTS Query** to move the handshake out of the query
  path. Changing client settings such as the crypto policy replaces the
  client, so the new client cannot reuse the warmed session.
- **Get Time** — runs the high-level `getTime` flow: a warming handshake
  followed by a serial burst of authenticated queries, keeping the
  lowest-delay sample as a synchronized clock — the RFC 5905 peer
  delay when it falls inside the selection window
  `(0, roundTripMicros]`, which healthy samples normally do, else
  the measured round trip.
  Tuning is fixed and internal on every platform: up to 8 samples
  (clamped to the fresh
  cookie count) under one total 8-second budget shared with the
  handshake. The log line reports the burst size, the projected
  current UTC, and the worst-case error bound (`errorBoundMicros`,
  the RFC 5905 root-distance recipe: half the winning sample's
  network delay, plus the server-reported root delay/dispersion
  contribution, plus the burst's RMS jitter), rounded up to the
  displayed precision so the figure shown is never below the real bound.
  This is the "do the whole thing for me" path; contrast a Get Time press
  with a cold NTS Query press to see what the burst-and-select layer adds.

All actions are **re-entrant**: tap them as many times as you like, with
or without changing the selected server in between, and every request
runs concurrently. Results land in the log in the order they complete,
which usually reflects each server's response time.

### Custom roots

Choose **Custom roots** to paste PEM and tap **Apply**, or use **Load
file…** for a PEM or DER file. Editing the paste field, applying, clearing,
starting another file selection or switching trust mode cancels any
pending file result, including a late error.

### Crypto policy

The **crypto policy** dropdown beside the trust-mode dropdown controls
the cryptographic posture used for NTS-KE handshakes and NTPv4 AEAD
negotiation:

- **Standard (PQ preferred)** (default) — `CryptoPolicy.standard`.
  Offers hybrid `X25519MLKEM768` first with classical TLS 1.3 fallback
  and prefers 256-bit NTS AEADs (`[17, 31, 15, 30]`) while keeping
  the RFC 8915 AES-128 baseline available.
- **Strict PQ (256-bit)** — `CryptoPolicy.strictPostQuantum`. Fails
  closed unless the server negotiates an ML-KEM key-exchange group
  (zero classical fallback), a 256-bit TLS 1.3 cipher suite, and a
  256-bit NTS AEAD (`[17, 31]`). Pair this with the **`PQ`** filter
  chip to find candidates. A badge is not proof of what the current
  request negotiated.

Because `CryptoPolicy` is fixed at `NtsClient` construction, changing
the dropdown disposes the active client, mints a new one, and clears the
per-client handshake status rows until the next handshake completes.

### Did this request use post-quantum key exchange?

Select **Standard (PQ preferred)** and tap **Get Time**. Above the log
preview, **Latest result** shows the winning sample's key exchange, TLS
cipher and NTS encryption algorithm. The same summary appears for **NTS
Query** and **Warm Cookies** (which does not report NTS encryption).

- **Post-quantum negotiated** means the TLS key exchange used ML-KEM,
  for example `X25519MLKEM768`. This does not by itself establish that
  the symmetric algorithms also met the strict policy.
- **Classical fallback** means a classical group such as `X25519` was
  used, even if the server has a **PQ** badge.
- **Key exchange unavailable** means the group was missing or unrecognised.
  Other reported details are still shown. **Cryptographic details
  unavailable** means none were reported.

Mock results are marked **(simulated)**. **Compare clocks** shows the
legacy and strict results separately: each burst has its own winning
sample. **Strict clock** controls timekeeping, not the crypto policy.

Below the action strip, the **Trust status** panel shows both
`last-handshake-backend:` (the resolved `TrustBackend`) and
`last-handshake-crypto:` (the negotiated TLS key-exchange group, TLS
1.3 cipher suite, and NTS AEAD — highlighted in green when a
post-quantum key-exchange group was negotiated).

Failures show the originating backend when known, as `[backend=…]`
after the host in the log, not necessarily a completed certificate
verification. A result from a replaced client is marked superseded in
the log and export, and does not update the active client's status.
`dnsSaturation` and `dnsSpawnFailed` indicate immediate local refusal,
not a remote server that missed a deadline.

### Clock mode

The **clock mode** dropdown next to the trust-mode dropdown picks what
**Get Time** runs:

- **Legacy clock** (default) — `NtsClient.getTime`, as described above.
  The result is anchored on `MonotonicClock`, which is best effort: it
  names no clock source and can switch to a counter that stops during
  device sleep without telling you. If the server refused the rest of
  the burst after earlier samples landed, the `OK` headline appends
  `kiss=<code>`.
- **Strict clock** — `NtsClient.getTimeStrict` on a
  `StrictClockContext`, resolved on first use. Every sample must carry
  a receipt stamp from that context's clock. A suspend during a query
  can discard that sample without ending the burst. A failure of the
  clock itself fails the call; there is no fallback. The log adds a row with
  the context's provenance, clock source and generation, and the
  reference and anchor readings the projected UTC is computed from
  (and appends `kiss=<code>` to the `OK` headline on a partial-burst
  refusal).
- **Compare clocks** — runs both against the selected server, one after
  the other, then logs one line comparing them at the same instant: the
  difference between the two projected UTC values, then each path's
  UTC, round trip, offset θ and clock, with the guarantee each clock
  does or does not give. The legacy value is read just before and just
  after the strict one and taken at the midpoint, so the order of the
  reads does not skew the difference; the `±` after it is half that
  bracket, rounded up (to a whole microsecond, and again to the displayed
  precision when shown, so it never understates the bracket). If the
  legacy leg receives a server refusal kiss code (whether it failed or
  returned partial samples), the strict leg is skipped rather than
  querying a refusing server again and the log records
  `Comparison skipped`. If a
  trust-mode, crypto-policy, or custom-roots
  change replaces the client mid-run, the comparison is abandoned rather
  than mixing results from two clients, and the log names the change.

In the strict and compare modes a **Strict clock** panel appears below
the trust status. It shows the held context (provenance, source,
descriptor versions, generation) and whether it was still valid at the
last call, with three actions:

- **Re-resolve** — binds a fresh context. This is the only recovery
  after an invalidation: an invalid context refuses every read and is
  never repaired or silently replaced.
- **Invalidate** — invalidates the held context on purpose, to show the
  fail-closed path: strict Get Time refuses to run until you re-resolve.
- **Export reference** — offers the last strict result for same-boot
  transfer (`exportReference`). This release approves no boot-scope
  provider, so the export is always refused with `providerNotApproved`
  and the context stays valid.

Strict failures are logged with an explanation and never crash the app.
Under the mock bridge (`--dart-define=NTS_BRIDGE=mock`, or the mock
fallback) the strict modes log that the strict clock is unavailable,
because the mock cannot vouch for a clock source; legacy mode still
works.

## Live log

Every action emits one or more log entries, prefixed with a UTC
timestamp, a severity (`INFO`, `WARN`, `ERROR`), the operation name, and
the host in square brackets. A `WARN` or `ERROR` entry whose handshake
had resolved a trust backend adds `[backend=…]` after the host; a success
carries it as `trust=` in the message instead. A successful query shows
round-trip time, stratum and server UTC, then an indented line with the
authenticated-encryption algorithm, fresh cookies, trust backend and,
when reported, TLS 1.3 key-exchange group `kx=` and cipher suite `cipher=`.
`cookies=` counts fresh cookies in this response, not the number left in
the client. Get Time also logs `kx=`, `cipher=` and `aead=` for
the winning sample when available, including each leg of Compare clocks.

The view follows the latest entries, including bursts. Scroll up to read
older entries without being pulled forward, then scroll back to the bottom
to resume following. Dragging, the mouse wheel and the scrollbar (its thumb
or track) all count, and clearing the log resumes following too.

### Reading round-trip times

The `rtt=` field auto-selects units so the value stays compact:
microseconds (`µs`) for sub-millisecond responses, milliseconds (`ms`)
for typical internet round trips, seconds (`s`) for the rare slow
response. You can compare values across servers without converting.

### Reading the AEAD label

The `aead=` field names the authenticated-encryption algorithm the
server negotiated during the handshake. `AES-SIV-CMAC-256(15)` is the
RFC 8915 mandatory baseline; since 12.0 the client offers the
AES-256-keyed algorithms `AES-SIV-CMAC-512(17)` and
`AES-256-GCM-SIV(31)` first (`[17, 31, 15, 30]`), so catalog servers
that support 17 or 31 and honour client preference may negotiate those
instead of 15. The parenthesised number is the IANA registry id.

### Copying and sharing

The log keeps the most recent 500 entries and drops the oldest first, so
what you copy or share is what is still there. It is rendered as
selectable text, so you can drag-select any substring (a single error
line, the cryptographic detail of a successful query, the whole buffer)
and copy with the standard system shortcut. A
share button is available in the log header for handing the entire
buffer off to Mail, Files, AirDrop, or whatever sharing destinations
your platform exposes. Dismissing the sheet is harmless. If sharing fails,
the log shows a warning and you can still copy the text.

## Status banners

Two banners can appear at the top of the window — both indicate that the
app is in a degraded mode and is telling you why so you don't read the
results as authoritative:

- **mock fallback** — the app could not load the native Network Time
  Security engine on this device and is running against a built-in
  simulator instead. Time samples in this mode are synthesised, not real
  measurements; treat them as UI placeholders only. (Launching with
  `--dart-define=NTS_BRIDGE=mock` selects the same simulator
  deliberately — no banner appears and the header label reads `mock`
  rather than `mock (load failed)`.)
- **Server catalog is empty** / **Failed to load servers** — the bundled
  list of servers is missing or could not be parsed. The action buttons
  stay disabled because there is nothing to probe. The header label next
  to the title also reflects the active mode (`real bridge`, `mock`, or
  `mock (load failed)`).

In normal operation, neither banner is visible. If a diagnostic is too
long to fit, scroll the banner independently of the tabs. If the bridge
was only partially initialized, the app cannot safely switch to the mock;
the **Bridge unavailable** screen shows the full, scrollable error instead.
