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

Three stacked panels, top to bottom:

| Panel             | Role                                              |
| ----------------- | ------------------------------------------------- |
| **Server list**   | Browse, filter, and select an NTS server.         |
| **Action strip**  | Trigger a time query or a cookie-warming request. |
| **Live log**      | Read, copy, and share the results of every run.   |

The panel split is fixed at roughly half-and-half between the server list
and the log, with the action strip occupying its natural height in
between.

## Server list

The list is loaded from a curated catalog of public NTS-KE servers
maintained as part of the app. Each row shows the server hostname, the
operator (e.g. Cloudflare, Netnod, PTB), the geographic region, and —
where the operator publishes it — the NTP stratum.

### Searching

Type any substring into the **Search** field at the top of the panel:
hostname, operator name, country, or any free-form note attached to the
server. Matching is case-insensitive and updates as you type.

### Filtering by region

Use the **Region** dropdown to narrow the list to servers physically
located in a particular country or zone. Choosing **All regions** clears
the filter.

### Favourites

Tap the star icon on the left of a row to pin a server. Pinned servers:

- Persist between launches (saved to local app preferences — no account
  or cloud sync involved).
- Always sort to the top of the list, in the order you pinned them.
- Can be the only servers shown by toggling the **Favourites only** chip
  next to the region dropdown.

To unpin, tap the gold star a second time.

### Selecting a server

Tap any row to mark it as the active target. The row is highlighted and
the action buttons become enabled. Only one server is active at a time;
tapping a different row reassigns the selection.

If no server is selected (e.g. immediately after launch, or when filters
hide every row), the action buttons are greyed out.

## Actions

Three buttons sit between the server list and the log:

- **NTS Query** — performs a full RFC 8915 exchange against the selected
  server: a Network Time Security key-establishment handshake followed by
  an authenticated NTP time request. The result is an authoritative time
  sample with round-trip latency and stratum.
- **Warm Cookies** — runs only the key-establishment leg and refreshes the
  pool of single-use authentication cookies the client keeps for the
  selected server. The pool size is set by the server's NTS-KE policy
  (RFC 8915 §4) and is reported in the live log as the
  `recovered N fresh cookie(s)` count. Use this if you plan to make a
  burst of subsequent queries and want to amortise the handshake cost.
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
  contribution, plus the burst's RMS jitter).
  This is the "do the whole thing for me" path; contrast a Get Time press
  with a cold NTS Query press to see what the burst-and-select layer adds.

All actions are **re-entrant**: tap them as many times as you like, with
or without changing the selected server in between, and every request
runs concurrently. Results land in the log in the order they complete,
which usually reflects each server's response time.

### Clock mode

The **clock mode** dropdown next to the trust-mode dropdown picks what
**Get Time** runs:

- **Legacy clock** (default) — `NtsClient.getTime`, as described above.
  The result is anchored on `MonotonicClock`, which is best effort: it
  names no clock source and can switch to a counter that stops during
  device sleep without telling you.
- **Strict clock** — `NtsClient.getTimeStrict` on a
  `StrictClockContext`, resolved on first use. Every sample must carry
  a receipt stamp from that context's clock, and a clock fault fails
  the call instead of falling back. The log line adds a third row with
  the context's provenance, clock source and generation, and the
  reference and anchor readings the projected UTC is computed from.
- **Compare clocks** — runs both against the selected server, one after
  the other, then logs one line comparing them at the same instant: the
  difference between the two projected UTC values, then each path's
  UTC, round trip, offset θ and clock, with the guarantee each clock
  does or does not give. The legacy value is read just before and just
  after the strict one and taken at the midpoint, so the order of the
  reads does not skew the difference; the `±` after it is half that
  bracket, rounded up. If a trust-mode or custom-roots change replaces
  the client mid-run, the comparison is abandoned rather than mixing
  results from two clients.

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
the host in square brackets. A successful query produces a two-line
entry — a headline with the round-trip time and the server's reported
UTC, and an indented continuation with the cryptographic detail
(authenticated-encryption algorithm and remaining cookie count).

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

The log is rendered as selectable text, so you can drag-select any
substring (a single error line, the cryptographic detail of a successful
query, the whole buffer) and copy with the standard system shortcut. A
share button is available in the log header for handing the entire
buffer off to Mail, Files, AirDrop, or whatever sharing destinations
your platform exposes.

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

In normal operation, neither banner is visible.
