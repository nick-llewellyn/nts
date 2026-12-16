// Minimal `package:nts` usage example — a warm-then-burst flow against
// `time.cloudflare.com` over RFC 8915. Phase 1 warms a session with
// a fresh NTS-KE handshake. Phase 2 uses the fresh cookie count to
// size a serial burst of authenticated NTPv4 queries, picks the
// lowest-RTT reply, and applies the standard symmetric-path delay
// correction to recover the server's clock at the moment the chosen
// reply arrived.
//
// `ntsQuery` returns the raw protocol primitives — server transmit
// timestamp plus measured round-trip time — not a finished synchronized
// clock. For a synchronized clock, `ntsGetTime` runs a bounded burst
// and prefers RFC 5905 peer delay when usable, excluding server
// processing time. See the README's "Manual control (advanced
// primitives)" section for the difference.
//
// From `example/`, run `flutter run -t main.dart` so Flutter bundles
// the native library for the bridge's default loader. `dart run` also
// invokes the build hook, but the CLI explicitly opens a separately
// built library. See `example/lib/src/cli/bridge_loader.dart`.

// ignore_for_file: avoid_print

import 'package:nts/nts.dart';

Future<void> main() async {
  // Bridge bootstrap. Resolves the bundled `libnts_rust.{dylib|so|dll}`
  // through the stable Native Assets API and wires the FRB dispatch
  // table. Must be awaited before any nts* entry point; repeated and
  // concurrent calls converge on the first rather than re-initializing.
  await NtsBridge.ensureInitialized();

  // Port 4460 is the standard NTS-KE port. Both arguments are required.
  const spec = NtsServerSpec(host: 'time.cloudflare.com', port: 4460);

  try {
    // Phase 1 — warm the cookie jar. Forces a fresh TLS 1.3 NTS-KE
    // handshake against `spec`, ingests the delivered cookie pool, and
    // returns an `NtsWarmCookiesOutcome` whose `freshCookies` field
    // reports how many cookies the server handed out alongside a
    // `phaseTimings` breakdown of the measured network phases.
    // Warming replaces only the session matching `spec` and the
    // resolved `verificationTime` policy on this client. Here both
    // calls use the default client and omit the override. `timeout` and
    // `dnsConcurrencyCap` are omitted here so the package's tuned
    // defaults (`kDefaultTimeout`, `kDefaultDnsConcurrencyCap`)
    // apply; `bridgeConcurrencyCap` is passed explicitly (at its
    // default value) to surface the Dart-side admission gate that
    // bounds how many of the package's calls occupy
    // `flutter_rust_bridge` worker threads at once.
    final warmed = await ntsWarmCookies(
      spec: spec,
      bridgeConcurrencyCap: kDefaultBridgeConcurrencyCap,
    );
    print('warmed   = ${warmed.freshCookies} cookies');

    // Phase 2 — query once per cookie reported by the warm-up. A
    // matching, usable session avoids another handshake. A response's
    // `freshCookies` counts new cookies, not the remaining supply.
    final samples = <NtsTimeSample>[];
    for (var i = 0; i < warmed.freshCookies; i++) {
      samples.add(
        await ntsQuery(
          spec: spec,
          bridgeConcurrencyCap: kDefaultBridgeConcurrencyCap,
        ),
      );
    }

    // Pick the shortest round trip. This limits the delay we compensate
    // for, but does not guarantee a symmetric path.
    final best = samples.reduce(
      (a, b) => a.roundTripMicros <= b.roundTripMicros ? a : b,
    );

    // Apply the standard symmetric-path correction: assume the one-way
    // delay is half the round-trip, so the server's clock at the moment
    // its reply landed locally is `utc_unix_micros + rtt / 2`. The
    // package returns the raw server transmit timestamp on purpose;
    // applying this offset is the caller's responsibility because the
    // "right" filter (median, lowest-RTT, Marzullo, …) is workload
    // specific.
    final adjustedMicros = best.utcUnixMicros + (best.roundTripMicros ~/ 2);
    final adjustedUtc = DateTime.fromMicrosecondsSinceEpoch(
      adjustedMicros,
      isUtc: true,
    );
    final rttMs = best.roundTripMicros / 1000.0;

    print('samples  = ${samples.length}');
    print('best-rtt = ${rttMs.toStringAsFixed(2)} ms');
    print('utc      = ${adjustedUtc.toIso8601String()}  (RTT/2-compensated)');
    print('stratum  = ${best.serverStratum}');
    print('aead-id  = ${best.aeadId}');
    print('cookies  = ${best.freshCookies}');
  } on NtsError catch (err) {
    // `NtsError` is a Dart 3 sealed class — exhaustive switch
    // expressions catch new variants at compile time if the package
    // ever grows them. This handles protocol and timeout errors, not
    // every exception (for example, disposal while queued can throw
    // StateError on these legacy calls).
    final detail = switch (err) {
      NtsErrorInvalidSpec(:final message) => 'invalid spec: $message',
      NtsErrorNetwork(:final message) => 'network: $message',
      NtsErrorKeProtocol(:final message) => 'NTS-KE: $message',
      NtsErrorNtpProtocol(:final message) => 'NTP: $message',
      NtsErrorAuthentication(:final message) => 'AEAD auth: $message',
      NtsErrorTimeout(:final phase) => 'timeout in phase ${phase.name}',
      NtsErrorNoCookies() => 'no cookies returned',
      NtsErrorTrustBackendUnavailable(:final message) =>
        'trust backend unavailable: $message',
      NtsErrorInternal(:final message) => 'internal: $message',
      NtsErrorAbiMismatch(:final message) => 'ABI mismatch: $message',
      NtsErrorClockFault(:final stage, :final fault) =>
        'clock fault in stage ${stage.name}: ${fault.message}',
    };
    print('nts call failed: $detail');
  }
}
