// Point-in-time seed of curated catalog servers observed to negotiate
// post-quantum hybrid TLS 1.3 key exchange (`X25519MLKEM768`) with a
// 256-bit TLS 1.3 cipher suite and a 256-bit NTS AEAD (`AES-SIV-CMAC-512`
// or `AES-256-GCM-SIV`).
//
// Kept separate from `assets/nts-sources.yml` so the bundled catalog
// preserves upstream's exact schema without adding custom fields. The
// example app uses this set only as the initial badge / filter state;
// any live handshake recorded by [NtsController] overrides the seed
// per host via [AppState.observedPostQuantum].
//
// Last verified against `assets/nts-sources.yml` with
// `fvm dart run bin/nts_health.dart --samples 1 --format json assets/nts-sources.yml`
// on 2026-12-06 (10 of 86 healthy hosts negotiated `X25519MLKEM768` +
// 256-bit TLS 1.3 + `AES-SIV-CMAC-512` ID 17).

/// Hostnames in `assets/nts-sources.yml` verified to support
/// `CryptoPolicy.strictPostQuantum` (ML-KEM key exchange, 256-bit TLS 1.3
/// cipher suite, and 256-bit NTS AEAD).
const Set<String> kKnownPostQuantumHosts = {
  'beatquantum.com',
  'ntp.nanosrvr.cloud',
  'ntp01.maillink.ch',
  'ntp02.maillink.ch',
  'ntp03.maillink.ch',
  'ntp1.glypnod.com',
  'ntp2.glypnod.com',
  'nts1.ntp.hr',
  'sysadmin.wiki',
  'time.xargs.org',
};

/// Case-insensitive lookup against [kKnownPostQuantumHosts]. DNS names are
/// case-insensitive, so callers passing mixed-case hostnames (e.g. from the
/// CLI) get the same capability verdict without mutating the supplied spec.
bool isKnownPostQuantumHost(String host) =>
    kKnownPostQuantumHosts.contains(host.toLowerCase());
