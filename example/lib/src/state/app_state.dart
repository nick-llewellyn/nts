// Top-level signals graph for the example app.
//
// Owns the loaded server catalog, the user's filter / search /
// favourites inputs, the currently-selected server, and the live log
// buffer. Exposes one computed signal — [filteredServers] — that
// produces the list the UI renders after applying every active filter
// and pulling favourites to the top.
//
// There is no global "busy" signal: NTS operations are re-entrant and
// race independently. Each call posts its own start / outcome lines
// into [log], tagged by host, so overlapping invocations stay
// distinguishable in the on-screen timeline.
//
// The catalog itself is loaded once during bootstrap and never
// mutated. Every other piece of state is a `Signal<…>` whose updates
// propagate through `filteredServers` automatically thanks to the
// signals-core dependency tracking.

import 'dart:typed_data' show Uint8List;

import 'package:nts/nts.dart'
    show
        ClockSourceDescriptor,
        CryptoPolicy,
        NtsBridge,
        NtsBridgeState,
        StrictClockError,
        StrictClockInvalidationReason,
        StrictClockProvenance,
        TrustBackend,
        TrustMode;
import 'package:signals/signals.dart'
    show Computed, ReadonlySignal, Signal, computed, signal;

export 'clock_mode.dart' show ClockMode;

import '../data/post_quantum_hosts.dart' show isKnownPostQuantumHost;
import '../data/server_entry.dart';
import 'clock_mode.dart';
import 'favorites_store.dart';
import 'log_buffer.dart';
import 'nts_format.dart' show isPostQuantumKeyExchangeGroup;

/// Sentinel value used by [regionFilter] to represent "no filter".
const String kAllRegions = 'All regions';

/// Catalog-side `location` value marking a server as globally
/// reachable (e.g. anycast). Treated as a wildcard by the region
/// filter: universal servers are always visible, and the value is
/// suppressed from the region dropdown so it can't be selected
/// directly (it would behave identically to [kAllRegions]).
const String kUniversalLocation = 'All';

/// What the Client tab shows about the strict clock context
/// [NtsController] holds. A context's validity changes without
/// notifying anyone, so the controller publishes a fresh snapshot after
/// every strict action rather than exposing the context itself.
sealed class StrictClockSnapshot {
  const StrictClockSnapshot();
}

/// A resolved context, as observed by the last strict action.
final class StrictClockBound extends StrictClockSnapshot {
  const StrictClockBound({
    required this.provenance,
    required this.descriptor,
    required this.generation,
    this.invalidation,
    this.hasSyncedTime = false,
  });

  final StrictClockProvenance provenance;
  final ClockSourceDescriptor descriptor;
  final int generation;

  /// Why the context stopped being usable, or `null` while no call on
  /// it has failed.
  final StrictClockInvalidationReason? invalidation;

  /// Whether a strict Get Time has produced a result on this context,
  /// which the same-boot export can then offer.
  final bool hasSyncedTime;
}

/// The last resolution attempt failed, so no context is held.
final class StrictClockUnavailable extends StrictClockSnapshot {
  const StrictClockUnavailable(this.error);

  /// The [StrictClockError] the package refused with, or whatever else
  /// the resolver threw.
  final Object error;

  String get message => switch (error) {
    StrictClockError(:final message) => message,
    _ => '$error',
  };
}

/// Negotiated cryptographic parameters from the active client's most recent
/// successful `NTS Query` or `Warm Cookies` handshake.
final class HandshakeCryptoSummary {
  const HandshakeCryptoSummary({
    required this.host,
    this.tlsKeyExchangeGroup,
    this.tlsCipherSuite,
    this.aeadId,
  });

  final String host;
  final int? tlsKeyExchangeGroup;
  final int? tlsCipherSuite;
  final int? aeadId;

  bool get isPostQuantum => isPostQuantumKeyExchangeGroup(tlsKeyExchangeGroup);
}

/// Aggregate state container injected once at startup. Held by the
/// top-level widget tree so children can read individual signals
/// without dragging around a half-dozen parameters.
class AppState {
  AppState({
    required this.bridgeMode,
    required this.bridgeLoadError,
    required this.catalog,
    required this.favorites,
    required this.log,
    this.mockFallback = false,
    NtsBridgeState? bridgeState,
  }) : simulated =
           mockFallback ||
           (bridgeState ?? NtsBridge.state) != NtsBridgeState.native,
       selected = signal<NtsServerEntry?>(
         catalog.isEmpty ? null : catalog.first,
       ),
       searchQuery = signal<String>(''),
       regionFilter = signal<String>(kAllRegions),
       favoritesOnly = signal<bool>(false),
       postQuantumOnly = signal<bool>(false),
       trustMode = signal<TrustMode>(TrustMode.platformWithFallback),
       cryptoPolicy = signal<CryptoPolicy>(CryptoPolicy.standard),
       lastHandshakeBackend = signal<TrustBackend?>(null),
       lastHandshakeCrypto = signal<HandshakeCryptoSummary?>(null),
       observedPostQuantum = signal<Map<String, bool>>(const {}),
       customRoots = signal<Uint8List?>(null),
       customRootsLabel = signal<String>(''),
       clockMode = signal<ClockMode>(ClockMode.legacy),
       strictClock = signal<StrictClockSnapshot?>(null) {
    filteredServers = computed<List<NtsServerEntry>>(_recomputeFiltered);
    regions = _collectRegions(catalog);
  }

  /// Free-form label rendered in the AppBar so the developer can
  /// tell at a glance whether the bridge is real or mocked.
  final String bridgeMode;

  /// Bootstrap diagnostic, or null when bootstrap was clean. Populated
  /// by a bridge-initialization failure or a catalog-load failure (both,
  /// concatenated, if they coincide), so it does not on its own imply
  /// that a mock was installed — see [mockFallback]. Surfaced by the
  /// shell as a banner.
  final String? bridgeLoadError;

  /// Whether the mock was installed because the real bridge failed to
  /// load, as opposed to being asked for or not used at all. Drives the
  /// shell's corner banner, which [bridgeLoadError] cannot: a catalog
  /// error populates that field while leaving the bridge as requested.
  final bool mockFallback;

  /// The bridge is fixed for this session. Never infer provenance from
  /// the display label or from the presence of a bootstrap error.
  final bool simulated;

  /// Immutable, sorted-by-hostname server catalog loaded from
  /// `assets/nts-sources.yml` during bootstrap.
  final List<NtsServerEntry> catalog;

  /// Distinct location values seen in [catalog], plus [kAllRegions]
  /// at index 0. The [kUniversalLocation] wildcard is excluded — it
  /// is enforced by the filter pipeline rather than offered as a
  /// selectable dropdown entry. Used to populate the region filter.
  late final List<String> regions;

  /// Persistent favourites set, hydrated from `SharedPreferences`.
  final FavoritesStore favorites;

  /// Bounded ring buffer of UI log entries.
  final NtsLogBuffer log;

  /// Remember the user's choice even while a filter hides the row.
  final Signal<NtsServerEntry?> selected;

  /// Never silently redirect an action to a different or hidden server.
  NtsServerEntry? get actionableSelection {
    final entry = selected.value;
    return filtered.value.contains(entry) ? entry : null;
  }

  /// Text typed into the search box. Matched against hostname,
  /// location, owner, and notes (case-insensitive substring).
  final Signal<String> searchQuery;

  /// Currently-selected region filter, or [kAllRegions] for none.
  final Signal<String> regionFilter;

  /// When `true`, hides every non-favourited server.
  final Signal<bool> favoritesOnly;

  /// When `true`, shows only servers known or observed to negotiate
  /// post-quantum ML-KEM key exchange and 256-bit symmetric crypto.
  final Signal<bool> postQuantumOnly;

  /// Trust-anchor policy applied to subsequent NTS-KE handshakes.
  /// Construction-time on the Rust side, so [NtsController] mints a
  /// fresh `NtsClient` whenever this signal changes value. Defaults
  /// to [TrustMode.platformWithFallback] to mirror the package's
  /// pre-3.0.0 behaviour.
  final Signal<TrustMode> trustMode;

  /// Cryptographic policy applied to subsequent NTS-KE handshakes
  /// ([CryptoPolicy.standard] vs. [CryptoPolicy.strictPostQuantum]).
  /// Construction-time on the Rust side, so [NtsController] mints a
  /// fresh `NtsClient` whenever this signal changes value.
  final Signal<CryptoPolicy> cryptoPolicy;

  /// Raw PEM or DER bytes for the custom trust anchor, or `null` when
  /// [TrustMode.custom] is not yet configured with a root certificate.
  /// Writing this signal causes [NtsController] to re-mint its client
  /// so the new roots take effect on the next handshake.
  final Signal<Uint8List?> customRoots;

  /// Human-readable label shown in [CustomRootsPanel] to describe the
  /// currently-loaded root (filename or "pasted PEM"). Empty when
  /// [customRoots] is `null`.
  final Signal<String> customRootsLabel;

  /// Trust backend the controller's per-instance `NtsClient`
  /// resolved to on its most-recent successful query / warm.
  /// Updated in-band by [NtsController] from
  /// [NtsTimeSample.trustBackend] / [NtsWarmCookiesOutcome.trustBackend].
  /// `null` until the first successful per-client handshake. This is
  /// the load-bearing field for the trust-status panel's "last
  /// handshake" row, which is the sole surface for per-handshake
  /// trust-anchor attribution in the example app.
  final Signal<TrustBackend?> lastHandshakeBackend;

  /// Negotiated TLS KX group, cipher suite, and AEAD from the active
  /// client's most recent successful query or warm. Cleared whenever the
  /// client is re-minted or a `getTime` call (which does not carry KX/AEAD
  /// telemetry) supersedes the handshake.
  final Signal<HandshakeCryptoSummary?> lastHandshakeCrypto;

  /// Runtime per-host post-quantum observations recorded by
  /// [NtsController] from real or simulated handshakes. Entries override the
  /// point-in-time [kKnownPostQuantumHosts] seed for badges and filtering.
  final Signal<Map<String, bool>> observedPostQuantum;

  /// Whether [hostname] should carry the PQ badge and pass the PQ filter:
  /// prefers any observation recorded this session, falling back to
  /// the [kKnownPostQuantumHosts] catalog probe seed.
  bool isPostQuantumServer(String hostname) =>
      observedPostQuantum.value[hostname] ?? isKnownPostQuantumHost(hostname);

  /// Source shared by badge tooltips and accessibility labels.
  String postQuantumSource(String hostname) {
    if (!observedPostQuantum.value.containsKey(hostname)) {
      return 'catalog probe';
    }
    return simulated ? 'simulated' : 'verified live';
  }

  /// Clock the Get Time action runs on. Defaults to
  /// [ClockMode.legacy], the behaviour the app had before the strict
  /// clock existed.
  final Signal<ClockMode> clockMode;

  /// The strict clock context as last observed by [NtsController], or
  /// `null` before the first resolution attempt.
  final Signal<StrictClockSnapshot?> strictClock;

  /// Computed view: catalog → filtered & sorted with favourites first.
  /// Recomputes lazily whenever any of the input signals changes.
  late final Computed<List<NtsServerEntry>> filteredServers;

  /// Read-only handle suitable for passing to widgets that should
  /// observe but not mutate.
  ReadonlySignal<List<NtsServerEntry>> get filtered => filteredServers;

  List<NtsServerEntry> _recomputeFiltered() {
    final query = searchQuery.value.trim().toLowerCase();
    final region = regionFilter.value;
    final onlyFav = favoritesOnly.value;
    final onlyPq = postQuantumOnly.value;
    final favs = favorites.favorites.value;
    final observedPq = observedPostQuantum.value;

    bool matchesQuery(NtsServerEntry e) {
      if (query.isEmpty) return true;
      return e.hostname.toLowerCase().contains(query) ||
          e.location.toLowerCase().contains(query) ||
          e.owner.toLowerCase().contains(query) ||
          (e.notes?.toLowerCase().contains(query) ?? false);
    }

    // Universal-location entries (e.g. Cloudflare anycast) bypass
    // the region filter entirely so they remain visible regardless
    // of which specific region the user selected.
    bool matchesRegion(NtsServerEntry e) =>
        region == kAllRegions ||
        e.location == kUniversalLocation ||
        e.location == region;

    bool matchesFavOnly(NtsServerEntry e) =>
        !onlyFav || favs.contains(e.hostname);

    bool matchesPqOnly(NtsServerEntry e) =>
        !onlyPq ||
        (observedPq[e.hostname] ?? isKnownPostQuantumHost(e.hostname));

    final visible = catalog
        .where(matchesQuery)
        .where(matchesRegion)
        .where(matchesFavOnly)
        .where(matchesPqOnly)
        .toList(growable: false);

    // Stable sort: favourited rows float to the top, otherwise the
    // catalog's existing alphabetical ordering is preserved.
    visible.sort((a, b) {
      final fa = favs.contains(a.hostname);
      final fb = favs.contains(b.hostname);
      if (fa != fb) return fa ? -1 : 1;
      return a.hostname.compareTo(b.hostname);
    });
    return visible;
  }

  static List<String> _collectRegions(List<NtsServerEntry> catalog) {
    final unique = <String>{};
    for (final e in catalog) {
      // Skip the universal-location wildcard: it isn't a real
      // region, and selecting it from the dropdown would be
      // indistinguishable from the [kAllRegions] sentinel.
      if (e.location == kUniversalLocation) continue;
      unique.add(e.location);
    }
    final sorted = unique.toList()..sort();
    return [kAllRegions, ...sorted];
  }
}
