// Flutter-free parser for the bundled NTS server catalog YAML.
//
// This is the pure, dependency-light half of the catalog loader: it
// depends only on `package:yaml` and `server_entry.dart`, deliberately
// *not* on `package:flutter/services.dart`. That separation lets
// command-line tools run via plain `dart run` (e.g. `bin/nts_cli.dart`,
// `bin/nts_health.dart`) parse the same YAML the GUI ships, without
// pulling in `dart:ui` — which is unavailable outside the Flutter
// engine and would make those binaries fail to start.
//
// The Flutter-bound asset wrapper (`loadBundledServers`, which reads the
// asset through `rootBundle`) lives in `server_loader.dart`, which
// re-exports everything here so existing GUI imports keep working.
//
// The bundled file is a curated subset of `nts-sources.yml` from
// https://github.com/jauderho/nts-servers and keeps its schema:
//
//   servers:
//     - hostname: time.cloudflare.com
//       stratum: 3
//       location: All
//       owner: Cloudflare
//       notes: Anycast
//       vm: false
//
// `hostname` and `owner` may also arrive wrapped in Markdown link
// syntax — `'[label](https://example.org)'` — because the source
// document is rendered as HTML. We split that form into the underlying
// label plus a companion URL so callers don't have to repeat the regex.
//
// Malformed individual rows are skipped (and silently dropped) rather
// than aborting the whole load, so a single broken entry never bricks a
// consumer. A missing or unparseable `servers:` key yields an empty
// list rather than throwing.

import 'package:yaml/yaml.dart' show YamlList, YamlMap, loadYaml;

import 'server_entry.dart';

/// Matches the upstream Markdown link form `[label](url)` used by the
/// upstream list for some hostnames and owner attributions. Capture
/// group 1 is the visible label, group 2 is the URL.
final RegExp _markdownLink = RegExp(r'^\[([^\]]+)\]\((.*)\)$');

/// Parses a YAML document with the shape documented in this file's
/// header into a list of [NtsServerEntry], sorted by hostname so
/// consumers have a stable baseline ordering.
///
/// Pure and Flutter-free: takes the raw document text directly, so both
/// the asset-bundle path and file-path-based CLI tools share one
/// parser. Returns an empty list for a missing or non-list `servers:`
/// key rather than throwing. Duplicate hosts throw [FormatException]
/// before either catalog tool starts a probe.
List<NtsServerEntry> parseServerYaml(String source) {
  final doc = loadYaml(source);
  if (doc is! YamlMap) return const [];
  final servers = doc['servers'];
  if (servers is! YamlList) return const [];

  final out = <NtsServerEntry>[];
  for (final raw in servers) {
    if (raw is! YamlMap) continue;
    final entry = _entryFromMap(raw);
    if (entry != null) out.add(entry);
  }
  requireUniqueHosts(out.map((e) => e.hostname), source: 'catalog');
  out.sort((a, b) => a.hostname.compareTo(b.hostname));
  return out;
}

/// Reject repeated DNS names without rewriting the original spelling used
/// for display or connection. All rows use the same NTS-KE port.
void requireUniqueHosts(Iterable<String> hosts, {required String source}) {
  final seen = <String>{};
  for (final host in hosts) {
    final name = host.trim().toLowerCase();
    final key = name.endsWith('.') ? name.substring(0, name.length - 1) : name;
    if (!seen.add(key)) throw FormatException('duplicate $source host: $key');
  }
}

NtsServerEntry? _entryFromMap(YamlMap row) {
  final rawHost = row['hostname'];
  if (rawHost is! String || rawHost.isEmpty) return null;
  final (label, hostUrl) = _splitMarkdownLink(rawHost);
  final host = label.trim();
  if (host.isEmpty) return null;

  final rawOwner = row['owner'];
  final ownerString = rawOwner is String ? rawOwner : rawOwner?.toString();
  final (owner, ownerUrl) = ownerString == null || ownerString.isEmpty
      ? ('Unknown', null)
      : _splitMarkdownLink(ownerString);

  final location = (row['location'] is String)
      ? row['location'] as String
      : 'Unknown';
  final notes = row['notes'] is String ? row['notes'] as String : null;
  final stratum = row['stratum'] is int ? row['stratum'] as int : null;
  final vm = row['vm'];

  return NtsServerEntry(
    hostname: host,
    displayUrl: hostUrl,
    owner: owner,
    ownerUrl: ownerUrl,
    location: location,
    stratum: stratum,
    notes: notes,
    vm: vm is bool ? vm : null,
  );
}

/// Splits a possibly-markdown-wrapped string into (label, url). Inputs
/// that don't match the `[label](url)` form are returned verbatim with
/// a `null` URL.
(String, String?) _splitMarkdownLink(String input) {
  final m = _markdownLink.firstMatch(input.trim());
  if (m == null) return (input, null);
  return (m.group(1)!, m.group(2));
}
