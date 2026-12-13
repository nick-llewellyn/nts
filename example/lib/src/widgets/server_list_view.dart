// Searchable, filterable, favouritable list of NTS servers.
//
// Composed of three logical stripes stacked vertically:
//
//   1. Filter bar — search field, region dropdown, favourites-only
//      toggle. Each control writes to its own signal in [AppState];
//      the computed `filteredServers` signal recomputes on every
//      change and the list view rebuilds via `SignalBuilder`.
//   2. Empty-state hint — surfaced when filters whittle the catalog
//      down to zero rows so the user understands they're not staring
//      at a broken list.
//   3. Result list — `ListView.builder` over `filteredServers.value`.
//      Each tile carries a pin/unpin icon (writes through
//      [FavoritesStore]), a select indicator (compares against
//      `selected` signal), and a tap target that updates `selected`.
//
// The widget is stateless because every reactive bit lives in the
// shared [AppState] passed in.

import 'package:material_ui/material_ui.dart';
import 'package:signals/signals_flutter.dart' show SignalBuilder;

import '../data/server_entry.dart';
import '../state/app_state.dart';
import '../theme/nts_colors.dart';

class ServerListView extends StatelessWidget {
  const ServerListView({super.key, required this.state, this.inline = false});

  static const _filterPadding = EdgeInsets.fromLTRB(16, 8, 16, 0);
  static const _inlineFilterWidth = 420.0;

  /// Outer width below which the padded filter needs an extra row.
  static double get stackedFilterWidth =>
      _inlineFilterWidth + _filterPadding.horizontal;

  final AppState state;

  /// Lays every row out at full length instead of filling the height it is
  /// given. The rows then ignore drags, so an enclosing scroll view receives
  /// each swipe over the list and reaches every server as well as whatever
  /// follows. Needs an unbounded height, as a scroll view gives.
  final bool inline;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final rows = SignalBuilder(
      builder: (context) {
        final visible = state.filtered.value;
        if (visible.isEmpty) {
          return Center(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Text(
                'No servers match the current filters.',
                style: theme.textTheme.bodyMedium,
                textAlign: TextAlign.center,
              ),
            ),
          );
        }
        return ListView.builder(
          shrinkWrap: inline,
          physics: inline ? const NeverScrollableScrollPhysics() : null,
          itemCount: visible.length,
          itemBuilder: (context, index) =>
              _ServerTile(state: state, entry: visible[index]),
        );
      },
    );
    return Column(
      mainAxisSize: inline ? MainAxisSize.min : MainAxisSize.max,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _FilterBar(state: state),
        const SizedBox(height: 8),
        if (inline) rows else Expanded(child: rows),
      ],
    );
  }
}

class _FilterBar extends StatelessWidget {
  const _FilterBar({required this.state});

  final AppState state;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: ServerListView._filterPadding,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          // The tab may be disposed while Log is visible. Let the form
          // field own its controller and restore the filter on remount.
          TextFormField(
            key: ObjectKey(state),
            initialValue: state.searchQuery.value,
            decoration: const InputDecoration(
              prefixIcon: Icon(Icons.search),
              hintText: 'Search hostname, location, owner or notes',
              isDense: true,
              border: OutlineInputBorder(),
            ),
            onChanged: (v) => state.searchQuery.value = v,
          ),
          const SizedBox(height: 8),
          LayoutBuilder(
            builder: (context, constraints) {
              final regionField = SignalBuilder(
                builder: (context) {
                  return DropdownButtonFormField<String>(
                    initialValue: state.regionFilter.value,
                    isDense: true,
                    isExpanded: true,
                    decoration: const InputDecoration(
                      labelText: 'Region',
                      border: OutlineInputBorder(),
                    ),
                    items: [
                      for (final r in state.regions)
                        DropdownMenuItem<String>(
                          value: r,
                          child: Text(r, overflow: TextOverflow.ellipsis),
                        ),
                    ],
                    onChanged: (v) {
                      if (v != null) state.regionFilter.value = v;
                    },
                  );
                },
              );
              final favChip = SignalBuilder(
                builder: (context) {
                  final active = state.favoritesOnly.value;
                  return FilterChip(
                    selected: active,
                    onSelected: (v) => state.favoritesOnly.value = v,
                    showCheckmark: false,
                    avatar: Icon(
                      Icons.star,
                      size: 18,
                      color: active ? Colors.amber.shade600 : null,
                    ),
                    label: const Text('Favourites'),
                  );
                },
              );
              final pqChip = SignalBuilder(
                builder: (context) {
                  final active = state.postQuantumOnly.value;
                  final colors = NtsColors.of(context);
                  return FilterChip(
                    selected: active,
                    onSelected: (v) => state.postQuantumOnly.value = v,
                    tooltip: state.simulated
                        ? 'PQ: catalog and simulated observations'
                        : 'PQ: catalog and live observations',
                    showCheckmark: false,
                    avatar: Icon(
                      Icons.enhanced_encryption_outlined,
                      size: 16,
                      color: active ? colors.ntsSuccess : null,
                    ),
                    label: const Text('PQ'),
                  );
                },
              );
              // On narrow phone widths (< 420dp), stack the filter chips
              // in a wrapping row below a full-width Region field so the
              // dropdown label and arrow never overflow.
              if (constraints.maxWidth < ServerListView._inlineFilterWidth) {
                return Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    regionField,
                    const SizedBox(height: 8),
                    Wrap(
                      spacing: 8,
                      runSpacing: 4,
                      children: [favChip, pqChip],
                    ),
                  ],
                );
              }
              return Row(
                children: [
                  Expanded(child: regionField),
                  const SizedBox(width: 8),
                  favChip,
                  const SizedBox(width: 8),
                  pqChip,
                ],
              );
            },
          ),
        ],
      ),
    );
  }
}

class _ServerTile extends StatelessWidget {
  const _ServerTile({required this.state, required this.entry});

  final AppState state;
  final NtsServerEntry entry;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return SignalBuilder(
      builder: (context) {
        final isFavorite = state.favorites.favorites.value.contains(
          entry.hostname,
        );
        final isSelected = state.selected.value?.hostname == entry.hostname;
        final isPq = state.isPostQuantumServer(entry.hostname);

        return ListTile(
          dense: true,
          selected: isSelected,
          leading: IconButton(
            tooltip: isFavorite ? 'Unpin' : 'Pin',
            icon: Icon(
              isFavorite ? Icons.star : Icons.star_border,
              color: isFavorite
                  ? Colors.amber.shade600
                  : theme.colorScheme.onSurfaceVariant,
            ),
            onPressed: () => state.favorites.toggle(entry.hostname),
          ),
          title: Text(entry.hostname, overflow: TextOverflow.ellipsis),
          subtitle: Text(
            '${entry.location} · ${entry.owner}'
            '${entry.stratum == null ? '' : ' · stratum ${entry.stratum}'}',
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
          ),
          trailing: isPq
              ? _PostQuantumBadge(
                  source: state.postQuantumSource(entry.hostname),
                )
              : null,
          onTap: () => state.selected.value = entry,
        );
      },
    );
  }
}

class _PostQuantumBadge extends StatelessWidget {
  const _PostQuantumBadge({required this.source});

  final String source;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colors = NtsColors.of(context);
    final tooltip = 'Post-quantum ML-KEM + 256-bit ($source)';
    return Semantics(
      label: 'Post-quantum supported ($source)',
      container: true,
      excludeSemantics: true,
      child: Tooltip(
        message: tooltip,
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
          decoration: BoxDecoration(
            color: colors.ntsSuccess.withValues(alpha: 0.12),
            borderRadius: BorderRadius.circular(999),
            border: Border.all(color: colors.ntsSuccess.withValues(alpha: 0.4)),
          ),
          child: Text(
            'PQ',
            style: theme.textTheme.labelSmall?.copyWith(
              color: colors.ntsSuccess,
              fontWeight: FontWeight.w600,
              letterSpacing: 0.4,
            ),
          ),
        ),
      ),
    );
  }
}
