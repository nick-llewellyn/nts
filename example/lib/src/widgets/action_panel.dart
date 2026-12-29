// Action strip rendered on the Client tab between `ServerListView`
// and the trust-status / latest-result panels: the three action
// buttons that drive the underlying [NtsController], a TrustMode
// dropdown that picks which trust-anchor policy the next action
// (query, warm, or get time) runs under — all three route through
// the same trust-mode-minted client — and a clock-mode dropdown that
// picks whether Get Time runs the legacy `getTime`, the strict
// `getTimeStrict`, or both for comparison. Buttons are
// disabled when no visible server is selected. Operations are re-entrant,
// so the user can stack overlapping requests and watch them
// complete asynchronously in the log on the sibling Log tab. All
// outcome detail (sample fields, error variant, timing, trust
// backend) lands directly in the log, tagged by host so concurrent
// results stay distinguishable; the most recent entry is also
// mirrored into the `LatestResultPanel` card below this strip so
// the user doesn't need to switch tabs for the common case.
//
// Layout uses [Wrap] so the buttons-plus-dropdown row collapses
// onto a single line on landscape tablets and wraps to two lines
// on phone-portrait widths, avoiding the prior fixed two-row layout
// that wasted ~70dp of vertical space on wide viewports.

import 'package:material_ui/material_ui.dart';
import 'package:nts/nts.dart' show CryptoPolicy, TrustMode;
import 'package:signals/signals_flutter.dart' show Signal, SignalBuilder;

import '../state/app_state.dart';
import '../state/nts_controller.dart';

class ActionPanel extends StatelessWidget {
  const ActionPanel({super.key, required this.state, required this.controller});

  final AppState state;
  final NtsController controller;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
      child: Wrap(
        spacing: 12,
        runSpacing: 8,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          SignalBuilder(
            builder: (context) {
              final selected = state.actionableSelection;
              return FilledButton.icon(
                onPressed: selected == null
                    ? null
                    : () => controller.runQuery(selected),
                icon: const Icon(Icons.bolt),
                label: const Text('NTS Query'),
              );
            },
          ),
          SignalBuilder(
            builder: (context) {
              final selected = state.actionableSelection;
              return FilledButton.tonalIcon(
                onPressed: selected == null
                    ? null
                    : () => controller.warmCookies(selected),
                icon: const Icon(Icons.cookie),
                label: const Text('Warm Cookies'),
              );
            },
          ),
          SignalBuilder(
            builder: (context) {
              final selected = state.actionableSelection;
              return FilledButton.tonalIcon(
                onPressed: selected == null
                    ? null
                    : () => switch (state.clockMode.value) {
                        ClockMode.legacy => controller.getTime(selected),
                        ClockMode.strict => controller.getTimeStrict(selected),
                        ClockMode.compare => controller.compareClocks(selected),
                      },
                icon: const Icon(Icons.schedule),
                label: const Text('Get Time'),
              );
            },
          ),
          _ActionDropdown<TrustMode>(
            signal: state.trustMode,
            label: 'Trust mode',
            icon: Icons.shield_outlined,
            items: const [
              DropdownMenuItem<TrustMode>(
                value: TrustMode.platformWithFallback,
                child: Text(
                  'Platform + fallback',
                  overflow: TextOverflow.ellipsis,
                ),
              ),
              DropdownMenuItem<TrustMode>(
                value: TrustMode.platformOnly,
                child: Text('Platform only', overflow: TextOverflow.ellipsis),
              ),
              DropdownMenuItem<TrustMode>(
                value: TrustMode.bundledOnly,
                child: Text('Bundled only', overflow: TextOverflow.ellipsis),
              ),
              DropdownMenuItem<TrustMode>(
                value: TrustMode.custom,
                child: Text('Custom roots', overflow: TextOverflow.ellipsis),
              ),
            ],
          ),
          _ActionDropdown<CryptoPolicy>(
            signal: state.cryptoPolicy,
            label: 'Crypto policy',
            icon: Icons.enhanced_encryption_outlined,
            items: const [
              DropdownMenuItem<CryptoPolicy>(
                value: CryptoPolicy.standard,
                child: Text(
                  'Standard (PQ preferred)',
                  overflow: TextOverflow.ellipsis,
                ),
              ),
              DropdownMenuItem<CryptoPolicy>(
                value: CryptoPolicy.strictPostQuantum,
                child: Text(
                  'Strict PQ (256-bit)',
                  overflow: TextOverflow.ellipsis,
                ),
              ),
            ],
          ),
          _ActionDropdown<ClockMode>(
            signal: state.clockMode,
            label: 'Clock mode',
            icon: Icons.timer_outlined,
            items: const [
              DropdownMenuItem<ClockMode>(
                value: ClockMode.legacy,
                child: Text('Legacy clock', overflow: TextOverflow.ellipsis),
              ),
              DropdownMenuItem<ClockMode>(
                value: ClockMode.strict,
                child: Text('Strict clock', overflow: TextOverflow.ellipsis),
              ),
              DropdownMenuItem<ClockMode>(
                value: ClockMode.compare,
                child: Text('Compare clocks', overflow: TextOverflow.ellipsis),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

// Bound each menu to the available row when its labels are enlarged.
bool _expandDropdown(BuildContext context, BoxConstraints constraints) =>
    constraints.maxWidth < 420 ||
    MediaQuery.textScalerOf(context).scale(16) > 16;

/// Compact inline dropdown wired directly to [signal], with matching
/// [Semantics] and [Tooltip] labels for screen readers and pointer hover.
class _ActionDropdown<T> extends StatelessWidget {
  const _ActionDropdown({
    required this.signal,
    required this.label,
    required this.icon,
    required this.items,
  });

  final Signal<T> signal;
  final String label;
  final IconData icon;
  final List<DropdownMenuItem<T>> items;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return LayoutBuilder(
      builder: (context, constraints) {
        final narrow = _expandDropdown(context, constraints);
        return SignalBuilder(
          builder: (context) {
            final dropdown = DropdownButton<T>(
              value: signal.value,
              isDense: true,
              isExpanded: narrow,
              underline: const SizedBox.shrink(),
              onChanged: (v) {
                if (v != null) signal.value = v;
              },
              items: items,
            );
            return Semantics(
              label: label,
              container: true,
              child: Row(
                mainAxisSize: narrow ? MainAxisSize.max : MainAxisSize.min,
                children: [
                  Tooltip(
                    message: label,
                    child: Icon(
                      icon,
                      size: 18,
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                  ),
                  const SizedBox(width: 6),
                  if (narrow) Expanded(child: dropdown) else dropdown,
                ],
              ),
            );
          },
        );
      },
    );
  }
}
