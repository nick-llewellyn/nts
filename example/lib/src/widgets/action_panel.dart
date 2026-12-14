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
import 'package:signals/signals_flutter.dart' show SignalBuilder;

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
          _TrustModeDropdown(state: state),
          _CryptoPolicyDropdown(state: state),
          _ClockModeDropdown(state: state),
        ],
      ),
    );
  }
}

// Bound each menu to the available row when its labels are enlarged.
bool _expandDropdown(BuildContext context, BoxConstraints constraints) =>
    constraints.maxWidth < 420 ||
    MediaQuery.textScalerOf(context).scale(16) > 16;

/// Compact dropdown that picks the [TrustMode] applied to subsequent
/// handshakes. Flipping the selection prompts [NtsController] to
/// mint a fresh `NtsClient`, which drops the previous policy's
/// cached cookie pool — see the controller's `_onTrustModeChanged`
/// for the rationale.
///
/// Renders the current selection inline (no underline) so it sits
/// flush with the action buttons in the same [Wrap] row, mirroring
/// the styling of the Region dropdown in the filter bar above.
class _TrustModeDropdown extends StatelessWidget {
  const _TrustModeDropdown({required this.state});

  final AppState state;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return LayoutBuilder(
      builder: (context, constraints) {
        final narrow = _expandDropdown(context, constraints);
        return SignalBuilder(
          builder: (context) {
            final mode = state.trustMode.value;
            final dropdown = DropdownButton<TrustMode>(
              value: mode,
              isDense: true,
              isExpanded: narrow,
              underline: const SizedBox.shrink(),
              onChanged: (v) {
                if (v != null) state.trustMode.value = v;
              },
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
            );
            // `Semantics(label: 'Trust mode', container: true)` collapses
            // the icon + `DropdownButton` pair into a single accessibility
            // node and announces "Trust mode, <selected value>" on screen
            // readers, mirroring the labelling story the Region
            // `DropdownButtonFormField` gets for free via its `labelText`.
            // A sibling `Tooltip` on the icon gives sighted users the same
            // label on hover (desktop) / long-press (mobile).
            return Semantics(
              label: 'Trust mode',
              container: true,
              child: Row(
                mainAxisSize: narrow ? MainAxisSize.max : MainAxisSize.min,
                children: [
                  Tooltip(
                    message: 'Trust mode',
                    child: Icon(
                      Icons.shield_outlined,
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

/// Compact dropdown that picks the [CryptoPolicy] applied to subsequent
/// handshakes (`standard` vs. `strictPostQuantum`). Flipping the
/// selection prompts [NtsController] to mint a fresh `NtsClient` and
/// drop the previous policy's cached sessions, mirroring
/// [_TrustModeDropdown].
class _CryptoPolicyDropdown extends StatelessWidget {
  const _CryptoPolicyDropdown({required this.state});

  final AppState state;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return LayoutBuilder(
      builder: (context, constraints) {
        final narrow = _expandDropdown(context, constraints);
        return SignalBuilder(
          builder: (context) {
            final policy = state.cryptoPolicy.value;
            final dropdown = DropdownButton<CryptoPolicy>(
              value: policy,
              isDense: true,
              isExpanded: narrow,
              underline: const SizedBox.shrink(),
              onChanged: (v) {
                if (v != null) state.cryptoPolicy.value = v;
              },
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
            );
            return Semantics(
              label: 'Crypto policy',
              container: true,
              child: Row(
                mainAxisSize: narrow ? MainAxisSize.max : MainAxisSize.min,
                children: [
                  Tooltip(
                    message: 'Crypto policy',
                    child: Icon(
                      Icons.enhanced_encryption_outlined,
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

/// Compact dropdown that picks the [ClockMode] the Get Time button
/// runs on. Styled and labelled like [_TrustModeDropdown] beside it.
class _ClockModeDropdown extends StatelessWidget {
  const _ClockModeDropdown({required this.state});

  final AppState state;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return LayoutBuilder(
      builder: (context, constraints) {
        final narrow = _expandDropdown(context, constraints);
        return SignalBuilder(
          builder: (context) {
            final mode = state.clockMode.value;
            final dropdown = DropdownButton<ClockMode>(
              value: mode,
              isDense: true,
              isExpanded: narrow,
              underline: const SizedBox.shrink(),
              onChanged: (v) {
                if (v != null) state.clockMode.value = v;
              },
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
                  child: Text(
                    'Compare clocks',
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
              ],
            );
            return Semantics(
              label: 'Clock mode',
              container: true,
              child: Row(
                mainAxisSize: narrow ? MainAxisSize.max : MainAxisSize.min,
                children: [
                  Tooltip(
                    message: 'Clock mode',
                    child: Icon(
                      Icons.timer_outlined,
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
