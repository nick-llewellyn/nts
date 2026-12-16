// Top-level showcase screen for the nts example.
//
// Split into two tabs so the catalog + action surface and the live
// log can each claim a full viewport height. Earlier revisions
// stacked everything in one Column, which on landscape phones /
// tablets squeezed `_LogHeader` past its intrinsic minimum and
// triggered `RenderFlex` overflow warnings, and made the Region
// dropdown menu in `ServerListView` visually collide with the
// action panel below it.
//
//   * **Client** tab — `ServerListView` (Expanded), `ActionPanel`,
//     `TrustStatusPanel`, `StrictClockPanel` (strict / compare clock
//     modes only), `LatestResultPanel`. This is the interactive
//     surface: pick a server, pick a trust mode and a clock mode,
//     fire a query, read the single-entry summary.
//   * **Log** tab — `LogView` fills the whole tab body so the user
//     can scroll history without the action surface stealing
//     vertical space.
//
// Every reactive bit lives in the [AppState] / [NtsController] pair
// passed in by `main.dart`, so [HomePage] is itself stateless.
// `_ClientTab` holds only the two `GlobalKey`s that carry its
// subtrees across layout switches.

import 'dart:math' show max, min;

import 'package:material_ui/material_ui.dart';
import 'package:nts/nts.dart' show TrustMode;
import 'package:signals/signals_flutter.dart' show SignalBuilder;

import 'state/app_state.dart';
import 'state/nts_controller.dart';
import 'widgets/action_panel.dart';
import 'widgets/custom_roots_panel.dart';
import 'widgets/latest_result_panel.dart';
import 'widgets/log_view.dart';
import 'widgets/server_list_view.dart';
import 'widgets/strict_clock_panel.dart';
import 'widgets/trust_status_panel.dart';

class HomePage extends StatelessWidget {
  const HomePage({super.key, required this.state, required this.controller});

  final AppState state;
  final NtsController controller;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return DefaultTabController(
      length: 2,
      child: Scaffold(
        // AppBar chrome (surface background, brand-coloured title +
        // toolbar text + icons) is defined once in `appBarTheme` so
        // every bar in the app follows the same pattern; nothing to
        // override here.
        appBar: AppBar(
          title: const Text('NTS'),
          actions: [
            Padding(
              padding: const EdgeInsets.only(right: 16),
              child: Center(
                child: Text(
                  state.bridgeMode,
                  style: theme.textTheme.labelMedium,
                ),
              ),
            ),
          ],
          bottom: TabBar(
            // `indicatorSize: tab` paints the selection underline
            // across the full tab cell rather than just the label
            // glyph width, so the indicator reads as a section
            // separator rather than a hairline beneath the text.
            // `labelStyle` / `unselectedLabelStyle` bump the type
            // up from the M3 default (~14sp titleSmall) to
            // titleMedium (~16sp); TabBar applies labelColor and
            // unselectedLabelColor on top from its M3 defaults.
            indicatorSize: TabBarIndicatorSize.tab,
            labelStyle: theme.textTheme.titleMedium,
            unselectedLabelStyle: theme.textTheme.titleMedium,
            tabs: const [
              Tab(text: 'Client'),
              Tab(text: 'Log'),
            ],
          ),
        ),
        body: SafeArea(
          child: TabBarView(
            children: [
              _ClientTab(state: state, controller: controller),
              LogView(state: state),
            ],
          ),
        ),
      ),
    );
  }
}

/// Catalog + action surface tab. Server list claims the upper
/// flexible region; the control / summary panels stack below
/// at intrinsic heights, separated by hairline dividers.
///
/// Switches between two layouts based on the body height:
///
/// * **Roomy** (≥ 440dp tall, or ≥ 600dp in strict and compare modes,
///   where the strict clock panel also shows) —
///   `Expanded(ServerListView)` plus the intrinsic-height panels in a
///   `Column`. The panels scroll independently if wrapped results would
///   otherwise crowd out the catalog.
/// * **Compact** (below that floor, with enlarged text, or while editing
///   custom roots) — a `SingleChildScrollView` with an independently
///   scrollable server list on top and the panels below. The list never
///   fills the whole viewport: a strip of the panels stays visible
///   beneath it, and a swipe that starts there scrolls the tab (a swipe
///   that starts on the list scrolls the list instead, and the two do
///   not chain). In a body too short for that strip, as with a keyboard
///   up at large text, the list opens out to full length inside the tab
///   so every swipe scrolls the tab.
///   Covers tablet multi-window slices, foldables in the folded
///   half-state, and the brief frame during a pending phone-to-portrait
///   rotation before the orientation lock from `_lockOrientationOnPhones`
///   (in `main.dart`) takes effect. Without this dispatch the panels
///   plus the filter bar's ~120dp minimum can't both fit, and the outer
///   column surfaces a `RenderFlex` overflow.
///
/// A soft keyboard on a landscape tablet also drops the body below the
/// threshold, so the switch can happen while a text field holds focus.
/// The server list and the bottom panels carry a `GlobalKey` that is
/// the same in both layouts, so Flutter moves their state across the
/// switch rather than rebuilding it. Without that, the focused field
/// is disposed, its input connection closes, and the keyboard hides.
class _ClientTab extends StatefulWidget {
  const _ClientTab({required this.state, required this.controller});

  final AppState state;
  final NtsController controller;

  @override
  State<_ClientTab> createState() => _ClientTabState();
}

class _ClientTabState extends State<_ClientTab> {
  /// Minimum roomy body height before accounting for optional panels.
  static const double _tightHeightFloorDp = 440.0;

  /// Extra body height the roomy layout needs in strict and compare
  /// modes, where [StrictClockPanel] shows below the trust status. The
  /// panel's status line and buttons wrap at phone widths, adding up
  /// to ~160dp to the stacked panels.
  static const double _strictClockPanelAllowanceDp = 160.0;

  /// The actions still wrap on phones even when the filters just fit.
  static const double _narrowWidthAllowanceDp = 160.0;

  /// Preferred height of the server list in compact mode. Tuned so
  /// the filter bar (~120dp) plus a few list rows (~50dp each)
  /// stays useful without crowding out the action / status /
  /// latest-result panels stacked below.
  static const double _compactServerListHeightDp = 320.0;

  /// Height of the panels that compact mode keeps visible beneath the
  /// server list. Swipes over the list scroll the list and do not chain
  /// to the tab, so this strip, twice a touch target, is the surface a
  /// user can swipe to scroll the tab and reach the controls below.
  static const double _outerScrollStripDp = 96.0;

  /// Smallest the server list shrinks to in compact mode to leave the
  /// strip above. It always holds the stacked filter bar (~184dp,
  /// ~208dp at 1.5x text) and the start of the first row. Scaled with
  /// the text. A body too short for this floor plus a touch-target strip
  /// (under ~250dp, or ~350dp at 1.5x text) lays the whole catalog out
  /// inline in the tab instead.
  static const double _minServerListHeightDp = 200.0;

  final _serverListKey = GlobalKey();
  final _bottomPanelsKey = GlobalKey();

  @override
  Widget build(BuildContext context) {
    final state = widget.state;
    return SignalBuilder(
      builder: (context) => _layout(
        state.clockMode.value == ClockMode.legacy
            ? _tightHeightFloorDp
            : _tightHeightFloorDp + _strictClockPanelAllowanceDp,
        editingRoots: state.trustMode.value == TrustMode.custom,
      ),
    );
  }

  /// Compact-mode server-list height: the preferred height, capped so
  /// [_outerScrollStripDp] of the panels stays in view, but never less
  /// than [_minServerListHeightDp] so the filter bar still fits.
  double _compactServerListHeight(BoxConstraints constraints, double scale) {
    final textScale = max(1.0, scale);
    final preferred = max(
      _compactServerListHeightDp * textScale,
      constraints.maxHeight / 2,
    );
    return max(
      min(preferred, constraints.maxHeight - _outerScrollStripDp),
      _minServerListHeightDp * textScale,
    );
  }

  Widget _layout(double floor, {required bool editingRoots}) {
    final state = widget.state;
    return LayoutBuilder(
      builder: (context, constraints) {
        // The four panels below the server list are identical in
        // both layouts; only ServerListView's height-allocation
        // strategy changes.
        // Panels stacked below the server list. CustomRootsPanel is
        // zero-height when TrustMode.custom is not active, so the
        // divider before it is always rendered but the panel itself
        // collapses — this avoids a double-divider artefact.
        Widget serverList({bool inline = false}) =>
            ServerListView(key: _serverListKey, state: state, inline: inline);
        final bottomPanels = Column(
          key: _bottomPanelsKey,
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            const Divider(height: 1),
            ActionPanel(state: state, controller: widget.controller),
            const Divider(height: 1),
            CustomRootsPanel(state: state),
            TrustStatusPanel(state: state),
            StrictClockPanel(state: state, controller: widget.controller),
            const Divider(height: 1),
            LatestResultPanel(state: state),
          ],
        );
        final effectiveFloor =
            floor +
            (constraints.maxWidth < 600 ? _narrowWidthAllowanceDp : 0.0);
        // Root errors and scaled labels can wrap onto an arbitrary number
        // of lines. Don't budget a fixed allowance for those panels.
        final scale = MediaQuery.textScalerOf(context).scale(16) / 16;
        if (editingRoots ||
            constraints.maxWidth < ServerListView.stackedFilterWidth ||
            scale > 1 ||
            constraints.maxHeight < effectiveFloor) {
          // `primary: false` is load-bearing here: ServerListView's
          // inner ListView.builder default-attaches to the ambient
          // PrimaryScrollController, and a SingleChildScrollView in
          // a vertical axis would too by default. Two scroll views
          // claiming the same PrimaryScrollController throws a
          // runtime assertion the moment a real `Scrollable` builds
          // ('ScrollController attached to multiple scroll views').
          // Marking the outer scroller non-primary leaves the inner
          // ListView as the sole PrimaryScrollController consumer.
          final listHeight = _compactServerListHeight(constraints, scale);
          // A body too short to leave a touch-target strip under the list
          // would leave every swipe on the list, and so the controls out of
          // reach. The catalog opens out to its full length in the tab then,
          // so any swipe scrolls the tab and every server and control stays
          // in reach, if further apart.
          final inline =
              constraints.maxHeight - listHeight < kMinInteractiveDimension;
          return SingleChildScrollView(
            primary: false,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                if (inline)
                  serverList(inline: true)
                else
                  SizedBox(height: listHeight, child: serverList()),
                bottomPanels,
              ],
            ),
          );
        }
        return Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Expanded(child: serverList()),
            // A comparison can wrap two sets of algorithm names. Cap the
            // panels by the space actually available, not a line estimate.
            ConstrainedBox(
              constraints: BoxConstraints(
                maxHeight: constraints.maxHeight - _minServerListHeightDp,
              ),
              child: SingleChildScrollView(primary: false, child: bottomPanels),
            ),
          ],
        );
      },
    );
  }
}
