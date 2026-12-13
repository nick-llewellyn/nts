// On-screen rendering of the live `NtsLogBuffer`.
//
// Behaviour:
//   * Auto-scrolls to the newest entry on every append, but only if
//     the user hasn't manually scrolled away from the bottom — that
//     way they can pause and read without the view yanking them
//     forward. Any input counts, not just a drag: the wheel, a page
//     action, a scrollbar thumb or track. Returning to the bottom
//     resumes following. The scroll is driven by a signal subscription
//     so the listener fires exactly when `entries.value` changes
//     rather than piggy-backing on widget builds.
//   * Renders the buffer as one long monospaced `SelectableText` so
//     the user can select arbitrary substrings (e.g. a single error
//     line) and copy with the standard system gesture, satisfying the
//     "highlight and copy specific log entries" requirement.
//   * Provides a share-sheet handoff via `share_plus`, exporting the
//     buffer as plain text. The system sheet routes to Mail / Drive /
//     AirDrop / Files / etc. without any further plumbing.

import 'package:flutter/rendering.dart' show ScrollDirection;
import 'package:material_ui/material_ui.dart';
import 'package:share_plus/share_plus.dart';
import 'package:signals/signals_flutter.dart' show SignalBuilder;

import '../state/app_state.dart';
import '../state/log_entry.dart';
import '../theme/nts_colors.dart';

Future<ShareResult> _share(ShareParams params) =>
    SharePlus.instance.share(params);

class LogView extends StatefulWidget {
  const LogView({super.key, required this.state, this.share = _share});

  final AppState state;
  final Future<ShareResult> Function(ShareParams) share;

  @override
  State<LogView> createState() => _LogViewState();
}

class _LogViewState extends State<LogView> {
  final ScrollController _scroll = ScrollController();

  late void Function() _unsubscribe;
  bool _following = true;
  bool _scheduled = false;

  /// Where our in-flight follow animation is heading, or null when it
  /// isn't running. It tells our own end-of-scroll notification from
  /// someone else's.
  double? _followTarget;
  int _followRuns = 0;

  /// "Stickiness" tolerance, in pixels: any scroll position closer to
  /// `maxScrollExtent` than this counts as "at the bottom" and will
  /// follow new entries. Anything further up is treated as a user
  /// reading older history and is left alone.
  static const double _stickyThresholdPx = 32;

  @override
  void initState() {
    super.initState();
    _bindLog();
  }

  @override
  void didUpdateWidget(LogView oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.state.log == widget.state.log) return;
    _unsubscribe();
    _bindLog();
  }

  // Nothing the reader set in motion on the previous log carries over to
  // this one: the end of a page animation or fling would otherwise read as
  // them stopping short of the bottom of the new log. Stop whatever is
  // still running, and orphan our own follow animation's completion, so the
  // new log follows from wherever the view is now.
  void _discardScrollIntent() {
    _followRuns++;
    _followTarget = null;
    if (!_scroll.hasClients) return;
    final pos = _scroll.position;
    if (pos.isScrollingNotifier.value) pos.jumpTo(pos.pixels);
  }

  void _bindLog() {
    _discardScrollIntent();
    _following = true;
    _unsubscribe = widget.state.log.entries.subscribe((entries) {
      if (entries.isEmpty) {
        // Cleared: a log starting over follows, whatever scrolling is still
        // in flight over the entries it just lost, even if it is refilled
        // before a frame shows it empty.
        _discardScrollIntent();
        _following = true;
      }
      _scheduleAutoScroll();
    });
  }

  @override
  void dispose() {
    _unsubscribe();
    _scroll.dispose();
    super.dispose();
  }

  // Only user input changes intent. During our animation the viewport
  // can be far behind the newest entry, especially across frames, so
  // the end of that animation must not be read as the user stopping
  // short of the bottom.
  //
  // A drag or wheel reports a user scroll direction. Page actions and
  // scrollbar track clicks animate with `moveTo` and thumb drags jump,
  // and neither reports one, so they are read from the scroll itself:
  // we only ever scroll down, so a move up is the user's, and a scroll
  // that ends anywhere but where we were heading is the user's too.
  bool _onScroll(ScrollNotification event) {
    if (event.depth != 0) return false;
    final metrics = event.metrics;
    if (event is UserScrollNotification) {
      _following =
          event.direction == ScrollDirection.idle &&
          metrics.extentAfter <= _stickyThresholdPx;
    } else if (event is ScrollUpdateNotification) {
      if ((event.scrollDelta ?? 0) < 0) _following = false;
    } else if (event is ScrollEndNotification) {
      final target = _followTarget;
      final ours = target != null && (metrics.pixels - target).abs() <= 1;
      if (!ours) _following = metrics.extentAfter <= _stickyThresholdPx;
    }
    return false;
  }

  // The follow animation completes when it reaches its target and also
  // when something replaces it. A page action or scrollbar track click
  // that replaces it while the viewport is still far behind scrolls
  // down too, so neither the direction nor its own end gives it away
  // before an append could start a new follow animation and cancel it.
  // Stopping short of the target, with the bottom still out of reach, is
  // the reader taking over: hand the log to them now.
  void _followEnded(int run, double target) {
    // A later follow animation owns the target now.
    if (run != _followRuns) return;
    _followTarget = null;
    if (!_scroll.hasClients) return;
    final pos = _scroll.position;
    if ((pos.pixels - target).abs() > 1 &&
        pos.extentAfter > _stickyThresholdPx) {
      _following = false;
    }
  }

  void _scheduleAutoScroll() {
    if (!_following || _scheduled) return;
    _scheduled = true;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      _scheduled = false;
      if (!mounted || !_following || !_scroll.hasClients) return;
      final pos = _scroll.position;
      if (pos.extentAfter == 0) return;
      // Something other than our own animation is already moving the log,
      // and began since the append queued this callback: a page action or
      // track click has not yet moved it or reported a direction when the
      // frame ends. Let it run rather than cancel it.
      if (pos.isScrollingNotifier.value && _followTarget == null) return;
      final target = pos.maxScrollExtent;
      final run = ++_followRuns;
      _followTarget = target;
      _scroll
          .animateTo(
            target,
            duration: const Duration(milliseconds: 120),
            curve: Curves.easeOut,
          )
          .whenComplete(() => _followEnded(run, target));
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colors = NtsColors.of(context);
    return Card(
      margin: const EdgeInsets.fromLTRB(16, 8, 16, 16),
      clipBehavior: Clip.antiAlias,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          _LogHeader(state: widget.state, share: widget.share),
          const Divider(height: 1),
          Expanded(
            child: NotificationListener<ScrollNotification>(
              onNotification: _onScroll,
              child: SignalBuilder(
                builder: (context) {
                  final entries = widget.state.log.entries.value;
                  if (entries.isEmpty) {
                    return Center(
                      child: Text(
                        'Log is empty — run an NTS query to populate it.',
                        style: theme.textTheme.bodySmall,
                      ),
                    );
                  }
                  return Scrollbar(
                    controller: _scroll,
                    child: SingleChildScrollView(
                      controller: _scroll,
                      padding: const EdgeInsets.fromLTRB(12, 12, 12, 8),
                      child: SelectableText.rich(
                        TextSpan(
                          children: [
                            for (var i = 0; i < entries.length; i++) ...[
                              if (i > 0) const TextSpan(text: '\n'),
                              ...buildLogEntrySpans(theme, colors, entries[i]),
                            ],
                          ],
                        ),
                        style: theme.textTheme.bodySmall?.copyWith(
                          fontFamily: 'monospace',
                          height: 1.35,
                        ),
                      ),
                    ),
                  );
                },
              ),
            ),
          ),
        ],
      ),
    );
  }
}

/// Render one log entry as a sequence of styled spans so the
/// metadata (timestamp, level, source, host) can dim into the
/// background while the actual message stays at full strength.
/// `SelectableText.rich` walks the span tree to assemble the copied
/// payload, so this still yields a clean grep-friendly line when the
/// user drags a selection across it.
///
/// No trailing newline: separators between entries are emitted by
/// the build-site loop so the very last entry doesn't leave a
/// phantom blank line below itself, which would otherwise inflate
/// the gap between the newest log line and the bottom of the card.
///
/// Colour assignment funnels through [NtsColors]:
/// - `info` lines whose message starts with `OK ` (the success
///   marker emitted by `nts_format::formatQuerySuccess` /
///   `formatWarmSuccess`) render in `ntsSuccess` so a successful
///   handshake reads at a glance against neutral status lines.
/// - other `info` lines render in the default `onSurface` tone.
/// - `warn` and `error` map to `ntsWarning` and `ntsError`.
///
/// Hoisted to a top-level function so both the full [LogView] card
/// on the Log tab and the single-entry summary card on the Client
/// tab (`LatestResultPanel`) render rows byte-for-byte identically.
List<InlineSpan> buildLogEntrySpans(
  ThemeData theme,
  NtsColors colors,
  NtsLogEntry e,
) {
  final messageColour = switch (e.level) {
    NtsLogLevel.info =>
      e.message.startsWith('OK ')
          ? colors.ntsSuccess
          : theme.colorScheme.onSurface,
    NtsLogLevel.warn => colors.ntsWarning,
    NtsLogLevel.error => colors.ntsError,
  };
  final dimColour = colors.logTimestamp;
  final ts = e.timestamp.toIso8601String();
  final lvl = e.level.name.toUpperCase().padRight(5);
  final hostPart = e.host == null ? '' : ' [${e.host}]';
  // Success messages already carry trust=...; failure messages do not.
  final backend = e.trustBackend;
  final backendPart = backend != null && e.level != NtsLogLevel.info
      ? ' [backend=${backend.name}]'
      : '';
  return [
    TextSpan(
      text: '$ts ',
      style: TextStyle(color: dimColour),
    ),
    TextSpan(
      text: '$lvl ',
      style: TextStyle(color: messageColour, fontWeight: FontWeight.w600),
    ),
    TextSpan(
      text: '${e.source}$hostPart$backendPart  ',
      style: TextStyle(color: dimColour),
    ),
    TextSpan(
      text: e.message,
      style: TextStyle(color: messageColour),
    ),
  ];
}

class _LogHeader extends StatelessWidget {
  const _LogHeader({required this.state, required this.share});

  final AppState state;
  final Future<ShareResult> Function(ShareParams) share;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Padding(
      padding: const EdgeInsets.fromLTRB(12, 8, 8, 8),
      child: Row(
        children: [
          Icon(Icons.terminal, size: 18, color: theme.colorScheme.primary),
          const SizedBox(width: 8),
          Text('Live log', style: theme.textTheme.titleSmall),
          const Spacer(),
          SignalBuilder(
            builder: (context) {
              final empty = state.log.entries.value.isEmpty;
              return Row(
                children: [
                  IconButton(
                    tooltip: 'Share log',
                    icon: const Icon(Icons.share),
                    onPressed: empty ? null : _shareLog,
                  ),
                  IconButton(
                    tooltip: 'Clear log',
                    icon: const Icon(Icons.delete_sweep),
                    onPressed: empty ? null : state.log.clear,
                  ),
                ],
              );
            },
          ),
        ],
      ),
    );
  }

  Future<void> _shareLog() async {
    final text = state.log.exportAsText();
    if (text.isEmpty) return;
    final params = ShareParams(
      text: text,
      subject: 'nts log (${state.bridgeMode})',
    );
    try {
      // Dismissal and platforms without result reporting are not errors.
      await share(params);
    } catch (_) {
      state.log.warn(
        'share',
        'Could not share the log. Try copying it instead.',
      );
    }
  }
}
