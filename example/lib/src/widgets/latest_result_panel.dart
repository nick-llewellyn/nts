// Single-entry summary card surfaced on the Client tab.
//
// Reads `state.log.entries.value.lastOrNull` through `SignalBuilder` and
// renders that one entry using the same span structure the full
// `LogView` uses on the Log tab — see [buildLogEntrySpans]. The
// goal is byte-for-byte rendering parity so the user can compare a
// summary line on the Client tab against its sibling row on the
// Log tab without noticing any difference in formatting.
//
// Keep the negotiated outcome outside the four-line log preview so
// wrapping on a phone cannot hide it. The Log tab retains the full row.
//
// Empty-state copy reuses the verb from the action button so a new
// user is told exactly where to tap next.

import 'package:material_ui/material_ui.dart';
import 'package:signals/signals_flutter.dart' show SignalBuilder;

import '../state/app_state.dart';
import '../state/log_entry.dart' show HandshakeCryptoSummary;
import '../state/nts_format.dart';
import '../theme/nts_colors.dart';
import 'log_view.dart' show buildLogEntrySpans;

class LatestResultPanel extends StatelessWidget {
  const LatestResultPanel({super.key, required this.state});

  final AppState state;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colors = NtsColors.of(context);
    return Card(
      margin: const EdgeInsets.fromLTRB(16, 8, 16, 16),
      clipBehavior: Clip.antiAlias,
      child: Padding(
        padding: const EdgeInsets.fromLTRB(12, 8, 12, 12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(Icons.history, size: 18, color: theme.colorScheme.primary),
                const SizedBox(width: 8),
                Text('Latest result', style: theme.textTheme.titleSmall),
              ],
            ),
            const SizedBox(height: 8),
            SignalBuilder(
              builder: (context) {
                final latest = state.log.entries.value.lastOrNull;
                if (latest == null) {
                  return Text(
                    'No queries yet — tap NTS Query to populate.',
                    style: theme.textTheme.bodySmall,
                  );
                }
                final preview = SelectableText.rich(
                  TextSpan(children: buildLogEntrySpans(theme, colors, latest)),
                  style: theme.textTheme.bodySmall?.copyWith(
                    fontFamily: 'monospace',
                    height: 1.35,
                  ),
                  maxLines: 4,
                );
                return Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    if (latest.handshakes case [final result])
                      _cryptoRow(theme, colors, result),
                    if (latest.handshakes case [
                      final legacy,
                      final strict,
                    ]) ...[
                      _cryptoRow(theme, colors, legacy, prefix: 'Legacy: '),
                      _cryptoRow(theme, colors, strict, prefix: 'Strict: '),
                    ],
                    preview,
                  ],
                );
              },
            ),
          ],
        ),
      ),
    );
  }

  Widget _cryptoRow(
    ThemeData theme,
    NtsColors colors,
    HandshakeCryptoSummary crypto, {
    String prefix = '',
  }) {
    final details = [
      if (crypto.tlsKeyExchangeGroup case final group?)
        'Key exchange: ${tlsKeyExchangeGroupLabel(group)}',
      if (crypto.tlsCipherSuite case final cipher?)
        'TLS cipher: ${tlsCipherSuiteLabel(cipher)}',
      if (crypto.aeadId case final aead?) 'NTS encryption: ${aeadLabel(aead)}',
    ];
    final outcome = details.isEmpty
        ? 'Cryptographic details unavailable'
        : crypto.keyExchange.label;
    final color = switch (crypto.keyExchange) {
      KeyExchange.postQuantum => colors.ntsSuccess,
      KeyExchange.classical => colors.ntsWarning,
      KeyExchange.unknown => theme.colorScheme.onSurfaceVariant,
    };
    return Padding(
      padding: const EdgeInsets.only(bottom: 6),
      child: Wrap(
        spacing: 12,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          Text.rich(
            TextSpan(
              children: [
                TextSpan(
                  text: '● ',
                  style: TextStyle(color: color),
                ),
                TextSpan(
                  text:
                      '$prefix$outcome${state.simulated ? ' (simulated)' : ''}',
                ),
              ],
            ),
            style: theme.textTheme.labelLarge,
          ),
          for (final detail in details)
            Text(detail, style: theme.textTheme.bodySmall),
        ],
      ),
    );
  }
}
