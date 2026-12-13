// Panel shown below the ActionPanel when TrustMode.custom is active.
//
// Lets the user supply a root certificate either by pasting PEM text
// directly into a TextField (ASCII only; DER is not supported via paste)
// or by loading a PEM or DER file from disk via the system file picker.
// Once the bytes are applied they are written into [AppState.customRoots],
// which causes [NtsController] to re-mint its client so the new roots take
// effect on the next handshake.
//
// When any other TrustMode is active the panel renders a zero-size
// [SizedBox] so it contributes no layout space.

import 'dart:convert' show utf8;
import 'dart:typed_data' show Uint8List;

import 'package:file_picker/file_picker.dart';
import 'package:material_ui/material_ui.dart';
import 'package:nts/nts.dart' show TrustMode;
import 'package:signals/signals_flutter.dart' show SignalBuilder;

import '../state/app_state.dart';

/// Selected file contents and the label to display once applied.
typedef RootsFile = ({String name, Uint8List bytes});

Future<RootsFile?> _readRootsFile() async {
  final file = await FilePicker.pickFile();
  if (file == null) return null;
  return (name: file.name, bytes: await file.readAsBytes());
}

class CustomRootsPanel extends StatefulWidget {
  const CustomRootsPanel({
    super.key,
    required this.state,
    this.readFile = _readRootsFile,
  });

  final AppState state;
  final Future<RootsFile?> Function() readFile;

  @override
  State<CustomRootsPanel> createState() => _CustomRootsPanelState();
}

/// Stateless body of [CustomRootsPanel]. Accepts all mutable inputs as
/// parameters so the outer [State] object owns the lifecycle, keeping
/// this widget itself stateless and therefore trivially testable.
class _CustomRootsPanelBody extends StatelessWidget {
  const _CustomRootsPanelBody({
    required this.controller,
    required this.validationError,
    required this.statusLabel,
    required this.onEdit,
    required this.onApply,
    required this.onPickFile,
    required this.onClear,
  });

  final TextEditingController controller;
  final String? validationError;
  final String? statusLabel;
  final VoidCallback onEdit;
  final VoidCallback onApply;
  final VoidCallback onPickFile;
  final VoidCallback onClear;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          TextField(
            key: const Key('custom_roots_text_field'),
            controller: controller,
            onChanged: (_) => onEdit(),
            maxLines: 4,
            decoration: InputDecoration(
              hintText: 'Paste PEM certificate(s) here…',
              errorText: validationError,
              errorMaxLines: 8,
              border: const OutlineInputBorder(),
              isDense: true,
            ),
            style: theme.textTheme.bodySmall?.copyWith(fontFamily: 'monospace'),
          ),
          const SizedBox(height: 8),
          Wrap(
            spacing: 8,
            runSpacing: 4,
            children: [
              FilledButton.icon(
                key: const Key('custom_roots_apply_button'),
                onPressed: onApply,
                icon: const Icon(Icons.check, size: 16),
                label: const Text('Apply'),
              ),
              OutlinedButton.icon(
                key: const Key('custom_roots_load_file_button'),
                onPressed: onPickFile,
                icon: const Icon(Icons.folder_open, size: 16),
                label: const Text('Load file…'),
              ),
              OutlinedButton.icon(
                key: const Key('custom_roots_clear_button'),
                onPressed: onClear,
                icon: const Icon(Icons.clear, size: 16),
                label: const Text('Clear'),
              ),
              if (statusLabel != null)
                Chip(
                  key: const Key('custom_roots_status_chip'),
                  avatar: const Icon(Icons.verified, size: 16),
                  label: Text(statusLabel!),
                  visualDensity: VisualDensity.compact,
                ),
            ],
          ),
        ],
      ),
    );
  }
}

class _CustomRootsPanelState extends State<CustomRootsPanel> {
  final _controller = TextEditingController();
  String? _validationError;
  int _generation = 0;
  late void Function() _unsubscribe;

  void _invalidateRead() => _generation++;

  void _watchMode() {
    // Switching away and back can happen before the next build.
    _unsubscribe = widget.state.trustMode.subscribe((_) => _invalidateRead());
  }

  @override
  void initState() {
    super.initState();
    _watchMode();
  }

  @override
  void didUpdateWidget(CustomRootsPanel oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.state == widget.state) return;
    _unsubscribe();
    _invalidateRead();
    _controller.clear();
    _validationError = null;
    _watchMode();
  }

  @override
  void dispose() {
    _unsubscribe();
    _controller.dispose();
    super.dispose();
  }

  void _applyPem() {
    _invalidateRead();
    final text = _controller.text.trim();
    if (text.isEmpty) {
      setState(() => _validationError = 'Paste a PEM certificate first.');
      return;
    }
    // PEM is ASCII. Reject non-ASCII input (code unit > 127) before encoding:
    // utf8.encode would silently produce multi-byte sequences that the TLS
    // stack will not recognise as valid PEM.
    if (text.codeUnits.any((c) => c > 127)) {
      setState(
        () => _validationError =
            'Pasted text contains non-ASCII characters. '
            'Use the "Load file…" button to load a DER or binary file.',
      );
      return;
    }
    // utf8.encode returns a Uint8List directly (since Dart 3.2), so no
    // extra copy is needed.
    widget.state.customRoots.value = utf8.encode(text);
    widget.state.customRootsLabel.value = 'pasted PEM';
    setState(() => _validationError = null);
  }

  Future<void> _pickFile() async {
    final generation = ++_generation;
    try {
      final file = await widget.readFile();
      if (!mounted || generation != _generation || file == null) return;
      if (file.bytes.isEmpty) {
        setState(() => _validationError = 'Selected file is empty.');
        return;
      }
      widget.state.customRoots.value = file.bytes;
      widget.state.customRootsLabel.value = file.name;
      setState(() => _validationError = null);
    } catch (e) {
      if (!mounted || generation != _generation) return;
      setState(() => _validationError = 'Could not load file: $e');
    }
  }

  void _clear() {
    _invalidateRead();
    _controller.clear();
    widget.state.customRoots.value = null;
    widget.state.customRootsLabel.value = '';
    setState(() => _validationError = null);
  }

  @override
  Widget build(BuildContext context) {
    return SignalBuilder(
      builder: (context) {
        if (widget.state.trustMode.value != TrustMode.custom) {
          return const SizedBox.shrink();
        }
        final label = widget.state.customRootsLabel.value;
        return Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            _CustomRootsPanelBody(
              controller: _controller,
              validationError: _validationError,
              statusLabel: label.isEmpty ? null : label,
              onEdit: _invalidateRead,
              onApply: _applyPem,
              onPickFile: _pickFile,
              onClear: _clear,
            ),
            const Divider(height: 1),
          ],
        );
      },
    );
  }
}
