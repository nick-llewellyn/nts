// Validator and reporter for the strict clock evidence matrix
// (`tool/clock_evidence/evidence_matrix.md`, NTS-180).
//
// Checks that the matrix is structurally complete -- every supported
// platform present, every dimension recorded exactly once per platform,
// every status drawn from the allowed set -- and that each row carries
// the justification its status requires: a `pass` or `n/a` needs
// evidence, anything else needs a next action. It never inspects a
// clock; the readings themselves come from
// `tool/clock_evidence/native_lifecycle_probe_test.dart` and from the
// manual device procedures the matrix names.
//
// Usage:
//
//     dart run tool/clock_evidence/check_evidence_matrix.dart [--require-complete] [--help]
//
// Exit codes:
//   0  the matrix is well-formed (and, with `--require-complete`, has no
//      outstanding `android` or `ios` row)
//   1  a structural defect, or an outstanding `android` or `ios` row
//      under `--require-complete`
//
// `--require-complete` is the matrix gate for `nts-flr8.9`: it fails
// while any `android` or `ios` row is outstanding. `macos`, `linux` and
// `windows` rows are still validated and reported, but do not gate the
// release. It does not check the bead's other release criteria, such as
// the post-`4d3f42b` Android NTS query, which are recorded on the bead.
// It is deliberately not wired into CI: a green CI run is not
// evidence that a physical device did anything, and making the gate pass
// by editing this file is exactly the failure the `nts-flr8` delivery
// policy forbids.
//
// ## Accepted format
//
// The matrix is a UTF-8 file written in a deliberately narrow Markdown
// subset. Each line is read independently so no construct can hide a
// later row or section. Malformed UTF-8 and lines outside the subset are
// reported as `tool/clock_evidence/evidence_matrix.md:<line>: <reason>`.
// Every line is one of:
//
//   * blank: empty, or spaces only;
//   * `# <title>`, before the first platform section;
//   * `## <platform>`, where the platform is `android`, `ios`, `macos`,
//     `linux` or `windows`, once each: a second heading for a platform is
//     rejected;
//   * before the first platform section only: a line of prose, or a table
//     of any width (a header row, a `|---|---|` delimiter row, and rows
//     with the same number of cells), set off from prose by blank lines;
//   * in a platform section only: its one table, whose header is exactly
//     `| dimension | status | method | evidence | next-action |`, then the
//     delimiter row, then rows of exactly five cells. Nothing else may
//     appear there, so nothing in a section can come between its heading
//     and its table, and a section that ends without its table (at the
//     next heading or the end of the file) is reported at its heading.
//
// Text is plain text and code spans. A code span is a run of backticks
// closed by a run of the same length on the same line; what is inside is
// literal. Outside a code span, `<` `>` `[` `]` `\` `&` `*` `_` `~` `$`
// and `|` are rejected in text, which leaves no HTML (comments included),
// link, image, emphasis, math or escape syntax. In this subset every pipe
// in a table separates cells, even after a backslash or inside a code
// span. A line may not be indented or start with `-`, `+`, `=`, a list
// number or three backticks. A line holds printable ASCII and the symbols
// `µ ° ± × · – — − … ‘ ’ “ ” ← → ≈ ≤ ≥` only: every other character, a
// tab and the invisible or look-alike space characters included, is
// rejected wherever it appears, in a code span too, so a cell cannot look
// filled in while showing nothing.
//
// This replaces a general Markdown scanner. Each round of review found
// another Markdown construct (a nested list, a link title, an HTML block)
// that the scanner read differently from a renderer, so the matrix is now
// restricted to what a short parser can read exactly. A paste that falls
// outside the subset, such as an `evidence:` line holding `<` or `_`
// outside backticks, is reported by line; wrap the offending text in a
// code span.

import 'dart:convert';
import 'dart:io';

const _matrixPath = 'tool/clock_evidence/evidence_matrix.md';

const _platforms = ['android', 'ios', 'macos', 'linux', 'windows'];

const _dimensions = [
  'source-contract',
  'compilation',
  'rust-unit-tests',
  'dart-hermetic-tests',
  'native-runtime-read',
  'multi-engine',
  'bridge-teardown',
  'process-relaunch',
  'descriptor-compatibility',
  'suspend-resume',
  'locked-after-first-unlock',
  'rtc-change',
  'process-death',
  'reboot',
  'uptime-after-boot',
];

/// Statuses that settle a row. Everything else is outstanding work.
const _settled = {'pass', 'n/a'};
const _statuses = {'pass', 'fail', 'pending', 'blocked', 'n/a'};

/// Platforms whose outstanding rows fail `--require-complete`.
const _gatedPlatforms = {'android', 'ios'};

const _usage = '''
Validate the strict clock evidence matrix.

Usage:
    dart run tool/clock_evidence/check_evidence_matrix.dart [options]

Options:
    --require-complete  Also fail when any android or ios row is still
                        pending, blocked or failing. This is the
                        nts-flr8.9 matrix gate; macos, linux and
                        windows rows are reported but do not gate it.
    -h, --help          Show this message.
''';

String get _errorPrefix => Platform.environment.containsKey('GITHUB_ACTIONS')
    ? '::error::'
    : 'error: ';

/// One data row of one platform table.
///
/// Public, like [parseEvidenceRows], [checkEvidenceCoverage] and
/// [gatingRows], because
/// `test/check_evidence_matrix_test.dart` drives the parser and the
/// coverage rules directly -- the same seam
/// `tool/check_doc_snippets.dart` exposes to its own suite.
class EvidenceRow {
  EvidenceRow({
    required this.platform,
    required this.dimension,
    required this.status,
    required this.method,
    required this.evidence,
    required this.nextAction,
    required this.line,
  });

  final String platform;
  final String dimension;
  final String status;
  final String method;
  final String evidence;
  final String nextAction;
  final int line;
}

void main(List<String> args) {
  var requireComplete = false;
  for (final arg in args) {
    switch (arg) {
      case '--require-complete':
        requireComplete = true;
      case '-h':
      case '--help':
        stdout.write(_usage);
        return;
      default:
        stderr.writeln('${_errorPrefix}unknown argument: $arg');
        stderr.write(_usage);
        exit(1);
    }
  }

  final file = File(_matrixPath);
  if (!file.existsSync()) {
    stderr.writeln('$_errorPrefix$_matrixPath not found');
    exit(1);
  }

  // Preserve line numbers on decoding errors. Each malformed sequence
  // becomes U+FFFD, which the reader rejects even inside a code span.
  final lines = file.readAsLinesSync(
    encoding: const Utf8Codec(allowMalformed: true),
  );
  final problems = <String>[];
  final rows = parseEvidenceRows(lines, problems);
  checkEvidenceCoverage(rows, problems);

  if (problems.isNotEmpty) {
    for (final problem in problems) {
      stderr.writeln('$_errorPrefix$problem');
    }
    exit(1);
  }

  final outstanding = rows.where((r) => !_settled.contains(r.status)).toList();
  _report(rows, outstanding);

  if (requireComplete) {
    final gating = gatingRows(rows);
    if (gating.isNotEmpty) {
      stderr.writeln(
        '$_errorPrefix${gating.length} ${_gatedPlatforms.join('/')} row(s) '
        'still outstanding; the nts-flr8.9 matrix gate is not met',
      );
      exit(1);
    }
    stdout.writeln(
      'nts-flr8.9 matrix gate met: every ${_gatedPlatforms.join('/')} '
      'row is settled; the bead\'s other release criteria are not '
      'checked here',
    );
  }
}

/// The outstanding rows `--require-complete` fails on: those of a
/// platform in [_gatedPlatforms].
List<EvidenceRow> gatingRows(List<EvidenceRow> rows) => [
  for (final row in rows)
    if (_gatedPlatforms.contains(row.platform) &&
        !_settled.contains(row.status))
      row,
];

/// The header every platform table must have, cell for cell.
const _columns = ['dimension', 'status', 'method', 'evidence', 'next-action'];

/// The only characters a line may hold besides printable ASCII
/// (U+0020 to U+007E): symbols the matrix uses or that cite a measurement,
/// each of which draws a visible glyph. Everything else is rejected, in
/// a code span too. Unicode has no category that separates visible from
/// invisible (format characters such as U+00AD and U+061C, fillers such
/// as U+3164, spaces and the Braille blank all slip through any denylist),
/// so a cell that holds only invisible text cannot be told from a filled
/// one unless the accepted set is closed. To accept another symbol, add it
/// here.
const _allowedSymbols =
    '\u00B5\u00B0\u00B1\u00D7\u00B7\u2013\u2014\u2212'
    '\u2026\u2018\u2019\u201C\u201D\u2190\u2192\u2248\u2264\u2265';

/// The first character of [line] outside the accepted set, or null.
String? _forbiddenCharacter(String line) {
  for (final rune in line.runes) {
    final character = String.fromCharCode(rune);
    final ascii = rune >= 0x20 && rune <= 0x7E;
    if (!ascii && !_allowedSymbols.contains(character)) return character;
  }
  return null;
}

/// Outside a code span these are markup, or can start it.
const _unsupportedInline = {
  '<': 'HTML, comments and angle brackets',
  '>': 'HTML, comments and angle brackets',
  '[': 'links and images',
  ']': 'links and images',
  r'\': 'backslash escapes',
  '&': 'HTML entities',
  '*': 'emphasis',
  '_': 'emphasis',
  '~': 'strikethrough',
  r'$': 'math',
  '|': 'table syntax',
};

/// A prose line may not start with what opens a list, a rule, a setext
/// heading or a code fence.
final _blockMarker = RegExp(r'^(?:[-+=]|\d{1,9}[.)](?: |$)|`{3})');

/// One cell of a delimiter row.
final _delimiterCell = RegExp(r'^-{3,}$');

String _codePoint(String character) =>
    'U+${character.runes.first.toRadixString(16).toUpperCase().padLeft(4, '0')}';

/// Why [text] is outside the accepted inline subset, or null if it is
/// plain text and code spans only.
String? _inlineProblem(String text) {
  var i = 0;
  while (i < text.length) {
    final character = text[i];
    if (character == '`') {
      var end = i;
      while (end < text.length && text[end] == '`') {
        end++;
      }
      final closer = RegExp('(?<!`)`{${end - i}}(?!`)')
          .allMatches(text, end)
          .firstOrNull;
      if (closer == null) {
        return 'a code span has no closing backticks on this line';
      }
      i = closer.end;
      continue;
    }
    final what = _unsupportedInline[character];
    if (what != null) {
      return '"$character" is not supported outside a code span ($what); '
          'put the text in a code span';
    }
    i++;
  }
  return null;
}

/// The cells of a table row, trimmed, or null if the row does not start
/// and end with a pipe.
List<String>? _splitRow(String line) {
  final text = line.trimRight();
  if (text.length < 2 || !text.endsWith('|')) return null;
  return [
    for (final cell in text.substring(1, text.length - 1).split('|'))
      cell.trim(),
  ];
}

/// Whether a table cell shows nothing: blank, or only code spans whose
/// content is blank.
bool _showsNothing(String cell) =>
    cell.replaceAll(RegExp(r'(?<!`)(`+) +\1(?!`)'), '').trim().isEmpty;

enum _Kind { blank, heading, prose, table }

/// A table being read.
class _Table {
  _Table(this.columns, this.headerIndex, {required this.readable});

  final int columns;

  /// The index of the header line, for a diagnostic about the table as a
  /// whole.
  final int headerIndex;

  /// False once a diagnostic has been given for the table's header or
  /// delimiter row: its rows are then skipped, so one mistake in the
  /// header is one diagnostic, not one per row.
  bool readable;
  var sawDelimiter = false;
}

/// Reads the accepted format line by line. See the file header.
class _MatrixReader {
  _MatrixReader(this.problems);

  final List<String> problems;
  final rows = <EvidenceRow>[];

  /// The platform section being read, or null before the first heading.
  String? platform;
  var platformKnown = true;
  var sectionIndex = 0;
  var tableInSection = false;

  /// The line number of each platform section's heading, so a second
  /// heading for the same platform is rejected itself, whatever its
  /// section holds: a split table whose halves share no dimension would
  /// otherwise pass the per-dimension duplicate check.
  final seenSections = <String, int>{};
  _Table? table;
  var previous = _Kind.blank;

  void reject(int index, String why) =>
      problems.add('$_matrixPath:${index + 1}: $why');

  /// State after a line that was rejected: a pipe-prefixed line stays in
  /// the table it was in, anything else ends it.
  void _rejected(String line) {
    if (line.trimLeft().startsWith('|') && table != null) return;
    _endTable();
    previous = _Kind.prose;
  }

  /// A table ends at a blank line, a heading, a line that is not a table
  /// row, or the end of the file. One that never got its delimiter row is
  /// not a table, so say so rather than drop it.
  void _endTable() {
    final ended = table;
    table = null;
    if (ended != null && ended.readable && !ended.sawDelimiter) {
      reject(
        ended.headerIndex,
        'a table header must be followed by a delimiter row such as '
        '"${List.filled(ended.columns, '---').join('|')}" between pipes',
      );
    }
  }

  /// A platform section holds exactly one table; report the heading of one
  /// that ends without it. An unknown section has been reported already.
  void _endSection() {
    if (platform != null && platformKnown && !tableInSection) {
      reject(
        sectionIndex,
        'the "## $platform" section has no table; a platform section holds '
        'exactly one',
      );
    }
  }

  /// Called once after the last line.
  void finish() {
    _endTable();
    _endSection();
  }

  void read(int index, String line) {
    final forbidden = _forbiddenCharacter(line);
    if (forbidden != null) {
      reject(
        index,
        forbidden == '\uFFFD'
            ? 'unsupported character U+FFFD (check for malformed UTF-8)'
            : 'unsupported character ${_codePoint(forbidden)}; a line may hold '
                  'printable ASCII and ${_allowedSymbols.split('').join(' ')} only',
      );
      _rejected(line);
    } else if (line.trim().isEmpty) {
      _endTable();
      previous = _Kind.blank;
    } else if (line.startsWith(' ')) {
      reject(index, 'indented lines are not supported');
      _rejected(line);
    } else if (line.startsWith('#')) {
      _heading(index, line);
    } else if (line.startsWith('|')) {
      _tableLine(index, line);
    } else {
      _prose(index, line);
    }
  }

  void _heading(int index, String line) {
    _endTable();
    final section = RegExp(r'^## +(\S.*?) *$').firstMatch(line);
    if (section != null) {
      _endSection();
      final name = section[1]!;
      platform = name;
      sectionIndex = index;
      platformKnown = _platforms.contains(name);
      tableInSection = false;
      previous = _Kind.heading;
      final first = seenSections[name];
      if (platformKnown && first != null) {
        reject(
          index,
          'a second "## $name" section (the first is on line $first); each '
          'platform has exactly one section',
        );
      } else {
        seenSections[name] = index + 1;
      }
      if (!platformKnown) {
        reject(
          index,
          'unknown platform section "## $name"; the sections are '
          '${_platforms.map((p) => '"## $p"').join(', ')}',
        );
      }
      return;
    }
    final title = RegExp(r'^# +(\S.*?) *$').firstMatch(line);
    if (title != null && platform == null) {
      final why = _inlineProblem(title[1]!);
      if (why != null) reject(index, 'in the title, $why');
      previous = _Kind.heading;
      return;
    }
    previous = _Kind.prose;
    reject(
      index,
      title != null
          ? 'a "# title" is only allowed before the first platform section'
          : 'unsupported heading; only "# title" (before the first platform '
                'section) and "## <platform>" are supported',
    );
  }

  void _prose(int index, String line) {
    final String? why;
    if (previous == _Kind.table) {
      why = 'a table must be followed by a blank line';
    } else if (platform != null) {
      why =
          'a platform section holds only its table; text belongs in the '
          'introduction before the first section';
    } else if (_blockMarker.hasMatch(line)) {
      why =
          'a line may not start with a list marker, rule, setext underline '
          'or code fence';
    } else {
      why = _inlineProblem(line);
    }
    _endTable();
    previous = _Kind.prose;
    if (why != null) reject(index, why);
  }

  void _tableLine(int index, String line) {
    final cells = _splitRow(line);
    if (cells == null) {
      reject(index, 'a table row must start and end with "|"');
      _rejected(line);
      return;
    }
    final current = table;
    if (current == null) {
      _tableStart(index, cells);
    } else if (!current.sawDelimiter) {
      _delimiter(index, current, cells);
    } else if (current.readable) {
      _dataRow(index, line, current, cells);
    }
    previous = _Kind.table;
  }

  void _tableStart(int index, List<String> header) {
    String? why;
    if (previous != _Kind.blank && previous != _Kind.heading) {
      why = 'a table must follow a blank line or a heading';
    } else if (platform != null && tableInSection) {
      why = 'a platform section holds exactly one table';
    } else if (platform != null && !_sameCells(header, _columns)) {
      why =
          'the table header must be exactly '
          '"| ${_columns.join(' | ')} |"';
    } else {
      for (final cell in header) {
        why = _inlineProblem(cell);
        if (why != null) break;
      }
    }
    if (platform != null) tableInSection = true;
    table = _Table(header.length, index, readable: why == null);
    if (why != null) reject(index, why);
  }

  void _delimiter(int index, _Table current, List<String> cells) {
    current.sawDelimiter = true;
    if (cells.length == current.columns &&
        cells.every(_delimiterCell.hasMatch)) {
      return;
    }
    if (current.readable) {
      reject(
        index,
        'the line under the table header must be a delimiter row of '
        '${current.columns} cells of three or more dashes, such as '
        '"${List.filled(current.columns, '---').join('|')}"'
        ' between pipes',
      );
    }
    current.readable = false;
  }

  void _dataRow(int index, String line, _Table current, List<String> cells) {
    final where = platform == null ? 'the table' : 'the $platform table';
    if (cells.length != current.columns) {
      reject(
        index,
        'expected ${current.columns} columns in $where, found '
        '${cells.length}'
        '${line.contains(r'\|') ? ' (a pipe always separates cells, even '
                  'after a backslash or inside a code span)' : ''}',
      );
      return;
    }
    for (final (column, cell) in cells.indexed) {
      final why = _inlineProblem(cell);
      if (why != null) {
        reject(index, 'in column ${column + 1} of $where, $why');
        return;
      }
    }
    if (platform == null || !platformKnown) return;
    if (!_statuses.contains(cells[1])) {
      reject(
        index,
        '$platform/${cells[0]} has status "${cells[1]}"; allowed: '
        '${_statuses.join(', ')}',
      );
      return;
    }
    rows.add(
      EvidenceRow(
        platform: platform!,
        dimension: cells[0],
        status: cells[1],
        method: cells[2],
        evidence: cells[3],
        nextAction: cells[4],
        line: index + 1,
      ),
    );
  }
}

bool _sameCells(List<String> a, List<String> b) =>
    a.length == b.length &&
    [for (var i = 0; i < a.length; i++) a[i] == b[i]].every((same) => same);

/// Read the matrix in [lines] and collect its data rows, adding a
/// line-numbered diagnostic to [problems] for every line outside the
/// accepted format (see the file header). A rejected line contributes no
/// row, so what a section loses shows up again as a coverage problem.
List<EvidenceRow> parseEvidenceRows(List<String> lines, List<String> problems) {
  final reader = _MatrixReader(problems);
  for (final (index, line) in lines.indexed) {
    reader.read(index, line);
  }
  reader.finish();
  return reader.rows;
}

/// Every platform carries every dimension exactly once, every row names
/// the method it was settled by, and every row carries the
/// justification its status requires.
void checkEvidenceCoverage(List<EvidenceRow> rows, List<String> problems) {
  for (final platform in _platforms) {
    final byDimension = <String, List<EvidenceRow>>{};
    for (final row in rows.where((r) => r.platform == platform)) {
      byDimension.putIfAbsent(row.dimension, () => []).add(row);
    }
    if (byDimension.isEmpty) {
      problems.add('$_matrixPath: no "## $platform" section');
      continue;
    }
    for (final dimension in _dimensions) {
      final found = byDimension[dimension] ?? const <EvidenceRow>[];
      if (found.isEmpty) {
        problems.add(
          '$_matrixPath: $platform is missing dimension "$dimension"',
        );
      } else if (found.length > 1) {
        problems.add(
          '$_matrixPath: $platform records "$dimension" ${found.length} '
          'times (lines ${found.map((r) => r.line).join(', ')})',
        );
      }
    }
    for (final entry in byDimension.entries) {
      if (!_dimensions.contains(entry.key)) {
        problems.add(
          '$_matrixPath:${entry.value.first.line}: $platform records '
          'unknown dimension "${entry.key}"',
        );
      }
    }
  }
  for (final platform in rows.map((r) => r.platform).toSet()) {
    if (!_platforms.contains(platform)) {
      problems.add('$_matrixPath: unknown platform section "## $platform"');
    }
  }
  for (final row in rows) {
    final where = '$_matrixPath:${row.line}: ${row.platform}/${row.dimension}';
    if (_showsNothing(row.method)) {
      problems.add('$where records no method');
    }
    if (_settled.contains(row.status) && _showsNothing(row.evidence)) {
      problems.add('$where is "${row.status}" but records no evidence');
    }
    if (!_settled.contains(row.status) && _showsNothing(row.nextAction)) {
      problems.add('$where is "${row.status}" but records no next action');
    }
  }
}

/// Human-readable summary. Outstanding rows are listed in full so the
/// remaining work is visible without opening the matrix.
void _report(List<EvidenceRow> rows, List<EvidenceRow> outstanding) {
  stdout.writeln('strict clock evidence matrix: ${rows.length} rows');
  for (final platform in _platforms) {
    final forPlatform = rows.where((r) => r.platform == platform);
    final settled = forPlatform
        .where((r) => _settled.contains(r.status))
        .length;
    stdout.writeln(
      '  ${platform.padRight(8)} $settled/${forPlatform.length} settled',
    );
  }
  if (outstanding.isEmpty) {
    stdout.writeln('all rows settled');
    return;
  }
  stdout.writeln('');
  stdout.writeln('outstanding (${outstanding.length}):');
  for (final row in outstanding) {
    stdout.writeln(
      '  ${row.platform}/${row.dimension} [${row.status}] - ${row.nextAction}',
    );
  }
}
