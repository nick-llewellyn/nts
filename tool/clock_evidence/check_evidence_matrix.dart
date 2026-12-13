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

  final problems = <String>[];
  final rows = parseEvidenceRows(file.readAsLinesSync(), problems);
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

/// What starts a Markdown inline construct that can hide a comment marker:
/// a backslash escape, a backtick run, or the comment opener itself.
final _inlineToken = RegExp(r'\\[!-/:-@\[-`{-~]|(`+)|<!--');

/// Columns of leading space and tab, with a tab advancing to the next
/// multiple of four as CommonMark counts indentation.
int _indentColumns(String line) {
  var columns = 0;
  for (var i = 0; i < line.length && columns < 4; i++) {
    final unit = line.codeUnitAt(i);
    if (unit == 0x20) {
      columns++;
    } else if (unit == 0x09) {
      columns += 4 - columns % 4;
    } else {
      break;
    }
  }
  return columns;
}

/// Scan one line for HTML comments, entering with [inComment] set when an
/// earlier line left a comment open. A comment marker is literal inside a
/// code span (a backtick run closed by a run of the same length on the
/// line) and after a backslash escape; a backtick run with no closer is
/// literal text. Returns the text outside comments and the comment state
/// the next line starts in.
({String visible, bool inComment}) _scanComments(String line, bool inComment) {
  final visible = StringBuffer();
  var offset = 0;
  while (offset < line.length) {
    if (inComment) {
      final end = line.indexOf('-->', offset);
      if (end < 0) break;
      inComment = false;
      offset = end + 3;
      continue;
    }
    final token = _inlineToken.allMatches(line, offset).firstOrNull;
    if (token == null) {
      visible.write(line.substring(offset));
      break;
    }
    if (token[0] == '<!--') {
      visible.write(line.substring(offset, token.start));
      inComment = true;
      offset = token.end;
      continue;
    }
    // An escape, a code span or a literal backtick run stays in the text.
    final run = token[1];
    final closer = run == null
        ? null
        : RegExp('(?<!`)`{${run.length}}(?!`)')
              .allMatches(line, token.end)
              .firstOrNull;
    final end = closer?.end ?? token.end;
    visible.write(line.substring(offset, end));
    offset = end;
  }
  return (visible: visible.toString(), inComment: inComment);
}

/// Keep one line per input line for diagnostics. A comment inside a fence
/// is literal, as is a fence inside a comment. Strip inline comments before
/// splitting cells so neither their text nor their pipes count as evidence.
///
/// A line indented four columns or more is never evidence: after a blank
/// line, a heading, a closed fence or another code line it is an indented
/// code block, whose comment markers are literal; anywhere else it is
/// paragraph text, whose comment markers are real but which is not a table
/// row. Either way it is excluded before comment scanning or trimming can
/// make it look like a row.
Iterable<String> _visibleLines(List<String> lines) sync* {
  final opener = RegExp(r'^ {0,3}(?:(`{3,})[^`]*|(~{3,}).*)$');
  final heading = RegExp(r'^ {0,3}#{1,6}(?:[ \t]|$)');
  RegExp? closer;
  var inComment = false;
  // Whether an indented line would start a code block rather than
  // continue a paragraph.
  var codeAllowed = true;
  for (final line in lines) {
    if (closer != null) {
      if (closer.hasMatch(line)) closer = null;
      yield '';
      continue;
    }
    if (!inComment && line.trim().isNotEmpty && _indentColumns(line) >= 4) {
      if (!codeAllowed) inComment = _scanComments(line, inComment).inComment;
      yield '';
      continue;
    }
    final fence = inComment ? null : opener.firstMatch(line);
    if (fence != null) {
      final marker = fence[1] ?? fence[2]!;
      closer = RegExp('^ {0,3}${marker[0]}{${marker.length},}[ \\t]*\$');
      codeAllowed = true;
      yield '';
      continue;
    }
    final scan = _scanComments(line, inComment);
    inComment = scan.inComment;
    final visible = scan.visible.trim();
    codeAllowed = visible.isEmpty || heading.hasMatch(visible);
    yield visible;
  }
}

/// Collect every data row of every `## <platform>` table.
List<EvidenceRow> parseEvidenceRows(List<String> lines, List<String> problems) {
  final rows = <EvidenceRow>[];
  var platform = '';
  for (final (i, line) in _visibleLines(lines).indexed) {
    if (line.startsWith('## ')) {
      platform = line.substring(3).trim();
      continue;
    }
    // Only rows inside a platform section are data; the legend tables at
    // the top of the file sit before the first heading.
    if (platform.isEmpty || !line.startsWith('|')) continue;

    final cells = line
        .substring(1, line.endsWith('|') ? line.length - 1 : line.length)
        .split('|')
        .map((c) => c.trim())
        .toList();
    if (cells.length != 5) {
      problems.add(
        '$_matrixPath:${i + 1}: expected 5 columns in the $platform table, '
        'found ${cells.length}',
      );
      continue;
    }
    if (cells.first == 'dimension' || cells.first.replaceAll('-', '').isEmpty) {
      continue; // header or separator
    }
    if (!_statuses.contains(cells[1])) {
      problems.add(
        '$_matrixPath:${i + 1}: $platform/${cells[0]} has status '
        '"${cells[1]}"; allowed: ${_statuses.join(', ')}',
      );
      continue;
    }
    rows.add(
      EvidenceRow(
        platform: platform,
        dimension: cells[0],
        status: cells[1],
        method: cells[2],
        evidence: cells[3],
        nextAction: cells[4],
        line: i + 1,
      ),
    );
  }
  return rows;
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
    if (row.method.isEmpty) {
      problems.add('$where records no method');
    }
    if (_settled.contains(row.status) && row.evidence.isEmpty) {
      problems.add('$where is "${row.status}" but records no evidence');
    }
    if (!_settled.contains(row.status) && row.nextAction.isEmpty) {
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
