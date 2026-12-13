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

/// An HTML open tag and a closing tag, with quoted attribute values.
const _openTag =
    r'''<[A-Za-z][A-Za-z0-9-]*(?:[ \t]+[A-Za-z_:][A-Za-z0-9_.:-]*'''
    r'''(?:[ \t]*=[ \t]*(?:[^ \t"'=<>`]+|'[^']*'|"[^"]*"))?)*[ \t]*/?>''';
const _closeTag = r'</[A-Za-z][A-Za-z0-9-]*[ \t]*>';

/// The `](destination "title")` end of an inline link or image, where a
/// quoted title is text. Parentheses in the destination may nest two deep;
/// anything deeper is reported rather than read (see [_hasUnclosedLink]).
const _linkTail =
    r'''\]\((?:\\.|[^()\\\n"']|\((?:\\.|[^()\\\n]|\((?:\\.|[^()\\\n])*\))*\)|'''
    r'''"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')*\)''';

/// What starts a Markdown inline construct that can hide a comment marker:
/// a backslash escape, a backtick run, the comment opener itself, or an
/// HTML tag or a link's destination and title, whose quoted values are
/// text, not markup (`<span title="<!--">` holds no comment).
final _inlineToken = RegExp(
  '${r'\\[!-/:-@\[-`{-~]|(`+)|<!--'}|$_openTag|$_closeTag|$_linkTail',
);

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

/// Whether [text] ends inside an HTML open tag that has not closed: its
/// attributes continue on the next line. Quoted attribute values may hold
/// `<` and `>`, so quotes are followed; an unquoted `<` ends a candidate,
/// which is then text. An apostrophe in prose after a `<tag` reads as an
/// open quote, which errs toward reporting.
bool _hasUnclosedTag(String text) {
  for (final start in RegExp(r'<[A-Za-z]').allMatches(text)) {
    int? quote;
    var ended = false;
    for (var i = start.start + 1; i < text.length && !ended; i++) {
      final unit = text.codeUnitAt(i);
      if (quote != null) {
        if (unit == quote) quote = null;
      } else if (unit == 0x22 || unit == 0x27) {
        quote = unit;
      } else if (unit == 0x3E || unit == 0x3C) {
        ended = true;
      }
    }
    if (!ended) return true;
  }
  return false;
}

/// Whether the last `](` in [text] opens a link destination that is still
/// open at the end of it, counting parentheses outside quoted titles. The
/// link token reads what closes within two levels; this catches the rest.
bool _hasUnclosedLink(String text) {
  final start = text.lastIndexOf('](');
  if (start < 0) return false;
  var depth = 1;
  int? quote;
  for (var i = start + 2; i < text.length; i++) {
    final unit = text.codeUnitAt(i);
    if (unit == 0x5C) {
      i++; // a backslash escapes the next character
    } else if (quote != null) {
      if (unit == quote) quote = null;
    } else if (unit == 0x22 || unit == 0x27) {
      quote = unit;
    } else if (unit == 0x28) {
      depth++;
    } else if (unit == 0x29 && --depth == 0) {
      return false;
    }
  }
  return true;
}

/// A backtick run that no run of the same length closes on its line.
typedef _Run = ({int start, int end});

/// Index of the first `|` at or after [from] that does not follow a
/// backslash, or the end of [line]: where the table cell containing
/// [from] ends. Markdown splits a row into cells before it reads the
/// inline content of any of them, so nothing spans that pipe.
int _cellEnd(String line, int from) {
  for (var i = from; i < line.length; i++) {
    if (line.codeUnitAt(i) == 0x7C &&
        (i == 0 || line.codeUnitAt(i - 1) != 0x5C)) {
      return i;
    }
  }
  return line.length;
}

/// Whether a table cell shows nothing: after HTML tags are removed (a
/// comment stripped from `<span><!-- x --></span>` leaves `<span></span>`)
/// and links with no label are removed (`[<!-- x -->](u)` leaves `[](u)`),
/// only spaces and tabs remain. An image with no alt text still shows its
/// image, and a code span still shows its code.
bool _showsNothing(String cell) => _isBlank(
  cell
      .replaceAll(RegExp('$_openTag|$_closeTag'), '')
      .replaceAll(RegExp('(?<!!)\\[[ \\t]*$_linkTail'), ''),
);

/// Markdown's blank line holds only spaces and tabs; `String.trim` also
/// strips other Unicode whitespace, such as U+00A0, which is text.
bool _isBlank(String line) => !line.contains(_notBlank);
final _notBlank = RegExp(r'[^ \t]');

/// [text] without leading and trailing spaces and tabs.
String _trimBlanks(String text) =>
    text.replaceAll(RegExp(r'^[ \t]+|[ \t]+$'), '');

/// The cells of a table row: its pipe-separated parts, ignoring a leading
/// and a trailing pipe, with a pipe after a backslash left in its cell.
int _cellCount(String row) {
  var body = row.trim();
  if (body.startsWith('|')) body = body.substring(1);
  if (body.endsWith('|') && !body.endsWith(r'\|')) {
    body = body.substring(0, body.length - 1);
  }
  var cells = 1;
  for (var i = 0; i < body.length; i++) {
    if (body.codeUnitAt(i) == 0x7C &&
        (i == 0 || body.codeUnitAt(i - 1) != 0x5C)) {
      cells++;
    }
  }
  return cells;
}

/// A table's delimiter row: pipe-separated cells of dashes with optional
/// alignment colons.
final _delimiterRow = RegExp(
  r'^ {0,3}\|?[ \t]*:?-+:?[ \t]*(?:\|[ \t]*:?-+:?[ \t]*)*\|?[ \t]*$',
);

/// Indices of the lines that belong to a table: a pipe-prefixed header
/// row, the delimiter row directly under it with the same number of
/// cells, and the pipe-prefixed rows after that, up to the first line that
/// does not start with a pipe. Without a delimiter row a pipe-prefixed
/// line is paragraph text: Markdown does not split it into cells, so a
/// code span or comment may cross a pipe, and a code span may continue
/// through it onto the next line.
Set<int> _tableLines(List<String> lines) {
  final table = <int>{};
  var start = 0;
  while (start < lines.length) {
    if (!lines[start].startsWith('|')) {
      start++;
      continue;
    }
    var end = start;
    while (end < lines.length && lines[end].startsWith('|')) {
      end++;
    }
    for (var i = start + 1; i < end; i++) {
      if (lines[i].contains('|') &&
          _delimiterRow.hasMatch(lines[i]) &&
          _cellCount(lines[i - 1]) == _cellCount(lines[i])) {
        table.addAll([for (var row = i - 1; row < end; row++) row]);
        break;
      }
    }
    start = end;
  }
  return table;
}

/// Scan [line] from column [from] for HTML comments, entering with
/// [inComment] set when an earlier line left a comment open. A comment
/// marker is literal inside a code span (a backtick run closed by a run
/// of the same length) and after a backslash escape. In a [tableRow] a
/// span must close within its own cell. A backtick run that nothing
/// closes on the line is literal text, unless [stopAtUnmatched] asks the
/// caller to decide, in which case the scan stops there and reports it.
/// [block] says the comment [inComment] carries in is a block, and comes
/// back saying whether the one still open at the end is.
///
/// Returns the text outside comments (up to that run, when it stopped),
/// the comment state the next line starts in, whether the line began in or
/// with a comment, whether a comment in a [tableRow] does not close inside
/// its own cell, and the run it stopped at.
({
  String visible,
  bool inComment,
  bool block,
  bool leading,
  bool crossing,
  bool openTag,
  bool ambiguous,
  _Run? unmatched,
})
_scanComments(
  String line,
  bool inComment, {
  bool block = false,
  int from = 0,
  bool tableRow = false,
  bool stopAtUnmatched = false,
}) {
  final visible = StringBuffer();
  // The same text with the contents of code spans and escapes blanked, for
  // the tag and link checks: a backtick span or an escape is not markup.
  final plain = StringBuffer();
  void emit(String text, {bool protected = false}) {
    visible.write(text);
    plain.write(protected ? ' ' * text.length : text);
  }

  // Whether a comment, or the end of one, comes before any visible text.
  var leading = inComment;
  // Whether a comment in a table row does not close inside its own cell.
  var crossing = false;
  // Whether a tag was still open at a comment marker or at the end of the
  // line, and whether a comment marker follows a link destination that the
  // link token could not read.
  var openTag = false;
  var ambiguous = false;
  var offset = from;
  while (offset < line.length) {
    if (inComment) {
      final end = line.indexOf('-->', offset);
      if (end < 0) break;
      inComment = false;
      block = false;
      offset = end + 3;
      continue;
    }
    final token = _inlineToken.allMatches(line, offset).firstOrNull;
    if (token == null) {
      emit(line.substring(offset));
      break;
    }
    if (token[0] == '<!--') {
      emit(line.substring(offset, token.start));
      final before = plain.toString();
      if (_hasUnclosedTag(before)) openTag = true;
      if (_hasUnclosedLink(before)) ambiguous = true;
      if (_isBlank(visible.toString())) leading = true;
      if (tableRow) {
        final close = line.indexOf('-->', token.end);
        if (close < 0 || _cellEnd(line, token.end) < close) crossing = true;
      }
      inComment = true;
      // An HTML comment block starts at the beginning of its line (after
      // at most three spaces) and runs to the next `-->`, blank lines
      // included; a comment that starts later is inline and ends with its
      // paragraph.
      block =
          from == 0 &&
          token.start <= 3 &&
          _isBlank(line.substring(0, token.start));
      offset = token.end;
      continue;
    }
    // An escape, a code span, a tag, a link tail or a literal backtick run
    // stays in the text. In a table row a tag or link tail that reaches
    // past its cell is not one: cells are split first.
    var end = token.end;
    final run = token[1];
    if (tableRow && run == null && _cellEnd(line, token.start) < token.end) {
      end = token.start + 1;
    }
    if (run != null) {
      final limit = tableRow ? _cellEnd(line, token.end) : line.length;
      final closer = RegExp('(?<!`)`{${run.length}}(?!`)')
          .allMatches(line.substring(0, limit), token.end)
          .firstOrNull;
      if (closer != null) {
        end = closer.end;
      } else if (stopAtUnmatched && !tableRow) {
        emit(line.substring(offset, token.start));
        return (
          visible: visible.toString(),
          inComment: inComment,
          block: block,
          leading: leading,
          crossing: crossing,
          openTag: false,
          ambiguous: false,
          unmatched: (start: token.start, end: token.end),
        );
      }
    }
    emit(line.substring(offset, token.start));
    final isEscape = token[0]!.startsWith(r'\');
    final isSpan = run != null && end > token.end;
    emit(line.substring(token.start, end), protected: isEscape || isSpan);
    offset = end;
  }
  return (
    visible: visible.toString(),
    inComment: inComment,
    block: block,
    leading: leading,
    crossing: crossing,
    openTag: openTag || _hasUnclosedTag(plain.toString()),
    ambiguous: ambiguous,
    unmatched: null,
  );
}

/// Keep one line per input line for diagnostics. A comment inside a fence
/// is literal, as is a fence inside a comment. Strip inline comments before
/// splitting cells so neither their text nor their pipes count as evidence.
///
/// A row counts only when it belongs to a table (a header row, the
/// delimiter row under it, then rows) and its line starts with `|` in the
/// first column. Anything else that trims to a row is a code block, a list
/// item, a quote, text after a comment, or a pipe-prefixed line that no
/// delimiter row turns into a table: this fails closed on containers the
/// scanner does not model, such as a fence opened inside a list item. A
/// row detached from its table, after prose or a blank line, needs a new
/// header and delimiter row.
///
/// Raw HTML blocks (`<pre>`, `<script>`, `<div>` and the like, processing
/// instructions, declarations, CDATA) are skipped whole: Markdown is not
/// parsed inside them, so a fence marker there is text and a row is not
/// rendered. Inside a line, an HTML tag is read as one token, so a comment
/// marker in a quoted attribute value is not a comment.
///
/// A line indented four columns or more is never evidence: after a blank
/// line, a heading, a closed fence or another code line it is an indented
/// code block, whose comment markers are literal; anywhere else it is
/// paragraph text, whose comment markers are real but which is not a table
/// row.
///
/// A code span in paragraph text may continue onto later lines of the same
/// paragraph (an ATX heading is one line, so its spans never do), so the comment markers inside it are literal too; those
/// lines are not evidence. The paragraph ends at a blank line, a fence, a
/// table (a header row above a delimiter row) or any line that can start
/// another block, so a span is not followed into a table or past a
/// comment. A pipe-prefixed line that is not part of a table is paragraph
/// text, and inside a span it is code.
///
/// A line that begins inside a comment, or whose first content is a
/// comment, contributes nothing: what follows `-->` is part of the
/// comment's own HTML block, so it cannot be a row or a platform heading.
/// Nor does the line a code span closes on: what follows the closing
/// backtick is paragraph text.
///
/// Markdown splits a table row into cells before it reads comments, so a
/// comment cannot reach across a cell's pipe. A row where one does is
/// dropped and reported in [notes], since stripping the comment first
/// would splice two cells into one. An HTML tag whose attributes continue
/// onto the next line is reported the same way: a comment marker among
/// them could not be told from a comment, so the checker declines to
/// read it instead of guessing.
List<String> _visiblePass(
  List<String> lines,
  Set<int> table,
  Map<int, String> notes,
  Set<int> hidden,
) {
  final visibleLines = <String>[];
  final opener = RegExp(r'^ {0,3}(?:(`{3,})[^`]*|(~{3,}).*)$');
  final heading = RegExp(r'^ {0,3}#{1,6}(?:[ \t]|$)');
  // What can interrupt a paragraph, and so ends a code span: a quote, an
  // ATX heading, a thematic break or setext underline, a non-empty list
  // item (an ordered one only when it starts at 1), or an HTML block of
  // types 1-6 (a comment included). A line that merely
  // starts with one of those characters, such as `-not-a-list` or
  // `*emphasis*`, continues the paragraph. The fence opener and table
  // starts are checked separately.
  const blockTags =
      'address|article|aside|base|basefont|blockquote|body|caption|center|'
      'col|colgroup|dd|details|dialog|dir|div|dl|dt|fieldset|figcaption|'
      'figure|footer|form|frame|frameset|h[1-6]|head|header|hr|html|iframe|'
      'legend|li|link|main|menu|menuitem|nav|noframes|ol|optgroup|option|p|'
      'param|pre|script|search|section|style|summary|table|tbody|td|'
      'textarea|tfoot|th|thead|title|tr|track|ul';
  final boundary = RegExp(
    r'^ {0,3}(?:>|#{1,6}(?:[ \t]|$)|([-*_])(?:[ \t]*\1){2,}[ \t]*$|'
    r'(?:=+|-+)[ \t]*$|(?:[-+*]|0{0,8}1[.)])[ \t]+\S|'
    r'<(?:!--|\?|![A-Za-z]|!\[CDATA\[))',
  );
  final blockTag = RegExp(
    '^ {0,3}</?(?:$blockTags)(?:[ \\t>]|/>|\$)',
    caseSensitive: false,
  );
  bool endsParagraph(String line) =>
      boundary.hasMatch(line) || blockTag.hasMatch(line);
  // HTML blocks other than comments (the comment scanner has those). Types
  // 1, 3, 4 and 5 end at a marker and may end on their first line; types 6
  // and 7 end at a blank line, and type 7, a lone complete tag, cannot
  // interrupt a paragraph. Markdown is not parsed inside any of them: no
  // fence opens and no table row is rendered.
  final rawBlock = RegExp(
    r'^ {0,3}<(?:script|pre|style|textarea)(?:[ \t>]|$)',
    caseSensitive: false,
  );
  final rawBlockEnd = RegExp(
    r'</(?:script|pre|style|textarea)>',
    caseSensitive: false,
  );
  final loneTag = RegExp('^ {0,3}(?:$_openTag|$_closeTag)[ \\t]*\$');
  // The marker that ends the HTML block [line] opens, or null; [blank]
  // reports a block that ends at a blank line instead.
  ({RegExp? end, bool blank}) htmlBlockStart(String line, bool interrupts) {
    if (rawBlock.hasMatch(line)) return (end: rawBlockEnd, blank: false);
    if (RegExp(r'^ {0,3}<!\[CDATA\[').hasMatch(line)) {
      return (end: RegExp(r'\]\]>'), blank: false);
    }
    if (RegExp(r'^ {0,3}<\?').hasMatch(line)) {
      return (end: RegExp(r'\?>'), blank: false);
    }
    if (RegExp(r'^ {0,3}<![A-Za-z]').hasMatch(line)) {
      return (end: RegExp('>'), blank: false);
    }
    if (blockTag.hasMatch(line) || (interrupts && loneTag.hasMatch(line))) {
      return (end: null, blank: true);
    }
    return (end: null, blank: false);
  }

  final thematic = RegExp(r'^ {0,3}([-*_])(?:[ \t]*\1){2,}[ \t]*$');
  final setext = RegExp(r'^ {0,3}(?:=+|-+)[ \t]*$');
  RegExp? closer;
  // The marker that ends the HTML block being skipped, or a blank line.
  RegExp? htmlEnd;
  var htmlBlank = false;
  var inComment = false;
  var commentBlock = false;
  // Whether an indented line would start a code block rather than
  // continue a paragraph.
  var codeAllowed = true;
  // Lines up to here are the inside of a code span that began earlier;
  // the line after them resumes scanning at the column recorded for it.
  var spanThrough = -1;
  final resumeAt = <int, int>{};
  var spanned = false;

  /// The text of [row] outside comments, from column [from], and whether
  /// the line began in or with a comment. A span that closes on a later
  /// line ends this row's text there.
  ({String text, bool leading, bool crossing, bool openTag, bool ambiguous})
  scan(int row, int from, {required bool tableRow}) {
    final line = lines[row];
    final text = StringBuffer();
    var column = from;
    bool? leading;
    var crossing = false;
    var openTag = false;
    var ambiguous = false;
    while (true) {
      final result = _scanComments(
        line,
        inComment,
        block: commentBlock,
        from: column,
        tableRow: tableRow,
        stopAtUnmatched: !tableRow && !heading.hasMatch(line),
      );
      leading ??= result.leading;
      crossing |= result.crossing;
      openTag |= result.openTag;
      ambiguous |= result.ambiguous;
      text.write(result.visible);
      inComment = result.inComment;
      commentBlock = result.block;
      final run = result.unmatched;
      if (run == null) {
        return (
          text: text.toString(),
          leading: leading,
          crossing: crossing,
          openTag: openTag,
          ambiguous: ambiguous,
        );
      }
      final close = RegExp('(?<!`)`{${run.end - run.start}}(?!`)');
      for (var next = row + 1; next < lines.length; next++) {
        final candidate = lines[next];
        if (_isBlank(candidate) ||
            table.contains(next) ||
            opener.hasMatch(candidate) ||
            endsParagraph(candidate)) {
          break;
        }
        final match = close.firstMatch(candidate);
        if (match != null) {
          spanned = true;
          spanThrough = next - 1;
          resumeAt[next] = match.end;
          return (
            text: text.toString(),
            leading: leading,
            crossing: crossing,
            openTag: openTag,
            ambiguous: ambiguous,
          );
        }
      }
      text.write(line.substring(run.start, run.end));
      column = run.end;
    }
  }

  /// Report in [notes] what [scanned] found on line [i] that the checker
  /// cannot read: a comment reaching past its table cell, a tag whose
  /// attributes continue onto a later line, or a comment marker after a
  /// link destination it could not parse.
  void audit(
    int i,
    ({String text, bool leading, bool crossing, bool openTag, bool ambiguous})
    scanned,
  ) {
    if (scanned.crossing) {
      notes[i] =
          'an HTML comment reaches past its table cell; Markdown splits a '
          'row into cells before it reads comments, so the row cannot be '
          'read as evidence';
    }
    if (scanned.openTag && !table.contains(i)) {
      for (var next = i + 1; next < lines.length; next++) {
        final candidate = lines[next];
        if (_isBlank(candidate) || endsParagraph(candidate)) break;
        if (candidate.contains('>')) {
          notes[i] =
              'an HTML tag continues onto the next line; the checker does '
              'not read tags that span lines, so a comment marker among '
              'its attributes cannot be told from a comment';
          break;
        }
      }
    }
    if (scanned.ambiguous) {
      notes[i] =
          'a comment marker follows a link destination the checker cannot '
          'read, so it cannot be told from a comment';
    }
  }

  for (var i = 0; i < lines.length; i++) {
    final line = lines[i];
    // An inline comment that its paragraph does not close is text: it ends
    // where the paragraph does, unlike a comment block.
    if (inComment &&
        !commentBlock &&
        (_isBlank(line) || opener.hasMatch(line) || endsParagraph(line))) {
      inComment = false;
    }
    if (i <= spanThrough) {
      hidden.add(i);
      visibleLines.add('');
      continue;
    }
    if (closer != null) {
      if (closer.hasMatch(line)) closer = null;
      hidden.add(i);
      visibleLines.add('');
      continue;
    }
    if (htmlEnd != null || htmlBlank) {
      if (htmlBlank ? _isBlank(line) : htmlEnd!.hasMatch(line)) {
        htmlEnd = null;
        htmlBlank = false;
        codeAllowed = true;
      }
      hidden.add(i);
      visibleLines.add('');
      continue;
    }
    spanned = false;
    final from = resumeAt[i] ?? 0;
    if (from == 0 && !inComment && !_isBlank(line)) {
      if (_indentColumns(line) >= 4) {
        if (!codeAllowed) {
          audit(i, scan(i, 0, tableRow: false));
        }
        hidden.add(i);
        visibleLines.add('');
        continue;
      }
    }
    final fence = from > 0 || inComment ? null : opener.firstMatch(line);
    if (fence != null) {
      final marker = fence[1] ?? fence[2]!;
      closer = RegExp('^ {0,3}${marker[0]}{${marker.length},}[ \\t]*\$');
      codeAllowed = true;
      hidden.add(i);
      visibleLines.add('');
      continue;
    }
    if (from == 0 && !inComment) {
      final block = htmlBlockStart(line, codeAllowed);
      if (block.end != null || block.blank) {
        if (block.end == null || !block.end!.hasMatch(line)) {
          htmlEnd = block.end;
          htmlBlank = block.blank;
        }
        codeAllowed = htmlEnd == null && !htmlBlank;
        hidden.add(i);
        visibleLines.add('');
        continue;
      }
    }
    final scanned = scan(i, from, tableRow: table.contains(i));
    var visible = _trimBlanks(scanned.text);
    // A thematic break completes its block, and so does a setext underline
    // for the paragraph above it; a code block can follow either.
    final completes =
        thematic.hasMatch(line) || (!codeAllowed && setext.hasMatch(line));
    // A table is a completed block, not an open paragraph.
    codeAllowed =
        !spanned &&
        from == 0 &&
        (scanned.leading ||
            completes ||
            table.contains(i) ||
            visible.isEmpty ||
            heading.hasMatch(visible));
    // What follows a comment that starts or ends the line is part of the
    // comment's own HTML block, what follows a closing backtick is
    // paragraph text, and a row must start with its pipe.
    audit(i, scanned);
    if (scanned.leading || from > 0) hidden.add(i);
    if (scanned.leading ||
        scanned.crossing ||
        notes.containsKey(i) ||
        from > 0 ||
        (visible.startsWith('|') && !table.contains(i))) {
      visible = '';
    }
    visibleLines.add(visible);
  }
  return visibleLines;
}

/// The visible text of each line of [lines] (see [_visiblePass]), with a
/// diagnostic for each line it cannot read in [notes].
///
/// Which lines form a table decides how the rest is read, and which lines
/// are hidden by a comment, fence or block decides which lines can form a
/// table: a header row inside a comment, say, heads nothing. So tables are
/// first found in the raw lines, then again with the hidden lines removed,
/// and the pass repeats until the two agree.
List<String> _visibleLines(List<String> lines, Map<int, String> notes) {
  var table = _tableLines(lines);
  var visible = <String>[];
  for (var pass = 0; pass < 6; pass++) {
    notes.clear();
    final hidden = <int>{};
    visible = _visiblePass(lines, table, notes, hidden);
    final shown = [
      for (final (i, line) in lines.indexed) hidden.contains(i) ? '' : line,
    ];
    final next = _tableLines(shown);
    if (next.length == table.length && next.containsAll(table)) break;
    table = next;
  }
  return visible;
}

/// Collect every data row of every `## <platform>` table.
List<EvidenceRow> parseEvidenceRows(List<String> lines, List<String> problems) {
  final rows = <EvidenceRow>[];
  var platform = '';
  final notes = <int, String>{};
  for (final (i, line) in _visibleLines(lines, notes).indexed) {
    final note = notes[i];
    if (note != null) {
      final where = platform.isEmpty
          ? 'before the first platform heading'
          : 'in the $platform section';
      problems.add('$_matrixPath:${i + 1}: $where, $note');
    }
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
