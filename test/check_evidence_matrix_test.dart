// Unit tests for the parser and coverage rules behind
// `tool/clock_evidence/check_evidence_matrix.dart`.
//
// That script is the matrix gate for NTS-180 (`nts-flr8.9`):
// `--require-complete` is what decides whether the strict clock's
// Android and iOS evidence is accepted as complete. A parser or scoping
// regression there would let the gate accept a
// matrix that is missing a platform, silently double-counts a
// dimension, or records a `pass` with no evidence behind it -- exactly
// the outcomes the `nts-flr8` delivery policy exists to prevent. These
// tests pin the rejection paths, which the real matrix (being valid)
// never exercises.
//
// The matrix is read as a deliberately narrow Markdown subset (see the
// header of the script), one line at a time, and anything outside it is
// rejected with a line-numbered diagnostic. The tests below pin that:
// what is accepted, that each kind of unsupported syntax is rejected on
// its own line, that nothing in the introduction or anywhere else can
// hide a section or a row, and that the command line fails on a rejected
// matrix whether or not `--require-complete` is given.
//
// `@TestOn('vm')` matches the tool itself, which uses `dart:io`.
@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

import '../tool/clock_evidence/check_evidence_matrix.dart';

/// A minimal well-formed table for [platform] with [rows] spliced in.
List<String> _table(String platform, List<String> rows) => [
  '## $platform',
  '',
  '| dimension | status | method | evidence | next-action |',
  '|---|---|---|---|---|',
  ...rows,
];

const _validRow =
    '| source-contract | pass | source review | seen in '
    'boottime.rs | |';

const _header = '| dimension | status | method | evidence | next-action |';
const _delimiter = '|---|---|---|---|---|';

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

/// Every dimension, all settled, so a test can make exactly one row
/// defective and see only that problem reported.
List<String> _completeRows() => [
  for (final dimension in _dimensions)
    '| $dimension | pass | host | observed | |',
];

/// A realistic introduction: a title, prose with code spans, and a
/// two-column legend table, as the checked-in matrix opens.
const _intro = [
  '# Strict clock evidence matrix (NTS-180)',
  '',
  'Machine-checked record of what has been observed for the strict',
  'clock (`lib/src/api/strict_clock.dart`) on each platform.',
  '',
  '| Status | Meaning |',
  '|---|---|',
  '| `pass` | Observed, on the stated platform. Requires `evidence`. |',
  '',
];

/// The five platform sections, each complete, android's rows replaced by
/// [androidRows] when given.
List<String> _allPlatforms({
  List<String>? androidRows,
  List<String>? androidLines,
}) => [
  for (final p in ['android', 'ios', 'macos', 'linux', 'windows'])
    if (p == 'android' && androidLines != null) ...[
      '## android',
      ...androidLines,
    ] else
      ..._table(
        p,
        p == 'android' && androidRows != null ? androidRows : _completeRows(),
      ),
];

/// Diagnostics from reading [lines], the parser's alone.
List<String> _parseProblems(List<String> lines) {
  final problems = <String>[];
  parseEvidenceRows(lines, problems);
  return problems;
}

/// Parser and coverage diagnostics together, as the command reports.
List<String> _problemsFor(List<String> lines) {
  final problems = <String>[];
  checkEvidenceCoverage(parseEvidenceRows(lines, problems), problems);
  return problems;
}

void main() {
  group('parseEvidenceRows', () {
    test('reads a data row and skips the header and separator', () {
      final problems = <String>[];
      final rows = parseEvidenceRows(_table('android', [_validRow]), problems);

      expect(problems, isEmpty);
      expect(rows, hasLength(1));
      expect(rows.single.platform, 'android');
      expect(rows.single.dimension, 'source-contract');
      expect(rows.single.status, 'pass');
      expect(rows.single.method, 'source review');
      expect(rows.single.evidence, 'seen in boottime.rs');
      expect(rows.single.nextAction, isEmpty);
    });

    test('ignores tables before the first platform heading', () {
      final problems = <String>[];
      final rows = parseEvidenceRows([
        '| Status | Meaning |',
        '|---|---|',
        '| pass | Observed. |',
      ], problems);

      expect(problems, isEmpty);
      expect(rows, isEmpty);
    });

    test('rejects a row with the wrong column count', () {
      final problems = <String>[];
      final rows = parseEvidenceRows(
        _table('android', ['| source-contract | pass | ci |']),
        problems,
      );

      expect(rows, isEmpty);
      expect(problems, hasLength(1));
      expect(problems.single, contains('expected 5 columns'));
    });

    test('rejects an unknown status', () {
      final problems = <String>[];
      final rows = parseEvidenceRows(
        _table('android', ['| source-contract | probably | ci | x | |']),
        problems,
      );

      expect(rows, isEmpty);
      expect(problems.single, contains('has status "probably"'));
    });
  });

  group('checkEvidenceCoverage', () {
    /// Every dimension for [platform], all settled, so a test can make
    /// exactly one row defective and see only that problem reported.
    List<String> completeRows() => [
      for (final dimension in [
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
      ])
        '| $dimension | pass | host | observed | |',
    ];

    List<String> allPlatforms({List<String>? androidRows}) => [
      ...['android', 'ios', 'macos', 'linux', 'windows'].expand(
        (p) => _table(
          p,
          p == 'android' && androidRows != null ? androidRows : completeRows(),
        ),
      ),
    ];

    List<String> problemsFor(List<String> lines) {
      final problems = <String>[];
      checkEvidenceCoverage(parseEvidenceRows(lines, problems), problems);
      return problems;
    }

    test('accepts a complete matrix', () {
      expect(problemsFor(allPlatforms()), isEmpty);
    });

    test('reports a missing platform section', () {
      final problems = problemsFor(_table('android', completeRows()));
      expect(problems, contains(contains('no "## ios" section')));
    });

    test('reports a missing dimension', () {
      final rows = completeRows()..removeWhere((r) => r.contains('| reboot '));
      final problems = problemsFor(allPlatforms(androidRows: rows));
      expect(problems, [contains('android is missing dimension "reboot"')]);
    });

    test('reports a duplicated dimension', () {
      final rows = completeRows()..add('| reboot | pass | host | again | |');
      final problems = problemsFor(allPlatforms(androidRows: rows));
      expect(problems, [contains('records "reboot" 2 times')]);
    });

    test('reports an unknown dimension', () {
      final rows = completeRows()..add('| vibes | pass | host | good | |');
      final problems = problemsFor(allPlatforms(androidRows: rows));
      expect(problems, [contains('unknown dimension "vibes"')]);
    });

    test('reports an unknown platform section', () {
      final problems = problemsFor([
        ...allPlatforms(),
        ..._table('solaris', completeRows()),
      ]);
      expect(problems, [contains('unknown platform section "## solaris"')]);
    });

    test('reports a row with no method', () {
      final rows = completeRows()
        ..[0] = '| source-contract | pass |  | observed | |';
      final problems = problemsFor(allPlatforms(androidRows: rows));
      expect(problems, [contains('records no method')]);
    });

    test('reports a pass with no evidence', () {
      final rows = completeRows()
        ..[0] = '| source-contract | pass | host | | |';
      final problems = problemsFor(allPlatforms(androidRows: rows));
      expect(problems, [contains('is "pass" but records no evidence')]);
    });

    test('reports an n/a with no evidence', () {
      final rows = completeRows()..[0] = '| source-contract | n/a | — | | |';
      final problems = problemsFor(allPlatforms(androidRows: rows));
      expect(problems, [contains('is "n/a" but records no evidence')]);
    });

    test('reports an outstanding row with no next action', () {
      for (final status in ['pending', 'blocked', 'fail']) {
        final rows = completeRows()
          ..[0] = '| source-contract | $status | host | | |';
        final problems = problemsFor(allPlatforms(androidRows: rows));
        expect(problems, [contains('is "$status" but records no next action')]);
      }
    });

    test('accepts an outstanding row that carries a next action', () {
      final rows = completeRows()
        ..[0] = '| source-contract | pending | host | | read the source |';
      expect(problemsFor(allPlatforms(androidRows: rows)), isEmpty);
    });
  });

  group('gatingRows', () {
    EvidenceRow row(String platform, String status) => EvidenceRow(
      platform: platform,
      dimension: 'reboot',
      status: status,
      method: 'device',
      evidence: '',
      nextAction: 'reboot',
      line: 1,
    );

    test('gates on outstanding android and ios rows', () {
      final rows = [
        for (final platform in ['android', 'ios'])
          for (final status in ['pending', 'blocked', 'fail'])
            row(platform, status),
      ];
      expect(gatingRows(rows), rows);
    });

    test('does not gate on settled android and ios rows', () {
      final rows = [
        for (final platform in ['android', 'ios'])
          for (final status in ['pass', 'n/a']) row(platform, status),
      ];
      expect(gatingRows(rows), isEmpty);
    });

    test('does not gate on outstanding macos, linux or windows rows', () {
      final rows = [
        for (final platform in ['macos', 'linux', 'windows'])
          for (final status in ['pending', 'blocked', 'fail'])
            row(platform, status),
      ];
      expect(gatingRows(rows), isEmpty);
    });
  });

  group('accepted format', () {
    test('reads a realistic introduction and five complete sections', () {
      expect(_problemsFor([..._intro, ..._allPlatforms()]), isEmpty);
    });

    test('a title, prose, code spans and legend tables are all plain', () {
      final lines = [
        '# Title with (parentheses), a colon: and an apostrophe\'s',
        '',
        'Prose over two lines, with `code`, an arrow → and a dash —',
        'and a number 391 passed / 0 failed; also 2026-09-29.',
        '',
        '| One | Two | Three |',
        '|---|---|---|',
        '| `a` | b: c | 1.5 + 2 |',
        '',
        '| Second | Table |',
        '|----|----|',
        '| x | y |',
        '',
        ..._allPlatforms(),
      ];
      expect(_problemsFor(lines), isEmpty);
    });

    test('every unsupported character is literal inside a code span', () {
      const evidence = [
        '`<!--`',
        '`-->`',
        '`<div>` and `</div>`',
        '`[text](https://example.test "t")`',
        '`snake_case *star* ~tilde~`',
        r'`a \* b`',
        '`&amp;`',
        '``a ` b``',
        '```` ``` ````',
        'seen `<` then `>` then plain',
      ];
      for (final cell in evidence) {
        final problems = <String>[];
        final rows = parseEvidenceRows(
          _table('android', ['| source-contract | pass | host | $cell | |']),
          problems,
        );
        expect(problems, isEmpty, reason: cell);
        expect(rows.single.evidence, cell, reason: cell);
      }
    });

    test('trailing spaces and spaces-only lines are blank', () {
      final lines = [
        ..._intro,
        '   ',
        for (final line in _allPlatforms()) '$line  ',
      ];
      expect(_problemsFor(lines), isEmpty);
    });

    test('plain probe output pastes into a cell', () {
      // The formats of `native_lifecycle_probe_test.dart` and
      // `clock_probe_main.dart`, with the descriptor's own toString.
      const lines = [
        'macos Version 27.0 (Build 26A428) :: backend=appleContinuous '
            'micros=45383586503 generation=1',
        'macos Version 27.0 (Build 26A428) :: elapsed over a 250ms delay = '
            '250412us',
        'two contexts in one process agree on ClockSourceDescriptor('
            'backend: appleContinuous, semanticsVersion: 1, '
            'conversionVersion: 1)',
        '2026-09-24T17:29:00.123Z resolved provenance=native '
            'descriptor=ClockSourceDescriptor(backend: linuxBoottime, '
            'semanticsVersion: 1) generation=1',
        'dispose() invalidated a live context with bridgeReset',
      ];
      for (final line in lines) {
        final problems = <String>[];
        final rows = parseEvidenceRows(
          _table('macos', ['| native-runtime-read | pass | host | $line | |']),
          problems,
        );
        expect(problems, isEmpty, reason: line);
        expect(rows.single.evidence, line);
      }
    });

    test('Linux host strings and probe arrows need backticks', () {
      List<String> matrix(String evidence) => _table('linux', [
        '| native-runtime-read | pass | host | $evidence | |',
      ]);

      for (final line in [
        'linux 6.8.0~generic x86_64 :: backend=linuxBoottime',
        'ntsClockInvalidate -> 2',
      ]) {
        expect(_parseProblems(matrix(line)), [contains('in column 4')]);
        final problems = <String>[];
        final rows = parseEvidenceRows(matrix('`$line`'), problems);
        expect(problems, isEmpty, reason: line);
        expect(rows.single.evidence, '`$line`');
      }
    });
  });

  group('rejected syntax', () {
    // One sample per construct. Each sits on line 3 of a file that is
    // otherwise valid, and must produce exactly one diagnostic, on that
    // line and from the reader alone.
    const samples = <String, String>{
      'inline comment': 'text <!-- c --> text',
      'comment opener': '<!-- hidden',
      'comment closer': '-->',
      'html block': '<div>',
      'raw html block': '<pre>',
      'script block': '<script>',
      'inline tag': 'text <span title="x">y</span>',
      'autolink': '<https://example.test>',
      'lone tag': '<custom-tag>',
      'backtick fence': '```',
      'backtick fence with info': '```md',
      'tilde fence': '~~~',
      'indented code': '    code',
      'one-space indent': ' text',
      'tab indent': '\tcode',
      'tab in text': 'a\tb',
      'bullet': '- item',
      'plus bullet': '+ item',
      'star bullet': '* item',
      'ordered item': '1. item',
      'ordered item paren': '10) item',
      'block quote': '> quote',
      'thematic break': '---',
      'spaced thematic break': '- - -',
      'star rule': '***',
      'underscore rule': '___',
      'setext underline': '===',
      'link': '[text](https://example.test)',
      'reference link': 'see [text][ref]',
      'image': '![alt](image.png)',
      'bold': '**bold**',
      'emphasis': 'a *b* c',
      'underscore emphasis': 'a _b_ c',
      'snake case': 'a_b',
      'strikethrough': '~~gone~~',
      'backslash escape': r'a \* b',
      'entity': 'a &amp; b',
      'numeric entity': 'a &#60; b',
      'literal dollar outside backticks': r'cost $5',
      'pipe in prose': 'a | b',
      'sub heading': '### Sub',
      'hashtag': '#tag',
      'empty heading': '## ',
      'unspaced heading': '##android',
      'unclosed code span': 'a `b c',
      'mismatched code span': 'a ``b` c',
      'no-break space': 'a\u00a0b',
      'zero-width space': 'a\u200bb',
      'em space': 'a\u2003b',
      'bell character': 'a\u0007b',
      'byte order mark': '\ufeffa',
      'soft hyphen': 'a\u00adb',
      'arabic letter mark': 'a\u061cb',
      'word joiner': 'a\u2060b',
      'hangul filler': 'a\u3164b',
      'braille blank': 'a\u2800b',
      'combining grapheme joiner': 'a\u034fb',
      'variation selector': 'a\ufe0fb',
      'tag character': 'a\u{e0041}b',
      'accented letter': 'caf\u00e9',
      'cjk text': '\u65e5\u672c',
    };

    for (final MapEntry(:key, :value) in samples.entries) {
      test('$key is rejected on its own line', () {
        final problems = _parseProblems([
          '# Title',
          '',
          value,
          '',
          ..._allPlatforms(),
        ]);
        expect(problems, hasLength(1), reason: '$problems');
        expect(
          problems.single,
          startsWith('tool/clock_evidence/evidence_matrix.md:3: '),
        );
      });
    }

    test('a title is plain text and only before the first section', () {
      expect(_parseProblems(['# A <b>title</b>']), [
        contains('evidence_matrix.md:1: in the title'),
      ]);
      expect(_parseProblems([..._allPlatforms(), '# Late title']), [
        contains('only allowed before the first platform section'),
      ]);
    });

    test('an unknown or differently cased section heading is rejected', () {
      for (final name in ['solaris', 'Android', 'android notes', 'ANDROID']) {
        final problems = _problemsFor([
          ..._allPlatforms(),
          ..._table(name, _completeRows()),
        ]);
        expect(problems, [
          contains('unknown platform section "## $name"'),
        ], reason: name);
      }
    });

    test('rejected markup in a section line cannot settle a dimension', () {
      // What a renderer would hide, wrapped around real rows, is rejected
      // on its marker lines, so the matrix as a whole fails.
      for (final (open, close) in [
        ('```md', '```'),
        ('~~~', '~~~'),
        ('<!--', '-->'),
        ('<pre>', '</pre>'),
        ('<div>', '</div>'),
      ]) {
        final problems = _problemsFor(
          _allPlatforms(
            androidLines: [
              '',
              open,
              '',
              _header,
              _delimiter,
              ..._completeRows(),
              '',
              close,
            ],
          ),
        );
        expect(problems, hasLength(2), reason: '$open: $problems');
        expect(problems.first, contains('evidence_matrix.md:3: '));
        expect(problems.last, contains('evidence_matrix.md:23: '));
      }
      // Indented rows are rejected too, not trimmed back into rows.
      for (final indent in ['    ', '\t', ' ', '  \t']) {
        final rows = _completeRows()..[0] = '$indent${_completeRows().first}';
        final problems = _problemsFor(_allPlatforms(androidRows: rows));
        expect(problems, contains(contains(':5: ')), reason: '"$indent"');
        expect(
          problems,
          contains(contains('missing dimension "source-contract"')),
          reason: '"$indent"',
        );
      }
    });
  });

  group('invisible and look-alike characters', () {
    // The accepted set is closed: printable ASCII and a short list of
    // symbols that draw a glyph. Unicode has no category that separates
    // visible from invisible, so these are caught by what they are not.
    const invisible = [
      '\u00ad', // soft hyphen
      '\u061c', // arabic letter mark
      '\u200b', // zero-width space
      '\u200e', // left-to-right mark
      '\u2060', // word joiner
      '\u2800', // braille blank
      '\u3164', // hangul filler
      '\ufeff', // byte order mark
      '\u00a0', // no-break space
      '\u2003', // em space
      '\u034f', // combining grapheme joiner
      '\ufe0f', // variation selector
      '\u{e0020}', // tag space
      '\t',
    ];

    test('a required cell holding only one is rejected, code span or not', () {
      for (final character in invisible) {
        final code = character.runes.first.toRadixString(16);
        for (final cell in [character, '`$character`', ' $character ']) {
          for (final (row, name) in [
            ('| source-contract | pass | host | $cell | |', 'evidence'),
            ('| source-contract | pass | $cell | seen | |', 'method'),
            ('| source-contract | pending | host | | $cell |', 'next action'),
          ]) {
            final problems = _problemsFor(
              _allPlatforms(androidRows: [row, ..._completeRows().skip(1)]),
            );
            expect(
              problems,
              contains(contains('evidence_matrix.md:5: unsupported character')),
              reason: 'U+$code as $name',
            );
            expect(
              problems,
              contains(contains('missing dimension "source-contract"')),
              reason: 'the rejected row must not settle its dimension',
            );
          }
        }
      }
    });

    test('the accepted symbols read as content', () {
      for (final symbol
          in '\u00b5\u00b0\u00b1\u00d7\u00b7\u2013\u2014\u2212'
                  '\u2026\u2018\u2019\u201c\u201d\u2190\u2192\u2248\u2264\u2265'
              .split('')) {
        final rows = _completeRows()
          ..[0] = '| source-contract | pass | host | $symbol | |';
        expect(_problemsFor(_allPlatforms(androidRows: rows)), isEmpty);
        final span = _completeRows()
          ..[0] = '| source-contract | pass | host | `$symbol` | |';
        expect(_problemsFor(_allPlatforms(androidRows: span)), isEmpty);
      }
    });

    test('the diagnostic lists what is accepted', () {
      final problems = _parseProblems(['# Caf\u00e9']);
      expect(problems.single, contains('U+00E9'));
      expect(problems.single, contains('printable ASCII and'));
      expect(problems.single, contains('\u2192'));
    });
  });

  group('sections that end without a table', () {
    test('a heading appended after a complete matrix is reported', () {
      final lines = [..._allPlatforms(), '', '## android'];
      final problems = _problemsFor(lines);
      expect(problems, [
        contains('evidence_matrix.md:${lines.length}: a second "## android"'),
        contains('evidence_matrix.md:${lines.length}: the "## android" '),
      ]);
    });

    test('a heading with nothing, blanks or another heading after it', () {
      for (final after in [
        <String>[],
        [''],
        ['', '## ios'],
        ['## ios'],
      ]) {
        final problems = _parseProblems(['## android', ...after]);
        expect(problems, hasLength(after.contains('## ios') ? 2 : 1));
        expect(
          problems.first,
          contains('evidence_matrix.md:1: the "## android" section has no'),
          reason: '$after',
        );
      }
    });

    test('a section holding only prose is reported twice, on both', () {
      final problems = _parseProblems(['## android', '', 'Notes.', '']);
      expect(problems, [
        contains('evidence_matrix.md:3: a platform section holds only'),
        contains('evidence_matrix.md:1: the "## android" section has no'),
      ]);
    });

    test('sections with their table, and unknown ones, are not reported', () {
      expect(_parseProblems(_allPlatforms()), isEmpty);
      // An unknown heading is reported once, not also for its table.
      expect(_parseProblems(['## solaris']), [
        contains('unknown platform section "## solaris"'),
      ]);
    });

    test('the missing table also fails the command', () async {
      final dir = Directory.systemTemp.createTempSync('evidence-matrix-');
      addTearDown(() => dir.deleteSync(recursive: true));
      Directory('${dir.path}/tool/clock_evidence').createSync(recursive: true);
      File('${dir.path}/tool/clock_evidence/evidence_matrix.md')
          .writeAsStringSync(
            '${[..._allPlatforms(), '', '## android'].join('\n')}\n',
          );
      final script = File('tool/clock_evidence/check_evidence_matrix.dart')
          .absolute
          .path;
      for (final args in [
        <String>[],
        ['--require-complete'],
      ]) {
        final result = await Process.run('dart', [
          'run',
          script,
          ...args,
        ], workingDirectory: dir.path);
        expect(result.exitCode, 1, reason: '$args');
        expect(
          result.stderr,
          contains('the "## android" section has no table'),
        );
      }
    });
  });

  group('one section per platform', () {
    // Enforced on the heading, so it holds whatever the sections contain:
    // a split table whose halves share no dimension passes the check for
    // a dimension recorded twice, and must still be rejected.
    int line(List<String> lines, String text, {int occurrence = 1}) {
      var seen = 0;
      for (final (i, l) in lines.indexed) {
        if (l == text && ++seen == occurrence) return i + 1;
      }
      throw StateError('"$text" x$occurrence not found');
    }

    /// The android section split after [firstHalf] rows by a second
    /// heading, header and delimiter row. The halves share no dimension.
    List<String> splitAndroid(int firstHalf) {
      final rows = _completeRows();
      return _allPlatforms(
        androidLines: [
          '',
          _header,
          _delimiter,
          ...rows.take(firstHalf),
          '',
          '## android',
          '',
          _header,
          _delimiter,
          ...rows.skip(firstHalf),
        ],
      );
    }

    test('a split table with non-empty halves is rejected on the heading', () {
      for (final firstHalf in [1, 7, 14]) {
        final lines = splitAndroid(firstHalf);
        final rows = parseEvidenceRows(lines, <String>[]);
        expect(rows, hasLength(75), reason: 'all 75 dimensions stay unique');
        final problems = _problemsFor(lines);
        expect(problems, hasLength(1), reason: '$firstHalf: $problems');
        expect(
          problems.single,
          contains(
            'evidence_matrix.md:${line(lines, '## android', occurrence: 2)}: '
            'a second "## android" section (the first is on line 1)',
          ),
        );
      }
    });

    test('an empty first half before a second heading is rejected', () {
      final lines = splitAndroid(0);
      expect(_problemsFor(lines), [contains('a second "## android" section')]);
    });

    test('a second heading right after the delimiter row is rejected', () {
      final rows = _completeRows();
      final lines = _allPlatforms(
        androidLines: ['', _header, _delimiter, '## android', ...rows],
      );
      final problems = _problemsFor(lines);
      expect(
        problems,
        contains(contains('evidence_matrix.md:5: a second "## android"')),
      );
    });

    test('an empty heading appended after a complete matrix is rejected', () {
      for (final platform in ['android', 'ios', 'windows']) {
        final lines = [..._allPlatforms(), '', '## $platform'];
        final problems = _problemsFor(lines);
        expect(problems, [
          contains('a second "## $platform" section'),
          contains('the "## $platform" section has no table'),
        ], reason: platform);
      }
    });

    test('a repeated unknown heading is reported as unknown each time', () {
      final problems = _parseProblems(['## solaris', '', '## solaris']);
      expect(problems, [
        contains('unknown platform section "## solaris"'),
        contains('unknown platform section "## solaris"'),
      ]);
    });

    test('every command mode fails on a split section', () async {
      final dir = Directory.systemTemp.createTempSync('evidence-matrix-');
      addTearDown(() => dir.deleteSync(recursive: true));
      Directory('${dir.path}/tool/clock_evidence').createSync(recursive: true);
      File('${dir.path}/tool/clock_evidence/evidence_matrix.md')
          .writeAsStringSync('${splitAndroid(7).join('\n')}\n');
      final script = File('tool/clock_evidence/check_evidence_matrix.dart')
          .absolute
          .path;
      for (final args in [
        <String>[],
        ['--require-complete'],
      ]) {
        final result = await Process.run('dart', [
          'run',
          script,
          ...args,
        ], workingDirectory: dir.path);
        expect(result.exitCode, 1, reason: '$args ${result.stdout}');
        expect(result.stderr, contains('a second "## android" section'));
      }
    });
  });

  group('tables that never get a delimiter row', () {
    // A header-only table is outside the format, whichever way it ends.
    const header = '| Status | Meaning |';

    test('are reported on the header line when a blank line ends them', () {
      final problems = _problemsFor([
        '# Title',
        '',
        header,
        '',
        ..._allPlatforms(),
      ]);
      expect(problems, [
        contains('evidence_matrix.md:3: a table header must be followed by'),
      ]);
    });

    test('are reported when a heading, a rejected line or text ends them', () {
      for (final (ending, expected) in [
        ('## android', 'evidence_matrix.md:1: a table header must be'),
        ('<!-- c', 'evidence_matrix.md:1: a table header must be'),
        ('Prose.', 'evidence_matrix.md:1: a table header must be'),
        ('# Title', 'evidence_matrix.md:1: a table header must be'),
      ]) {
        final problems = _parseProblems([header, ending]);
        expect(problems, contains(contains(expected)), reason: ending);
      }
    });

    test('are reported at the end of the file', () {
      expect(_parseProblems(['# Title', '', header]), [
        contains('evidence_matrix.md:3: a table header must be followed by'),
      ]);
      expect(_parseProblems(['## android', '', _header]), [
        contains('evidence_matrix.md:3: a table header must be followed by'),
      ]);
    });

    test('a platform table without its delimiter is reported, not dropped', () {
      final others = _allPlatforms().skipWhile((line) => line != '## ios');
      final problems = _problemsFor(['## android', '', _header, '', ...others]);
      expect(problems, [
        contains('evidence_matrix.md:3: a table header must be followed by'),
        contains('no "## android" section'),
      ]);
    });

    test('a table with a delimiter and no rows is complete', () {
      expect(_parseProblems(['# Title', '', header, '|---|---|']), isEmpty);
    });

    test('a table whose delimiter was rejected is reported once', () {
      final problems = _parseProblems(['# Title', '', header, '|--|--|']);
      expect(problems, hasLength(1));
      expect(problems.single, contains(':4: the line under the table'));
    });
  });

  group('the introduction cannot hide a section', () {
    // Every line is read on its own, so whatever opens in the
    // introduction (a comment, a fence, an HTML block, a quote) closes
    // nowhere and changes nothing after it. Each attempt is one
    // diagnostic on its own line, and all five sections still read.
    const attempts = <List<String>>[
      ['<!--'],
      ['<!-- start of a long comment'],
      ['<!--', 'still hidden?', '-->'],
      ['```'],
      ['```md', 'inside?'],
      ['~~~'],
      ['<pre>'],
      ['<script>'],
      ['<div>'],
      ['<style>', '.x { }', '</style>'],
      ['<![CDATA['],
      ['<?php'],
      ['<!DOCTYPE html>'],
      ['> quote'],
      ['- list item'],
      ['1. ordered'],
      ['    indented code'],
      ['Text <span title="a', 'b <!--">c</span>'],
      ['[ref]: https://example.test "<!--"'],
      ['[x](u "<!--")'],
      ['Notes <!-- unclosed'],
    ];

    for (final attempt in attempts) {
      test('${attempt.first} (${attempt.length} line(s))', () {
        final lines = [
          '# Title',
          '',
          ...attempt,
          '',
          ..._intro,
          ..._allPlatforms(),
        ];
        final problems = _problemsFor(lines);
        // Rejected lines are exactly those holding unsupported syntax;
        // every platform is present and complete, so nothing else is
        // reported: no missing section, no missing dimension.
        expect(problems, isNotEmpty);
        expect(
          problems,
          everyElement(matches(RegExp(r'evidence_matrix\.md:[3-9]: '))),
        );
        for (final platform in ['android', 'ios', 'macos', 'linux']) {
          expect(
            problems,
            isNot(contains(contains('no "## $platform" section'))),
          );
        }
        expect(problems, isNot(contains(contains('missing dimension'))));
      });
    }

    test('a section after a rejected construct is still read', () {
      final rows = <EvidenceRow>[];
      final problems = <String>[];
      rows.addAll(
        parseEvidenceRows([
          '<!--',
          '```',
          '<pre>',
          ..._allPlatforms(),
        ], problems),
      );
      expect(problems, hasLength(3));
      expect(rows, hasLength(75));
    });
  });

  group('platform sections', () {
    List<String> section(List<String> body) => ['## android', ...body];

    test('hold their one table and blank lines only', () {
      final rows = <EvidenceRow>[];
      final problems = <String>[];
      rows.addAll(
        parseEvidenceRows(
          section([
            '',
            'Notes about android.',
            '',
            _header,
            _delimiter,
            _validRow,
          ]),
          problems,
        ),
      );
      expect(problems, [
        contains('evidence_matrix.md:3: a platform section holds only its'),
      ]);
      expect(rows, hasLength(1));
    });

    test('text right after the table is rejected', () {
      final problems = _parseProblems(
        section(['', _header, _delimiter, _validRow, 'Trailing note.']),
      );
      expect(problems, [
        contains('evidence_matrix.md:6: a table must be followed by a blank'),
      ]);
    });

    test('a second table is rejected and its rows are not read', () {
      final problems = <String>[];
      final rows = parseEvidenceRows(
        section([
          '',
          _header,
          _delimiter,
          _validRow,
          '',
          _header,
          _delimiter,
          '| compilation | pass | host | seen | |',
        ]),
        problems,
      );
      expect(problems, [
        contains('evidence_matrix.md:7: a platform section holds exactly one'),
      ]);
      expect(rows.map((r) => r.dimension), ['source-contract']);
    });

    test('a table must follow a blank line or a heading', () {
      expect(
        _parseProblems(['## android', _header, _delimiter, _validRow]),
        isEmpty,
      );
      expect(
        _parseProblems([
          '# Title',
          'Prose right above a table.',
          '| a | b |',
          '|---|---|',
          '| c | d |',
        ]),
        [contains('evidence_matrix.md:3: a table must follow a blank line')],
      );
    });

    test('the header must be exactly the five column names', () {
      for (final header in [
        '| status | dimension | method | evidence | next-action |',
        '| Dimension | status | method | evidence | next-action |',
        '| dimension | status | method | evidence |',
        '| dimension | status | method | evidence | next-action | extra |',
        '| dimension | status | method | evidence | next action |',
      ]) {
        final problems = <String>[];
        final rows = parseEvidenceRows(
          section(['', header, _delimiter, _validRow]),
          problems,
        );
        expect(problems, hasLength(1), reason: header);
        expect(problems.single, contains(':3: the table header must be'));
        expect(rows, isEmpty, reason: 'rows of a rejected table are dropped');
      }
    });

    test('the delimiter row must be dashes in five cells', () {
      for (final delimiter in [
        '|--|--|--|--|--|',
        '|:---|---|---|---|---|',
        '|---|---|---|---|',
        '|---|---|---|---|---|---|',
        '| a | b | c | d | e |',
        _validRow,
      ]) {
        final problems = <String>[];
        final rows = parseEvidenceRows(
          section(['', _header, delimiter, _validRow]),
          problems,
        );
        expect(problems, hasLength(1), reason: delimiter);
        expect(problems.single, contains(':4: the line under the table'));
        expect(rows, isEmpty, reason: delimiter);
      }
    });

    test('rows start and end with a pipe and have exactly five cells', () {
      for (final row in [
        'source-contract | pass | host | seen | |',
        '| source-contract | pass | host | seen | ',
        '| source-contract | pass | host | seen |',
        '| source-contract | pass | host | seen | | extra |',
        '||',
      ]) {
        final problems = _parseProblems(
          section(['', _header, _delimiter, row]),
        );
        expect(problems, hasLength(1), reason: row);
        expect(problems.single, startsWith('tool/clock_evidence/'));
      }
    });

    test('unsupported text in a cell drops the row and is reported', () {
      for (final (cell, why) in [
        ('| source-contract | pass | <b>host</b> | seen | |', 'in column 3'),
        ('| source-contract | pass | host | [a](b) | |', 'in column 4'),
        ('| source-contract | pass | host | seen | a_b |', 'in column 5'),
        ('| source-contract | pass | host | `unclosed | |', 'in column 4'),
        ('| source-contract | pass | host | `a | b` | |', 'expected 5 columns'),
        (r'| source-contract | pass | host | a \| b | |', 'a pipe always'),
        (r'| source-contract | pass | host | `a\|b` | |', 'a pipe always'),
        ('| source-contract | pass | host | a &amp; b | |', 'in column 4'),
      ]) {
        final problems = <String>[];
        final rows = parseEvidenceRows(
          section(['', _header, _delimiter, cell]),
          problems,
        );
        expect(rows, isEmpty, reason: cell);
        expect(problems, hasLength(1), reason: '$cell: $problems');
        expect(problems.single, contains(':5: '), reason: cell);
        expect(problems.single, contains(why), reason: cell);
      }
    });

    test('empty math cannot fill a required cell unless quoted literally', () {
      for (final (row, column) in [
        (r'| source-contract | pass | ${}$ | observed | |', 3),
        (r'| source-contract | pass | host | ${}$ | |', 4),
        (r'| source-contract | pending | host | | ${}$ |', 5),
      ]) {
        final problems = <String>[];
        final rows = parseEvidenceRows(_table('android', [row]), problems);
        expect(rows, isEmpty, reason: row);
        expect(problems.single, contains(':5: in column $column'));
        expect(problems.single, contains(r'"$" is not supported'));

        final literal = row.replaceFirst(r'${}$', r'`${}$`');
        final complete = _completeRows()..[0] = literal;
        expect(_problemsFor(_allPlatforms(androidRows: complete)), isEmpty);
      }
    });

    test('a cell that shows nothing records nothing', () {
      for (final cell in ['` `', '`  `', '`` ``', ' ']) {
        final rows = _completeRows()
          ..[0] = '| source-contract | pass | host | $cell | |';
        expect(_problemsFor(_allPlatforms(androidRows: rows)), [
          contains('is "pass" but records no evidence'),
        ], reason: '"$cell"');
      }
      final method = _completeRows()
        ..[0] = '| source-contract | pass | ` ` | seen | |';
      expect(_problemsFor(_allPlatforms(androidRows: method)), [
        contains('records no method'),
      ]);
      final action = _completeRows()
        ..[0] = '| source-contract | pending | host | | ` ` |';
      expect(_problemsFor(_allPlatforms(androidRows: action)), [
        contains('is "pending" but records no next action'),
      ]);
      // Code with content is content.
      final code = _completeRows()
        ..[0] = '| source-contract | pass | host | `x` | |';
      expect(_problemsFor(_allPlatforms(androidRows: code)), isEmpty);
    });

    test('a repeated section is rejected and its rows still counted twice', () {
      // The heading is rejected on its own; the duplicate-dimension
      // diagnostics for the rows it repeats are kept as well.
      final problems = _problemsFor([
        ..._allPlatforms(),
        ..._table('ios', [])..addAll(_completeRows()),
      ]);
      expect(problems, hasLength(16));
      expect(problems.first, contains('a second "## ios" section'));
      expect(problems.skip(1), everyElement(contains('ios records')));
    });
  });

  group('command line', () {
    late Directory dir;

    setUp(() {
      dir = Directory.systemTemp.createTempSync('evidence-matrix-');
      addTearDown(() => dir.deleteSync(recursive: true));
      Directory('${dir.path}/tool/clock_evidence').createSync(recursive: true);
    });

    Future<ProcessResult> runBytes(List<int> bytes, List<String> args) {
      File('${dir.path}/tool/clock_evidence/evidence_matrix.md')
          .writeAsBytesSync(bytes);
      final script = File('tool/clock_evidence/check_evidence_matrix.dart')
          .absolute
          .path;
      return Process.run('dart', [
        'run',
        script,
        ...args,
      ], workingDirectory: dir.path);
    }

    Future<ProcessResult> run(
      List<String> lines, [
      List<String> args = const [],
    ]) => runBytes(utf8.encode('${lines.join('\n')}\n'), args);

    List<String> outstanding() => _allPlatforms(
      androidRows: [
        ..._completeRows().take(14),
        '| uptime-after-boot | pending | device | | Launch after boot. |',
      ],
    );

    test(
      'a complete matrix passes with and without --require-complete',
      () async {
        for (final args in [
          <String>[],
          ['--require-complete'],
        ]) {
          final result = await run([..._intro, ..._allPlatforms()], args);
          expect(result.exitCode, 0, reason: '$args ${result.stderr}');
          expect(result.stdout, contains('75 rows'));
        }
      },
    );

    test('an outstanding android row fails only --require-complete', () async {
      final lines = [..._intro, ...outstanding()];
      final plain = await run(lines);
      expect(plain.exitCode, 0, reason: '${plain.stderr}');
      expect(plain.stdout, contains('android/uptime-after-boot [pending]'));
      final gated = await run(lines, ['--require-complete']);
      expect(gated.exitCode, 1);
      expect(gated.stderr, contains('1 android/ios row(s) still outstanding'));
    });

    test('malformed UTF-8 in a code span fails on its own line', () async {
      final bytes = [
        ...utf8.encode('# Title\r\n\r\n`'),
        0xff,
        ...utf8.encode('`\r\n\r\n${_allPlatforms().join('\r\n')}\r\n'),
      ];
      for (final args in [
        <String>[],
        ['--require-complete'],
      ]) {
        final result = await runBytes(bytes, args);
        expect(result.exitCode, 1, reason: '$args ${result.stderr}');
        expect(
          result.stderr,
          contains('tool/clock_evidence/evidence_matrix.md:3: '),
        );
        expect(result.stderr, contains('malformed UTF-8'));
        expect(result.stdout, isEmpty);
      }
    });

    test('rejected syntax fails with a line number in both modes', () async {
      final lines = ['# Title', '', '<!-- hidden', '', ..._allPlatforms()];
      for (final args in [
        <String>[],
        ['--require-complete'],
      ]) {
        final result = await run(lines, args);
        expect(result.exitCode, 1, reason: '$args');
        expect(
          result.stderr,
          contains('tool/clock_evidence/evidence_matrix.md:3: '),
        );
        expect(result.stdout, isNot(contains('rows')));
      }
    });
  });
}
