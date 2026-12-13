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
// `@TestOn('vm')` matches the tool itself, which uses `dart:io`.
@TestOn('vm')
library;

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

    const header = '| dimension | status | method | evidence | next-action |';
    const delimiter = '|---|---|---|---|---|';

    /// Rows only count inside a table, so a run of pipe-prefixed lines
    /// that resumes after prose, a blank line or a hidden block gets its
    /// own header and delimiter row, as a document would need.
    List<String> tableize(List<String> lines) {
      final out = <String>[];
      var i = 0;
      while (i < lines.length) {
        if (!lines[i].startsWith('|')) {
          out.add(lines[i++]);
          continue;
        }
        var end = i;
        while (end < lines.length && lines[end].startsWith('|')) {
          end++;
        }
        final run = lines.sublist(i, end);
        final hasDelimiter = run.skip(1).any((l) => l.startsWith('|--'));
        if (!hasDelimiter) out.addAll([header, delimiter]);
        out.addAll(run);
        i = end;
      }
      return out;
    }

    /// The five platform sections. [androidRows] go after a header and
    /// delimiter row (see [tableize]); [androidLines] replace the android
    /// section's lines verbatim.
    List<String> allPlatforms({
      List<String>? androidRows,
      List<String>? androidLines,
    }) => [
      ...['android', 'ios', 'macos', 'linux', 'windows'].expand(
        (p) => p == 'android' && androidLines != null
            ? ['## android', ...androidLines]
            : _table(
                p,
                p == 'android' && androidRows != null
                    ? tableize(androidRows)
                    : completeRows(),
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

    test('fenced and commented rows cannot settle a dimension', () {
      for (final (open, close) in [
        ('```md', '```'),
        ('  ~~~~', '  ~~~~~'),
        ('<!--', '-->'),
      ]) {
        final rows = completeRows()
          ..insert(0, open)
          ..insert(2, close);
        expect(problemsFor(allPlatforms(androidRows: rows)), [
          contains('missing dimension "source-contract"'),
        ]);
      }
    });

    test('ignores entire hidden tables without losing visible ones', () {
      expect(
        problemsFor([
          '````markdown',
          '```',
          '<!--',
          ..._table('android', completeRows()),
          '````',
          '<!-- hidden',
          '~~~',
          ..._table('ios', completeRows()),
          '-->',
          ...allPlatforms(),
        ]),
        isEmpty,
      );
    });

    test('indented code blocks cannot supply evidence rows', () {
      // The android table indented by four spaces, a tab, and mixed
      // leading whitespace: a code block after a blank line, whatever
      // sits between the heading and the table.
      for (final indent in ['    ', '\t', '  \t', ' \t ', '      ']) {
        for (final gap in [
          <String>[''],
          ['', 'Notes.', ''],
          <String>[],
        ]) {
          final table = [
            for (final line in _table('android', completeRows()).skip(1))
              line.isEmpty ? line : '$indent$line',
          ];
          final lines = [
            '## android',
            ...gap,
            ...table,
            ..._table('ios', completeRows()),
            ...[
              'macos',
              'linux',
              'windows',
            ].expand((p) => _table(p, completeRows())),
          ];
          // No row of the section survives, so the section itself is
          // reported missing.
          expect(problemsFor(lines), [
            contains('no "## android" section'),
          ], reason: '"$indent" after $gap');
        }
      }
    });

    test('an indented row is excluded, whatever precedes it', () {
      final row = completeRows().first;
      for (final preceding in [
        ['', '    $row'], // after a blank line
        ['text', '    $row'], // paragraph continuation
        ['| dimension | status | method | evidence | next-action |', '\t$row'],
        ['## notes', '    $row'], // right after a heading
        ['> quoted', '   \t$row'],
      ]) {
        final rows = completeRows()
          ..removeAt(0)
          ..addAll(preceding);
        expect(problemsFor(allPlatforms(androidRows: rows)), [
          contains('missing dimension "source-contract"'),
        ], reason: '$preceding');
      }
    });

    test('an indented heading does not start a platform section', () {
      for (final heading in ['    ## macos', '\t## solaris']) {
        final rows = completeRows();
        expect(
          problemsFor(
            allPlatforms(
              androidRows: [...rows.take(7), '', heading, '', ...rows.skip(7)],
            ),
          ),
          isEmpty,
          reason: heading,
        );
      }
    });

    test('code block markers are literal and do not hide what follows', () {
      final rows = completeRows();
      for (final code in [
        ['    <!-- not a comment', '    ```', '\t~~~'],
        ['    --> still code'],
        ['    ```md', '    | x | pass | y | z | |'],
      ]) {
        expect(
          problemsFor(
            allPlatforms(
              androidRows: [...rows.take(1), '', ...code, '', ...rows.skip(1)],
            ),
          ),
          isEmpty,
          reason: '$code',
        );
      }
    });

    test('a comment opened inside indented paragraph text still hides', () {
      // Indentation does not make this code: it continues the paragraph,
      // so the opener is a real comment and swallows the row below it.
      final rows = completeRows();
      final problems = problemsFor(
        allPlatforms(
          androidRows: [
            'Reviewed by hand',
            '    <!-- start',
            rows.first,
            '    end -->',
            ...rows.skip(1),
          ],
        ),
      );
      expect(problems, [contains('missing dimension "source-contract"')]);
    });

    test('a real comment line makes the next indented line code', () {
      final rows = completeRows();
      expect(
        problemsFor(
          allPlatforms(
            androidRows: [
              'Notes',
              '<!-- reviewed -->',
              '    <!-- literal in code',
              '',
              ...rows,
            ],
          ),
        ),
        isEmpty,
      );
    });

    test('comment markers in code spans and escapes are literal', () {
      final rows = completeRows();
      for (final prose in [
        'Marker `<!--` is quoted.',
        'Marker ``a <!-- b`` is quoted.',
        'Marker `` ` <!-- ` `` is quoted.',
        r'Marker \<!-- is escaped.',
        r'Marker \\\<!-- is escaped after a backslash.',
        r'Both `<!--` and \<!-- and `<!-- x` appear.',
        'Unrelated `a` then `b` spans.',
        'Marker `<!--` and a real <!-- comment --> after.',
      ]) {
        expect(
          problemsFor(allPlatforms(androidRows: [prose, '', ...rows])),
          isEmpty,
          reason: prose,
        );
      }
    });

    test('code-span and escape handling still lets real comments hide', () {
      final rows = completeRows();
      for (final opener in [
        r'\\<!-- real',
        r'\` <!-- real',
        'a ` <!-- real',
        '`a` <!-- real',
        '`` ` `` <!-- real',
        '`<!--` and <!-- real',
        '`a <!--` `b` <!-- real',
      ]) {
        expect(
          problemsFor(
            allPlatforms(
              androidRows: [opener, rows.first, '-->', ...rows.skip(1)],
            ),
          ),
          [contains('missing dimension "source-contract"')],
          reason: opener,
        );
      }
    });

    test('a code span in a cell keeps the comment marker as evidence', () {
      final problems = <String>[];
      final rows = parseEvidenceRows(
        _table('android', [
          r'| source-contract | pass | host | saw `<!--` and \<!-- | |',
        ]),
        problems,
      );
      expect(problems, isEmpty);
      expect(rows.single.evidence, r'saw `<!--` and \<!--');
    });

    test('a code span does not cross a table cell', () {
      // Markdown splits the row into cells first, so the backticks of the
      // method and next-action cells never pair up around the comment.
      final rows = completeRows()
        ..[0] = '| source-contract | pass | ` | <!-- hidden --> | ` |';
      expect(problemsFor(allPlatforms(androidRows: rows)), [
        contains('is "pass" but records no evidence'),
      ]);
      // A span that closes inside its own cell still hides nothing.
      final inCell = completeRows()
        ..[0] = '| source-contract | pass | `<!--` host | seen | `-->` |';
      expect(problemsFor(allPlatforms(androidRows: inCell)), isEmpty);
    });

    test('rows count only from the first column', () {
      final rows = completeRows();
      final table = _table('android', rows).skip(1).toList();
      for (final (name, wrap) in <(String, String Function(String))>[
        ('one space', (l) => l.isEmpty ? l : ' $l'),
        ('three spaces', (l) => l.isEmpty ? l : '   $l'),
        ('list item', (l) => l.isEmpty ? l : '  $l'),
        ('quote', (l) => l.isEmpty ? l : '> $l'),
        ('after a comment', (l) => l.isEmpty ? l : '<!-- x -->$l'),
      ]) {
        final lines = [
          ...[
            'ios',
            'macos',
            'linux',
            'windows',
          ].expand((p) => _table(p, completeRows())),
          '## android',
          if (name == 'list item') '- ~~~md',
          for (final line in table) wrap(line),
          if (name == 'list item') '  ~~~',
        ];
        expect(problemsFor(lines), [
          contains('no "## android" section'),
        ], reason: name);
      }
    });

    test('a code span in paragraph text can span lines', () {
      final rows = completeRows();
      for (final prose in [
        ['Prose opens `a', 'then holds <!-- a marker', 'and closes` here.'],
        ['Prose opens ``a', 'holds ` and <!-- here', 'closes`` now.'],
        ['One `a', 'b <!--', 'c` two.', 'More prose'],
        ['Mixed `a', '  see <!-- indented', 'closes` and `<!--` again.'],
        // Lines that only look like block starts continue the paragraph.
        ['Notes `a', 'x <!--', '-not-a-list', 'closes` now.'],
        ['Notes `a', '*emphasis* <!-- c', '_also_ here', 'closes` now.'],
        ['Notes `a', '<span>x <!-- c', 'closes` now.'],
        ['Notes `a', '1.5 <!-- c', '-5 more', '+x', 'closes` now.'],
      ]) {
        expect(
          problemsFor(allPlatforms(androidRows: [...prose, '', ...rows])),
          isEmpty,
          reason: '$prose',
        );
      }
    });

    test('a span that never closes in its paragraph is literal text', () {
      final rows = completeRows();
      // The only closing backtick is past a blank line, so the marker on
      // the second line is an inline comment that nothing in its paragraph
      // closes: it is text, and it ends with the paragraph.
      expect(
        problemsFor(
          allPlatforms(
            androidRows: [
              'Prose opens `a',
              'then <!-- a real comment',
              '',
              ...rows,
              '-->',
              'closes` later.',
            ],
          ),
        ),
        isEmpty,
      );
      // Closed within the paragraph, the same inline comment is real and
      // hides what it spans.
      expect(
        problemsFor(
          allPlatforms(
            androidRows: [
              'Prose opens `a',
              'then <!-- a real comment',
              rows.first,
              'ends --> here',
              ...rows.skip(1),
            ],
          ),
        ),
        [contains('missing dimension "source-contract"')],
      );
    });

    test('a span does not continue past a block boundary', () {
      // Each boundary ends the paragraph, so the backtick before it is
      // literal and the comment after it is real: it hides the matrix that
      // follows until the closing marker. A lookahead that crossed the
      // boundary would read the marker as code and accept the matrix.
      final rows = completeRows();
      for (final boundary in [
        '<!--',
        '   <!-- indented block comment',
        '---',
        '***',
        '___',
        '===',
        '> quote',
        '- item',
        '1. item',
        '# heading',
        '<div>',
      ]) {
        final comment = boundary.contains('<!--') ? <String>[] : ['x <!-- c'];
        final lines = [
          'Notes `a',
          boundary,
          ...comment,
          'closes` now.',
          ...rows,
          '-->',
          '', // ends an HTML block such as `<div>`
        ];
        expect(problemsFor(allPlatforms(androidRows: lines)), [
          contains('no "## android" section'),
        ], reason: boundary);
      }
    });

    test('text after a comment is not a row or a platform heading', () {
      final rows = completeRows();
      // The comment opens earlier and ends inside the row's own line.
      expect(
        problemsFor(
          allPlatforms(
            androidLines: [
              '',
              header,
              delimiter,
              ...rows.skip(1),
              '<!--',
              '| -->| source-contract | pass | host | observed | |',
            ],
          ),
        ),
        [contains('missing dimension "source-contract"')],
      );
      for (final line in [
        '<!-- note -->| source-contract | pass | host | observed | |',
        '  <!-- note --> | source-contract | pass | host | observed | |',
      ]) {
        expect(
          problemsFor(allPlatforms(androidRows: [line, ...rows.skip(1)])),
          [contains('missing dimension "source-contract"')],
          reason: line,
        );
      }
      // A comment inside the row, after the pipe, still leaves a row.
      expect(
        problemsFor(
          allPlatforms(
            androidRows: [
              '| source-contract | pass | host | observed | <!-- n --> |',
              ...rows.skip(1),
            ],
          ),
        ),
        isEmpty,
      );
      for (final heading in [
        '<!-- note -->## android',
        '<!-- note --> ## android',
        '<!--\n-->## android',
      ]) {
        final lines = [
          ...heading.split('\n'),
          ..._table('android', rows).skip(1),
          ...[
            'ios',
            'macos',
            'linux',
            'windows',
          ].expand((p) => _table(p, completeRows())),
        ];
        expect(problemsFor(lines), [
          contains('no "## android" section'),
        ], reason: heading);
      }
    });

    test('a comment cannot reach across a table cell', () {
      // Markdown splits the row at the pipe inside the comment first, so
      // stripping the comment would splice two cells into `pass`.
      final rows = completeRows();
      for (final row in [
        '| source-contract | pa<!-- hidden | -->ss | host | observed | |',
        '| source-contract | n/a | host | <!-- a | b --> |',
        // Never closes in its cell; the marker line below ends the comment.
        '| source-contract | pass | host | seen <!-- x | y |\n-->',
      ]) {
        expect(
          problemsFor(
            allPlatforms(androidRows: [...row.split('\n'), ...rows.skip(1)]),
          ),
          [
            contains('reaches past its table cell'),
            contains('missing dimension "source-contract"'),
          ],
          reason: row,
        );
      }
    });

    test('a row-shaped line inside a multi-line span is code', () {
      final rows = completeRows();
      // No header and delimiter row, so nothing starts a table here.
      expect(
        problemsFor(
          allPlatforms(
            androidLines: [
              '',
              'Opens `a span',
              rows.first,
              'and closes` here.',
              '',
              header,
              delimiter,
              ...rows.skip(1),
            ],
          ),
        ),
        [contains('missing dimension "source-contract"')],
      );
      // A table that starts after the paragraph ends the span, so the
      // backtick stays literal and every row is read.
      expect(
        problemsFor(
          allPlatforms(
            androidRows: [
              'Notes `a',
              '| dimension | status | method | evidence | next-action |',
              '|---|---|---|---|---|',
              ...rows,
            ],
          ),
        ),
        isEmpty,
      );
    });

    test('text after a closing code span is not a platform heading', () {
      final rows = completeRows();
      for (final closing in [
        'b` ## macos',
        'b`  ## macos',
        'b`<!-- c --> ## macos',
      ]) {
        expect(
          problemsFor(
            allPlatforms(
              androidRows: [
                ...rows.take(7),
                '',
                'Prose `a',
                closing,
                '',
                ...rows.skip(7),
              ],
            ),
          ),
          isEmpty,
          reason: closing,
        );
      }
    });

    test('a misjudged paragraph cannot flip fence tracking', () {
      // `-not-a-list` continues the paragraph, so the span closes after it
      // and the marker inside is code. Reading the marker as a comment
      // would hide the fence opener below, then treat the closing fence as
      // an opener and expose the sample table inside it as evidence.
      final rows = completeRows();
      final problems = problemsFor(
        allPlatforms(
          androidRows: [
            'Notes `a',
            'x <!--',
            '-not-a-list',
            'closes` now.',
            '```md',
            '-->',
            ...rows,
            '```',
          ],
        ),
      );
      expect(problems, [contains('no "## android" section')]);
    });

    test('a heading is one line, so its code span never continues', () {
      final rows = completeRows();
      final problems = problemsFor(
        allPlatforms(
          androidRows: [
            '### Notes `a',
            'continuation <!-- hidden',
            'closes` here.',
            rows.first,
            '-->',
            ...rows.skip(1),
          ],
        ),
      );
      expect(problems, [contains('missing dimension "source-contract"')]);
    });

    test('only a non-empty item, or an ordered one at 1, ends a span', () {
      // None of these interrupts a paragraph, so the span closes after
      // it and the marker inside is code. Read as a comment it would hide
      // the fence opener below and expose the sample rows inside.
      final rows = completeRows();
      for (final line in [
        '2. item',
        '10. item',
        '0. item',
        '+',
        '*',
        '1.',
        '0000000001. item', // ten digits is not a list marker
      ]) {
        final problems = problemsFor(
          allPlatforms(
            androidRows: [
              'Notes `a',
              'x <!--',
              line,
              'closes` now.',
              '```md',
              '-->',
              ...rows,
              '```',
            ],
          ),
        );
        expect(problems, [contains('no "## android" section')], reason: line);
      }
      // An item that does interrupt ends the paragraph, so the backtick
      // before it is literal and the marker after it is a real comment
      // that hides the matrix up to the closing marker.
      for (final line in [
        '1. item',
        '01. item',
        '000000001. item',
        '1) item',
        '- item',
      ]) {
        final lines = ['Notes `a', line, 'x <!--', 'closes` now.', ...rows];
        expect(problemsFor(allPlatforms(androidRows: [...lines, '-->'])), [
          contains('no "## android" section'),
        ], reason: line);
      }
    });

    test(
      'a pipe-prefixed paragraph is not a table, so a span runs through',
      () {
        final rows = completeRows();
        const opener =
            '| dimension | status | method | evidence | next-action | `x';
        // No delimiter row: three paragraph lines holding one code span, so
        // the row between the backticks is code.
        expect(
          problemsFor(
            allPlatforms(
              androidLines: [
                '',
                opener,
                rows.first,
                '| more ` |',
                '',
                header,
                delimiter,
                ...rows.skip(1),
              ],
            ),
          ),
          [contains('missing dimension "source-contract"')],
        );
        // With a delimiter row the same first line heads a table, where a
        // span stays in its cell and cannot reach the rows below.
        expect(
          problemsFor(
            allPlatforms(
              androidRows: [
                '',
                '| dimension | status | method | evidence | `next-action |',
                '|---|---|---|---|---|',
                ...rows,
              ],
            ),
          ),
          isEmpty,
        );
      },
    );

    test('a completed heading or break makes the next indented line code', () {
      // After a setext heading or a thematic break an indented marker is
      // code, not a comment that could hide the fence opener below it.
      final rows = completeRows();
      for (final lead in [
        ['Notes', '---'],
        ['Notes', '==='],
        ['Notes', ''],
        ['', '***'],
        ['text', '', '___'],
        ['text', '- - -'],
      ]) {
        final problems = problemsFor(
          allPlatforms(
            androidRows: [
              ...lead,
              '    <!-- literal in code',
              '```md',
              '-->',
              ...rows,
              '```',
            ],
          ),
        );
        // Every shape but the last (`===` ends a paragraph, too) agrees.
        expect(problems, [
          contains('no "## android" section'),
        ], reason: '$lead');
      }
    });

    test('a comment marker in a quoted HTML attribute is text', () {
      // `<!--` inside an attribute value is not a comment, so the fence
      // below it still opens and its sample rows stay hidden. Read as a
      // comment it would swallow the opener and end inside the fence.
      final rows = completeRows();
      for (final text in [
        'Text <span title="<!--">marker</span>',
        "Text <span title='<!--'>marker</span>",
        'Text <a href="x" title="a <!-- b">marker</a> more',
      ]) {
        final lines = ['', text, '```md', '-->', ...rows, '```'];
        expect(problemsFor(allPlatforms(androidLines: lines)), [
          contains('no "## android" section'),
        ], reason: text);
      }
      // Outside an attribute the marker is still a comment.
      expect(
        problemsFor(
          allPlatforms(
            androidRows: ['Text <b title="x"> <!-- real', ...rows, '-->'],
          ),
        ),
        [contains('no "## android" section')],
      );
    });

    test('rows inside a raw HTML block are not rendered', () {
      final rows = completeRows();
      // A fence marker inside `<pre>` is text, so the real fence below
      // opens, and a bare closing marker later does not flip the state.
      expect(
        problemsFor(
          allPlatforms(
            androidLines: [
              '',
              '<pre>',
              '```',
              '</pre>',
              '```',
              '-->',
              ...rows,
              '```',
            ],
          ),
        ),
        [contains('no "## android" section')],
      );
      for (final (open, close) in [
        ('<script>', '</script>'),
        ('<style type="text/css">', '</STYLE>'),
        ('<div>', ''),
        ('<details>', ''),
        ('<?php', '?>'),
        ('<![CDATA[', ']]>'),
        ('<!DOCTYPE html', '>'),
        ('<custom-tag>', ''),
      ]) {
        expect(
          problemsFor(
            allPlatforms(
              androidLines: ['', open, header, delimiter, ...rows, close, ''],
            ),
          ),
          [contains('no "## android" section')],
          reason: open,
        );
      }
      // A block that ends on its first line hides nothing after it, and a
      // lone tag cannot interrupt a paragraph.
      expect(
        problemsFor(
          allPlatforms(
            androidLines: [
              '',
              '<pre>one line</pre>',
              header,
              delimiter,
              ...rows,
            ],
          ),
        ),
        isEmpty,
      );
      expect(
        problemsFor(
          allPlatforms(
            androidLines: [
              '',
              'text',
              '<custom-tag>',
              header,
              delimiter,
              ...rows,
            ],
          ),
        ),
        isEmpty,
      );
    });

    test('a row outside a table is not evidence', () {
      final rows = completeRows();
      // Comment removal would turn this into a five-cell `pass` row, but
      // after a blank line it is not a row of anything.
      const detached =
          '| source-contract | pa<!-- hidden | -->ss | host | observed | |';
      for (final lead in [
        [''],
        ['Notes.', ''],
        ['Notes.'],
      ]) {
        expect(
          problemsFor(
            allPlatforms(
              androidLines: [
                '',
                header,
                delimiter,
                ...rows.skip(1),
                ...lead,
                detached,
              ],
            ),
          ),
          [contains('missing dimension "source-contract"')],
          reason: '$lead',
        );
      }
      expect(
        problemsFor(
          allPlatforms(
            androidLines: [
              '',
              header,
              delimiter,
              ...rows.skip(1),
              '',
              rows.first,
            ],
          ),
        ),
        [contains('missing dimension "source-contract"')],
      );
    });

    test('a comment marker in a link title is text', () {
      final rows = completeRows();
      for (final text in [
        '[marker](https://example.test "<!--")',
        "[marker](https://example.test 'a <!-- b') and more",
        '![alt](image.png "<!--" ) trailing',
      ]) {
        final lines = ['', text, '```md', '-->', ...rows, '```'];
        expect(problemsFor(allPlatforms(androidLines: lines)), [
          contains('no "## android" section'),
        ], reason: text);
      }
    });

    test('an HTML tag that spans lines is refused, not guessed at', () {
      final rows = completeRows();
      // The marker sits among the attributes of a tag that began on the
      // line above, which the checker does not track, so it says so.
      final problems = problemsFor(
        allPlatforms(
          androidLines: [
            '',
            'Text <span title="start',
            'attribute <!--">end</span>',
            '```md',
            '-->',
            ...rows,
            '```',
          ],
        ),
      );
      expect(problems, contains(contains('HTML tag continues onto the next')));
      // A stray `<` that no later line closes is ordinary text.
      expect(
        problemsFor(
          allPlatforms(
            androidLines: [
              '',
              'if a <b and',
              'c is false',
              '',
              header,
              delimiter,
              ...rows,
            ],
          ),
        ),
        isEmpty,
      );
    });

    test('a tag that reaches past its table cell is not a tag', () {
      // Cells are split first, so `<span title="` and `">` are separate
      // cells, the evidence cell holds only the comment, and it is empty.
      final rows = completeRows()
        ..[0] =
            '| source-contract | pass | <span title=" | <!-- only --> | "> |';
      expect(problemsFor(allPlatforms(androidRows: rows)), [
        contains('is "pass" but records no evidence'),
      ]);
    });

    test('a header hidden by a comment does not make a table', () {
      final rows = completeRows();
      final problems = problemsFor(
        allPlatforms(
          androidLines: [
            '',
            '<!--',
            header,
            delimiter,
            '| -->| source-contract | pass | host | observed | |',
            ...rows.skip(1),
          ],
        ),
      );
      expect(problems, [contains('no "## android" section')]);
    });

    test('links with nested parentheses are read, deeper ones refused', () {
      final rows = completeRows();
      for (final text in [
        '[marker](https://example.test/a(b) "<!--")',
        '[marker](a(b(c)) \'<!--\') then more',
      ]) {
        expect(
          problemsFor(
            allPlatforms(
              androidLines: ['', text, '```md', '-->', ...rows, '```'],
            ),
          ),
          [contains('no "## android" section')],
          reason: text,
        );
      }
      // Three levels is more than the link token reads: the marker after
      // it could be a comment or part of the title, and the checker says so.
      final problems = problemsFor(
        allPlatforms(
          androidLines: [
            '',
            '[marker](a(b(c(d))) "<!--")',
            '```md',
            '-->',
            ...rows,
            '```',
          ],
        ),
      );
      expect(problems, contains(contains('link destination the checker')));
    });

    test('a tag left open before a marker or an escape is refused', () {
      final rows = completeRows();
      for (final lines in [
        ['Text <span title="<!--', 'attribute">end</span>'],
        // Quotes may hold angle brackets, and the first line may be an
        // indented continuation of a paragraph.
        ['Text <span title="a <b> c', 'attribute <!--">end</span>'],
        [
          'A paragraph',
          '    Text <span title="start',
          'attribute <!--">end</span>',
        ],
        ["Text <span title='it <i>x", 'attribute <!--\'>end</span>'],
        [r'Text <span title="a \* b', 'attribute <!--">end</span>'],
        ['Text <span title="a `b` c', 'attribute <!--">end</span>'],
      ]) {
        final problems = problemsFor(
          allPlatforms(
            androidLines: ['', ...lines, '```md', '-->', ...rows, '```'],
          ),
        );
        expect(
          problems,
          contains(contains('HTML tag continues onto the next')),
          reason: '$lines',
        );
      }
    });

    test('an unreadable line is reported before the first heading too', () {
      final rows = completeRows();
      final problems = problemsFor([
        'Intro <span title="start',
        'attribute <!--">end</span>',
        '```md',
        '-->',
        ...rows,
        '```',
        '',
        ...allPlatforms(),
      ]);
      expect(
        problems,
        contains(
          contains('before the first platform heading, an HTML tag continues'),
        ),
      );
    });

    test('an unmatched inline comment ends with its paragraph', () {
      // Only a comment block, which starts its line, runs across blank
      // lines. `Notes <!-- unclosed` is inline text, so the fence opener
      // below is a fence, and the `-->` inside it is text.
      final rows = completeRows();
      for (final lead in ['Notes <!-- unclosed', 'Notes <!-- a', 'a <!--']) {
        expect(
          problemsFor(
            allPlatforms(
              androidLines: ['', lead, '', '```md', '-->', ...rows, '```'],
            ),
          ),
          [contains('no "## android" section')],
          reason: lead,
        );
      }
      // A comment block does run across a blank line.
      expect(
        problemsFor(
          allPlatforms(
            androidLines: [
              '',
              '<!-- a block',
              '',
              '```md',
              '-->',
              '',
              header,
              delimiter,
              ...rows,
            ],
          ),
        ),
        isEmpty,
      );
    });

    test('blank means spaces and tabs only', () {
      final rows = completeRows();
      // A line of U+00A0 is text, so it does not end the HTML block that
      // holds the table below it; a line of spaces and tabs does.
      expect(
        problemsFor(
          allPlatforms(
            androidLines: [
              '',
              '<div>',
              '\u00a0',
              header,
              delimiter,
              ...rows,
              '',
            ],
          ),
        ),
        [contains('no "## android" section')],
      );
      expect(
        problemsFor(
          allPlatforms(
            androidLines: ['', '<div>', ' \t ', header, delimiter, ...rows],
          ),
        ),
        isEmpty,
      );
    });

    test('an escaped parenthesis does not end a link destination', () {
      final rows = completeRows();
      for (final text in [
        r'Text [marker](u\) "<!--")',
        r'Text [marker](a\(b "<!--")',
        r'Text [marker](u "a \" <!-- b")',
      ]) {
        expect(
          problemsFor(
            allPlatforms(
              androidLines: ['', text, '```md', '-->', ...rows, '```'],
            ),
          ),
          [contains('no "## android" section')],
          reason: text,
        );
      }
    });

    test('a cell holding only tags around a comment shows nothing', () {
      final rows = completeRows();
      for (final (cells, diagnostic) in [
        (
          'pass | host | <span><!-- only evidence --></span> | ',
          'is "pass" but records no evidence',
        ),
        ('pass | <b><!-- only method --></b> | seen | ', 'records no method'),
        (
          'pending | host | | <i> <!-- only action --> </i>',
          'is "pending" but records no next action',
        ),
        (
          'n/a | host | <a href="x" title="y"><br/></a> | ',
          'is "n/a" but records no evidence',
        ),
      ]) {
        expect(
          problemsFor(
            allPlatforms(
              androidRows: ['| source-contract | $cells |', ...rows.skip(1)],
            ),
          ),
          [contains(diagnostic)],
          reason: cells,
        );
      }
      // Tags around visible text are fine.
      expect(
        problemsFor(
          allPlatforms(
            androidRows: [
              '| source-contract | pass | host | <b>seen</b> <!-- n --> | |',
              ...rows.skip(1),
            ],
          ),
        ),
        isEmpty,
      );
    });

    test('code spans and escapes are not scanned for tags or links', () {
      final rows = completeRows();
      // `](` in a code span is not an open link, and `<span` in a closed
      // span is not an open tag, however the next line reads.
      expect(
        problemsFor(
          allPlatforms(
            androidRows: [
              '| source-contract | pass | host | saw `](` <!-- note --> | |',
              ...rows.skip(1),
            ],
          ),
        ),
        isEmpty,
      );
      for (final lines in [
        ['Notes with `<span` here <!-- note -->', 'x > y'],
        [r'Notes with \<span here', 'x > y <!-- c -->'],
        ['Link text `](` <!-- note -->', 'then ) later'],
      ]) {
        expect(
          problemsFor(
            allPlatforms(
              androidLines: ['', ...lines, '', header, delimiter, ...rows],
            ),
          ),
          isEmpty,
          reason: '$lines',
        );
      }
    });

    test('a link with no label shows nothing, an image or code does', () {
      final rows = completeRows();
      for (final (cells, diagnostic) in [
        (
          'pass | host | [<!-- only evidence -->](https://example.test/run) | ',
          'is "pass" but records no evidence',
        ),
        ('pass | [<b><!-- m --></b>](u "t") | seen | ', 'records no method'),
        (
          'pending | host | | [ ](https://e.test/a(b))',
          'is "pending" but records no next action',
        ),
      ]) {
        expect(
          problemsFor(
            allPlatforms(
              androidRows: ['| source-contract | $cells |', ...rows.skip(1)],
            ),
          ),
          [contains(diagnostic)],
          reason: cells,
        );
      }
      for (final evidence in [
        '![](https://e.test/run.png)',
        '[`run`](https://e.test/run)',
        '[seen](https://e.test/run)',
        '[![](https://e.test/run.png)](https://e.test/run)',
      ]) {
        expect(
          problemsFor(
            allPlatforms(
              androidRows: [
                '| source-contract | pass | host | $evidence | |',
                ...rows.skip(1),
              ],
            ),
          ),
          isEmpty,
          reason: evidence,
        );
      }
    });

    test('a lone tag right after a table starts an HTML block', () {
      final rows = completeRows();
      // A table is a finished block, not an open paragraph, so the tag
      // may start a type 7 block and the second table inside it is raw
      // HTML, not a table.
      expect(
        problemsFor(
          allPlatforms(
            androidLines: [
              '',
              header,
              delimiter,
              ...rows.skip(1),
              '<custom-tag>',
              header,
              delimiter,
              rows.first,
              '', // ends the HTML block
            ],
          ),
        ),
        [contains('missing dimension "source-contract"')],
      );
    });

    test('a comment after a multi-line span still hides', () {
      final rows = completeRows();
      final problems = problemsFor(
        allPlatforms(
          androidRows: [
            'Prose `a',
            'b` <!-- real',
            rows.first,
            '-->',
            ...rows.skip(1),
          ],
        ),
      );
      expect(problems, [contains('missing dimension "source-contract"')]);
    });

    test('comments do not supply methods, evidence or next actions', () {
      for (final (row, diagnostic) in [
        ('pass | <!-- method --> | seen |', 'no method'),
        ('pass | host | <!-- x --> <!-- y --> |', 'no evidence'),
        ('pending | host | | <!-- later -->', 'no next action'),
      ]) {
        final rows = completeRows()..[0] = '| source-contract | $row |';
        expect(problemsFor(allPlatforms(androidRows: rows)), [
          contains(diagnostic),
        ]);
      }
      final rows = completeRows()
        ..[0] = '| source-contract | pass | host | <!-- note --> seen | |';
      expect(problemsFor(allPlatforms(androidRows: rows)), isEmpty);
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
}
