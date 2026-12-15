import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

/// Windows needs Developer Mode or elevation for symbolic links. Never
/// silently lose this coverage on the hosted Windows runner.
String? get skipSymlinks =>
    Platform.isWindows &&
        Platform.environment['GITHUB_ACTIONS'] != 'true' &&
        Platform.environment['NTS_TEST_WINDOWS_LINKS'] != '1'
    ? 'Set NTS_TEST_WINDOWS_LINKS=1 with permission to create symlinks'
    : null;

/// Unlike `ln`, fsutil takes the new name first. Check that we really
/// have two names for one file before testing what replacement does.
void createHardLink(String target, String path) {
  final result = Platform.isWindows
      ? Process.runSync('fsutil.exe', [
          'hardlink',
          'create',
          path.replaceAll('/', r'\'),
          target.replaceAll('/', r'\'),
        ])
      : Process.runSync('ln', [target, path]);
  expect(result.exitCode, 0, reason: '${result.stdout}${result.stderr}');
  expect(FileSystemEntity.identicalSync(path, target), isTrue);
}
