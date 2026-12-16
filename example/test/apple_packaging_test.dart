import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  for (final platform in ['ios', 'macos']) {
    test('$platform Runner uses SwiftPM without CocoaPods', () {
      // Flutter can reintroduce Pods into tracked files even though the
      // generated Podfile and Pods directory are ignored.
      final runner = '$platform/Runner.xcodeproj';
      String readWithoutPods(String path) {
        final text = File(path).readAsStringSync();
        expect(
          RegExp(r'Pods[-_/.]|\[CP\]').hasMatch(text),
          isFalse,
          reason: 'Unexpected CocoaPods integration in $path',
        );
        return text;
      }

      final project = readWithoutPods('$runner/project.pbxproj');
      final scheme = readWithoutPods(
        '$runner/xcshareddata/xcschemes/Runner.xcscheme',
      );
      expect(
        project.contains('productName = FlutterGeneratedPluginSwiftPackage'),
        isTrue,
      );
      expect(scheme.contains('Run Prepare Flutter Framework Script'), isTrue);
      readWithoutPods('$platform/Runner.xcworkspace/contents.xcworkspacedata');
      final prefix = platform == 'macos' ? 'Flutter-' : '';
      readWithoutPods('$platform/Flutter/${prefix}Debug.xcconfig');
      readWithoutPods('$platform/Flutter/${prefix}Release.xcconfig');
    });
  }
}
