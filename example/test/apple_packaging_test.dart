import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:yaml/yaml.dart';

void main() {
  test('the example explicitly enables SwiftPM', () {
    final pubspec =
        loadYaml(File('pubspec.yaml').readAsStringSync()) as YamlMap;
    final flutter = pubspec['flutter'] as YamlMap;
    final config = flutter['config'] as YamlMap?;
    expect(
      config?['enable-swift-package-manager'],
      isTrue,
      reason: 'Set flutter.config.enable-swift-package-manager: true in pubspec.yaml',
    );
  });

  final cocoaPods = RegExp(r'Pods[-_/.]|\[CP\]', caseSensitive: false);
  test('the CocoaPods guard detects Xcode build variables', () {
    expect(r'$(PODS_ROOT)', matches(cocoaPods));
    expect(r'${PODS_PODFILE_DIR_PATH}', matches(cocoaPods));
  });

  for (final platform in ['ios', 'macos']) {
    test('$platform Runner uses SwiftPM without CocoaPods', () {
      // Flutter can reintroduce Pods into tracked files even though the
      // generated Podfile and Pods directory are ignored.
      final runner = '$platform/Runner.xcodeproj';
      String readWithoutPods(String path) {
        final text = File(path).readAsStringSync();
        expect(
          cocoaPods.hasMatch(text),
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
