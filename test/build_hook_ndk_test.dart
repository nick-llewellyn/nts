// Unit tests for the Android NDK floor check in `hook/build.dart` and
// the hook's code-asset configuration.
//
// The hook refuses to build `libnts_rust.so` against an NDK below r28,
// because the 16 KB page alignment Android 15+ requires comes entirely
// from the NDK clang driver's default `-z max-page-size` (4 KB through
// r27, 16 KB from r28). The two halves are tested separately: locating
// the NDK root behind the compiler path the SDK hands the hook, and
// deciding on the `Pkg.Revision` found there. A third group drives the
// two together against a real NDK directory layout on disk, so the
// wiring between them -- and the fail-open behaviour when the file
// cannot be read -- is covered rather than inferred. The last group runs
// both the no-assets path (where reading the code config throws) and the
// enabled path, intercepting only the final handoff to Cargo.
//
// `@TestOn('vm')` matches the hook itself, which uses `dart:io`.
@TestOn('vm')
library;

import 'dart:io';

import 'package:code_assets/code_assets.dart'
    show
        AndroidCodeConfig,
        AppleVersion,
        Architecture,
        CodeAssetExtension,
        CodeConfig,
        HookConfigCodeConfig,
        IOSCodeConfig,
        IOSSdk,
        LinkModePreference,
        MacOSCodeConfig,
        OS;
import 'package:flutter_test/flutter_test.dart';
import 'package:hooks/hooks.dart'
    show
        BuildInputBuilder,
        PackageUserDefines,
        PackageUserDefinesSource,
        testBuildHook;
import 'package:native_toolchain_rust/native_toolchain_rust.dart'
    show BuildMode, RustBuilder;

import '../hook/build.dart';
import '../hook/build.dart' as hook show main;

// A `source.properties` in the shape the NDK ships, so the parser is
// exercised against the real key ordering rather than a bare line.
String sourceProperties(String revision) =>
    'Pkg.Desc = Android NDK\n'
    'Pkg.Revision = $revision\n'
    'Pkg.BaseRevision = $revision\n';

void main() {
  group('androidNdkRoot', () {
    test('resolves the root from an NDK clang path', () {
      expect(
        androidNdkRoot(
          Uri.file(
            '/opt/sdk/ndk/28.2.13676358/toolchains/llvm/prebuilt/'
            'darwin-x86_64/bin/aarch64-linux-android35-clang',
          ),
        ),
        Uri.file('/opt/sdk/ndk/28.2.13676358/'),
      );
    });

    // The SDK passes the plain driver; `native_toolchain_rust` derives
    // the triple-prefixed one from it. Both shapes reach this hook
    // depending on which side of that derivation is being read.
    test('resolves the root from an unprefixed clang path', () {
      expect(
        androidNdkRoot(
          Uri.file(
            '/opt/sdk/ndk/30.0.16138531/toolchains/llvm/prebuilt/'
            'darwin-x86_64/bin/clang',
          ),
        ),
        Uri.file('/opt/sdk/ndk/30.0.16138531/'),
      );
    });

    test('resolves the root from a Windows-suffixed clang path', () {
      expect(
        androidNdkRoot(
          Uri.file(
            '/c/sdk/ndk/28.2.13676358/toolchains/llvm/prebuilt/'
            'windows-x86_64/bin/armv7a-linux-androideabi35-clang.cmd',
          ),
        ),
        Uri.file('/c/sdk/ndk/28.2.13676358/'),
      );
    });

    // Every one of these must fail open rather than guess: a compiler
    // that is not an NDK clang has no revision to read, and breaking
    // the build over an unrecognised layout is worse than skipping the
    // check.
    test('returns null for a compiler outside the NDK layout', () {
      expect(androidNdkRoot(null), isNull);
      expect(androidNdkRoot(Uri.file('/usr/bin/clang')), isNull);
      expect(
        androidNdkRoot(Uri.file('/opt/toolchains/llvm/prebuilt/host/clang')),
        isNull,
        reason: 'no bin/ segment',
      );
      expect(
        androidNdkRoot(
          Uri.file('/opt/ndk/28/toolchains/gcc/prebuilt/host/bin/clang'),
        ),
        isNull,
        reason: 'not the llvm toolchain',
      );
    });
  });

  group('androidNdkFloorFailure', () {
    test('accepts the revision every supported Flutter resolves to', () {
      expect(androidNdkFloorFailure(sourceProperties('28.2.13676358')), isNull);
    });

    test('accepts revisions above the floor', () {
      expect(androidNdkFloorFailure(sourceProperties('30.0.14904198')), isNull);
    });

    test('rejects r27, naming the revision and the page-size requirement', () {
      final failure = androidNdkFloorFailure(sourceProperties('27.0.12077973'));
      expect(failure, isNotNull);
      expect(failure, contains('27.0.12077973'));
      expect(failure, contains('16 KB'));
      expect(failure, contains('r$minimumAndroidNdkMajor'));
    });

    test('rejects a beta revision below the floor', () {
      expect(
        androidNdkFloorFailure(sourceProperties('27.1.12297006-beta1')),
        isNotNull,
      );
    });

    // Fail-open cases: an unreadable revision is indistinguishable from
    // a toolchain we do not understand, and the floor is only enforced
    // when the answer is known.
    test('accepts source.properties without a parseable revision', () {
      expect(androidNdkFloorFailure('Pkg.Desc = Android NDK\n'), isNull);
      expect(androidNdkFloorFailure(''), isNull);
      expect(androidNdkFloorFailure(sourceProperties('r27')), isNull);
    });
  });

  group('checkAndroidNdkFloor', () {
    late Directory sdk;

    setUp(() => sdk = Directory.systemTemp.createTempSync('nts_ndk_test'));
    tearDown(() => sdk.deleteSync(recursive: true));

    // Lays out `<ndk>/toolchains/llvm/prebuilt/<host>/bin/clang` and
    // returns the compiler path, writing `source.properties` at the root
    // only when [properties] is given.
    Uri installNdk(String revision, {List<int>? properties}) {
      final root = Directory('${sdk.path}/ndk/$revision');
      final bin = Directory(
        '${root.path}/toolchains/llvm/prebuilt/darwin-x86_64/bin',
      )..createSync(recursive: true);
      if (properties != null) {
        File('${root.path}/source.properties').writeAsBytesSync(properties);
      }
      return Uri.file('${bin.path}/clang');
    }

    test('throws for an installed NDK below the floor', () {
      final compiler = installNdk(
        '27.0.12077973',
        properties: sourceProperties('27.0.12077973').codeUnits,
      );
      expect(
        () => checkAndroidNdkFloor(compiler),
        throwsA(
          isA<UnsupportedError>().having(
            (e) => e.message,
            'message',
            allOf(contains('27.0.12077973'), contains('16 KB')),
          ),
        ),
      );
    });

    test('returns normally for an installed NDK at the floor', () {
      final compiler = installNdk(
        '28.2.13676358',
        properties: sourceProperties('28.2.13676358').codeUnits,
      );
      expect(() => checkAndroidNdkFloor(compiler), returnsNormally);
    });

    // The three ways the probe can fail to reach a revision on disk.
    // Each must skip the check rather than break the consumer's build.
    test('returns normally when the revision cannot be read', () {
      expect(
        () => checkAndroidNdkFloor(installNdk('27.0.12077973')),
        returnsNormally,
        reason: 'no source.properties',
      );
      expect(
        () => checkAndroidNdkFloor(
          installNdk('27.1.12297006', properties: const [0xc3, 0x28]),
        ),
        returnsNormally,
        reason: 'not UTF-8',
      );
      expect(
        () => checkAndroidNdkFloor(Uri.file('/usr/bin/clang')),
        returnsNormally,
        reason: 'not an NDK layout',
      );
    });
  });

  group('appleDeploymentTargetEnv', () {
    CodeConfig buildCodeConfig({
      required OS targetOS,
      Architecture targetArchitecture = Architecture.arm64,
      IOSCodeConfig? iOS,
      MacOSCodeConfig? macOS,
      AndroidCodeConfig? android,
    }) {
      final builder = BuildInputBuilder()
        ..setupShared(
          packageName: 'nts',
          packageRoot: Uri.directory('/tmp/nts/'),
          outputFile: Uri.file('/tmp/nts/out.json'),
          outputDirectoryShared: Uri.directory('/tmp/nts/shared/'),
        )
        ..setupBuildInput()
        ..addExtension(
          CodeAssetExtension(
            targetArchitecture: targetArchitecture,
            targetOS: targetOS,
            linkModePreference: LinkModePreference.dynamic,
            iOS: iOS,
            macOS: macOS,
            android: android,
          ),
        );
      return builder.build().config.code;
    }

    test(
      'forwards IPHONEOS_DEPLOYMENT_TARGET for iOS device and simulator',
      () {
        for (final sdk in [IOSSdk.iPhoneOS, IOSSdk.iPhoneSimulator]) {
          final config = buildCodeConfig(
            targetOS: OS.iOS,
            iOS: IOSCodeConfig(
              targetSdk: sdk,
              deploymentVersion: AppleVersion(15),
            ),
          );
          expect(
            appleDeploymentTargetEnv(config, environment: const {}),
            const {'IPHONEOS_DEPLOYMENT_TARGET': '15.0'},
          );
        }
      },
    );

    test('preserves minor and patch components of AppleVersion', () {
      final minorConfig = buildCodeConfig(
        targetOS: OS.iOS,
        iOS: IOSCodeConfig(
          targetSdk: IOSSdk.iPhoneOS,
          deploymentVersion: AppleVersion(16, minor: 4),
        ),
      );
      expect(
        appleDeploymentTargetEnv(minorConfig, environment: const {}),
        const {'IPHONEOS_DEPLOYMENT_TARGET': '16.4'},
      );

      final patchConfig = buildCodeConfig(
        targetOS: OS.macOS,
        macOS: MacOSCodeConfig(
          deploymentVersion: AppleVersion(14, minor: 2, patch: 1),
        ),
      );
      expect(
        appleDeploymentTargetEnv(patchConfig, environment: const {}),
        const {'MACOSX_DEPLOYMENT_TARGET': '14.2.1'},
      );
    });

    test('forwards MACOSX_DEPLOYMENT_TARGET for macOS', () {
      final config = buildCodeConfig(
        targetOS: OS.macOS,
        macOS: MacOSCodeConfig(deploymentVersion: AppleVersion(14)),
      );
      expect(appleDeploymentTargetEnv(config, environment: const {}), const {
        'MACOSX_DEPLOYMENT_TARGET': '14.0',
      });
    });

    test('respects non-empty caller-supplied deployment target env vars', () {
      final iosConfig = buildCodeConfig(
        targetOS: OS.iOS,
        iOS: IOSCodeConfig(
          targetSdk: IOSSdk.iPhoneOS,
          deploymentVersion: AppleVersion(15),
        ),
      );
      expect(
        appleDeploymentTargetEnv(
          iosConfig,
          environment: const {'IPHONEOS_DEPLOYMENT_TARGET': '16.2'},
        ),
        isEmpty,
      );
      // Empty string is treated as unset.
      expect(
        appleDeploymentTargetEnv(
          iosConfig,
          environment: const {'IPHONEOS_DEPLOYMENT_TARGET': ''},
        ),
        const {'IPHONEOS_DEPLOYMENT_TARGET': '15.0'},
      );

      final macConfig = buildCodeConfig(
        targetOS: OS.macOS,
        macOS: MacOSCodeConfig(deploymentVersion: AppleVersion(14)),
      );
      expect(
        appleDeploymentTargetEnv(
          macConfig,
          environment: const {'MACOSX_DEPLOYMENT_TARGET': '15.1'},
        ),
        isEmpty,
      );
    });

    test('fails open when deploymentVersion major is zero', () {
      final iosZero = buildCodeConfig(
        targetOS: OS.iOS,
        iOS: IOSCodeConfig(
          targetSdk: IOSSdk.iPhoneOS,
          deploymentVersion: AppleVersion(0),
        ),
      );
      expect(appleDeploymentTargetEnv(iosZero, environment: const {}), isEmpty);

      final macZero = buildCodeConfig(
        targetOS: OS.macOS,
        macOS: MacOSCodeConfig(deploymentVersion: AppleVersion(0)),
      );
      expect(appleDeploymentTargetEnv(macZero, environment: const {}), isEmpty);
    });

    test('returns empty map for non-Apple targets', () {
      final androidConfig = buildCodeConfig(
        targetOS: OS.android,
        android: AndroidCodeConfig(targetNdkApi: 24),
      );
      expect(
        appleDeploymentTargetEnv(androidConfig, environment: const {}),
        isEmpty,
      );

      final linuxConfig = buildCodeConfig(
        targetArchitecture: Architecture.x64,
        targetOS: OS.linux,
      );
      expect(
        appleDeploymentTargetEnv(linuxConfig, environment: const {}),
        isEmpty,
      );
    });
  });

  group('build hook', () {
    for (final (raw, mode, os) in [
      (null, BuildMode.release, OS.iOS),
      (false, BuildMode.release, OS.macOS),
      ('false', BuildMode.release, OS.linux),
      ('yes', BuildMode.release, OS.iOS),
      (true, BuildMode.debug, OS.macOS),
      ('true', BuildMode.debug, OS.linux),
      ('TrUe', BuildMode.debug, OS.iOS),
    ]) {
      test('$os verbose_logs=$raw (${raw.runtimeType})', () async {
        final builders = <RustBuilder>[];
        await testBuildHook(
          mainMethod: (args) => runBuildHook(
            args,
            environment: const {},
            runBuilder: (builder, input, _) async {
              expect(input.packageName, 'nts');
              builders.add(builder);
            },
          ),
          userDefines: raw == null
              ? null
              : PackageUserDefines(
                  workspacePubspec: PackageUserDefinesSource(
                    basePath: Directory.current.uri,
                    defines: {'verbose_logs': raw},
                  ),
                ),
          extensions: [
            CodeAssetExtension(
              targetOS: os,
              targetArchitecture: Architecture.arm64,
              linkModePreference: LinkModePreference.dynamic,
              iOS: os == OS.iOS
                  ? IOSCodeConfig(
                      targetSdk: IOSSdk.iPhoneOS,
                      deploymentVersion: AppleVersion(16, minor: 4),
                    )
                  : null,
              macOS: os == OS.macOS
                  ? MacOSCodeConfig(deploymentVersion: AppleVersion(14))
                  : null,
            ),
          ],
          check: (input, _) {
            expect(input.config.buildCodeAssets, isTrue);
            final builder = builders.single;
            expect(builder.assetName, 'src/ffi/frb_generated.io.dart');
            expect(builder.buildMode, mode);
            expect(builder.enableDefaultFeatures, mode == BuildMode.release);
            // The hook relies on these experimental RustBuilder fields to
            // pin Cargo's lockfile and pass deployment versions through to
            // Cargo.
            // ignore: experimental_member_use
            expect(builder.extraCargoBuildArgs, ['--locked']);
            // ignore: experimental_member_use
            expect(builder.extraCargoEnvironmentVariables, {
              if (os == OS.iOS) 'IPHONEOS_DEPLOYMENT_TARGET': '16.4',
              if (os == OS.macOS) 'MACOSX_DEPLOYMENT_TARGET': '14.0',
            });
          },
        );
      });
    }

    test(
      'returns without building when code assets are not requested',
      () async {
        await testBuildHook(
          mainMethod: hook.main,
          extensions: const [],
          check: (input, output) {
            expect(input.config.buildCodeAssets, isFalse);
            expect(output.assets.encodedAssets, isEmpty);
          },
        );
      },
    );
  });
}
