// Shared helpers and composable mock bridge for example tests.
// ignore_for_file: implementation_imports, invalid_use_of_internal_member

import 'dart:io';

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart'
    show PlatformInt64;
import 'package:nts/src/ffi/api/nts.dart' as ffi;
import 'package:nts_example/src/mock_api.dart';

/// Walk up from the working directory to locate a repo-relative testdata path.
String findRepoTestdataPath(List<String> relative) {
  var dir = Directory.current.absolute;
  for (var i = 0; i < 6; i++) {
    final candidate = [dir.path, ...relative].join(Platform.pathSeparator);
    if (FileSystemEntity.typeSync(candidate) != FileSystemEntityType.notFound) {
      return candidate;
    }
    dir = dir.parent;
  }
  throw StateError(
    '${relative.join('/')} not found above ${Directory.current.path}',
  );
}

/// Composable [MockNtsApi] subclass for tests that only need to intercept
/// client queries/warms or trigger a one-shot strict-clock source fault.
class HookedMockNtsApi extends MockNtsApi {
  HookedMockNtsApi({super.random, this.onClientQuery, this.onClientWarm});

  bool faultNextStrictRead = false;
  Future<ffi.NtsTimeSample> Function(
    ffi.NtsServerSpec spec,
    Future<ffi.NtsTimeSample> Function() next,
  )?
  onClientQuery;
  Future<ffi.NtsWarmCookiesOutcome> Function(
    ffi.NtsServerSpec spec,
    Future<ffi.NtsWarmCookiesOutcome> Function() next,
  )?
  onClientWarm;

  @override
  Future<ffi.NtsTimeSample> crateApiNtsNtsClientQuery({
    required ffi.NtsClient that,
    required ffi.NtsServerSpec spec,
    required int timeoutMs,
    required int dnsConcurrencyCap,
    ffi.VerificationTime? verificationTime,
  }) {
    Future<ffi.NtsTimeSample> next() => super.crateApiNtsNtsClientQuery(
      that: that,
      spec: spec,
      timeoutMs: timeoutMs,
      dnsConcurrencyCap: dnsConcurrencyCap,
      verificationTime: verificationTime,
    );
    return onClientQuery?.call(spec, next) ?? next();
  }

  @override
  Future<ffi.NtsWarmCookiesOutcome> crateApiNtsNtsClientWarmCookies({
    required ffi.NtsClient that,
    required ffi.NtsServerSpec spec,
    required int timeoutMs,
    required int dnsConcurrencyCap,
    ffi.VerificationTime? verificationTime,
  }) {
    Future<ffi.NtsWarmCookiesOutcome> next() =>
        super.crateApiNtsNtsClientWarmCookies(
          that: that,
          spec: spec,
          timeoutMs: timeoutMs,
          dnsConcurrencyCap: dnsConcurrencyCap,
          verificationTime: verificationTime,
        );
    return onClientWarm?.call(spec, next) ?? next();
  }

  @override
  ffi.NtsStrictClockReading crateApiNtsNtsStrictClockRead({
    PlatformInt64? boundGeneration,
  }) {
    if (faultNextStrictRead) {
      faultNextStrictRead = false;
      throw const ffi.NtsClockFault.syscallFailed(errno: 5);
    }
    return super.crateApiNtsNtsStrictClockRead(
      boundGeneration: boundGeneration,
    );
  }
}
