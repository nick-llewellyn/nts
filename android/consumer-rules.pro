# R8 / ProGuard keep rules contributed by the `nts` Flutter plugin.
#
# These are auto-merged into the consuming application's shrinker config
# via `consumerProguardFiles("consumer-rules.pro")` declared in
# `android/build.gradle.kts`. Host apps need do nothing.

# Our JNI bootstrap shim. `com.nllewellyn.nts.PlatformInit.nativeInit` is
# matched at JVM load time to the Rust symbol
# `Java_com_nllewellyn_nts_PlatformInit_nativeInit` exported from
# `rust/src/android_init.rs`. Keep the class and its `nativeInit` member so
# neither the JVM-side `external fun` nor the Rust-side `#[no_mangle]`
# symbol gets renamed or stripped under aggressive shrinking.
-keep class com.nllewellyn.nts.PlatformInit {
    private static native boolean nativeInit(android.content.Context);
}

# Called only over JNI, from `rust/src/android_init.rs`, so R8 sees no
# static reference to it. Keep the class and its static verifier entry
# points so release builds can perform Android platform certificate and
# Conscrypt CRL/OCSP revocation checks.
-keep class com.nllewellyn.nts.AndroidCertVerifier {
    public static boolean isAvailable();
    public static java.lang.String verifyCertificateChain(java.lang.String, byte[], long, long, byte[][]);
}

# Our `FlutterPlugin` is loaded reflectively by the host app's
# `GeneratedPluginRegistrant` based on the `pluginClass` declared in
# `pubspec.yaml`. Keep the class so R8 does not eliminate it. We do
# not add a wildcard rule on `com.nllewellyn.nts.**`: the only members
# that need protecting from R8 are the two JNI classes above and the
# `FlutterPlugin` entry point here, each kept by its own explicit
# `-keep` rule to avoid masking unrelated dead code in this package.
-keep class com.nllewellyn.nts.NtsPlugin { *; }
