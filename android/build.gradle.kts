// Plugin module Gradle script for the `nts` Flutter plugin's Android side.
//
// This module is consumed by Flutter apps that depend on `nts` from
// pub.dev (or via path/git). It ships:
//
//   * `com.nllewellyn.nts.NtsPlugin`            -- `FlutterPlugin` that
//                                                  auto-inits the Android
//                                                  verifier bridge from
//                                                  `onAttachedToEngine`.
//   * `com.nllewellyn.nts.PlatformInit`         -- JNI Kotlin counterpart for
//                                                  `Java_com_nllewellyn_nts_PlatformInit_nativeInit`
//                                                  exported from
//                                                  `rust/src/android_init.rs`.
//   * `com.nllewellyn.nts.AndroidCertVerifier`  -- Conscrypt-backed TLS chain
//     and `RevocationCheck`                        and deadline-bounded
//                                                  CRL/OCSP revocation
//                                                  verifier called over JNI.
//   * `res/xml/network_security_config.xml`     -- CCADB CRL cleartext HTTP
//                                                  allow-list merged via
//                                                  `AndroidManifest.xml`.
//   * `consumer-rules.pro`                      -- ProGuard / R8 keep rules
//                                                  auto-merged into the host
//                                                  app.
//
// This module declares no external dependencies and no project-level
// repositories, so it configures cleanly under `allprojects` repos,
// `RepositoriesMode.PREFER_SETTINGS`, and
// `RepositoriesMode.FAIL_ON_PROJECT_REPOS` without fetching any third-party
// binary AAR.
//
// The native dylib (`libnts_rust.so`) is **not** built or bundled here.
// It is delivered by the Native Assets pipeline (`hook/build.dart`),
// which copies the FRB-generated cdylib into the host APK at the
// standard JNI library path (`lib/<abi>/`). `System.loadLibrary("nts_rust")`
// in `PlatformInit` resolves it via the platform linker, so this Gradle
// module needs no `jniLibs` directory or Cargo integration of its own.

import com.android.build.api.dsl.LibraryExtension
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.dsl.KotlinAndroidProjectExtension

plugins {
    // Versions are inherited from the consuming Flutter app's
    // `settings.gradle.kts` `pluginManagement` block, which is how every
    // Flutter plugin module resolves AGP / Kotlin without pinning its
    // own copies. Listing them with `apply false` here would break that
    // contract, so the un-versioned form is intentional.
    id("com.android.library")
}

// AGP 9.0 ships built-in Kotlin support and applies it automatically; the
// standalone `org.jetbrains.kotlin.android` plugin is not just redundant
// there but actively incompatible with AGP 9's built-in Kotlin, so it must
// only be applied when built-in Kotlin is not in effect. Gating on the AGP
// major version alone is not sufficient: AGP 9 still supports
// `android.builtInKotlin=false`. Unlike the example app, a consuming
// Flutter project can still opt out or use AGP 8. Check the host's
// effective property as well as the AGP major version.
//
// `android.builtInKotlin` is not a free variable once `android.newDsl=true`,
// though: under the new DSL AGP does not register the legacy
// `com.android.build.gradle.BaseExtension`, and KGP casts the `android`
// extension to exactly that type as it applies itself. So
// `newDsl=true` + `builtInKotlin=false` leaves no way to compile this
// module's Kotlin -- built-in Kotlin is off and the standalone plugin
// cannot attach. AGP only warns about the combination, so the first hard
// signal is a `ClassCastException` raised from this script; the check
// below turns that into an actionable message instead. See NTS-162.
val agpMajor = com.android.Version.ANDROID_GRADLE_PLUGIN_VERSION.substringBefore('.').toInt()
val newDslProperty = providers.gradleProperty("android.newDsl").orNull
val newDslEnabled = agpMajor >= 9 && (newDslProperty?.toBoolean() ?: true)
val builtInKotlinProperty = providers.gradleProperty("android.builtInKotlin").orNull
val builtInKotlinEnabled = agpMajor >= 9 && (builtInKotlinProperty?.toBoolean() ?: true)
require(!(newDslEnabled && !builtInKotlinEnabled)) {
    "nts: android.newDsl=true requires android.builtInKotlin=true. The " +
        "standalone Kotlin Gradle Plugin casts the android extension to " +
        "the legacy com.android.build.gradle.BaseExtension, which AGP does " +
        "not register under the new DSL. Set android.builtInKotlin=true in " +
        "gradle.properties, or set android.newDsl=false (what Flutter's own " +
        "migrators write, and currently required by the Flutter Gradle " +
        "Plugin regardless of this package)."
}
if (!builtInKotlinEnabled) {
    pluginManager.apply("org.jetbrains.kotlin.android")
}

group = "com.nllewellyn.nts"
version = "1.4.0"

// `android { ... }` is the classic extension-function accessor
// (`Project.android(Action<LibraryExtension>)`); it is deprecated once
// `android.newDsl=true` (the AGP 9 default) and removed in AGP 10.
// `configure<LibraryExtension> { ... }` is the stable replacement that
// works unchanged across AGP 8.x and 9.x.
configure<LibraryExtension> {
    namespace = "com.nllewellyn.nts"
    // Pinned to the AGP 8.x / Flutter 3.38 stable default. The plugin
    // module itself only consumes platform APIs available since API 24
    // (see `minSdk` below), while the `FlutterPlugin` lifecycle hooks
    // we register against require building with the current SDK. Hosts
    // on older Flutter or AGP toolchains will need to upgrade in lockstep
    // with this floor; making it configurable would let a stale host
    // silently miss compile-time API checks the plugin relies on.
    compileSdk = 35

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        // Matches Flutter 3.38 stable's default `flutter.minSdkVersion`.
        // Lower than this would require the host app to override and is
        // not a configuration we test.
        minSdk = 24

        // Auto-merged into the consuming application's R8 / ProGuard
        // configuration. Keeps our JNI bootstrap, certificate verifier,
        // and FlutterPlugin classes alive under aggressive shrinking,
        // which is the Flutter `release` default.
        consumerProguardFiles("consumer-rules.pro")
    }

    sourceSets {
        getByName("main") {
            // `srcDirs(...)` is deprecated in favor of the `directories`
            // mutable set (both add to, rather than replace, the default
            // source dirs).
            java.directories.add("src/main/kotlin")
        }
    }
}

// `android.kotlinOptions { jvmTarget = ... }` had its deprecation level
// raised to ERROR in Kotlin 2.2.0, so it now fails script compilation
// rather than just warning. `kotlin.compilerOptions` is the replacement,
// but it only applies (and only needs applying) when the standalone
// Kotlin plugin is present -- on AGP 9's built-in Kotlin, `jvmTarget`
// already defaults from `compileOptions.targetCompatibility` above.
plugins.withId("org.jetbrains.kotlin.android") {
    configure<KotlinAndroidProjectExtension> {
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_17)
        }
    }
}
