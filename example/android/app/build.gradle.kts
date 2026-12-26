import com.android.build.api.dsl.ApplicationExtension

plugins {
    id("com.android.application")
    id("dev.flutter.flutter-gradle-plugin")
}

// The ProGuard / R8 keep rules, Android verifier classes, and CCADB CRL
// `network_security_config.xml` are all contributed by the `nts` plugin's
// own Android module (`<plugin>/android/`). Nothing more is needed here:
// the plugin loader picks them up automatically from the path
// `nts: { path: ../ }` declaration in `example/pubspec.yaml`.

// `android { ... }` is the classic extension-function accessor; it is
// deprecated once `android.newDsl=true` (the AGP 9 default). See
// NTS-161.
configure<ApplicationExtension> {
    namespace = "com.nts.example"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    // AGP's built-in Kotlin takes its JVM target from targetCompatibility.
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        applicationId = "com.nts.example"
        // You can update the following values to match your application needs.
        // For more information, see: https://flutter.dev/to/review-gradle-config.
        minSdk = flutter.minSdkVersion
        targetSdk = flutter.targetSdkVersion
        versionCode = flutter.versionCode
        versionName = flutter.versionName
    }

    buildTypes {
        release {
            // TODO: Add your own signing config for the release build.
            // Signing with the debug keys for now, so `flutter run --release` works.
            signingConfig = signingConfigs.getByName("debug")

            // R8 / shrinking is enabled to keep release APKs lean. Keep
            // rules covering our JNI bootstrap (`com.nllewellyn.nts.PlatformInit`),
            // verifier (`com.nllewellyn.nts.AndroidCertVerifier`), and
            // `FlutterPlugin` are auto-merged from the `nts` plugin's
            // `consumer-rules.pro`, so this app's `proguard-rules.pro`
            // only needs to carry rules specific to the example itself
            // (currently none beyond the default optimize file).
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }
}

flutter {
    source = "../.."
}
