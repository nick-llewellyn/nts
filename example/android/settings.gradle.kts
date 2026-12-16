pluginManagement {
    val flutterSdkPath =
        run {
            val properties = java.util.Properties()
            file("local.properties").inputStream().use { properties.load(it) }
            val flutterSdkPath = properties.getProperty("flutter.sdk")
            require(flutterSdkPath != null) { "flutter.sdk not set in local.properties" }
            flutterSdkPath
        }

    includeBuild("$flutterSdkPath/packages/flutter_tools/gradle")

    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

plugins {
    id("dev.flutter.flutter-plugin-loader") version "1.0.0"
    id("com.android.application") version "9.3.1" apply false
    // Flutter 3.47 checks Kotlin even in built-in mode. AGP alone supplies
    // 2.2.10, below its 2.2.20 minimum. Keep this classpath pin without
    // applying the standalone Kotlin plugin to the app.
    id("org.jetbrains.kotlin.android") version "2.3.20" apply false
}

include(":app")
