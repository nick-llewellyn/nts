# R8 / ProGuard keep rules for the `nts` example app.
#
# Keep rules for our JNI bootstrap (`com.nllewellyn.nts.PlatformInit`),
# certificate verifier (`com.nllewellyn.nts.AndroidCertVerifier`), and
# `FlutterPlugin` are contributed by the `nts` plugin itself via
# `consumer-rules.pro` and merged into this app's R8 config automatically.
#
# This file is retained as a hook for any rules that are specific to the
# example application and not appropriate to ship inside the plugin.
# Currently empty; the `release` build still references it from
# `app/build.gradle.kts::proguardFiles(...)` so an example-only rule can
# be added without revisiting the Gradle wiring.
