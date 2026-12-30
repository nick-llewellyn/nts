#!/bin/sh
# Functional tests for the Kotlin-Gradle-Plugin gate in
# android/build.gradle.kts.
#
# Configures the `:nts` Android module standalone -- no Flutter app, no
# Flutter Gradle Plugin -- across the `android.newDsl` /
# `android.builtInKotlin` matrix, and asserts on configuration outcome
# plus whether the standalone KGP ended up applied.
#
# The example app cannot cover this: `:app` fails to configure under
# `android.newDsl=true` because the Flutter Gradle Plugin resolves the
# legacy `BaseExtension` with a non-null assertion (flutter/flutter#180137).
# Isolating the module is what makes the `newDsl=true` legs testable
# ahead of that upstream work. See NTS-162.
#
# The matrix only configures the module (`:nts:tasks`); compiling would
# pull in the Flutter embedding, which is the host app's to provide.
# Configuring never resolves dependencies, so two further checks resolve
# the module's runtime classpath with only `google()` and `mavenCentral()`
# (under both `RepositoriesMode.FAIL_ON_PROJECT_REPOS` and Flutter's
# `allprojects` layout) and assert that no `rustls-platform-verifier` AAR
# is pulled in and that the bundled `network_security_config.xml` is valid.
#
# Requires: a JDK, an Android SDK (ANDROID_HOME or ANDROID_SDK_ROOT),
# and Gradle -- either the example app's wrapper, if a local Flutter build
# has materialised it, or `gradle` on PATH.
#
# Run locally:  sh tool/test_android_kgp_gate.sh
# JVM startup & Rust-derived JNI lookup regression (JDK, kotlinc, cc, python3; no Gradle or SDK):
#   sh tool/test_android_kgp_gate.sh --test-startup
set -eu

REPO_ROOT=$(git rev-parse --show-toplevel)
EXAMPLE_ANDROID="$REPO_ROOT/example/android"
WORK_DIR=$(mktemp -d 2>/dev/null || mktemp -d -t ntsgate)
trap 'rm -rf "$WORK_DIR"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [ "${1:-}" = --test-startup ]; then
  # Exercise the actual registration, JNI lookup, and invocation contract, not
  # a copy of the latch. First verify the Rust <-> Kotlin <-> consumer-rules.pro
  # contract, XML policy pins, and unit/negative test suite, then generate the C
  # JNI library's exported symbol, class name, and GetStaticMethodID descriptors
  # directly from rust/src/android_init.rs so renaming a method or changing a
  # signature on either side fails real JVM JNI resolution.
  python3 "$REPO_ROOT/tool/check_android_jni_contract.py" check-rules
  python3 "$REPO_ROOT/tool/check_android_jni_contract.py" check-xml
  python3 -m unittest discover -s "$REPO_ROOT/tool" -p "test_check_android_jni_contract.py"
  case $(uname -s) in
    Darwin) os=darwin; suffix=dylib; link=-dynamiclib ;;
    Linux) os=linux; suffix=so; link=-shared ;;
    *) echo 'startup fixture requires Linux or macOS' >&2; exit 1 ;;
  esac
  cd "$WORK_DIR"
  python3 "$REPO_ROOT/tool/check_android_jni_contract.py" emit-jni-spec > jni_spec.json
  python3 - jni_spec.json > linked.c <<'PY'
import json, sys

spec = json.load(open(sys.argv[1], encoding="utf-8"))
export = spec["native_exports"][0]
bootstrap_calls = spec["bootstrap_calls"]
if len(bootstrap_calls) != 2:
    raise SystemExit(f"expected 2 bootstrap calls in jni_spec.json, got {bootstrap_calls}")
get_cl_call, load_cls_call = bootstrap_calls
verifier_cls = spec["verifier_class"]
methods = spec["static_methods"]
by_name = {m["method_name"]: m for m in methods}

def c_str(s: str) -> str:
    return json.dumps(s)

c_param_list = ", ".join(export["c_params"])
context_arg = export["c_params"][2].split()[-1]

checks = []
for m in methods:
    checks.append(
        f'    if ((*env)->GetStaticMethodID(env, verifier_cls, {c_str(m["method_name"])}, {c_str(m["jni_descriptor"])}) == NULL) {{\n'
        f'        (*env)->ExceptionDescribe(env);\n'
        f'        (*env)->ExceptionClear(env);\n'
        f'        fprintf(stderr, "JNI lookup failed for {verifier_cls}.{m["method_name"]}{m["jni_descriptor"]}\\n");\n'
        f'        return JNI_FALSE;\n'
        f'    }}'
    )

is_avail = by_name["isAvailable"]
verify_chain = by_name["verifyCertificateChain"]

print(f'''#include <jni.h>
#include <stdio.h>
#include <string.h>

JNIEXPORT {export["c_return"]} JNICALL {export["symbol"]}(
    {c_param_list}) {{
    (void)cls;
    if ({context_arg} == NULL) return JNI_FALSE;

    jclass ctx_cls = (*env)->GetObjectClass(env, {context_arg});
    jmethodID get_cl = (*env)->GetMethodID(env, ctx_cls, {c_str(get_cl_call["method_name"])}, {c_str(get_cl_call["jni_descriptor"])});
    if (get_cl == NULL) {{
        (*env)->ExceptionDescribe(env);
        (*env)->ExceptionClear(env);
        return JNI_FALSE;
    }}
    jobject loader = (*env)->CallObjectMethod(env, {context_arg}, get_cl);
    if (loader == NULL || (*env)->ExceptionCheck(env)) {{
        (*env)->ExceptionDescribe(env);
        (*env)->ExceptionClear(env);
        return JNI_FALSE;
    }}

    jclass loader_cls = (*env)->GetObjectClass(env, loader);
    jmethodID load_cls = (*env)->GetMethodID(env, loader_cls, {c_str(load_cls_call["method_name"])}, {c_str(load_cls_call["jni_descriptor"])});
    if (load_cls == NULL) {{
        (*env)->ExceptionDescribe(env);
        (*env)->ExceptionClear(env);
        return JNI_FALSE;
    }}
    jstring cls_name = (*env)->NewStringUTF(env, {c_str(verifier_cls)});
    jclass verifier_cls = (jclass)(*env)->CallObjectMethod(env, loader, load_cls, cls_name);
    if (verifier_cls == NULL || (*env)->ExceptionCheck(env)) {{
        (*env)->ExceptionDescribe(env);
        (*env)->ExceptionClear(env);
        return JNI_FALSE;
    }}

{chr(10).join(checks)}

    // Exercise real JNI invocation of isAvailable() and verifyCertificateChain(...).
    jmethodID is_avail_mid = (*env)->GetStaticMethodID(
        env, verifier_cls, {c_str(is_avail["method_name"])}, {c_str(is_avail["jni_descriptor"])});
    jboolean available = (*env)->CallStaticBooleanMethod(env, verifier_cls, is_avail_mid);
    if ((*env)->ExceptionCheck(env) || !available) {{
        (*env)->ExceptionDescribe(env);
        (*env)->ExceptionClear(env);
        fprintf(stderr, "JNI isAvailable() returned false or threw\\n");
        return JNI_FALSE;
    }}

    jmethodID verify_mid = (*env)->GetStaticMethodID(
        env, verifier_cls, {c_str(verify_chain["method_name"])}, {c_str(verify_chain["jni_descriptor"])});
    jstring host = (*env)->NewStringUTF(env, "example.com");
    jclass byte_arr_cls = (*env)->FindClass(env, "[B");
    if (byte_arr_cls == NULL) return JNI_FALSE;
    jobjectArray empty_chain = (*env)->NewObjectArray(env, 0, byte_arr_cls, NULL);
    if (empty_chain == NULL) return JNI_FALSE;
    jstring verdict = (jstring)(*env)->CallStaticObjectMethod(
        env, verifier_cls, verify_mid, host, NULL, (jlong)0, (jlong)-1, empty_chain);
    if (verdict == NULL || (*env)->ExceptionCheck(env)) {{
        (*env)->ExceptionDescribe(env);
        (*env)->ExceptionClear(env);
        fprintf(stderr, "JNI verifyCertificateChain(...) threw or returned null\\n");
        return JNI_FALSE;
    }}
    const char *utf = (*env)->GetStringUTFChars(env, verdict, NULL);
    int ok = (utf != NULL && strncmp(utf, "6:", 2) == 0);
    if (!ok) {{
        fprintf(stderr, "Unexpected verifyCertificateChain empty-chain verdict: %s\\n", utf ? utf : "<null>");
    }}
    if (utf != NULL) (*env)->ReleaseStringUTFChars(env, verdict, utf);
    return ok ? JNI_TRUE : JNI_FALSE;
}}
''')
PY
  cc -fPIC "$link" -x c /dev/null -o "libnts_rust.$suffix"
  cc -fPIC "$link" -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/$os" \
    linked.c -o "liblinked.$suffix"
  cat > Registration.kt <<'EOF'
package io.flutter.embedding.engine.plugins
import android.content.Context
import android.util.Log
import com.nllewellyn.nts.NtsPlugin
import nts.test.stubs.StubAndroidCAStore
interface FlutterPlugin {
    class FlutterPluginBinding(val applicationContext: Context)
    fun onAttachedToEngine(binding: FlutterPluginBinding)
    fun onDetachedFromEngine(binding: FlutterPluginBinding)
}
fun main() {
    var errors = 0
    Log.onError = { _, _, cause ->
        check(cause is UnsatisfiedLinkError && "nativeInit" in cause.message.orEmpty())
        errors++
    }
    Log.onWarn = { _, message -> error(message) }
    StubAndroidCAStore.registerProvider()
    val context = Context()
    val binding = FlutterPlugin.FlutterPluginBinding(context)
    NtsPlugin().onAttachedToEngine(binding)
    check(errors == 1 && context.reads == 1)
    System.loadLibrary("linked")
    NtsPlugin().onAttachedToEngine(binding)
    check(errors == 1 && context.reads == 2)
    NtsPlugin().onAttachedToEngine(binding)
    check(errors == 1 && context.reads == 2)
    println("PASS: missing JNI symbol, Rust-derived JNI lookup & invocation, retry, duplicate registration")
}
EOF
  stubs="$REPO_ROOT/tool/android_jvm_stubs"
  src="$REPO_ROOT/android/src/main/kotlin/com/nllewellyn/nts"
  kotlinc "$stubs/Context.kt" "$stubs/Log.kt" "$stubs/SystemClock.kt" \
    "$stubs/TrustManager.kt" "$stubs/StubAndroidCAStore.kt" Registration.kt \
    "$src/NtsPlugin.kt" "$src/PlatformInit.kt" \
    "$src/AndroidCertVerifier.kt" "$src/RevocationCheck.kt" \
    -include-runtime -d registration.jar
  java -Djava.library.path=. -jar registration.jar
  exit 0
fi

SDK_DIR=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}
if [ -z "$SDK_DIR" ]; then
  echo "ERROR: set ANDROID_HOME or ANDROID_SDK_ROOT to an Android SDK" >&2
  exit 1
fi

# Match the example's AGP, Kotlin classpath pin and Gradle wrapper.
AGP_VERSION=$(sed -n 's/.*id("com.android.application") version "\([^"]*\)".*/\1/p' \
  "$EXAMPLE_ANDROID/settings.gradle.kts")
KGP_VERSION=$(sed -n 's/.*id("org.jetbrains.kotlin.android") version "\([^"]*\)".*/\1/p' \
  "$EXAMPLE_ANDROID/settings.gradle.kts")
[ -n "$AGP_VERSION" ] && [ -n "$KGP_VERSION" ] || {
  echo "ERROR: could not read AGP/KGP versions from $EXAMPLE_ANDROID/settings.gradle.kts" >&2
  exit 1
}
GRADLE_VERSION=$(sed -n 's/.*distributions\/gradle-\([0-9.]*\)-.*\.zip/\1/p' \
  "$EXAMPLE_ANDROID/gradle/wrapper/gradle-wrapper.properties")
echo "AGP $AGP_VERSION / KGP $KGP_VERSION / Gradle ${GRADLE_VERSION:-unknown}"

# The example app's `gradlew` and `gradle-wrapper.jar` are gitignored
# (Flutter's own `.gitignore` for generated app scaffolding), so a fresh
# checkout has no wrapper to reuse. Prefer it when a local Flutter run
# has materialised it -- that is the exact toolchain the repo builds
# with -- and fall back to a `gradle` on PATH otherwise, which is how
# CI runs (the workflow installs the version parsed above).
if [ -x "$EXAMPLE_ANDROID/gradlew" ]; then
  GRADLE="$EXAMPLE_ANDROID/gradlew"
elif command -v gradle >/dev/null 2>&1; then
  GRADLE=$(command -v gradle)
else
  echo "ERROR: no Gradle available. Run 'flutter build apk --config-only' in" >&2
  echo "       example/ to materialise the wrapper, or install Gradle" >&2
  echo "       ${GRADLE_VERSION:-9.x} on PATH." >&2
  exit 1
fi
echo "using $GRADLE"

# A project directory does not isolate the version-wide daemon registry.
# Use only single-use builds, never stop processes from other builds.
run_gradle() {
  "$GRADLE" --no-daemon -p "$WORK_DIR" "$@" --console=plain
}

printf 'sdk.dir=%s\n' "$SDK_DIR" > "$WORK_DIR/local.properties"

# The example declares KGP on the classpath without applying it. Also
# cover built-in hosts that rely only on the Kotlin version in AGP.
# Enforce RepositoriesMode.FAIL_ON_PROJECT_REPOS here so any accidental
# project-level repository added to android/build.gradle.kts fails every leg.
write_settings() {
  kgp_declaration=''
  if [ "$1" = pinned ]; then
    kgp_declaration="    id(\"org.jetbrains.kotlin.android\") version \"$KGP_VERSION\" apply false"
  fi
  repo_mode=${2:-fail_on_project}
  repo_block=''
  if [ "$repo_mode" = fail_on_project ]; then
    repo_block='dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}'
  fi
  cat > "$WORK_DIR/settings.gradle.kts" <<EOF
pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

$repo_block

plugins {
    id("com.android.library") version "$AGP_VERSION" apply false
$kgp_declaration
}

include(":nts")
project(":nts").projectDir = file("$REPO_ROOT/android")

// Reports whether the conditional \`pluginManager.apply\` in the module
// actually fired, which the gate's outcome alone does not reveal.
gradle.projectsEvaluated {
    val nts = rootProject.project(":nts")
    val applied = nts.plugins.hasPlugin("org.jetbrains.kotlin.android")
    println("NTS_PROBE kgp=\$applied")

    // Resolving the runtime classpath proves :nts needs no third-party
    // Maven repo and pulls no rustls-platform-verifier AAR.
    val runtime = nts.configurations.getByName("releaseRuntimeClasspath")
    nts.tasks.register("ntsProbeRuntimeClasspath") {
        doLast {
            runtime.files.forEach { println("NTS_PROBE artifact=\${it.name}") }
            println("NTS_PROBE classpath_resolved=true")
        }
    }
}
EOF
}

pass=0
fail=0

# probe <newDsl> <builtInKotlin> <expect: ok|reject> <expect-kgp: true|false|->
probe() {
  new_dsl=$1; built_in=$2; expect=$3; expect_kgp=$4
  label="newDsl=$new_dsl builtInKotlin=$built_in"
  cat > "$WORK_DIR/gradle.properties" <<EOF
android.useAndroidX=true
android.newDsl=$new_dsl
android.builtInKotlin=$built_in
EOF
  out="$WORK_DIR/out.txt"
  set +e
  run_gradle :nts:tasks >"$out" 2>&1
  rc=$?
  set -e

  case "$expect" in
    ok)
      if [ "$rc" -eq 0 ]; then
        pass=$((pass + 1)); echo "  PASS: $label configures"
      else
        fail=$((fail + 1)); echo "  FAIL: $label expected to configure (rc=$rc)" >&2
        sed 's/^/    | /' "$out" >&2
        return
      fi
      if grep -qF "NTS_PROBE kgp=$expect_kgp" "$out"; then
        pass=$((pass + 1)); echo "  PASS: $label KGP applied=$expect_kgp"
      else
        fail=$((fail + 1)); echo "  FAIL: $label expected KGP applied=$expect_kgp" >&2
        grep -F 'NTS_PROBE' "$out" >&2 || echo "    (no NTS_PROBE marker)" >&2
      fi
      ;;
    reject)
      if [ "$rc" -ne 0 ]; then
        pass=$((pass + 1)); echo "  PASS: $label rejected"
      else
        fail=$((fail + 1)); echo "  FAIL: $label expected rejection, rc=0" >&2
      fi
      # The point of the gate: an actionable message instead of KGP's
      # opaque BaseExtension ClassCastException.
      if grep -qF 'android.newDsl=true requires android.builtInKotlin=true' "$out"; then
        pass=$((pass + 1)); echo "  PASS: $label reports the gate message"
      else
        fail=$((fail + 1)); echo "  FAIL: $label missing gate message" >&2
        sed 's/^/    | /' "$out" >&2
      fi
      ;;
  esac
}

echo "=== :nts built-in Kotlin without a classpath pin ==="
write_settings unpinned
probe false true  ok     false

echo "=== :nts module configuration matrix with the example's pin ==="
write_settings pinned
probe true  true  ok     false
probe true  false reject -
probe false false ok     true
probe false true  ok     false

probe_classpath() {
  mode=$1
  out="$WORK_DIR/out.txt"
  set +e
  run_gradle :nts:ntsProbeRuntimeClasspath >"$out" 2>&1
  rc=$?
  set -e
  if [ "$rc" -eq 0 ] && grep -qxF 'NTS_PROBE classpath_resolved=true' "$out" \
    && ! grep -qF 'rustls-platform-verifier' "$out"; then
    pass=$((pass + 1)); echo "  PASS: resolves runtime classpath under $mode without verifier AAR"
  else
    fail=$((fail + 1)); echo "  FAIL: runtime classpath check failed under $mode (rc=$rc)" >&2
    sed 's/^/    | /' "$out" >&2
  fi
}

echo
echo "=== Runtime classpath under RepositoriesMode.FAIL_ON_PROJECT_REPOS ==="
cat > "$WORK_DIR/gradle.properties" <<EOF
android.useAndroidX=true
android.newDsl=false
android.builtInKotlin=false
EOF
probe_classpath FAIL_ON_PROJECT_REPOS

echo
echo "=== Runtime classpath under Flutter allprojects repositories ==="
write_settings pinned allprojects
cat > "$WORK_DIR/build.gradle.kts" <<'EOF'
allprojects {
    repositories {
        google()
        mavenCentral()
    }
}
EOF
probe_classpath allprojects

echo
echo "=== Bundled network_security_config.xml XML policy check ==="
out="$WORK_DIR/out.txt"
set +e
python3 "$REPO_ROOT/tool/check_android_jni_contract.py" check-xml >"$out" 2>&1
rc=$?
set -e
if [ "$rc" -eq 0 ] && grep -qF 'Android XML policy verified:' "$out"; then
  pass=$((pass + 1)); echo "  PASS: XML-parsed manifest wiring and pinned domain policy fixture"
else
  fail=$((fail + 1)); echo "  FAIL: bundled network_security_config.xml / AndroidManifest.xml validation failed (rc=$rc)" >&2
  sed 's/^/    | /' "$out" >&2
fi

echo
echo "passed: $pass  failed: $fail"
[ "$fail" -eq 0 ] || exit 1
