//! Android-only JNI bootstrap for `rustls-platform-verifier`.
//!
//! The platform verifier delegates X.509 chain validation to the Android
//! system's `X509TrustManager`. To do that it has to call into the JVM, so
//! the crate requires a one-time initialization step from a JNI entry
//! point. The JVM hands that entry point an unowned [`jni::EnvUnowned`]
//! handle and an [`android.content.Context`] reference; we upgrade the
//! handle to an owned [`jni::Env`] via `EnvUnowned::with_env` and pass that
//! owned env to `init_with_env`. Because upstream `rustls-platform-verifier`
//! panics on the first certificate check if invoked uninitialized,
//! `nts/ke.rs::build_tls_config_with_policy` checks
//! `TRUST_STATE.android_platform_init_succeeded()` before constructing the
//! platform verifier: when unset, `TrustMode.platformWithFallback` falls back
//! to `webpki-roots` and `TrustMode.platformOnly` surfaces
//! `NtsError.trustBackendUnavailable` instead of panicking.
//!
//! # Wire contract
//!
//! This module exports a single JNI symbol mangled for the Kotlin class
//! `com.nllewellyn.nts.PlatformInit` declaring
//!
//! ```kotlin
//! external fun nativeInit(context: Context): Boolean
//! ```
//!
//! The Kotlin counterpart ships inside the `nts` Flutter plugin's own
//! Android library module (`android/src/main/kotlin/com/nllewellyn/nts/PlatformInit.kt`)
//! and is registered on the host app automatically via the plugin's
//! `NtsPlugin.onAttachedToEngine` hook. Consumers do not have to declare or
//! call anything themselves — adding `nts` to `pubspec.yaml` is sufficient.
//!
//! The FQDN is intentionally neutral (under the maintainer's reverse-DNS
//! rather than the example app's package) so the Rust crate ships a stable
//! ABI that does not change when the example app is rebranded.
//!
//! [`PlatformInit.kt`]: ../../android/src/main/kotlin/com/nllewellyn/nts/PlatformInit.kt

use jni::objects::{JClass, JObject};
use jni::sys::jboolean;
use jni::EnvUnowned;

use crate::nts::trust_state::TRUST_STATE;

/// JNI entry point invoked by `com.nllewellyn.nts.PlatformInit.nativeInit`.
///
/// Returns `true` when the verifier was initialized successfully or was
/// already initialized by a previous call, and `false` when the underlying
/// call to `rustls_platform_verifier::android::init_with_env` returned an
/// error (e.g. the supplied object did not implement `getClassLoader`). The
/// Kotlin side surfaces the boolean to the host app as a non-fatal warning
/// so a failed bootstrap triggers the `TrustMode`-governed path in
/// `nts/ke.rs::build_tls_config_with_policy` (`webpki-roots` fallback under
/// `TrustMode.platformWithFallback`, or `NtsError.trustBackendUnavailable`
/// under `TrustMode.platformOnly`) rather than crashing the process.
///
/// # Safety
///
/// Called by the JVM with a valid `JNIEnv*` and a non-null `Context`. The
/// unowned environment handle is bound to the calling thread; we upgrade it
/// to an owned `Env` via `EnvUnowned::with_env` for the duration of the call
/// and do not retain it past return.
/// `rustls_platform_verifier::android::init_with_env` upgrades the supplied
/// `JObject` to a `GlobalRef` internally before the function returns, so the
/// local reference passed in is safe to drop on return.
#[expect(
    unsafe_code,
    reason = "JNI entry points require a stable C ABI symbol the JVM \
              linker resolves by mangled class name; the duplicate-symbol \
              concern the `unsafe_code` lint warns about does not apply \
              here because the symbol is FQDN-namespaced under \
              `com.nllewellyn.nts.PlatformInit` and has no plausible \
              duplicate across this crate's deps. Remove if Rust ever \
              ships a built-in JNI attribute that handles symbol export \
              internally."
)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_nllewellyn_nts_PlatformInit_nativeInit<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    context: JObject<'local>,
) -> jboolean {
    // `jni` 0.22 split the old `JNIEnv` into `Env` (owned) and `EnvUnowned`
    // (the unowned handle a JVM native-method entry point receives), and
    // `init_with_env` now requires `&mut Env`. Upgrade the unowned handle to
    // an owned `Env` via `with_env`. The closure maps every outcome to
    // `Ok(bool)`, so the `ThrowRuntimeExAndDefault` error policy below is
    // inert: a failed bootstrap must reach Kotlin as `false` (non-fatal;
    // `nts/ke.rs::build_tls_config_with_policy` then applies the caller's
    // `TrustMode` — `webpki-roots` fallback under `PlatformWithFallback`, or
    // `NtsError::TrustBackendUnavailable` under `PlatformOnly`) rather than
    // throwing a Java exception.
    env.with_env(|env| -> jni::errors::Result<bool> {
        match rustls_platform_verifier::android::init_with_env(env, context) {
            Ok(()) => {
                // Latch the process-wide flag (with `Release` ordering) so
                // `nts/ke.rs::build_tls_config_inner` knows the platform
                // verifier is initialized and `nts_trust_status()` reports
                // the JNI bootstrap as successful for the rest of the process
                // lifetime. The underlying `init_with_env` is itself
                // `OnceCell`-guarded, so re-entry from a second JNI call after
                // a successful first call is idempotent on both sides.
                TRUST_STATE.record_android_init_success();
                Ok(true)
            }
            Err(_) => Ok(false),
        }
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}
