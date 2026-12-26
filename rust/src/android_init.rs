//! Android-only JNI bootstrap and TLS server-certificate verifier.
//!
//! Delegating X.509 chain validation to Android's Conscrypt
//! `X509TrustManagerExtensions` requires calling into the JVM from native
//! Rust threads. The JVM invokes [`Java_com_nllewellyn_nts_PlatformInit_nativeInit`]
//! once during Flutter plugin registration (with an unowned [`jni::EnvUnowned`]
//! and an `android.content.Context`); we resolve
//! `com.nllewellyn.nts.AndroidCertVerifier` through the context's class loader
//! and retain a [`JavaVM`] handle plus a [`Global`] class reference.
//!
//! `nts/ke.rs::build_tls_config_with_policy` checks
//! `TRUST_STATE.android_platform_init_succeeded()` before constructing
//! [`crate::nts::hybrid_verifier::HybridVerifier`]: when unset,
//! `TrustMode.platformWithFallback` falls back to `webpki-roots` and
//! `TrustMode.platformOnly` surfaces `NtsError.trustBackendUnavailable`.
//!
//! # Wire contract
//!
//! From Kotlin to Rust, this module exports one JNI symbol mangled for
//! `com.nllewellyn.nts.PlatformInit`:
//!
//! ```kotlin
//! external fun nativeInit(context: Context): Boolean
//! ```
//!
//! From Rust to Kotlin, [`AndroidPlatformVerifier`] and
//! [`Java_com_nllewellyn_nts_PlatformInit_nativeInit`] call two static methods
//! of `com.nllewellyn.nts.AndroidCertVerifier` ([`AndroidCertVerifier.kt`]):
//!
//! ```kotlin
//! @JvmStatic fun isAvailable(): Boolean
//! @JvmStatic fun verifyCertificateChain(
//!     host: String,
//!     ocspResponse: ByteArray?,
//!     nowMs: Long,
//!     timeoutMs: Long,
//!     chain: Array<ByteArray>,
//! ): String
//! ```
//!
//! The class name, method names, and signatures are repeated here and in
//! `android/consumer-rules.pro`. Change both together.
//!
//! [`AndroidCertVerifier.kt`]: ../../android/src/main/kotlin/com/nllewellyn/nts/AndroidCertVerifier.kt

use std::sync::{Arc, OnceLock};

use jni::objects::{Global, JByteArray, JClass, JObject, JObjectArray, JString, JValue};
use jni::sys::jboolean;
use jni::{jni_sig, jni_str, Env, EnvUnowned, JavaVM};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error, OtherError, PeerIncompatible, SignatureScheme};

use crate::nts::hybrid_verifier::{
    parse_android_verifier_response, DeadlineBudget, VerifierTimedOut, NATIVE_VERIFIER_JNI_MARKER,
};
use crate::nts::trust_state::TRUST_STATE;

/// Retained JVM handle and class reference for
/// `com.nllewellyn.nts.AndroidCertVerifier`.
struct AndroidVerifierBridge {
    vm: JavaVM,
    class: Global<JClass<'static>>,
}

static ANDROID_VERIFIER: OnceLock<AndroidVerifierBridge> = OnceLock::new();

impl AndroidVerifierBridge {
    /// Resolve `com.nllewellyn.nts.AndroidCertVerifier` via
    /// `context.getClassLoader().loadClass(...)`. Using the application
    /// context's class loader both validates that `context` implements
    /// `getClassLoader` and resolves app classes reliably even if
    /// `PlatformInit.init` is invoked from a native-attached thread.
    fn load(env: &mut Env<'_>, context: &JObject<'_>) -> jni::errors::Result<Self> {
        if context.is_null() {
            return Err(jni::errors::Error::NullPtr("context"));
        }
        let class_loader = env
            .call_method(
                context,
                jni_str!("getClassLoader"),
                jni_sig!(() -> java.lang.ClassLoader),
                &[],
            )?
            .l()?;
        if class_loader.is_null() {
            return Err(jni::errors::Error::NullPtr("classLoader"));
        }
        let class_name = env.new_string("com.nllewellyn.nts.AndroidCertVerifier")?;
        let loaded = env
            .call_method(
                &class_loader,
                jni_str!("loadClass"),
                jni_sig!((java.lang.String) -> java.lang.Class),
                &[JValue::from(&class_name)],
            )?
            .l()?;
        let class = env.cast_local::<JClass>(loaded)?;
        // Eagerly check that `AndroidCAStore` and `X509TrustManagerExtensions`
        // can initialize now, so missing/broken trust stores fail bootstrap and
        // route through the existing build-time `TrustMode` handling
        // (`webpkiRoots` under `PlatformWithFallback`,
        // `TrustBackendUnavailable` under `PlatformOnly`).
        let available = env
            .call_static_method(
                &class,
                jni_str!("isAvailable"),
                jni_sig!(() -> jboolean),
                &[],
            )?
            .z()?;
        if !available {
            return Err(jni::errors::Error::NullPtr(
                "AndroidCertVerifier system trust store",
            ));
        }
        Ok(Self {
            vm: env.get_java_vm()?,
            class: env.new_global_ref(class)?,
        })
    }

    fn verify(
        &self,
        host: &str,
        ocsp_response: &[u8],
        now_ms: i64,
        timeout_ms: i64,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> jni::errors::Result<String> {
        self.vm.attach_current_thread_for_scope(|env| {
            let answer = self.call(
                env,
                host,
                ocsp_response,
                now_ms,
                timeout_ms,
                end_entity,
                intermediates,
            );
            if answer.is_err() {
                // Clear any pending Java exception so it cannot surface on an
                // unrelated JNI call later made by this thread.
                env.exception_describe();
                env.exception_clear();
            }
            answer
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "1:1 mirror of the JNI method signature on \
                  com.nllewellyn.nts.AndroidCertVerifier.verifyCertificateChain"
    )]
    fn call(
        &self,
        env: &mut Env<'_>,
        host: &str,
        ocsp_response: &[u8],
        now_ms: i64,
        timeout_ms: i64,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> jni::errors::Result<String> {
        let host_str = env.new_string(host)?;
        let ocsp_arr = if ocsp_response.is_empty() {
            JByteArray::null()
        } else {
            env.byte_array_from_slice(ocsp_response)?
        };
        let chain =
            JObjectArray::<JByteArray>::new(env, intermediates.len() + 1, &JByteArray::null())?;
        for (i, cert) in std::iter::once(end_entity).chain(intermediates).enumerate() {
            let der = env.byte_array_from_slice(cert)?;
            chain.set_element(env, i, &der)?;
        }
        let raw = env
            .call_static_method(
                &self.class,
                jni_str!("verifyCertificateChain"),
                jni_sig!((java.lang.String, byte[], jlong, jlong, byte[][]) -> java.lang.String),
                &[
                    JValue::from(&host_str),
                    JValue::from(&ocsp_arr),
                    JValue::Long(now_ms),
                    JValue::Long(timeout_ms),
                    JValue::from(&JObject::from(chain)),
                ],
            )?
            .l()?;
        if raw.is_null() {
            return Err(jni::errors::Error::NullPtr("verifyCertificateChain result"));
        }
        let jstr = env.cast_local::<JString>(raw)?;
        jstr.try_to_string(env)
    }
}

/// Android [`ServerCertVerifier`] backed by Conscrypt
/// (`X509TrustManagerExtensions` + `OpenSSLX509CRL`) via
/// `com.nllewellyn.nts.AndroidCertVerifier`, bounded by [`DeadlineBudget`].
#[derive(Debug)]
pub(crate) struct AndroidPlatformVerifier {
    crypto_provider: Arc<CryptoProvider>,
    budget: Arc<DeadlineBudget>,
}

impl AndroidPlatformVerifier {
    pub(crate) fn new(crypto_provider: Arc<CryptoProvider>, budget: Arc<DeadlineBudget>) -> Self {
        Self {
            crypto_provider,
            budget,
        }
    }
}

impl ServerCertVerifier for AndroidPlatformVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // Check DER framing and hostname/SAN matching in Rust before crossing
        // JNI or issuing any outbound CRL download. Android's
        // `X509TrustManagerExtensions.checkServerTrusted` does not check
        // hostname matching, and rejecting mismatches up front prevents a peer
        // presenting a certificate for another domain from triggering a CRL
        // request to that certificate's distribution point.
        let parsed = rustls::server::ParsedCertificate::try_from(end_entity)?;
        rustls::client::verify_server_name(&parsed, server_name)?;

        let timeout_ms = self.budget.remaining_ms();
        if timeout_ms < 0 {
            return Err(Error::Other(OtherError(Arc::new(VerifierTimedOut))));
        }

        let now_ms: i64 = now
            .as_secs()
            .checked_mul(1_000)
            .and_then(|ms| i64::try_from(ms).ok())
            .ok_or(Error::FailedToGetCurrentTime)?;

        let Some(bridge) = ANDROID_VERIFIER.get() else {
            return Err(Error::General(format!(
                "{NATIVE_VERIFIER_JNI_MARKER}: AndroidCertVerifier is not initialized"
            )));
        };

        let host = server_name.to_str();
        let host = host.strip_suffix('.').unwrap_or(&host);

        let raw = bridge
            .verify(
                host,
                ocsp_response,
                now_ms,
                timeout_ms,
                end_entity,
                intermediates,
            )
            .map_err(map_bridge_jni_error)?;

        parse_android_verifier_response(&raw)
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::PeerIncompatible(
            PeerIncompatible::Tls12NotOfferedOrEnabled,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.crypto_provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.crypto_provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Returns `true` only when `err` represents a JNI bridge or symbol
/// availability failure (missing/unlinked class or method, detached/unavailable
/// JVM, or unsupported JNI version). Java exceptions thrown while running
/// `AndroidCertVerifier` (`JavaException`, `ExceptionInInitializer`,
/// `CaughtJavaException`), null return values, and argument/type mismatches
/// return `false` so they fail closed without triggering `HybridVerifier`'s
/// `webpki-roots` fallback.
fn is_jni_availability_error(err: &jni::errors::Error) -> bool {
    use jni::errors::{Error as JniErr, JniError};
    matches!(
        err,
        JniErr::UninitializedJavaVM
            | JniErr::ClassNotFound { .. }
            | JniErr::NoClassDefFound { .. }
            | JniErr::ClassFormatError
            | JniErr::ClassCircularityError
            | JniErr::LinkageError { .. }
            | JniErr::MethodNotFound { .. }
            | JniErr::NoSuchMethod(_)
            | JniErr::FieldNotFound { .. }
            | JniErr::EnvMethodNotFound(_)
            | JniErr::UnsupportedVersion
            | JniErr::JniCall(
                JniError::Unknown
                    | JniError::ThreadDetached
                    | JniError::WrongVersion
                    | JniError::Other(_),
            )
    )
}

fn map_bridge_jni_error(err: jni::errors::Error) -> Error {
    if is_jni_availability_error(&err) {
        Error::General(format!("{NATIVE_VERIFIER_JNI_MARKER}: {err}"))
    } else {
        Error::General(format!("Android certificate verifier failed: {err}"))
    }
}

/// JNI entry point invoked by `com.nllewellyn.nts.PlatformInit.nativeInit`.
///
/// Returns `true` when `com.nllewellyn.nts.AndroidCertVerifier` was resolved
/// and reported [`isAvailable()`] == `true` (or was already initialized by a
/// previous call), and `false` when the supplied `Context` or class loader
/// could not resolve the verifier class or Android's system trust store was
/// unavailable. A `false` return is non-fatal:
/// `nts/ke.rs::build_tls_config_with_policy` then applies the caller's
/// `TrustMode` (`webpki-roots` fallback under `TrustMode.platformWithFallback`,
/// or `NtsError.trustBackendUnavailable` under `TrustMode.platformOnly`).
///
/// # Safety
///
/// Called by the JVM with a valid `JNIEnv*` and a `Context` jobject. The
/// unowned environment handle is upgraded to an owned [`Env`] via
/// [`EnvUnowned::with_env`] for the duration of the call and is not retained
/// past return.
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
    env.with_env(|env| -> jni::errors::Result<bool> {
        if ANDROID_VERIFIER.get().is_some() {
            TRUST_STATE.record_android_init_success();
            return Ok(true);
        }
        match AndroidVerifierBridge::load(env, &context) {
            Ok(bridge) => {
                // Populate the verifier bridge before latching the readiness
                // flag (Release ordering) so any thread that observes the
                // latch also observes the initialized bridge.
                let _ = ANDROID_VERIFIER.set(bridge);
                TRUST_STATE.record_android_init_success();
                Ok(true)
            }
            Err(e) => {
                env.exception_describe();
                env.exception_clear();
                log::warn!(target: "nts::android", "AndroidCertVerifier did not load: {e}");
                Ok(false)
            }
        }
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[cfg(test)]
mod tests {
    use super::*;
    use jni::errors::{Error as JniErr, JniError};

    #[test]
    fn jni_availability_errors_are_marked_for_fallback() {
        let availability = [
            JniErr::UninitializedJavaVM,
            JniErr::ClassNotFound {
                name: "com.nllewellyn.nts.AndroidCertVerifier".to_owned(),
            },
            JniErr::NoSuchMethod("verifyCertificateChain".to_owned()),
            JniErr::MethodNotFound {
                name: "verifyCertificateChain".to_owned(),
                sig: "()Ljava/lang/String;".to_owned(),
            },
            JniErr::JniCall(JniError::ThreadDetached),
        ];
        for err in availability {
            assert!(is_jni_availability_error(&err));
            let mapped = map_bridge_jni_error(err);
            assert!(
                matches!(mapped, Error::General(ref msg) if msg.contains(NATIVE_VERIFIER_JNI_MARKER))
            );
        }
    }

    #[test]
    fn java_exceptions_and_null_returns_fail_closed_without_marker() {
        let non_availability = [
            JniErr::JavaException,
            JniErr::ExceptionInInitializer { exception: None },
            JniErr::NullPtr("verifyCertificateChain result"),
            JniErr::WrongObjectType,
            JniErr::JniCall(JniError::InvalidArguments),
            JniErr::JniCall(JniError::NoMemory),
            JniErr::SecurityViolation,
        ];
        for err in non_availability {
            assert!(!is_jni_availability_error(&err));
            let mapped = map_bridge_jni_error(err);
            assert!(
                matches!(mapped, Error::General(ref msg) if !msg.contains(NATIVE_VERIFIER_JNI_MARKER))
            );
        }
    }
}
