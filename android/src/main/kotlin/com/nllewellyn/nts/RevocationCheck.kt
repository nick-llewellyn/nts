package com.nllewellyn.nts

import android.net.http.X509TrustManagerExtensions
import java.security.KeyStore
import java.security.cert.CertPathValidator
import java.security.cert.CertPathValidatorException
import java.security.cert.CertificateFactory
import java.security.cert.PKIXBuilderParameters
import java.security.cert.PKIXRevocationChecker
import java.security.cert.X509Certificate
import java.util.EnumSet
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Tells a certificate Android knows to be revoked from one whose status it
 * could not determine.
 *
 * `rustls-platform-verifier` reports both as `Revoked`. They need opposite
 * answers: the first must be refused, while the second is an ordinary Let's
 * Encrypt certificate whose CRL could not be downloaded. Android gives the
 * reason in [CertPathValidatorException.getReason], which the verifier does
 * not pass on, so this repeats its revocation check and reads the reason.
 *
 * Called over JNI from `rust/src/android_init.rs`, only after the verifier
 * has reported `Revoked`. Android keeps a downloaded CRL, and remembers a
 * failed download, for 30 seconds, so the repeat rarely uses the network.
 */
internal object RevocationCheck {
    /**
     * Whether the leaf, `chain[0]`, is known to be revoked. Throws when the
     * chain cannot be checked at all; the caller refuses the certificate then.
     *
     * The options must stay the same as in the verifier's `CertificateVerifier`,
     * or the two checks could disagree for reasons other than the status.
     */
    @JvmStatic
    fun isRevoked(chain: Array<ByteArray>, host: String, ocspResponse: ByteArray?): Boolean {
        val factory = CertificateFactory.getInstance("X.509")
        val certificates = chain.map {
            factory.generateCertificate(it.inputStream()) as X509Certificate
        }

        val roots = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
        val trustManager = TrustManagerFactory
            .getInstance(TrustManagerFactory.getDefaultAlgorithm())
            .apply { init(roots) }
            .trustManagers
            .filterIsInstance<X509TrustManager>()
            .first()
        // Returns the chain in order, ending at the trust anchor.
        val path = X509TrustManagerExtensions(trustManager)
            .checkServerTrusted(certificates.toTypedArray(), "RSA", host)

        val validator = CertPathValidator.getInstance("PKIX")
        val checker = validator.revocationChecker as PKIXRevocationChecker
        checker.options = EnumSet.of(
            PKIXRevocationChecker.Option.SOFT_FAIL,
            PKIXRevocationChecker.Option.ONLY_END_ENTITY,
        )
        if (ocspResponse != null) {
            checker.ocspResponses = mapOf(certificates[0] to ocspResponse)
        }
        val parameters = PKIXBuilderParameters(roots, null).apply {
            certPathCheckers = listOf(checker)
            isRevocationEnabled = false
        }
        return try {
            validator.validate(factory.generateCertPath(path), parameters)
            false
        } catch (e: CertPathValidatorException) {
            e.reason == CertPathValidatorException.BasicReason.REVOKED
        }
    }
}
