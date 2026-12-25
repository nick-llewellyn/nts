package com.nllewellyn.nts

import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.cert.CertPathValidator
import java.security.cert.CertPathValidatorException
import java.security.cert.CertPathValidatorException.BasicReason
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.PKIXRevocationChecker
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.util.EnumSet
import java.util.concurrent.Callable
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit

/**
 * Tells whether a `Revoked` verdict only means that Android could not
 * download the certificate's revocation list (CRL).
 *
 * `rustls-platform-verifier` reports every failure of its revocation check
 * as `Revoked` and drops the reason. For a certificate that names no OCSP
 * responder, one of those failures is a CRL that could not be fetched. This
 * repeats the CRL check and reads the reason from
 * [CertPathValidatorException.getReason].
 *
 * Called over JNI from `rust/src/android_init.rs`. The caller asks only about
 * a leaf without an OCSP responder that arrived without a stapled response,
 * because this check looks at nothing but the CRL.
 */
internal object RevocationCheck {
    /**
     * Android keeps a CRL, and remembers a failed download, for 30 seconds,
     * so the verifier's own check has normally left the answer behind. One
     * that takes longer than this is a new download, which Android gives no
     * read timeout.
     */
    private const val TIMEOUT_MILLIS = 1_000L

    /**
     * Whether the CRL of the leaf, `chain[0]`, could not be downloaded, or
     * was and does not list it. Every other outcome is `false`. Throws when
     * there is no answer in time or the check cannot run; the caller refuses
     * the certificate then too.
     *
     * This does not decide whether the chain is trusted. The verifier has
     * done that, and the caller validates the chain again if it retries.
     */
    @JvmStatic
    fun isCrlUnavailableOrClean(chain: Array<ByteArray>): Boolean {
        val factory = CertificateFactory.getInstance("X.509")
        val certificates = chain.map {
            factory.generateCertificate(it.inputStream()) as X509Certificate
        }
        val leaf = certificates.first()
        // Only the name and the key that signed the leaf. The server chooses
        // what else the issuer's certificate says.
        val issuer = certificates.drop(1).first { leaf.isSignedBy(it) }
        val anchor = TrustAnchor(leaf.issuerX500Principal, issuer.publicKey, null)

        val validator = CertPathValidator.getInstance("PKIX")
        val checker = validator.revocationChecker as PKIXRevocationChecker
        // No SOFT_FAIL: it would make a failed download look like a pass.
        checker.options = EnumSet.of(
            PKIXRevocationChecker.Option.ONLY_END_ENTITY,
            PKIXRevocationChecker.Option.PREFER_CRLS,
            PKIXRevocationChecker.Option.NO_FALLBACK,
        )
        // The verifier also accepts a CRL issued by a system root.
        val roots = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
        val parameters = PKIXParameters(roots).apply {
            trustAnchors = trustAnchors + anchor
            certPathCheckers = listOf(checker)
            isRevocationEnabled = false
        }
        val path = factory.generateCertPath(listOf(leaf))
        val check = FutureTask(
            Callable {
                try {
                    validator.validate(path, parameters)
                    true
                } catch (e: CertPathValidatorException) {
                    e.reason == BasicReason.UNDETERMINED_REVOCATION_STATUS
                }
            },
        )
        Thread(check, "nts-revocation-check").apply { isDaemon = true }.start()
        return check.get(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS)
    }

    private fun X509Certificate.isSignedBy(issuer: X509Certificate): Boolean =
        issuerX500Principal == issuer.subjectX500Principal &&
            try {
                verify(issuer.publicKey)
                true
            } catch (_: GeneralSecurityException) {
                false
            }
}
