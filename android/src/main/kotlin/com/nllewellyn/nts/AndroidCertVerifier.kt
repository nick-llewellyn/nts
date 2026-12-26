package com.nllewellyn.nts

import android.net.http.X509TrustManagerExtensions
import android.util.Log
import java.io.ByteArrayInputStream
import java.io.File
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateFactory
import java.security.cert.CertificateNotYetValidException
import java.security.cert.CertificateParsingException
import java.security.cert.X509Certificate
import java.util.Date
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Android TLS server-certificate verifier called over JNI from
 * `rust/src/android_init.rs`.
 *
 * Delegates chain building and trust-anchor validation to Android's Conscrypt
 * [X509TrustManagerExtensions.checkServerTrusted] (fast, honours both system
 * and user/MDM roots via `AndroidCAStore`), checks leaf validity and
 * `id-kp-serverAuth` EKU, skips unstapled revocation checks for user/MDM roots
 * (matching `rustls-platform-verifier`), and delegates revocation checking to
 * [RevocationCheck] (Conscrypt `OpenSSLX509CRL` + deadline-bounded HTTP fetch,
 * avoiding OpenJDK's `X509Factory.intern(X509CRL)` heap blowup and global
 * lock).
 *
 * Hostname/SAN matching is performed on the Rust side via
 * `rustls::client::verify_server_name` before invoking this class, because
 * Android's `X509TrustManagerExtensions.checkServerTrusted` does not enforce
 * hostname matching.
 */
internal object AndroidCertVerifier {
    private const val TAG = "nts.AndroidCertVerifier"
    private const val AUTH_TYPE = "RSA"
    private const val OID_EKU_SERVER_AUTH = "1.3.6.1.5.5.7.3.1"

    // Status codes shared with `rust/src/nts/hybrid_verifier.rs`
    // (`parse_android_verifier_response`). Keep both sides in sync.
    private const val CODE_OK = 0
    private const val CODE_UNAVAILABLE = 1
    private const val CODE_EXPIRED = 2
    private const val CODE_NOT_VALID_YET = 3
    private const val CODE_UNKNOWN_CERT = 4
    private const val CODE_REVOKED = 5
    private const val CODE_INVALID_ENCODING = 6
    private const val CODE_INVALID_EXTENSION = 7
    private const val CODE_REVOCATION_UNAVAILABLE = 8
    private const val CODE_TIMED_OUT = 9

    private val certFactory: ThreadLocal<CertificateFactory> =
        ThreadLocal.withInitial { CertificateFactory.getInstance("X.509") }

    private class AnchorKey(
        private val subjectDer: ByteArray,
        private val spkiDer: ByteArray,
    ) {
        private val hash: Int = 31 * subjectDer.contentHashCode() + spkiDer.contentHashCode()
        override fun hashCode(): Int = hash
        override fun equals(other: Any?): Boolean =
            other is AnchorKey &&
                subjectDer.contentEquals(other.subjectDer) &&
                spkiDer.contentEquals(other.spkiDer)
    }

    private val systemAnchorCache: MutableSet<AnchorKey> = ConcurrentHashMap.newKeySet()

    private val systemKeyStore: KeyStore? by lazy {
        try {
            KeyStore.getInstance("AndroidCAStore").apply { load(null) }
        } catch (e: Exception) {
            Log.w(TAG, "AndroidCAStore unavailable: $e")
            null
        }
    }

    private val systemTrustManager: X509TrustManagerExtensions? by lazy {
        val ks = systemKeyStore ?: return@lazy null
        try {
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            tmf.init(ks)
            val x509 = tmf.trustManagers.firstOrNull { it is X509TrustManager } as? X509TrustManager
            if (x509 == null) {
                Log.e(TAG, "no usable X509TrustManager found for AndroidCAStore")
                null
            } else {
                X509TrustManagerExtensions(x509)
            }
        } catch (e: Exception) {
            Log.w(TAG, "failed to create X509TrustManagerExtensions: $e")
            null
        }
    }

    /**
     * Verifies [chain] (`chain[0]` is the end-entity leaf) for [host] at
     * [nowMs] (Unix epoch milliseconds), with optional [ocspResponse] and
     * remaining call budget [timeoutMs] (`<= 0` means no caller deadline).
     *
     * Returns `"<code>"` or `"<code>:<diagnostic>"` matching the `CODE_*`
     * table above so JNI needs a single return-value conversion and a single
     * R8 keep rule.
     */
    @JvmStatic
    fun verifyCertificateChain(
        host: String,
        ocspResponse: ByteArray?,
        nowMs: Long,
        timeoutMs: Long,
        chain: Array<ByteArray>,
    ): String {
        if (chain.isEmpty()) {
            return format(CODE_INVALID_ENCODING, "empty certificate chain")
        }

        val factory = certFactory.get()
        val certs = ArrayList<X509Certificate>(chain.size)
        for (der in chain) {
            val cert = try {
                val stream = ByteArrayInputStream(der)
                val parsed = factory.generateCertificate(stream) as X509Certificate
                if (stream.available() != 0) {
                    return format(CODE_INVALID_ENCODING, "trailing bytes in certificate DER")
                }
                parsed
            } catch (e: Exception) {
                return format(CODE_INVALID_ENCODING, e.message ?: e.toString())
            }
            certs.add(cert)
        }

        val leaf = certs[0]
        try {
            leaf.checkValidity(Date(nowMs))
        } catch (e: CertificateExpiredException) {
            return format(CODE_EXPIRED, e.message ?: "certificate expired")
        } catch (e: CertificateNotYetValidException) {
            return format(CODE_NOT_VALID_YET, e.message ?: "certificate not yet valid")
        }

        val ekus = try {
            leaf.extendedKeyUsage
        } catch (_: CertificateParsingException) {
            return format(CODE_INVALID_EXTENSION, "unparsable EKU extension")
        } catch (_: NullPointerException) {
            return format(CODE_INVALID_EXTENSION, "invalid EKU extension")
        }
        if (ekus != null && OID_EKU_SERVER_AUTH !in ekus) {
            return format(CODE_INVALID_EXTENSION, "certificate EKU does not allow serverAuth")
        }

        val trustManager = systemTrustManager
            ?: return format(CODE_UNAVAILABLE, "no usable Android trust manager")
        val keyStore = systemKeyStore
            ?: return format(CODE_UNAVAILABLE, "AndroidCAStore unavailable")

        val verifiedChain = try {
            trustManager.checkServerTrusted(certs.toTypedArray(), AUTH_TYPE, host)
        } catch (e: CertificateException) {
            return classifyChainException(e)
        }
        if (verifiedChain.isEmpty() || !verifiedChain[0].encoded.contentEquals(leaf.encoded)) {
            return format(CODE_UNKNOWN_CERT, "trust manager returned unexpected chain")
        }

        val hasStaple = ocspResponse != null && ocspResponse.isNotEmpty()
        val root = verifiedChain.last()
        if (!hasStaple && !isSystemRoot(trustManager, keyStore, root)) {
            return format(CODE_OK, null)
        }

        if (verifiedChain.size < 2 && !hasStaple) {
            // Directly trusted self-signed root anchor has no parent issuer.
            return format(CODE_OK, null)
        }
        val issuer = if (verifiedChain.size >= 2) verifiedChain[1] else verifiedChain[0]

        val revResult = RevocationCheck.checkRevocation(
            leaf = leaf,
            issuer = issuer,
            ocspResponse = ocspResponse,
            nowMs = nowMs,
            timeoutMs = timeoutMs,
        )
        return when (revResult.code) {
            RevocationCheck.RESULT_OK -> format(CODE_OK, null)
            RevocationCheck.RESULT_REVOKED -> format(CODE_REVOKED, revResult.message)
            RevocationCheck.RESULT_UNAVAILABLE -> format(CODE_REVOCATION_UNAVAILABLE, revResult.message)
            RevocationCheck.RESULT_TIMED_OUT -> format(CODE_TIMED_OUT, revResult.message)
            else -> format(CODE_REVOCATION_UNAVAILABLE, "unexpected revocation code ${revResult.code}")
        }
    }

    private fun classifyChainException(e: CertificateException): String {
        var cur: Throwable? = e
        var depth = 0
        while (cur != null && depth < 16) {
            when (cur) {
                is CertificateExpiredException -> return format(CODE_EXPIRED, cur.message ?: cur.toString())
                is CertificateNotYetValidException -> return format(CODE_NOT_VALID_YET, cur.message ?: cur.toString())
            }
            cur = cur.cause
            depth++
        }
        return format(CODE_UNKNOWN_CERT, e.message ?: e.toString())
    }

    private fun isSystemRoot(
        trustManager: X509TrustManagerExtensions,
        keyStore: KeyStore,
        root: X509Certificate,
    ): Boolean {
        if (trustManager.isUserAddedCertificate(root)) {
            return false
        }
        val key = AnchorKey(root.subjectX500Principal.encoded, root.publicKey.encoded)
        if (key in systemAnchorCache) {
            return true
        }
        try {
            val alias = keyStore.getCertificateAlias(root)
            if (alias != null) {
                if (alias.startsWith("system:")) {
                    systemAnchorCache.add(key)
                    return true
                }
                if (alias.startsWith("user:")) {
                    return false
                }
            }
        } catch (_: KeyStoreException) {
            // Fall through to hashed-filename lookup below.
        }
        if (matchesSystemCertificateDirs(keyStore, root, key)) {
            systemAnchorCache.add(key)
            return true
        }
        return false
    }

    private fun matchesSystemCertificateDirs(
        keyStore: KeyStore,
        root: X509Certificate,
        key: AnchorKey,
    ): Boolean {
        val dirs = ArrayList<File>(2)
        val apexDir = File("/apex/com.android.conscrypt/cacerts")
        if (apexDir.isDirectory) dirs.add(apexDir)
        System.getenv("ANDROID_ROOT")?.let {
            val legacyDir = File("$it/etc/security/cacerts")
            if (legacyDir.isDirectory) dirs.add(legacyDir)
        }
        if (dirs.isEmpty()) return false

        val hash = subjectHashOldHex(root) ?: return false
        for (dir in dirs) {
            var index = 0
            while (true) {
                val name = "$hash.$index"
                index++
                if (!File(dir, name).exists()) break
                val candidate = try {
                    keyStore.getCertificate("system:$name") as? X509Certificate
                } catch (_: KeyStoreException) {
                    null
                } ?: continue
                if (AnchorKey(candidate.subjectX500Principal.encoded, candidate.publicKey.encoded) == key) {
                    return true
                }
            }
        }
        return false
    }

    private fun subjectHashOldHex(cert: X509Certificate): String? {
        return try {
            val digest = MessageDigest.getInstance("MD5").digest(cert.subjectX500Principal.encoded)
            val hex = "0123456789abcdef"
            val chars = CharArray(8)
            for (i in 0 until 4) {
                val b = digest[3 - i].toInt() and 0xFF
                chars[i * 2] = hex[b ushr 4]
                chars[i * 2 + 1] = hex[b and 0x0F]
            }
            String(chars)
        } catch (_: Exception) {
            null
        }
    }

    private fun format(code: Int, message: String?): String =
        if (message.isNullOrEmpty()) code.toString() else "$code:$message"
}
