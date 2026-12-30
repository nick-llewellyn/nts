package android.net.http

import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.X509TrustManager

class X509TrustManagerExtensions(private val tm: X509TrustManager) {
    fun checkServerTrusted(
        chain: Array<X509Certificate>,
        authType: String,
        host: String,
    ): List<X509Certificate> {
        ChainResolver.lastAuthType = authType
        ChainResolver.onCheckServerTrusted?.invoke()
        val delay = ChainResolver.chainDelayMs
        if (delay > 0L) {
            try {
                Thread.sleep(delay)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                throw CertificateException("chain validation interrupted")
            }
        }
        tm.checkServerTrusted(chain, authType)
        return ChainResolver.resolve(chain)
    }

    fun isUserAddedCertificate(cert: X509Certificate): Boolean =
        ChainResolver.isUserRoot(cert)
}

object ChainResolver {
    var systemRoot: X509Certificate? = null
    var userRoot: X509Certificate? = null
    var unknownRoot: X509Certificate? = null
    var directUserLeaf: X509Certificate? = null
    var directSysLeaf: X509Certificate? = null
    @Volatile var chainDelayMs: Long = 0L
    @Volatile var lastAuthType: String? = null
    @Volatile var onCheckServerTrusted: (() -> Unit)? = null

    fun isUserRoot(cert: X509Certificate): Boolean =
        userRoot?.encoded?.contentEquals(cert.encoded) == true ||
            directUserLeaf?.encoded?.contentEquals(cert.encoded) == true

    fun resolve(chain: Array<X509Certificate>): List<X509Certificate> {
        val out = chain.toMutableList()
        val last = out.last()
        val anchors = listOfNotNull(systemRoot, userRoot, unknownRoot, directUserLeaf, directSysLeaf)
        for (anchor in anchors) {
            if (last.encoded.contentEquals(anchor.encoded)) return out
            if (last.issuerX500Principal == anchor.subjectX500Principal) {
                try {
                    last.verify(anchor.publicKey)
                    out.add(anchor)
                    return out
                } catch (_: Exception) {
                }
            }
        }
        throw CertificateException("untrusted root")
    }
}
