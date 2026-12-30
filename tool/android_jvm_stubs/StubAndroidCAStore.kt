package nts.test.stubs

import java.io.InputStream
import java.io.OutputStream
import java.security.Key
import java.security.KeyStoreSpi
import java.security.Provider
import java.security.Security
import java.security.cert.Certificate
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.Date
import java.util.Enumeration

class StubAndroidCAStore : KeyStoreSpi() {
    companion object {
        @Volatile var entries: Map<String, X509Certificate> = emptyMap()

        fun registerProvider(entries: Map<String, X509Certificate> = emptyMap()) {
            this.entries = entries
            Security.addProvider(StubAndroidCAStoreProvider())
        }
    }

    override fun engineAliases(): Enumeration<String> = Collections.enumeration(entries.keys)
    override fun engineContainsAlias(alias: String) = alias in entries
    override fun engineSize() = entries.size
    override fun engineIsCertificateEntry(alias: String) = alias in entries
    override fun engineGetCertificate(alias: String): Certificate? = entries[alias]
    override fun engineLoad(stream: InputStream?, password: CharArray?) = Unit
    override fun engineIsKeyEntry(alias: String) = false
    override fun engineGetKey(alias: String, password: CharArray?): Key? = null
    override fun engineGetCertificateChain(alias: String): Array<Certificate>? = null
    override fun engineGetCreationDate(alias: String): Date? = null
    override fun engineGetCertificateAlias(cert: Certificate): String? =
        entries.entries.firstOrNull { it.value.encoded.contentEquals(cert.encoded) }?.key
    override fun engineSetKeyEntry(a: String, k: Key, p: CharArray?, c: Array<Certificate>?) = TODO()
    override fun engineSetKeyEntry(a: String, k: ByteArray, c: Array<Certificate>?) = TODO()
    override fun engineSetCertificateEntry(a: String, c: Certificate) = TODO()
    override fun engineDeleteEntry(a: String) = TODO()
    override fun engineStore(stream: OutputStream?, password: CharArray?) = TODO()
}

private class StubAndroidCAStoreProvider : Provider("StubAndroidCAStore", "1", "") {
    init {
        put("KeyStore.AndroidCAStore", StubAndroidCAStore::class.java.name)
    }
}
