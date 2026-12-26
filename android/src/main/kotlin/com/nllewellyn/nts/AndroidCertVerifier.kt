package com.nllewellyn.nts

import android.net.http.X509TrustManagerExtensions
import android.os.SystemClock
import android.util.Log
import java.io.ByteArrayInputStream
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.cert.CertificateException
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateFactory
import java.security.cert.CertificateNotYetValidException
import java.security.cert.CertificateParsingException
import java.security.cert.X509Certificate
import java.util.Date
import java.util.Locale
import java.util.concurrent.Callable
import java.util.concurrent.CancellationException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
import java.util.concurrent.FutureTask
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.Semaphore
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Android TLS server-certificate verifier called over JNI from
 * `rust/src/android_init.rs`.
 *
 * Delegates chain building and trust-anchor validation to Android's Conscrypt
 * [X509TrustManagerExtensions.checkServerTrusted] (fast, honours both system
 * and user/MDM roots via `AndroidCAStore`), checks leaf validity,
 * `id-kp-serverAuth` EKU, and `digitalSignature` KeyUsage (when present),
 * skips unstapled revocation checks only for positively identified user/MDM
 * roots (checking revocation conservatively for system and unclassified
 * anchors), and delegates revocation checking to [RevocationCheck] (Conscrypt
 * `OpenSSLX509CRL` + deadline-bounded HTTP fetch, avoiding OpenJDK's
 * `X509Factory.intern(X509CRL)` heap blowup and global lock).
 *
 * Hostname/SAN matching is performed on the Rust side via
 * `rustls::client::verify_server_name` before invoking this class, because
 * Android's `X509TrustManagerExtensions.checkServerTrusted` does not enforce
 * hostname matching.
 */
internal object AndroidCertVerifier {
    private const val TAG = "nts.AndroidCertVerifier"
    private const val OID_KEY_USAGE = "2.5.29.15"
    private const val OID_EKU_SERVER_AUTH = "1.3.6.1.5.5.7.3.1"
    private const val MAX_LIVE_CHAIN_VERIFICATIONS = 8
    private const val MAX_ABANDONED_CHAIN_WORKERS = 8
    internal const val MAX_CHAIN_VERIFY_THREADS =
        MAX_LIVE_CHAIN_VERIFICATIONS + MAX_ABANDONED_CHAIN_WORKERS
    private const val MAX_CHAIN_VERIFY_QUEUE = 64
    private const val CHAIN_STATE_RUNNING = 0
    private const val CHAIN_STATE_COMPLETED = 1
    private const val CHAIN_STATE_ABANDONED = 2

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

    init {
        // Use Android's suspend-inclusive monotonic clock (`CLOCK_BOOTTIME`) so
        // revocation deadlines and CRL cache TTLs advance across deep sleep,
        // matching Rust's `Deadline`.
        RevocationCheck.monotonicClockMs = { SystemClock.elapsedRealtime() }
    }

    // Use `initialValue()` rather than `ThreadLocal.withInitial` (API 26+) so
    // the plugin stays compatible with `minSdk = 24` (Android 7.x).
    private val certFactory: ThreadLocal<CertificateFactory> =
        object : ThreadLocal<CertificateFactory>() {
            override fun initialValue(): CertificateFactory = CertificateFactory.getInstance("X.509")
        }

    private class AnchorKey(
        private val encodedDer: ByteArray,
    ) {
        private val hash: Int = encodedDer.contentHashCode()
        override fun hashCode(): Int = hash
        override fun equals(other: Any?): Boolean =
            other is AnchorKey && encodedDer.contentEquals(other.encodedDer)
    }

    private val systemAnchorCache: MutableSet<AnchorKey> = ConcurrentHashMap.newKeySet()

    /**
     * Live concurrency gate for synchronous chain verifications. Normal bursts
     * run at most [MAX_LIVE_CHAIN_VERIFICATIONS] (8) concurrent checks while
     * [chainVerifyThreads] reserves [MAX_ABANDONED_CHAIN_WORKERS] (8) overflow
     * threads (16 total, hard-capped) so non-interruptible timed-out
     * `checkServerTrusted` calls cannot starve subsequent healthy handshakes.
     */
    private val liveChainPermits = Semaphore(MAX_LIVE_CHAIN_VERIFICATIONS, true)
    private val waitingChainCallers = AtomicInteger(0)
    private val abandonedChainWorkers = AtomicInteger(0)

    internal fun abandonedChainWorkersForTesting(): Int = abandonedChainWorkers.get()

    /**
     * Dedicated bounded worker pool for Conscrypt's synchronous
     * [X509TrustManagerExtensions.checkServerTrusted] call (local chain
     * building and signature validation; no network I/O). Because Java/Android
     * cannot forcibly kill a non-interruptible worker thread, timed-out
     * in-flight tasks release their live permit and are accounted in
     * [abandonedChainWorkers]: up to [MAX_ABANDONED_CHAIN_WORKERS] stuck
     * workers are isolated without starving healthy calls, calls fail closed
     * with [CODE_TIMED_OUT] once all [MAX_CHAIN_VERIFY_THREADS] threads are
     * occupied, and capacity recovers automatically as workers finish (idle
     * threads exit after 10 s via `allowCoreThreadTimeOut`).
     */
    private val chainVerifyThreads = ThreadPoolExecutor(
        MAX_CHAIN_VERIFY_THREADS,
        MAX_CHAIN_VERIFY_THREADS,
        10L,
        TimeUnit.SECONDS,
        LinkedBlockingQueue(MAX_CHAIN_VERIFY_QUEUE),
    ) { task -> Thread(task, "nts-chain-verify").apply { isDaemon = true } }
        .apply { allowCoreThreadTimeOut(true) }

    private sealed class ChainCheckOutcome {
        class Trusted(val chain: List<X509Certificate>) : ChainCheckOutcome()
        class Rejected(val response: String) : ChainCheckOutcome()
    }

    /**
     * Derives the TLS 1.3 authentication type for
     * [X509TrustManagerExtensions.checkServerTrusted] from [leaf]'s public-key
     * algorithm instead of hard-coding `"RSA"` (static RSA key exchange does
     * not exist in TLS 1.3). Leaf `digitalSignature` KeyUsage is also enforced
     * explicitly in [verifyCertificateChain] because Conscrypt's
     * `checkServerTrusted` installs an EKU checker rather than a TLS leaf
     * KeyUsage check.
     */
    internal fun authTypeForLeaf(leaf: X509Certificate): String =
        when (leaf.publicKey.algorithm.uppercase(Locale.ROOT)) {
            "RSA", "RSASSA-PSS" -> "ECDHE_RSA"
            "EC", "ECDSA" -> "ECDHE_ECDSA"
            else -> "GENERIC"
        }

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
     * Eagerly verifies during `PlatformInit.nativeInit` that `AndroidCAStore`
     * and a usable [X509TrustManagerExtensions] can be initialized. When this
     * returns `false`, bootstrap fails cleanly so `TrustMode` build-time
     * handling applies (`webpkiRoots` under `platformWithFallback`,
     * `trustBackendUnavailable` under `platformOnly`).
     */
    @JvmStatic
    fun isAvailable(): Boolean = systemKeyStore != null && systemTrustManager != null

    /**
     * Verifies [chain] (`chain[0]` is the end-entity leaf) for [host] at
     * [nowMs] (Unix epoch milliseconds), with optional [ocspResponse] and
     * absolute suspend-inclusive `CLOCK_BOOTTIME` expiry [deadlineBoottimeMs]
     * (`>= 0` absolute expiry ms, `-1` for unbounded / 15 s safety cap,
     * `<= -2` for already expired).
     *
     * Preserves the caller's absolute suspend-inclusive deadline across JNI so
     * preemption or device suspend before entry is never credited back, and
     * parsing, chain validation, stapled OCSP, and CRL/OCSP network work all
     * share that single expiry.
     *
     * Returns `"<code>"` or `"<code>:<diagnostic>"` matching the `CODE_*`
     * table above so JNI needs a single return-value conversion.
     */
    @JvmStatic
    fun verifyCertificateChain(
        host: String,
        ocspResponse: ByteArray?,
        nowMs: Long,
        deadlineBoottimeMs: Long,
        chain: Array<ByteArray>,
    ): String {
        val startClockMs = RevocationCheck.monotonicClockMs()
        val deadlineMs = RevocationCheck.resolveAbsoluteDeadlineMs(deadlineBoottimeMs, startClockMs)
        if (RevocationCheck.isExpired(deadlineMs)) {
            return format(CODE_TIMED_OUT, "deadline expired before certificate verification")
        }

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

        // TLS 1.3 authenticates the server by signing CertificateVerify
        // (RFC 8446 §4.4.3). Conscrypt's TrustManagerImpl checks EKU but not
        // leaf KeyUsage, and rustls's signature verifier does not inspect
        // KeyUsage either, so enforce digitalSignature (bit 0, RFC 5280
        // §4.2.1.3) whenever the leaf carries a KeyUsage extension.
        val hasKeyUsageExt = leaf.getExtensionValue(OID_KEY_USAGE) != null
        val keyUsage = try {
            leaf.keyUsage
        } catch (_: RuntimeException) {
            return format(CODE_INVALID_EXTENSION, "invalid KeyUsage extension")
        }
        if (hasKeyUsageExt && keyUsage == null) {
            return format(CODE_INVALID_EXTENSION, "unparsable KeyUsage extension")
        }
        if (keyUsage != null && (keyUsage.isEmpty() || !keyUsage[0])) {
            return format(
                CODE_INVALID_EXTENSION,
                "certificate KeyUsage does not allow digitalSignature",
            )
        }

        val trustManager = systemTrustManager
            ?: return format(CODE_UNAVAILABLE, "no usable Android trust manager")
        val keyStore = systemKeyStore
            ?: return format(CODE_UNAVAILABLE, "AndroidCAStore unavailable")

        if (RevocationCheck.isExpired(deadlineMs)) {
            return format(CODE_TIMED_OUT, "deadline expired before chain validation")
        }

        val authType = authTypeForLeaf(leaf)
        val verifiedChain = when (
            val chainOutcome = checkServerTrustedWithDeadline(
                trustManager = trustManager,
                certs = certs.toTypedArray(),
                authType = authType,
                host = host,
                deadlineMs = deadlineMs,
            )
        ) {
            is ChainCheckOutcome.Trusted -> chainOutcome.chain
            is ChainCheckOutcome.Rejected -> return chainOutcome.response
        }
        if (verifiedChain.isEmpty() || !verifiedChain[0].encoded.contentEquals(leaf.encoded)) {
            return format(CODE_UNKNOWN_CERT, "trust manager returned unexpected chain")
        }

        if (RevocationCheck.isExpired(deadlineMs)) {
            return format(CODE_TIMED_OUT, "deadline expired during chain validation")
        }

        val hasStaple = ocspResponse != null && ocspResponse.isNotEmpty()
        val root = verifiedChain.last()
        if (!hasStaple && isKnownUserRoot(trustManager, keyStore, root)) {
            return format(CODE_OK, null)
        }

        if (verifiedChain.size < 2 && !hasStaple) {
            // Only positively identified user/MDM roots may skip unstapled
            // revocation (handled above). A directly trusted system or
            // unclassified certificate with no parent issuer cannot be checked
            // for revocation, so fail closed.
            return format(
                CODE_REVOCATION_UNAVAILABLE,
                "directly trusted non-user certificate has no issuer for revocation",
            )
        }
        val issuer = if (verifiedChain.size >= 2) verifiedChain[1] else verifiedChain[0]

        val revNowMs = RevocationCheck.advanceNowMs(nowMs, startClockMs)
        val revResult = RevocationCheck.checkRevocationWithDeadline(
            leaf = leaf,
            issuer = issuer,
            ocspResponse = ocspResponse,
            nowMs = revNowMs,
            deadlineMs = deadlineMs,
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

    /**
     * Runs [X509TrustManagerExtensions.checkServerTrusted] on the bounded
     * [chainVerifyThreads] pool so synchronous chain validation honours the
     * caller's suspend-inclusive [deadlineMs] while isolating non-terminating
     * timed-out workers up to [MAX_CHAIN_VERIFY_THREADS].
     */
    private fun checkServerTrustedWithDeadline(
        trustManager: X509TrustManagerExtensions,
        certs: Array<X509Certificate>,
        authType: String,
        host: String,
        deadlineMs: Long,
    ): ChainCheckOutcome {
        if (RevocationCheck.isExpired(deadlineMs)) {
            return ChainCheckOutcome.Rejected(
                format(CODE_TIMED_OUT, "deadline expired before chain validation"),
            )
        }
        if (abandonedChainWorkers.get() >= MAX_CHAIN_VERIFY_THREADS) {
            return ChainCheckOutcome.Rejected(
                format(CODE_TIMED_OUT, "chain validation worker pool exhausted"),
            )
        }
        if (waitingChainCallers.incrementAndGet() > MAX_CHAIN_VERIFY_QUEUE) {
            waitingChainCallers.decrementAndGet()
            return ChainCheckOutcome.Rejected(
                format(CODE_TIMED_OUT, "chain validation worker queue saturated"),
            )
        }
        var acquiredPermit = false
        try {
            while (!acquiredPermit) {
                val left = RevocationCheck.remainingMs(deadlineMs)
                if (left <= 0L) {
                    return ChainCheckOutcome.Rejected(
                        format(CODE_TIMED_OUT, "chain validation timed out"),
                    )
                }
                if (abandonedChainWorkers.get() >= MAX_CHAIN_VERIFY_THREADS) {
                    return ChainCheckOutcome.Rejected(
                        format(CODE_TIMED_OUT, "chain validation worker pool exhausted"),
                    )
                }
                val slice = left.coerceAtMost(5_000L)
                acquiredPermit = liveChainPermits.tryAcquire(slice, TimeUnit.MILLISECONDS)
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            return ChainCheckOutcome.Rejected(
                format(CODE_TIMED_OUT, "chain validation interrupted"),
            )
        } finally {
            waitingChainCallers.decrementAndGet()
        }

        try {
            if (RevocationCheck.isExpired(deadlineMs)) {
                return ChainCheckOutcome.Rejected(
                    format(CODE_TIMED_OUT, "deadline expired before chain validation"),
                )
            }
            if (abandonedChainWorkers.get() >= MAX_CHAIN_VERIFY_THREADS) {
                return ChainCheckOutcome.Rejected(
                    format(CODE_TIMED_OUT, "chain validation worker pool exhausted"),
                )
            }
            val cancelled = AtomicBoolean(false)
            val state = AtomicInteger(CHAIN_STATE_RUNNING)
            val task = FutureTask(Callable<ChainCheckOutcome> {
                if (cancelled.get() || RevocationCheck.isExpired(deadlineMs)) {
                    return@Callable ChainCheckOutcome.Rejected(
                        format(CODE_TIMED_OUT, "deadline expired before chain validation"),
                    )
                }
                val verified = try {
                    trustManager.checkServerTrusted(certs, authType, host)
                } catch (e: CertificateException) {
                    return@Callable ChainCheckOutcome.Rejected(classifyChainException(e))
                }
                ChainCheckOutcome.Trusted(verified)
            })
            val wrapper = Runnable {
                try {
                    task.run()
                } finally {
                    if (!state.compareAndSet(CHAIN_STATE_RUNNING, CHAIN_STATE_COMPLETED)) {
                        abandonedChainWorkers.decrementAndGet()
                    }
                    Thread.interrupted()
                }
            }
            try {
                chainVerifyThreads.execute(wrapper)
            } catch (_: RejectedExecutionException) {
                return ChainCheckOutcome.Rejected(
                    format(CODE_TIMED_OUT, "chain validation worker queue saturated"),
                )
            }
            fun abandonTask() {
                cancelled.set(true)
                task.cancel(true)
                if (!chainVerifyThreads.remove(wrapper)) {
                    abandonedChainWorkers.incrementAndGet()
                    if (!state.compareAndSet(CHAIN_STATE_RUNNING, CHAIN_STATE_ABANDONED)) {
                        abandonedChainWorkers.decrementAndGet()
                    }
                }
            }
            try {
                while (true) {
                    val left = RevocationCheck.remainingMs(deadlineMs)
                    if (left <= 0L) {
                        abandonTask()
                        return ChainCheckOutcome.Rejected(
                            format(CODE_TIMED_OUT, "chain validation timed out"),
                        )
                    }
                    val slice = left.coerceAtMost(5_000L)
                    try {
                        val outcome = task.get(slice, TimeUnit.MILLISECONDS)
                        if (RevocationCheck.isExpired(deadlineMs)) {
                            return ChainCheckOutcome.Rejected(
                                format(CODE_TIMED_OUT, "deadline expired during chain validation"),
                            )
                        }
                        return outcome
                    } catch (_: TimeoutException) {
                        // Loop and re-check remainingMs(deadlineMs) against the
                        // suspend-inclusive clock.
                    }
                }
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                abandonTask()
                return ChainCheckOutcome.Rejected(
                    format(CODE_TIMED_OUT, "chain validation interrupted"),
                )
            } catch (e: ExecutionException) {
                if (RevocationCheck.isExpired(deadlineMs)) {
                    return ChainCheckOutcome.Rejected(
                        format(CODE_TIMED_OUT, "deadline expired during chain validation"),
                    )
                }
                return ChainCheckOutcome.Rejected(
                    format(CODE_UNKNOWN_CERT, e.cause?.message ?: e.toString()),
                )
            } catch (_: CancellationException) {
                return ChainCheckOutcome.Rejected(
                    format(CODE_TIMED_OUT, "chain validation cancelled"),
                )
            }
        } finally {
            liveChainPermits.release()
        }
    }

    /**
     * Returns `true` only when [root] is positively identified as a user- or
     * MDM-added certificate. System anchors and any unclassified anchor return
     * `false` so revocation checking is never bypassed on lookup failure.
     */
    private fun isKnownUserRoot(
        trustManager: X509TrustManagerExtensions,
        keyStore: KeyStore,
        root: X509Certificate,
    ): Boolean {
        if (trustManager.isUserAddedCertificate(root)) {
            return true
        }
        val key = AnchorKey(root.encoded)
        if (key in systemAnchorCache) {
            return false
        }
        try {
            val alias = keyStore.getCertificateAlias(root)
            if (alias != null) {
                if (alias.startsWith("user:")) {
                    return true
                }
                if (alias.startsWith("system:")) {
                    systemAnchorCache.add(key)
                    return false
                }
            }
        } catch (_: KeyStoreException) {
            // Fail closed: treat unclassified anchor as requiring revocation.
        }
        return false
    }

    private fun format(code: Int, message: String?): String =
        if (message.isNullOrEmpty()) code.toString() else "$code:$message"
}
