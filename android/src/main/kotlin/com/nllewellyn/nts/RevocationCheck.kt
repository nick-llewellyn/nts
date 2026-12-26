package com.nllewellyn.nts

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.math.BigInteger
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.URI
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.Principal
import java.security.Provider
import java.security.PublicKey
import java.security.cert.CertPathValidator
import java.security.cert.CertPathValidatorException
import java.security.cert.CertPathValidatorException.BasicReason
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.PKIXRevocationChecker
import java.security.cert.TrustAnchor
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.util.Date
import java.util.EnumSet
import java.util.Locale
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
import java.util.concurrent.FutureTask
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import javax.security.auth.x500.X500Principal

/**
 * Pure-JVM certificate revocation checker used by [AndroidCertVerifier].
 *
 * Avoids Android's OpenJDK `PKIXCertPathValidator` CRL path, which funnels
 * every CRL through `sun.security.provider.X509Factory.intern(X509CRL)` under
 * a process-wide `static synchronized` lock and expands a 9.5 MB CRL into
 * ~256 MB of Java heap objects (evicting its own `SoftReference` cache on
 * every call and stalling unrelated concurrent TLS handshakes).
 *
 * Instead:
 * - Stapled OCSP responses are verified via `PKIXRevocationChecker` with
 *   `NO_FALLBACK` on a single-leaf `CertPath` (zero network I/O, no CRL
 *   fallback, no `SOFT_FAIL`; `ONLY_END_ENTITY` is omitted so CA-flagged TLS
 *   leaves are checked rather than skipped).
 * - Unstapled CRL checks download over `HttpURLConnection` with strict
 *   connect, read, and total-deadline timeouts on a suspend-inclusive clock
 *   (`SystemClock.elapsedRealtime` on Android), a 16 MiB size cap (with a
 *   modest initial buffer cap so untrusted `Content-Length` headers cannot
 *   pre-allocate large heaps), bounded redirects, per-URL singleflight, and a
 *   bounded in-memory LRU cache; parse directly via
 *   `CertificateFactory.getInstance("X.509").generateCRL` (Conscrypt's
 *   BoringSSL-backed `OpenSSLX509CRL` on Android); and enforce RFC 5280
 *   §6.3.3 validation (issuer DN, `cRLSign`, weak-algorithm and RSASSA-PSS
 *   parameter validation, signature verification, freshness, critical
 *   extensions, and `IssuingDistributionPoint` matching).
 * - Unstapled live OCSP checks (used when a leaf has no CRL DP, or when its
 *   CRL could not be retrieved before the deadline and it also names an
 *   HTTP(S) OCSP responder) issue cancellable, deadline-bounded RFC 6960 HTTP
 *   POST requests on a dedicated OCSP worker pool (so stalled OCSP calls
 *   cannot exhaust the CRL pool) and validate the returned DER bytes through
 *   the same zero-network `PKIXRevocationChecker` path.
 *
 * Uses only standard `java.*` APIs so `tool/test_revocation_check.sh` can
 * compile and exercise this file unmodified on a desktop JVM.
 */
internal object RevocationCheck {
    const val RESULT_OK = 0
    const val RESULT_REVOKED = 1
    const val RESULT_UNAVAILABLE = 2
    const val RESULT_TIMED_OUT = 3

    internal data class Result(val code: Int, val message: String? = null) {
        companion object {
            val OK = Result(RESULT_OK)
            fun revoked(message: String) = Result(RESULT_REVOKED, message)
            fun unavailable(message: String) = Result(RESULT_UNAVAILABLE, message)
            fun timedOut(message: String) = Result(RESULT_TIMED_OUT, message)
        }
    }

    /** Fallback network budget when the caller supplied no deadline (`timeoutMs <= 0`). */
    internal const val DEFAULT_TIMEOUT_MS = 15_000L

    /** Sentinel passed over JNI when the caller opted out of a deadline (`req.deadline = None`). */
    internal const val DEADLINE_UNBOUNDED_MS = -1L

    /** Sentinel passed over JNI when the caller's deadline has already elapsed. */
    internal const val DEADLINE_EXPIRED_MS = -2L

    /**
     * Upper bound on caller-supplied budgets: matches Dart's `0xFFFFFFFF` ms
     * validation ceiling (~49.7 days), safely below `Long.MAX_VALUE` addition
     * limits on millisecond clocks.
     */
    internal const val MAX_TIMEOUT_MS = 0xFFFF_FFFFL

    /** Maximum accepted CRL body size (16 MiB; covers multi-MB public CA CRLs safely). */
    internal const val MAX_CRL_BYTES = 16 * 1024 * 1024

    /** Maximum accepted live OCSP response body size (1 MiB). */
    internal const val MAX_OCSP_BYTES = 1 * 1024 * 1024

    /**
     * Cap on pre-allocated `ByteArrayOutputStream` initial capacity so an
     * untrusted `Content-Length` header cannot force multi-megabyte heap
     * reservations before any response bytes arrive.
     */
    private const val MAX_INITIAL_CAPACITY = 64 * 1024

    /** Maximum number of distinct HTTP(S) CRL or OCSP URLs tried for one leaf. */
    private const val MAX_URLS = 4

    /** Maximum HTTP redirects followed per CRL or OCSP request. */
    private const val MAX_REDIRECTS = 3

    /**
     * Clock-skew tolerance on `CRL.thisUpdate` (15 minutes). NTS callers
     * commonly start with a local clock slightly behind UTC; rejecting a
     * freshly published CRL signed by the issuer would fail healthy calls.
     * `CRL.nextUpdate` is enforced strictly without skew tolerance so stale
     * or replayed CRLs are always rejected.
     */
    private const val THIS_UPDATE_CLOCK_SKEW_MS = 15L * 60L * 1_000L

    /** Maximum in-memory cache lifetime for a fetched CRL (capped further by `nextUpdate`). */
    internal const val CACHE_TTL_MS = 5L * 60L * 1_000L

    /** Maximum number of cached CRL entries. */
    private const val MAX_CACHE_ENTRIES = 16

    /** Maximum cumulative raw DER byte weight of cached CRL entries (24 MiB). */
    private const val MAX_CACHE_BYTES = 24 * 1024 * 1024

    /** Maximum concurrent worker threads for CRL downloads. */
    private const val MAX_CRL_THREADS = 8

    /** Upper bound on queued CRL download tasks to prevent unbounded memory growth. */
    private const val MAX_CRL_QUEUE = 64

    /** Dedicated worker pool for live HTTP OCSP requests so OCSP stalls cannot starve CRLs. */
    private const val MAX_OCSP_THREADS = 4

    /** Upper bound on queued live HTTP OCSP tasks. */
    internal const val MAX_OCSP_QUEUE = 32

    /**
     * Dedicated worker pool for offline OCSP PKIX validation, isolated from
     * live HTTP OCSP fetches ([ocspThreads]) so non-interruptible PKIX work
     * cannot exhaust the HTTP OCSP pool and timed-out validations leave fresh
     * workers available for healthy OCSP checks while still capping thread count.
     */
    private const val MAX_OCSP_VERIFY_THREADS = 8

    /** Upper bound on queued offline OCSP validation tasks. */
    private const val MAX_OCSP_VERIFY_QUEUE = 64

    private const val ENTRY_SCAN_OK = 0
    private const val ENTRY_SCAN_UNSUPPORTED = 1
    private const val ENTRY_SCAN_ABORTED = 2

    private const val OID_CRL_DISTRIBUTION_POINTS = "2.5.29.31"
    private const val OID_ISSUING_DISTRIBUTION_POINT = "2.5.29.28"
    private const val OID_DELTA_CRL_INDICATOR = "2.5.29.27"
    private const val OID_CRL_NUMBER = "2.5.29.20"
    private const val OID_AUTHORITY_KEY_IDENTIFIER = "2.5.29.35"
    private const val OID_AUTHORITY_INFO_ACCESS = "1.3.6.1.5.5.7.1.1"
    private const val OID_RSASSA_PSS = "1.2.840.113549.1.1.10"

    /** DER value bytes (without tag/length) for `id-ad-ocsp` (`1.3.6.1.5.5.7.48.1`). */
    private val OID_ID_AD_OCSP_VALUE = byteArrayOf(
        0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01,
    )

    private val SUPPORTED_CRITICAL_CRL_EXTENSIONS = setOf(
        OID_CRL_NUMBER,
        OID_ISSUING_DISTRIBUTION_POINT,
        OID_AUTHORITY_KEY_IDENTIFIER,
    )

    /** Reject MD2, MD4, MD5, and SHA-1 CRL signature algorithms (matches OpenJDK AlgorithmChecker). */
    private val WEAK_SIGNATURE_OIDS = setOf(
        "1.2.840.113549.1.1.2", // md2WithRSAEncryption
        "1.2.840.113549.1.1.3", // md4WithRSAEncryption
        "1.2.840.113549.1.1.4", // md5WithRSAEncryption
        "1.2.840.113549.1.1.5", // sha1WithRSAEncryption
        "1.2.840.10045.4.1", // ecdsa-with-SHA1
        "1.2.840.10040.4.3", // dsa-with-sha1
        "1.3.14.3.2.27", // dsaWithSHA1 (legacy)
        "1.3.14.3.2.29", // sha1WithRSASignature (legacy)
    )

    /** DER value bytes (without tag/length) for `id-mgf1` (`1.2.840.113549.1.1.8`). */
    private val OID_ID_MGF1_VALUE = byteArrayOf(
        0x2a, 0x86.toByte(), 0x48, 0x86.toByte(), 0xf7.toByte(), 0x0d, 0x01, 0x01, 0x08,
    )

    /**
     * DER OID value bytes for hash algorithms permitted as both the hash
     * algorithm and MGF1 hash inside RFC 4055 RSASSA-PSS CRL signatures
     * (SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384, SHA3-512).
     */
    private val STRONG_PSS_HASH_OIDS: List<ByteArray> = listOf(
        byteArrayOf(0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01), // SHA-256
        byteArrayOf(0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02), // SHA-384
        byteArrayOf(0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03), // SHA-512
        byteArrayOf(0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08), // SHA3-256
        byteArrayOf(0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09), // SHA3-384
        byteArrayOf(0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0a), // SHA3-512
    )

    /**
     * Suspend-inclusive monotonic clock in milliseconds.
     *
     * [AndroidCertVerifier] sets this to `android.os.SystemClock::elapsedRealtime`
     * (backed by `CLOCK_BOOTTIME`, which keeps advancing during deep sleep to
     * match Rust's `Deadline`). On desktop JVM tests, defaults to
     * `System.nanoTime() / 1_000_000L` and can be swapped to test suspend gaps.
     */
    @Volatile
    internal var monotonicClockMs: () -> Long = { System.nanoTime() / 1_000_000L }

    /** Package-internal hook for JVM tests to simulate slow OCSP validation. */
    @Volatile
    internal var ocspVerifyHookForTesting: (() -> Unit)? = null

    /** Package-internal hook for JVM tests to simulate live OCSP fetch faults. */
    @Volatile
    internal var ocspFetchHookForTesting: ((String) -> Unit)? = null

    /** Package-internal hook for JVM tests to simulate post-download CRL delay. */
    @Volatile
    internal var crlPostDownloadHookForTesting: ((String) -> Unit)? = null

    /** Package-internal hook for JVM tests to observe CRL parse cancellation. */
    @Volatile
    internal var crlValidateHookForTesting: (() -> Unit)? = null

    // Use `initialValue()` rather than `ThreadLocal.withInitial` (API 26+) so
    // the plugin stays compatible with `minSdk = 24` (Android 7.x).
    private val certFactory: ThreadLocal<CertificateFactory> =
        object : ThreadLocal<CertificateFactory>() {
            override fun initialValue(): CertificateFactory = CertificateFactory.getInstance("X.509")
        }

    private val crlThreads = ThreadPoolExecutor(
        MAX_CRL_THREADS,
        MAX_CRL_THREADS,
        10L,
        TimeUnit.SECONDS,
        LinkedBlockingQueue(MAX_CRL_QUEUE),
    ) { task -> Thread(task, "nts-revocation-check").apply { isDaemon = true } }
        .apply { allowCoreThreadTimeOut(true) }

    private val ocspThreads = ThreadPoolExecutor(
        MAX_OCSP_THREADS,
        MAX_OCSP_THREADS,
        10L,
        TimeUnit.SECONDS,
        LinkedBlockingQueue(MAX_OCSP_QUEUE),
    ) { task -> Thread(task, "nts-ocsp-check").apply { isDaemon = true } }
        .apply { allowCoreThreadTimeOut(true) }

    private val ocspVerifyThreads = ThreadPoolExecutor(
        MAX_OCSP_VERIFY_THREADS,
        MAX_OCSP_VERIFY_THREADS,
        10L,
        TimeUnit.SECONDS,
        LinkedBlockingQueue(MAX_OCSP_VERIFY_QUEUE),
    ) { task -> Thread(task, "nts-ocsp-verify").apply { isDaemon = true } }
        .apply { allowCoreThreadTimeOut(true) }

    private class IssuerKey(
        private val subjectDer: ByteArray,
        private val spkiDer: ByteArray,
    ) {
        private val hash: Int = 31 * subjectDer.contentHashCode() + spkiDer.contentHashCode()
        override fun hashCode(): Int = hash
        override fun equals(other: Any?): Boolean =
            other is IssuerKey &&
                subjectDer.contentEquals(other.subjectDer) &&
                spkiDer.contentEquals(other.spkiDer)
    }

    /**
     * Thin [X509Certificate] wrapper overriding only [getSubjectX500Principal]
     * (and deprecated [getSubjectDN]) with the leaf certificate's equivalent
     * `issuerX500Principal` DER encoding.
     *
     * OpenJDK and Android's `PKIXRevocationChecker` build OCSP `CertID` from
     * the `TrustAnchor` certificate's `subjectX500Principal.encoded` rather
     * than `leaf.issuerX500Principal.encoded` (RFC 6960 §4.1.1). Passing a
     * name+key `TrustAnchor` instead works on desktop OpenJDK 21+, but causes
     * Android's `OCSPResponse.verify` (`CertPathProvider`) to dereference a
     * null issuer certificate when validating delegated responders. Wrapping
     * [delegate] preserves the full issuer certificate while aligning the
     * `CertID.issuerNameHash` with RFC 6960 §4.1.1 on both JVM and Android.
     */
    private class IssuerSubjectOverrideCert(
        private val delegate: X509Certificate,
        private val subjectOverride: X500Principal,
    ) : X509Certificate() {
        override fun getSubjectX500Principal(): X500Principal = subjectOverride
        @Deprecated("Deprecated in Java")
        override fun getSubjectDN(): Principal = subjectOverride
        override fun checkValidity() = delegate.checkValidity()
        override fun checkValidity(date: Date?) = delegate.checkValidity(date)
        override fun getVersion(): Int = delegate.version
        override fun getSerialNumber(): BigInteger = delegate.serialNumber
        @Deprecated("Deprecated in Java")
        @Suppress("DEPRECATION")
        override fun getIssuerDN(): Principal = delegate.issuerDN
        override fun getIssuerX500Principal(): X500Principal = delegate.issuerX500Principal
        override fun getNotBefore(): Date = delegate.notBefore
        override fun getNotAfter(): Date = delegate.notAfter
        override fun getTBSCertificate(): ByteArray = delegate.tbsCertificate
        override fun getSignature(): ByteArray = delegate.signature
        override fun getSigAlgName(): String = delegate.sigAlgName
        override fun getSigAlgOID(): String = delegate.sigAlgOID
        override fun getSigAlgParams(): ByteArray? = delegate.sigAlgParams
        override fun getIssuerUniqueID(): BooleanArray? = delegate.issuerUniqueID
        override fun getSubjectUniqueID(): BooleanArray? = delegate.subjectUniqueID
        override fun getKeyUsage(): BooleanArray? = delegate.keyUsage
        override fun getExtendedKeyUsage(): MutableList<String>? = delegate.extendedKeyUsage
        override fun getBasicConstraints(): Int = delegate.basicConstraints
        override fun getSubjectAlternativeNames(): MutableCollection<MutableList<*>>? =
            delegate.subjectAlternativeNames
        override fun getIssuerAlternativeNames(): MutableCollection<MutableList<*>>? =
            delegate.issuerAlternativeNames
        override fun getEncoded(): ByteArray = delegate.encoded
        override fun verify(key: PublicKey?) = delegate.verify(key)
        override fun verify(key: PublicKey?, sigProvider: String?) =
            delegate.verify(key, sigProvider)
        override fun verify(key: PublicKey?, sigProvider: Provider?) =
            delegate.verify(key, sigProvider)
        override fun toString(): String = delegate.toString()
        override fun getPublicKey(): PublicKey = delegate.publicKey
        override fun hasUnsupportedCriticalExtension(): Boolean =
            delegate.hasUnsupportedCriticalExtension()
        override fun getCriticalExtensionOIDs(): MutableSet<String>? =
            delegate.criticalExtensionOIDs
        override fun getNonCriticalExtensionOIDs(): MutableSet<String>? =
            delegate.nonCriticalExtensionOIDs
        override fun getExtensionValue(oid: String?): ByteArray? =
            delegate.getExtensionValue(oid)
    }

    internal data class CrlDistributionPoint(
        val urls: List<String>,
        val normalizedNames: Set<String>,
    )

    internal data class ParsedIdp(
        val hasDistributionPoint: Boolean,
        val hasRelativeDp: Boolean,
        val fullNameUris: Set<String>,
        val onlyContainsUserCerts: Boolean,
        val onlyContainsCACerts: Boolean,
        val onlyContainsAttributeCerts: Boolean,
        val indirectCrl: Boolean,
        val hasOnlySomeReasons: Boolean,
    )

    private class CachedCrl(
        val crl: X509CRL,
        val sizeBytes: Int,
        val cacheExpiresAtMs: Long,
        val thisUpdateMs: Long,
        val nextUpdateMs: Long,
        val idp: ParsedIdp?,
        val verifiedIssuers: MutableSet<IssuerKey> = ConcurrentHashMap.newKeySet(),
    )

    private sealed class FetchOutcome {
        class Loaded(val entry: CachedCrl) : FetchOutcome()
        class Unavailable(val reason: String) : FetchOutcome()
        class TimedOut(val reason: String) : FetchOutcome()
    }

    private class InFlightFetch(
        val activeConn: AtomicReference<HttpURLConnection?>,
        val cancelled: AtomicBoolean,
        val waiters: AtomicInteger,
        val maxDeadlineMs: AtomicLong,
        val socketDeadlineMs: Long,
        val shared: Boolean,
    ) {
        lateinit var task: FutureTask<FetchOutcome>
    }

    private val cacheLock = Any()
    private val crlCache = object : LinkedHashMap<String, CachedCrl>(16, 0.75f, true) {}
    private var crlCacheBytes = 0

    private val inFlightLock = Any()
    private val inFlight = HashMap<String, InFlightFetch>()

    /** Clears the in-memory CRL cache. Package-internal for JVM tests. */
    internal fun clearCacheForTesting() {
        synchronized(cacheLock) {
            crlCache.clear()
            crlCacheBytes = 0
        }
    }

    /** Current OCSP HTTP queue depth. Package-internal for JVM tests. */
    internal fun ocspQueueSizeForTesting(): Int = ocspThreads.queue.size

    internal fun computeDeadlineMs(
        timeoutMs: Long,
        startClockMs: Long = monotonicClockMs(),
    ): Long {
        val budgetMs = (if (timeoutMs > 0L) timeoutMs else DEFAULT_TIMEOUT_MS)
            .coerceAtMost(MAX_TIMEOUT_MS)
        return startClockMs + budgetMs
    }

    /**
     * Resolves an absolute suspend-inclusive (`CLOCK_BOOTTIME`) deadline in
     * milliseconds passed across JNI from Rust's `DeadlineBudget`.
     *
     * - [DEADLINE_UNBOUNDED_MS] (`-1`): applies [DEFAULT_TIMEOUT_MS] from [startClockMs].
     * - `<=` [DEADLINE_EXPIRED_MS] (`-2`): returns an already-expired instant.
     * - `>= 0`: preserves the absolute `CLOCK_BOOTTIME` expiry directly (never
     *   crediting time lost to preemption or suspend before Kotlin entry),
     *   capped only at `startClockMs + MAX_TIMEOUT_MS`.
     */
    internal fun resolveAbsoluteDeadlineMs(
        deadlineBoottimeMs: Long,
        startClockMs: Long = monotonicClockMs(),
    ): Long = when {
        deadlineBoottimeMs == DEADLINE_UNBOUNDED_MS -> startClockMs + DEFAULT_TIMEOUT_MS
        deadlineBoottimeMs <= DEADLINE_EXPIRED_MS -> {
            if (startClockMs > Long.MIN_VALUE) startClockMs - 1L else Long.MIN_VALUE
        }
        else -> {
            val maxAllowed = if (Long.MAX_VALUE - MAX_TIMEOUT_MS < startClockMs) {
                Long.MAX_VALUE
            } else {
                startClockMs + MAX_TIMEOUT_MS
            }
            deadlineBoottimeMs.coerceAtMost(maxAllowed)
        }
    }

    internal fun remainingMs(deadlineMs: Long): Long {
        val diff = deadlineMs - monotonicClockMs()
        return if (diff <= 0L) 0L else diff
    }

    internal fun isExpired(deadlineMs: Long): Boolean = remainingMs(deadlineMs) <= 0L

    internal fun advanceNowMs(baseNowMs: Long, startClockMs: Long): Long {
        val elapsed = (monotonicClockMs() - startClockMs).coerceAtLeast(0L)
        return if (Long.MAX_VALUE - elapsed < baseNowMs) Long.MAX_VALUE else baseNowMs + elapsed
    }

    /**
     * Checks revocation for [leaf], whose verified direct issuer is [issuer].
     *
     * [timeoutMs] is the remaining handshake budget in milliseconds, or `<= 0`
     * when the caller opted out of a deadline (a 15 s safety cap still applies).
     */
    fun checkRevocation(
        leaf: X509Certificate,
        issuer: X509Certificate,
        ocspResponse: ByteArray?,
        nowMs: Long,
        timeoutMs: Long,
    ): Result = checkRevocationWithDeadline(
        leaf = leaf,
        issuer = issuer,
        ocspResponse = ocspResponse,
        nowMs = nowMs,
        deadlineMs = computeDeadlineMs(timeoutMs),
    )

    /**
     * Checks revocation against a caller-anchored suspend-inclusive
     * [deadlineMs] so time spent in chain validation counts against the same
     * call budget.
     */
    internal fun checkRevocationWithDeadline(
        leaf: X509Certificate,
        issuer: X509Certificate,
        ocspResponse: ByteArray?,
        nowMs: Long,
        deadlineMs: Long,
    ): Result {
        if (isExpired(deadlineMs)) {
            return Result.timedOut("deadline expired before revocation check")
        }

        // Advance `nowMs` by suspend-inclusive monotonic time elapsed during
        // this call so CRL/OCSP freshness checks re-evaluated after network
        // fetches cannot accept an artifact whose `nextUpdate` passed mid-call,
        // while still honouring caller-supplied `nowMs` offsets in tests.
        val startClockMs = monotonicClockMs()
        val effectiveNowMs: () -> Long = { advanceNowMs(nowMs, startClockMs) }

        if (ocspResponse != null && ocspResponse.isNotEmpty()) {
            return verifyOcspResponseWithDeadline(
                leaf = leaf,
                issuer = issuer,
                ocspResponse = ocspResponse,
                nowMsProvider = effectiveNowMs,
                deadlineMs = deadlineMs,
                isStapled = true,
            )
        }

        val crlDps = extractCrlDistributionPoints(leaf)
        val ocspUrls = extractOcspUrls(leaf)

        if (crlDps.isNotEmpty()) {
            val crlResult = checkCrlDistributionPoints(leaf, issuer, crlDps, effectiveNowMs, deadlineMs)
            if (crlResult.code != RESULT_UNAVAILABLE) {
                return crlResult
            }
            // CRL could not be retrieved or validated before the deadline; if
            // the leaf also names an HTTP(S) OCSP responder and budget remains,
            // try OCSP before reporting unavailable.
            if (ocspUrls.isNotEmpty()) {
                if (isExpired(deadlineMs)) {
                    return Result.timedOut("deadline expired before OCSP fallback")
                }
                val ocspResult = checkLiveOcspUrls(leaf, issuer, ocspUrls, effectiveNowMs, deadlineMs)
                if (ocspResult.code != RESULT_UNAVAILABLE) {
                    return ocspResult
                }
                return Result.unavailable("${crlResult.message}; ${ocspResult.message}")
            }
            return crlResult
        }

        if (ocspUrls.isNotEmpty()) {
            return checkLiveOcspUrls(leaf, issuer, ocspUrls, effectiveNowMs, deadlineMs)
        }

        return Result.unavailable("certificate has no HTTP(S) CRL distribution point or OCSP responder")
    }

    private fun verifyOcspResponseWithDeadline(
        leaf: X509Certificate,
        issuer: X509Certificate,
        ocspResponse: ByteArray,
        nowMsProvider: () -> Long,
        deadlineMs: Long,
        isStapled: Boolean,
    ): Result {
        val label = if (isStapled) "stapled OCSP" else "OCSP"
        if (isExpired(deadlineMs)) {
            return Result.timedOut("deadline expired before $label validation")
        }
        val cancelled = AtomicBoolean(false)
        val task = FutureTask(Callable {
            try {
                if (cancelled.get() || isExpired(deadlineMs)) {
                    return@Callable Result.timedOut("deadline expired before $label validation")
                }
                ocspVerifyHookForTesting?.invoke()
                if (cancelled.get() || isExpired(deadlineMs)) {
                    return@Callable Result.timedOut("$label validation timed out")
                }
                verifyOcspResponseBytes(
                    leaf = leaf,
                    issuer = issuer,
                    ocspResponse = ocspResponse,
                    nowMs = nowMsProvider(),
                    isStapled = isStapled,
                )
            } finally {
                // Clear any interrupt status left by task.cancel(true) before
                // returning the worker thread to the pool.
                Thread.interrupted()
            }
        })
        try {
            ocspVerifyThreads.execute(task)
        } catch (_: RejectedExecutionException) {
            return Result.timedOut("$label validation worker queue saturated")
        }
        try {
            while (true) {
                val left = remainingMs(deadlineMs)
                if (left <= 0L) {
                    cancelled.set(true)
                    task.cancel(true)
                    ocspVerifyThreads.remove(task)
                    return Result.timedOut("$label validation timed out")
                }
                val slice = left.coerceAtMost(5_000L)
                try {
                    val verdict = task.get(slice, TimeUnit.MILLISECONDS)
                    if (isExpired(deadlineMs)) {
                        return Result.timedOut("$label validation timed out")
                    }
                    return verdict
                } catch (_: TimeoutException) {
                    // Loop and re-check remainingMs(deadlineMs) against the
                    // suspend-inclusive clock.
                }
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            cancelled.set(true)
            task.cancel(true)
            ocspVerifyThreads.remove(task)
            return Result.timedOut("$label validation interrupted")
        } catch (e: ExecutionException) {
            if (isExpired(deadlineMs)) {
                return Result.timedOut("$label validation timed out")
            }
            val detail = "$label validation failed: ${e.cause?.message ?: e}"
            return if (isStapled) Result.revoked(detail) else Result.unavailable(detail)
        } catch (_: java.util.concurrent.CancellationException) {
            return Result.timedOut("$label validation cancelled")
        }
    }

    private fun verifyOcspResponseBytes(
        leaf: X509Certificate,
        issuer: X509Certificate,
        ocspResponse: ByteArray,
        nowMs: Long,
        isStapled: Boolean,
    ): Result {
        return try {
            val validator = CertPathValidator.getInstance("PKIX")
            val checker = validator.revocationChecker as PKIXRevocationChecker
            // Zero network I/O: NO_FALLBACK with explicit ocspResponses checks
            // only the supplied DER response bytes for `leaf`. Omit
            // ONLY_END_ENTITY because the CertPath contains only `leaf`, and
            // ONLY_END_ENTITY skips revocation checking for CA-flagged TLS
            // leaves (`basicConstraints >= 0`).
            checker.options = EnumSet.of(
                PKIXRevocationChecker.Option.NO_FALLBACK,
            )
            checker.ocspResponses = mapOf(leaf to ocspResponse)
            val anchorCert: X509Certificate =
                if (leaf.issuerX500Principal == issuer.subjectX500Principal &&
                    !leaf.issuerX500Principal.encoded.contentEquals(
                        issuer.subjectX500Principal.encoded,
                    )
                ) {
                    IssuerSubjectOverrideCert(issuer, leaf.issuerX500Principal)
                } else {
                    issuer
                }
            val params = PKIXParameters(setOf(TrustAnchor(anchorCert, null))).apply {
                certPathCheckers = listOf(checker)
                isRevocationEnabled = false
                date = Date(nowMs)
            }
            validator.validate(certFactory.get().generateCertPath(listOf(leaf)), params)
            Result.OK
        } catch (e: CertPathValidatorException) {
            if (isStapled) {
                Result.revoked("stapled OCSP rejected (${e.reason}): ${e.message ?: e}")
            } else if (e.reason == BasicReason.REVOKED) {
                Result.revoked("OCSP reported certificate revoked: ${e.message ?: e}")
            } else {
                Result.unavailable("OCSP response rejected (${e.reason}): ${e.message ?: e}")
            }
        } catch (e: GeneralSecurityException) {
            if (isStapled) {
                Result.revoked("stapled OCSP validation failed: ${e.message ?: e}")
            } else {
                Result.unavailable("OCSP validation failed: ${e.message ?: e}")
            }
        }
    }

    private fun checkLiveOcspUrls(
        leaf: X509Certificate,
        issuer: X509Certificate,
        ocspUrls: List<String>,
        nowMsProvider: () -> Long,
        deadlineMs: Long,
    ): Result {
        val requestDer = buildOcspRequestDer(leaf, issuer)
            ?: return Result.unavailable("could not build OCSP request for certificate")

        var lastUnavailable = "no OCSP response could be retrieved"
        for (url in ocspUrls) {
            if (isExpired(deadlineMs)) {
                return Result.timedOut("deadline expired before OCSP request")
            }
            when (val fetched = fetchLiveOcspBytes(url, requestDer, deadlineMs)) {
                is BytesOutcome.Ok -> {
                    val verdict = verifyOcspResponseWithDeadline(
                        leaf = leaf,
                        issuer = issuer,
                        ocspResponse = fetched.bytes,
                        nowMsProvider = nowMsProvider,
                        deadlineMs = deadlineMs,
                        isStapled = false,
                    )
                    if (verdict.code == RESULT_REVOKED || verdict.code == RESULT_TIMED_OUT || verdict.code == RESULT_OK) {
                        return verdict
                    }
                    lastUnavailable = verdict.message ?: lastUnavailable
                }
                is BytesOutcome.TimedOut -> return Result.timedOut(fetched.reason)
                is BytesOutcome.Unavailable -> lastUnavailable = fetched.reason
            }
        }
        if (isExpired(deadlineMs)) {
            return Result.timedOut("deadline expired during OCSP check")
        }
        return Result.unavailable(lastUnavailable)
    }

    private fun fetchLiveOcspBytes(
        url: String,
        requestDer: ByteArray,
        deadlineMs: Long,
    ): BytesOutcome {
        val remMs = remainingMs(deadlineMs)
        if (remMs <= 0L) {
            return BytesOutcome.TimedOut("OCSP request timed out before start")
        }
        val activeConn = AtomicReference<HttpURLConnection?>(null)
        val cancelled = AtomicBoolean(false)
        val task = FutureTask(Callable {
            try {
                if (cancelled.get() || isExpired(deadlineMs)) {
                    return@Callable BytesOutcome.TimedOut("OCSP request timed out before start")
                }
                ocspFetchHookForTesting?.invoke(url)
                if (cancelled.get() || isExpired(deadlineMs)) {
                    return@Callable BytesOutcome.TimedOut("OCSP request timed out before start")
                }
                executeHttpRequest(
                    initialUrl = url,
                    method = "POST",
                    requestBody = requestDer,
                    contentType = "application/ocsp-request",
                    accept = "application/ocsp-response",
                    maxBytes = MAX_OCSP_BYTES,
                    activeConn = activeConn,
                    cancelled = cancelled,
                    deadlineMsProvider = { deadlineMs },
                    label = "OCSP",
                )
            } finally {
                Thread.interrupted()
            }
        })
        try {
            ocspThreads.execute(task)
        } catch (_: RejectedExecutionException) {
            return BytesOutcome.TimedOut("OCSP worker queue saturated")
        }
        try {
            // Wake periodically on long waits or immediately on completion;
            // re-check the suspend-inclusive clock in case the device slept.
            while (true) {
                val left = remainingMs(deadlineMs)
                if (left <= 0L) {
                    abortConnectionTask(task, ocspThreads, cancelled, activeConn)
                    return BytesOutcome.TimedOut("OCSP request timed out")
                }
                val slice = left.coerceAtMost(5_000L)
                try {
                    val outcome = task.get(slice, TimeUnit.MILLISECONDS)
                    if (isExpired(deadlineMs)) {
                        return BytesOutcome.TimedOut("OCSP request timed out")
                    }
                    return outcome
                } catch (_: TimeoutException) {
                    // Loop and re-check remainingMs(deadlineMs) against the
                    // suspend-inclusive clock.
                }
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            abortConnectionTask(task, ocspThreads, cancelled, activeConn)
            return BytesOutcome.TimedOut("OCSP request interrupted")
        } catch (e: ExecutionException) {
            if (isExpired(deadlineMs)) {
                return BytesOutcome.TimedOut("OCSP request timed out")
            }
            return BytesOutcome.Unavailable("OCSP request failed: ${e.cause?.message ?: e}")
        } catch (_: java.util.concurrent.CancellationException) {
            return BytesOutcome.TimedOut("OCSP request cancelled")
        }
    }

    private fun abortConnectionTask(
        task: FutureTask<*>,
        pool: ThreadPoolExecutor,
        cancelled: AtomicBoolean,
        activeConn: AtomicReference<HttpURLConnection?>,
    ) {
        cancelled.set(true)
        task.cancel(true)
        pool.remove(task)
        try {
            activeConn.getAndSet(null)?.disconnect()
        } catch (_: Throwable) {
            // Best-effort socket close so the worker unblocks quickly.
        }
    }

    private fun isFlightAborted(flight: InFlightFetch): Boolean =
        flight.cancelled.get() ||
            isExpired(flight.maxDeadlineMs.get()) ||
            Thread.currentThread().isInterrupted

    private fun checkCrlDistributionPoints(
        leaf: X509Certificate,
        issuer: X509Certificate,
        crlDps: List<CrlDistributionPoint>,
        nowMsProvider: () -> Long,
        deadlineMs: Long,
    ): Result {
        // Check issuer cRLSign once up front (RFC 5280 §6.3.3(f)).
        val issuerKeyUsage = issuer.keyUsage
        if (issuerKeyUsage != null && (issuerKeyUsage.size <= 6 || !issuerKeyUsage[6])) {
            return Result.unavailable("issuer certificate lacks cRLSign key usage")
        }

        // Fast path: check cached entries across all candidate URLs before any network I/O.
        for (dp in crlDps) {
            for (dpUrl in dp.urls) {
                if (isExpired(deadlineMs)) {
                    return Result.timedOut("deadline expired before cached CRL check")
                }
                val checkNow = nowMsProvider()
                val cached = getCachedCrl(dpUrl, checkNow) ?: continue
                val verdict = validateAndCheckCrl(cached, leaf, issuer, dp.normalizedNames, nowMsProvider)
                if (isExpired(deadlineMs)) {
                    return Result.timedOut("deadline expired during cached CRL validation")
                }
                if (verdict.code == RESULT_REVOKED || verdict.code == RESULT_OK) {
                    return verdict
                }
                // Evict only when the cached entry itself is no longer valid;
                // an IDP/issuer mismatch for one DP may still match a later DP
                // that shares the same mirror URL.
                if (nowMsProvider() >= cached.nextUpdateMs ||
                    verdict.message?.contains("signature verification failed") == true
                ) {
                    evictCachedCrl(dpUrl, cached)
                }
            }
        }

        // Track URLs already fetched during this call so two distribution
        // points sharing a mirror URL reuse the fetched CRL without a duplicate
        // HTTP round trip while validating against each DP's own name set.
        val fetchedThisCall = HashMap<String, FetchOutcome>()
        var lastUnavailable = "no CRL could be retrieved"
        for (dp in crlDps) {
            for (dpUrl in dp.urls) {
                if (isExpired(deadlineMs)) {
                    return Result.timedOut("deadline expired during CRL check")
                }
                val fetched = fetchedThisCall[dpUrl] ?: run {
                    val res = fetchCrlSingleflight(dpUrl, nowMsProvider, deadlineMs)
                    if (res !is FetchOutcome.TimedOut) {
                        fetchedThisCall[dpUrl] = res
                    }
                    res
                }
                when (fetched) {
                    is FetchOutcome.Loaded -> {
                        // Re-evaluate freshness against the live clock before
                        // and after validation so a CRL whose nextUpdate passed
                        // mid-download or mid-validation is neither accepted
                        // clean nor cached.
                        val verdict = validateAndCheckCrl(
                            fetched.entry,
                            leaf,
                            issuer,
                            dp.normalizedNames,
                            nowMsProvider,
                        )
                        if (isExpired(deadlineMs)) {
                            return Result.timedOut("deadline expired during CRL validation")
                        }
                        if (verdict.code == RESULT_REVOKED || verdict.code == RESULT_OK) {
                            if (nowMsProvider() < fetched.entry.nextUpdateMs &&
                                fetched.entry.cacheExpiresAtMs > monotonicClockMs()
                            ) {
                                putCachedCrl(dpUrl, fetched.entry)
                            }
                            return verdict
                        }
                        lastUnavailable = verdict.message ?: lastUnavailable
                    }
                    is FetchOutcome.TimedOut -> {
                        return Result.timedOut(fetched.reason)
                    }
                    is FetchOutcome.Unavailable -> {
                        lastUnavailable = fetched.reason
                    }
                }
            }
        }

        if (isExpired(deadlineMs)) {
            return Result.timedOut("deadline expired during CRL check")
        }
        return Result.unavailable(lastUnavailable)
    }

    private fun validateAndCheckCrl(
        cached: CachedCrl,
        leaf: X509Certificate,
        issuer: X509Certificate,
        dpNormalizedNames: Set<String>,
        nowMsProvider: () -> Long,
    ): Result {
        val initialNowMs = nowMsProvider()
        val crl = cached.crl
        if (crl.issuerX500Principal != issuer.subjectX500Principal ||
            crl.issuerX500Principal != leaf.issuerX500Principal
        ) {
            return Result.unavailable("CRL issuer does not match certificate issuer")
        }
        if (cached.thisUpdateMs > initialNowMs + THIS_UPDATE_CLOCK_SKEW_MS) {
            return Result.unavailable("CRL thisUpdate is in the future")
        }
        if (initialNowMs >= cached.nextUpdateMs) {
            return Result.unavailable("CRL nextUpdate has passed")
        }
        val idp = cached.idp
        if (idp != null) {
            if (idp.onlyContainsUserCerts && leaf.basicConstraints >= 0) {
                return Result.unavailable(
                    "CRL IssuingDistributionPoint only covers end-entity certificates",
                )
            }
            if (idp.onlyContainsCACerts && leaf.basicConstraints < 0) {
                return Result.unavailable(
                    "CRL IssuingDistributionPoint only covers CA certificates",
                )
            }
            if (idp.hasDistributionPoint &&
                dpNormalizedNames.none { it in idp.fullNameUris }
            ) {
                return Result.unavailable("CRL IssuingDistributionPoint does not match leaf DP")
            }
        }
        val issuerKey = IssuerKey(issuer.subjectX500Principal.encoded, issuer.publicKey.encoded)
        if (issuerKey !in cached.verifiedIssuers) {
            try {
                crl.verify(issuer.publicKey)
            } catch (e: GeneralSecurityException) {
                return Result.unavailable("CRL signature verification failed: ${e.message ?: e}")
            }
            cached.verifiedIssuers.add(issuerKey)
        }
        val isRevoked = crl.isRevoked(leaf)
        crlValidateHookForTesting?.invoke()
        if (isRevoked) {
            return Result.revoked("certificate serial is listed in CRL")
        }
        if (nowMsProvider() >= cached.nextUpdateMs) {
            return Result.unavailable("CRL nextUpdate has passed")
        }
        return Result.OK
    }

    private fun fetchCrlSingleflight(
        url: String,
        nowMsProvider: () -> Long,
        deadlineMs: Long,
    ): FetchOutcome {
        // Attempt 0 coalesces onto any in-flight fetch to avoid thundering
        // herds. If a shorter-budget shared flight times out while this caller
        // still has budget remaining, attempt 1 refuses any flight whose socket
        // was armed with a shorter deadline, guaranteeing this caller gets a
        // socket armed with its own remaining deadline even if another
        // short-budget caller starts a new shared flight in the meantime.
        for (attempt in 0 until 2) {
            if (isExpired(deadlineMs)) {
                return FetchOutcome.TimedOut("CRL download timed out before start")
            }
            val flight = acquireInFlight(
                url = url,
                nowMsProvider = nowMsProvider,
                deadlineMs = deadlineMs,
                allowShorterFlight = (attempt == 0),
            ) ?: return FetchOutcome.TimedOut("CRL worker queue saturated")
            val outcome = waitOnInFlight(url, flight, deadlineMs)
            if (outcome is FetchOutcome.TimedOut && !isExpired(deadlineMs) && attempt == 0) {
                continue
            }
            return outcome
        }
        return FetchOutcome.TimedOut("CRL download timed out")
    }

    private fun acquireInFlight(
        url: String,
        nowMsProvider: () -> Long,
        deadlineMs: Long,
        allowShorterFlight: Boolean,
    ): InFlightFetch? {
        var started: InFlightFetch? = null
        val flight = synchronized(inFlightLock) {
            val existing = inFlight[url]
            if (existing != null &&
                !existing.cancelled.get() &&
                (allowShorterFlight || existing.socketDeadlineMs >= deadlineMs)
            ) {
                existing.waiters.incrementAndGet()
                bumpMaxDeadline(existing.maxDeadlineMs, deadlineMs)
                existing
            } else {
                // If an active shorter-budget shared flight is still running
                // for other waiters, leave it registered and run a dedicated
                // flight armed with our own deadline instead of clobbering it.
                val registerShared = existing == null || existing.cancelled.get()
                val created = InFlightFetch(
                    activeConn = AtomicReference(null),
                    cancelled = AtomicBoolean(false),
                    waiters = AtomicInteger(1),
                    maxDeadlineMs = AtomicLong(deadlineMs),
                    socketDeadlineMs = deadlineMs,
                    shared = registerShared,
                )
                created.task = FutureTask(Callable {
                    try {
                        downloadAndParseCrl(url, nowMsProvider, created)
                    } finally {
                        if (registerShared) {
                            synchronized(inFlightLock) {
                                if (inFlight[url] === created) {
                                    inFlight.remove(url)
                                }
                            }
                        }
                        Thread.interrupted()
                    }
                })
                if (registerShared) {
                    inFlight[url] = created
                }
                started = created
                created
            }
        }
        if (started != null) {
            try {
                crlThreads.execute(started.task)
            } catch (_: RejectedExecutionException) {
                synchronized(inFlightLock) {
                    started.cancelled.set(true)
                    if (started.shared && inFlight[url] === started) {
                        inFlight.remove(url)
                    }
                }
                started.task.cancel(false)
                return null
            }
        }
        return flight
    }

    private fun waitOnInFlight(
        url: String,
        flight: InFlightFetch,
        deadlineMs: Long,
    ): FetchOutcome {
        if (isExpired(deadlineMs)) {
            releaseWaiter(url, flight)
            return FetchOutcome.TimedOut("CRL download timed out")
        }
        try {
            // Bound each `FutureTask.get` slice so that if the device wakes
            // from deep sleep (where JVM `LockSupport.parkNanos` pauses), the
            // loop promptly re-checks the suspend-inclusive clock.
            while (true) {
                val left = remainingMs(deadlineMs)
                if (left <= 0L) {
                    releaseWaiter(url, flight)
                    return FetchOutcome.TimedOut("CRL download timed out")
                }
                val slice = left.coerceAtMost(5_000L)
                try {
                    val outcome = flight.task.get(slice, TimeUnit.MILLISECONDS)
                    if (isExpired(deadlineMs)) {
                        return FetchOutcome.TimedOut("CRL download timed out")
                    }
                    return outcome
                } catch (_: TimeoutException) {
                    // Re-check remainingMs(deadlineMs) on the next iteration.
                }
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            releaseWaiter(url, flight)
            return FetchOutcome.TimedOut("CRL download interrupted")
        } catch (e: ExecutionException) {
            if (isExpired(deadlineMs)) {
                return FetchOutcome.TimedOut("CRL download timed out")
            }
            return FetchOutcome.Unavailable("CRL download failed: ${e.cause?.message ?: e}")
        } catch (_: java.util.concurrent.CancellationException) {
            return FetchOutcome.TimedOut("CRL download cancelled")
        }
    }

    private fun releaseWaiter(url: String, flight: InFlightFetch) {
        var shouldAbort = false
        synchronized(inFlightLock) {
            if (flight.waiters.decrementAndGet() <= 0) {
                flight.cancelled.set(true)
                if (flight.shared && inFlight[url] === flight) {
                    inFlight.remove(url)
                }
                shouldAbort = true
            }
        }
        if (shouldAbort) {
            abortConnectionTask(flight.task, crlThreads, flight.cancelled, flight.activeConn)
        }
    }

    private fun downloadAndParseCrl(
        initialUrl: String,
        nowMsProvider: () -> Long,
        flight: InFlightFetch,
    ): FetchOutcome {
        if (isFlightAborted(flight)) {
            return FetchOutcome.TimedOut("CRL download timed out before start")
        }
        val bytesOutcome = executeHttpRequest(
            initialUrl = initialUrl,
            method = "GET",
            requestBody = null,
            contentType = null,
            accept = "application/pkix-crl, */*;q=0.1",
            maxBytes = MAX_CRL_BYTES,
            activeConn = flight.activeConn,
            cancelled = flight.cancelled,
            deadlineMsProvider = { flight.maxDeadlineMs.get() },
            label = "CRL",
        )
        val bytes = when (bytesOutcome) {
            is BytesOutcome.Ok -> bytesOutcome.bytes
            is BytesOutcome.Unavailable -> return FetchOutcome.Unavailable(bytesOutcome.reason)
            is BytesOutcome.TimedOut -> return FetchOutcome.TimedOut(bytesOutcome.reason)
        }

        crlPostDownloadHookForTesting?.invoke(initialUrl)
        if (isFlightAborted(flight)) {
            return FetchOutcome.TimedOut("CRL parse timed out before decode")
        }

        val crl = try {
            certFactory.get().generateCRL(ByteArrayInputStream(bytes)) as X509CRL
        } catch (e: Exception) {
            return FetchOutcome.Unavailable("CRL parse failed: ${e.message ?: e}")
        }

        if (isFlightAborted(flight)) {
            return FetchOutcome.TimedOut("CRL parse timed out after decode")
        }

        if (!isStrongSignatureAlgorithm(crl)) {
            return FetchOutcome.Unavailable(
                "CRL uses unsupported or weak signature algorithm: ${crl.sigAlgOID}",
            )
        }

        val thisUpdate = crl.thisUpdate
            ?: return FetchOutcome.Unavailable("CRL missing thisUpdate")
        val nextUpdate = crl.nextUpdate
            ?: return FetchOutcome.Unavailable("CRL missing nextUpdate")
        if (nextUpdate.time <= thisUpdate.time) {
            return FetchOutcome.Unavailable("CRL nextUpdate must be after thisUpdate")
        }
        if (crl.getExtensionValue(OID_DELTA_CRL_INDICATOR) != null) {
            return FetchOutcome.Unavailable("delta CRLs are not supported")
        }

        val criticalOids = crl.criticalExtensionOIDs
        if (criticalOids != null) {
            for (oid in criticalOids) {
                if (oid !in SUPPORTED_CRITICAL_CRL_EXTENSIONS) {
                    return FetchOutcome.Unavailable("CRL carries unsupported critical extension $oid")
                }
            }
        }

        if (isFlightAborted(flight)) {
            return FetchOutcome.TimedOut("CRL parse timed out before entry scan")
        }

        // RFC 5280 §5.3: if any revoked-certificate entry carries an
        // unrecognized critical CRL entry extension, the CRL MUST NOT be used
        // to determine any certificate's revocation status. Scan raw DER bytes
        // in place so we never materialize every entry into Java heap objects.
        val derBytes = if (bytes.isNotEmpty() &&
            bytes[0].toInt() == 0x30 &&
            readDerTlv(bytes, 0, bytes.size)?.nextOffset == bytes.size
        ) {
            bytes
        } else {
            try {
                crl.encoded
            } catch (e: Exception) {
                return FetchOutcome.Unavailable("CRL DER encoding unavailable: ${e.message ?: e}")
            }
        }
        when (scanCriticalEntryExtensions(derBytes) { isFlightAborted(flight) }) {
            ENTRY_SCAN_UNSUPPORTED -> {
                return FetchOutcome.Unavailable("CRL carries unsupported critical entry extension")
            }
            ENTRY_SCAN_ABORTED -> {
                return FetchOutcome.TimedOut("CRL parse timed out during entry scan")
            }
        }

        if (isFlightAborted(flight)) {
            return FetchOutcome.TimedOut("CRL parse timed out before IDP check")
        }

        val idpBytes = crl.getExtensionValue(OID_ISSUING_DISTRIBUTION_POINT)
        val idp = if (idpBytes != null) {
            val parsed = parseIssuingDistributionPoint(idpBytes)
                ?: return FetchOutcome.Unavailable("CRL IssuingDistributionPoint is malformed")
            if ((parsed.onlyContainsUserCerts && parsed.onlyContainsCACerts) ||
                parsed.onlyContainsAttributeCerts ||
                parsed.indirectCrl ||
                parsed.hasOnlySomeReasons ||
                parsed.hasRelativeDp
            ) {
                return FetchOutcome.Unavailable("CRL IssuingDistributionPoint scope is incompatible")
            }
            parsed
        } else {
            null
        }

        if (isFlightAborted(flight)) {
            return FetchOutcome.TimedOut("CRL parse timed out before pre-warm")
        }

        // Pre-warm the CRL's internal lookup structure (e.g. BoringSSL's sorted
        // revoked-serial stack) on this owning worker thread before publishing
        // the X509CRL to the cache or concurrent waiters.
        crl.getRevokedCertificate(BigInteger.ZERO)

        if (isFlightAborted(flight)) {
            return FetchOutcome.TimedOut("CRL parse timed out after pre-warm")
        }

        val nowBootMs = monotonicClockMs()
        val postFetchNowMs = nowMsProvider()
        val untilNextUpdateMs = if (nextUpdate.time > postFetchNowMs) {
            (nextUpdate.time - postFetchNowMs).coerceAtMost(CACHE_TTL_MS)
        } else {
            0L
        }
        val cacheExpiresAtMs = nowBootMs + untilNextUpdateMs
        val entry = CachedCrl(
            crl = crl,
            sizeBytes = bytes.size,
            cacheExpiresAtMs = cacheExpiresAtMs,
            thisUpdateMs = thisUpdate.time,
            nextUpdateMs = nextUpdate.time,
            idp = idp,
        )
        return FetchOutcome.Loaded(entry)
    }

    internal fun isStrongSignatureAlgorithm(crl: X509CRL): Boolean {
        val oid = crl.sigAlgOID ?: return false
        if (oid in WEAK_SIGNATURE_OIDS) return false
        if (oid == OID_RSASSA_PSS) {
            // Per RFC 4055, absent RSASSA-PSS parameters default to SHA-1 / MGF1-SHA-1.
            val paramsBytes = crl.sigAlgParams ?: return false
            return isStrongRsassaPssParams(paramsBytes)
        }
        return true
    }

    /**
     * Parses RFC 4055 §3.1 DER `RSASSA-PSS-params` directly without relying on
     * provider-specific `AlgorithmParameters("RSASSA-PSS")` support (which
     * varies across Android API levels). Rejects omitted `[0]`/`[1]` defaults
     * (which default to SHA-1 / MGF1-SHA-1) and requires a strong hash OID
     * for both the message digest and MGF1.
     */
    internal fun isStrongRsassaPssParams(paramsBytes: ByteArray): Boolean {
        val seq = readDerTlv(paramsBytes, 0, paramsBytes.size) ?: return false
        if (seq.tag != 0x30 || seq.nextOffset != paramsBytes.size) return false

        var hashOid: DerTlv? = null
        var mgfHashOid: DerTlv? = null
        var pos = seq.valueStart
        while (pos < seq.valueEnd) {
            val field = readDerTlv(paramsBytes, pos, seq.valueEnd) ?: return false
            pos = field.nextOffset
            when (field.tag) {
                0xA0 -> {
                    if (hashOid != null) return false
                    val oid = readHashAlgIdOid(paramsBytes, field.valueStart, field.valueEnd)
                        ?: return false
                    hashOid = oid
                }
                0xA1 -> {
                    if (mgfHashOid != null) return false
                    val mgfAlgId = readDerTlv(paramsBytes, field.valueStart, field.valueEnd)
                        ?: return false
                    if (mgfAlgId.tag != 0x30 || mgfAlgId.nextOffset != field.valueEnd) return false
                    val mgfOid = readDerTlv(paramsBytes, mgfAlgId.valueStart, mgfAlgId.valueEnd)
                        ?: return false
                    if (mgfOid.tag != 0x06 ||
                        mgfOid.valueEnd - mgfOid.valueStart != OID_ID_MGF1_VALUE.size ||
                        !bytesEqual(paramsBytes, mgfOid.valueStart, OID_ID_MGF1_VALUE)
                    ) {
                        return false
                    }
                    val oid = readHashAlgIdOid(paramsBytes, mgfOid.nextOffset, mgfAlgId.valueEnd)
                        ?: return false
                    mgfHashOid = oid
                }
                0xA2, 0xA3 -> {
                    // saltLength / trailerField — enforced by signature verification.
                }
                else -> return false
            }
        }
        val h = hashOid ?: return false
        val m = mgfHashOid ?: return false
        return isStrongHashOid(paramsBytes, h) && isStrongHashOid(paramsBytes, m)
    }

    private fun readHashAlgIdOid(bytes: ByteArray, start: Int, end: Int): DerTlv? {
        val algId = readDerTlv(bytes, start, end) ?: return null
        if (algId.tag != 0x30 || algId.nextOffset != end) return null
        val oid = readDerTlv(bytes, algId.valueStart, algId.valueEnd) ?: return null
        if (oid.tag != 0x06) return null
        if (oid.nextOffset != algId.valueEnd) {
            // Optional DER NULL parameters only.
            val nullParam = readDerTlv(bytes, oid.nextOffset, algId.valueEnd) ?: return null
            if (nullParam.tag != 0x05 ||
                nullParam.valueStart != nullParam.valueEnd ||
                nullParam.nextOffset != algId.valueEnd
            ) {
                return null
            }
        }
        return oid
    }

    private fun isStrongHashOid(bytes: ByteArray, oid: DerTlv): Boolean {
        val len = oid.valueEnd - oid.valueStart
        for (strong in STRONG_PSS_HASH_OIDS) {
            if (len == strong.size && bytesEqual(bytes, oid.valueStart, strong)) {
                return true
            }
        }
        return false
    }

    private sealed class BytesOutcome {
        class Ok(val bytes: ByteArray) : BytesOutcome()
        class Unavailable(val reason: String) : BytesOutcome()
        class TimedOut(val reason: String) : BytesOutcome()
    }

    private fun executeHttpRequest(
        initialUrl: String,
        method: String,
        requestBody: ByteArray?,
        contentType: String?,
        accept: String,
        maxBytes: Int,
        activeConn: AtomicReference<HttpURLConnection?>,
        cancelled: AtomicBoolean,
        deadlineMsProvider: () -> Long,
        label: String,
    ): BytesOutcome {
        var currentUrl = initialUrl
        var redirects = 0
        while (true) {
            if (cancelled.get()) {
                return BytesOutcome.TimedOut("$label request cancelled")
            }
            val remMs = remainingMs(deadlineMsProvider())
            if (remMs <= 0L) {
                return BytesOutcome.TimedOut("$label request timed out")
            }
            val conn = try {
                URI(currentUrl).toURL().openConnection() as? HttpURLConnection
                    ?: return BytesOutcome.Unavailable("$label URL is not HTTP(S)")
            } catch (e: Exception) {
                if (cancelled.get() || remainingMs(deadlineMsProvider()) <= 0L) {
                    return BytesOutcome.TimedOut("$label request timed out")
                }
                return BytesOutcome.Unavailable("$label URL open failed: ${e.message ?: e}")
            }
            activeConn.set(conn)
            try {
                if (cancelled.get()) {
                    return BytesOutcome.TimedOut("$label request cancelled")
                }
                val timeoutInt = remMs.coerceIn(1L, Int.MAX_VALUE.toLong()).toInt()
                conn.instanceFollowRedirects = false
                conn.useCaches = false
                conn.connectTimeout = timeoutInt
                conn.readTimeout = timeoutInt
                conn.requestMethod = method
                conn.setRequestProperty("Accept", accept)
                if (requestBody != null) {
                    if (contentType != null) {
                        conn.setRequestProperty("Content-Type", contentType)
                    }
                    conn.doOutput = true
                    conn.setFixedLengthStreamingMode(requestBody.size)
                    conn.outputStream.use { it.write(requestBody) }
                }

                val status = conn.responseCode
                if (cancelled.get() || remainingMs(deadlineMsProvider()) <= 0L) {
                    return BytesOutcome.TimedOut("$label request timed out")
                }
                val isRedirect = status in listOf(301, 302, 307, 308) ||
                    (status == 303 && requestBody == null)
                if (isRedirect) {
                    if (redirects >= MAX_REDIRECTS) {
                        return BytesOutcome.Unavailable("$label exceeded redirect limit")
                    }
                    val location = conn.getHeaderField("Location")
                        ?: return BytesOutcome.Unavailable("$label redirect missing Location header")
                    val resolved = resolveRedirect(currentUrl, location)
                        ?: return BytesOutcome.Unavailable("$label redirect target rejected")
                    currentUrl = resolved
                    redirects++
                    continue
                }
                if (status != HttpURLConnection.HTTP_OK) {
                    return BytesOutcome.Unavailable("$label server returned HTTP $status")
                }

                val declaredLength = conn.contentLengthLong
                if (declaredLength > maxBytes) {
                    return BytesOutcome.Unavailable("$label Content-Length ($declaredLength) exceeds cap")
                }
                val initialCapacity = if (declaredLength > 0L) {
                    declaredLength.coerceIn(16 * 1024L, MAX_INITIAL_CAPACITY.toLong()).toInt()
                } else {
                    16 * 1024
                }
                val out = ByteArrayOutputStream(initialCapacity)
                val buf = ByteArray(16 * 1024)
                conn.inputStream.use { stream ->
                    while (true) {
                        if (cancelled.get() || remainingMs(deadlineMsProvider()) <= 0L) {
                            return BytesOutcome.TimedOut("$label download timed out")
                        }
                        val n = stream.read(buf)
                        if (cancelled.get() || remainingMs(deadlineMsProvider()) <= 0L) {
                            return BytesOutcome.TimedOut("$label download timed out")
                        }
                        if (n < 0) break
                        if (out.size() + n > maxBytes) {
                            return BytesOutcome.Unavailable("$label body exceeded $maxBytes-byte cap")
                        }
                        out.write(buf, 0, n)
                    }
                }
                val body = out.toByteArray()
                if (body.isEmpty()) {
                    return BytesOutcome.Unavailable("$label body was empty")
                }
                return BytesOutcome.Ok(body)
            } catch (_: SocketTimeoutException) {
                return BytesOutcome.TimedOut("$label download timed out")
            } catch (e: IOException) {
                if (cancelled.get() || remainingMs(deadlineMsProvider()) <= 0L) {
                    return BytesOutcome.TimedOut("$label download timed out")
                }
                return BytesOutcome.Unavailable("$label download failed: ${e.message ?: e}")
            } catch (e: SecurityException) {
                if (cancelled.get() || remainingMs(deadlineMsProvider()) <= 0L) {
                    return BytesOutcome.TimedOut("$label download timed out")
                }
                return BytesOutcome.Unavailable("$label download blocked: ${e.message ?: e}")
            } finally {
                activeConn.compareAndSet(conn, null)
                try {
                    conn.disconnect()
                } catch (_: Throwable) {
                    // Ignore disconnect errors on cleanup.
                }
            }
        }
    }

    private fun resolveRedirect(currentUrl: String, location: String): String? {
        return try {
            val base = URI(currentUrl)
            val next = base.resolve(location.trim())
            val baseScheme = base.scheme?.lowercase(Locale.ROOT) ?: return null
            val nextScheme = next.scheme?.lowercase(Locale.ROOT) ?: return null
            if (nextScheme != "http" && nextScheme != "https") return null
            // Never downgrade an HTTPS URL to cleartext HTTP.
            if (baseScheme == "https" && nextScheme == "http") return null
            if (next.host.isNullOrEmpty()) return null
            next.toASCIIString()
        } catch (_: Exception) {
            null
        }
    }

    private fun getCachedCrl(url: String, nowMs: Long): CachedCrl? {
        val nowBootMs = monotonicClockMs()
        synchronized(cacheLock) {
            val entry = crlCache[url] ?: return null
            if (nowBootMs >= entry.cacheExpiresAtMs || nowMs >= entry.nextUpdateMs) {
                crlCache.remove(url)
                crlCacheBytes = (crlCacheBytes - entry.sizeBytes).coerceAtLeast(0)
                return null
            }
            return entry
        }
    }

    private fun putCachedCrl(url: String, entry: CachedCrl) {
        if (entry.sizeBytes > MAX_CACHE_BYTES) return
        synchronized(cacheLock) {
            val replaced = crlCache.put(url, entry)
            if (replaced != null) {
                crlCacheBytes = (crlCacheBytes - replaced.sizeBytes).coerceAtLeast(0)
            }
            crlCacheBytes += entry.sizeBytes
            val iter = crlCache.entries.iterator()
            while (iter.hasNext() &&
                (crlCache.size > MAX_CACHE_ENTRIES || crlCacheBytes > MAX_CACHE_BYTES)
            ) {
                val eldest = iter.next()
                if (eldest.key == url) continue
                iter.remove()
                crlCacheBytes = (crlCacheBytes - eldest.value.sizeBytes).coerceAtLeast(0)
            }
        }
    }

    private fun evictCachedCrl(url: String, target: CachedCrl) {
        synchronized(cacheLock) {
            if (crlCache[url] === target) {
                crlCache.remove(url)
                crlCacheBytes = (crlCacheBytes - target.sizeBytes).coerceAtLeast(0)
            }
        }
    }

    private fun bumpMaxDeadline(cell: AtomicLong, candidate: Long) {
        while (true) {
            val cur = cell.get()
            if (candidate <= cur) return
            if (cell.compareAndSet(cur, candidate)) return
        }
    }

    // -------------------------------------------------------------------------
    // RFC 6960 OCSPRequest DER builder & RFC 5280 ASN.1 DER extension parsers
    // -------------------------------------------------------------------------

    private data class DerTlv(
        val tag: Int,
        val valueStart: Int,
        val valueEnd: Int,
        val nextOffset: Int,
    )

    private fun derEncodeTlv(tag: Int, value: ByteArray): ByteArray {
        val len = value.size
        val lenBytes = when {
            len < 0x80 -> byteArrayOf(len.toByte())
            len <= 0xFF -> byteArrayOf(0x81.toByte(), len.toByte())
            len <= 0xFFFF -> byteArrayOf(0x82.toByte(), (len ushr 8).toByte(), len.toByte())
            else -> byteArrayOf(
                0x83.toByte(),
                (len ushr 16).toByte(),
                (len ushr 8).toByte(),
                len.toByte(),
            )
        }
        val out = ByteArray(1 + lenBytes.size + len)
        out[0] = tag.toByte()
        System.arraycopy(lenBytes, 0, out, 1, lenBytes.size)
        System.arraycopy(value, 0, out, 1 + lenBytes.size, len)
        return out
    }

    private fun derConcat(vararg parts: ByteArray): ByteArray {
        var total = 0
        for (p in parts) total += p.size
        val out = ByteArray(total)
        var offset = 0
        for (p in parts) {
            System.arraycopy(p, 0, out, offset, p.size)
            offset += p.size
        }
        return out
    }

    /**
     * Builds an RFC 6960 §4.1.1 DER `OCSPRequest` for ([leaf], [issuer]) using
     * SHA-1 `CertID` hashes (the mandatory RFC 6960 baseline).
     */
    private fun buildOcspRequestDer(leaf: X509Certificate, issuer: X509Certificate): ByteArray? {
        return try {
            val spki = issuer.publicKey.encoded
            val spkiSeq = readDerTlv(spki, 0, spki.size) ?: return null
            if (spkiSeq.tag != 0x30 || spkiSeq.nextOffset != spki.size) return null
            val alg = readDerTlv(spki, spkiSeq.valueStart, spkiSeq.valueEnd) ?: return null
            val keyBits = readDerTlv(spki, alg.nextOffset, spkiSeq.valueEnd) ?: return null
            if (keyBits.tag != 0x03 || keyBits.valueEnd - keyBits.valueStart < 1) return null
            if (spki[keyBits.valueStart].toInt() != 0) return null

            val sha1 = MessageDigest.getInstance("SHA-1")
            // RFC 6960 §4.1.1: issuerNameHash is calculated over the DER
            // encoding of the issuer's name field in the certificate being checked.
            val issuerNameHash = sha1.digest(leaf.issuerX500Principal.encoded)
            sha1.reset()
            sha1.update(spki, keyBits.valueStart + 1, keyBits.valueEnd - keyBits.valueStart - 1)
            val issuerKeyHash = sha1.digest()

            // AlgorithmIdentifier: id-sha1 (1.3.14.3.2.26) + NULL parameters
            val sha1AlgId = derEncodeTlv(
                0x30,
                byteArrayOf(0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00),
            )
            val certId = derEncodeTlv(
                0x30,
                derConcat(
                    sha1AlgId,
                    derEncodeTlv(0x04, issuerNameHash),
                    derEncodeTlv(0x04, issuerKeyHash),
                    derEncodeTlv(0x02, leaf.serialNumber.toByteArray()),
                ),
            )
            val singleRequest = derEncodeTlv(0x30, certId)
            val requestList = derEncodeTlv(0x30, singleRequest)
            val tbsRequest = derEncodeTlv(0x30, requestList)
            derEncodeTlv(0x30, tbsRequest)
        } catch (_: Exception) {
            null
        }
    }

    private fun readDerTlv(bytes: ByteArray, offset: Int, limit: Int): DerTlv? {
        if (offset < 0 || offset >= limit || limit > bytes.size) return null
        val tag = bytes[offset].toInt() and 0xFF
        // Single-octet tags only (all RFC 5280 tags we inspect are < 31).
        if ((tag and 0x1F) == 0x1F) return null
        var pos = offset + 1
        if (pos >= limit) return null
        val firstLen = bytes[pos++].toInt() and 0xFF
        val len: Int
        if (firstLen < 0x80) {
            len = firstLen
        } else {
            val numBytes = firstLen and 0x7F
            // Reject indefinite length (0) and lengths > 4 bytes.
            if (numBytes == 0 || numBytes > 4 || pos + numBytes > limit) return null
            // Strict DER: leading length octet must not be 0x00.
            if ((bytes[pos].toInt() and 0xFF) == 0) return null
            var accum = 0L
            for (i in 0 until numBytes) {
                accum = (accum shl 8) or (bytes[pos++].toInt() and 0xFF).toLong()
            }
            // Strict DER: long form must not encode lengths < 128.
            if (accum < 0x80L || accum > Int.MAX_VALUE.toLong()) return null
            len = accum.toInt()
        }
        if (len > limit - pos) return null
        val valueEnd = pos + len
        return DerTlv(tag, pos, valueEnd, valueEnd)
    }

    private fun unwrapOctetString(bytes: ByteArray): DerTlv? {
        val outer = readDerTlv(bytes, 0, bytes.size) ?: return null
        if (outer.tag != 0x04 || outer.nextOffset != bytes.size) return null
        return outer
    }

    /**
     * Scans a DER-encoded `CertificateList` (`TBSCertList.revokedCertificates`)
     * in place with zero per-entry object allocation, returning `true` if any
     * revoked-certificate entry carries a critical CRL entry extension (or if
     * the DER structure is malformed). Per RFC 5280 §5.3, no standard entry
     * extension on a direct CRL may be marked critical (`certificateIssuer` is
     * only for indirect CRLs, which are already rejected), so any critical
     * entry extension invalidates the entire CRL for every certificate.
     */
    internal fun hasUnsupportedCriticalEntryExtension(der: ByteArray): Boolean =
        scanCriticalEntryExtensions(der) { false } != ENTRY_SCAN_OK

    private fun scanCriticalEntryExtensions(der: ByteArray, isAborted: () -> Boolean): Int {
        val outer = readDerTlv(der, 0, der.size) ?: return ENTRY_SCAN_UNSUPPORTED
        if (outer.tag != 0x30 || outer.nextOffset != der.size) return ENTRY_SCAN_UNSUPPORTED
        val tbs = readDerTlv(der, outer.valueStart, outer.valueEnd) ?: return ENTRY_SCAN_UNSUPPORTED
        if (tbs.tag != 0x30) return ENTRY_SCAN_UNSUPPORTED

        var pos = tbs.valueStart
        val limit = tbs.valueEnd

        // Optional version (INTEGER 0x02)
        var field = readDerTlv(der, pos, limit) ?: return ENTRY_SCAN_UNSUPPORTED
        if (field.tag == 0x02) {
            pos = field.nextOffset
            field = readDerTlv(der, pos, limit) ?: return ENTRY_SCAN_UNSUPPORTED
        }
        // signature (AlgorithmIdentifier SEQUENCE 0x30)
        if (field.tag != 0x30) return ENTRY_SCAN_UNSUPPORTED
        pos = field.nextOffset
        // issuer (Name SEQUENCE 0x30)
        field = readDerTlv(der, pos, limit) ?: return ENTRY_SCAN_UNSUPPORTED
        if (field.tag != 0x30) return ENTRY_SCAN_UNSUPPORTED
        pos = field.nextOffset
        // thisUpdate (UTCTime 0x17 or GeneralizedTime 0x18)
        field = readDerTlv(der, pos, limit) ?: return ENTRY_SCAN_UNSUPPORTED
        if (field.tag != 0x17 && field.tag != 0x18) return ENTRY_SCAN_UNSUPPORTED
        pos = field.nextOffset
        if (pos >= limit) return ENTRY_SCAN_OK

        // Optional nextUpdate (UTCTime 0x17 or GeneralizedTime 0x18)
        field = readDerTlv(der, pos, limit) ?: return ENTRY_SCAN_UNSUPPORTED
        if (field.tag == 0x17 || field.tag == 0x18) {
            pos = field.nextOffset
            if (pos >= limit) return ENTRY_SCAN_OK
            field = readDerTlv(der, pos, limit) ?: return ENTRY_SCAN_UNSUPPORTED
        }

        // Optional revokedCertificates (SEQUENCE OF SEQUENCE)
        if (field.tag != 0x30) {
            // Reached crlExtensions [0] (0xA0) with no revokedCertificates.
            return ENTRY_SCAN_OK
        }
        var entryPos = field.valueStart
        val revokedEnd = field.valueEnd
        var entryCount = 0
        while (entryPos < revokedEnd) {
            if ((entryCount++ and 0x3FF) == 0 && isAborted()) return ENTRY_SCAN_ABORTED
            val entry = readDerTlv(der, entryPos, revokedEnd) ?: return ENTRY_SCAN_UNSUPPORTED
            if (entry.tag != 0x30) return ENTRY_SCAN_UNSUPPORTED
            entryPos = entry.nextOffset

            val serial = readDerTlv(der, entry.valueStart, entry.valueEnd) ?: return ENTRY_SCAN_UNSUPPORTED
            if (serial.tag != 0x02) return ENTRY_SCAN_UNSUPPORTED
            val revDate = readDerTlv(der, serial.nextOffset, entry.valueEnd) ?: return ENTRY_SCAN_UNSUPPORTED
            if (revDate.tag != 0x17 && revDate.tag != 0x18) return ENTRY_SCAN_UNSUPPORTED
            if (revDate.nextOffset == entry.valueEnd) continue

            val exts = readDerTlv(der, revDate.nextOffset, entry.valueEnd) ?: return ENTRY_SCAN_UNSUPPORTED
            if (exts.tag != 0x30 || exts.nextOffset != entry.valueEnd) return ENTRY_SCAN_UNSUPPORTED
            var extPos = exts.valueStart
            while (extPos < exts.valueEnd) {
                val ext = readDerTlv(der, extPos, exts.valueEnd) ?: return ENTRY_SCAN_UNSUPPORTED
                if (ext.tag != 0x30) return ENTRY_SCAN_UNSUPPORTED
                extPos = ext.nextOffset

                val oid = readDerTlv(der, ext.valueStart, ext.valueEnd) ?: return ENTRY_SCAN_UNSUPPORTED
                if (oid.tag != 0x06) return ENTRY_SCAN_UNSUPPORTED
                val next = readDerTlv(der, oid.nextOffset, ext.valueEnd) ?: return ENTRY_SCAN_UNSUPPORTED
                if (next.tag == 0x01) {
                    val critical = readDerBoolean(der, next.valueStart, next.valueEnd)
                        ?: return ENTRY_SCAN_UNSUPPORTED
                    if (critical) return ENTRY_SCAN_UNSUPPORTED
                }
            }
        }
        return ENTRY_SCAN_OK
    }

    /**
     * Extracts eligible HTTP(S) CRL distribution point entries from [cert]'s
     * `2.5.29.31` extension, preserving each distribution point's fullName URI
     * set for RFC 5280 §6.3.3 `IssuingDistributionPoint` matching without
     * merging distinct distribution points. Skips partial-reason (`reasons`)
     * and indirect (`cRLIssuer`) distribution points.
     */
    internal fun extractCrlDistributionPoints(cert: X509Certificate): List<CrlDistributionPoint> {
        val extBytes = cert.getExtensionValue(OID_CRL_DISTRIBUTION_POINTS) ?: return emptyList()
        return extractCrlDistributionPointsFromExtension(extBytes)
    }

    internal fun extractCrlUrls(cert: X509Certificate): List<String> =
        extractCrlDistributionPoints(cert).flatMap { it.urls }

    internal fun extractCrlDistributionPointsFromExtension(
        extBytes: ByteArray,
    ): List<CrlDistributionPoint> {
        val octets = unwrapOctetString(extBytes) ?: return emptyList()
        val seq = readDerTlv(extBytes, octets.valueStart, octets.valueEnd) ?: return emptyList()
        if (seq.tag != 0x30 || seq.nextOffset != octets.valueEnd) return emptyList()

        val result = ArrayList<CrlDistributionPoint>()
        // Bound the number of *distinct* URLs admitted across all distribution
        // points to MAX_URLS, while retaining any already-admitted URL inside
        // every distribution point that names it so overlapping mirrors keep
        // each DP's fullName scope intact.
        val admittedUrls = HashSet<String>()
        var pos = seq.valueStart
        while (pos < seq.valueEnd) {
            val dp = readDerTlv(extBytes, pos, seq.valueEnd) ?: return emptyList()
            if (dp.tag != 0x30) return emptyList()
            pos = dp.nextOffset

            var hasReasons = false
            var hasCrlIssuer = false
            val dpHttpUrls = ArrayList<String>()
            val dpScopeNames = HashSet<String>()
            var innerPos = dp.valueStart
            while (innerPos < dp.valueEnd) {
                val field = readDerTlv(extBytes, innerPos, dp.valueEnd) ?: return emptyList()
                innerPos = field.nextOffset
                when (field.tag) {
                    0xA0 -> {
                        val choice = readDerTlv(extBytes, field.valueStart, field.valueEnd)
                            ?: return emptyList()
                        if (choice.nextOffset != field.valueEnd) return emptyList()
                        if (choice.tag == 0xA0) {
                            if (!collectGeneralNames(
                                    extBytes,
                                    choice.valueStart,
                                    choice.valueEnd,
                                    dpHttpUrls,
                                    dpScopeNames,
                                )
                            ) {
                                return emptyList()
                            }
                        }
                    }
                    0x81 -> hasReasons = true
                    0xA2 -> hasCrlIssuer = true
                }
            }
            if (!hasReasons && !hasCrlIssuer && dpHttpUrls.isNotEmpty()) {
                val seenInDp = HashSet<String>()
                val fetchUrls = ArrayList<String>()
                for (norm in dpHttpUrls) {
                    if (!seenInDp.add(norm)) continue
                    // Always store the canonical normalized URL so cache,
                    // singleflight, per-call dedup, and MAX_URLS all share one
                    // consistent URL identity regardless of scheme/host casing
                    // or explicit default ports.
                    if (norm in admittedUrls) {
                        fetchUrls.add(norm)
                    } else if (admittedUrls.size < MAX_URLS) {
                        admittedUrls.add(norm)
                        fetchUrls.add(norm)
                    }
                }
                if (fetchUrls.isNotEmpty()) {
                    result.add(CrlDistributionPoint(fetchUrls, dpScopeNames))
                }
            }
        }
        return result
    }

    internal fun parseIssuingDistributionPoint(extBytes: ByteArray): ParsedIdp? {
        val octets = unwrapOctetString(extBytes) ?: return null
        val seq = readDerTlv(extBytes, octets.valueStart, octets.valueEnd) ?: return null
        if (seq.tag != 0x30 || seq.nextOffset != octets.valueEnd) return null

        var hasDistributionPoint = false
        var hasRelativeDp = false
        val fullNameUris = HashSet<String>()
        var onlyContainsUserCerts = false
        var onlyContainsCACerts = false
        var onlyContainsAttributeCerts = false
        var indirectCrl = false
        var hasOnlySomeReasons = false

        var pos = seq.valueStart
        while (pos < seq.valueEnd) {
            val field = readDerTlv(extBytes, pos, seq.valueEnd) ?: return null
            pos = field.nextOffset
            when (field.tag) {
                0xA0 -> {
                    hasDistributionPoint = true
                    val choice = readDerTlv(extBytes, field.valueStart, field.valueEnd) ?: return null
                    if (choice.nextOffset != field.valueEnd) return null
                    when (choice.tag) {
                        0xA0 -> {
                            if (!collectGeneralNames(
                                    extBytes,
                                    choice.valueStart,
                                    choice.valueEnd,
                                    httpUrlsOut = null,
                                    scopeNamesOut = fullNameUris,
                                )
                            ) {
                                return null
                            }
                        }
                        0xA1 -> hasRelativeDp = true
                        else -> return null
                    }
                }
                0x81 -> {
                    onlyContainsUserCerts = readDerBoolean(extBytes, field.valueStart, field.valueEnd)
                        ?: return null
                }
                0x82 -> {
                    onlyContainsCACerts = readDerBoolean(extBytes, field.valueStart, field.valueEnd)
                        ?: return null
                }
                0x83 -> hasOnlySomeReasons = true
                0x84 -> {
                    indirectCrl = readDerBoolean(extBytes, field.valueStart, field.valueEnd)
                        ?: return null
                }
                0x85 -> {
                    onlyContainsAttributeCerts = readDerBoolean(extBytes, field.valueStart, field.valueEnd)
                        ?: return null
                }
                else -> return null
            }
        }
        return ParsedIdp(
            hasDistributionPoint = hasDistributionPoint,
            hasRelativeDp = hasRelativeDp,
            fullNameUris = fullNameUris,
            onlyContainsUserCerts = onlyContainsUserCerts,
            onlyContainsCACerts = onlyContainsCACerts,
            onlyContainsAttributeCerts = onlyContainsAttributeCerts,
            indirectCrl = indirectCrl,
            hasOnlySomeReasons = hasOnlySomeReasons,
        )
    }

    private fun readDerBoolean(bytes: ByteArray, start: Int, end: Int): Boolean? {
        if (end - start != 1) return null
        return (bytes[start].toInt() and 0xFF) != 0
    }

    private fun collectGeneralNames(
        bytes: ByteArray,
        start: Int,
        end: Int,
        httpUrlsOut: MutableList<String>?,
        scopeNamesOut: MutableSet<String>,
    ): Boolean {
        var pos = start
        while (pos < end) {
            val name = readDerTlv(bytes, pos, end) ?: return false
            pos = name.nextOffset
            when (name.tag) {
                0x86 -> {
                    val raw = readIa5String(bytes, name.valueStart, name.valueEnd)
                    if (raw != null) {
                        val httpNorm = normalizeUri(raw)
                        if (httpNorm != null) {
                            httpUrlsOut?.add(httpNorm)
                            scopeNamesOut.add("uri:$httpNorm")
                        } else {
                            normalizeScopeUri(raw)?.let { scopeNamesOut.add("uri:$it") }
                        }
                    } else {
                        scopeNamesOut.add(
                            encodeGeneralNameKey(name.tag, bytes, name.valueStart, name.valueEnd),
                        )
                    }
                }
                0x81 -> {
                    // RFC 5280 §7.5 `rfc822Name [1]`: local-part is
                    // case-sensitive; domain is ASCII case-insensitive.
                    val raw = readIa5String(bytes, name.valueStart, name.valueEnd)
                    if (raw != null) {
                        val at = raw.lastIndexOf('@')
                        val normalized = if (at in 1 until raw.length - 1) {
                            raw.substring(0, at + 1) + raw.substring(at + 1).lowercase(Locale.ROOT)
                        } else {
                            raw
                        }
                        scopeNamesOut.add("rfc822:$normalized")
                    } else {
                        scopeNamesOut.add(
                            encodeGeneralNameKey(name.tag, bytes, name.valueStart, name.valueEnd),
                        )
                    }
                }
                0xA4 -> {
                    // RFC 5280 §4.2.1.6 `directoryName [4] EXPLICIT Name`:
                    // canonicalize via X500Principal.CANONICAL so equivalent
                    // DNs (e.g. PrintableString vs UTF8String, case, or
                    // whitespace differences) match across DP and IDP.
                    val dnBytes = bytes.copyOfRange(name.valueStart, name.valueEnd)
                    val canonical = try {
                        "dn:" + X500Principal(dnBytes).getName(X500Principal.CANONICAL)
                    } catch (_: IllegalArgumentException) {
                        encodeGeneralNameKey(name.tag, bytes, name.valueStart, name.valueEnd)
                    }
                    scopeNamesOut.add(canonical)
                }
                0x82 -> {
                    // RFC 5280 §4.2.1.6 `dNSName [2]`: ASCII case-insensitive.
                    val raw = readIa5String(bytes, name.valueStart, name.valueEnd)
                    if (raw != null) {
                        scopeNamesOut.add("dns:${raw.lowercase(Locale.ROOT)}")
                    } else {
                        scopeNamesOut.add(
                            encodeGeneralNameKey(name.tag, bytes, name.valueStart, name.valueEnd),
                        )
                    }
                }
                else -> {
                    // Preserve any other GeneralName in the scope set for
                    // RFC 5280 §6.3.3 IDP matching without treating it as a
                    // fetchable HTTP(S) URL.
                    scopeNamesOut.add(
                        encodeGeneralNameKey(name.tag, bytes, name.valueStart, name.valueEnd),
                    )
                }
            }
        }
        return true
    }

    private fun readIa5String(bytes: ByteArray, start: Int, end: Int): String? {
        for (i in start until end) {
            if ((bytes[i].toInt() and 0x80) != 0) return null
        }
        return String(bytes, start, end - start, StandardCharsets.US_ASCII)
    }

    private fun encodeGeneralNameKey(tag: Int, bytes: ByteArray, start: Int, end: Int): String {
        val hex = StringBuilder((end - start) * 2 + 8)
        hex.append("der:")
        hex.append(tag.toString(16))
        hex.append(':')
        val digits = "0123456789abcdef"
        for (i in start until end) {
            val b = bytes[i].toInt() and 0xFF
            hex.append(digits[b ushr 4])
            hex.append(digits[b and 0x0F])
        }
        return hex.toString()
    }

    /**
     * Normalizes non-HTTP(S) URIs (such as `ldap://...` or Active Directory
     * hostless `ldap:///CN=...`) solely for RFC 5280 §6.3.3 IDP scope matching.
     * Never used as a fetchable URL.
     */
    internal fun normalizeScopeUri(raw: String): String? {
        if (raw.isEmpty() || raw.any { it.code < 0x20 || it.code > 0x7E }) return null
        val colon = raw.indexOf(':')
        if (colon <= 0) return null
        val scheme = raw.substring(0, colon).lowercase(Locale.ROOT)
        if (!scheme[0].isLetter() || scheme.any { !it.isLetterOrDigit() && it !in "+-." }) {
            return null
        }
        return try {
            val uri = URI(raw)
            val host = uri.host?.lowercase(Locale.ROOT)
            if (host != null && host.isNotEmpty()) {
                val userInfoPart = uri.rawUserInfo?.let { "$it@" }.orEmpty()
                val port = uri.port
                val defaultPort = when (scheme) {
                    "ldap" -> 389
                    "ldaps" -> 636
                    "ftp" -> 21
                    "http" -> 80
                    "https" -> 443
                    else -> -1
                }
                val portPart = if (port != -1 && port != defaultPort) ":$port" else ""
                val rawPath = uri.rawPath.orEmpty()
                val queryPart = uri.rawQuery?.let { "?$it" }.orEmpty()
                val fragPart = uri.rawFragment?.let { "#$it" }.orEmpty()
                "$scheme://$userInfoPart$host$portPart$rawPath$queryPart$fragPart"
            } else {
                "$scheme:${raw.substring(colon + 1)}"
            }
        } catch (_: Exception) {
            "$scheme:${raw.substring(colon + 1)}"
        }
    }

    internal fun extractOcspUrls(cert: X509Certificate): List<String> {
        val extBytes = cert.getExtensionValue(OID_AUTHORITY_INFO_ACCESS) ?: return emptyList()
        val octets = unwrapOctetString(extBytes) ?: return emptyList()
        val seq = readDerTlv(extBytes, octets.valueStart, octets.valueEnd) ?: return emptyList()
        if (seq.tag != 0x30 || seq.nextOffset != octets.valueEnd) return emptyList()

        val urls = ArrayList<String>()
        val seenNormalized = HashSet<String>()
        var pos = seq.valueStart
        while (pos < seq.valueEnd && urls.size < MAX_URLS) {
            val desc = readDerTlv(extBytes, pos, seq.valueEnd) ?: return emptyList()
            if (desc.tag != 0x30) return emptyList()
            pos = desc.nextOffset
            val oid = readDerTlv(extBytes, desc.valueStart, desc.valueEnd) ?: continue
            if (oid.tag != 0x06) continue
            val loc = readDerTlv(extBytes, oid.nextOffset, desc.valueEnd) ?: continue
            if (loc.tag == 0x86 &&
                oid.valueEnd - oid.valueStart == OID_ID_AD_OCSP_VALUE.size &&
                bytesEqual(extBytes, oid.valueStart, OID_ID_AD_OCSP_VALUE)
            ) {
                val raw = String(extBytes, loc.valueStart, loc.valueEnd - loc.valueStart, StandardCharsets.US_ASCII)
                val norm = normalizeUri(raw) ?: continue
                if (seenNormalized.add(norm)) {
                    urls.add(raw)
                }
            }
        }
        return urls
    }

    private fun bytesEqual(haystack: ByteArray, offset: Int, needle: ByteArray): Boolean {
        for (i in needle.indices) {
            if (haystack[offset + i] != needle[i]) return false
        }
        return true
    }

    internal fun normalizeUri(raw: String): String? {
        if (raw.any { it.code < 0x21 || it.code > 0x7E }) return null
        return try {
            val uri = URI(raw)
            val scheme = uri.scheme?.lowercase(Locale.ROOT) ?: return null
            if (scheme != "http" && scheme != "https") return null
            val host = uri.host?.lowercase(Locale.ROOT) ?: return null
            if (host.isEmpty()) return null
            val userInfoPart = uri.rawUserInfo?.let { "$it@" }.orEmpty()
            val port = uri.port
            val defaultPort = if (scheme == "http") 80 else 443
            val portPart = if (port != -1 && port != defaultPort) ":$port" else ""
            val rawPath = uri.rawPath.orEmpty()
            val queryPart = uri.rawQuery?.let { "?$it" }.orEmpty()
            val fragPart = uri.rawFragment?.let { "#$it" }.orEmpty()
            "$scheme://$userInfoPart$host$portPart$rawPath$queryPart$fragPart"
        } catch (_: Exception) {
            null
        }
    }
}
