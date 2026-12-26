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
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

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
 *   `ONLY_END_ENTITY` and `NO_FALLBACK` (no network I/O, no CRL fallback, no
 *   `SOFT_FAIL`).
 * - Unstapled CRL checks download over `HttpURLConnection` with strict
 *   connect, read, and total-deadline timeouts, a 16 MiB size cap, bounded
 *   redirects, per-URL singleflight, and a bounded in-memory LRU cache; parse
 *   directly via `CertificateFactory.getInstance("X.509").generateCRL`
 *   (Conscrypt's BoringSSL-backed `OpenSSLX509CRL` on Android); and enforce
 *   RFC 5280 §6.3.3 validation (issuer DN, `cRLSign`, weak-algorithm
 *   rejection, signature verification, freshness, critical extensions, and
 *   `IssuingDistributionPoint` matching).
 * - Unstapled leaves that carry no HTTP(S) CRL distribution point but name an
 *   HTTP(S) OCSP responder fall back to `PKIXRevocationChecker` with
 *   `ONLY_END_ENTITY` and `NO_FALLBACK` inside the deadline-bounded worker
 *   pool.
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
    private const val DEFAULT_TIMEOUT_MS = 15_000L

    /** Upper bound on any single budget so `ms * 1_000_000L` cannot overflow `Long`. */
    private const val MAX_TIMEOUT_MS = 300_000L

    /** Maximum accepted CRL body size (16 MiB; covers multi-MB public CA CRLs safely). */
    internal const val MAX_CRL_BYTES = 16 * 1024 * 1024

    /** Maximum number of distinct HTTP(S) CRL URLs tried for one leaf certificate. */
    private const val MAX_CRL_URLS = 4

    /** Maximum HTTP redirects followed per CRL URL. */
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
    private const val CACHE_TTL_NANOS = 5L * 60L * 1_000_000_000L

    /** Maximum number of cached CRL entries. */
    private const val MAX_CACHE_ENTRIES = 16

    /** Maximum cumulative raw DER byte weight of cached CRL entries (24 MiB). */
    private const val MAX_CACHE_BYTES = 24 * 1024 * 1024

    /** Maximum concurrent worker threads for blocking CRL/OCSP network I/O. */
    private const val MAX_THREADS = 8

    private const val OID_CRL_DISTRIBUTION_POINTS = "2.5.29.31"
    private const val OID_ISSUING_DISTRIBUTION_POINT = "2.5.29.28"
    private const val OID_CRL_NUMBER = "2.5.29.20"
    private const val OID_AUTHORITY_KEY_IDENTIFIER = "2.5.29.35"
    private const val OID_AUTHORITY_INFO_ACCESS = "1.3.6.1.5.5.7.1.1"

    /** DER value bytes (without tag/length) for `id-ad-ocsp` (`1.3.6.1.5.5.7.48.1`). */
    private val OID_ID_AD_OCSP_VALUE = byteArrayOf(
        0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01,
    )

    private val SUPPORTED_CRITICAL_CRL_EXTENSIONS = setOf(
        OID_CRL_NUMBER,
        OID_ISSUING_DISTRIBUTION_POINT,
        OID_AUTHORITY_KEY_IDENTIFIER,
    )

    /** Reject MD2, MD5, and SHA-1 CRL signature algorithms (matches OpenJDK AlgorithmChecker). */
    private val WEAK_SIGNATURE_OIDS = setOf(
        "1.2.840.113549.1.1.2", // md2WithRSAEncryption
        "1.2.840.113549.1.1.4", // md5WithRSAEncryption
        "1.2.840.113549.1.1.5", // sha1WithRSAEncryption
        "1.2.840.10045.4.1", // ecdsa-with-SHA1
        "1.2.840.10040.4.3", // dsa-with-sha1
        "1.3.14.3.2.29", // sha1WithRSASignature (legacy)
    )

    private val certFactory: ThreadLocal<CertificateFactory> =
        ThreadLocal.withInitial { CertificateFactory.getInstance("X.509") }

    private val threads = ThreadPoolExecutor(
        MAX_THREADS,
        MAX_THREADS,
        10L,
        TimeUnit.SECONDS,
        LinkedBlockingQueue(),
    ) { task -> Thread(task, "nts-revocation-check").apply { isDaemon = true } }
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

    internal data class ParsedIdp(
        val hasDistributionPoint: Boolean,
        val hasRelativeDp: Boolean,
        val fullNameUris: Set<String>,
        val onlyContainsCACerts: Boolean,
        val onlyContainsAttributeCerts: Boolean,
        val indirectCrl: Boolean,
        val hasOnlySomeReasons: Boolean,
    )

    private class CachedCrl(
        val crl: X509CRL,
        val sizeBytes: Int,
        val cacheExpiresAtNanos: Long,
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
        val maxDeadlineNanos: AtomicLong,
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
    ): Result {
        if (ocspResponse != null && ocspResponse.isNotEmpty()) {
            return checkStapledOcsp(leaf, issuer, ocspResponse, nowMs)
        }

        val budgetMs = (if (timeoutMs > 0L) timeoutMs else DEFAULT_TIMEOUT_MS)
            .coerceAtMost(MAX_TIMEOUT_MS)
        val deadlineNanos = System.nanoTime() + budgetMs * 1_000_000L

        val crlUrls = extractCrlUrls(leaf)
        if (crlUrls.isNotEmpty()) {
            return checkCrlUrls(leaf, issuer, crlUrls, nowMs, deadlineNanos)
        }

        if (hasHttpOcspResponder(leaf)) {
            return checkLiveOcsp(leaf, issuer, nowMs, deadlineNanos)
        }

        return Result.unavailable("certificate has no HTTP(S) CRL distribution point or OCSP responder")
    }

    private fun checkStapledOcsp(
        leaf: X509Certificate,
        issuer: X509Certificate,
        ocspResponse: ByteArray,
        nowMs: Long,
    ): Result {
        return try {
            val validator = CertPathValidator.getInstance("PKIX")
            val checker = validator.revocationChecker as PKIXRevocationChecker
            // No SOFT_FAIL (reject bad/stale/unverifiable staples) and
            // NO_FALLBACK (never fetch a CRL or fall back to live network).
            checker.options = EnumSet.of(
                PKIXRevocationChecker.Option.ONLY_END_ENTITY,
                PKIXRevocationChecker.Option.NO_FALLBACK,
            )
            checker.ocspResponses = mapOf(leaf to ocspResponse)
            val params = PKIXParameters(setOf(TrustAnchor(issuer, null))).apply {
                certPathCheckers = listOf(checker)
                isRevocationEnabled = false
                date = Date(nowMs)
            }
            validator.validate(certFactory.get().generateCertPath(listOf(leaf)), params)
            Result.OK
        } catch (e: CertPathValidatorException) {
            Result.revoked("stapled OCSP rejected (${e.reason}): ${e.message ?: e}")
        } catch (e: GeneralSecurityException) {
            Result.revoked("stapled OCSP validation failed: ${e.message ?: e}")
        }
    }

    private fun checkLiveOcsp(
        leaf: X509Certificate,
        issuer: X509Certificate,
        nowMs: Long,
        deadlineNanos: Long,
    ): Result {
        val remMs = remainingMs(deadlineNanos)
        if (remMs <= 0L) {
            return Result.timedOut("deadline expired before OCSP check")
        }
        val task = FutureTask(Callable {
            try {
                val validator = CertPathValidator.getInstance("PKIX")
                val checker = validator.revocationChecker as PKIXRevocationChecker
                checker.options = EnumSet.of(
                    PKIXRevocationChecker.Option.ONLY_END_ENTITY,
                    PKIXRevocationChecker.Option.NO_FALLBACK,
                )
                val params = PKIXParameters(setOf(TrustAnchor(issuer, null))).apply {
                    certPathCheckers = listOf(checker)
                    isRevocationEnabled = false
                    date = Date(nowMs)
                }
                validator.validate(certFactory.get().generateCertPath(listOf(leaf)), params)
                Result.OK
            } catch (e: CertPathValidatorException) {
                if (e.reason == BasicReason.REVOKED) {
                    Result.revoked("OCSP reported certificate revoked: ${e.message ?: e}")
                } else {
                    Result.unavailable("OCSP check failed (${e.reason}): ${e.message ?: e}")
                }
            } catch (e: Exception) {
                Result.unavailable("OCSP check error: ${e.message ?: e}")
            }
        })
        threads.execute(task)
        return try {
            task.get(remMs, TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            Result.timedOut("OCSP check timed out")
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            Result.timedOut("OCSP check interrupted")
        } catch (e: ExecutionException) {
            Result.unavailable("OCSP check failed: ${e.cause?.message ?: e}")
        } finally {
            task.cancel(false)
            threads.remove(task)
        }
    }

    private fun checkCrlUrls(
        leaf: X509Certificate,
        issuer: X509Certificate,
        crlUrls: List<String>,
        nowMs: Long,
        deadlineNanos: Long,
    ): Result {
        // Check issuer cRLSign once up front (RFC 5280 §6.3.3(f)).
        val issuerKeyUsage = issuer.keyUsage
        if (issuerKeyUsage != null && (issuerKeyUsage.size <= 6 || !issuerKeyUsage[6])) {
            return Result.unavailable("issuer certificate lacks cRLSign key usage")
        }

        // Fast path: check cached entries across all candidate URLs before any network I/O.
        for (dpUrl in crlUrls) {
            val cached = getCachedCrl(dpUrl, nowMs) ?: continue
            val verdict = validateAndCheckCrl(cached, leaf, issuer, dpUrl, nowMs)
            if (verdict.code == RESULT_OK || verdict.code == RESULT_REVOKED) {
                return verdict
            }
            evictCachedCrl(dpUrl, cached)
        }

        var lastUnavailable = "no CRL could be retrieved"
        for (dpUrl in crlUrls) {
            if (remainingMs(deadlineNanos) <= 0L) {
                return Result.timedOut("deadline expired during CRL check")
            }
            when (val fetched = fetchCrlSingleflight(dpUrl, nowMs, deadlineNanos)) {
                is FetchOutcome.Loaded -> {
                    val verdict = validateAndCheckCrl(fetched.entry, leaf, issuer, dpUrl, nowMs)
                    if (verdict.code == RESULT_OK || verdict.code == RESULT_REVOKED) {
                        if (fetched.entry.cacheExpiresAtNanos > System.nanoTime()) {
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

        return Result.unavailable(lastUnavailable)
    }

    private fun validateAndCheckCrl(
        cached: CachedCrl,
        leaf: X509Certificate,
        issuer: X509Certificate,
        dpUrl: String,
        nowMs: Long,
    ): Result {
        val crl = cached.crl
        if (crl.issuerX500Principal != issuer.subjectX500Principal ||
            crl.issuerX500Principal != leaf.issuerX500Principal
        ) {
            return Result.unavailable("CRL issuer does not match certificate issuer")
        }
        if (cached.thisUpdateMs > nowMs + THIS_UPDATE_CLOCK_SKEW_MS) {
            return Result.unavailable("CRL thisUpdate is in the future")
        }
        if (nowMs > cached.nextUpdateMs) {
            return Result.unavailable("CRL nextUpdate has passed")
        }
        val idp = cached.idp
        if (idp != null && idp.hasDistributionPoint) {
            val normalizedDp = normalizeUri(dpUrl)
            if (normalizedDp == null || normalizedDp !in idp.fullNameUris) {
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
        return if (crl.isRevoked(leaf)) {
            Result.revoked("certificate serial is listed in CRL")
        } else {
            Result.OK
        }
    }

    private fun fetchCrlSingleflight(
        url: String,
        nowMs: Long,
        deadlineNanos: Long,
    ): FetchOutcome {
        // At most two passes: if we joined a shorter-deadline caller's in-flight
        // fetch that timed out while we still have budget remaining, start one
        // fresh fetch with our own remaining deadline.
        for (attempt in 0 until 2) {
            val remMs = remainingMs(deadlineNanos)
            if (remMs <= 0L) {
                return FetchOutcome.TimedOut("CRL download timed out before start")
            }
            val flight = acquireInFlight(url, nowMs, deadlineNanos)
            val outcome = waitOnInFlight(url, flight, deadlineNanos)
            if (outcome is FetchOutcome.TimedOut && remainingMs(deadlineNanos) > 0L && attempt == 0) {
                continue
            }
            return outcome
        }
        return FetchOutcome.TimedOut("CRL download timed out")
    }

    private fun acquireInFlight(
        url: String,
        nowMs: Long,
        deadlineNanos: Long,
    ): InFlightFetch {
        var started: InFlightFetch? = null
        val flight = synchronized(inFlightLock) {
            val existing = inFlight[url]
            if (existing != null && !existing.cancelled.get()) {
                existing.waiters.incrementAndGet()
                bumpMaxDeadline(existing.maxDeadlineNanos, deadlineNanos)
                existing
            } else {
                val created = InFlightFetch(
                    activeConn = AtomicReference(null),
                    cancelled = AtomicBoolean(false),
                    waiters = AtomicInteger(1),
                    maxDeadlineNanos = AtomicLong(deadlineNanos),
                )
                created.task = FutureTask(Callable {
                    try {
                        downloadAndParseCrl(url, nowMs, created)
                    } finally {
                        synchronized(inFlightLock) {
                            if (inFlight[url] === created) {
                                inFlight.remove(url)
                            }
                        }
                    }
                })
                inFlight[url] = created
                started = created
                created
            }
        }
        if (started != null) {
            threads.execute(started.task)
        }
        return flight
    }

    private fun waitOnInFlight(
        url: String,
        flight: InFlightFetch,
        deadlineNanos: Long,
    ): FetchOutcome {
        val remMs = remainingMs(deadlineNanos)
        if (remMs <= 0L) {
            releaseWaiter(url, flight)
            return FetchOutcome.TimedOut("CRL download timed out")
        }
        return try {
            flight.task.get(remMs, TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            releaseWaiter(url, flight)
            FetchOutcome.TimedOut("CRL download timed out")
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            releaseWaiter(url, flight)
            FetchOutcome.TimedOut("CRL download interrupted")
        } catch (e: ExecutionException) {
            FetchOutcome.Unavailable("CRL download failed: ${e.cause?.message ?: e}")
        } catch (_: java.util.concurrent.CancellationException) {
            FetchOutcome.TimedOut("CRL download cancelled")
        }
    }

    private fun releaseWaiter(url: String, flight: InFlightFetch) {
        var shouldAbort = false
        synchronized(inFlightLock) {
            if (flight.waiters.decrementAndGet() <= 0) {
                flight.cancelled.set(true)
                if (inFlight[url] === flight) {
                    inFlight.remove(url)
                }
                shouldAbort = true
            }
        }
        if (shouldAbort) {
            flight.task.cancel(false)
            threads.remove(flight.task)
            try {
                flight.activeConn.getAndSet(null)?.disconnect()
            } catch (_: Throwable) {
                // Best-effort socket close so the worker thread unblocks quickly.
            }
        }
    }

    private fun downloadAndParseCrl(
        initialUrl: String,
        nowMs: Long,
        flight: InFlightFetch,
    ): FetchOutcome {
        val bytesOutcome = downloadBytes(initialUrl, flight)
        val bytes = when (bytesOutcome) {
            is BytesOutcome.Ok -> bytesOutcome.bytes
            is BytesOutcome.Unavailable -> return FetchOutcome.Unavailable(bytesOutcome.reason)
            is BytesOutcome.TimedOut -> return FetchOutcome.TimedOut(bytesOutcome.reason)
        }

        val crl = try {
            certFactory.get().generateCRL(ByteArrayInputStream(bytes)) as X509CRL
        } catch (e: Exception) {
            return FetchOutcome.Unavailable("CRL parse failed: ${e.message ?: e}")
        }

        val sigAlgOid = crl.sigAlgOID
        if (sigAlgOid == null || sigAlgOid in WEAK_SIGNATURE_OIDS) {
            return FetchOutcome.Unavailable("CRL uses unsupported or weak signature algorithm: $sigAlgOid")
        }

        val thisUpdate = crl.thisUpdate
            ?: return FetchOutcome.Unavailable("CRL missing thisUpdate")
        val nextUpdate = crl.nextUpdate
            ?: return FetchOutcome.Unavailable("CRL missing nextUpdate")

        val criticalOids = crl.criticalExtensionOIDs
        if (criticalOids != null) {
            for (oid in criticalOids) {
                if (oid !in SUPPORTED_CRITICAL_CRL_EXTENSIONS) {
                    return FetchOutcome.Unavailable("CRL carries unsupported critical extension $oid")
                }
            }
        }

        val idpBytes = crl.getExtensionValue(OID_ISSUING_DISTRIBUTION_POINT)
        val idp = if (idpBytes != null) {
            val parsed = parseIssuingDistributionPoint(idpBytes)
                ?: return FetchOutcome.Unavailable("CRL IssuingDistributionPoint is malformed")
            if (parsed.onlyContainsCACerts ||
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

        // Pre-warm the CRL's internal lookup structure (e.g. BoringSSL's sorted
        // revoked-serial stack) on this owning worker thread before publishing
        // the X509CRL to the cache or concurrent waiters.
        crl.getRevokedCertificate(BigInteger.ZERO)

        val nowNanos = System.nanoTime()
        val untilNextUpdateNanos = if (nextUpdate.time > nowMs) {
            val diffMs = (nextUpdate.time - nowMs).coerceAtMost(TimeUnit.DAYS.toMillis(30))
            diffMs * 1_000_000L
        } else {
            0L
        }
        val cacheExpiresAtNanos = nowNanos + minOf(CACHE_TTL_NANOS, untilNextUpdateNanos)
        val entry = CachedCrl(
            crl = crl,
            sizeBytes = bytes.size,
            cacheExpiresAtNanos = cacheExpiresAtNanos,
            thisUpdateMs = thisUpdate.time,
            nextUpdateMs = nextUpdate.time,
            idp = idp,
        )
        return FetchOutcome.Loaded(entry)
    }

    private sealed class BytesOutcome {
        class Ok(val bytes: ByteArray) : BytesOutcome()
        class Unavailable(val reason: String) : BytesOutcome()
        class TimedOut(val reason: String) : BytesOutcome()
    }

    private fun downloadBytes(initialUrl: String, flight: InFlightFetch): BytesOutcome {
        var currentUrl = initialUrl
        var redirects = 0
        while (true) {
            if (flight.cancelled.get()) {
                return BytesOutcome.TimedOut("CRL download cancelled")
            }
            val remMs = remainingMs(flight.maxDeadlineNanos.get())
            if (remMs <= 0L) {
                return BytesOutcome.TimedOut("CRL download timed out")
            }
            val conn = try {
                URI(currentUrl).toURL().openConnection() as? HttpURLConnection
                    ?: return BytesOutcome.Unavailable("CRL URL is not HTTP(S)")
            } catch (e: Exception) {
                return BytesOutcome.Unavailable("CRL URL open failed: ${e.message ?: e}")
            }
            flight.activeConn.set(conn)
            try {
                if (flight.cancelled.get()) {
                    return BytesOutcome.TimedOut("CRL download cancelled")
                }
                val timeoutInt = remMs.coerceIn(1L, Int.MAX_VALUE.toLong()).toInt()
                conn.instanceFollowRedirects = false
                conn.useCaches = false
                conn.connectTimeout = timeoutInt
                conn.readTimeout = timeoutInt
                conn.requestMethod = "GET"
                conn.setRequestProperty("Accept", "application/pkix-crl, */*;q=0.1")

                val status = conn.responseCode
                if (status in listOf(301, 302, 303, 307, 308)) {
                    if (redirects >= MAX_REDIRECTS) {
                        return BytesOutcome.Unavailable("CRL exceeded redirect limit")
                    }
                    val location = conn.getHeaderField("Location")
                        ?: return BytesOutcome.Unavailable("CRL redirect missing Location header")
                    val resolved = resolveRedirect(currentUrl, location)
                        ?: return BytesOutcome.Unavailable("CRL redirect target rejected")
                    currentUrl = resolved
                    redirects++
                    continue
                }
                if (status != HttpURLConnection.HTTP_OK) {
                    return BytesOutcome.Unavailable("CRL server returned HTTP $status")
                }

                val declaredLength = conn.contentLengthLong
                if (declaredLength > MAX_CRL_BYTES) {
                    return BytesOutcome.Unavailable("CRL Content-Length ($declaredLength) exceeds cap")
                }
                val initialCapacity = if (declaredLength in 1L..MAX_CRL_BYTES.toLong()) {
                    declaredLength.toInt()
                } else {
                    16 * 1024
                }
                val out = ByteArrayOutputStream(initialCapacity)
                val buf = ByteArray(16 * 1024)
                conn.inputStream.use { stream ->
                    while (true) {
                        if (flight.cancelled.get() || remainingMs(flight.maxDeadlineNanos.get()) <= 0L) {
                            return BytesOutcome.TimedOut("CRL download timed out")
                        }
                        val n = stream.read(buf)
                        if (n < 0) break
                        if (out.size() + n > MAX_CRL_BYTES) {
                            return BytesOutcome.Unavailable("CRL body exceeded $MAX_CRL_BYTES-byte cap")
                        }
                        out.write(buf, 0, n)
                    }
                }
                val body = out.toByteArray()
                if (body.isEmpty()) {
                    return BytesOutcome.Unavailable("CRL body was empty")
                }
                return BytesOutcome.Ok(body)
            } catch (_: SocketTimeoutException) {
                return BytesOutcome.TimedOut("CRL download timed out")
            } catch (e: IOException) {
                if (flight.cancelled.get() || remainingMs(flight.maxDeadlineNanos.get()) <= 0L) {
                    return BytesOutcome.TimedOut("CRL download timed out")
                }
                return BytesOutcome.Unavailable("CRL download failed: ${e.message ?: e}")
            } catch (e: SecurityException) {
                return BytesOutcome.Unavailable("CRL download blocked: ${e.message ?: e}")
            } finally {
                flight.activeConn.compareAndSet(conn, null)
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
            // Never downgrade an HTTPS CRL URL to cleartext HTTP.
            if (baseScheme == "https" && nextScheme == "http") return null
            if (next.host.isNullOrEmpty()) return null
            next.toASCIIString()
        } catch (_: Exception) {
            null
        }
    }

    private fun getCachedCrl(url: String, nowMs: Long): CachedCrl? {
        val nowNanos = System.nanoTime()
        synchronized(cacheLock) {
            val entry = crlCache[url] ?: return null
            if (nowNanos >= entry.cacheExpiresAtNanos || nowMs > entry.nextUpdateMs) {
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

    private fun remainingMs(deadlineNanos: Long): Long {
        val diff = deadlineNanos - System.nanoTime()
        return if (diff <= 0L) 0L else (diff + 999_999L) / 1_000_000L
    }

    private fun bumpMaxDeadline(cell: AtomicLong, candidate: Long) {
        while (true) {
            val cur = cell.get()
            if (candidate <= cur) return
            if (cell.compareAndSet(cur, candidate)) return
        }
    }

    // -------------------------------------------------------------------------
    // Strict ASN.1 DER extension parsers (RFC 5280)
    // -------------------------------------------------------------------------

    private data class DerTlv(
        val tag: Int,
        val valueStart: Int,
        val valueEnd: Int,
        val nextOffset: Int,
    )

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
     * Extracts eligible HTTP(S) CRL distribution point URLs from [cert]'s
     * `2.5.29.31` extension. Skips partial-reason (`reasons`) and indirect
     * (`cRLIssuer`) distribution points per RFC 5280 §6.3.3.
     */
    internal fun extractCrlUrls(cert: X509Certificate): List<String> {
        val extBytes = cert.getExtensionValue(OID_CRL_DISTRIBUTION_POINTS) ?: return emptyList()
        return extractCrlUrlsFromExtension(extBytes)
    }

    internal fun extractCrlUrlsFromExtension(extBytes: ByteArray): List<String> {
        val octets = unwrapOctetString(extBytes) ?: return emptyList()
        val seq = readDerTlv(extBytes, octets.valueStart, octets.valueEnd) ?: return emptyList()
        if (seq.tag != 0x30 || seq.nextOffset != octets.valueEnd) return emptyList()

        val urls = ArrayList<String>()
        val seenNormalized = HashSet<String>()
        var pos = seq.valueStart
        while (pos < seq.valueEnd) {
            val dp = readDerTlv(extBytes, pos, seq.valueEnd) ?: return emptyList()
            if (dp.tag != 0x30) return emptyList()
            pos = dp.nextOffset

            var hasReasons = false
            var hasCrlIssuer = false
            val dpUris = ArrayList<String>()
            var innerPos = dp.valueStart
            while (innerPos < dp.valueEnd) {
                val field = readDerTlv(extBytes, innerPos, dp.valueEnd) ?: return emptyList()
                innerPos = field.nextOffset
                when (field.tag) {
                    0xA0 -> {
                        // DistributionPointName CHOICE
                        val choice = readDerTlv(extBytes, field.valueStart, field.valueEnd)
                            ?: return emptyList()
                        if (choice.nextOffset != field.valueEnd) return emptyList()
                        if (choice.tag == 0xA0) {
                            if (!collectHttpUrisFromGeneralNames(
                                    extBytes,
                                    choice.valueStart,
                                    choice.valueEnd,
                                    dpUris,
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
            if (!hasReasons && !hasCrlIssuer && urls.size < MAX_CRL_URLS) {
                for (uri in dpUris) {
                    val norm = normalizeUri(uri) ?: continue
                    if (seenNormalized.add(norm)) {
                        urls.add(uri)
                        if (urls.size >= MAX_CRL_URLS) break
                    }
                }
            }
        }
        return urls
    }

    internal fun parseIssuingDistributionPoint(extBytes: ByteArray): ParsedIdp? {
        val octets = unwrapOctetString(extBytes) ?: return null
        val seq = readDerTlv(extBytes, octets.valueStart, octets.valueEnd) ?: return null
        if (seq.tag != 0x30 || seq.nextOffset != octets.valueEnd) return null

        var hasDistributionPoint = false
        var hasRelativeDp = false
        val fullNameUris = HashSet<String>()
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
                            val rawUris = ArrayList<String>()
                            if (!collectHttpUrisFromGeneralNames(
                                    extBytes,
                                    choice.valueStart,
                                    choice.valueEnd,
                                    rawUris,
                                )
                            ) {
                                return null
                            }
                            for (u in rawUris) {
                                normalizeUri(u)?.let { fullNameUris.add(it) }
                            }
                        }
                        0xA1 -> hasRelativeDp = true
                        else -> return null
                    }
                }
                0x81 -> {
                    // onlyContainsUserCerts BOOLEAN (permitted true or false for end-entity)
                    if (readDerBoolean(extBytes, field.valueStart, field.valueEnd) == null) {
                        return null
                    }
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

    private fun collectHttpUrisFromGeneralNames(
        bytes: ByteArray,
        start: Int,
        end: Int,
        out: MutableList<String>,
    ): Boolean {
        var pos = start
        while (pos < end) {
            val name = readDerTlv(bytes, pos, end) ?: return false
            pos = name.nextOffset
            if (name.tag == 0x86) {
                val raw = String(bytes, name.valueStart, name.valueEnd - name.valueStart, StandardCharsets.US_ASCII)
                if (isValidHttpUrl(raw)) {
                    out.add(raw)
                }
            }
        }
        return true
    }

    internal fun hasHttpOcspResponder(cert: X509Certificate): Boolean {
        val extBytes = cert.getExtensionValue(OID_AUTHORITY_INFO_ACCESS) ?: return false
        val octets = unwrapOctetString(extBytes) ?: return false
        val seq = readDerTlv(extBytes, octets.valueStart, octets.valueEnd) ?: return false
        if (seq.tag != 0x30 || seq.nextOffset != octets.valueEnd) return false

        var pos = seq.valueStart
        while (pos < seq.valueEnd) {
            val desc = readDerTlv(extBytes, pos, seq.valueEnd) ?: return false
            if (desc.tag != 0x30) return false
            pos = desc.nextOffset
            val oid = readDerTlv(extBytes, desc.valueStart, desc.valueEnd) ?: continue
            if (oid.tag != 0x06) continue
            val loc = readDerTlv(extBytes, oid.nextOffset, desc.valueEnd) ?: continue
            if (loc.tag == 0x86 &&
                oid.valueEnd - oid.valueStart == OID_ID_AD_OCSP_VALUE.size &&
                bytesEqual(extBytes, oid.valueStart, OID_ID_AD_OCSP_VALUE)
            ) {
                val raw = String(extBytes, loc.valueStart, loc.valueEnd - loc.valueStart, StandardCharsets.US_ASCII)
                if (isValidHttpUrl(raw)) return true
            }
        }
        return false
    }

    private fun bytesEqual(haystack: ByteArray, offset: Int, needle: ByteArray): Boolean {
        for (i in needle.indices) {
            if (haystack[offset + i] != needle[i]) return false
        }
        return true
    }

    private fun isValidHttpUrl(raw: String): Boolean = normalizeUri(raw) != null

    internal fun normalizeUri(raw: String): String? {
        if (raw.any { it.code < 0x21 || it.code > 0x7E }) return null
        return try {
            val uri = URI(raw)
            val scheme = uri.scheme?.lowercase(Locale.ROOT) ?: return null
            if (scheme != "http" && scheme != "https") return null
            val host = uri.host?.lowercase(Locale.ROOT) ?: return null
            if (host.isEmpty()) return null
            val port = uri.port
            val defaultPort = if (scheme == "http") 80 else 443
            val portPart = if (port != -1 && port != defaultPort) ":$port" else ""
            val rawPath = uri.rawPath.orEmpty()
            val queryPart = uri.rawQuery?.let { "?$it" }.orEmpty()
            "$scheme://$host$portPart$rawPath$queryPart"
        } catch (_: Exception) {
            null
        }
    }
}
