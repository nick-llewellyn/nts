#!/bin/sh
# Runs android/.../RevocationCheck.kt and AndroidCertVerifier.kt on a desktop
# JVM against OpenSSL-generated X.509 chains, CRLs (including RFC 5280
# IssuingDistributionPoint shards), stapled/live OCSP responses, and a local
# HTTP server simulating stalls, trickle feeds, redirects, and size caps.
#
# RevocationCheck.kt is compiled unmodified using only standard Java APIs.
# AndroidCertVerifier.kt is compiled unmodified against minimal stubs of
# android.net.http.X509TrustManagerExtensions, android.util.Log, and an
# AndroidCAStore KeyStore provider.
#
# Requires: a JDK, kotlinc, and openssl.
# Run locally:  sh tool/test_revocation_check.sh
set -eu

REPO_ROOT=$(git rev-parse --show-toplevel)
WORK_DIR=$(mktemp -d 2>/dev/null || mktemp -d -t ntscrl)
trap 'rm -rf "$WORK_DIR"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cd "$WORK_DIR"

cat > ca.cnf <<'EOF'
[req]
distinguished_name = dn
[dn]
[ca]
default_ca = crl
[crl]
database = index.txt
default_md = sha256
default_crl_days = 2
[crl_idp_match]
database = index.txt
default_md = sha256
default_crl_days = 2
crl_extensions = ext_idp_match
[ext_idp_match]
issuingDistributionPoint = critical, @idp_match_sect
[idp_match_sect]
fullname = @idp_match_uris
onlyuser = TRUE
[idp_match_uris]
URI.0 = http://crl.test/idp-clean
URI.1 = http://crl.test/idp-revoked
[crl_idp_wrong]
database = index.txt
default_md = sha256
default_crl_days = 2
crl_extensions = ext_idp_wrong
[ext_idp_wrong]
issuingDistributionPoint = critical, @idp_wrong_sect
[idp_wrong_sect]
fullname = URI:http://crl.test/other-shard
onlyuser = TRUE
[crl_idp_ca_only]
database = index.txt
default_md = sha256
default_crl_days = 2
crl_extensions = ext_idp_ca_only
[ext_idp_ca_only]
issuingDistributionPoint = critical, @idp_ca_only_sect
[idp_ca_only_sect]
onlyCA = TRUE
[crl_unknown_crit]
database = index.txt
default_md = sha256
default_crl_days = 2
crl_extensions = ext_unknown_crit
[ext_unknown_crit]
1.2.3.4.5.6.7 = critical,ASN1:UTF8String:unsupported
[issuer]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
[issuer_no_crlsign]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign
[ocsp_signer]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,OCSPSigning
EOF

new_key() { openssl ecparam -name prime256v1 -genkey -noout -out "$1.key"; }
# issue <name> <issuer> <serial> <extension section> [extra openssl x509 args...]
issue() {
  name=$1; iss=$2; ser=$3; ext=$4; shift 4
  openssl req -new -config ca.cnf -key "$name.key" -subj "/CN=$name" -out "$name.csr"
  openssl x509 -req -in "$name.csr" -CA "$iss.pem" -CAkey "$iss.key" \
    -set_serial "$ser" -days 2 -sha256 -extfile ca.cnf -extensions "$ext" "$@" \
    -out "$name.pem" 2>/dev/null
}

new_key root
openssl req -x509 -new -config ca.cnf -extensions issuer -key root.key \
  -subj /CN=system-root -days 5 -sha256 -out root.pem

new_key user_root
openssl req -x509 -new -config ca.cnf -extensions issuer -key user_root.key \
  -subj /CN=user-root -days 5 -sha256 -out user_root.pem

new_key other_ca
openssl req -x509 -new -config ca.cnf -extensions issuer -key other_ca.key \
  -subj /CN=other-ca -days 5 -sha256 -out other_ca.pem

new_key intermediate
issue intermediate root 2 issuer

new_key no_crlsign_ca
issue no_crlsign_ca root 3 issuer_no_crlsign

new_key user_inter
issue user_inter user_root 4 issuer

# Leaf certificates with CRL distribution points.
serial=100
for leaf in clean revoked missing idp-clean idp-revoked idp-wrong idp-ca-only \
  unknown-crit bad-sig redirect-ok redirect-loop redirect-file \
  oversized-hdr oversized-chunked trickle slow-sf mixed-sf \
  no-crlsign-leaf user-missing client-eku \
  stall0 stall1 stall2 stall3 stall4 stall5 stall6 stall7 stall8 stall9 stall10 stall11; do
  serial=$((serial + 1))
  case "$leaf" in
    revoked) revoked_serial=$(printf '%X' "$serial") ;;
    idp-revoked) idp_revoked_serial=$(printf '%X' "$serial") ;;
  esac
  eku_line="extendedKeyUsage = serverAuth"
  [ "$leaf" != client-eku ] || eku_line="extendedKeyUsage = clientAuth"
  printf '[%s]\n%s\ncrlDistributionPoints = URI:http://crl.test/%s\n' \
    "$leaf" "$eku_line" "$leaf" >> ca.cnf
  new_key "$leaf"
  iss=intermediate
  case "$leaf" in
    no-crlsign-leaf) iss=no_crlsign_ca ;;
    user-missing) iss=user_inter ;;
  esac
  issue "$leaf" "$iss" "$serial" "$leaf"
done

# Failover leaf with two CRL URLs (first fails with 503, second succeeds).
serial=$((serial + 1))
cat >> ca.cnf <<'EOF'
[failover]
extendedKeyUsage = serverAuth
crlDistributionPoints = URI:http://crl.test/fail-503, URI:http://crl.test/clean
EOF
new_key failover
issue failover intermediate "$serial" failover

# Indirect / reason-restricted DP leaf (must be skipped -> unavailable).
serial=$((serial + 1))
cat >> ca.cnf <<'EOF'
[reasons-dp]
extendedKeyUsage = serverAuth
crlDistributionPoints = reasons_dp_sect
[reasons_dp_sect]
fullname = URI:http://crl.test/clean
reasons = keyCompromise
EOF
new_key reasons-dp
issue reasons-dp intermediate "$serial" reasons-dp

# Leaf with no CRL and no OCSP.
serial=$((serial + 1))
cat >> ca.cnf <<'EOF'
[no-rev-info]
extendedKeyUsage = serverAuth
EOF
new_key no-rev-info
issue no-rev-info intermediate "$serial" no-rev-info

# OCSP-only leaves (no CRL DP, only AIA OCSP pointing to local server).
for leaf in ocsp-good ocsp-revoked ocsp-stall staple-leaf; do
  serial=$((serial + 1))
  case "$leaf" in
    ocsp-revoked) ocsp_revoked_serial=$(printf '%X' "$serial") ;;
    staple-leaf) staple_serial=$(printf '%X' "$serial") ;;
  esac
  printf '[%s]\nextendedKeyUsage = serverAuth\nauthorityInfoAccess = OCSP;URI:http://crl.test/%s\n' \
    "$leaf" "$leaf" >> ca.cnf
  new_key "$leaf"
  issue "$leaf" intermediate "$serial" "$leaf"
done

# Build CA database for CRL and OCSP generation.
cat > index.txt <<EOF
V	491231235959Z		$(printf '%X' $((serial - 3)))	unknown	/CN=ocsp-good
R	491231235959Z	240101000000Z	$revoked_serial	unknown	/CN=revoked
R	491231235959Z	240101000000Z	$idp_revoked_serial	unknown	/CN=idp-revoked
R	491231235959Z	240101000000Z	$ocsp_revoked_serial	unknown	/CN=ocsp-revoked
V	491231235959Z		$staple_serial	unknown	/CN=staple-leaf
EOF

openssl ca -gencrl -config ca.cnf -name crl -keyfile intermediate.key \
  -cert intermediate.pem -out intermediate.crl 2>/dev/null
openssl ca -gencrl -config ca.cnf -name crl -keyfile other_ca.key \
  -cert other_ca.pem -out other_ca.crl 2>/dev/null
openssl ca -gencrl -config ca.cnf -name crl -keyfile no_crlsign_ca.key \
  -cert no_crlsign_ca.pem -out no_crlsign_ca.crl 2>/dev/null
openssl ca -gencrl -config ca.cnf -name crl_idp_match -keyfile intermediate.key \
  -cert intermediate.pem -out idp_match.crl 2>/dev/null
openssl ca -gencrl -config ca.cnf -name crl_idp_wrong -keyfile intermediate.key \
  -cert intermediate.pem -out idp_wrong.crl 2>/dev/null
openssl ca -gencrl -config ca.cnf -name crl_idp_ca_only -keyfile intermediate.key \
  -cert intermediate.pem -out idp_ca_only.crl 2>/dev/null
openssl ca -gencrl -config ca.cnf -name crl_unknown_crit -keyfile intermediate.key \
  -cert intermediate.pem -out unknown_crit.crl 2>/dev/null

# Generate real DER OCSP responses for good, revoked, and stapled tests.
gen_ocsp() {
  cert_name=$1; out_der=$2; idx_file=$3; nmin=${4:-60}
  openssl ocsp -issuer intermediate.pem -cert "$cert_name.pem" -no_nonce -reqout req.der 2>/dev/null
  openssl ocsp -index "$idx_file" -rsigner intermediate.pem -rkey intermediate.key \
    -CA intermediate.pem -reqin req.der -nmin "$nmin" -respout "$out_der" 2>/dev/null
}
gen_ocsp ocsp-good ocsp_good.der index.txt 60
gen_ocsp ocsp-revoked ocsp_revoked.der index.txt 60
gen_ocsp staple-leaf staple_good.der index.txt 60
# Revoked staple for staple-leaf using a separate index marking staple_serial revoked.
printf 'R\t491231235959Z\t240101000000Z\t%s\tunknown\t/CN=staple-leaf\n' \
  "$staple_serial" > index_staple_rev.txt
gen_ocsp staple-leaf staple_revoked.der index_staple_rev.txt 60

# Stubs for Android-only APIs used by AndroidCertVerifier.kt so both Kotlin
# source files compile and run unmodified on the desktop JVM.
cat > AndroidStubs.kt <<'EOF'
package android.util
object Log {
    fun w(tag: String, message: String): Int = 0
    fun e(tag: String, message: String): Int = 0
}
EOF

cat > TrustManagerStubs.kt <<'EOF'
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
        tm.checkServerTrusted(chain, authType)
        return ChainResolver.resolve(chain)
    }

    fun isUserAddedCertificate(cert: X509Certificate): Boolean =
        ChainResolver.isUserRoot(cert)
}

object ChainResolver {
    var systemRoot: X509Certificate? = null
    var userRoot: X509Certificate? = null

    fun isUserRoot(cert: X509Certificate): Boolean =
        userRoot?.encoded?.contentEquals(cert.encoded) == true

    fun resolve(chain: Array<X509Certificate>): List<X509Certificate> {
        val out = chain.toMutableList()
        val last = out.last()
        val anchors = listOfNotNull(systemRoot, userRoot)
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
EOF

cat > Main.kt <<'EOF'
import android.net.http.ChainResolver
import com.nllewellyn.nts.AndroidCertVerifier
import com.nllewellyn.nts.RevocationCheck
import com.sun.net.httpserver.HttpServer
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.security.Key
import java.security.KeyStoreSpi
import java.security.Provider
import java.security.Security
import java.security.cert.Certificate
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.Date
import java.util.Enumeration
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import kotlin.system.exitProcess

fun cert(name: String): X509Certificate =
    File("$name.pem").inputStream().use {
        CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
    }

class FakeAndroidCAStore : KeyStoreSpi() {
    private val sysRoot = cert("root")
    private val usrRoot = cert("user_root")
    private val entries = mapOf(
        "system:root.0" to sysRoot,
        "user:user_root.0" to usrRoot,
    )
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

class FakeRootsProvider : Provider("FakeRoots", "1", "") {
    init {
        put("KeyStore.AndroidCAStore", FakeAndroidCAStore::class.java.name)
    }
}

fun expect(name: String, want: Any?, got: Any?) {
    if (want != got) {
        System.err.println("FAIL: $name: want <$want>, got <$got>")
        exitProcess(1)
    }
    println("PASS: $name")
}

internal fun checkRev(
    leafName: String,
    issuerName: String = "intermediate",
    ocsp: ByteArray? = null,
    nowMs: Long = System.currentTimeMillis(),
    timeoutMs: Long = 5_000L,
): RevocationCheck.Result =
    RevocationCheck.checkRevocation(cert(leafName), cert(issuerName), ocsp, nowMs, timeoutMs)

fun verifyAndroid(
    vararg chainNames: String,
    ocsp: ByteArray? = null,
    nowMs: Long = System.currentTimeMillis(),
    timeoutMs: Long = 5_000L,
): String =
    AndroidCertVerifier.verifyCertificateChain(
        "nts.example.test",
        ocsp,
        nowMs,
        timeoutMs,
        chainNames.map { cert(it).encoded }.toTypedArray(),
    )

fun checkThreads() = Thread.getAllStackTraces().keys.count { it.name == "nts-revocation-check" }

fun main() {
    Thread.setDefaultUncaughtExceptionHandler { _, e ->
        System.err.println("FAIL: ${e.stackTraceToString()}")
        exitProcess(1)
    }
    ChainResolver.systemRoot = cert("root")
    ChainResolver.userRoot = cert("user_root")
    Security.addProvider(FakeRootsProvider())

    val hits = ConcurrentHashMap<String, AtomicInteger>()
    val stalled = AtomicInteger()
    val releaseStalls = CountDownLatch(1)
    val mixedAttempt = AtomicInteger()

    val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
    server.executor = Executors.newCachedThreadPool { Thread(it).apply { isDaemon = true } }
    server.createContext("/") { exchange ->
        val path = exchange.requestURI.path.removePrefix("/")
        hits.computeIfAbsent(path) { AtomicInteger() }.incrementAndGet()
        when {
            path.startsWith("stall") || path == "ocsp-stall" || path.startsWith("ocsp-stall/") -> {
                stalled.incrementAndGet()
                releaseStalls.await()
                exchange.sendResponseHeaders(404, -1)
            }
            path == "trickle" -> {
                exchange.sendResponseHeaders(200, 0)
                try {
                    exchange.responseBody.use { out ->
                        val chunk = ByteArray(64)
                        repeat(30) {
                            out.write(chunk)
                            out.flush()
                            Thread.sleep(60)
                        }
                    }
                } catch (_: Exception) {
                }
            }
            path == "slow-sf" -> {
                Thread.sleep(200)
                val body = File("intermediate.crl").readBytes()
                exchange.sendResponseHeaders(200, body.size.toLong())
                exchange.responseBody.use { it.write(body) }
            }
            path == "mixed-sf" -> {
                val n = mixedAttempt.incrementAndGet()
                Thread.sleep(if (n == 1) 450 else 50)
                val body = File("intermediate.crl").readBytes()
                exchange.sendResponseHeaders(200, body.size.toLong())
                exchange.responseBody.use { it.write(body) }
            }
            path == "redirect-ok" -> {
                exchange.responseHeaders.add("Location", "/clean")
                exchange.sendResponseHeaders(302, -1)
            }
            path == "redirect-loop" -> {
                exchange.responseHeaders.add("Location", "/redirect-loop")
                exchange.sendResponseHeaders(302, -1)
            }
            path == "redirect-file" -> {
                exchange.responseHeaders.add("Location", "file:///etc/hosts")
                exchange.sendResponseHeaders(302, -1)
            }
            path == "fail-503" -> {
                exchange.sendResponseHeaders(503, -1)
            }
            path == "oversized-hdr" -> {
                val bigLen = (RevocationCheck.MAX_CRL_BYTES + 1).toLong()
                exchange.sendResponseHeaders(200, bigLen)
            }
            path == "oversized-chunked" -> {
                exchange.sendResponseHeaders(200, 0)
                try {
                    exchange.responseBody.use { out ->
                        val chunk = ByteArray(64 * 1024)
                        var sent = 0
                        while (sent <= RevocationCheck.MAX_CRL_BYTES + 65536) {
                            out.write(chunk)
                            sent += chunk.size
                        }
                    }
                } catch (_: Exception) {
                }
            }
            path == "bad-sig" -> {
                val body = File("intermediate.crl").readBytes()
                body[body.size - 1] = (body[body.size - 1].toInt() xor 0xFF).toByte()
                exchange.sendResponseHeaders(200, body.size.toLong())
                exchange.responseBody.use { it.write(body) }
            }
            path == "ocsp-good" || path.startsWith("ocsp-good/") ||
                path == "ocsp-revoked" || path.startsWith("ocsp-revoked/") -> {
                val reqBytes = if (exchange.requestMethod.equals("GET", ignoreCase = true) && '/' in path) {
                    // `exchange.requestURI.path` already performs RFC 3986
                    // percent-decoding (%2B -> +, %2F -> /, %3D -> =). Do NOT
                    // pass it through URLDecoder.decode, which treats '+' as a
                    // space and corrupts Base64 OCSP requests.
                    java.util.Base64.getDecoder().decode(path.substringAfter('/'))
                } else {
                    exchange.requestBody.readBytes()
                }
                val tmpReq = File.createTempFile("ocsp-req-", ".der")
                val tmpResp = File.createTempFile("ocsp-resp-", ".der")
                try {
                    tmpReq.writeBytes(reqBytes)
                    val proc = ProcessBuilder(
                        "openssl", "ocsp",
                        "-index", "index.txt",
                        "-rsigner", "intermediate.pem",
                        "-rkey", "intermediate.key",
                        "-CA", "intermediate.pem",
                        "-reqin", tmpReq.absolutePath,
                        "-nmin", "60",
                        "-respout", tmpResp.absolutePath,
                    ).redirectErrorStream(true).start()
                    proc.waitFor()
                    val body = tmpResp.readBytes()
                    exchange.responseHeaders.add("Content-Type", "application/ocsp-response")
                    exchange.sendResponseHeaders(200, body.size.toLong())
                    exchange.responseBody.use { it.write(body) }
                } finally {
                    tmpReq.delete()
                    tmpResp.delete()
                }
            }
            else -> {
                val file = when (path) {
                    "clean", "revoked" -> "intermediate.crl"
                    "idp-clean", "idp-revoked" -> "idp_match.crl"
                    "idp-wrong" -> "idp_wrong.crl"
                    "idp-ca-only" -> "idp_ca_only.crl"
                    "unknown-crit" -> "unknown_crit.crl"
                    "no-crlsign-leaf" -> "no_crlsign_ca.crl"
                    else -> null
                }
                if (file == null) {
                    exchange.sendResponseHeaders(404, -1)
                } else {
                    val body = File(file).readBytes()
                    exchange.sendResponseHeaders(200, body.size.toLong())
                    exchange.responseBody.use { it.write(body) }
                }
            }
        }
        exchange.close()
    }
    server.start()
    System.setProperty("http.proxyHost", "127.0.0.1")
    System.setProperty("http.proxyPort", server.address.port.toString())

    val now = System.currentTimeMillis()

    // 1. Basic CRL clean, cache hit, revoked, missing, backup failover.
    expect("clean CRL", RevocationCheck.RESULT_OK, checkRev("clean").code)
    expect("clean CRL fetched once", 1, hits["clean"]?.get())
    expect("clean CRL served from cache", RevocationCheck.RESULT_OK, checkRev("clean").code)
    expect("clean CRL cache hit sent no HTTP", 1, hits["clean"]?.get())
    expect("revoked CRL", RevocationCheck.RESULT_REVOKED, checkRev("revoked").code)
    expect("missing CRL (404)", RevocationCheck.RESULT_UNAVAILABLE, checkRev("missing").code)
    expect("failover to second CRL DP after 503", RevocationCheck.RESULT_OK, checkRev("failover").code)

    // 2. Redirects & size caps.
    expect("valid 302 redirect", RevocationCheck.RESULT_OK, checkRev("redirect-ok").code)
    expect("redirect loop rejected", RevocationCheck.RESULT_UNAVAILABLE, checkRev("redirect-loop").code)
    expect("file:// redirect rejected", RevocationCheck.RESULT_UNAVAILABLE, checkRev("redirect-file").code)
    expect("oversized Content-Length rejected", RevocationCheck.RESULT_UNAVAILABLE, checkRev("oversized-hdr").code)
    expect("oversized chunked body rejected", RevocationCheck.RESULT_UNAVAILABLE, checkRev("oversized-chunked").code)

    // 3. RFC 5280 validation: bad sig, wrong issuer, missing cRLSign, expired, clock skew, IDP, critical ext.
    expect("tampered CRL signature rejected", RevocationCheck.RESULT_UNAVAILABLE, checkRev("bad-sig").code)
    expect("tampered CRL is not cached", RevocationCheck.RESULT_UNAVAILABLE, checkRev("bad-sig").code)
    expect("tampered CRL refetched instead of cached", 2, hits["bad-sig"]?.get())
    expect("issuer mismatch rejected", RevocationCheck.RESULT_UNAVAILABLE, checkRev("clean", issuerName = "other_ca").code)
    expect("issuer without cRLSign rejected", RevocationCheck.RESULT_UNAVAILABLE, checkRev("no-crlsign-leaf", issuerName = "no_crlsign_ca").code)
    expect("expired CRL rejected (nowMs past nextUpdate)", RevocationCheck.RESULT_UNAVAILABLE, checkRev("clean", nowMs = now + 10L * 86_400_000L).code)
    expect("thisUpdate within 15m skew accepted", RevocationCheck.RESULT_OK, checkRev("clean", nowMs = now - 5L * 60_000L).code)
    expect("thisUpdate >15m in future rejected", RevocationCheck.RESULT_UNAVAILABLE, checkRev("clean", nowMs = now - 30L * 60_000L).code)
    expect("critical IDP matching leaf DP (clean)", RevocationCheck.RESULT_OK, checkRev("idp-clean").code)
    expect("critical IDP matching leaf DP (revoked)", RevocationCheck.RESULT_REVOKED, checkRev("idp-revoked").code)
    expect("critical IDP wrong shard blocked (partition substitution)", RevocationCheck.RESULT_UNAVAILABLE, checkRev("idp-wrong").code)
    expect("critical IDP onlyContainsCACerts rejected", RevocationCheck.RESULT_UNAVAILABLE, checkRev("idp-ca-only").code)
    expect("unknown critical CRL extension rejected", RevocationCheck.RESULT_UNAVAILABLE, checkRev("unknown-crit").code)
    expect("reason-restricted leaf DP skipped", RevocationCheck.RESULT_UNAVAILABLE, checkRev("reasons-dp").code)
    expect("cert with no CRL and no OCSP", RevocationCheck.RESULT_UNAVAILABLE, checkRev("no-rev-info").code)

    // 4. Singleflight coalescing (4 concurrent callers -> 1 HTTP fetch).
    val sfResults = Collections.synchronizedList(mutableListOf<Int>())
    val sfThreads = (0 until 4).map { thread { sfResults += checkRev("slow-sf").code } }
    sfThreads.forEach { it.join() }
    expect("singleflight all 4 callers succeed", List(4) { RevocationCheck.RESULT_OK }, sfResults.toList())
    expect("singleflight sent exactly 1 HTTP request", 1, hits["slow-sf"]?.get())

    // 5. Mixed-deadline singleflight: short caller times out, long caller succeeds.
    var shortResult = -1
    var longResult = -1
    val tShort = thread { shortResult = checkRev("mixed-sf", timeoutMs = 150L).code }
    Thread.sleep(30)
    val tLong = thread { longResult = checkRev("mixed-sf", timeoutMs = 3_000L).code }
    tShort.join()
    tLong.join()
    expect("mixed-deadline short caller times out", RevocationCheck.RESULT_TIMED_OUT, shortResult)
    expect("mixed-deadline long caller still succeeds", RevocationCheck.RESULT_OK, longResult)

    // 6. Trickle-feed bounded by total deadline.
    val trickleStart = System.nanoTime()
    val trickleRes = checkRev("trickle", timeoutMs = 350L)
    val trickleMs = (System.nanoTime() - trickleStart) / 1_000_000L
    expect("trickle-feed times out", RevocationCheck.RESULT_TIMED_OUT, trickleRes.code)
    expect("trickle-feed bounded by deadline ($trickleMs ms)", true, trickleMs in 250..1_200)

    // 7. Stapled OCSP (good, revoked, stale, corrupt) with ZERO network traffic.
    val stapleGood = File("staple_good.der").readBytes()
    val stapleRevoked = File("staple_revoked.der").readBytes()
    expect("stapled OCSP good", RevocationCheck.RESULT_OK, checkRev("staple-leaf", ocsp = stapleGood).code)
    expect("stapled OCSP revoked", RevocationCheck.RESULT_REVOKED, checkRev("staple-leaf", ocsp = stapleRevoked).code)
    expect("stapled OCSP stale", RevocationCheck.RESULT_REVOKED, checkRev("staple-leaf", ocsp = stapleGood, nowMs = now + 24L * 3_600_000L).code)
    expect("stapled OCSP corrupt bytes rejected", RevocationCheck.RESULT_REVOKED, checkRev("staple-leaf", ocsp = byteArrayOf(1, 2, 3, 4)).code)
    expect("stapled OCSP made zero live HTTP requests", true, hits.keys.none { it.startsWith("staple-leaf") })

    // 8. OCSP-only leaf (no CRL DP) -> bounded live OCSP.
    expect("live OCSP-only good", RevocationCheck.RESULT_OK, checkRev("ocsp-good").code)
    expect("live OCSP-only revoked", RevocationCheck.RESULT_REVOKED, checkRev("ocsp-revoked").code)
    val ocspStallStart = System.nanoTime()
    val ocspStallRes = checkRev("ocsp-stall", timeoutMs = 400L)
    val ocspStallMs = (System.nanoTime() - ocspStallStart) / 1_000_000L
    expect("live OCSP-only stall times out", RevocationCheck.RESULT_TIMED_OUT, ocspStallRes.code)
    expect("live OCSP-only stall bounded ($ocspStallMs ms)", true, ocspStallMs in 300..1_200)

    // 9. AndroidCertVerifier end-to-end checks.
    RevocationCheck.clearCacheForTesting()
    expect("AndroidCertVerifier clean chain -> 0", "0", verifyAndroid("clean", "intermediate"))
    expect("AndroidCertVerifier revoked chain -> 5", true, verifyAndroid("revoked", "intermediate").startsWith("5:"))
    expect("AndroidCertVerifier unavailable CRL -> 8", true, verifyAndroid("missing", "intermediate").startsWith("8:"))
    expect("AndroidCertVerifier stalled CRL -> 9", true, verifyAndroid("stall0", "intermediate", timeoutMs = 300L).startsWith("9:"))
    expect("AndroidCertVerifier user root skips unstapled revocation -> 0", "0", verifyAndroid("user-missing", "user_inter"))
    expect("AndroidCertVerifier user root still rejects bad staple -> 5", true, verifyAndroid("user-missing", "user_inter", ocsp = byteArrayOf(1, 2, 3, 4)).startsWith("5:"))
    expect("AndroidCertVerifier system root rejects revoked staple -> 5", true, verifyAndroid("staple-leaf", "intermediate", ocsp = stapleRevoked).startsWith("5:"))
    expect("AndroidCertVerifier expired leaf -> 2", true, verifyAndroid("clean", "intermediate", nowMs = now + 10L * 86_400_000L).startsWith("2:"))
    expect("AndroidCertVerifier not-yet-valid leaf -> 3", true, verifyAndroid("clean", "intermediate", nowMs = now - 10L * 86_400_000L).startsWith("3:"))
    expect("AndroidCertVerifier wrong EKU -> 7", true, verifyAndroid("client-eku", "intermediate").startsWith("7:"))
    expect("AndroidCertVerifier untrusted chain -> 4", true, verifyAndroid("clean", "other_ca").startsWith("4:"))
    expect("AndroidCertVerifier empty chain -> 6", true, AndroidCertVerifier.verifyCertificateChain("nts.example.test", null, now, 5_000L, emptyArray()).startsWith("6:"))
    expect("AndroidCertVerifier trailing DER bytes -> 6", true, AndroidCertVerifier.verifyCertificateChain("nts.example.test", null, now, 5_000L, arrayOf(cert("clean").encoded + byteArrayOf(0))).startsWith("6:"))

    // 10. Burst of 12 stalled checks exceeds MAX_THREADS=8; all time out cleanly within budget.
    stalled.set(0)
    val outcomes = Collections.synchronizedList(mutableListOf<Int>())
    val burstStart = System.nanoTime()
    val callers = (0 until 12).map { i ->
        thread { outcomes += checkRev("stall$i", timeoutMs = 450L).code }
    }
    callers.forEach { it.join() }
    val burstMs = (System.nanoTime() - burstStart) / 1_000_000L
    expect("all 12 stalled checks time out", List(12) { RevocationCheck.RESULT_TIMED_OUT }, outcomes.toList())
    expect("stalled burst within budget ($burstMs ms)", true, burstMs in 350..1_800)
    expect("at most 8 worker threads active", true, checkThreads() <= 8)

    releaseStalls.countDown()
    // Later checks work cleanly after recovery.
    expect("later checks work after stall burst", RevocationCheck.RESULT_OK, checkRev("clean").code)
    exitProcess(0)
}
EOF

kotlinc AndroidStubs.kt TrustManagerStubs.kt Main.kt \
  "$REPO_ROOT/android/src/main/kotlin/com/nllewellyn/nts/RevocationCheck.kt" \
  "$REPO_ROOT/android/src/main/kotlin/com/nllewellyn/nts/AndroidCertVerifier.kt" \
  -include-runtime -d check.jar
java -cp check.jar MainKt
