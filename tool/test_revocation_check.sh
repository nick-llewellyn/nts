#!/bin/sh
# Runs android/.../RevocationCheck.kt, unmodified, on a desktop JVM.
#
# The class uses only standard Java APIs apart from the `AndroidCAStore`
# key store, which the fixture provides. Certificates are generated for the
# run, and a local HTTP proxy stands in for the CRL host.
#
# This does not cover Android's own implementation of the CRL check, nor
# the JNI call in rust/src/android_init.rs.
#
# Requires: a JDK, kotlinc and openssl.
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
[issuer]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
EOF
new_key() { openssl ecparam -name prime256v1 -genkey -noout -out "$1.key"; }
# issue <name> <issuer> <serial> <extension section>
issue() {
  openssl req -new -config ca.cnf -key "$1.key" -subj "/CN=$1" -out "$1.csr"
  openssl x509 -req -in "$1.csr" -CA "$2.pem" -CAkey "$2.key" \
    -set_serial "$3" -days 2 -sha256 -extfile ca.cnf -extensions "$4" \
    -out "$1.pem" 2>/dev/null
}
new_key root
openssl req -x509 -new -config ca.cnf -extensions issuer -key root.key \
  -subj /CN=root -days 2 -sha256 -out root.pem
new_key intermediate
issue intermediate root 2 issuer

# Every leaf has a CRL location of its own, because Java caches by URL.
serial=100
for leaf in clean revoked missing by-root stranger \
  stall0 stall1 stall2 stall3 stall4 stall5 stall6 stall7 stall8 stall9; do
  serial=$((serial + 1))
  [ "$leaf" != revoked ] || revoked_serial=$(printf '%X' "$serial")
  printf '[%s]\ncrlDistributionPoints = URI:http://crl.test/%s\n' \
    "$leaf" "$leaf" >> ca.cnf
  new_key "$leaf"
  issuer=intermediate
  [ "$leaf" != by-root ] || issuer=root
  issue "$leaf" "$issuer" "$serial" "$leaf"
done

printf 'R\t491231235959Z\t240101000000Z\t%s\tunknown\t/CN=revoked\n' \
  "$revoked_serial" > index.txt
for issuer in intermediate root; do
  openssl ca -gencrl -config ca.cnf -keyfile "$issuer.key" \
    -cert "$issuer.pem" -out "$issuer.crl" 2>/dev/null
done

cat > Main.kt <<'EOF'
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
import java.util.Collections
import java.util.Date
import java.util.Enumeration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import kotlin.system.exitProcess

fun certificate(name: String): Certificate =
    File("$name.pem").inputStream().use {
        CertificateFactory.getInstance("X.509").generateCertificate(it)
    }

class SystemRoots : KeyStoreSpi() {
    private val root = certificate("root")
    override fun engineAliases(): Enumeration<String> = Collections.enumeration(listOf("root"))
    override fun engineContainsAlias(alias: String) = alias == "root"
    override fun engineSize() = 1
    override fun engineIsCertificateEntry(alias: String) = alias == "root"
    override fun engineGetCertificate(alias: String) = root
    override fun engineLoad(stream: InputStream?, password: CharArray?) = Unit
    override fun engineIsKeyEntry(alias: String) = false
    override fun engineGetKey(alias: String, password: CharArray?): Key? = null
    override fun engineGetCertificateChain(alias: String): Array<Certificate>? = null
    override fun engineGetCreationDate(alias: String): Date? = null
    override fun engineGetCertificateAlias(cert: Certificate): String? = null
    override fun engineSetKeyEntry(a: String, k: Key, p: CharArray?, c: Array<Certificate>?) = TODO()
    override fun engineSetKeyEntry(a: String, k: ByteArray, c: Array<Certificate>?) = TODO()
    override fun engineSetCertificateEntry(a: String, c: Certificate) = TODO()
    override fun engineDeleteEntry(a: String) = TODO()
    override fun engineStore(stream: OutputStream?, password: CharArray?) = TODO()
}

class Roots : Provider("Roots", "1", "") {
    init {
        put("KeyStore.AndroidCAStore", SystemRoots::class.java.name)
    }
}

fun ask(vararg chain: String) =
    RevocationCheck.isCrlUnavailableOrClean(chain.map { certificate(it).encoded }.toTypedArray())

fun expect(name: String, want: Any, got: Any) {
    if (want != got) {
        System.err.println("FAIL: $name: want $want, got $got")
        exitProcess(1)
    }
    println("PASS: $name")
}

fun checkThreads() = Thread.getAllStackTraces().keys.count { it.name == "nts-revocation-check" }

fun main() {
    // The server's threads would otherwise keep a failed run alive.
    Thread.setDefaultUncaughtExceptionHandler { _, e ->
        System.err.println("FAIL: ${e.stackTraceToString()}")
        exitProcess(1)
    }
    Security.addProvider(Roots())
    val stalled = AtomicInteger()
    val release = CountDownLatch(1)
    val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
    server.executor = Executors.newCachedThreadPool { Thread(it).apply { isDaemon = true } }
    server.createContext("/") { exchange ->
        val name = exchange.requestURI.path.removePrefix("/")
        if (name.startsWith("stall")) {
            stalled.incrementAndGet()
            release.await()
        }
        val crl = when (name) {
            "clean", "revoked", "stranger" -> File("intermediate.crl").readBytes()
            "by-root" -> File("root.crl").readBytes()
            else -> null
        }
        if (crl == null) {
            exchange.sendResponseHeaders(404, -1)
        } else {
            exchange.sendResponseHeaders(200, crl.size.toLong())
            exchange.responseBody.use { it.write(crl) }
        }
        exchange.close()
    }
    server.start()
    System.setProperty("http.proxyHost", "127.0.0.1")
    System.setProperty("http.proxyPort", server.address.port.toString())

    expect("a certificate the CRL does not list", true, ask("clean", "intermediate"))
    expect("a certificate the CRL lists", false, ask("revoked", "intermediate"))
    expect("a CRL that cannot be downloaded", true, ask("missing", "intermediate"))
    expect("the issuer is found among other certificates", true, ask("clean", "root", "intermediate"))
    expect("a system root that was not sent", true, ask("by-root"))
    expect("an issuer that is neither sent nor a root", false, ask("stranger"))

    // More checks at once than there are threads, each with a CRL download
    // that does not answer.
    val outcomes = Collections.synchronizedList(mutableListOf<String>())
    val start = System.nanoTime()
    val callers = (0..9).map { i ->
        thread {
            outcomes += try {
                ask("stall$i", "intermediate").toString()
            } catch (e: TimeoutException) {
                "timeout"
            }
        }
    }
    callers.forEach { it.join() }
    val millis = (System.nanoTime() - start) / 1_000_000
    expect("stalled checks time out", List(10) { "timeout" }, outcomes.toList())
    expect("within their limit ($millis ms)", true, millis in 900..3_000)
    expect("stalled downloads hold four threads", 4, checkThreads())
    expect("the other checks sent no request", 4, stalled.get())

    release.countDown()
    val deadline = System.nanoTime() + 10_000_000_000
    while (checkThreads() > 0 && System.nanoTime() < deadline) Thread.sleep(50)
    expect("the threads end with the downloads", 0, checkThreads())
    expect("an abandoned check never starts", 4, stalled.get())
    expect("later checks work again", true, ask("clean", "intermediate"))
    exitProcess(0)
}
EOF
kotlinc Main.kt \
  "$REPO_ROOT/android/src/main/kotlin/com/nllewellyn/nts/RevocationCheck.kt" \
  -include-runtime -d check.jar
java -cp check.jar MainKt
