package io.github.anti_ghostsec.pawkey

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * One HTTP/1.1 request through a SOCKS5 proxy, with the host's *name* handed
 * to the proxy (SOCKS5 "domain name" address), never looked up here.
 *
 * Android's HttpURLConnection can't be trusted with that: given a SOCKS
 * proxy it may still resolve the host with the phone's own DNS first, which
 * would show the network (and its DNS server) which sync service is used, a
 * .onion address included, and break .onion services outright. So with a
 * proxy, PawKey opens the connection itself: SOCKS5 to the proxy, then TLS
 * (the system's certificate checks, with the host name verified), then a
 * plain request with `Connection: close`.
 *
 * Only java.* here, so it can be tested off the phone.
 */
object Wire {
    /** The most of an answer taken (sync data is a few kilobytes). */
    const val MAX_BODY = 16 * 1024 * 1024

    class Answer(val status: Int, val body: String)

    /** [proxy] is `socks5://host:port`, as pawkey-core checked it. */
    fun request(method: String, url: String, body: String?, proxy: String, userAgent: String): Answer {
        val u = URL(url)
        val https = when (u.protocol.lowercase()) {
            "https" -> true
            "http" -> false
            else -> throw IOException("Not an http(s) address")
        }
        val host = u.host.removePrefix("[").removeSuffix("]")
        val port = if (u.port != -1) u.port else if (https) 443 else 80
        val (proxyHost, proxyPort) = parseProxy(proxy)
        val raw = Socket()
        try {
            raw.soTimeout = 30_000
            raw.connect(InetSocketAddress(proxyHost, proxyPort), 15_000)
            socksConnect(raw, host, port)
            val sock = if (https) tls(raw, host, port) else raw
            return exchange(sock, method, u, host, port, https, body, userAgent)
        } finally {
            try { raw.close() } catch (_: IOException) {}
        }
    }

    /** `socks5://host:port` → host (brackets off an IPv6 literal) and port. */
    fun parseProxy(proxy: String): Pair<String, Int> {
        val hostPort = proxy.removePrefix("socks5://").removePrefix("socks5h://").trimEnd('/')
        val host = hostPort.substringBeforeLast(':').removePrefix("[").removeSuffix("]")
        val port = hostPort.substringAfterLast(':').toInt()
        return host to port
    }

    /** SOCKS5 (RFC 1928), no authentication, CONNECT to [host] by name. */
    fun socksConnect(s: Socket, host: String, port: Int) {
        val name = host.toByteArray(Charsets.US_ASCII)
        if (name.isEmpty() || name.size > 255) throw IOException("Bad host name")
        val out = s.getOutputStream()
        val inp = s.getInputStream()
        out.write(byteArrayOf(5, 1, 0))
        out.flush()
        val hello = readExactly(inp, 2)
        if (hello[0].toInt() != 5 || hello[1].toInt() != 0) throw IOException("The proxy isn't a SOCKS5 proxy without a password")
        val req = ByteArrayOutputStream()
        req.write(byteArrayOf(5, 1, 0, 3, name.size.toByte()))
        req.write(name)
        req.write(byteArrayOf((port shr 8).toByte(), port.toByte()))
        out.write(req.toByteArray())
        out.flush()
        val head = readExactly(inp, 4)
        if (head[0].toInt() != 5) throw IOException("The proxy answered strangely")
        val rep = head[1].toInt() and 0xff
        if (rep != 0) throw IOException("The proxy couldn't connect: ${socksError(rep)}")
        val skip = when (head[3].toInt()) {
            1 -> 4
            4 -> 16
            3 -> readExactly(inp, 1)[0].toInt() and 0xff
            else -> throw IOException("The proxy answered strangely")
        }
        readExactly(inp, skip + 2)
    }

    private fun socksError(code: Int) = when (code) {
        1 -> "general failure"
        2 -> "not allowed"
        3 -> "network unreachable"
        4 -> "host unreachable (is the address right? is Tor connected?)"
        5 -> "connection refused"
        6 -> "timed out"
        else -> "error $code"
    }

    private fun isIpLiteral(host: String) =
        host.contains(':') || host.all { it.isDigit() || it == '.' }

    /** TLS over the proxied connection, the system's checks, the name verified. */
    private fun tls(raw: Socket, host: String, port: Int): Socket {
        val f = SSLSocketFactory.getDefault() as SSLSocketFactory
        val s = f.createSocket(raw, host, port, true) as SSLSocket
        s.soTimeout = raw.soTimeout
        val params = s.sslParameters
        params.endpointIdentificationAlgorithm = "HTTPS"
        if (!isIpLiteral(host)) params.serverNames = listOf(SNIHostName(host))
        s.sslParameters = params
        s.startHandshake()
        // Android's own verifier as well (the JVM's only answers "no", as it
        // leaves the check to the endpoint identification above).
        val android = System.getProperty("java.vm.name")?.contains("Dalvik") == true
        if (android && !HttpsURLConnection.getDefaultHostnameVerifier().verify(host, s.session)) {
            s.close()
            throw SSLPeerUnverifiedException("The sync service's certificate isn't for $host")
        }
        return s
    }

    private fun exchange(
        s: Socket, method: String, u: URL, host: String, port: Int, https: Boolean, body: String?, userAgent: String,
    ): Answer {
        val bytes = body?.toByteArray(Charsets.UTF_8)
        val shownHost = if (host.contains(':')) "[$host]" else host
        val hostHeader = if ((https && port == 443) || (!https && port == 80)) shownHost else "$shownHost:$port"
        val head = StringBuilder()
            .append(method).append(' ').append(u.file.ifEmpty { "/" }).append(" HTTP/1.1\r\n")
            .append("Host: ").append(hostHeader).append("\r\n")
            .append("User-Agent: ").append(userAgent).append("\r\n")
            .append("Accept: application/json\r\n")
            .append("Connection: close\r\n")
        if (bytes != null) {
            head.append("Content-Type: application/json\r\n").append("Content-Length: ").append(bytes.size).append("\r\n")
        } else if (method == "POST" || method == "PUT") {
            head.append("Content-Length: 0\r\n")
        }
        head.append("\r\n")
        val out = s.getOutputStream()
        out.write(head.toString().toByteArray(Charsets.US_ASCII))
        if (bytes != null) out.write(bytes)
        out.flush()
        return readAnswer(BufferedInputStream(s.getInputStream()))
    }

    /** An HTTP/1.1 answer: status line, headers, then the body as sent (length, chunks, or until closed). */
    fun readAnswer(inp: InputStream): Answer {
        var status: Int
        var headers: Map<String, String>
        do {
            val line = readLine(inp) ?: throw IOException("The sync service closed the connection")
            val parts = line.split(' ', limit = 3)
            if (parts.size < 2 || !parts[0].startsWith("HTTP/")) throw IOException("Not an HTTP answer")
            status = parts[1].toIntOrNull() ?: throw IOException("Not an HTTP answer")
            val h = mutableMapOf<String, String>()
            while (true) {
                val l = readLine(inp) ?: throw IOException("The sync service closed the connection")
                if (l.isEmpty()) break
                val i = l.indexOf(':')
                if (i > 0) h[l.substring(0, i).trim().lowercase()] = l.substring(i + 1).trim()
            }
            headers = h
        } while (status in 100..199)
        val data = ByteArrayOutputStream()
        val chunked = headers["transfer-encoding"]?.lowercase()?.contains("chunked") == true
        val length = headers["content-length"]?.toLongOrNull()
        when {
            chunked -> while (true) {
                val sizeLine = readLine(inp) ?: throw IOException("The answer was cut off")
                val size = sizeLine.substringBefore(';').trim().toLongOrNull(16) ?: throw IOException("A broken answer")
                if (size == 0L) break
                if (data.size() + size > MAX_BODY) throw IOException("The answer is too big")
                data.write(readExactly(inp, size.toInt()))
                readLine(inp)
            }
            length != null -> {
                if (length > MAX_BODY) throw IOException("The answer is too big")
                data.write(readExactly(inp, length.toInt()))
            }
            else -> {
                val buf = ByteArray(8192)
                while (true) {
                    val n = inp.read(buf)
                    if (n < 0) break
                    if (data.size() + n > MAX_BODY) throw IOException("The answer is too big")
                    data.write(buf, 0, n)
                }
            }
        }
        return Answer(status, data.toString("UTF-8"))
    }

    private fun readExactly(inp: InputStream, n: Int): ByteArray {
        val b = ByteArray(n)
        var got = 0
        while (got < n) {
            val r = inp.read(b, got, n - got)
            if (r < 0) throw IOException("The connection closed early")
            got += r
        }
        return b
    }

    /** A line ending in CRLF (or LF), without it; null at the end. */
    private fun readLine(inp: InputStream): String? {
        val b = ByteArrayOutputStream()
        while (true) {
            val c = inp.read()
            if (c < 0) return if (b.size() == 0) null else b.toString("ISO-8859-1")
            if (c == '\n'.code) break
            if (b.size() > 16 * 1024) throw IOException("A header line is too long")
            b.write(c)
        }
        return b.toString("ISO-8859-1").trimEnd('\r')
    }
}
