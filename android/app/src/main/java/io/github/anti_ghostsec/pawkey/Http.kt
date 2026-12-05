package io.github.anti_ghostsec.pawkey

import java.net.HttpURLConnection
import java.net.URL
import uniffi.pawkey_ffi.HttpClient
import uniffi.pawkey_ffi.HttpResponse
import uniffi.pawkey_ffi.userAgent

/**
 * Android's own HTTPS, for sync. pawkey-core decides what to send and checks
 * the address (HTTPS only, or this phone itself, or a .onion) and the proxy;
 * this only carries it. Called from a background thread.
 *
 * With a SOCKS proxy (Tor through Orbot), PawKey makes the connection itself
 * ([Wire]): the service's name goes to the proxy and is looked up there (by
 * Tor), never by the phone's DNS. Without one, it's Android's
 * HttpURLConnection and the system's settings. The User-Agent is the same
 * common one the desktop app sends (Android's own names the model and build).
 */
class AndroidHttp : HttpClient {
    private val agent = userAgent()

    override fun request(method: String, url: String, body: String?, proxy: String): HttpResponse = try {
        if (proxy.isNotEmpty()) {
            val a = Wire.request(method, url, body, proxy, agent)
            HttpResponse(a.status.toUShort(), a.body)
        } else if (URL(url).host.endsWith(".onion", ignoreCase = true)) {
            HttpResponse(0u, "a .onion service needs Tor: set the proxy to ${uniffi.pawkey_ffi.torProxy()} (Orbot) first")
        } else {
            direct(method, url, body)
        }
    } catch (e: Exception) {
        HttpResponse(0u, e.message ?: e.javaClass.simpleName)
    }

    private fun direct(method: String, url: String, body: String?): HttpResponse {
        val c = URL(url).openConnection() as HttpURLConnection
        try {
            c.requestMethod = method
            c.connectTimeout = 15_000
            c.readTimeout = 30_000
            c.useCaches = false
            c.instanceFollowRedirects = false
            c.setRequestProperty("Accept", "application/json")
            c.setRequestProperty("User-Agent", agent)
            if (body != null) {
                c.doOutput = true
                c.setRequestProperty("Content-Type", "application/json")
                c.outputStream.use { it.write(body.toByteArray()) }
            }
            val status = c.responseCode
            val stream = if (status in 200..299) c.inputStream else c.errorStream
            val text = stream?.bufferedReader()?.use { it.readText() } ?: ""
            return HttpResponse(status.toUShort(), text)
        } finally {
            c.disconnect()
        }
    }
}
