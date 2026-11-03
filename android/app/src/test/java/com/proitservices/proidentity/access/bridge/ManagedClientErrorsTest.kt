package com.proitservices.proidentity.access.bridge

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.concurrent.thread

/**
 * The app signs the user out only on AuthInvalidException and wipes the device
 * only on DeviceRevokedException, so nothing but the server's explicit answer may
 * produce them. Runs the real client against a small local HTTP server.
 */
class ManagedClientErrorsTest {
    private var socket: ServerSocket? = null
    private val agents = CopyOnWriteArrayList<String>()

    @After
    fun stop() { socket?.close() }

    /** Answers every request with [status] and [body], and records the User-Agent. */
    private fun serve(status: Int, body: String): Int {
        val s = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        socket = s
        thread(isDaemon = true) {
            while (!s.isClosed) {
                val c = try { s.accept() } catch (_: Exception) { return@thread }
                c.use {
                    val reader = it.getInputStream().bufferedReader()
                    var length = 0
                    while (true) {
                        val line = reader.readLine() ?: break
                        if (line.isEmpty()) break
                        val lower = line.lowercase()
                        if (lower.startsWith("user-agent:")) agents += line.substringAfter(':').trim()
                        if (lower.startsWith("content-length:")) length = line.substringAfter(':').trim().toInt()
                    }
                    repeat(length) { reader.read() }
                    val bytes = body.toByteArray()
                    it.getOutputStream().write(
                        "HTTP/1.1 $status X\r\nContent-Length: ${bytes.size}\r\nConnection: close\r\n\r\n".toByteArray() + bytes,
                    )
                    it.getOutputStream().flush()
                }
            }
        }
        return s.localPort
    }

    private fun clientFor(port: Int) = ManagedClient(baseURL = "http://127.0.0.1:$port", token = "tok")

    private fun errorFrom(status: Int, body: String): Exception {
        val port = serve(status, body)
        return try {
            clientFor(port).checkAuth()
            throw AssertionError("expected an error for HTTP $status")
        } catch (e: Exception) {
            e
        } finally {
            socket?.close()
        }
    }

    private val htmlPage = "<html><body>Bad Gateway</body></html>"

    @Test
    fun onlyTheServersOwnAnswerEndsTheLogin() {
        assertTrue(errorFrom(401, """{"error":"invalid token"}""") is AuthInvalidException)
        assertTrue(errorFrom(401, """{"error":"user disabled"}""") is AuthInvalidException)
    }

    @Test
    fun onlyTheServersOwnAnswerRevokesTheDevice() {
        assertTrue(errorFrom(401, """{"error":"device revoked"}""") is DeviceRevokedException)
        assertTrue(errorFrom(401, """{"error":"unknown device"}""") is DeviceRevokedException)
    }

    @Test
    fun wrongCodeIsAnErrorAboutTheRequest() {
        val e = errorFrom(401, """{"error":"invalid 2FA code"}""")
        assertTrue(e is ApiException)
        assertEquals("Invalid 2FA code", e.message)
        assertTrue(errorFrom(403, """{"error":"server access denied"}""") is ApiException)
    }

    @Test
    fun proxyPagesAndServerFailuresAreAnOutage() {
        for (status in listOf(401, 403, 404, 502, 503)) {
            val e = errorFrom(status, htmlPage)
            assertTrue("HTTP $status: $e", e is ServerUnavailableException)
            assertEquals(status, (e as ServerUnavailableException).status)
        }
        assertTrue(errorFrom(500, """{"error":"internal server error"}""") is ServerUnavailableException)
        assertTrue(errorFrom(503, """{"error":"internal server error"}""") is ServerUnavailableException)
    }

    @Test
    fun captivePortalIsAnOutage() {
        assertTrue(errorFrom(200, htmlPage) is ServerUnavailableException)
    }

    @Test
    fun deadServerIsAnOutageWithNoStatus() {
        val port = ServerSocket(0).use { it.localPort }
        try {
            clientFor(port).checkAuth()
            fail("expected an error")
        } catch (e: ServerUnavailableException) {
            assertEquals(0, e.status)
            assertEquals("127.0.0.1:$port", e.host)
        }
    }

    @Test
    fun onlyAMissingSessionEndsATunnel() {
        assertTrue(keepaliveEndsSession(ApiException(404, "Session not found")))
        assertFalse(keepaliveEndsSession(ServerUnavailableException("h")))
        assertFalse(keepaliveEndsSession(ServerUnavailableException("h", 502)))
        assertFalse(keepaliveEndsSession(ApiException(429, "Too many requests")))
    }

    @Test
    fun ourUserAgentOnEveryRequest() {
        val port = serve(200, """{"device_id":"d","server_public_key":"k"}""")
        val c = clientFor(port)
        c.getInfo()
        c.register("phone", "pub")
        assertEquals(listOf("ProIdentity-Access", "ProIdentity-Access"), agents.toList())
    }
}
