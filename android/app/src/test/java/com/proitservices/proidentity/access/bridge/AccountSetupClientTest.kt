package com.proitservices.proidentity.access.bridge

import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket
import java.util.Base64
import kotlin.concurrent.thread

/**
 * Required account setup: the server's "setup_required" refusal must open the
 * wizard (never sign out), and the setup calls must read the server's replies.
 */
class AccountSetupClientTest {
    private var socket: ServerSocket? = null
    private val paths = mutableListOf<String>()

    @After
    fun stop() {
        socket?.close()
        AccountSetupSignal.handled()
    }

    private fun serve(status: Int, body: String): ManagedClient {
        val s = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        socket = s
        thread(isDaemon = true) {
            while (!s.isClosed) {
                val c = try { s.accept() } catch (_: Exception) { return@thread }
                c.use {
                    val reader = it.getInputStream().bufferedReader()
                    var length = 0
                    var first = true
                    while (true) {
                        val line = reader.readLine() ?: break
                        if (first) { synchronized(paths) { paths += line.split(' ')[1] }; first = false }
                        if (line.isEmpty()) break
                        if (line.lowercase().startsWith("content-length:")) length = line.substringAfter(':').trim().toInt()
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
        return ManagedClient(baseURL = "http://127.0.0.1:${s.localPort}", token = "tok")
    }

    private val setupBody =
        """{"error":"Finish setting up your account first.","code":"setup_required","setup":{"password":false,"two_factor":true,"method":"proidentity"}}"""

    @Test
    fun setupRequiredOpensTheWizardInsteadOfSigningOut() {
        AccountSetupSignal.handled()
        val client = serve(403, setupBody)
        val e = runCatching { client.listServers() }.exceptionOrNull()
        assertTrue("$e", e is SetupRequiredException)
        val needs = (e as SetupRequiredException).needs
        assertEquals(SetupNeeds(password = false, twoFactor = true, method = SetupNeeds.METHOD_PROIDENTITY), needs)
        assertEquals(listOf(needs), AccountSetupSignal.events.replayCache)
    }

    @Test
    fun onlyOurServersRefusalCounts() {
        assertNull(setupRequiredFrom(403, """{"error":"server access denied"}"""))
        assertNull(setupRequiredFrom(403, "<html>Forbidden</html>"))
        assertNull(setupRequiredFrom(401, setupBody))
        assertEquals(SetupNeeds(false, true, "proidentity"), setupRequiredFrom(403, setupBody))
        // No details: still setup, and the wizard asks the server what's left.
        assertTrue(setupRequiredFrom(403, """{"code":"setup_required"}""")!!.pending)
    }

    @Test
    fun signInReplyCarriesTheSetup() {
        val client = serve(200, """{"token":"t","user_id":"u","username":"ann","setup_required":true,"setup":{"password":true,"two_factor":true,"method":"totp"}}""")
        val resp = client.login("ann", "temp-pass")
        assertEquals("t", resp.token)
        assertEquals(SetupNeeds(password = true, twoFactor = true, method = "totp"), resp.setup)
    }

    @Test
    fun signInWithoutSetupHasNone() {
        val client = serve(200, """{"token":"t","user_id":"u","username":"ann"}""")
        assertNull(client.login("ann", "pass").setup)
    }

    @Test
    fun setupCallsReturnTheNewToken() {
        val client = serve(200, """{"ok":true,"token":"new-token"}""")
        assertEquals("new-token", client.changePassword("temp-pass", "my-own-pass"))
        assertEquals("new-token", client.totpConfirm("123456"))
        assertEquals("new-token", client.proIdentityConfirm("123456"))
        assertEquals(
            listOf("/api/v1/auth/change-password", "/api/v1/auth/totp/confirm", "/api/v1/auth/proidentity/confirm"),
            synchronized(paths) { paths.toList() },
        )
    }

    @Test
    fun setupStatusIsRead() {
        val client = serve(200, """{"required":true,"password":true,"two_factor":true,"method":"proidentity","email":"a@b.c"}""")
        val st = client.getSetupStatus()
        assertTrue(st.required)
        assertEquals(SetupNeeds(true, true, "proidentity"), st.needs)
        assertEquals("a@b.c", st.email)
    }

    @Test
    fun enrollmentIsRead() {
        val png = byteArrayOf(0x89.toByte(), 'P'.code.toByte(), 'N'.code.toByte(), 'G'.code.toByte(), 13, 10, 26, 10, 0, 0)
        val url = "data:image/png;base64," + Base64.getEncoder().encodeToString(png)
        val client = serve(200, """{"email":"a@b.c","account_created":true,"otpauth_url":"otpauth://totp/x?secret=ABC","qr_data_url":"$url"}""")
        val en = client.proIdentityEnroll()
        assertEquals("a@b.c", en.email)
        assertTrue(en.accountCreated)
        assertEquals("otpauth://totp/x?secret=ABC", en.otpauthUrl)
        assertArrayEquals(png, en.qrPng)
    }

    @Test
    fun proIdentityFailureShowsTheServersMessage() {
        val client = serve(502, """{"error":"ProIdentity can't be reached right now."}""")
        val e = runCatching { client.proIdentityEnroll() }.exceptionOrNull()
        assertTrue("$e", e is ApiException)
        assertEquals("ProIdentity can't be reached right now.", e!!.message)
    }

    @Test
    fun otherCallsStillTreatA502AsAnOutage() {
        val client = serve(502, """{"error":"bad gateway"}""")
        assertTrue(runCatching { client.listServers() }.exceptionOrNull() is ServerUnavailableException)
    }

    @Test
    fun conflictIsShownAsIs() {
        val client = serve(409, """{"error":"Your account has no email address, which ProIdentity needs. Ask your administrator to add one."}""")
        val e = runCatching { client.proIdentityEnroll() }.exceptionOrNull()
        assertTrue(e is ApiException)
        assertEquals("Your account has no email address, which ProIdentity needs. Ask your administrator to add one.", e!!.message)
    }

    @Test
    fun onlyPngDataUrlsAreDecoded() {
        assertNull(decodePngDataUrl(""))
        assertNull(decodePngDataUrl("https://example.com/qr.png"))
        assertNull(decodePngDataUrl("data:image/png;base64,!!!"))
        assertNull(decodePngDataUrl("data:image/png;base64," + Base64.getEncoder().encodeToString("not a png".toByteArray())))
        assertFalse(SetupNeeds(password = false, twoFactor = false).pending)
    }
}
