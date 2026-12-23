package com.proitservices.proidentity.access.bridge

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class LocalNetworkTest {

    private fun ip(s: String): InetAddress = parseIpLiteral(s)!!

    // ── Parsing ──

    @Test
    fun parsesReply() {
        val rules = parseLocalNetwork(
            """
            {"servers": [
              {"server_id": "a", "public_ip": true, "subnets": ["192.168.100.0/24", ""], "probe": "192.168.100.1:443"},
              {"server_id": "b", "public_ip": null, "subnets": [], "probe": ""},
              {"server_id": "c", "public_ip": false},
              {"server_id": "d", "probe": null},
              {"public_ip": true},
              "junk"
            ]}
            """.trimIndent()
        )
        assertEquals(listOf("a", "b", "c", "d"), rules.map { it.serverId })
        assertEquals(LocalNetworkRule("a", true, listOf("192.168.100.0/24"), "192.168.100.1:443"), rules[0])
        assertEquals(LocalNetworkRule("b", null, emptyList(), ""), rules[1])
        assertEquals(false, rules[2].publicIp)
        assertNull(rules[3].publicIp)
        assertEquals("", rules[3].probe)
    }

    @Test
    fun emptyOrMissingServersIsNone() {
        assertTrue(parseLocalNetwork("""{"servers": []}""").isEmpty())
        assertTrue(parseLocalNetwork("{}").isEmpty())
    }

    @Test
    fun ipLiterals() {
        assertEquals("10.0.0.1", ip("10.0.0.1").hostAddress)
        assertEquals(16, ip("fd00::1").address.size)
        assertEquals(16, ip("2001:db8:0:0:0:0:0:1").address.size)
        assertEquals(ip("::1"), ip("0:0:0:0:0:0:0:1"))
        assertEquals(16, ip("64:ff9b::192.0.2.33").address.size)
        for (bad in listOf("", "host.example.com", "localhost", "1.2.3", "1.2.3.4.5", "256.1.1.1", "01.2.3.4",
                           "1::2::3", "fd00:::1", "12345::1", "fe80::1%wlan0", "1:2:3:4:5:6:7:8:9", "g::1")) {
            assertNull(bad, parseIpLiteral(bad))
        }
    }

    @Test
    fun cidrs() {
        val c = parseCidr("192.168.100.0/24")!!
        assertTrue(ip("192.168.100.42") in c)
        assertFalse(ip("192.168.101.1") in c)
        assertFalse(ip("fd00::1") in c)
        assertTrue(ip("10.1.2.3") in parseCidr("10.0.0.0/8")!!)
        assertTrue(ip("172.16.5.1") in parseCidr("172.16.0.0/12")!!)
        assertFalse(ip("172.32.0.1") in parseCidr("172.16.0.0/12")!!)
        assertTrue(ip("1.2.3.4") in parseCidr("0.0.0.0/0")!!)
        assertTrue(ip("10.0.0.5") in parseCidr("10.0.0.5")!!)
        assertTrue(ip("fd00:1::5") in parseCidr("fd00:1::/64")!!)
        assertFalse(ip("fd00:2::5") in parseCidr("fd00:1::/64")!!)
        for (bad in listOf("10.0.0.0/33", "10.0.0.0/", "10.0.0.0/x", "office.lan/24", "fd00::/129")) {
            assertNull(bad, parseCidr(bad))
        }
    }

    @Test
    fun probes() {
        assertEquals(ProbeTarget(ip("192.168.100.1"), 443), parseProbe("192.168.100.1:443"))
        assertEquals(ProbeTarget(ip("192.168.100.1"), null), parseProbe("192.168.100.1"))
        assertEquals(ProbeTarget(ip("fd00::1"), 8443), parseProbe("[fd00::1]:8443"))
        assertEquals(ProbeTarget(ip("fd00::1"), null), parseProbe("fd00::1"))
        assertEquals(ProbeTarget(ip("fd00::1"), null), parseProbe("[fd00::1]"))
        for (bad in listOf("", "intranet:443", "intranet", "1.2.3.4:0", "1.2.3.4:65536", "1.2.3.4:", "[fd00::1]x",
                           "[1.2.3.4]:80", "[fd00::1:80", "1.2.3.4:80:90")) {
            assertNull(bad, parseProbe(bad))
        }
    }

    // ── Evaluation ──

    private val office = listOf(ip("192.168.100.23"))
    private val home = listOf(ip("192.168.1.5"))

    private fun local(rule: LocalNetworkRule, addresses: List<InetAddress> = office, answers: Boolean = true): Boolean =
        runBlocking { isLocal(rule, { addresses }, { answers }) }

    @Test
    fun everySetCheckMustPass() {
        val all = LocalNetworkRule("a", true, listOf("192.168.100.0/24"), "192.168.100.1:443")
        assertTrue(local(all))
        assertFalse(local(all.copy(publicIp = false)))
        assertFalse(local(all, addresses = home))
        assertFalse(local(all, answers = false))
    }

    @Test
    fun unsetChecksAreSkipped() {
        assertTrue(local(LocalNetworkRule("a", true)))
        assertTrue(local(LocalNetworkRule("a", null, listOf("10.0.0.0/8", "192.168.100.0/24"))))
        assertTrue(local(LocalNetworkRule("a", null, probe = "192.168.100.1")))
        assertFalse(local(LocalNetworkRule("a", null, probe = "192.168.100.1"), answers = false))
    }

    @Test
    fun noCheckSetIsNeverLocal() {
        assertFalse(local(LocalNetworkRule("a", null)))
    }

    @Test
    fun badValuesFailTheirCheck() {
        assertFalse(local(LocalNetworkRule("a", true, listOf("not-a-cidr"))))
        assertFalse(local(LocalNetworkRule("a", true, probe = "intranet.example.com:443")))
    }

    @Test
    fun probeRunsOnlyAfterTheOtherChecksPass() {
        var probed = 0
        val rule = LocalNetworkRule("a", false, listOf("192.168.100.0/24"), "192.168.100.1:443")
        runBlocking { isLocal(rule, { office }) { probed++; true } }
        runBlocking { isLocal(rule.copy(publicIp = true), { home }) { probed++; true } }
        assertEquals(0, probed)
    }

    @Test
    fun failedRequestReusesSubnetsAndProbeButFailsPublicIp() {
        val last = listOf(
            LocalNetworkRule("a", true, listOf("192.168.100.0/24")),
            LocalNetworkRule("b", null, listOf("192.168.100.0/24"), "192.168.100.1"),
        )
        val after = rulesAfterFailedRequest(last)
        assertEquals(LocalNetworkRule("a", false, listOf("192.168.100.0/24")), after[0])
        assertEquals(last[1], after[1])
        assertTrue(rulesAfterFailedRequest(null).isEmpty())
    }

    // ── The checker ──

    private class Fake {
        var reply: List<LocalNetworkRule>? = emptyList()
        var tunnel = false
        var addresses = listOf(InetAddress.getByAddress(byteArrayOf(192.toByte(), 168.toByte(), 100, 23)))
        var answers = true
        var fetches = 0
        var addressReads = 0
        var tunnelDuringProbe = false
        val checker = LocalNetworkChecker(
            fetch = { fetches++; reply },
            deviceAddresses = { addressReads++; addresses },
            probe = { if (tunnelDuringProbe) tunnel = true; answers },
            tunnelActive = { tunnel },
        )
        fun run() = runBlocking { checker.evaluate() }
    }

    @Test
    fun checkerCombinesServers() {
        val f = Fake()
        f.reply = listOf(
            LocalNetworkRule("a", true, listOf("192.168.100.0/24"), "192.168.100.1:443"),
            LocalNetworkRule("b", null, listOf("10.0.0.0/8")),
            LocalNetworkRule("c", false),
            LocalNetworkRule("d", null, probe = "192.168.100.1"),
        )
        assertEquals(setOf("a", "d"), f.run())
        assertEquals(1, f.addressReads) // read once per evaluation
    }

    @Test
    fun emptyReplyIsNothingLocal() {
        val f = Fake()
        assertEquals(emptySet<String>(), f.run())
        assertEquals(0, f.addressReads)
    }

    @Test
    fun failedRequestKeepsLastSubnetsButPublicIpFails() {
        val f = Fake()
        f.reply = listOf(
            LocalNetworkRule("a", true, listOf("192.168.100.0/24")),
            LocalNetworkRule("b", null, listOf("192.168.100.0/24")),
        )
        assertEquals(setOf("a", "b"), f.run())
        f.reply = null // offline
        assertEquals(setOf("b"), f.run())
        // The last good reply stays the base, not the downgraded one.
        assertEquals(true, f.checker.lastRules!!.first().publicIp)
    }

    @Test
    fun failedFirstRequestIsNothingLocal() {
        val f = Fake()
        f.reply = null
        assertEquals(emptySet<String>(), f.run())
    }

    @Test
    fun skippedWhileATunnelIsUp() {
        val f = Fake()
        f.reply = listOf(LocalNetworkRule("a", null, listOf("192.168.100.0/24")))
        f.tunnel = true
        assertNull(f.run())
        assertEquals(0, f.fetches) // nothing asked while connected
    }

    @Test
    fun discardedWhenATunnelComesUpDuringTheCheck() {
        val f = Fake()
        f.reply = listOf(LocalNetworkRule("a", null, probe = "192.168.100.1:443"))
        f.tunnelDuringProbe = true
        assertNull(f.run())
    }

    @Test
    fun forgetDropsTheLastReply() {
        val f = Fake()
        f.reply = listOf(LocalNetworkRule("a", null, listOf("192.168.100.0/24")))
        f.run()
        f.checker.forget()
        f.reply = null
        assertEquals(emptySet<String>(), f.run())
    }
}
