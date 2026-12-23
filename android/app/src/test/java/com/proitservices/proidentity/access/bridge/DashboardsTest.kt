package com.proitservices.proidentity.access.bridge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DashboardsTest {

    private val sample = """
        {
          "dashboards": [
            {
              "id": "d1", "name": "Company", "description": "Everyday tools",
              "items": [
                {"id": "h1", "kind": "heading", "title": "Daily"},
                {"id": "i1", "kind": "link", "title": "Intranet", "url": "https://intranet.example.com",
                 "icon": "globe", "image_id": "img1", "color": "blue", "needs_vpn": true, "server_ids": ["s1", "s2"]},
                {"id": "t1", "kind": "text", "description": "Ask IT for help."},
                {"id": "l1", "kind": "launch", "title": "Files", "url": "\\\\files\\public"},
                {"id": "x1", "kind": "widget", "title": "From a newer server"}
              ],
              "sections": [
                {"type": "resource", "id": "r1", "name": "ERP", "items": [{"id": "i2", "kind": "link", "title": "ERP", "url": "https://erp"}]},
                {"type": "bundle", "id": "b2", "name": "zeta", "items": []},
                {"type": "bundle", "id": "b1", "name": "Finance", "items": [{"id": "i3", "kind": "link", "title": "Books", "url": "https://books"}]},
                {"type": "group", "id": "g1", "name": "Unknown", "items": []}
              ]
            },
            {"id": "d2", "name": "Empty"},
            {"name": "No id"}
          ],
          "images": {"img1": "data:image/png;base64,AAAA"},
          "servers": {"s1": "Office VPN"},
          "version": "3f2a9c0d1b2e4f56"
        }
    """.trimIndent()

    @Test
    fun parsesTheContract() {
        val r = parseDashboards(sample)
        assertEquals("3f2a9c0d1b2e4f56", r.version)
        assertEquals(listOf("d1", "d2"), r.dashboards.map { it.id })
        assertEquals("Office VPN", r.servers["s1"])
        assertEquals("data:image/png;base64,AAAA", r.images["img1"])

        val d = r.dashboards[0]
        assertEquals("Everyday tools", d.description)
        // Unknown kinds are dropped, the rest keep their order.
        assertEquals(listOf("heading", "link", "text", "launch"), d.items.map { it.kind })
        val link = d.items[1]
        assertEquals("https://intranet.example.com", link.url)
        assertEquals("globe", link.icon)
        assertEquals("img1", link.imageId)
        assertEquals("blue", link.color)
        assertTrue(link.needsVpn)
        assertEquals(listOf("s1", "s2"), link.serverIds)
        assertEquals("""\\files\public""", d.items[3].url)
    }

    @Test
    fun sectionsBundlesFirstThenAlphabetical() {
        val d = parseDashboards(sample).dashboards[0]
        assertEquals(listOf("Finance", "zeta", "ERP"), d.sections.map { it.name })
        assertFalse(d.isEmpty)
    }

    @Test
    fun missingFieldsDefault() {
        val d = parseDashboards(sample).dashboards[1]
        assertTrue(d.items.isEmpty())
        assertTrue(d.sections.isEmpty())
        assertTrue(d.isEmpty)
        val t = parseDashboards(sample).dashboards[0].items[2]
        assertEquals("", t.title)
        assertFalse(t.needsVpn)
        assertTrue(t.serverIds.isEmpty())
    }

    @Test
    fun emptyReplyMeansNoDashboard() {
        val r = parseDashboards("""{"dashboards":[],"images":{},"servers":{},"version":"x"}""")
        assertTrue(r.dashboards.isEmpty())
        assertTrue(parseDashboards("{}").dashboards.isEmpty())
    }

    @Test
    fun openableSchemes() {
        assertTrue(isOpenableUrl("https://intranet.example.com/path?q=1"))
        assertTrue(isOpenableUrl("http://10.0.0.5:8080/"))
        assertTrue(isOpenableUrl("HTTPS://Example.com"))
        assertTrue(isOpenableUrl("mailto:it@example.com"))
        assertTrue(isOpenableUrl("tel:+421 900 123 456"))
        assertTrue(isOpenableUrl("  https://example.com  "))

        assertFalse(isOpenableUrl(""))
        assertFalse(isOpenableUrl("javascript:alert(1)"))
        assertFalse(isOpenableUrl("JavaScript:alert(1)"))
        assertFalse(isOpenableUrl("data:text/html,<b>x</b>"))
        assertFalse(isOpenableUrl("vbscript:x"))
        assertFalse(isOpenableUrl("file:///sdcard/x"))
        assertFalse(isOpenableUrl("intent://scan/#Intent;scheme=zxing;end"))
        assertFalse(isOpenableUrl("content://com.example/x"))
        assertFalse(isOpenableUrl("rdp://host"))
        assertFalse(isOpenableUrl("""\\files\public"""))
        assertFalse(isOpenableUrl("C:\\Windows\\notepad.exe"))
        assertFalse(isOpenableUrl("example.com"))
        assertFalse(isOpenableUrl("https://"))
        assertFalse(isOpenableUrl("https:///path"))
        assertFalse(isOpenableUrl("https://user:pw@example.com"))
        assertFalse(isOpenableUrl("https://exa\nmple.com"))
        assertFalse(isOpenableUrl("mailto:"))
    }

    @Test
    fun cacheKeyHidesAccountAndSeparatesAccounts() {
        val a = DashboardCache.accountKey(DashboardCache.account("https://vpn.example.com/", "Alice"))
        val b = DashboardCache.accountKey(DashboardCache.account("https://vpn.example.com", "alice"))
        val c = DashboardCache.accountKey(DashboardCache.account("https://vpn.example.com", "bob"))
        assertEquals(a, b)
        assertNotEquals(a, c)
        assertFalse(a.contains("alice"))
        assertEquals(32, a.length)
    }
}
