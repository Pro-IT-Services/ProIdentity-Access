package com.proitservices.proidentity.access.ui

import com.proitservices.proidentity.access.ui.design.DashboardIcon
import com.proitservices.proidentity.access.ui.design.imageBytesFromDataUrl
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class DashboardIconTest {

    /** The built-in set from the server's dashboards-api.md. */
    private val builtIn = """globe link mail calendar file-text folder database server monitor terminal shield lock key users
        user bar-chart book help-circle settings cloud phone message-square video printer wifi home building
        briefcase clipboard credit-card shopping-cart wrench code git-branch hard-drive camera map bell star
        headphones""".split(Regex("\\s+"))

    @Test
    fun everyBuiltInNameHasItsOwnIcon() {
        assertEquals(40, builtIn.size)
        assertEquals(builtIn.toSet(), DashboardIcon.entries.map { it.key }.toSet())
        for (name in builtIn) {
            assertEquals(name, DashboardIcon.forItem(name, "link").key)
            assertEquals(name, DashboardIcon.forItem(name, "launch").key)
        }
        assertEquals(DashboardIcon.BAR_CHART, DashboardIcon.forItem(" Bar-Chart ", "link"))
    }

    @Test
    fun unknownOrMissingFallsBackPerKind() {
        assertEquals(DashboardIcon.LINK, DashboardIcon.forItem("rocket", "link"))
        assertEquals(DashboardIcon.MONITOR, DashboardIcon.forItem("rocket", "launch"))
        assertEquals(DashboardIcon.LINK, DashboardIcon.forItem("", "link"))
        assertEquals(DashboardIcon.LINK, DashboardIcon.forItem(null, "link"))
        assertEquals(DashboardIcon.MONITOR, DashboardIcon.forItem(null, "launch"))
    }

    @Test
    fun dataUrlDecoding() {
        assertArrayEquals(byteArrayOf(1, 2, 3), imageBytesFromDataUrl("data:image/png;base64,AQID"))
        assertArrayEquals(byteArrayOf(1, 2, 3), imageBytesFromDataUrl("data:image/jpeg;base64,AQID"))
        assertNull(imageBytesFromDataUrl("data:image/svg+xml;base64,AQID"))
        assertNull(imageBytesFromDataUrl("https://example.com/a.png"))
        assertNull(imageBytesFromDataUrl("data:image/png;base64,***"))
    }
}
