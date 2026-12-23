package com.proitservices.proidentity.access.ui

import com.google.zxing.BinaryBitmap
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.proitservices.proidentity.access.R
import com.proitservices.proidentity.access.ui.design.qrModules
import com.proitservices.proidentity.access.ui.viewmodel.newPasswordProblem
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class AccountSetupLogicTest {

    @Test
    fun newPasswordRules() {
        assertEquals(R.string.account_setup_error_password_short, newPasswordProblem("temp-pass", "short", "short"))
        assertEquals(R.string.account_setup_error_password_mismatch, newPasswordProblem("temp-pass", "long-enough", "long-enougH"))
        assertEquals(R.string.account_setup_error_password_same, newPasswordProblem("temp-pass1", "temp-pass1", "temp-pass1"))
        assertNull(newPasswordProblem("temp-pass", "my-own-pass", "my-own-pass"))
        assertNull(newPasswordProblem("", "my-own-pass", "my-own-pass"))
    }

    /** The QR code drawn for an authenticator decodes back to the same link. */
    @Test
    fun qrCodeRoundTrips() {
        val uri = "otpauth://totp/ProIdentity%20Access:ann?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=ProIdentity%20Access"
        val modules = qrModules(uri)
        val scale = 4
        val quiet = 4
        val n = modules.size
        val side = (n + 2 * quiet) * scale
        val pixels = IntArray(side * side) { 0xFFFFFFFF.toInt() }
        for (y in 0 until n) for (x in 0 until n) if (modules[y][x]) {
            for (dy in 0 until scale) for (dx in 0 until scale) {
                pixels[((y + quiet) * scale + dy) * side + (x + quiet) * scale + dx] = 0xFF000000.toInt()
            }
        }
        val bitmap = BinaryBitmap(HybridBinarizer(RGBLuminanceSource(side, side, pixels)))
        assertEquals(uri, QRCodeReader().decode(bitmap).text)
    }
}
