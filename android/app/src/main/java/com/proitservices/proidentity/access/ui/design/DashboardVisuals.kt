package com.proitservices.proidentity.access.ui.design

import android.graphics.BitmapFactory
import android.util.LruCache
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.Assignment
import androidx.compose.material.icons.automirrored.outlined.Chat
import androidx.compose.material.icons.automirrored.outlined.HelpOutline
import androidx.compose.material.icons.automirrored.outlined.MenuBook
import androidx.compose.material.icons.outlined.AccountTree
import androidx.compose.material.icons.outlined.BarChart
import androidx.compose.material.icons.outlined.Build
import androidx.compose.material.icons.outlined.Business
import androidx.compose.material.icons.outlined.CalendarToday
import androidx.compose.material.icons.outlined.Cloud
import androidx.compose.material.icons.outlined.Code
import androidx.compose.material.icons.outlined.CreditCard
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.DesktopWindows
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Folder
import androidx.compose.material.icons.outlined.Group
import androidx.compose.material.icons.outlined.Headphones
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Link
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Mail
import androidx.compose.material.icons.outlined.Map
import androidx.compose.material.icons.outlined.Notifications
import androidx.compose.material.icons.outlined.Person
import androidx.compose.material.icons.outlined.Phone
import androidx.compose.material.icons.outlined.PhotoCamera
import androidx.compose.material.icons.outlined.Print
import androidx.compose.material.icons.outlined.Public
import androidx.compose.material.icons.outlined.Save
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.ShoppingCart
import androidx.compose.material.icons.outlined.StarOutline
import androidx.compose.material.icons.outlined.Storage
import androidx.compose.material.icons.outlined.Terminal
import androidx.compose.material.icons.outlined.Videocam
import androidx.compose.material.icons.outlined.Wifi
import androidx.compose.material.icons.outlined.Work
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.vector.ImageVector
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * The built-in dashboard icons. [key] is the server's (lucide) name; each maps
 * to the closest Material icon in [vector].
 */
enum class DashboardIcon(val key: String) {
    GLOBE("globe"), LINK("link"), MAIL("mail"), CALENDAR("calendar"), FILE_TEXT("file-text"),
    FOLDER("folder"), DATABASE("database"), SERVER("server"), MONITOR("monitor"), TERMINAL("terminal"),
    SHIELD("shield"), LOCK("lock"), KEY("key"), USERS("users"), USER("user"),
    BAR_CHART("bar-chart"), BOOK("book"), HELP_CIRCLE("help-circle"), SETTINGS("settings"), CLOUD("cloud"),
    PHONE("phone"), MESSAGE_SQUARE("message-square"), VIDEO("video"), PRINTER("printer"), WIFI("wifi"),
    HOME("home"), BUILDING("building"), BRIEFCASE("briefcase"), CLIPBOARD("clipboard"), CREDIT_CARD("credit-card"),
    SHOPPING_CART("shopping-cart"), WRENCH("wrench"), CODE("code"), GIT_BRANCH("git-branch"), HARD_DRIVE("hard-drive"),
    CAMERA("camera"), MAP("map"), BELL("bell"), STAR("star"), HEADPHONES("headphones");

    companion object {
        private val byKey = entries.associateBy { it.key }

        /**
         * The icon for a tile: its own when known, else the default for its kind
         * (newer servers may add icons this app doesn't know yet).
         */
        fun forItem(name: String?, kind: String): DashboardIcon =
            name?.trim()?.lowercase()?.let { byKey[it] } ?: defaultFor(kind)

        fun defaultFor(kind: String): DashboardIcon = if (kind == "launch") MONITOR else LINK
    }
}

/** Exhaustive on purpose: a new entry doesn't compile until it has an icon. */
val DashboardIcon.vector: ImageVector
    get() = when (this) {
        DashboardIcon.GLOBE -> Icons.Outlined.Public
        DashboardIcon.LINK -> Icons.Outlined.Link
        DashboardIcon.MAIL -> Icons.Outlined.Mail
        DashboardIcon.CALENDAR -> Icons.Outlined.CalendarToday
        DashboardIcon.FILE_TEXT -> Icons.Outlined.Description
        DashboardIcon.FOLDER -> Icons.Outlined.Folder
        DashboardIcon.DATABASE -> Icons.Outlined.Storage
        DashboardIcon.SERVER -> Icons.Outlined.Dns
        DashboardIcon.MONITOR -> Icons.Outlined.DesktopWindows
        DashboardIcon.TERMINAL -> Icons.Outlined.Terminal
        DashboardIcon.SHIELD -> Icons.Outlined.Shield
        DashboardIcon.LOCK -> Icons.Outlined.Lock
        DashboardIcon.KEY -> Icons.Outlined.Key
        DashboardIcon.USERS -> Icons.Outlined.Group
        DashboardIcon.USER -> Icons.Outlined.Person
        DashboardIcon.BAR_CHART -> Icons.Outlined.BarChart
        DashboardIcon.BOOK -> Icons.AutoMirrored.Outlined.MenuBook
        DashboardIcon.HELP_CIRCLE -> Icons.AutoMirrored.Outlined.HelpOutline
        DashboardIcon.SETTINGS -> Icons.Outlined.Settings
        DashboardIcon.CLOUD -> Icons.Outlined.Cloud
        DashboardIcon.PHONE -> Icons.Outlined.Phone
        DashboardIcon.MESSAGE_SQUARE -> Icons.AutoMirrored.Outlined.Chat
        DashboardIcon.VIDEO -> Icons.Outlined.Videocam
        DashboardIcon.PRINTER -> Icons.Outlined.Print
        DashboardIcon.WIFI -> Icons.Outlined.Wifi
        DashboardIcon.HOME -> Icons.Outlined.Home
        DashboardIcon.BUILDING -> Icons.Outlined.Business
        DashboardIcon.BRIEFCASE -> Icons.Outlined.Work
        DashboardIcon.CLIPBOARD -> Icons.AutoMirrored.Outlined.Assignment
        DashboardIcon.CREDIT_CARD -> Icons.Outlined.CreditCard
        DashboardIcon.SHOPPING_CART -> Icons.Outlined.ShoppingCart
        DashboardIcon.WRENCH -> Icons.Outlined.Build
        DashboardIcon.CODE -> Icons.Outlined.Code
        DashboardIcon.GIT_BRANCH -> Icons.Outlined.AccountTree
        DashboardIcon.HARD_DRIVE -> Icons.Outlined.Save
        DashboardIcon.CAMERA -> Icons.Outlined.PhotoCamera
        DashboardIcon.MAP -> Icons.Outlined.Map
        DashboardIcon.BELL -> Icons.Outlined.Notifications
        DashboardIcon.STAR -> Icons.Outlined.StarOutline
        DashboardIcon.HEADPHONES -> Icons.Outlined.Headphones
    }

/** Icon color and the square behind it. */
data class TileColors(val content: Color, val container: Color)

/**
 * The tile colors for the server's color names. Light uses deep shades on pale
 * containers, dark lighter shades on dim ones, both readable. Empty or unknown:
 * the app's accent.
 */
@Composable
fun dashboardTileColors(name: String): TileColors {
    val scheme = MaterialTheme.colorScheme
    val dark = scheme.background.luminance() < 0.5f
    val pair = TILE_PALETTE[name.trim().lowercase()]
        ?: return TileColors(scheme.primary, scheme.primaryContainer.copy(alpha = if (dark) 0.6f else 1f))
    return if (dark) TileColors(Color(pair.dark), Color(pair.dark).copy(alpha = 0.16f))
           else TileColors(Color(pair.light), Color(pair.light).copy(alpha = 0.10f))
}

private data class Shade(val light: Long, val dark: Long)

// Tailwind 700 (light) and 400 (dark), matching the desktop client's palette.
private val TILE_PALETTE = mapOf(
    "blue" to Shade(0xFF1D4ED8, 0xFF60A5FA),
    "green" to Shade(0xFF15803D, 0xFF4ADE80),
    "amber" to Shade(0xFFB45309, 0xFFFBBF24),
    "red" to Shade(0xFFB91C1C, 0xFFF87171),
    "violet" to Shade(0xFF6D28D9, 0xFFA78BFA),
    "slate" to Shade(0xFF334155, 0xFF94A3B8),
    "teal" to Shade(0xFF0F766E, 0xFF2DD4BF),
    "pink" to Shade(0xFFBE185D, 0xFFF472B6),
)

/**
 * Tile pictures from the reply's data URLs, decoded off the main thread and
 * kept in memory (keyed by image id and content, so a changed picture reloads).
 */
object DashboardImages {
    private const val MAX_SIDE = 512
    private val cache = LruCache<String, ImageBitmap>(64)

    private fun key(id: String, dataUrl: String) = "$id:${dataUrl.length}:${dataUrl.hashCode()}"

    fun cached(id: String, dataUrl: String): ImageBitmap? = cache.get(key(id, dataUrl))

    suspend fun load(id: String, dataUrl: String): ImageBitmap? {
        val k = key(id, dataUrl)
        cache.get(k)?.let { return it }
        val image = withContext(Dispatchers.Default) { decode(dataUrl) } ?: return null
        cache.put(k, image)
        return image
    }

    fun clear() = cache.evictAll()

    private fun decode(dataUrl: String): ImageBitmap? {
        val bytes = imageBytesFromDataUrl(dataUrl) ?: return null
        return try {
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
            if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
            var sample = 1
            while (maxOf(bounds.outWidth, bounds.outHeight) / (sample * 2) >= MAX_SIDE) sample *= 2
            val opts = BitmapFactory.Options().apply { inSampleSize = sample }
            BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts)?.asImageBitmap()
        } catch (_: Exception) { null } catch (_: OutOfMemoryError) { null }
    }
}

/** The bytes of a base64 PNG or JPEG data URL; null for anything else. */
fun imageBytesFromDataUrl(dataUrl: String): ByteArray? {
    val comma = dataUrl.indexOf(',')
    if (comma < 0) return null
    val header = dataUrl.substring(0, comma).lowercase()
    if (header !in setOf("data:image/png;base64", "data:image/jpeg;base64", "data:image/jpg;base64")) return null
    return try {
        java.util.Base64.getMimeDecoder().decode(dataUrl.substring(comma + 1)).takeIf { it.isNotEmpty() }
    } catch (_: IllegalArgumentException) { null }
}
