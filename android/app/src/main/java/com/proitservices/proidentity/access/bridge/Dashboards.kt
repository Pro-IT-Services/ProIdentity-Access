package com.proitservices.proidentity.access.bridge

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.URI
import java.security.MessageDigest

// GET /api/v1/dashboards (server docs/dashboards-api.md).

data class DashboardItem(
    val id: String,
    /** "link", "launch", "heading" or "text". Unknown kinds are dropped when parsing. */
    val kind: String,
    val title: String,
    val description: String = "",
    val url: String = "",
    val icon: String = "",
    val imageId: String = "",
    val color: String = "",
    val needsVpn: Boolean = false,
    val serverIds: List<String> = emptyList(),
) {
    val isTile: Boolean get() = kind == KIND_LINK || kind == KIND_LAUNCH

    companion object {
        const val KIND_LINK = "link"
        const val KIND_LAUNCH = "launch"
        const val KIND_HEADING = "heading"
        const val KIND_TEXT = "text"
        val KINDS = setOf(KIND_LINK, KIND_LAUNCH, KIND_HEADING, KIND_TEXT)
    }
}

data class DashboardSection(val type: String, val id: String, val name: String, val items: List<DashboardItem>)

data class Dashboard(
    val id: String,
    val name: String,
    val description: String,
    val items: List<DashboardItem>,
    val sections: List<DashboardSection>,
) {
    val isEmpty: Boolean get() = items.isEmpty() && sections.all { it.items.isEmpty() }
}

data class DashboardsReply(
    val dashboards: List<Dashboard>,
    /** Image id to data URL. */
    val images: Map<String, String>,
    /** Server id to display name. */
    val servers: Map<String, String>,
    val version: String,
) {
    companion object {
        val EMPTY = DashboardsReply(emptyList(), emptyMap(), emptyMap(), "")
    }
}

/**
 * Reads a dashboards reply. Lenient: a malformed entry is skipped rather than
 * failing the whole reply, so a newer server's additions don't hide everything.
 */
fun parseDashboards(json: String): DashboardsReply {
    val root = JSONObject(json)
    val dashboards = root.optJSONArray("dashboards").objects().mapNotNull { d ->
        val id = d.optString("id", "")
        if (id.isEmpty()) return@mapNotNull null
        val sections = d.optJSONArray("sections").objects().mapNotNull { s ->
            val type = s.optString("type", "")
            if (type != "bundle" && type != "resource") return@mapNotNull null
            DashboardSection(type, s.optString("id", ""), s.optString("name", ""), parseItems(s.optJSONArray("items")))
        }
        // Bundles first, then resources, each alphabetical (the server sends them so; keep it so).
        val ordered = sections.sortedWith(compareBy<DashboardSection>({ if (it.type == "bundle") 0 else 1 }, { it.name.lowercase() }))
        Dashboard(
            id = id,
            name = d.optString("name", ""),
            description = d.optString("description", ""),
            items = parseItems(d.optJSONArray("items")),
            sections = ordered,
        )
    }
    return DashboardsReply(
        dashboards = dashboards,
        images = root.optJSONObject("images").stringMap(),
        servers = root.optJSONObject("servers").stringMap(),
        version = root.optString("version", ""),
    )
}

private fun parseItems(arr: JSONArray?): List<DashboardItem> = arr.objects().mapNotNull { o ->
    val kind = o.optString("kind", "")
    if (kind !in DashboardItem.KINDS) return@mapNotNull null
    val ids = o.optJSONArray("server_ids")
    DashboardItem(
        id = o.optString("id", ""),
        kind = kind,
        title = o.optString("title", ""),
        description = o.optString("description", ""),
        url = o.optString("url", ""),
        icon = o.optString("icon", ""),
        imageId = o.optString("image_id", ""),
        color = o.optString("color", ""),
        needsVpn = o.optBoolean("needs_vpn", false),
        serverIds = if (ids == null) emptyList() else (0 until ids.length()).mapNotNull { i -> ids.optString(i, "").takeIf { it.isNotEmpty() } },
    )
}

private fun JSONArray?.objects(): List<JSONObject> =
    if (this == null) emptyList() else (0 until length()).mapNotNull { optJSONObject(it) }

private fun JSONObject?.stringMap(): Map<String, String> {
    if (this == null) return emptyMap()
    val out = LinkedHashMap<String, String>()
    val keys = keys()
    while (keys.hasNext()) {
        val k = keys.next()
        val v = optString(k, "")
        if (v.isNotEmpty()) out[k] = v
    }
    return out
}

private val OPENABLE_SCHEMES = setOf("http", "https", "mailto", "tel")

/**
 * Whether a link tile's URL may be handed to another app. The server already
 * restricts what admins can enter; this is the app's own check, so a bad or
 * tampered reply can't open anything but a web page, a mail draft or the dialer.
 */
fun isOpenableUrl(url: String): Boolean {
    val value = url.trim()
    if (value.isEmpty() || value.any { it.isISOControl() }) return false
    val colon = value.indexOf(':')
    if (colon <= 0) return false
    val scheme = value.substring(0, colon).lowercase()
    if (scheme !in OPENABLE_SCHEMES) return false
    return when (scheme) {
        "http", "https" -> {
            val uri = try { URI(value) } catch (_: Exception) { return false }
            !uri.host.isNullOrEmpty() && uri.userInfo == null
        }
        else -> value.length > colon + 1
    }
}

/**
 * The last dashboards reply per account, kept in app-private storage so the
 * dashboard still shows offline. Deleted on sign-out.
 */
class DashboardCache(context: Context) {
    private val dir = File(context.filesDir, "dashboards")

    private fun fileFor(account: String) = File(dir, "${accountKey(account)}.json")

    fun read(account: String): String? = try {
        fileFor(account).takeIf { it.isFile }?.readText(Charsets.UTF_8)
    } catch (_: Exception) { null }

    fun write(account: String, json: String) {
        try {
            dir.mkdirs()
            val target = fileFor(account)
            val tmp = File(dir, target.name + ".tmp")
            tmp.writeText(json, Charsets.UTF_8)
            if (!tmp.renameTo(target)) { target.delete(); tmp.renameTo(target) }
        } catch (_: Exception) {}
    }

    fun delete(account: String) { fileFor(account).delete() }

    /** Every account's copy. */
    fun clear() { dir.deleteRecursively() }

    companion object {
        /** File name for an account: a hash, so server and user names don't end up in file names. */
        fun accountKey(account: String): String =
            MessageDigest.getInstance("SHA-256").digest(account.toByteArray(Charsets.UTF_8))
                .take(16).joinToString("") { "%02x".format(it) }

        fun account(serverURL: String, username: String): String =
            "${serverURL.trim().trimEnd('/').lowercase()}\n${username.trim().lowercase()}"
    }
}
