package com.proitservices.proidentity.access.bridge

import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import org.json.JSONObject
import java.net.InetAddress

// "Disable VPN on local network": GET /api/v1/local-network (server docs/local-network-api.md).
// Pure logic here so it can be unit tested; the Android parts are in LocalNetworkSystem.kt.

/**
 * One server's local-network checks. A check that isn't set is skipped:
 * [publicIp] null, [subnets] empty, [probe] blank.
 */
data class LocalNetworkRule(
    val serverId: String,
    /** Decided by the server per request: null = not set, else whether the request came from the office. */
    val publicIp: Boolean?,
    val subnets: List<String> = emptyList(),
    /** `ip` (ping) or `ip:port` / `[v6]:port` (TCP). Never a host name. */
    val probe: String = "",
)

/** What a probe reaches: [port] null means ping. */
data class ProbeTarget(val address: InetAddress, val port: Int?)

/** Reads the reply. Lenient: an entry without a server id is skipped. */
fun parseLocalNetwork(json: String): List<LocalNetworkRule> {
    val root = JSONObject(json)
    val arr = root.optJSONArray("servers") ?: return emptyList()
    return (0 until arr.length()).mapNotNull { i ->
        val o = arr.optJSONObject(i) ?: return@mapNotNull null
        val id = o.optString("server_id", "")
        if (id.isEmpty()) return@mapNotNull null
        val publicIp = if (!o.has("public_ip") || o.isNull("public_ip")) null else o.optBoolean("public_ip", false)
        val subnets = o.optJSONArray("subnets")?.let { s ->
            (0 until s.length()).mapNotNull { j -> s.optString(j, "").trim().takeIf { it.isNotEmpty() } }
        } ?: emptyList()
        val probe = if (o.isNull("probe")) "" else o.optString("probe", "").trim()
        LocalNetworkRule(id, publicIp, subnets, probe)
    }
}

/**
 * The checks to evaluate when the request failed (offline, server down): the
 * last reply's subnets and probe, but a public-address check that was set
 * counts as failed. When in doubt, the app offers the VPN.
 */
fun rulesAfterFailedRequest(last: List<LocalNetworkRule>?): List<LocalNetworkRule> =
    last.orEmpty().map { it.copy(publicIp = if (it.publicIp != null) false else null) }

// ── IP literals and CIDRs (never resolved: no DNS lookup can happen here) ──

private fun parseIPv4(s: String): ByteArray? {
    val parts = s.split('.')
    if (parts.size != 4) return null
    val out = ByteArray(4)
    for ((i, p) in parts.withIndex()) {
        if (p.isEmpty() || p.length > 3 || !p.all { it in '0'..'9' }) return null
        if (p.length > 1 && p[0] == '0') return null // no octal-looking forms
        val v = p.toInt()
        if (v > 255) return null
        out[i] = v.toByte()
    }
    return out
}

private fun parseIPv6(s: String): ByteArray? {
    if (s.isEmpty() || s.contains('%')) return null
    val dbl = s.indexOf("::")
    if (dbl >= 0 && s.indexOf("::", dbl + 1) >= 0) return null
    fun words(part: String, allowV4: Boolean): List<Int>? {
        if (part.isEmpty()) return emptyList()
        val groups = part.split(':')
        val out = ArrayList<Int>()
        for ((i, g) in groups.withIndex()) {
            if (allowV4 && i == groups.lastIndex && g.contains('.')) {
                val b = parseIPv4(g) ?: return null
                out += ((b[0].toInt() and 0xFF) shl 8) or (b[1].toInt() and 0xFF)
                out += ((b[2].toInt() and 0xFF) shl 8) or (b[3].toInt() and 0xFF)
            } else {
                if (g.isEmpty() || g.length > 4 || !g.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return null
                out += g.toInt(16)
            }
        }
        return out
    }
    val head = words(if (dbl >= 0) s.substring(0, dbl) else s, allowV4 = dbl < 0) ?: return null
    val tail = if (dbl >= 0) words(s.substring(dbl + 2), allowV4 = true) ?: return null else emptyList()
    val total = head.size + tail.size
    if (dbl < 0 && total != 8) return null
    if (dbl >= 0 && total > 7) return null
    val all = head + List(8 - total) { 0 } + tail
    val out = ByteArray(16)
    for ((i, w) in all.withIndex()) {
        out[i * 2] = (w shr 8).toByte()
        out[i * 2 + 1] = w.toByte()
    }
    return out
}

/** An IPv4 or IPv6 literal, or null. Host names are refused, never looked up. */
fun parseIpLiteral(value: String): InetAddress? {
    val s = value.trim()
    val bytes = (if (s.contains(':')) parseIPv6(s) else parseIPv4(s)) ?: return null
    return InetAddress.getByAddress(bytes)
}

/** A network in CIDR notation; a bare address is that one host. */
class Cidr(private val network: ByteArray, val prefix: Int) {
    operator fun contains(address: InetAddress): Boolean {
        val a = address.address
        if (a.size != network.size) return false
        var bits = prefix
        for (i in a.indices) {
            if (bits <= 0) return true
            val mask = if (bits >= 8) 0xFF else (0xFF shl (8 - bits)) and 0xFF
            if ((a[i].toInt() and mask) != (network[i].toInt() and mask)) return false
            bits -= 8
        }
        return true
    }
}

fun parseCidr(value: String): Cidr? {
    val s = value.trim()
    val slash = s.indexOf('/')
    val addr = parseIpLiteral(if (slash >= 0) s.substring(0, slash) else s) ?: return null
    val max = addr.address.size * 8
    val prefix = if (slash >= 0) {
        val p = s.substring(slash + 1)
        if (p.isEmpty() || p.length > 3 || !p.all { it in '0'..'9' }) return null
        p.toInt().takeIf { it <= max } ?: return null
    } else max
    return Cidr(addr.address, prefix)
}

/** `ip`, `ip:port`, `v6`, `[v6]` or `[v6]:port`; null for anything else (host names included). */
fun parseProbe(value: String): ProbeTarget? {
    val s = value.trim()
    if (s.isEmpty()) return null
    fun port(p: String): Int? = p.takeIf { it.isNotEmpty() && it.length <= 5 && it.all { c -> c in '0'..'9' } }
        ?.toInt()?.takeIf { it in 1..65535 }
    if (s.startsWith("[")) {
        val close = s.indexOf(']')
        if (close < 0) return null
        val addr = parseIpLiteral(s.substring(1, close))?.takeIf { it.address.size == 16 } ?: return null
        val rest = s.substring(close + 1)
        return when {
            rest.isEmpty() -> ProbeTarget(addr, null)
            rest.startsWith(":") -> ProbeTarget(addr, port(rest.substring(1)) ?: return null)
            else -> null
        }
    }
    return when (s.count { it == ':' }) {
        0 -> parseIpLiteral(s)?.let { ProbeTarget(it, null) }
        1 -> {
            val addr = parseIpLiteral(s.substringBefore(':'))?.takeIf { it.address.size == 4 } ?: return null
            ProbeTarget(addr, port(s.substringAfter(':')) ?: return null)
        }
        else -> parseIpLiteral(s)?.let { ProbeTarget(it, null) } // bare IPv6, no port
    }
}

// ── Evaluation ──

/**
 * Whether the device is on [rule]'s server's own network: every check that is
 * set passes and at least one was made. The probe runs last, only when the
 * other checks passed.
 */
suspend fun isLocal(
    rule: LocalNetworkRule,
    deviceAddresses: () -> List<InetAddress>,
    probe: suspend (ProbeTarget) -> Boolean,
): Boolean {
    var checks = 0
    when (rule.publicIp) {
        null -> {}
        false -> return false
        true -> checks++
    }
    if (rule.subnets.isNotEmpty()) {
        val cidrs = rule.subnets.mapNotNull(::parseCidr)
        val addresses = deviceAddresses()
        if (cidrs.none { cidr -> addresses.any { it in cidr } }) return false
        checks++
    }
    if (rule.probe.isNotEmpty()) {
        val target = parseProbe(rule.probe) ?: return false
        if (!probe(target)) return false
        checks++
    }
    return checks > 0
}

/**
 * Runs one evaluation of every server. [fetch] returns the reply's rules, or
 * null when the request failed. Returns the ids of the servers that are local,
 * or null when a tunnel of this app was up or connecting (before or after the
 * checks): the result would describe the tunnel, so every server counts as not
 * local then.
 */
class LocalNetworkChecker(
    private val fetch: suspend () -> List<LocalNetworkRule>?,
    private val deviceAddresses: () -> List<InetAddress>,
    private val probe: suspend (ProbeTarget) -> Boolean,
    private val tunnelActive: () -> Boolean,
) {
    @Volatile var lastRules: List<LocalNetworkRule>? = null
        private set

    suspend fun evaluate(): Set<String>? {
        if (tunnelActive()) return null
        val fetched = fetch()
        if (fetched != null) lastRules = fetched
        val rules = fetched ?: rulesAfterFailedRequest(lastRules)
        if (tunnelActive()) return null
        if (rules.isEmpty()) return emptySet()
        // Read the device's addresses once per evaluation, only if a rule needs them.
        val addresses by lazy(deviceAddresses)
        val local = coroutineScope {
            rules.map { rule -> async { rule.serverId.takeIf { isLocal(rule, { addresses }, probe) } } }.awaitAll()
        }.filterNotNull().toSet()
        return if (tunnelActive()) null else local
    }

    /** Signed out or another account: the last reply belongs to the old one. */
    fun forget() { lastRules = null }
}
