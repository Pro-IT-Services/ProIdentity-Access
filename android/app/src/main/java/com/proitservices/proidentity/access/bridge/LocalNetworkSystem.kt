package com.proitservices.proidentity.access.bridge

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.TimeUnit

// The device side of the local-network checks: the device's own addresses and
// the probes. Nothing here is sent to the server or logged.

/** How long a probe may take: a TCP connect, or one ping answer. */
const val LOCAL_PROBE_TIMEOUT_MS = 1_500

/** Networks that aren't a VPN (ours, the system's or another app's). */
@Suppress("DEPRECATION") // allNetworks: the only way to list every network, not just the default one.
private fun ConnectivityManager.nonVpnNetworks(): List<Network> = allNetworks.filter { net ->
    val caps = getNetworkCapabilities(net) ?: return@filter false
    !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
}

/** The device's own addresses on networks that are up and aren't a VPN tunnel. */
fun nonVpnAddresses(cm: ConnectivityManager): List<InetAddress> = try {
    cm.nonVpnNetworks()
        .flatMap { cm.getLinkProperties(it)?.linkAddresses.orEmpty() }
        .map { it.address }
        .filter { !it.isLoopbackAddress && !it.isAnyLocalAddress }
} catch (_: Exception) { emptyList() }

/**
 * Whether [target] answers within [LOCAL_PROBE_TIMEOUT_MS]. With a port: a TCP
 * connection, over a network that isn't a VPN when there is one. Without: an
 * ICMP echo through the system's ping, tried twice; no ping counts as no answer.
 */
suspend fun probeTarget(cm: ConnectivityManager, target: ProbeTarget): Boolean = withContext(Dispatchers.IO) {
    val port = target.port
    if (port != null) tcpProbe(cm, target.address, port) else pingProbe(target.address)
}

private fun tcpProbe(cm: ConnectivityManager, address: InetAddress, port: Int): Boolean {
    val network = try { networkFor(cm, address) } catch (_: Exception) { null }
    // That network, then the default route if binding isn't possible.
    val attempts: List<Network?> = listOfNotNull(network) + listOf(null)
    for (net in attempts) {
        val socket = Socket()
        try {
            if (net != null) {
                try { net.bindSocket(socket) } catch (_: Exception) { continue }
            }
            socket.connect(InetSocketAddress(address, port), LOCAL_PROBE_TIMEOUT_MS)
            return true
        } catch (_: Exception) {
            // Refused or timed out: a failure. Only a binding problem tries the next way.
            return false
        } finally {
            try { socket.close() } catch (_: Exception) {}
        }
    }
    return false
}

/** The non-VPN network with a route to [address] (not just its default route), else the default one, else any. */
private fun networkFor(cm: ConnectivityManager, address: InetAddress): Network? {
    val networks = cm.nonVpnNetworks()
    networks.firstOrNull { net ->
        cm.getLinkProperties(net)?.routes.orEmpty().any { !it.isDefaultRoute && it.matches(address) }
    }?.let { return it }
    val active = cm.activeNetwork
    return networks.firstOrNull { it == active } ?: networks.firstOrNull()
}

private fun pingProbe(address: InetAddress): Boolean {
    val v6 = address is Inet6Address
    val binary = listOf(if (v6) "/system/bin/ping6" else "/system/bin/ping", "/system/bin/ping")
        .firstOrNull { File(it).canExecute() } ?: return false
    val literal = address.hostAddress ?: return false
    repeat(2) {
        if (ping(binary, literal)) return true
    }
    return false
}

/** One echo; an argument list, never a shell string. */
private fun ping(binary: String, literal: String): Boolean {
    val process = try {
        ProcessBuilder(listOf(binary, "-c", "1", "-W", "2", literal))
            .redirectErrorStream(true)
            .start()
    } catch (_: Exception) { return false }
    return try {
        // Drain the output so the process can't block on a full pipe.
        val drain = Thread { try { process.inputStream.use { it.readBytes() } } catch (_: Exception) {} }
        drain.isDaemon = true
        drain.start()
        val finished = process.waitFor(LOCAL_PROBE_TIMEOUT_MS.toLong(), TimeUnit.MILLISECONDS)
        finished && process.exitValue() == 0
    } catch (_: Exception) {
        false
    } finally {
        process.destroy()
    }
}
