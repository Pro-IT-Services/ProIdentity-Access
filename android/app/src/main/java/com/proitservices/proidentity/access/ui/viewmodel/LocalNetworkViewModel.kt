package com.proitservices.proidentity.access.ui.viewmodel

import android.app.Application
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkRequest
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.proitservices.proidentity.access.bridge.ApiException
import com.proitservices.proidentity.access.bridge.AppSettings
import com.proitservices.proidentity.access.bridge.AuthInvalidException
import com.proitservices.proidentity.access.bridge.DashboardCache
import com.proitservices.proidentity.access.bridge.DeviceCrypto
import com.proitservices.proidentity.access.bridge.DeviceRevokedException
import com.proitservices.proidentity.access.bridge.LocalNetworkChecker
import com.proitservices.proidentity.access.bridge.LocalNetworkRule
import com.proitservices.proidentity.access.bridge.ManagedClient
import com.proitservices.proidentity.access.bridge.nonVpnAddresses
import com.proitservices.proidentity.access.bridge.parseLocalNetwork
import com.proitservices.proidentity.access.bridge.probeTarget
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

data class LocalNetworkUiState(
    /** Managed servers whose own network the device is on: the VPN isn't needed for them. */
    val localServerIds: Set<String> = emptySet(),
    /** When that was last worked out (0 = never, or a tunnel was up since). */
    val checkedAt: Long = 0,
)

/** How often the check runs while the app is in the foreground. */
const val LOCAL_NETWORK_EVERY_MS = 3 * 60_000L
/** A result older than this is checked again before acting on it. */
const val LOCAL_NETWORK_FRESH_MS = 30_000L
/** The longest a Connect or tile tap waits for a fresh result. */
const val LOCAL_NETWORK_WAIT_MS = 3_000L
/** Network changes arrive in bursts: check once they settle. */
private const val NETWORK_SETTLE_MS = 1_500L

/**
 * "Disable VPN on local network" (server docs/local-network-api.md): works out
 * which managed servers' own networks the device is on. Never while a tunnel of
 * this app is up or connecting; then no server counts as local.
 */
class LocalNetworkViewModel(application: Application) : AndroidViewModel(application) {

    private val appSettings = AppSettings(application)
    private val cm = application.getSystemService(ConnectivityManager::class.java)

    private val _uiState = MutableStateFlow(LocalNetworkUiState())
    val uiState: StateFlow<LocalNetworkUiState> = _uiState.asStateFlow()

    /** Wired by MainActivity: whether any tunnel of this app is up or connecting. */
    var tunnelActive: () -> Boolean = { false }

    /** Wired by MainActivity: the server ended the session or revoked the device. */
    var onAuthFailure: ((revoked: Boolean) -> Unit)? = null

    /** The account the last reply belongs to. */
    @Volatile private var account: String? = null

    private val checker = LocalNetworkChecker(
        fetch = { fetchRules() },
        deviceAddresses = { if (cm != null) nonVpnAddresses(cm) else emptyList() },
        probe = { target -> cm != null && probeTarget(cm, target) },
        tunnelActive = { tunnelActive() },
    )

    private val lock = Any()
    private var inFlight: Deferred<Unit>? = null

    /** Starts a check, or returns the one already running. */
    fun checkNow(): Deferred<Unit> = synchronized(lock) {
        inFlight?.takeIf { it.isActive }?.let { return it }
        viewModelScope.async(Dispatchers.IO) { runCheck() }.also { inFlight = it }
    }

    private suspend fun runCheck() {
        val result = try { checker.evaluate() } catch (_: Exception) { null }
        _uiState.value = if (result == null) LocalNetworkUiState()
                         else LocalNetworkUiState(result, System.currentTimeMillis())
    }

    /**
     * The local servers, checked again first when the last result is older than
     * [LOCAL_NETWORK_FRESH_MS]. Waits at most [LOCAL_NETWORK_WAIT_MS], then goes
     * on with what it has.
     */
    suspend fun freshLocalServers(): Set<String> {
        if (tunnelActive()) return emptySet()
        val s = _uiState.value
        if (s.checkedAt == 0L || System.currentTimeMillis() - s.checkedAt > LOCAL_NETWORK_FRESH_MS) {
            val running = checkNow()
            withTimeoutOrNull(LOCAL_NETWORK_WAIT_MS) { running.await() }
        }
        return if (tunnelActive()) emptySet() else _uiState.value.localServerIds
    }

    /** Whether a fresh check is needed before acting (so the caller can show it is busy). */
    fun needsFreshCheck(): Boolean {
        if (tunnelActive()) return false
        val at = _uiState.value.checkedAt
        return at == 0L || System.currentTimeMillis() - at > LOCAL_NETWORK_FRESH_MS
    }

    /**
     * Runs while the app is in the foreground and signed in: checks now, every
     * [LOCAL_NETWORK_EVERY_MS], and when a network changes. Cancel to stop.
     */
    suspend fun runWhileForeground() {
        val manager = cm
        val changes = Channel<Unit>(Channel.CONFLATED)
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) { changes.trySend(Unit) }
            override fun onLost(network: Network) { changes.trySend(Unit) }
            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) { changes.trySend(Unit) }
        }
        // The default request leaves VPN networks out: these are the networks under any tunnel.
        val registered = manager != null && try {
            manager.registerNetworkCallback(NetworkRequest.Builder().build(), callback); true
        } catch (_: Exception) { false }
        try {
            coroutineScope {
                launch {
                    while (true) {
                        checkNow().await()
                        delay(LOCAL_NETWORK_EVERY_MS)
                    }
                }
                launch {
                    for (unit in changes) {
                        delay(NETWORK_SETTLE_MS)
                        changes.tryReceive() // fold a burst into one check
                        // One that is already running may have read the old network.
                        inFlight?.takeIf { it.isActive }?.await()
                        checkNow()
                    }
                }
            }
        } finally {
            if (registered) try { manager?.unregisterNetworkCallback(callback) } catch (_: Exception) {}
        }
    }

    /**
     * A tunnel of this app came up or started connecting ([active]), or the last
     * one went down. Up: nothing is local any more. Down: check again.
     */
    fun onTunnelsActive(active: Boolean) {
        if (active) _uiState.value = LocalNetworkUiState()
        else viewModelScope.launch { checkNow() }
    }

    /** Signed out, session ended or device wiped. */
    fun clear() {
        account = null
        checker.forget()
        _uiState.value = LocalNetworkUiState()
    }

    /** The reply's rules; an empty list when signed out or the server has no such endpoint; null when it failed. */
    private fun fetchRules(): List<LocalNetworkRule>? {
        val s = appSettings
        if (s.mode != "managed" || s.token.isEmpty() || s.serverURL.isEmpty()) {
            if (account != null) clear()
            return emptyList()
        }
        val now = DashboardCache.account(s.serverURL, s.username)
        if (now != account) { checker.forget(); account = now }
        return try {
            parseLocalNetwork(buildAuthClient().getLocalNetworkJson())
        } catch (e: ApiException) {
            // An older server without the endpoint: no server has it on.
            if (e.status == 404) emptyList() else null
        } catch (_: DeviceRevokedException) {
            onAuthFailure?.invoke(true); null
        } catch (_: AuthInvalidException) {
            onAuthFailure?.invoke(false); null
        } catch (_: Exception) {
            // Offline, server down, setup required (the wizard opens), or an unreadable reply.
            null
        }
    }

    private fun buildAuthClient() = ManagedClient(
        baseURL = appSettings.serverURL,
        token = appSettings.token,
        deviceID = appSettings.deviceID,
        aesKey = if (appSettings.clientPrivateKey.isNotEmpty() && appSettings.serverPublicKey.isNotEmpty())
            DeviceCrypto.deriveAESKey(appSettings.clientPrivateKey, appSettings.serverPublicKey) else null
    )
}
