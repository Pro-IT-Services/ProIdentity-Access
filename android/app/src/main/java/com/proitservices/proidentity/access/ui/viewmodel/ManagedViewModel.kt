package com.proitservices.proidentity.access.ui.viewmodel

import android.app.Application
import androidx.annotation.StringRes
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.proitservices.proidentity.access.R
import com.proitservices.proidentity.access.WgVpnService
import com.proitservices.proidentity.access.bridge.AppSettings
import com.proitservices.proidentity.access.bridge.ApiException
import com.proitservices.proidentity.access.bridge.AuthInvalidException
import com.proitservices.proidentity.access.bridge.DeviceCrypto
import com.proitservices.proidentity.access.bridge.DeviceRevokedException
import com.proitservices.proidentity.access.bridge.EndpointCandidate
import com.proitservices.proidentity.access.bridge.ManagedClient
import com.proitservices.proidentity.access.bridge.ServerUnavailableException
import com.proitservices.proidentity.access.bridge.SetupRequiredException
import com.proitservices.proidentity.access.bridge.keepaliveEndsSession
import com.proitservices.proidentity.access.bridge.userMessage
import com.proitservices.proidentity.access.model.ManagedSettings
import com.proitservices.proidentity.access.model.ServerOutage
import com.proitservices.proidentity.access.model.ServerStatus
import com.proitservices.proidentity.access.model.TunnelInfo
import com.proitservices.proidentity.access.model.TunnelStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.net.URI
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

data class ManagedUiState(
    val settings: ManagedSettings = ManagedSettings(),
    val serverStatuses: Map<String, ServerStatus> = emptyMap(),
    val isLoading: Boolean = false,
    val showTotpModal: Boolean = false,
    val showPushAuth: Boolean = false,
    val pushStatus: String = "idle",
    val pushAuthEnabled: Boolean = false,
    val totpTargetServerId: String? = null,
    /** Why a push couldn't be sent, shown inside the approval sheet. */
    val pushError: String? = null,
    val error: String? = null,
    /** Set while the management server can't be reached. */
    val serverOutage: ServerOutage? = null,
)

// How often the background check talks to the server. The first failure is
// confirmed quickly so a real outage shows within seconds, while a single lost
// request doesn't flash a warning at the user.
private const val CHECK_EVERY_MS = 10_000L
private const val CHECK_RETRY_MS = 3_000L
private const val CHECK_OFFLINE_MS = 5_000L
private const val SERVER_DOWN_AFTER = 2

class ManagedViewModel(application: Application) : AndroidViewModel(application) {

    private val appSettings = AppSettings(application)

    private fun str(@StringRes id: Int, vararg args: Any?): String = getApplication<Application>().getString(id, *args)
    private fun errorText(e: Exception): String? = getApplication<Application>().userMessage(e)

    private val _uiState = MutableStateFlow(ManagedUiState())
    val uiState: StateFlow<ManagedUiState> = _uiState.asStateFlow()

    /** Device was revoked by an admin, or the user reset the app: everything is wiped. */
    private val _installationRevoked = MutableSharedFlow<Unit>()
    val installationRevoked = _installationRevoked.asSharedFlow()

    /** The session ended (expired, invalidated, or signed out). Device + server are kept. */
    private val _signInRequired = MutableSharedFlow<Unit>()
    val signInRequired = _signInRequired.asSharedFlow()

    // Session tracking (kept with the tunnels, see WgVpnService)
    private val activeSessions = WgVpnService.activeSessions
    private val serverTunnelIds = WgVpnService.serverTunnelIds
    private val tunnelServerIds = WgVpnService.tunnelServerIds

    /** Servers being connected. A second connect would create a second session for one connection. */
    private val connectingServers: MutableSet<String> = ConcurrentHashMap.newKeySet()
    /** Disconnect pressed while connecting: taken down as soon as the connect finishes. */
    private val cancelledConnects: MutableSet<String> = ConcurrentHashMap.newKeySet()

    private val checkNow = Channel<Unit>(Channel.CONFLATED)

    private var keepaliveJob: Job? = null
    private var serverPollJob: Job? = null

    @Volatile private var endingSession = false

    // Callbacks wired by MainActivity after both VMs are created
    var onTunnelAdded: ((TunnelInfo) -> Unit)? = null
    var onTunnelRemoved: ((String) -> Unit)? = null

    /**
     * A server tunnel that went down without the app asking (the system,
     * another VPN, Always-on off): end its session so the server removes the
     * peer. The one-time config is already gone from the VPN service.
     */
    private val tunnelStateListener: (String, String) -> Unit = { tunnelId, state ->
        if (state == "disconnected") {
            tunnelServerIds[tunnelId]?.let { serverId ->
                viewModelScope.launch(Dispatchers.IO) { disconnectServerInternal(serverId) }
            }
        }
    }

    init {
        forgetSessionsWithoutTunnel()
        loadSettings()
        WgVpnService.stateListeners.add(tunnelStateListener)
    }

    /** A tunnel can go down while no screen is open; its session is over then too. */
    private fun forgetSessionsWithoutTunnel() {
        val service = WgVpnService.instance
        for ((serverId, tunnelId) in serverTunnelIds.entries.toList()) {
            if (service == null || !service.isTunnelUp(tunnelId)) {
                viewModelScope.launch(Dispatchers.IO) { disconnectServerInternal(serverId) }
            }
        }
    }

    /** [poll]: also start loading the server list (not while the account is being set up). */
    private fun loadSettings(poll: Boolean = true) {
        val s = appSettings
        val settings = ManagedSettings(
            serverUrl = s.serverURL,
            username = s.username,
            isAdmin = s.isAdmin,
            loggedIn = s.token.isNotEmpty(),
            vpnName = s.vpnName,
            totpEnabled = s.totpEnabled,
            mode = s.mode,
            allowPersonalImport = s.mode != "managed" || s.allowPersonalImport
        )
        _uiState.update { it.copy(settings = settings) }
        if (settings.loggedIn) {
            endingSession = false
            if (poll) startServerPolling() else stopServerPolling()
            startKeepaliveMonitor()
        }
    }

    /**
     * The account must finish setting up (servers that require 2FA). Its token
     * reaches only the setup routes, so stop asking for servers until it's done;
     * the sign-in check keeps running so an ended session still signs out.
     */
    fun enterAccountSetup() {
        loadSettings(poll = false)
    }

    fun reloadAfterSetup() {
        loadSettings()
        viewModelScope.launch(Dispatchers.IO) { fetchServers() }
    }

    /** Whether a server connect is under way (from the tap on, before any tunnel exists). */
    fun isConnecting(): Boolean = connectingServers.isNotEmpty()

    fun dismissTotpModal() { _uiState.update { it.copy(showTotpModal = false, totpTargetServerId = null) } }
    fun dismissPushAuth() { _uiState.update { it.copy(showPushAuth = false, pushStatus = "idle", pushError = null, totpTargetServerId = null) } }
    fun clearError() { _uiState.update { it.copy(error = null) } }

    /** "Retry now" on the outage notice. The result shows in [ManagedUiState.serverOutage]. */
    fun checkServerNow() { checkNow.trySend(Unit) }

    /** Called by TunnelViewModel when one of its API calls hits an auth failure. */
    fun onAuthFailure(revoked: Boolean) = endSession(revoked)

    /** Explicit sign-out from Settings: ends the session and forgets the username. */
    fun logout() {
        viewModelScope.launch(Dispatchers.IO) {
            stopServerPolling()
            stopKeepaliveMonitor()
            for (sid in activeSessions.keys.toList()) {
                try { disconnectServerInternal(sid) } catch (_: Exception) {}
            }
            // Best effort: signing out here doesn't depend on the server being up.
            if (appSettings.token.isNotEmpty()) {
                try { buildAuthClient().logout() } catch (_: Exception) {}
            }
            appSettings.clearSession()
            appSettings.username = ""
            loadSettings()
            _uiState.update { it.copy(serverStatuses = emptyMap()) }
            _signInRequired.emit(Unit)
        }
    }

    /** Settings > Reset app: disconnect everything and wipe all local state. */
    fun resetApp() {
        viewModelScope.launch(Dispatchers.IO) {
            for (sid in activeSessions.keys.toList()) {
                try { disconnectServerInternal(sid) } catch (_: Exception) {}
            }
            endSession(revoked = true)
        }
    }

    fun refreshServers() {
        viewModelScope.launch(Dispatchers.IO) {
            _uiState.update { it.copy(isLoading = true) }
            fetchServers()
            _uiState.update { it.copy(isLoading = false) }
        }
    }

    /** Picks up server policy (personal imports) and the VPN name. */
    private fun fetchInfo() {
        if (appSettings.serverURL.isEmpty()) return
        try {
            val info = ManagedClient(baseURL = appSettings.serverURL).getInfo()
            if (info.vpnName.isNotEmpty()) appSettings.vpnName = info.vpnName
            appSettings.allowPersonalImport = info.allowPersonalImport
            _uiState.update {
                it.copy(settings = it.settings.copy(
                    vpnName = appSettings.vpnName,
                    allowPersonalImport = appSettings.mode != "managed" || info.allowPersonalImport,
                ))
            }
        } catch (_: Exception) {} // offline: keep the last known policy
    }

    private fun fetchServers() {
        if (appSettings.token.isEmpty()) return
        try {
            val servers = buildAuthClient().listServers()
            val statuses = servers.associate { server ->
                val tunnelId = serverTunnelIds[server.id]
                val previous = _uiState.value.serverStatuses[server.id]
                server.id to ServerStatus(
                    server = server,
                    connected = tunnelId != null,
                    tunnelId = tunnelId,
                    connecting = previous?.connecting ?: false,
                    error = previous?.error
                )
            }
            _uiState.update { it.copy(serverStatuses = statuses) }
        } catch (e: DeviceRevokedException) {
            endSession(revoked = true)
        } catch (e: AuthInvalidException) {
            endSession(revoked = false)
        } catch (_: Exception) {}
    }

    fun connectServer(serverId: String, totpCode: String = "", pushAuthID: String = "") {
        val status = _uiState.value.serverStatuses[serverId]
        val serverName = status?.server?.name ?: serverId
        if (!connectingServers.add(serverId)) return

        viewModelScope.launch(Dispatchers.IO) {
            setServerStatus(serverId) { it.copy(connecting = true, error = null) }
            try {
                val client = buildAuthClient()
                val (wgPriv, wgPub) = DeviceCrypto.generateWireGuardKeypair()
                val sessionResp = client.createSession(serverId, wgPub, totpCode, pushAuthID)

                if (sessionResp.requireTotp) {
                    setServerStatus(serverId) { it.copy(connecting = false) }
                    if (sessionResp.pushAuthEnabled) {
                        _uiState.update { it.copy(showPushAuth = true, pushStatus = "pending", pushError = null, pushAuthEnabled = true, totpTargetServerId = serverId) }
                        try {
                            val (reqId, _) = client.createPushAuth(str(R.string.push_connect_request, serverName))
                            pollPushConnect(serverId, reqId)
                        } catch (e: AuthInvalidException) {
                            throw e
                        } catch (e: DeviceRevokedException) {
                            throw e
                        } catch (e: Exception) {
                            // e.g. the account was just created and needs app setup:
                            // say so in the sheet, which offers retry and a code.
                            _uiState.update { it.copy(pushStatus = "error", pushError = errorText(e)) }
                        }
                    } else {
                        _uiState.update { it.copy(showTotpModal = true, totpTargetServerId = serverId, pushAuthEnabled = false) }
                    }
                    return@launch
                }

                val config = injectPrivateKey(sessionResp.wgConfig, wgPriv)

                val service = WgVpnService.instance ?: throw IllegalStateException(str(R.string.error_vpn_service_not_running))
                val tunnelId = try {
                    connectEndpointCandidates(service, serverName, config, sessionResp.endpoints, serverId, str(R.string.error_no_endpoint))
                } catch (e: Exception) {
                    // No tunnel came up: don't leave the session on the server.
                    runCatching { client.deleteSession(sessionResp.sessionId) }
                    throw e
                }

                activeSessions[serverId] = sessionResp.sessionId
                serverTunnelIds[serverId] = tunnelId
                tunnelServerIds[tunnelId] = serverId
                appSettings.lastConnection = "server:$serverId"

                val tunnel = TunnelInfo(
                    id = tunnelId, name = serverName,
                    status = TunnelStatus.CONNECTED,
                    addresses = listOf(sessionResp.assignedIp).filter { it.isNotBlank() },
                    dns = emptyList(),
                    mtu = null, listenPort = null, privateKey = "",
                    peers = emptyList(), isManaged = true, error = null
                )
                onTunnelAdded?.invoke(tunnel)
                setServerStatus(serverId) { it.copy(connected = true, tunnelId = tunnelId, connecting = false) }
                if (cancelledConnects.remove(serverId)) disconnectServerInternal(serverId)
            } catch (e: DeviceRevokedException) {
                endSession(revoked = true)
            } catch (e: AuthInvalidException) {
                endSession(revoked = false)
            } catch (e: SetupRequiredException) {
                // The setup wizard opens (AccountSetupSignal); nothing to report here.
                setServerStatus(serverId) { it.copy(connecting = false, error = null) }
                _uiState.update { it.copy(showTotpModal = false, showPushAuth = false, totpTargetServerId = null) }
            } catch (e: ApiException) {
                // A code was sent and rejected: let them try again.
                val wrongCode = e.status == 401 && totpCode.isNotEmpty()
                val message = if (wrongCode) str(R.string.error_invalid_code) else errorText(e)
                setServerStatus(serverId) { it.copy(connecting = false, error = message) }
                _uiState.update {
                    it.copy(
                        error = message ?: str(R.string.error_could_not_connect, serverName),
                        showTotpModal = wrongCode || it.showTotpModal,
                        totpTargetServerId = if (wrongCode) serverId else it.totpTargetServerId,
                    )
                }
            } catch (e: Exception) {
                val message = errorText(e)
                setServerStatus(serverId) { it.copy(connecting = false, error = message) }
                _uiState.update { it.copy(error = message ?: str(R.string.error_could_not_connect, serverName)) }
                // Look at the server right away, so the notice appears with the error.
                if (e is ServerUnavailableException) checkServerNow()
            } finally {
                connectingServers.remove(serverId)
                cancelledConnects.remove(serverId)
            }
        }
    }

    fun connectServerWithTotp(totpCode: String) {
        val serverId = _uiState.value.totpTargetServerId ?: return
        _uiState.update { it.copy(showTotpModal = false, totpTargetServerId = null) }
        connectServer(serverId, totpCode)
    }

    /** Re-issue a push request for the server currently awaiting 2FA. */
    fun retryPushConnect() {
        val serverId = _uiState.value.totpTargetServerId ?: return
        _uiState.update { it.copy(pushError = null) }
        connectServer(serverId)
    }

    /** Switch the pending 2FA prompt from push to a typed code. */
    fun switchConnectToTotp() {
        _uiState.update { it.copy(showPushAuth = false, pushStatus = "idle", pushError = null, showTotpModal = true) }
    }

    private fun pollPushConnect(serverId: String, requestID: String) {
        viewModelScope.launch(Dispatchers.IO) {
            while (isActive) {
                delay(2000)
                if (!_uiState.value.showPushAuth) return@launch // user dismissed or switched to code
                try {
                    val status = buildAuthClient().pollPushStatus(requestID)
                    _uiState.update { it.copy(pushStatus = status) }
                    when (status) {
                        "approved" -> {
                            _uiState.update { it.copy(showPushAuth = false, pushStatus = "idle") }
                            connectServer(serverId, pushAuthID = requestID)
                            return@launch
                        }
                        "denied", "expired" -> return@launch
                    }
                } catch (_: Exception) {}
            }
        }
    }

    fun disconnectServer(serverId: String) {
        // Still coming up: there is nothing to take down yet, so do it when it's up.
        if (serverId in connectingServers) {
            cancelledConnects.add(serverId)
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            try { disconnectServerInternal(serverId) }
            catch (e: Exception) { _uiState.update { it.copy(error = errorText(e)) } }
        }
    }

    fun disconnectByTunnelId(tunnelId: String) {
        val serverId = tunnelServerIds[tunnelId]
        if (serverId != null) disconnectServer(serverId)
        else viewModelScope.launch(Dispatchers.IO) {
            WgVpnService.instance?.deleteTunnel(tunnelId)
        }
    }

    private fun disconnectServerInternal(serverId: String) {
        val sessionId = activeSessions.remove(serverId)
        val tunnelId = serverTunnelIds.remove(serverId)
        if (tunnelId != null) tunnelServerIds.remove(tunnelId)

        if (sessionId != null) {
            try { buildAuthClient().deleteSession(sessionId) } catch (_: Exception) {}
        }
        if (tunnelId != null) {
            WgVpnService.instance?.deleteTunnel(tunnelId)
            onTunnelRemoved?.invoke(tunnelId)
        }
        setServerStatus(serverId) { it.copy(connected = false, tunnelId = null, connecting = false, error = null) }
    }

    private fun startServerPolling() {
        stopServerPolling()
        serverPollJob = viewModelScope.launch(Dispatchers.IO) {
            var tick = 0
            while (isActive) {
                if (tick++ % 6 == 0) fetchInfo() // policy changes rarely: once a minute
                fetchServers()
                delay(10_000)
            }
        }
    }

    private fun stopServerPolling() { serverPollJob?.cancel(); serverPollJob = null }

    private fun startKeepaliveMonitor() {
        stopKeepaliveMonitor()
        keepaliveJob = viewModelScope.launch(Dispatchers.IO) {
            var fails = 0
            while (isActive) {
                val next = try {
                    checkServerAndSessions()
                    fails = 0
                    CHECK_EVERY_MS
                } catch (e: DeviceRevokedException) {
                    endSession(revoked = true); return@launch
                } catch (e: AuthInvalidException) {
                    endSession(revoked = false); return@launch
                } catch (e: ServerUnavailableException) {
                    fails++
                    if (fails < SERVER_DOWN_AFTER) CHECK_RETRY_MS else {
                        setServerDown(e.status)
                        CHECK_OFFLINE_MS
                    }
                } catch (_: Exception) {
                    // The server answered, just not with what we asked for.
                    fails = 0
                    setServerUp()
                    CHECK_EVERY_MS
                }
                withTimeoutOrNull(next) { checkNow.receive() }
            }
        }
    }

    /**
     * Auth check (detects password change, disabled user, expiry), then keepalives.
     * While the server can't be reached tunnels stay up: only the server saying a
     * session no longer exists ends it. If one expires meanwhile, it says so once
     * it is back.
     */
    private fun checkServerAndSessions() {
        val client = buildAuthClient()
        client.checkAuth()
        setServerUp()
        for ((serverId, sessionId) in activeSessions.entries.toList()) {
            try {
                client.keepalive(sessionId)
            } catch (e: Exception) {
                if (e is DeviceRevokedException || e is AuthInvalidException) throw e
                if (keepaliveEndsSession(e)) {
                    disconnectServerInternal(serverId)
                    _uiState.update { it.copy(error = str(R.string.session_ended)) }
                }
            }
        }
    }

    private fun setServerDown(httpStatus: Int) {
        val host = runCatching { URI(appSettings.serverURL.trim()).authority }.getOrNull() ?: appSettings.serverURL
        _uiState.update {
            it.copy(serverOutage = ServerOutage(host, it.serverOutage?.sinceMillis ?: System.currentTimeMillis(), httpStatus))
        }
    }

    private fun setServerUp() {
        val outage = _uiState.value.serverOutage ?: return
        _uiState.update { it.copy(serverOutage = null, error = str(R.string.server_restored, outage.host)) }
        fetchInfo()
        fetchServers()
    }

    private fun stopKeepaliveMonitor() {
        keepaliveJob?.cancel()
        keepaliveJob = null
        _uiState.update { it.copy(serverOutage = null) } // nothing is checking any more
    }

    /**
     * Ends the managed session.
     *  - revoked = true  : device revoked by an admin (or app reset) — wipe everything.
     *  - revoked = false : login expired / invalidated — keep server, device and
     *                      username so the user only re-enters password / 2FA.
     */
    private fun endSession(revoked: Boolean) {
        if (endingSession && !revoked) return
        endingSession = true
        stopServerPolling()
        stopKeepaliveMonitor()

        val managedTunnelIds = serverTunnelIds.values.toList()
        activeSessions.clear()
        serverTunnelIds.clear()
        tunnelServerIds.clear()

        if (revoked) {
            WgVpnService.instance?.clearAllTunnels()
            appSettings.wipeAll()
            _uiState.update { ManagedUiState() }
            viewModelScope.launch { _installationRevoked.emit(Unit) }
        } else {
            managedTunnelIds.forEach { id ->
                WgVpnService.instance?.deleteTunnel(id)
                onTunnelRemoved?.invoke(id)
            }
            appSettings.clearSession()
            loadSettings()
            _uiState.update {
                it.copy(serverStatuses = emptyMap(), showTotpModal = false, showPushAuth = false, totpTargetServerId = null)
            }
            viewModelScope.launch { _signInRequired.emit(Unit) }
        }
    }

    private fun setServerStatus(serverId: String, update: (ServerStatus) -> ServerStatus) {
        _uiState.update { s ->
            val current = s.serverStatuses[serverId] ?: return@update s
            s.copy(serverStatuses = s.serverStatuses + (serverId to update(current)))
        }
    }

    private fun buildAuthClient() = ManagedClient(
        baseURL = appSettings.serverURL,
        token = appSettings.token,
        deviceID = appSettings.deviceID,
        aesKey = if (appSettings.clientPrivateKey.isNotEmpty() && appSettings.serverPublicKey.isNotEmpty())
            DeviceCrypto.deriveAESKey(appSettings.clientPrivateKey, appSettings.serverPublicKey) else null
    )

    override fun onCleared() {
        super.onCleared()
        WgVpnService.stateListeners.remove(tunnelStateListener)
        keepaliveJob?.cancel()
        serverPollJob?.cancel()
    }
}

private fun injectPrivateKey(config: String, privKeyB64: String): String {
    val lines = config.lines().toMutableList()
    var inInterface = false
    var privKeyIndex = -1
    var interfaceIndex = -1
    for (i in lines.indices) {
        val trimmed = lines[i].trim()
        if (trimmed.equals("[Interface]", ignoreCase = true)) {
            inInterface = true; interfaceIndex = i
        } else if (trimmed.startsWith("[") && i != interfaceIndex) {
            inInterface = false
        }
        if (inInterface && trimmed.startsWith("PrivateKey", ignoreCase = true)) {
            privKeyIndex = i; break
        }
    }
    return if (privKeyIndex >= 0) {
        lines[privKeyIndex] = "PrivateKey = $privKeyB64"
        lines.joinToString("\n")
    } else if (interfaceIndex >= 0) {
        lines.add(interfaceIndex + 1, "PrivateKey = $privKeyB64")
        lines.joinToString("\n")
    } else config
}

private fun connectEndpointCandidates(
    service: WgVpnService,
    serverName: String,
    config: String,
    endpoints: List<EndpointCandidate>,
    serverId: String,
    noEndpointError: String
): String {
    val configs = endpointConfigs(config, endpoints)
    var lastError: Exception? = null
    configs.forEach { candidateConfig ->
        val tunnelId = "managed-$serverId-${UUID.randomUUID()}"
        try {
            service.importTunnel(tunnelId, serverName, candidateConfig)
            service.connectTunnel(tunnelId)
            return tunnelId
        } catch (e: Exception) {
            lastError = e
            try { service.deleteTunnel(tunnelId) } catch (_: Exception) {}
        }
    }
    throw IllegalStateException(lastError?.message ?: noEndpointError)
}

private fun endpointConfigs(config: String, endpoints: List<EndpointCandidate>): List<String> {
    val seen = mutableSetOf<String>()
    val configs = endpoints.mapNotNull { ep ->
        val endpoint = ep.endpoint.ifBlank {
            if (ep.ip.isNotBlank() && ep.port > 0) "${ep.ip}:${ep.port}" else ""
        }
        if (endpoint.isBlank() || !seen.add(endpoint)) null else replaceEndpoint(config, endpoint)
    }
    return configs.ifEmpty { listOf(config) }
}

private fun replaceEndpoint(config: String, endpoint: String): String {
    val lines = config.lines().toMutableList()
    for (i in lines.indices) {
        if (lines[i].trim().startsWith("Endpoint", ignoreCase = true)) {
            lines[i] = "Endpoint = $endpoint"
            return lines.joinToString("\n")
        }
    }
    return config
}
