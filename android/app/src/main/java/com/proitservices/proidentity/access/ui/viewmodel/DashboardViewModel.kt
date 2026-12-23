package com.proitservices.proidentity.access.ui.viewmodel

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.proitservices.proidentity.access.bridge.ApiException
import com.proitservices.proidentity.access.bridge.AppSettings
import com.proitservices.proidentity.access.bridge.AuthInvalidException
import com.proitservices.proidentity.access.bridge.Dashboard
import com.proitservices.proidentity.access.bridge.DashboardCache
import com.proitservices.proidentity.access.bridge.DashboardsReply
import com.proitservices.proidentity.access.bridge.DeviceCrypto
import com.proitservices.proidentity.access.bridge.DeviceRevokedException
import com.proitservices.proidentity.access.bridge.ManagedClient
import com.proitservices.proidentity.access.bridge.SetupRequiredException
import com.proitservices.proidentity.access.bridge.parseDashboards
import com.proitservices.proidentity.access.ui.design.DashboardImages
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean

data class DashboardUiState(
    val reply: DashboardsReply = DashboardsReply.EMPTY,
    val selectedId: String = "",
    /** Showing the saved copy: the last refresh didn't reach the server. */
    val stale: Boolean = false,
    /** A pull-to-refresh is running. */
    val refreshing: Boolean = false,
) {
    val dashboards: List<Dashboard> get() = reply.dashboards
    /** Nothing assigned: the app shows no dashboard at all. */
    val available: Boolean get() = reply.dashboards.isNotEmpty()
    val selected: Dashboard? get() = reply.dashboards.firstOrNull { it.id == selectedId } ?: reply.dashboards.firstOrNull()
}

/** How often the dashboard is refreshed while it is on screen. */
const val DASHBOARD_REFRESH_MS = 3 * 60_000L

/**
 * The admin-built dashboards (GET /api/v1/dashboards). Only for a signed-in
 * managed account; the last reply is cached per account so it shows offline.
 */
class DashboardViewModel(application: Application) : AndroidViewModel(application) {

    private val appSettings = AppSettings(application)
    private val cache = DashboardCache(application)

    private val _uiState = MutableStateFlow(DashboardUiState())
    val uiState: StateFlow<DashboardUiState> = _uiState.asStateFlow()

    /** Wired by MainActivity: the server ended the session or revoked the device. */
    var onAuthFailure: ((revoked: Boolean) -> Unit)? = null

    private val inFlight = AtomicBoolean(false)
    /** The account the state belongs to; a different one starts from its own cache. */
    @Volatile private var account: String? = null

    init {
        viewModelScope.launch(Dispatchers.IO) { loadForCurrentAccount() }
    }

    private fun currentAccount(): String? {
        if (appSettings.mode != "managed" || appSettings.token.isEmpty() || appSettings.serverURL.isEmpty()) return null
        return DashboardCache.account(appSettings.serverURL, appSettings.username)
    }

    /** Shows the cached copy of the signed-in account (if the account changed). Returns that account. */
    private fun loadForCurrentAccount(): String? {
        val now = currentAccount()
        if (now == null) {
            // Signed out (perhaps while no screen was open): no copy may outlive the session.
            if (account != null || _uiState.value.available) DashboardImages.clear()
            account = null
            _uiState.value = DashboardUiState()
            cache.clear()
            return null
        }
        if (now != account) {
            account = now
            val cached = cache.read(now)?.let { runCatching { parseDashboards(it) }.getOrNull() }
            _uiState.value = DashboardUiState(
                reply = cached ?: DashboardsReply.EMPTY,
                selectedId = appSettings.lastDashboardId,
                stale = cached != null,
            )
        }
        return now
    }

    /**
     * Asks the server for the dashboards. [userInitiated]: pull-to-refresh, which
     * shows the spinner. Nothing changes on screen when the version is the same.
     */
    fun refresh(userInitiated: Boolean = false) {
        if (!inFlight.compareAndSet(false, true)) return
        if (userInitiated) _uiState.update { it.copy(refreshing = true) }
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val forAccount = loadForCurrentAccount() ?: return@launch
                val json = try {
                    buildAuthClient().getDashboardsJson()
                } catch (e: ApiException) {
                    // An older server without dashboards: same as none assigned.
                    if (e.status == 404) EMPTY_REPLY else throw e
                }
                val reply = parseDashboards(json)
                if (account != forAccount) return@launch // signed out or switched meanwhile
                if (reply.dashboards.isEmpty()) cache.delete(forAccount) else cache.write(forAccount, json)
                _uiState.update { s ->
                    if (reply.version.isNotEmpty() && reply.version == s.reply.version) s.copy(stale = false)
                    else s.copy(reply = reply, stale = false)
                }
            } catch (_: DeviceRevokedException) {
                onAuthFailure?.invoke(true)
            } catch (_: AuthInvalidException) {
                onAuthFailure?.invoke(false)
            } catch (_: SetupRequiredException) {
                // The setup wizard opens (AccountSetupSignal).
            } catch (_: Exception) {
                // Offline, the server is down, or it sent something unreadable: keep what's shown.
                _uiState.update { it.copy(stale = it.available) }
            } finally {
                inFlight.set(false)
                _uiState.update { it.copy(refreshing = false) }
            }
        }
    }

    fun select(id: String) {
        _uiState.update { it.copy(selectedId = id) }
        viewModelScope.launch(Dispatchers.IO) { appSettings.lastDashboardId = id }
    }

    /** Signed out, session ended or device wiped: forget every account's dashboards. */
    fun clear() {
        account = null
        _uiState.value = DashboardUiState()
        DashboardImages.clear()
        viewModelScope.launch(Dispatchers.IO) { cache.clear() }
    }

    private fun buildAuthClient() = ManagedClient(
        baseURL = appSettings.serverURL,
        token = appSettings.token,
        deviceID = appSettings.deviceID,
        aesKey = if (appSettings.clientPrivateKey.isNotEmpty() && appSettings.serverPublicKey.isNotEmpty())
            DeviceCrypto.deriveAESKey(appSettings.clientPrivateKey, appSettings.serverPublicKey) else null
    )

    private companion object {
        const val EMPTY_REPLY = """{"dashboards":[],"version":""}"""
    }
}
