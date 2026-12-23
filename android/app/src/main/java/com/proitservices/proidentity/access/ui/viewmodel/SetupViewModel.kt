package com.proitservices.proidentity.access.ui.viewmodel

import android.app.Application
import androidx.annotation.StringRes
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.proitservices.proidentity.access.R
import com.proitservices.proidentity.access.bridge.AppSettings
import com.proitservices.proidentity.access.bridge.DeviceCrypto
import com.proitservices.proidentity.access.bridge.ManagedClient
import com.proitservices.proidentity.access.bridge.SetupNeeds
import com.proitservices.proidentity.access.bridge.defaultDeviceName
import com.proitservices.proidentity.access.bridge.userMessage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

enum class SetupStep { MODE, SERVER, REGISTER, LOGIN, DONE }

enum class StartRoute { ONBOARDING, SIGN_IN, ACCOUNT_SETUP, HOME }

/** What the setup wizard starts from after a sign-in that needs it. */
class AccountSetupStart(val needs: SetupNeeds, val signInPassword: String)

data class SetupUiState(
    val step: SetupStep = SetupStep.MODE,
    val serverUrl: String = "",
    val deviceName: String = "",
    val username: String = "",
    val password: String = "",
    val totpCode: String = "",
    val requireTotp: Boolean = false,
    val pushAuthEnabled: Boolean = false,
    val pushStatus: String = "idle",
    val loginMode: String = "credentials", // "credentials", "totp", "push"
    val isLoading: Boolean = false,
    val error: String? = null,
    /** True when signing back in after an expired session (device + server kept). */
    val isReauth: Boolean = false
)

class SetupViewModel(application: Application) : AndroidViewModel(application) {

    private val settings = AppSettings(application)

    private fun str(@StringRes id: Int, vararg args: Any?): String = getApplication<Application>().getString(id, *args)
    private fun errorText(e: Exception): String? = getApplication<Application>().userMessage(e)

    private val _uiState = MutableStateFlow(SetupUiState(deviceName = defaultDeviceName()))
    val uiState: StateFlow<SetupUiState> = _uiState.asStateFlow()

    private val _setupComplete = MutableSharedFlow<Unit>()
    val setupComplete = _setupComplete.asSharedFlow()

    /**
     * Signed in, but the server requires the account to finish setting up first.
     * Carries the password typed at sign-in, for the wizard's password step only.
     */
    private val _accountSetupRequired = MutableSharedFlow<AccountSetupStart>()
    val accountSetupRequired = _accountSetupRequired.asSharedFlow()

    private var pushPollJob: Job? = null

    fun checkSetup(): Boolean = settings.setupDone

    /** Where the app should open: setup, sign-in (managed but signed out), or home. */
    fun startRoute(): StartRoute = when {
        !settings.setupDone -> StartRoute.ONBOARDING
        settings.mode == "managed" && settings.token.isEmpty() -> StartRoute.SIGN_IN
        else -> StartRoute.HOME
    }

    fun resetWizard() {
        _uiState.update { SetupUiState(step = SetupStep.MODE, deviceName = defaultDeviceName()) }
    }

    /**
     * Soft re-login: the session ended but the device is still registered.
     * Go straight to sign-in with the server and last username kept.
     */
    fun beginReauth() {
        _uiState.value = SetupUiState(
            step = SetupStep.LOGIN,
            serverUrl = settings.serverURL,
            deviceName = defaultDeviceName(),
            username = settings.username,
            isReauth = true
        )
    }

    /** Resume an interrupted onboarding at the first step whose prerequisites are met. */
    fun resumeOnboarding() {
        val step = when {
            settings.mode != "managed" -> SetupStep.MODE
            settings.serverURL.isEmpty() -> SetupStep.SERVER
            settings.deviceID.isEmpty() -> SetupStep.REGISTER
            else -> SetupStep.LOGIN
        }
        _uiState.update {
            it.copy(step = step, serverUrl = settings.serverURL, isReauth = false, error = null)
        }
    }

    fun determineStartStep(): SetupStep {
        if (settings.setupDone) return SetupStep.DONE
        if (settings.mode.isEmpty()) return SetupStep.MODE
        if (settings.mode == "standalone") return SetupStep.DONE
        if (settings.deviceID.isEmpty()) return SetupStep.REGISTER
        if (settings.token.isEmpty()) return SetupStep.LOGIN
        return SetupStep.DONE
    }

    fun setServerUrl(url: String) { _uiState.update { it.copy(serverUrl = url) } }
    fun setDeviceName(name: String) { _uiState.update { it.copy(deviceName = name) } }
    fun setUsername(u: String) { _uiState.update { it.copy(username = u) } }
    fun setPassword(p: String) { _uiState.update { it.copy(password = p) } }
    fun setTotpCode(t: String) { _uiState.update { it.copy(totpCode = t) } }
    fun clearError() { _uiState.update { it.copy(error = null) } }

    fun chooseStandalone() {
        settings.mode = "standalone"
        settings.setupDone = true
        viewModelScope.launch { _setupComplete.emit(Unit) }
    }

    fun chooseManaged() {
        settings.mode = "managed"
        _uiState.update { it.copy(step = SetupStep.SERVER) }
    }

    fun submitServerUrl() {
        val url = normalizeServerUrl(_uiState.value.serverUrl)
        if (url.isEmpty()) {
            _uiState.update { it.copy(error = str(R.string.error_server_url_empty)) }
            return
        }
        _uiState.update { it.copy(serverUrl = url) }
        viewModelScope.launch(Dispatchers.IO) {
            _uiState.update { it.copy(isLoading = true, error = null) }
            try {
                val client = ManagedClient(baseURL = url)
                val info = client.getInfo()
                settings.serverURL = url
                settings.vpnName = info.vpnName
                settings.allowPersonalImport = info.allowPersonalImport
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        step = SetupStep.REGISTER,
                        deviceName = it.deviceName.ifBlank { defaultDeviceName() }
                    )
                }
            } catch (e: Exception) {
                _uiState.update { it.copy(isLoading = false, error = str(R.string.error_cannot_reach_server, errorText(e))) }
            }
        }
    }

    fun registerDevice() {
        val name = _uiState.value.deviceName.trim().ifEmpty { defaultDeviceName() }
        viewModelScope.launch(Dispatchers.IO) {
            _uiState.update { it.copy(isLoading = true, error = null) }
            try {
                val (privB64, pubB64) = DeviceCrypto.generateX25519KeyPair()
                val client = ManagedClient(baseURL = settings.serverURL)
                val resp = client.register(name, pubB64)
                settings.clientPrivateKey = privB64
                settings.serverPublicKey = resp.serverPublicKey
                settings.deviceID = resp.deviceId
                _uiState.update { it.copy(isLoading = false, step = SetupStep.LOGIN) }
            } catch (e: Exception) {
                _uiState.update { it.copy(isLoading = false, error = str(R.string.error_registration_failed, errorText(e))) }
            }
        }
    }

    fun login() {
        val s = _uiState.value
        if (s.username.isBlank() || s.password.isEmpty()) {
            _uiState.update { it.copy(error = str(R.string.error_username_password_required)) }
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            _uiState.update { it.copy(isLoading = true, error = null) }
            try {
                val client = buildClient()
                val resp = client.login(s.username.trim(), s.password, s.totpCode)
                if (resp.requireTotp) {
                    if (resp.pushSetupMessage.isNotEmpty()) {
                        // No push could be sent: the account needs app setup first.
                        _uiState.update { it.copy(isLoading = false, requireTotp = true, pushAuthEnabled = resp.pushAuthEnabled, loginMode = "totp", totpCode = "", error = resp.pushSetupMessage) }
                    } else if (resp.pushAuthEnabled && resp.pushRequestId.isNotEmpty()) {
                        _uiState.update { it.copy(isLoading = false, requireTotp = true, pushAuthEnabled = true, loginMode = "push", pushStatus = "pending") }
                        pollPushLogin(client, resp.pushRequestId)
                    } else {
                        _uiState.update { it.copy(isLoading = false, requireTotp = true, pushAuthEnabled = resp.pushAuthEnabled, loginMode = "totp", totpCode = "", error = null) }
                    }
                } else {
                    finishLogin(resp)
                }
            } catch (e: Exception) {
                _uiState.update { it.copy(isLoading = false, error = str(R.string.error_login_failed, errorText(e))) }
            }
        }
    }

    fun loginWithTotp() {
        val s = _uiState.value
        viewModelScope.launch(Dispatchers.IO) {
            _uiState.update { it.copy(isLoading = true, error = null) }
            try {
                val client = buildClient()
                val resp = client.login(s.username.trim(), s.password, s.totpCode)
                if (resp.requireTotp) {
                    _uiState.update { it.copy(isLoading = false, error = str(R.string.error_invalid_code)) }
                } else {
                    finishLogin(resp)
                }
            } catch (e: Exception) {
                _uiState.update { it.copy(isLoading = false, error = str(R.string.error_login_failed, errorText(e))) }
            }
        }
    }

    fun switchToTotp() {
        pushPollJob?.cancel()
        _uiState.update { it.copy(loginMode = "totp", pushStatus = "idle", error = null) }
    }

    /** Leave the push or code step and go back to username and password. */
    fun cancelSecondFactor() {
        pushPollJob?.cancel()
        _uiState.update { it.copy(loginMode = "credentials", requireTotp = false, pushStatus = "idle", totpCode = "", isLoading = false, error = null) }
    }
    fun switchToPush() {
        _uiState.update { it.copy(loginMode = "push", pushStatus = "pending", error = null) }
        login() // re-trigger to get a new push request
    }

    private fun pollPushLogin(client: ManagedClient, requestID: String) {
        pushPollJob?.cancel()
        pushPollJob = viewModelScope.launch(Dispatchers.IO) {
            while (isActive) {
                delay(2000)
                try {
                    val status = client.pollPushStatus(requestID)
                    _uiState.update { it.copy(pushStatus = status) }
                    when (status) {
                        "approved" -> {
                            _uiState.update { it.copy(isLoading = true) }
                            val s = _uiState.value
                            val resp = client.login(s.username.trim(), s.password, pushAuthID = requestID)
                            finishLogin(resp)
                            return@launch
                        }
                        "denied", "expired" -> return@launch
                    }
                } catch (_: Exception) {}
            }
        }
    }

    private fun finishLogin(resp: com.proitservices.proidentity.access.bridge.LoginResponse) {
        settings.token = resp.token
        settings.username = resp.username
        settings.isAdmin = resp.isAdmin
        settings.totpEnabled = resp.totpEnabled
        settings.setupDone = true
        try { settings.allowPersonalImport = buildClient().getInfo().allowPersonalImport } catch (_: Exception) {}
        val setup = resp.setup
        if (setup != null) {
            val password = _uiState.value.password
            // The wizard holds it from here on, and only until the password step.
            _uiState.update { it.copy(isLoading = false, pushStatus = "idle", password = "", totpCode = "") }
            viewModelScope.launch { _accountSetupRequired.emit(AccountSetupStart(setup, password)) }
            return
        }
        _uiState.update { it.copy(isLoading = false, pushStatus = "idle") }
        viewModelScope.launch { _setupComplete.emit(Unit) }
    }

    private fun buildClient(): ManagedClient {
        val aesKey = if (settings.clientPrivateKey.isNotEmpty() && settings.serverPublicKey.isNotEmpty())
            DeviceCrypto.deriveAESKey(settings.clientPrivateKey, settings.serverPublicKey) else null
        return ManagedClient(
            baseURL = settings.serverURL,
            deviceID = settings.deviceID,
            aesKey = aesKey
        )
    }

    fun goBack() {
        _uiState.update { s ->
            s.copy(
                error = null,
                step = when (s.step) {
                    SetupStep.SERVER   -> SetupStep.MODE
                    SetupStep.REGISTER -> SetupStep.SERVER
                    SetupStep.LOGIN    -> SetupStep.REGISTER
                    else               -> s.step
                }
            )
        }
    }
}

/**
 * "vpn.company.com" becomes "https://vpn.company.com"; an address that already
 * has a scheme is kept; surrounding spaces and trailing slashes go.
 */
internal fun normalizeServerUrl(raw: String): String {
    val s = raw.trim()
    if (s.isEmpty()) return ""
    val withScheme = if ("://" in s) s else "https://$s"
    return withScheme.trimEnd('/')
}
