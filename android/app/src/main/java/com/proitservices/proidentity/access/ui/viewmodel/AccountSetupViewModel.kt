package com.proitservices.proidentity.access.ui.viewmodel

import android.app.Application
import androidx.annotation.StringRes
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.proitservices.proidentity.access.R
import com.proitservices.proidentity.access.bridge.ApiException
import com.proitservices.proidentity.access.bridge.AppSettings
import com.proitservices.proidentity.access.bridge.AuthInvalidException
import com.proitservices.proidentity.access.bridge.DeviceCrypto
import com.proitservices.proidentity.access.bridge.DeviceRevokedException
import com.proitservices.proidentity.access.bridge.ManagedClient
import com.proitservices.proidentity.access.bridge.ProIdentityEnrollment
import com.proitservices.proidentity.access.bridge.SetupNeeds
import com.proitservices.proidentity.access.bridge.TotpSetup
import com.proitservices.proidentity.access.bridge.userMessage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

enum class AccountSetupStep { LOADING, FAILED, INTRO, PASSWORD, TWO_FACTOR, DONE }

const val MIN_PASSWORD_LENGTH = 8

data class AccountSetupUiState(
    val step: AccountSetupStep = AccountSetupStep.LOADING,
    val needs: SetupNeeds = SetupNeeds(password = false, twoFactor = false),
    /** Work email, for the ProIdentity instructions. */
    val email: String = "",
    /** The sign-in password is known, so the password step doesn't ask for it. */
    val knowsCurrentPassword: Boolean = false,
    val passwordDone: Boolean = false,
    val currentPassword: String = "",
    val newPassword: String = "",
    val confirmPassword: String = "",
    val totp: TotpSetup? = null,
    val enrollment: ProIdentityEnrollment? = null,
    val code: String = "",
    val isLoading: Boolean = false,
    val error: String? = null,
) {
    /** The wizard's steps after the intro, for "Step x of n". */
    val steps: List<AccountSetupStep>
        get() = buildList {
            if (needs.password) add(AccountSetupStep.PASSWORD)
            if (needs.twoFactor) add(AccountSetupStep.TWO_FACTOR)
        }
}

/** Why a new password can't be used, or null when it can. */
@StringRes
internal fun newPasswordProblem(current: String, new: String, confirm: String): Int? = when {
    new.length < MIN_PASSWORD_LENGTH -> R.string.account_setup_error_password_short
    new != confirm -> R.string.account_setup_error_password_mismatch
    current.isNotEmpty() && new == current -> R.string.account_setup_error_password_same
    else -> null
}

/**
 * The account-setup wizard (servers that require 2FA): an account that isn't
 * set up yet chooses its own password and links an authenticator before it may
 * do anything else. Every step that succeeds hands back a new token, stored at
 * once because the previous one stops working.
 */
class AccountSetupViewModel(application: Application) : AndroidViewModel(application) {

    private val settings = AppSettings(application)

    private fun str(@StringRes id: Int, vararg args: Any?): String = getApplication<Application>().getString(id, *args)
    private fun errorText(e: Exception): String? = getApplication<Application>().userMessage(e)

    private val _uiState = MutableStateFlow(AccountSetupUiState())
    val uiState: StateFlow<AccountSetupUiState> = _uiState.asStateFlow()

    /** Setup is done: continue into the app. */
    private val _finished = MutableSharedFlow<Unit>()
    val finished = _finished.asSharedFlow()

    /** The session ended while setting up (true: the device was revoked). */
    private val _authFailure = MutableSharedFlow<Boolean>()
    val authFailure = _authFailure.asSharedFlow()

    /** Typed at sign-in; kept in memory only, and only until the password step uses it. */
    private var signInPassword: String? = null

    var started = false
        private set

    /**
     * Opens the wizard. [needs] comes from the sign-in reply or the server's
     * refusal; the server's current answer replaces it when it can be loaded.
     */
    fun start(needs: SetupNeeds?, password: String?) {
        started = true
        signInPassword = password?.takeIf { it.isNotEmpty() }
        _uiState.value = AccountSetupUiState(
            needs = needs ?: SetupNeeds(password = false, twoFactor = false),
            knowsCurrentPassword = signInPassword != null,
        )
        load(fallback = needs)
    }

    fun retryLoad() = load(fallback = null)

    private fun load(fallback: SetupNeeds?) {
        _uiState.update { it.copy(step = AccountSetupStep.LOADING, error = null) }
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val status = client().getSetupStatus()
                if (!status.required || !status.needs.pending) {
                    finish()
                    return@launch
                }
                _uiState.update { it.copy(step = AccountSetupStep.INTRO, needs = status.needs, email = status.email) }
            } catch (e: Exception) {
                if (handleAuth(e)) return@launch
                if (fallback != null && fallback.pending) {
                    _uiState.update { it.copy(step = AccountSetupStep.INTRO, needs = fallback) }
                } else {
                    _uiState.update { it.copy(step = AccountSetupStep.FAILED, error = errorText(e)) }
                }
            }
        }
    }

    fun setCurrentPassword(v: String) = _uiState.update { it.copy(currentPassword = v, error = null) }
    fun setNewPassword(v: String) = _uiState.update { it.copy(newPassword = v, error = null) }
    fun setConfirmPassword(v: String) = _uiState.update { it.copy(confirmPassword = v, error = null) }
    fun setCode(v: String) = _uiState.update { it.copy(code = v.filter(Char::isDigit).take(6), error = null) }

    /** Intro "Get started", and the step after each one that's done. */
    fun next() {
        val s = _uiState.value
        when {
            s.needs.password && !s.passwordDone -> _uiState.update { it.copy(step = AccountSetupStep.PASSWORD, error = null) }
            s.needs.twoFactor -> {
                _uiState.update { it.copy(step = AccountSetupStep.TWO_FACTOR, error = null, code = "") }
                if (s.totp == null && s.enrollment == null) beginTwoFactor()
            }
            else -> _uiState.update { it.copy(step = AccountSetupStep.DONE, error = null) }
        }
    }

    /** Back from a step goes to the intro; finished steps stay finished. */
    fun back() {
        val s = _uiState.value
        if (s.step == AccountSetupStep.PASSWORD || s.step == AccountSetupStep.TWO_FACTOR) {
            _uiState.update { it.copy(step = AccountSetupStep.INTRO, error = null) }
        }
    }

    fun savePassword() {
        val s = _uiState.value
        if (s.isLoading) return
        val current = signInPassword ?: s.currentPassword
        if (current.isEmpty()) {
            _uiState.update { it.copy(error = str(R.string.account_setup_error_current_required)) }
            return
        }
        newPasswordProblem(current, s.newPassword, s.confirmPassword)?.let { problem ->
            _uiState.update { it.copy(error = str(problem)) }
            return
        }
        _uiState.update { it.copy(isLoading = true, error = null) }
        viewModelScope.launch(Dispatchers.IO) {
            try {
                settings.token = client().changePassword(current, s.newPassword)
                signInPassword = null
                _uiState.update {
                    it.copy(
                        isLoading = false, passwordDone = true, knowsCurrentPassword = false,
                        currentPassword = "", newPassword = "", confirmPassword = "",
                    )
                }
                next()
            } catch (e: Exception) {
                if (handleAuth(e)) return@launch
                val message = when {
                    e is ApiException && e.status == 401 -> {
                        // What was typed at sign-in no longer works: ask for it.
                        signInPassword = null
                        str(R.string.account_setup_error_current_password)
                    }
                    e is ApiException && e.status == 429 -> str(R.string.account_setup_error_too_many)
                    else -> errorText(e)
                }
                _uiState.update { it.copy(isLoading = false, error = message, knowsCurrentPassword = signInPassword != null) }
            }
        }
    }

    /** Fetches the authenticator to link: our own, or the ProIdentity app's. */
    fun beginTwoFactor() {
        val method = _uiState.value.needs.method
        _uiState.update { it.copy(isLoading = true, error = null) }
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val c = client()
                if (method == SetupNeeds.METHOD_PROIDENTITY) {
                    val en = c.proIdentityEnroll()
                    _uiState.update { it.copy(isLoading = false, enrollment = en, email = en.email.ifEmpty { it.email }) }
                } else {
                    val totp = c.totpSetup()
                    _uiState.update { it.copy(isLoading = false, totp = totp) }
                }
            } catch (e: Exception) {
                if (handleAuth(e)) return@launch
                val message = if (e is ApiException && e.status == 429) str(R.string.account_setup_error_too_many) else errorText(e)
                _uiState.update { it.copy(isLoading = false, error = message) }
            }
        }
    }

    fun confirmCode() {
        val s = _uiState.value
        if (s.isLoading || s.code.length != 6) return
        _uiState.update { it.copy(isLoading = true, error = null) }
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val c = client()
                settings.token = if (s.needs.method == SetupNeeds.METHOD_PROIDENTITY) c.proIdentityConfirm(s.code)
                                 else c.totpConfirm(s.code)
                settings.totpEnabled = true
                _uiState.update { it.copy(isLoading = false, code = "", step = AccountSetupStep.DONE) }
            } catch (e: Exception) {
                if (handleAuth(e)) return@launch
                val message = when {
                    e is ApiException && e.status == 400 -> str(R.string.error_invalid_code)
                    e is ApiException && e.status == 429 -> str(R.string.account_setup_error_too_many)
                    else -> errorText(e)
                }
                _uiState.update { it.copy(isLoading = false, code = "", error = message) }
            }
        }
    }

    /** "Continue" on the last screen. */
    fun finish() {
        reset()
        viewModelScope.launch { _finished.emit(Unit) }
    }

    /** Forgets everything the wizard held, the sign-in password included. */
    fun reset() {
        signInPassword = null
        started = false
        _uiState.value = AccountSetupUiState()
    }

    private suspend fun handleAuth(e: Exception): Boolean {
        val revoked = when (e) {
            is DeviceRevokedException -> true
            is AuthInvalidException -> false
            else -> return false
        }
        reset()
        _authFailure.emit(revoked)
        return true
    }

    private fun client() = ManagedClient(
        baseURL = settings.serverURL,
        token = settings.token,
        deviceID = settings.deviceID,
        aesKey = if (settings.clientPrivateKey.isNotEmpty() && settings.serverPublicKey.isNotEmpty())
            DeviceCrypto.deriveAESKey(settings.clientPrivateKey, settings.serverPublicKey) else null,
    )

    override fun onCleared() {
        signInPassword = null
        super.onCleared()
    }
}
