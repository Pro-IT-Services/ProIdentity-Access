package com.proitservices.proidentity.access.ui.screen.onboarding

import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.BitmapFactory
import androidx.core.net.toUri
import android.os.Build
import android.os.PersistableBundle
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.automirrored.outlined.OpenInNew
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Password
import androidx.compose.material.icons.outlined.PhonelinkLock
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.autofill.ContentType
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentType
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.proitservices.proidentity.access.R
import com.proitservices.proidentity.access.bridge.ProIdentityEnrollment
import com.proitservices.proidentity.access.bridge.SetupNeeds
import com.proitservices.proidentity.access.bridge.TotpSetup
import com.proitservices.proidentity.access.ui.design.ApertureMark
import com.proitservices.proidentity.access.ui.design.QrCode
import com.proitservices.proidentity.access.ui.theme.Brand
import com.proitservices.proidentity.access.ui.theme.MonoStyle
import com.proitservices.proidentity.access.ui.viewmodel.AccountSetupStep
import com.proitservices.proidentity.access.ui.viewmodel.AccountSetupUiState
import com.proitservices.proidentity.access.ui.viewmodel.AccountSetupViewModel

/**
 * Required account setup (servers that require 2FA): own password, then an
 * authenticator, then into the app. "Sign out" is offered on every step.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AccountSetupScreen(vm: AccountSetupViewModel, onSignOut: () -> Unit) {
    val s by vm.uiState.collectAsStateWithLifecycle()
    val inStep = s.step == AccountSetupStep.PASSWORD || s.step == AccountSetupStep.TWO_FACTOR
    BackHandler(enabled = inStep && !s.isLoading) { vm.back() }

    Column(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
        TopAppBar(
            title = {
                val index = s.steps.indexOf(s.step)
                if (index >= 0) {
                    Text(
                        stringResource(R.string.onboarding_step_of, index + 1, s.steps.size),
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            },
            navigationIcon = {
                if (inStep) {
                    IconButton(onClick = vm::back, enabled = !s.isLoading) {
                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = stringResource(R.string.common_back))
                    }
                }
            },
            actions = {
                TextButton(onClick = onSignOut, modifier = Modifier.heightIn(min = 48.dp)) {
                    Text(stringResource(R.string.common_sign_out))
                }
            },
            colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
        )
        AnimatedContent(
            targetState = s.step,
            transitionSpec = { fadeIn(tween(220)).togetherWith(fadeOut(tween(160))) },
            label = "accountSetupStep",
            modifier = Modifier.weight(1f),
        ) { step ->
            when (step) {
                AccountSetupStep.LOADING -> LoadingStep()
                AccountSetupStep.FAILED -> FailedStep(s, vm)
                AccountSetupStep.INTRO -> IntroStep(s, vm)
                AccountSetupStep.PASSWORD -> PasswordStep(s, vm)
                AccountSetupStep.TWO_FACTOR ->
                    if (s.needs.method == SetupNeeds.METHOD_PROIDENTITY) ProIdentityStep(s, vm) else TotpStep(s, vm)
                AccountSetupStep.DONE -> DoneStep(vm)
            }
        }
    }
}

@Composable
private fun LoadingStep() {
    Column(
        Modifier.fillMaxSize().statusBarsPadding(),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        CircularProgressIndicator()
        Spacer(Modifier.height(16.dp))
        Text(
            stringResource(R.string.account_setup_loading),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun FailedStep(s: AccountSetupUiState, vm: AccountSetupViewModel) {
    StepLayout(
        title = stringResource(R.string.account_setup_failed_title),
        body = stringResource(R.string.account_setup_failed_body),
        primaryLabel = stringResource(R.string.account_setup_try_again),
        onPrimary = vm::retryLoad,
    ) {
        ErrorText(s.error)
    }
}

@Composable
private fun IntroStep(s: AccountSetupUiState, vm: AccountSetupViewModel) {
    StepLayout(
        title = stringResource(R.string.account_setup_title),
        body = stringResource(R.string.account_setup_intro_body),
        primaryLabel = stringResource(R.string.account_setup_get_started),
        onPrimary = vm::next,
        header = {
            Icon(ApertureMark, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(48.dp))
            Spacer(Modifier.height(20.dp))
        },
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            if (s.needs.password) {
                IntroItem(
                    icon = Icons.Outlined.Password,
                    title = stringResource(R.string.account_setup_intro_password_title),
                    body = stringResource(R.string.account_setup_intro_password_body),
                    done = s.passwordDone,
                )
            }
            if (s.needs.twoFactor) {
                val proIdentity = s.needs.method == SetupNeeds.METHOD_PROIDENTITY
                IntroItem(
                    icon = Icons.Outlined.PhonelinkLock,
                    title = stringResource(if (proIdentity) R.string.account_setup_intro_proidentity_title else R.string.account_setup_intro_totp_title),
                    body = stringResource(if (proIdentity) R.string.account_setup_intro_proidentity_body else R.string.account_setup_intro_totp_body),
                    done = false,
                )
            }
        }
    }
}

@Composable
private fun IntroItem(icon: ImageVector, title: String, body: String, done: Boolean) {
    Surface(color = MaterialTheme.colorScheme.surfaceContainer, shape = MaterialTheme.shapes.medium, modifier = Modifier.fillMaxWidth()) {
        Row(
            Modifier.heightIn(min = 72.dp).padding(16.dp).semantics(mergeDescendants = true) {},
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                Modifier.size(40.dp).clip(CircleShape)
                    .background(if (done) Brand.status.connectedContainer else MaterialTheme.colorScheme.surfaceVariant),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    if (done) Icons.Outlined.CheckCircle else icon, contentDescription = null,
                    tint = if (done) Brand.status.connected else MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp),
                )
            }
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                Text(title, style = MaterialTheme.typography.titleMedium)
                Spacer(Modifier.height(2.dp))
                Text(body, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun PasswordStep(s: AccountSetupUiState, vm: AccountSetupViewModel) {
    var show by rememberSaveable { mutableStateOf(false) }
    val transformation = if (show) VisualTransformation.None else PasswordVisualTransformation()
    val toggle: @Composable () -> Unit = {
        IconButton(onClick = { show = !show }) {
            Icon(
                if (show) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                contentDescription = stringResource(if (show) R.string.signin_hide_password else R.string.signin_show_password),
            )
        }
    }
    StepLayout(
        title = stringResource(R.string.account_setup_password_title),
        body = stringResource(R.string.account_setup_password_body),
        primaryLabel = stringResource(R.string.account_setup_save_password),
        onPrimary = vm::savePassword,
        loading = s.isLoading,
        primaryEnabled = s.newPassword.isNotEmpty() && s.confirmPassword.isNotEmpty() &&
            (s.knowsCurrentPassword || s.currentPassword.isNotEmpty()),
    ) {
        if (!s.knowsCurrentPassword) {
            OutlinedTextField(
                value = s.currentPassword,
                onValueChange = vm::setCurrentPassword,
                label = { Text(stringResource(R.string.account_setup_current_password)) },
                supportingText = { Text(stringResource(R.string.account_setup_current_password_hint)) },
                singleLine = true,
                visualTransformation = transformation,
                trailingIcon = toggle,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Next),
                modifier = Modifier.fillMaxWidth().semantics { contentType = ContentType.Password },
            )
            Spacer(Modifier.height(8.dp))
        }
        OutlinedTextField(
            value = s.newPassword,
            onValueChange = vm::setNewPassword,
            label = { Text(stringResource(R.string.account_setup_new_password)) },
            supportingText = { Text(stringResource(R.string.account_setup_new_password_hint)) },
            singleLine = true,
            visualTransformation = transformation,
            trailingIcon = if (s.knowsCurrentPassword) toggle else null,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Next),
            modifier = Modifier.fillMaxWidth().semantics { contentType = ContentType.NewPassword },
        )
        Spacer(Modifier.height(8.dp))
        OutlinedTextField(
            value = s.confirmPassword,
            onValueChange = vm::setConfirmPassword,
            label = { Text(stringResource(R.string.account_setup_confirm_password)) },
            singleLine = true,
            isError = s.error != null,
            visualTransformation = transformation,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Done),
            keyboardActions = KeyboardActions(onDone = { vm.savePassword() }),
            modifier = Modifier.fillMaxWidth().semantics { contentType = ContentType.NewPassword },
        )
        ErrorText(s.error)
    }
}

// ── Two-step verification ─────────────────────────────────────────────────

@Composable
private fun TotpStep(s: AccountSetupUiState, vm: AccountSetupViewModel) {
    val totp = s.totp
    CodeStepLayout(
        s = s, vm = vm,
        title = stringResource(R.string.account_setup_totp_title),
        body = stringResource(R.string.account_setup_totp_body),
        ready = totp != null,
        codeHint = stringResource(R.string.account_setup_enter_code),
    ) {
        if (totp != null) TotpDetails(totp)
    }
}

@Composable
private fun TotpDetails(totp: TotpSetup) {
    val context = LocalContext.current
    var noApp by rememberSaveable { mutableStateOf(false) }
    OpenAppButton(
        label = stringResource(R.string.account_setup_open_authenticator),
        onClick = { noApp = !context.openUri(totp.uri) },
    )
    if (noApp) Hint(stringResource(R.string.account_setup_no_authenticator))
    Spacer(Modifier.height(20.dp))
    Hint(stringResource(R.string.account_setup_scan_other_device))
    Spacer(Modifier.height(12.dp))
    Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
        QrCode(totp.uri, stringResource(R.string.account_setup_qr_description))
    }
    Spacer(Modifier.height(20.dp))
    SecretKey(totp.secret)
}

@Composable
private fun SecretKey(secret: String) {
    val context = LocalContext.current
    var copied by remember(secret) { mutableStateOf(false) }
    Text(
        stringResource(R.string.account_setup_setup_key),
        style = MaterialTheme.typography.labelLarge,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    Spacer(Modifier.height(6.dp))
    Surface(color = MaterialTheme.colorScheme.surfaceContainerHigh, shape = MaterialTheme.shapes.medium, modifier = Modifier.fillMaxWidth()) {
        Row(Modifier.padding(start = 16.dp, end = 4.dp, top = 4.dp, bottom = 4.dp), verticalAlignment = Alignment.CenterVertically) {
            SelectionContainer(Modifier.weight(1f).padding(vertical = 8.dp)) {
                Text(secret.chunked(4).joinToString(" "), style = MonoStyle)
            }
            TextButton(
                onClick = { context.copySecret(secret); copied = true },
                modifier = Modifier.heightIn(min = 48.dp),
            ) {
                Icon(Icons.Outlined.ContentCopy, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text(stringResource(if (copied) R.string.account_setup_copied else R.string.account_setup_copy))
            }
        }
    }
}

@Composable
private fun ProIdentityStep(s: AccountSetupUiState, vm: AccountSetupViewModel) {
    val en = s.enrollment
    val email = en?.email?.ifEmpty { null } ?: s.email.ifEmpty { null }
    CodeStepLayout(
        s = s, vm = vm,
        title = stringResource(R.string.account_setup_pi_title),
        body = if (email != null) stringResource(R.string.account_setup_pi_body_email, email)
               else stringResource(R.string.account_setup_pi_body),
        ready = en != null,
        codeHint = stringResource(R.string.account_setup_pi_enter_code),
    ) {
        if (en != null) ProIdentityDetails(en)
    }
}

@Composable
private fun ProIdentityDetails(en: ProIdentityEnrollment) {
    val context = LocalContext.current
    var noApp by rememberSaveable { mutableStateOf(false) }
    if (en.accountCreated) {
        Surface(color = MaterialTheme.colorScheme.primaryContainer, shape = MaterialTheme.shapes.medium, modifier = Modifier.fillMaxWidth()) {
            Text(
                stringResource(R.string.account_setup_pi_created, en.email),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onPrimaryContainer,
                modifier = Modifier.padding(16.dp),
            )
        }
        Spacer(Modifier.height(16.dp))
    }
    if (en.otpauthUrl.isNotEmpty()) {
        OpenAppButton(
            label = stringResource(R.string.account_setup_open_proidentity),
            onClick = { noApp = !context.openUri(en.otpauthUrl) },
        )
        if (noApp) Hint(stringResource(R.string.account_setup_no_proidentity))
        Spacer(Modifier.height(20.dp))
    }
    val bitmap = remember(en.qrPng) {
        en.qrPng?.let { runCatching { BitmapFactory.decodeByteArray(it, 0, it.size)?.asImageBitmap() }.getOrNull() }
    }
    if (bitmap != null || en.otpauthUrl.isNotEmpty()) {
        Hint(stringResource(R.string.account_setup_pi_scan))
        Spacer(Modifier.height(12.dp))
        val description = stringResource(R.string.account_setup_pi_qr_description)
        Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
            if (bitmap != null) {
                Image(
                    bitmap = bitmap,
                    contentDescription = description,
                    contentScale = ContentScale.Fit,
                    filterQuality = FilterQuality.None,
                    modifier = Modifier.size(220.dp).clip(RoundedCornerShape(12.dp)).background(Color.White).padding(12.dp),
                )
            } else {
                // No picture came with it: draw the same link here.
                QrCode(en.otpauthUrl, description)
            }
        }
    }
}

/**
 * Shared by both kinds of authenticator: the setup details once they've
 * loaded (or a retry), then the code that proves the link works.
 */
@Composable
private fun CodeStepLayout(
    s: AccountSetupUiState,
    vm: AccountSetupViewModel,
    title: String,
    body: String,
    ready: Boolean,
    codeHint: String,
    details: @Composable () -> Unit,
) {
    LaunchedEffect(s.code) {
        if (ready && s.code.length == 6 && !s.isLoading) vm.confirmCode()
    }
    StepLayout(
        title = title,
        body = body,
        primaryLabel = if (ready) stringResource(R.string.signin_verify) else null,
        onPrimary = vm::confirmCode,
        loading = s.isLoading,
        primaryEnabled = s.code.length == 6,
    ) {
        if (!ready) {
            if (s.isLoading) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                    Spacer(Modifier.width(12.dp))
                    Text(
                        stringResource(R.string.account_setup_preparing),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            } else {
                ErrorText(s.error)
                Spacer(Modifier.height(12.dp))
                OutlinedButton(
                    onClick = vm::beginTwoFactor,
                    shape = MaterialTheme.shapes.large,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                ) { Text(stringResource(R.string.account_setup_try_again)) }
            }
            return@StepLayout
        }
        details()
        Spacer(Modifier.height(24.dp))
        HorizontalDivider()
        Spacer(Modifier.height(20.dp))
        Text(codeHint, style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(12.dp))
        OtpField(value = s.code, onValueChange = vm::setCode, isError = s.error != null)
        ErrorText(s.error)
    }
}

@Composable
private fun DoneStep(vm: AccountSetupViewModel) {
    StepLayout(
        title = stringResource(R.string.account_setup_done_title),
        body = stringResource(R.string.account_setup_done_body),
        primaryLabel = stringResource(R.string.common_continue),
        onPrimary = vm::finish,
        header = {
            Box(
                Modifier.size(64.dp).clip(CircleShape).background(Brand.status.connectedContainer),
                contentAlignment = Alignment.Center,
            ) {
                Icon(Icons.Outlined.CheckCircle, contentDescription = null, tint = Brand.status.connected, modifier = Modifier.size(32.dp))
            }
            Spacer(Modifier.height(20.dp))
        },
    ) {}
}

@Composable
private fun OpenAppButton(label: String, onClick: () -> Unit) {
    OutlinedButton(
        onClick = onClick,
        shape = MaterialTheme.shapes.large,
        modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
    ) {
        Icon(Icons.AutoMirrored.Outlined.OpenInNew, contentDescription = null, modifier = Modifier.size(18.dp))
        Spacer(Modifier.width(10.dp))
        Text(label)
    }
}

@Composable
private fun Hint(text: String) {
    Text(
        text,
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(top = 8.dp),
    )
}

/** Opens an otpauth:// link in whichever app handles it. False when none does. */
private fun Context.openUri(uri: String): Boolean = try {
    startActivity(Intent(Intent.ACTION_VIEW, uri.toUri()))
    true
} catch (_: ActivityNotFoundException) {
    false
} catch (_: SecurityException) {
    false
}

/** Copies the setup key, marked sensitive so the system doesn't preview it. */
private fun Context.copySecret(secret: String) {
    val clipboard = getSystemService(ClipboardManager::class.java) ?: return
    val clip = ClipData.newPlainText("", secret)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        clip.description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
    }
    clipboard.setPrimaryClip(clip)
}
