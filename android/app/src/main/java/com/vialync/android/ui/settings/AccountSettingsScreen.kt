package com.vialync.android.ui.settings

import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.vialync.android.R
import com.vialync.android.VialyncApp
import com.vialync.android.ui.components.SecureScreen
import com.vialync.android.ui.theme.StatusOnline
import com.vialync.android.ui.theme.StatusWarning
import kotlinx.coroutines.launch

/**
 * Termius-style account screen: a profile header, account-security rows (email verification and 2FA
 * are placeholders until the control plane supports them), the signed-in device list (this phone
 * only for now), and a full-width sign-out button at the bottom.
 */
@Composable
fun AccountSettingsScreen(
    app: VialyncApp,
    onBack: () -> Unit,
    onLoggedOut: () -> Unit,
) {
    val go = app.go
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var confirmLogout by remember { mutableStateOf(false) }
    var changePassword by remember { mutableStateOf(false) }
    val soonText = stringResource(R.string.settings_soon_toast)
    val email = go.email()

    if (changePassword) {
        ChangePasswordScreen(
            app = app,
            onBack = { changePassword = false },
            onLoggedOut = onLoggedOut,
        )
        return
    }

    // This screen replaces the scaffold (it is reached outside the tab container), so it owns the
    // status bar inset itself. Account/password content must not appear in screenshots or recents.
    SecureScreen()
    Column(Modifier.fillMaxSize().statusBarsPadding()) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(start = 4.dp, end = 20.dp, top = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            IconButton(onClick = onBack) {
                Icon(
                    Icons.AutoMirrored.Filled.ArrowBack,
                    contentDescription = stringResource(R.string.action_back),
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        Column(
            Modifier.weight(1f).verticalScroll(rememberScrollState()).padding(bottom = 24.dp),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                AccountAvatar(email, 56.dp)
                Spacer(Modifier.width(16.dp))
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        email.ifBlank { "-" },
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onBackground,
                    )
                    Text(
                        stringResource(R.string.settings_email_unverified),
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            SettingsGroupDivider()

            SettingsGroup(stringResource(R.string.settings_security)) {
                SettingsRow(
                    title = stringResource(R.string.settings_verify_email),
                    subtitle = stringResource(R.string.settings_email_unverified),
                    subtitleColor = StatusWarning,
                    onClick = { Toast.makeText(context, soonText, Toast.LENGTH_SHORT).show() },
                )
                SettingsRow(
                    title = stringResource(R.string.settings_two_factor),
                    subtitle = stringResource(R.string.settings_two_factor_disabled),
                    onClick = { Toast.makeText(context, soonText, Toast.LENGTH_SHORT).show() },
                )
                SettingsRow(
                    title = stringResource(R.string.settings_change_password),
                    onClick = { changePassword = true },
                )
            }
            SettingsGroupDivider()

            SettingsGroup(stringResource(R.string.settings_devices)) {
                SettingsRow(
                    title = stringResource(R.string.settings_device_this),
                    subtitle = stringResource(R.string.settings_device_this_desc),
                    trailing = {
                        Text(
                            stringResource(R.string.settings_device_current),
                            style = MaterialTheme.typography.labelMedium,
                            color = StatusOnline,
                        )
                    },
                )
                Text(
                    stringResource(R.string.settings_devices_soon),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(start = 20.dp, end = 20.dp, top = 2.dp, bottom = 8.dp),
                )
            }
            SettingsGroupDivider()
        }
        OutlinedButton(
            onClick = { confirmLogout = true },
            enabled = !busy,
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .padding(start = 20.dp, end = 20.dp, top = 8.dp, bottom = 20.dp)
                .height(52.dp),
            shape = RoundedCornerShape(12.dp),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.error),
            colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
        ) {
            Text(
                stringResource(R.string.settings_logout),
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Medium,
            )
        }
    }

    if (confirmLogout) {
        AlertDialog(
            onDismissRequest = { confirmLogout = false },
            title = { Text(stringResource(R.string.settings_logout)) },
            text = { Text(stringResource(R.string.settings_logout_confirm)) },
            confirmButton = {
                TextButton(
                    enabled = !busy,
                    onClick = {
                        scope.launch {
                            busy = true
                            val result = go.logout()
                            busy = false
                            confirmLogout = false
                            result
                                .onSuccess { outcome ->
                                    onLoggedOut()
                                    when {
                                        // ANDROID-P1-06: an offline logout still completes locally, but the
                                        // user must know the server-side token is still alive.
                                        !outcome.remoteRevoked && outcome.remoteError.isNotEmpty() ->
                                            Toast.makeText(
                                                context,
                                                context.getString(R.string.settings_logout_remote_failed, outcome.remoteError),
                                                Toast.LENGTH_LONG,
                                            ).show()

                                        !outcome.localClean ->
                                            Toast.makeText(context, R.string.settings_logout_local_failed, Toast.LENGTH_LONG).show()
                                    }
                                }
                                .onFailure { t ->
                                    Toast.makeText(context, go.errorText(t), Toast.LENGTH_LONG).show()
                                }
                        }
                    },
                ) { Text(stringResource(R.string.settings_logout), color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = {
                TextButton(onClick = { confirmLogout = false }) {
                    Text(stringResource(R.string.action_cancel))
                }
            },
        )
    }
}

/**
 * Termius-style "change password" page: its own back arrow and title, filled current/new/confirm
 * fields with a live strength hint, and a pinned Continue button. The CP verifies the current
 * password and invalidates this token, so a successful change returns to the login screen.
 */
@Composable
private fun ChangePasswordScreen(app: VialyncApp, onBack: () -> Unit, onLoggedOut: () -> Unit) {
    val go = app.go
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var oldPassword by remember { mutableStateOf("") }
    var newPassword by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }
    var passwordError by remember { mutableStateOf<String?>(null) }
    val emptyError = stringResource(R.string.settings_password_empty)
    val oldRequiredError = stringResource(R.string.settings_password_old_required)
    val mismatchError = stringResource(R.string.settings_password_mismatch)

    BackHandler { if (!busy) onBack() }

    // R-P3-02: the password inputs live on this branch, which returns before the account screen's
    // SecureScreen() runs. Apply FLAG_SECURE here so the page never appears in screenshots or recents.
    SecureScreen()
    Column(Modifier.fillMaxSize().statusBarsPadding()) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(start = 4.dp, end = 20.dp, top = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            IconButton(onClick = { if (!busy) onBack() }) {
                Icon(
                    Icons.AutoMirrored.Filled.ArrowBack,
                    contentDescription = stringResource(R.string.action_back),
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Text(
                stringResource(R.string.settings_change_password),
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onBackground,
            )
        }
        Column(
            Modifier
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            OutlinedTextField(
                value = oldPassword,
                onValueChange = {
                    oldPassword = it
                    passwordError = null
                },
                label = { Text(stringResource(R.string.settings_password_old)) },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = newPassword,
                onValueChange = {
                    newPassword = it
                    passwordError = null
                },
                label = { Text(stringResource(R.string.settings_password_new)) },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = confirmPassword,
                onValueChange = {
                    confirmPassword = it
                    passwordError = null
                },
                label = { Text(stringResource(R.string.settings_password_confirm)) },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                modifier = Modifier.fillMaxWidth(),
            )
            PasswordStrength(newPassword)
            passwordError?.let {
                Text(
                    it,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
        Button(
            enabled = !busy,
            onClick = {
                when {
                    oldPassword.isBlank() -> passwordError = oldRequiredError
                    newPassword.isBlank() -> passwordError = emptyError
                    newPassword != confirmPassword -> passwordError = mismatchError
                    else -> scope.launch {
                        busy = true
                        val result = go.changePassword(oldPassword, newPassword)
                        busy = false
                        result
                            .onSuccess { reauth ->
                                Toast.makeText(
                                    context,
                                    if (reauth) R.string.settings_password_reauth else R.string.settings_password_updated,
                                    Toast.LENGTH_LONG,
                                ).show()
                                if (reauth) {
                                    // The CP bumped pwdver, so this token is already invalid; finish the
                                    // local logout and return to the login screen.
                                    go.logout()
                                    onLoggedOut()
                                } else {
                                    onBack()
                                }
                            }
                            .onFailure { passwordError = go.errorText(it) }
                    }
                }
            },
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .padding(start = 20.dp, end = 20.dp, top = 8.dp, bottom = 20.dp)
                .height(52.dp),
            shape = RoundedCornerShape(12.dp),
        ) {
            Text(
                stringResource(R.string.settings_password_continue),
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Medium,
            )
        }
    }
}

/** Local-only strength hint (the control plane has no strength policy to query). */
@Composable
private fun PasswordStrength(value: String) {
    val level = when {
        value.isEmpty() -> 0
        value.length >= 12 &&
            value.any { it.isDigit() } &&
            value.any { !it.isLetterOrDigit() } -> 3
        value.length >= 8 -> 2
        else -> 1
    }
    val color: Color = when (level) {
        1 -> MaterialTheme.colorScheme.error
        2 -> StatusWarning
        else -> StatusOnline
    }
    val label = when (level) {
        1 -> stringResource(R.string.settings_password_strength_weak)
        2 -> stringResource(R.string.settings_password_strength_medium)
        3 -> stringResource(R.string.settings_password_strength_strong)
        else -> ""
    }
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(
            stringResource(R.string.settings_password_strength) + if (label.isNotEmpty()) "：$label" else "",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            repeat(3) { index ->
                Box(
                    Modifier
                        .weight(1f)
                        .height(4.dp)
                        .background(
                            if (index < level) color else MaterialTheme.colorScheme.outlineVariant,
                            RoundedCornerShape(2.dp),
                        ),
                )
            }
        }
    }
}
