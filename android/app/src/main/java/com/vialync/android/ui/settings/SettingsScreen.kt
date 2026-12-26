package com.vialync.android.ui.settings

import android.content.Intent
import android.provider.Settings
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.vialync.android.R
import com.vialync.android.VialyncApp
import com.vialync.android.service.TunnelService
import com.vialync.android.system.KeepAlive
import com.vialync.android.transfer.DownloadController
import com.vialync.android.ui.theme.StatusOnline
import kotlinx.coroutines.delay

/**
 * Termius-style settings page: no page title and no cards, just full-width sections separated by
 * hairlines. Sections: account, relay, keep-alive status, diagnostics.
 */
@Composable
fun SettingsScreen(
    app: VialyncApp,
    onOpenAccount: () -> Unit,
) {
    val go = app.go
    val context = LocalContext.current
    var bootStart by remember { mutableStateOf(app.settings.bootStart) }
    var notifEnabled by remember { mutableStateOf(KeepAlive.notificationsEnabled(context)) }
    var whitelisted by remember { mutableStateOf(KeepAlive.isBatteryWhitelisted(context)) }
    var serviceRunning by remember { mutableStateOf(TunnelService.isRunning) }
    var wakeLockHeld by remember { mutableStateOf(TunnelService.wakeLockHeld) }
    var keepAwake by remember { mutableStateOf(app.settings.keepAwake) }
    var downloadWifiOnly by remember { mutableStateOf(app.settings.downloadWifiOnly) }

    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                notifEnabled = KeepAlive.notificationsEnabled(context)
                whitelisted = KeepAlive.isBatteryWhitelisted(context)
                serviceRunning = TunnelService.isRunning
                wakeLockHeld = TunnelService.wakeLockHeld
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }
    // Live status while this screen is visible: the service and the wake lock can change with
    // tunnel toggles on the devices tab.
    LaunchedEffect(Unit) {
        while (true) {
            serviceRunning = TunnelService.isRunning
            wakeLockHeld = TunnelService.wakeLockHeld
            delay(2000)
        }
    }

    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(top = 8.dp, bottom = 24.dp),
    ) {
        SettingsGroup(stringResource(R.string.settings_account)) {
            SettingsRow(
                title = stringResource(R.string.settings_account_title),
                subtitle = go.email().ifBlank { "-" },
                leading = { AccountAvatar(go.email()) },
                onClick = onOpenAccount,
            )
        }

        SettingsGroupDivider()

        SettingsGroup(stringResource(R.string.settings_relay)) {
            SettingsRow(
                title = stringResource(R.string.settings_relay_official),
                subtitle = stringResource(R.string.settings_relay_desc),
            )
        }

        SettingsGroupDivider()

        SettingsGroup(stringResource(R.string.settings_keepalive_status)) {
            SettingsRow(
                title = stringResource(R.string.settings_boot_start),
                trailing = {
                    Switch(
                        checked = bootStart,
                        onCheckedChange = {
                            bootStart = it
                            app.settings.bootStart = it
                        },
                    )
                },
            )
            SettingsRow(
                title = stringResource(R.string.settings_notifications),
                subtitle = stringResource(
                    if (notifEnabled) R.string.settings_notifications_on else R.string.settings_notifications_off,
                ),
                trailing = {
                    if (!notifEnabled) {
                        Text(
                            stringResource(R.string.settings_notifications_open),
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.clickable {
                                val intent = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                                    .putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
                                runCatching { context.startActivity(intent) }
                            },
                        )
                    }
                },
            )
            SettingsRow(
                title = stringResource(R.string.settings_battery),
                subtitle = stringResource(
                    if (whitelisted) R.string.settings_battery_status_on else R.string.settings_battery_status_off,
                ),
                subtitleColor = if (whitelisted) StatusOnline else MaterialTheme.colorScheme.error,
                trailing = {
                    if (!whitelisted) {
                        Text(
                            stringResource(R.string.settings_battery_open),
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.clickable { KeepAlive.requestBatteryWhitelist(context) },
                        )
                    }
                },
            )
            SettingsRow(
                title = stringResource(R.string.settings_wake_lock),
                subtitle = stringResource(R.string.settings_wake_lock_desc),
                trailing = {
                    Switch(
                        checked = keepAwake,
                        onCheckedChange = {
                            keepAwake = it
                            app.settings.keepAwake = it
                            // Apply immediately when tunnels are already running. Without a forward the
                            // service has nothing to do and an FGS may be refused in the background.
                            if (app.go.listForwards().isNotEmpty()) {
                                TunnelService.start(app).onFailure {
                                    Toast.makeText(
                                        context,
                                        R.string.service_start_failed,
                                        Toast.LENGTH_LONG,
                                    ).show()
                                }
                            }
                        },
                    )
                },
            )
            SettingsRow(
                title = stringResource(R.string.settings_download_wifi_only),
                subtitle = stringResource(R.string.settings_download_wifi_only_desc),
                trailing = {
                    Switch(
                        checked = downloadWifiOnly,
                        onCheckedChange = {
                            downloadWifiOnly = it
                            app.settings.downloadWifiOnly = it
                            // Re-evaluate a queue paused on a metered network.
                            DownloadController.kick()
                        },
                    )
                },
            )
            SettingsRow(
                title = stringResource(R.string.settings_app_settings),
                onClick = { KeepAlive.openAppSettings(context) },
            )
            Text(
                stringResource(R.string.settings_keepalive_guide),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(start = 20.dp, end = 20.dp, top = 4.dp, bottom = 12.dp),
            )
        }

        SettingsGroupDivider()

        SettingsGroup(stringResource(R.string.settings_diagnostics)) {
            SettingsRow(
                title = stringResource(R.string.settings_cp),
                subtitle = go.controlPlane().ifBlank { "-" },
            )
            DiagnosticRow(stringResource(R.string.diag_battery), whitelisted)
            DiagnosticRow(stringResource(R.string.diag_notifications), notifEnabled)
            DiagnosticRow(stringResource(R.string.diag_fgs), serviceRunning)
            DiagnosticRow(stringResource(R.string.diag_wakelock), wakeLockHeld)
            Column(Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 12.dp)) {
                Text(
                    stringResource(R.string.settings_fingerprint),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    go.identityFingerprint(),
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
        }
    }
}

/** Round account avatar with the first letter of the logged-in email, like Termius' account row. */
@Composable
internal fun AccountAvatar(email: String, size: Dp = 40.dp) {
    val initial = email.firstOrNull()?.uppercase() ?: "V"
    Column(
        modifier = Modifier.size(size).background(MaterialTheme.colorScheme.primaryContainer, CircleShape),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(
            initial,
            style = if (size > 44.dp) MaterialTheme.typography.headlineSmall else MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onPrimaryContainer,
        )
    }
}

/** Full-width section heading; the sections themselves are plain rows, so no card is involved. */
@Composable
internal fun SettingsGroup(title: String, content: @Composable ColumnScope.() -> Unit) {
    Column(Modifier.fillMaxWidth()) {
        Text(
            title,
            style = MaterialTheme.typography.titleMedium.copy(fontSize = 18.sp),
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onBackground,
            modifier = Modifier.padding(start = 20.dp, end = 20.dp, top = 20.dp, bottom = 6.dp),
        )
        content()
    }
}

@Composable
internal fun SettingsGroupDivider() {
    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
}

/**
 * One settings line: optional leading content, title plus optional subtitle, and either custom
 * [trailing] content or a chevron when the row is clickable.
 */
@Composable
internal fun SettingsRow(
    title: String,
    subtitle: String? = null,
    subtitleColor: Color = MaterialTheme.colorScheme.onSurfaceVariant,
    leading: (@Composable () -> Unit)? = null,
    trailing: (@Composable () -> Unit)? = null,
    onClick: (() -> Unit)? = null,
    titleColor: Color = MaterialTheme.colorScheme.onSurface,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier)
            .padding(horizontal = 20.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        leading?.let {
            it()
            Spacer(Modifier.width(14.dp))
        }
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = MaterialTheme.typography.bodyLarge, color = titleColor)
            if (subtitle != null) {
                Text(subtitle, style = MaterialTheme.typography.bodySmall, color = subtitleColor)
            }
        }
        when {
            trailing != null -> trailing()
            onClick != null -> Icon(
                Icons.AutoMirrored.Filled.KeyboardArrowRight,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

/** One diagnostic line: label on the left, on/off status on the right. */
@Composable
private fun DiagnosticRow(label: String, ok: Boolean) {
    SettingsRow(
        title = label,
        trailing = {
            Text(
                stringResource(if (ok) R.string.status_on else R.string.status_off),
                style = MaterialTheme.typography.labelMedium,
                color = if (ok) StatusOnline else MaterialTheme.colorScheme.error,
            )
        },
    )
}
