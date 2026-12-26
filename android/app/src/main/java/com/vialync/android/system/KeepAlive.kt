package com.vialync.android.system

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.PowerManager
import android.provider.Settings
import androidx.core.app.NotificationManagerCompat

/**
 * Background keep-alive helpers.
 *
 * OEMs (notably Meizu/Flyme, Xiaomi, Huawei) may freeze an app process shortly after it leaves the
 * foreground even when it runs a foreground service. Freezing stops the loopback listener from
 * accepting connections, so Termius sees "connection established" followed by a reset/timeout.
 * The battery-optimization exemption is the reliable, user-visible mitigation; these helpers only
 * centralize the checks and the settings intents used by both the startup prompt and Settings.
 */
object KeepAlive {

    /** True when the system will not apply Doze/battery restrictions to this app. */
    fun isBatteryWhitelisted(context: Context): Boolean {
        val pm = context.getSystemService(PowerManager::class.java) ?: return false
        return pm.isIgnoringBatteryOptimizations(context.packageName)
    }

    /** Ask the system for the battery-optimization exemption; falls back to the app detail page. */
    fun requestBatteryWhitelist(context: Context) {
        val intent = Intent(
            Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
            Uri.parse("package:${context.packageName}"),
        )
        runCatching { context.startActivity(intent) }
            .onFailure { openAppSettings(context) }
    }

    /** Open this app's system detail page (autostart / background-run permissions on OEM ROMs). */
    fun openAppSettings(context: Context) {
        val intent = Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.parse("package:${context.packageName}"),
        )
        runCatching { context.startActivity(intent) }
    }

    fun notificationsEnabled(context: Context): Boolean =
        NotificationManagerCompat.from(context).areNotificationsEnabled()
}
