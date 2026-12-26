package com.vialync.android.data

import android.content.Context

/** App-level settings (boot autostart etc.). Token/CP/port state lives in the Go core's store. */
class AppSettings(context: Context) {

    private val sp = context.getSharedPreferences("app_settings", Context.MODE_PRIVATE)

    var bootStart: Boolean
        get() = sp.getBoolean(KEY_BOOT_START, true)
        set(value) {
            sp.edit().putBoolean(KEY_BOOT_START, value).apply()
        }

    /**
     * Hold a partial wake lock while tunnels are running. Opt-in: it reduces the chance of an
     * aggressive OEM freezer suspending the process, at the cost of extra battery use.
     */
    var keepAwake: Boolean
        get() = sp.getBoolean(KEY_KEEP_AWAKE, false)
        set(value) {
            sp.edit().putBoolean(KEY_KEEP_AWAKE, value).apply()
        }

    /**
     * Queue downloads only while the active network is unmetered. Off by default: the user asked for
     * the file explicitly, so paused downloads would be surprising; when on, jobs stay pending until
     * Wi-Fi (or another unmetered network) returns.
     */
    var downloadWifiOnly: Boolean
        get() = sp.getBoolean(KEY_DOWNLOAD_WIFI_ONLY, false)
        set(value) {
            sp.edit().putBoolean(KEY_DOWNLOAD_WIFI_ONLY, value).apply()
        }

    companion object {
        private const val KEY_BOOT_START = "boot_start"
        private const val KEY_KEEP_AWAKE = "keep_awake"
        private const val KEY_DOWNLOAD_WIFI_ONLY = "download_wifi_only"
    }
}
