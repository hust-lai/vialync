package com.vialync.android.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.vialync.android.VialyncApp
import com.vialync.android.system.NativeAbi

/**
 * Restores persistent forwards after boot, only when the user kept autostart enabled.
 *
 * MUST listen to BOOT_COMPLETED, never LOCKED_BOOT_COMPLETED: the Go core stores the
 * machine identity/token under filesDir (credential-encrypted storage), which is only
 * available after the user's first unlock — exactly when a non-directBootAware
 * BOOT_COMPLETED is delivered. Switching to LOCKED_BOOT_COMPLETED would require
 * device-protected storage / Keystore and break the single-source-of-truth design.
 * Known trade-off, not a bug: the device stays unreachable between reboot and first unlock.
 */
class BootReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        // ANDROID-P2-09: a device without the bundled ABIs cannot run the Go core; VialyncApp skipped its
        // initialization, so never touch app.go/settings here.
        if (!NativeAbi.isSupported()) return
        val app = context.applicationContext as VialyncApp
        if (!app.settings.bootStart) return
        // ANDROID-P1-12: startup state was untrusted (damaged config/forwards/identity) and the client is in
        // read-only safe mode — never bring tunnels up on boot from state we could not read.
        if (app.go.safeMode()) return
        if (!app.go.isLoggedIn()) return
        if (app.go.persistentDeviceIds().isEmpty()) return
        TunnelService.start(context).onFailure {
            // No UI at boot: the next app start surfaces the diagnostic; never crash the receiver.
        }
    }
}
