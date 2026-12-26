package com.vialync.android

import com.vialync.android.core.Vlog

import android.app.Application
import com.vialync.android.core.GoClient
import com.vialync.android.core.KeystoreSecretProtector
import com.vialync.android.data.AppSettings
import com.vialync.android.system.NativeAbi
import com.vialync.android.transfer.DownloadController
import com.vialync.android.transfer.TransferController

class VialyncApp : Application() {

    lateinit var go: GoClient
        private set

    lateinit var settings: AppSettings
        private set

    /**
     * Non-fatal startup problems (damaged config/forwards/identity) as the Go client's JSON array.
     * ANDROID-P1-12: the app starts into the login screen or a read-only safe mode instead of crashing;
     * the UI reads this to explain why, and [GoClient.safeMode] gates every tunnel.
     */
    var startupIssuesJSON: String = "[]"
        private set

    override fun onCreate() {
        super.onCreate()
        // ANDROID-P2-09: never touch any Go class on an ABI the AAR does not ship — loading libgojni would
        // abort the process before the UI can explain the problem. MainActivity shows a blocking screen.
        if (!NativeAbi.isSupported()) return
        settings = AppSettings(this)
        // ANDROID-P3-01: install the Keystore protector before GoClient opens config/identity, so new
        // writes are sealed and legacy plaintext migrates on this load.
        KeystoreSecretProtector.install()
        // Eager init: config load + (first run) Noise keygen are fast local operations, and both
        // the UI and the boot receiver need the client before any forward restore.
        go = GoClient(this)
        startupIssuesJSON = go.startupIssuesJSON()
        if (go.safeMode()) Vlog.w("VialyncApp", "startup safe mode: $startupIssuesJSON", "startup_safe_mode")
        // Loads transfer history from Go (the sole writer of .vialync/transfers.json) and drains any
        // queue left by a prior share (cold-start recovery).
        TransferController.init(this, go) { go.listTransfersJSON() }
        // Download queue: live progress records feed the same history/notification surfaces.
        DownloadController.init(this, go, settings)
    }
}
