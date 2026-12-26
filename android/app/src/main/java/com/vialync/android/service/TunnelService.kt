package com.vialync.android.service

import com.vialync.android.core.Vlog

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.vialync.android.MainActivity
import com.vialync.android.R
import com.vialync.android.VialyncApp
import com.vialync.android.transfer.PathUploadController
import com.vialync.android.transfer.TransferController
import com.vialync.android.transfer.TransferFile
import goclient.ForwardAuthorizer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Foreground service keeping loopback forwards alive while the app is backgrounded.
 *
 * Started whenever any forward (on-demand or persistent) exists; stops itself once none remain.
 * On start it restores the persisted persistent set; on network regain the same idempotent restore
 * acts as the reconnect nudge (the Go probe loop also retries with backoff on its own).
 */
class TunnelService : Service() {

    private val tag = "TunnelService"
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var wakeLock: PowerManager.WakeLock? = null
    /** Serializes every wake-lock acquire/release; evaluators run on Go/coroutine threads too. */
    private val wakeLockLock = Any()
    private var lastNotifKey: String? = null
    private val forwardAuthorizer = object : ForwardAuthorizer {
        override fun authorizeForward(
            connectionID: String?,
            deviceID: String?,
            localPort: Long,
            peer: String?,
        ): Boolean = ApprovalCoordinator.requestRawTcp(
            context = applicationContext,
            connectionId = connectionID.orEmpty(),
            deviceId = deviceID.orEmpty(),
            localPort = localPort,
            peer = peer.orEmpty(),
        )
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        Vlog.i(tag, "onCreate")
        createChannel()
        // ANDROID-P2-06: an FGS start can be refused on API 31+ (background restrictions) or fail on a
        // missing service-type permission. That is a real, observable failure: do not pretend the
        // service is up, do not restore forwards, and stop immediately instead of crashing.
        if (!startInForeground()) {
            stopSelf()
            return
        }
        isRunning = true
        evaluator = {
            refreshNotification()
            syncWakeLock()
            maybeStopWhenIdle()
        }

        val app = application as VialyncApp
        app.go.setForwardAuthorizer(forwardAuthorizer)
        scope.launch {
            val n = app.go.restorePersistent()
            Vlog.i(tag, "restorePersistent on start -> $n forwards")
            refreshNotification()
            syncWakeLock()
        }
        scope.launch {
            app.go.events.collect {
                Vlog.i(tag, "event ${it.deviceId} state=${it.state} mode=${it.mode} err=${it.errMsg}")
                refreshNotification()
                syncWakeLock()
                maybeStopWhenIdle()
            }
        }
        // File transfers also run in this process (see TransferController), so the service notification
        // doubles as their progress surface and the service must not stop mid-batch.
        scope.launch {
            var wasActive = TransferController.isActive
            TransferController.records.collect {
                val active = TransferController.isActive
                refreshNotification()
                syncWakeLock()
                // Only evaluate shutdown on an active→idle transition: the flow's first emission happens
                // before restorePersistent() finishes, and stopping then would kill a boot-restored service.
                if (wasActive && !active) maybeStopWhenIdle()
                wasActive = active
            }
        }
        registerNetworkCallback()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Re-evaluate the wake lock when the user flips the setting while tunnels are live.
        syncWakeLock()
        return START_STICKY
    }

    override fun onDestroy() {
        Vlog.i(tag, "onDestroy")
        isRunning = false
        evaluator = null
        releaseWakeLock()
        networkCallback?.let {
            runCatching { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it) }
        }
        networkCallback = null
        val app = application as VialyncApp
        runCatching { app.go.setForwardAuthorizer(null) }
        ApprovalCoordinator.cancelAll(this)
        runCatching { app.go.stopAllForwards() }
        // Contract: the foreground service owns file tunnels, so stopping it must close them and
        // release the gomobile Java callback refs (idempotent; no-op until uploads exist).
        runCatching { app.go.closeAllFileSessions() }
        scope.cancel()
        super.onDestroy()
    }

    /**
     * The opt-in "keep awake" guard: hold a partial wake lock while the service has live forwards.
     * This gives some OEM freezers a reason to leave the process alone; it is deliberately off by
     * default because it prevents the CPU from sleeping.
     */
    private fun syncWakeLock() = synchronized(wakeLockLock) {
        val app = application as VialyncApp
        val want = app.settings.keepAwake &&
            (app.go.listForwards().isNotEmpty() || TransferController.isActive)
        if (want && wakeLock == null) {
            val pm = getSystemService(PowerManager::class.java)
            val lock = runCatching {
                pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "vialync:tunnels").apply {
                    setReferenceCounted(false)
                    acquire()
                }
            }.getOrElse { t ->
                Vlog.w(tag, "wake lock acquire failed: ${t.javaClass.simpleName}", "wake_lock_failed")
                return@synchronized
            }
            wakeLock = lock
            wakeLockHeld = true
            Vlog.i(tag, "wake lock acquired")
        } else if (!want && wakeLock != null) {
            releaseWakeLockLocked()
        }
    }

    private fun releaseWakeLock() = synchronized(wakeLockLock) { releaseWakeLockLocked() }

    private fun releaseWakeLockLocked() {
        val lock = wakeLock ?: return
        wakeLock = null
        wakeLockHeld = false
        runCatching { if (lock.isHeld) lock.release() }
        Vlog.i(tag, "wake lock released")
    }

    /** Returns false when the system refused to promote the service to foreground. */
    private fun startInForeground(): Boolean = try {
        ServiceCompat.startForeground(this, NOTIF_ID, buildNotification(), foregroundServiceType())
        lastStartError = null
        true
    } catch (t: Exception) {
        // ForegroundServiceStartNotAllowedException (API 31+), missing service-type permission,
        // MissingForegroundServiceTypeException (API 34) or a notification/RemoteServiceException.
        lastStartError = t.javaClass.simpleName
        Vlog.w(tag, "startForeground failed: ${t.javaClass.simpleName}", "fgs_foreground_failed")
        false
    }

    private fun foregroundServiceType(): Int = when {
        Build.VERSION.SDK_INT >= 34 -> ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        Build.VERSION.SDK_INT >= 29 -> ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
        else -> 0
    }

    private fun createChannel() {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, getString(R.string.channel_name), NotificationManager.IMPORTANCE_LOW),
        )
    }

    private fun buildNotification(): Notification {
        val app = application as VialyncApp
        val forwards = app.go.listForwards()
        val connected = forwards.count { it.state == "connected" }
        val persistent = forwards.count { it.persistent }
        val active = TransferController.records.value.firstOrNull { it.state == TransferFile.STATE_RUNNING }
        val pct = if (active != null && active.totalBytes > 0) {
            (active.progressBytes * 100 / active.totalBytes).toInt().coerceIn(0, 100)
        } else 0
        val text = when {
            active != null -> getString(
                R.string.notif_transfer,
                active.deviceName.ifBlank { active.deviceId },
                pct,
            )
            forwards.isEmpty() -> getString(R.string.notif_no_tunnels)
            else -> getString(R.string.notif_tunnels, connected, forwards.size, persistent)
        }
        val pi = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_tunnel)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(publicNotification())
            .setContentIntent(pi)
            .apply {
                if (active != null) {
                    setProgress(100, pct, false)
                    setSubText(getString(R.string.notif_transfer_title))
                }
            }
            .build()
    }

    /** ANDROID-P3-02: lock-screen summary without device names, file names or errors. */
    private fun publicNotification(): Notification = NotificationCompat.Builder(this, CHANNEL_ID)
        .setSmallIcon(R.drawable.ic_stat_tunnel)
        .setContentTitle(getString(R.string.app_name))
        .setContentText(getString(R.string.notif_public_service))
        .build()

    private fun refreshNotification() {
        val nm = getSystemService(NotificationManager::class.java)
        val n = buildNotification()
        // Progress ticks arrive every ~200ms; skip identical frames (same percent) to avoid churn.
        val key = n.extras.getCharSequence(Notification.EXTRA_TEXT)?.toString().orEmpty()
        if (key == lastNotifKey) return
        lastNotifKey = key
        nm.notify(NOTIF_ID, n)
    }

    private fun maybeStopWhenIdle() {
        val app = application as VialyncApp
        // Only running forwards or a live upload keep the service alive. The persistent set is NOT
        // consulted: after logout StopAllForwards empties the forwards while the persisted persistent
        // IDs remain, and keeping the service up then would leave a zombie notification.
        if (app.go.listForwards().isEmpty() && !TransferController.isActive && !PathUploadController.isActive) {
            stopSelf()
        }
    }

    private fun registerNetworkCallback() {
        val cm = getSystemService(ConnectivityManager::class.java)
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                Vlog.i(tag, "network onAvailable $network")
                val app = application as VialyncApp
                scope.launch { app.go.restorePersistent() }
            }
            override fun onLost(network: Network) {
                Vlog.i(tag, "network onLost $network")
            }
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                val bandwidthDown = caps.linkDownstreamBandwidthKbps
                val bandwidthUp = caps.linkUpstreamBandwidthKbps
                Vlog.i(tag, "network caps $network down=${bandwidthDown}kbps up=${bandwidthUp}kbps")
            }
        }
        cm.registerNetworkCallback(request, callback)
        networkCallback = callback
    }

    companion object {
        const val CHANNEL_ID = "tunnel"
        const val NOTIF_ID = 1

        /** True while the foreground service is alive (read by the keep-alive diagnostics). */
        @Volatile
        var isRunning: Boolean = false
            private set

        /** True while the opt-in partial wake lock is held. */
        @Volatile
        var wakeLockHeld: Boolean = false
            private set

        /**
         * Last foreground-service start failure (exception class name), observable by the settings
         * diagnostics and callers. Notification permission being denied is NOT a start failure.
         */
        @Volatile
        var lastStartError: String? = null
            private set

        /** Starts (or nudges) the service; a false result means the system refused the start. */
        fun start(context: Context): Result<Unit> {
            val intent = Intent(context, TunnelService::class.java)
            return runCatching {
                ContextCompat.startForegroundService(context, intent)
                Unit
            }.onFailure { t ->
                lastStartError = t.javaClass.simpleName
            }
        }

        /**
         * Re-check whether the service is still needed. Called when the transfer drain finishes, so an
         * idle transition that does not change the history flow still stops the service.
         */
        fun evaluate() {
            evaluator?.invoke()
        }

        /** Set while the service is alive; avoids a background start just to ask it to re-evaluate. */
        @Volatile
        private var evaluator: (() -> Unit)? = null
    }
}
