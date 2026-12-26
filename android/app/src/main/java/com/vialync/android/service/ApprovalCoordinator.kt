package com.vialync.android.service

import android.app.ActivityManager
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.os.Process
import androidx.core.app.NotificationCompat
import com.vialync.android.R

/** Coordinates the shared request store, approval UI, and per-request notifications. */
object ApprovalCoordinator {
    private const val CHANNEL_ID = "tunnel_approval"
    private const val NOTIFICATION_ID = 4101
    private const val NOTIFICATION_TAG_PREFIX = "forward-approval:"
    private const val APPROVAL_TIMEOUT_MS = 60_000L

    private val store = LocalApprovalStore(APPROVAL_TIMEOUT_MS)

    fun requestRawTcp(
        context: Context,
        connectionId: String,
        deviceId: String,
        localPort: Long,
        peer: String,
    ): Boolean = request(
        context,
        ApprovalRequest.create(
            kind = ApprovalKind.RAW_TCP,
            deviceId = deviceId,
            localPort = localPort,
            peer = peer,
            connectionId = connectionId,
        ),
    ) == ApprovalResult.APPROVED

    fun requestCredential(
        context: Context,
        deviceId: String,
        clientNonce: String,
        callerPackages: String,
    ): Boolean = request(
        context,
        ApprovalRequest.create(
            kind = ApprovalKind.CREDENTIAL,
            deviceId = deviceId,
            peer = callerPackages,
            clientNonce = clientNonce,
        ),
    ) == ApprovalResult.APPROVED

    internal fun pendingRequest(id: String): ApprovalRequest? = store.get(id)

    internal fun approve(context: Context, id: String): Boolean {
        val completed = store.approve(id)
        if (completed) cancelNotification(context, id)
        return completed
    }

    internal fun reject(context: Context, id: String): Boolean {
        val completed = store.reject(id)
        if (completed) cancelNotification(context, id)
        return completed
    }

    fun cancelAll(context: Context) {
        store.cancelAll().forEach { cancelNotification(context, it) }
    }

    private fun request(context: Context, approval: ApprovalRequest): ApprovalResult {
        if (!store.register(approval)) return ApprovalResult.UNKNOWN
        val appContext = context.applicationContext
        present(appContext, approval)
        return try {
            store.await(approval.id)
        } finally {
            cancelNotification(appContext, approval.id)
        }
    }

    private fun present(context: Context, approval: ApprovalRequest) {
        createChannel(context)
        val intent = TunnelApprovalActivity.createIntent(context, approval.id)
        val pendingIntent = PendingIntent.getActivity(
            context,
            approval.id.hashCode(),
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val title = context.getString(
            if (approval.kind == ApprovalKind.RAW_TCP) {
                R.string.approval_notif_raw_title
            } else {
                R.string.approval_notif_credential_title
            },
        )
        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_tunnel)
            .setContentTitle(title)
            .setContentText(context.getString(R.string.approval_notif_content, approval.deviceId))
            .setContentIntent(pendingIntent)
            .setFullScreenIntent(pendingIntent, true)
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setAutoCancel(false)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setTimeoutAfter(APPROVAL_TIMEOUT_MS)
            .build()
        val manager = context.getSystemService(NotificationManager::class.java)
        runCatching { manager.notify(notificationTag(approval.id), NOTIFICATION_ID, notification) }

        // A visible app may launch directly. Otherwise the high-importance notification and its
        // full-screen intent are the fallback under Android's background activity-start limits.
        if (isAppVisible(context)) {
            runCatching { context.startActivity(intent) }
        }
    }

    private fun createChannel(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            CHANNEL_ID,
            context.getString(R.string.approval_channel_name),
            NotificationManager.IMPORTANCE_HIGH,
        )
        manager.createNotificationChannel(channel)
    }

    private fun isAppVisible(context: Context): Boolean {
        val manager = context.getSystemService(ActivityManager::class.java)
        val process = manager.runningAppProcesses?.firstOrNull { it.pid == Process.myPid() }
        return process?.importance == ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND ||
            process?.importance == ActivityManager.RunningAppProcessInfo.IMPORTANCE_VISIBLE
    }

    private fun cancelNotification(context: Context, id: String) {
        context.getSystemService(NotificationManager::class.java)
            .cancel(notificationTag(id), NOTIFICATION_ID)
    }

    private fun notificationTag(id: String): String = NOTIFICATION_TAG_PREFIX + id
}
