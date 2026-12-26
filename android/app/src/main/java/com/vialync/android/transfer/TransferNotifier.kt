package com.vialync.android.transfer

import android.Manifest
import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.vialync.android.MainActivity
import com.vialync.android.R

/** Progress/done notifications for transfers. No-op when the user has not granted notifications. */
object TransferNotifier {

    private const val CHANNEL = "file_transfers"
    private const val CHANNEL_NAME = "文件传输"

    fun ensureChannel(context: Context) {
        if (Build.VERSION.SDK_INT < 26) return
        val mgr = context.getSystemService(NotificationManager::class.java) ?: return
        // ANDROID-P3-02: keep device names/file names off the lock screen by default; the user can
        // still raise the channel visibility in system settings.
        mgr.createNotificationChannel(
            NotificationChannel(CHANNEL, CHANNEL_NAME, NotificationManager.IMPORTANCE_LOW).apply {
                description = "手机与电脑之间的文件传输进度"
                setShowBadge(false)
                lockscreenVisibility = Notification.VISIBILITY_PRIVATE
            },
        )
    }

    // canNotify() performs the runtime POST_NOTIFICATIONS check; lint cannot see through it.
    @SuppressLint("MissingPermission")
    fun progress(context: Context, record: TransferRecord) {
        if (!canNotify(context)) return
        val done = record.progressBytes
        val pct = if (record.totalBytes > 0) {
            (done * 100 / record.totalBytes).toInt().coerceIn(0, 100)
        } else 0
        val device = record.deviceName.ifBlank { record.deviceId }
        val title = if (record.receiving) {
            context.getString(R.string.transfer_notif_receiving, device)
        } else {
            context.getString(R.string.transfer_notif_sending, device)
        }
        val text = context.getString(
            R.string.transfer_notif_progress,
            humanSize(done),
            humanSize(record.totalBytes),
        )
        val n = NotificationCompat.Builder(context, CHANNEL)
            .setSmallIcon(
                if (record.receiving) android.R.drawable.stat_sys_download else android.R.drawable.stat_sys_upload,
            )
            .setContentTitle(title)
            .setContentText(text)
            .setProgress(100, pct, false)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(publicNotification(context, R.string.notif_public_progress))
            .setContentIntent(openApp(context))
            .build()
        runCatching { NotificationManagerCompat.from(context).notify(notifId(record.id), n) }
    }

    @SuppressLint("MissingPermission")
    fun finish(context: Context, record: TransferRecord) {
        if (!canNotify(context)) return
        val ok = record.done
        val device = record.deviceName.ifBlank { record.deviceId }
        val title = context.getString(
            when {
                record.receiving && ok -> R.string.transfer_notif_received
                record.receiving -> R.string.transfer_notif_receive_failed
                ok -> R.string.transfer_notif_done
                else -> R.string.transfer_notif_failed
            },
            device,
        )
        val text = (if (!ok && record.errorCode != 0) {
            fileErrorText(record.errorCode, record.error)
        } else {
            record.error ?: record.files.firstOrNull()?.name
        }).orEmpty()
        val n = NotificationCompat.Builder(context, CHANNEL)
            .setSmallIcon(if (ok) android.R.drawable.stat_sys_download_done else android.R.drawable.stat_notify_error)
            .setContentTitle(title)
            .setContentText(text)
            .setAutoCancel(true)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(publicNotification(context, R.string.notif_public_finish))
            .setContentIntent(openApp(context))
            .build()
        runCatching {
            val mgr = NotificationManagerCompat.from(context)
            mgr.cancel(notifId(record.id))
            mgr.notify(notifId(record.id) + 1, n)
        }
    }

    private fun canNotify(context: Context): Boolean {
        if (!NotificationManagerCompat.from(context).areNotificationsEnabled()) return false
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            return false
        }
        return true
    }

    /** Lock-screen variant: no device name, file name, path or raw error. */
    private fun publicNotification(context: Context, textRes: Int): Notification =
        NotificationCompat.Builder(context, CHANNEL)
            .setSmallIcon(com.vialync.android.R.drawable.ic_stat_tunnel)
            .setContentTitle(context.getString(com.vialync.android.R.string.app_name))
            .setContentText(context.getString(textRes))
            .build()

    private fun openApp(context: Context): PendingIntent = PendingIntent.getActivity(
        context,
        0,
        Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
    )

    private fun notifId(id: String): Int = id.hashCode() and 0x0FFFFFFF
}
