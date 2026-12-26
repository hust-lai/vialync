package com.vialync.android.transfer

import com.vialync.android.core.Vlog

import android.content.Context
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.widget.Toast
import com.vialync.android.R
import com.vialync.android.core.GoClient
import com.vialync.android.service.TunnelService
import com.vialync.android.share.ShareIntake
import com.vialync.android.share.ShareQueue
import com.vialync.android.share.SharedFile
import goclient.FileProgressListener
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * In-app "upload any file" flow (computer agent's fixed upload root).
 *
 * The agent owns exactly ONE writable root (`vialync`, default ~/Downloads/Vialync and configurable
 * on the PC), so this controller never asks the user for a target directory: the picked files land in
 * that root by name. History is Go's transfers.json (`direction:"send"`, `targetPath` = name), the
 * foreground service keeps the process alive, and notifications reuse [TransferNotifier].
 */
object PathUploadController {

    private const val TAG = "PathUploadController"
    private const val MAX_SUFFIX = 20

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val mutex = Mutex()

    /** In-flight uploaders keyed by transfer id so the transfer list's 取消 button can abort them. */
    private val active = mutableMapOf<String, goclient.PathUploader>()

    /**
     * ANDROID-P2-18: ids the user cancelled, recorded BEFORE the uploader lookup. The uploader is created
     * asynchronously, so a cancel during that window must not be lost; it is consumed when the attempt starts.
     */
    private val cancelledIds = ConcurrentHashMap.newKeySet<String>()

    /** True while a batch is in flight; the foreground service consults this before stopping. */
    @Volatile
    var isActive: Boolean = false
        private set

    @Volatile private var abortBatch = false

    /** Aborts the given transfer; no-op for ids owned by the share-sheet flow or already finished. */
    fun cancel(transferId: String) {
        // ANDROID-P2-18: mark first so a cancel during uploader construction is not lost.
        cancelledIds.add(transferId)
        val uploader = synchronized(active) { active[transferId] } ?: return
        Vlog.i(TAG, "cancel id=$transferId")
        // Stop the rest of the batch too: "取消" on a multi-file pick means all of them.
        abortBatch = true
        runCatching { uploader.cancel() }
    }

    /**
     * ANDROID-P1-06: logout stops the batch (including the snapshot copy loop) and every in-flight
     * uploader, so an old account cannot keep writing to the agent after its token was revoked.
     */
    fun cancelAll() {
        abortBatch = true
        val current = synchronized(active) { active.values.toList() }
        current.forEach { runCatching { it.cancel() } }
    }

    fun upload(context: Context, go: GoClient, deviceId: String, deviceName: String, uris: List<Uri>) {
        if (uris.isEmpty()) return
        val app = context.applicationContext
        scope.launch {
            mutex.withLock { run(app, go, deviceId, deviceName, uris) }
        }
    }

    private suspend fun run(app: Context, go: GoClient, deviceId: String, deviceName: String, uris: List<Uri>) {
        if (!go.isLoggedIn()) {
            toast(app, app.getString(R.string.upload_not_logged_in))
            return
        }
        isActive = true
        abortBatch = false
        try {
            // Keep the process unfrozen while files are copied into cache and uploaded.
            if (TunnelService.start(app).isFailure) {
                toast(app, app.getString(R.string.service_start_failed))
                return
            }
            val intake = ShareIntake.snapshot(app, uris, shouldAbort = { abortBatch || !go.isLoggedIn() })
            intake.errors.forEach { toast(app, it) }
            var attempted = 0
            try {
                for (file in intake.files) {
                    if (abortBatch || !go.isLoggedIn()) break
                    uploadOne(app, go, deviceId, deviceName, file)
                    attempted++
                }
            } finally {
                // Snapshots of files the cancelled batch never attempted are ours to remove.
                if (abortBatch || !go.isLoggedIn()) {
                    ShareIntake.deleteSnapshots(app, intake.files.drop(attempted))
                }
            }
        } finally {
            isActive = false
            abortBatch = false
            TunnelService.evaluate()
        }
    }

    /** Uploads one snapshot; Go writes the terminal history record before OnDone fires. */
    private suspend fun uploadOne(
        app: Context,
        client: GoClient,
        deviceId: String,
        deviceName: String,
        file: SharedFile,
    ) {
        val id = UUID.randomUUID().toString()
        val created = System.currentTimeMillis()
        var path = file.name
        var attempt = 0
        var refreshedKey = false

        try {
            while (true) {
                val running = TransferRecord(
                    id = id,
                    accountId = ShareQueue.normalizeAccount(client.email()),
                    deviceId = deviceId,
                    deviceName = deviceName,
                    files = listOf(TransferFile(name = file.name, storedName = path, size = file.size)),
                    totalBytes = file.size,
                    transferredBytes = 0,
                    state = TransferFile.STATE_RUNNING,
                    createdAt = created,
                    updatedAt = now(),
                    direction = TransferRecord.DIRECTION_SEND,
                    rootId = "vialync",
                )
                // ANDROID-P2-18: cancelled while this attempt was still being prepared. No uploader is
                // constructed and no network work happens.
                if (id in cancelledIds) {
                    abortBatch = true
                    TransferController.removeLiveDownload(id)
                    TransferNotifier.finish(
                        app,
                        running.copy(state = TransferFile.STATE_CANCELLED, updatedAt = now()),
                    )
                    deleteSnapshot(file)
                    return
                }
                TransferController.putLiveDownload(running)
                TransferNotifier.progress(app, running)

                val uploader = withContext(Dispatchers.IO) {
                    runCatching {
                        val fd = ParcelFileDescriptor.open(
                            File(file.cachedPath),
                            ParcelFileDescriptor.MODE_READ_ONLY,
                        ).detachFd()
                        client.newPathUploaderForDevice(
                            deviceId,
                            id,
                            path,
                            file.name,
                            file.size,
                            File(file.cachedPath).lastModified(),
                            fd,
                        )
                    }.onFailure { Vlog.w(TAG, "create uploader failed: ${it.message}", "uploader_create_failed") }.getOrNull()
                }
                if (uploader == null) {
                    TransferController.removeLiveDownload(id)
                    toast(app, app.getString(R.string.upload_no_channel))
                    deleteSnapshot(file)
                    return
                }
                synchronized(active) { active[id] = uploader }

                // ANDROID-P2-18: the cancel (or a logout) landed during construction. Close without Start so
                // the descriptor and the session are released and nothing is dialed.
                if (id in cancelledIds || !client.isLoggedIn()) {
                    abortBatch = true
                    synchronized(active) { active.remove(id) }
                    runCatching { uploader.closeTimeout(TRANSFER_CLOSE_TIMEOUT_MS) }
                    val message = if (client.isLoggedIn()) "已取消" else "账号已退出，上传已取消"
                    TransferController.removeLiveDownload(id)
                    TransferNotifier.finish(
                        app,
                        running.copy(state = TransferFile.STATE_CANCELLED, error = message, updatedAt = now()),
                    )
                    deleteSnapshot(file)
                    return
                }

                val done = CompletableDeferred<Unit>()
                val lastActivity = AtomicLong(now())
                var completed = false
                var userCancelled = false
                try {
                    uploader.start(object : FileProgressListener {
                        override fun onProgress(fileIndex: Int, bytesDone: Long, total: Long) {
                            lastActivity.set(now())
                            val live = running.copy(
                                files = listOf(
                                    TransferFile(
                                        name = file.name,
                                        storedName = path,
                                        size = file.size,
                                        transferredBytes = bytesDone,
                                    ),
                                ),
                                transferredBytes = bytesDone,
                                updatedAt = now(),
                            )
                            TransferController.putLiveDownload(live)
                            TransferNotifier.progress(app, live)
                        }

                        override fun onDone() {
                            done.complete(Unit)
                        }
                    })
                    // ANDROID-P2-18: bounded wait; a cancel mark or a silent Go goroutine must not pin the
                    // mutex-protected batch (and the foreground service) forever.
                    completed = awaitUploadDone(done, { lastActivity.get() }, { id in cancelledIds })
                    userCancelled = id in cancelledIds
                } finally {
                    synchronized(active) { active.remove(id) }
                    if (!completed) runCatching { uploader.cancel() }
                    runCatching { uploader.closeTimeout(TRANSFER_CLOSE_TIMEOUT_MS) }
                }

                val state = uploader.state().ifBlank { TransferFile.STATE_FAILED }
                val code = uploader.errorCode()
                val error = uploader.error()

                // ANDROID-P2-18: Go stopped reporting progress. It was cancelled and closed (bounded) above;
                // report a terminal failure instead of leaving this upload busy forever.
                if (!completed && !userCancelled) {
                    TransferController.removeLiveDownload(id)
                    val message = "上传超时（长时间无进度）"
                    TransferNotifier.finish(
                        app,
                        running.copy(
                            state = TransferFile.STATE_FAILED,
                            error = message,
                            files = listOf(
                                TransferFile(
                                    name = file.name,
                                    storedName = path,
                                    size = file.size,
                                    state = TransferFile.STATE_FAILED,
                                    error = message,
                                ),
                            ),
                            updatedAt = now(),
                        ),
                    )
                    TransferController.refreshHistory()
                    toast(app, message)
                    deleteSnapshot(file)
                    return
                }

                // A user cancel is not a failure: Go persisted state=cancelled (or was stopped before it could),
                // just tell the user.
                if (state == TransferFile.STATE_CANCELLED || userCancelled) {
                    TransferController.removeLiveDownload(id)
                    TransferNotifier.finish(
                        app,
                        running.copy(state = TransferFile.STATE_CANCELLED, updatedAt = now()),
                    )
                    TransferController.refreshHistory()
                    toast(app, app.getString(R.string.upload_cancelled))
                    deleteSnapshot(file)
                    return
                }

                // The agent refuses to overwrite: retry with "name (n).ext" instead of losing data.
                if (code == ERR_FILE_EXISTS && attempt < MAX_SUFFIX) {
                    attempt++
                    path = suffixed(file.name, attempt)
                    Vlog.i(TAG, "name exists, retrying as $path")
                    continue
                }
                // A rotated/revoked Access Key is refreshed once, mirroring the share-sheet path.
                if (state != TransferFile.STATE_DONE && !refreshedKey &&
                    error.contains("access denied", ignoreCase = true)
                ) {
                    refreshedKey = true
                    runCatching { withContext(Dispatchers.IO) { client.refreshAccessKey(deviceId) } }
                    continue
                }

                TransferController.removeLiveDownload(id)
                val terminal = running.copy(
                    state = state,
                    errorCode = code,
                    error = error.takeIf { it.isNotBlank() },
                    route = uploader.route(),
                    transferredBytes = if (state == TransferFile.STATE_DONE) file.size else 0,
                    files = listOf(
                        TransferFile(
                            name = file.name,
                            storedName = uploader.storedName().ifBlank { path },
                            size = file.size,
                            state = state,
                            errorCode = code,
                            error = error.takeIf { it.isNotBlank() },
                            transferredBytes = if (state == TransferFile.STATE_DONE) file.size else 0,
                        ),
                    ),
                    updatedAt = now(),
                )
                TransferNotifier.finish(app, terminal)
                TransferController.refreshHistory()
                toast(
                    app,
                    if (state == TransferFile.STATE_DONE) {
                        app.getString(R.string.upload_done, terminal.files.first().storedName)
                    } else {
                        app.getString(R.string.upload_failed, fileErrorText(code, error) ?: "未知错误")
                    },
                )
                deleteSnapshot(file)
                return
            }
        } finally {
            cancelledIds.remove(id)
        }
    }

    /** Adds a numeric suffix before the extension so an existing remote file is never overwritten. */
    private fun suffixed(name: String, n: Int): String {
        val dot = name.lastIndexOf('.')
        return if (dot > 0) "${name.substring(0, dot)} ($n)${name.substring(dot)}" else "$name ($n)"
    }

    private fun deleteSnapshot(file: SharedFile) {
        runCatching { File(file.cachedPath).delete() }
        runCatching { File(file.cachedPath).parentFile?.delete() }
    }

    private fun toast(app: Context, message: String) {
        Handler(Looper.getMainLooper()).post {
            Toast.makeText(app, message, Toast.LENGTH_SHORT).show()
        }
    }

    private fun now(): Long = System.currentTimeMillis()

    private const val ERR_FILE_EXISTS = 23
}
