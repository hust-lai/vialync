package com.vialync.android.transfer

import com.vialync.android.core.Vlog

import android.content.Context
import android.os.ParcelFileDescriptor
import com.vialync.android.core.GoClient
import com.vialync.android.service.TunnelService
import com.vialync.android.share.ShareIntake
import com.vialync.android.share.ShareQueue
import com.vialync.android.share.SharedFile
import goclient.FileProgressListener
import goclient.FileUploader
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * Transfer center (M1-3).
 *
 * Shared files are snapshotted into cacheDir by the share sheet ([ShareIntake]) and handed to this
 * controller through the durable [ShareQueue]. Batches are uploaded strictly one at a time over the
 * goclient Uploader (one file tunnel per batch, `PutFiles` underneath).
 *
 * History is Go's: `Client.ListTransfersJSON()` is read here and Go remains the sole writer of
 * `<filesDir>/.vialync/transfers.json`. A batch in flight is additionally held in memory ([live]) so
 * progress ticks are instant and the row never flickers while the terminal record is being written.
 * Once Go reports the terminal state the live copy is dropped and the Go record takes over.
 *
 * Queue state drives retries: a failed/cancelled batch keeps its entry (and snapshot), so
 * [retry] resumes from the agent's committed offset and [sendAgain] forces `restart=true`.
 */
object TransferController {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val drainMutex = Mutex()
    private val _records = MutableStateFlow<List<TransferRecord>>(emptyList())
    val records: StateFlow<List<TransferRecord>> = _records.asStateFlow()

    /** Transfer ids whose queue entry still exists, i.e. the row can be retried / sent again. */
    private val _retryable = MutableStateFlow<Set<String>>(emptySet())
    val retryable: StateFlow<Set<String>> = _retryable.asStateFlow()

    private val liveLock = Any()
    private val live = LinkedHashMap<String, TransferRecord>()

    @Volatile
    private var draining = false
    /** ANDROID-P1-06: bumped by logout; a drain started under an older number stops immediately. */
    private val generation = java.util.concurrent.atomic.AtomicInteger()
    private val uploaders = ConcurrentHashMap<String, FileUploader>()
    private val restartNext = ConcurrentHashMap.newKeySet<String>()
    private val deviceNames = ConcurrentHashMap<String, String>()

    /**
     * ANDROID-P2-18: ids the user cancelled, recorded BEFORE looking up the live uploader. The uploader for
     * a batch is created asynchronously, so a cancel during that window would previously find no object and
     * be lost; the flag is consumed (and cleared) when the attempt actually starts, which turns it into a
     * zero-network cancellation.
     */
    private val cancelledIds = ConcurrentHashMap.newKeySet<String>()

    private lateinit var app: Context
    private var go: GoClient? = null
    private var historyProvider: (() -> String?)? = null
    private var remoteRecords: List<TransferRecord> = emptyList()
    private var queueIds: Set<String> = emptySet()
    private var started = false
    /** Captured before Go clears the token; finishLogout still needs it for account-scoped cleanup. */
    @Volatile
    private var logoutAccount: String = ""

    /**
     * @param go the logged-in bridge; uploads go through its Uploader.
     * @param historyProvider returns Go's `ListTransfersJSON()` document. It is invoked on the IO
     *   dispatcher; failures are treated as an empty history (Go also quarantines corrupt files).
     */
    fun init(context: Context, go: GoClient? = null, historyProvider: (() -> String?)? = null) {
        if (started) return
        started = true
        app = context.applicationContext
        this.go = go
        this.historyProvider = historyProvider
        TransferNotifier.ensureChannel(app)

        scope.launch {
            refreshLocked(coldStart = true)
            // Maintenance is account-scoped and fail-closed when the index cannot be read. It must not
            // turn a corrupt/unknown index into an empty protected set and delete the only snapshots.
            val account = currentAccount()
            if (account.isNotBlank()) {
                runCatching {
                    reconcileColdStart()
                    ShareIntake.deleteSnapshots(app, ShareQueue.removeExpired(app, account))
                    val protectedPaths = try {
                        // Cache reclamation is global: protect every account's live references, not
                        // just the current one, while expiry/pruning above stays account-scoped.
                        ShareQueue.snapshotPathsAll(app)
                    } catch (t: Throwable) {
                        Vlog.w(TAG, "snapshot index unreadable; cache sweep skipped: ${t.message}", "share_index_read_failed")
                        return@runCatching
                    }
                    ShareIntake.cleanupExpired(app, protectedPaths)
                    ShareQueue.dropMissingSnapshots(app, account)
                }.onFailure {
                    Vlog.w(TAG, "share queue maintenance skipped: ${it.message}", "share_maintenance_failed")
                }
            }
            snapshotQueueIds()
            publish()
            drain()
        }
    }

    /** True while a batch is in flight. The foreground service consults this before stopping, so an
     * upload started from the share sheet survives the user leaving the app or the screen turning off.
     * The drain loop itself counts as active: a queue may hold several batches and the service must
     * live across the gap between them.
     */
    val isActive: Boolean
        get() = draining ||
            synchronized(liveLock) { live.values.any { it.state == TransferFile.STATE_RUNNING } } ||
            DownloadController.isActive

    /** Rebinds account-scoped queues after login; download recovery uses the persisted account id. */
    fun onLogin() {
        if (!started) return
        // Do not keep the previous account's history on screen while the new account's disk read is in flight.
        remoteRecords = emptyList()
        deviceNames.clear()
        synchronized(liveLock) { live.clear() }
        queueIds = emptySet()
        _retryable.value = emptySet()
        publish()
        DownloadController.restoreForLogin()
        refreshHistory()
        kick()
    }

    /** Registers a display name for a device that only appears as an id in Go's history. */
    fun registerDeviceName(deviceId: String, name: String) {
        if (deviceId.isNotBlank() && name.isNotBlank()) deviceNames[deviceId] = name
    }

    /** Publishes/updates a download's live progress record (Go's history takes over at terminal). */
    fun putLiveDownload(rec: TransferRecord) = putLive(rec)

    fun removeLiveDownload(id: String) = removeLive(id)

    /** Called after a share was enqueued; harmless to call repeatedly. */
    fun kick() {
        // ANDROID-P1-06: never start a drain for a logged-out client (the queue belongs to the account).
        if (started && go?.isLoggedIn() == true) scope.launch { drain() }
    }

    /**
     * ANDROID-P1-06, first half of Logout: fence off the current account generation and cancel every
     * uploader/download so nothing can open a new tunnel while Go revokes the token.
     */
    fun prepareLogout() {
        logoutAccount = currentAccount()
        deviceNames.clear()
        generation.incrementAndGet()
        uploaders.values.forEach { runCatching { it.cancel() } }
        uploaders.clear()
        restartNext.clear()
        cancelledIds.clear()
        DownloadController.cancelAll()
        PathUploadController.cancelAll()
        synchronized(liveLock) { live.clear() }
        _retryable.value = emptySet()
    }

    /**
     * ANDROID-P1-06, second half of Logout: drop the account's queued batches and their cached
     * snapshots so a later login never drains them, and republish the (kept) transfer history.
     */
    fun finishLogout(context: Context) {
        // GoClient clears its token before calling this, so capture the account at prepareLogout time.
        val account = logoutAccount
        try {
            if (account.isBlank()) {
                throw IllegalStateException("cannot clean share queue without an account identity")
            }
            val own = ShareQueue.clearAll(context, account)
            // Delete only this account's indexed snapshots. Other accounts and unowned legacy rows stay
            // in the index and protect their batches; an unreadable index aborts the orphan sweep.
            ShareIntake.deleteSnapshots(context, own)
            val protectedPaths = ShareQueue.snapshotPathsAll(context)
            ShareIntake.cleanupExpired(
                context = context,
                protectedPaths = protectedPaths,
                ttlMs = -1L,
                maxBytes = Long.MAX_VALUE,
            )
        } finally {
            synchronized(liveLock) { live.clear() }
            queueIds = emptySet()
            _retryable.value = emptySet()
            logoutAccount = ""
            refreshHistory()
        }
    }

    /** Re-reads Go's history (e.g. after returning to the foreground). */
    fun refreshHistory() {
        if (!started) return
        scope.launch {
            // Logout has fenced the old generation; do not let a late history/queue read repopulate UI.
            if (logoutAccount.isNotBlank()) return@launch
            refreshLocked(coldStart = false)
            if (logoutAccount.isNotBlank()) return@launch
            snapshotQueueIds()
        }
    }

    /** Stops the batch in flight; the agent keeps its .part, so a later [retry] resumes it. */
    fun cancel(id: String) {
        Vlog.i(TAG, "cancel id=$id")
        // ANDROID-P2-18: mark first. The uploader may not exist yet (the batch is still being constructed),
        // in which case the attempt sees the flag and cancels without opening a tunnel.
        cancelledIds.add(id)
        uploaders[id]?.let { runCatching { it.cancel() } }
        // Downloads keep their own cancel handle; in-app path uploads register theirs here.
        DownloadController.cancel(id)
        PathUploadController.cancel(id)
    }

    /** Resumes a failed/cancelled batch from the agent's committed offset. */
    fun retry(id: String) = requeue(id, restart = false)

    /** Resends a failed/cancelled batch from offset 0 (`restart=true` drops the agent's .part). */
    fun sendAgain(id: String) = requeue(id, restart = true)

    private fun requeue(id: String, restart: Boolean) {
        if (!started) return
        val account = currentAccount()
        if (account.isBlank()) return
        // A retry is an explicit new attempt: drop any cancel mark left by the previous one.
        cancelledIds.remove(id)
        scope.launch {
            if (DownloadController.retry(id, restart)) {
                snapshotQueueIds()
                publish()
                return@launch
            }
            if (!ShareQueue.exists(app, account, id)) return@launch
            if (restart) restartNext.add(id)
            ShareQueue.setState(app, account, id, ShareQueue.STATE_PENDING)
            snapshotQueueIds()
            publish()
            drain()
        }
    }

    private fun currentAccount(): String = ShareQueue.normalizeAccount(go?.email().orEmpty())

    /**
     * Cold start: a queue entry left in `pending` means the process died mid-batch. Mark it failed
     * (never replayed automatically — the user picks retry/send again) unless Go already recorded a
     * successful transfer with the same id.
     */
    private fun reconcileColdStart() {
        val account = currentAccount()
        if (account.isBlank()) return
        val doneIds = remoteRecords.filter { it.done }.map { it.id }.toSet()
        ShareQueue.pending(app, account).forEach { item ->
            val id = item.optString("id")
            if (id.isBlank()) return@forEach
            deviceNames[item.optString("deviceId")] = item.optString("deviceName")
            if (id in doneIds) ShareQueue.remove(app, account, id)
            else ShareQueue.setState(app, account, id, ShareQueue.STATE_FAILED)
        }
    }

    /** Serial drain: one batch at a time, oldest pending first. */
    private suspend fun drain() = drainMutex.withLock {
        val client = go
        if (client == null || !client.isLoggedIn()) return@withLock
        val gen = generation.get()
        val account = currentAccount()
        if (account.isBlank()) return@withLock
        draining = true
        try {
            snapshotQueueIds()
            while (true) {
                if (generation.get() != gen || account != currentAccount()) break
                val item = ShareQueue.pending(app, account).firstOrNull() ?: break
                val id = item.optString("id")
                // ANDROID-P2-06: an FGS the system refused cannot keep this upload alive; fail the
                // entry (retryable) instead of starting it, and stop draining the rest of the queue.
                if (TunnelService.start(app).isFailure) {
                    Vlog.w(TAG, "foreground service refused; download/upload queue paused", "fgs_start_rejected")
                    if (id.isNotBlank()) ShareQueue.setState(app, account, id, ShareQueue.STATE_FAILED)
                    break
                }
                if (id.isBlank()) {
                    ShareQueue.remove(app, account, id)
                    continue
                }
                val restart = restartNext.remove(id)
                deviceNames[item.optString("deviceId")] = item.optString("deviceName")
                val ok = process(item, restart)
                if (generation.get() != gen || account != currentAccount()) break
                if (ok) ShareQueue.remove(app, account, id) else ShareQueue.setState(app, account, id, ShareQueue.STATE_FAILED)
                refreshLocked(coldStart = false)
                snapshotQueueIds()
            }
        } finally {
            draining = false
            // Let the service re-evaluate: it stops itself once no forward and no transfer remain.
            TunnelService.evaluate()
        }
    }

    private suspend fun process(item: JSONObject, restart: Boolean): Boolean {
        val id = item.optString("id")
        val deviceId = item.optString("deviceId")
        val deviceName = item.optString("deviceName").ifBlank { deviceId }
        val files = parseFiles(item)
        if (files.isEmpty()) return false
        val total = files.sumOf { it.size }
        val created = item.optLong("createdAt").takeIf { it > 0 } ?: now()

        val rec = TransferRecord(
            id = id,
            accountId = currentAccount(),
            deviceId = deviceId,
            deviceName = deviceName,
            files = files.map { TransferFile(it.name, size = it.size) },
            totalBytes = total,
            transferredBytes = 0,
            state = TransferFile.STATE_RUNNING,
            createdAt = created,
            updatedAt = now(),
        )
        putLive(rec)
        TransferNotifier.progress(app, rec)
        Vlog.i(TAG, "start id=$id device=$deviceId files=${files.size} bytes=$total restart=$restart")

        val client = go
        if (client == null || !client.isLoggedIn()) {
            return failLocally(rec, "请先登录 vialync 后再发送文件")
        }
        files.firstOrNull { !ShareIntake.isManagedSnapshot(app, it.cachedPath) || !File(it.cachedPath).exists() }
            ?.let { missing ->
                return failLocally(rec, "缓存文件已丢失：${missing.name}")
            }

        // ANDROID-P1-13: a retry submits ONLY the files that are not already recorded as done. Matching is by
        // name because Go merges per-file entries by name, and the queue entry itself may already have been
        // trimmed to the unsent files after an earlier partial success.
        val prior = remoteRecords.firstOrNull { it.id == id }
        if (!restart && prior?.done == true) {
            TransferNotifier.finish(app, prior)
            ShareIntake.deleteSnapshots(app, files)
            return true
        }
        val doneNames = if (!restart) {
            prior?.files?.filter { it.state == TransferFile.STATE_DONE }?.map { it.name }?.toSet().orEmpty()
        } else {
            emptySet()
        }
        val sendIndexes = files.indices.filter { i -> files[i].name !in doneNames }
        if (sendIndexes.isEmpty()) {
            // Nothing left to send: the batch already landed.
            prior?.let { TransferNotifier.finish(app, it) }
            ShareIntake.deleteSnapshots(app, files)
            return true
        }
        val toSend = sendIndexes.map { files[it] }

        var finalRec = uploadOnce(client, rec, toSend, sendIndexes, restart) ?: return false
        if (isAccessDenied(finalRec)) {
            // The cached Access Key can be rotated/revoked between sessions; refresh once and retry.
            Vlog.i(TAG, "access denied, refreshing key and retrying once id=$id")
            runCatching { withContext(Dispatchers.IO) { client.refreshAccessKey(deviceId) } }
            finalRec = uploadOnce(client, rec, toSend, sendIndexes, restart) ?: return false
        }

        // Go wrote the terminal record before OnDone fired; drop the live copy and read it back.
        removeLive(id)
        refreshLocked(coldStart = false)
        val persisted = remoteRecords.firstOrNull { it.id == id }
        val goRec = persisted ?: finalRec
        Vlog.i(
            TAG,
            "terminal id=$id state=${goRec.state} route=${goRec.route} " +
                "code=${goRec.errorCode} err=${goRec.error} bytes=${goRec.progressBytes}/${goRec.totalBytes}",
        )
        TransferNotifier.finish(app, goRec)
        // ANDROID-P1-13: delete only the snapshots of files Go recorded as done, and only when the record
        // actually reached the history. A failed subset keeps its snapshot for the retry; an unpersisted
        // result deletes nothing.
        if (persisted != null) {
            val doneNames = persisted.files
                .filter { it.state == TransferFile.STATE_DONE }
                .map { it.name }
                .toSet()
            val doneSnapshots = files.filter { it.name in doneNames }
            if (doneSnapshots.isNotEmpty()) ShareIntake.deleteSnapshots(app, doneSnapshots)
            if (!persisted.done) {
                // Keep the queue entry consistent with the snapshots that remain: only the unsent files.
                ShareQueue.replaceFiles(app, rec.accountId.ifBlank { currentAccount() }, id, files.filter { it.name !in doneNames })
            }
            return persisted.done
        }
        return goRec.done
    }

    /**
     * One upload attempt: open the snapshots into Go, start the batch, wait for OnDone, then read the
     * terminal record back. Returns null when the attempt failed before Go could persist anything
     * (the user-facing failure is already reported by [failLocally]).
     */
    private suspend fun uploadOnce(
        client: GoClient,
        rec: TransferRecord,
        files: List<SharedFile>,
        fileIndexes: List<Int>,
        restart: Boolean,
    ): TransferRecord? {
        // ANDROID-P1-06: logout clears the token before this point; never open a tunnel afterwards.
        if (!client.isLoggedIn()) {
            failLocally(rec, "账号已退出，上传已取消")
            return null
        }
        // ANDROID-P2-18: the cancel may have arrived while this batch sat in the queue. Do not construct an
        // uploader (or touch the network) at all in that case.
        if (rec.id in cancelledIds) {
            cancelledIds.remove(rec.id)
            return cancelLocally(rec)
        }
        val uploader = withContext(Dispatchers.IO) {
            runCatching { client.newUploaderForDevice(rec.deviceId, rec.id, restart) }.getOrNull()
        } ?: run {
            failLocally(rec, "无法创建传输通道，请检查网络后重试")
            return null
        }

        uploaders[rec.id] = uploader
        if (!client.isLoggedIn()) {
            // The logout landed while the uploader was being created; it captured the old token, so drop it.
            uploaders.remove(rec.id)
            runCatching { uploader.closeTimeout(TRANSFER_CLOSE_TIMEOUT_MS) }
            failLocally(rec, "账号已退出，上传已取消")
            return null
        }
        // ANDROID-P2-18: same window as above, but the cancel landed after construction. Close without Start so
        // no session is opened.
        if (rec.id in cancelledIds) {
            uploaders.remove(rec.id)
            cancelledIds.remove(rec.id)
            runCatching { uploader.closeTimeout(TRANSFER_CLOSE_TIMEOUT_MS) }
            return cancelLocally(rec)
        }
        try {
            // ANDROID-P1-13: open every file first and stop at the FIRST failure. A partially filled batch must
            // never be started: it would upload a subset, show the batch as done and let the caller delete the
            // snapshots of the files that were never sent.
            val failures = LinkedHashMap<Int, String>()
            for ((idx, f) in files.withIndex()) {
                val err = runCatching {
                    // detachFd transfers ownership to Go: the descriptor must NOT be closed here.
                    val pfd = ParcelFileDescriptor.open(File(f.cachedPath), ParcelFileDescriptor.MODE_READ_ONLY)
                    val fd = pfd.detachFd()
                    uploader.addFile(fd, f.name, f.size, File(f.cachedPath).lastModified(), null)
                }.exceptionOrNull()
                if (err != null) {
                    failures[idx] = err.message ?: "无法读取文件"
                    break
                }
            }
            if (failures.isNotEmpty()) {
                // Closing a never-started uploader releases the descriptors already handed to Go, and no
                // network work happens.
                runCatching { uploader.closeTimeout(TRANSFER_CLOSE_TIMEOUT_MS) }
                val (idx, reason) = failures.entries.first()
                val name = files[idx].name
                failBeforeUpload(rec, fileIndexes[idx], "无法读取文件 $name：$reason")
                return null
            }

            val done = CompletableDeferred<Unit>()
            val lastActivity = AtomicLong(now())
            var completed = false
            var userCancelled = false
            try {
                uploader.start(object : FileProgressListener {
                    override fun onProgress(fileIndex: Int, bytesDone: Long, total: Long) {
                        lastActivity.set(now())
                        // Go indexes the SUBMITTED batch; map back to the queue's file list.
                        onProgress(rec.id, fileIndexes.getOrElse(fileIndex) { fileIndex }, bytesDone)
                    }

                    override fun onDone() {
                        done.complete(Unit)
                    }
                })
                // ANDROID-P2-18: bounded wait. A user cancel or a Go goroutine that stops reporting progress
                // must not pin the drain loop (and the foreground service) forever.
                completed = awaitUploadDone(done, { lastActivity.get() }, { rec.id in cancelledIds })
                userCancelled = rec.id in cancelledIds
            } finally {
                if (!completed) runCatching { uploader.cancel() }
                runCatching { uploader.closeTimeout(TRANSFER_CLOSE_TIMEOUT_MS) }
                uploaders.remove(rec.id)
                cancelledIds.remove(rec.id)
            }

            removeLive(rec.id)
            refreshLocked(coldStart = false)
            // Go writes the terminal record before OnDone (including its own cancel); prefer it.
            remoteRecords.firstOrNull { it.id == rec.id }?.let { return it }
            return rec.copy(
                state = when {
                    userCancelled -> TransferFile.STATE_CANCELLED
                    !completed -> TransferFile.STATE_FAILED
                    uploader.lastError().isBlank() -> TransferFile.STATE_DONE
                    else -> TransferFile.STATE_FAILED
                },
                error = when {
                    userCancelled -> "已取消"
                    !completed -> "上传超时（长时间无进度）"
                    uploader.lastError().isBlank() -> null
                    else -> uploader.lastError()
                },
                route = uploader.route(),
                updatedAt = now(),
            )
        } finally {
            uploaders.remove(rec.id)
        }
    }

    private fun isAccessDenied(rec: TransferRecord): Boolean {
        if (!rec.failed) return false
        val text = rec.error.orEmpty()
        return text.contains("access denied", ignoreCase = true) ||
            text.contains("access key revoked", ignoreCase = true)
    }

    private fun onProgress(id: String, fileIndex: Int, bytesDone: Long) {
        val updated = synchronized(liveLock) {
            val cur = live[id] ?: return
            // bytesDone already includes the resumed prefix, so it is the absolute offset.
            cur.copy(
                files = cur.files.mapIndexed { i, f ->
                    if (i == fileIndex) f.copy(transferredBytes = bytesDone, startOffset = 0) else f
                },
                updatedAt = now(),
            ).also { live[id] = it }
        }
        publish()
        TransferNotifier.progress(app, updated)
    }

    /**
     * ANDROID-P1-13: the batch was aborted BEFORE Start because one file could not be opened into Go. No
     * network work happened, the queue entry and every snapshot are kept, and the failing file is reported by
     * index so the UI can show which one it was.
     */
    private fun failBeforeUpload(rec: TransferRecord, failedIndex: Int, message: String): Boolean {
        Vlog.w(TAG, "add-file failed id=${rec.id} index=$failedIndex: $message", "upload_open_failed")
        val failed = rec.copy(
            state = TransferFile.STATE_FAILED,
            error = message,
            files = rec.files.mapIndexed { i, f ->
                f.copy(
                    state = TransferFile.STATE_FAILED,
                    error = if (i == failedIndex) message else "批次已中止",
                )
            },
            updatedAt = now(),
        )
        putLive(failed)
        TransferNotifier.finish(app, failed)
        return false
    }

    /** Terminal failure that never reached Go (not logged in, snapshot gone, tunnel unavailable). */
    private fun failLocally(rec: TransferRecord, message: String): Boolean {
        Vlog.w(TAG, "fail id=${rec.id} device=${rec.deviceId}: $message", "upload_failed")
        val failed = rec.copy(
            state = TransferFile.STATE_FAILED,
            error = message,
            files = rec.files.map { it.copy(state = TransferFile.STATE_FAILED, error = message) },
            updatedAt = now(),
        )
        putLive(failed)
        TransferNotifier.finish(app, failed)
        return false
    }

    /**
     * ANDROID-P2-18: a cancel that landed before Go was started. No tunnel is opened; the record is published
     * as cancelled and the queue entry stays retryable (the caller keeps the snapshots).
     */
    private fun cancelLocally(rec: TransferRecord): TransferRecord? {
        Vlog.i(TAG, "cancelled before start id=${rec.id}")
        val cancelled = rec.copy(
            state = TransferFile.STATE_CANCELLED,
            error = "已取消",
            files = rec.files.map { it.copy(state = TransferFile.STATE_CANCELLED, error = "已取消") },
            updatedAt = now(),
        )
        putLive(cancelled)
        TransferNotifier.finish(app, cancelled)
        return null
    }

    private suspend fun refreshLocked(coldStart: Boolean) {
        val account = currentAccount()
        val parsed = runCatching { historyProvider?.invoke() }
            .getOrNull()
            ?.let(::parseTransferHistory)
            ?: emptyList()
        // Discard a history read that completed after logout/account switch; otherwise the old
        // account's records could be published into the new account's StateFlow.
        if (account != currentAccount()) return
        // Go tags each new record with its account. Untagged legacy ownership cannot be proven, so do
        // not expose it alongside another account's history (T14); it remains on disk for migration.
        remoteRecords = if (account.isEmpty()) {
            emptyList()
        } else {
            parsed.filter { ShareQueue.normalizeAccount(it.accountId) == account }
        }
        if (coldStart) {
            remoteRecords = remoteRecords.map { it.interruptedFromColdStart() }
        }
        publish()
    }

    private fun putLive(rec: TransferRecord) {
        synchronized(liveLock) { live[rec.id] = rec }
        publish()
    }

    private fun removeLive(id: String) {
        synchronized(liveLock) { live.remove(id) }
        publish()
    }

    private fun snapshotQueueIds() {
        val account = currentAccount()
        val ids = if (account.isBlank()) {
            emptySet()
        } else {
            val arr = ShareQueue.readForAccount(app, account)
            (0 until arr.length()).mapNotNull { i ->
                arr.optJSONObject(i)?.optString("id")?.takeIf { it.isNotBlank() }
            }.toSet()
        }
        queueIds = ids
        _retryable.value = ids + DownloadController.retryableIds()
    }

    private fun publish() {
        val merged = LinkedHashMap<String, TransferRecord>()
        remoteRecords.forEach { merged[it.id] = withDeviceName(it) }
        DownloadController.queueRecords().forEach { queued ->
            merged[queued.id] = mergeDownloadRecord(merged[queued.id], queued)
        }
        val account = currentAccount()
        synchronized(liveLock) {
            live.values.filter {
                account.isNotBlank() && ShareQueue.normalizeAccount(it.accountId) == account
            }.forEach { rec -> merged[rec.id] = rec }
        }
        _records.value = merged.values
            .sortedByDescending { it.createdAt }
            .take(MAX_RECORDS)
    }

    /** Queue state owns recoverability/final destination; Go contributes the latest transferred prefix. */
    private fun mergeDownloadRecord(remote: TransferRecord?, queued: TransferRecord): TransferRecord {
        if (remote == null) return queued
        val progress = maxOf(remote.progressBytes, queued.progressBytes).coerceAtMost(
            queued.totalBytes.takeIf { it > 0 } ?: Long.MAX_VALUE,
        )
        return queued.copy(
            route = queued.route.ifBlank { remote.route },
            transferredBytes = progress,
            finalPath = queued.finalPath.ifBlank { remote.finalPath },
            targetUri = queued.targetUri.ifBlank { remote.targetUri },
            errorCode = if (queued.errorCode != 0) queued.errorCode else remote.errorCode,
            error = queued.error ?: remote.error,
            files = queued.files.map { file ->
                file.copy(transferredBytes = progress, resumeOffset = maxOf(file.resumeOffset, progress))
            },
        )
    }

    /** Go persists only `targetDeviceId`; the display name comes from the queue entry. */
    private fun withDeviceName(rec: TransferRecord): TransferRecord {
        if (rec.deviceName.isNotBlank()) return rec
        val name = deviceNames[rec.deviceId] ?: return rec
        return rec.copy(deviceName = name)
    }

    private fun parseFiles(item: JSONObject): List<SharedFile> {
        val arr = item.optJSONArray("files") ?: return emptyList()
        return (0 until arr.length()).mapNotNull { i ->
            val f = arr.optJSONObject(i) ?: return@mapNotNull null
            val path = f.optString("path")
            if (path.isBlank()) return@mapNotNull null
            SharedFile(
                name = f.optString("name"),
                size = f.optLong("size"),
                mime = f.optString("mime").takeIf { it.isNotBlank() && it != "null" },
                cachedPath = path,
                seekable = f.optBoolean("seekable"),
            )
        }
    }

    private fun now(): Long = System.currentTimeMillis()

    private const val MAX_RECORDS = 100
    private const val TAG = "TransferController"
}

/** ANDROID-P2-18: how long an upload may run without a single progress/completion callback before it is torn down. */
internal const val UPLOAD_STALL_TIMEOUT_MS = 10 * 60 * 1000L

/** ANDROID-P2-18: polling cadence while waiting for Go's OnDone, so a cancel mark is observed promptly. */
internal const val UPLOAD_POLL_INTERVAL_MS = 250L

/** ANDROID-P2-18: bound for Go's CloseTimeout after a cancel; false means the goroutine is still unwinding. */
internal const val TRANSFER_CLOSE_TIMEOUT_MS = 5_000

/**
 * ANDROID-P2-18: waits for a Go upload's OnDone, but never indefinitely. Returns false when the user cancelled
 * the transfer or when Go stopped reporting progress for [stallMs]; the caller then cancels Go and closes with
 * [TRANSFER_CLOSE_TIMEOUT_MS] instead of leaving the drain loop (and the foreground service) busy forever.
 */
internal suspend fun awaitUploadDone(
    done: CompletableDeferred<Unit>,
    lastActivityMs: () -> Long,
    isCancelled: () -> Boolean,
    stallMs: Long = UPLOAD_STALL_TIMEOUT_MS,
): Boolean {
    while (!done.isCompleted) {
        if (isCancelled()) return false
        val remaining = stallMs - (System.currentTimeMillis() - lastActivityMs())
        if (remaining <= 0L) return false
        withTimeoutOrNull(minOf(remaining, UPLOAD_POLL_INTERVAL_MS)) { done.await() }
    }
    return true
}
