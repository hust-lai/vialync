package com.vialync.android.transfer

import com.vialync.android.core.Vlog

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import com.vialync.android.R
import com.vialync.android.core.GoClient
import com.vialync.android.data.AppSettings
import com.vialync.android.remote.DownloadItem
import com.vialync.android.service.TunnelService
import java.io.File
import java.util.ArrayDeque
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit

/**
 * Durable, account-scoped download queue. Every state change is persisted before it is published to
 * memory; a retry keeps the original transfer id and therefore the same `.part` and Go history row.
 */
object DownloadController {

    private const val TAG = "DownloadController"
    private const val MAX_CONCURRENT = 2
    private const val NETWORK_DEBOUNCE_MS = 400L

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val drainMutex = Mutex()
    private val semaphore = Semaphore(MAX_CONCURRENT)
    private val queueLock = Any()
    private val pending = ArrayDeque<DownloadJob>()
    private val cancels = ConcurrentHashMap<String, () -> Unit>()
    private val jobs = ConcurrentHashMap<String, DownloadJob>()

    /** ANDROID-P2-03: a terminal outcome is published exactly once per attempt. */
    private val finished = ConcurrentHashMap.newKeySet<String>()

    /** ANDROID-P1-09: transfers stopped only by the network policy are re-queued as waiting. */
    private val policyCancelled = ConcurrentHashMap.newKeySet<String>()
    private val networkKickToken = java.util.concurrent.atomic.AtomicLong()

    private lateinit var app: Context
    private lateinit var store: DownloadQueueStore
    private var go: GoClient? = null
    private var settings: AppSettings? = null
    private var started = false

    @Volatile
    private var active = false

    /** ANDROID-P1-06: incremented by logout so a drain that already started cannot pick up more work. */
    @Volatile
    private var generation = 0

    /** True while queued or running downloads exist (keeps the foreground service alive). */
    val isActive: Boolean
        get() = active || synchronized(queueLock) { pending.isNotEmpty() }

    fun init(context: Context, go: GoClient, settings: AppSettings) {
        if (started) return
        started = true
        app = context.applicationContext
        this.go = go
        this.settings = settings
        store = DownloadQueueStore(File(app.filesDir, ".vialync/download_queue.json"))
        runCatching {
            val dropped = store.recoverInterrupted()
            if (dropped > 0) Vlog.w(TAG, "dropped $dropped jobs from an interrupted folder scan", "scan_recovery")
            DownloadStore.cleanupOrphans(DownloadStore.dir(app), store.allJobs())
        }.onFailure { Vlog.w(TAG, "download queue recovery failed: ${it.message}", "queue_recovery_failed") }
        restoreForLogin()
        runCatching {
            val cm = app.getSystemService(ConnectivityManager::class.java)
            cm.registerDefaultNetworkCallback(object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) = onNetworkChanged()

                override fun onLost(network: Network) = onNetworkChanged()

                override fun onCapabilitiesChanged(network: Network, capabilities: android.net.NetworkCapabilities) =
                    onNetworkChanged()
            })
        }
    }

    /** Reloads only the newly logged-in account. Interrupted jobs remain retryable, never auto-start. */
    fun restoreForLogin() {
        if (!started) return
        scope.launch {
            val account = currentAccount()
            if (account.isBlank()) return@launch
            val gen = generation
            val restored = runCatching { store.loadReady(account) }.getOrElse {
                Vlog.w(TAG, "cannot read download queue: ${it.message}", "queue_read_failed")
                return@launch
            }
            // Logout/account switch may happen while disk I/O is in flight; never publish A's rows into B.
            if (gen != generation || account != currentAccount()) return@launch
            jobs.clear()
            restored.forEach { job ->
                jobs[job.transferId] = job
                // A crash after queue DONE but before sidecar deletion leaves harmless duplicate metadata.
                // Clean it only for this exact transfer; failure keeps the sidecar and is retried later.
                if (job.state == DownloadJob.STATE_DONE && job.committedFinalPath.isNotBlank()) {
                    runCatching { DownloadStore.clear(DownloadStore.dir(app), job) }
                }
            }
            synchronized(queueLock) {
                pending.clear()
                restored.filter {
                    it.state == DownloadJob.STATE_PENDING &&
                        it.committedFinalPath.isBlank() &&
                        !hasUnresolvedCommitIntent(it)
                }.forEach(pending::addLast)
            }
            TransferController.refreshHistory()
            if (synchronized(queueLock) { pending.isNotEmpty() }) drain()
        }
    }

    /** Persistent records fill gaps before Go creates history and retain finalPath after local commit. */
    fun queueRecords(): List<TransferRecord> {
        val account = currentAccount()
        if (account.isBlank()) return emptyList()
        return jobs.values.filter { normalizeDownloadAccount(it.accountId) == account }.map { job ->
            if (job.state == DownloadJob.STATE_RETRYABLE && job.lastError == "下载记录写入失败") {
                // The queue may still hold the older RUNNING row. Show interrupted rather than a
                // misleading forever-running notification/history entry until the retry is persisted.
                record(job).copy(state = TransferRecord.STATE_INTERRUPTED)
            } else {
                record(job)
            }
        }
    }

    fun retryableIds(): Set<String> {
        val account = currentAccount()
        if (account.isBlank()) return emptySet()
        return jobs.values.filter {
            normalizeDownloadAccount(it.accountId) == account &&
                (it.state == DownloadJob.STATE_RETRYABLE || it.state == DownloadJob.STATE_CANCELLED)
        }.mapTo(mutableSetOf()) { it.transferId }
    }

    /** Queues one download per item; durable storage succeeds before any job enters memory. */
    fun enqueue(
        deviceId: String,
        deviceName: String,
        rootId: String,
        rootName: String,
        items: List<DownloadItem>,
    ): Int {
        if (!started || items.isEmpty()) return 0
        val account = currentAccount()
        if (account.isBlank()) return 0
        val created = now()
        val newJobs = items.map { e ->
            DownloadJob(
                transferId = UUID.randomUUID().toString(),
                accountId = account,
                deviceId = deviceId,
                deviceName = deviceName,
                rootId = rootId,
                rootName = rootName,
                sourcePath = e.sourcePath,
                name = e.name,
                size = e.size,
                mtime = e.mtime,
                destRel = e.destPath,
                state = DownloadJob.STATE_PENDING,
                createdAt = created,
                updatedAt = created,
            )
        }
        runCatching { store.upsertAll(newJobs) }.onFailure {
            Vlog.w(TAG, "cannot persist downloads: ${it.message}", "queue_write_failed")
            return 0
        }
        newJobs.forEach { jobs[it.transferId] = it }
        synchronized(queueLock) { pending.addAll(newJobs) }
        Vlog.i(TAG, "enqueue account=$account device=$deviceId files=${newJobs.size}")
        kick()
        return newJobs.size
    }

    /** Re-evaluates the queue (after enqueue, a network change, or toggling the Wi-Fi-only setting). */
    fun kick() {
        if (started && currentAccount().isNotBlank()) scope.launch { drain() }
    }

    /**
     * ANDROID-P1-10, first half: persists a folder scan before its first file is queued. Jobs of a
     * `scanning` batch are stored but never drained.
     */
    fun beginFolderBatch(batchId: String): Boolean {
        if (!started) return false
        val account = currentAccount()
        if (account.isBlank()) return false
        val ts = now()
        return runCatching {
            store.beginBatch(
                DownloadBatch(
                    batchId = batchId,
                    accountId = account,
                    state = DownloadBatch.STATE_SCANNING,
                    createdAt = ts,
                    updatedAt = ts,
                ),
            )
        }.onFailure { Vlog.w(TAG, "cannot persist folder batch $batchId: ${it.message}", "batch_write_failed") }.isSuccess
    }

    /** Persists one discovered file immediately, still inside the not-yet-ready batch. */
    fun enqueueDiscovered(
        batchId: String,
        deviceId: String,
        deviceName: String,
        rootId: String,
        rootName: String,
        item: DownloadItem,
    ): Boolean {
        val account = currentAccount()
        if (account.isBlank()) return false
        val ts = now()
        val job = DownloadJob(
            transferId = UUID.randomUUID().toString(),
            accountId = account,
            deviceId = deviceId,
            deviceName = deviceName,
            rootId = rootId,
            rootName = rootName,
            sourcePath = item.sourcePath,
            name = item.name,
            size = item.size,
            mtime = item.mtime,
            destRel = item.destPath,
            state = DownloadJob.STATE_PENDING,
            createdAt = ts,
            updatedAt = ts,
            batchId = batchId,
        )
        return runCatching { store.upsert(job) }
            .onSuccess { jobs[job.transferId] = job }
            .onFailure { Vlog.w(TAG, "cannot persist discovered file ${item.sourcePath}: ${it.message}", "batch_write_failed") }
            .isSuccess
    }

    /**
     * ANDROID-P1-10, second half: a completed scan marks the batch ready and only then queues its
     * jobs; any error drops the whole batch so a partial subset is never downloaded. Returns the
     * number of queued jobs.
     */
    fun finishFolderBatch(batchId: String, error: String?): Int {
        val account = currentAccount()
        if (account.isBlank()) return 0
        if (error != null) {
            runCatching { store.dropBatch(account, batchId) }
                .onFailure { Vlog.w(TAG, "cannot drop folder batch $batchId: ${it.message}", "batch_drop_failed") }
            jobs.entries.removeAll {
                normalizeDownloadAccount(it.value.accountId) == account && it.value.batchId == batchId
            }
            return 0
        }
        runCatching { store.markBatchReady(account, batchId) }
            .onFailure {
                Vlog.w(TAG, "cannot mark folder batch $batchId ready: ${it.message}", "batch_ready_failed")
                return 0
            }
        val ready = runCatching { store.loadReady(account) }
            .getOrDefault(emptyList())
            .filter { it.batchId == batchId && it.state == DownloadJob.STATE_PENDING }
        ready.forEach { jobs[it.transferId] = it }
        synchronized(queueLock) {
            ready.forEach { job ->
                pending.removeAll { it.transferId == job.transferId }
                pending.addLast(job)
            }
        }
        TransferController.refreshHistory()
        if (ready.isNotEmpty()) kick()
        return ready.size
    }

    /** Stops one queued or running download; the `.part` and sidecar stay for a later resume. */
    fun cancel(id: String) {
        val account = currentAccount()
        val job = jobs[id] ?: return
        if (account.isBlank() || normalizeDownloadAccount(job.accountId) != account) return
        val handler = cancels[id]
        if (handler != null) {
            handler.invoke()
            return
        }
        val removed = synchronized(queueLock) { pending.removeAll { it.transferId == id } }
        if (removed || job.state == DownloadJob.STATE_RUNNING || job.state == DownloadJob.STATE_PENDING) {
            persist(job.copy(state = DownloadJob.STATE_CANCELLED, updatedAt = now()))
            TransferController.refreshHistory()
        }
    }

    /** Retries a receive record through this controller instead of the ShareQueue upload path. */
    fun retry(id: String, restart: Boolean): Boolean {
        if (!started) return false
        val account = currentAccount()
        if (account.isBlank()) return false
        val stored = runCatching { store.get(account, id) }.getOrNull()
        val memory = jobs[id]?.takeIf { normalizeDownloadAccount(it.accountId) == account }
        // A failed upsert leaves an older RUNNING row on disk while memory already has the retryable
        // terminal state and exact committed path. Prefer the newer in-memory generation; after process
        // restart only the durable row exists and is used.
        val job = when {
            memory != null && (stored == null || memory.updatedAt >= stored.updatedAt) -> memory
            else -> stored
        } ?: return false
        if (job.state != DownloadJob.STATE_RETRYABLE && job.state != DownloadJob.STATE_CANCELLED) return false
        val updated = job.copy(
            state = DownloadJob.STATE_PENDING,
            updatedAt = now(),
            retryCount = job.retryCount + 1,
            lastErrorCode = 0,
            lastError = null,
            restartOnNextAttempt = restart,
        )
        runCatching { store.upsert(updated) }.onFailure {
            Vlog.w(TAG, "cannot persist retry id=$id: ${it.message}", "queue_write_failed")
            return false
        }
        jobs[id] = updated
        // A retried job is a new attempt and may publish its terminal outcome again.
        finished.remove(id)
        synchronized(queueLock) {
            pending.removeAll { it.transferId == id }
            pending.addLast(updated)
        }
        TransferController.refreshHistory()
        kick()
        return true
    }

    /** Logout deletes unstarted account work and cancels active downloads without crossing accounts. */
    fun cancelAll() {
        val account = currentAccount()
        generation++
        synchronized(queueLock) { pending.clear() }
        if (account.isNotBlank()) {
            runCatching { store.removePending(account) }
                .onFailure { Vlog.w(TAG, "cannot clear pending downloads: ${it.message}", "queue_write_failed") }
            jobs.entries.removeAll { it.value.accountId == account && it.value.state == DownloadJob.STATE_PENDING }
        }
        val handlers = cancels.values.toList()
        cancels.clear()
        handlers.forEach { runCatching { it() } }
        finished.clear()
        policyCancelled.clear()
        TransferController.refreshHistory()
    }

    private suspend fun drain() = drainMutex.withLock {
        val account = currentAccount()
        if (account.isBlank()) return@withLock
        val gen = generation
        active = true
        try {
            supervisorScope {
                while (true) {
                    if (gen != generation || account != currentAccount()) {
                        Vlog.i(TAG, "account changed, download queue stopped")
                        break
                    }
                    if (!allowsDownloads()) {
                        Vlog.i(TAG, "network policy forbids downloads, queue paused")
                        break
                    }
                    val job = synchronized(queueLock) { pending.pollFirst() } ?: break
                    launch { semaphore.withPermit { download(job, gen) } }
                }
            }
        } finally {
            active = false
            TunnelService.evaluate()
        }
    }

    private suspend fun download(job: DownloadJob, gen: Int) {
        val context = app
        if (gen != generation || job.accountId != currentAccount()) return
        if (jobs[job.transferId]?.state == DownloadJob.STATE_CANCELLED) return
        // ANDROID-P1-09: the slot may have been acquired after the active network changed; never open a
        // tunnel on a forbidden network.
        if (!allowsDownloads()) {
            defer(job, gen)
            return
        }
        val running = job.copy(state = DownloadJob.STATE_RUNNING, updatedAt = now())
        if (!persist(running)) {
            // Do not leave the in-memory job RUNNING after a failed queue write: it would hide the
            // retry action and could be treated as active after process recovery.
            val interrupted = job.copy(
                state = DownloadJob.STATE_RETRYABLE,
                updatedAt = now(),
                lastError = "下载记录写入失败",
            )
            jobs[job.transferId] = interrupted
            TransferController.refreshHistory()
            return
        }

        val total = job.size
        var rec = record(running).copy(
            state = TransferFile.STATE_RUNNING,
            files = listOf(TransferFile(name = job.name, size = total.coerceAtLeast(0))),
            updatedAt = now(),
        )
        // ANDROID-P2-06: without the foreground service the process can be frozen mid-transfer.
        // Fail this attempt observably (retryable, part kept) instead of starting a doomed tunnel.
        if (TunnelService.start(context).isFailure) {
            finish(
                job,
                rec,
                DownloadOutcome(
                    false,
                    false,
                    0,
                    context.getString(R.string.service_start_failed),
                    null,
                    0,
                ),
                gen,
            )
            return
        }
        TransferController.registerDeviceName(job.deviceId, job.deviceName)
        TransferController.putLiveDownload(rec)
        TransferNotifier.progress(context, rec)
        Vlog.i(TAG, "start id=${job.transferId} path=${job.sourcePath} size=$total")

        val client = go
        if (client == null || !client.isLoggedIn() || gen != generation || job.accountId != currentAccount()) {
            finish(job, rec, DownloadOutcome(false, true, 0, null, null, 0), gen)
            return
        }
        val downloader = GoDownloader.forDevice(
            context = context,
            go = client,
            job = job,
            restartInitially = job.restartOnNextAttempt,
            canRetry = { allowsDownloads() },
        )
        cancels[job.transferId] = downloader::cancel
        // ANDROID-P2-18: a cancel that landed between persisting RUNNING and registering the handler would
        // otherwise still open a tunnel. The cancel is already durable, so honour it before starting.
        if (jobs[job.transferId]?.state == DownloadJob.STATE_CANCELLED) {
            cancels.remove(job.transferId)
            finish(job, rec, DownloadOutcome(false, true, 0, "已取消", null, 0), gen)
            return
        }

        var lastNotifyAt = 0L
        var lastPct = -1
        val outcome = try {
            downloader.run { bytesDone, reportedTotal ->
                val expected = if (total > 0) total else reportedTotal
                rec = rec.copy(
                    totalBytes = expected.coerceAtLeast(0),
                    transferredBytes = bytesDone,
                    files = listOf(
                        TransferFile(
                            name = job.name,
                            size = expected.coerceAtLeast(0),
                            state = TransferFile.STATE_RUNNING,
                            transferredBytes = bytesDone,
                        ),
                    ),
                    route = "",
                    updatedAt = now(),
                )
                TransferController.putLiveDownload(rec)
                val pct = if (expected > 0) (bytesDone * 100 / expected).toInt() else 0
                val t = now()
                if (t - lastNotifyAt > 500 || pct != lastPct) {
                    lastNotifyAt = t
                    lastPct = pct
                    TransferNotifier.progress(context, rec)
                }
            }
        } catch (e: CancellationException) {
            // ANDROID-P2-03: cancellation is not a failure and must not cancel sibling downloads.
            Vlog.i(TAG, "download cancelled id=${job.transferId}")
            DownloadOutcome(false, true, 0, "已取消", null, 0)
        } catch (t: Throwable) {
            Vlog.w(TAG, "download failed id=${job.transferId}: ${t.message}", "download_failed")
            DownloadOutcome(false, false, 0, t.message ?: "下载失败", null, 0)
        } finally {
            cancels.remove(job.transferId)
        }
        // ANDROID-P1-09: a policy stop keeps the part and returns the job to the waiting queue; it is
        // neither a user cancellation nor a failure.
        if (outcome.deferred || (outcome.cancelled && policyCancelled.remove(job.transferId))) {
            defer(job, gen)
            return
        }
        finish(job, rec, outcome, gen)
    }

    /** Puts an unfinished job back into the waiting queue, keeping its `.part` and transfer id. */
    private fun defer(job: DownloadJob, gen: Int) {
        // A logout/account switch while the download was stopping must not reinsert old work into
        // the new account's memory queue. The PENDING row remains durable for the original account.
        if (gen != generation || job.accountId != currentAccount()) return
        val waiting = job.copy(
            state = DownloadJob.STATE_PENDING,
            updatedAt = now(),
            restartOnNextAttempt = false,
        )
        if (!persist(waiting)) {
            // Keep the failed-to-persist attempt retryable in memory rather than leaving RUNNING.
            jobs[job.transferId] = job.copy(
                state = DownloadJob.STATE_RETRYABLE,
                updatedAt = now(),
                lastError = "下载记录写入失败",
            )
            TransferController.refreshHistory()
            return
        }
        finished.remove(job.transferId)
        synchronized(queueLock) {
            pending.removeAll { it.transferId == job.transferId }
            pending.addLast(waiting)
        }
        TransferController.removeLiveDownload(job.transferId)
        TransferController.refreshHistory()
        Vlog.i(TAG, "deferred id=${job.transferId} until an allowed network is back")
    }

    private fun finish(job: DownloadJob, live: TransferRecord, outcome: DownloadOutcome, gen: Int) {
        // Everything below is the single terminal publication for this attempt.
        if (!finished.add(job.transferId)) return
        val context = app
        val current = gen == generation && job.accountId == currentAccount()
        val terminal = settleDownloadOutcome(
            job = job,
            live = live,
            outcome = outcome,
            updatedAt = now(),
            // Always persist the old account's terminal row; only the in-memory mirror is gated.
            persist = { updated ->
                val result = runCatching { store.upsert(updated) }
                // Even when disk writes fail, never leave the in-memory job RUNNING. The retryable
                // fallback permits an explicit retry without pretending the new state was durable.
                if (current && updated.accountId == currentAccount()) {
                    jobs[updated.transferId] = updated
                }
                result.onFailure {
                    Vlog.w(TAG, "cannot persist terminal download id=${updated.transferId}: ${it.message}", "queue_write_failed")
                }.isSuccess
            },
            // Sidecar cleanup is about the durable job and is independent of the current foreground account.
            clearSidecar = clearDownloadSidecar,
        )
        val publishCurrent = current && gen == generation && job.accountId == currentAccount()
        if (publishCurrent) {
            TransferController.removeLiveDownload(job.transferId)
            TransferController.refreshHistory()
            TransferNotifier.finish(context, terminal.record)
        }
        Vlog.i(
            TAG,
            "terminal id=${job.transferId} state=${terminal.job.state} code=${outcome.code} " +
                "bytes=${outcome.bytes} path=${outcome.finalPath} err=${outcome.error} saved=${terminal.persisted} current=$current",
        )
    }

    /** Test seam: production clears through DownloadStore; false means cleanup must be retried. */
    internal var clearDownloadSidecar: (DownloadJob) -> Boolean = { job ->
        DownloadStore.clear(DownloadStore.dir(app), job)
    }

    private fun persist(job: DownloadJob): Boolean {
        return runCatching {
            store.upsert(job)
            if (job.accountId == currentAccount()) jobs[job.transferId] = job
        }.onFailure { Vlog.w(TAG, "cannot persist download id=${job.transferId}: ${it.message}", "queue_write_failed") }.isSuccess
    }

    private fun record(job: DownloadJob): TransferRecord {
        val state = when (job.state) {
            DownloadJob.STATE_PENDING, DownloadJob.STATE_RUNNING -> TransferFile.STATE_RUNNING
            DownloadJob.STATE_CANCELLED -> TransferFile.STATE_CANCELLED
            DownloadJob.STATE_DONE -> TransferFile.STATE_DONE
            else -> TransferRecord.STATE_INTERRUPTED
        }
        val bytes = if (job.state == DownloadJob.STATE_DONE) job.size.coerceAtLeast(0) else 0L
        return TransferRecord(
            id = job.transferId,
            accountId = job.accountId,
            deviceId = job.deviceId,
            deviceName = job.deviceName,
            files = listOf(
                TransferFile(
                    name = job.name,
                    size = job.size.coerceAtLeast(0),
                    state = state,
                    errorCode = job.lastErrorCode,
                    error = job.lastError,
                    transferredBytes = bytes,
                    resumeOffset = bytes,
                ),
            ),
            totalBytes = job.size.coerceAtLeast(0),
            transferredBytes = bytes,
            state = state,
            errorCode = job.lastErrorCode,
            error = job.lastError,
            createdAt = job.createdAt,
            updatedAt = job.updatedAt,
            direction = TransferRecord.DIRECTION_RECEIVE,
            rootId = job.rootId,
            sourcePath = job.sourcePath,
            targetUri = job.targetUri,
            finalPath = job.finalPath,
        )
    }

    /** Sidecar commitPending is read-only here; failures suppress automatic network recovery. */
    private fun hasUnresolvedCommitIntent(job: DownloadJob): Boolean {
        if (job.committedFinalPath.isNotBlank()) return false
        return runCatching {
            DownloadStore.readForRecovery(DownloadStore.dir(app), job)?.commitPending == true
        }.getOrDefault(true)
    }

    private fun currentAccount(): String {
        val client = go ?: return ""
        if (!client.isLoggedIn()) return ""
        return normalizeDownloadAccount(runCatching { client.email() }.getOrDefault(""))
    }

    /**
     * ANDROID-P1-09: debounced reaction to any network change. A disallowed network stops running
     * transfers; their parts are kept and the jobs return to the waiting queue.
     */
    private fun onNetworkChanged() {
        scheduleKick()
        if (settings?.downloadWifiOnly != true) return
        if (allowsDownloads()) return
        cancels.entries.toList().forEach { (id, cancel) ->
            policyCancelled.add(id)
            Vlog.i(TAG, "network policy forbids continuing id=$id, deferring")
            runCatching { cancel() }
        }
    }

    private fun scheduleKick() {
        val token = networkKickToken.incrementAndGet()
        scope.launch {
            delay(NETWORK_DEBOUNCE_MS)
            if (networkKickToken.get() == token) kick()
        }
    }

    /** Fail-closed: a missing/failed connectivity query means downloads must not start. */
    private fun allowsDownloads(): Boolean {
        val s = settings ?: return true
        return DownloadNetworkPolicy.allows(s.downloadWifiOnly, DownloadNetworkPolicy.read(app))
    }

    private fun now(): Long = System.currentTimeMillis()
}

internal data class DownloadSettlement(
    val job: DownloadJob,
    val record: TransferRecord,
    val persisted: Boolean,
)

/**
 * Pure terminal-state decision shared by production and JVM tests.
 *
 * DONE is published only after the DONE queue write returned successfully. If that write fails, the
 * job and notification become retryable/interrupted; no original success record is reused in a
 * finally block. Sidecar cleanup likewise requires durable DONE, preserving resume/final-path data.
 */
internal fun settleDownloadOutcome(
    job: DownloadJob,
    live: TransferRecord,
    outcome: DownloadOutcome,
    updatedAt: Long,
    persist: (DownloadJob) -> Boolean,
    clearSidecar: (DownloadJob) -> Boolean,
): DownloadSettlement {
    val size = if (job.size > 0) job.size else outcome.bytes
    val originalError = outcome.error?.takeUnless { outcome.ok || outcome.cancelled }
    val requestedState = when {
        outcome.cancelled -> DownloadJob.STATE_CANCELLED
        outcome.ok -> DownloadJob.STATE_DONE
        else -> DownloadJob.STATE_RETRYABLE
    }
    val finalPath = outcome.finalPath ?: job.committedFinalPath.ifBlank { job.finalPath }
    val committedPath = if (outcome.finalCommittedAt > 0 || outcome.ok) {
        finalPath.orEmpty()
    } else {
        job.committedFinalPath
    }
    val committedAt = if (outcome.finalCommittedAt > 0) outcome.finalCommittedAt else job.finalCommittedAt
    var terminalState = requestedState
    var error = originalError
    var persisted = job.copy(
        state = requestedState,
        updatedAt = updatedAt,
        finalPath = finalPath,
        committedFinalPath = committedPath,
        finalCommittedAt = committedAt,
        lastErrorCode = outcome.code,
        lastError = error,
        restartOnNextAttempt = false,
    )
    var saved = persist(persisted)
    if (!saved && outcome.ok) {
        terminalState = DownloadJob.STATE_RETRYABLE
        error = "下载记录写入失败"
        persisted = persisted.copy(state = terminalState, lastError = error)
        saved = persist(persisted)
    }

    val publishState = when (terminalState) {
        DownloadJob.STATE_DONE -> TransferFile.STATE_DONE
        DownloadJob.STATE_CANCELLED -> TransferFile.STATE_CANCELLED
        else -> TransferRecord.STATE_INTERRUPTED
    }
    val record = live.copy(
        state = publishState,
        errorCode = outcome.code,
        error = error,
        route = outcome.route,
        totalBytes = size.coerceAtLeast(0),
        transferredBytes = outcome.bytes,
        finalPath = finalPath.orEmpty(),
        targetUri = job.targetUri,
        files = listOf(
            TransferFile(
                name = job.name,
                size = size.coerceAtLeast(0),
                state = when (publishState) {
                    TransferFile.STATE_DONE -> TransferFile.STATE_DONE
                    TransferFile.STATE_CANCELLED -> TransferFile.STATE_CANCELLED
                    else -> TransferFile.STATE_FAILED
                },
                errorCode = outcome.code,
                error = error,
                transferredBytes = outcome.bytes,
                resumeOffset = outcome.bytes,
            ),
        ),
        updatedAt = persisted.updatedAt,
    )
    if (terminalState == DownloadJob.STATE_DONE && saved && outcome.ok) {
        val cleared = runCatching { clearSidecar(persisted) }.getOrDefault(false)
        if (!cleared) {
            // The file and queue DONE are already durable; only sidecar cleanup remains. Never report
            // an unrecoverable success: retain the exact path and expose a retryable cleanup warning.
            val cleanupError = "下载已完成，但恢复信息清理失败，可重试清理"
            persisted = persisted.copy(state = DownloadJob.STATE_RETRYABLE, lastError = cleanupError)
            val rewrote = persist(persisted)
            terminalState = DownloadJob.STATE_RETRYABLE
            error = cleanupError
            saved = rewrote
            return DownloadSettlement(
                persisted,
                record.copy(
                    state = TransferRecord.STATE_INTERRUPTED,
                    error = cleanupError,
                    files = record.files.map {
                        it.copy(state = TransferFile.STATE_FAILED, error = cleanupError)
                    },
                    updatedAt = persisted.updatedAt,
                ),
                rewrote,
            )
        }
    }
    return DownloadSettlement(persisted, record, saved)
}

