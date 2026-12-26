package com.vialync.android.transfer

import com.vialync.android.core.AtomicJson
import java.io.File
import java.io.IOException
import org.json.JSONArray
import org.json.JSONObject

/** Durable, account-scoped download jobs. The controller writes here before changing its memory queue. */
class DownloadQueueStore(
    private val file: File,
) {
    private val lock = Any()

    fun load(accountId: String): List<DownloadJob> {
        val account = normalizeDownloadAccount(accountId)
        if (account.isBlank()) return emptyList()
        return synchronized(lock) { readDoc().jobs.filter { it.accountId == account } }
    }

    /** Jobs that may run now: standalone jobs and jobs of a fully scanned batch. */
    fun loadReady(accountId: String): List<DownloadJob> {
        val account = normalizeDownloadAccount(accountId)
        if (account.isBlank()) return emptyList()
        return synchronized(lock) {
            val doc = readDoc()
            val ready = doc.batches.filter { it.state == DownloadBatch.STATE_READY }
                .map { normalizeDownloadAccount(it.accountId) to it.batchId }.toSet()
            doc.jobs.filter {
                it.accountId == account &&
                    (it.batchId.isBlank() || (account to it.batchId) in ready)
            }
        }
    }

    fun get(accountId: String, transferId: String): DownloadJob? {
        val account = normalizeDownloadAccount(accountId)
        if (account.isBlank()) return null
        return synchronized(lock) {
            readDoc().jobs.firstOrNull { it.accountId == account && it.transferId == transferId }
        }
    }

    /** Inserts or replaces one job without changing its transfer id. */
    fun upsert(job: DownloadJob) = upsertAll(listOf(job))

    /** Persists a batch before any of it is published to the in-memory queue. */
    fun upsertAll(updates: List<DownloadJob>) = synchronized(lock) {
        val normalized = updates.map { job ->
            job.copy(accountId = normalizeDownloadAccount(job.accountId)).also {
                require(it.accountId.isNotBlank()) { "Download account is required" }
                require(it.transferId.isNotBlank()) { "Download transfer id is required" }
            }
        }
        val keys = normalized.mapTo(mutableSetOf()) { it.accountId to it.transferId }
        val doc = readDoc()
        val jobs = doc.jobs.filterNot { (it.accountId to it.transferId) in keys }
        writeDoc(jobs + normalized, doc.batches)
    }

    /** Every account protects its partial files from orphan cleanup. */
    fun allJobs(): List<DownloadJob> = synchronized(lock) { readDoc().jobs }

    /** ANDROID-P1-10: a folder scan is persisted as `scanning` before the first file is queued. */
    fun beginBatch(batch: DownloadBatch) = synchronized(lock) {
        val account = normalizeDownloadAccount(batch.accountId)
        require(account.isNotBlank()) { "Batch account is required" }
        val doc = readDoc()
        val kept = doc.batches.filterNot {
            it.batchId == batch.batchId && normalizeDownloadAccount(it.accountId) == account
        }
        writeDoc(doc.jobs, kept + batch.copy(accountId = account))
    }

    /** Marks a fully scanned batch ready; only the owning account may transition it. */
    fun markBatchReady(accountId: String, batchId: String, nowMs: Long = System.currentTimeMillis()) =
        synchronized(lock) {
            val account = normalizeDownloadAccount(accountId)
            val doc = readDoc()
            var changed = false
            val updated = doc.batches.map {
                if (it.batchId == batchId && normalizeDownloadAccount(it.accountId) == account) {
                    changed = true
                    it.copy(state = DownloadBatch.STATE_READY, updatedAt = nowMs, error = null)
                } else {
                    it
                }
            }
            if (!changed) throw IOException("batch $batchId is not owned by account $account")
            writeDoc(doc.jobs, updated)
        }

    /** A failed/incomplete scan discards only the owning account's batch and its partial subset. */
    fun dropBatch(accountId: String, batchId: String): Int = synchronized(lock) {
        val account = normalizeDownloadAccount(accountId)
        val doc = readDoc()
        val keptJobs = doc.jobs.filterNot {
            it.batchId == batchId && normalizeDownloadAccount(it.accountId) == account
        }
        val dropped = doc.jobs.size - keptJobs.size
        val keptBatches = doc.batches.filterNot {
            it.batchId == batchId && normalizeDownloadAccount(it.accountId) == account
        }
        if (dropped > 0 || keptBatches.size != doc.batches.size) {
            writeDoc(keptJobs, keptBatches)
        }
        dropped
    }

    /**
     * A process death cannot leave a job running; the user explicitly retries it with the same id. A
     * folder scan interrupted mid-way is marked failed and its partial jobs are dropped, so a restart
     * never downloads a subset (ANDROID-P1-10). Returns the number of dropped jobs.
     */
    fun recoverInterrupted(nowMs: Long = System.currentTimeMillis()): Int = synchronized(lock) {
        val doc = readDoc()
        val interrupted = doc.batches
            .filter { it.state == DownloadBatch.STATE_SCANNING }
            .map { normalizeDownloadAccount(it.accountId) to it.batchId }
            .toSet()
        val batches = doc.batches.map {
            if ((normalizeDownloadAccount(it.accountId) to it.batchId) in interrupted) {
                it.copy(
                    state = DownloadBatch.STATE_SCAN_FAILED,
                    updatedAt = nowMs,
                    error = "扫描被中断",
                )
            } else {
                it
            }
        }
        val knownBatches = batches.map { normalizeDownloadAccount(it.accountId) to it.batchId }.toSet()
        val kept = mutableListOf<DownloadJob>()
        var dropped = 0
        doc.jobs.forEach { job ->
            val batchKey = normalizeDownloadAccount(job.accountId) to job.batchId
            if (batchKey in interrupted || (job.batchId.isNotBlank() && batchKey !in knownBatches)) {
                dropped++
                return@forEach
            }
            kept += if (job.state == DownloadJob.STATE_RUNNING) {
                job.copy(
                    state = DownloadJob.STATE_RETRYABLE,
                    updatedAt = nowMs,
                    lastError = job.lastError ?: "传输被中断",
                )
            } else {
                job
            }
        }
        if (kept != doc.jobs || batches != doc.batches) {
            writeDoc(kept, batches)
        }
        dropped
    }

    /** Logout drops work that never started, but keeps resumable/cancelled jobs for the same account. */
    fun removePending(accountId: String): Int = synchronized(lock) {
        val account = normalizeDownloadAccount(accountId)
        if (account.isBlank()) return@synchronized 0
        val doc = readDoc()
        val kept = doc.jobs.filterNot { it.accountId == account && it.state == DownloadJob.STATE_PENDING }
        val removed = doc.jobs.size - kept.size
        if (removed > 0) writeDoc(kept, doc.batches)
        removed
    }

    private data class Doc(val jobs: List<DownloadJob>, val batches: List<DownloadBatch>)

    private fun readDoc(): Doc {
        // R-P3-03: missing → empty queue; corrupt/unreadable → IOException (never silently treated as empty,
        // which the next write would then commit, discarding every queued job).
        val data = AtomicJson.read(file) ?: return Doc(emptyList(), emptyList())
        val root = try {
            JSONObject(data)
        } catch (e: org.json.JSONException) {
            throw IOException("download queue is corrupt", e)
        }
        val version = root.optInt("version")
        if (version !in 2..VERSION) throw IOException("unsupported download queue version")
        val items = root.optJSONArray("jobs") ?: JSONArray()
        val jobs = (0 until items.length()).map { i ->
            val o = items.getJSONObject(i)
            DownloadJob(
                transferId = o.getString("transferId"),
                accountId = normalizeDownloadAccount(o.getString("accountId")),
                deviceId = o.getString("deviceId"),
                deviceName = o.optString("deviceName"),
                rootId = o.getString("rootId"),
                rootName = o.optString("rootName"),
                sourcePath = o.getString("sourcePath"),
                name = o.getString("name"),
                size = o.optLong("size"),
                mtime = o.optLong("mtime"),
                destRel = o.optString("destRel"),
                state = o.getString("state"),
                createdAt = o.optLong("createdAt"),
                updatedAt = o.optLong("updatedAt"),
                finalPath = o.optString("finalPath"),
                finalCommittedAt = o.optLong("finalCommittedAt"),
                // Legacy finalPath alone was only a destination hint. It is a commit proof only when
                // accompanied by the new timestamp; otherwise the sidecar remains the source of truth.
                committedFinalPath = o.optString("committedFinalPath").ifBlank {
                    if (o.optLong("finalCommittedAt") > 0L) o.optString("finalPath") else ""
                },
                targetUri = o.optString("targetUri"),
                retryCount = o.optInt("retryCount"),
                lastErrorCode = o.optInt("lastErrorCode"),
                lastError = o.optString("lastError").takeIf { it.isNotBlank() && it != "null" },
                restartOnNextAttempt = o.optBoolean("restartOnNextAttempt"),
                batchId = o.optString("batchId"),
            )
        }
        val batchArray = root.optJSONArray("batches") ?: JSONArray()
        val batches = (0 until batchArray.length()).map { i ->
            val o = batchArray.getJSONObject(i)
            DownloadBatch(
                batchId = o.getString("batchId"),
                accountId = normalizeDownloadAccount(o.optString("accountId")),
                state = o.optString("state"),
                createdAt = o.optLong("createdAt"),
                updatedAt = o.optLong("updatedAt"),
                error = o.optString("error").takeIf { it.isNotBlank() && it != "null" },
            )
        }
        return Doc(jobs, batches)
    }

    private fun writeDoc(jobs: List<DownloadJob>, batches: List<DownloadBatch>) {
        val items = JSONArray()
        jobs.forEach { job ->
            items.put(
                JSONObject()
                    .put("transferId", job.transferId)
                    .put("accountId", job.accountId)
                    .put("deviceId", job.deviceId)
                    .put("deviceName", job.deviceName)
                    .put("rootId", job.rootId)
                    .put("rootName", job.rootName)
                    .put("sourcePath", job.sourcePath)
                    .put("name", job.name)
                    .put("size", job.size)
                    .put("mtime", job.mtime)
                    .put("destRel", job.destRel)
                    .put("state", job.state)
                    .put("createdAt", job.createdAt)
                    .put("updatedAt", job.updatedAt)
                    .put("finalPath", job.finalPath)
                    .put("committedFinalPath", job.committedFinalPath)
                    .put("finalCommittedAt", job.finalCommittedAt)
                    .put("targetUri", job.targetUri)
                    .put("retryCount", job.retryCount)
                    .put("lastErrorCode", job.lastErrorCode)
                    .put("lastError", job.lastError ?: "")
                    .put("restartOnNextAttempt", job.restartOnNextAttempt)
                    .put("batchId", job.batchId),
            )
        }
        val batchArray = JSONArray()
        batches.forEach { batch ->
            batchArray.put(
                JSONObject()
                    .put("batchId", batch.batchId)
                    .put("accountId", batch.accountId)
                    .put("state", batch.state)
                    .put("createdAt", batch.createdAt)
                    .put("updatedAt", batch.updatedAt)
                    .put("error", batch.error ?: ""),
            )
        }
        // R-P3-03: reuse the shared AtomicJson writer (unique temp file in the target directory, fsync, atomic
        // replace) instead of a fixed-name temp file that a crash could leave behind.
        AtomicJson.write(
            file,
            JSONObject()
                .put("version", VERSION)
                .put("jobs", items)
                .put("batches", batchArray)
                .toString(),
        )
    }

    private companion object {
        const val VERSION = 3
    }
}

/** One folder scan persisted alongside its jobs (ANDROID-P1-10). */
data class DownloadBatch(
    val batchId: String,
    val accountId: String,
    val state: String,
    val createdAt: Long,
    val updatedAt: Long,
    val error: String? = null,
) {
    companion object {
        const val STATE_SCANNING = "scanning"
        const val STATE_READY = "ready"
        const val STATE_SCAN_FAILED = "scan_failed"
    }
}
