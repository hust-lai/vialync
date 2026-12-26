package com.vialync.android.transfer

import android.system.ErrnoException
import java.io.File
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/** ANDROID-P3-06: what may retry, and what the user must fix before another attempt. */
enum class DownloadFailure {
    NONE,
    LOCAL_TERMINAL,
    LOCAL_RETRYABLE,
    REMOTE_TERMINAL,
    REMOTE_RETRYABLE,
    CANCELLED,
    ;

    val retryable: Boolean
        get() = this == LOCAL_RETRYABLE || this == REMOTE_RETRYABLE
}

data class DownloadOutcome(
    val ok: Boolean,
    val cancelled: Boolean,
    val code: Int,
    val error: String?,
    val finalPath: String?,
    val bytes: Long,
    val route: String = "",
    /** ANDROID-P1-09: the transfer stopped only because the network policy forbids it; keep it queued. */
    val deferred: Boolean = false,
    /** ANDROID-P3-06: retry policy; the remote error code is preserved in [code]. */
    val failure: DownloadFailure = DownloadFailure.NONE,
    /** Non-zero once the exact final destination is known; used as the idempotent recovery boundary. */
    val finalCommittedAt: Long = 0,
)

/**
 * JVM-testable seam over one Go download handle. Production uses [GoDownloadSession]; tests use fakes to
 * exercise exception, stall and cancellation paths without Android or a tunnel (ANDROID-P2-03).
 */
internal interface DownloadSession {
    fun start(listener: goclient.FileProgressListener)
    fun resultJSON(): String
    fun route(): String
    fun cancel()

    /** ANDROID-P2-01: bounded close; false means the Go goroutine is still unwinding after cancel. */
    fun closeBounded(timeoutMs: Int): Boolean
}

/**
 * Runs one queued file download (M2-3) over one download tunnel.
 *
 * The `.part` + sidecar are owned here: each attempt asks [DownloadStore] for the resume offset, hands the
 * descriptor to the session (ownership passes to it), waits for completion, then verifies the finished file
 * (size and, when available, the whole-file SHA-256) and commits it without overwriting (ANDROID-P1-08).
 *
 * ANDROID-P2-03: `start/await/result/route/close` all live in one try/catch/finally. Every failure becomes a
 * [DownloadOutcome], the session is always cancelled and closed, `current` is cleared, and a download that stops
 * reporting progress is cancelled instead of leaving a `running` record forever. Cancellation is classified
 * separately so sibling downloads keep going.
 */
internal class GoDownloader(
    private val baseDir: File,
    private val job: DownloadJob,
    private val restartInitially: Boolean = false,
    private val stallTimeoutMs: Long = DEFAULT_STALL_TIMEOUT_MS,
    private val retryDelayMs: Long = RETRY_DELAY_MS,
    private val maxLocalAttempts: Int = MAX_LOCAL_ATTEMPTS,
    /** ANDROID-P1-09: re-checked before every automatic retry; false defers instead of dialing. */
    private val canRetry: () -> Boolean = { true },
    private val onCommitted: (finalPath: String, targetUri: String) -> Unit = { _, _ -> },
    private val openPartDescriptor: (File) -> Int = ::openPartDescriptorDefault,
    private val openSession: (startOffset: Long, fd: Int) -> DownloadSession,
) {

    @Volatile
    private var current: DownloadSession? = null

    @Volatile
    private var cancelRequested = false

    /** Stops the in-flight attempt; keeps the `.part` so a later retry can resume. */
    fun cancel() {
        cancelRequested = true
        runCatching { current?.cancel() }
    }

    suspend fun run(onProgress: (bytesDone: Long, total: Long) -> Unit): DownloadOutcome =
        withContext(Dispatchers.IO) {
            var attempt = 0
            var localAttempts = 0
            var restart = restartInitially
            while (true) {
                // Recovery takes precedence over restart=true, network checks and `.part` preparation:
                // a committed file is never downloaded again or given a second allocated name.
                val recovered = recoverCommitted(onProgress)
                if (recovered != null) return@withContext recovered
                val result = attemptOnce(restart, onProgress)
                if (result.ok || result.cancelled) return@withContext result
                if (result.finalCommittedAt > 0 && !result.finalPath.isNullOrBlank()) {
                    // The final file exists but its metadata/DONE is incomplete. Return now; another
                    // automatic attempt must not prepare the missing .part or allocate a new name.
                    return@withContext result
                }
                // ANDROID-P3-06: only the retryable categories are retried; ENOSPC/EACCES/EROFS and a
                // deterministic remote rejection must not hammer the tunnel.
                if (!result.failure.retryable) return@withContext result
                attempt++
                if (result.failure == DownloadFailure.LOCAL_RETRYABLE) localAttempts++
                if (attempt >= MAX_ATTEMPTS || localAttempts >= maxLocalAttempts) {
                    return@withContext result
                }
                if (!canRetry()) {
                    return@withContext result.copy(
                        deferred = true,
                        error = "等待非计费网络",
                        failure = DownloadFailure.LOCAL_RETRYABLE,
                    )
                }
                if (result.failure == DownloadFailure.REMOTE_RETRYABLE && result.code == ERR_FILE_CHANGED) {
                    // The source changed on the computer: drop the stale prefix and start over.
                    restart = true
                } else {
                    restart = false
                }
                if (retryDelayMs > 0) delay(retryDelayMs)
            }
            @Suppress("UNREACHABLE_CODE")
            return@withContext DownloadOutcome(false, false, 0, "下载失败", null, 0)
        }

    /**
     * Returns a terminal outcome when this transfer already reached the committed-final boundary.
     * Null means no commit marker exists. Throwing/strict-reading failures become retryable outcomes
     * instead of quarantining a potentially committed `.part` and starting from zero.
     */
    private fun recoverCommitted(onProgress: (bytesDone: Long, total: Long) -> Unit): DownloadOutcome? {
        val sidecar = try {
            DownloadStore.readForRecovery(baseDir, job)
        } catch (t: Throwable) {
            // The queue is the second durable recovery record. Its exact committed path is sufficient
            // to finish metadata even if the sidecar later became unreadable; cleanup remains strict.
            val queuePath = job.committedFinalPath.takeIf { it.isNotBlank() }
                ?: return localFailure("无法读取下载提交状态，已停止以免重复保存：${t.message.orEmpty()}", t)
            return recoverCommittedPath(queuePath, job.finalCommittedAt, onProgress)
        }
        val committedPath = sidecar?.committedFinalPath?.takeIf { it.isNotBlank() }
            ?: job.committedFinalPath.takeIf { it.isNotBlank() }
        if (committedPath == null) {
            val pendingPath = sidecar?.pendingFinalPath?.takeIf { it.isNotBlank() }
            if (pendingPath != null) return recoverPendingCommit(sidecar, pendingPath, onProgress)
            if (sidecar?.commitPending == true) {
                // Legacy boolean-only intent has no exact destination: retain the old manual fail-closed behavior.
                return DownloadOutcome(
                    false, false, 0,
                    "下载可能已保存到未知文件名；已停止重试以避免重复文件，请检查下载目录",
                    null, job.size.coerceAtLeast(0), "",
                    failure = DownloadFailure.LOCAL_TERMINAL,
                )
            }
            return null
        }
        val committedAt = sidecar?.finalCommittedAt?.takeIf { it > 0 } ?: job.finalCommittedAt
        return recoverCommittedPath(committedPath, committedAt, onProgress)
    }

    /** Resolves a write-ahead destination after a crash before markCommitted. */
    private fun recoverPendingCommit(
        sidecar: DownloadSidecar,
        pendingPath: String,
        onProgress: (bytesDone: Long, total: Long) -> Unit,
    ): DownloadOutcome? {
        val target = File(pendingPath)
        val expectedDir = runCatching { DownloadStore.destDir(baseDir, job).canonicalFile }.getOrNull()
        if (expectedDir == null || target.parentFile?.canonicalFile != expectedDir) {
            return DownloadOutcome(
                false, false, 0, "下载待确认路径越界，已停止重试：$pendingPath",
                pendingPath, job.size.coerceAtLeast(0), "", failure = DownloadFailure.LOCAL_TERMINAL,
            )
        }
        if (!target.isFile) {
            val part = DownloadStore.partFile(baseDir, job)
            if (part.isFile) {
                // No final exists and the original part is still present: link/move did not complete.
                // Remove only our pending declaration, then let the normal resume/commit path run.
                val cleared = runCatching { DownloadStore.clearCommitPending(baseDir, job) }
                if (cleared.isSuccess) return null
                return localFailure("无法清除过期提交意图，已停止以免重复保存", cleared.exceptionOrNull())
            }
            return DownloadOutcome(
                false, false, 0,
                "下载最终文件与临时文件均缺失，需人工检查：$pendingPath",
                pendingPath, job.size.coerceAtLeast(0), "", failure = DownloadFailure.LOCAL_TERMINAL,
            )
        }

        val expectedSize = if (job.size > 0) job.size else sidecar.size
        val sizeMatches = expectedSize <= 0 || target.length() == expectedSize
        // Size is never sufficient ownership evidence. Accept the same inode captured before commit,
        // or a whole-file SHA recorded for this part/source.
        val keyMatches = DownloadStore.matchesPendingFileKey(target, sidecar.pendingPartFileKey)
        val expectedSha = sidecar.pendingPartSha256.ifBlank { sidecar.sourceSha256 }
        val shaMatches = expectedSha.isNotBlank() && runCatching {
            DownloadStore.sha256(target)
        }.getOrNull()?.equals(expectedSha, ignoreCase = true) == true
        if (!sizeMatches || (!keyMatches && !shaMatches)) {
            val part = DownloadStore.partFile(baseDir, job)
            if (part.isFile) {
                // The occupied path is not ours, but the original part survived. Do NOT delete the
                // external final; discard only this pending declaration and resume the part.
                val cleared = runCatching { DownloadStore.clearCommitPending(baseDir, job) }
                if (cleared.isSuccess) return null
                return localFailure("无法清除归属不符的提交意图", cleared.exceptionOrNull())
            }
            val reason = if (!sizeMatches) "大小不符" else "归属证据不符"
            return pendingOwnershipFailure(sidecar, pendingPath, target, reason)
        }
        val committedAt = if (sidecar.finalCommittedAt > 0) sidecar.finalCommittedAt else now()
        val marked = runCatching { DownloadStore.markCommitted(baseDir, job, pendingPath, committedAt) }
        if (marked.isFailure) {
            return DownloadOutcome(
                false, false, 0, "无法补写下载提交状态：${marked.exceptionOrNull()?.message.orEmpty()}",
                pendingPath, target.length(), "", failure = DownloadFailure.LOCAL_RETRYABLE,
                finalCommittedAt = committedAt,
            )
        }
        return recoverCommittedPath(pendingPath, committedAt, onProgress)
    }

    private fun pendingOwnershipFailure(
        sidecar: DownloadSidecar,
        pendingPath: String,
        target: File,
        reason: String,
    ): DownloadOutcome = DownloadOutcome(
        false, false, ERR_HASH,
        "待确认最终文件$reason，未认领/写历史，请人工检查：$pendingPath",
        pendingPath, target.length(), "", failure = DownloadFailure.LOCAL_TERMINAL,
        finalCommittedAt = sidecar.finalCommittedAt,
    )

    private fun recoverCommittedPath(
        committedPath: String,
        committedAt: Long,
        onProgress: (bytesDone: Long, total: Long) -> Unit,
    ): DownloadOutcome {
        val finalFile = File(committedPath)
        if (!finalFile.isFile) {
            return DownloadOutcome(
                false, false, 0, "已提交的最终文件缺失，请人工检查：$committedPath",
                committedPath, job.size.coerceAtLeast(0), "",
                failure = DownloadFailure.LOCAL_TERMINAL,
                finalCommittedAt = committedAt,
            )
        }
        val bytes = finalFile.length()
        onProgress(bytes, if (job.size > 0) job.size else bytes)
        val history = runCatching { onCommitted(committedPath, job.targetUri) }
        if (history.isFailure) {
            return DownloadOutcome(
                false, false, 0,
                "下载已完成但记录写入失败：${history.exceptionOrNull()?.message.orEmpty()}",
                committedPath, bytes, "",
                failure = DownloadFailure.LOCAL_RETRYABLE,
                finalCommittedAt = committedAt,
            )
        }
        return DownloadOutcome(
            true, false, 0, null, committedPath, bytes, "",
            failure = DownloadFailure.NONE,
            finalCommittedAt = committedAt,
        )
    }

    private suspend fun attemptOnce(
        restart: Boolean,
        onProgress: (bytesDone: Long, total: Long) -> Unit,
    ): DownloadOutcome {
        if (cancelRequested) return cancelledOutcome(0, "")
        // ANDROID-P1-09: the network may have changed while queued, during the retry delay, or between the
        // controller's check and this first attempt. Re-check immediately before any session/file work.
        if (!canRetry()) {
            return DownloadOutcome(
                false, false, 0, "等待非计费网络", null, 0,
                failure = DownloadFailure.LOCAL_RETRYABLE,
            ).copy(deferred = true)
        }

        val prepared = try {
            DownloadStore.prepare(baseDir, job, restart)
        } catch (t: Throwable) {
            return localFailure("无法准备下载临时文件：${t.message.orEmpty()}", t)
        }
        val part = prepared.part
        runCatching { part.parentFile?.mkdirs() }

        val fd = try {
            openPartDescriptor(part)
        } catch (t: Throwable) {
            return localFailure("无法创建下载临时文件：${t.message.orEmpty()}", t)
        }

        val session = try {
            openSession(prepared.startOffset, fd)
        } catch (t: Throwable) {
            // ANDROID-P2-02: Go owns the detached descriptor once the factory is called and closes it on
            // every error; reclaiming it here would risk a double close of a recycled fd.
            return remoteFailure("无法创建下载会话：${t.message.orEmpty()}")
        }
        current = session

        val done = CompletableDeferred<Unit>()
        val lastActivity = AtomicLong(now())
        try {
            session.start(object : goclient.FileProgressListener {
                override fun onProgress(fileIndex: Int, bytesDone: Long, total: Long) {
                    lastActivity.set(now())
                    onProgress(bytesDone, total)
                }

                override fun onDone() {
                    done.complete(Unit)
                }
            })
            if (!awaitCompletion(done) { lastActivity.get() }) {
                runCatching { session.cancel() }
                persistResume(null)
                return if (cancelRequested) {
                    cancelledOutcome(prepared.startOffset, "")
                } else {
                    DownloadOutcome(
                        false, false, 0, "下载超时（长时间无进度）", null, prepared.startOffset, "",
                        failure = DownloadFailure.REMOTE_RETRYABLE,
                    )
                }
            }
            val resultJson = session.resultJSON()
            val route = runCatching { session.route() }.getOrDefault("")
            if (cancelRequested) {
                persistResume(resultJson)
                return cancelledOutcome(prepared.startOffset, route)
            }
            return finishAttempt(resultJson, route, part, prepared.startOffset)
        } catch (e: CancellationException) {
            persistResume(null)
            return cancelledOutcome(prepared.startOffset, "")
        } catch (t: Throwable) {
            persistResume(null)
            // The local terminal kinds (disk full, permission, read-only root) cannot be fixed by a
            // retry; everything else from the session is treated as an unknown remote failure.
            return if (classifyLocalFailure(t) == DownloadFailure.LOCAL_TERMINAL) {
                localFailure("下载失败：${t.message.orEmpty()}", t)
            } else {
                remoteFailure("下载失败：${t.message.orEmpty()}")
            }
        } finally {
            current = null
            // cancel() unblocks Go before the bounded close waits on its goroutine; neither may mask the outcome.
            runCatching { session.cancel() }
            runCatching { session.closeBounded(CLOSE_TIMEOUT_MS) }
        }
    }

    private suspend fun finishAttempt(
        resultJson: String,
        route: String,
        part: File,
        startOffset: Long,
    ): DownloadOutcome {
        val r = runCatching { org.json.JSONObject(resultJson) }.getOrNull()
            ?: return DownloadOutcome(
                false, false, 0, "下载结果不可读", null, 0, "",
                failure = DownloadFailure.REMOTE_TERMINAL,
            )
        val state = r.optString("state")
        val code = r.optInt("errorCode")
        val message = r.optString("error").takeIf { it.isNotBlank() }
        val resumeOffset = r.optLong("resumeOffset", startOffset)
        val size = r.optLong("size", job.size)
        val sourceSha = r.optString("sourceSha256")

        if (state == "done") {
            val partSize = if (part.exists()) part.length() else 0L
            val expected = if (job.size > 0) job.size else size
            if (expected > 0 && partSize != expected) {
                DownloadStore.deletePart(baseDir, job)
                return DownloadOutcome(
                    false, false, ERR_HASH, "文件大小不一致（本地 $partSize / 电脑 $expected）", null, partSize, route,
                    failure = DownloadFailure.REMOTE_TERMINAL,
                )
            }
            if (sourceSha.isNotBlank() && part.exists()) {
                val actual = runCatching { DownloadStore.sha256(part) }.getOrNull()
                if (actual == null || !actual.equals(sourceSha, ignoreCase = true)) {
                    DownloadStore.deletePart(baseDir, job)
                    return DownloadOutcome(
                        false, false, ERR_HASH, "文件校验失败（SHA 不一致）", null, partSize, route,
                        failure = DownloadFailure.REMOTE_TERMINAL,
                    )
                }
            }
            // Write-ahead intent closes the post-move crash ambiguity: recovery can distinguish an
            // ordinary resumable part from a commit whose exact destination was not yet recorded.
            val declaredTarget = try {
                DownloadStore.prepareCommit(baseDir, job, sourceSha256 = sourceSha)
            } catch (t: Throwable) {
                return localFailure("无法记录下载提交意图：${t.message.orEmpty()}", t)
            }
            // ANDROID-P1-08: commit without overwriting the predeclared target. Occupation is fatal for
            // this attempt; never silently allocate "(1)" after the recovery intent was persisted.
            val finalFile = try {
                DownloadStore.commitPartAtomic(baseDir, job, declaredTarget = declaredTarget)
            } catch (t: Throwable) {
                // An occupied declared target may actually be our own completed link from a crash; do
                // not clear its pending evidence. Recovery validates size/SHA before accepting it.
                if (t !is DeclaredTargetOccupiedException) {
                    runCatching { DownloadStore.clearCommitPending(baseDir, job) }
                }
                persistResume(resultJson)
                val kind = if (t is DeclaredTargetOccupiedException) {
                    DownloadFailure.LOCAL_TERMINAL
                } else {
                    classifyLocalFailure(t)
                }
                val prefix = if (kind == DownloadFailure.LOCAL_TERMINAL) "本地存储错误：" else "本地临时错误："
                return DownloadOutcome(
                    false, false, 0, prefix + "无法保存下载文件：${t.message.orEmpty()}",
                    null, partSize, route, failure = kind,
                )
            }
            // Persist the exact destination BEFORE Go history/queue DONE. If this fails, the final file
            // exists but is not yet provably recorded: fail closed and preserve the part if it still exists.
            if (finalFile.canonicalFile != declaredTarget.canonicalFile) {
                return DownloadOutcome(
                    false, false, 0, "实际提交路径与预声明路径不一致，已停止：${finalFile.absolutePath}",
                    finalFile.absolutePath, partSize, route,
                    failure = DownloadFailure.LOCAL_TERMINAL,
                )
            }
            val committedAt = now()
            val marked = runCatching {
                DownloadStore.markCommitted(baseDir, job, finalFile.absolutePath, committedAt)
            }
            if (marked.isFailure) {
                return DownloadOutcome(
                    false, false, 0,
                    "下载文件已保存但提交状态写入失败：${marked.exceptionOrNull()?.message.orEmpty()}",
                    finalFile.absolutePath, partSize, route,
                    failure = DownloadFailure.LOCAL_RETRYABLE,
                    finalCommittedAt = committedAt,
                )
            }
            // Finalize the history record before queue DONE. A failed history write stays retryable and
            // recoverCommitted() repeats only this metadata update, never the network/file commit.
            val committed = runCatching { onCommitted(finalFile.absolutePath, job.targetUri) }
            if (committed.isFailure) {
                return DownloadOutcome(
                    false, false, 0,
                    "下载已完成但记录写入失败：${committed.exceptionOrNull()?.message.orEmpty()}",
                    finalFile.absolutePath, partSize, route,
                    failure = DownloadFailure.LOCAL_RETRYABLE,
                    finalCommittedAt = committedAt,
                )
            }
            // Do NOT clear the sidecar here. The controller must first persist DONE in the account-scoped
            // queue; if that write fails, the retained sidecar/finalPath is the recovery information.
            return DownloadOutcome(
                true, false, 0, null, finalFile.absolutePath, partSize, route,
                failure = DownloadFailure.NONE,
                finalCommittedAt = committedAt,
            )
        }

        val cancelled = r.optBoolean("cancelled") || state == "cancelled"
        if (cancelled) {
            persistResume(resultJson)
            return DownloadOutcome(
                false, true, code, message, null, resumeOffset, route,
                failure = DownloadFailure.CANCELLED,
            )
        }
        // Failed: keep the committed prefix so the next attempt resumes from ResumeOffset. An old Go
        // core has no category field; fall back to the existing error-code policy (never renumber
        // ERR_FILE_*), and only retry unknown/transient remote failures.
        persistResume(resultJson)
        val failure = parseRemoteFailure(r) ?: remoteFailureCode(code)
        return DownloadOutcome(
            false, false, code, message ?: "下载失败", null, resumeOffset, route, failure = failure,
        )
    }

    /** Waits for OnDone while cancelling a download that has reported no progress for [stallTimeoutMs]. */
    private suspend fun awaitCompletion(done: CompletableDeferred<Unit>, lastActivity: () -> Long): Boolean {
        while (!done.isCompleted) {
            val remaining = stallTimeoutMs - (now() - lastActivity())
            if (remaining <= 0L) return false
            withTimeoutOrNull(minOf(remaining, POLL_INTERVAL_MS)) { done.await() }
        }
        return done.isCompleted
    }

    private fun persistResume(resultJson: String?) {
        val r = resultJson?.let { runCatching { org.json.JSONObject(it) }.getOrNull() }
        val resume = r?.optLong("resumeOffset")?.takeIf { it > 0 }
            ?: runCatching { DownloadStore.partFile(baseDir, job).length() }.getOrDefault(0)
        // Never let a progress/resume update erase commitPending or the exact committed path. If the
        // existing index cannot be read, do not overwrite it with a fresh document.
        val existing = runCatching { DownloadStore.readForRecovery(baseDir, job) }.getOrNull()
        if (DownloadStore.sidecarFile(baseDir, job).exists() && existing == null) return
        runCatching {
            DownloadStore.write(
                baseDir = baseDir,
                job = job,
                committedBytes = resume,
                resumeOffset = resume,
                sourceSha256 = r?.optString("sourceSha256").orEmpty(),
                committedFinalPath = existing?.committedFinalPath ?: job.committedFinalPath,
                finalCommittedAt = existing?.finalCommittedAt ?: job.finalCommittedAt,
                commitPending = existing?.commitPending ?: false,
                pendingFinalPath = existing?.pendingFinalPath.orEmpty(),
                pendingPartFileKey = existing?.pendingPartFileKey.orEmpty(),
                pendingPartSha256 = existing?.pendingPartSha256.orEmpty(),
            )
        }
    }

    private fun cancelledOutcome(bytes: Long, route: String): DownloadOutcome =
        DownloadOutcome(false, true, 0, "已取消", null, bytes, route, failure = DownloadFailure.CANCELLED)

    private fun localFailure(message: String, cause: Throwable? = null): DownloadOutcome {
        val kind = cause?.let(::classifyLocalFailure) ?: DownloadFailure.LOCAL_TERMINAL
        val prefix = if (kind == DownloadFailure.LOCAL_TERMINAL) "本地存储错误：" else "本地临时错误："
        return DownloadOutcome(false, false, 0, prefix + message, null, 0, "", failure = kind)
    }

    /** Unknown remote failures are retried unless they are already known to be deterministic. */
    private fun remoteFailure(message: String): DownloadOutcome =
        DownloadOutcome(
            false, false, 0, message, null, 0, "",
            failure = DownloadFailure.REMOTE_RETRYABLE,
        )

    private fun remoteFailureCode(code: Int): DownloadFailure =
        if (code in DETERMINISTIC_CODES) DownloadFailure.REMOTE_TERMINAL else DownloadFailure.REMOTE_RETRYABLE

    /** Explicit category from a newer Go core; unknown values fall back to the code table. */
    private fun parseRemoteFailure(r: org.json.JSONObject): DownloadFailure? {
        val raw = r.optString("failure").ifBlank { r.optString("category") }
        return when (raw.trim().lowercase()) {
            "local_terminal" -> DownloadFailure.LOCAL_TERMINAL
            "local_retryable" -> DownloadFailure.LOCAL_RETRYABLE
            "remote_terminal" -> DownloadFailure.REMOTE_TERMINAL
            "remote_retryable" -> DownloadFailure.REMOTE_RETRYABLE
            "cancelled", "canceled" -> DownloadFailure.CANCELLED
            else -> null
        }
    }

    private fun now(): Long = System.currentTimeMillis()

    companion object {
        fun forDevice(
            context: android.content.Context,
            go: com.vialync.android.core.GoClient,
            job: DownloadJob,
            restartInitially: Boolean = false,
            canRetry: () -> Boolean = { true },
        ): GoDownloader = GoDownloader(
            baseDir = DownloadStore.dir(context),
            job = job,
            restartInitially = restartInitially,
            canRetry = canRetry,
            onCommitted = { path, uri -> go.updateTransferFinalPath(job.transferId, path, uri) },
            openSession = { startOffset, fd ->
                GoDownloadSession(
                    go.newDownloaderForDevice(
                        deviceId = job.deviceId,
                        transferID = job.transferId,
                        rootID = job.rootId,
                        path = job.sourcePath,
                        size = job.size,
                        startOffset = startOffset,
                        fd = fd,
                        targetURI = job.targetUri,
                        wantSHA256 = true,
                    ),
                )
            },
        )

        private const val MAX_ATTEMPTS = 4
        private const val MAX_LOCAL_ATTEMPTS = 2
        private const val RETRY_DELAY_MS = 2000L
        private const val POLL_INTERVAL_MS = 250L
        private const val CLOSE_TIMEOUT_MS = 5_000
        private const val DEFAULT_STALL_TIMEOUT_MS = 10 * 60 * 1000L
        private const val ERR_FILE_CHANGED = 26
        private const val ERR_HASH = 15
        private val DETERMINISTIC_CODES = setOf(11, 12, 13, 14, 15, 19, 20, 21, 22, 23, 25, 27)
    }
}

/**
 * ANDROID-P3-06: errors that cannot be fixed by retrying the same remote file. Disk full,
 * permission/read-only/name-too-long errors and a path rejected locally stop immediately; other
 * IOExceptions are transient local I/O and get the bounded retry budget.
 */
internal fun classifyLocalFailure(t: Throwable): DownloadFailure {
    var current: Throwable? = t
    while (current != null) {
        if (current is ErrnoException) {
            return if (terminalErrno(current.errno)) {
                DownloadFailure.LOCAL_TERMINAL
            } else {
                DownloadFailure.LOCAL_RETRYABLE
            }
        }
        current = current.cause
    }
    return when (t) {
        is SecurityException, is IllegalArgumentException -> DownloadFailure.LOCAL_TERMINAL
        else -> DownloadFailure.LOCAL_RETRYABLE
    }
}

// Linux/Android errno values (stable ABI): ENOSPC=28, EACCES=13, EROFS=30, ENAMETOOLONG=36, EINVAL=22.
// They are spelled out because android.system.OsConstants is stubbed in JVM unit tests.
internal fun terminalErrno(errno: Int): Boolean =
    errno == 28 || errno == 13 || errno == 30 || errno == 36 || errno == 22

/** Production adapter: the gomobile download handle. */
internal class GoDownloadSession(
    private val inner: goclient.Downloader,
) : DownloadSession {
    override fun start(listener: goclient.FileProgressListener) = inner.start(listener)
    override fun resultJSON(): String = inner.resultJSON()
    override fun route(): String = inner.route()
    override fun cancel() = inner.cancel()
    override fun closeBounded(timeoutMs: Int): Boolean = inner.closeTimeout(timeoutMs)
}

private fun openPartDescriptorDefault(part: File): Int {
    val pfd = android.os.ParcelFileDescriptor.open(
        part,
        android.os.ParcelFileDescriptor.MODE_READ_WRITE or android.os.ParcelFileDescriptor.MODE_CREATE,
    )
    return try {
        pfd.detachFd()
    } catch (t: Throwable) {
        runCatching { pfd.close() }
        throw t
    }
}
