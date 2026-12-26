package com.vialync.android.transfer

import goclient.FileProgressListener
import java.io.File
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertThrows
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** ANDROID-P2-03: every attempt failure is mapped to an outcome and the session is always released. */
class GoDownloaderTest {

    @Rule @JvmField
    val temp = TemporaryFolder()

    @Test
    fun startFailureClosesSessionAndReturnsFailure() {
        val session = FakeSession(startError = IllegalStateException("start boom"))
        val outcome = runBlocking { downloader(temp.root, session).run { _, _ -> } }

        assertFalse(outcome.ok)
        assertFalse(outcome.cancelled)
        assertTrue("error=${outcome.error}", outcome.error.orEmpty().contains("下载失败"))
        assertTrue("start failure must still close the session", session.closed.get() > 0)
    }

    @Test
    fun openSessionFailureIsReportedAndLeavesTheFdToGo() {
        val downloader = GoDownloader(
            baseDir = temp.root,
            job = job(),
            retryDelayMs = 0,
            openPartDescriptor = { 7 },
            openSession = { _, _ -> throw IllegalStateException("open boom") },
        )

        val outcome = runBlocking { downloader.run { _, _ -> } }

        assertFalse(outcome.ok)
        assertTrue(outcome.error.orEmpty().contains("无法创建下载会话"))
    }

    @Test
    fun malformedResultFailsAndCloses() {
        val session = FakeSession(result = "not-json")
        val outcome = runBlocking { downloader(temp.root, session).run { _, _ -> } }

        assertFalse(outcome.ok)
        assertEquals("下载结果不可读", outcome.error)
        assertTrue(session.closed.get() > 0)
    }

    @Test
    fun routeFailureDoesNotHideTerminalError() {
        val session = FakeSession(
            result = """{"state":"failed","error":"boom","errorCode":11}""",
            routeError = IllegalStateException("route boom"),
        )
        val outcome = runBlocking { downloader(temp.root, session).run { _, _ -> } }

        assertFalse(outcome.ok)
        assertEquals(11, outcome.code)
        assertEquals("boom", outcome.error)
        assertEquals("", outcome.route)
        assertTrue(session.closed.get() > 0)
    }

    @Test
    fun closeFailureDoesNotEscape() {
        val session = FakeSession(
            result = """{"state":"failed","error":"boom","errorCode":11}""",
            closeError = IllegalStateException("close boom"),
        )
        val outcome = runBlocking { downloader(temp.root, session).run { _, _ -> } }

        assertFalse(outcome.ok)
        assertEquals(11, outcome.code)
        assertTrue(session.closed.get() > 0)
    }

    @Test
    fun stalledDownloadIsCancelledAndTimesOut() {
        val session = FakeSession(completeOnStart = false)
        val outcome = runBlocking {
            downloader(temp.root, session, stallTimeoutMs = 80).run { _, _ -> }
        }

        assertFalse(outcome.ok)
        assertFalse(outcome.cancelled)
        assertTrue("error=${outcome.error}", outcome.error.orEmpty().contains("超时"))
        assertTrue("a stalled session must be cancelled", session.cancelled.get() > 0)
        assertTrue(session.closed.get() > 0)
    }

    @Test
    fun twoDownloadsOneSuccessOneFailureBothComplete() {
        val okDir = temp.newFolder("ok")
        val okJob = job("ok-job")
        DownloadStore.partFile(okDir, okJob).writeBytes(ByteArray(8) { 7 })
        DownloadStore.write(okDir, okJob, committedBytes = 8, resumeOffset = 8, sourceSha256 = "")
        val okSession = FakeSession(result = """{"state":"done","size":8,"resumeOffset":8}""")
        val badSession = FakeSession(result = """{"state":"failed","error":"nope","errorCode":11}""")
        val (okOutcome, badOutcome) = runBlocking {
            coroutineScope {
                val ok = async(Dispatchers.Default) {
                    downloader(okDir, job = okJob, session = okSession).run { _, _ -> }
                }
                val bad = async(Dispatchers.Default) {
                    downloader(temp.root, job = job("bad-job"), session = badSession).run { _, _ -> }
                }
                ok.await() to bad.await()
            }
        }

        assertTrue(okOutcome.ok)
        assertFalse(badOutcome.ok)
        assertEquals(8L, File(okOutcome.finalPath!!).length())
        assertTrue(okSession.closed.get() > 0)
        assertTrue(badSession.closed.get() > 0)
    }

    @Test
    fun cancelledCoroutineReleasesSession() {
        val session = FakeSession(completeOnStart = false)
        val downloader = downloader(temp.root, session)
        runBlocking {
            val handle = launch(Dispatchers.Default) { downloader.run { _, _ -> } }
            delay(60)
            handle.cancelAndJoin()
        }

        assertTrue("cancellation must cancel the session", session.cancelled.get() > 0)
        assertTrue("cancellation must close the session", session.closed.get() > 0)
    }

    @Test
    fun retryBlockedByPolicyDefersInsteadOfDialing() {
        val session = FakeSession(result = """{"state":"failed","error":"net","errorCode":0}""")
        val opens = java.util.concurrent.atomic.AtomicInteger()
        val downloader = GoDownloader(
            baseDir = temp.root,
            job = job(),
            retryDelayMs = 0,
            canRetry = { false },
            openPartDescriptor = { 1 },
            openSession = { _, _ ->
                opens.incrementAndGet()
                session
            },
        )

        val outcome = runBlocking { downloader.run { _, _ -> } }

        assertTrue("a policy stop must be deferred", outcome.deferred)
        // ANDROID-P1-09: the policy is re-checked before EVERY attempt, including the first one, so a blocked
        // network must not open a tunnel at all (the queued task may have become blocked while waiting).
        assertEquals("no tunnel may be opened while the policy blocks", 0, opens.get())
    }

    @Test
    fun successCommitsFileAndReportsFinalPath() {
        val job = job()
        DownloadStore.partFile(temp.root, job).writeBytes(ByteArray(8) { 7 })
        DownloadStore.write(temp.root, job, committedBytes = 8, resumeOffset = 8, sourceSha256 = "")
        val committed = AtomicReference<String>()
        val session = FakeSession(result = """{"state":"done","size":8,"resumeOffset":8}""")
        val downloader = downloader(temp.root, session) { path, _ -> committed.set(path) }

        val outcome = runBlocking { downloader.run { _, _ -> } }

        assertTrue(outcome.ok)
        assertEquals(committed.get(), outcome.finalPath)
        assertTrue(File(outcome.finalPath!!).isFile)
        assertTrue("controller clears sidecar only after durable queue DONE", DownloadStore.sidecarFile(temp.root, job).exists())
    }

    @Test
    fun historyFailureKeepsCommittedFileAndSidecarForRecovery() {
        val job = job("history-fail")
        DownloadStore.partFile(temp.root, job).writeBytes(ByteArray(8) { 7 })
        DownloadStore.write(temp.root, job, committedBytes = 8, resumeOffset = 8, sourceSha256 = "")
        val session = FakeSession(result = """{"state":"done","size":8,"resumeOffset":8}""")
        val downloader = GoDownloader(
            baseDir = temp.root,
            job = job,
            retryDelayMs = 0,
            maxLocalAttempts = 1,
            onCommitted = { _, _ -> throw java.io.IOException("history disk full") },
            openPartDescriptor = { 1 },
            openSession = { _, _ -> session },
        )

        val outcome = runBlocking { downloader.run { _, _ -> } }

        assertFalse(outcome.ok)
        assertEquals(DownloadFailure.LOCAL_RETRYABLE, outcome.failure)
        assertTrue(outcome.finalPath != null)
        assertTrue("sidecar must survive an unpersisted history update", DownloadStore.sidecarFile(temp.root, job).exists())
    }

    @Test
    fun retryAfterHistoryFailureRecoversExactFinalFileWithoutOpeningASession() {
        val job = job("history-retry")
        DownloadStore.partFile(temp.root, job).writeBytes(ByteArray(8) { 7 })
        DownloadStore.write(temp.root, job, committedBytes = 8, resumeOffset = 8, sourceSha256 = "")
        val sessions = java.util.concurrent.atomic.AtomicInteger()
        val restartSessions = java.util.concurrent.atomic.AtomicInteger()
        val historyCalls = java.util.concurrent.atomic.AtomicInteger()
        val finalPaths = mutableListOf<String>()
        val downloader = GoDownloader(
            baseDir = temp.root,
            job = job,
            retryDelayMs = 0,
            maxLocalAttempts = 1,
            onCommitted = { path, _ ->
                finalPaths += path
                if (historyCalls.incrementAndGet() == 1) throw java.io.IOException("history full")
            },
            openPartDescriptor = { 1 },
            openSession = { _, _ ->
                sessions.incrementAndGet()
                FakeSession(result = """{"state":"done","size":8,"resumeOffset":8}""")
            },
        )

        val first = runBlocking { downloader.run { _, _ -> } }
        assertFalse(first.ok)
        assertTrue("first error=${first.error} failure=${first.failure} path=${first.finalPath}", first.finalPath != null)

        // Simulate process restart: a new downloader instance and no in-memory state.
        val restarted = GoDownloader(
            baseDir = temp.root,
            job = job.copy(committedFinalPath = first.finalPath.orEmpty(), finalCommittedAt = first.finalCommittedAt),
            retryDelayMs = 0,
            onCommitted = { path, _ ->
                finalPaths += path
                historyCalls.incrementAndGet()
            },
            openPartDescriptor = { 1 },
            openSession = { _, _ -> restartSessions.incrementAndGet(); FakeSession() },
        )
        val second = runBlocking { restarted.run { _, _ -> } }

        assertTrue("second error=${second.error}", second.ok)
        assertEquals(first.finalPath, second.finalPath)
        assertEquals(1, sessions.get())
        assertEquals(0, restartSessions.get())
        assertEquals(2, historyCalls.get())
        assertEquals(1, finalPaths.distinct().size)
        assertEquals(8, File(second.finalPath!!).length())
        assertEquals(1, temp.root.walkTopDown().filter { it.isFile && it.name.startsWith("report") }.count())
        assertFalse(DownloadStore.partFile(temp.root, job).exists())
    }

    @Test
    fun committedQueuePathRecoversEvenWhenSidecarIsCorrupt() {
        val job = job("queue-path-retry")
        val final = File(temp.root, "report.bin").apply { writeBytes(ByteArray(8) { 9 }) }
        val sidecar = DownloadStore.sidecarFile(temp.root, job)
        sidecar.writeText("{broken")
        val sessions = java.util.concurrent.atomic.AtomicInteger()
        val restarted = GoDownloader(
            baseDir = temp.root,
            job = job.copy(committedFinalPath = final.absolutePath, finalCommittedAt = 123),
            retryDelayMs = 0,
            onCommitted = { _, _ -> },
            openPartDescriptor = { 1 },
            openSession = { _, _ -> sessions.incrementAndGet(); FakeSession() },
        )

        val outcome = runBlocking { restarted.run { _, _ -> } }

        assertTrue(outcome.ok)
        assertEquals(final.absolutePath, outcome.finalPath)
        assertEquals(0, sessions.get())
        assertTrue("unowned/corrupt sidecar must not be deleted by recovery", sidecar.exists())
    }

    @Test
    fun pendingExactPathRecoversFinalAfterCrashBeforeMarkCommitted() {
        val job = job("pending-recover")
        DownloadStore.partFile(temp.root, job).writeBytes(ByteArray(8) { 7 })
        DownloadStore.write(temp.root, job, 8, 8, "")
        val declared = DownloadStore.prepareCommit(temp.root, job)
        // Real link/move completion preserves the fileKey recorded by prepareCommit; simulate death
        // immediately after commitPartAtomic but before markCommitted.
        val final = DownloadStore.commitPartAtomic(temp.root, job, declaredTarget = declared)
        assertFalse(DownloadStore.partFile(temp.root, job).exists())
        val sessions = java.util.concurrent.atomic.AtomicInteger()
        val history = java.util.concurrent.atomic.AtomicInteger()
        val restarted = GoDownloader(
            baseDir = temp.root,
            job = job,
            retryDelayMs = 0,
            onCommitted = { path, _ ->
                history.incrementAndGet()
                assertEquals(declared.absolutePath, path)
            },
            openPartDescriptor = { 1 },
            openSession = { _, _ -> sessions.incrementAndGet(); FakeSession() },
        )

        val outcome = runBlocking { restarted.run { _, _ -> } }

        assertTrue("error=${outcome.error}", outcome.ok)
        assertEquals(declared.absolutePath, outcome.finalPath)
        assertEquals(0, sessions.get())
        assertEquals(1, history.get())
        assertEquals(8, final.length())
        assertEquals(declared.absolutePath, DownloadStore.readForRecovery(temp.root, job)?.committedFinalPath)
        assertTrue(DownloadStore.readForRecovery(temp.root, job)?.pendingFinalPath.isNullOrBlank())
    }

    @Test
    fun pendingShaFallbackRecoversWhenFileKeyUnavailable() {
        val job = job("pending-sha-fallback")
        val part = DownloadStore.partFile(temp.root, job).apply { writeBytes(ByteArray(8) { 7 }) }
        DownloadStore.write(temp.root, job, 8, 8, "")
        val declared = DownloadStore.prepareCommit(temp.root, job)
        val sha = DownloadStore.sha256(part)
        val final = DownloadStore.commitPartAtomic(temp.root, job, declaredTarget = declared)
        val existing = DownloadStore.readForRecovery(temp.root, job)!!
        DownloadStore.write(
            temp.root, job, existing.committedBytes, existing.resumeOffset, "",
            commitPending = true,
            pendingFinalPath = declared.absolutePath,
            pendingPartFileKey = "",
            pendingPartSha256 = sha,
        )
        val outcome = runBlocking {
            GoDownloader(
                temp.root, job, retryDelayMs = 0,
                onCommitted = { _, _ -> },
                openPartDescriptor = { 1 },
                openSession = { _, _ -> error("must not open session") },
            ).run { _, _ -> }
        }
        assertTrue("error=${outcome.error}", outcome.ok)
        assertEquals(final.absolutePath, outcome.finalPath)
    }

    @Test
    fun sameSizeDifferentContentWithoutShaIsNeverClaimed() {
        val job = job("pending-lookalike")
        DownloadStore.partFile(temp.root, job).writeBytes(ByteArray(8) { 7 })
        DownloadStore.write(temp.root, job, 8, 8, sourceSha256 = "")
        val declared = DownloadStore.prepareCommit(temp.root, job)
        // Rename a distinct same-size external file over the path so its inode/fileKey differs.
        val external = File(temp.root, "external-lookalike.bin").apply { writeBytes(ByteArray(8) { 99 }) }
        external.renameTo(declared)
        DownloadStore.partFile(temp.root, job).delete()
        val sessions = java.util.concurrent.atomic.AtomicInteger()
        val history = java.util.concurrent.atomic.AtomicInteger()
        val downloader = GoDownloader(
            baseDir = temp.root,
            job = job,
            retryDelayMs = 0,
            onCommitted = { _, _ -> history.incrementAndGet() },
            openPartDescriptor = { 1 },
            openSession = { _, _ -> sessions.incrementAndGet(); FakeSession() },
        )

        val outcome = runBlocking { downloader.run { _, _ -> } }

        assertFalse(outcome.ok)
        assertEquals(0, history.get())
        assertEquals(0, sessions.get())
        assertTrue(outcome.error.orEmpty().contains("归属证据不符"))
        assertEquals(8, declared.length())
    }

    @Test
    fun fileKeyMismatchWithPartPresentClearsOnlyPendingAndKeepsExternalFinal() {
        val job = job("pending-key-mismatch")
        val part = DownloadStore.partFile(temp.root, job)
        part.writeBytes(ByteArray(8) { 7 })
        DownloadStore.write(temp.root, job, 8, 8, sourceSha256 = "")
        val declared = DownloadStore.prepareCommit(temp.root, job)
        val external = File(declared.parentFile, "external.bin")
        external.writeBytes(ByteArray(8) { 88 })
        // Simulate another task's file occupying the declared name; our part still exists.
        external.copyTo(declared, overwrite = true)
        val sessions = java.util.concurrent.atomic.AtomicInteger()
        val downloader = GoDownloader(
            baseDir = temp.root,
            job = job,
            retryDelayMs = 0,
            maxLocalAttempts = 1,
            onCommitted = { _, _ -> },
            openPartDescriptor = { 1 },
            openSession = { _, _ ->
                sessions.incrementAndGet()
                FakeSession(result = """{"state":"failed","error":"stop","errorCode":11}""")
            },
        )

        val outcome = runBlocking { downloader.run { _, _ -> } }

        assertFalse(outcome.ok)
        assertEquals(1, sessions.get())
        assertTrue("external final must not be deleted", declared.exists())
        assertTrue(part.exists())
        assertEquals("", DownloadStore.readForRecovery(temp.root, job)?.pendingFinalPath)
    }

    @Test
    fun legacyPendingWithoutFileKeyOrShaStaysManual() {
        val job = job("pending-legacy-evidence")
        val target = File(temp.root, "report.bin").apply { writeBytes(ByteArray(8)) }
        DownloadStore.write(
            temp.root, job, 8, 8, sourceSha256 = "",
            commitPending = true, pendingFinalPath = target.absolutePath,
            pendingPartFileKey = "", pendingPartSha256 = "",
        )
        val history = java.util.concurrent.atomic.AtomicInteger()
        val outcome = runBlocking {
            GoDownloader(
                temp.root, job, retryDelayMs = 0,
                onCommitted = { _, _ -> history.incrementAndGet() },
                openPartDescriptor = { 1 },
                openSession = { _, _ -> error("must not open session") },
            ).run { _, _ -> }
        }
        assertFalse(outcome.ok)
        assertEquals(DownloadFailure.LOCAL_TERMINAL, outcome.failure)
        assertEquals(0, history.get())
        assertTrue(outcome.error.orEmpty().contains("归属证据不符"))
    }

    @Test
    fun pendingSizeMismatchAndShaMismatchAreFatalAndDoNotDownload() {
        val sizeJob = job("pending-size")
        DownloadStore.partFile(temp.root, sizeJob).writeBytes(ByteArray(8) { 7 })
        DownloadStore.write(temp.root, sizeJob, 8, 8, "")
        val sizeTarget = DownloadStore.prepareCommit(temp.root, sizeJob)
        sizeTarget.writeBytes(ByteArray(7))
        DownloadStore.partFile(temp.root, sizeJob).delete()

        val sizeOutcome = runBlocking {
            GoDownloader(
                temp.root, sizeJob, retryDelayMs = 0,
                openPartDescriptor = { 1 },
                openSession = { _, _ -> error("must not open session") },
            ).run { _, _ -> }
        }
        assertFalse(sizeOutcome.ok)
        assertEquals(DownloadFailure.LOCAL_TERMINAL, sizeOutcome.failure)
        assertTrue(sizeOutcome.error.orEmpty().contains("大小不符"))

        val shaJob = job("pending-sha")
        DownloadStore.partFile(temp.root, shaJob).writeBytes(ByteArray(8) { 7 })
        DownloadStore.write(temp.root, shaJob, 8, 8, sourceSha256 = "0".repeat(64))
        val shaTarget = DownloadStore.prepareCommit(temp.root, shaJob)
        val replacement = File(temp.root, "sha-replacement.bin").apply { writeBytes(ByteArray(8)) }
        replacement.renameTo(shaTarget)
        DownloadStore.partFile(temp.root, shaJob).delete()
        val shaOutcome = runBlocking {
            GoDownloader(
                temp.root, shaJob, retryDelayMs = 0,
                openPartDescriptor = { 1 },
                openSession = { _, _ -> error("must not open session") },
            ).run { _, _ -> }
        }
        assertFalse("sha error=${shaOutcome.error}", shaOutcome.ok)
        assertEquals(DownloadFailure.LOCAL_TERMINAL, shaOutcome.failure)
        assertTrue(shaOutcome.error.orEmpty().contains("归属证据不符"))
    }

    @Test
    fun missingPendingTargetWithPartStillPresentClearsIntentAndRetriesSameName() {
        val job = job("pending-part-present")
        val part = DownloadStore.partFile(temp.root, job)
        part.writeBytes(ByteArray(8) { 7 })
        DownloadStore.write(temp.root, job, 8, 8, "")
        DownloadStore.prepareCommit(temp.root, job)
        val sessions = java.util.concurrent.atomic.AtomicInteger()
        val downloader = GoDownloader(
            baseDir = temp.root,
            job = job,
            retryDelayMs = 0,
            maxLocalAttempts = 1,
            onCommitted = { _, _ -> },
            openPartDescriptor = { 1 },
            openSession = { _, _ ->
                sessions.incrementAndGet()
                FakeSession(result = """{"state":"failed","error":"stop-after-prepare","errorCode":11}""")
            },
        )

        val outcome = runBlocking { downloader.run { _, _ -> } }

        assertFalse(outcome.ok)
        assertEquals(1, sessions.get())
        assertEquals("", DownloadStore.readForRecovery(temp.root, job)?.pendingFinalPath)
        assertFalse(DownloadStore.readForRecovery(temp.root, job)?.commitPending ?: true)
    }

    @Test
    fun occupiedDeclaredTargetFailsWithoutAllocatingAnotherName() {
        val job = job("pending-occupied")
        val part = DownloadStore.partFile(temp.root, job)
        part.writeBytes(ByteArray(8) { 7 })
        DownloadStore.write(temp.root, job, 8, 8, "")
        val declared = DownloadStore.prepareCommit(temp.root, job)
        val occupant = File(declared.parentFile, "other.bin")
        // Replace the declared path with an unrelated pre-existing file after declaration.
        declared.writeText("occupied")
        val before = temp.root.listFiles()!!.map { it.name }.toSet()

        assertThrows(DeclaredTargetOccupiedException::class.java) {
            DownloadStore.commitPartAtomic(temp.root, job, declaredTarget = declared)
        }

        assertEquals("occupied", declared.readText())
        assertTrue(part.exists())
        assertEquals(before, temp.root.listFiles()!!.map { it.name }.toSet())
        assertFalse(occupant.exists())
    }

    @Test
    fun unresolvedCommitPendingFailsClosedInsteadOfRedownloading() {
        val job = job("commit-pending")
        DownloadStore.write(
            temp.root, job, committedBytes = 8, resumeOffset = 8, sourceSha256 = "",
            commitPending = true, pendingFinalPath = "",
        )
        val sessions = java.util.concurrent.atomic.AtomicInteger()
        val downloader = GoDownloader(
            baseDir = temp.root,
            job = job,
            retryDelayMs = 0,
            onCommitted = { _, _ -> },
            openPartDescriptor = { 1 },
            openSession = { _, _ -> sessions.incrementAndGet(); FakeSession() },
        )

        val outcome = runBlocking { downloader.run { _, _ -> } }

        assertFalse(outcome.ok)
        assertEquals(DownloadFailure.LOCAL_TERMINAL, outcome.failure)
        assertTrue(outcome.error.orEmpty().contains("未知文件名"))
        assertEquals(0, sessions.get())
    }

    @Test
    fun localTerminalFailureIsNotRetried() {
        val opens = java.util.concurrent.atomic.AtomicInteger()
        val downloader = GoDownloader(
            baseDir = temp.root,
            job = job(),
            retryDelayMs = 0,
            openPartDescriptor = {
                opens.incrementAndGet()
                throw SecurityException("permission denied")
            },
            openSession = { _, _ -> FakeSession() },
        )

        val outcome = runBlocking { downloader.run { _, _ -> } }

        assertEquals(DownloadFailure.LOCAL_TERMINAL, outcome.failure)
        assertEquals("ENOSPC/EACCES-like terminal errors must run once", 1, opens.get())
        assertTrue(outcome.error.orEmpty().startsWith("本地存储错误："))
    }

    @Test
    fun transientLocalIoUsesTheBoundedLocalBudget() {
        val opens = java.util.concurrent.atomic.AtomicInteger()
        val downloader = GoDownloader(
            baseDir = temp.root,
            job = job(),
            retryDelayMs = 0,
            openPartDescriptor = {
                opens.incrementAndGet()
                throw java.io.IOException("temporary io")
            },
            openSession = { _, _ -> FakeSession() },
        )

        val outcome = runBlocking { downloader.run { _, _ -> } }

        assertEquals(DownloadFailure.LOCAL_RETRYABLE, outcome.failure)
        assertEquals("local transient I/O must use the bounded budget", 2, opens.get())
    }

    @Test
    fun deterministicRemoteCodeIsNotRetried() {
        val opens = java.util.concurrent.atomic.AtomicInteger()
        val downloader = GoDownloader(
            baseDir = temp.root,
            job = job(),
            retryDelayMs = 0,
            openPartDescriptor = { 1 },
            openSession = { _, _ ->
                opens.incrementAndGet()
                FakeSession(result = """{"state":"failed","error":"no such file","errorCode":11}""")
            },
        )

        val outcome = runBlocking { downloader.run { _, _ -> } }

        assertEquals(DownloadFailure.REMOTE_TERMINAL, outcome.failure)
        assertEquals(11, outcome.code)
        assertEquals(1, opens.get())
    }

    @Test
    fun unknownRemoteFailureKeepsTheExistingAttemptBudget() {
        val opens = java.util.concurrent.atomic.AtomicInteger()
        val downloader = GoDownloader(
            baseDir = temp.root,
            job = job(),
            retryDelayMs = 0,
            openPartDescriptor = { 1 },
            openSession = { _, _ ->
                opens.incrementAndGet()
                FakeSession(result = """{"state":"failed","error":"network","errorCode":0}""")
            },
        )

        val outcome = runBlocking { downloader.run { _, _ -> } }

        assertEquals(DownloadFailure.REMOTE_RETRYABLE, outcome.failure)
        assertEquals(4, opens.get())
    }

    @Test
    fun explicitRemoteCategoryOverridesTheLegacyCodeTable() {
        val opens = java.util.concurrent.atomic.AtomicInteger()
        val downloader = GoDownloader(
            baseDir = temp.root,
            job = job(),
            retryDelayMs = 0,
            openPartDescriptor = { 1 },
            openSession = { _, _ ->
                opens.incrementAndGet()
                FakeSession(result = """{"state":"failed","error":"denied","errorCode":0,"failure":"remote_terminal"}""")
            },
        )

        val outcome = runBlocking { downloader.run { _, _ -> } }

        assertEquals(DownloadFailure.REMOTE_TERMINAL, outcome.failure)
        assertEquals(1, opens.get())
    }

    @Test
    fun terminalErrnoCoversDiskPermissionReadOnlyAndLongNames() {
        listOf(28, 13, 30, 36, 22).forEach {
            assertTrue("errno $it must be terminal", terminalErrno(it))
        }
        assertFalse(terminalErrno(5))
    }

    private fun downloader(
        dir: File,
        session: DownloadSession,
        job: DownloadJob = job(),
        stallTimeoutMs: Long = 5_000,
        onCommitted: (String, String) -> Unit = { _, _ -> },
    ) = GoDownloader(
        baseDir = dir,
        job = job,
        stallTimeoutMs = stallTimeoutMs,
        retryDelayMs = 0,
        onCommitted = onCommitted,
        openPartDescriptor = { 1 },
        openSession = { _, _ -> session },
    )

    private fun job(id: String = "p2-03-job") = DownloadJob(
        transferId = id,
        accountId = "p2-03@example.com",
        deviceId = "device-1",
        deviceName = "Workstation",
        rootId = "root",
        rootName = "Home",
        sourcePath = "docs/report.bin",
        name = "report.bin",
        size = 8,
        mtime = 1_700_000_000,
        state = DownloadJob.STATE_RUNNING,
        createdAt = 100,
        updatedAt = 200,
    )

    private class FakeSession(
        private val result: String = "{}",
        private val startError: Throwable? = null,
        private val routeError: Throwable? = null,
        private val closeError: Throwable? = null,
        private val completeOnStart: Boolean = true,
    ) : DownloadSession {
        val cancelled = java.util.concurrent.atomic.AtomicInteger()
        val closed = java.util.concurrent.atomic.AtomicInteger()

        override fun start(listener: FileProgressListener) {
            startError?.let { throw it }
            if (completeOnStart) listener.onDone()
        }

        override fun resultJSON(): String = result

        override fun route(): String {
            routeError?.let { throw it }
            return "direct"
        }

        override fun cancel() {
            cancelled.incrementAndGet()
        }

        override fun closeBounded(timeoutMs: Int): Boolean {
            closed.incrementAndGet()
            closeError?.let { throw it }
            return true
        }
    }
}
