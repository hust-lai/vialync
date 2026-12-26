package com.vialync.android.transfer

import android.os.Process
import android.os.SystemClock
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.vialync.android.core.AtomicJson
import com.vialync.android.core.GoClient
import java.io.File
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume
import org.junit.Test
import org.junit.runner.RunWith

/**
 * ANDROID-P1-07 on-device verification: real app storage, real file renames and a real process death.
 *
 * The kill scenario is split in two tests because the app process must die in between. It cannot run in a
 * single `connectedAndroidTest` invocation (Gradle also uninstalls the app, wiping its data), so run it
 * manually against the two APKs:
 *
 * ```
 * adb install -r app/build/outputs/apk/debug/app-debug.apk
 * adb install -r app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
 * adb shell am instrument -w -e class com.vialync.android.transfer.DownloadRecoveryInstrumentationTest#seedRunningJobForProcessKill \
 *   com.vialync.android.test/androidx.test.runner.AndroidJUnitRunner
 * adb shell am force-stop com.vialync.android
 * adb shell am instrument -w -e class com.vialync.android.transfer.DownloadRecoveryInstrumentationTest#verifyRunningJobRecoveredAfterProcessKill \
 *   com.vialync.android.test/androidx.test.runner.AndroidJUnitRunner
 * adb shell am instrument -w -e class com.vialync.android.transfer.DownloadRecoveryInstrumentationTest#seedCommittedFinalBeforeHistory \
 *   com.vialync.android.test/androidx.test.runner.AndroidJUnitRunner
 * adb shell am force-stop com.vialync.android
 * adb shell am instrument -w -e class com.vialync.android.transfer.DownloadRecoveryInstrumentationTest#verifyCommittedFinalRecoveredAfterKill \
 *   com.vialync.android.test/androidx.test.runner.AndroidJUnitRunner
 * ```
 *
 * The verify phases skip themselves when their durable phase marker does not prove a fresh process, so a
 * plain suite run stays green. The committed-final phase stops after the real link/move and before
 * markCommitted, Go history completion and queue DONE.
 */
@RunWith(AndroidJUnit4::class)
class DownloadRecoveryInstrumentationTest {

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val queueFile = File(context.filesDir, ".vialync/download_queue.json")
    private val downloadDir = DownloadStore.dir(context)
    private val queueStore = DownloadQueueStore(queueFile)
    private val phaseMarker = File(context.filesDir, ".vialync/p1-07-kill.uptime")
    private val committedPhaseMarker = File(context.filesDir, ".vialync/p1-07-committed-kill.json")
    private val go: GoClient
        get() = (context.applicationContext as com.vialync.android.VialyncApp).go

    @Test
    fun seedRunningJobForProcessKill() {
        // Start from a clean slate so a previous failed run cannot mask a new part/UUID.
        DownloadQueueStore(queueFile).load(ACCOUNT).forEach { old ->
            runCatching { DownloadStore.partFile(downloadDir, old).delete() }
            runCatching { DownloadStore.sidecarFile(downloadDir, old).delete() }
        }
        val job = job(KILL_TRANSFER, DownloadJob.STATE_RUNNING, KILL_NAME)
        DownloadQueueStore(queueFile).upsert(job)
        val part = DownloadStore.partFile(downloadDir, job)
        part.parentFile?.mkdirs()
        part.writeBytes(ByteArray(4096) { 5 })
        DownloadStore.write(downloadDir, job, 4096, 4096, "")
        // Phase-1 timestamp: verify only counts when the app process starts *after* this moment.
        phaseMarker.parentFile?.mkdirs()
        phaseMarker.writeText(SystemClock.uptimeMillis().toString())

        val stored = DownloadQueueStore(queueFile).get(ACCOUNT, KILL_TRANSFER)
        assertNotNull("queue entry must be durable before the process dies", stored)
        assertEquals(DownloadJob.STATE_RUNNING, stored!!.state)
        assertTrue("part must survive the kill", part.isFile)
    }

    /** Runs in a fresh app process: DownloadController.init must have turned running into retryable. */
    @Test
    fun verifyRunningJobRecoveredAfterProcessKill() {
        val job = DownloadQueueStore(queueFile).get(ACCOUNT, KILL_TRANSFER)
        // Only meaningful in the documented two-phase run: seed → adb force-stop → verify. Require that this
        // process started after the seed wrote its marker, which is what a real force-stop produces; inside a
        // plain suite run the process is older than the seed, so the test skips itself.
        val seedUptime = phaseMarker.takeIf { it.isFile }?.readText()?.trim()?.toLongOrNull()
        Assume.assumeTrue(
            "requires the two-phase host run: seed → adb force-stop → verify",
            seedUptime != null && Process.getStartUptimeMillis() > seedUptime,
        )
        assertNotNull("queue entry must survive the process kill", job)
        assertEquals(DownloadJob.STATE_RETRYABLE, job!!.state)
        assertEquals(KILL_TRANSFER, job.transferId)
        assertEquals(4096L, job.size)

        val part = DownloadStore.partFile(downloadDir, job)
        assertTrue("the interrupted part must be kept for the same-id retry", part.isFile)
        assertEquals(4096L, part.length())
        val sameTransferParts = downloadDir.listFiles().orEmpty()
            .count { it.name.startsWith("vialync-dl-") && it.name.endsWith("-$KILL_NAME.part") }
        assertEquals("a cold start must not create another part", 1, sameTransferParts)

        runCatching { part.delete() }
        DownloadQueueStore(queueFile).removePending(ACCOUNT)
        phaseMarker.delete()
    }

    /**
     * Phase 1 of the post-commit kill scenario. The final file is really linked/moved into place, but
     * neither markCommitted nor Go's history update nor queue DONE has happened. The running history row
     * is a local fixture so this phase needs no network; phase 2 uses the real Go update API.
     */
    @Test
    fun seedCommittedFinalBeforeHistory() {
        val job = committedJob(DownloadJob.STATE_RUNNING)
        cleanupCommittedFixture(job)

        val payload = committedPayload()
        val sha = DownloadStore.sha256(writeOwnPart(job, payload))
        writeRunningHistoryFixture(job)
        queueStore.upsert(job)

        val declared = DownloadStore.prepareCommit(downloadDir, job, sourceSha256 = sha)
        assertEquals(COMMITTED_NAME, declared.name)
        val final = DownloadStore.commitPartAtomic(downloadDir, job, declaredTarget = declared)
        assertFalse("the committed part must be gone", DownloadStore.partFile(downloadDir, job).exists())
        assertTrue("real final must survive", final.isFile)

        val pending = DownloadStore.readForRecovery(downloadDir, job)
        assertNotNull(pending)
        assertTrue(pending!!.commitPending)
        assertEquals(final.absolutePath, pending.pendingFinalPath)
        assertEquals("", pending.committedFinalPath)
        assertEquals(
            "phase 1 must stop before the Go history update",
            TransferFile.STATE_RUNNING,
            committedHistory().single().state,
        )

        committedPhaseMarker.writeText(
            JSONObject()
                .put("seedUptimeMs", SystemClock.uptimeMillis())
                .put("finalPath", final.absolutePath)
                .put("sha256", sha)
                .put("size", payload.size)
                .toString(),
        )
        val stored = queueStore.get(ACCOUNT, COMMITTED_TRANSFER)
        assertEquals(DownloadJob.STATE_RUNNING, stored?.state)
        assertEquals("", stored?.committedFinalPath)
    }

    /** Runs after force-stop in a fresh app process; requires [seedCommittedFinalBeforeHistory]. */
    @Test
    fun verifyCommittedFinalRecoveredAfterKill() {
        val marker = committedPhaseMarker.takeIf { it.isFile }?.readText().orEmpty()
        val json = runCatching { JSONObject(marker) }.getOrNull()
        Assume.assumeTrue(
            "requires seedCommittedFinalBeforeHistory → adb force-stop → verify",
            json != null && Process.getStartUptimeMillis() > json.optLong("seedUptimeMs"),
        )
        val markerJson = json!!
        val declaredPath = markerJson.getString("finalPath")
        val expectedSha = markerJson.getString("sha256")
        val expectedSize = markerJson.getLong("size")

        val stored = queueStore.get(ACCOUNT, COMMITTED_TRANSFER)
        assertNotNull("queue row must survive the kill", stored)
        assertEquals(DownloadJob.STATE_RETRYABLE, stored!!.state)
        assertEquals("", stored.committedFinalPath)
        val job = stored
        val part = DownloadStore.partFile(downloadDir, job)
        assertFalse("a committed final must not retain its .part", part.exists())
        val final = File(declaredPath)
        assertTrue("pending final must survive", final.isFile)
        assertEquals(expectedSize, final.length())
        assertEquals(expectedSha, DownloadStore.sha256(final))
        assertEquals(1, committedFinalFiles().size)
        assertEquals(COMMITTED_NAME, final.name)

        val before = DownloadStore.readForRecovery(downloadDir, job)
        assertTrue(before?.commitPending == true)
        assertEquals(declaredPath, before?.pendingFinalPath)
        assertEquals(1, committedHistory().size)
        assertEquals(TransferFile.STATE_RUNNING, committedHistory().single().state)

        val sessions = AtomicInteger()
        val historyUpdates = AtomicInteger()
        val downloader = GoDownloader(
            baseDir = downloadDir,
            job = job,
            retryDelayMs = 0,
            onCommitted = { path, uri ->
                historyUpdates.incrementAndGet()
                // Real agent/mobile history through gomobile, not a test fake.
                go.updateTransferFinalPath(COMMITTED_TRANSFER, path, uri)
            },
            openPartDescriptor = { error("recovery must not open/recreate the part") },
            openSession = { _, _ ->
                sessions.incrementAndGet()
                error("committed-final recovery must never open a download session")
            },
        )
        val outcome = runBlocking {
            kotlinx.coroutines.withTimeout(60_000) { downloader.run { _, _ -> } }
        }

        assertTrue("error=${outcome.error}", outcome.ok)
        assertEquals(declaredPath, outcome.finalPath)
        assertEquals(expectedSize, outcome.bytes)
        assertTrue(outcome.finalCommittedAt > 0)
        assertEquals(0, sessions.get())
        assertEquals(1, historyUpdates.get())
        assertEquals(1, committedFinalFiles().size)
        assertFalse(File(downloadDir, "$COMMITTED_STEM (1)$COMMITTED_SUFFIX").exists())

        val marked = DownloadStore.readForRecovery(downloadDir, job)
        assertEquals(declaredPath, marked?.committedFinalPath)
        assertEquals("", marked?.pendingFinalPath)
        assertFalse(marked?.commitPending ?: true)
        val recoveredHistory = committedHistory().single()
        assertEquals(TransferFile.STATE_DONE, recoveredHistory.state)
        assertEquals(declaredPath, recoveredHistory.finalPath)
        assertTrue(recoveredHistory.files.single().state == TransferFile.STATE_DONE)

        val live = TransferRecord(
            id = COMMITTED_TRANSFER,
            accountId = ACCOUNT,
            deviceId = job.deviceId,
            deviceName = job.deviceName,
            files = listOf(
                TransferFile(
                    name = job.name,
                    size = expectedSize,
                    state = TransferFile.STATE_RUNNING,
                    transferredBytes = expectedSize,
                ),
            ),
            totalBytes = expectedSize,
            transferredBytes = expectedSize,
            state = TransferFile.STATE_RUNNING,
            createdAt = job.createdAt,
            updatedAt = job.updatedAt,
            direction = TransferRecord.DIRECTION_RECEIVE,
            rootId = job.rootId,
            sourcePath = job.sourcePath,
        )
        val settlement = settleDownloadOutcome(
            job = job,
            live = live,
            outcome = outcome,
            updatedAt = System.currentTimeMillis(),
            persist = { updated ->
                queueStore.upsert(updated)
                true
            },
            clearSidecar = { doneJob -> DownloadStore.clear(downloadDir, doneJob) },
        )
        assertTrue("queue DONE must be durably persisted", settlement.persisted)
        assertEquals(DownloadJob.STATE_DONE, settlement.job.state)
        assertEquals(declaredPath, settlement.job.finalPath)
        assertEquals(declaredPath, settlement.job.committedFinalPath)
        assertFalse("DONE queue write allows only exact sidecar cleanup", DownloadStore.sidecarFile(downloadDir, job).exists())
        assertEquals(DownloadJob.STATE_DONE, queueStore.get(ACCOUNT, COMMITTED_TRANSFER)?.state)

        // Remove only this fixed fixture: queue row, Go history row, part/sidecar, matching finals and marker.
        cleanupCommittedFixture(job)
        assertFalse(committedPhaseMarker.exists())
        assertEquals(0, queueStore.load(ACCOUNT).count { it.transferId == COMMITTED_TRANSFER })
        assertEquals(0, committedHistory().size)
        assertEquals(0, committedFinalFiles().size)
    }

    @Test
    fun sidecarFromAnotherAccountIsQuarantinedOnDevice() {
        val dir = File(downloadDir, "p1-07-sidecar").apply { mkdirs() }
        try {
            val owner = job("sidecar-account", DownloadJob.STATE_RETRYABLE)
            val part = DownloadStore.partFile(dir, owner)
            part.writeBytes(ByteArray(64) { 9 })
            DownloadStore.write(dir, owner, 64, 64, "")

            val prepared = DownloadStore.prepare(dir, owner.copy(accountId = "other@example.com"), restart = false)

            assertEquals(0L, prepared.startOffset)
            assertFalse("foreign-account part must not be reused", part.exists())
            val quarantined = dir.listFiles().orEmpty().filter { it.name.contains(".quarantine-") }
            assertEquals(2, quarantined.size)
            assertTrue(quarantined.any { it.isFile && it.length() == 64L })
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun orphanCleanupKeepsActiveUnknownAndFinalFilesOnDevice() {
        val dir = File(downloadDir, "p1-07-orphans").apply { mkdirs() }
        try {
            val now = System.currentTimeMillis()
            val active = job("active-job", DownloadJob.STATE_RUNNING)
            val activePart = DownloadStore.partFile(dir, active).apply { writeText("active") }
            val orphan = job("orphan-job", DownloadJob.STATE_RETRYABLE)
            val orphanPart = DownloadStore.partFile(dir, orphan).apply { writeText("orphan") }
            val orphanSidecar = DownloadStore.sidecarFile(dir, orphan).apply { writeText("orphan") }
            val unknown = File(dir, "unrelated.part").apply { writeText("keep") }
            val finalFile = File(dir, "keep-me.pdf").apply { writeText("keep") }
            listOf(activePart, orphanPart, orphanSidecar, unknown, finalFile)
                .forEach { it.setLastModified(now - 10_000) }

            DownloadStore.cleanupOrphans(dir, listOf(active), now, maxAgeMs = 5_000)

            assertTrue(activePart.exists())
            assertFalse(orphanPart.exists())
            assertFalse(orphanSidecar.exists())
            assertTrue("unknown names are never deleted", unknown.exists())
            assertTrue("finished downloads are never deleted", finalFile.exists())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun commitOnExternalStorageNeverOverwrites() {
        val dir = File(downloadDir, "p1-08-commit").apply { mkdirs() }
        try {
            val job = job("p1-08-commit", DownloadJob.STATE_DONE, COMMIT_NAME)
            val part = DownloadStore.partFile(dir, job)
            part.writeBytes(ByteArray(16) { 1 })
            val first = DownloadStore.commitPartAtomic(dir, job)
            part.writeBytes(ByteArray(16) { 2 })
            val second = DownloadStore.commitPartAtomic(dir, job)

            assertNotEquals(first.name, second.name)
            assertArrayEquals(ByteArray(16) { 1 }, first.readBytes())
            assertArrayEquals(ByteArray(16) { 2 }, second.readBytes())
            assertFalse("the committed part must be gone", part.exists())
        } finally {
            dir.deleteRecursively()
        }
    }

    private fun committedJob(state: String): DownloadJob =
        job(COMMITTED_TRANSFER, state, COMMITTED_NAME).copy(size = COMMITTED_PAYLOAD.size.toLong())

    private fun committedPayload(): ByteArray =
        ByteArray(8192) { (it % 251).toByte() }

    private fun writeOwnPart(job: DownloadJob, payload: ByteArray): File {
        val part = DownloadStore.partFile(downloadDir, job)
        part.parentFile?.mkdirs()
        part.writeBytes(payload)
        DownloadStore.write(downloadDir, job, payload.size.toLong(), payload.size.toLong(), "")
        return part
    }

    private fun committedFinalFiles(): List<File> = downloadDir.listFiles().orEmpty().filter {
        it.isFile && it.name == COMMITTED_NAME ||
            it.isFile && it.name.startsWith("$COMMITTED_STEM (") && it.name.endsWith(COMMITTED_SUFFIX)
    }

    private fun committedHistory(): List<TransferRecord> = parseTransferHistory(go.listTransfersJSON())
        .filter { it.id == COMMITTED_TRANSFER && it.accountId == ACCOUNT }

    /**
     * The Go API deliberately refuses to fabricate history for an unknown transfer. Seed only this fixed
     * record through the same JSON schema, preserving every other record byte-for-byte at the document
     * level. It is removed again by [cleanupCommittedFixture].
     */
    private fun writeRunningHistoryFixture(job: DownloadJob) {
        val file = historyFile()
        check(!file.exists() || file.isFile) { "history path is not a regular file; refusing to overwrite" }
        val root = if (file.isFile) {
            JSONObject(file.readText())
        } else {
            JSONObject().put("version", 2).put("transfers", JSONArray())
        }
        val old = root.optJSONArray("transfers") ?: JSONArray()
        val kept = JSONArray()
        for (i in 0 until old.length()) {
            val rec = old.optJSONObject(i)
            if (rec == null) {
                kept.put(old.get(i))
            } else if (rec.optString("transferId") != COMMITTED_TRANSFER ||
                normalizeDownloadAccount(rec.optString("accountId")) != ACCOUNT
            ) {
                kept.put(rec)
            }
        }
        val payload = committedPayload()
        kept.put(
            JSONObject()
                .put("version", 2)
                .put("transferId", COMMITTED_TRANSFER)
                .put("createdAt", job.createdAt)
                .put("updatedAt", job.updatedAt)
                .put("targetDeviceId", job.deviceId)
                .put("direction", TransferRecord.DIRECTION_RECEIVE)
                .put("rootId", job.rootId)
                .put("sourcePath", job.sourcePath)
                .put("targetUri", job.targetUri)
                .put("accountId", ACCOUNT)
                .put("finalPath", "")
                .put("state", TransferFile.STATE_RUNNING)
                .put("errorCode", 0)
                .put("totalBytes", payload.size)
                .put("transferredBytes", payload.size)
                .put("files", JSONArray().put(
                    JSONObject()
                        .put("name", job.name)
                        .put("size", payload.size)
                        .put("state", TransferFile.STATE_RUNNING)
                        .put("errorCode", 0)
                        .put("transferredBytes", payload.size)
                        .put("startOffset", 0)
                        .put("resumeOffset", payload.size),
                )),
        )
        root.put("version", 2).put("transfers", kept)
        AtomicJson.write(file, root.toString())
    }

    private fun removeHistoryFixture() {
        val file = historyFile()
        if (!file.isFile) return
        val root = runCatching { JSONObject(file.readText()) }.getOrNull() ?: return
        val old = root.optJSONArray("transfers") ?: return
        val kept = JSONArray()
        var removed = false
        for (i in 0 until old.length()) {
            val rec = old.optJSONObject(i)
            if (rec != null &&
                rec.optString("transferId") == COMMITTED_TRANSFER &&
                normalizeDownloadAccount(rec.optString("accountId")) == ACCOUNT
            ) {
                removed = true
            } else if (rec == null) {
                kept.put(old.get(i))
            } else {
                kept.put(rec)
            }
        }
        if (removed) AtomicJson.write(file, root.put("transfers", kept).toString())
    }

    private fun historyFile(): File = File(context.filesDir, ".vialync/transfers.json")

    private fun cleanupCommittedFixture(job: DownloadJob) {
        // Never use removePending here: it would touch other jobs belonging to this test account.
        rewriteQueueWithout()
        removeHistoryFixture()
        // Read the exact destination before deleting the sidecar, including after a failed prior run.
        val existingSidecar = runCatching { DownloadStore.read(downloadDir, job) }.getOrNull()
        val recordedPaths = listOfNotNull(
            committedPhaseMarker.takeIf { it.isFile }?.readText()
                ?.let { runCatching { JSONObject(it).optString("finalPath") }.getOrNull() },
            existingSidecar?.pendingFinalPath,
            existingSidecar?.committedFinalPath,
            job.committedFinalPath,
            job.finalPath,
        ).filter { it.isNotBlank() }
        runCatching { DownloadStore.partFile(downloadDir, job).delete() }
        runCatching { DownloadStore.sidecarFile(downloadDir, job).delete() }
        // Delete only this job's exact recorded destination, never every file with the probe prefix.
        recordedPaths.map(::File).distinct().forEach { target ->
            val ownedName = target.name == COMMITTED_NAME ||
                target.name.startsWith("$COMMITTED_STEM (") && target.name.endsWith(COMMITTED_SUFFIX)
            if (ownedName && target.parentFile?.canonicalFile == downloadDir.canonicalFile) {
                runCatching { target.delete() }
            }
        }
        committedPhaseMarker.delete()
    }

    /** Replace the queue doc with all unrelated accounts/jobs preserved; no batch state is changed. */
    private fun rewriteQueueWithout() {
        // Upsert cannot delete one id, so remove it through a narrow JSON edit. Read the current document
        // each time and write the untouched batch array back with the same atomic writer as production.
        if (!queueFile.isFile) return
        val root = JSONObject(queueFile.readText())
        val array = root.optJSONArray("jobs") ?: JSONArray()
        val kept = JSONArray()
        for (i in 0 until array.length()) {
            val o = array.optJSONObject(i) ?: continue
            if (o.optString("transferId") != COMMITTED_TRANSFER ||
                normalizeDownloadAccount(o.optString("accountId")) != ACCOUNT
            ) {
                kept.put(o)
            }
        }
        root.put("jobs", kept)
        AtomicJson.write(queueFile, root.toString())
    }

    private fun job(id: String, state: String, name: String = "report.pdf") = DownloadJob(
        transferId = id,
        accountId = ACCOUNT,
        deviceId = "device-1",
        deviceName = "Workstation",
        rootId = "root",
        rootName = "Home",
        sourcePath = "docs/$name",
        name = name,
        size = 4096,
        mtime = 1_700_000_000,
        state = state,
        createdAt = 100,
        updatedAt = 200,
    )

    private companion object {
        const val ACCOUNT = "p1-07@example.com"
        const val KILL_TRANSFER = "1f7e0a11-2222-4333-8444-555566667777"
        const val KILL_NAME = "p1-07-kill-probe.pdf"
        const val COMMITTED_TRANSFER = "2f8e1a22-3333-4444-8555-666677778888"
        const val COMMITTED_STEM = "p1-07-committed-kill"
        const val COMMITTED_SUFFIX = ".bin"
        const val COMMITTED_NAME = "$COMMITTED_STEM$COMMITTED_SUFFIX"
        val COMMITTED_PAYLOAD = ByteArray(8192) { (it % 251).toByte() }
        const val COMMIT_NAME = "p1-08-commit.bin"
    }
}
