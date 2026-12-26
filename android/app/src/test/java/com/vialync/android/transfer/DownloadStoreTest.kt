package com.vialync.android.transfer

import java.io.File
import java.io.IOException
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class DownloadStoreTest {

    @Rule @JvmField
    val temp = TemporaryFolder()

    @Test
    fun differentAccountSidecarIsQuarantinedAndNeverResumed() {
        val dir = temp.newFolder("downloads")
        val original = job()
        val part = DownloadStore.partFile(dir, original)
        part.writeBytes(ByteArray(32) { 7 })
        DownloadStore.write(dir, original, committedBytes = 32, resumeOffset = 32, sourceSha256 = "abc")
        val otherAccount = original.copy(accountId = "b@example.com")

        val prepared = DownloadStore.prepare(dir, otherAccount, restart = false)

        assertEquals(0, prepared.startOffset)
        assertFalse(part.exists())
        val quarantined = dir.listFiles().orEmpty().filter { it.name.contains("quarantine") }
        assertEquals(2, quarantined.size)
        assertTrue(quarantined.any { it.isFile && it.length() == 32L })
        assertNotEquals(part.name, DownloadStore.sanitize(original.name))
    }

    @Test
    fun changedSourceIsQuarantinedEvenForSameAccountAndTransfer() {
        val dir = temp.newFolder("downloads")
        val original = job()
        val part = DownloadStore.partFile(dir, original)
        part.writeText("committed-prefix")
        DownloadStore.write(dir, original, committedBytes = 16, resumeOffset = 16, sourceSha256 = "")

        val prepared = DownloadStore.prepare(dir, original.copy(sourcePath = "docs/other.pdf"), restart = false)

        assertEquals(0, prepared.startOffset)
        assertTrue(dir.listFiles().orEmpty().any { it.name.contains("quarantine") && it.length() == 16L })
    }

    @Test
    fun legacySidecarMigratesOnlyAfterExplicitLoginAndExactSourceMatch() {
        val exactDir = temp.newFolder("exact")
        val exactJob = job()
        writeLegacy(exactDir, exactJob, bytes = 12)

        val migrated = DownloadStore.prepare(
            exactDir,
            exactJob,
            restart = false,
            allowLegacyAccountMigration = true,
        )

        assertEquals(12, migrated.startOffset)
        assertEquals(2, DownloadStore.read(exactDir, exactJob)?.version)
        assertEquals(exactJob.accountId, DownloadStore.read(exactDir, exactJob)?.accountId)

        val anonymousDir = temp.newFolder("anonymous")
        val anonymousJob = job()
        writeLegacy(anonymousDir, anonymousJob, bytes = 12)
        val anonymous = DownloadStore.prepare(anonymousDir, anonymousJob, restart = false)
        assertEquals(0, anonymous.startOffset)
        assertTrue(anonymousDir.listFiles().orEmpty().any { it.name.contains("quarantine") })

        val changedDir = temp.newFolder("changed")
        val changedJob = job()
        writeLegacy(changedDir, changedJob, bytes = 12)
        val changed = DownloadStore.prepare(
            changedDir,
            changedJob.copy(rootId = "other-root"),
            restart = false,
            allowLegacyAccountMigration = true,
        )
        assertEquals(0, changed.startOffset)
        assertTrue(changedDir.listFiles().orEmpty().any { it.name.contains("quarantine") })
    }

    @Test
    fun orphanCleanupProtectsActiveUnknownFinalAndFreshFiles() {
        val dir = temp.newFolder("downloads")
        val now = 10_000_000L
        val active = job(state = DownloadJob.STATE_RUNNING)
        val activePart = DownloadStore.partFile(dir, active).apply { writeText("active") }
        val activeSidecar = DownloadStore.sidecarFile(dir, active).apply { writeText("active") }
        val orphan = job(id = "orphan")
        val orphanPart = DownloadStore.partFile(dir, orphan).apply { writeText("orphan") }
        val orphanSidecar = DownloadStore.sidecarFile(dir, orphan).apply { writeText("orphan") }
        val freshOrphan = DownloadStore.partFile(dir, orphan.copy(transferId = "fresh")).apply { writeText("fresh") }
        val unknown = File(dir, "unrelated.part").apply { writeText("keep") }
        val final = File(dir, "report.pdf").apply { writeText("keep") }
        listOf(activePart, activeSidecar, orphanPart, orphanSidecar, unknown, final).forEach {
            assertTrue(it.setLastModified(now - 10_000L))
        }
        assertTrue(freshOrphan.setLastModified(now))

        DownloadStore.cleanupOrphans(
            baseDir = dir,
            jobs = listOf(active),
            nowMs = now,
            maxAgeMs = 5_000L,
        )

        assertTrue(activePart.exists())
        assertTrue(activeSidecar.exists())
        assertFalse(orphanPart.exists())
        assertFalse(orphanSidecar.exists())
        assertTrue(freshOrphan.exists())
        assertTrue(unknown.exists())
        assertTrue(final.exists())
    }

    @Test
    fun historyRecordReadsV2AccountAndFinalDestination() {
        val record = TransferRecord.fromJson(
            JSONObject()
                .put("transferId", "job-1")
                .put("accountId", "a@example.com")
                .put("targetDeviceId", "device-1")
                .put("direction", "receive")
                .put("state", "done")
                .put("finalPath", "/storage/emulated/0/Download/report.pdf")
                .put("targetUri", "content://downloads/report"),
        )

        assertEquals("a@example.com", record.accountId)
        assertEquals("/storage/emulated/0/Download/report.pdf", record.finalPath)
        assertEquals("content://downloads/report", record.targetUri)
    }

    @Test
    fun commitSameNameProducesDistinctCompleteFilesWithoutOverwrite() {
        val dir = temp.newFolder("commit")
        val job = job()
        val part = DownloadStore.partFile(dir, job)
        part.writeBytes(ByteArray(8) { 1 })
        val first = DownloadStore.commitPartAtomic(dir, job)
        part.writeBytes(ByteArray(8) { 2 })
        val second = DownloadStore.commitPartAtomic(dir, job)

        assertNotEquals(first.name, second.name)
        assertArrayEquals(ByteArray(8) { 1 }, first.readBytes())
        assertArrayEquals(ByteArray(8) { 2 }, second.readBytes())
        assertFalse("the part must be gone after a successful commit", part.exists())
    }

    @Test
    fun commitKeepsExistingTargetAndAllocatesSuffix() {
        val dir = temp.newFolder("suffix")
        val existing = File(dir, "report.pdf").apply { writeText("keep") }
        val job = job()
        DownloadStore.partFile(dir, job).writeText("new")

        val target = DownloadStore.commitPartAtomic(dir, job)

        assertEquals("report (1).pdf", target.name)
        assertEquals("keep", existing.readText())
        assertEquals("new", target.readText())
    }

    @Test
    fun commitSuffixExhaustionStillCreatesNewFile() {
        val dir = temp.newFolder("exhaust")
        File(dir, "report.pdf").writeText("keep")
        for (i in 1..999) File(dir, "report ($i).pdf").writeText("keep-$i")
        val job = job()
        DownloadStore.partFile(dir, job).writeText("payload")

        val target = DownloadStore.commitPartAtomic(dir, job)

        assertEquals("payload", target.readText())
        assertEquals("keep", File(dir, "report.pdf").readText())
        assertTrue("fallback name must not collide: ${target.name}", target.name.startsWith("report-"))
        assertEquals(1001, dir.listFiles().orEmpty().size)
    }

    @Test
    fun commitFallsBackWhenHardLinksAreUnavailable() {
        val dir = temp.newFolder("fallback")
        val job = job()
        val part = DownloadStore.partFile(dir, job).apply { writeText("payload") }

        val target = DownloadStore.commitPartAtomic(dir, job, preferLink = false)

        assertEquals("payload", target.readText())
        assertFalse(part.exists())
    }

    @Test
    fun commitFailureKeepsPartForRetry() {
        val dir = temp.newFolder("blocked")
        File(dir, "blocked").writeText("not a directory")
        val job = job().copy(destRel = "blocked")
        val part = DownloadStore.partFile(dir, job).apply { writeText("payload") }

        assertThrows(IOException::class.java) { DownloadStore.commitPartAtomic(dir, job) }

        assertEquals("payload", part.readText())
    }

    @Test
    fun commitWithoutPartFailsAndCreatesNothing() {
        val dir = temp.newFolder("missing")

        assertThrows(IOException::class.java) { DownloadStore.commitPartAtomic(dir, job()) }

        assertFalse(File(dir, "report.pdf").exists())
    }

    @Test
    fun committedMarkerRoundTripAndClearNeverTouchesAnotherJob() {
        val dir = temp.newFolder("commit-recovery")
        val job = job()
        val other = job(id = "job-2")
        val final = File(dir, "report (1).pdf").apply { writeText("complete") }
        DownloadStore.write(dir, job, 32, 32, "")
        DownloadStore.markCommitted(dir, job, final.absolutePath, 1234)
        DownloadStore.write(dir, other, 8, 8, "")

        val recovered = DownloadStore.readForRecovery(dir, job)
        assertEquals(final.absolutePath, recovered?.committedFinalPath)
        assertEquals(1234L, recovered?.finalCommittedAt)
        assertFalse(recovered?.commitPending ?: true)

        assertTrue(DownloadStore.clear(dir, job))
        assertFalse(DownloadStore.sidecarFile(dir, job).exists())
        assertTrue("another transfer's sidecar must remain", DownloadStore.sidecarFile(dir, other).exists())
        assertTrue(DownloadStore.readForRecovery(dir, other) != null)
        assertTrue(final.exists())
    }

    @Test
    fun declaredCommitUsesExactPathAndNeverFallsBackToSuffix() {
        val dir = temp.newFolder("declared")
        val job = job()
        DownloadStore.partFile(dir, job).writeText("payload")
        DownloadStore.write(dir, job, 7, 7, "")
        val declared = DownloadStore.prepareCommit(dir, job)
        assertEquals("report.pdf", declared.name)

        val committed = DownloadStore.commitPartAtomic(dir, job, declaredTarget = declared)
        assertEquals(declared.absolutePath, committed.absolutePath)
        assertEquals("payload", committed.readText())
        assertFalse(DownloadStore.partFile(dir, job).exists())
        assertEquals(declared.absolutePath, DownloadStore.readForRecovery(dir, job)?.pendingFinalPath)
    }

    @Test
    fun concurrentSameNameDeclarationsCommitOnceAndNeverRenameLoser() {
        val dir = temp.newFolder("same-name")
        val first = job(id = "first")
        val second = job(id = "second")
        DownloadStore.partFile(dir, first).writeText("first")
        DownloadStore.partFile(dir, second).writeText("second")
        DownloadStore.write(dir, first, 5, 5, "")
        DownloadStore.write(dir, second, 6, 6, "")
        val firstTarget = DownloadStore.prepareCommit(dir, first)
        val secondTarget = DownloadStore.prepareCommit(dir, second)
        assertEquals(firstTarget.absolutePath, secondTarget.absolutePath)

        val start = java.util.concurrent.CountDownLatch(1)
        val pool = java.util.concurrent.Executors.newFixedThreadPool(2)
        try {
            val firstResult = pool.submit(java.util.concurrent.Callable {
                start.await()
                runCatching { DownloadStore.commitPartAtomic(dir, first, declaredTarget = firstTarget) }
            })
            val secondResult = pool.submit(java.util.concurrent.Callable {
                start.await()
                runCatching { DownloadStore.commitPartAtomic(dir, second, declaredTarget = secondTarget) }
            })
            start.countDown()
            val r1 = firstResult.get(10, java.util.concurrent.TimeUnit.SECONDS)
            val r2 = secondResult.get(10, java.util.concurrent.TimeUnit.SECONDS)
            assertEquals(1, listOf(r1, r2).count { it.isSuccess })
            assertEquals(1, listOf(r1, r2).count {
                it.exceptionOrNull() is DeclaredTargetOccupiedException
            })
            if (r1.isSuccess) {
                assertEquals("first", r1.getOrThrow().readText())
                assertTrue(DownloadStore.partFile(dir, second).exists())
            } else {
                assertEquals("second", r2.getOrThrow().readText())
                assertTrue(DownloadStore.partFile(dir, first).exists())
            }
        } finally {
            pool.shutdownNow()
        }
        assertEquals(listOf("report.pdf"), dir.listFiles()!!.filter { it.name.endsWith(".pdf") }.map { it.name })
    }

    @Test
    fun clearRefusesCorruptOrForeignSidecar() {
        val dir = temp.newFolder("clear-guard")
        val job = job()
        val sidecar = DownloadStore.sidecarFile(dir, job)
        sidecar.writeText("{broken")
        assertFalse(DownloadStore.clear(dir, job))
        assertTrue(sidecar.exists())

        DownloadStore.write(dir, job.copy(transferId = "different"), 1, 1, "")
        assertFalse(DownloadStore.clear(dir, job))
        assertTrue(sidecar.exists())
    }

    @Test
    fun destDirRejectsDotLookalikesTraversalAndAbsolutePaths() {
        listOf(".. ", ". ", "a/../../b", "/absolute", "\\absolute", "C:/outside", "a\u0000b").forEach { rel ->
            assertThrows("destRel=$rel", IOException::class.java) {
                DownloadStore.destDir(temp.root, job().copy(destRel = rel))
            }
        }
        assertEquals(
            File(temp.root, "photos/2026").canonicalFile,
            DownloadStore.destDir(temp.root, job().copy(destRel = " photos / 2026 ")),
        )
    }

    @Test
    fun sanitizeKeepsSpacesInsideLegitNamesButRejectsDotLeaves() {
        assertEquals("report .pdf", DownloadStore.sanitize("report .pdf"))
        assertEquals("report.pdf", DownloadStore.sanitize(" report.pdf "))
        assertThrows(IllegalArgumentException::class.java) { DownloadStore.sanitize(".. ") }
        assertThrows(IllegalArgumentException::class.java) { DownloadStore.sanitize(". ") }
    }

    @Test
    fun sanitizeKeepsNamesStorageSafe() {
        val long = "文".repeat(100) // 300 UTF-8 bytes
        val safe = DownloadStore.sanitize(long)

        assertTrue("sanitized name must fit a filesystem leaf", safe.toByteArray(Charsets.UTF_8).size <= 255)
        assertEquals("report.pdf", DownloadStore.sanitize("docs/report.pdf"))
        assertEquals("a_b", DownloadStore.sanitize("a\u0001b"))
    }

    private fun writeLegacy(dir: File, job: DownloadJob, bytes: Int) {
        DownloadStore.partFile(dir, job).writeBytes(ByteArray(bytes) { 3 })
        val doc = JSONObject()
            .put("version", 1)
            .put("transferId", job.transferId)
            .put("deviceId", job.deviceId)
            .put("rootId", job.rootId)
            .put("sourcePath", job.sourcePath)
            .put("size", job.size)
            .put("committedBytes", bytes)
            .put("resumeOffset", bytes)
            .put("targetUri", "")
            .put("sourceSha256", "")
        DownloadStore.sidecarFile(dir, job).writeText(doc.toString())
    }

    private fun job(
        id: String = "job-1",
        state: String = DownloadJob.STATE_RETRYABLE,
    ) = DownloadJob(
        transferId = id,
        accountId = "a@example.com",
        deviceId = "device-1",
        deviceName = "Workstation",
        rootId = "root",
        rootName = "Home",
        sourcePath = "docs/report.pdf",
        name = "report.pdf",
        size = 32,
        mtime = 1_700_000_000,
        state = state,
        createdAt = 100,
        updatedAt = 200,
    )
}
