package com.vialync.android.transfer

import java.io.File
import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class DownloadQueueStoreTest {

    @Rule @JvmField
    val temp = TemporaryFolder()

    /** R-P3-03: a corrupt queue is reported instead of being treated as empty and overwritten. */
    @Test
    fun corruptQueueFailsInsteadOfBeingReplacedByAnEmptyDocument() {
        val file = File(temp.root, "download_queue.json")
        file.writeText("{not json")
        val store = DownloadQueueStore(file)
        assertThrows(IOException::class.java) { store.allJobs() }
        assertThrows(IOException::class.java) { store.upsert(job(state = DownloadJob.STATE_PENDING)) }
        assertEquals("{not json", file.readText())
    }

    @Test
    fun roundTripPreservesIdentityRetryAndFinalDestination() {
        val file = File(temp.root, "download_queue.json")
        val expected = job(state = DownloadJob.STATE_RETRYABLE).copy(
            retryCount = 3,
            lastErrorCode = 9,
            lastError = "connection lost",
            finalPath = "/storage/emulated/0/Download/report (1).pdf",
            committedFinalPath = "/storage/emulated/0/Download/report (1).pdf",
            finalCommittedAt = 1234L,
            targetUri = "content://downloads/report",
            restartOnNextAttempt = true,
        )

        DownloadQueueStore(file).upsert(expected)
        val restored = DownloadQueueStore(file).get(expected.accountId, expected.transferId)

        assertEquals(expected, restored)
        val dir = temp.newFolder("parts")
        assertEquals(
            DownloadStore.partFile(dir, expected).name,
            DownloadStore.partFile(dir, restored!!).name,
        )
        assertTrue(DownloadStore.partFile(dir, expected).name.contains(expected.safeName))
    }

    @Test
    fun restartAfterDoneUpsertFailureKeepsCommittedIdentityForIdempotentRetry() {
        val queueFile = File(temp.root, "download_queue.json")
        val store = DownloadQueueStore(queueFile)
        val final = File(temp.root, "report (1).pdf")
        val committed = job(state = DownloadJob.STATE_RETRYABLE).copy(
            finalPath = final.absolutePath,
            committedFinalPath = final.absolutePath,
            finalCommittedAt = 456L,
            lastError = "下载记录写入失败",
        )
        store.upsert(committed)

        val restarted = DownloadQueueStore(queueFile).get(committed.accountId, committed.transferId)!!
        assertEquals(final.absolutePath, restarted.committedFinalPath)
        assertEquals(456L, restarted.finalCommittedAt)
        assertEquals(committed.transferId, restarted.transferId)
        assertEquals(DownloadJob.STATE_RETRYABLE, restarted.state)
    }

    @Test
    fun coldStartChangesOnlyRunningToRetryableAndReusesIds() {
        val file = File(temp.root, "download_queue.json")
        val store = DownloadQueueStore(file)
        val running = job(id = "running", state = DownloadJob.STATE_RUNNING)
        val pending = job(id = "pending", state = DownloadJob.STATE_PENDING)
        val done = job(id = "done", state = DownloadJob.STATE_DONE)
        val otherAccount = job(id = "other", accountId = "b@example.com", state = DownloadJob.STATE_DONE)
        listOf(running, pending, done, otherAccount).forEach(store::upsert)

        store.recoverInterrupted()

        val restored = store.get(running.accountId, running.transferId)!!
        assertEquals(DownloadJob.STATE_RETRYABLE, restored.state)
        assertEquals(running.transferId, restored.transferId)
        assertEquals(running.createdAt, restored.createdAt)
        assertEquals(DownloadJob.STATE_PENDING, store.get(pending.accountId, pending.transferId)?.state)
        assertEquals(DownloadJob.STATE_DONE, store.get(done.accountId, done.transferId)?.state)
        assertEquals(otherAccount, store.get(otherAccount.accountId, otherAccount.transferId))
    }

    @Test
    fun explicitRetryReplacesJobWithoutNewIdOrPart() {
        val dir = temp.newFolder("retry")
        val store = DownloadQueueStore(File(temp.root, "download_queue.json"))
        val original = job(state = DownloadJob.STATE_RETRYABLE)
        store.upsert(original)
        val originalPart = DownloadStore.partFile(dir, original).name

        val retried = original.copy(
            state = DownloadJob.STATE_PENDING,
            retryCount = original.retryCount + 1,
            updatedAt = 300,
        )
        store.upsert(retried)

        assertEquals(1, store.load(original.accountId).size)
        assertEquals(original.transferId, store.get(original.accountId, original.transferId)?.transferId)
        assertEquals(originalPart, DownloadStore.partFile(dir, retried).name)
        assertEquals(1, store.get(original.accountId, original.transferId)?.retryCount)
    }

    @Test
    fun scanningBatchIsNotReadyAndFailureDropsItsJobs() {
        val store = DownloadQueueStore(File(temp.root, "download_queue.json"))
        store.beginBatch(DownloadBatch("batch-1", "a@example.com", DownloadBatch.STATE_SCANNING, 1, 1))
        val first = job(id = "f1").copy(batchId = "batch-1")
        val second = job(id = "f2").copy(batchId = "batch-1")
        store.upsertAll(listOf(first, second))

        assertTrue("a scanning batch must never be drained", store.loadReady(first.accountId).isEmpty())

        store.markBatchReady(first.accountId, "batch-1")
        assertEquals(setOf("f1", "f2"), store.loadReady(first.accountId).map { it.transferId }.toSet())

        assertEquals(2, store.dropBatch(first.accountId, "batch-1"))
        assertTrue(store.loadReady(first.accountId).isEmpty())
        assertTrue(store.load(first.accountId).isEmpty())
    }

    @Test
    fun recoverDropsInterruptedScanAndKeepsStandaloneJobs() {
        val store = DownloadQueueStore(File(temp.root, "download_queue.json"))
        store.beginBatch(DownloadBatch("batch-2", "a@example.com", DownloadBatch.STATE_SCANNING, 1, 1))
        store.upsertAll(
            listOf(
                job(id = "scanned").copy(batchId = "batch-2"),
                job(id = "standalone"),
            ),
        )

        assertEquals(1, store.recoverInterrupted())

        assertEquals(
            listOf("standalone"),
            store.loadReady("a@example.com").map { it.transferId },
        )
    }

    @Test
    fun logoutDropsOnlyCurrentAccountsPendingJobs() {
        val store = DownloadQueueStore(File(temp.root, "download_queue.json"))
        val pending = job(id = "pending", state = DownloadJob.STATE_PENDING)
        val retryable = job(id = "retryable", state = DownloadJob.STATE_RETRYABLE)
        val other = job(id = "other", accountId = "b@example.com", state = DownloadJob.STATE_PENDING)
        listOf(pending, retryable, other).forEach(store::upsert)

        store.removePending(pending.accountId)

        assertNull(store.get(pending.accountId, pending.transferId))
        assertEquals(retryable, store.get(retryable.accountId, retryable.transferId))
        assertEquals(other, store.get(other.accountId, other.transferId))
        assertTrue(store.load("nobody@example.com").isEmpty())
    }

    private fun job(
        id: String = "job-1",
        accountId: String = "a@example.com",
        state: String = DownloadJob.STATE_PENDING,
    ) = DownloadJob(
        transferId = id,
        accountId = accountId,
        deviceId = "device-1",
        deviceName = "Workstation",
        rootId = "root",
        rootName = "Home",
        sourcePath = "docs/report.pdf",
        name = "report.pdf",
        size = 1234,
        mtime = 1_700_000_000,
        destRel = "reports/2026",
        state = state,
        createdAt = 100,
        updatedAt = 200,
    )
}
