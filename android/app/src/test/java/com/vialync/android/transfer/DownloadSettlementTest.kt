package com.vialync.android.transfer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** T15: terminal publication must follow durable queue persistence, never the old success record. */
class DownloadSettlementTest {

    @Test
    fun doneIsPublishedAndSidecarClearedOnlyAfterDurableDoneWrite() {
        val writes = mutableListOf<DownloadJob>()
        var clears = 0
        val settlement = settleDownloadOutcome(
            job = job,
            live = runningRecord,
            outcome = success,
            updatedAt = 123,
            persist = { writes += it; true },
            clearSidecar = { clears++; true },
        )

        assertEquals(DownloadJob.STATE_DONE, writes.single().state)
        assertEquals(TransferFile.STATE_DONE, settlement.record.state)
        assertEquals(1, clears)
        assertTrue(settlement.persisted)
    }

    @Test
    fun persistentUpsertFailureNeverPublishesDoneOrClearsSidecar() {
        val writes = mutableListOf<DownloadJob>()
        var clears = 0
        val settlement = settleDownloadOutcome(
            job = job,
            live = runningRecord,
            outcome = success,
            updatedAt = 123,
            persist = { writes += it; false },
            clearSidecar = { clears++; true },
        )

        assertEquals(listOf(DownloadJob.STATE_DONE, DownloadJob.STATE_RETRYABLE), writes.map { it.state })
        assertEquals(DownloadJob.STATE_RETRYABLE, settlement.job.state)
        assertEquals(TransferRecord.STATE_INTERRUPTED, settlement.record.state)
        assertNotEquals(TransferFile.STATE_DONE, settlement.record.files.single().state)
        assertEquals("下载记录写入失败", settlement.record.error)
        assertEquals(success.finalPath, settlement.job.finalPath)
        assertEquals(0, clears)
        assertFalse(settlement.persisted)
    }

    @Test
    fun secondRetryableWriteSucceedingStillDoesNotPublishDone() {
        var calls = 0
        var clears = 0
        val settlement = settleDownloadOutcome(
            job = job,
            live = runningRecord,
            outcome = success,
            updatedAt = 123,
            persist = {
                calls++
                calls > 1
            },
            clearSidecar = { clears++; true },
        )

        assertEquals(2, calls)
        assertTrue(settlement.persisted)
        assertEquals(DownloadJob.STATE_RETRYABLE, settlement.job.state)
        assertEquals(TransferRecord.STATE_INTERRUPTED, settlement.record.state)
        assertEquals(0, clears)
    }

    @Test
    fun ordinaryFailureKeepsRetryableAndSidecarWithoutDone() {
        var clears = 0
        val settlement = settleDownloadOutcome(
            job = job,
            live = runningRecord,
            outcome = DownloadOutcome(false, false, 11, "missing", null, 3),
            updatedAt = 123,
            persist = { true },
            clearSidecar = { clears++; true },
        )

        assertEquals(DownloadJob.STATE_RETRYABLE, settlement.job.state)
        assertEquals(TransferRecord.STATE_INTERRUPTED, settlement.record.state)
        assertEquals("missing", settlement.record.error)
        assertEquals(0, clears)
    }

    @Test
    fun cancellationIsTerminalAndDoesNotClearResumeMetadata() {
        var clears = 0
        val settlement = settleDownloadOutcome(
            job = job,
            live = runningRecord,
            outcome = DownloadOutcome(false, true, 0, "cancelled", null, 4),
            updatedAt = 123,
            persist = { true },
            clearSidecar = { clears++; true },
        )

        assertEquals(DownloadJob.STATE_CANCELLED, settlement.job.state)
        assertEquals(TransferFile.STATE_CANCELLED, settlement.record.state)
        assertNull(settlement.record.error)
        assertEquals(0, clears)
    }

    @Test
    fun sidecarDeleteFailureDowngradesDoneAndRetainsExactPath() {
        val writes = mutableListOf<DownloadJob>()
        var clears = 0
        val settlement = settleDownloadOutcome(
            job = job,
            live = runningRecord,
            outcome = success.copy(finalCommittedAt = 456),
            updatedAt = 123,
            persist = { writes += it; true },
            clearSidecar = { clears++; false },
        )

        assertEquals(1, clears)
        assertEquals(DownloadJob.STATE_RETRYABLE, settlement.job.state)
        assertEquals(TransferRecord.STATE_INTERRUPTED, settlement.record.state)
        assertEquals("下载已完成，但恢复信息清理失败，可重试清理", settlement.record.error)
        assertEquals(success.finalPath, settlement.job.committedFinalPath)
        assertEquals(456, settlement.job.finalCommittedAt)
        assertEquals(DownloadJob.STATE_DONE, writes.first().state)
        assertEquals(DownloadJob.STATE_RETRYABLE, writes.last().state)
    }

    @Test
    fun retryAfterCleanupFailureCanFinishWithoutRedownload() {
        var clears = 0
        val retryJob = job.copy(
            state = DownloadJob.STATE_RETRYABLE,
            committedFinalPath = success.finalPath.orEmpty(),
            finalCommittedAt = 456,
            finalPath = success.finalPath.orEmpty(),
            lastError = "下载已完成，但恢复信息清理失败，可重试清理",
        )
        val settlement = settleDownloadOutcome(
            job = retryJob,
            live = runningRecord,
            outcome = success.copy(finalCommittedAt = 456),
            updatedAt = 124,
            persist = { true },
            clearSidecar = { clears++; true },
        )

        assertEquals(DownloadJob.STATE_DONE, settlement.job.state)
        assertEquals(TransferFile.STATE_DONE, settlement.record.state)
        assertEquals(1, clears)
    }

    @Test
    fun restartRetryAfterDoneAndCleanupFailureKeepsSameCommittedRecord() {
        val finalPath = "/storage/Download/report (1).bin"
        val done = job.copy(
            state = DownloadJob.STATE_DONE,
            finalPath = finalPath,
            committedFinalPath = finalPath,
            finalCommittedAt = 456,
        )
        var diskState = done
        settleDownloadOutcome(
            job = done,
            live = runningRecord,
            outcome = success.copy(finalPath = finalPath, finalCommittedAt = 456),
            updatedAt = 123,
            persist = { diskState = it; true },
            clearSidecar = { false },
        )
        assertEquals(DownloadJob.STATE_RETRYABLE, diskState.state)

        // Process restart loads diskState, not the original DONE object.
        var clears = 0
        val second = settleDownloadOutcome(
            job = diskState,
            live = runningRecord,
            outcome = success.copy(finalPath = finalPath, finalCommittedAt = 456),
            updatedAt = 124,
            persist = { diskState = it; true },
            clearSidecar = { clears++; true },
        )
        assertEquals(finalPath, second.job.committedFinalPath)
        assertEquals(456, second.job.finalCommittedAt)
        assertEquals(DownloadJob.STATE_DONE, second.record.state)
        assertEquals(1, clears)
        assertEquals(8, second.record.transferredBytes)
    }

    private val job = DownloadJob(
        transferId = "job-1",
        accountId = "a@example.com",
        deviceId = "dev",
        deviceName = "Workstation",
        rootId = "home",
        rootName = "Home",
        sourcePath = "docs/report.bin",
        name = "report.bin",
        size = 8,
        mtime = 0,
        state = DownloadJob.STATE_RUNNING,
        createdAt = 1,
        updatedAt = 2,
    )

    private val runningRecord = TransferRecord(
        id = job.transferId,
        accountId = job.accountId,
        deviceId = job.deviceId,
        files = listOf(TransferFile(job.name, size = 8, state = TransferFile.STATE_RUNNING)),
        totalBytes = 8,
        transferredBytes = 0,
        state = TransferFile.STATE_RUNNING,
        createdAt = 1,
        updatedAt = 2,
        direction = TransferRecord.DIRECTION_RECEIVE,
    )

    private val success = DownloadOutcome(
        ok = true,
        cancelled = false,
        code = 0,
        error = null,
        finalPath = "/storage/Download/report.bin",
        bytes = 8,
    )
}
