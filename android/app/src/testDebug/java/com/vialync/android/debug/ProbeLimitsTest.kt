package com.vialync.android.debug

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** ANDROID-P1-02: byte/count/space/budget limits reject bad input before any write. */
class ProbeLimitsTest {

    @get:Rule
    val tmp = TemporaryFolder()

    @Test
    fun fileBytesRejectsNegativeAndOversize() {
        assertEquals(0L, ProbeLimits.fileBytes(0))
        assertEquals(ProbeLimits.MAX_FILE_BYTES, ProbeLimits.fileBytes(ProbeLimits.MAX_FILE_BYTES))
        fails { ProbeLimits.fileBytes(-1) }
        fails { ProbeLimits.fileBytes(ProbeLimits.MAX_FILE_BYTES + 1) }
        fails { ProbeLimits.fileBytes(Long.MAX_VALUE) }
    }

    @Test
    fun fileCountRejectsZeroAndOverMax() {
        assertEquals(1, ProbeLimits.fileCount(1))
        assertEquals(ProbeLimits.MAX_FILE_COUNT, ProbeLimits.fileCount(ProbeLimits.MAX_FILE_COUNT))
        fails { ProbeLimits.fileCount(0) }
        fails { ProbeLimits.fileCount(-3) }
        fails { ProbeLimits.fileCount(ProbeLimits.MAX_FILE_COUNT + 1) }
    }

    @Test
    fun batchTotalRejectsOverBudgetCombinations() {
        assertEquals(2L * 1024 * 1024, ProbeLimits.batchTotal(2, 1024L * 1024))
        fails { ProbeLimits.batchTotal(ProbeLimits.MAX_FILE_COUNT, ProbeLimits.MAX_FILE_BYTES) }
        fails { ProbeLimits.batchTotal(0, 1) }
        fails { ProbeLimits.batchTotal(1, -1) }
    }

    @Test
    fun prefixBytesIsBoundedAndCappedByFileSize() {
        assertEquals(4096L, ProbeLimits.prefixBytes(4096, 0))
        assertEquals(100L, ProbeLimits.prefixBytes(4096, 100))
        fails { ProbeLimits.prefixBytes(0, 100) }
        fails { ProbeLimits.prefixBytes(-1, 100) }
        fails { ProbeLimits.prefixBytes(ProbeLimits.MAX_PREFIX_BYTES + 1, 0) }
    }

    @Test
    fun declaredBytesRejectsNegative() {
        assertEquals(0L, ProbeLimits.declaredBytes(0))
        assertEquals(5L shl 30, ProbeLimits.declaredBytes(5L shl 30))
        fails { ProbeLimits.declaredBytes(-1) }
    }

    @Test
    fun budgetsRejectNegativeAndClampUpperBound() {
        assertEquals(500L, ProbeLimits.runBudgetMs(500))
        assertEquals(ProbeLimits.MAX_RUN_BUDGET_MS, ProbeLimits.runBudgetMs(Long.MAX_VALUE))
        fails { ProbeLimits.runBudgetMs(0) }
        fails { ProbeLimits.runBudgetMs(-1) }

        assertEquals(0L, ProbeLimits.delayMs(0))
        assertEquals(ProbeLimits.MAX_RUN_BUDGET_MS, ProbeLimits.delayMs(Long.MAX_VALUE))
        fails { ProbeLimits.delayMs(-1) }
    }

    @Test
    fun requireSpaceKeepsReserveButRefusesImpossibleWrites() {
        val dir = tmp.newFolder("probe")
        ProbeLimits.requireSpace(dir, 1024)
        val tooMuch = dir.usableSpace - ProbeLimits.FREE_SPACE_RESERVE_BYTES + 1
        assertTrue("test requires a positive free-space value", tooMuch > 0)
        fails { ProbeLimits.requireSpace(dir, tooMuch) }
        fails { ProbeLimits.requireSpace(dir, -1) }
    }

    private fun fails(block: () -> Unit) {
        val error = runCatching(block).exceptionOrNull()
        assertTrue("expected IllegalArgumentException, got $error", error is IllegalArgumentException)
    }
}
