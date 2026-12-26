package com.vialync.android.debug

import java.io.File

/**
 * ANDROID-P1-02: hard resource limits for debug probes.
 *
 * Every check runs before the probe creates or grows a file, so a malformed or hostile extra cannot
 * fill the device, spin forever, or overflow a size computation. Negative values and arithmetic
 * overflow are rejected rather than clamped; only the wall-clock budget is clamped to the maximum.
 */
internal object ProbeLimits {

    /** Largest single file a probe may synthesize. */
    const val MAX_FILE_BYTES: Long = 64L * 1024 * 1024

    /** Largest file count in one probe batch. */
    const val MAX_FILE_COUNT: Int = 32

    /** Largest synthesized payload per probe batch (count * size). */
    const val MAX_TOTAL_BYTES: Long = 256L * 1024 * 1024

    /** Largest prefix a seed helper may copy from an existing download. */
    const val MAX_PREFIX_BYTES: Long = 8L * 1024 * 1024

    /** Upper bound for any probe wait/cancel delay. */
    const val MAX_RUN_BUDGET_MS: Long = 120_000

    /** Default probe wait budget; callers may only tighten it. */
    const val DEFAULT_RUN_BUDGET_MS: Long = 120_000

    /** Free space that must remain after a probe finishes writing. */
    const val FREE_SPACE_RESERVE_BYTES: Long = 16L * 1024 * 1024

    /** Validates a synthesized file size. */
    fun fileBytes(raw: Long): Long {
        require(raw >= 0) { "file size must not be negative: $raw" }
        require(raw <= MAX_FILE_BYTES) { "file size $raw exceeds $MAX_FILE_BYTES" }
        return raw
    }

    /** Validates a batch file count. */
    fun fileCount(raw: Int): Int {
        require(raw >= 1) { "file count must be positive: $raw" }
        require(raw <= MAX_FILE_COUNT) { "file count $raw exceeds $MAX_FILE_COUNT" }
        return raw
    }

    /**
     * Returns `count * bytesPerFile` after validating both operands and the product. Multiplication
     * uses [Math.multiplyExact] so an overflowing pair is rejected instead of wrapping negative.
     */
    fun batchTotal(count: Int, bytesPerFile: Long): Long {
        val files = fileCount(count)
        val perFile = fileBytes(bytesPerFile)
        val total = try {
            Math.multiplyExact(files.toLong(), perFile)
        } catch (e: ArithmeticException) {
            throw IllegalArgumentException("batch size overflows: $files * $perFile", e)
        }
        require(total <= MAX_TOTAL_BYTES) { "batch size $total exceeds $MAX_TOTAL_BYTES" }
        return total
    }

    /**
     * Validates a `.part` prefix length and caps it at [fileSize] when a positive size is known.
     */
    fun prefixBytes(raw: Long, fileSize: Long): Long {
        require(raw >= 1) { "prefix must be positive: $raw" }
        require(raw <= MAX_PREFIX_BYTES) { "prefix $raw exceeds $MAX_PREFIX_BYTES" }
        return if (fileSize > 0) minOf(raw, fileSize) else raw
    }

    /** Validates a non-negative declared size (remote file length, not a local write). */
    fun declaredBytes(raw: Long): Long {
        require(raw >= 0) { "declared size must not be negative: $raw" }
        return raw
    }

    /** Validates and clamps a wait budget. */
    fun runBudgetMs(raw: Long): Long {
        require(raw > 0) { "run budget must be positive: $raw" }
        return minOf(raw, MAX_RUN_BUDGET_MS)
    }

    /** Validates and clamps an optional delay (`0` keeps "no delay"). */
    fun delayMs(raw: Long): Long {
        require(raw >= 0) { "delay must not be negative: $raw" }
        return minOf(raw, MAX_RUN_BUDGET_MS)
    }

    /**
     * Refuses to write [total] bytes when the volume behind [dir] cannot keep
     * [FREE_SPACE_RESERVE_BYTES] free. An unreadable free-space value is treated as insufficient.
     */
    fun requireSpace(dir: File, total: Long) {
        require(total >= 0) { "write size must not be negative: $total" }
        val usable = dir.usableSpace
        require(usable > 0) { "cannot determine free space for ${dir.absolutePath}" }
        require(usable >= total + FREE_SPACE_RESERVE_BYTES) {
            "insufficient space under ${dir.absolutePath}: need ${total + FREE_SPACE_RESERVE_BYTES}, have $usable"
        }
    }
}
