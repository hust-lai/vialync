package com.vialync.android.share

import java.io.Closeable
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.UUID

/**
 * Hard limits for one share intake (ANDROID-P1-03).
 *
 * The batch cap and the single-file cap are both 4 GiB: one snapshot may use the whole budget, a
 * second one then has nothing left. The cache cap is larger so successful snapshots that are still
 * queued do not block a new share, while [diskReserveBytes] keeps the device from filling up.
 */
data class IntakeLimits(
    val maxFiles: Int = 64,
    val maxFileBytes: Long = 4L * 1024 * 1024 * 1024,
    val maxTotalBytes: Long = 4L * 1024 * 1024 * 1024,
    val maxCacheBytes: Long = 8L * 1024 * 1024 * 1024,
    val diskReserveBytes: Long = 512L * 1024 * 1024,
    val maxDurationMs: Long = 10L * 60 * 1000,
    val chunkBytes: Int = 64 * 1024,
)

/** A snapshot limit was hit; thrown before the overflowing chunk is written, never after. */
class IntakeLimitException(message: String) : IOException(message)

/**
 * 64-bit byte budget. All additions are checked against `limit - used`, so a bogus provider size or
 * an endless stream can neither overflow nor exceed the cap. [requireChunk] must run before every
 * write; [commit] only runs after the bytes actually reached the output.
 */
class ByteBudget(private val limit: Long) {

    init {
        require(limit >= 0L) { "limit must not be negative" }
    }

    var used: Long = 0L
        private set

    val limitBytes: Long get() = limit
    val remaining: Long get() = limit - used

    fun requireChunk(bytes: Int) {
        if (bytes <= 0) return
        if (bytes.toLong() > remaining) throw IntakeLimitException(OVER_LIMIT)
    }

    fun commit(bytes: Long) {
        if (bytes < 0L || bytes > limit - used) throw IntakeLimitException(OVER_LIMIT)
        used += bytes
    }

    companion object {
        const val OVER_LIMIT = "超过单次分享大小上限"
    }
}

/**
 * Tracks the descriptors of the chunk currently being copied. A blocking provider read on the IO
 * dispatcher cannot observe coroutine cancellation, so both cancellation and the batch watchdog call
 * [abort], which closes the streams and unblocks the read. [abortReason] is latched so the caller can
 * report "cancelled" or "timed out" instead of a generic socket error.
 */
class StreamGuard {

    private val lock = Any()
    private val open = LinkedHashSet<Closeable>()

    @Volatile
    var abortReason: String? = null
        private set

    fun register(stream: Closeable) {
        synchronized(lock) { open.add(stream) }
        throwIfAborted()
    }

    fun unregister(stream: Closeable) {
        synchronized(lock) { open.remove(stream) }
    }

    fun abort(reason: String) {
        if (abortReason == null) abortReason = reason
        val snapshot = synchronized(lock) { open.toList() }
        snapshot.forEach { runCatching { it.close() } }
    }

    fun throwIfAborted() {
        abortReason?.let { throw IntakeLimitException(it) }
    }
}

/**
 * Copies [input] into [output] with an explicit loop instead of `copyTo`. The deadline and cancellation are
 * checked before each read; every [budgets] entry is checked against the bytes just read, so the output never
 * receives a byte past the cap even when the provider reports an unknown or false size.
 *
 * R-P3-01: the cap is checked AFTER the read, never before it. A payload that ends exactly at the cap still
 * reaches EOF (a pre-read "room" check rejected a legitimate 4 GiB share before its final EOF read).
 */
fun copyWithinBudget(
    input: InputStream,
    output: OutputStream,
    guard: StreamGuard,
    deadlineMs: Long,
    vararg budgets: ByteBudget,
    chunkBytes: Int = 64 * 1024,
    clock: () -> Long = System::currentTimeMillis,
    shouldAbort: () -> Boolean = { false },
): Long {
    val buffer = ByteArray(chunkBytes.coerceAtLeast(1))
    var written = 0L
    while (true) {
        guard.throwIfAborted()
        if (shouldAbort()) throw IntakeLimitException(CANCELLED)
        if (clock() >= deadlineMs) throw IntakeLimitException(TIMEOUT)
        val read = input.read(buffer)
        if (read < 0) break
        if (read == 0) continue
        budgets.forEach { it.requireChunk(read) }
        output.write(buffer, 0, read)
        budgets.forEach { it.commit(read.toLong()) }
        written += read
    }
    guard.throwIfAborted()
    return written
}

/**
 * Batch directories carry a UUID, so ownership is unambiguous and two shares started in the same
 * millisecond cannot merge or delete each other's files.
 */
fun batchDirectory(root: File, nowMs: Long, id: UUID): File = File(root, "$nowMs-$id")

const val CANCELLED = "分享已取消"
const val TIMEOUT = "超过单次分享处理时限"
