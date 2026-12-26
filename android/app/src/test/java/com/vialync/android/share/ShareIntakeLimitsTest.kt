package com.vialync.android.share

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.util.UUID
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** ANDROID-P1-03: the intake cap, watchdog and batch ownership rules are pure-JVM testable. */
class ShareIntakeLimitsTest {

    @Test
    fun exactlyFourGiBIsAcceptedAndOneByteMoreIsRejected() {
        val cap = 4L * 1024 * 1024 * 1024
        val budget = ByteBudget(cap)
        budget.commit(cap)
        assertEquals(0L, budget.remaining)
        assertThrows(IntakeLimitException::class.java) { budget.requireChunk(1) }
    }

    /** R-P3-01: a stream that ends exactly at the cap must reach EOF instead of being rejected. */
    @Test
    fun streamEndingExactlyAtTheCapIsAccepted() {
        val data = ByteArray(1_000) { it.toByte() }
        val out = ByteArrayOutputStream()
        val budget = ByteBudget(1_000L)
        val written = copyWithinBudget(
            ByteArrayInputStream(data), out, StreamGuard(), Long.MAX_VALUE, budget, chunkBytes = 100,
        )
        assertEquals(1_000L, written)
        assertEquals(1_000, out.size())
        assertEquals(0L, budget.remaining)
    }

    @Test
    fun commitRejectsOverflowAndNegativeBytes() {
        val budget = ByteBudget(1_000L)
        budget.commit(600L)
        assertThrows(IntakeLimitException::class.java) { budget.commit(Long.MAX_VALUE) }
        assertThrows(IntakeLimitException::class.java) { budget.commit(-1L) }
        assertEquals(600L, budget.used)
    }

    @Test
    fun endlessProviderStopsAtTheCap() {
        val out = ByteArrayOutputStream()
        val budget = ByteBudget(1_000L)
        val error = assertThrows(IntakeLimitException::class.java) {
            copyWithinBudget(
                EndlessStream(), out, StreamGuard(), Long.MAX_VALUE, budget, chunkBytes = 100,
            )
        }
        assertEquals(ByteBudget.OVER_LIMIT, error.message)
        assertEquals(1_000L, out.size().toLong())
        assertEquals(1_000L, budget.used)
    }

    @Test
    fun chunkStraddlingTheCapIsRejectedBeforeItIsWritten() {
        val out = ByteArrayOutputStream()
        val budget = ByteBudget(950L)
        assertThrows(IntakeLimitException::class.java) {
            copyWithinBudget(
                ByteArrayInputStream(ByteArray(1_001)), out, StreamGuard(), Long.MAX_VALUE, budget,
                chunkBytes = 100,
            )
        }
        // Nine full chunks fit; the tenth would cross the cap and never reaches the output.
        assertEquals(900L, out.size().toLong())
        assertEquals(900L, budget.used)
    }

    @Test
    fun elapsedDeadlineStopsTheCopyAndKeepsTheCap() {
        val out = ByteArrayOutputStream()
        var now = 0L
        val budget = ByteBudget(1_000L)
        val error = assertThrows(IntakeLimitException::class.java) {
            copyWithinBudget(
                ByteArrayInputStream(ByteArray(200)), out, StreamGuard(), deadlineMs = 50,
                budget, chunkBytes = 10, clock = { now += 20; now },
            )
        }
        assertEquals(TIMEOUT, error.message)
        assertEquals(20L, out.size().toLong())
    }

    @Test
    fun abortClosesABlockingProviderRead() {
        val guard = StreamGuard()
        val stream = BlockingStream()
        guard.register(stream)
        val executor = Executors.newSingleThreadExecutor()
        try {
            val blocked = executor.submit(Callable { runCatching { stream.read(ByteArray(4)) }.exceptionOrNull() })
            Thread.sleep(50)
            guard.abort(CANCELLED)
            val failure = blocked.get(5, TimeUnit.SECONDS)
            assertNotNull(failure)
            assertTrue(failure is IOException)
            assertEquals(CANCELLED, guard.abortReason)
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun abortedGuardRejectsNewStreamsAndCopy() {
        val guard = StreamGuard()
        guard.abort(TIMEOUT)
        assertThrows(IntakeLimitException::class.java) {
            guard.register(ByteArrayInputStream(ByteArray(1)))
        }
        val out = ByteArrayOutputStream()
        assertThrows(IntakeLimitException::class.java) {
            copyWithinBudget(ByteArrayInputStream(ByteArray(10)), out, guard, Long.MAX_VALUE, ByteBudget(10))
        }
        assertEquals(0, out.size())
    }

    @Test
    fun cancelFlagWritesNothing() {
        val out = ByteArrayOutputStream()
        assertThrows(IntakeLimitException::class.java) {
            copyWithinBudget(
                ByteArrayInputStream(ByteArray(10)), out, StreamGuard(), Long.MAX_VALUE,
                ByteBudget(10), shouldAbort = { true },
            )
        }
        assertEquals(0, out.size())
    }

    @Test
    fun batchDirectoriesAreFlatAndUniquePerShare() {
        val root = File("cache", "share-intake")
        val first = batchDirectory(root, 1_700_000_000_000L, UUID.randomUUID())
        val second = batchDirectory(root, 1_700_000_000_000L, UUID.randomUUID())
        assertNotEquals(first.name, second.name)
        assertTrue(first.name.startsWith("1700000000000-"))
        assertEquals(root, first.parentFile)
        assertTrue(!first.name.contains('/') && !first.name.contains('\\'))
    }

    @Test
    fun defaultLimitsMatchTheDocumentedCaps() {
        val limits = IntakeLimits()
        val fourGiB = 4L * 1024 * 1024 * 1024
        assertEquals(fourGiB, limits.maxFileBytes)
        assertEquals(fourGiB, limits.maxTotalBytes)
        assertTrue(limits.maxFiles in 1..1_024)
        assertTrue(limits.maxCacheBytes >= limits.maxTotalBytes)
        assertTrue(limits.diskReserveBytes > 0L)
        assertTrue(limits.maxDurationMs > 0L)
        assertTrue(limits.chunkBytes in 1..(1024 * 1024))
    }

    /** Never returns EOF, mimicking a provider that reports no size or an endless stream. */
    private class EndlessStream : InputStream() {
        override fun read(): Int = 0

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            java.util.Arrays.fill(b, off, off + len, 0)
            return len
        }
    }

    /** Blocks inside read() until [close], like a remote provider stuck on the network. */
    private class BlockingStream : InputStream() {
        private val monitor = Object()

        @Volatile
        private var closed = false

        override fun read(): Int {
            synchronized(monitor) {
                while (!closed) monitor.wait(5_000)
            }
            throw IOException("closed")
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int = read()

        override fun close() {
            synchronized(monitor) {
                closed = true
                monitor.notifyAll()
            }
        }
    }
}
