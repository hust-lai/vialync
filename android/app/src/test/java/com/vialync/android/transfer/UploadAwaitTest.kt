package com.vialync.android.transfer

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** ANDROID-P2-18: the upload wait is bounded by completion, an explicit cancel, or a progress stall. */
class UploadAwaitTest {

    @Test
    fun returnsTrueWhenDoneCompletes() = runBlocking {
        val done = CompletableDeferred<Unit>()
        done.complete(Unit)
        assertTrue(awaitUploadDone(done, { System.currentTimeMillis() }, { false }, stallMs = 1_000))
    }

    @Test
    fun returnsFalseImmediatelyWhenCancelled() = runBlocking {
        val done = CompletableDeferred<Unit>()
        val started = System.currentTimeMillis()
        assertFalse(awaitUploadDone(done, { started }, { true }, stallMs = 60_000))
        assertTrue("a cancel must not wait for the stall budget", System.currentTimeMillis() - started < 2_000)
    }

    @Test
    fun returnsFalseWhenProgressStalls() = runBlocking {
        val done = CompletableDeferred<Unit>()
        val started = System.currentTimeMillis()
        // No activity ever recorded: the stall budget is already exhausted.
        assertFalse(awaitUploadDone(done, { 0L }, { false }, stallMs = 100))
        assertTrue(System.currentTimeMillis() - started < 2_000)
    }
}
