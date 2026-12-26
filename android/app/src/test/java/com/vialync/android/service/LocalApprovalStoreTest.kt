package com.vialync.android.service

import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LocalApprovalStoreTest {

    @Test
    fun approveWakesWaiter() {
        val store = LocalApprovalStore(defaultTimeoutMs = 1_000)
        val executor = Executors.newSingleThreadExecutor()
        try {
            assertTrue(store.register(request("approve")))
            val waiting = executor.submit(Callable { store.await("approve") })
            assertTrue(store.approve("approve"))
            assertEquals(ApprovalResult.APPROVED, waiting.get(2, TimeUnit.SECONDS))
            assertNull(store.get("approve"))
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun rejectWakesWaiter() {
        val store = LocalApprovalStore(defaultTimeoutMs = 1_000)
        val executor = Executors.newSingleThreadExecutor()
        try {
            assertTrue(store.register(request("reject")))
            val waiting = executor.submit(Callable { store.await("reject") })
            assertTrue(store.reject("reject"))
            assertEquals(ApprovalResult.REJECTED, waiting.get(2, TimeUnit.SECONDS))
            assertFalse(store.approve("reject"))
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun awaitTimesOutAndRemovesRequest() {
        val store = LocalApprovalStore(defaultTimeoutMs = 20)
        assertTrue(store.register(request("timeout")))

        assertEquals(ApprovalResult.TIMED_OUT, store.await("timeout"))
        assertNull(store.get("timeout"))
        assertFalse(store.approve("timeout"))
    }

    @Test
    fun cancelAllWakesEveryWaiter() {
        val store = LocalApprovalStore(defaultTimeoutMs = 5_000)
        val executor = Executors.newFixedThreadPool(2)
        try {
            assertTrue(store.register(request("first")))
            assertTrue(store.register(request("second")))
            val first = executor.submit(Callable { store.await("first") })
            val second = executor.submit(Callable { store.await("second") })

            assertEquals(setOf("first", "second"), store.cancelAll().toSet())
            assertEquals(ApprovalResult.CANCELLED, first.get(2, TimeUnit.SECONDS))
            assertEquals(ApprovalResult.CANCELLED, second.get(2, TimeUnit.SECONDS))
            assertNull(store.get("first"))
            assertNull(store.get("second"))
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun unknownIdNeverBlocksOrChangesState() {
        val store = LocalApprovalStore()

        assertNull(store.get("missing"))
        assertFalse(store.approve("missing"))
        assertFalse(store.reject("missing"))
        assertEquals(ApprovalResult.UNKNOWN, store.await("missing", timeoutMs = 20))
        assertTrue(store.cancelAll().isEmpty())
    }

    private fun request(id: String) = ApprovalRequest(
        id = id,
        kind = ApprovalKind.RAW_TCP,
        deviceId = "device-1",
        localPort = 2222,
        peer = "127.0.0.1:50000",
        clientNonce = null,
        connectionId = "connection-1",
        requestedAtEpochMs = 1_700_000_000_000,
    )
}
