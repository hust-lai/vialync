package com.vialync.android.service

import java.util.UUID
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

enum class ApprovalKind {
    RAW_TCP,
    CREDENTIAL,
}

enum class ApprovalResult {
    APPROVED,
    REJECTED,
    TIMED_OUT,
    CANCELLED,
    UNKNOWN,
}

data class ApprovalRequest(
    val id: String,
    val kind: ApprovalKind,
    val deviceId: String,
    val localPort: Long?,
    val peer: String?,
    val clientNonce: String?,
    val connectionId: String?,
    val requestedAtEpochMs: Long,
) {
    companion object {
        fun create(
            kind: ApprovalKind,
            deviceId: String,
            localPort: Long? = null,
            peer: String? = null,
            clientNonce: String? = null,
            connectionId: String? = null,
            requestedAtEpochMs: Long = System.currentTimeMillis(),
        ): ApprovalRequest = ApprovalRequest(
            id = UUID.randomUUID().toString(),
            kind = kind,
            deviceId = deviceId,
            localPort = localPort,
            peer = peer,
            clientNonce = clientNonce,
            connectionId = connectionId,
            requestedAtEpochMs = requestedAtEpochMs,
        )
    }
}

/**
 * Thread-safe pending approvals with bounded waits. This class deliberately uses only JVM APIs so
 * the decision and timeout behavior can be tested without an Android runtime.
 */
class LocalApprovalStore(
    private val defaultTimeoutMs: Long = 60_000L,
) {
    private class Entry(val request: ApprovalRequest) {
        var result: ApprovalResult? = null
    }

    private val lock = ReentrantLock()
    private val changed = lock.newCondition()
    private val entries = mutableMapOf<String, Entry>()

    init {
        require(defaultTimeoutMs > 0) { "defaultTimeoutMs must be positive" }
    }

    fun register(request: ApprovalRequest): Boolean = lock.withLock {
        require(request.id.isNotBlank()) { "Request ID must not be blank" }
        if (entries.containsKey(request.id)) return@withLock false
        entries[request.id] = Entry(request)
        true
    }

    /** Returns only unresolved requests; completed requests cannot be approved a second time. */
    fun get(id: String): ApprovalRequest? = lock.withLock {
        entries[id]?.takeIf { it.result == null }?.request
    }

    /**
     * Waits for a decision, returning UNKNOWN immediately for an absent ID and TIMED_OUT at the
     * deadline. Interrupted waits become REJECTED so no native caller is left blocked indefinitely.
     */
    fun await(id: String, timeoutMs: Long = defaultTimeoutMs): ApprovalResult {
        require(timeoutMs > 0) { "timeoutMs must be positive" }
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs)
        lock.withLock {
            val entry = entries[id] ?: return ApprovalResult.UNKNOWN
            try {
                var remainingNanos = deadline - System.nanoTime()
                while (entry.result == null && remainingNanos > 0) {
                    changed.awaitNanos(remainingNanos)
                    remainingNanos = deadline - System.nanoTime()
                }
                return entry.result ?: ApprovalResult.TIMED_OUT
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return ApprovalResult.REJECTED
            } finally {
                entries.remove(id, entry)
            }
        }
    }

    fun approve(id: String): Boolean = complete(id, ApprovalResult.APPROVED)

    fun reject(id: String): Boolean = complete(id, ApprovalResult.REJECTED)

    /** Cancels every unresolved request and wakes all waiters. Returned IDs need UI cleanup. */
    fun cancelAll(): List<String> = lock.withLock {
        val cancelled = entries.values.filter { it.result == null }
        if (cancelled.isEmpty()) return@withLock emptyList()
        cancelled.forEach { it.result = ApprovalResult.CANCELLED }
        changed.signalAll()
        cancelled.map { it.request.id }
    }

    private fun complete(id: String, result: ApprovalResult): Boolean = lock.withLock {
        val entry = entries[id] ?: return@withLock false
        if (entry.result != null) return@withLock false
        entry.result = result
        changed.signalAll()
        true
    }
}
