package com.vialync.android.transfer

import org.json.JSONArray
import org.json.JSONObject

/**
 * Per-file state in Go's transfer history (see vialync/agent/mobile/transfers.go).
 *
 * [startOffset] is the resume point this attempt started from; [resumeOffset] is the agent `.part`
 * size at the terminal state (next retry's start; equals [size] on success). Absolute progress is
 * `startOffset + transferredBytes`, NOT `transferredBytes` alone.
 */
data class TransferFile(
    val name: String,
    val storedName: String = "",
    val size: Long,
    val state: String = STATE_RUNNING,
    val errorCode: Int = 0,
    val error: String? = null,
    val transferredBytes: Long = 0,
    val startOffset: Long = 0,
    val resumeOffset: Long = 0,
    val promisedSha256: String = "",
) {
    val absoluteProgress: Long get() = startOffset + transferredBytes

    companion object {
        const val STATE_RUNNING = "running"
        const val STATE_DONE = "done"
        const val STATE_FAILED = "failed"
        const val STATE_CANCELLED = "cancelled"

        fun fromJson(o: JSONObject): TransferFile = TransferFile(
            name = o.optString("name"),
            storedName = o.optString("storedName"),
            size = o.optLong("size"),
            state = o.optString("state", STATE_RUNNING),
            errorCode = o.optInt("errorCode"),
            error = o.optString("error").takeIf { it.isNotBlank() && it != "null" },
            transferredBytes = o.optLong("transferredBytes"),
            startOffset = o.optLong("startOffset"),
            resumeOffset = o.optLong("resumeOffset"),
            promisedSha256 = o.optString("promisedSha256"),
        )
    }
}

/**
 * One upload batch in Go's `transfers.json` (newest first, capped at 100 by the Go writer).
 *
 * `deviceName` is NOT persisted by Go (only `targetDeviceId`); the UI resolves it from the device
 * list and falls back to the id. `state` is one of running/done/failed/cancelled — "interrupted" is
 * derived on cold start from a leftover `running` record and never written back.
 */
data class TransferRecord(
    val id: String,
    val accountId: String = "",
    val deviceId: String,
    val deviceName: String = "",
    val route: String = "",
    val files: List<TransferFile>,
    val totalBytes: Long,
    val transferredBytes: Long,
    val state: String,
    val errorCode: Int = 0,
    val error: String? = null,
    val createdAt: Long,
    val updatedAt: Long,
    /** send / receive; old history records without the field are sends. */
    val direction: String = DIRECTION_SEND,
    /** Download source root + path relative to it (receive records only). */
    val rootId: String = "",
    val sourcePath: String = "",
    val targetUri: String = "",
    val finalPath: String = "",
) {
    val done: Boolean get() = state == TransferFile.STATE_DONE
    val failed: Boolean get() = state == TransferFile.STATE_FAILED
    val cancelled: Boolean get() = state == TransferFile.STATE_CANCELLED
    val active: Boolean get() = state == TransferFile.STATE_RUNNING
    val receiving: Boolean get() = direction == DIRECTION_RECEIVE

    /** Absolute progress including any resumed prefix (`startOffset + transferredBytes`). */
    val progressBytes: Long
        get() = if (files.isEmpty()) transferredBytes else files.sumOf { it.absoluteProgress }

    /** Cold start: a persisted `running` record means the process died mid-transfer. */
    fun interruptedFromColdStart(): TransferRecord =
        if (!active) this else copy(
            state = STATE_INTERRUPTED,
            error = error ?: "传输被中断",
            updatedAt = System.currentTimeMillis(),
        )

    fun toJson(): JSONObject = JSONObject()
        .put("version", VERSION)
        .put("transferId", id)
        .put("accountId", accountId)
        .put("createdAt", createdAt)
        .put("updatedAt", updatedAt)
        .put("targetDeviceId", deviceId)
        .put("direction", direction)
        .put("rootId", rootId)
        .put("sourcePath", sourcePath)
        .put("targetUri", targetUri)
        .put("finalPath", finalPath)
        .put("route", route)
        .put("state", state)
        .put("errorCode", errorCode)
        .put("error", error ?: "")
        .put("totalBytes", totalBytes)
        .put("transferredBytes", transferredBytes)
        .put("files", JSONArray().also { arr ->
            files.forEach { f ->
                arr.put(
                    JSONObject()
                        .put("name", f.name)
                        .put("storedName", f.storedName)
                        .put("size", f.size)
                        .put("state", f.state)
                        .put("errorCode", f.errorCode)
                        .put("error", f.error ?: "")
                        .put("transferredBytes", f.transferredBytes)
                        .put("startOffset", f.startOffset)
                        .put("resumeOffset", f.resumeOffset)
                        .put("promisedSha256", f.promisedSha256),
                )
            }
        })

    companion object {
        const val VERSION = 2
        const val STATE_INTERRUPTED = "interrupted"
        const val DIRECTION_SEND = "send"
        const val DIRECTION_RECEIVE = "receive"

        fun fromJson(o: JSONObject): TransferRecord {
            val files = o.optJSONArray("files")?.let { arr ->
                (0 until arr.length()).mapNotNull { i ->
                    arr.optJSONObject(i)?.let(TransferFile::fromJson)
                }
            } ?: emptyList()
            val rec = TransferRecord(
                id = o.optString("transferId").ifBlank { o.optString("id") },
                accountId = o.optString("accountId"),
                deviceId = o.optString("targetDeviceId").ifBlank { o.optString("deviceId") },
                deviceName = o.optString("deviceName"),
                route = o.optString("route"),
                files = files,
                totalBytes = o.optLong("totalBytes"),
                transferredBytes = o.optLong("transferredBytes"),
                state = o.optString("state", TransferFile.STATE_FAILED),
                errorCode = o.optInt("errorCode"),
                error = o.optString("error").takeIf { it.isNotBlank() && it != "null" },
                createdAt = o.optLong("createdAt"),
                updatedAt = o.optLong("updatedAt"),
                direction = o.optString("direction").ifBlank { DIRECTION_SEND },
                rootId = o.optString("rootId"),
                sourcePath = o.optString("sourcePath"),
                targetUri = o.optString("targetUri"),
                finalPath = o.optString("finalPath"),
            )
            // Go persists pre-session rejections (e.g. ERR_FILE_BUSY) only on the file entry, leaving the
            // batch-level error empty; surface that detail so the row shows the actionable message.
            if (rec.errorCode == 0 && rec.error.isNullOrBlank()) {
                val f = files.firstOrNull {
                    it.errorCode != 0 || !it.error.isNullOrBlank()
                }
                if (f != null) return rec.copy(errorCode = f.errorCode, error = f.error)
            }
            return rec
        }
    }
}

/**
 * Parses Go's `ListTransfersJSON()` document (`{"version":1,"transfers":[...]}`). Returns an empty
 * list on any malformed input: history must never crash the UI, and Go already quarantines corrupt
 * files on its side.
 */
fun parseTransferHistory(json: String): List<TransferRecord> = runCatching {
    val root = JSONObject(json)
    val arr = root.optJSONArray("transfers") ?: JSONArray()
    (0 until arr.length()).mapNotNull { i -> arr.optJSONObject(i)?.let(TransferRecord::fromJson) }
}.getOrDefault(emptyList())
