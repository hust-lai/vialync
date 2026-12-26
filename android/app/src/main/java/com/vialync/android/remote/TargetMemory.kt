package com.vialync.android.remote

import android.content.Context
import com.vialync.android.core.AtomicJson
import org.json.JSONObject
import java.io.File

/**
 * Remembers the upload target folder per device (`filesDir/.vialync/targets.json`), so a share
 * quickly reuses "where I put it last time" instead of making the user walk the remote tree again.
 *
 * Same durability rules as the share queue and Go's transfer history: whole-document JSON, atomic
 * replace via a temp file, tolerant parsing (a corrupt file is ignored and overwritten on next save).
 */
object TargetMemory {

    private const val FILE_NAME = "targets.json"

    private fun file(context: Context) = File(context.filesDir, ".vialync/$FILE_NAME")

    fun get(context: Context, deviceId: String): TargetRef? {
        val doc = read(context) ?: return null
        val o = doc.optJSONObject("targets")?.optJSONObject(deviceId) ?: return null
        val rootId = o.optString("rootId")
        if (rootId.isBlank()) return null
        return TargetRef(
            rootId = rootId,
            rootName = o.optString("rootName").ifBlank { rootId },
            path = o.optString("path"),
        )
    }

    fun put(context: Context, deviceId: String, target: TargetRef): Boolean = AtomicJson.locked(file(context)) {
        runCatching {
            val f = file(context)
            // R-P3-03: a corrupt file is not silently replaced with a fresh document; the write fails so the
            // previous content survives for inspection.
            val doc = readForUpdate(f) ?: JSONObject().put("version", 1).put("targets", JSONObject())
            val targets = doc.optJSONObject("targets") ?: JSONObject().also { doc.put("targets", it) }
            targets.put(
                deviceId,
                JSONObject()
                    .put("rootId", target.rootId)
                    .put("rootName", target.rootName)
                    .put("path", target.path),
            )
            AtomicJson.write(f, doc.toString())
            true
        }.getOrDefault(false)
    }

    fun clear(context: Context, deviceId: String): Boolean = AtomicJson.locked(file(context)) {
        runCatching {
            val f = file(context)
            val doc = readForUpdate(f) ?: return@runCatching true
            val targets = doc.optJSONObject("targets") ?: return@runCatching true
            targets.remove(deviceId)
            AtomicJson.write(f, doc.toString())
            true
        }.getOrDefault(false)
    }

    /** ANDROID-P1-06: logout drops every remembered target; a failed delete is reported, not swallowed. */
    fun clearAll(context: Context) {
        val f = file(context)
        AtomicJson.locked(f) {
            if (f.exists() && !f.delete()) {
                throw java.io.IOException("cannot delete ${f.name}")
            }
        }
    }

    /** Read-only view: a missing or unreadable cache simply means "no remembered target". */
    private fun read(f: File): JSONObject? = runCatching {
        AtomicJson.read(f)?.let(::JSONObject)
    }.getOrNull()

    /** Strict read for read-modify-write: missing → null; corrupt/unreadable → throws (old file kept). */
    private fun readForUpdate(f: File): JSONObject? = AtomicJson.read(f)?.let(::JSONObject)

    private fun read(context: Context): JSONObject? = read(file(context))
}
