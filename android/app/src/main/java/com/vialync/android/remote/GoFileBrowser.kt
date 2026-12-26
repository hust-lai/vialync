package com.vialync.android.remote

import com.vialync.android.core.Vlog

import com.vialync.android.core.GoClient
import goclient.FileSession
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject

/**
 * [FileBrowser] backed by the merged gomobile AAR (`goclient.FileSession`), replacing the in-memory
 * [com.vialync.android.debug.DemoBrowser] used before the stage-2 AAR landed.
 *
 * Contract: JSON documents, opaque
 * `nextCursor`, one handle per page that dials on demand. Every Go call blocks, so they all run on
 * `Dispatchers.IO`.
 */
class GoFileBrowser(
    private val go: GoClient,
    private val deviceId: String,
) : FileBrowser {

    private val tag = "GoFileBrowser"

    @Volatile
    private var session: FileSession? = null

    override suspend fun open(): String = withContext(Dispatchers.IO) {
        var s = ensureSession()
        try {
            establish(s)
        } catch (t: Throwable) {
            if (!isAccessDenied(t)) throw describe(s, t)
            // The agent rotated its Access Key since the cache was written (a CP "access denied"
            // at tunnel admission). Fetch the current key and retry once with a fresh handle.
            Vlog.w(tag, "open device=$deviceId access denied, refreshing key", "access_key_refresh")
            runCatching { s.close() }
            session = null
            go.refreshAccessKey(deviceId)
            s = ensureSession()
            try {
                establish(s)
            } catch (e: Throwable) {
                throw describe(s, e)
            }
        }
    }

    /** Connects and gates the entry on the handshake capabilities (`file.ro` or `file.rw`). */
    private fun establish(s: FileSession): String {
        s.connect()
        val caps = capabilities(s.limits())
        if ("file.ro" !in caps && "file.rw" !in caps) {
            throw BrowserUnavailable("电脑端不支持文件浏览，请升级电脑端 Agent")
        }
        val route = s.route()
        Vlog.i(tag, "open device=$deviceId route=$route caps=$caps")
        return route
    }

    private fun isAccessDenied(t: Throwable): Boolean =
        t.message.orEmpty().lowercase().contains("access denied")

    override suspend fun roots(): List<RemoteRoot> = withContext(Dispatchers.IO) {
        val s = ensureSession()
        try {
            RemoteJson.parseRoots(s.listRootsJSON())
        } catch (t: Throwable) {
            throw describe(s, t)
        }
    }

    override suspend fun page(
        rootId: String,
        path: String,
        cursor: String?,
        sort: SortBy,
        desc: Boolean,
        limit: Int,
    ): DirPage = withContext(Dispatchers.IO) {
        val s = ensureSession()
        try {
            RemoteJson.parseDir(
                s.listDirJSON(rootId, path, cursor.orEmpty(), sort.wire, desc, limit.coerceIn(1, 500)),
            )
        } catch (t: Throwable) {
            throw describe(s, t)
        }
    }

    override suspend fun close() = withContext(Dispatchers.IO) {
        val s = session ?: return@withContext
        session = null
        runCatching { s.close() }
        Unit
    }

    private fun ensureSession(): FileSession {
        session?.let { return it }
        val created = go.newFileSessionForDevice(deviceId)
        session = created
        return created
    }

    /** Errors carrying a `ERR_FILE_*` code become [BrowserException] so the UI localizes them. */
    private fun describe(s: FileSession, t: Throwable): Throwable {
        val code = runCatching { s.lastErrorCode().toInt() }.getOrDefault(0)
        return if (code > 0) BrowserException(code, t.message.orEmpty()) else t
    }

    private fun capabilities(limitsJson: String): Set<String> {
        if (limitsJson.isBlank()) return emptySet()
        return runCatching {
            val arr = JSONObject(limitsJson).optJSONArray("capabilities") ?: return emptySet()
            buildSet { for (i in 0 until arr.length()) arr.optString(i).let(::add) }
        }.getOrDefault(emptySet())
    }
}
