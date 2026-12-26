package com.vialync.android.share

import android.content.Context
import com.vialync.android.core.AtomicJson
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.util.Locale
import java.util.UUID

/**
 * Durable hand-off between the share sheet and the transfer engine.
 *
 * Entries are appended under filesDir/.vialync/share_queue.json so a share survives process
 * death while the app is backgrounded. The queue is capped; the oldest entry is dropped first and
 * its snapshots are deleted only after the trimmed queue is durable (ANDROID-P2-04). The original
 * content:// URI is never persisted — only the cache snapshot path (M0-1 constraint).
 *
 * `state` drives the engine: only `pending` entries are drained. A terminal failure keeps its entry
 * (and the cache snapshot) so the user can retry (resume) or send again (restart) with the same
 * transfer id; a successful transfer removes the entry and its snapshot.
 */
object ShareQueue {

    const val STATE_PENDING = "pending"
    const val STATE_FAILED = "failed"
    const val STATE_DONE = "done"

    private const val MAX_ITEMS = 20
    private const val FILE_NAME = "share_queue.json"
    private val lock = Any()

    fun dir(context: Context): File = File(context.filesDir, ".vialync")

    fun file(context: Context): File = fileIn(dir(context))

    /**
     * Appends one share and returns its transfer id. Adding the 21st entry evicts the oldest; that
     * entry's snapshots are deleted only after the new queue was written successfully, so a failed
     * write keeps both the old index and every snapshot.
     */
    fun enqueue(
        context: Context,
        accountId: String,
        deviceId: String,
        deviceName: String,
        files: List<SharedFile>,
    ): String = enqueueIn(dir(context), context.cacheDir, accountId, deviceId, deviceName, files)

    internal fun enqueueIn(
        vialyncDir: File,
        cacheDir: File,
        accountId: String,
        deviceId: String,
        deviceName: String,
        files: List<SharedFile>,
    ): String {
        if (files.isEmpty()) return ""
        val account = normalizeAccount(accountId)
        require(account.isNotBlank()) { "Share account is required" }
        val id = UUID.randomUUID().toString()
        val item = JSONObject()
            .put("id", id)
            .put("accountId", account)
            .put("deviceId", deviceId)
            .put("deviceName", deviceName)
            .put("state", STATE_PENDING)
            .put("createdAt", System.currentTimeMillis())
            .put("files", ShareIntake.filesJson(files))
        val evicted = mutableListOf<SharedFile>()
        synchronized(lock) {
            vialyncDir.mkdirs()
            val target = fileIn(vialyncDir)
            val arr = readIn(target)
            arr.put(item)
            // The cap is per account: another account's backlog must not evict or expose this one's files.
            var accountCount = (0 until arr.length()).count { i ->
                arr.optJSONObject(i)?.let { accountOf(it) == account } == true
            }
            var index = 0
            while (accountCount > MAX_ITEMS && index < arr.length()) {
                val candidate = arr.optJSONObject(index)
                if (candidate == null || accountOf(candidate) != account) {
                    index++
                    continue
                }
                validSnapshotPaths(candidate, index)
                evicted += parseFiles(candidate)
                arr.remove(index)
                accountCount--
            }
            // Throws on failure: the entries above stay indexed and their snapshots stay on disk.
            writeAtomically(target, JSONObject().put("items", arr).toString())
        }
        if (evicted.isNotEmpty()) ShareIntake.deleteSnapshotsIn(cacheDir, evicted)
        return id
    }

    /** Strict physical read for tests/migration diagnostics; callers that display work use [readForAccount]. */
    fun read(context: Context): JSONArray = readIn(fileIn(dir(context)))

    /** Current account's records only. Legacy blank-account records are deliberately excluded. */
    fun readForAccount(context: Context, accountId: String): JSONArray =
        filterAccount(readTolerant(fileIn(dir(context))), accountId)

    /**
     * R-P3-03: a strict read for callers that read-modify-write the queue. A missing file is empty, but an
     * existing unreadable/corrupt document throws instead of being replaced by an empty queue on the next
     * write (which would drop every pending share and its snapshots).
     */
    internal fun readIn(target: File): JSONArray =
        readOrNull(target) ?: throw IOException("share queue ${target.name} is unreadable; leaving it untouched")

    /**
     * Returns null only when the document exists but cannot be read or parsed. A missing file is an empty
     * queue (the normal first-run case).
     */
    private fun readOrNull(target: File): JSONArray? {
        if (!target.exists()) return JSONArray()
        return try {
            val root = JSONObject(target.readText(Charsets.UTF_8))
            when {
                !root.has("items") -> JSONArray()
                root.opt("items") is JSONArray -> root.getJSONArray("items")
                // A wrong-typed/partial index is damage, not an empty queue to overwrite.
                else -> null
            }
        } catch (_: Exception) {
            null
        }
    }

    /** Read-only view: a damaged document is reported as empty rather than crashing the UI. */
    private fun readTolerant(target: File): JSONArray = readOrNull(target) ?: JSONArray()

    /** Entries the engine may upload now (a missing state predates the M1-3 field and means pending). */
    fun pending(context: Context, accountId: String): List<JSONObject> {
        val account = normalizeAccount(accountId)
        if (account.isBlank()) return emptyList()
        val arr = readTolerant(fileIn(dir(context)))
        return (0 until arr.length()).mapNotNull { i ->
            val item = arr.optJSONObject(i) ?: return@mapNotNull null
            item.takeIf { accountOf(it) == account && stateOf(it) == STATE_PENDING }
        }
    }

    /**
     * Snapshot paths referenced by the current account's entries; the cache sweep must never reclaim
     * their batches. A corrupt/unreadable index throws: returning empty would authorize deletion of
     * the only copies of referenced snapshots. Legacy blank-account rows are not claimed by anyone.
     */
    fun snapshotPaths(context: Context, accountId: String): Set<String> =
        snapshotPathsIn(dir(context), accountId)

    internal fun snapshotPathsIn(vialyncDir: File, accountId: String): Set<String> =
        snapshotPathsIn(vialyncDir, accountId, allAccounts = false)

    /**
     * All physically indexed paths for logout/orphan maintenance. Includes legacy rows because their
     * owner is unknown: protecting them is safe, deleting them from an empty protected set is not.
     */
    fun snapshotPathsAll(context: Context): Set<String> =
        snapshotPathsIn(dir(context), "", allAccounts = true)

    private fun snapshotPathsIn(vialyncDir: File, accountId: String, allAccounts: Boolean): Set<String> {
        val account = normalizeAccount(accountId)
        if (!allAccounts && account.isBlank()) return emptySet()
        val arr = readIn(fileIn(vialyncDir))
        val out = LinkedHashSet<String>()
        for (i in 0 until arr.length()) {
            val item = arr.optJSONObject(i)
            if (item == null) {
                if (allAccounts) throw IOException("share queue entry $i is not an object")
                continue
            }
            if (!allAccounts && accountOf(item) != account) continue
            out += validSnapshotPaths(item, i)
        }
        return out
    }

    /**
     * ANDROID-P1-13: after a PARTIAL success the entry keeps only the files that still have to be sent. The
     * finished files' snapshots are deleted, so leaving them here would make [dropMissingSnapshots] discard the
     * whole entry — including the part a retry still needs.
     */
    fun replaceFiles(context: Context, accountId: String, id: String, files: List<SharedFile>) =
        replaceFilesIn(dir(context), accountId, id, files)

    internal fun replaceFilesIn(vialyncDir: File, accountId: String, id: String, files: List<SharedFile>) {
        val account = normalizeAccount(accountId)
        if (account.isBlank()) return
        synchronized(lock) {
            val target = fileIn(vialyncDir)
            val arr = readIn(target)
            var changed = false
            for (i in 0 until arr.length()) {
                val item = arr.optJSONObject(i) ?: continue
                if (item.optString("id") != id || accountOf(item) != account) continue
                item.put("files", ShareIntake.filesJson(files))
                changed = true
                break
            }
            if (changed) {
                if (files.isEmpty()) {
                    removeIn(vialyncDir, accountId, id)
                } else {
                    writeAtomically(target, JSONObject().put("items", arr).toString())
                }
            }
        }
    }

    /** True when the current account still holds [id] (i.e. the record can be retried / resent). */
    fun exists(context: Context, accountId: String, id: String): Boolean =
        existsIn(dir(context), accountId, id)

    internal fun existsIn(vialyncDir: File, accountId: String, id: String): Boolean {
        val account = normalizeAccount(accountId)
        if (account.isBlank()) return false
        val arr = readTolerant(fileIn(vialyncDir))
        return (0 until arr.length()).any {
            val item = arr.optJSONObject(it)
            item?.optString("id") == id && accountOf(item) == account
        }
    }

    /**
     * Logout removes only the current account's entries and returns only their snapshots. Other
     * accounts' durable work is preserved; blank-legacy ownership is unproven, so those rows are
     * left untouched and are never used as a basis for deleting snapshots.
     */
    fun clearAll(context: Context, accountId: String): List<SharedFile> =
        clearAllIn(dir(context), accountId)

    internal fun clearAllIn(vialyncDir: File, accountId: String): List<SharedFile> = synchronized(lock) {
        val account = normalizeAccount(accountId)
        if (account.isBlank()) return@synchronized emptyList()
        val target = fileIn(vialyncDir)
        // Do not replace or silently ignore a damaged index. Propagate so logout can report localClean=false
        // while leaving the file and every snapshot untouched for recovery.
        val arr = readIn(target)
        val kept = JSONArray()
        val files = mutableListOf<SharedFile>()
        var changed = false
        for (i in 0 until arr.length()) {
            val element = arr.opt(i)
            val item = element as? JSONObject
            if (item != null && accountOf(item) == account) {
                validSnapshotPaths(item, i)
                files += parseFiles(item)
                changed = true
            } else {
                // Preserve non-object/unknown entries rather than silently dropping them on rewrite.
                kept.put(element)
            }
        }
        if (changed) writeAtomically(target, JSONObject().put("items", kept).toString())
        files
    }

    /**
     * ANDROID-P2-04: retry snapshots expire after the retention window. Removes `failed` entries older
     * than [ttlMs] and returns their files; the caller deletes the snapshots only after this write
     * succeeded. `pending` entries are left alone (a drain may own them).
     */
    fun removeExpired(
        context: Context,
        accountId: String,
        ttlMs: Long = 7L * 24 * 3600 * 1000,
        nowMs: Long = System.currentTimeMillis(),
    ): List<SharedFile> = removeExpiredIn(dir(context), accountId, ttlMs, nowMs)

    internal fun removeExpiredIn(
        vialyncDir: File,
        accountId: String,
        ttlMs: Long,
        nowMs: Long,
    ): List<SharedFile> = synchronized(lock) {
        val account = normalizeAccount(accountId)
        if (account.isBlank()) return@synchronized emptyList()
        val target = fileIn(vialyncDir)
        // R-P3-03: maintenance must not rewrite a document it could not parse; leave it for inspection.
        val arr = readOrNull(target) ?: return@synchronized emptyList()
        val kept = JSONArray()
        val removed = mutableListOf<SharedFile>()
        for (i in 0 until arr.length()) {
            val element = arr.opt(i)
            val item = element as? JSONObject
            val created = item?.optLong("createdAt") ?: 0L
            val expired = item != null && accountOf(item) == account &&
                stateOf(item) == STATE_FAILED && created > 0 && created < nowMs - ttlMs
            if (expired) {
                validSnapshotPaths(item, i)
                removed += parseFiles(item)
            } else {
                kept.put(element)
            }
        }
        if (removed.isNotEmpty()) {
            writeAtomically(target, JSONObject().put("items", kept).toString())
        }
        removed
    }

    /** Sets the state of one current-account entry; a no-op for another account's id. */
    fun setState(context: Context, accountId: String, id: String, state: String) =
        setStateIn(dir(context), accountId, id, state)

    internal fun setStateIn(vialyncDir: File, accountId: String, id: String, state: String) = synchronized(lock) {
        val account = normalizeAccount(accountId)
        if (account.isBlank()) return@synchronized
        val target = fileIn(vialyncDir)
        val arr = readIn(target)
        var changed = false
        for (i in 0 until arr.length()) {
            val item = arr.optJSONObject(i) ?: continue
            if (item.optString("id") == id && accountOf(item) == account && item.optString("state") != state) {
                item.put("state", state)
                changed = true
            }
        }
        if (changed) writeAtomically(target, JSONObject().put("items", arr).toString())
    }

    /** Drops one current-account entry by id and returns the remaining physical count. */
    fun remove(context: Context, accountId: String, id: String): Int =
        removeIn(dir(context), accountId, id)

    internal fun removeIn(vialyncDir: File, accountId: String, id: String): Int = synchronized(lock) {
        val account = normalizeAccount(accountId)
        if (account.isBlank()) return@synchronized readIn(fileIn(vialyncDir)).length()
        val target = fileIn(vialyncDir)
        val arr = readIn(target)
        val kept = JSONArray()
        var changed = false
        for (i in 0 until arr.length()) {
            val element = arr.opt(i)
            val item = element as? JSONObject
            if (item != null && item.optString("id") == id && accountOf(item) == account) {
                changed = true
            } else {
                kept.put(element)
            }
        }
        // Do not rewrite an unrelated/corrupt row merely because a stale UI requested removal.
        if (changed) writeAtomically(target, JSONObject().put("items", kept).toString())
        kept.length()
    }

    /**
     * Drops entries that no longer have a readable cache snapshot (the TTL cleanup may have removed it).
     * ANDROID-P2-04: a path outside `cache/share-intake` is treated as unreadable, so a corrupted queue
     * can never make the caller delete or upload an arbitrary file.
     */
    fun dropMissingSnapshots(context: Context, accountId: String): Int =
        dropMissingSnapshotsIn(dir(context), context.cacheDir, accountId)

    internal fun dropMissingSnapshotsIn(vialyncDir: File, cacheDir: File, accountId: String): Int =
        synchronized(lock) {
            val account = normalizeAccount(accountId)
            if (account.isBlank()) return@synchronized 0
            val target = fileIn(vialyncDir)
            // R-P3-03: never rewrite a corrupt queue as empty; that would orphan the indexed snapshots.
            val arr = readOrNull(target) ?: return@synchronized 0
            val kept = JSONArray()
            var removed = 0
            for (i in 0 until arr.length()) {
                val item = arr.optJSONObject(i) ?: continue
                // Other accounts and unowned legacy rows are not theirs to prune or rewrite.
                if (accountOf(item) != account) {
                    kept.put(item)
                    continue
                }
                val files = item.optJSONArray("files")
                val readable = files != null && (0 until files.length()).all { j ->
                    val path = files.optJSONObject(j)?.optString("path").orEmpty()
                    ShareIntake.isManagedSnapshotPath(cacheDir, path) && File(path).exists()
                }
                if (readable) kept.put(item) else removed++
            }
            if (removed > 0) {
                writeAtomically(target, JSONObject().put("items", kept).toString())
            }
            removed
        }

    fun stateOf(item: JSONObject): String =
        item.optString("state").ifBlank { STATE_PENDING }

    /** Lowercase-trimmed identity shared with download/history filtering. */
    fun normalizeAccount(accountId: String): String =
        accountId.trim().lowercase(Locale.ROOT)

    /** Blank means a pre-account record whose owner cannot be proven; never expose or mutate it. */
    private fun accountOf(item: JSONObject?): String =
        normalizeAccount(item?.optString("accountId").orEmpty())

    private fun filterAccount(arr: JSONArray, accountId: String): JSONArray {
        val account = normalizeAccount(accountId)
        if (account.isBlank()) return JSONArray()
        val out = JSONArray()
        for (i in 0 until arr.length()) {
            val item = arr.optJSONObject(i) ?: continue
            if (accountOf(item) == account) out.put(item)
        }
        return out
    }

    private fun fileIn(vialyncDir: File): File = File(vialyncDir, FILE_NAME)

    /** Validates every path needed to prove snapshot ownership before destructive maintenance. */
    private fun validSnapshotPaths(item: JSONObject, index: Int): List<String> {
        val files = item.optJSONArray("files")
            ?: throw IOException("share queue entry $index has no files index")
        val paths = ArrayList<String>(files.length())
        for (j in 0 until files.length()) {
            val file = files.optJSONObject(j)
                ?: throw IOException("share queue entry $index file $j is not an object")
            val path = file.optString("path")
            if (path.isBlank()) {
                throw IOException("share queue entry $index file $j has no snapshot path")
            }
            paths += path
        }
        return paths
    }

    private fun parseFiles(item: JSONObject): List<SharedFile> {
        val arr = item.optJSONArray("files") ?: return emptyList()
        return (0 until arr.length()).mapNotNull { i ->
            val o = arr.optJSONObject(i) ?: return@mapNotNull null
            val path = o.optString("path")
            if (path.isBlank()) return@mapNotNull null
            SharedFile(
                name = o.optString("name"),
                size = o.optLong("size"),
                mime = o.optString("mime").takeIf { it.isNotBlank() && it != "null" },
                cachedPath = path,
                seekable = o.optBoolean("seekable"),
            )
        }
    }

    /**
     * Writes into a temporary file in the same directory and replaces the target. The old content is
     * only replaced after the new bytes are on disk; callers evict nothing until this returns.
     * ANDROID-P3-04: shared with the other whole-document stores via [AtomicJson].
     */
    private fun writeAtomically(target: File, text: String) {
        AtomicJson.write(target, text)
    }
}
