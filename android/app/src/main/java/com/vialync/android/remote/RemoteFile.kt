package com.vialync.android.remote

import org.json.JSONObject

/**
 * Data shapes for the remote file browser.
 *
 * The agent returns whole documents as JSON strings (gomobile cannot map slices of structs), so the
 * parsing here stays tolerant: unknown fields are ignored, missing ones fall back to defaults.
 */
data class RemoteRoot(
    val id: String,
    val name: String,
    val kind: String,
    /** The root itself accepts uploads (agent reports true for explicit/auto read-write roots). */
    val writable: Boolean,
)

/**
 * One entry of a directory listing. [writable] is computed by the agent for this exact path ("this
 * root is writable, or the absolute path falls inside any writable root, and it is not excluded");
 * it is only meaningful for directories, files are never upload targets.
 *
 * Agent compatibility: older payloads omit `writable`; [RemoteJson.parseDir] then inherits
 * the parent directory's writability instead of treating every folder as read-only.
 */
data class RemoteEntry(
    val name: String,
    val dir: Boolean,
    val size: Long,
    val mtime: Long,
    val writable: Boolean,
    /** Agent-provided explanation when a directory is visible but not writable (may be blank). */
    val note: String,
)

data class DirPage(
    val rootId: String,
    val path: String,
    val entries: List<RemoteEntry>,
    /** Opaque cursor for the next page; null/blank means this was the last page. */
    val nextCursor: String?,
    val truncated: Boolean,
    /** Whether this directory itself accepts uploads; null when the agent did not report it. */
    val writable: Boolean?,
    /** Entries hidden by the agent's exclusion list (system/protected paths); 0 for older agents. */
    val hidden: Int = 0,
)

/** Sort keys accepted by `ListDirJSON`; name is always ascending. */
enum class SortBy(val wire: String) {
    NAME("name"),
    MTIME("mtime"),
    SIZE("size"),
}

/** A chosen upload destination: a directory inside one root. [path] "" means the root itself. */
data class TargetRef(
    val rootId: String,
    val rootName: String,
    val path: String,
) {
    /** Human label for lists: `主目录/Downloads/2026`. */
    val label: String get() = if (path.isBlank()) rootName else "$rootName/$path"
}

object RemoteJson {

    /** Throws [org.json.JSONException] on malformed documents; callers surface it as a protocol error. */
    fun parseRoots(json: String): List<RemoteRoot> {
        val doc = JSONObject(json)
        val arr = doc.optJSONArray("roots") ?: return emptyList()
        return buildList {
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val id = o.optString("id")
                if (id.isBlank()) continue
                add(
                    RemoteRoot(
                        id = id,
                        name = o.optString("name").ifBlank { id },
                        kind = o.optString("kind"),
                        writable = o.optBoolean("writable"),
                    ),
                )
            }
        }
    }

    fun parseDir(json: String): DirPage {
        val doc = JSONObject(json)
        val docPath = doc.optString("path")
        RemoteNamePolicy.validateRequestPath(docPath)
        val pageWritable = if (doc.has("writable") && !doc.isNull("writable")) doc.optBoolean("writable") else null
        val nextCursor = doc.optString("nextCursor").takeIf { it.isNotBlank() }
        RemoteNamePolicy.validateCursor(nextCursor)
        val arr = doc.optJSONArray("entries")
            ?: return DirPage(
                rootId = doc.optString("rootId"),
                path = docPath,
                entries = emptyList(),
                nextCursor = nextCursor,
                truncated = false,
                writable = pageWritable,
                hidden = doc.optInt("hidden", 0),
            )
        if (arr.length() > RemoteNamePolicy.MAX_PAGE_SIZE) {
            throw RemoteProtocolException("单页条目过多（${arr.length()}）")
        }
        val names = HashSet<String>(arr.length())
        val entries = buildList {
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: throw RemoteProtocolException("条目 #$i 不是对象")
                val name = o.optString("name")
                RemoteNamePolicy.pathProblem(docPath, name)
                if (!names.add(name)) throw RemoteProtocolException("单页重复条目 $name")
                val size = o.optLong("size")
                if (size < 0) throw RemoteProtocolException("条目大小非法 $name")
                val dir = o.optBoolean("dir")
                val explicitWritable = o.has("writable") && !o.isNull("writable")
                add(
                    RemoteEntry(
                        name = name,
                        dir = dir,
                        size = size,
                        mtime = o.optLong("mtime").coerceAtLeast(0),
                        writable = if (!dir) {
                            false
                        } else if (explicitWritable) {
                            o.optBoolean("writable")
                        } else {
                            pageWritable ?: false
                        },
                        note = o.optString("note"),
                    ),
                )
            }
        }
        return DirPage(
            rootId = doc.optString("rootId"),
            path = docPath,
            entries = entries,
            nextCursor = nextCursor,
            truncated = doc.optBoolean("truncated"),
            writable = pageWritable,
            hidden = doc.optInt("hidden", 0),
        )
    }
}
