package com.vialync.android.remote

/**
 * Central validation for one browse listing (ANDROID-P2-11).
 *
 * Every rule here exists because a hostile or buggy agent payload must never reach a Compose key,
 * a file path or the download queue: separators/`.`/`..` would escape the root, control characters
 * break the UI, oversized names/currencies break storage, and repeated rows or cursors break paging.
 */
class RemoteProtocolException(message: String) : Exception(message)

internal object RemoteNamePolicy {
    const val MAX_NAME_BYTES = 255
    const val MAX_PATH_BYTES = 4096
    const val MAX_DEPTH = 32
    const val MAX_CURSOR_CHARS = 128
    const val MAX_PAGE_SIZE = 500

    /** Null when [name] is a safe single leaf; otherwise throws with the reason. */
    fun nameProblem(name: String) {
        if (name.isBlank()) throw RemoteProtocolException("条目名称为空")
        // Trim before dot-segment comparison so ".. " / ". " cannot bypass the policy. Spaces inside
        // a legitimate filename (for example "report .pdf") remain untouched.
        val normalized = name.trim()
        if (normalized == "." || normalized == "..") throw RemoteProtocolException("非法条目名称 $name")
        if (name.any { it == '/' || it == '\\' || it.code == 0 }) {
            throw RemoteProtocolException("条目名称含路径分隔符或 NUL")
        }
        if (name.any { it.code < 0x20 || it.code == 0x7F }) {
            throw RemoteProtocolException("条目名称含控制字符")
        }
        val bytes = name.toByteArray(Charsets.UTF_8).size
        if (bytes > MAX_NAME_BYTES) throw RemoteProtocolException("条目名称过长（$bytes 字节）")
    }

    /** Validates [name] as a child of [basePath] (depth and total UTF-8 path length). */
    fun pathProblem(basePath: String, name: String) {
        nameProblem(name)
        validateRequestPath(basePath)
        val depth = basePath.split('/').count { it.isNotBlank() } + 1
        if (depth > MAX_DEPTH) throw RemoteProtocolException("目录层级过深")
        val full = if (basePath.isBlank()) name else "$basePath/$name"
        val bytes = full.toByteArray(Charsets.UTF_8).size
        if (bytes > MAX_PATH_BYTES) throw RemoteProtocolException("路径过长（$bytes 字节）")
    }

    /** A request path must stay relative and inside the root. */
    fun validateRequestPath(path: String) {
        if (path.isBlank()) return
        if (path.startsWith("/") || path.startsWith("\\")) throw RemoteProtocolException("路径不允许绝对形式")
        if (path.split('/').any { raw ->
                val segment = raw.trim()
                raw.isBlank() || segment == "." || segment == ".."
            }) {
            throw RemoteProtocolException("路径包含非法段")
        }
        if (path.any { it == '\\' || it.code == 0 || it.code < 0x20 || it.code == 0x7F }) {
            throw RemoteProtocolException("路径含非法字符")
        }
        val bytes = path.toByteArray(Charsets.UTF_8).size
        if (bytes > MAX_PATH_BYTES) throw RemoteProtocolException("路径过长（$bytes 字节）")
    }

    fun validateCursor(cursor: String?) {
        if (cursor != null && cursor.length > MAX_CURSOR_CHARS) {
            throw RemoteProtocolException("分页游标过长")
        }
    }
}

/** Merges a following page into the rows already shown, rejecting duplicates instead of masking them. */
internal object RemotePageMerger {
    fun merge(existing: List<RemoteEntry>, page: DirPage, requestedCursor: String): List<RemoteEntry> {
        val next = page.nextCursor
        if (next != null && next == requestedCursor) {
            throw RemoteProtocolException("分页游标未前进")
        }
        val seen = existing.mapTo(mutableSetOf()) { it.name }
        page.entries.forEach { entry ->
            if (!seen.add(entry.name)) throw RemoteProtocolException("跨页重复条目 ${entry.name}")
        }
        return existing + page.entries
    }
}
