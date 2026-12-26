package com.vialync.android.transfer

import com.vialync.android.remote.DirPage
import com.vialync.android.remote.DownloadItem
import com.vialync.android.remote.RemoteEntry

/** Hard bounds for one folder expansion (ANDROID-P1-10). */
internal data class FolderExpandLimits(
    val maxFiles: Int = 5_000,
    val maxBytes: Long = 64L * 1024 * 1024 * 1024,
    val maxDirs: Int = 2_000,
    val maxDepth: Int = 16,
    val maxPathLength: Int = 1024,
    val maxPagesPerDir: Int = 1_000,
    val scanTimeoutMs: Long = 5 * 60 * 1000L,
)

/**
 * Streams a folder selection into per-file jobs (ANDROID-P1-10).
 *
 * Files are handed to [expand]'s `persist` callback as soon as they are discovered, so memory only
 * holds the directory stack, the visited-path set and one directory's cursors — never the file list.
 * Any bound violation or protocol anomaly aborts the whole scan with [Result.Incomplete]; the caller
 * must then discard the partially persisted batch so no subset is downloaded.
 */
internal class FolderDownloadExpander(
    private val limits: FolderExpandLimits = FolderExpandLimits(),
    private val now: () -> Long = System::currentTimeMillis,
) {

    data class Stats(val files: Int, val bytes: Long, val dirs: Int)

    sealed class Result {
        data class Completed(val stats: Stats) : Result()
        data class Incomplete(val reason: String, val stats: Stats) : Result()
    }

    suspend fun expand(
        rootId: String,
        basePath: String,
        selected: List<RemoteEntry>,
        loadPage: suspend (path: String, cursor: String?) -> DirPage,
        persist: suspend (DownloadItem) -> Unit,
    ): Result {
        require(rootId.isNotBlank()) { "root id is required" }
        val startedAt = now()
        val stack = ArrayDeque<DirTask>()
        val visited = HashSet<String>()
        var files = 0
        var bytes = 0L
        var dirs = 0

        fun stats() = Stats(files, bytes, dirs)
        fun incomplete(reason: String) = Result.Incomplete(reason, stats())

        for (entry in selected) {
            val path = joinPath(basePath, entry.name)
            if (path.length > limits.maxPathLength) return incomplete("路径过长：${entry.name}")
            if (entry.dir) {
                stack.addLast(DirTask(path, entry.name, depth = 0))
            } else {
                if (files + 1 > limits.maxFiles) return incomplete("文件数量超过限制")
                if (bytes + entry.size.coerceAtLeast(0) > limits.maxBytes) {
                    return incomplete("文件总大小超过限制")
                }
                files++
                bytes += entry.size.coerceAtLeast(0)
                persist(DownloadItem(path, entry.name, "", entry.size, entry.mtime))
            }
        }

        while (stack.isNotEmpty()) {
            if (now() - startedAt > limits.scanTimeoutMs) return incomplete("扫描超时")
            val task = stack.removeLast()
            if (!visited.add(task.path)) return incomplete("目录循环或重复：${task.path}")
            if (task.depth > limits.maxDepth) return incomplete("目录层级过深")
            dirs++
            if (dirs > limits.maxDirs) return incomplete("目录数量超过限制")

            var cursor: String? = null
            val seenCursors = HashSet<String>()
            var pages = 0
            while (true) {
                if (++pages > limits.maxPagesPerDir) return incomplete("目录分页过多：${task.path}")
                if (now() - startedAt > limits.scanTimeoutMs) return incomplete("扫描超时")
                val page = loadPage(task.path, cursor)
                for (entry in page.entries) {
                    val childPath = joinPath(task.path, entry.name)
                    if (childPath.length > limits.maxPathLength) {
                        return incomplete("路径过长：${entry.name}")
                    }
                    if (entry.dir) {
                        stack.addLast(
                            DirTask(childPath, joinPath(task.destPath, entry.name), task.depth + 1),
                        )
                        if (visited.size + stack.size > limits.maxDirs) {
                            return incomplete("目录数量超过限制")
                        }
                    } else {
                        if (files + 1 > limits.maxFiles) return incomplete("文件数量超过限制")
                        if (bytes + entry.size.coerceAtLeast(0) > limits.maxBytes) {
                            return incomplete("文件总大小超过限制")
                        }
                        files++
                        bytes += entry.size.coerceAtLeast(0)
                        persist(
                            DownloadItem(
                                sourcePath = childPath,
                                name = entry.name,
                                destPath = task.destPath,
                                size = entry.size,
                                mtime = entry.mtime,
                            ),
                        )
                    }
                }
                // The cursor is opaque: echo it back verbatim and only detect exact repetition.
                val next = page.nextCursor?.takeIf { it.isNotBlank() } ?: break
                if (!seenCursors.add(next)) return incomplete("分页游标重复：${task.path}")
                cursor = next
            }
        }
        return Result.Completed(stats())
    }

    private data class DirTask(val path: String, val destPath: String, val depth: Int)

    private fun joinPath(base: String, name: String): String =
        if (base.isBlank()) name else "$base/$name"
}
