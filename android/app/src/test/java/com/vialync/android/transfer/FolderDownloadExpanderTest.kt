package com.vialync.android.transfer

import com.vialync.android.remote.DirPage
import com.vialync.android.remote.RemoteEntry
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** ANDROID-P1-10: folder expansion is streamed, bounded, cycle-proof and explicit when incomplete. */
class FolderDownloadExpanderTest {

    @Test
    fun streamsEachFileBeforeLoadingTheNextPage() {
        val persisted = mutableListOf<String>()
        val expander = FolderDownloadExpander()

        val result = runBlocking {
            expander.expand(
                rootId = "root",
                basePath = "",
                selected = listOf(dir("docs")),
                loadPage = { _, cursor ->
                    when (cursor) {
                        null -> page(listOf(file("a"), file("b")), "c1")
                        "c1" -> {
                            assertEquals("the first page must already be persisted", 2, persisted.size)
                            page(listOf(file("c")), "c2")
                        }
                        "c2" -> {
                            assertEquals(3, persisted.size)
                            page(listOf(file("d")), null)
                        }
                        else -> error("unexpected cursor $cursor")
                    }
                },
                persist = { persisted += it.sourcePath },
            )
        }

        assertTrue(result is FolderDownloadExpander.Result.Completed)
        assertEquals(listOf("docs/a", "docs/b", "docs/c", "docs/d"), persisted)
    }

    @Test
    fun fileCountLimitAbortsAsIncomplete() {
        val result = expandable(
            limits = FolderExpandLimits(maxFiles = 3),
            selected = listOf(dir("d")),
            pages = mapOf("d" to listOf(page((1..5).map { file("f$it") }, null))),
        )

        assertIncomplete(result, "文件数量")
        assertEquals(3, (result as FolderDownloadExpander.Result.Incomplete).stats.files)
    }

    @Test
    fun byteLimitAbortsAsIncomplete() {
        val result = expandable(
            limits = FolderExpandLimits(maxBytes = 100),
            selected = listOf(dir("d")),
            pages = mapOf("d" to listOf(page(listOf(file("a", 60), file("b", 60)), null))),
        )

        assertIncomplete(result, "总大小")
    }

    @Test
    fun depthLimitAbortsAsIncomplete() {
        val result = expandable(
            limits = FolderExpandLimits(maxDepth = 1),
            selected = listOf(dir("d")),
            pages = mapOf(
                "d" to listOf(page(listOf(dir("e")), null)),
                "d/e" to listOf(page(listOf(dir("f")), null)),
            ),
        )

        assertIncomplete(result, "层级")
    }

    @Test
    fun longPathAbortsAsIncomplete() {
        val result = expandable(
            limits = FolderExpandLimits(maxPathLength = 8),
            selected = listOf(dir("very-long-directory")),
            pages = mapOf("very-long-directory" to listOf(page(listOf(file("a")), null))),
        )

        assertIncomplete(result, "路径")
    }

    @Test
    fun repeatedCursorAbortsAsIncomplete() {
        val repeated = page(listOf(file("a")), "same")
        val result = expandable(
            selected = listOf(dir("d")),
            pages = mapOf("d" to listOf(repeated, repeated)),
        )

        assertIncomplete(result, "游标")
    }

    @Test
    fun directoryCycleAbortsAsIncomplete() {
        // A duplicate directory path (agent anomaly or a resolved loop) must not be walked twice.
        val result = expandable(
            selected = listOf(dir("a"), dir("a")),
            pages = mapOf("a" to listOf(page(listOf(file("x")), null))),
        )

        assertIncomplete(result, "目录")
    }

    @Test
    fun scanTimeoutAbortsAsIncomplete() {
        var clock = 0L
        val expander = FolderDownloadExpander(
            limits = FolderExpandLimits(scanTimeoutMs = 100),
            now = {
                clock += 60
                clock
            },
        )

        val result = runBlocking {
            expander.expand(
                rootId = "root",
                basePath = "",
                selected = listOf(dir("d")),
                loadPage = { _, _ -> page(listOf(file("a")), "next") },
                persist = {},
            )
        }

        assertIncomplete(result, "超时")
    }

    @Test
    fun completedReportsExactStats() {
        val result = expandable(
            selected = listOf(dir("d"), file("top", 5)),
            pages = mapOf("d" to listOf(page(listOf(file("a", 10), file("b", 20)), null))),
        )

        assertTrue(result is FolderDownloadExpander.Result.Completed)
        val stats = (result as FolderDownloadExpander.Result.Completed).stats
        assertEquals(3, stats.files)
        assertEquals(35L, stats.bytes)
        assertEquals(1, stats.dirs)
    }

    private fun expandable(
        limits: FolderExpandLimits = FolderExpandLimits(),
        selected: List<RemoteEntry>,
        pages: Map<String, List<DirPage>>,
    ): FolderDownloadExpander.Result = runBlocking {
        val used = mutableMapOf<String, Int>()
        FolderDownloadExpander(limits).expand(
            rootId = "root",
            basePath = "",
            selected = selected,
            loadPage = { path, _ ->
                val pagesForPath = pages[path] ?: error("unexpected page request $path")
                val index = used.getOrDefault(path, 0)
                used[path] = index + 1
                pagesForPath[index]
            },
            persist = {},
        )
    }

    private fun assertIncomplete(result: FolderDownloadExpander.Result, reason: String) {
        assertTrue("result=$result", result is FolderDownloadExpander.Result.Incomplete)
        assertTrue(
            "reason=${(result as FolderDownloadExpander.Result.Incomplete).reason}",
            result.reason.contains(reason),
        )
    }

    private fun page(entries: List<RemoteEntry>, next: String?) = DirPage(
        rootId = "root",
        path = "",
        entries = entries,
        nextCursor = next,
        truncated = false,
        writable = true,
    )

    private fun file(name: String, size: Long = 1) = RemoteEntry(name, false, size, 0, false, "")

    private fun dir(name: String) = RemoteEntry(name, true, 0, 0, false, "")
}
