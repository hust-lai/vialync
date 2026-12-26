package com.vialync.android.remote

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** ANDROID-P2-11: listing names/cursors are validated instead of silently deduplicated. */
class RemoteNamePolicyTest {

    @Test
    fun acceptsLegitimateNamesAndZeroMtime() {
        RemoteNamePolicy.nameProblem("report.pdf")
        RemoteNamePolicy.nameProblem("季度 报告-2026.docx")
        RemoteNamePolicy.nameProblem("report .pdf")

        val page = RemoteJson.parseDir(
            """{"rootId":"root","path":"docs","entries":[
                {"name":"旧文件.txt","dir":false,"size":0,"mtime":0},
                {"name":"季度 报告.docx","dir":false,"size":10,"mtime":0}
            ],"nextCursor":""}""",
        )
        assertEquals(2, page.entries.size)
        assertEquals(0L, page.entries[1].mtime)
        assertEquals(10L, page.entries[1].size)
    }

    @Test
    fun rejectsSeparatorsDotSegmentsAndControlCharacters() {
        assertThrows(RemoteProtocolException::class.java) { RemoteNamePolicy.nameProblem("..") }
        assertThrows(RemoteProtocolException::class.java) { RemoteNamePolicy.nameProblem(".. ") }
        assertThrows(RemoteProtocolException::class.java) { RemoteNamePolicy.nameProblem(". ") }
        assertThrows(RemoteProtocolException::class.java) { RemoteNamePolicy.nameProblem("bad\u0000name") }
        assertThrows(RemoteProtocolException::class.java) { RemoteNamePolicy.validateRequestPath("a/ ../b") }
        assertThrows(RemoteProtocolException::class.java) { RemoteNamePolicy.validateRequestPath("a/.. /b") }
        assertThrows(RemoteProtocolException::class.java) { RemoteNamePolicy.nameProblem("a/b") }
        assertThrows(RemoteProtocolException::class.java) { RemoteNamePolicy.nameProblem("a\\b") }
        assertThrows(RemoteProtocolException::class.java) { RemoteNamePolicy.nameProblem("bad\u0001name") }
        assertThrows(RemoteProtocolException::class.java) { RemoteNamePolicy.nameProblem("del\u007F") }
    }

    @Test
    fun rejectsOverlongNamesByUtf8Bytes() {
        val maxBytes = "é".repeat(127) // 254 bytes
        RemoteNamePolicy.nameProblem(maxBytes)
        assertThrows(RemoteProtocolException::class.java) {
            RemoteNamePolicy.nameProblem("é".repeat(128)) // 256 bytes
        }
    }

    @Test
    fun rejectsTooDeepAndTooLongPaths() {
        val deep = (1..RemoteNamePolicy.MAX_DEPTH).joinToString("/") { "d$it" }
        assertThrows(RemoteProtocolException::class.java) {
            RemoteNamePolicy.pathProblem(deep, "leaf")
        }
        val long = "x".repeat(RemoteNamePolicy.MAX_PATH_BYTES)
        assertThrows(RemoteProtocolException::class.java) {
            RemoteNamePolicy.pathProblem(long, "leaf")
        }
    }

    @Test
    fun parseDirRejectsDuplicateNamesNegativeSizeAndOversizedPages() {
        assertThrows(RemoteProtocolException::class.java) {
            RemoteJson.parseDir(
                """{"rootId":"root","path":"","entries":[
                    {"name":"a","dir":false,"size":1},
                    {"name":"a","dir":false,"size":2}
                ]}""",
            )
        }
        assertThrows(RemoteProtocolException::class.java) {
            RemoteJson.parseDir(
                """{"rootId":"root","path":"","entries":[{"name":"a","dir":false,"size":-1}]}""",
            )
        }
        val tooMany = (1..(RemoteNamePolicy.MAX_PAGE_SIZE + 1))
            .joinToString(",") { """{"name":"f$it","dir":false,"size":1}""" }
        assertThrows(RemoteProtocolException::class.java) {
            RemoteJson.parseDir("""{"rootId":"root","path":"","entries":[$tooMany]}""")
        }
    }

    @Test
    fun parseDirRejectsMaliciousPathAndOversizedCursor() {
        assertThrows(RemoteProtocolException::class.java) {
            RemoteJson.parseDir("""{"rootId":"root","path":"../etc","entries":[]}""")
        }
        assertThrows(RemoteProtocolException::class.java) {
            RemoteJson.parseDir("""{"rootId":"root","path":"/abs","entries":[]}""")
        }
        assertThrows(RemoteProtocolException::class.java) {
            RemoteJson.parseDir(
                """{"rootId":"root","path":"","entries":[],"nextCursor":"${"c".repeat(129)}"}""",
            )
        }
    }

    @Test
    fun mergerRejectsDuplicatesAndNonAdvancingCursor() {
        val a = RemoteEntry("a", false, 1, 0, false, "")
        val b = RemoteEntry("b", false, 1, 0, false, "")
        val page = DirPage("root", "", listOf(b), "c2", false, true)
        val merged = RemotePageMerger.merge(listOf(a), page, requestedCursor = "c1")
        assertEquals(listOf("a", "b"), merged.map { it.name })

        assertThrows(RemoteProtocolException::class.java) {
            RemotePageMerger.merge(listOf(a), DirPage("root", "", listOf(a), "c2", false, true), "c1")
        }
        assertThrows(RemoteProtocolException::class.java) {
            RemotePageMerger.merge(listOf(a), DirPage("root", "", emptyList(), "c1", false, true), "c1")
        }
    }
}
