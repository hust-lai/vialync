package com.vialync.android.debug

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** ANDROID-P1-02: probe-supplied names must stay inside the probe directory. */
class ProbePathsTest {

    @get:Rule
    val tmp = TemporaryFolder()

    @Test
    fun acceptsPlainLeafNames() {
        assertEquals("report.bin", ProbePaths.requireLeaf("report.bin"))
        assertEquals("预算 2026.pdf", ProbePaths.requireLeaf("预算 2026.pdf"))
        assertEquals("a.b.part", ProbePaths.requireLeaf(" a.b.part "))
    }

    @Test
    fun rejectsTraversalAndSeparators() {
        listOf("..", ".", "../escape.bin", "..\\escape.bin", "dir/file.bin", "dir\\file.bin").forEach {
            assertFailsWithMessage(it) { ProbePaths.requireLeaf(it) }
        }
    }

    @Test
    fun rejectsAbsoluteAndPrefixedPaths() {
        listOf("/data/local/tmp/x", "C:\\temp\\x.bin", "C:x.bin", "\\\\server\\share\\x").forEach {
            assertFailsWithMessage(it) { ProbePaths.requireLeaf(it) }
        }
    }

    @Test
    fun rejectsBlankControlAndOverlongNames() {
        listOf("", "   ", "bad\u0000name", "bad\nname").forEach {
            assertFailsWithMessage(it) { ProbePaths.requireLeaf(it) }
        }
        assertFailsWithMessage("overlong") { ProbePaths.requireLeaf("a".repeat(ProbePaths.MAX_NAME_LENGTH + 1)) }
    }

    @Test
    fun childOfResolvesInsideTheDirectory() {
        val dir = tmp.newFolder("probe")
        val child = ProbePaths.childOf(dir, "leaf.bin")
        assertEquals(dir.canonicalFile, child.parentFile)
        assertTrue(child.absolutePath.startsWith(dir.canonicalPath))
    }

    @Test
    fun childOfRefusesEscapes() {
        val dir = tmp.newFolder("probe")
        listOf("../outside.bin", "/outside.bin", "sub/leaf.bin").forEach {
            assertFailsWithMessage(it) { ProbePaths.childOf(dir, it) }
        }
        assertFalse(tmp.root.toPath().resolve("outside.bin").toFile().exists())
    }

    private fun assertFailsWithMessage(label: String, block: () -> Unit) {
        val error = runCatching(block).exceptionOrNull()
        assertTrue("expected IllegalArgumentException for '$label', got $error", error is IllegalArgumentException)
    }
}
