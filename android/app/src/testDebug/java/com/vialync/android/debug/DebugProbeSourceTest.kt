package com.vialync.android.debug

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/**
 * ANDROID-P1-02: debug probes must not be reachable from other apps, and must not print
 * credentials or full transfer history into logcat.
 *
 * These are static checks over the debug source set, so they run on every `testDebugUnitTest`
 * instead of depending on a device or on someone remembering to grep.
 */
class DebugProbeSourceTest {

    @Test
    fun everyDebugProbeIsNotExported() {
        val manifest = parse(resolve("src/debug/AndroidManifest.xml", "app/src/debug/AndroidManifest.xml"))
        val activities = manifest.getElementsByTagName("activity")
        assertEquals("expected the five debug probes in the manifest", 5, activities.length)
        for (i in 0 until activities.length) {
            val activity = activities.item(i) as Element
            val name = activity.getAttributeNS(ANDROID_NS, "name")
            assertEquals("$name must not be exported", "false", activity.getAttributeNS(ANDROID_NS, "exported"))
        }
    }

    @Test
    fun debugSourcesDoNotLogSecretsOrHistory() {
        val sources = resolve("src/debug/java", "app/src/debug/java").walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
            .toList()
        assertTrue("no debug sources found", sources.isNotEmpty())

        val forbidden = listOf("history", "refreshaccesskey", "\$report", "token", "apikey", "accesskey")
        val offenders = mutableListOf<String>()
        for (file in sources) {
            file.readLines().forEachIndexed { index, line ->
                if (!line.contains("Log.")) return@forEachIndexed
                val lower = line.lowercase()
                forbidden.firstOrNull { lower.contains(it) }?.let {
                    offenders += "${file.name}:${index + 1} logs '$it': ${line.trim()}"
                }
            }
        }
        assertTrue("sensitive debug logging found:\n${offenders.joinToString("\n")}", offenders.isEmpty())
    }

    private fun parse(file: File): org.w3c.dom.Document =
        DocumentBuilderFactory.newInstance()
            .apply { isNamespaceAware = true }
            .newDocumentBuilder()
            .parse(file)

    private fun resolve(vararg candidates: String): File {
        val start = System.getProperty("user.dir") ?: "."
        var dir: File? = File(start).absoluteFile
        while (dir != null) {
            candidates.forEach { relative ->
                val candidate = File(dir, relative)
                if (candidate.exists()) return candidate
            }
            dir = dir.parentFile
        }
        throw AssertionError("cannot locate ${candidates.joinToString()} from ${System.getProperty("user.dir")}")
    }

    private companion object {
        const val ANDROID_NS = "http://schemas.android.com/apk/res/android"
    }
}
