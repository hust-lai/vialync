package com.vialync.android.debug

import android.app.Activity
import android.app.Instrumentation
import android.content.Context
import android.content.Intent
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.vialync.android.transfer.DownloadStore
import org.json.JSONObject
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * ANDROID-P1-02: the debug probes are no longer exported, so every headless action that used to be
 * driven by `adb shell am start --es action ...` now runs from instrumentation (same UID, no
 * exported component). These tests also pin the fail-closed input rules: a name that is not a
 * single leaf must fail before the probe writes anything.
 */
@RunWith(AndroidJUnit4::class)
class DebugProbeInstrumentationTest {

    private val instrumentation: Instrumentation
        get() = InstrumentationRegistry.getInstrumentation()

    private val context: Context
        get() = instrumentation.targetContext

    @Before
    fun clearReports() {
        REPORTS.forEach { context.deleteFile(it) }
    }

    @Before
    fun allowBackgroundActivityStarts() {
        // MIUI (and some OEM ROMs) deny activity launches coming from an instrumentation process unless the
        // app is allowed to "pop up in the background", which surfaces here as a 45s startActivitySync
        // timeout. AOSP has no such appops, where this is a harmless unknown-op no-op. A reinstall resets
        // these values (Gradle does that before every run), so apply them per test.
        for (op in MIUI_BACKGROUND_POPUP_OPS) {
            runCatching {
                instrumentation.uiAutomation
                    .executeShellCommand("cmd appops set ${context.packageName} $op allow")
                    .close()
            }
        }
    }

    @Test
    fun safProbeRunsHeadlessFromInstrumentation() {
        // MIUI can deny background Activity starts even with its appops allowed. The probe only needs
        // a Context, so execute its real matrix headlessly and synchronize on the durable report.
        val reportFile = File(context.filesDir, "saf_seek_matrix.json")
        reportFile.delete()
        Thread {
            runCatching {
                val report = SafProbeActivity().runHeadless(context)
                reportFile.writeText(report.toString(2))
            }.onFailure {
                reportFile.writeText(JSONObject().put("fatal", it.toString()).toString(2))
            }
        }.start()
        // The probe walks every reachable provider, so allow a generous headless budget.
        awaitReport("saf_seek_matrix.json", timeoutMs = 90_000)
    }

    @Test
    fun seedRejectsParentTraversalName() {
        val escaped = File(DownloadStore.dir(context).parentFile, "escape.bin")
        escaped.delete()

        launch(
            DownloadProbeActivity::class.java,
            mapOf(
                "action" to "seed",
                "device" to "1",
                "transferId" to "01234567",
                "name" to "../escape.bin",
                "size" to 1024L,
            ),
        )
        val report = awaitReport("download_probe.json")
        assertTrue(
            "report should carry the rejection reason, got $report",
            report.optString("error").contains("single path element"),
        )
        assertFalse("probe must not write outside its directory: ${escaped.absolutePath}", escaped.exists())
    }

    @Test
    fun seedRejectsAbsoluteName() {
        launch(
            DownloadProbeActivity::class.java,
            mapOf(
                "action" to "seed",
                "device" to "1",
                "transferId" to "01234567",
                "name" to "/data/local/tmp/escape.bin",
                "size" to 1024L,
            ),
        )
        val report = awaitReport("download_probe.json")
        assertTrue(
            "report should carry the rejection reason, got $report",
            report.optString("error").contains("single path element"),
        )
        assertFalse(File("/data/local/tmp/escape.bin").exists())
    }

    @Test
    fun seedRejectsOverLimitPrefixBeforeWriting() {
        val name = "probe-over-limit.part"
        val transferId = "feed1234"
        // Mirrors DownloadStore.partFile: "${transferId.take(8)}-${safeName}.part".
        val part = File(DownloadStore.dir(context), "${transferId.take(8)}-$name.part")
        part.delete()

        launch(
            DownloadProbeActivity::class.java,
            mapOf(
                "action" to "seed",
                "device" to "1",
                "transferId" to transferId,
                "name" to name,
                "size" to 1024L,
                "prefix" to Long.MAX_VALUE,
            ),
        )
        val report = awaitReport("download_probe.json")
        assertTrue(
            "report should carry the limit error, got $report",
            report.optString("error").contains("exceeds"),
        )
        assertFalse("oversized seed must be rejected before writing", part.exists())
    }

    private fun launch(activity: Class<out Activity>, extras: Map<String, Any>, waitForIdle: Boolean = true) {
        val intent = Intent(context, activity).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        extras.forEach { (key, value) ->
            when (value) {
                is String -> intent.putExtra(key, value)
                is Long -> intent.putExtra(key, value)
                is Int -> intent.putExtra(key, value)
                is Boolean -> intent.putExtra(key, value)
                else -> error("unsupported extra type for $key: ${value::class.java}")
            }
        }
        if (waitForIdle) {
            instrumentation.startActivitySync(intent)
        } else {
            // execStartActivity performs the launch under the instrumentation's identity rather than
            // the target app's background-start attribution. Do not wait for idle: MIUI may keep the
            // launcher resumed while the probe itself still runs and writes its durable report.
            val method = android.app.Instrumentation::class.java.getDeclaredMethod(
                "execStartActivity",
                android.content.Context::class.java,
                android.os.IBinder::class.java,
                android.os.IBinder::class.java,
                android.app.Activity::class.java,
                android.content.Intent::class.java,
                Int::class.javaPrimitiveType,
                android.os.Bundle::class.java,
            )
            method.isAccessible = true
            method.invoke(
                instrumentation,
                instrumentation.targetContext,
                null,
                null,
                null,
                intent,
                0,
                null,
            )
        }
    }

    private fun awaitReport(name: String, timeoutMs: Long = 30_000): JSONObject {
        val file = File(context.filesDir, name)
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (file.exists()) {
                val text = runCatching { file.readText() }.getOrNull()
                if (!text.isNullOrBlank()) {
                    return runCatching { JSONObject(text) }.getOrElse { JSONObject() }
                }
            }
            Thread.sleep(100)
        }
        throw AssertionError("report $name not written within ${timeoutMs}ms")
    }

    private companion object {
        val REPORTS = listOf("download_probe.json", "upload_probe.json", "saf_seek_matrix.json")
        // MIUI background-popup appops (10021 = 后台弹出界面); applied best-effort, ignored on AOSP.
        val MIUI_BACKGROUND_POPUP_OPS = listOf(10020, 10021, 10022)
    }
}
