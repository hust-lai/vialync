package com.vialync.android.debug

import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.enableEdgeToEdge
import androidx.activity.compose.setContent
import androidx.compose.runtime.remember
import com.vialync.android.VialyncApp
import com.vialync.android.remote.DownloadItem
import com.vialync.android.remote.GoFileBrowser
import com.vialync.android.remote.GoRemoteDownloader
import com.vialync.android.remote.SortBy
import com.vialync.android.transfer.DownloadController
import com.vialync.android.transfer.DownloadJob
import com.vialync.android.transfer.DownloadOutcome
import com.vialync.android.transfer.DownloadStore
import com.vialync.android.transfer.GoDownloader
import com.vialync.android.ui.files.RemoteBrowserScreen
import com.vialync.android.ui.theme.VialyncTheme
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.UUID

/**
 * Debug-only probe for M2-3 downloads (never merged into release).
 *
 * Without `action` it opens the real browser wired to the production downloader, so the interactive
 * path (per-row button + multi-select) can be exercised by hand. Headless actions drive the same
 * code from adb:
 *
 *   roots    list the agent roots
 *   list     list one directory (names/sizes/dirs)
 *   queue    enqueue the named files through DownloadController (production queue, concurrency 2)
 *   single   run one GoDownloader with an explicit transferId (optionally cancel after a delay)
 *   corrupt  flip one byte inside the already-downloaded prefix of a `.part`
 *   resume   re-run the same transferId, which resumes from the sidecar and re-verifies SHA-256
 *
 * Extras: device (default 123456789), action, root, path, names (comma separated), name, transferId,
 * size (long), mtime (long), cancelDelayMs (long), cancelOnProgress (bool), committed (long),
 * timeoutMs (long).
 * Reports land in filesDir/download_probe.json and are logged as `DownloadProbe`.
 */
class DownloadProbeActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val app = application as VialyncApp
        val deviceId = intent.getStringExtra("device") ?: DEFAULT_DEVICE
        val action = intent.getStringExtra("action") ?: "browse"
        if (action != "browse") {
            Thread {
                runCatching { runAction(app, deviceId, action) }
                    .onFailure { fail(it) }
            }.start()
            return
        }
        setContent {
            VialyncTheme {
                val browser = remember { GoFileBrowser(app.go, deviceId) }
                val downloader = remember { GoRemoteDownloader(deviceId, deviceId) }
                RemoteBrowserScreen(
                    title = "下载探针 · $deviceId",
                    browser = browser,
                    downloader = downloader,
                    onClose = { finish() },
                    onPick = null,
                )
            }
        }
    }

    private fun runAction(app: VialyncApp, deviceId: String, action: String) {
        val path = intent.getStringExtra("path").orEmpty()
        val rootArg = intent.getStringExtra("root")
        val name = intent.getStringExtra("name")
        val names = intent.getStringExtra("names").orEmpty()
            .split(',')
            .map { it.trim() }
            .filter { it.isNotBlank() }
        val timeoutMs = ProbeLimits.runBudgetMs(
            intent.getLongExtra("timeoutMs", ProbeLimits.DEFAULT_RUN_BUDGET_MS),
        )
        val report = JSONObject().put("action", action).put("device", deviceId)

        if (action == "seed") {
            return seed(report, deviceId, path, rootArg.orEmpty(), name)
        }

        // Everything except `corrupt` needs a live listing (root ids, file size/mtime).
        if (action != "corrupt") {
            val browser = GoFileBrowser(app.go, deviceId)
            val roots = runBlocking { browser.roots() }
            val rootId = rootArg ?: roots.firstOrNull()?.id ?: error("agent exposed no roots")
            val rootName = roots.firstOrNull { it.id == rootId }?.name ?: rootId
            val page = runBlocking { browser.page(rootId, path, null, SortBy.NAME, false, 200) }
            runBlocking { browser.close() }
            report.put("root", rootId).put("path", path)
                .put("roots", JSONArray(roots.map { it.id }))

            if (action == "roots") {
                return write(report)
            }
            if (action == "list") {
                return write(
                    report.put(
                        "entries",
                        JSONArray(
                            page.entries.map { e ->
                                JSONObject().put("name", e.name).put("dir", e.dir).put("size", e.size)
                            },
                        ),
                    ),
                )
            }
            if (action == "queue") {
                val files = page.entries.filter { !it.dir && (names.isEmpty() || it.name in names) }
                val items = files.map { e ->
                    DownloadItem(
                        sourcePath = if (path.isBlank()) e.name else "$path/${e.name}",
                        name = e.name,
                        destPath = "",
                        size = e.size,
                        mtime = e.mtime,
                    )
                }
                val queued = DownloadController.enqueue(
                    deviceId = deviceId,
                    deviceName = intent.getStringExtra("deviceName") ?: deviceId,
                    rootId = rootId,
                    rootName = rootName,
                    items = items,
                )
                report.put("queued", queued).put("files", JSONArray(files.map { it.name }))
                awaitIdle(timeoutMs)
                return write(report.put("history", app.go.listTransfersJSON()).put("downloadDir", listing()))
            }

            val entry = name?.let { n -> page.entries.firstOrNull { !it.dir && it.name == n } }
                ?: error("file '$name' not found under $rootId/$path")
            val transferId = ProbePaths.requireLeaf(
                intent.getStringExtra("transferId") ?: UUID.randomUUID().toString(),
            )
            val job = job(deviceId, rootId, path, entry.name, entry.size, entry.mtime, transferId)
            report.put("transferId", transferId).put("name", entry.name).put("size", entry.size)

            val downloader = GoDownloader.forDevice(this, app.go, job)
            val cancelDelayMs = ProbeLimits.delayMs(intent.getLongExtra("cancelDelayMs", 0L))
            if (cancelDelayMs > 0) {
                Thread {
                    runCatching { Thread.sleep(cancelDelayMs) }
                    Log.i(TAG, "cancel requested after ${cancelDelayMs}ms id=$transferId")
                    downloader.cancel()
                }.start()
            }
            // Cancelling from the first progress tick lands mid-transfer (a timed cancel often hits the
            // tunnel dial instead, which Go records as failed rather than cancelled).
            val cancelOnProgress = intent.getBooleanExtra("cancelOnProgress", false)
            var cancelTriggered = false
            val watchdog = startBudgetWatchdog(transferId, timeoutMs) { downloader.cancel() }
            val outcome = runBlocking {
                downloader.run { done, total ->
                    Log.i(TAG, "progress id=$transferId $done/$total")
                    if (cancelOnProgress && !cancelTriggered) {
                        cancelTriggered = true
                        Thread { downloader.cancel() }.start()
                    }
                }
            }
            watchdog.interrupt()
            report.put("outcome", outcomeJson(outcome))
            outcome.finalPath?.let { p ->
                report.put("finalSha256", DownloadStore.sha256(File(p)))
            }
            report.put("downloadDir", listing())
            report.put("history", app.go.listTransfersJSON())
            return write(report)
        }

        // corrupt / resume reconstruct the job from extras so no network call is needed for the flip.
        val transferId = ProbePaths.requireLeaf(
            intent.getStringExtra("transferId") ?: error("transferId is required"),
        )
        val fileName = ProbePaths.requireLeaf(name ?: error("name is required"))
        val size = ProbeLimits.declaredBytes(intent.getLongExtra("size", 0L))
        val mtime = intent.getLongExtra("mtime", 0L)
        val rootId = rootArg.orEmpty()
        val job = job(deviceId, rootId, path, fileName, size, mtime, transferId)
        report.put("transferId", transferId).put("name", fileName)

        if (action == "corrupt") {
            val part = DownloadStore.partFile(this, job)
            check(part.exists()) { "no .part at ${part.absolutePath}" }
            val committed = intent.getLongExtra("committed", part.length()).coerceIn(1L, part.length())
            java.io.RandomAccessFile(part, "rw").use { raf ->
                raf.seek(committed - 1)
                val old = raf.read()
                raf.seek(committed - 1)
                raf.write(old xor 0xFF)
            }
            report.put("corruptedAt", committed - 1).put("partSize", part.length())
            return write(report)
        }

        val downloader = GoDownloader.forDevice(this, app.go, job)
        val cancelOnProgress = intent.getBooleanExtra("cancelOnProgress", false)
        var cancelTriggered = false
        val watchdog = startBudgetWatchdog(transferId, timeoutMs) { downloader.cancel() }
        val outcome = runBlocking {
            downloader.run { done, total ->
                Log.i(TAG, "resume progress id=$transferId $done/$total")
                if (cancelOnProgress && !cancelTriggered) {
                    cancelTriggered = true
                    Thread { downloader.cancel() }.start()
                }
            }
        }
        watchdog.interrupt()
        report.put("outcome", outcomeJson(outcome))
        report.put("downloadDir", listing())
        report.put("history", app.go.listTransfersJSON())
        write(report)
    }

    /**
     * Writes a synthetic `.part` + sidecar so the resume path can be exercised without waiting for a
     * real network cut. `prefix` bytes are copied from an already downloaded file (zeros when the
     * source is missing) and `corrupt` flips the last copied byte, which makes the resumed SHA check
     * fail with error 15.
     */
    private fun seed(
        report: JSONObject,
        deviceId: String,
        path: String,
        rootId: String,
        name: String?,
    ) {
        val transferId = ProbePaths.requireLeaf(
            intent.getStringExtra("transferId") ?: error("transferId is required"),
        )
        val fileName = ProbePaths.requireLeaf(name ?: error("name is required"))
        val size = ProbeLimits.declaredBytes(intent.getLongExtra("size", 0L))
        val prefix = ProbeLimits.prefixBytes(intent.getLongExtra("prefix", 8000L), size)
        val corrupt = intent.getBooleanExtra("corrupt", false)
        val srcName = intent.getStringExtra("prefixFrom")?.let { ProbePaths.requireLeaf(it) } ?: fileName
        val job = job(deviceId, rootId, path, fileName, size, 0, transferId)
        val part = DownloadStore.partFile(this, job)
        part.parentFile?.mkdirs()

        val wanted = prefix.toInt()
        val bytes = ByteArray(wanted)
        val src = ProbePaths.childOf(DownloadStore.dir(this), srcName)
        val read = runCatching { src.inputStream().use { it.read(bytes) } }.getOrDefault(-1)
        if (read <= 0) bytes.fill(0)
        val n = if (read > 0) read else bytes.size
        if (corrupt && n > 0) bytes[n - 1] = (bytes[n - 1].toInt() xor 0xFF).toByte()
        ProbeLimits.requireSpace(part.parentFile ?: DownloadStore.dir(this), n.toLong())
        part.writeBytes(bytes.copyOf(n))
        DownloadStore.write(this, job, n.toLong(), n.toLong(), "")
        write(
            report.put("transferId", transferId).put("name", fileName).put("size", size)
                .put("part", part.absolutePath).put("partSize", part.length())
                .put("corrupt", corrupt).put("source", src.absolutePath),
        )
    }

    private fun job(
        deviceId: String,
        rootId: String,
        path: String,
        name: String,
        size: Long,
        mtime: Long,
        transferId: String,
    ) = DownloadJob(
        transferId = transferId,
        accountId = "debug-probe",
        deviceId = deviceId,
        deviceName = deviceId,
        rootId = rootId,
        rootName = rootId,
        sourcePath = if (path.isBlank()) name else "$path/$name",
        name = name,
        size = size,
        mtime = mtime,
    )

    private fun outcomeJson(o: DownloadOutcome): JSONObject = JSONObject()
        .put("ok", o.ok)
        .put("cancelled", o.cancelled)
        .put("code", o.code)
        .put("error", o.error ?: "")
        .put("finalPath", o.finalPath ?: "")
        .put("bytes", o.bytes)
        .put("route", o.route)

    private fun awaitIdle(timeoutMs: Long) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (DownloadController.isActive && System.currentTimeMillis() < deadline) {
            Thread.sleep(300)
        }
        // Go writes the terminal record before OnDone; give the history refresh a moment to land.
        Thread.sleep(1500)
    }

    private fun listing(): JSONArray = JSONArray().also { arr ->
        DownloadStore.dir(this).listFiles()?.sortedBy { it.name }?.forEach { f ->
            arr.put(JSONObject().put("name", f.name).put("size", f.length()))
        }
    }

    private fun write(report: JSONObject) {
        runCatching { File(filesDir, "download_probe.json").writeText(report.toString(2)) }
        // ANDROID-P1-02: log only the outcome; the report (which carries transfer history) stays on disk.
        Log.i(TAG, "report written action=${report.optString("action")} error=${report.optString("error")}")
        // Headless runs leave no UI behind, so the next instrumentation launch always reaches onCreate again.
        runOnUiThread { finish() }
    }

    /** Cancels an over-budget headless run instead of letting it pin the probe process. */
    private fun startBudgetWatchdog(transferId: String, timeoutMs: Long, cancel: () -> Unit): Thread =
        Thread {
            try {
                Thread.sleep(timeoutMs)
                Log.w(TAG, "run budget ${timeoutMs}ms exhausted id=$transferId")
                cancel()
            } catch (_: InterruptedException) {
                // The transfer finished inside the budget.
            }
        }.apply {
            isDaemon = true
            start()
        }

    private fun fail(t: Throwable) {
        Log.e(TAG, "probe failed", t)
        write(JSONObject().put("error", t.message ?: t.toString()))
    }

    private companion object {
        const val TAG = "DownloadProbe"
        const val DEFAULT_DEVICE = "123456789"
    }
}
