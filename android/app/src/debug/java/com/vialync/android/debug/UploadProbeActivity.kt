package com.vialync.android.debug

import android.app.Activity
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.util.Log
import android.widget.TextView
import com.vialync.android.VialyncApp
import com.vialync.android.share.ShareIntake
import com.vialync.android.share.ShareQueue
import com.vialync.android.share.SharedFile
import com.vialync.android.transfer.TransferController
import goclient.FileProgressListener
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.UUID

/**
 * Debug-only probe for the M1-2 Uploader wrapper (never merged into release).
 *
 * Run with:
 *   adb shell am start -n com.vialync.android/.debug.UploadProbeActivity \
 *     --es device 123456789 --es action upload --es name probe.bin --el size 1048576
 * Extras: device, action (upload|cancel|enqueue|cancel-queue|retry|resend), name, size (long),
 * cancelDelayMs, transferId, restart, deviceName, count.
 * The report is written to filesDir/upload_probe.json and also logged as `UploadProbe`.
 *
 * M1-3 additions exercise the production share pipeline without the share sheet:
 *   enqueue       → snapshot into cacheDir/share-intake + ShareQueue.enqueue + TransferController.kick()
 *   cancel-queue  → TransferController.cancel(transferId)
 *   retry         → TransferController.retry(transferId)      (resume)
 *   resend        → TransferController.sendAgain(transferId)  (restart=true)
 */
class UploadProbeActivity : Activity() {

    private val tag = "UploadProbe"
    private val main = Handler(Looper.getMainLooper())
    private lateinit var status: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        status = TextView(this)
        status.text = "upload probe running…"
        setContentView(status)

        val app = application as VialyncApp

        Thread {
            try {
                // ANDROID-P1-02: extras are validated inside the worker so a malformed value becomes a
                // failed report instead of a main-thread crash.
                val device = intent.getStringExtra("device") ?: "123456789"
                val action = intent.getStringExtra("action") ?: "upload"
                val name = ProbePaths.requireLeaf(intent.getStringExtra("name") ?: "vialync-probe.bin")
                val size = ProbeLimits.fileBytes(intent.getLongExtra("size", 1L shl 20))
                val cancelDelayMs = ProbeLimits.delayMs(intent.getLongExtra("cancelDelayMs", 800L))
                val count = ProbeLimits.fileCount(intent.getIntExtra("count", 1))
                val totalBytes = ProbeLimits.batchTotal(count, size)
                val refreshKey = intent.getBooleanExtra("refreshKey", false)
                val transferId = ProbePaths.requireLeaf(
                    intent.getStringExtra("transferId") ?: UUID.randomUUID().toString(),
                )

                when (action) {
                    "enqueue" -> {
                        enqueueProbe(app, device, name, size, count, totalBytes, cancelDelayMs)
                        return@Thread
                    }

                    "cancel-queue", "retry", "resend" -> {
                        when (action) {
                            "cancel-queue" -> TransferController.cancel(transferId)
                            "retry" -> TransferController.retry(transferId)
                            else -> TransferController.sendAgain(transferId)
                        }
                        Log.i(tag, "$action queued for transfer=$transferId")
                        main.post { finish() }
                        return@Thread
                    }
                }
                if (action == "list") {
                    val report = JSONObject().put("devices", app.go.client.listDevicesJSON())
                    runCatching { File(filesDir, "upload_probe.json").writeText(report.toString()) }
                    Log.i(tag, "devices listed")
                    main.post {
                        status.text = "devices listed"
                        finish()
                    }
                    return@Thread
                }
                // The probe writes a deterministic payload; the agent only cares about name+size+SHA.
                val dir = File(cacheDir, "upload-probe").apply { mkdirs() }
                ProbeLimits.requireSpace(dir, totalBytes)
                val names = (0 until count).map { i -> if (count == 1) name else "$name.$i" }
                val files = names.map { fname ->
                    val file = ProbePaths.childOf(dir, fname)
                    if (!file.exists() || file.length() != size) {
                        file.outputStream().use { out ->
                            val buf = ByteArray(64 * 1024)
                            var left = size
                            while (left > 0) {
                                val n = minOf(left, buf.size.toLong()).toInt()
                                out.write(buf, 0, n)
                                left -= n
                            }
                        }
                    }
                    file
                }

                if (refreshKey) {
                    // ANDROID-P1-02: never log the key itself, only whether the refresh worked.
                    val refreshed = app.go.refreshAccessKey(device)
                    Log.i(tag, "access key refresh ${if (refreshed.isBlank()) "failed" else "ok"}")
                }
                val uploader = app.go.newUploaderForDevice(device, transferId, intent.getBooleanExtra("restart", false))
                files.forEach { file ->
                    // detachFd transfers ownership to Go: do NOT close the descriptor afterwards.
                    val pfd = ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)
                    val fd = pfd.detachFd()
                    uploader.addFile(fd, file.name, file.length(), file.lastModified(), null)
                }

                if (action == "cancel") {
                    Thread {
                        runCatching { Thread.sleep(cancelDelayMs) }
                        runCatching { uploader.cancel() }
                        Log.i(tag, "cancel requested after ${cancelDelayMs}ms")
                    }.start()
                }

                uploader.start(object : FileProgressListener {
                    override fun onProgress(fileIndex: Int, bytesDone: Long, total: Long) {
                        Log.i(tag, "progress idx=$fileIndex done=$bytesDone total=$total route=${uploader.route()}")
                    }

                    override fun onDone() {
                        val report = JSONObject()
                            .put("transferId", transferId)
                            .put("device", device)
                            .put("action", action)
                            .put("name", name)
                            .put("size", size)
                            .put("count", count)
                            .put("route", uploader.route())
                            .put("lastError", uploader.lastError())
                            .put("results", uploader.resultsJSON())
                            .put("history", app.go.listTransfersJSON())
                        runCatching { File(filesDir, "upload_probe.json").writeText(report.toString()) }
                        // ANDROID-P1-02: log the outcome only; the report (with transfer history) stays on disk.
                        Log.i(tag, "done transfer=$transferId route=${uploader.route()} error=${uploader.lastError()}")
                        runCatching { uploader.close() }
                        main.post {
                            status.text = "done: ${uploader.lastError().ifBlank { "ok" }}"
                            finish()
                        }
                    }
                })
                Log.i(tag, "started transfer=$transferId device=$device action=$action size=$size count=$count")
            } catch (t: Throwable) {
                Log.e(tag, "probe failed", t)
                runCatching {
                    File(filesDir, "upload_probe.json").writeText(
                        JSONObject().put("error", t.message ?: t.toString()).toString(),
                    )
                }
                main.post {
                    status.text = "failed: ${t.message}"
                    finish()
                }
            }
        }.start()
    }

    /**
     * Mirrors the share sheet's production path without any UI: snapshot into cacheDir/share-intake,
     * enqueue the durable ShareQueue entry, then let TransferController drain it. `cancelDelayMs > 0`
     * cancels the batch after that delay, leaving the agent's .part in place for a later retry.
     */
    private fun enqueueProbe(
        app: VialyncApp,
        wanted: String,
        name: String,
        size: Long,
        count: Int,
        totalBytes: Long,
        cancelDelayMs: Long,
    ) {
        val devices = JSONArray(app.go.client.listDevicesJSON())
        var deviceId = ""
        var display = wanted
        for (i in 0 until devices.length()) {
            val d = devices.optJSONObject(i) ?: continue
            val id = d.optString("id")
            val title = d.optString("name")
            val matches = wanted.isBlank() || wanted == id || wanted == title ||
                (wanted == "online" && d.optBoolean("online"))
            if (matches && d.optBoolean("online")) {
                deviceId = id
                display = title
                break
            }
        }
        check(deviceId.isNotBlank()) { "no online device matched '$wanted'" }

        val batch = File(cacheDir, "share-intake/${System.currentTimeMillis()}").apply { mkdirs() }
        ProbeLimits.requireSpace(batch, totalBytes)
        val files = (0 until count).map { i ->
            val fname = if (count == 1) name else "$name.$i"
            val f = ProbePaths.childOf(batch, fname)
            if (!f.exists() || f.length() != size) {
                f.outputStream().use { out ->
                    val buf = ByteArray(64 * 1024)
                    var left = size
                    while (left > 0) {
                        val n = minOf(left, buf.size.toLong()).toInt()
                        out.write(buf, 0, n)
                        left -= n
                    }
                }
            }
            SharedFile(
                name = fname,
                size = f.length(),
                mime = "application/octet-stream",
                cachedPath = f.absolutePath,
                seekable = true,
            )
        }

        val account = ShareQueue.normalizeAccount((application as VialyncApp).go.email())
        check(account.isNotBlank()) { "probe requires a logged-in account" }
        ShareQueue.enqueue(this, account, deviceId, display, files)
        val queue = ShareQueue.readForAccount(this, account)
        val queueId = queue.optJSONObject(queue.length() - 1)?.optString("id").orEmpty()
        TransferController.kick()
        Log.i(
            tag,
            "enqueued id=$queueId device=$deviceId($display) files=${files.size} " +
                "bytes=$totalBytes cancelAfter=${cancelDelayMs}ms",
        )
        if (cancelDelayMs > 0 && queueId.isNotBlank()) {
            main.postDelayed({ TransferController.cancel(queueId) }, cancelDelayMs)
        }
        main.post { finish() }
    }
}
