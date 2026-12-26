package com.vialync.android.debug

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.util.Log
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream

/**
 * User-assisted probe for the M0-1 matrix: opens the system document picker, then measures the
 * picked URI's descriptor (statSize / lseek / first read). This is the only way to reach sources
 * that require an ACTION_OPEN_DOCUMENT grant — cloud drives, WeChat-forwarded files, MediaDocuments.
 *
 * Run, pick one file, then read files/saf_seek_picked.json via run-as.
 */
class SafPickProbeActivity : Activity() {

    private val tag = "SafProbe"
    private val reqPick = 1001

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        startActivityForResult(
            Intent(Intent.ACTION_OPEN_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .setType("*/*"),
            reqPick,
        )
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != reqPick) return
        val uri = data?.data
        val row = if (uri == null) {
            JSONObject().put("result", "cancelled").put("resultCode", resultCode)
        } else {
            probe(uri)
        }
        val report = JSONObject()
            .put("device", Build.MANUFACTURER + " " + Build.MODEL + " sdk=" + Build.VERSION.SDK_INT)
            .put("row", row)
        runCatching { File(filesDir, "saf_seek_picked.json").writeText(report.toString(2)) }
        Log.i(tag, "picked probe: $row")
        finish()
    }

    private fun probe(uri: Uri): JSONObject {
        val row = JSONObject()
            .put("uri", uri.toString())
            .put("authority", uri.authority)
            .put("scheme", uri.scheme)
        var pfd: ParcelFileDescriptor? = null
        try {
            pfd = contentResolver.openFileDescriptor(uri, "r")
            if (pfd == null) return row.put("result", "null_pfd")
            row.put("statSize", runCatching { pfd.statSize }.getOrDefault(-1L))
            val read = runCatching {
                FileInputStream(pfd.fileDescriptor).use { fis ->
                    val buf = ByteArray(32)
                    val n = fis.read(buf)
                    row.put("firstReadBytes", n)
                }
            }.onFailure { row.put("readError", it.toString()) }
            read.getOrNull()

            val seekPfd = contentResolver.openFileDescriptor(uri, "r")
            if (seekPfd == null) return row.put("result", "ok_read_only")
            seekPfd.use { p ->
                val fd = p.fileDescriptor
                val seek = JSONObject()
                seek.put("seekSet", lseek(fd, 0, OsConstants.SEEK_SET))
                seek.put("seekEnd", lseek(fd, 0, OsConstants.SEEK_END))
                seek.put(
                    "seekable",
                    seek.getJSONObject("seekSet").optBoolean("ok") &&
                        seek.getJSONObject("seekEnd").optBoolean("ok"),
                )
                row.put("seek", seek)
                runCatching { Os.lseek(fd, 0, OsConstants.SEEK_SET) }
            }
            row.put("result", "ok")
        } catch (e: Exception) {
            row.put("result", "error").put("error", e.toString())
                .put("securityException", e is SecurityException)
        } finally {
            runCatching { pfd?.close() }
        }
        return row
    }

    private fun lseek(fd: java.io.FileDescriptor, offset: Long, whence: Int): JSONObject {
        val out = JSONObject()
        return try {
            out.put("ok", true).put("pos", Os.lseek(fd, offset, whence))
        } catch (e: ErrnoException) {
            out.put("ok", false).put("errno", e.errno)
                .put("isPipe", e.errno == OsConstants.ESPIPE)
                .put("strerror", runCatching { Os.strerror(e.errno) }.getOrDefault("errno=${e.errno}"))
        }
    }
}
