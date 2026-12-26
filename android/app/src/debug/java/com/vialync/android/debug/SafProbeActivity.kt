package com.vialync.android.debug

import android.app.Activity
import android.content.ContentUris
import android.content.ContentValues
import android.content.Intent
import android.content.pm.PackageManager
import android.database.Cursor
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.MediaStore
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream

/**
 * M0-1 SAF seek matrix probe (debug only).
 *
 * For every reachable content:// source it records whether the detached file descriptor can be
 * seeked (lseek SEEK_SET/SEEK_END) — the precondition for agent-side `.part` resume — plus the
 * reported stat size and a first-read sample. Run with:
 *
 *   adb shell am start -n com.vialync.android/com.vialync.android.debug.SafProbeActivity
 *
 * Results are written to getExternalFilesDir(null)/saf_seek_matrix.json and logged as "SafProbe".
 */
class SafProbeActivity : Activity() {

    private val tag = "SafProbe"
    private val rows = JSONArray()

    @Volatile
    private var headlessContext: android.content.Context? = null

    private val probeContext: android.content.Context
        get() = headlessContext ?: applicationContext

    /**
     * Runs the same matrix without an Activity launch. MIUI can deny background Activity starts even
     * for the instrumentation process; the probe itself only needs a Context and must stay non-exported.
     */
    fun runHeadless(context: android.content.Context): JSONObject {
        headlessContext = context.applicationContext
        probeAll()
        return buildReport()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Thread {
            runCatching { probeAll() }
                .onFailure { recordError("fatal", it) }
            val dir = filesDir
            val out = File(dir, "saf_seek_matrix.json")
            runCatching { out.writeText(buildReport().toString(2)) }
                .onFailure { Log.e(tag, "write report failed", it) }
            Log.i(tag, "report=${out.absolutePath}")
            runOnUiThread { finish() }
        }.start()
    }

    private fun buildReport(): JSONObject = JSONObject()
        .put("device", JSONObject()
            .put("manufacturer", Build.MANUFACTURER)
            .put("model", Build.MODEL)
            .put("sdk", Build.VERSION.SDK_INT)
            .put("release", Build.VERSION.RELEASE))
        .put("unixTime", System.currentTimeMillis() / 1000)
        .put("rows", rows)

    private fun probeAll() {
        if (Build.VERSION.SDK_INT < 29) {
            recordNote("skipped", "android<29: MediaStore.Downloads / IS_PENDING unavailable")
            return
        }
        recordProviders()

        // App-owned local entries guarantee at least one probeable item of each kind without
        // holding READ_MEDIA_* permissions (own inserts are always accessible).
        probeInsertedDownload()
        probeInsertedImage()

        probeCollection(MediaStore.Downloads.EXTERNAL_CONTENT_URI, "mediastore.downloads", 8)
        probeCollection(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, "mediastore.images", 5)
        probeCollection(MediaStore.Video.Media.EXTERNAL_CONTENT_URI, "mediastore.video", 3)
        probeExternalStorageDocuments()
        probeMediaDocuments()

        recordCloudPackages()
    }

    // ---- probing -------------------------------------------------------------------------

    private fun probe(uri: Uri, source: String, label: String? = null) {
        val row = JSONObject()
            .put("source", source)
            .put("uri", uri.toString())
            .put("authority", uri.authority)
            .put("label", label ?: "")

        var pfd: ParcelFileDescriptor? = null
        try {
            pfd = probeContext.contentResolver.openFileDescriptor(uri, "r")
            if (pfd == null) {
                row.put("result", "null_pfd")
                rows.put(row)
                return
            }
            val size = runCatching { pfd.statSize }.getOrDefault(-1L)
            row.put("statSize", size)

            // First read (advances offset, so do it before the seek probes on a second pfd).
            val sample = runCatching {
                FileInputStream(pfd.fileDescriptor).use { fis ->
                    val buf = ByteArray(32)
                    val n = fis.read(buf)
                    row.put("firstReadBytes", n)
                    row.put("firstReadNonZero", n > 0 && buf.take(n).any { it.toInt() != 0 })
                }
            }.onFailure { row.put("readError", it.toString()) }
            sample.getOrNull()

            // Seek probes on a fresh descriptor so the read above does not skew the offsets.
            val seekPfd = probeContext.contentResolver.openFileDescriptor(uri, "r")
            if (seekPfd == null) {
                row.put("seek", "null_pfd")
                row.put("result", "ok_read_only")
                rows.put(row)
                return
            }
            seekPfd.use { p ->
                val fd = p.fileDescriptor
                val seek = JSONObject()
                seek.put("seekSet", lseek(fd, 0, OsConstants.SEEK_SET))
                seek.put("seekMid", lseek(fd, (size.coerceAtLeast(2) / 2), OsConstants.SEEK_SET))
                val end = lseek(fd, 0, OsConstants.SEEK_END)
                seek.put("seekEnd", end)
                seek.put(
                    "seekable",
                    seek.getJSONObject("seekSet").optBoolean("ok") &&
                        seek.getJSONObject("seekEnd").optBoolean("ok"),
                )
                row.put("seek", seek)
                // Leave the fd at offset 0 for safety.
                runCatching { Os.lseek(fd, 0, OsConstants.SEEK_SET) }
            }
            row.put("result", "ok")
        } catch (e: Exception) {
            row.put("result", "error")
            row.put("error", e.toString())
            row.put("securityException", e is SecurityException)
        } finally {
            runCatching { pfd?.close() }
            rows.put(row)
            Log.i(tag, "${row.optString("source")} | ${row.optString("result")} | " +
                "seek=${row.optJSONObject("seek")?.optBoolean("seekable")} | " +
                "size=${row.optLong("statSize")} | ${label ?: ""}")
        }
    }

    /** Returns true when lseek succeeded; records errno (ESPIPE = pipe, ENOSYS/errno) otherwise. */
    private fun lseek(fd: java.io.FileDescriptor, offset: Long, whence: Int): JSONObject {
        val out = JSONObject()
        return try {
            val pos = Os.lseek(fd, offset, whence)
            out.put("ok", true)
            out.put("pos", pos)
            out
        } catch (e: ErrnoException) {
            out.put("ok", false)
            out.put("errno", e.errno)
            out.put("strerror", runCatching { Os.strerror(e.errno) }.getOrDefault("errno=${e.errno}"))
            out.put("isPipe", e.errno == OsConstants.ESPIPE)
            out
        }
    }

    private fun probeCollection(collection: Uri, source: String, limit: Int) {
        val projection = arrayOf(MediaStore.MediaColumns._ID, MediaStore.MediaColumns.DISPLAY_NAME)
        runCatching {
            probeContext.contentResolver.query(collection, projection, null, null, null)?.use { c ->
                var n = 0
                while (c.moveToNext() && n < limit) {
                    val id = c.getLong(0)
                    val name = c.getStringOrNull(1)
                    probe(ContentUris.withAppendedId(collection, id), source, name)
                    n++
                }
                if (n == 0) recordNote(source, "empty_or_no_permission")
            } ?: recordNote(source, "null_cursor")
        }.onFailure { recordError(source, it) }
    }

    private fun probeInsertedDownload() {
        runCatching {
            val values = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, "vialync-probe-1mb.bin")
                put(MediaStore.Downloads.MIME_TYPE, "application/octet-stream")
                put(MediaStore.MediaColumns.IS_PENDING, 1)
            }
            val uri = probeContext.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                ?: return@runCatching recordNote("inserted.download", "insert_null")
            probeContext.contentResolver.openOutputStream(uri)?.use { it.write(ByteArray(1024 * 1024)) }
            values.clear()
            values.put(MediaStore.MediaColumns.IS_PENDING, 0)
            probeContext.contentResolver.update(uri, values, null, null)
            probe(uri, "inserted.download", "vialync-probe-1mb.bin")
        }.onFailure { recordError("inserted.download", it) }
    }

    private fun probeInsertedImage() {
        runCatching {
            val png = tinyPng()
            val values = ContentValues().apply {
                put(MediaStore.Images.Media.DISPLAY_NAME, "vialync-probe.png")
                put(MediaStore.Images.Media.MIME_TYPE, "image/png")
                put(MediaStore.MediaColumns.IS_PENDING, 1)
            }
            val uri = probeContext.contentResolver.insert(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, values)
                ?: return@runCatching recordNote("inserted.image", "insert_null")
            probeContext.contentResolver.openOutputStream(uri)?.use { it.write(png) }
            values.clear()
            values.put(MediaStore.MediaColumns.IS_PENDING, 0)
            probeContext.contentResolver.update(uri, values, null, null)
            probe(uri, "inserted.image", "vialync-probe.png")
        }.onFailure { recordError("inserted.image", it) }
    }

    private fun probeExternalStorageDocuments() {
        val authority = "com.android.externalstorage.documents"
        runCatching {
            val rootsUri = DocumentsContract.buildRootsUri(authority)
            probeContext.contentResolver.query(rootsUri, null, null, null, null)?.use { c ->
                val idIdx = c.findColumn(DocumentsContract.Root.COLUMN_ROOT_ID)
                val titleIdx = c.findColumn(DocumentsContract.Root.COLUMN_TITLE)
                while (c.moveToNext()) {
                    val rootId = if (idIdx >= 0) c.getStringOrNull(idIdx) else null ?: continue
                    val title = if (titleIdx >= 0) c.getStringOrNull(titleIdx) else rootId
                    val children = DocumentsContract.buildChildDocumentsUri(authority, rootId)
                    probeDocChildren(children, "docs.externalstorage", title)
                }
            } ?: recordNote("docs.externalstorage", "null_roots_cursor")
        }.onFailure { recordError("docs.externalstorage", it) }
    }

    private fun probeMediaDocuments() {
        val authority = "com.android.providers.media.documents"
        runCatching {
            val rootsUri = DocumentsContract.buildRootsUri(authority)
            probeContext.contentResolver.query(rootsUri, null, null, null, null)?.use { c ->
                var n = 0
                val idIdx = c.findColumn(DocumentsContract.Root.COLUMN_ROOT_ID)
                while (c.moveToNext() && n < 3) {
                    val rootId = if (idIdx >= 0) c.getStringOrNull(idIdx) else null ?: continue
                    val children = DocumentsContract.buildChildDocumentsUri(authority, rootId)
                    probeDocChildren(children, "docs.media", rootId)
                    n++
                }
                if (n == 0) recordNote("docs.media", "empty_or_no_permission")
            } ?: recordNote("docs.media", "null_roots_cursor")
        }.onFailure { recordError("docs.media", it) }
    }

    private fun probeDocChildren(childrenUri: Uri, source: String, rootTitle: String?) {
        val projection = arrayOf(
            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_MIME_TYPE,
            DocumentsContract.Document.COLUMN_SIZE,
        )
        runCatching {
            probeContext.contentResolver.query(childrenUri, projection, null, null, null)?.use { c ->
                var probed = 0
                while (c.moveToNext() && probed < 2) {
                    val docId = c.getStringOrNull(0) ?: continue
                    val name = c.getStringOrNull(1)
                    val mime = c.getStringOrNull(2)
                    if (mime == DocumentsContract.Document.MIME_TYPE_DIR) continue
                    val docUri = DocumentsContract.buildDocumentUri(childrenUri.authority!!, docId)
                    probe(docUri, source, "${rootTitle ?: ""}/$name")
                    probed++
                }
                if (probed == 0) recordNote(source, "no_files_in_root:${rootTitle ?: ""}")
            } ?: recordNote(source, "null_children_cursor:${rootTitle ?: ""}")
        }.onFailure { recordError(source, it) }
    }

    /** Inventory of providers exposed for ACTION_OPEN_DOCUMENT plus a roots probe per authority. */
    private fun recordProviders() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE)
            .setType("*/*")
        val providers = runCatching {
            probeContext.packageManager.queryIntentContentProviders(intent, 0)
        }.getOrDefault(emptyList())

        val arr = JSONArray()
        for (info in providers) {
            val authority = info.providerInfo?.authority ?: continue
            val item = JSONObject().put("authority", authority)
                .put("package", info.providerInfo.packageName)
                .put("enabled", info.providerInfo.enabled)
            runCatching {
                val rootsUri = DocumentsContract.buildRootsUri(authority)
                probeContext.contentResolver.query(rootsUri, null, null, null, null)?.use { c ->
                    item.put("roots", c.count)
                } ?: item.put("roots", "null_cursor")
            }.onFailure {
                item.put("rootsError", it.toString())
                item.put("permissionRequired", it is SecurityException)
            }
            arr.put(item)
            Log.i(tag, "provider $authority roots=${item.opt("roots")} err=${item.opt("rootsError")}")
        }
        rows.put(JSONObject().put("source", "providers").put("providers", arr))
    }

    private fun recordCloudPackages() {
        val interesting = listOf(
            "cloud", "pan", "drive", "quark", "baidu", "aliyun", "115", "123pan",
            "onedrive", "dropbox", "google.android.apps.docs", "tencent.mm", "tencent.mobileqq",
            "com.eg.android.AlipayGphone",
        )
        val found = JSONArray()
        runCatching {
            probeContext.packageManager.getInstalledPackages(PackageManager.GET_META_DATA).forEach { pkg ->
                val n = pkg.packageName.lowercase()
                if (interesting.any { n.contains(it.lowercase()) }) found.put(pkg.packageName)
            }
        }
        rows.put(JSONObject().put("source", "cloud_packages").put("packages", found))
    }

    // ---- helpers -------------------------------------------------------------------------

    private fun recordNote(source: String, note: String) {
        rows.put(JSONObject().put("source", source).put("note", note))
    }

    private fun recordError(source: String, t: Throwable) {
        rows.put(JSONObject().put("source", source).put("error", t.toString())
            .put("securityException", t is SecurityException))
        Log.w(tag, "$source error: $t")
    }

    private fun Cursor.findColumn(name: String): Int {
        val idx = getColumnIndex(name)
        return idx
    }

    private fun Cursor.getStringOrNull(idx: Int): String? = if (idx >= 0 && !isNull(idx)) getString(idx) else null

    /** 1x1 transparent PNG. */
    private fun tinyPng(): ByteArray = byteArrayOf(
        0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
        0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15.toByte(), 0xC4.toByte(),
        0x89.toByte(), 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41,
        0x54, 0x78, 0x9C.toByte(), 0x63, 0x00, 0x01, 0x00, 0x00,
        0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4.toByte(),
        0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44,
        0xAE.toByte(), 0x42, 0x60, 0x82.toByte(),
    )
}
