package com.vialync.android.share

import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.os.StatFs
import android.provider.DocumentsContract
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID

/**
 * One file received through ACTION_SEND.
 *
 * [cachedPath] is authoritative: ACTION_SEND grants are transient (see M0-1 report), so the
 * payload is snapshotted into cacheDir before this activity finishes. [seekable] records whether
 * the original descriptor supported lseek — the agent-side `.part` resume precondition.
 */
data class SharedFile(
    val name: String,
    val size: Long,
    val mime: String?,
    val cachedPath: String,
    val seekable: Boolean,
)

data class IntakeResult(
    val files: List<SharedFile>,
    val errors: List<String>,
)

object ShareIntake {

    /** Visible for tests and callers that need to compute a matching budget. */
    val limits = IntakeLimits()

    /** One intake at a time: concurrent snapshots would race on the cache budget and disk reserve. */
    private val intakeLock = Mutex()

    private val watchdogScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /** Streams from ACTION_SEND / SEND_MULTIPLE, falling back to the clip data. */
    @Suppress("DEPRECATION")
    fun extractUris(intent: Intent): List<Uri> {
        val out = mutableListOf<Uri>()
        when (intent.action) {
            Intent.ACTION_SEND ->
                (intent.getParcelableExtra(Intent.EXTRA_STREAM) as? Uri)?.let(out::add)

            Intent.ACTION_SEND_MULTIPLE ->
                intent.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM)?.let(out::addAll)
        }
        intent.clipData?.let { clip ->
            for (i in 0 until clip.itemCount) clip.getItemAt(i).uri?.let(out::add)
        }
        return out.distinct()
    }

    /**
     * Copies every URI into a fresh UUID batch folder under cacheDir. Must run while the share
     * activity still holds the transient read grant; the returned cached files remain readable
     * afterwards. The batch folder is deleted unless at least one snapshot survives.
     */
    suspend fun snapshot(
        context: Context,
        uris: List<Uri>,
        onProgress: (done: Int, total: Int) -> Unit = { _, _ -> },
        shouldAbort: () -> Boolean = { false },
    ): IntakeResult {
        if (uris.isEmpty()) return IntakeResult(emptyList(), emptyList())
        if (!intakeLock.tryLock()) {
            return IntakeResult(emptyList(), listOf("已有分享正在处理，请稍候重试"))
        }
        try {
            return withContext(Dispatchers.IO) {
                snapshotLocked(context, uris, onProgress, shouldAbort)
            }
        } finally {
            intakeLock.unlock()
        }
    }

    private suspend fun snapshotLocked(
        context: Context,
        uris: List<Uri>,
        onProgress: (done: Int, total: Int) -> Unit,
        shouldAbort: () -> Boolean,
    ): IntakeResult {
        val startedAt = System.currentTimeMillis()
        val root = File(context.cacheDir, "share-intake")
        val batch = batchDirectory(root, startedAt, UUID.randomUUID())
        if (!batch.mkdirs() && !batch.isDirectory) {
            return IntakeResult(emptyList(), listOf("无法创建分享快照目录"))
        }

        val files = mutableListOf<SharedFile>()
        val errors = mutableListOf<String>()
        val guard = StreamGuard()
        val deadline = startedAt + limits.maxDurationMs
        val budget = ByteBudget(batchBudget(root, errors))

        // A provider that blocks inside read() ignores job cancellation, so the watchdog closes the
        // descriptors, and this child coroutine does the same when the caller (the share screen) goes
        // away. Its finally is reached because cancellation is dispatched even while the copy blocks.
        val watchdog = watchdogScope.launch {
            delay(limits.maxDurationMs)
            guard.abort(TIMEOUT)
        }
        val cancellation = CoroutineScope(currentCoroutineContext()).launch {
            try {
                awaitCancellation()
            } finally {
                guard.abort(CANCELLED)
            }
        }

        try {
            for ((index, uri) in uris.withIndex()) {
                if (shouldAbort()) break
                if (index >= limits.maxFiles) {
                    errors += "一次最多分享 ${limits.maxFiles} 个文件，其余已忽略"
                    break
                }
                val meta = queryMeta(context, uri)
                val mime = runCatching { context.contentResolver.getType(uri) }.getOrNull()
                // Some senders (gallery "share" exports, chat apps) hand out a temp file whose DISPLAY_NAME is
                // a bare epoch-millisecond string. For photos/videos derive the capture time instead, so the PC
                // side receives a usable name; other types keep whatever the sender provided.
                val derived = if (isGeneratedName(meta.first) && (mime?.startsWith("image/") == true || mime?.startsWith("video/") == true)) {
                    queryCapturedAt(context, uri)?.let { ms -> photoName(ms, meta.first, mime) }
                } else null
                val safe = safeName(derived ?: meta.first, "file-${index + 1}")
                val dest = dedupe(batch, safe)
                try {
                    guard.throwIfAborted()
                    val seekable = probeSeekable(context, uri)
                    // Reported sizes are metadata only: the copy loop enforces the real cap.
                    val fileBudget = ByteBudget(minOf(limits.maxFileBytes, budget.remaining))
                    val written = copyTo(
                        context, uri, dest, guard, deadline, fileBudget, budget,
                        shouldAbort = shouldAbort,
                    )
                    files += SharedFile(
                        name = safe,
                        size = written,
                        mime = mime,
                        cachedPath = dest.absolutePath,
                        seekable = seekable,
                    )
                } catch (e: CancellationException) {
                    runCatching { dest.delete() }
                    throw e
                } catch (e: Exception) {
                    runCatching { dest.delete() }
                    if (!currentCoroutineContext().isActive) throw CancellationException(CANCELLED)
                    errors += "$safe: ${e.message ?: e.javaClass.simpleName}"
                }
                onProgress(index + 1, uris.size)
            }
            guard.throwIfAborted()
            return IntakeResult(files = files, errors = errors)
        } catch (e: CancellationException) {
            // The caller was destroyed before it could take ownership of anything we copied.
            runCatching { batch.deleteRecursively() }
            throw e
        } catch (e: Exception) {
            guard.abortReason?.let { errors += it }
            if (errors.isEmpty()) errors += (e.message ?: e.javaClass.simpleName)
            return IntakeResult(files = files, errors = errors)
        } finally {
            cancellation.cancel()
            watchdog.cancel()
            // Only a batch that still owns live snapshots is kept; anything else is our garbage.
            if (files.isEmpty()) runCatching { batch.deleteRecursively() }
        }
    }

    /**
     * Bytes this batch may still write: the 4 GiB batch cap, what the cache cap leaves free, and the
     * space StatFs reports minus the reserve. Unknown StatFs (or an exhausted cache) fails closed.
     */
    private fun batchBudget(root: File, errors: MutableList<String>): Long {
        val cached = runCatching { cachedBytes(root) }.getOrDefault(Long.MAX_VALUE)
        val cacheRoom = (limits.maxCacheBytes - cached).coerceAtLeast(0L)
        val diskRoom = runCatching {
            StatFs(root.absolutePath).availableBytes - limits.diskReserveBytes
        }.getOrDefault(0L).coerceAtLeast(0L)
        val budget = minOf(limits.maxTotalBytes, cacheRoom, diskRoom)
        if (budget <= 0L) errors += "可用存储空间不足，未复制分享文件"
        return budget
    }

    private fun cachedBytes(root: File): Long {
        if (!root.isDirectory) return 0L
        var sum = 0L
        root.listFiles()?.forEach { dir ->
            dir.listFiles()?.forEach { f ->
                if (f.isFile) {
                    val len = f.length()
                    sum = if (sum > Long.MAX_VALUE - len) Long.MAX_VALUE else sum + len
                }
            }
        }
        return sum
    }

    /** Visible for the picker flow: true when the descriptor supports SEEK_SET and SEEK_END. */
    fun probeSeekable(context: Context, uri: Uri): Boolean {
        val pfd = context.contentResolver.openFileDescriptor(uri, "r") ?: return false
        return pfd.use { p ->
            val fd = p.fileDescriptor
            val set = lseek(fd, 0, OsConstants.SEEK_SET)
            val end = lseek(fd, 0, OsConstants.SEEK_END)
            runCatching { Os.lseek(fd, 0, OsConstants.SEEK_SET) }
            set && end
        }
    }

    private fun lseek(fd: java.io.FileDescriptor, offset: Long, whence: Int): Boolean = try {
        Os.lseek(fd, offset, whence)
        true
    } catch (_: ErrnoException) {
        false
    }

    private fun queryMeta(context: Context, uri: Uri): Pair<String?, Long?> {
        var name: String? = null
        var size: Long? = null
        runCatching {
            context.contentResolver.query(
                uri,
                arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE),
                null, null, null,
            )?.use { c ->
                if (c.moveToFirst()) {
                    val ni = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    val si = c.getColumnIndex(OpenableColumns.SIZE)
                    if (ni >= 0 && !c.isNull(ni)) name = c.getString(ni)
                    if (si >= 0 && !c.isNull(si)) size = c.getLong(si)
                }
            }
        }
        return name to size
    }

    private fun copyTo(
        context: Context,
        uri: Uri,
        dest: File,
        guard: StreamGuard,
        deadlineMs: Long,
        vararg budgets: ByteBudget,
        shouldAbort: () -> Boolean,
    ): Long {
        val input = context.contentResolver.openInputStream(uri)
            ?: openDescriptorStream(context.contentResolver, uri)
        FileOutputStream(dest).use { output ->
            input.use { source ->
                guard.register(source)
                guard.register(output)
                try {
                    val copied = copyWithinBudget(
                        source,
                        output,
                        guard,
                        deadlineMs,
                        *budgets,
                        chunkBytes = limits.chunkBytes,
                        shouldAbort = shouldAbort,
                    )
                    output.fd.sync()
                    return copied
                } finally {
                    guard.unregister(source)
                    guard.unregister(output)
                }
            }
        }
    }

    /** Providers that expose only a descriptor; the stream owns the pfd and closes it. */
    private fun openDescriptorStream(cr: ContentResolver, uri: Uri): InputStream {
        val pfd = cr.openFileDescriptor(uri, "r")
            ?: throw IllegalStateException("provider 未返回可读文件描述符")
        return ParcelFileDescriptor.AutoCloseInputStream(pfd)
    }

    /** A bare epoch-millisecond name (optionally with an extension) carries no meaning for the receiver. */
    private fun isGeneratedName(raw: String?): Boolean {
        if (raw == null) return true
        val base = raw.substringAfterLast('/').substringAfterLast('\\')
        return Regex("^\\d{10,19}(\\.[A-Za-z0-9]{1,8})?$").matches(base)
    }

    /**
     * Best-effort capture time (epoch ms). Tried in order: media `datetaken` (ms), `date_modified` (s),
     * document `last_modified` (ms). Providers reject unknown columns, so each probe is isolated.
     */
    @Suppress("DEPRECATION")
    private fun queryCapturedAt(context: Context, uri: Uri): Long? {
        val candidates = listOf(
            MediaStore.Images.Media.DATE_TAKEN to 1L,
            MediaStore.MediaColumns.DATE_MODIFIED to 1000L,
            DocumentsContract.Document.COLUMN_LAST_MODIFIED to 1L,
        )
        for ((column, scale) in candidates) {
            val value = runCatching {
                context.contentResolver.query(uri, arrayOf(column), null, null, null)?.use { c ->
                    if (c.moveToFirst() && !c.isNull(0)) c.getLong(0) else null
                }
            }.getOrNull()
            if (value != null && value > 0) return value * scale
        }
        return null
    }

    /** `IMG_<yyyyMMdd_HHmmss>.<ext>` from the capture time; extension from mime, then the sender's name. */
    private fun photoName(ms: Long, original: String?, mime: String?): String {
        val ext = when (mime) {
            "image/jpeg" -> "jpg"
            "image/png" -> "png"
            "image/heic", "image/heif" -> "heic"
            "image/webp" -> "webp"
            "video/mp4" -> "mp4"
            else -> original?.substringAfterLast('.', "")?.takeIf { it.isNotEmpty() && it.length <= 8 }
                ?: mime?.substringAfterLast('/')?.takeIf { it.length in 1..8 }
                ?: "bin"
        }
        // Providers that lack `datetaken` fall back to `date_modified`, which is second-granular, so the
        // stamp stays at second precision; same-second duplicates are disambiguated by dedupe on either side.
        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date(ms))
        return "IMG_$stamp.$ext"
    }

    private fun safeName(raw: String?, fallback: String): String {
        var base = (raw ?: fallback).substringAfterLast('/').substringAfterLast('\\')
        base = base.replace(Regex("[\\u0000-\\u001F<>:\"/\\\\|?*]"), "_").trim()
        if (base.isBlank()) base = fallback
        if (base.length > 120) {
            val ext = base.substringAfterLast('.', "")
            base = if (ext.isNotEmpty() && ext.length < 12) {
                base.take(120 - ext.length - 1) + "." + ext
            } else {
                base.take(120)
            }
        }
        return base
    }

    private fun dedupe(dir: File, name: String): File {
        var f = File(dir, name)
        if (!f.exists()) return f
        val stem = name.substringBeforeLast('.', name)
        val ext = name.substringAfterLast('.', "")
        var i = 2
        while (f.exists()) {
            val candidate = if (ext.isEmpty()) "$stem ($i)" else "$stem ($i).$ext"
            f = File(dir, candidate)
            i++
        }
        return f
    }

    /**
     * ANDROID-P2-04: deletes snapshots owned by the caller. A path is only touched when it resolves
     * into a direct batch directory under `cacheDir/share-intake`; a corrupted queue entry that points
     * elsewhere is ignored. A batch directory goes once its last file is gone.
     */
    fun deleteSnapshots(context: Context, files: List<SharedFile>) {
        deleteSnapshotsIn(context.cacheDir, files)
    }

    /** True when [path] is a regular snapshot layout under `cacheDir/share-intake/<batch>/`. */
    fun isManagedSnapshot(context: Context, path: String): Boolean =
        isManagedSnapshotPath(context.cacheDir, path)

    internal fun deleteSnapshotsIn(cacheDir: File, files: List<SharedFile>) {
        val touched = LinkedHashSet<File>()
        files.forEach { f ->
            if (!isManagedSnapshotPath(cacheDir, f.cachedPath)) return@forEach
            val file = runCatching { File(f.cachedPath).canonicalFile }.getOrNull() ?: return@forEach
            val batch = file.parentFile ?: return@forEach
            runCatching { file.delete() }
            touched += batch
        }
        touched.forEach { batch ->
            val empty = runCatching { batch.listFiles()?.isEmpty() == true }.getOrDefault(false)
            if (empty) runCatching { batch.delete() }
        }
    }

    internal fun isManagedSnapshotPath(cacheDir: File, path: String): Boolean {
        if (path.isBlank()) return false
        val root = runCatching { File(cacheDir, "share-intake").canonicalFile }.getOrNull() ?: return false
        val file = runCatching { File(path).canonicalFile }.getOrNull() ?: return false
        val batch = file.parentFile ?: return false
        return batch.parentFile == root && batch != root
    }

    /** ANDROID-P1-06: logout drops every cached share payload, including abandoned batches. */
    fun deleteAllSnapshots(context: Context) {
        runCatching { File(context.cacheDir, "share-intake").deleteRecursively() }
    }

    /** Queue payload used by ShareQueue; kept JSON-friendly and free of the original URI. */
    fun toJson(file: SharedFile): JSONObject = JSONObject()
        .put("name", file.name)
        .put("size", file.size)
        .put("mime", file.mime ?: JSONObject.NULL)
        .put("path", file.cachedPath)
        .put("seekable", file.seekable)

    fun filesJson(files: List<SharedFile>): JSONArray = JSONArray().also { arr ->
        files.forEach { arr.put(toJson(it)) }
    }

    /**
     * ANDROID-P2-04: reclaims snapshot storage at startup.
     *
     * Pass 1 removes unreferenced batches older than [ttlMs] (cancelled copies and batches orphaned
     * by process death). Pass 2 enforces [maxBytes] oldest-first. A batch referenced by the durable
     * queue ([protectedPaths], including a running upload) is never deleted; expired failed entries
     * are removed by [ShareQueue.removeExpired] first so their snapshots become reclaimable.
     */
    fun cleanupExpired(
        context: Context,
        protectedPaths: Set<String> = emptySet(),
        ttlMs: Long = 7L * 24 * 3600 * 1000,
        maxBytes: Long = limits.maxCacheBytes,
        nowMs: Long = System.currentTimeMillis(),
    ): CacheSweep = sweepCache(
        root = File(context.cacheDir, "share-intake"),
        protectedPaths = protectedPaths,
        ttlMs = ttlMs,
        maxBytes = maxBytes,
        nowMs = nowMs,
    )

    internal fun sweepCache(
        root: File,
        protectedPaths: Set<String>,
        ttlMs: Long,
        maxBytes: Long,
        nowMs: Long,
    ): CacheSweep {
        if (!root.isDirectory) return CacheSweep(0, 0L, overCapacity = false)
        val rootCanon = runCatching { root.canonicalFile }.getOrNull() ?: return CacheSweep(0, 0L, false)
        val protectedDirs = protectedPaths.mapNotNull { p ->
            runCatching { File(p).canonicalFile.parentFile?.canonicalPath }.getOrNull()
        }.toSet()

        class Batch(val dir: File, val modifiedAt: Long, var bytes: Long)

        val batches = root.listFiles().orEmpty().mapNotNull { dir ->
            if (!dir.isDirectory) return@mapNotNull null
            val canon = runCatching { dir.canonicalFile }.getOrNull() ?: return@mapNotNull null
            if (canon.parentFile != rootCanon) return@mapNotNull null
            Batch(dir, dir.lastModified(), directoryBytes(dir))
        }
        var deleted = 0
        var remaining = batches.sumOf { it.bytes }

        for (batch in batches) {
            if (batch.bytes == 0L || batch.dir.canonicalPath in protectedDirs) continue
            if (batch.modifiedAt >= nowMs - ttlMs) continue
            if (runCatching { batch.dir.deleteRecursively() }.getOrDefault(false)) {
                deleted++
                remaining -= batch.bytes
                batch.bytes = 0L
            }
        }

        if (remaining > maxBytes) {
            for (batch in batches.sortedBy { it.modifiedAt }) {
                if (remaining <= maxBytes) break
                if (batch.bytes == 0L || batch.dir.canonicalPath in protectedDirs) continue
                if (runCatching { batch.dir.deleteRecursively() }.getOrDefault(false)) {
                    deleted++
                    remaining -= batch.bytes
                    batch.bytes = 0L
                }
            }
        }
        return CacheSweep(deleted, remaining, overCapacity = remaining > maxBytes)
    }

    private fun directoryBytes(dir: File): Long {
        var sum = 0L
        dir.walkTopDown().forEach { f ->
            if (!f.isFile) return@forEach
            val len = f.length()
            sum = if (sum > Long.MAX_VALUE - len) Long.MAX_VALUE else sum + len
        }
        return sum
    }
}

/** Outcome of [ShareIntake.cleanupExpired]; `overCapacity` means only referenced batches remained. */
data class CacheSweep(
    val deletedDirs: Int,
    val remainingBytes: Long,
    val overCapacity: Boolean,
)
