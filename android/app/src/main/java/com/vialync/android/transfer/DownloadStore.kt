package com.vialync.android.transfer

import android.content.Context
import android.os.Environment
import com.vialync.android.core.AtomicJson
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.FileSystemException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import org.json.JSONObject

internal fun normalizeDownloadAccount(value: String): String = value.trim().lowercase(Locale.ROOT)

/** A predeclared destination was occupied; retry must not silently select a suffixed name. */
internal class DeclaredTargetOccupiedException(message: String, cause: Throwable? = null) : IOException(message, cause)

/**
 * One queued download (one remote file). [sourcePath] is relative to [rootId].
 *
 * Retries keep [transferId], so both the Go history and the local partial file are updated in place.
 */
data class DownloadJob(
    val transferId: String,
    val accountId: String = "",
    val deviceId: String,
    val deviceName: String,
    val rootId: String,
    val rootName: String,
    val sourcePath: String,
    val name: String,
    val size: Long,
    val mtime: Long,
    /** Folder chain under the local `Download` directory ("" = directly in `Download`). */
    val destRel: String = "",
    val state: String = STATE_PENDING,
    val createdAt: Long = 0,
    val updatedAt: Long = 0,
    val finalPath: String = "",
    /** Set only after the final file was atomically committed; survives history/DONE write failures. */
    val committedFinalPath: String = "",
    val finalCommittedAt: Long = 0,
    val targetUri: String = "",
    val retryCount: Int = 0,
    val lastErrorCode: Int = 0,
    val lastError: String? = null,
    val restartOnNextAttempt: Boolean = false,
    /** ANDROID-P1-10: jobs discovered by a folder scan only run once their batch is `ready`. */
    val batchId: String = "",
) {
    /** File name without any path separators (the agent path always uses "/"). */
    val safeName: String get() = DownloadStore.sanitize(name)

    companion object {
        const val STATE_PENDING = "pending"
        const val STATE_RUNNING = "running"
        const val STATE_RETRYABLE = "retryable"
        const val STATE_CANCELLED = "cancelled"
        const val STATE_DONE = "done"
    }
}

/** `committedBytes` is the last offset known to be safely on disk; `resumeOffset` is Go's reply. */
data class DownloadSidecar(
    val version: Int,
    val accountId: String,
    val transferId: String,
    val deviceId: String,
    val rootId: String,
    val sourcePath: String,
    val size: Long,
    val mtime: Long,
    val committedBytes: Long,
    val resumeOffset: Long,
    val targetUri: String,
    val sourceSha256: String,
    val committedFinalPath: String = "",
    val finalCommittedAt: Long = 0,
    /** Set immediately before the atomic commit; an unresolved pending marker forbids a fresh download. */
    val commitPending: Boolean = false,
    /** Exact no-replace destination persisted before link/move; never silently replaced by another name. */
    val pendingFinalPath: String = "",
    /** Stable java.nio fileKey of the original .part, when the filesystem provides one. */
    val pendingPartFileKey: String = "",
    /** Whole-part SHA-256 fallback/evidence captured before commit. */
    val pendingPartSha256: String = "",
)

data class PreparedDownload(
    val part: File,
    val sidecar: File,
    val startOffset: Long,
)

/**
 * `.part` + sidecar storage for downloads. File-based overloads keep recovery and cleanup JVM-testable;
 * Android [Context] is only a directory adapter.
 */
object DownloadStore {

    private const val SIDECAR_SUFFIX = ".json"
    private const val VERSION = 2
    private const val PART_PREFIX = "vialync-dl-"
    private const val MAX_NAME_BYTES = 255
    private val ownedPart = Regex("^vialync-dl-[0-9a-f]{32}-.+\\.part(?:\\.json)?$")
    private val commitLocks = ConcurrentHashMap<String, ReentrantLock>()

    fun dir(context: Context): File =
        context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)
            ?: File(context.filesDir, "Download")

    /** Last path element with separators/control characters removed; never blank, always ≤255 bytes. */
    fun sanitize(name: String): String {
        if (name.any { it.code == 0 }) throw IllegalArgumentException("NUL in download name")
        val base = name.substringAfterLast('/').substringAfterLast('\\')
            .map { if (it.code < 0x20 || it.code == 0x7F) '_' else it }
            .joinToString("")
            .trim()
        if (base == "." || base == ".." || base.any { it.code == 0 }) {
            throw IllegalArgumentException("illegal download leaf")
        }
        return truncateUtf8(base.ifBlank { "download" }, MAX_NAME_BYTES)
    }

    /** ANDROID-P2-11: keep a leaf name within the filesystem's byte limit without splitting a code point. */
    private fun truncateUtf8(value: String, maxBytes: Int): String {
        if (value.toByteArray(Charsets.UTF_8).size <= maxBytes) return value
        var end = value.length
        while (end > 0 && value.substring(0, end).toByteArray(Charsets.UTF_8).size > maxBytes) {
            end--
        }
        return value.substring(0, end).ifBlank { "download" }
    }

    /** Directory that receives the final file, including the validated folder chain. */
    fun destDir(context: Context, job: DownloadJob): File = destDir(dir(context), job)

    fun destDir(baseDir: File, job: DownloadJob): File {
        if (job.destRel.any { it.code == 0 }) throw IOException("download path contains NUL")
        if (job.destRel.startsWith("/") || job.destRel.startsWith("\\") ||
            job.destRel.matches(Regex("^[A-Za-z]:.*"))
        ) {
            throw IOException("absolute download path is not allowed")
        }
        val root = baseDir.canonicalFile
        var target = root
        for (raw in job.destRel.split('/', '\\')) {
            val segment = raw.trim()
            // Empty separators are harmless; unlike the old logic, ".. " and ". " are forbidden.
            if (segment.isBlank()) continue
            if (segment == "." || segment == "..") {
                throw IOException("illegal download directory segment: $raw")
            }
            if (segment == "." || segment == ".." || segment.any { it == '/' || it == '\\' || it.code == 0 }) {
                throw IOException("illegal download directory segment: $raw")
            }
            target = File(target, sanitize(segment))
        }
        val canonical = target.canonicalFile
        val relative = try {
            root.toPath().relativize(canonical.toPath())
        } catch (t: IllegalArgumentException) {
            throw IOException("download destination is on a different root", t)
        }
        if (relative.isAbsolute || relative.any { it.toString() == ".." }) {
            throw IOException("download destination escapes the target root")
        }
        return canonical
    }

    fun partFile(context: Context, job: DownloadJob): File = partFile(dir(context), job)

    fun partFile(baseDir: File, job: DownloadJob): File {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(job.transferId.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
            .take(32)
        return File(baseDir, "$PART_PREFIX$digest-${job.safeName.takeLast(80)}.part")
    }

    fun sidecarFile(context: Context, job: DownloadJob): File = sidecarFile(dir(context), job)

    fun sidecarFile(baseDir: File, job: DownloadJob): File =
        File(partFile(baseDir, job).path + SIDECAR_SUFFIX)

    fun prepare(context: Context, job: DownloadJob, restart: Boolean): PreparedDownload =
        prepare(dir(context), job, restart, allowLegacyAccountMigration = job.accountId.isNotBlank())

    /**
     * Returns the stable `.part` and its verified resume offset. A missing, corrupt, foreign-account or
     * changed-source sidecar is quarantined, never deleted or reused. Legacy v1 sidecars migrate only for
     * an explicitly logged-in account and an exact match of every source field available in v1.
     */
    fun prepare(
        baseDir: File,
        job: DownloadJob,
        restart: Boolean,
        allowLegacyAccountMigration: Boolean = false,
    ): PreparedDownload {
        val part = partFile(baseDir, job)
        val sidecarPath = sidecarFile(baseDir, job)
        val sidecar = read(baseDir, job)
        val matches = sidecar?.matches(job, allowLegacyAccountMigration) == true
        var start = 0L

        if (!restart && matches) {
            val onDisk = if (part.exists()) part.length() else 0L
            start = minOf(sidecar!!.committedBytes, onDisk).coerceAtLeast(0L)
            if (sidecar.version == 1) {
                write(
                    baseDir = baseDir,
                    job = job,
                    committedBytes = sidecar.committedBytes,
                    resumeOffset = sidecar.resumeOffset,
                    sourceSha256 = sidecar.sourceSha256,
                )
            }
            return PreparedDownload(part, sidecarPath, start)
        }

        if (part.exists() || sidecarPath.exists()) {
            if (restart && matches) {
                // An explicit "send again" may discard only a sidecar-proven part owned by this job.
                if (part.exists() && !part.delete()) throw IOException("cannot discard partial download")
                if (sidecarPath.exists() && !sidecarPath.delete()) throw IOException("cannot discard sidecar")
            } else {
                quarantine(part, sidecarPath)
            }
        }
        return PreparedDownload(part, sidecarPath, start)
    }

    fun read(context: Context, job: DownloadJob): DownloadSidecar? = read(dir(context), job)

    fun read(baseDir: File, job: DownloadJob): DownloadSidecar? = readDocument(baseDir, job)

    /** Strict read for recovery: malformed JSON is an error, never "no commit" followed by a fresh download. */
    fun readForRecovery(baseDir: File, job: DownloadJob): DownloadSidecar? {
        val f = sidecarFile(baseDir, job)
        if (!f.exists()) return null
        val sidecar = readDocument(baseDir, job)
            ?: throw IOException("download sidecar is unreadable: ${f.name}")
        if (sidecar.transferId != job.transferId ||
            normalizeDownloadAccount(sidecar.accountId) != normalizeDownloadAccount(job.accountId)
        ) {
            throw IOException("download sidecar ownership mismatch: ${f.name}")
        }
        return sidecar
    }

    private fun readDocument(baseDir: File, job: DownloadJob): DownloadSidecar? {
        val f = sidecarFile(baseDir, job)
        if (!f.exists()) return null
        return runCatching {
            val o = JSONObject(f.readText())
            DownloadSidecar(
                version = o.optInt("version"),
                accountId = normalizeDownloadAccount(o.optString("accountId")),
                transferId = o.optString("transferId"),
                deviceId = o.optString("deviceId"),
                rootId = o.optString("rootId"),
                sourcePath = o.optString("sourcePath"),
                size = o.optLong("size"),
                mtime = o.optLong("mtime"),
                committedBytes = o.optLong("committedBytes"),
                resumeOffset = o.optLong("resumeOffset"),
                targetUri = o.optString("targetUri"),
                sourceSha256 = o.optString("sourceSha256"),
                committedFinalPath = o.optString("committedFinalPath"),
                finalCommittedAt = o.optLong("finalCommittedAt"),
                commitPending = o.optBoolean("commitPending"),
                pendingFinalPath = o.optString("pendingFinalPath"),
                pendingPartFileKey = o.optString("pendingPartFileKey"),
                pendingPartSha256 = o.optString("pendingPartSha256"),
            )
        }.getOrNull()
    }

    fun write(
        context: Context,
        job: DownloadJob,
        committedBytes: Long,
        resumeOffset: Long,
        sourceSha256: String,
    ) = write(dir(context), job, committedBytes, resumeOffset, sourceSha256)

    fun write(
        baseDir: File,
        job: DownloadJob,
        committedBytes: Long,
        resumeOffset: Long,
        sourceSha256: String,
        committedFinalPath: String = job.committedFinalPath,
        finalCommittedAt: Long = job.finalCommittedAt,
        commitPending: Boolean = false,
        pendingFinalPath: String = "",
        pendingPartFileKey: String = "",
        pendingPartSha256: String = "",
    ) {
        val f = sidecarFile(baseDir, job)
        val doc = JSONObject()
            .put("version", VERSION)
            .put("accountId", normalizeDownloadAccount(job.accountId))
            .put("transferId", job.transferId)
            .put("deviceId", job.deviceId)
            .put("rootId", job.rootId)
            .put("sourcePath", job.sourcePath)
            .put("size", job.size)
            .put("mtime", job.mtime)
            .put("committedBytes", committedBytes)
            .put("resumeOffset", resumeOffset)
            .put("targetUri", job.targetUri)
            .put("sourceSha256", sourceSha256)
            .put("committedFinalPath", committedFinalPath)
            .put("finalCommittedAt", finalCommittedAt)
            .put("commitPending", commitPending)
            .put("pendingFinalPath", pendingFinalPath)
            .put("pendingPartFileKey", pendingPartFileKey)
            .put("pendingPartSha256", pendingPartSha256)
        f.parentFile?.let {
            if (!it.exists() && !it.mkdirs()) throw IOException("cannot create download directory")
        }
        AtomicJson.write(f, doc.toString())
    }

    /**
     * Write-ahead intent immediately before the atomic final commit. If the process dies after the
     * final name was claimed but before [markCommitted], recovery fails closed instead of starting
     * another download and allocating a suffixed name.
     */
    fun prepareCommit(baseDir: File, job: DownloadJob, sourceSha256: String? = null): File {
        val existing = readForRecovery(baseDir, job)
        val knownPath = existing?.committedFinalPath.orEmpty().ifBlank { job.committedFinalPath }
        if (knownPath.isNotBlank()) throw IOException("download already has a committed final path")
        val part = partFile(baseDir, job)
        if (!part.isFile) throw IOException("partial download is missing")
        val partKey = fileKey(part)
        // fileKey is not available on every provider. Capture a whole-part hash before link/move so
        // recovery never has to infer ownership from size or the destination filename alone.
        val partSha = if (partKey.isBlank()) sha256(part) else ""
        if (partKey.isBlank() && partSha.isBlank()) throw IOException("cannot establish part ownership")
        val targetDir = destDir(baseDir, job)
        if (!targetDir.isDirectory && !targetDir.mkdirs()) {
            throw IOException("cannot create download directory")
        }
        val canonicalDir = targetDir.canonicalFile
        val lock = commitLocks.computeIfAbsent(canonicalDir.path) { ReentrantLock() }
        val target = lock.withLock {
            if (existing?.pendingFinalPath?.isNotBlank() == true) {
                File(existing.pendingFinalPath)
            } else {
                // Pick a currently free name, but do not claim/create it yet. The subsequent link or
                // createNewFile remains the atomic no-replace authority.
                candidateNames(job.safeName)
                    .map { File(canonicalDir, it) }
                    .firstOrNull { !it.exists() }
                    ?: throw IOException("cannot allocate a unique download name")
            }
        }
        write(
            baseDir = baseDir,
            job = job,
            committedBytes = existing?.committedBytes ?: job.size.coerceAtLeast(0),
            resumeOffset = existing?.resumeOffset ?: job.size.coerceAtLeast(0),
            sourceSha256 = sourceSha256?.takeIf { it.isNotBlank() }
                ?: existing?.sourceSha256.orEmpty(),
            commitPending = true,
            pendingFinalPath = target.absolutePath,
            pendingPartFileKey = existing?.pendingPartFileKey?.takeIf { it.isNotBlank() } ?: partKey,
            pendingPartSha256 = existing?.pendingPartSha256?.takeIf { it.isNotBlank() } ?: partSha,
        )
        return target
    }

    /** Stable file identity where the filesystem exposes one; null/blank means use the SHA fallback. */
    fun fileKey(file: File): String = runCatching {
        Files.readAttributes(file.toPath(), java.nio.file.attribute.BasicFileAttributes::class.java)
            .fileKey()?.toString().orEmpty()
    }.getOrDefault("")

    /** True when final is the same inode/file identity recorded before commit. */
    fun matchesPendingFileKey(final: File, expectedKey: String): Boolean =
        expectedKey.isNotBlank() && fileKey(final) == expectedKey

    /** Clears a write-ahead intent after commitPartAtomic definitively failed and kept the `.part`. */
    fun clearCommitPending(baseDir: File, job: DownloadJob) {
        val existing = readForRecovery(baseDir, job) ?: return
        if (existing.committedFinalPath.isNotBlank()) return
        write(
            baseDir = baseDir,
            job = job,
            committedBytes = existing.committedBytes,
            resumeOffset = existing.resumeOffset,
            sourceSha256 = existing.sourceSha256,
            committedFinalPath = "",
            finalCommittedAt = 0,
            commitPending = false,
            pendingFinalPath = "",
            pendingPartFileKey = "",
            pendingPartSha256 = "",
        )
    }

    /**
     * Records the exact destination before Go history/queue DONE is attempted. This write is the
     * recovery boundary: once it succeeds, no retry may prepare the `.part` or allocate another name.
     */
    fun markCommitted(baseDir: File, job: DownloadJob, finalPath: String, committedAt: Long) {
        val existing = readForRecovery(baseDir, job)
        if (existing?.pendingFinalPath?.isNotBlank() == true &&
            File(existing.pendingFinalPath).canonicalFile != File(finalPath).canonicalFile
        ) {
            throw IOException("refusing to mark a final path different from pendingFinalPath")
        }
        write(
            baseDir = baseDir,
            job = job,
            committedBytes = existing?.committedBytes ?: job.size.coerceAtLeast(0),
            resumeOffset = existing?.resumeOffset ?: job.size.coerceAtLeast(0),
            sourceSha256 = existing?.sourceSha256.orEmpty(),
            committedFinalPath = finalPath,
            finalCommittedAt = committedAt,
            commitPending = false,
            pendingFinalPath = "",
            pendingPartFileKey = "",
            pendingPartSha256 = "",
        )
    }

    fun clear(context: Context, job: DownloadJob): Boolean = clear(dir(context), job)

    /** Deletes only this job's sidecar after validating ownership; false means it must be retried. */
    fun clear(baseDir: File, job: DownloadJob): Boolean {
        val f = sidecarFile(baseDir, job)
        if (!f.exists()) return true
        val owned = runCatching { readForRecovery(baseDir, job) }.getOrNull() ?: return false
        if (owned.transferId != job.transferId) return false
        return try {
            if (f.delete()) true else !f.exists()
        } catch (_: SecurityException) {
            false
        }
    }

    fun deletePart(context: Context, job: DownloadJob) {
        runCatching { partFile(context, job).delete() }
        clear(context, job)
    }

    fun deletePart(baseDir: File, job: DownloadJob) {
        runCatching { partFile(baseDir, job).delete() }
        clear(baseDir, job)
    }

    /**
     * Deletes only expired current-format part/sidecar groups with no job. Unknown names, quarantined
     * files, final downloads, fresh files and every file belonging to a job are left untouched.
     */
    fun cleanupOrphans(
        baseDir: File,
        jobs: Collection<DownloadJob>,
        nowMs: Long = System.currentTimeMillis(),
        maxAgeMs: Long = 7 * 24 * 60 * 60 * 1000L,
    ) {
        val protectedParts = jobs.mapTo(mutableSetOf()) { partFile(baseDir, it).name }
        val groups = baseDir.listFiles().orEmpty()
            .filter { it.isFile && ownedPart.matches(it.name) }
            .groupBy { it.name.removeSuffix(SIDECAR_SUFFIX) }
        val cutoff = nowMs - maxAgeMs
        groups.forEach { (partName, files) ->
            if (partName in protectedParts) return@forEach
            val expired = files.all { it.lastModified() in 1..cutoff }
            if (expired) files.forEach { runCatching { it.delete() } }
        }
    }

    /**
     * Commits [DownloadJob]'s `.part` into its destination directory without ever overwriting an existing file
     * (ANDROID-P1-08). Commits for one canonical directory are serialized, and every attempt re-checks the target
     * name atomically:
     *
     * 1. hard link (atomic no-replace) when the filesystem supports it, then drop the `.part`;
     * 2. otherwise claim the name with `createNewFile` (O_EXCL) and atomically move the part over our own claim.
     *
     * The part is fsynced first. A failed commit leaves the part untouched so a retry can resume/commit again.
     * SAF destinations are a different contract and must not use this.
     */
    fun commitPartAtomic(
        context: Context,
        job: DownloadJob,
        preferLink: Boolean = true,
        declaredTarget: File? = null,
    ): File = commitPartAtomic(dir(context), job, preferLink, declaredTarget)

    fun commitPartAtomic(
        baseDir: File,
        job: DownloadJob,
        preferLink: Boolean = true,
        declaredTarget: File? = null,
    ): File {
        val part = partFile(baseDir, job)
        if (!part.isFile) throw IOException("partial download is missing")
        val targetDir = destDir(baseDir, job)
        if (!targetDir.isDirectory && !targetDir.mkdirs()) {
            throw IOException("cannot create download directory")
        }
        val canonicalDir = targetDir.canonicalFile
        declaredTarget?.let { declared ->
            if (declared.parentFile?.canonicalFile != canonicalDir) {
                throw IOException("declared download target is outside the destination directory")
            }
        }
        val lock = commitLocks.computeIfAbsent(canonicalDir.path) { ReentrantLock() }
        return lock.withLock {
            syncToDisk(part)
            var useLink = preferLink
            val candidates = declaredTarget?.let { sequenceOf(it) }
                ?: candidateNames(job.safeName).map { File(canonicalDir, it) }
            for (target in candidates) {
                if (useLink) {
                    try {
                        Files.createLink(target.toPath(), part.toPath())
                        part.delete()
                        return@withLock target
                    } catch (e: FileAlreadyExistsException) {
                        if (declaredTarget != null) {
                            throw DeclaredTargetOccupiedException("declared download target was occupied: ${target.name}", e)
                        }
                        continue
                    } catch (_: UnsupportedOperationException) {
                        useLink = false
                    } catch (_: FileSystemException) {
                        // Cross-device or a filesystem without hard links: fall through to the claim+move path.
                        useLink = false
                    }
                }
                if (!target.createNewFile()) {
                    if (declaredTarget != null) {
                        throw DeclaredTargetOccupiedException("declared download target was occupied: ${target.name}")
                    }
                    continue
                }
                try {
                    // Replacing our own O_EXCL claim is safe: no third-party file was ever at this path.
                    Files.move(part.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING)
                    if (declaredTarget != null && target.canonicalFile != declaredTarget.canonicalFile) {
                        throw IOException("committed path differs from the declared target")
                    }
                    return@withLock target
                } catch (t: Throwable) {
                    runCatching { target.delete() }
                    throw t
                }
            }
            throw IOException("cannot allocate a unique download name")
        }
    }

    /** `report.pdf`, `report (1).pdf`, … then a timestamp suffix once the numbered range is exhausted. */
    private fun candidateNames(name: String): Sequence<String> = sequence {
        val safe = sanitize(name)
        yield(safe)
        val dot = safe.lastIndexOf('.')
        val stem = if (dot > 0) safe.substring(0, dot) else safe
        val ext = if (dot > 0) safe.substring(dot) else ""
        for (i in 1..999) yield("$stem ($i)$ext")
        val stamp = System.currentTimeMillis()
        for (i in 0..999) {
            yield(if (i == 0) "$stem-$stamp$ext" else "$stem-$stamp-$i$ext")
        }
    }

    private fun syncToDisk(file: File) {
        FileOutputStream(file, true).use { it.fd.sync() }
    }

    /** Whole-file SHA-256 as lowercase hex. */
    fun sha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                digest.update(buf, 0, n)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    private fun DownloadSidecar.matches(job: DownloadJob, allowLegacy: Boolean): Boolean {
        if (transferId != job.transferId || deviceId != job.deviceId || rootId != job.rootId ||
            sourcePath != job.sourcePath || (job.size > 0 && size != job.size)
        ) {
            return false
        }
        return when (version) {
            VERSION -> {
                normalizeDownloadAccount(job.accountId).isNotBlank() &&
                    accountId == normalizeDownloadAccount(job.accountId) &&
                    (job.mtime <= 0 || mtime == job.mtime)
            }
            1 -> allowLegacy && accountId.isBlank() && normalizeDownloadAccount(job.accountId).isNotBlank()
            else -> false
        }
    }

    private fun quarantine(part: File, sidecar: File) {
        val stamp = System.currentTimeMillis()
        listOf(part, sidecar).filter { it.exists() }.forEach { source ->
            var index = 0
            var target: File
            do {
                val suffix = if (index == 0) "" else "-$index"
                target = File(source.parentFile, "${source.name}.quarantine-$stamp$suffix")
                index++
            } while (target.exists())
            if (!source.renameTo(target)) throw IOException("cannot quarantine ${source.name}")
        }
    }
}
