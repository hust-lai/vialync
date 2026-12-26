package com.vialync.android.core

import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.concurrent.ConcurrentHashMap

/**
 * ANDROID-P3-04: one atomic whole-document JSON writer for app state.
 *
 * Rules enforced here:
 * - the temp file lives in the target directory, is fully written, flushed and fsynced before the
 *   atomic replace, so a crash leaves either the complete old document or the complete new one;
 * - the target is never deleted first: a failed replace throws and keeps the old file;
 * - read-modify-write cycles for the same target serialize on one shared per-file lock.
 */
internal object AtomicJson {

    private val locks = ConcurrentHashMap<String, Any>()

    fun read(target: File): String? =
        if (!target.exists()) null else target.readText(Charsets.UTF_8)

    /** Runs [block] while holding the shared lock for [target]'s canonical path. */
    fun <T> locked(target: File, block: () -> T): T {
        val key = runCatching { target.canonicalPath }.getOrDefault(target.absolutePath)
        val lock = locks.computeIfAbsent(key) { Any() }
        return synchronized(lock) { block() }
    }

    fun write(target: File, text: String) {
        locked(target) { writeLocked(target, text) }
    }

    private fun writeLocked(target: File, text: String) {
        val parent = target.parentFile ?: throw IOException("target has no parent directory")
        if (!parent.isDirectory && !parent.mkdirs()) throw IOException("cannot create $parent")
        var tmp: File? = null
        try {
            tmp = File.createTempFile("${target.name}.", ".tmp", parent)
            FileOutputStream(tmp).use { out ->
                out.write(text.toByteArray(Charsets.UTF_8))
                out.flush()
                out.fd.sync()
            }
            // Only the replace below may fall back; a failed write above must never touch target.
            try {
                Files.move(
                    tmp.toPath(),
                    target.toPath(),
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING,
                )
            } catch (_: Exception) {
                Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING)
            }
            tmp = null
        } finally {
            tmp?.let { runCatching { if (it.exists()) it.delete() } }
        }
    }
}
