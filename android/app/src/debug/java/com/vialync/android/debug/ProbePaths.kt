package com.vialync.android.debug

import java.io.File

/**
 * ANDROID-P1-02: path rules for debug probes.
 *
 * Probe inputs arrive as intent extras. Even though the activities are not exported, a malformed
 * value must never turn into a path outside the directory the probe owns, so every caller-supplied
 * name is reduced to a single leaf and the resolved file is checked against its canonical parent.
 */
internal object ProbePaths {

    /** Longest accepted leaf name; leaves room for the probe's own prefixes/suffixes. */
    const val MAX_NAME_LENGTH = 120

    /**
     * Returns [raw] as a single, relative path element.
     *
     * Rejects blank names, `.`/`..`, separators (both platforms), NUL/control characters, drive
     * prefixes and anything longer than [MAX_NAME_LENGTH]. Throws [IllegalArgumentException], which
     * probe entry points surface as a failed report instead of touching the filesystem.
     */
    fun requireLeaf(raw: String): String {
        val name = raw.trim()
        require(name.isNotEmpty()) { "file name must not be blank" }
        require(name != "." && name != "..") { "file name must not be a relative reference: $name" }
        require(!name.contains('/') && !name.contains('\\')) {
            "file name must be a single path element: $name"
        }
        require(!name.contains(':') && !name.contains('\u0000')) {
            "file name must not contain drive/control prefixes: $name"
        }
        require(name.none { it.code < 0x20 }) { "file name must not contain control characters" }
        require(!File(name).isAbsolute) { "file name must be relative: $name" }
        require(name.length <= MAX_NAME_LENGTH) { "file name is too long (${name.length} > $MAX_NAME_LENGTH)" }
        return name
    }

    /**
     * Resolves [raw] directly under [dir] and proves the canonical result still has [dir] as its
     * parent, so neither `..`, an absolute path nor a pre-existing symlink can redirect a write.
     */
    fun childOf(dir: File, raw: String): File {
        val parent = dir.canonicalFile
        val child = File(parent, requireLeaf(raw)).canonicalFile
        require(child.parentFile == parent) { "resolved path escapes ${parent.absolutePath}" }
        return child
    }
}
