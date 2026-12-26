package com.vialync.android.share

import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.file.Files
import java.util.UUID
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * ANDROID-P2-04: queue eviction, cache sweeping and path containment are pure-JVM testable.
 *
 * Every "snapshot" here is a real file under a temporary `cache/share-intake/<batch>` so the
 * canonical containment checks run exactly as they do on device.
 */
class ShareQueueCleanupTest {

    private lateinit var tmp: File
    private lateinit var vialync: File
    private lateinit var cache: File
    private lateinit var root: File

    @Before
    fun setUp() {
        tmp = Files.createTempDirectory("vialync-share").toFile()
        vialync = File(tmp, ".vialync").apply { mkdirs() }
        cache = File(tmp, "cache").apply { mkdirs() }
        root = File(cache, "share-intake").apply { mkdirs() }
    }

    @After
    fun tearDown() {
        tmp.setWritable(true)
        tmp.deleteRecursively()
    }

    @Test
    fun evictingTheOldestEntryDeletesItsSnapshotsOnlyAfterTheWrite() {
        val oldest = snapshot("oldest.bin")
        val oldestBatch = File(oldest.cachedPath).parentFile!!
        val oldestId = ShareQueue.enqueueIn(vialync, cache, ACCOUNT, "dev", "Device", listOf(oldest))
        val second = snapshot("second.bin")
        ShareQueue.enqueueIn(vialync, cache, ACCOUNT, "dev", "Device", listOf(second))
        repeat(18) { i ->
            ShareQueue.enqueueIn(vialync, cache, ACCOUNT, "dev", "Device", listOf(snapshot("f$i.bin")))
        }
        assertEquals(20, ShareQueue.readIn(queueFile()).length())

        val newest = snapshot("newest.bin")
        ShareQueue.enqueueIn(vialync, cache, ACCOUNT, "dev", "Device", listOf(newest))

        val kept = ShareQueue.readIn(queueFile())
        assertEquals(20, kept.length())
        val ids = (0 until kept.length()).map { kept.optJSONObject(it).optString("id") }
        assertFalse(ids.contains(oldestId))
        assertFalse(File(oldest.cachedPath).exists())
        assertFalse(oldestBatch.exists())
        assertTrue(File(second.cachedPath).exists())
        assertTrue(File(newest.cachedPath).exists())
    }

    @Test
    fun aFailedQueueWriteKeepsEverySnapshotAndTheOldEntries() {
        val files = (0 until 20).map { snapshot("f$it.bin") }
        files.forEach { ShareQueue.enqueueIn(vialync, cache, ACCOUNT, "dev", "Device", listOf(it)) }
        val pending = snapshot("pending.bin")

        // Hold the queue file open and make the directory non-writable: the atomic replace fails on
        // Windows (open handle) and the temp file cannot be created on POSIX (read-only directory).
        RandomAccessFile(queueFile(), "rw").use {
            vialync.setWritable(false)
            try {
                assertThrows(IOException::class.java) {
                    ShareQueue.enqueueIn(vialync, cache, ACCOUNT, "dev", "Device", listOf(pending))
                }
            } finally {
                vialync.setWritable(true)
            }
        }

        assertEquals(20, ShareQueue.readIn(queueFile()).length())
        assertTrue(files.all { File(it.cachedPath).exists() })
        assertTrue(File(pending.cachedPath).exists())
    }

    @Test
    fun deletingSnapshotsNeverTouchesPathsOutsideTheIntakeRoot() {
        val outside = File(tmp, "outside-secret.txt").apply { writeText("keep") }
        val sibling = File(File(cache, "share-intake-evil").apply { mkdirs() }, "secret.txt")
            .apply { writeText("keep") }

        queueFile().writeText(
            JSONObject().put(
                "items",
                JSONArray().put(
                    JSONObject()
                        .put("id", "corrupt")
                        .put("state", ShareQueue.STATE_PENDING)
                        .put("createdAt", 1L)
                        .put(
                            "files",
                            JSONArray().put(
                                JSONObject()
                                    .put("name", outside.name)
                                    .put("size", outside.length())
                                    .put("path", outside.absolutePath)
                                    .put("seekable", false),
                            ),
                        ),
                ),
            ).toString(),
        )

        val files = ShareQueue.clearAllIn(vialync, ACCOUNT)
        assertEquals(0, files.size)
        ShareIntake.deleteSnapshotsIn(cache, files)

        assertTrue(outside.exists())
        assertTrue(sibling.exists())
        assertFalse(ShareIntake.isManagedSnapshotPath(cache, outside.absolutePath))
        assertFalse(ShareIntake.isManagedSnapshotPath(cache, sibling.absolutePath))
        assertTrue(ShareIntake.isManagedSnapshotPath(cache, snapshotPathInsideRoot()))
    }

    @Test
    fun dropMissingSnapshotsDropsEntriesThatPointOutsideTheRoot() {
        val outside = File(tmp, "outside-existing.txt").apply { writeText("keep") }
        queueFile().writeText(
            JSONObject().put(
                "items",
                JSONArray().put(
                    JSONObject()
                        .put("id", "corrupt")
                        .put("state", ShareQueue.STATE_PENDING)
                        .put("files", JSONArray().put(ShareIntake.toJson(
                            SharedFile("outside.txt", outside.length(), null, outside.absolutePath, false),
                        ))),
                ),
            ).toString(),
        )

        assertEquals(0, ShareQueue.dropMissingSnapshotsIn(vialync, cache, ACCOUNT))
        // The legacy row has no provable owner and must remain untouched.
        assertEquals(1, ShareQueue.readIn(queueFile()).length())
        assertTrue(outside.exists())
    }

    @Test
    fun sweepDeletesExpiredOrphanBatchesAndKeepsReferencedOnes() {
        val orphan = snapshot("orphan.bin")
        val referenced = snapshot("referenced.bin")
        val fresh = snapshot("fresh.bin")
        val now = System.currentTimeMillis()
        val old = now - 10_000
        File(orphan.cachedPath).parentFile!!.setLastModified(old)
        File(referenced.cachedPath).parentFile!!.setLastModified(old)
        File(fresh.cachedPath).parentFile!!.setLastModified(now)

        val sweep = ShareIntake.sweepCache(
            root = root,
            protectedPaths = setOf(referenced.cachedPath),
            ttlMs = 1_000,
            maxBytes = Long.MAX_VALUE,
            nowMs = now,
        )

        assertEquals(1, sweep.deletedDirs)
        assertFalse(File(orphan.cachedPath).parentFile!!.exists())
        assertTrue(File(referenced.cachedPath).exists())
        assertTrue(File(fresh.cachedPath).exists())
        assertFalse(sweep.overCapacity)
    }

    @Test
    fun sweepEnforcesTheCacheCapOldestFirstAndNeverDropsReferencedBatches() {
        val now = System.currentTimeMillis()
        val oldest = snapshot("a.bin", payloadBytes = 100)
        val middle = snapshot("b.bin", payloadBytes = 100)
        val referenced = snapshot("c.bin", payloadBytes = 100)
        File(oldest.cachedPath).parentFile!!.setLastModified(now - 3_000)
        File(middle.cachedPath).parentFile!!.setLastModified(now - 2_000)
        File(referenced.cachedPath).parentFile!!.setLastModified(now - 1_000)

        val sweep = ShareIntake.sweepCache(
            root = root,
            protectedPaths = setOf(referenced.cachedPath),
            ttlMs = Long.MAX_VALUE,
            maxBytes = 250,
            nowMs = now,
        )

        assertEquals(1, sweep.deletedDirs)
        assertEquals(200L, sweep.remainingBytes)
        assertFalse(sweep.overCapacity)
        assertFalse(File(oldest.cachedPath).parentFile!!.exists())
        assertTrue(File(middle.cachedPath).exists())
        assertTrue(File(referenced.cachedPath).exists())
    }

    @Test
    fun sweepReportsCapacityThatReferencedBatchesPreventFromFreeing() {
        val now = System.currentTimeMillis()
        val referenced = snapshot("only.bin", payloadBytes = 400)
        File(referenced.cachedPath).parentFile!!.setLastModified(now - 1_000)

        val sweep = ShareIntake.sweepCache(
            root = root,
            protectedPaths = setOf(referenced.cachedPath),
            ttlMs = Long.MAX_VALUE,
            maxBytes = 100,
            nowMs = now,
        )

        assertEquals(0, sweep.deletedDirs)
        assertEquals(400L, sweep.remainingBytes)
        assertTrue(sweep.overCapacity)
        assertTrue(File(referenced.cachedPath).exists())
    }

    @Test
    fun accountFilteringHidesLegacyAndOtherAccountsAndNeverMutatesThem() {
        val mine = snapshot("mine.bin")
        val other = snapshot("other.bin")
        val legacy = snapshot("legacy.bin")
        queueFile().writeText(
            JSONObject().put("items", JSONArray().apply {
                put(entry("mine", listOf(mine), ShareQueue.STATE_FAILED, 2L).put("accountId", ACCOUNT))
                put(entry("other", listOf(other), ShareQueue.STATE_PENDING, 3L).put("accountId", "b@example.com"))
                put(entry("legacy", listOf(legacy), ShareQueue.STATE_PENDING, 4L).apply { remove("accountId") })
            }).toString(),
        )

        assertEquals(setOf("mine"), ShareQueue.readIn(queueFile()).idsForAccount(ACCOUNT))
        assertEquals(
            setOf(mine.cachedPath),
            ShareQueue.snapshotPathsIn(vialync, ACCOUNT),
        )
        assertTrue(ShareQueue.existsIn(vialync, ACCOUNT, "mine"))
        assertFalse(ShareQueue.existsIn(vialync, ACCOUNT, "other"))
        assertFalse(ShareQueue.existsIn(vialync, ACCOUNT, "legacy"))

        assertEquals(3, ShareQueue.removeIn(vialync, ACCOUNT, "other"))
        assertEquals(3, ShareQueue.removeIn(vialync, ACCOUNT, "legacy"))
        ShareQueue.setStateIn(vialync, ACCOUNT, "other", ShareQueue.STATE_DONE)
        ShareQueue.replaceFilesIn(vialync, ACCOUNT, "legacy", emptyList())
        val after = ShareQueue.readIn(queueFile())
        assertEquals(3, after.length())
        assertEquals(ShareQueue.STATE_PENDING, after.item("other").optString("state"))
        assertTrue(after.item("legacy").optJSONArray("files")!!.length() == 1)

        val removed = ShareQueue.clearAllIn(vialync, ACCOUNT)
        assertEquals(listOf(mine.cachedPath), removed.map { it.cachedPath })
        val remaining = ShareQueue.readIn(queueFile())
        assertEquals(setOf("other", "legacy"), remaining.idsForAccount(""))
        assertTrue(File(other.cachedPath).exists())
        assertTrue(File(legacy.cachedPath).exists())
    }

    @Test
    fun corruptSnapshotIndexThrowsAndCallerSkipsDestructiveSweep() {
        val referenced = snapshot("only-copy.bin")
        queueFile().writeText("{broken")

        assertThrows(IOException::class.java) {
            ShareQueue.snapshotPathsIn(vialync, ACCOUNT)
        }
        // Mirrors TransferController: no exception -> no cleanupExpired invocation with empty protection.
        val protected = runCatching { ShareQueue.snapshotPathsIn(vialync, ACCOUNT) }.getOrNull()
        if (protected != null) {
            ShareIntake.sweepCache(root, protected, ttlMs = -1L, maxBytes = Long.MAX_VALUE, nowMs = 1L)
        }
        assertTrue(File(referenced.cachedPath).exists())
        assertEquals("{broken", queueFile().readText())
    }

    @Test
    fun wrongTypedOrIncompleteSnapshotIndexFailsClosed() {
        val valid = snapshot("valid.bin")
        queueFile().writeText("""{"items":{}}""")
        assertThrows(IOException::class.java) { ShareQueue.snapshotPathsIn(vialync, ACCOUNT) }

        queueFile().writeText(
            JSONObject().put("items", JSONArray().put(
                entry("broken", listOf(valid), ShareQueue.STATE_FAILED, 1L).put("files", JSONArray()),
            )).toString(),
        )
        // An empty files array is a valid zero-file record; a missing path inside a file is not.
        queueFile().writeText(
            JSONObject().put("items", JSONArray().put(
                entry("empty", emptyList(), ShareQueue.STATE_DONE, 1L),
            )).toString(),
        )
        assertEquals(emptySet<String>(), ShareQueue.snapshotPathsIn(vialync, ACCOUNT))

        queueFile().writeText(
            JSONObject().put("items", JSONArray().put(
                entry("broken", listOf(valid), ShareQueue.STATE_FAILED, 1L).put(
                    "files", JSONArray().put(JSONObject().put("name", "no-path")),
                ),
            )).toString(),
        )
        assertThrows(IOException::class.java) { ShareQueue.snapshotPathsIn(vialync, ACCOUNT) }
        assertTrue(File(valid.cachedPath).exists())
    }

    @Test
    fun expiredFailedEntriesLoseTheirSnapshotsButPendingAndRecentEntriesStay() {
        val now = System.currentTimeMillis()
        val oldFailed = snapshot("old-failed.bin")
        val oldPending = snapshot("old-pending.bin")
        val recentFailed = snapshot("recent-failed.bin")
        queueFile().writeText(
            JSONObject().put(
                "items",
                JSONArray().apply {
                    put(entry("old-failed", listOf(oldFailed), ShareQueue.STATE_FAILED, now - 10_000))
                    put(entry("old-pending", listOf(oldPending), ShareQueue.STATE_PENDING, now - 10_000))
                    put(entry("recent-failed", listOf(recentFailed), ShareQueue.STATE_FAILED, now - 100))
                },
            ).toString(),
        )

        val removed = ShareQueue.removeExpiredIn(vialync, ACCOUNT, ttlMs = 1_000, nowMs = now)
        ShareIntake.deleteSnapshotsIn(cache, removed)

        assertEquals(listOf("old-failed.bin"), removed.map { it.name })
        assertFalse(File(oldFailed.cachedPath).exists())
        assertTrue(File(oldPending.cachedPath).exists())
        assertTrue(File(recentFailed.cachedPath).exists())
        assertEquals(2, ShareQueue.readIn(queueFile()).length())
    }

    /** R-P3-03: a corrupt queue is never replaced by an empty one, by either a mutation or maintenance. */
    @Test
    fun aCorruptQueueIsPreservedInsteadOfOverwritten() {
        queueFile().writeText("{not json")
        val pending = snapshot("pending.bin")

        assertThrows(IOException::class.java) {
            ShareQueue.enqueueIn(vialync, cache, ACCOUNT, "dev", "Device", listOf(pending))
        }
        assertEquals("{not json", queueFile().readText())
        assertTrue(File(pending.cachedPath).exists())

        assertEquals(0, ShareQueue.dropMissingSnapshotsIn(vialync, cache, ACCOUNT))
        assertEquals(0, ShareQueue.removeExpiredIn(vialync, ACCOUNT, ttlMs = 1_000, nowMs = System.currentTimeMillis()).size)
        assertEquals("{not json", queueFile().readText())
    }

    private fun entry(id: String, files: List<SharedFile>, state: String, createdAt: Long): JSONObject =
        JSONObject()
            .put("id", id)
            .put("accountId", ACCOUNT)
            .put("deviceId", "dev")
            .put("deviceName", "Device")
            .put("state", state)
            .put("createdAt", createdAt)
            .put("files", ShareIntake.filesJson(files))

    private fun JSONArray.idsForAccount(account: String): Set<String> {
        val normalized = account.trim().lowercase()
        return (0 until length()).mapNotNull { i ->
            val item = optJSONObject(i) ?: return@mapNotNull null
            val owner = item.optString("accountId").trim().lowercase()
            if (normalized.isEmpty() || owner == normalized) item.optString("id") else null
        }.toSet()
    }

    private fun JSONArray.item(id: String): JSONObject =
        (0 until length()).firstNotNullOf { i ->
            optJSONObject(i)?.takeIf { it.optString("id") == id }
        }

    private fun queueFile(): File = File(vialync, "share_queue.json")

    private fun snapshot(name: String, payloadBytes: Int = 8): SharedFile {
        val batch = File(root, "batch-${UUID.randomUUID()}").apply { mkdirs() }
        val file = File(batch, name).apply { writeBytes(ByteArray(payloadBytes)) }
        return SharedFile(name, file.length(), null, file.absolutePath, true)
    }

    private fun snapshotPathInsideRoot(): String = snapshot("inside.bin").cachedPath

    private companion object {
        const val ACCOUNT = "a@example.com"
    }
}
