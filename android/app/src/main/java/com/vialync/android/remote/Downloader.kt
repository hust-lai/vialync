package com.vialync.android.remote

import com.vialync.android.transfer.DownloadController

/**
 * One remote file to download. [sourcePath] is relative to the root ("" = the root itself), [name]
 * is the leaf name shown in the UI, and [destPath] is the folder chain under the local `Download`
 * directory ("" = directly in `Download`, e.g. "photos/2026" for a folder download).
 */
data class DownloadItem(
    val sourcePath: String,
    val name: String,
    val destPath: String,
    val size: Long,
    val mtime: Long,
)

/** Enqueues downloads from the remote browser into the M2-3 queue. */
interface RemoteDownloader {
    /**
     * Queues [items] directly (a selection without folders). Returns the number of jobs queued.
     */
    fun enqueue(root: RemoteRoot, items: List<DownloadItem>): Int

    /**
     * ANDROID-P1-10: starts a durable folder batch. Discovered files are persisted immediately but
     * never drained until [finishFolderBatch] marks the scan complete. Null when no account is logged in.
     */
    fun beginFolderBatch(): String?

    /** Persists one file found by the folder scan inside [batchId]. */
    fun enqueueInBatch(batchId: String, root: RemoteRoot, item: DownloadItem): Boolean

    /**
     * Ends a scan: `error != null` drops the whole batch (no partial subset); otherwise its jobs are
     * queued. Returns the number of queued jobs.
     */
    fun finishFolderBatch(batchId: String, error: String?): Int
}

/** Production implementation: one Go `Downloader` per file, two at a time. */
class GoRemoteDownloader(
    private val deviceId: String,
    private val deviceName: String,
) : RemoteDownloader {

    override fun enqueue(root: RemoteRoot, items: List<DownloadItem>): Int =
        DownloadController.enqueue(
            deviceId = deviceId,
            deviceName = deviceName,
            rootId = root.id,
            rootName = root.name,
            items = items,
        )

    override fun beginFolderBatch(): String? {
        val batchId = java.util.UUID.randomUUID().toString()
        return batchId.takeIf { DownloadController.beginFolderBatch(it) }
    }

    override fun enqueueInBatch(batchId: String, root: RemoteRoot, item: DownloadItem): Boolean =
        DownloadController.enqueueDiscovered(
            batchId = batchId,
            deviceId = deviceId,
            deviceName = deviceName,
            rootId = root.id,
            rootName = root.name,
            item = item,
        )

    override fun finishFolderBatch(batchId: String, error: String?): Int =
        DownloadController.finishFolderBatch(batchId, error)
}
