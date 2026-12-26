package com.vialync.android.debug

import android.os.Bundle
import android.util.Log
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import com.vialync.android.core.GoClient
import com.vialync.android.remote.DirPage
import com.vialync.android.remote.FileBrowser
import com.vialync.android.remote.GoFileBrowser
import com.vialync.android.remote.RemoteEntry
import com.vialync.android.remote.RemoteRoot
import com.vialync.android.remote.SortBy
import com.vialync.android.remote.TargetRef
import com.vialync.android.ui.files.RemoteBrowserScreen
import com.vialync.android.ui.theme.VialyncTheme
import kotlinx.coroutines.delay

/**
 * Debug-only probe for the M2 remote directory picker.
 *
 * Without extras it is driven by [DemoBrowser] (a fixed in-memory tree shaped exactly like the
 * draft's JSON contract §6), so the screen can be exercised offline. Passing `--es device <id>`
 * swaps in the real [GoFileBrowser] over the merged gomobile AAR.
 *
 * Extras: `--es device <deviceCode>` real agent, `--es root <rootId>` and `--es path <relative
 * path>` pre-select a folder (restore case).
 */
class RemoteBrowserProbeActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val deviceId = intent.getStringExtra("device")
        val browser: FileBrowser = if (deviceId.isNullOrBlank()) {
            DemoBrowser()
        } else {
            Log.i(TAG, "using GoFileBrowser for device=$deviceId")
            GoFileBrowser(GoClient(applicationContext), deviceId)
        }
        val initial = intent.getStringExtra("root")?.let {
            TargetRef(rootId = it, rootName = it, path = intent.getStringExtra("path").orEmpty())
        }
        setContent {
            VialyncTheme {
                RemoteBrowserScreen(
                    title = "选择目标文件夹",
                    browser = browser,
                    initial = initial,
                    onClose = { finish() },
                    onPick = { target ->
                        Log.i(TAG, "picked root=${target.rootId} path=${target.path} label=${target.label}")
                        Toast.makeText(this, "已选择 ${target.label}", Toast.LENGTH_SHORT).show()
                        finish()
                    },
                )
            }
        }
    }

    private companion object {
        const val TAG = "RemoteBrowserProbe"
    }
}

/**
 * In-memory tree that mirrors the agent payload: roots carry `writable`, directories carry
 * `writable` + a `note` when visible but not writable, and one listing is paged to exercise
 * "加载更多".
 */
private class DemoBrowser : FileBrowser {

    private val roots = listOf(
        RemoteRoot(id = "home", name = "主目录", kind = "home", writable = true),
        RemoteRoot(id = "d", name = "D 盘", kind = "drive", writable = false),
    )

    private val tree = mapOf(
        "home/" to listOf(
            dir("Downloads", writable = true),
            dir("Documents", writable = true),
            dir("Desktop", writable = true),
            dir("projects", writable = true),
            dir("Pictures", writable = false, note = "不在允许写入范围"),
            dir(".ssh", writable = false, note = "电脑端禁止写入"),
            file("report-2026Q3.pdf", size = 4_812_000, mtime = 1_790_000_000),
        ),
        "home/Downloads" to listOf(
            dir("2026", writable = true),
            dir("installers", writable = true),
            file("invoice-0921.pdf", size = 812_000, mtime = 1_789_900_000),
            file("screenshot.png", size = 2_300_000, mtime = 1_789_800_000),
        ),
        "home/Downloads/2026" to listOf(
            file("budget.xlsx", size = 210_000, mtime = 1_789_000_000),
            file("contract.docx", size = 96_000, mtime = 1_788_900_000),
        ),
        "home/Documents" to pagedDocuments(),
        "home/projects" to listOf(
            dir("vialync-agent", writable = true),
            dir("vialync-android", writable = true),
            dir("archive", writable = false),
        ),
        "home/Pictures" to listOf(
            file("IMG_20261001_101500.jpg", size = 3_900_000, mtime = 1_788_000_000),
        ),
        "home/.ssh" to listOf(
            file("id_ed25519", size = 411, mtime = 1_700_000_000),
        ),
        "d/" to listOf(
            dir("games", writable = false),
            dir("backup", writable = false),
        ),
    )

    override suspend fun open(): String {
        delay(250)
        return "direct"
    }

    override suspend fun roots(): List<RemoteRoot> = roots

    override suspend fun page(
        rootId: String,
        path: String,
        cursor: String?,
        sort: SortBy,
        desc: Boolean,
        limit: Int,
    ): DirPage {
        delay(300)
        val key = "$rootId/$path"
        // The home root mirrors the Windows drive case: a few system entries are hidden by the agent.
        val hidden = if (key == "home/") 3 else 0
        val all = tree[key] ?: return DirPage(
            rootId, path, emptyList(), null, false, writableOf(rootId, path), hidden,
        )
        val start = cursor?.toIntOrNull() ?: 0
        val slice = all.drop(start).take(limit)
        val next = (start + slice.size).takeIf { it < all.size }?.toString()
        return DirPage(
            rootId = rootId,
            path = path,
            entries = slice,
            nextCursor = next,
            truncated = next != null,
            writable = writableOf(rootId, path),
            hidden = hidden,
        )
    }

    override suspend fun close() = Unit

    /** Mirrors the agent: writability is computed per directory (write_roots + deny_paths). */
    private fun writableOf(rootId: String, path: String): Boolean =
        pathWritable["$rootId/$path"] ?: roots.firstOrNull { it.id == rootId }?.writable == true

    private val pathWritable = mapOf(
        "home/" to true,
        "home/Downloads" to true,
        "home/Downloads/2026" to true,
        "home/Downloads/installers" to true,
        "home/Documents" to true,
        "home/Documents/报销" to true,
        "home/Desktop" to true,
        "home/projects" to true,
        "home/projects/vialync-agent" to true,
        "home/projects/vialync-android" to true,
        "home/projects/archive" to false,
        "home/Pictures" to false,
        "home/.ssh" to false,
        "d/" to false,
        "d/games" to false,
        "d/backup" to false,
    )

    /** 240 fake documents so the picker shows the "加载更多" path. */
    private fun pagedDocuments(): List<RemoteEntry> {
        val docs = buildList {
            add(dir("报销", writable = true))
            for (i in 1..239) {
                add(file("doc-%03d.pdf".format(i), size = 100_000L + i, mtime = 1_700_000_000L + i))
            }
        }
        return docs
    }

    private fun dir(name: String, writable: Boolean, note: String = "") =
        RemoteEntry(name = name, dir = true, size = 0, mtime = 0, writable = writable, note = note)

    private fun file(name: String, size: Long, mtime: Long) =
        RemoteEntry(name = name, dir = false, size = size, mtime = mtime, writable = false, note = "")
}
