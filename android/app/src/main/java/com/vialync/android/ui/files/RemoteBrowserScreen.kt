package com.vialync.android.ui.files

import android.widget.Toast
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.vialync.android.R
import com.vialync.android.remote.BrowserException
import com.vialync.android.remote.DirPage
import com.vialync.android.remote.DownloadItem
import com.vialync.android.remote.FileBrowser
import com.vialync.android.remote.RemoteDownloader
import com.vialync.android.remote.RemoteEntry
import com.vialync.android.remote.RemotePageMerger
import com.vialync.android.remote.RemoteProtocolException
import com.vialync.android.remote.RemoteRoot
import com.vialync.android.remote.SortBy
import com.vialync.android.remote.TargetRef
import com.vialync.android.transfer.FolderDownloadExpander
import com.vialync.android.transfer.fileErrorText
import com.vialync.android.transfer.humanSize
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private const val PAGE_SIZE = 200

private fun joinPath(base: String, name: String): String =
    if (base.isBlank()) name else "$base/$name"

/**
 * Remote directory browser (M2-2/M2-4/M2-3), laid out like a Termius SFTP pane:
 *
 *   - one breadcrumb header (`设备 › 根 › 子目录`) with search and sort actions;
 *   - tall icon rows (name + size/date), tap a file to select it for batch download, the trailing
 *     button queues that single file;
 *   - a bottom action bar for the pending selection (or for the upload target picker).
 *
 * Read-only browsing is always allowed. [onPick] is only offered for directories the agent reports
 * as writable. [downloader], when present, enables selection and download.
 *
 * @param initial restored target (last used folder for this device); silently ignored when its root
 *   is no longer advertised.
 */
@Composable
fun RemoteBrowserScreen(
    title: String,
    browser: FileBrowser,
    initial: TargetRef? = null,
    downloader: RemoteDownloader? = null,
    onClose: () -> Unit,
    onPick: ((TargetRef) -> Unit)? = null,
) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    val state = remember(browser, initial) { BrowserState(browser, initial) }
    var query by remember { mutableStateOf("") }
    var searchOpen by remember { mutableStateOf(false) }
    var scanning by remember { mutableStateOf(false) }

    LaunchedEffect(state) { state.start() }
    LaunchedEffect(state.path) { query = "" }
    DisposableEffect(state) {
        onDispose { state.release() }
    }

    fun submit(entries: List<RemoteEntry>) {
        val root = state.root ?: return
        val target = downloader ?: return
        if (entries.isEmpty() || scanning) return
        val basePath = state.path
        scope.launch {
            scanning = true
            var batchId: String? = null
            try {
                if (entries.any { it.dir }) {
                    // ANDROID-P1-10: stream every discovered file into a durable batch; nothing is
                    // downloaded until the scan finishes, and an incomplete scan drops the whole batch.
                    val scanBatchId = target.beginFolderBatch()
                        ?: throw IllegalStateException(context.getString(R.string.browse_retry))
                    batchId = scanBatchId
                    val result = withContext(Dispatchers.IO) {
                        FolderDownloadExpander().expand(
                            rootId = root.id,
                            basePath = basePath,
                            selected = entries,
                            loadPage = { path, cursor ->
                                browser.page(root.id, path, cursor, SortBy.NAME, false, PAGE_SIZE)
                            },
                            persist = { item -> target.enqueueInBatch(scanBatchId, root, item) },
                        )
                    }
                    when (result) {
                        is FolderDownloadExpander.Result.Completed -> {
                            val queued = target.finishFolderBatch(scanBatchId, null)
                            if (queued > 0) {
                                Toast.makeText(
                                    context,
                                    context.getString(R.string.browse_queued, queued),
                                    Toast.LENGTH_SHORT,
                                ).show()
                                state.clearSelection()
                            } else {
                                Toast.makeText(context, R.string.browse_no_files, Toast.LENGTH_SHORT).show()
                            }
                        }
                        is FolderDownloadExpander.Result.Incomplete -> {
                            target.finishFolderBatch(scanBatchId, result.reason)
                            Toast.makeText(
                                context,
                                context.getString(R.string.browse_folder_incomplete, result.reason),
                                Toast.LENGTH_LONG,
                            ).show()
                        }
                    }
                } else {
                    val items = entries.map { e ->
                        DownloadItem(
                            sourcePath = joinPath(basePath, e.name),
                            name = e.name,
                            destPath = "",
                            size = e.size,
                            mtime = e.mtime,
                        )
                    }
                    if (target.enqueue(root, items) > 0) {
                        Toast.makeText(
                            context,
                            context.getString(R.string.browse_queued, items.size),
                            Toast.LENGTH_SHORT,
                        ).show()
                        state.clearSelection()
                    }
                }
            } catch (e: CancellationException) {
                batchId?.let { id ->
                    withContext(NonCancellable) { target.finishFolderBatch(id, "已取消") }
                }
                throw e
            } catch (t: Throwable) {
                batchId?.let { id ->
                    runCatching { target.finishFolderBatch(id, t.message ?: "扫描失败") }
                }
                Toast.makeText(context, t.message ?: context.getString(R.string.browse_retry), Toast.LENGTH_SHORT)
                    .show()
            } finally {
                scanning = false
            }
        }
    }

    val visible = remember(state.entries, query) {
        if (query.isBlank()) {
            state.entries
        } else {
            state.entries.filter { it.name.contains(query, ignoreCase = true) }
        }
    }
    val listState = rememberLazyListState()
    LaunchedEffect(state.path) {
        if (state.entries.isNotEmpty()) listState.scrollToItem(0)
    }

    Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(modifier = Modifier.fillMaxSize()) {
            Column(modifier = Modifier.windowInsetsPadding(WindowInsets.statusBars)) {
                PathBar(
                    title = title,
                    root = state.root,
                    path = state.path,
                    canGoUp = state.canGoUp,
                    searchOpen = searchOpen,
                    sort = state.sort,
                    sortDesc = state.sortDesc,
                    onBack = {
                        if (state.canGoUp) scope.launch { state.up() } else onClose()
                    },
                    onToggleSearch = {
                        searchOpen = !searchOpen
                        if (!searchOpen) query = ""
                    },
                    onSort = { scope.launch { state.setSort(it) } },
                    onToggleDesc = { scope.launch { state.setSort(state.sort) } },
                    onJump = { depth -> scope.launch { state.jumpTo(depth) } },
                )
                if (searchOpen) {
                    SearchField(query = query, onQuery = { query = it })
                }
                if (state.roots.size > 1) {
                    RootStrip(
                        roots = state.roots,
                        selectedId = state.root?.id,
                        onSelect = { scope.launch { state.openRoot(it) } },
                    )
                }
                if (state.hidden > 0) {
                    Text(
                        text = stringResource(R.string.browse_hidden, state.hidden),
                        modifier = Modifier.padding(start = 20.dp, end = 20.dp, top = 2.dp, bottom = 6.dp),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            Surface(
                modifier = Modifier.weight(1f).fillMaxWidth(),
                color = MaterialTheme.colorScheme.surface,
                shape = RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp),
            ) {
                when {
                    state.loading -> LoadingState()
                    state.error != null -> ErrorState(
                        message = state.error.orEmpty(),
                        onRetry = { scope.launch { state.reload() } },
                    )

                    visible.isEmpty() -> EmptyState(searching = query.isNotBlank())

                    else -> LazyColumn(
                        state = listState,
                        modifier = Modifier.windowInsetsPadding(WindowInsets.navigationBars),
                        contentPadding = PaddingValues(top = 4.dp, bottom = 10.dp),
                    ) {
                        if (state.canGoUp && query.isBlank()) {
                            item(key = "..") {
                                ParentRow(onOpen = { scope.launch { state.up() } })
                            }
                        }
                        items(
                            visible,
                            // ANDROID-P2-11: include root and path so identical leaf names in different
                            // folders can never collide as Compose keys.
                            key = { "${state.root?.id.orEmpty()}|${state.path}|${it.name}" },
                        ) { e ->
                            EntryRow(
                                entry = e,
                                selected = e.name in state.selected,
                                selectable = downloader != null && !e.dir,
                                downloadable = downloader != null,
                                onOpen = { if (e.dir) scope.launch { state.enter(e) } },
                                onDownload = { submit(listOf(e)) },
                                onToggle = { state.toggleSelection(e) },
                            )
                        }
                        if (state.hasMore) {
                            item {
                                TextButton(
                                    onClick = { scope.launch { state.loadMore() } },
                                    enabled = !state.loadingMore,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(
                                        if (state.loadingMore) {
                                            stringResource(R.string.browse_loading)
                                        } else {
                                            stringResource(R.string.browse_load_more)
                                        },
                                        style = MaterialTheme.typography.bodyMedium,
                                    )
                                }
                            }
                        }
                    }
                }
            }

            if (downloader != null && (state.selectedCount > 0 || scanning)) {
                SelectionBar(
                    count = state.selectedCount,
                    busy = scanning,
                    onClear = { state.clearSelection() },
                    onDownload = { submit(state.selectedEntries) },
                )
            } else if (onPick != null) {
                PickBar(
                    target = state.currentTarget(),
                    canPick = state.canPick,
                    loading = state.loading,
                    onPick = { state.currentTarget()?.let(onPick) },
                )
            }
        }
    }
}

/** `设备 › 根 › 子目录` with back, search and sort. Ancestors are tappable, the tail is the current folder. */
@Composable
private fun PathBar(
    title: String,
    root: RemoteRoot?,
    path: String,
    canGoUp: Boolean,
    searchOpen: Boolean,
    sort: SortBy,
    sortDesc: Boolean,
    onBack: () -> Unit,
    onToggleSearch: () -> Unit,
    onSort: (SortBy) -> Unit,
    onToggleDesc: () -> Unit,
    onJump: (Int) -> Unit,
) {
    val segments = remember(path) { if (path.isBlank()) emptyList() else path.split('/') }
    val crumbScroll = rememberScrollState()
    LaunchedEffect(title, root?.id, path) {
        withFrameNanos { }
        crumbScroll.animateScrollTo(crumbScroll.maxValue)
    }

    Row(
        modifier = Modifier.fillMaxWidth().height(56.dp).padding(horizontal = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        IconButton(onClick = onBack, modifier = Modifier.size(44.dp)) {
            Icon(
                Icons.AutoMirrored.Filled.ArrowBack,
                contentDescription = stringResource(
                    if (canGoUp) R.string.action_back else R.string.browse_close,
                ),
                modifier = Modifier.size(20.dp),
            )
        }
        Row(
            modifier = Modifier.weight(1f).horizontalScroll(crumbScroll).padding(horizontal = 2.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (path.isBlank()) {
                Crumb(title, muted = true)
                CrumbSeparator()
            }
            root?.let { r ->
                Crumb(
                    label = r.name,
                    onClick = if (path.isNotBlank()) ({ onJump(0) }) else null,
                )
            }
            segments.forEachIndexed { index, segment ->
                CrumbSeparator()
                Crumb(
                    label = segment,
                    onClick = if (index < segments.lastIndex) ({ onJump(index + 1) }) else null,
                )
            }
        }
        IconButton(onClick = onToggleSearch, modifier = Modifier.size(44.dp)) {
            Icon(
                if (searchOpen) Icons.Filled.Close else Icons.Filled.Search,
                contentDescription = stringResource(R.string.browse_search_hint),
                tint = if (searchOpen) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(20.dp),
            )
        }
        SortMenu(sort = sort, sortDesc = sortDesc, onSort = onSort, onToggleDesc = onToggleDesc)
    }
}

@Composable
private fun Crumb(label: String, muted: Boolean = false, onClick: (() -> Unit)? = null) {
    val base = Modifier.padding(horizontal = 3.dp, vertical = 2.dp)
    Text(
        text = label,
        modifier = if (onClick != null) {
            base.clip(RoundedCornerShape(6.dp)).clickable(onClick = onClick).padding(horizontal = 5.dp, vertical = 2.dp)
        } else {
            base
        },
        style = MaterialTheme.typography.titleMedium,
        color = if (muted) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.onSurface,
        maxLines = 1,
        overflow = TextOverflow.Clip,
    )
}

@Composable
private fun CrumbSeparator() {
    Text(
        text = "›",
        modifier = Modifier.padding(horizontal = 1.dp),
        style = MaterialTheme.typography.titleMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.55f),
    )
}

@Composable
private fun SortMenu(
    sort: SortBy,
    sortDesc: Boolean,
    onSort: (SortBy) -> Unit,
    onToggleDesc: () -> Unit,
) {
    var open by remember { mutableStateOf(false) }
    Box {
        IconButton(onClick = { open = true }, modifier = Modifier.size(44.dp)) {
            Icon(
                Icons.Filled.MoreVert,
                contentDescription = stringResource(R.string.browse_sort),
                modifier = Modifier.size(20.dp),
            )
        }
        DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            SortItem(R.string.browse_sort_name, sort == SortBy.NAME) {
                open = false
                onSort(SortBy.NAME)
            }
            SortItem(R.string.browse_sort_mtime, sort == SortBy.MTIME) {
                open = false
                onSort(SortBy.MTIME)
            }
            SortItem(R.string.browse_sort_size, sort == SortBy.SIZE) {
                open = false
                onSort(SortBy.SIZE)
            }
            HorizontalDivider()
            DropdownMenuItem(
                text = { Text(stringResource(R.string.browse_sort_desc)) },
                leadingIcon = {
                    if (sortDesc && sort != SortBy.NAME) {
                        Icon(Icons.Filled.Check, contentDescription = null, modifier = Modifier.size(18.dp))
                    } else {
                        Spacer(Modifier.size(18.dp))
                    }
                },
                enabled = sort != SortBy.NAME,
                onClick = {
                    open = false
                    onToggleDesc()
                },
            )
        }
    }
}

@Composable
private fun SortItem(labelRes: Int, selected: Boolean, onClick: () -> Unit) {
    DropdownMenuItem(
        text = { Text(stringResource(labelRes)) },
        leadingIcon = {
            if (selected) {
                Icon(
                    Icons.Filled.Check,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                    tint = MaterialTheme.colorScheme.primary,
                )
            } else {
                Spacer(Modifier.size(18.dp))
            }
        },
        onClick = onClick,
    )
}

@Composable
private fun SearchField(query: String, onQuery: (String) -> Unit) {
    val focus = remember { FocusRequester() }
    LaunchedEffect(Unit) { focus.requestFocus() }
    OutlinedTextField(
        value = query,
        onValueChange = onQuery,
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 2.dp)
            .focusRequester(focus),
        singleLine = true,
        shape = RoundedCornerShape(14.dp),
        placeholder = { Text(stringResource(R.string.browse_search_hint)) },
        leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null, modifier = Modifier.size(18.dp)) },
        trailingIcon = {
            if (query.isNotEmpty()) {
                IconButton(onClick = { onQuery("") }) {
                    Icon(
                        Icons.Filled.Close,
                        contentDescription = stringResource(R.string.browse_close),
                        modifier = Modifier.size(16.dp),
                    )
                }
            }
        },
        colors = OutlinedTextFieldDefaults.colors(
            focusedContainerColor = MaterialTheme.colorScheme.surface,
            unfocusedContainerColor = MaterialTheme.colorScheme.surface,
            focusedBorderColor = MaterialTheme.colorScheme.primary,
            unfocusedBorderColor = MaterialTheme.colorScheme.outlineVariant,
        ),
    )
}

@Composable
private fun RootStrip(roots: List<RemoteRoot>, selectedId: String?, onSelect: (RemoteRoot) -> Unit) {
    val writable = stringResource(R.string.browse_writable)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 4.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        roots.forEach { r ->
            val active = r.id == selectedId
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(50))
                    .background(
                        if (active) {
                            MaterialTheme.colorScheme.primary.copy(alpha = 0.12f)
                        } else {
                            MaterialTheme.colorScheme.surfaceContainerHigh.copy(alpha = 0.7f)
                        },
                    )
                    .clickable { onSelect(r) }
                    .padding(horizontal = 11.dp, vertical = 5.dp),
            ) {
                Text(
                    text = r.name + if (r.writable) " · $writable" else "",
                    style = MaterialTheme.typography.labelMedium,
                    color = if (active) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                )
            }
        }
    }
}

/** One tall Termius-style row: muted glyph, name + meta, right-aligned date, download affordance. */
@Composable
private fun EntryRow(
    entry: RemoteEntry,
    selected: Boolean,
    selectable: Boolean,
    downloadable: Boolean,
    onOpen: () -> Unit,
    onDownload: () -> Unit,
    onToggle: () -> Unit,
) {
    val iconTint = if (entry.dir) {
        MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.8f)
    } else {
        MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.55f)
    }
    Column(Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(66.dp)
                .background(
                    if (selected) {
                        MaterialTheme.colorScheme.primary.copy(alpha = 0.08f)
                    } else {
                        Color.Transparent
                    },
                )
                .clickable(enabled = entry.dir || selectable) {
                    if (entry.dir) onOpen() else onToggle()
                }
                .padding(horizontal = 18.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(modifier = Modifier.size(28.dp), contentAlignment = Alignment.Center) {
                Canvas(Modifier.fillMaxSize()) {
                    if (entry.dir) folderGlyph(iconTint) else fileGlyph(iconTint)
                }
                if (selected) {
                    Box(
                        modifier = Modifier
                            .align(Alignment.BottomEnd)
                            .offset(x = 3.dp, y = 3.dp)
                            .size(14.dp)
                            .clip(CircleShape)
                            .background(MaterialTheme.colorScheme.primary)
                            .border(2.dp, MaterialTheme.colorScheme.surface, CircleShape),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            Icons.Filled.Check,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onPrimary,
                            modifier = Modifier.size(9.dp),
                        )
                    }
                }
            }
            Spacer(Modifier.width(16.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    text = entry.name,
                    style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.Medium),
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.height(3.dp))
                Text(
                    text = if (entry.dir) {
                        entry.note.ifBlank { stringResource(R.string.browse_folder) }
                    } else {
                        humanSize(entry.size)
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Spacer(Modifier.width(8.dp))
            Text(
                text = shortDate(entry.mtime),
                modifier = Modifier.widthIn(min = 62.dp),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.End,
                maxLines = 1,
            )
            if (downloadable) {
                Spacer(Modifier.width(10.dp))
                val downloadTint = MaterialTheme.colorScheme.primary
                Box(
                    modifier = Modifier
                        .size(36.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(10.dp))
                        .clickable(onClick = onDownload),
                    contentAlignment = Alignment.Center,
                ) {
                    Canvas(Modifier.size(17.dp)) { downloadGlyph(downloadTint) }
                }
            }
        }
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.55f))
    }
}

/** The `..` entry Termius puts on top of every listing. */
@Composable
private fun ParentRow(onOpen: () -> Unit) {
    val tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.8f)
    Column(Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(66.dp)
                .clickable(onClick = onOpen)
                .padding(horizontal = 18.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(modifier = Modifier.size(28.dp), contentAlignment = Alignment.Center) {
                Canvas(Modifier.fillMaxSize()) { folderGlyph(tint) }
            }
            Spacer(Modifier.width(16.dp))
            Text(
                text = "..",
                style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.Medium),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
            )
        }
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.55f))
    }
}

@Composable
private fun LoadingState() {
    Row(
        modifier = Modifier.fillMaxWidth().padding(top = 40.dp),
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
        Spacer(Modifier.width(10.dp))
        Text(
            stringResource(R.string.browse_loading),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun EmptyState(searching: Boolean) {
    Column(
        modifier = Modifier.fillMaxSize().padding(top = 64.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        val emptyTint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.35f)
        Canvas(Modifier.size(44.dp)) { folderGlyph(emptyTint) }
        Spacer(Modifier.height(12.dp))
        Text(
            stringResource(if (searching) R.string.browse_no_match else R.string.browse_empty),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun ErrorState(message: String, onRetry: () -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().padding(horizontal = 32.dp, vertical = 48.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(
            text = message,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.error,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(8.dp))
        TextButton(onClick = onRetry) {
            Text(stringResource(R.string.browse_retry))
        }
    }
}

/** Bottom bar for the batch selection, mirroring the Termius selection toolbar. */
@Composable
private fun SelectionBar(count: Int, busy: Boolean, onClear: () -> Unit, onDownload: () -> Unit) {
    Surface(color = MaterialTheme.colorScheme.surface, tonalElevation = 3.dp) {
        Column(modifier = Modifier.windowInsetsPadding(WindowInsets.navigationBars)) {
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = if (busy) {
                        stringResource(R.string.browse_scanning)
                    } else {
                        stringResource(R.string.browse_selected_count, count)
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Spacer(Modifier.weight(1f))
                TextButton(onClick = onClear, enabled = !busy) {
                    Text(stringResource(R.string.browse_clear_selection))
                }
                Spacer(Modifier.width(4.dp))
                Button(
                    onClick = onDownload,
                    enabled = !busy,
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.height(40.dp),
                ) {
                    if (busy) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.primary,
                        )
                    } else {
                        Text(stringResource(R.string.browse_download))
                    }
                }
            }
        }
    }
}

/** Upload target footer: one compact bar instead of the old full-width stacked block. */
@Composable
private fun PickBar(target: TargetRef?, canPick: Boolean, loading: Boolean, onPick: () -> Unit) {
    val pickTint = MaterialTheme.colorScheme.primary
    Surface(color = MaterialTheme.colorScheme.surface, tonalElevation = 3.dp) {
        Column(modifier = Modifier.windowInsetsPadding(WindowInsets.navigationBars)) {
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    modifier = Modifier
                        .size(34.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.12f)),
                    contentAlignment = Alignment.Center,
                ) {
                    Canvas(Modifier.size(18.dp)) { folderGlyph(pickTint) }
                }
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        stringResource(R.string.browse_saving_to),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    Text(
                        target?.label.orEmpty(),
                        style = MaterialTheme.typography.bodyMedium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Spacer(Modifier.width(10.dp))
                Button(
                    onClick = onPick,
                    enabled = canPick,
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.height(40.dp),
                ) {
                    Text(stringResource(R.string.browse_pick))
                }
            }
            if (!canPick && !loading && target != null) {
                Text(
                    stringResource(R.string.browse_not_writable),
                    modifier = Modifier.padding(start = 62.dp, end = 16.dp, bottom = 10.dp),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            }
        }
    }
}

// ===== hand-drawn glyphs (material-icons-core has no folder/file/download assets) =====

private fun DrawScope.folderGlyph(color: Color) {
    val w = size.width
    val h = size.height
    drawRoundRect(
        color = color,
        topLeft = Offset(w * 0.06f, h * 0.30f),
        size = Size(w * 0.88f, h * 0.54f),
        cornerRadius = CornerRadius(w * 0.12f, w * 0.12f),
    )
    drawRoundRect(
        color = color,
        topLeft = Offset(w * 0.06f, h * 0.16f),
        size = Size(w * 0.44f, h * 0.26f),
        cornerRadius = CornerRadius(w * 0.08f, w * 0.08f),
    )
}

private fun DrawScope.fileGlyph(color: Color) {
    val w = size.width
    val h = size.height
    val left = w * 0.24f
    val right = w * 0.76f
    val top = h * 0.10f
    val bottom = h * 0.90f
    val fold = w * 0.20f
    val stroke = w * 0.10f
    val outline = Path().apply {
        moveTo(left, top)
        lineTo(right - fold, top)
        lineTo(right, top + fold)
        lineTo(right, bottom)
        lineTo(left, bottom)
        close()
    }
    drawPath(
        path = outline,
        color = color,
        style = Stroke(width = stroke, cap = StrokeCap.Round, join = StrokeJoin.Round),
    )
    drawLine(color, Offset(right - fold, top), Offset(right - fold, top + fold), strokeWidth = stroke, cap = StrokeCap.Round)
    drawLine(color, Offset(right - fold, top + fold), Offset(right, top + fold), strokeWidth = stroke, cap = StrokeCap.Round)
    drawLine(
        color = color,
        start = Offset(left + w * 0.10f, h * 0.64f),
        end = Offset(right - w * 0.10f, h * 0.64f),
        strokeWidth = w * 0.08f,
        cap = StrokeCap.Round,
        alpha = 0.55f,
    )
}

private fun DrawScope.downloadGlyph(color: Color) {
    val s = size.width
    val stroke = s * 0.13f
    drawLine(color, Offset(s * 0.50f, s * 0.12f), Offset(s * 0.50f, s * 0.58f), strokeWidth = stroke, cap = StrokeCap.Round)
    drawLine(color, Offset(s * 0.28f, s * 0.38f), Offset(s * 0.50f, s * 0.61f), strokeWidth = stroke, cap = StrokeCap.Round)
    drawLine(color, Offset(s * 0.72f, s * 0.38f), Offset(s * 0.50f, s * 0.61f), strokeWidth = stroke, cap = StrokeCap.Round)
    drawLine(color, Offset(s * 0.18f, s * 0.84f), Offset(s * 0.82f, s * 0.84f), strokeWidth = stroke, cap = StrokeCap.Round)
}

private fun shortDate(mtime: Long): String {
    if (mtime <= 0) return ""
    val fmt = SimpleDateFormat("MM-dd HH:mm", Locale.US)
    return fmt.format(Date(mtime * 1000))
}

/**
 * The agent advertises a read-only `home` root next to the read-all `/` root. When the agent itself runs
 * as root that "home" is `/root`, not the user's own home directory, so labelling it 主目录 is misleading —
 * and everything inside it is already reachable through `/`. Drop it unless it is the only root or was
 * explicitly granted write access.
 */
private fun hideImplicitHomeRoot(all: List<RemoteRoot>): List<RemoteRoot> {
    if (all.size < 2) return all
    return all.filterNot { it.kind == "home" && !it.writable }
}

/**
 * Screen state. All Go/agent calls live behind [FileBrowser]; every mutation happens on the main
 * dispatcher because [start]/[reload] run inside composition scopes.
 */
private class BrowserState(
    private val browser: FileBrowser,
    private val initial: TargetRef?,
) {
    var roots by mutableStateOf<List<RemoteRoot>>(emptyList())
        private set
    var root by mutableStateOf<RemoteRoot?>(null)
        private set
    var path by mutableStateOf("")
        private set
    var entries by mutableStateOf<List<RemoteEntry>>(emptyList())
        private set
    var writable by mutableStateOf(false)
        private set
    var loading by mutableStateOf(true)
        private set
    var loadingMore by mutableStateOf(false)
        private set
    var error by mutableStateOf<String?>(null)
        private set
    var sort by mutableStateOf(SortBy.NAME)
        private set
    var sortDesc by mutableStateOf(false)
        private set
    var nextCursor by mutableStateOf<String?>(null)
        private set
    private val seenCursors = mutableSetOf<String>()
    /** Entries filtered out by the agent's exclusion list for the current directory. */
    var hidden by mutableStateOf(0)
        private set
    /** Names of the files selected here (multi-select for batch download). */
    var selected by mutableStateOf<Set<String>>(emptySet())
        private set

    /** Writability of the directory we navigated into, used until the agent reports `writable`. */
    private var inheritedWritable: Boolean? = null
    private val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    val canGoUp: Boolean get() = path.isNotEmpty()
    val canPick: Boolean get() = writable && root != null
    val hasMore: Boolean get() = nextCursor != null
    val selectedEntries: List<RemoteEntry> get() = entries.filter { !it.dir && it.name in selected }
    val selectedCount: Int get() = selectedEntries.size

    fun currentTarget(): TargetRef? {
        val r = root ?: return null
        return TargetRef(rootId = r.id, rootName = r.name, path = path)
    }

    fun toggleSelection(e: RemoteEntry) {
        if (e.dir) return
        selected = if (e.name in selected) selected - e.name else selected + e.name
    }

    fun clearSelection() {
        selected = emptySet()
    }

    fun release() {
        ioScope.launch { runCatching { browser.close() } }
    }

    suspend fun start() {
        loading = true
        error = null
        try {
            browser.open()
            roots = hideImplicitHomeRoot(browser.roots())
            val restored = initial?.takeIf { t -> roots.any { it.id == t.rootId } }
            val r = roots.firstOrNull { it.id == restored?.rootId } ?: roots.firstOrNull()
            if (r == null) {
                error = "电脑端没有开放任何可浏览的目录。请在电脑上执行 vialync files allow <目录>，或开启 file_read_all。"
                loading = false
                return
            }
            root = r
            path = restored?.path.orEmpty()
            inheritedWritable = if (path.isBlank()) r.writable else null
            reload()
        } catch (t: Throwable) {
            loading = false
            error = describe(t)
        }
    }

    suspend fun openRoot(r: RemoteRoot) {
        root = r
        path = ""
        inheritedWritable = r.writable
        reload()
    }

    suspend fun enter(e: RemoteEntry) {
        path = if (path.isBlank()) e.name else "$path/${e.name}"
        inheritedWritable = e.writable
        reload()
    }

    suspend fun up() {
        path = path.substringBeforeLast('/', "")
        inheritedWritable = null
        reload()
    }

    /** Jump to the root ([depth] 0) or to the ancestor ending at the [depth]-th segment. */
    suspend fun jumpTo(depth: Int) {
        val segments = if (path.isBlank()) emptyList() else path.split('/')
        if (depth >= segments.size) return
        path = segments.take(depth).joinToString("/")
        inheritedWritable = null
        reload()
    }

    suspend fun setSort(next: SortBy) {
        if (sort == next) {
            if (next == SortBy.NAME) return // name is always ascending
            sortDesc = !sortDesc
        } else {
            sort = next
            sortDesc = false
        }
        reload()
    }

    suspend fun reload() {
        val r = root ?: return
        loading = true
        error = null
        selected = emptySet()
        seenCursors.clear()
        try {
            val page = browser.page(r.id, path, null, sort, sortDesc, PAGE_SIZE)
            apply(page)
            writable = page.writable ?: inheritedWritable ?: false
        } catch (t: Throwable) {
            error = describe(t)
            entries = emptyList()
            nextCursor = null
            hidden = 0
            writable = false
        }
        loading = false
    }

    suspend fun loadMore() {
        val r = root ?: return
        val cursor = nextCursor ?: return
        loadingMore = true
        try {
            // ANDROID-P2-11: an unchanged or repeated cursor means the agent is paging forever.
            if (!seenCursors.add(cursor)) throw RemoteProtocolException("分页游标重复")
            val page = browser.page(r.id, path, cursor, sort, sortDesc, PAGE_SIZE)
            // Duplicate rows across pages are a protocol violation, not something to silently dedupe.
            entries = RemotePageMerger.merge(entries, page, cursor)
            nextCursor = page.nextCursor?.also { seenCursors.add(it) }
            error = null
        } catch (t: Throwable) {
            error = describe(t)
        }
        loadingMore = false
    }

    private fun apply(page: DirPage) {
        entries = page.entries
        nextCursor = page.nextCursor?.also { seenCursors.add(it) }
        hidden = page.hidden
    }

    private fun describe(t: Throwable): String = when (t) {
        is BrowserException -> fileErrorText(t.code, t.raw) ?: "浏览失败"
        is RemoteProtocolException -> t.message ?: "电脑返回的列表不合法"
        else -> t.message?.takeIf { it.isNotBlank() } ?: "无法浏览电脑目录"
    }
}
