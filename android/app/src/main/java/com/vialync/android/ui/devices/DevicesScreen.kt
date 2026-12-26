package com.vialync.android.ui.devices

import android.content.ClipData
import android.widget.Toast
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.vialync.android.R
import com.vialync.android.core.DeviceUi
import com.vialync.android.core.ForwardInfo
import com.vialync.android.core.Models
import com.vialync.android.system.KeepAlive
import com.vialync.android.ui.components.StatusDot
import com.vialync.android.ui.theme.StatusOnline
import com.vialync.android.ui.theme.StatusWarning
import kotlinx.coroutines.launch

@Composable
fun DevicesScreen(
    vm: DevicesViewModel,
    onOpenDetail: (String) -> Unit,
) {
    val ui by vm.ui.collectAsState()
    var query by rememberSaveable { mutableStateOf("") }
    var searchOpen by rememberSaveable { mutableStateOf(false) }
    val keyboard = LocalSoftwareKeyboardController.current

    // Termius groups hosts in one calm list: presence first, then alphabetical.
    val visible = remember(ui.devices, query) {
        val q = query.trim()
        val matched = if (q.isEmpty()) {
            ui.devices
        } else {
            ui.devices.filter {
                it.name.contains(q, ignoreCase = true) ||
                    it.id.contains(q, ignoreCase = true) ||
                    it.os.contains(q, ignoreCase = true) ||
                    it.arch.contains(q, ignoreCase = true)
            }
        }
        matched.sortedWith(compareByDescending<DeviceUi> { it.online }.thenBy { it.name.lowercase() })
    }

    Column(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
        DevicesHeader(
            count = visible.size,
            online = ui.devices.count { it.online },
            query = query,
            onQueryChange = { query = it },
            searchOpen = searchOpen,
            onToggleSearch = {
                searchOpen = !searchOpen
                if (!searchOpen) {
                    query = ""
                    keyboard?.hide()
                }
            },
        )

        // Pull-to-refresh replaces the old top-right refresh button: the list is the only content
        // that needs refreshing, so the gesture is the natural place for it.
        PullToRefreshBox(
            isRefreshing = ui.refreshing,
            onRefresh = { vm.refresh() },
            modifier = Modifier.fillMaxSize(),
        ) {
            when {
                ui.loading && ui.devices.isEmpty() -> Box(
                    modifier = Modifier.fillMaxSize(),
                    contentAlignment = Alignment.Center,
                ) { CircularProgressIndicator() }

                ui.devices.isEmpty() -> EmptyState(
                    error = ui.error,
                    modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
                )

                else -> LazyColumn(
                    modifier = Modifier.fillMaxSize().imePadding(),
                    contentPadding = PaddingValues(bottom = 24.dp),
                ) {
                    item { KeepAliveBanner() }
                    if (ui.error != null) {
                        item {
                            Text(
                                ui.error!!,
                                color = MaterialTheme.colorScheme.error,
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.bodySmall,
                                modifier = Modifier.padding(horizontal = 20.dp, vertical = 4.dp),
                            )
                        }
                    }
                    item {
                        if (visible.isEmpty()) {
                            NoMatch()
                        } else {
                            DevicesGroup(
                                devices = visible,
                                forwards = ui.forwards,
                                busyDevices = ui.busyDevices,
                                onOpen = onOpenDetail,
                                onToggleForward = { device, on -> vm.toggleForward(device, on) },
                                onTogglePersistent = { device, on -> vm.togglePersistent(device, on) },
                            )
                        }
                    }
                }
            }
        }
    }
}

/**
 * Large "设备" title, live summary, plus the search action in the top-right corner. Search is rare,
 * so the field is collapsed behind the magnifier icon instead of occupying a permanent row; refresh
 * lives in the pull gesture over the list.
 */
@Composable
private fun DevicesHeader(
    count: Int,
    online: Int,
    query: String,
    onQueryChange: (String) -> Unit,
    searchOpen: Boolean,
    onToggleSearch: () -> Unit,
) {
    Column(Modifier.fillMaxWidth().padding(start = 20.dp, end = 8.dp, top = 10.dp, bottom = 6.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(
                    stringResource(R.string.devices_title),
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onBackground,
                )
                if (count > 0) {
                    // Section label merged into the header subtitle so the totals sit on one line.
                    Text(
                        stringResource(R.string.devices_section_count, count, online),
                        style = MaterialTheme.typography.labelMedium.copy(letterSpacing = 1.sp),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontWeight = FontWeight.Medium,
                    )
                }
            }
            IconButton(onClick = onToggleSearch) {
                Icon(
                    if (searchOpen) Icons.Filled.Close else Icons.Filled.Search,
                    contentDescription = stringResource(
                        if (searchOpen) R.string.action_dismiss else R.string.action_search,
                    ),
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        if (searchOpen) {
            Spacer(Modifier.height(10.dp))
            SearchField(query = query, onQueryChange = onQueryChange)
        }
    }
}

@Composable
private fun SearchField(query: String, onQueryChange: (String) -> Unit) {
    val focusRequester = remember { FocusRequester() }
    LaunchedEffect(Unit) { focusRequester.requestFocus() }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(end = 12.dp)
            .clip(RoundedCornerShape(12.dp))
            .background(MaterialTheme.colorScheme.surfaceContainer)
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            Icons.Filled.Search,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(18.dp),
        )
        Spacer(Modifier.width(8.dp))
        Box(Modifier.weight(1f)) {
            if (query.isEmpty()) {
                Text(
                    stringResource(R.string.devices_search_hint),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            BasicTextField(
                value = query,
                onValueChange = onQueryChange,
                singleLine = true,
                textStyle = TextStyle(
                    color = MaterialTheme.colorScheme.onSurface,
                    fontSize = 14.sp,
                ),
                cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
                modifier = Modifier.fillMaxWidth().focusRequester(focusRequester),
            )
        }
        if (query.isNotEmpty()) {
            IconButton(onClick = { onQueryChange("") }, modifier = Modifier.size(24.dp)) {
                Icon(
                    Icons.Filled.Close,
                    contentDescription = stringResource(R.string.action_dismiss),
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(15.dp),
                )
            }
        }
    }
}

@Composable
private fun NoMatch() {
    Column(
        modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 36.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(
            stringResource(R.string.devices_no_match),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

/** One bordered-free card per host, Termius style: the page background shows between cards. */
@Composable
private fun DevicesGroup(
    devices: List<DeviceUi>,
    forwards: Map<String, ForwardInfo?>,
    busyDevices: Set<String>,
    onOpen: (String) -> Unit,
    onToggleForward: (DeviceUi, Boolean) -> Unit,
    onTogglePersistent: (DeviceUi, Boolean) -> Unit,
) {
    Column(
        modifier = Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        devices.forEach { device ->
            DeviceCard(
                device = device,
                fwd = forwards[device.id],
                busy = device.id in busyDevices,
                onOpen = { onOpen(device.id) },
                onToggleForward = { on -> onToggleForward(device, on) },
                onTogglePersistent = { on -> onTogglePersistent(device, on) },
            )
        }
    }
}

@Composable
private fun DeviceCard(
    device: DeviceUi,
    fwd: ForwardInfo?,
    busy: Boolean,
    onOpen: () -> Unit,
    onToggleForward: (Boolean) -> Unit,
    onTogglePersistent: (Boolean) -> Unit,
) {
    val context = LocalContext.current
    val clipboard = LocalClipboard.current
    val scope = rememberCoroutineScope()

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(MaterialTheme.colorScheme.surface)
            .padding(horizontal = 12.dp, vertical = 12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            OsTile(
                os = device.os,
                online = device.online,
                persistent = fwd?.persistent == true,
                enabled = fwd != null && fwd.state != "error",
                onTogglePersistent = { onTogglePersistent(!(fwd?.persistent ?: false)) },
            )
            Spacer(Modifier.width(12.dp))
            Row(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(10.dp))
                    .clickable(onClick = onOpen)
                    .padding(vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f)) {
                    Text(
                        device.name.ifBlank { device.id },
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    if (fwd != null) {
                        Spacer(Modifier.height(3.dp))
                        if (fwd.state == "error" && fwd.lastError.isNotBlank()) {
                            // A failed forward is not a running one: show why instead of the address.
                            Text(
                                Models.friendlyTunnelError(fwd.lastError),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.error,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        } else {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    tunnelStateLabel(fwd),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = tunnelStateColor(fwd),
                                    maxLines = 1,
                                )
                                Text(
                                    " · 127.0.0.1:${fwd.localPort}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    fontFamily = FontFamily.Monospace,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.clickable {
                                        scope.launch {
                                            clipboard.setClipEntry(
                                                ClipEntry(
                                                    ClipData.newPlainText("vialync", "127.0.0.1:${fwd.localPort}"),
                                                ),
                                            )
                                        }
                                        Toast.makeText(
                                            context,
                                            context.getString(R.string.devices_port_copied, fwd.localPort),
                                            Toast.LENGTH_SHORT,
                                        ).show()
                                    },
                                )
                            }
                        }
                    }
                }
            }
            Spacer(Modifier.width(8.dp))
            if (busy) {
                CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
            } else {
                Switch(
                    checked = fwd != null && fwd.state != "error",
                    onCheckedChange = onToggleForward,
                    modifier = Modifier.scale(0.86f),
                )
            }
        }
    }
}

/** "已连接 · 中继" style label, colored by state and shown on the card's second line. */
private fun tunnelStateLabel(fwd: ForwardInfo): String {
    val mode = Models.modeLabel(fwd.mode)
    return Models.stateLabel(fwd.state) + if (mode.isNotBlank()) " · $mode" else ""
}

@Composable
private fun tunnelStateColor(fwd: ForwardInfo) = when (fwd.state) {
    "connected" -> StatusOnline
    "reconnecting" -> StatusWarning
    "error" -> MaterialTheme.colorScheme.error
    else -> MaterialTheme.colorScheme.onSurfaceVariant
}

/**
 * Operating-system tile in place of the old name initial. Tapping it while a tunnel exists flips the
 * tile over (Termius' gesture) to switch the "常驻" flag instead of a separate switch in the row.
 */
@Composable
private fun OsTile(
    os: String,
    online: Boolean,
    persistent: Boolean,
    enabled: Boolean,
    onTogglePersistent: () -> Unit,
) {
    val angle by animateFloatAsState(
        targetValue = if (persistent) 180f else 0f,
        animationSpec = tween(durationMillis = 420, easing = FastOutSlowInEasing),
        label = "os-tile-flip",
    )
    val density = LocalDensity.current
    val shape = RoundedCornerShape(13.dp)
    Box(
        modifier = Modifier
            .size(44.dp)
            .then(if (enabled) Modifier.clickable(onClick = onTogglePersistent) else Modifier),
        contentAlignment = Alignment.Center,
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .graphicsLayer {
                    rotationY = angle
                    cameraDistance = 12f * density.density
                },
            contentAlignment = Alignment.Center,
        ) {
            if (angle <= 90f) {
                // Brand-colored tile: Windows blue, Linux yellow; other OSes keep the neutral tile.
                val brand = when (os.lowercase()) {
                    "windows" -> Color(0xFF00A4EF)
                    "linux" -> Color(0xFFF4D82B)
                    else -> null
                }
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .clip(shape)
                        .background(brand ?: MaterialTheme.colorScheme.surfaceContainerHighest),
                    contentAlignment = Alignment.Center,
                ) {
                    val glyph = osGlyphRes(os)
                    val foreground = when {
                        brand != null -> Color.White
                        online -> MaterialTheme.colorScheme.onSurface
                        else -> MaterialTheme.colorScheme.onSurfaceVariant
                    }
                    if (glyph != null) {
                        Icon(
                            painter = painterResource(glyph),
                            contentDescription = null,
                            modifier = Modifier.size(22.dp),
                            tint = foreground,
                        )
                    } else {
                        Text(
                            osShortLabel(os),
                            style = MaterialTheme.typography.labelMedium,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.SemiBold,
                            color = foreground,
                        )
                    }
                }
            } else {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .graphicsLayer { rotationY = 180f }
                        .clip(shape)
                        .background(StatusOnline),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        stringResource(R.string.device_persistent),
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = Color.White,
                    )
                }
            }
        }
        // Presence stays outside the flip layer so the dot always faces the user.
        Box(
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .size(13.dp)
                .clip(CircleShape)
                .background(MaterialTheme.colorScheme.surface)
                .padding(3.dp),
        ) {
            StatusDot(online, Modifier.fillMaxSize(), size = 7.dp)
        }
    }
}

/** Vector glyph per OS, so the tile reads as "Windows/Linux/macOS" like Termius instead of letters. */
private fun osGlyphRes(os: String): Int? = when {
    os.contains("win", ignoreCase = true) -> R.drawable.ic_os_windows
    os.contains("darwin", ignoreCase = true) || os.contains("mac", ignoreCase = true) -> R.drawable.ic_os_mac
    os.contains("linux", ignoreCase = true) -> R.drawable.ic_os_linux
    os.contains("android", ignoreCase = true) -> R.drawable.ic_os_android
    else -> null
}

/** Fallback text badge for OSes without a bundled glyph (e.g. BSD). */
private fun osShortLabel(os: String): String = when {
    os.contains("win", ignoreCase = true) -> "WIN"
    os.contains("darwin", ignoreCase = true) || os.contains("mac", ignoreCase = true) -> "MAC"
    os.contains("linux", ignoreCase = true) -> "LNX"
    os.contains("android", ignoreCase = true) -> "AND"
    os.contains("bsd", ignoreCase = true) -> "BSD"
    os.isBlank() -> "?"
    else -> os.take(3).uppercase()
}

@Composable
private fun EmptyState(error: String?, modifier: Modifier = Modifier) {
    Column(
        modifier = modifier.padding(32.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(
            modifier = Modifier
                .size(64.dp)
                .clip(RoundedCornerShape(20.dp))
                .background(MaterialTheme.colorScheme.surfaceContainerHigh),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                ">_",
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.primary,
                style = MaterialTheme.typography.titleLarge,
            )
        }
        Spacer(Modifier.height(20.dp))
        Text(
            stringResource(R.string.devices_empty),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        error?.let {
            Spacer(Modifier.height(12.dp))
            Text(
                it,
                color = MaterialTheme.colorScheme.error,
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

/**
 * Dismissible warning shown while the app lacks the battery-optimization exemption: without it the
 * system may freeze the process in the background, making Termius connections hang or reset even
 * though the card above still says "connected".
 */
@Composable
private fun KeepAliveBanner() {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var whitelisted by remember { mutableStateOf(KeepAlive.isBatteryWhitelisted(context)) }
    var dismissed by rememberSaveable { mutableStateOf(false) }

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                whitelisted = KeepAlive.isBatteryWhitelisted(context)
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }
    if (whitelisted || dismissed) return

    val shape = RoundedCornerShape(14.dp)
    Surface(
        shape = shape,
        color = StatusWarning.copy(alpha = 0.12f),
        border = BorderStroke(1.dp, StatusWarning.copy(alpha = 0.45f)),
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 6.dp),
    ) {
        Column(Modifier.padding(start = 14.dp, top = 10.dp, end = 6.dp, bottom = 6.dp)) {
            Row(verticalAlignment = Alignment.Top) {
                Text(
                    stringResource(R.string.keepalive_banner),
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.weight(1f),
                )
                IconButton(onClick = { dismissed = true }, modifier = Modifier.size(28.dp)) {
                    Icon(
                        Icons.Filled.Close,
                        contentDescription = stringResource(R.string.action_dismiss),
                        modifier = Modifier.size(16.dp),
                    )
                }
            }
            TextButton(onClick = { KeepAlive.requestBatteryWhitelist(context) }) {
                Text(stringResource(R.string.keepalive_action_enable))
            }
        }
    }
}
