package com.vialync.android.ui.detail

import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.vialync.android.R
import com.vialync.android.core.DeviceUi
import com.vialync.android.core.Models
import com.vialync.android.ui.components.StatusDot
import com.vialync.android.ui.components.TransferHistoryTabs
import com.vialync.android.ui.devices.DevicesViewModel
import com.vialync.android.ui.theme.StatusOnline

@Composable
fun DeviceDetailScreen(
    vm: DevicesViewModel,
    deviceId: String,
    onBack: () -> Unit,
    onBrowse: (() -> Unit)? = null,
    onUpload: (() -> Unit)? = null,
    onMore: (() -> Unit)? = null,
    onPower: ((String) -> Unit)? = null,
) {
    val ui by vm.ui.collectAsState()
    val device = ui.devices.find { it.id == deviceId }
    val fwd = ui.forwards[deviceId]
    val busy = deviceId in ui.busyDevices
    val name = device?.name?.ifBlank { deviceId } ?: deviceId
    // Same rule as the device list: an errored forward is shown as "off" so the tile reads black.
    val connected = fwd != null && fwd.state != "error"
    val persistent = fwd?.persistent == true
    val online = device?.online == true
    val context = LocalContext.current
    // 设备版本号与能力串只在拉取列表时更新；进详情页静默补一次，电脑端升级/改开关后不必再手动下拉刷新。
    LaunchedEffect(deviceId) { vm.refreshIfStale() }
    // The CP list is a registration-time snapshot the agent never refreshes, so a Windows agent that
    // enabled its receiving folder afterwards still looks read-only there. Ask the handshake once
    // (only when the CP set is missing something) and let it decide whether 文件上传 may open.
    LaunchedEffect(device?.id, device?.online, device?.capabilities) {
        device?.let { vm.probeLiveCaps(it) }
    }
    val liveCaps = ui.liveCaps[deviceId].orEmpty()
    val canBrowse = device?.canBrowse == true ||
        DeviceUi.CAP_FILE_RO in liveCaps || DeviceUi.CAP_FILE_RW in liveCaps
    val canUpload = device?.canUpload == true || DeviceUi.CAP_FILE_RW in liveCaps

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        if (online) {
                            PresencePill()
                            Spacer(Modifier.width(8.dp))
                        }
                        Text(name, fontWeight = FontWeight.SemiBold, maxLines = 1)
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(
                            Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = stringResource(R.string.action_back),
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background,
                    titleContentColor = MaterialTheme.colorScheme.onBackground,
                    navigationIconContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                ),
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surface,
            ) {
                Column {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        InfoLine(
                            stringResource(R.string.detail_os),
                            "${device?.os ?: "?"}/${device?.arch ?: "?"}",
                        )
                        InfoLine(stringResource(R.string.detail_version), device?.version ?: "?")
                        InfoLine(
                            stringResource(R.string.detail_tunnel_state),
                            fwd?.let { Models.stateLabel(it.state) } ?: stringResource(R.string.detail_tunnel_off),
                        )
                        InfoLine(
                            stringResource(R.string.detail_local_port),
                            fwd?.localPort?.let { "127.0.0.1:$it" } ?: "-",
                        )
                        InfoLine(
                            stringResource(R.string.detail_route),
                            fwd?.let { Models.modeLabel(it.mode).ifBlank { "-" } } ?: "-",
                        )
                        InfoLine(
                            stringResource(R.string.detail_persistent),
                            stringResource(
                                if (persistent) R.string.detail_persistent_on else R.string.detail_persistent_off,
                            ),
                        )
                        if (fwd?.state == "error" && !fwd?.lastError.isNullOrBlank()) {
                            Text(
                                Models.friendlyTunnelError(fwd?.lastError ?: ""),
                                color = MaterialTheme.colorScheme.error,
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.bodySmall,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(MaterialTheme.colorScheme.error.copy(alpha = 0.12f))
                                    .padding(10.dp),
                            )
                        }
                    }
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    Row(modifier = Modifier.padding(vertical = 4.dp)) {
                        // Disabled tiles stay tappable so the tap can explain WHY (permission off,
                        // offline, old agent) instead of looking like a broken feature.
                        fun explain(read: Boolean) {
                            val res = when {
                                device == null || !online -> R.string.detail_file_offline
                                !canBrowse && !canUpload -> R.string.detail_file_unsupported
                                read -> R.string.detail_file_read_disabled
                                else -> R.string.detail_file_write_disabled
                            }
                            Toast.makeText(context, res, Toast.LENGTH_SHORT).show()
                        }
                        fun powerUnavailable() {
                            Toast.makeText(context, R.string.more_tool_unavailable, Toast.LENGTH_SHORT).show()
                        }
                        fun runTool(tool: MoreTool) {
                            when (tool) {
                                MoreTool.Download -> onBrowse?.invoke()
                                MoreTool.Upload -> {
                                    if (onUpload != null) {
                                        onUpload()
                                    } else {
                                        Toast.makeText(
                                            context,
                                            R.string.detail_file_coming_soon,
                                            Toast.LENGTH_SHORT,
                                        ).show()
                                    }
                                }

                                MoreTool.Connect -> device?.let { vm.toggleForward(it, !connected) }
                                MoreTool.Persistent -> device?.let { vm.togglePersistent(it, !persistent) }
                                // 方案A：能力由电脑端注册时上报（power.reboot / power.shutdown）。
                                MoreTool.Reboot -> if (device?.canReboot == true) {
                                    onPower?.invoke("reboot")
                                } else {
                                    powerUnavailable()
                                }

                                MoreTool.Shutdown -> if (device?.canShutdown == true) {
                                    onPower?.invoke("shutdown")
                                } else {
                                    powerUnavailable()
                                }
                            }
                        }
                        // 快捷按钮跟随「更多工具」里保存的顺序，取前三项；第四格固定是「更多」。
                        // 每次都读一遍（SharedPreferences 本身有内存缓存），这样从「更多工具」
                        // 保存返回后立刻生效，不需要额外的刷新链路。
                        val shortcuts = loadToolOrder(context).take(3)
                        shortcuts.forEach { tool ->
                            val enabled = when (tool) {
                                MoreTool.Download -> device != null && online && canBrowse
                                MoreTool.Upload -> device != null && online && canUpload
                                MoreTool.Connect, MoreTool.Persistent -> !busy && device != null
                                MoreTool.Reboot -> device?.canReboot == true
                                MoreTool.Shutdown -> device?.canShutdown == true
                            }
                            val disabledHint: (() -> Unit)? = when {
                                enabled -> null
                                tool == MoreTool.Download -> ({ explain(read = true) })
                                tool == MoreTool.Upload -> ({ explain(read = false) })
                                tool == MoreTool.Reboot || tool == MoreTool.Shutdown ->
                                    ({ runTool(tool) })

                                else -> null
                            }
                            val tint = when {
                                !enabled -> MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.45f)
                                tool == MoreTool.Connect && connected -> StatusOnline
                                tool == MoreTool.Persistent && persistent -> StatusOnline
                                else -> MaterialTheme.colorScheme.onSurface
                            }
                            ActionTile(
                                icon = {
                                    Icon(
                                        painterResource(tool.icon),
                                        null,
                                        tint = it,
                                        modifier = Modifier.size(22.dp),
                                    )
                                },
                                label = stringResource(tool.label),
                                tint = tint,
                                enabled = enabled,
                                onClick = { runTool(tool) },
                                onDisabledClick = disabledHint,
                                modifier = Modifier.weight(1f),
                            )
                            ActionRule()
                        }
                        // 常驻、重启、关机等都在「更多工具」里，这里只留入口。
                        ActionTile(
                            icon = {
                                Icon(
                                    painterResource(R.drawable.ic_action_more),
                                    null,
                                    tint = it,
                                    modifier = Modifier.size(22.dp),
                                )
                            },
                            label = stringResource(R.string.detail_action_more),
                            tint = MaterialTheme.colorScheme.onSurface,
                            enabled = true,
                            onClick = { onMore?.invoke() },
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
            }

            if (busy) {
                Text(
                    stringResource(R.string.detail_busy),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            TransferHistoryTabs(deviceId = deviceId, deviceName = device?.name.orEmpty())

            Spacer(Modifier.height(12.dp))
        }
    }
}

/** Green dot + "在线" chip shown in front of the title, mirroring the desktop client's header. */
@Composable
private fun PresencePill() {
    Row(
        modifier = Modifier
            .clip(RoundedCornerShape(50))
            .background(MaterialTheme.colorScheme.onSurface)
            .padding(horizontal = 8.dp, vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        StatusDot(online = true, size = 7.dp)
        Spacer(Modifier.width(4.dp))
        Text(
            stringResource(R.string.device_online),
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.surface,
        )
    }
}

@Composable
private fun InfoLine(label: String, value: String) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text(
            label,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(1f),
        )
        Text(
            value,
            style = MaterialTheme.typography.bodyMedium,
            fontFamily = FontFamily.Monospace,
            color = MaterialTheme.colorScheme.onSurface,
            maxLines = 1,
        )
    }
}

/** One icon-over-label action in the card's bottom bar (文件传输 / 连接 / 常驻). */
@Composable
private fun ActionTile(
    icon: @Composable (androidx.compose.ui.graphics.Color) -> Unit,
    label: String,
    tint: androidx.compose.ui.graphics.Color,
    enabled: Boolean,
    onClick: () -> Unit,
    onDisabledClick: (() -> Unit)? = null,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(12.dp))
            .clickable(enabled = enabled || onDisabledClick != null) {
                if (enabled) onClick() else onDisabledClick?.invoke()
            }
            .padding(vertical = 8.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        icon(tint)
        Text(label, style = MaterialTheme.typography.labelMedium, color = tint, maxLines = 1)
    }
}

/** Soft vertical rule between the card's action tiles (UU style: not full-height, not closed). */
@Composable
private fun RowScope.ActionRule() {
    Box(
        modifier = Modifier
            .align(Alignment.CenterVertically)
            .width(1.dp)
            .height(36.dp)
            .background(MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.7f)),
    )
}
