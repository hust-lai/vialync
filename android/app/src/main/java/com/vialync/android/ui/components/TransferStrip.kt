package com.vialync.android.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.vialync.android.R
import com.vialync.android.transfer.TransferController
import com.vialync.android.transfer.TransferFile
import com.vialync.android.transfer.TransferRecord
import com.vialync.android.transfer.fileErrorText
import com.vialync.android.transfer.humanDuration
import com.vialync.android.transfer.humanSize
import com.vialync.android.ui.theme.StatusOnline
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Compact transfer list. On the devices screen it shows the latest batches across all devices; the
 * device detail screen passes [deviceId] to show only that host's history (and hides the repeated
 * device name via [showDevice]). Failed/cancelled rows whose queue entry is still alive offer both
 * recoveries: 重试 (resume from the agent's committed offset) and 重新发送 (restart=true).
 */
@Composable
fun TransferStrip(
    deviceNames: Map<String, String> = emptyMap(),
    modifier: Modifier = Modifier,
    deviceId: String? = null,
    limit: Int = 3,
    showDevice: Boolean = true,
    recentOnly: Boolean = true,
) {
    val records by TransferController.records.collectAsState()
    val retryable by TransferController.retryable.collectAsState()
    val cutoff = System.currentTimeMillis() - 24 * 60 * 60 * 1000L
    val visible = records
        .filter { deviceId == null || it.deviceId == deviceId }
        .filter { !recentOnly || it.active || it.createdAt >= cutoff }
        .take(limit)
    if (visible.isEmpty()) return

    Column(modifier = modifier.fillMaxWidth()) {
        Text(
            text = stringResource(R.string.transfer_title),
            modifier = Modifier.padding(start = 2.dp, bottom = 8.dp),
            style = MaterialTheme.typography.titleSmall,
            color = MaterialTheme.colorScheme.onSurface,
            fontWeight = FontWeight.SemiBold,
        )
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            color = MaterialTheme.colorScheme.surfaceContainer,
        ) {
            Column {
                visible.forEach { record ->
                    TransferRow(
                        record = record,
                        resolvedName = deviceNames[record.deviceId].orEmpty(),
                        retryable = record.id in retryable,
                        showDevice = showDevice,
                    )
                }
            }
        }
    }
}

/**
 * 设备详情页的传输历史：下载 / 上传拆成两个 tab（方向由 tab 表达，所以行内不再画方向图标），
 * 每条记录各占一张卡片，长文件名和错误信息不会挤在同一条里。
 */
@Composable
fun TransferHistoryTabs(
    deviceId: String,
    modifier: Modifier = Modifier,
    deviceName: String = "",
    limit: Int = 10,
) {
    val records by TransferController.records.collectAsState()
    val retryable by TransferController.retryable.collectAsState()
    var tab by rememberSaveable(deviceId) { mutableIntStateOf(TAB_DOWNLOAD) }
    // 右侧箭头打开的详情面板；卡片只有两行，完整路径与报错都放在这里。
    var detailRecord by remember { mutableStateOf<TransferRecord?>(null) }
    val visible = records
        .filter { it.deviceId == deviceId }
        .filter { if (tab == TAB_DOWNLOAD) it.receiving else !it.receiving }
        .take(limit)

    Column(modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        TransferTabs(selected = tab, onSelect = { tab = it })
        if (visible.isEmpty()) {
            // 详情页内容滚动的 Column 里用不了 weight，所以留一块固定高度的区域把空状态居中，
            // 避免文案孤零零挂在 tab 左下角。
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(200.dp),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = stringResource(
                        if (tab == TAB_DOWNLOAD) {
                            R.string.transfer_history_empty_download
                        } else {
                            R.string.transfer_history_empty_upload
                        },
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        } else {
            visible.forEach { record ->
                // The card's state is a left edge stripe instead of a word: green = 已完成,
                // red = 失败. In-flight/cancelled rows keep their text because a stripe alone
                // cannot say "传输中" / "已取消".
                val bar = stateBarColor(record)
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.surfaceContainer,
                ) {
                    Box(
                        Modifier.drawBehind {
                            drawRect(color = bar, size = Size(4.dp.toPx(), size.height))
                        },
                    ) {
                        TransferRow(
                            record = record,
                            resolvedName = "",
                            retryable = record.id in retryable,
                            showDevice = false,
                            showDirection = false,
                            stateBar = true,
                            // 错误信息移到详情面板，卡片高度保持两行一致。
                            showErrorInline = false,
                            onDetails = { detailRecord = record },
                        )
                    }
                }
            }
        }
        detailRecord?.let { record ->
            TransferDetailSheet(
                record = record,
                deviceName = deviceName,
                onDismiss = { detailRecord = null },
            )
        }
    }
}

private const val TAB_DOWNLOAD = 0
private const val TAB_UPLOAD = 1

/** Left edge stripe of one history card: green done, red failed, primary running, gray otherwise. */
@Composable
private fun stateBarColor(record: TransferRecord): Color = when (record.state) {
    TransferFile.STATE_DONE -> StatusOnline
    TransferFile.STATE_FAILED -> MaterialTheme.colorScheme.error
    TransferFile.STATE_RUNNING -> MaterialTheme.colorScheme.primary
    else -> MaterialTheme.colorScheme.onSurfaceVariant
}

/** Plain tabs: the selected label goes bold with a short underline beneath it. */
@Composable
private fun TransferTabs(selected: Int, onSelect: (Int) -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = 2.dp),
        horizontalArrangement = Arrangement.spacedBy(20.dp),
    ) {
        TransferTab(
            label = stringResource(R.string.transfer_history_download),
            selected = selected == TAB_DOWNLOAD,
            onClick = { onSelect(TAB_DOWNLOAD) },
        )
        TransferTab(
            label = stringResource(R.string.transfer_history_upload),
            selected = selected == TAB_UPLOAD,
            onClick = { onSelect(TAB_UPLOAD) },
        )
    }
}

@Composable
private fun TransferTab(label: String, selected: Boolean, onClick: () -> Unit) {
    Column(
        modifier = Modifier
            .clip(RoundedCornerShape(8.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 2.dp, vertical = 6.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.titleSmall,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
            color = if (selected) {
                MaterialTheme.colorScheme.onSurface
            } else {
                MaterialTheme.colorScheme.onSurfaceVariant
            },
        )
        Spacer(Modifier.height(5.dp))
        // Transparent on the unselected tab so both tabs keep the same height.
        Box(
            Modifier
                .width(20.dp)
                .height(3.dp)
                .clip(RoundedCornerShape(2.dp))
                .background(
                    if (selected) MaterialTheme.colorScheme.onSurface else Color.Transparent,
                ),
        )
    }
}

@Composable
private fun TransferRow(
    record: TransferRecord,
    resolvedName: String,
    retryable: Boolean,
    showDevice: Boolean,
    showDirection: Boolean = true,
    stateBar: Boolean = false,
    showErrorInline: Boolean = true,
    onDetails: (() -> Unit)? = null,
) {
    val doneBytes = record.progressBytes
    val pct = if (record.totalBytes > 0) {
        (doneBytes * 100 / record.totalBytes).toInt().coerceIn(0, 100)
    } else 0
    val title = record.files.singleOrNull()?.name
        ?: stringResource(R.string.transfer_files_count, record.files.size)
    val state = stringResource(
        when (record.state) {
            TransferFile.STATE_RUNNING -> R.string.transfer_state_running
            TransferFile.STATE_FAILED -> R.string.transfer_state_failed
            TransferFile.STATE_CANCELLED -> R.string.transfer_state_cancelled
            TransferRecord.STATE_INTERRUPTED -> R.string.transfer_state_interrupted
            else -> R.string.transfer_state_done
        },
    )
    val device = resolvedName.ifBlank { record.deviceName.ifBlank { record.deviceId } }
    val errorText = if (record.failed) fileErrorText(record.errorCode, record.error) else null
    val stateColor = when (record.state) {
        TransferFile.STATE_FAILED -> MaterialTheme.colorScheme.error
        TransferFile.STATE_RUNNING,
        TransferFile.STATE_CANCELLED,
        TransferRecord.STATE_INTERRUPTED,
        -> MaterialTheme.colorScheme.onSurfaceVariant
        else -> StatusOnline
    }
    // Live rows fold progress/speed/ETA into the subtitle: "11-03 22:16 · 5% · 254.7 KB/s · 剩余 6m 19s".
    // Average speed since the attempt started; good enough for a human ETA and avoids another
    // persisted field in Go's record.
    val elapsedMs = (System.currentTimeMillis() - record.createdAt).coerceAtLeast(1L)
    val speed = if (record.active) doneBytes * 1000L / elapsedMs else 0L
    val eta = if (record.active && speed > 0) {
        humanDuration((record.totalBytes - doneBytes).coerceAtLeast(0) / speed)
    } else {
        ""
    }
    val subtitle = buildList {
        if (showDevice) {
            add(device)
        } else {
            formatStamp(record.createdAt).takeIf { it.isNotEmpty() }?.let { add(it) }
        }
        if (record.active) {
            add("$pct%")
            if (speed > 0 && record.totalBytes > 0) {
                add(humanSize(speed) + "/s")
                add(stringResource(R.string.transfer_remaining, eta))
            }
        }
    }.joinToString(" · ")

    Column(
        modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            if (showDirection) {
                Icon(
                    painter = painterResource(
                        if (record.receiving) R.drawable.ic_transfer_in else R.drawable.ic_transfer_out,
                    ),
                    contentDescription = stringResource(
                        if (record.receiving) {
                            R.string.transfer_direction_receive
                        } else {
                            R.string.transfer_direction_send
                        },
                    ),
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(18.dp),
                )
            }
            Column(Modifier.weight(1f)) {
                Text(
                    title,
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                if (subtitle.isNotEmpty()) {
                    Text(
                        subtitle,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                    )
                }
            }
            // With the state stripe the terminal labels are redundant, so only the states the
            // stripe cannot express (传输中/已取消/已中断) keep their word.
            if (!record.active && !(stateBar && (record.done || record.failed))) {
                Text(
                    state,
                    style = MaterialTheme.typography.labelMedium,
                    color = stateColor,
                    maxLines = 1,
                )
            }
            // 历史卡片右侧的详情入口：完整文件名、本地绝对路径、失败原因都在弹出的面板里。
            onDetails?.let { open ->
                Box(
                    modifier = Modifier
                        .size(28.dp)
                        .clip(RoundedCornerShape(6.dp))
                        .clickable(onClick = open),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        painter = painterResource(R.drawable.ic_action_detail),
                        contentDescription = stringResource(R.string.transfer_detail_open),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(18.dp),
                    )
                }
            }
        }
        if (showErrorInline) {
            errorText?.let {
                Text(
                    it,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                    maxLines = 2,
                )
            }
        }
        when {
            // 取消 takes the slot the progress bar used to occupy.
            record.active -> TextButton(
                onClick = { TransferController.cancel(record.id) },
                contentPadding = PaddingValues(horizontal = 4.dp, vertical = 0.dp),
            ) {
                Text(stringResource(R.string.transfer_action_cancel))
            }

            retryable && !record.done -> Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                TextButton(onClick = { TransferController.retry(record.id) }) {
                    Text(stringResource(R.string.transfer_action_retry))
                }
                TextButton(onClick = { TransferController.sendAgain(record.id) }) {
                    Text(stringResource(R.string.transfer_action_send_again))
                }
            }
        }
    }
}

/** "MM-dd HH:mm" in the device's local timezone (date is always shown, not just time of day). */
private fun formatStamp(createdAt: Long): String {
    if (createdAt <= 0) return ""
    return SimpleDateFormat("MM-dd HH:mm", Locale.getDefault()).format(Date(createdAt))
}
