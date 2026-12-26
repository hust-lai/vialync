package com.vialync.android.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.vialync.android.R
import com.vialync.android.core.Models
import com.vialync.android.transfer.TransferFile
import com.vialync.android.transfer.TransferRecord
import com.vialync.android.transfer.fileErrorText
import com.vialync.android.transfer.humanSize
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * 一条传输记录的详情面板（从历史卡片右侧的箭头打开）。
 *
 * 存在的理由：卡片只有两行，长文件名会被省略，失败原因也放不下，而且下载落盘位置（应用专属的
 * `Android/data/<pkg>/files/Download/…`）在界面上完全看不到。这里把完整文件名、状态、大小、时间、
 * 设备、链路，以及**本地绝对路径 / 电脑端路径**和**完整报错**一次展示出来，长文本可选中复制。
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TransferDetailSheet(
    record: TransferRecord,
    deviceName: String,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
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
    val storedName = record.files.firstOrNull()?.storedName.orEmpty()

    // ANDROID-P2-10: the recorded finalPath/targetUri is authoritative. Resolve it off the main
    // thread and never guess a same-named file by walking the download tree.
    var destination by remember(record.id) { mutableStateOf<LocalDestination?>(null) }
    var resolved by remember(record.id) { mutableStateOf(false) }
    LaunchedEffect(record.id, record.finalPath, record.targetUri, record.receiving) {
        resolved = false
        destination = if (record.receiving) {
            withContext(Dispatchers.IO) { resolveDestination(context, record) }
        } else {
            null
        }
        resolved = true
    }

    val errorText = if (record.failed) fileErrorText(record.errorCode, record.error) else null

    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheetState) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                // 路径和报错都可能很长（长文件名、多行错误），必须可滚动，否则会被面板高度截掉。
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 24.dp)
                .padding(bottom = 32.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                maxLines = 4,
                overflow = TextOverflow.Ellipsis,
            )
            DetailLine(stringResource(R.string.transfer_detail_state), state)
            DetailLine(
                stringResource(R.string.transfer_detail_size),
                humanSize(record.totalBytes).ifBlank { "-" },
            )
            DetailLine(stringResource(R.string.transfer_detail_time), fullStamp(record.createdAt))
            DetailLine(
                stringResource(R.string.transfer_detail_device),
                deviceName.ifBlank { record.deviceName.ifBlank { record.deviceId } },
            )
            Models.modeLabel(record.route).takeIf { it.isNotEmpty() }?.let {
                DetailLine(stringResource(R.string.transfer_detail_route), it)
            }
            if (record.receiving) {
                DetailLine(
                    label = stringResource(R.string.transfer_detail_local_path),
                    value = when {
                        !resolved -> "-"
                        destination == null -> stringResource(R.string.transfer_detail_not_recorded)
                        else -> destination!!.path
                    },
                    mono = true,
                )
                if (resolved && destination != null && !destination!!.exists) {
                    Text(
                        text = stringResource(R.string.transfer_detail_missing),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                // 下载记录也把电脑端来源带上，方便核对是哪个文件。
                val remote = storedName.ifBlank { remotePath(record) }
                if (remote.isNotBlank()) {
                    DetailLine(
                        label = stringResource(R.string.transfer_detail_remote_source),
                        value = remote,
                        mono = true,
                    )
                }
            } else {
                DetailLine(
                    label = stringResource(R.string.transfer_detail_remote_path),
                    value = storedName.ifBlank { "-" },
                    mono = true,
                )
            }
            errorText?.let {
                DetailLine(
                    label = stringResource(R.string.transfer_detail_error),
                    value = it,
                    mono = true,
                    valueColor = MaterialTheme.colorScheme.error,
                )
            }
        }
    }
}

/** A locally recorded download destination; [exists] is checked off the main thread. */
private data class LocalDestination(val path: String, val exists: Boolean)

private fun resolveDestination(
    context: android.content.Context,
    record: TransferRecord,
): LocalDestination? {
    val finalPath = record.finalPath.trim()
    if (finalPath.isNotEmpty()) {
        return LocalDestination(finalPath, File(finalPath).isFile)
    }
    val uri = record.targetUri.trim()
    if (uri.isEmpty()) return null
    val readable = runCatching {
        context.contentResolver.openFileDescriptor(android.net.Uri.parse(uri), "r")?.use { true } ?: false
    }.getOrDefault(false)
    return LocalDestination(uri, readable)
}

/** 左标签右值；值可换行并可长按选中复制（路径/报错经常需要复制）。 */
@Composable
private fun DetailLine(
    label: String,
    value: String,
    mono: Boolean = false,
    valueColor: Color = MaterialTheme.colorScheme.onSurface,
) {
    Row(modifier = Modifier.fillMaxWidth()) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(end = 16.dp),
        )
        SelectionContainer(modifier = Modifier.weight(1f)) {
            Text(
                text = value,
                style = MaterialTheme.typography.bodyMedium,
                fontFamily = if (mono) FontFamily.Monospace else null,
                color = valueColor,
            )
        }
    }
}

/**
 * 电脑端源文件路径：`sourcePath` 是相对 root 的，`rootId` 是 "root"（用户主目录）或单个盘符
 * （Windows 的 c/d/e）。拼出来给用户看时补上根前缀，避免出现 "root/home/user/..." 这种别扭的串。
 */
private fun remotePath(record: TransferRecord): String {
    val src = record.sourcePath.trim()
    if (src.isBlank()) return ""
    val root = record.rootId.trim()
    return when {
        root.isBlank() || root == "root" -> "/" + src.trimStart('/')
        root.length == 1 -> root.uppercase() + ":/" + src.trimStart('/')
        else -> "$root/$src"
    }
}

/** 完整时间，含秒：详情页需要能区分同一分钟内的多次重试。 */
private fun fullStamp(createdAt: Long): String {
    if (createdAt <= 0) return "-"
    return SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault()).format(Date(createdAt))
}
