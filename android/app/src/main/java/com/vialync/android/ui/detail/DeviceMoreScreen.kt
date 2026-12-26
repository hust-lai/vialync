package com.vialync.android.ui.detail

import android.content.Context
import android.widget.Toast
import androidx.annotation.DrawableRes
import androidx.annotation.StringRes
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Menu
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.zIndex
import com.vialync.android.R
import com.vialync.android.core.DeviceUi
import com.vialync.android.ui.devices.DevicesViewModel
import kotlinx.coroutines.launch
import kotlin.math.abs
import kotlin.math.roundToInt

/**
 * 设备详情页的「更多工具」：把四个快捷操作 + 重启/关机收在一页里。
 *
 * 顺序可调（右上角「调整顺序」→ 拖动右侧手柄 → 保存），保存在本机 SharedPreferences；
 * 重启/关机需要电脑端 Agent 先支持（方案讨论中），这里先以置灰行占位。
 */
@Composable
fun DeviceMoreScreen(
    vm: DevicesViewModel,
    deviceId: String,
    onBack: () -> Unit,
    onBrowse: () -> Unit,
    onUpload: () -> Unit,
    onPower: (String) -> Unit = {},
) {
    val ui by vm.ui.collectAsState()
    val device = ui.devices.find { it.id == deviceId }
    val fwd = ui.forwards[deviceId]
    val connected = fwd != null && fwd.state != "error"
    val persistent = fwd?.persistent == true
    val online = device?.online == true
    val busy = deviceId in ui.busyDevices
    val context = LocalContext.current

    // 与详情页一致：静默补一次设备列表，否则电脑端升级后版本号和 power.* 能力会一直是旧的。
    LaunchedEffect(deviceId) { vm.refreshIfStale() }
    LaunchedEffect(device?.id, device?.online, device?.capabilities) {
        device?.let { vm.probeLiveCaps(it) }
    }
    val liveCaps = ui.liveCaps[deviceId].orEmpty()
    val canBrowse = device?.canBrowse == true ||
        DeviceUi.CAP_FILE_RO in liveCaps || DeviceUi.CAP_FILE_RW in liveCaps
    val canUpload = device?.canUpload == true || DeviceUi.CAP_FILE_RW in liveCaps

    var order by remember { mutableStateOf(loadToolOrder(context)) }
    var editing by rememberSaveable { mutableStateOf(false) }
    var snapshot by remember { mutableStateOf(order) }

    // 拖拽排序：行按 index 绝对定位，移动的只是各自的 y 偏移，所以换位时有滑动动画，
    // 被拖动的那一行则直接跟手（不受换位动画影响）。
    val rowHeight = 52.dp
    val rowPx = with(LocalDensity.current) { rowHeight.toPx() }
    val scope = rememberCoroutineScope()
    var draggingId by remember { mutableStateOf<String?>(null) }
    var dragStartIndex by remember { mutableIntStateOf(0) }
    var dragOffset by remember { mutableFloatStateOf(0f) }
    // 松手后残余的不足一行的高度，用一小段动画归位，避免直接跳一格。
    var settlingId by remember { mutableStateOf<String?>(null) }
    var settleExtra by remember { mutableFloatStateOf(0f) }

    fun beginDrag(tool: MoreTool) {
        if (!editing) return
        draggingId = tool.id
        dragStartIndex = order.indexOf(tool)
        dragOffset = 0f
    }

    fun dragBy(tool: MoreTool, dy: Float) {
        if (draggingId != tool.id) return
        dragOffset += dy
        val from = order.indexOf(tool)
        // 目标位置始终以“起始位置 + 累计位移”计算，换位过程中不会被中间状态带偏。
        val target = (dragStartIndex + (dragOffset / rowPx).roundToInt())
            .coerceIn(0, order.lastIndex)
        if (target != from) {
            order = order.toMutableList().apply { add(target, removeAt(from)) }
        }
    }

    fun endDrag(tool: MoreTool) {
        if (draggingId != tool.id) return
        val fromY = dragStartIndex * rowPx + dragOffset
        val toY = order.indexOf(tool) * rowPx
        draggingId = null
        dragOffset = 0f
        val extra = fromY - toY
        if (abs(extra) < 1f) return
        settlingId = tool.id
        settleExtra = extra
        scope.launch {
            val anim = Animatable(extra)
            anim.animateTo(0f, tween(140)) { settleExtra = value }
            settlingId = null
            settleExtra = 0f
        }
    }

    fun explain(read: Boolean) {
        val res = when {
            device == null || !online -> R.string.detail_file_offline
            !canBrowse && !canUpload -> R.string.detail_file_unsupported
            read -> R.string.detail_file_read_disabled
            else -> R.string.detail_file_write_disabled
        }
        Toast.makeText(context, res, Toast.LENGTH_SHORT).show()
    }

    // 方案A：电脑端在注册能力里带上 power.reboot / power.shutdown，才允许点这两个入口。
    val rebootAllowed = device?.canReboot == true
    val shutdownAllowed = device?.canShutdown == true

    fun unavailable() {
        Toast.makeText(context, R.string.more_tool_unavailable, Toast.LENGTH_SHORT).show()
    }

    fun run(tool: MoreTool) {
        when (tool) {
            MoreTool.Download -> if (online && canBrowse) onBrowse() else explain(read = true)
            MoreTool.Upload -> if (online && canUpload) onUpload() else explain(read = false)
            MoreTool.Connect -> device?.let { vm.toggleForward(it, !connected) }
            MoreTool.Persistent -> device?.let { vm.togglePersistent(it, !persistent) }
            MoreTool.Reboot -> if (rebootAllowed) onPower("reboot") else unavailable()
            MoreTool.Shutdown -> if (shutdownAllowed) onPower("shutdown") else unavailable()
        }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            CenterAlignedTopAppBar(
                title = {
                    Text(
                        stringResource(R.string.more_tools_title),
                        fontSize = 20.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                },
                navigationIcon = {
                    if (editing) {
                        TextButton(onClick = {
                            order = snapshot
                            editing = false
                        }) { Text(stringResource(R.string.action_cancel)) }
                    } else {
                        IconButton(onClick = onBack) {
                            Icon(
                                Icons.AutoMirrored.Filled.ArrowBack,
                                contentDescription = stringResource(R.string.action_back),
                            )
                        }
                    }
                },
                actions = {
                    if (editing) {
                        TextButton(onClick = {
                            saveToolOrder(context, order)
                            editing = false
                        }) { Text(stringResource(R.string.action_save)) }
                    } else {
                        TextButton(onClick = {
                            snapshot = order
                            editing = true
                        }) { Text(stringResource(R.string.more_tools_reorder)) }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background,
                    titleContentColor = MaterialTheme.colorScheme.onBackground,
                    navigationIconContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                    actionIconContentColor = MaterialTheme.colorScheme.primary,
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
        ) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(rowHeight * order.size.toFloat()),
                ) {
                    // 排序时行在滑动，固定的分隔线会和行错位，干脆只在非编辑态画。
                    if (!editing) {
                        repeat(order.size - 1) { i ->
                            HorizontalDivider(
                                modifier = Modifier
                                    .offset(y = rowHeight * (i + 1))
                                    .padding(start = 52.dp),
                                color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f),
                            )
                        }
                    }
                    order.forEach { tool ->
                        // key(): 换位时移动的是同一个节点，指针手势才不会中途断开。
                        key(tool.id) {
                            val index = order.indexOf(tool)
                            val animatedIndex by animateFloatAsState(
                                targetValue = index.toFloat(),
                                animationSpec = tween(180),
                                label = "toolIndex",
                            )
                            val dragging = tool.id == draggingId
                            val y = when (tool.id) {
                                draggingId -> dragStartIndex * rowPx + dragOffset
                                settlingId -> index * rowPx + settleExtra
                                else -> animatedIndex * rowPx
                            }
                            ToolRow(
                                tool = tool,
                                enabled = when (tool) {
                                    MoreTool.Download -> online && canBrowse
                                    MoreTool.Upload -> online && canUpload
                                    MoreTool.Connect -> !busy && device != null
                                    MoreTool.Persistent -> !busy && device != null
                                    MoreTool.Reboot -> rebootAllowed
                                    MoreTool.Shutdown -> shutdownAllowed
                                },
                                status = when (tool) {
                                    MoreTool.Connect -> stringResource(
                                        if (connected) {
                                            R.string.more_tool_state_connected
                                        } else {
                                            R.string.more_tool_state_disconnected
                                        },
                                    )

                                    MoreTool.Persistent -> stringResource(
                                        if (persistent) {
                                            R.string.detail_persistent_on
                                        } else {
                                            R.string.detail_persistent_off
                                        },
                                    )

                                    else -> null
                                },
                                editing = editing,
                                dragging = dragging,
                                onRun = { if (!editing) run(tool) },
                                onDragStart = { beginDrag(tool) },
                                onDrag = { dragBy(tool, it) },
                                onDragEnd = { endDrag(tool) },
                                modifier = Modifier
                                    .offset { IntOffset(0, y.roundToInt()) }
                                    .zIndex(if (dragging) 1f else 0f),
                            )
                        }
                    }
                }
            }
        }
    }
}

/** One tool row: icon + label + current state + chevron (or a drag handle in reorder mode). */
@Composable
private fun ToolRow(
    tool: MoreTool,
    enabled: Boolean,
    status: String?,
    editing: Boolean,
    dragging: Boolean,
    onRun: () -> Unit,
    onDragStart: () -> Unit,
    onDrag: (Float) -> Unit,
    onDragEnd: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val rowHeight = 52.dp
    val contentColor = if (enabled) {
        MaterialTheme.colorScheme.onSurface
    } else {
        MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.45f)
    }
    val shape = RoundedCornerShape(12.dp)
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(rowHeight)
            // 拖起来的那一行浮在其它行之上：给一层背景 + 阴影，做出“卡片被拎起”的效果。
            .then(
                if (dragging) {
                    Modifier
                        .shadow(8.dp, shape)
                        .background(MaterialTheme.colorScheme.surface, shape)
                } else {
                    Modifier
                },
            )
            // Reorder mode disables running the action so a drag never triggers it by accident.
            .clickable(enabled = !editing) { onRun() }
            .padding(horizontal = 16.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            painter = painterResource(tool.icon),
            contentDescription = null,
            tint = contentColor,
            modifier = Modifier.size(22.dp),
        )
        Spacer(Modifier.width(14.dp))
        Text(
            stringResource(tool.label),
            style = MaterialTheme.typography.bodyLarge,
            color = contentColor,
        )
        Spacer(Modifier.weight(1f))
        if (status != null) {
            Text(
                status,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.width(6.dp))
        }
        if (editing) {
            Icon(
                Icons.Filled.Menu,
                contentDescription = stringResource(R.string.more_tools_reorder),
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier
                    .size(24.dp)
                    .pointerInput(tool.id) {
                        detectDragGestures(
                            onDragStart = { onDragStart() },
                            onDrag = { change, drag ->
                                change.consume()
                                onDrag(drag.y)
                            },
                            onDragEnd = onDragEnd,
                            onDragCancel = onDragEnd,
                        )
                    },
            )
        } else {
            Icon(
                Icons.AutoMirrored.Filled.KeyboardArrowRight,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.6f),
                modifier = Modifier.size(20.dp),
            )
        }
    }
}

/** All tools, in their default order. 详情页取前三项当快捷按钮，所以这里不是 private。 */
internal enum class MoreTool(
    val id: String,
    @StringRes val label: Int,
    @DrawableRes val icon: Int,
) {
    Download("download", R.string.detail_action_files, R.drawable.ic_action_download),
    Upload("upload", R.string.detail_action_upload, R.drawable.ic_action_upload),
    Connect("connect", R.string.detail_action_connect, R.drawable.ic_action_connect),
    Persistent("persistent", R.string.detail_action_persistent, R.drawable.ic_action_persistent),
    Reboot("reboot", R.string.more_tool_reboot, R.drawable.ic_action_restart),
    Shutdown("shutdown", R.string.more_tool_shutdown, R.drawable.ic_action_shutdown),
}

private const val PREFS = "more_tools"
private const val KEY_ORDER = "order"

/** Saved ids first, then any tool the saved order does not know yet (survives future additions). */
internal fun loadToolOrder(context: Context): List<MoreTool> {
    val saved = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        .getString(KEY_ORDER, null)
        .orEmpty()
        .split(',')
        .mapNotNull { id -> MoreTool.entries.firstOrNull { it.id == id } }
        .distinct()
    return saved + MoreTool.entries.filterNot { it in saved }
}

private fun saveToolOrder(context: Context, order: List<MoreTool>) {
    context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        .edit()
        .putString(KEY_ORDER, order.joinToString(",") { it.id })
        .apply()
}
