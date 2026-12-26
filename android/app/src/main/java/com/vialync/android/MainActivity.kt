package com.vialync.android

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.launch
import com.vialync.android.remote.GoFileBrowser
import com.vialync.android.remote.GoRemoteDownloader
import com.vialync.android.remote.TargetMemory
import com.vialync.android.system.KeepAlive
import com.vialync.android.system.NativeAbi
import com.vialync.android.transfer.PathUploadController
import com.vialync.android.ui.detail.DeviceDetailScreen
import com.vialync.android.ui.detail.DeviceMoreScreen
import com.vialync.android.ui.devices.DevicesScreen
import com.vialync.android.ui.devices.DevicesViewModel
import com.vialync.android.ui.files.RemoteBrowserScreen
import com.vialync.android.ui.login.LoginScreen
import com.vialync.android.ui.settings.AccountSettingsScreen
import com.vialync.android.ui.settings.SettingsScreen
import com.vialync.android.ui.theme.BrandGreenSoft
import com.vialync.android.ui.theme.VialyncTheme

class MainActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val app = application as VialyncApp
        setContent {
            VialyncTheme {
                if (NativeAbi.isSupported()) {
                    VialyncRoot(app)
                } else {
                    UnsupportedAbiScreen()
                }
            }
        }
    }
}

/**
 * ANDROID-P2-09: blocking screen for devices that cannot load the bundled native core (the app ships only
 * arm64-v8a/x86_64). Rendering this never touches a Go class, so the process stays alive to explain why.
 */
@Composable
private fun UnsupportedAbiScreen() {
    androidx.compose.foundation.layout.Column(
        modifier = Modifier.padding(24.dp),
    ) {
        Text(
            text = stringResource(R.string.unsupported_abi_title),
            style = MaterialTheme.typography.headlineSmall,
        )
        Text(
            text = stringResource(R.string.unsupported_abi_message),
            modifier = Modifier.padding(top = 12.dp),
        )
    }
}

@Composable
private fun VialyncRoot(app: VialyncApp) {
    var loggedIn by remember { mutableStateOf(app.go.isLoggedIn()) }
    if (!loggedIn) {
        LoginScreen(go = app.go, onLoggedIn = { loggedIn = true })
    } else {
        MainScreen(app = app, onLoggedOut = { loggedIn = false })
    }
}

@Composable
private fun MainScreen(app: VialyncApp, onLoggedOut: () -> Unit) {
    var tab by remember { mutableIntStateOf(0) }
    var detailDevice by remember { mutableStateOf<String?>(null) }
    var moreDevice by remember { mutableStateOf<String?>(null) }
    var browseDevice by remember { mutableStateOf<String?>(null) }
    var accountOpen by remember { mutableStateOf(false) }
    val vm: DevicesViewModel = viewModel(factory = DevicesViewModel.Factory)
    val ui by vm.ui.collectAsState()

    // The ViewModel is Activity-scoped and outlives the login screen, so the device list is loaded
    // here — once per entry into this screen — instead of in its init: a session started after an
    // expiry then refreshes with the new token instead of keeping the previous session's state.
    LaunchedEffect(Unit) { vm.refresh() }
    // A stale token ends the session no matter which screen is showing; the event is only delivered
    // to a live collector, so an expiry from a previous session can never bounce a fresh login.
    LaunchedEffect(vm) {
        vm.sessionExpired.collect { onLoggedOut() }
    }

    // In-app upload: pick any files from the system picker; they land in the computer agent's single
    // fixed upload directory (the phone never chooses a folder).
    var uploadDevice by remember { mutableStateOf<String?>(null) }
    val uploadPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenMultipleDocuments(),
    ) { uris ->
        val deviceId = uploadDevice
        uploadDevice = null
        if (deviceId != null && uris.isNotEmpty()) {
            val deviceName = ui.devices.find { it.id == deviceId }?.name?.ifBlank { deviceId } ?: deviceId
            PathUploadController.upload(app, app.go, deviceId, deviceName, uris)
        }
    }

    // 重启/关机：确认弹窗 + 一次性 "power" 会话（方案A）。放在路由 return 之前，任何页面都能弹。
    var powerRequest by remember { mutableStateOf<Pair<String, String>?>(null) }
    val scope = rememberCoroutineScope()
    powerRequest?.let { (deviceId, action) ->
        val name = ui.devices.find { it.id == deviceId }?.name?.ifBlank { deviceId } ?: deviceId
        val reboot = action == "reboot"
        val title = stringResource(
            if (reboot) R.string.power_confirm_title_reboot else R.string.power_confirm_title_shutdown,
        )
        val body = stringResource(
            if (reboot) R.string.power_confirm_body_reboot else R.string.power_confirm_body_shutdown,
            name,
        )
        val sent = stringResource(
            if (reboot) R.string.power_sent_reboot else R.string.power_sent_shutdown,
        )
        androidx.compose.material3.AlertDialog(
            onDismissRequest = { powerRequest = null },
            title = { Text(title) },
            text = { Text(body) },
            confirmButton = {
                TextButton(onClick = {
                    powerRequest = null
                    scope.launch {
                        app.go.powerAction(deviceId, action)
                            .onSuccess {
                                Toast.makeText(app, sent, Toast.LENGTH_LONG).show()
                            }
                            .onFailure { t ->
                                Toast.makeText(app, t.message ?: "操作失败", Toast.LENGTH_LONG).show()
                            }
                    }
                }) { Text(stringResource(R.string.power_confirm_action)) }
            },
            dismissButton = {
                TextButton(onClick = { powerRequest = null }) {
                    Text(stringResource(R.string.action_cancel))
                }
            },
        )
    }

    val notifPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {}
    LaunchedEffect(Unit) {
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(app, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    if (accountOpen) {
        BackHandler { accountOpen = false }
        AccountSettingsScreen(
            app = app,
            onBack = { accountOpen = false },
            onLoggedOut = onLoggedOut,
        )
        return
    }

    browseDevice?.let { deviceId ->
        BackHandler { browseDevice = null }
        val deviceName = ui.devices.find { it.id == deviceId }?.name?.ifBlank { deviceId } ?: deviceId
        DeviceFilesScreen(
            app = app,
            deviceId = deviceId,
            deviceName = deviceName,
            onClose = { browseDevice = null },
        )
        return
    }

    // 更多工具页叠在详情页之上：从它打开文件浏览后返回仍回到这里。
    moreDevice?.let { deviceId ->
        BackHandler { moreDevice = null }
        DeviceMoreScreen(
            vm = vm,
            deviceId = deviceId,
            onBack = { moreDevice = null },
            onBrowse = { browseDevice = deviceId },
            onUpload = {
                uploadDevice = deviceId
                uploadPicker.launch(arrayOf("*/*"))
            },
            onPower = { action -> powerRequest = deviceId to action },
        )
        return
    }

    detailDevice?.let { deviceId ->
        BackHandler { detailDevice = null }
        DeviceDetailScreen(
            vm = vm,
            deviceId = deviceId,
            onBack = { detailDevice = null },
            onBrowse = { browseDevice = deviceId },
            onUpload = {
                uploadDevice = deviceId
                uploadPicker.launch(arrayOf("*/*"))
            },
            onMore = { moreDevice = deviceId },
            onPower = { action -> powerRequest = deviceId to action },
        )
        return
    }

    KeepAlivePrompt()

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        bottomBar = {
            NavigationBar(
                containerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                tonalElevation = 0.dp,
            ) {
                // 站点主题是黑 + 绿：选中项用近黑文字/图标并加粗，指示器用品牌绿的浅色调。
                val itemColors = NavigationBarItemDefaults.colors(
                    selectedIconColor = MaterialTheme.colorScheme.onSurface,
                    selectedTextColor = MaterialTheme.colorScheme.onSurface,
                    indicatorColor = BrandGreenSoft,
                    unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                    unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                NavigationBarItem(
                    selected = tab == 0,
                    onClick = { tab = 0 },
                    colors = itemColors,
                    icon = { Icon(Icons.AutoMirrored.Filled.List, contentDescription = null) },
                    label = {
                        Text(
                            stringResource(R.string.devices_title),
                            fontWeight = if (tab == 0) FontWeight.Bold else FontWeight.Normal,
                        )
                    },
                )
                NavigationBarItem(
                    selected = tab == 1,
                    onClick = { tab = 1 },
                    colors = itemColors,
                    icon = { Icon(Icons.Filled.Settings, contentDescription = null) },
                    label = {
                        Text(
                            stringResource(R.string.settings_title),
                            fontWeight = if (tab == 1) FontWeight.Bold else FontWeight.Normal,
                        )
                    },
                )
            }
        },
    ) { padding ->
        androidx.compose.foundation.layout.Box(Modifier.padding(padding)) {
            when (tab) {
                0 -> DevicesScreen(
                    vm = vm,
                    onOpenDetail = { detailDevice = it },
                )
                else -> SettingsScreen(
                    app = app,
                    onOpenAccount = { accountOpen = true },
                )
            }
        }
    }
}

/**
 * Remote browser for one device (M2-3): browsing restores the folder last used for this device and
 * every row can be queued for download.
 */
@Composable
private fun DeviceFilesScreen(
    app: VialyncApp,
    deviceId: String,
    deviceName: String,
    onClose: () -> Unit,
) {
    val context = LocalContext.current
    val browser = remember(deviceId) { GoFileBrowser(app.go, deviceId) }
    val downloader = remember(deviceId) { GoRemoteDownloader(deviceId, deviceName) }
    val initial = remember(deviceId) { TargetMemory.get(context, deviceId) }
    RemoteBrowserScreen(
        title = deviceName,
        browser = browser,
        initial = initial,
        downloader = downloader,
        onClose = onClose,
        onPick = null,
    )
}

/**
 * One-shot-per-launch prompt when the app is not exempt from battery optimizations.
 *
 * On several OEM ROMs (Meizu/Flyme in particular) the process is frozen shortly after leaving the
 * foreground even with a running foreground service; the loopback listener then stops accepting
 * connections, which surfaces in Termius as "connection reset by peer" while the app still shows
 * "connected". Prompting here is the only point where the user can fix it before hitting that.
 */
@Composable
private fun KeepAlivePrompt() {
    val context = LocalContext.current
    var show by rememberSaveable { mutableStateOf(!KeepAlive.isBatteryWhitelisted(context)) }
    if (!show) return

    AlertDialog(
        onDismissRequest = { show = false },
        title = { Text(stringResource(R.string.keepalive_alert_title)) },
        text = { Text(stringResource(R.string.keepalive_alert_body)) },
        confirmButton = {
            TextButton(onClick = {
                show = false
                KeepAlive.requestBatteryWhitelist(context)
            }) { Text(stringResource(R.string.keepalive_action_enable)) }
        },
        dismissButton = {
            TextButton(onClick = { show = false }) {
                Text(stringResource(R.string.keepalive_action_later))
            }
        },
    )
}
