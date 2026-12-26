package com.vialync.android.share

import android.content.Intent
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.vialync.android.MainActivity
import com.vialync.android.R
import com.vialync.android.VialyncApp
import com.vialync.android.core.DeviceUi
import com.vialync.android.ui.components.HostAvatar
import com.vialync.android.ui.components.MonoChip
import com.vialync.android.ui.components.SectionCard
import com.vialync.android.ui.theme.VialyncTheme
import com.vialync.android.transfer.TransferController
import com.vialync.android.transfer.humanSize
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Share-sheet entry point (M0-2):
 *   parse ACTION_SEND → snapshot into cache while the grant is valid → pick a device → enqueue.
 *
 * The durable queue is drained by the transfer engine in M1; today the entry is recorded and the
 * user is told it was queued. No network call happens here on purpose.
 */
class HandleShareActivity : ComponentActivity() {

    /** Snapshots this screen owns until the durable queue takes them; see [onDestroy]. */
    private val ownershipLock = Any()
    private var ownedFiles: List<SharedFile> = emptyList()
    private var handedOff = false
    private var destroyed = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val app = application as VialyncApp
        val incoming = intent
        setContent {
            VialyncTheme {
                ShareScreen(
                    app = app,
                    intent = incoming,
                    onFiles = { synchronized(ownershipLock) { ownedFiles = it } },
                    onHandedOff = {
                        synchronized(ownershipLock) {
                            if (destroyed) {
                                false
                            } else {
                                handedOff = true
                                ownedFiles = emptyList()
                                true
                            }
                        }
                    },
                    onDone = { finish() },
                )
            }
        }
    }

    /**
     * Destroying the screen also destroys its transient grant and its cache snapshots. The intake
     * coroutine is cancelled with the composition (its streams are closed by the intake guard), and
     * anything it already copied is removed here unless the queue owns it.
     */
    override fun onDestroy() {
        // Mark the screen gone before the enqueue coroutine can claim the snapshots. A write that
        // finished concurrently removes its queue entry again (see ShareScreen).
        val toDelete = synchronized(ownershipLock) {
            destroyed = true
            if (handedOff) emptyList() else ownedFiles.also { ownedFiles = emptyList() }
        }
        super.onDestroy()
        ShareIntake.deleteSnapshots(this, toDelete)
    }
}

@Composable
private fun ShareScreen(
    app: VialyncApp,
    intent: Intent,
    onFiles: (List<SharedFile>) -> Unit,
    onHandedOff: () -> Boolean,
    onDone: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var loading by remember { mutableStateOf(true) }
    var files by remember { mutableStateOf<List<SharedFile>>(emptyList()) }
    var errors by remember { mutableStateOf<List<String>>(emptyList()) }
    var devices by remember { mutableStateOf<List<DeviceUi>>(emptyList()) }
    var selectedId by remember { mutableStateOf<String?>(null) }
    var loggedIn by remember { mutableStateOf(app.go.isLoggedIn()) }
    var busy by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(intent) {
        if (!loggedIn) {
            loading = false
            return@LaunchedEffect
        }
        val uris = ShareIntake.extractUris(intent)
        if (uris.isEmpty()) {
            message = context.getString(R.string.share_no_files)
            loading = false
            return@LaunchedEffect
        }
        val result = ShareIntake.snapshot(context, uris)
        files = result.files
        onFiles(result.files)
        errors = result.errors
        val list = app.go.listDevices().getOrElse { emptyList() }
        devices = list.sortedByDescending { it.online }
        selectedId = devices.firstOrNull { it.online }?.id ?: devices.firstOrNull()?.id
        loading = false
    }

    Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(
            modifier = Modifier.fillMaxSize().padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    stringResource(R.string.share_title),
                    style = MaterialTheme.typography.headlineSmall,
                    modifier = Modifier.weight(1f),
                )
                IconButton(onClick = onDone) {
                    Icon(Icons.Filled.Close, contentDescription = stringResource(R.string.action_cancel))
                }
            }

            when {
                !loggedIn -> NotLoggedIn(onLogin = {
                    context.startActivity(Intent(context, MainActivity::class.java))
                    onDone()
                })

                loading -> Row(
                    modifier = Modifier.fillMaxWidth().padding(top = 24.dp),
                    horizontalArrangement = Arrangement.Center,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    CircularProgressIndicator(modifier = Modifier.size(22.dp), strokeWidth = 2.dp)
                    Spacer(Modifier.size(10.dp))
                    Text(stringResource(R.string.share_reading), style = MaterialTheme.typography.bodyMedium)
                }

                else -> Column(
                    modifier = Modifier.weight(1f).verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    message?.let { Text(it, color = MaterialTheme.colorScheme.onSurfaceVariant) }

                    if (files.isNotEmpty()) {
                        Text(stringResource(R.string.share_files), style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.primary)
                        SectionCard {
                            files.forEach { f ->
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                                ) {
                                    Column(Modifier.weight(1f)) {
                                        Text(f.name, style = MaterialTheme.typography.bodyLarge, maxLines = 1)
                                        Text(
                                            humanSize(f.size),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            fontFamily = FontFamily.Monospace,
                                        )
                                    }
                                    MonoChip(
                                        stringResource(
                                            if (f.seekable) R.string.share_resumable else R.string.share_stream,
                                        ),
                                    )
                                }
                            }
                        }
                    }

                    if (errors.isNotEmpty()) {
                        SectionCard {
                            Text(
                                stringResource(R.string.share_errors),
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.error,
                            )
                            errors.forEach { e ->
                                Text(e, style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.error,
                                    fontFamily = FontFamily.Monospace)
                            }
                        }
                    }

                    if (files.isNotEmpty()) {
                        Text(stringResource(R.string.share_devices), style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.primary)
                        if (devices.isEmpty()) {
                            Text(stringResource(R.string.share_no_device),
                                color = MaterialTheme.colorScheme.onSurfaceVariant)
                        } else {
                            SectionCard {
                                devices.forEach { d ->
                                    DeviceRow(
                                        device = d,
                                        selected = selectedId == d.id,
                                        onSelect = { selectedId = d.id },
                                    )
                                }
                            }
                        }
                    }
                }
            }

            Button(
                onClick = {
                    val id = selectedId ?: return@Button
                    busy = true
                    scope.launch {
                        try {
                            val account = ShareQueue.normalizeAccount(app.go.email())
                            if (account.isBlank()) {
                                Toast.makeText(context, R.string.share_enqueue_failed, Toast.LENGTH_LONG).show()
                                busy = false
                                return@launch
                            }
                            val transferId = withContext(Dispatchers.IO) {
                                ShareQueue.enqueue(
                                    context = context,
                                    accountId = account,
                                    deviceId = id,
                                    deviceName = devices.firstOrNull { it.id == id }?.name ?: id,
                                    files = files,
                                )
                            }
                            // The screen may have been destroyed while the write was in flight; then its
                            // snapshots were already deleted, so the just-written entry must go too.
                            if (!onHandedOff()) {
                                withContext(Dispatchers.IO) { ShareQueue.remove(context, account, transferId) }
                                return@launch
                            }
                            TransferController.kick()
                            Toast.makeText(context, R.string.share_enqueued, Toast.LENGTH_SHORT).show()
                            onDone()
                        } catch (e: CancellationException) {
                            throw e
                        } catch (_: Exception) {
                            // The queue write failed: nothing was evicted, the snapshots are still
                            // owned by this screen, and the user can try again.
                            busy = false
                            Toast.makeText(context, R.string.share_enqueue_failed, Toast.LENGTH_LONG).show()
                        }
                    }
                },
                enabled = !loading && files.isNotEmpty() && selectedId != null && !busy,
                modifier = Modifier.fillMaxWidth().height(50.dp),
            ) {
                Text(
                    if (busy) stringResource(R.string.share_enqueueing) else stringResource(R.string.share_enqueue),
                )
            }
        }
    }
}

@Composable
private fun DeviceRow(device: DeviceUi, selected: Boolean, onSelect: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .clickable(onClick = onSelect)
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        HostAvatar(label = device.name.ifBlank { device.id }, online = device.online, size = 40.dp)
        Column(Modifier.weight(1f)) {
            Text(device.name.ifBlank { device.id }, style = MaterialTheme.typography.titleSmall)
            Text(
                "${device.os}/${device.arch} · " + stringResource(
                    if (device.online) R.string.device_online else R.string.device_offline,
                ),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontFamily = FontFamily.Monospace,
            )
        }
        RadioButton(selected = selected, onClick = onSelect)
    }
}

@Composable
private fun NotLoggedIn(onLogin: () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(stringResource(R.string.share_not_logged_in), color = MaterialTheme.colorScheme.onSurfaceVariant)
        Button(onClick = onLogin, modifier = Modifier.fillMaxWidth().height(50.dp)) {
            Text(stringResource(R.string.share_login))
        }
    }
}
