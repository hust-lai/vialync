package com.vialync.android.core

import android.content.Context
import android.util.Log
import com.vialync.android.BuildConfig
import goclient.Client
import goclient.Downloader
import goclient.EventListener
import goclient.FileSession
import goclient.FileUploader
import goclient.ForwardAuthorizer
import goclient.Goclient
import goclient.PathUploader
import com.vialync.android.remote.TargetMemory
import com.vialync.android.service.ApprovalCoordinator
import com.vialync.android.service.TunnelService
import com.vialync.android.transfer.TransferController
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.withContext

/** Two halves of a logout: local secrets cleared, and whether the CP actually revoked the token. */
data class LogoutOutcome(
    val localClean: Boolean,
    val remoteRevoked: Boolean,
    val remoteError: String,
)

/**
 * Kotlin bridge over the gomobile-bound goclient.Client.
 *
 * Every Go call that touches the network or blocks (login, forward lifecycle, restore) is wrapped
 * in Dispatchers.IO; the EventListener callback lands on a Go goroutine thread and is fanned out
 * through a SharedFlow that ViewModels and the foreground service collect on their own dispatchers.
 */
class GoClient(context: Context) {

    private val tag = "GoClient"
    private val appContext = context.applicationContext

    private val _events = MutableSharedFlow<TunnelEvent>(extraBufferCapacity = 256)
    val events: SharedFlow<TunnelEvent> = _events.asSharedFlow()

    private val listener = object : EventListener {
        override fun onTunnelState(deviceID: String?, state: String?, mode: String?, errMsg: String?) {
            Vlog.i(tag, "onTunnelState device=$deviceID state=$state mode=$mode err=$errMsg")
            _events.tryEmit(
                TunnelEvent(
                    deviceId = deviceID.orEmpty(),
                    state = state.orEmpty(),
                    mode = mode.orEmpty(),
                    errMsg = errMsg.orEmpty(),
                ),
            )
        }
    }

    init {
        // ANDROID-P2-07: the Go core defaults to Warn; only debug builds get the diagnostic fields.
        runCatching { Goclient.setDebugLogging(BuildConfig.DEBUG) }
    }

    val client: Client = Client(context.filesDir.absolutePath, listener)

    fun isNotLoggedInError(t: Throwable): Boolean = t is Exception && Goclient.errNotLoggedIn(t)

    /** Structured CP error code for t ("" when the failure has no code, e.g. network errors). */
    fun errorCode(t: Throwable): String = if (t is Exception) Goclient.errCode(t) else ""

    /** User-facing (localized) text for a failure thrown by the Go client. */
    fun errorText(t: Throwable): String = Models.friendlyError(errorCode(t), t.message ?: "未知错误")

    /** Non-fatal startup problems as a JSON array (ANDROID-P1-12); "[]" when startup was clean. */
    fun startupIssuesJSON(): String = client.startupIssuesJSON()

    /** True when startup state was untrusted: no tunnel may be opened and local writes are refused. */
    fun safeMode(): Boolean = client.safeMode()

    suspend fun login(email: String, password: String, createAccount: Boolean): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching { client.login(email, password, createAccount) }.also { r ->
                Vlog.i(tag, "login -> ${r.isSuccess} ${r.exceptionOrNull()?.message}")
                if (r.isSuccess) TransferController.onLogin()
            }
        }

    suspend fun logout(): Result<LogoutOutcome> = withContext(Dispatchers.IO) {
        val cleanupFailures = mutableListOf<Throwable>()
        fun cleanup(name: String, block: () -> Unit) {
            runCatching(block).onFailure {
                cleanupFailures += it
                Vlog.w(tag, "$name failed: ${it.message}", "logout_cleanup_failed")
            }
        }

        // A late tap must not approve a connection or credential after the account forwards stop.
        cleanup("approval cleanup") { ApprovalCoordinator.cancelAll(appContext) }
        // ANDROID-P1-06: fence off and cancel the local engine BEFORE the token is revoked, so no
        // worker can start a new tunnel while Go is tearing the account down.
        cleanup("prepareLogout") { TransferController.prepareLogout() }
        var result = runCatching {
            val r = client.logoutDetailed()
            LogoutOutcome(
                localClean = r.localClean,
                remoteRevoked = r.remoteRevoked,
                remoteError = r.remoteError.orEmpty(),
            )
        }.onFailure { Vlog.i(tag, "logout -> failed ${it.message}") }
        // Account-scoped local state goes regardless of the remote result (offline logout).
        cleanup("finishLogout") { TransferController.finishLogout(appContext) }
        cleanup("target memory") { TargetMemory.clearAll(appContext) }
        cleanup("service evaluation") { TunnelService.evaluate() }

        val outcome = result.getOrNull()
        if (outcome != null) {
            // Cleanup failures must not be swallowed: localClean=false drives the existing UI warning.
            result = Result.success(outcome.copy(localClean = outcome.localClean && cleanupFailures.isEmpty()))
        } else if (cleanupFailures.isNotEmpty()) {
            result.exceptionOrNull()?.let { failure -> cleanupFailures.forEach(failure::addSuppressed) }
        }
        result
    }

    /**
     * Changes the password through the versioned console API (ANDROID-P2-14). Returns true when the
     * CP invalidated the caller's token (reauth required); an old CP without the API is an error,
     * never a fallback.
     */
    suspend fun changePassword(oldPassword: String, newPassword: String): Result<Boolean> =
        withContext(Dispatchers.IO) {
            runCatching { client.changePassword(oldPassword, newPassword) }.also { r ->
                Vlog.i(tag, "changePassword -> ${r.isSuccess} reauth=${r.getOrNull()}")
            }
        }

    /** ANDROID-P3-03: explicit console origin; empty clears it (official CP derivation). */
    fun setConsoleBaseURL(raw: String): Result<Unit> =
        runCatching { client.setConsoleBaseURL(raw) }

    fun consoleBaseURL(): String = client.consoleBaseURL()

    suspend fun listDevices(): Result<List<DeviceUi>> = withContext(Dispatchers.IO) {
        runCatching { Models.parseDevices(client.listDevicesJSON()) }.also { r ->
            Vlog.i(tag, "listDevices -> ${r.getOrNull()?.size} devices ${r.exceptionOrNull()?.message}")
        }
    }

    fun listForwards(): List<ForwardInfo> = Models.parseForwards(client.listForwardsJSON())

    /**
     * Re-runs a failed forward's validation tunnel; used after a device that was offline shows up
     * online again, so the card stops showing the stale "设备已离线" error. Fire-and-forget: the
     * result arrives through [events] like any other tunnel state change.
     */
    suspend fun revalidateForward(deviceId: String) = withContext(Dispatchers.IO) {
        runCatching { client.revalidateForward(deviceId) }
            .onFailure { Vlog.w(tag, "revalidateForward $deviceId -> ${it.message}", "forward_revalidate_failed") }
    }

    fun persistentDeviceIds(): List<String> = Models.parseIds(client.persistentDevicesJSON())

    /**
     * Go's transfer history document (`{"version":1,"transfers":[...]}`). Go is the only writer;
     * callers parse it with `parseTransferHistory`.
     */
    fun listTransfersJSON(): String = client.listTransfersJSON()

    /** Closes every tracked file tunnel; idempotent (wired from TunnelService.onDestroy in M3). */
    fun closeAllFileSessions() = client.closeAllFileSessions()

    /** Registers the per-connection approval callback; null unregisters it during service teardown. */
    fun setForwardAuthorizer(authorizer: ForwardAuthorizer?) = client.setForwardAuthorizer(authorizer)

    /** Issues a short-lived forwarding credential after the Binder caller and user were approved. */
    fun issueForwardCredential(deviceId: String, clientNonce: String): String =
        client.issueForwardCredential(deviceId, clientNonce)

    /** Stops all loopback forwards when the owning Android service is destroyed. */
    fun stopAllForwards() = client.stopAllForwards()

    /**
     * Creates one batch uploader for [deviceId] with this client's CP address/token/Access Key.
     * [restart] = true discards the agent's partial file and resends from 0 ("send again");
     * false resumes from the agent's committed offset ("retry").
     * May perform a CP round-trip, so call it on Dispatchers.IO.
     */
    fun newUploaderForDevice(deviceId: String, transferId: String, restart: Boolean): FileUploader =
        client.newUploaderForDevice(deviceId, transferId, restart)

    /**
     * One single-file write into the agent's fixed upload root (`vialync`): the phone never chooses a
     * directory. [path] is the destination file name (no "/"), [fd] comes from
     * `ParcelFileDescriptor.detachFd()` and its ownership passes to Go.
     * May perform a CP round-trip, so call it on Dispatchers.IO.
     */
    fun newPathUploaderForDevice(
        deviceId: String,
        transferId: String,
        path: String,
        name: String,
        size: Long,
        mtimeUnix: Long,
        fd: Int,
    ): PathUploader = client.newPathUploaderForDevice(
        deviceId,
        transferId,
        path,
        name,
        size,
        mtimeUnix,
        fd,
    )

    /** Fetches a fresh Access Key after "access denied"; may block on the CP (use Dispatchers.IO). */
    fun refreshAccessKey(deviceId: String): String = client.refreshAccessKey(deviceId)

    /**
     * One download handle for [deviceId] (M2-3). Creating it may fetch the Access Key from the CP,
     * so call it on Dispatchers.IO. When the call succeeds Go takes ownership of [fd].
     */
    fun newDownloaderForDevice(
        deviceId: String,
        transferID: String,
        rootID: String,
        path: String,
        size: Long,
        startOffset: Long,
        fd: Int,
        targetURI: String,
        wantSHA256: Boolean,
    ): Downloader = client.newDownloaderForDevice(
        deviceId,
        transferID,
        rootID,
        path,
        size,
        startOffset,
        fd,
        targetURI,
        wantSHA256,
    )

    /** Records the committed on-device destination back into Go's receive history (ANDROID-P1-08). */
    fun updateTransferFinalPath(transferId: String, finalPath: String, targetUri: String) =
        client.updateTransferFinalPath(transferId, finalPath, targetUri)

    /**
     * One read-only browse handle for [deviceId] (M2). Creating it may fetch the Access Key from
     * the CP; calls block until the tunnel answers, so use them on Dispatchers.IO.
     */
    fun newFileSessionForDevice(deviceId: String): FileSession =
        client.newFileSessionForDevice(deviceId)

    /**
     * Live capability probe: opens a throwaway file session and returns the handshake capabilities
     * (`file.ro` / `file.rw`), or null when the tunnel/handshake fails.
     *
     * The CP only stores what the agent advertised at registration, and the registered set never
     * refreshes (the file-service switches reload roots in memory without re-registering). A
     * Windows agent that started before its receiving folder resolved therefore keeps looking
     * read-only there even though the handshake already serves a writable root — the handshake is
     * the authoritative answer for enabling 文件上传.
     */
    suspend fun probeFileCapabilities(deviceId: String): Set<String>? = withContext(Dispatchers.IO) {
        fun probe(): Set<String> {
            val s = client.newFileSessionForDevice(deviceId)
            try {
                s.connect()
                return Models.parseLimitsCapabilities(s.limits())
            } finally {
                runCatching { s.close() }
            }
        }
        val first = runCatching { probe() }
        val caps = first.getOrNull() ?: run {
            val t = first.exceptionOrNull()
            if (t == null || !t.message.orEmpty().lowercase().contains("access denied")) {
                Vlog.w(tag, "probeFileCapabilities $deviceId -> ${t?.message}", "capability_probe_failed")
                return@withContext null
            }
            // Same rotation fallback as a browse open: refresh the cached key and retry once.
            Vlog.w(tag, "probeFileCapabilities $deviceId access denied, refreshing key", "access_key_refresh")
            runCatching { client.refreshAccessKey(deviceId) }
            runCatching { probe() }.getOrElse { e ->
                Vlog.w(tag, "probeFileCapabilities $deviceId -> ${e.message}", "capability_probe_failed")
                return@withContext null
            }
        }
        Vlog.i(tag, "probeFileCapabilities $deviceId -> $caps")
        caps
    }

    /**
     * One-shot 重启/关机 request over a `power` session (方案A). Returns the agent's JSON receipt
     * ({"ok":true,"action":"reboot","delay_sec":2}). The agent ACKs first and executes after its grace
     * period, so a success here means "accepted", not "already down".
     *
     * Blocks on the tunnel (and possibly a CP round-trip for the Access Key): call from Dispatchers.IO.
     */
    suspend fun powerAction(deviceId: String, action: String): Result<String> =
        withContext(Dispatchers.IO) {
            runCatching { client.powerActionJSON(deviceId, action) }.also { r ->
                Vlog.i(tag, "powerAction $deviceId/$action -> ${r.isSuccess} ${r.exceptionOrNull()?.message}")
            }
        }

    suspend fun startForward(deviceId: String): Result<Int> = withContext(Dispatchers.IO) {
        runCatching { client.startForward(deviceId, 0).toInt() }.also { r ->
            Vlog.i(tag, "startForward $deviceId -> port ${r.getOrNull()} ${r.exceptionOrNull()?.message}")
        }
    }

    suspend fun stopForward(deviceId: String): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching { client.stopForward(deviceId) }.also { Vlog.i(tag, "stopForward $deviceId -> ${it.isSuccess}") }
    }

    suspend fun setPersistent(deviceId: String, persist: Boolean): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching { client.setPersistent(deviceId, persist) }.also { r ->
                Vlog.i(tag, "setPersistent $deviceId=$persist -> ${r.isSuccess} ${r.exceptionOrNull()?.message}")
            }
        }

    suspend fun restorePersistent(): Int = withContext(Dispatchers.IO) {
        val n = client.restorePersistent().toInt()
        Vlog.i(tag, "restorePersistent -> restored $n")
        n
    }

    suspend fun setControlPlane(addr: String): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching { client.setControlPlane(addr) }.also { Vlog.i(tag, "setControlPlane $addr -> ${it.isSuccess}") }
    }

    fun controlPlane(): String = client.controlPlane()

    fun isLoggedIn(): Boolean = client.isLoggedIn()

    fun email(): String = client.email()

    fun identityFingerprint(): String = client.identityFingerprint()
}
