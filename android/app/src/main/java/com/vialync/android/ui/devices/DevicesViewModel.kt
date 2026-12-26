package com.vialync.android.ui.devices

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import com.vialync.android.R
import com.vialync.android.VialyncApp
import com.vialync.android.core.DeviceUi
import com.vialync.android.core.ForwardInfo
import com.vialync.android.core.TunnelEvent
import com.vialync.android.service.TunnelService
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

class DevicesViewModel(private val app: VialyncApp) : ViewModel() {

    data class UiState(
        val loading: Boolean = false,
        val devices: List<DeviceUi> = emptyList(),
        val forwards: Map<String, ForwardInfo> = emptyMap(),
        val error: String? = null,
        val busyDevices: Set<String> = emptySet(),
        /**
         * File capabilities read from the agent's handshake, per device, when the CP-advertised set
         * looked incomplete (the agent never re-registers after its file-service switches change).
         * Empty set = probed and confirmed. Cleared on every refresh so the next detail visit re-probes.
         */
        val liveCaps: Map<String, Set<String>> = emptyMap(),
    ) {
        /** Pull-to-refresh indicator: only after the first successful load (which uses a spinner). */
        val refreshing: Boolean get() = loading && devices.isNotEmpty()
    }

    private val _ui = MutableStateFlow(UiState())
    val ui: StateFlow<UiState> = _ui.asStateFlow()

    /**
     * One-shot "the persisted token is no longer valid" signal.
     *
     * This used to be a `UiState` flag, but the ViewModel is scoped to the Activity and outlives the
     * login screen: a flag left over from an expired session was still true when the next session
     * rendered, so the just-logged-in user was bounced straight back to the login screen (only a
     * process restart recovered). An event is consumed once and cannot be replayed into a new session.
     */
    private val _sessionExpired = MutableSharedFlow<Unit>(extraBufferCapacity = 1)
    val sessionExpired: SharedFlow<Unit> = _sessionExpired.asSharedFlow()

    /** Device IDs with a handshake probe in flight (main-thread only, like [probeLiveCaps]). */
    private val probing = mutableSetOf<String>()

    /** Wall-clock of the last successful device-list load; backs [refreshIfStale]'s throttle. */
    private var lastLoadedAt = 0L

    init {
        viewModelScope.launch {
            app.go.events.collect { ev ->
                if (ev.state == "stopped") {
                    syncForwards()
                } else {
                    _ui.update { s -> s.copy(forwards = s.forwards.updateOne(ev)) }
                }
            }
        }
    }

    fun refresh() = startRefresh(clearLiveCaps = true)

    /**
     * 进入详情 / 更多工具页时调用：设备列表（版本号、能力串）只在拉取时更新，电脑端升级或改了开关
     * 之后不刷新就会一直显示旧版本、按钮也停在旧的可用状态。这里静默补一次，并做几秒节流，避免
     * 来回进出详情页反复请求控制面。
     */
    fun refreshIfStale(maxAgeMs: Long = 5_000L) {
        if (_ui.value.loading) return
        if (System.currentTimeMillis() - lastLoadedAt < maxAgeMs) return
        startRefresh(clearLiveCaps = false)
    }

    private fun startRefresh(clearLiveCaps: Boolean) {
        viewModelScope.launch {
            // Manual refresh re-probes the handshake: the CP list is a registration-time snapshot,
            // so the tray switches may have moved since the last probe. A silent refresh keeps the
            // cached probe so entering a detail page does not open another tunnel.
            _ui.update {
                it.copy(
                    loading = true,
                    error = null,
                    liveCaps = if (clearLiveCaps) emptyMap() else it.liveCaps,
                )
            }
            app.go.listDevices()
                .onSuccess { devices ->
                    lastLoadedAt = System.currentTimeMillis()
                    _ui.update { it.copy(devices = devices) }
                    syncForwards()
                    revalidateStaleForwards(devices)
                }
                .onFailure { t ->
                    if (app.go.isNotLoggedInError(t)) {
                        _sessionExpired.tryEmit(Unit)
                    } else {
                        _ui.update { it.copy(error = app.go.errorText(t)) }
                    }
                }
            _ui.update { it.copy(loading = false) }
        }
    }

    /** 连接 switch: on = start (and keep the foreground service alive), off = full teardown. */
    fun toggleForward(device: DeviceUi, on: Boolean) {
        viewModelScope.launch {
            markBusy(device.id, true)
            try {
                _ui.update { it.copy(error = null) }
                val result: Result<*> = if (on) {
                    app.go.startForward(device.id)
                } else if (_ui.value.forwards[device.id]?.persistent == true) {
                    // Product rule: tearing down a persistent device also leaves the persistent set,
                    // otherwise the service/restore path would bring the tunnel back.
                    app.go.setPersistent(device.id, false)
                } else {
                    app.go.stopForward(device.id)
                }
                result.onFailure(::showFailure)
                syncForwards()
                if (on && result.isSuccess) startServiceIfNeeded()
            } finally {
                markBusy(device.id, false)
            }
        }
    }

    /** 常驻 checkbox: on = persistent set + probe loop + service restore, off = stop the forward. */
    fun togglePersistent(device: DeviceUi, on: Boolean) {
        viewModelScope.launch {
            markBusy(device.id, true)
            try {
                _ui.update { it.copy(error = null) }
                val result = app.go.setPersistent(device.id, on)
                result.onFailure(::showFailure)
                syncForwards()
                if (on && result.isSuccess) startServiceIfNeeded()
            } finally {
                markBusy(device.id, false)
            }
        }
    }

    /** Restarts a tunnel; a failed stop aborts the restart so the old forward is not double-started. */
    fun restartForward(device: DeviceUi) {
        viewModelScope.launch {
            markBusy(device.id, true)
            try {
                _ui.update { it.copy(error = null) }
                val persistent = _ui.value.forwards[device.id]?.persistent == true
                val stopped = app.go.stopForward(device.id)
                if (stopped.isFailure) {
                    showFailure(stopped.exceptionOrNull() ?: IllegalStateException("stop failed"))
                    syncForwards()
                    return@launch
                }
                val started = app.go.startForward(device.id)
                started.onFailure(::showFailure)
                if (started.isSuccess && persistent) {
                    app.go.setPersistent(device.id, true).onFailure(::showFailure)
                }
                syncForwards()
                if (started.isSuccess) startServiceIfNeeded()
            } finally {
                markBusy(device.id, false)
            }
        }
    }

    /**
     * ANDROID-P2-06: the service only starts when an operation actually succeeded and a forward
     * exists; a refused foreground start is reported instead of silently leaving the app frozen.
     */
    private fun startServiceIfNeeded() {
        if (app.go.listForwards().isEmpty()) return
        TunnelService.start(app).onFailure {
            _ui.update { it.copy(error = app.getString(R.string.service_start_failed)) }
        }
    }

    private fun showFailure(t: Throwable) {
        if (app.go.isNotLoggedInError(t)) {
            _sessionExpired.tryEmit(Unit)
        } else {
            _ui.update { it.copy(error = app.go.errorText(t)) }
        }
    }

    /**
     * The CP capability set is what the agent sent at registration and it is never refreshed, so a
     * Windows agent whose receiving folder only became available later still reports `file.ro`
     * alone and the app grays out 文件上传. Read the handshake instead: it carries the live set
     * (`file.rw` when a writable upload root is actually served). Probed once per device per
     * refresh, and only when the CP set is missing something the handshake might have.
     */
    fun probeLiveCaps(device: DeviceUi) {
        if (!device.online || (device.canBrowse && device.canUpload)) return
        if (device.id in _ui.value.liveCaps || !probing.add(device.id)) return
        viewModelScope.launch {
            val caps = app.go.probeFileCapabilities(device.id)
            probing.remove(device.id)
            if (caps != null) {
                _ui.update { it.copy(liveCaps = it.liveCaps + (device.id to caps)) }
            }
        }
    }

    private fun syncForwards() {
        _ui.update { it.copy(forwards = app.go.listForwards().associateBy { f -> f.deviceId }) }
    }

    /**
     * A device that dropped offline leaves its non-persistent forward stuck in `error` with a
     * "device offline" message, and nothing re-checks it. On every refresh, re-run validation for
     * forwards whose device is online again so the card reflects the current device instead of the
     * stale failure. The state (and the error text) is updated through [GoClient.events].
     */
    private fun revalidateStaleForwards(devices: List<DeviceUi>) {
        val online = devices.filter { it.online }.map { it.id }.toSet()
        _ui.value.forwards.values
            .filter { it.deviceId in online && it.state == "error" }
            .forEach { stale ->
                viewModelScope.launch { app.go.revalidateForward(stale.deviceId) }
            }
    }

    private fun markBusy(deviceId: String, busy: Boolean) {
        _ui.update {
            it.copy(busyDevices = if (busy) it.busyDevices + deviceId else it.busyDevices - deviceId)
        }
    }

    companion object {
        val Factory: ViewModelProvider.Factory = viewModelFactory {
            initializer { DevicesViewModel(this[ViewModelProvider.AndroidViewModelFactory.APPLICATION_KEY] as VialyncApp) }
        }
    }
}

private fun Map<String, ForwardInfo>.updateOne(ev: TunnelEvent): Map<String, ForwardInfo> {
    val cur = this[ev.deviceId] ?: return this
    return this + (
        ev.deviceId to cur.copy(
            state = ev.state,
            mode = ev.mode.ifBlank { cur.mode },
            lastError = ev.errMsg.ifBlank { cur.lastError },
        )
    )
}
