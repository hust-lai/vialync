package com.vialync.android.core

import org.json.JSONArray
import org.json.JSONObject

data class DeviceUi(
    val id: String,
    val name: String,
    val os: String,
    val arch: String,
    val version: String,
    val online: Boolean,
    val alias: String,
    val lastSeen: Long,
    val lastUse: Long,
    val boundBySelf: Boolean,
    /**
     * Capabilities advertised by the agent (via CP `LIST_DEVICES`). `null` means the CP did not
     * send the field at all — an old control plane — in which case file entries must stay hidden
     * (release-order constraint: CP → agent → app).
     */
    val capabilities: Set<String>? = null,
) {
    /** Agent accepts files into its inbox (阶段 1 capability). */
    val canInboxWrite: Boolean get() = capabilities?.contains(CAP_INBOX_WRITE) == true

    /** Agent exposes read-only or read-write file browsing (M2). */
    val canBrowse: Boolean
        get() = capabilities?.let { CAP_FILE_RO in it || CAP_FILE_RW in it } == true

    /** Agent exposes the single writable upload root (`file.rw`); write permission may be off. */
    val canUpload: Boolean get() = capabilities?.contains(CAP_FILE_RW) == true

    /** Agent accepts a "power" session for a reboot (`power.reboot`). */
    val canReboot: Boolean get() = capabilities?.contains(CAP_POWER_REBOOT) == true

    /** Agent accepts a "power" session for a shutdown (`power.shutdown`). */
    val canShutdown: Boolean get() = capabilities?.contains(CAP_POWER_SHUTDOWN) == true

    companion object {
        const val CAP_INBOX_WRITE = "inbox.write"
        const val CAP_FILE_RO = "file.ro"
        const val CAP_FILE_RW = "file.rw"
        const val CAP_POWER_REBOOT = "power.reboot"
        const val CAP_POWER_SHUTDOWN = "power.shutdown"
    }
}

data class ForwardInfo(
    val deviceId: String,
    val localPort: Int,
    val persistent: Boolean,
    val state: String,
    val mode: String,
    val lastError: String,
)

data class TunnelEvent(
    val deviceId: String,
    val state: String,
    val mode: String,
    val errMsg: String,
)

object Models {

    fun parseDevices(json: String): List<DeviceUi> = runCatching {
        val arr = JSONArray(json)
        buildList {
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                add(
                    DeviceUi(
                        id = o.optString("id"),
                        name = o.optString("name"),
                        os = o.optString("os"),
                        arch = o.optString("arch"),
                        version = o.optString("version"),
                        online = o.optBoolean("online"),
                        alias = o.optString("alias"),
                        lastSeen = o.optLong("last_seen"),
                        lastUse = o.optLong("last_use"),
                        boundBySelf = o.optBoolean("bound_by_self"),
                        capabilities = parseCapabilities(o),
                    ),
                )
            }
        }
    }.getOrDefault(emptyList())

    /**
     * Capabilities of a file-handshake limits document (`{"capabilities":["file.ro",…]}`, see
     * `FileSession.limits()`). Empty when the document is blank/unparsable.
     */
    fun parseLimitsCapabilities(json: String): Set<String> {
        if (json.isBlank()) return emptySet()
        return runCatching {
            val arr = JSONObject(json).optJSONArray("capabilities") ?: return emptySet()
            buildSet {
                for (i in 0 until arr.length()) {
                    arr.optString(i).takeIf { it.isNotBlank() }?.let(::add)
                }
            }
        }.getOrDefault(emptySet())
    }

    /**
     * Tolerant capabilities parser for the not-yet-final CP payload (M0-5 aligns the exact shape):
     * accepts either `["inbox.write"]` or `{"inbox.write": true}`. Returns null only when the key
     * is absent/null, which callers treat as "unknown → hide the file entry".
     */
    private fun parseCapabilities(o: JSONObject): Set<String>? {
        if (!o.has("capabilities") || o.isNull("capabilities")) return null
        return when (val v = o.opt("capabilities")) {
            is JSONArray -> buildSet {
                for (i in 0 until v.length()) {
                    v.optString(i).takeIf { it.isNotBlank() }?.let(::add)
                }
            }

            is JSONObject -> buildSet {
                v.keys().forEach { key ->
                    if (v.optBoolean(key)) add(key)
                }
            }

            else -> null
        }
    }

    fun parseForwards(json: String): List<ForwardInfo> = runCatching {
        val arr = JSONArray(json)
        buildList {
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                add(
                    ForwardInfo(
                        deviceId = o.optString("device_id"),
                        localPort = o.optInt("local_port"),
                        persistent = o.optBoolean("persistent"),
                        state = o.optString("state"),
                        mode = o.optString("mode"),
                        lastError = o.optString("last_error"),
                    ),
                )
            }
        }
    }.getOrDefault(emptyList())

    fun parseIds(json: String): List<String> = runCatching {
        val arr = JSONArray(json)
        buildList {
            for (i in 0 until arr.length()) {
                add(arr.optString(i))
            }
        }
    }.getOrDefault(emptyList())

    fun stateLabel(state: String): String = when (state) {
        "listening" -> "监听中"
        "connected" -> "已连接"
        "reconnecting" -> "重连中"
        "error" -> "错误"
        "stopped" -> "已停止"
        else -> state
    }

    fun modeLabel(mode: String): String = when (mode) {
        "p2p" -> "P2P 直连"
        "relay" -> "中继"
        "relay-self" -> "本机中继"
        else -> ""
    }

    /**
     * Maps a structured Control-Plane error code (see goclient.ErrCode) to user-facing Chinese text.
     * Falls back to the raw message when the error carries no code (network/transport failures).
     */
    fun friendlyError(code: String, raw: String): String = when (code) {
        "not_logged_in" -> "登录已失效，请重新登录"
        "access_denied" -> "访问密钥已失效或已轮换，请重试"
        "device_offline" -> "设备已离线"
        "concurrent_relay_limit" -> "并发中继数已达上限，请先断开其他设备"
        "banned" -> "账号已被封禁，请联系管理员"
        "geo_blocked" -> "该设备所在地区受合规限制，无法连接"
        "sec_pw_required" -> "该设备需要安全密码"
        "identity_mismatch" -> "设备身份不匹配，请重新绑定"
        "internal" -> "服务端内部错误，请稍后重试"
        else -> raw
    }

    /**
     * Best-effort localization for asynchronous tunnel errors emitted by the Go layer, which carry
     * only a message string. Unrecognized messages are returned unchanged (they usually contain the
     * original technical detail that is useful for diagnosis).
     */
    fun friendlyTunnelError(raw: String): String {
        if (raw.isBlank()) return raw
        val s = raw.lowercase()
        return when {
            "concurrent relay limit" in s -> "并发中继数已达上限，请先断开其他设备"
            "monthly relay traffic" in s -> "本月中继流量已用尽"
            "not logged in" in s -> "登录已失效，请重新登录"
            "device not found or offline" in s -> "设备已离线"
            "invalid join token" in s -> "中继校验失败，请重试"
            "access key" in s || "access denied" in s -> "访问密钥已失效，请重试"
            "relay denied" in s -> "中继连接被拒绝"
            "geo" in s -> "该设备所在地区受合规限制"
            "deadline exceeded" in s || "timeout" in s || "timed out" in s -> "连接超时，请检查网络后重试"
            else -> raw
        }
    }
}
