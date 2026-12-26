package com.vialync.android.transfer

import java.util.Locale

fun humanSize(bytes: Long): String {
    if (bytes < 1024) return "$bytes B"
    val units = arrayOf("KB", "MB", "GB", "TB")
    var value = bytes.toDouble()
    var unit = -1
    while (value >= 1024 && unit < units.lastIndex) {
        value /= 1024
        unit++
    }
    return String.format(Locale.US, "%.1f %s", value, units[unit])
}

/** "12s", "1m 05s", "1h 02m" — used for the estimated remaining time of a transfer. */
fun humanDuration(seconds: Long): String {
    if (seconds <= 0) return "0s"
    if (seconds < 60) return "${seconds}s"
    if (seconds < 3600) return String.format(Locale.US, "%dm %02ds", seconds / 60, seconds % 60)
    return String.format(Locale.US, "%dh %02dm", seconds / 3600, (seconds % 3600) / 60)
}

/**
 * Maps the numeric file-error codes in Go's transfer history (fourth-round contract, agent-side
 * `clientcore.FileOpError`) to user-facing Chinese. Unknown codes keep the raw message so diagnosis
 * is still possible; an empty result means "no error".
 */
fun fileErrorText(code: Int, raw: String?): String? = when (code) {
    0 -> raw?.takeIf { it.isNotBlank() }
    9 -> "电脑端不支持文件功能，请升级电脑端 Agent"
    10 -> "电脑端未启用文件功能"
    11 -> "文件超过电脑端大小限制"
    12 -> "投递箱配额已满"
    13 -> "文件名不被电脑端接受"
    14 -> "续传偏移不合法"
    15 -> "文件校验失败（SHA 不一致）"
    16 -> "电脑端无法打开上传目录，请确认电脑端接收目录存在且可写"
    17 -> "文件协议错误"
    18 -> "同名文件仍在电脑端接收中，请稍后再试"
    19 -> "电脑端未开放该目录，或该路径不是文件"
    20 -> "该路径是快捷方式，已拒绝访问"
    21 -> "文件已不存在，请刷新后重试"
    22 -> "该目录只读，无法写入"
    23 -> "目标位置已存在同名文件或项目"
    24 -> "电脑端文件服务未就绪，请重新启动电脑端托盘或开启用户态文件服务后重试"
    25 -> "文件已被修改（版本冲突），请刷新后重试"
    26 -> "电脑上的文件已变化，请重新下载"
    27 -> "该位置已被电脑端策略禁止访问"
    else -> raw?.takeIf { it.isNotBlank() } ?: "文件传输失败（错误码 $code）"
}
