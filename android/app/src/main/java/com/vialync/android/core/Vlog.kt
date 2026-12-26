package com.vialync.android.core

import android.util.Log
import com.vialync.android.BuildConfig

/**
 * ANDROID-P2-07: the single log gate for app code.
 *
 * - Debug builds keep the existing breadcrumbs (device/path/state) because they are needed to
 *   diagnose "connected but stalls" reports locally. Tokens, passwords and keys must never be
 *   passed here even in debug.
 * - Release builds drop `d`/`i` entirely. Warnings/errors keep only a stable code: messages often
 *   embed device IDs, file paths, network identifiers or raw server errors, none of which belong in
 *   a release logcat. Notification-permission state is separate from service failures.
 */
object Vlog {

    /** null means "do not log"; release builds only keep warnings and their stable code. */
    internal fun infoMessage(debug: Boolean, message: String): String? = if (debug) message else null

    /**
     * Release output is the code alone. Even in debug the caller must keep tokens, passwords and
     * keys out of [detail]; the detail is only for local diagnosis.
     */
    internal fun warningMessage(debug: Boolean, code: String, detail: String): String =
        if (debug) "$code: $detail" else code

    fun d(tag: String, message: String) {
        val line = infoMessage(BuildConfig.DEBUG, message) ?: return
        Log.d(tag, line)
    }

    fun i(tag: String, message: String) {
        val line = infoMessage(BuildConfig.DEBUG, message) ?: return
        Log.i(tag, line)
    }

    fun w(tag: String, message: String, code: String = "operation_failed") {
        Log.w(tag, warningMessage(BuildConfig.DEBUG, code, message))
    }

    fun e(tag: String, message: String, code: String = "operation_failed", tr: Throwable? = null) {
        if (BuildConfig.DEBUG) Log.e(tag, "$code: $message", tr) else Log.e(tag, code)
    }
}
