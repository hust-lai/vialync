package com.vialync.android.system

import android.os.Build

/**
 * ANDROID-P2-09: the Go core AAR only ships arm64-v8a and x86_64. Checking before any Go class is touched
 * keeps a 32-bit device from crashing inside `System.loadLibrary` during Application startup; the UI shows a
 * blocking message instead.
 */
object NativeAbi {

    val supportedAbis: Set<String> = setOf("arm64-v8a", "x86_64")

    /** True when this device can load the bundled native core. */
    fun isSupported(): Boolean = firstSupportedAbi(Build.SUPPORTED_ABIS) != null
}

/** Pure helper (unit-testable on the JVM): returns the first supported ABI in device preference order. */
internal fun firstSupportedAbi(abis: Array<String>): String? =
    abis.firstOrNull { it in NativeAbi.supportedAbis }
