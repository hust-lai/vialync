package com.vialync.android.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** ANDROID-P2-07: release logcat must never carry paths, device IDs or raw errors. */
class VlogPolicyTest {

    private val canary =
        "device=3f0c9a1e-aaaa-bbbb-cccc-0123456789ab path=/sdcard/DCIM/secret.jpg " +
            "cp_error=token expired for session abc123"

    @Test
    fun releaseDropsInfoEntirely() {
        assertNull(Vlog.infoMessage(debug = false, canary))
    }

    @Test
    fun debugKeepsNonSecretBreadcrumbs() {
        assertEquals(canary, Vlog.infoMessage(debug = true, canary))
    }

    @Test
    fun releaseWarningKeepsOnlyThePublicCode() {
        val line = Vlog.warningMessage(debug = false, code = "download_failed", detail = canary)
        assertEquals("download_failed", line)
        assertFalse(line.contains("/sdcard"))
        assertFalse(line.contains("3f0c9a1e"))
        assertFalse(line.contains("abc123"))
    }

    @Test
    fun debugWarningStillCarriesTheCodePrefix() {
        val line = Vlog.warningMessage(debug = true, code = "download_failed", detail = canary)
        assertTrue(line.startsWith("download_failed: "))
        assertTrue(line.contains("path=/sdcard/DCIM/secret.jpg"))
    }
}
