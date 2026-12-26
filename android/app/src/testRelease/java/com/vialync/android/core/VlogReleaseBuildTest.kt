package com.vialync.android.core

import com.vialync.android.BuildConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * ANDROID-P2-07: runs only in the release unit-test variant, where BuildConfig.DEBUG is false, and
 * proves the runtime gate drops info and strips warning details (paths/device IDs/raw errors).
 */
class VlogReleaseBuildTest {

    @Test
    fun releaseBuildNeverEmitsInfoOrSensitiveWarningDetails() {
        assertFalse(BuildConfig.DEBUG)
        assertNull(Vlog.infoMessage(BuildConfig.DEBUG, "device=abc path=/sdcard/DCIM/x.jpg"))
        assertEquals(
            "download_failed",
            Vlog.warningMessage(
                BuildConfig.DEBUG,
                "download_failed",
                "device=abc path=/sdcard/DCIM/x.jpg error=token expired",
            ),
        )
    }
}
