package com.vialync.android.system

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class NativeAbiTest {

    @Test
    fun acceptsArm64() {
        assertEquals("arm64-v8a", firstSupportedAbi(arrayOf("arm64-v8a")))
    }

    @Test
    fun acceptsX8664() {
        assertEquals("x86_64", firstSupportedAbi(arrayOf("x86_64")))
    }

    @Test
    fun rejects32BitOnlyDevice() {
        assertNull(firstSupportedAbi(arrayOf("armeabi-v7a", "armeabi", "x86")))
    }

    @Test
    fun returnsFirstSupportedInPreferenceOrder() {
        assertEquals("x86_64", firstSupportedAbi(arrayOf("armeabi-v7a", "x86_64", "arm64-v8a")))
    }
}
