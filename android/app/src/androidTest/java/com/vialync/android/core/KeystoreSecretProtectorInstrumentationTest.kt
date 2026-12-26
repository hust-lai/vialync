package com.vialync.android.core

import goclient.Goclient
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** ANDROID-P3-01 on-device: the real AndroidKeyStore key seals/opens and binds the purpose. */
class KeystoreSecretProtectorInstrumentationTest {

    @Test
    fun appInstalledTheProtectorAndGoLibraryLoaded() {
        // VialyncApp.onCreate registers the protector before opening state; this also proves the
        // gomobile JNI library is present and callable on the device ABI.
        assertTrue(Goclient.secretProtectionEnabled())
    }

    @Test
    fun realKeystoreSealOpenBindsPurposeAndRejectsTampering() {
        val protector = KeystoreSecretProtector()
        val plain = "identity-canary".toByteArray(Charsets.UTF_8)

        val sealed = protector.seal(plain, "identity")
        assertFalse("envelope must not contain plaintext", sealed.contentEquals(plain))
        assertArrayEquals(plain, protector.open(sealed, "identity"))

        assertThrows(Exception::class.java) { protector.open(sealed, "secrets.yaml") }

        val tampered = sealed.copyOf()
        tampered[tampered.size - 1] = (tampered.last().toInt() xor 0x01).toByte()
        assertThrows(Exception::class.java) { protector.open(tampered, "identity") }
    }
}
