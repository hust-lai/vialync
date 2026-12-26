package com.vialync.android.core

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.annotation.RequiresApi
import goclient.Goclient
import goclient.SecretProtector
import java.nio.ByteBuffer
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * ANDROID-P3-01: seals high-value state with a non-exportable AndroidKeyStore AES/GCM-256 key.
 *
 * The key is usable without user authentication so BootReceiver/background restore still works.
 * Envelope layout: [version=1][ivLen][iv][ciphertext]; purpose is bound as GCM AAD. A missing alias,
 * invalidated key or tampered envelope throws, and the Go side turns that into a fail-closed safe
 * mode (never a fresh identity).
 */
class KeystoreSecretProtector : SecretProtector {

    @Throws(Exception::class)
    override fun seal(plaintext: ByteArray?, purpose: String?): ByteArray {
        requireNotNull(plaintext) { "plaintext is null" }
        val aad = requireNotNull(purpose) { "purpose is null" }.toByteArray(Charsets.UTF_8)
        val key = getOrCreateKey()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD(aad)
        val body = cipher.doFinal(plaintext)
        val iv = cipher.iv
        return ByteBuffer.allocate(2 + iv.size + body.size)
            .put(VERSION)
            .put(iv.size.toByte())
            .put(iv)
            .put(body)
            .array()
    }

    @Throws(Exception::class)
    override fun open(envelope: ByteArray?, purpose: String?): ByteArray {
        val data = requireNotNull(envelope) { "envelope is null" }
        val aad = requireNotNull(purpose) { "purpose is null" }.toByteArray(Charsets.UTF_8)
        require(data.size >= 3 && data[0] == VERSION) { "unsupported sealed envelope" }
        val ivLen = data[1].toInt() and 0xff
        require(ivLen in 12..32 && data.size > 2 + ivLen) { "invalid sealed envelope" }
        val iv = data.copyOfRange(2, 2 + ivLen)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, getExistingKey(), GCMParameterSpec(128, iv))
        cipher.updateAAD(aad)
        return cipher.doFinal(data, 2 + ivLen, data.size - 2 - ivLen)
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private fun getExistingKey(): SecretKey {
        val key = keyStore().getKey(KEY_ALIAS, null) as? SecretKey
        requireNotNull(key) { "Keystore alias is missing" }
        return key
    }

    private fun getOrCreateKey(): SecretKey {
        keyStore().getKey(KEY_ALIAS, null)?.let { return it as SecretKey }
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            // Background restore and BootReceiver must be able to open state without a prompt.
            .setUserAuthenticationRequired(false)
            .build()
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                generateKey(strongBoxSpec())
            } catch (_: StrongBoxUnavailableException) {
                generateKey(spec)
            }
        } else {
            generateKey(spec)
        }
    }

    @RequiresApi(Build.VERSION_CODES.P)
    private fun strongBoxSpec(): KeyGenParameterSpec =
        KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(false)
            .setIsStrongBoxBacked(true)
            .build()

    private fun generateKey(spec: KeyGenParameterSpec): SecretKey {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        generator.init(spec)
        return generator.generateKey()
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "vialync-secret-v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val VERSION: Byte = 1

        /** Installs the protector before any config/identity file is opened. */
        fun install() {
            Goclient.setSecretProtector(KeystoreSecretProtector())
        }

        /** Explicit recovery: delete the alias (callers must then clear/re-pair local credentials). */
        fun deleteAlias(): Boolean = runCatching {
            KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }.deleteEntry(KEY_ALIAS)
            true
        }.getOrDefault(false)
    }
}
