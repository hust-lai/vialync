package com.vialync.android.ui.settings

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * R-P3-02 static regression: the password input branch returns before AccountSettingsScreen's own
 * SecureScreen call, so protection must be applied inside ChangePasswordScreen itself.
 *
 * This is a source-level guard, not a Compose/Activity UI dynamic verification.
 */
class ChangePasswordSecureScreenTest {
    @Test
    fun changePasswordScreenAppliesFlagSecureBeforeRenderingInputs() {
        val relative = "src/main/java/com/vialync/android/ui/settings/AccountSettingsScreen.kt"
        val candidates = listOf(
            File(relative),                         // Gradle module working dir: android/app
            File("app/$relative"),                 // Android root: android
            File("android/app/$relative"),         // repository root: vialync
        )
        val source = candidates.firstOrNull { it.isFile }
            ?: error("AccountSettingsScreen.kt not found from ${File("").absolutePath}")
        val text = source.readText()
        val functionStart = text.indexOf("private fun ChangePasswordScreen(")
        assertTrue("ChangePasswordScreen must exist", functionStart >= 0)
        val nextFunction = text.indexOf("\n@Composable", functionStart + 1)
        val body = text.substring(functionStart, if (nextFunction > functionStart) nextFunction else text.length)
        val secureAt = body.indexOf("SecureScreen()")
        val passwordAt = body.indexOf("PasswordVisualTransformation()")
        assertTrue("ChangePasswordScreen must call SecureScreen", secureAt >= 0)
        assertTrue("password field anchor must exist", passwordAt >= 0)
        assertTrue("SecureScreen must precede password input composition", secureAt < passwordAt)
    }
}
