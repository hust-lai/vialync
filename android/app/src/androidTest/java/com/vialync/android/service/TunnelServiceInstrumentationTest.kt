package com.vialync.android.service

import android.content.Intent
import android.os.SystemClock
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * ANDROID-P2-06 on-device checks: start/evaluate are idempotent, a refused foreground start is
 * observable and never reported as running, and teardown leaves no wake lock behind.
 */
@RunWith(AndroidJUnit4::class)
class TunnelServiceInstrumentationTest {

    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun startIsIdempotentAndStopLeavesNoWakeLock() {
        val intent = Intent(context, TunnelService::class.java)
        val first = TunnelService.start(context)
        val second = TunnelService.start(context)

        if (first.isFailure || second.isFailure) {
            // API 31+ may refuse an FGS start from an instrumentation/background process. That must
            // surface as lastStartError and must never flip the observable running flag.
            assertNotNull("a refused start must be observable", TunnelService.lastStartError)
            assertFalse(TunnelService.isRunning)
            return
        }

        assertTrue("service must report running after a successful start", awaitRunning(true))
        // evaluate() is the idle checkpoint: with no forwards/transfers it is supposed to stop the service
        // (the zombie-notification guard in maybeStopWhenIdle), so repeated calls must end in a clean stop
        // rather than keeping an idle service alive.
        repeat(10) { TunnelService.evaluate() }
        assertTrue("idle evaluate must stop the service", awaitRunning(false))
        assertFalse("idle stop must release the wake lock", TunnelService.wakeLockHeld)

        // The explicit stop path on a live service must also leave no wake lock behind.
        if (TunnelService.start(context).isFailure) return
        assertTrue("service must report running again", awaitRunning(true))
        context.stopService(intent)
        assertTrue("service must report stopped after stopService", awaitRunning(false))
        assertFalse("teardown must release the wake lock", TunnelService.wakeLockHeld)
    }

    private fun awaitRunning(expected: Boolean): Boolean {
        val deadline = SystemClock.uptimeMillis() + 5_000
        while (SystemClock.uptimeMillis() < deadline) {
            if (TunnelService.isRunning == expected) return true
            Thread.sleep(50)
        }
        return false
    }
}
