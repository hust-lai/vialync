package com.vialync.android.service

import android.app.Service
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Binder
import android.os.IBinder
import android.os.Process
import com.vialync.android.VialyncApp

/** Signature-protected Binder endpoint for issuing user-approved, short-lived credentials. */
class TunnelAuthService : Service() {
    private val binder = object : ITunnelAuth.Stub() {
        override fun issueCredential(deviceId: String?, clientNonce: String?): String {
            val callerPackages = validateCaller()
            require(!deviceId.isNullOrBlank()) { "deviceId is required" }
            require(!clientNonce.isNullOrBlank()) { "clientNonce is required" }

            val approved = ApprovalCoordinator.requestCredential(
                context = this@TunnelAuthService,
                deviceId = deviceId,
                clientNonce = clientNonce,
                callerPackages = callerPackages.joinToString(),
            )
            if (!approved) {
                throw SecurityException("Credential request was rejected, cancelled, or timed out")
            }
            return (application as VialyncApp).go.issueForwardCredential(deviceId, clientNonce)
        }
    }

    override fun onBind(intent: Intent?): IBinder = binder

    /** Defense in depth in addition to the manifest signature permission. */
    private fun validateCaller(): List<String> {
        val callingUid = Binder.getCallingUid()
        val callerPackages = packageManager.getPackagesForUid(callingUid)
            ?.takeIf { it.isNotEmpty() }
            ?: throw SecurityException("Calling UID has no packages")
        if (packageManager.checkSignatures(callingUid, Process.myUid()) != PackageManager.SIGNATURE_MATCH) {
            throw SecurityException("Calling UID signature does not match")
        }
        val matchingPackages = callerPackages.filter {
            packageManager.checkSignatures(it, packageName) == PackageManager.SIGNATURE_MATCH
        }
        if (matchingPackages.isEmpty()) {
            throw SecurityException("Calling package signature does not match")
        }
        return matchingPackages
    }
}
