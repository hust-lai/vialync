package com.vialync.android.service

import android.content.Context
import android.content.Intent
import android.graphics.Typeface
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import com.vialync.android.R
import java.text.DateFormat
import java.util.Date

class TunnelApprovalActivity : ComponentActivity() {
    private var requestId: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            window.setHideOverlayWindows(true)
        }
        setFinishOnTouchOutside(false)
        // API 36 predictive back bypasses Activity.onBackPressed; a deny-by-default callback keeps
        // the approval dialog from being dismissed into an implicit approval.
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                complete(approved = false)
            }
        })
        showRequest(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        showRequest(intent)
    }

    private fun showRequest(source: Intent) {
        val id = source.getStringExtra(EXTRA_REQUEST_ID)
        val approval = id?.let { ApprovalCoordinator.pendingRequest(it) }
        if (id == null || approval == null) {
            finish()
            return
        }
        requestId = id

        val padding = dp(24)
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(padding, padding, padding, padding)
        }
        content.addView(TextView(this).apply {
            text = getString(
                if (approval.kind == ApprovalKind.RAW_TCP) {
                    R.string.approval_raw_title
                } else {
                    R.string.approval_credential_title
                },
            )
            textSize = 22f
            setTypeface(typeface, Typeface.BOLD)
        })
        content.addView(TextView(this).apply {
            text = getString(
                if (approval.kind == ApprovalKind.RAW_TCP) {
                    R.string.approval_raw_description
                } else {
                    R.string.approval_credential_description
                },
            )
            textSize = 15f
            setPadding(0, dp(12), 0, dp(20))
        })

        addDetail(content, getString(R.string.approval_device, approval.deviceId))
        addDetail(
            content,
            getString(
                R.string.approval_port,
                approval.localPort?.toString() ?: getString(R.string.approval_not_applicable),
            ),
        )
        addDetail(
            content,
            getString(
                R.string.approval_peer,
                approval.peer?.takeIf { it.isNotBlank() }
                    ?: getString(R.string.approval_not_applicable),
            ),
        )
        addDetail(
            content,
            getString(R.string.approval_time, formatTime(approval.requestedAtEpochMs)),
        )
        approval.clientNonce?.let { nonce ->
            addDetail(content, getString(R.string.approval_nonce, nonce))
        }

        val buttons = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, dp(24), 0, 0)
        }
        val buttonParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        buttons.addView(Button(this).apply {
            text = getString(R.string.approval_deny)
            filterTouchesWhenObscured = true
            layoutParams = buttonParams
            setOnClickListener { complete(approved = false) }
        })
        buttons.addView(Button(this).apply {
            text = getString(R.string.approval_allow)
            filterTouchesWhenObscured = true
            layoutParams = LinearLayout.LayoutParams(buttonParams).apply { leftMargin = dp(12) }
            setOnClickListener { complete(approved = true) }
        })
        content.addView(buttons)

        setContentView(ScrollView(this).apply { addView(content) })
    }

    private fun addDetail(parent: LinearLayout, value: String) {
        parent.addView(TextView(this).apply {
            text = value
            textSize = 16f
            setPadding(0, dp(6), 0, dp(6))
            setTextIsSelectable(true)
        })
    }

    private fun complete(approved: Boolean) {
        val id = requestId ?: return
        requestId = null
        if (approved) {
            ApprovalCoordinator.approve(this, id)
        } else {
            ApprovalCoordinator.reject(this, id)
        }
        finish()
    }

    private fun formatTime(epochMs: Long): String = DateFormat.getDateTimeInstance(
        DateFormat.MEDIUM,
        DateFormat.MEDIUM,
    ).format(Date(epochMs))

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    companion object {
        private const val EXTRA_REQUEST_ID = "approval_request_id"

        fun createIntent(context: Context, requestId: String): Intent =
            Intent(context, TunnelApprovalActivity::class.java).apply {
                putExtra(EXTRA_REQUEST_ID, requestId)
                data = Uri.Builder()
                    .scheme("vialync")
                    .authority("approval")
                    .appendPath(requestId)
                    .build()
                addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP or
                        Intent.FLAG_ACTIVITY_CLEAR_TOP,
                )
            }
    }
}
