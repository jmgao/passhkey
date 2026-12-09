package dev.passhkey.plugin

import android.app.Dialog
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.os.Handler
import android.os.Looper
import android.text.BidiFormatter
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.StyleSpan
import android.text.style.TypefaceSpan
import android.util.TypedValue
import android.view.Gravity
import android.view.MotionEvent
import android.view.ViewGroup
import android.view.Window
import android.view.WindowManager
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.fragment.app.FragmentActivity
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Hardened native review dialog shown before BiometricPrompt for private-key imports so
 * attestation warnings, protection mode, desktop identity, and the full SHA-256 fingerprint
 * are never truncated by `BiometricPrompt.setSubtitle()`.
 */
internal object ImportReviewDialog {
    private const val APPROVE_TAP_LOCKOUT_MS = 600L

    private val COLOR_SURFACE_CONTAINER = Color.parseColor("#1e2027")
    private val COLOR_SURFACE_HIGH = Color.parseColor("#282a32")
    private val COLOR_SURFACE_HIGHEST = Color.parseColor("#333640")
    private val COLOR_ON_SURFACE = Color.parseColor("#e4e2e9")
    private val COLOR_ON_SURFACE_VARIANT = Color.parseColor("#c4c6d0")
    private val COLOR_OUTLINE_VARIANT = Color.parseColor("#44474f")
    private val COLOR_PRIMARY = Color.parseColor("#a8c7fa")
    private val COLOR_ON_PRIMARY = Color.parseColor("#062e6f")
    private val COLOR_ERROR_CONTAINER = Color.parseColor("#93000a")
    private val COLOR_ON_ERROR_CONTAINER = Color.parseColor("#ffdad6")
    private val COLOR_GREEN_FG = Color.parseColor("#66d98a")
    private val COLOR_GREEN_BG = Color.argb(51, 46, 160, 67)
    private val COLOR_GREEN_BORDER = Color.argb(115, 102, 217, 138)
    private val COLOR_RED_FG = Color.parseColor("#ff8982")
    private val COLOR_RED_BG = Color.argb(51, 239, 83, 80)
    private val COLOR_RED_BORDER = Color.argb(128, 255, 137, 130)

    /**
     * Show the review dialog on the UI thread and return a cancellation closure.
     */
    fun show(
        activity: FragmentActivity,
        algorithmName: String,
        mode: String,
        desktop: String,
        fingerprintSha256: String,
        unverifiedHardware: Boolean,
        invalidateOnEnrollment: Boolean,
        expiresAt: Long,
        onApprove: () -> Unit,
        onCancel: (String) -> Unit,
    ): () -> Unit {
        val completed = AtomicBoolean(false)
        val mainHandler = Handler(Looper.getMainLooper())
        var dialogRef: Dialog? = null
        var countdownRunnable: Runnable? = null
        var unlockRunnable: Runnable? = null

        fun cleanup() {
            countdownRunnable?.let { mainHandler.removeCallbacks(it) }
            unlockRunnable?.let { mainHandler.removeCallbacks(it) }
            runCatching { dialogRef?.dismiss() }
            dialogRef = null
        }

        fun finishApprove() {
            if (completed.compareAndSet(false, true)) {
                cleanup()
                onApprove()
            }
        }

        fun finishCancel(reason: String) {
            if (completed.compareAndSet(false, true)) {
                cleanup()
                onCancel(reason)
            }
        }

        val cancelFn: () -> Unit = {
            if (Looper.myLooper() == Looper.getMainLooper()) {
                finishCancel("Import cancelled")
            } else {
                mainHandler.post { finishCancel("Import cancelled") }
            }
        }

        activity.runOnUiThread {
            if (completed.get()) return@runOnUiThread
            if (activity.isFinishing || activity.isDestroyed) {
                finishCancel("Import cancelled")
                return@runOnUiThread
            }
            if (remainingMillis(expiresAt) <= 0L) {
                finishCancel("Import expired")
                return@runOnUiThread
            }
            val bidi = BidiFormatter.getInstance()
            val wrappedDesktop = bidi.unicodeWrap(desktop)
            val wrappedAlgorithm = bidi.unicodeWrap(algorithmName)

            fun dp(value: Int): Int =
                TypedValue.applyDimension(
                    TypedValue.COMPLEX_UNIT_DIP,
                    value.toFloat(),
                    activity.resources.displayMetrics,
                ).toInt()

            fun roundedRect(fill: Int, stroke: Int, strokeWidthPx: Int, radiusDp: Float) =
                GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    setColor(fill)
                    if (strokeWidthPx > 0) setStroke(strokeWidthPx, stroke)
                    cornerRadius = TypedValue.applyDimension(
                        TypedValue.COMPLEX_UNIT_DIP,
                        radiusDp,
                        activity.resources.displayMetrics,
                    )
                }

            fun marginTop(topDp: Int) = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(topDp) }

            fun makeLabeledLine(label: String, value: String, mono: Boolean = false) =
                TextView(activity).apply {
                    val sb = SpannableStringBuilder()
                    sb.append(label)
                    sb.setSpan(StyleSpan(Typeface.BOLD), 0, label.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                    val start = sb.length
                    sb.append(value)
                    if (mono) {
                        sb.setSpan(TypefaceSpan("monospace"), start, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                    }
                    text = sb
                    setTextColor(COLOR_ON_SURFACE)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
                    layoutParams = marginTop(4)
                }

            var lockoutActive = true
            var approveBtnRef: Button? = null
            val unlock = Runnable {
                lockoutActive = false
                if (!completed.get()) {
                    approveBtnRef?.isEnabled = true
                    approveBtnRef?.alpha = 1f
                }
            }
            fun lockApprove() {
                mainHandler.removeCallbacks(unlock)
                lockoutActive = true
                approveBtnRef?.isEnabled = false
                approveBtnRef?.alpha = 0.55f
            }
            fun armLockout() {
                lockApprove()
                if (!completed.get()) {
                    mainHandler.postDelayed(unlock, APPROVE_TAP_LOCKOUT_MS)
                }
            }

            val dialog = object : Dialog(activity) {
                override fun dispatchTouchEvent(ev: MotionEvent): Boolean {
                    if (shouldBlockTouch(ev)) return false
                    return super.dispatchTouchEvent(ev)
                }

                override fun onWindowFocusChanged(hasFocus: Boolean) {
                    super.onWindowFocusChanged(hasFocus)
                    if (completed.get()) return
                    if (hasFocus) armLockout() else lockApprove()
                }
            }
            dialog.requestWindowFeature(Window.FEATURE_NO_TITLE)
            dialog.setCancelable(true)
            dialog.setCanceledOnTouchOutside(false)
            dialog.window?.apply {
                applyOverlayProtection()
                addFlags(WindowManager.LayoutParams.FLAG_DIM_BEHIND)
                setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            }

            val scroll = ScrollView(activity).apply {
                isFillViewport = false
                layoutParams = FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                )
            }

            val card = LinearLayout(activity).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(22), dp(22), dp(22), dp(20))
                background = roundedRect(
                    COLOR_SURFACE_HIGH,
                    Color.argb(24, 255, 255, 255),
                    dp(1),
                    24f,
                )
            }

            val headerRow = LinearLayout(activity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            val titleTv = TextView(activity).apply {
                text = "Import $wrappedAlgorithm key?"
                setTextColor(COLOR_ON_SURFACE)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 19f)
                setTypeface(null, Typeface.BOLD)
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginEnd = dp(8)
                }
            }
            val countdownTv = TextView(activity).apply {
                val rem = (remainingMillis(expiresAt) / 1000L).coerceAtLeast(0L)
                text = "Expires in ${rem}s"
                setTextColor(COLOR_ON_SURFACE_VARIANT)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                setTypeface(null, Typeface.BOLD)
                setPadding(dp(10), dp(4), dp(10), dp(4))
                background = roundedRect(COLOR_SURFACE_HIGHEST, COLOR_OUTLINE_VARIANT, dp(1), 999f)
            }
            headerRow.addView(titleTv)
            headerRow.addView(countdownTv)
            card.addView(headerRow)

            val clientChip = TextView(activity).apply {
                text = "Client: $wrappedDesktop"
                setTextColor(COLOR_GREEN_FG)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                setTypeface(null, Typeface.BOLD)
                setPadding(dp(10), dp(4), dp(10), dp(4))
                background = roundedRect(COLOR_GREEN_BG, COLOR_GREEN_BORDER, dp(1), 999f)
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                ).apply { topMargin = dp(10) }
            }
            card.addView(clientChip)

            if (unverifiedHardware) {
                val warnBanner = TextView(activity).apply {
                    text = "Warning: Desktop is not verifying hardware attestation (--no-verify-hardware)"
                    setTextColor(COLOR_RED_FG)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
                    setTypeface(null, Typeface.BOLD)
                    setPadding(dp(12), dp(10), dp(12), dp(10))
                    background = roundedRect(COLOR_RED_BG, COLOR_RED_BORDER, dp(1), 12f)
                    layoutParams = marginTop(12)
                }
                card.addView(warnBanner)
            }

            val detailsBox = LinearLayout(activity).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(14), dp(12), dp(14), dp(12))
                background = roundedRect(COLOR_SURFACE_CONTAINER, COLOR_OUTLINE_VARIANT, dp(1), 16f)
                layoutParams = marginTop(14)
            }
            detailsBox.addView(makeLabeledLine("Mode: ", mode))
            val enrollment = if (invalidateOnEnrollment) "Invalidates on new biometric" else "Allows new biometrics"
            detailsBox.addView(makeLabeledLine("Enrollment: ", enrollment))
            detailsBox.addView(makeLabeledLine("From: ", wrappedDesktop))
            detailsBox.addView(makeLabeledLine("Fingerprint: ", "SHA256:$fingerprintSha256", mono = true))
            card.addView(detailsBox)

            val btnRow = LinearLayout(activity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                layoutParams = marginTop(18)
            }
            val denyBtn = object : Button(activity) {
                override fun onFilterTouchEventForSecurity(event: MotionEvent): Boolean =
                    !isTouchObscured(event) && super.onFilterTouchEventForSecurity(event)
            }.apply {
                text = "Deny"
                isAllCaps = false
                filterTouchesWhenObscured = true
                setTextColor(COLOR_ON_ERROR_CONTAINER)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.5f)
                setTypeface(null, Typeface.BOLD)
                minHeight = dp(46)
                minimumHeight = dp(46)
                background = roundedRect(COLOR_ERROR_CONTAINER, Color.TRANSPARENT, 0, 999f)
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginEnd = dp(10)
                }
                setOnClickListener { finishCancel("Import declined") }
            }
            val approveBtn = object : Button(activity) {
                override fun onFilterTouchEventForSecurity(event: MotionEvent): Boolean =
                    !isTouchObscured(event) && super.onFilterTouchEventForSecurity(event)
            }.apply {
                text = "Approve with Biometrics"
                isAllCaps = false
                filterTouchesWhenObscured = true
                isEnabled = false
                alpha = 0.55f
                setTextColor(COLOR_ON_PRIMARY)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.5f)
                setTypeface(null, Typeface.BOLD)
                minHeight = dp(46)
                minimumHeight = dp(46)
                background = roundedRect(COLOR_PRIMARY, Color.TRANSPARENT, 0, 999f)
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 2f)
                setOnClickListener {
                    if (!lockoutActive) finishApprove()
                }
            }
            approveBtnRef = approveBtn
            btnRow.addView(denyBtn)
            btnRow.addView(approveBtn)
            card.addView(btnRow)

            scroll.addView(card)
            dialog.setContentView(scroll)
            dialog.window?.setLayout(
                (activity.resources.displayMetrics.widthPixels * 0.92f).toInt(),
                ViewGroup.LayoutParams.WRAP_CONTENT,
            )
            dialog.setOnCancelListener { finishCancel("Import cancelled") }

            val tick = object : Runnable {
                override fun run() {
                    if (completed.get()) return
                    val remMs = remainingMillis(expiresAt)
                    if (remMs <= 0L) {
                        finishCancel("Import expired")
                        return
                    }
                    countdownTv.text = "Expires in ${remMs / 1000L}s"
                    mainHandler.postDelayed(this, 500L)
                }
            }
            countdownRunnable = tick
            unlockRunnable = unlock
            dialogRef = dialog
            try {
                dialog.show()
                mainHandler.post(tick)
                armLockout()
            } catch (e: Exception) {
                finishCancel("Could not open import review: ${e.message}")
            }
        }

        return cancelFn
    }
}
