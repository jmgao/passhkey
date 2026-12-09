package dev.passhkey.plugin

import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.BidiFormatter
import android.text.InputType
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.TextUtils
import android.text.style.StyleSpan
import android.text.style.TypefaceSpan
import android.util.Log
import android.util.TypedValue
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.widget.doAfterTextChanged
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.lang.ref.WeakReference

/**
 * Standalone translucent native Material 3 popup Activity for SSH sign-in verification.
 *
 * Launches directly over the user's current app or home screen (independent of `MainActivity` and
 * excluded from Recents), hosts `BiometricPrompt` directly, and finishes back to the previous app
 * once approved, denied, cancelled, or expired.
 */
class SignApprovalActivity : AppCompatActivity() {
    private data class QueuedApproval(
        val requestHandle: String,
        val autoApprove: Boolean,
    )

    private val uiScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val countdownHandler = Handler(Looper.getMainLooper())
    private val pendingQueue = ArrayDeque<QueuedApproval>()

    private var stateDir: String = ""
    private var currentHandle: String = ""
    private var activeLoadingHandle: String = ""
    private var loadGeneration: Long = 0L
    private var loadJob: Job? = null
    private var currentExpiresAt: Long = 0L
    private var isVerifiedNewHost: Boolean = false
    private var isBusy: Boolean = false
    private var cancelBiometric: (() -> Unit)? = null
    private var approveLockoutActive: Boolean = false
    private var wasPaused: Boolean = false
    @Volatile private var isStartedVisible: Boolean = false

    private var rootContainer: FrameLayout? = null
    private var cardContainer: LinearLayout? = null
    private var countdownView: TextView? = null
    private var queueBadgeView: TextView? = null
    private var serverNameInput: EditText? = null
    private var approveBtn: Button? = null
    private var denyBtn: Button? = null

    private val approveUnlockRunnable = Runnable {
        approveLockoutActive = false
        if (!isBusy) {
            approveBtn?.isEnabled = true
            approveBtn?.alpha = 1f
        }
    }

    private val countdownTick = object : Runnable {
        override fun run() {
            val now = System.currentTimeMillis() / 1000L
            val remaining = currentExpiresAt - now
            if (currentExpiresAt > 0L && remaining <= 0L) {
                advanceQueueOrFinish()
                return
            }
            countdownView?.text = "Expires in ${remaining.coerceAtLeast(0L)}s"
            countdownHandler.postDelayed(this, 500L)
        }
    }

    private fun lockApprove() {
        countdownHandler.removeCallbacks(approveUnlockRunnable)
        approveLockoutActive = true
        approveBtn?.isEnabled = false
        approveBtn?.alpha = 0.55f
    }

    private fun armApproveLockout() {
        lockApprove()
        countdownHandler.postDelayed(approveUnlockRunnable, APPROVE_TAP_LOCKOUT_MS)
    }

    override fun dispatchTouchEvent(ev: MotionEvent): Boolean {
        if (shouldBlockTouch(ev)) return false
        return super.dispatchTouchEvent(ev)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        window.applyOverlayProtection()
        super.onCreate(savedInstanceState)
        WindowCompat.setDecorFitsSystemWindows(window, false)

        val root = FrameLayout(this).apply {
            setBackgroundColor(Color.TRANSPARENT)
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            )
        }
        rootContainer = root
        setContentView(root)

        ViewCompat.setOnApplyWindowInsetsListener(root) { view, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout(),
            )
            val ime = insets.getInsets(WindowInsetsCompat.Type.ime())
            view.setPadding(
                bars.left + dp(12),
                bars.top + dp(16),
                bars.right + dp(12),
                maxOf(bars.bottom, ime.bottom) + dp(12),
            )
            insets
        }
        ViewCompat.requestApplyInsets(root)

        isStartedVisible = true
        synchronized(lock) {
            activeInstance = WeakReference(this)
        }

        handleIntent(intent, allowAutoApprove = savedInstanceState == null)
    }

    override fun onStart() {
        super.onStart()
        isStartedVisible = true
    }

    override fun onResume() {
        super.onResume()
        if (wasPaused && cardContainer != null && hasWindowFocus()) {
            armApproveLockout()
        }
        wasPaused = false
    }

    override fun onPause() {
        wasPaused = true
        if (cardContainer != null) lockApprove()
        super.onPause()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (cardContainer == null) return
        if (hasFocus) armApproveLockout() else lockApprove()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        // Only update getIntent() when a request is actively presented, never when queued.
        handleIntent(intent, allowAutoApprove = true)
    }

    override fun onStop() {
        isStartedVisible = false
        super.onStop()
        // Leaving review is not a decision. Drop only this Activity's UI and
        // queued taps; each live request still has its own notification.
        if (isChangingConfigurations) clearPresentation() else closeReview()
    }

    override fun onDestroy() {
        isStartedVisible = false
        countdownHandler.removeCallbacks(countdownTick)
        countdownHandler.removeCallbacks(approveUnlockRunnable)
        uiScope.cancel()
        synchronized(lock) {
            if (activeInstance?.get() === this) {
                activeInstance = null
            }
        }
        super.onDestroy()
    }

    private fun handleIntent(intent: Intent?, allowAutoApprove: Boolean) {
        val requestHandle = intent?.getStringExtra(EXTRA_REQUEST_HANDLE)?.trim().orEmpty()
        val rawAutoApprove = intent?.getBooleanExtra(EXTRA_AUTO_APPROVE, false) ?: false
        // Consume immediately so Activity recreation cannot replay a quick-approve tap.
        intent?.removeExtra(EXTRA_AUTO_APPROVE)
        val autoApprove = allowAutoApprove && rawAutoApprove

        // Never replace an actively displayed or in-flight loading request in place; queue incoming
        // requests so the request under the user's finger cannot be swapped between review and tap.
        val activeOrLoading = currentHandle.ifEmpty { activeLoadingHandle }
        if (activeOrLoading.isNotEmpty()) {
            if (requestHandle.isEmpty()) return
            if (requestHandle == activeOrLoading) {
                // Reload eligibility rather than acting on an already rendered card.
                if (autoApprove && (activeLoadingHandle == requestHandle || !isBusy)) {
                    presentRequest(QueuedApproval(requestHandle, autoApprove = true))
                }
                return
            }
            // Queued requests always require the review card when they reach the front.
            if (pendingQueue.none { it.requestHandle == requestHandle } && pendingQueue.size < 16) {
                pendingQueue.addLast(QueuedApproval(requestHandle, autoApprove = false))
                updateQueueBadge()
            }
            return
        }

        presentRequest(QueuedApproval(requestHandle, autoApprove))
    }

    private fun updateQueueBadge() {
        val count = pendingQueue.size
        queueBadgeView?.let { badge ->
            if (count > 0) {
                badge.text = "+$count waiting"
                badge.visibility = View.VISIBLE
            } else {
                badge.visibility = View.GONE
            }
        }
    }

    private fun clearRenderedCardAndDisableControls() {
        approveBtn?.isEnabled = false
        denyBtn?.isEnabled = false
        approveBtn = null
        denyBtn = null
        serverNameInput = null
        countdownView = null
        queueBadgeView = null
        cardContainer = null
        rootContainer?.removeAllViews()
    }

    private fun clearPresentation() {
        loadGeneration++
        loadJob?.cancel()
        loadJob = null
        countdownHandler.removeCallbacks(countdownTick)
        countdownHandler.removeCallbacks(approveUnlockRunnable)
        cancelBiometric?.invoke()
        cancelBiometric = null
        clearRenderedCardAndDisableControls()
        currentHandle = ""
        activeLoadingHandle = ""
        currentExpiresAt = 0L
    }

    private fun closeReview() {
        pendingQueue.clear()
        clearPresentation()
        if (!isFinishing && !isDestroyed) finish()
    }

    private fun advanceQueueOrFinish() {
        cancelNotification(currentHandle.ifEmpty { activeLoadingHandle })
        val next = pendingQueue.removeFirstOrNull()
        if (next == null) {
            closeReview()
        } else {
            clearPresentation()
            presentRequest(next.copy(autoApprove = false))
        }
    }

    private fun dismissHandleIfMatches(requestHandle: String) {
        pendingQueue.removeAll { it.requestHandle == requestHandle }
        updateQueueBadge()
        val activeOrLoading = currentHandle.ifEmpty { activeLoadingHandle }
        if (activeOrLoading.isNotEmpty() && activeOrLoading != requestHandle) {
            return
        }
        advanceQueueOrFinish()
    }

    private fun isStale(generation: Long): Boolean =
        isFinishing || isDestroyed || generation != loadGeneration

    private fun presentRequest(req: QueuedApproval) {
        setIntent(
            Intent(this, SignApprovalActivity::class.java)
                .putExtra(EXTRA_REQUEST_HANDLE, req.requestHandle),
        )
        loadGeneration += 1L
        val myGeneration = loadGeneration
        loadJob?.cancel()
        countdownHandler.removeCallbacks(countdownTick)
        countdownHandler.removeCallbacks(approveUnlockRunnable)

        // Immediately remove and disable any previous card BEFORE switching handles or running I/O
        // so a tap during queue transitions can never act on the next request.
        clearRenderedCardAndDisableControls()
        if (req.autoApprove) {
            window.clearFlags(WindowManager.LayoutParams.FLAG_DIM_BEHIND)
        }
        currentHandle = ""
        activeLoadingHandle = req.requestHandle
        currentExpiresAt = 0L
        isBusy = true
        approveLockoutActive = true

        loadJob = uiScope.launch {
            val view = withContext(Dispatchers.IO) {
                loadApprovalView(req.requestHandle)
            }
            if (isStale(myGeneration)) return@launch
            if (view == null) {
                // Pending requests do not survive process death; dismiss any stale ongoing alert.
                if (pendingQueue.isEmpty()) {
                    showNativeToast("SSH sign-in request unavailable")
                }
                advanceQueueOrFinish()
                return@launch
            }
            val renderedHandle = view.optString("requestHandle", req.requestHandle)
            if (renderedHandle.isEmpty() || renderedHandle != req.requestHandle) {
                advanceQueueOrFinish()
                return@launch
            }
            activeLoadingHandle = ""
            currentHandle = renderedHandle
            currentExpiresAt = view.optLong("expiresAt", 0L)
            isBusy = false
            countdownHandler.removeCallbacks(countdownTick)
            countdownHandler.post(countdownTick)

            val parsed = view.optJSONObject("parsedPayload")
            val isSshSig = parsed?.optString("kind") == "ssh_sig"
            val allowQuickApprove = !isSshSig && view.optBoolean("allowQuickApprove", false)
            if (req.autoApprove && allowQuickApprove) {
                approveLockoutActive = false
                triggerApprove(renderedHandle, bypassTapLockout = true)
            } else {
                window.addFlags(WindowManager.LayoutParams.FLAG_DIM_BEHIND)
                renderApprovalCard(view, renderedHandle)
                updateQueueBadge()
                armApproveLockout()
            }
        }
    }

    private fun loadApprovalView(requestHandle: String): JSONObject? {
        return runCatching {
            WakeBridge.registerKeystoreBridge(applicationContext)
            val dir = WakeBridge.resolveStateDir(applicationContext)
            stateDir = dir
            nativeGetApprovalRequest(dir, requestHandle)?.let { JSONObject(it) }
        }.onFailure { e ->
            Log.e(TAG, "Could not load approval request (${e.javaClass.simpleName})")
        }.getOrNull()
    }

    private fun renderApprovalCard(view: JSONObject, renderedHandle: String) {
        val root = rootContainer ?: return
        root.removeAllViews()

        val bidi = BidiFormatter.getInstance()
        val hv = view.optJSONObject("hostVerification") ?: JSONObject()
        val hvStatus = hv.optString("status", "unverified_absent_proof")
        val defaultName = hv.optNonEmptyString("default_name")
        val existingFp = hv.optNonEmptyString("existing_fingerprint_for_default_name")
        val hasNameCollision = hvStatus == "verified_new_host" && defaultName != null && existingFp != null
        isVerifiedNewHost = hvStatus == "verified_new_host"

        val scroll = ScrollView(this).apply {
            isFillViewport = false
            overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL,
            )
        }

        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(22), dp(22), dp(22), dp(20))
            background = roundedRect(
                fillColor = COLOR_SURFACE_HIGH,
                strokeColor = Color.argb(24, 255, 255, 255),
                strokeWidthPx = dp(1),
                radiusDp = 28f,
            )
            elevation = dp(12).toFloat()
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            )
        }
        cardContainer = card

        val headerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            )
        }
        val titleTv = TextView(this).apply {
            text = bidi.unicodeWrap(view.optString("derivedPromptTitle", "SSH Sign-In Request"))
            setTextColor(COLOR_ON_SURFACE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 19f)
            setTypeface(null, Typeface.BOLD)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(8)
            }
        }
        val now = System.currentTimeMillis() / 1000L
        val remaining = (currentExpiresAt - now).coerceAtLeast(0L)
        val countdownChip = makeChip(
            text = "Expires in ${remaining}s",
            bgColor = COLOR_SURFACE_HIGHEST,
            borderColor = COLOR_OUTLINE_VARIANT,
            textColor = COLOR_ON_SURFACE_VARIANT,
        )
        countdownView = countdownChip
        headerRow.addView(titleTv)
        headerRow.addView(countdownChip)
        card.addView(headerRow)

        val chipsRow = ChipFlowLayout(this, dp(8), dp(6)).apply {
            layoutParams = marginTopParams(10)
        }
        val desktopHostname = view.optString("pairedDesktopHostname", "Desktop")
        val wrappedDesktop = bidi.unicodeWrap(desktopHostname)
        chipsRow.addView(
            makeChip(
                text = "Client: $wrappedDesktop",
                bgColor = COLOR_GREEN_BG,
                borderColor = COLOR_GREEN_BORDER,
                textColor = COLOR_GREEN_FG,
            ).apply {
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
            },
        )
        view.optNonEmptyString("pairedDesktopShortHash")?.let { shortHash ->
            chipsRow.addView(
                makeChip(
                    text = bidi.unicodeWrap(shortHash),
                    bgColor = COLOR_SURFACE_HIGHEST,
                    borderColor = COLOR_GREEN_BORDER,
                    textColor = COLOR_GREEN_FG,
                ).apply {
                    typeface = Typeface.MONOSPACE
                    maxLines = 1
                },
            )
        }
        val transportLabel = when (view.optString("transport")) {
            "bluetooth_le" -> "Bluetooth LE"
            "relay" -> "Relay"
            else -> "Unknown"
        }
        chipsRow.addView(
            makeChip(
                text = transportLabel,
                bgColor = COLOR_PRIMARY_CONTAINER,
                borderColor = COLOR_PRIMARY_CONTAINER,
                textColor = COLOR_ON_PRIMARY_CONTAINER,
            ),
        )
        val queueChip = makeChip(
            text = "",
            bgColor = COLOR_SURFACE_HIGHEST,
            borderColor = COLOR_OUTLINE_VARIANT,
            textColor = COLOR_ON_SURFACE_VARIANT,
        ).apply {
            visibility = View.GONE
        }
        queueBadgeView = queueChip
        chipsRow.addView(queueChip)
        card.addView(chipsRow)

        // Prominent warning when request arrived over a forwarded SSH agent (`ssh -A`).
        if (view.optBoolean("viaForwardedAgent", false)) {
            val jumpHosts = view.optJSONArray("forwardedViaHosts")?.let { arr ->
                (0 until arr.length()).mapNotNull { i ->
                    arr.optString(i, "").takeIf { it.isNotEmpty() && !arr.isNull(i) }?.let { bidi.unicodeWrap(it) }
                }
            }.orEmpty()
            val fwdMsg = if (jumpHosts.isNotEmpty()) {
                "Forwarded SSH agent request — originated on jump host: ${jumpHosts.joinToString(" → ")}"
            } else {
                "Forwarded SSH agent request — originated from a remote host via ssh -A"
            }
            val fwdBanner = TextView(this).apply {
                text = fwdMsg
                setTextColor(COLOR_RED_FG)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
                setTypeface(null, Typeface.BOLD)
                setPadding(dp(12), dp(10), dp(12), dp(10))
                background = roundedRect(
                    fillColor = COLOR_RED_BG,
                    strokeColor = COLOR_RED_BORDER,
                    strokeWidthPx = dp(1),
                    radiusDp = 12f,
                )
                layoutParams = marginTopParams(12)
            }
            card.addView(fwdBanner)
        }

        card.addView(makeSectionHeader("VERIFIED FROM SIGNED BYTES", topMarginDp = 16))

        val verifiedBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(14), dp(12), dp(14), dp(12))
            background = roundedRect(
                fillColor = COLOR_SURFACE_CONTAINER,
                strokeColor = COLOR_OUTLINE_VARIANT,
                strokeWidthPx = dp(1),
                radiusDp = 16f,
            )
            layoutParams = marginTopParams(6)
        }

        val parsed = view.optJSONObject("parsedPayload") ?: JSONObject()
        val isUserAuth = parsed.optString("kind") == "user_auth"
        if (isUserAuth) {
            val username = parsed.optString("username", "")
            verifiedBox.addView(makeLabeledLine("Action: ", "SSH Login"))
            verifiedBox.addView(makeLabeledLine("User: ", bidi.unicodeWrap(username), monoValue = true))
            if (hvStatus == "known_host_match") {
                val hostName = hv.optNonEmptyString("host")
                if (hostName != null) {
                    verifiedBox.addView(makeLabeledLine("Server: ", bidi.unicodeWrap(hostName)))
                }
            }
        } else {
            verifiedBox.addView(makeLabeledLine("Action: ", "SSHSIG Signature"))
            val ns = parsed.optString("namespace", "")
            val hashAlg = parsed.optString("hash_algorithm", "")
            val hash = parsed.getJSONArray("message_hash")
            val digest = (0 until hash.length()).joinToString("") {
                hash.getInt(it).toString(16).padStart(2, '0')
            }
            verifiedBox.addView(makeLabeledLine("Namespace: ", bidi.unicodeWrap(ns), monoValue = true))
            verifiedBox.addView(makeLabeledLine("Hash Algorithm: ", bidi.unicodeWrap(hashAlg), monoValue = true))
            verifiedBox.addView(makeFullDigestLine("Digest: ", digest))
        }

        val keyLabel = view.optNonEmptyString("keyLabel") ?: "SSH Key"
        val keyAlg = view.optNonEmptyString("keyAlgorithm")
        val keyFingerprint = view.optNonEmptyString("keyFingerprint")
        val keyDisplay = if (keyAlg != null) {
            "${bidi.unicodeWrap(keyLabel)} (${bidi.unicodeWrap(keyAlg)})"
        } else {
            bidi.unicodeWrap(keyLabel)
        }
        verifiedBox.addView(makeLabeledLine("Key: ", keyDisplay))
        if (keyFingerprint != null) {
            verifiedBox.addView(makeLabeledLine("Key Fingerprint: ", bidi.unicodeWrap(keyFingerprint), monoValue = true))
        }

        val signingCa = view.optNonEmptyString("certificateCaFingerprint")
        if (isUserAuth && signingCa != null) {
            verifiedBox.addView(makeLabeledLine("Credential: ", "CA-signed SSH certificate"))
            verifiedBox.addView(makeLabeledLine("Signing CA: ", bidi.unicodeWrap(signingCa), monoValue = true))
        }

        serverNameInput = null
        if (isUserAuth) when (hvStatus) {
            "known_host_match" -> {
                // Server name is shown on its own line above; omit chip and host key fingerprint.
            }
            "verified_new_host" -> {
                val hostFp = hv.optString("host_key_fingerprint", "")
                verifiedBox.addView(
                    makeChip(
                        text = "New Server (first connection)",
                        bgColor = if (hasNameCollision) COLOR_RED_BG else COLOR_YELLOW_BG,
                        borderColor = if (hasNameCollision) COLOR_RED_BORDER else COLOR_YELLOW_BORDER,
                        textColor = if (hasNameCollision) COLOR_RED_FG else COLOR_YELLOW_FG,
                        topMarginDp = 10,
                        bottomMarginDp = 4,
                    ),
                )
                verifiedBox.addView(makeMonoMutedLine(bidi.unicodeWrap(hostFp)))

                if (hasNameCollision) {
                    verifiedBox.addView(
                        makeNote(
                            text = "Warning: You already have a different server named " +
                                "${bidi.unicodeWrap(defaultName)} (${bidi.unicodeWrap(existingFp)}). " +
                                "If you expected the same server, its host key changed; otherwise give this server a distinct name.",
                            textColor = COLOR_RED_FG,
                            sizeSp = 12.5f,
                            topMarginDp = 8,
                        ),
                    )
                }

                val initialName = if (!hasNameCollision && defaultName != null) defaultName else ""
                val edit = object : EditText(this) {
                    override fun onFilterTouchEventForSecurity(event: MotionEvent): Boolean =
                        !isTouchObscured(event) && super.onFilterTouchEventForSecurity(event)
                }.apply {
                    filterTouchesWhenObscured = true
                    setText(initialName)
                    if (initialName.isNotEmpty()) {
                        setSelection(initialName.length)
                    }
                    hint = if (defaultName != null) {
                        "Client reported: ${bidi.unicodeWrap(defaultName)}"
                    } else {
                        "e.g. prod-bastion or $wrappedDesktop-local"
                    }
                    setHintTextColor(COLOR_OUTLINE)
                    setTextColor(COLOR_ON_SURFACE)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
                    inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                    isSingleLine = true
                    setPadding(dp(12), dp(10), dp(12), dp(10))
                    background = roundedRect(
                        fillColor = COLOR_SURFACE_DIM,
                        strokeColor = COLOR_OUTLINE,
                        strokeWidthPx = dp(1),
                        radiusDp = 10f,
                    )
                    layoutParams = marginTopParams(4)
                }
                serverNameInput = edit
                verifiedBox.addView(
                    makeNote(
                        text = "Name this server (optional, ASCII, unique)",
                        textColor = COLOR_ON_SURFACE_VARIANT,
                        topMarginDp = 10,
                    ),
                )
                verifiedBox.addView(edit)
            }
            "hostbound_without_session_proof" -> {
                val knownHost = hv.optNonEmptyString("known_host")
                val hostAlg = hv.optNonEmptyString("host_key_algorithm")
                val hostFp = hv.optNonEmptyString("host_key_fingerprint") ?: "(unavailable)"
                val chipText = if (knownHost != null) {
                    "Bound to ${bidi.unicodeWrap(knownHost)} — no session proof"
                } else {
                    "Bound to host key — no session proof"
                }
                verifiedBox.addView(
                    makeChip(
                        text = chipText,
                        bgColor = COLOR_YELLOW_BG,
                        borderColor = COLOR_YELLOW_BORDER,
                        textColor = COLOR_YELLOW_FG,
                        topMarginDp = 10,
                        bottomMarginDp = 4,
                    ),
                )
                if (hostAlg != null) {
                    verifiedBox.addView(makeLabeledLine("Host Key Type: ", bidi.unicodeWrap(hostAlg), monoValue = true))
                }
                verifiedBox.addView(makeLabeledLine("Host Key: ", bidi.unicodeWrap(hostFp), monoValue = true))
                verifiedBox.addView(
                    makeNote(
                        text = "Signature is bound to this host key, but no session-bind proof confirmed " +
                            "that the server participated in this handshake.",
                        textColor = COLOR_YELLOW_FG,
                    ),
                )
            }
            "unverified_non_hostbound" -> {
                val sessionBindAlg = hv.optNonEmptyString("session_bind_host_key_algorithm")
                val sessionBindFp = hv.optNonEmptyString("session_bind_host_key_fingerprint")
                verifiedBox.addView(
                    makeChip(
                        text = "Legacy Login — NOT host-bound",
                        bgColor = COLOR_RED_BG,
                        borderColor = COLOR_RED_BORDER,
                        textColor = COLOR_RED_FG,
                        topMarginDp = 10,
                        bottomMarginDp = 4,
                    ),
                )
                verifiedBox.addView(
                    makeNote(
                        text = "Warning: The signed SSH bytes do not bind the destination server's host key.",
                        textColor = COLOR_RED_FG,
                    ),
                )
                if (sessionBindAlg != null) {
                    verifiedBox.addView(
                        makeLabeledLine("Session-Bind Type: ", bidi.unicodeWrap(sessionBindAlg), monoValue = true),
                    )
                }
                if (sessionBindFp != null) {
                    verifiedBox.addView(
                        makeLabeledLine("Session-Bind Key: ", bidi.unicodeWrap(sessionBindFp), monoValue = true),
                    )
                }
            }
            else -> {
                verifiedBox.addView(
                    makeChip(
                        text = "Server host key not verified (no session-bind)",
                        bgColor = COLOR_YELLOW_BG,
                        borderColor = COLOR_YELLOW_BORDER,
                        textColor = COLOR_YELLOW_FG,
                        topMarginDp = 10,
                    ),
                )
            }
        }
        card.addView(verifiedBox)

        // SSHSIG does not bind the certificate blob in the signed bytes.
        if (!isUserAuth && signingCa != null) {
            card.addView(makeSectionHeader("CREDENTIAL — NOT BOUND BY SSHSIG", topMarginDp = 14))
            val certBox = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(14), dp(10), dp(14), dp(10))
                background = roundedRect(
                    fillColor = COLOR_SURFACE_CONTAINER,
                    strokeColor = COLOR_YELLOW_BORDER,
                    strokeWidthPx = dp(1),
                    radiusDp = 12f,
                )
                layoutParams = marginTopParams(6)
            }
            certBox.addView(makeLabeledLine("Type: ", "CA-signed SSH certificate"))
            certBox.addView(makeLabeledLine("Signing CA: ", bidi.unicodeWrap(signingCa), monoValue = true))
            card.addView(certBox)
        }

        val uv = view.optJSONObject("unverifiedDesktopContext") ?: JSONObject()
        val unverifiedLines = buildList {
            if (
                (hvStatus == "known_host_match" || hvStatus == "verified_new_host") &&
                hv.optBoolean("is_forwarding_reported_by_client", false)
            ) {
                add("Client reported: Agent forwarding active (not covered by OpenSSH host signature)")
            }
            uv.optNonEmptyString("peer_process_name")?.let { procName ->
                val wrappedProc = bidi.unicodeWrap(procName)
                val pid = uv.optInt("peer_pid", 0)
                add(if (pid > 0) "Local process: $wrappedProc (PID $pid)" else "Local process: $wrappedProc")
            }
        }
        if (unverifiedLines.isNotEmpty()) {
            card.addView(makeSectionHeader("UNVERIFIED — REPORTED BY CLIENT", topMarginDp = 14))
            val uvBox = TextView(this).apply {
                text = unverifiedLines.joinToString("\n")
                setTextColor(COLOR_ON_SURFACE_VARIANT)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
                setPadding(dp(12), dp(10), dp(12), dp(10))
                background = roundedRect(
                    fillColor = COLOR_YELLOW_BG,
                    strokeColor = COLOR_YELLOW_BORDER,
                    strokeWidthPx = dp(1),
                    radiusDp = 12f,
                )
                layoutParams = marginTopParams(6)
            }
            card.addView(uvBox)
        }

        val btnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = marginTopParams(18)
        }

        val deny = makeActionButton(
            label = "Deny",
            bgColor = if (hasNameCollision) COLOR_PRIMARY else COLOR_ERROR_CONTAINER,
            textColor = if (hasNameCollision) COLOR_ON_PRIMARY else COLOR_ON_ERROR_CONTAINER,
            weight = 1f,
            marginEndDp = 10,
        )
        deny.setOnClickListener { triggerDeny(renderedHandle) }

        fun approveLabelFor(inputText: CharSequence?): String {
            if (!isVerifiedNewHost) return "Approve with Biometrics"
            return if (inputText?.toString()?.trim().isNullOrEmpty()) {
                "Approve without Saving"
            } else {
                "Save Name & Approve"
            }
        }

        val approve = makeActionButton(
            label = approveLabelFor(serverNameInput?.text),
            bgColor = if (hasNameCollision) COLOR_ERROR_CONTAINER else COLOR_PRIMARY,
            textColor = if (hasNameCollision) COLOR_ON_ERROR_CONTAINER else COLOR_ON_PRIMARY,
            weight = 2f,
            marginEndDp = 0,
        )
        approve.setOnClickListener { triggerApprove(renderedHandle) }
        serverNameInput?.doAfterTextChanged { approve.text = approveLabelFor(it) }

        denyBtn = deny
        approveBtn = approve
        btnRow.addView(deny)
        btnRow.addView(approve)
        card.addView(btnRow)

        scroll.addView(card)
        root.addView(scroll)
    }

    private fun setButtonsEnabled(enabled: Boolean) {
        val allowApprove = enabled && !approveLockoutActive
        approveBtn?.isEnabled = allowApprove
        approveBtn?.alpha = if (allowApprove) 1f else 0.55f
        denyBtn?.isEnabled = enabled
        denyBtn?.alpha = if (enabled) 1f else 0.55f
    }

    private fun restoreReview(handle: String) {
        if (cardContainer == null) {
            // Quick approval had no card. Reload the pending request for retry or denial.
            presentRequest(QueuedApproval(handle, autoApprove = false))
        } else {
            isBusy = false
            setButtonsEnabled(true)
        }
    }

    private suspend fun revertApproval(dir: String, handle: String) {
        // The shade cancels biometrics immediately. Let its denial consume the
        // handle before Rust decides whether a rollback needs to log a failure.
        NotificationDenyReceiver.awaitDenial(handle)
        withContext(Dispatchers.IO) { nativeRevertSignApproval(dir, handle) }
    }

    private suspend fun approvalFailed(handle: String, generation: Long, error: String) {
        // A failed publish may already have consumed the request. Check Rust's
        // current state rather than classifying error text or retrying the commit.
        val pending = withContext(Dispatchers.IO) {
            val available = loadApprovalView(handle) != null
            if (!available) cancelNotification(handle)
            PasshkeyPlugin.emitStateChanged()
            available
        }
        if (isStale(generation)) return
        showNativeToast("Approval failed: $error")
        if (pending) restoreReview(handle) else advanceQueueOrFinish()
    }

    private fun triggerApprove(handle: String, bypassTapLockout: Boolean = false) {
        if (isBusy || (!bypassTapLockout && approveLockoutActive)) return
        if (currentHandle.isEmpty() || handle != currentHandle) return
        val myGeneration = loadGeneration
        isBusy = true
        setButtonsEnabled(false)

        val chosenServerName = if (isVerifiedNewHost) {
            serverNameInput?.text?.toString()?.trim()?.takeIf { it.isNotEmpty() }
        } else {
            null
        }
        val dir = stateDir

        // A JNI begin can finish after onStop. Keep its cleanup alive even
        // after the popup's UI scope has been cancelled.
        replyScope.launch(Dispatchers.Main.immediate) {
            val beginJsonStr = withContext(Dispatchers.IO) {
                runCatching {
                    WakeBridge.registerKeystoreBridge(applicationContext)
                    nativeBeginSignApproval(dir, handle, chosenServerName)
                }.onFailure { e ->
                    Log.e(TAG, "Could not begin approval (${e.javaClass.simpleName})")
                }.getOrNull()
            }
            if (beginJsonStr == null) {
                approvalFailed(handle, myGeneration, "unable to start authorization")
                return@launch
            }
            val begin = JSONObject(beginJsonStr)
            val err = begin.optNonEmptyString("error")
            if (err != null) {
                approvalFailed(handle, myGeneration, err)
                return@launch
            }
            if (isStale(myGeneration)) {
                revertApproval(dir, handle)
                return@launch
            }

            cancelBiometric = KeystoreManager.shared.signApproved(
                activity = this@SignApprovalActivity,
                alias = begin.getString("alias"),
                keyType = begin.getString("keyType"),
                securityLevel = begin.getString("securityLevel"),
                invalidateOnEnrollment = begin.getBoolean("invalidateOnBiometricEnrollment"),
                payloadB64 = begin.getString("payloadB64"),
                rawSshDataB64 = begin.optNonEmptyString("rawSshDataB64"),
                signFlags = begin.optInt("signFlags", 0),
                sealedSeedB64 = begin.optNonEmptyString("sealedSeedB64"),
                promptTitle = begin.optString("promptTitle", "SSH Sign-In Request"),
                promptSubtitle = begin.optString("promptSubtitle", "Verify identity to sign"),
                scopeTag = handle,
                onSuccess = { outcome ->
                    replyScope.launch(Dispatchers.Main.immediate) {
                        if (isStale(myGeneration)) {
                            revertApproval(dir, handle)
                            PasshkeyPlugin.emitStateChanged()
                            return@launch
                        }
                        cancelBiometric = null
                        // Once committed, the reply must still be published if the Activity closes.
                        val publishErr = withContext(Dispatchers.IO) {
                            try {
                                commitAndPublishApproval(dir, handle, chosenServerName, outcome)
                            } catch (e: Exception) {
                                Log.w(TAG, "Could not publish approval (${e.javaClass.simpleName})")
                                "could not publish approval"
                            }
                        }
                        if (publishErr != null) {
                            approvalFailed(handle, myGeneration, publishErr)
                            return@launch
                        }
                        cancelNotification(handle)
                        PasshkeyPlugin.emitStateChanged()
                        if (isStale(myGeneration)) return@launch
                        showNativeToast("SSH sign-in approved")
                        advanceQueueOrFinish()
                    }
                },
                onError = { bioErr ->
                    replyScope.launch(Dispatchers.Main.immediate) {
                        revertApproval(dir, handle)
                        PasshkeyPlugin.emitStateChanged()
                        if (isStale(myGeneration)) return@launch
                        cancelBiometric = null
                        restoreReview(handle)
                        if (!bioErr.contains("cancel", ignoreCase = true)) {
                            showNativeToast("Approval failed: $bioErr")
                        }
                    }
                },
            )
        }
    }

    private fun commitAndPublishApproval(
        dir: String,
        handle: String,
        serverName: String?,
        outcome: SignOutcome,
    ): String? {
        val commitStr = nativeCommitSignApproval(
            dir,
            handle,
            serverName,
            outcome.hardwareSignatureDerB64,
            outcome.sshSignatureBlobB64,
        ) ?: return "failed to commit approval"
        return WakeBridge.handleReply(applicationContext, JSONObject(commitStr))
    }

    private fun triggerDeny(expectedHandle: String) {
        if (isBusy || currentHandle.isEmpty() || expectedHandle != currentHandle) return
        val myGeneration = loadGeneration
        isBusy = true
        setButtonsEnabled(false)

        val reply = replyScope.async {
            try {
                WakeBridge.denyRequest(applicationContext, expectedHandle)
            } finally {
                cancelNotification(expectedHandle)
            }
        }
        uiScope.launch {
            val denyErr = reply.await()
            if (isStale(myGeneration)) return@launch
            if (denyErr != null) {
                showNativeToast("Deny failed: $denyErr")
            } else {
                showNativeToast("SSH sign-in denied")
            }
            advanceQueueOrFinish()
        }
    }

    private fun cancelNotification(handle: String) {
        if (handle.isEmpty()) return
        WakeBridge.cancelShadeNotification(applicationContext, handle)
    }

    private fun showNativeToast(message: String) {
        Toast.makeText(applicationContext, message, Toast.LENGTH_SHORT).show()
    }

    private fun dp(value: Int): Int =
        TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            value.toFloat(),
            resources.displayMetrics,
        ).toInt()

    private fun marginTopParams(topDp: Int): LinearLayout.LayoutParams =
        LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(topDp) }

    private fun roundedRect(
        fillColor: Int,
        strokeColor: Int,
        strokeWidthPx: Int,
        radiusDp: Float,
    ): GradientDrawable = GradientDrawable().apply {
        shape = GradientDrawable.RECTANGLE
        setColor(fillColor)
        if (strokeWidthPx > 0) {
            setStroke(strokeWidthPx, strokeColor)
        }
        cornerRadius = TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            radiusDp,
            resources.displayMetrics,
        )
    }

    private fun makeNote(
        text: String,
        textColor: Int,
        sizeSp: Float = 12f,
        topMarginDp: Int = 4,
    ): TextView = TextView(this).apply {
        this.text = text
        setTextColor(textColor)
        setTextSize(TypedValue.COMPLEX_UNIT_SP, sizeSp)
        layoutParams = marginTopParams(topMarginDp)
    }

    private fun makeChip(
        text: String,
        bgColor: Int,
        borderColor: Int,
        textColor: Int,
        topMarginDp: Int = 0,
        bottomMarginDp: Int = 0,
        marginEndDp: Int = 0,
    ): TextView = TextView(this).apply {
        this.text = text
        setTextColor(textColor)
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        setTypeface(null, Typeface.BOLD)
        setPadding(dp(10), dp(4), dp(10), dp(4))
        background = roundedRect(bgColor, borderColor, dp(1), 999f)
        if (topMarginDp > 0 || bottomMarginDp > 0 || marginEndDp > 0) {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply {
                topMargin = dp(topMarginDp)
                bottomMargin = dp(bottomMarginDp)
                marginEnd = dp(marginEndDp)
            }
        }
    }

    private fun makeSectionHeader(label: String, topMarginDp: Int): TextView = TextView(this).apply {
        text = label
        setTextColor(COLOR_PRIMARY)
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
        setTypeface(null, Typeface.BOLD)
        letterSpacing = 0.06f
        layoutParams = marginTopParams(topMarginDp)
    }

    private fun makeFullDigestLine(label: String, digest: String): View =
        LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = marginTopParams(4)
            addView(makeLabeledLine(label, ""))
            addView(
                TextView(this@SignApprovalActivity).apply {
                    text = digest
                    typeface = Typeface.MONOSPACE
                    setTextColor(COLOR_ON_SURFACE)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
                    layoutParams = marginTopParams(2)
                },
            )
        }

    private fun makeLabeledLine(label: String, value: String, monoValue: Boolean = false): TextView =
        TextView(this).apply {
            val sb = SpannableStringBuilder()
            sb.append(label)
            sb.setSpan(StyleSpan(Typeface.BOLD), 0, label.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            val valStart = sb.length
            sb.append(value)
            if (monoValue) {
                sb.setSpan(
                    TypefaceSpan("monospace"),
                    valStart,
                    sb.length,
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE,
                )
            }
            text = sb
            setTextColor(COLOR_ON_SURFACE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
        }

    private fun makeMonoMutedLine(value: String): TextView = TextView(this).apply {
        text = value
        setTextColor(COLOR_ON_SURFACE_VARIANT)
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
        typeface = Typeface.MONOSPACE
        layoutParams = marginTopParams(2)
    }

    private fun makeActionButton(
        label: String,
        bgColor: Int,
        textColor: Int,
        weight: Float,
        marginEndDp: Int,
    ): Button = object : Button(this) {
        override fun onFilterTouchEventForSecurity(event: MotionEvent): Boolean =
            !isTouchObscured(event) && super.onFilterTouchEventForSecurity(event)
    }.apply {
        text = label
        isAllCaps = false
        filterTouchesWhenObscured = true
        setTextColor(textColor)
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.5f)
        setTypeface(null, Typeface.BOLD)
        minHeight = dp(46)
        minimumHeight = dp(46)
        setPadding(dp(14), dp(10), dp(14), dp(10))
        background = roundedRect(bgColor, Color.TRANSPARENT, 0, 999f)
        layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, weight).apply {
            if (marginEndDp > 0) marginEnd = dp(marginEndDp)
        }
    }

    companion object {
        private const val TAG = "PasshkeyApprovalPopup"
        private const val APPROVE_TAP_LOCKOUT_MS = 600L
        // Terminal replies outlive the popup; destroying it must not cancel their delivery.
        private val replyScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

        const val EXTRA_REQUEST_HANDLE = "dev.passhkey.EXTRA_REQUEST_HANDLE"
        const val EXTRA_AUTO_APPROVE = "dev.passhkey.EXTRA_AUTO_APPROVE"

        private val lock = Any()
        private var activeInstance: WeakReference<SignApprovalActivity>? = null

        private val COLOR_SURFACE_DIM = Color.parseColor("#0e0f14")
        private val COLOR_SURFACE_CONTAINER = Color.parseColor("#1e2027")
        private val COLOR_SURFACE_HIGH = Color.parseColor("#282a32")
        private val COLOR_SURFACE_HIGHEST = Color.parseColor("#333640")
        private val COLOR_ON_SURFACE = Color.parseColor("#e4e2e9")
        private val COLOR_ON_SURFACE_VARIANT = Color.parseColor("#c4c6d0")
        private val COLOR_OUTLINE = Color.parseColor("#8e9099")
        private val COLOR_OUTLINE_VARIANT = Color.parseColor("#44474f")
        private val COLOR_PRIMARY = Color.parseColor("#a8c7fa")
        private val COLOR_ON_PRIMARY = Color.parseColor("#062e6f")
        private val COLOR_PRIMARY_CONTAINER = Color.parseColor("#0842a0")
        private val COLOR_ON_PRIMARY_CONTAINER = Color.parseColor("#d3e3fd")
        private val COLOR_ERROR_CONTAINER = Color.parseColor("#93000a")
        private val COLOR_ON_ERROR_CONTAINER = Color.parseColor("#ffdad6")
        private val COLOR_GREEN_FG = Color.parseColor("#66d98a")
        private val COLOR_GREEN_BG = Color.argb(51, 46, 160, 67)
        private val COLOR_GREEN_BORDER = Color.argb(115, 102, 217, 138)
        private val COLOR_YELLOW_FG = Color.parseColor("#ffd95a")
        private val COLOR_YELLOW_BG = Color.argb(46, 253, 216, 53)
        private val COLOR_YELLOW_BORDER = Color.argb(115, 255, 217, 90)
        private val COLOR_RED_FG = Color.parseColor("#ff8982")
        private val COLOR_RED_BG = Color.argb(51, 239, 83, 80)
        private val COLOR_RED_BORDER = Color.argb(128, 255, 137, 130)

        fun buildLaunchIntent(
            context: Context,
            requestHandle: String,
            autoApprove: Boolean = false,
        ): Intent = Intent(context, SignApprovalActivity::class.java).apply {
            putExtra(EXTRA_REQUEST_HANDLE, requestHandle)
            putExtra(EXTRA_AUTO_APPROVE, autoApprove)
            addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS or
                    Intent.FLAG_ACTIVITY_NO_USER_ACTION,
            )
        }

        internal fun isVisible(): Boolean {
            val act = synchronized(lock) { activeInstance?.get() } ?: return false
            return act.isStartedVisible && !act.isFinishing && !act.isDestroyed
        }

        fun dismissIfShowing(requestHandle: String) {
            val act = synchronized(lock) { activeInstance?.get() } ?: return
            act.runOnUiThread {
                act.dismissHandleIfMatches(requestHandle)
            }
        }

        @JvmStatic
        external fun nativeGetApprovalRequest(dataDir: String, requestHandle: String): String?

        @JvmStatic
        external fun nativeBeginSignApproval(
            dataDir: String,
            requestHandle: String,
            serverName: String?,
        ): String?

        @JvmStatic
        external fun nativeRevertSignApproval(
            dataDir: String,
            requestHandle: String,
        )

        @JvmStatic
        external fun nativeCommitSignApproval(
            dataDir: String,
            requestHandle: String,
            serverName: String?,
            hwDerB64: String?,
            sshSigBlobB64: String?,
        ): String?
    }
}
