package dev.passhkey.plugin

import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.BidiFormatter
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
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.NotificationCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import java.lang.ref.WeakReference
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/** A notification can select a live request, never supply its content or authorize it. */
class CertificateApprovalActivity : AppCompatActivity() {
    private class Prompt(
        val handle: String,
        val title: String,
        val subtitle: String,
        val desktop: String,
        val desktopShortHash: String?,
        val keyLabel: String,
        val keyFingerprint: String,
        val caFingerprint: String,
        val certKeyId: String,
        val certFingerprint: String,
        val principals: CappedList<String>,
        val criticalOptions: CappedList<CertificateOption>,
        val extensions: CappedList<CertificateOption>,
        val serial: String,
        val validAfter: String,
        val validBefore: String,
        val replacedCertificate: ReplacedCertificate?,
        val expires: Long,
    ) {
        val tag = "${PasshkeyMessagingService.CERT_NOTIF_TAG_PREFIX}${UUID.randomUUID()}"
        var owner: CertificateApprovalActivity? = null // Main thread only
        @Volatile var notified = false
        val answer = CompletableFuture<Boolean>()
        fun remaining() = remainingMillis(expires)
    }

    companion object {
        private const val APPROVE_TAP_LOCKOUT_MS = 600L
        private const val MAX_PENDING = 8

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
        private val COLOR_YELLOW_FG = Color.parseColor("#ffd95a")
        private val COLOR_YELLOW_BG = Color.argb(46, 253, 216, 53)
        private val COLOR_YELLOW_BORDER = Color.argb(115, 255, 217, 90)
        private val COLOR_RED_FG = Color.parseColor("#ff8982")
        private val COLOR_RED_BG = Color.argb(51, 239, 83, 80)
        private val COLOR_RED_BORDER = Color.argb(128, 255, 137, 130)

        private val lock = Any()
        private var activeInstance: WeakReference<CertificateApprovalActivity>? = null
        private val companionMainHandler by lazy { Handler(Looper.getMainLooper()) }
        private val pending = ConcurrentHashMap<String, Prompt>()

        internal fun isVisible(): Boolean {
            val act = synchronized(lock) { activeInstance?.get() } ?: return false
            return act.isStartedVisible && !act.isFinishing && !act.isDestroyed
        }

        private fun buildReviewIntent(context: Context, tag: String): Intent =
            Intent(context, CertificateApprovalActivity::class.java).apply {
                data = Uri.parse("passhkey://certificate/review/$tag")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS)
            }

        // Registration and cancellation are ordered by the Rust state lock.
        // Keep the pairing-qualified handle out of Android intents and notification tags.
        internal fun request(
            handle: String,
            title: String,
            subtitle: String,
            desktop: String,
            desktopShortHash: String?,
            keyLabel: String,
            keyFingerprint: String,
            caFingerprint: String,
            certKeyId: String,
            certFingerprint: String,
            principals: CappedList<String>,
            criticalOptions: CappedList<CertificateOption>,
            extensions: CappedList<CertificateOption>,
            serial: String,
            validAfter: String,
            validBefore: String,
            replacedCertificate: ReplacedCertificate?,
            expires: Long,
        ) {
            if (pending.size < MAX_PENDING) {
                pending.putIfAbsent(
                    handle,
                    Prompt(
                        handle = handle,
                        title = title,
                        subtitle = subtitle,
                        desktop = desktop,
                        desktopShortHash = desktopShortHash,
                        keyLabel = keyLabel,
                        keyFingerprint = keyFingerprint,
                        caFingerprint = caFingerprint,
                        certKeyId = certKeyId,
                        certFingerprint = certFingerprint,
                        principals = principals,
                        criticalOptions = criticalOptions,
                        extensions = extensions,
                        serial = serial,
                        validAfter = validAfter,
                        validBefore = validBefore,
                        replacedCertificate = replacedCertificate,
                        expires = expires,
                    ),
                )
            }
        }

        internal fun cancel(handle: String) {
            val prompt = pending[handle]
            prompt?.answer?.complete(false)
            KeystoreManager.shared.cancelActivePrompt(handle)
            if (prompt != null) {
                companionMainHandler.post {
                    val owner = prompt.owner ?: synchronized(lock) { activeInstance?.get() }
                    owner?.dismissPrompt(prompt)
                }
            }
        }

        private fun enqueueIfVisible(prompt: Prompt): Boolean {
            val act = synchronized(lock) { activeInstance?.get() } ?: return false
            if (!act.isStartedVisible || act.isFinishing || act.isDestroyed) return false
            companionMainHandler.post {
                if (act.isStartedVisible && !act.isFinishing && !act.isDestroyed) {
                    act.enqueueOrPresent(prompt)
                } else if (!prompt.notified) {
                    prompt.answer.complete(false)
                }
            }
            return true
        }

        private fun postNotification(context: Context, prompt: Prompt, intent: Intent): Boolean {
            PasshkeyMessagingService.clearStaleApprovalNotificationsOnce(context)
            if (!NotificationSettings.alertsEnabled(context)) return false
            val tag = prompt.tag
            val flags = PendingIntent.FLAG_IMMUTABLE
            val manager = context.getSystemService(NotificationManager::class.java)
            val open = PendingIntent.getActivity(context, 0, intent, flags)
            val deny = PendingIntent.getBroadcast(
                context,
                0,
                Intent(context, CertificateDenyReceiver::class.java).apply {
                    data = Uri.parse("passhkey://certificate/deny/$tag")
                },
                flags,
            )
            val notification = NotificationCompat.Builder(context, NotificationSettings.AUTH)
                .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
                .setContentTitle("SSH certificate request")
                .setContentText("Tap to review and attach a certificate")
                .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                .setPriority(NotificationCompat.PRIORITY_MAX)
                .setContentIntent(open)
                .setDeleteIntent(deny)
                .addAction(0, "Deny", deny)
                .addAction(0, "Review", open)
                .setTimeoutAfter(prompt.remaining().coerceAtLeast(1))
                .build()
            if (prompt.answer.isDone) return false
            manager.notify(tag, PasshkeyMessagingService.CERT_NOTIF_ID, notification)
            return true
        }

        // Only the blocking import worker waits here, after releasing the state lock.
        internal fun awaitAnswer(context: Context, handle: String): Boolean {
            val prompt = pending[handle] ?: return false
            val tag = prompt.tag
            try {
                if (prompt.remaining() <= 0L || prompt.answer.isDone) return false
                val intent = buildReviewIntent(context, tag)
                prompt.notified = try {
                    postNotification(context, prompt, intent)
                } catch (e: RuntimeException) {
                    Log.w("PasshkeyPlugin", "Could not post certificate request (${e.javaClass.simpleName})")
                    false
                }
                val opened = !prompt.answer.isDone && (
                    enqueueIfVisible(prompt) ||
                        (WakeBridge.isRelayForeground() && runCatching { context.startActivity(intent) }.isSuccess)
                    )
                if (!opened && !prompt.notified) return false
                val rem = prompt.remaining()
                if (rem <= 0L) return false
                return prompt.answer.get(rem, TimeUnit.MILLISECONDS)
            } catch (_: TimeoutException) {
                return false
            } finally {
                pending.remove(handle, prompt)
                prompt.answer.complete(false)
                KeystoreManager.shared.cancelActivePrompt(handle)
                context.mainExecutor.execute {
                    val owner = prompt.owner ?: synchronized(lock) { activeInstance?.get() }
                    owner?.dismissPrompt(prompt)
                }
                if (prompt.notified) {
                    context.getSystemService(NotificationManager::class.java)
                        .cancel(tag, PasshkeyMessagingService.CERT_NOTIF_ID)
                }
            }
        }

        internal fun deny(tag: String) {
            pending.values.firstOrNull { it.tag == tag }?.let { cancel(it.handle) }
        }
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private val pendingQueue = ArrayDeque<String>()
    private var authenticating = false
    private var active: Prompt? = null
    private var approveLockoutActive = true
    private var wasPaused = false
    @Volatile private var isStartedVisible = false
    private var approveBtn: Button? = null
    private var denyBtn: Button? = null
    private var countdownView: TextView? = null
    private var queueBadgeView: TextView? = null

    private val approveUnlockRunnable = Runnable {
        approveLockoutActive = false
        if (!authenticating) {
            approveBtn?.isEnabled = true
            approveBtn?.alpha = 1f
        }
    }

    private val countdownTick = object : Runnable {
        override fun run() {
            val prompt = active ?: return
            val rem = prompt.remaining()
            if (rem <= 0L) {
                prompt.answer.complete(false)
                dismissPrompt(prompt)
                return
            }
            countdownView?.text = "Expires in ${rem / 1000L}s"
            mainHandler.postDelayed(this, 500L)
        }
    }

    private fun lockApprove() {
        mainHandler.removeCallbacks(approveUnlockRunnable)
        approveLockoutActive = true
        approveBtn?.isEnabled = false
        approveBtn?.alpha = 0.55f
    }

    private fun armApproveLockout() {
        lockApprove()
        if (active != null) {
            mainHandler.postDelayed(approveUnlockRunnable, APPROVE_TAP_LOCKOUT_MS)
        }
    }

    override fun dispatchTouchEvent(ev: MotionEvent): Boolean {
        if (shouldBlockTouch(ev)) return false
        return super.dispatchTouchEvent(ev)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        window.applyOverlayProtection()
        super.onCreate(savedInstanceState)
        PasshkeyMessagingService.clearStaleApprovalNotificationsOnce(applicationContext)
        WindowCompat.setDecorFitsSystemWindows(window, false)
        window.addFlags(WindowManager.LayoutParams.FLAG_DIM_BEHIND)
        isStartedVisible = true
        synchronized(lock) {
            activeInstance = WeakReference(this)
        }
        handleIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        // Only update getIntent() for the actively presented prompt, never when queued.
        handleIntent(intent)
    }

    override fun onStart() {
        super.onStart()
        isStartedVisible = true
    }

    override fun onResume() {
        super.onResume()
        if (wasPaused && active != null && hasWindowFocus()) {
            armApproveLockout()
        }
        wasPaused = false
    }

    override fun onPause() {
        wasPaused = true
        if (active != null) lockApprove()
        super.onPause()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (active == null) return
        if (hasFocus) armApproveLockout() else lockApprove()
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        active?.let { showReview(it) }
    }

    private fun handleIntent(intent: Intent?) {
        val tag = intent?.data?.lastPathSegment
        val prompt = tag?.let { t -> pending.values.firstOrNull { it.tag == t } }
        if (prompt == null || prompt.answer.isDone || prompt.remaining() <= 0L) {
            if (active == null) {
                if (pendingQueue.isEmpty()) {
                    Toast.makeText(this, "Certificate request unavailable. Retry on the desktop.", Toast.LENGTH_SHORT).show()
                }
                advanceQueueOrFinish()
            }
            return
        }
        enqueueOrPresent(prompt)
    }

    private fun enqueueOrPresent(prompt: Prompt) {
        if (prompt.answer.isDone || prompt.remaining() <= 0L) return
        if (active != null) {
            if (active === prompt) return
            if (prompt.tag !in pendingQueue && pendingQueue.size < MAX_PENDING) {
                pendingQueue.addLast(prompt.tag)
                updateQueueBadge()
            }
            return
        }
        if (prompt.owner != null && prompt.owner !== this) {
            advanceQueueOrFinish()
            return
        }
        presentPrompt(prompt)
    }

    private fun presentPrompt(prompt: Prompt) {
        setIntent(buildReviewIntent(this, prompt.tag))
        prompt.owner = this
        active = prompt
        authenticating = false
        showReview(prompt)
    }

    private fun clearActive(prompt: Prompt) {
        mainHandler.removeCallbacks(countdownTick)
        mainHandler.removeCallbacks(approveUnlockRunnable)
        val wasAuthenticating = authenticating
        authenticating = false
        active = null
        if (prompt.owner === this) prompt.owner = null
        approveBtn?.isEnabled = false
        denyBtn?.isEnabled = false
        approveBtn = null
        denyBtn = null
        countdownView = null
        queueBadgeView = null
        if (wasAuthenticating) {
            KeystoreManager.shared.cancelActivePrompt(prompt.handle)
        }
    }

    private fun dismissPrompt(prompt: Prompt) {
        pendingQueue.remove(prompt.tag)
        updateQueueBadge()
        if (active !== prompt) return
        clearActive(prompt)
        advanceQueueOrFinish()
    }

    private fun advanceQueueOrFinish() {
        while (pendingQueue.isNotEmpty()) {
            val nextTag = pendingQueue.removeFirst()
            val next = pending.values.firstOrNull { it.tag == nextTag }
            if (next != null && !next.answer.isDone && next.remaining() > 0L && next.owner == null) {
                presentPrompt(next)
                return
            }
        }
        if (!isFinishing && !isDestroyed) finish()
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

    private fun showReview(prompt: Prompt) {
        mainHandler.removeCallbacks(countdownTick)
        renderReviewCard(prompt)
        updateQueueBadge()
        armApproveLockout()
        mainHandler.post(countdownTick)
    }

    override fun onStop() {
        isStartedVisible = false
        super.onStop()
        releaseReview()
    }

    override fun onDestroy() {
        isStartedVisible = false
        releaseReview()
        synchronized(lock) {
            if (activeInstance?.get() === this) {
                activeInstance = null
            }
        }
        super.onDestroy()
    }

    private fun releaseReview() {
        val prompt = active
        if (prompt != null) {
            clearActive(prompt)
        }
        // A stopped popup can be reopened from its notification. Back still denies.
        if (!isChangingConfigurations) {
            if (prompt != null && (isFinishing || !prompt.notified)) {
                prompt.answer.complete(false)
            }
            while (pendingQueue.isNotEmpty()) {
                val tag = pendingQueue.removeFirst()
                val queued = pending.values.firstOrNull { it.tag == tag }
                if (queued != null && !queued.notified) {
                    queued.answer.complete(false)
                }
            }
            if (!isFinishing && !isDestroyed) finish()
        }
    }

    private fun startBiometricApproval(prompt: Prompt) {
        if (authenticating || approveLockoutActive || prompt.answer.isDone || prompt.remaining() <= 0L) return
        authenticating = true
        approveBtn?.isEnabled = false
        approveBtn?.alpha = 0.55f
        denyBtn?.isEnabled = false
        denyBtn?.alpha = 0.55f
        KeystoreManager.shared.authenticateUser(
            activity = this,
            title = prompt.title,
            subtitle = prompt.subtitle,
            scopeTag = prompt.handle,
            onSuccess = {
                if (active === prompt) {
                    authenticating = false
                    prompt.answer.complete(prompt.remaining() > 0L)
                    dismissPrompt(prompt)
                }
            },
            onError = { error ->
                // SystemUI can cancel before onStop when the screen locks.
                if (active === prompt) {
                    authenticating = false
                    if (!isFinishing && !prompt.answer.isDone) {
                        showReview(prompt)
                        if (!error.contains("cancel", ignoreCase = true)) {
                            Toast.makeText(this, error, Toast.LENGTH_SHORT).show()
                        }
                    }
                }
            },
        )
    }

    private fun renderReviewCard(prompt: Prompt) {
        val bidi = BidiFormatter.getInstance()
        val root = FrameLayout(this).apply {
            setBackgroundColor(Color.TRANSPARENT)
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            )
        }
        setContentView(root)
        ViewCompat.setOnApplyWindowInsetsListener(root) { view, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout(),
            )
            view.setPadding(
                bars.left + dp(12),
                bars.top + dp(16),
                bars.right + dp(12),
                bars.bottom + dp(12),
            )
            insets
        }
        ViewCompat.requestApplyInsets(root)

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

        val headerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            )
        }
        val titleTv = TextView(this).apply {
            text = bidi.unicodeWrap(prompt.title)
            setTextColor(COLOR_ON_SURFACE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 19f)
            setTypeface(null, Typeface.BOLD)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(8)
            }
        }
        val remainingSec = (prompt.remaining() / 1000L).coerceAtLeast(0L)
        val countdownChip = makeChip(
            text = "Expires in ${remainingSec}s",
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
        chipsRow.addView(
            makeChip(
                text = "Client: ${bidi.unicodeWrap(prompt.desktop)}",
                bgColor = COLOR_GREEN_BG,
                borderColor = COLOR_GREEN_BORDER,
                textColor = COLOR_GREEN_FG,
            ).apply {
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
            },
        )
        prompt.desktopShortHash?.let { shortHash ->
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

        val warnings = computeCertificateWarnings(
            serial = prompt.serial,
            validAfter = prompt.validAfter,
            validBefore = prompt.validBefore,
            replaced = prompt.replacedCertificate,
            nowEpochSeconds = System.currentTimeMillis() / 1000L,
        )
        if (warnings.isNotEmpty()) {
            val warnBanner = TextView(this).apply {
                text = warnings.joinToString("\n") { "Warning: $it" }
                setTextColor(COLOR_RED_FG)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
                setTypeface(null, Typeface.BOLD)
                setPadding(dp(12), dp(10), dp(12), dp(10))
                background = roundedRect(COLOR_RED_BG, COLOR_RED_BORDER, dp(1), 12f)
                layoutParams = marginTopParams(12)
            }
            card.addView(warnBanner)
        }

        card.addView(makeSectionHeader("VERIFIED CERTIFICATE DETAILS", topMarginDp = 16))

        val detailsBox = makeBox(COLOR_SURFACE_CONTAINER, COLOR_OUTLINE_VARIANT)
        detailsBox.addView(makeLabeledLine("Key: ", bidi.unicodeWrap(prompt.keyLabel)))
        detailsBox.addView(makeLabeledLine("Key Fingerprint: ", bidi.unicodeWrap(prompt.keyFingerprint), monoValue = true))
        detailsBox.addView(makeLabeledLine("Signing CA: ", bidi.unicodeWrap(prompt.caFingerprint), monoValue = true))
        if (prompt.certFingerprint.isNotEmpty()) {
            detailsBox.addView(
                makeLabeledLine("Cert Fingerprint: ", bidi.unicodeWrap(prompt.certFingerprint), monoValue = true),
            )
        }
        addCappedList(
            container = detailsBox,
            label = "Principals",
            emptyText = "Unrestricted by certificate",
            list = prompt.principals,
            formatItem = { bidi.unicodeWrap(sanitizeCertListItem(it)) },
        )
        addCappedList(
            container = detailsBox,
            label = "Critical Options",
            emptyText = "None",
            list = prompt.criticalOptions,
            formatItem = { opt -> formatOption(opt, bidi) },
        )
        addCappedList(
            container = detailsBox,
            label = "Extensions",
            emptyText = "None",
            list = prompt.extensions,
            formatItem = { ext -> formatOption(ext, bidi) },
        )
        if (prompt.certKeyId.isNotEmpty()) {
            detailsBox.addView(
                makeLabeledLine("Cert ID: ", bidi.unicodeWrap(sanitizeCertListItem(prompt.certKeyId)), monoValue = true),
            )
        }
        detailsBox.addView(makeLabeledLine("Serial: ", bidi.unicodeWrap(prompt.serial), monoValue = true))
        detailsBox.addView(makeLabeledLine("Valid From: ", formatEpochSeconds(prompt.validAfter)))
        detailsBox.addView(makeLabeledLine("Valid Until: ", formatEpochSeconds(prompt.validBefore)))
        card.addView(detailsBox)

        prompt.replacedCertificate?.let { old ->
            card.addView(makeSectionHeader("REPLACED CERTIFICATE (SAME CA)", topMarginDp = 14))
            val oldBox = makeBox(COLOR_YELLOW_BG, COLOR_YELLOW_BORDER)
            if (old.certFingerprint.isNotEmpty()) {
                oldBox.addView(
                    makeLabeledLine("Cert Fingerprint: ", bidi.unicodeWrap(old.certFingerprint), monoValue = true),
                )
            }
            if (old.certKeyId.isNotEmpty()) {
                oldBox.addView(
                    makeLabeledLine("Cert ID: ", bidi.unicodeWrap(sanitizeCertListItem(old.certKeyId)), monoValue = true),
                )
            }
            oldBox.addView(makeLabeledLine("Serial: ", bidi.unicodeWrap(old.serial), monoValue = true))
            oldBox.addView(makeLabeledLine("Valid From: ", formatEpochSeconds(old.validAfter)))
            oldBox.addView(makeLabeledLine("Valid Until: ", formatEpochSeconds(old.validBefore)))
            addCappedList(
                container = oldBox,
                label = "Principals",
                emptyText = "Unrestricted by certificate",
                list = old.principals,
                formatItem = { bidi.unicodeWrap(sanitizeCertListItem(it)) },
            )
            card.addView(oldBox)
        }

        val btnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = marginTopParams(18)
        }
        val deny = makeActionButton(
            label = "Deny",
            bgColor = COLOR_ERROR_CONTAINER,
            textColor = COLOR_ON_ERROR_CONTAINER,
            weight = 1f,
            marginEndDp = 10,
        ).apply {
            isEnabled = !authenticating
            alpha = if (authenticating) 0.55f else 1f
            setOnClickListener {
                prompt.answer.complete(false)
                dismissPrompt(prompt)
            }
        }
        val approve = makeActionButton(
            label = "Approve with Biometrics",
            bgColor = COLOR_PRIMARY,
            textColor = COLOR_ON_PRIMARY,
            weight = 2f,
            marginEndDp = 0,
        ).apply {
            isEnabled = false
            alpha = 0.55f
            setOnClickListener { startBiometricApproval(prompt) }
        }
        denyBtn = deny
        approveBtn = approve
        btnRow.addView(deny)
        btnRow.addView(approve)
        card.addView(btnRow)

        scroll.addView(card)
        root.addView(scroll)
    }

    private fun formatOption(option: CertificateOption, bidi: BidiFormatter): String {
        val name = bidi.unicodeWrap(sanitizeCertListItem(option.name))
        if (option.value.isEmpty()) return name
        return "$name = ${bidi.unicodeWrap(sanitizeCertListItem(option.value))}"
    }

    // Render all displayed entries in a single TextView so large certificates cannot inflate
    // thousands of views.
    private fun <T> addCappedList(
        container: LinearLayout,
        label: String,
        emptyText: String,
        list: CappedList<T>,
        formatItem: (T) -> String,
    ) {
        if (list.isEmpty) {
            container.addView(makeLabeledLine("$label: ", emptyText))
            return
        }
        val shown = list.items.take(MAX_CERT_LIST_ITEMS)
        val omitted = (list.totalCount - shown.size).coerceAtLeast(0)
        container.addView(makeLabeledLine("$label (${list.totalCount}):", ""))
        container.addView(
            TextView(this).apply {
                text = shown.joinToString("\n") { "• ${formatItem(it)}" }
                typeface = Typeface.MONOSPACE
                setTextColor(COLOR_ON_SURFACE)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                setPadding(dp(10), dp(2), 0, dp(2))
                layoutParams = marginTopParams(2)
            },
        )
        if (omitted > 0) {
            container.addView(
                TextView(this).apply {
                    text = "… +$omitted more not shown"
                    setTextColor(COLOR_YELLOW_FG)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                    setPadding(dp(10), 0, 0, dp(2))
                },
            )
        }
    }

    private fun makeBox(fillColor: Int, strokeColor: Int): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(14), dp(12), dp(14), dp(12))
        background = roundedRect(
            fillColor = fillColor,
            strokeColor = strokeColor,
            strokeWidthPx = dp(1),
            radiusDp = 16f,
        )
        layoutParams = marginTopParams(6)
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
        if (strokeWidthPx > 0) setStroke(strokeWidthPx, strokeColor)
        cornerRadius = TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            radiusDp,
            resources.displayMetrics,
        )
    }

    private fun makeChip(
        text: String,
        bgColor: Int,
        borderColor: Int,
        textColor: Int,
    ): TextView = TextView(this).apply {
        this.text = text
        setTextColor(textColor)
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        setTypeface(null, Typeface.BOLD)
        setPadding(dp(10), dp(4), dp(10), dp(4))
        background = roundedRect(bgColor, borderColor, dp(1), 999f)
    }

    private fun makeSectionHeader(label: String, topMarginDp: Int): TextView = TextView(this).apply {
        text = label
        setTextColor(COLOR_PRIMARY)
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
        setTypeface(null, Typeface.BOLD)
        letterSpacing = 0.06f
        layoutParams = marginTopParams(topMarginDp)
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
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
            layoutParams = marginTopParams(3)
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
}

class CertificateDenyReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        intent.data?.lastPathSegment?.let { CertificateApprovalActivity.deny(it) }
    }
}
