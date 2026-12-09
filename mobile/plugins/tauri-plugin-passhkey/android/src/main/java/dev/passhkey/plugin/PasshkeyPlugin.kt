package dev.passhkey.plugin

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.app.AlertDialog
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.util.Base64
import android.util.Log
import android.webkit.WebView
import android.widget.Toast
import androidx.activity.result.ActivityResult
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.Permission
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import app.tauri.plugin.PluginManager
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.tasks.await
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONArray

@InvokeArg
class PermissionArgs {
    var request: String? = null
}

@InvokeArg
class SetupLinkArgs {
    lateinit var page: String
}

@InvokeArg
class AuthenticateBiometricArgs {
    lateinit var title: String
    var subtitle: String? = null
}

@InvokeArg
class GenerateKeyArgs {
    lateinit var alias: String
    lateinit var keyType: String
    lateinit var label: String
    var allowSoftware: Boolean = false
    var invalidateOnBiometricEnrollment: Boolean = false
}

@InvokeArg
class AttestPairingArgs {
    lateinit var challengeB64: String
}

@InvokeArg
class PrepareImportArgs {
    lateinit var requestHandle: String
    lateinit var alias: String
    lateinit var pairing: String
    lateinit var publicBlob: String
    lateinit var signingPublicBlob: String
    lateinit var keyType: String
    lateinit var algorithmName: String
    lateinit var desktop: String
    var expiresAt: Long = 0
    var challenge: String? = null
    var invalidateOnBiometricEnrollment: Boolean? = null
}

@InvokeArg
class FinishImportArgs {
    lateinit var alias: String
    lateinit var pairing: String
    lateinit var wrapper: String
    lateinit var aesWrapper: String
    lateinit var sealedSeed: String
}

@InvokeArg
class ProbeKeyStatusesArgs {
    lateinit var keysJson: String
}

@InvokeArg
class ShowToastArgs {
    lateinit var message: String
    var longDuration: Boolean = false
}

internal class PluginHostCoordinator<H : Any, P : Any>(
    private val isLiveHost: (H) -> Boolean,
    private val isHostResumed: (H) -> Boolean,
    private val isApprovalVisible: () -> Boolean = { false },
    private val onQueuedDeepLinkIgnored: () -> Unit = {},
) {
    @Volatile
    var activePlugin: P? = null
        private set

    private var activeHostState: HostBinding? = null
    private var pendingDeepLinkUri: String? = null

    val isAppForeground: Boolean
        get() = synchronized(this) {
            val state = activeHostState ?: return@synchronized false
            state.hostVisible && isLiveHost(state.currentHost) && !isApprovalVisible()
        }

    inner class HostBinding(
        private val owner: P,
        initialHost: H,
        private val onAttachHost: (H) -> Unit,
    ) {
        @Volatile
        var currentHost: H = initialHost
            private set

        private var attachedHost: H? = null
        internal var hostVisible: Boolean = false
        internal var pairingReady: Boolean = false

        fun bindHost(host: H): Boolean {
            if (!isLiveHost(host)) return false
            val needsAttach: Boolean
            synchronized(this@PluginHostCoordinator) {
                if (currentHost !== host) {
                    currentHost = host
                    pairingReady = false
                }
                hostVisible = isHostResumed(host)
                needsAttach = attachedHost !== host
                if (needsAttach) {
                    attachedHost = host
                }
                activePlugin = owner
                activeHostState = this
            }
            if (needsAttach) {
                onAttachHost(host)
            }
            return true
        }

        fun resolveLiveHost(
            managerHost: H?,
            contextualHost: H? = null,
            isContextual: Boolean = false,
        ): H? {
            val candidate = if (isContextual) {
                contextualHost?.takeIf(isLiveHost)
            } else {
                managerHost?.takeIf(isLiveHost) ?: currentHost.takeIf(isLiveHost)
            } ?: return null
            bindHost(candidate)
            return candidate
        }

        fun updateVisibility(host: H, visible: Boolean) {
            synchronized(this@PluginHostCoordinator) {
                if (currentHost === host) {
                    hostVisible = visible && isLiveHost(host)
                }
            }
        }

        fun onDestroy(host: H) {
            synchronized(this@PluginHostCoordinator) {
                if (attachedHost === host) {
                    attachedHost = null
                }
                if (currentHost === host) {
                    hostVisible = false
                    pairingReady = false
                    if (activePlugin === owner) {
                        activePlugin = null
                        activeHostState = null
                    }
                }
            }
        }

        fun takePendingPairingUri(
            managerHost: H?,
            contextualHost: H? = null,
            isContextual: Boolean = false,
        ): String? {
            val host = resolveLiveHost(managerHost, contextualHost, isContextual)
            return synchronized(this@PluginHostCoordinator) {
                if (host == null || activePlugin !== owner) return@synchronized null
                pairingReady = true
                pendingDeepLinkUri.also { pendingDeepLinkUri = null }
            }
        }
    }

    fun dispatchPairingDeepLink(uri: String): P? {
        var ignored = false
        val target = synchronized(this) {
            val state = activeHostState
            val plugin = activePlugin
            if (plugin == null || state == null || !state.pairingReady || !isLiveHost(state.currentHost)) {
                if (state != null && !isLiveHost(state.currentHost)) {
                    state.pairingReady = false
                }
                // Do not let a second external link overwrite an unread queued pairing URI.
                if (pendingDeepLinkUri == null) {
                    pendingDeepLinkUri = uri
                } else {
                    ignored = true
                }
                return@synchronized null
            }
            plugin
        }
        if (ignored) onQueuedDeepLinkIgnored()
        return target
    }
}

private tailrec fun Context.findActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext?.takeIf { it !== this }?.findActivity()
    else -> null
}

@TauriPlugin(
    permissions = [
        Permission(strings = [Manifest.permission.CAMERA], alias = "camera"),
    ],
)
class PasshkeyPlugin(initialActivity: Activity) : Plugin(initialActivity) {
    private val keystore = KeystoreManager.shared
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val mainHandler = Handler(Looper.getMainLooper())
    private var activeToast: Toast? = null
    private var qrScan: QrScan? = null

    private data class PermissionRequest(
        val permissions: List<String>,
        val onComplete: (Map<String, Boolean>) -> Unit,
    )

    // Serialized runtime permission state, accessed strictly on the main thread.
    private val permissionQueue = ArrayDeque<PermissionRequest>()
    private var permissionInFlight = false

    private val hostBinding = hostCoordinator.HostBinding(this, initialActivity) { host ->
        keystore.attachContext(host)
        applyWindowSecurityFlags(host)
        observeVisibility(host)
        mainHandler.post { drainPermissionQueue() }
    }

    init {
        keystore.attachContext(initialActivity)
        NotificationSettings.register(initialActivity)
        PasshkeyMessagingService.clearStaleApprovalNotificationsOnce(initialActivity)
        hostBinding.bindHost(initialActivity)
        // Rust may open its sealed state as soon as plugin registration returns.
        runCatching {
            runBlocking(Dispatchers.IO) { WakeBridge.registerKeystoreBridge(initialActivity) }
        }.onFailure { e ->
            Log.e(TAG, "Failed to register KeystoreManager JNI bridge: ${e.message}", e)
        }
    }

    private fun observeVisibility(host: Activity) {
        host.runOnUiThread {
            val lifecycleHost = host as? FragmentActivity
            if (lifecycleHost == null) {
                hostBinding.updateVisibility(host, isActivityLive(host))
                return@runOnUiThread
            }
            lifecycleHost.lifecycle.addObserver(LifecycleEventObserver { source, event ->
                // Gate on RESUMED (not STARTED) so translucent approval popups and paused
                // split-screen panes do not count as foreground.
                hostBinding.updateVisibility(
                    host,
                    source.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED),
                )
                if (event == Lifecycle.Event.ON_STOP) {
                    keystore.cancelPromptForActivity(host)
                }
            })
        }
    }

    @SuppressLint("ClickableViewAccessibility")
    override fun load(webView: WebView) {
        super.load(webView)
        val webViewHost = webView.context?.findActivity()
        val host = if (webViewHost != null && hostBinding.bindHost(webViewHost)) {
            webViewHost
        } else {
            resolveLiveHost() ?: hostBinding.currentHost
        }
        applyWindowSecurityFlags(host)
        host.runOnUiThread {
            webView.filterTouchesWhenObscured = true
            webView.setOnTouchListener { _, event -> shouldBlockTouch(event) }
        }
    }

    private fun applyWindowSecurityFlags(host: Activity) {
        host.runOnUiThread {
            host.window?.apply {
                applyOverlayProtection()
                installObscuredTouchFilter()
            }
        }
    }

    override fun onRestart(activity: AppCompatActivity) {
        super.onRestart(activity)
        hostBinding.bindHost(activity)
    }

    override fun onResume(activity: AppCompatActivity) {
        super.onResume(activity)
        // Tauri reuses registered plugins when an Activity opens in a live process.
        hostBinding.bindHost(activity)
        mainHandler.post { drainPermissionQueue() }
    }

    override fun onDestroy(activity: AppCompatActivity) {
        keystore.cancelPromptForActivity(activity)
        qrScan?.takeIf { it.host === activity }?.finish()
        hostBinding.onDestroy(activity)
        mainHandler.post {
            if (resolveLiveHost() == null) {
                permissionInFlight = false
                val queued = permissionQueue.toList()
                permissionQueue.clear()
                for (req in queued) {
                    req.onComplete(emptyMap())
                }
            }
        }
        super.onDestroy(activity)
    }

    private fun resolveLiveHost(invoke: Invoke? = null): Activity? =
        hostBinding.resolveLiveHost(
            managerHost = PluginManager.activity,
            contextualHost = invoke?.activity,
            isContextual = invoke?.isContextual == true,
        )

    private fun resolveResumedPromptHost(invoke: Invoke): FragmentActivity? =
        (resolveLiveHost(invoke) as? FragmentActivity)?.takeIf(::isResumedPromptHost)

    private fun appContext(invoke: Invoke? = null): Context {
        val host = resolveLiveHost(invoke) ?: PluginManager.activity ?: hostBinding.currentHost
        return host.applicationContext ?: host
    }

    private fun missingPermissions(
        permissions: List<String>,
        context: Context = appContext(),
    ): List<String> = permissions.filter {
        ContextCompat.checkSelfPermission(context, it) != PackageManager.PERMISSION_GRANTED
    }

    private fun enqueuePermissionsOnMain(
        permissions: List<String>,
        onComplete: (Map<String, Boolean>) -> Unit,
    ) {
        permissionQueue.addLast(PermissionRequest(permissions, onComplete))
        drainPermissionQueue()
    }

    private fun drainPermissionQueue() {
        while (!permissionInFlight) {
            val next = permissionQueue.firstOrNull() ?: return
            val host = PluginManager.activity
            if (host == null || !isActivityLive(host)) {
                if (isActivityLive(hostBinding.currentHost)) return
                permissionQueue.removeFirst()
                next.onComplete(emptyMap())
                continue
            }
            hostBinding.bindHost(host)

            val missing = missingPermissions(next.permissions, host)
            permissionQueue.removeFirst()
            if (missing.isEmpty()) {
                next.onComplete(next.permissions.associateWith { true })
                continue
            }

            permissionInFlight = true
            try {
                PluginManager.requestPermissions(missing.toTypedArray()) { result ->
                    mainHandler.post {
                        permissionInFlight = false
                        next.onComplete(result)
                        drainPermissionQueue()
                    }
                }
            } catch (e: Exception) {
                Log.w(TAG, "requestPermissions failed: ${e.message}")
                permissionInFlight = false
                next.onComplete(emptyMap())
                mainHandler.post { drainPermissionQueue() }
            }
            return
        }
    }

    @Command
    fun getDeviceName(invoke: Invoke) {
        val context = appContext(invoke)
        val configuredName = try {
            Settings.Global.getString(context.contentResolver, Settings.Global.DEVICE_NAME)
                ?.trim()?.takeIf { it.isNotEmpty() }
        } catch (e: SecurityException) {
            Log.w(TAG, "Could not read Android device name", e)
            null
        }
        val name = configuredName ?: Build.MODEL.trim().takeIf {
            it.isNotEmpty() && !it.equals(Build.UNKNOWN, ignoreCase = true)
        }
        invoke.resolve(JSObject().apply { name?.let { put("name", it) } })
    }

    @Command
    fun flushPendingNotificationActions(invoke: Invoke) {
        val context = appContext(invoke)
        keystore.attachContext(context)
        scope.launch {
            // Retry Keystore initialization before dispatching, without blocking BLE on failure.
            runCatching { WakeBridge.registerKeystoreBridge(context) }.onFailure { e ->
                Log.e(TAG, "Failed to register KeystoreManager JNI bridge (${e.javaClass.simpleName})")
            }
            nativeRuntimeReady = true
            invoke.resolve()
        }
    }

    @Command
    fun getStateDir(invoke: Invoke) {
        val path = WakeBridge.resolveStateDir(appContext(invoke))
        invoke.resolve(JSObject().apply { put("path", path) })
    }

    @Command
    fun getStateKeySecurityLevel(invoke: Invoke) {
        scope.launch {
            try {
                val level = KeystoreManager.stateKeySecurityLevel()
                invoke.resolve(JSObject().apply { level?.let { put("securityLevel", it) } })
            } catch (e: Exception) {
                invoke.reject("Could not query state key security level: ${e.message}")
            }
        }
    }

    private fun notificationSettingsIntent(host: Activity) =
        Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, host.packageName)

    private fun enableNotifications(host: Activity, invoke: Invoke, report: () -> Unit) {
        NotificationSettings.setMuted(host, false)
        if (NotificationSettings.systemAllowsAlerts(host)) return report()

        fun openSettings() {
            try {
                host.startActivity(notificationSettingsIntent(host))
                report()
            } catch (_: Exception) {
                invoke.reject("Could not open notification settings")
            }
        }

        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return openSettings()
        val permission = Manifest.permission.POST_NOTIFICATIONS
        val missing = missingPermissions(listOf(permission), host)
        // A granted permission with a blocked channel needs the system UI, too.
        if (missing.isEmpty()) return openSettings()
        val canRetry = host.shouldShowRequestPermissionRationale(permission)
        if (!canRetry && NotificationSettings.previouslyAsked(host)) return openSettings()

        enqueuePermissionsOnMain(missing) { result ->
            if (permission in result) NotificationSettings.recordRequest(host)
            // A device may already have a fixed denial before we recorded a request.
            // Don't redirect on an ordinary first or second denial, or a dismissed dialog.
            if (result[permission] == false && !canRetry &&
                !host.shouldShowRequestPermissionRationale(permission)) {
                openSettings()
            } else {
                report()
            }
        }
    }

    @Command
    fun connectionPermissions(invoke: Invoke) {
        val request = invoke.parseArgs(PermissionArgs::class.java).request
        mainHandler.post {
            val host = resolveLiveHost(invoke)
            val context = host ?: appContext(invoke)
            fun report() {
                invoke.resolve(JSObject().apply {
                    put("notifications", NotificationSettings.alertsEnabled(context))
                    put("bluetooth", missingPermissions(BleGattService.requiredPermissions, context).isEmpty())
                })
            }
            when (request) {
                "muteNotifications" -> NotificationSettings.setMuted(context, true)
                "notifications" -> {
                    if (host == null) return@post invoke.reject("Could not open notification settings")
                    return@post enableNotifications(host, invoke, ::report)
                }
                "bluetooth" -> {
                    if (host == null) return@post report()
                    enqueuePermissionsOnMain(BleGattService.requiredPermissions) { report() }
                    return@post
                }
                null -> Unit
                else -> return@post invoke.reject("Unknown permission")
            }
            report()
        }
    }

    @Command
    fun openSetupLink(invoke: Invoke) {
        val page = invoke.parseArgs(SetupLinkArgs::class.java).page
        mainHandler.post {
            val host = resolveLiveHost(invoke)
                ?: return@post invoke.reject("Could not open this page")
            val intent = when (page) {
                "privacy", "selfhost" -> Intent(Intent.ACTION_VIEW, Uri.parse("https://passhkey.jmgao.dev/$page"))
                "notifications" -> notificationSettingsIntent(host)
                "permissions" -> Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${host.packageName}"))
                else -> return@post invoke.reject("Unknown setup link")
            }
            try {
                host.startActivity(intent)
                invoke.resolve()
            } catch (_: Exception) {
                invoke.reject("Could not open this page")
            }
        }
    }

    @Command
    fun probeKeystoreCapabilities(invoke: Invoke) {
        resolveLiveHost(invoke)
        scope.launch {
            try {
                val caps = keystore.probeCapabilities()
                invoke.resolve(
                    JSObject().apply {
                        put("aesGcmSecurityLevel", caps.aesGcmSecurityLevel)
                        put("ed25519SecurityLevel", caps.ed25519SecurityLevel)
                        put("ecP384SecurityLevel", caps.ecP384SecurityLevel)
                        put("rsa3072SecurityLevel", caps.rsa3072SecurityLevel)
                        put("rsa4096SecurityLevel", caps.rsa4096SecurityLevel)
                    },
                )
            } catch (e: Exception) {
                invoke.reject("Keystore capability probe failed: ${e.message}")
            }
        }
    }

    @Command
    fun probeKeyStatuses(invoke: Invoke) {
        val args = invoke.parseArgs(ProbeKeyStatusesArgs::class.java)
        val context = appContext(invoke)
        scope.launch {
            try {
                keystore.attachContext(context)
                val arr = JSONArray(args.keysJson)
                val entries = List(arr.length()) { i ->
                    val obj = arr.getJSONObject(i)
                    KeyProbeEntry(
                        alias = obj.getString("alias"),
                        keyType = obj.getString("keyType"),
                        protectionTier = obj.getString("protectionTier"),
                        hasSealedSeed = obj.optBoolean("hasSealedSeed", false),
                    )
                }
                val statusesObj = JSObject().apply {
                    keystore.probeKeyStatuses(entries).forEach { (alias, status) -> put(alias, status) }
                }
                invoke.resolve(JSObject().apply { put("statuses", statusesObj) })
            } catch (e: Exception) {
                invoke.reject("Keystore status probe failed: ${e.message}")
            }
        }
    }

    @Command
    fun authenticateBiometric(invoke: Invoke) {
        val args = invoke.parseArgs(AuthenticateBiometricArgs::class.java)
        mainHandler.post {
            val fragActivity = resolveResumedPromptHost(invoke)
                ?: return@post invoke.reject("Open Passhkey in the foreground to authenticate")
            keystore.authenticateUser(
                activity = fragActivity,
                title = args.title,
                subtitle = args.subtitle,
                canPresent = { isResumedPromptHost(fragActivity) },
                onSuccess = { invoke.resolve() },
                onError = { err -> invoke.reject(err) },
            )
        }
    }

    @Command
    fun attestPairing(invoke: Invoke) {
        val args = invoke.parseArgs(AttestPairingArgs::class.java)
        scope.launch {
            try {
                val challenge = Base64.decode(args.challengeB64, Base64.NO_WRAP)
                val chain = KeystoreManager.attestPairing(challenge)
                invoke.resolve(JSObject().apply { put("chain", JSONArray(chain.toList())) })
            } catch (e: Exception) {
                Log.w(TAG, "attestPairing failed (${e.javaClass.simpleName})")
                invoke.reject("Pairing hardware attestation failed: ${e.message}")
            }
        }
    }

    private fun keyResult(res: KeyGenOutcome): JSObject = JSObject().apply {
        res.hardwarePublicKeyB64?.let { put("hardwarePublicKeyB64", it) }
        res.sshPublicKeyBlobB64?.let { put("sshPublicKeyBlobB64", it) }
        res.sealedSeedB64?.let { put("sealedSeedB64", it) }
        put("protectionTier", res.protectionTier)
        put("securityLevel", res.securityLevel)
        val policy = JSObject().apply {
            put("kind", res.authPolicyKind)
            res.authWindowSeconds?.let { put("seconds", it) }
        }
        put("authPolicy", policy)
        put("invalidateOnBiometricEnrollment", res.invalidateOnBiometricEnrollment)
    }

    @Command
    fun prepareImport(invoke: Invoke) {
        val args = invoke.parseArgs(PrepareImportArgs::class.java)
        val invalidateOnEnrollment = args.invalidateOnBiometricEnrollment
            ?: return invoke.reject("Missing import enrollment policy")
        val expectedBlob: ByteArray
        val signingPublicBlob: ByteArray
        val challenge: ByteArray?
        try {
            expectedBlob = Base64.decode(args.publicBlob, Base64.NO_WRAP)
            signingPublicBlob = Base64.decode(args.signingPublicBlob, Base64.NO_WRAP)
            challenge = args.challenge?.let { Base64.decode(it, Base64.NO_WRAP) }
        } catch (_: IllegalArgumentException) {
            return invoke.reject("Invalid import payload encoding")
        }
        mainHandler.post {
            val host = resolveResumedPromptHost(invoke)
                ?: return@post invoke.reject("Open Passhkey to import keys")
            keystore.prepareImport(
                activity = host,
                requestHandle = args.requestHandle,
                alias = args.alias,
                pairing = args.pairing,
                expectedBlob = expectedBlob,
                signingPublicBlob = signingPublicBlob,
                keyType = args.keyType,
                algorithmName = args.algorithmName,
                desktop = args.desktop,
                expiresAt = args.expiresAt,
                challenge = challenge,
                invalidateOnEnrollment = invalidateOnEnrollment,
                canPresent = { isResumedPromptHost(host) },
                approved = { chain -> invoke.resolve(JSObject().apply { put("chain", JSONArray(chain)) }) },
                error = { message -> invoke.reject(message) },
            )
        }
    }

    @Command
    fun finishImport(invoke: Invoke) {
        resolveLiveHost(invoke)
        val args = invoke.parseArgs(FinishImportArgs::class.java)
        try {
            val outcome = keystore.finishImport(
                alias = args.alias,
                pairing = args.pairing,
                wrapper = Base64.decode(args.wrapper, Base64.NO_WRAP),
                aesWrapper = Base64.decode(args.aesWrapper, Base64.NO_WRAP),
                sealed = Base64.decode(args.sealedSeed, Base64.NO_WRAP),
            )
            invoke.resolve(keyResult(outcome))
        } catch (e: Exception) {
            Log.w(TAG, "finishImport failed (${e.javaClass.simpleName})")
            if (keystore.isPermanentlyInvalidatedError(e)) {
                invoke.reject("Imported key permanently invalidated by Android Keystore")
            } else {
                invoke.reject("Import expired or rejected")
            }
        }
    }

    @Command
    fun generateKey(invoke: Invoke) {
        val args = invoke.parseArgs(GenerateKeyArgs::class.java)
        mainHandler.post {
            val fragActivity = resolveResumedPromptHost(invoke)
                ?: return@post invoke.reject("Open Passhkey in the foreground to generate a key")
            scope.launch {
                keystore.generateKey(
                    activity = fragActivity,
                    alias = args.alias,
                    keyType = args.keyType,
                    label = args.label,
                    allowSoftware = args.allowSoftware,
                    invalidateOnEnrollment = args.invalidateOnBiometricEnrollment,
                    canPresent = { isResumedPromptHost(fragActivity) },
                    onSuccess = { res -> invoke.resolve(keyResult(res)) },
                    onError = { err -> invoke.reject(err) },
                )
            }
        }
    }

    @Command
    fun cancelBiometricPrompt(invoke: Invoke) = serviceCommand(invoke)

    @Command
    fun cancelImport(invoke: Invoke) = serviceCommand(invoke)

    @Command
    fun deleteKey(invoke: Invoke) = serviceCommand(invoke)

    private fun serviceCommand(invoke: Invoke) {
        val error = WakeBridge.dispatchServiceCommand(appContext(invoke), invoke.command, invoke.getRawArgs())
        if (error == null) invoke.resolve() else invoke.reject(error)
    }

    @Command
    fun startBleServer(invoke: Invoke) = serviceCommand(invoke)

    @Command
    fun stopBleServer(invoke: Invoke) = serviceCommand(invoke)

    @Command
    fun sendBleResponse(invoke: Invoke) = serviceCommand(invoke)

    @Command
    fun getFcmToken(invoke: Invoke) {
        val options = runCatching { FcmOptions.parse(invoke.getArgs()) }.getOrNull()
            ?: return invoke.reject("Invalid public Firebase Android configuration")
        val context = appContext(invoke)
        scope.launch {
            try {
                val session = FcmRuntime.enable(context, options)
                val token = withTimeoutOrNull(15_000L) {
                    FcmRuntime.requestToken(session).await()
                }
                when {
                    token == null -> invoke.reject("Timed out retrieving FCM registration token")
                    token.isBlank() -> invoke.reject("FCM returned an empty registration token")
                    else -> {
                        val delivered = FcmRuntime.ifCurrent(session) {
                            invoke.resolve(JSObject().apply { put("token", token) })
                        }
                        if (!delivered) invoke.reject("FCM was disabled while retrieving the token")
                    }
                }
            } catch (e: FcmRuntime.ConfigurationError) {
                invoke.reject(e.message)
            } catch (e: Exception) {
                Log.w(TAG, "Could not retrieve FCM token (${e.javaClass.simpleName})")
                invoke.reject("Could not retrieve FCM registration token")
            }
        }
    }

    @Command
    fun disableFcm(invoke: Invoke) {
        val context = appContext(invoke)
        scope.launch {
            try {
                FcmRuntime.disable(context)
                invoke.resolve()
            } catch (e: FcmRuntime.ConfigurationError) {
                invoke.reject(e.message)
            }
        }
    }

    @Command
    fun showErrorNotification(invoke: Invoke) = serviceCommand(invoke)

    @Command
    fun dismissNotification(invoke: Invoke) = serviceCommand(invoke)

    @Command
    fun showToast(invoke: Invoke) {
        val args = invoke.parseArgs(ShowToastArgs::class.java)
        val duration = if (args.longDuration) Toast.LENGTH_LONG else Toast.LENGTH_SHORT
        val context = appContext(invoke)
        mainHandler.post {
            activeToast?.cancel()
            val t = Toast.makeText(context, args.message, duration)
            activeToast = t
            t.show()
        }
        invoke.resolve()
    }

    @Command
    fun scanQrCode(invoke: Invoke) {
        mainHandler.post {
            if (qrScan != null) {
                invoke.reject("A QR scan is already in progress")
                return@post
            }
            val host = resolveLiveHost(invoke)
            if (host == null) {
                invoke.resolve(JSObject().apply { put("cancelled", true) })
                return@post
            }
            val scan = QrScan(host, invoke)
            qrScan = scan
            scan.start()
        }
    }

    private inner class QrScan(val host: Activity, val invoke: Invoke) {
        private var rationale: AlertDialog? = null

        fun start() {
            if (!isActivityLive(host)) return finish()
            val cameraPerms = listOf(Manifest.permission.CAMERA)
            if (missingPermissions(cameraPerms, host).isEmpty()) return launchScanner()
            try {
                rationale = AlertDialog.Builder(host)
                    .setTitle("Scan a pairing code")
                    .setMessage("Passhkey needs camera access to scan the QR code on your computer.")
                    .setNegativeButton("Cancel") { _, _ -> finish() }
                    .setOnCancelListener { finish() }
                    .setPositiveButton("Continue") { _, _ ->
                        if (qrScan !== this) return@setPositiveButton
                        rationale = null
                        enqueuePermissionsOnMain(cameraPerms) {
                            if (missingPermissions(cameraPerms, host).isEmpty()) launchScanner()
                            else finish(error = "Camera permission is required to scan pairing QR codes")
                        }
                    }
                    .create()
                    .apply {
                        window?.applyOverlayProtection()
                        window?.installObscuredTouchFilter()
                    }
                    .also { it.show() }
            } catch (e: RuntimeException) {
                Log.w(TAG, "Camera rationale unavailable (${e.javaClass.simpleName})")
                finish(error = "Could not open camera permission dialog")
            }
        }

        private fun launchScanner() {
            if (qrScan !== this) return
            if (!isActivityLive(host) || host !== resolveLiveHost()) return finish()
            val options = ScanOptions().apply {
                setCaptureActivity(QrCaptureActivity::class.java)
                setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                setPrompt("Scan the Passhkey QR code from your computer")
                setBeepEnabled(false)
                setOrientationLocked(true)
                setBarcodeImageEnabled(false)
            }
            try {
                startActivityForResult(invoke, ScanContract().createIntent(host, options), "onQrScanResult")
            } catch (e: RuntimeException) {
                Log.w(TAG, "QR scanner unavailable (${e.javaClass.simpleName})")
                finish(error = "Could not open QR scanner")
            }
        }

        fun finish(content: String? = null, error: String? = null) {
            if (qrScan !== this) return
            qrScan = null
            rationale?.dismiss()
            if (error != null) {
                invoke.reject(error)
            } else {
                invoke.resolve(JSObject().apply {
                    if (content != null) put("content", content)
                    put("cancelled", content == null)
                })
            }
        }
    }

    @ActivityCallback
    fun onQrScanResult(invoke: Invoke, result: ActivityResult) {
        val scan = qrScan?.takeIf { it.invoke === invoke } ?: return
        scan.finish(ScanContract().parseResult(result.resultCode, result.data)?.contents)
    }

    @Command
    fun takePendingPairingUri(invoke: Invoke) {
        // The WebView drains the pending URI only after installing its listener.
        val uri = hostBinding.takePendingPairingUri(
            managerHost = PluginManager.activity,
            contextualHost = invoke.activity,
            isContextual = invoke.isContextual,
        )
        invoke.resolve(JSObject().apply { uri?.let { put("uri", it) } })
    }

    companion object {
        private const val TAG = "PasshkeyPlugin"

        private fun isActivityLive(host: Activity): Boolean =
            !host.isFinishing && !host.isDestroyed

        private fun isActivityResumed(host: Activity): Boolean =
            if (host is FragmentActivity) {
                isActivityLive(host) && host.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)
            } else {
                isActivityLive(host)
            }

        internal fun isApprovalActivityVisible(): Boolean =
            SignApprovalActivity.isVisible() ||
                CertificateApprovalActivity.isVisible() ||
                KeystoreManager.importReviewVisible

        private fun isResumedPromptHost(host: FragmentActivity): Boolean =
            isActivityResumed(host) && !isApprovalActivityVisible()

        private val hostCoordinator = PluginHostCoordinator<Activity, PasshkeyPlugin>(
            isLiveHost = ::isActivityLive,
            isHostResumed = ::isActivityResumed,
            isApprovalVisible = ::isApprovalActivityVisible,
            onQueuedDeepLinkIgnored = {
                Log.w(TAG, "Ignoring pairing deep link while an unread link is already queued")
            },
        )

        val isAppForeground: Boolean get() = hostCoordinator.isAppForeground

        @Volatile
        internal var nativeRuntimeReady: Boolean = false
            private set

        @JvmStatic
        external fun nativeOnBleFrame(frameB64: String, deviceAddr: String?)

        @JvmStatic
        external fun nativeOnBleDisconnected(deviceAddr: String)

        @JvmStatic
        external fun nativeOnStateChanged()

        @JvmStatic
        external fun nativeOnFcmToken(stateDir: String, token: String, appId: String)

        fun handlePairingDeepLink(uri: String) {
            val plugin = hostCoordinator.dispatchPairingDeepLink(uri) ?: return
            plugin.trigger("pairing-uri", JSObject().apply { put("uri", uri) })
        }

        internal fun cancelPrompt(scopeTag: String?) {
            // Works on cold FCM wakes or after MainActivity destruction via KeystoreManager's handler.
            KeystoreManager.shared.cancelActivePrompt(scopeTag)
        }

        private val bleEmitLock = Any()

        fun emitBleFrame(frameB64: String, deviceAddr: String) {
            synchronized(bleEmitLock) {
                if (!nativeRuntimeReady) {
                    Log.w(TAG, "emitBleFrame dropped: native runtime not ready")
                    return
                }
                runCatching { nativeOnBleFrame(frameB64, deviceAddr) }
                    .onFailure { e -> Log.e(TAG, "nativeOnBleFrame failed: ${e.message}") }
            }
        }

        fun emitBleDisconnected(deviceAddr: String) {
            synchronized(bleEmitLock) {
                if (nativeRuntimeReady) {
                    runCatching { nativeOnBleDisconnected(deviceAddr) }
                }
            }
        }

        internal fun hasActiveNativeRuntime(): Boolean =
            hostCoordinator.activePlugin != null && nativeRuntimeReady

        // Called on the FirebaseMessagingService worker, including in a cold process.
        internal fun persistFcmToken(context: Context, token: String, session: FcmRuntime.Session) {
            if (token.isBlank()) return
            runCatching {
                WakeBridge.registerKeystoreBridge(context)
                if (FcmRuntime.current === session) {
                    nativeOnFcmToken(WakeBridge.resolveStateDir(context), token, session.options.appId)
                }
            }.onFailure { e ->
                Log.e(TAG, "nativeOnFcmToken failed (${e.javaClass.simpleName})")
            }
        }

        fun emitStateChanged() {
            val plugin = hostCoordinator.activePlugin ?: return
            if (!nativeRuntimeReady) return
            if (Looper.myLooper() == Looper.getMainLooper()) {
                plugin.scope.launch { notifyStateChanged() }
            } else {
                notifyStateChanged()
            }
        }

        private fun notifyStateChanged() {
            if (hasActiveNativeRuntime()) {
                runCatching { nativeOnStateChanged() }
                    .onFailure { e -> Log.e(TAG, "nativeOnStateChanged failed (${e.javaClass.simpleName})") }
            }
        }
    }
}
