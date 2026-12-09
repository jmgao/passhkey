package dev.passhkey.plugin

import android.app.NotificationManager
import android.content.Context
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject

/** JNI entry points shared by the Tauri plugin and cold Android components. */
object WakeBridge {
    private const val TAG = "PasshkeyWakeBridge"
    private val keystoreLock = Any()
    private var keystoreRegistered = false
    private val requestHandleRegex = Regex("^req_[0-9a-fA-F]{32}_[0-9a-fA-F]{32}$")

    internal fun registerKeystoreBridge(context: Context) {
        val appContext = context.applicationContext ?: context
        PasshkeyMessagingService.clearStaleApprovalNotificationsOnce(appContext)
        synchronized(keystoreLock) {
            if (!keystoreRegistered) {
                System.loadLibrary("passhkey_mobile_lib")
                val keystoreOk = KeystoreManager.nativeRegisterKeystoreClass(KeystoreManager::class.java)
                val bridgeOk = nativeRegisterBridge(appContext)
                check(keystoreOk && bridgeOk) {
                    "Native bridge registration failed (keystore=$keystoreOk, bridge=$bridgeOk)"
                }
                keystoreRegistered = true
            }
        }
    }

    @JvmStatic
    private external fun nativeRegisterBridge(context: Context): Boolean

    internal fun resolveStateDir(context: Context): String =
        context.noBackupFilesDir.absolutePath

    @JvmStatic
    fun stateDir(context: Context): String = resolveStateDir(context)

    @JvmStatic
    external fun nativeWake(dataDir: String)

    @JvmStatic
    external fun nativeConfirm(dataDir: String, challenge: String)

    @JvmStatic
    external fun nativeDenyPendingRequest(dataDir: String, requestHandle: String): String?

    @JvmStatic
    fun awaitCertificate(context: Context, handle: String): Boolean = CertificateApprovalActivity.awaitAnswer(context, handle)

    @JvmStatic
    fun isRelayForeground(): Boolean =
        PasshkeyPlugin.hasActiveNativeRuntime() && PasshkeyPlugin.isAppForeground

    @JvmStatic
    fun isBleRunning(): Boolean = BleGattService.isRunning()

    @JvmStatic
    fun dispatchServiceCommand(context: Context, command: String, encoded: String): String? {
        return try {
            val args = JSONObject(encoded)
            when (command) {
                "startBleServer" -> BleGattService.startOrUpdate(context, args)
                "stopBleServer" -> BleGattService.stop(context)
                "sendBleResponse" -> {
                    val service = BleGattService.activeInstance ?: return "BLE GATT service is not running"
                    service.sendResponsePayload(
                        args.getString("payloadB64"), args.getInt("transferId"), args.optNonEmptyString("targetAddr"),
                    ).getOrThrow()
                }
                "cancelBiometricPrompt" -> PasshkeyPlugin.cancelPrompt(args.optNonEmptyString("scopeTag"))
                "cancelImport" -> KeystoreManager.shared.cancelImport(
                    args.getString("requestHandle"),
                    args.optNonEmptyString("alias"),
                )
                "deleteKey" -> {
                    KeystoreManager.shared.attachContext(context)
                    KeystoreManager.shared.deleteKey(args.getString("alias"))
                }
                "dismissNotification" -> dismissNotification(context, args.getString("requestHandle"))
                "showErrorNotification" -> PasshkeyMessagingService.showErrorNotification(
                    context = context,
                    requestHandle = args.getString("requestHandle"),
                    title = args.getString("title"),
                    body = args.getString("body"),
                )
                else -> return "Unknown service command"
            }
            null
        } catch (e: Exception) {
            "$command failed: ${e.message}"
        }
    }

    /** Called only for authenticated actions from the live socket. */
    @JvmStatic
    fun dispatchRelayAction(context: Context, encoded: String) {
        val action = JSONObject(encoded)
        val handle = action.optString("requestHandle")
        if (!isRequestHandle(handle)) return
        when (action.optString("action")) {
            "certificate" -> {
                val replaced = action.optJSONObject("replacedCertificate")?.let { old ->
                    ReplacedCertificate(
                        certFingerprint = old.optNonEmptyString("certFingerprint").orEmpty(),
                        certKeyId = old.optNonEmptyString("certKeyId").orEmpty(),
                        serial = old.optNonEmptyString("serial").orEmpty(),
                        validAfter = old.optNonEmptyString("validAfter").orEmpty(),
                        validBefore = old.optNonEmptyString("validBefore").orEmpty(),
                        principals = parseCappedStrings(old.optJSONArray("principals")),
                    )
                }
                CertificateApprovalActivity.request(
                    handle = handle,
                    title = action.getString("title"),
                    subtitle = action.getString("subtitle"),
                    desktop = action.optNonEmptyString("desktop") ?: "Desktop",
                    desktopShortHash = action.optNonEmptyString("desktopShortHash"),
                    keyLabel = action.optNonEmptyString("keyLabel") ?: "SSH Key",
                    keyFingerprint = action.optNonEmptyString("keyFingerprint").orEmpty(),
                    caFingerprint = action.optNonEmptyString("caFingerprint").orEmpty(),
                    certKeyId = action.optNonEmptyString("certKeyId").orEmpty(),
                    certFingerprint = action.optNonEmptyString("certFingerprint").orEmpty(),
                    principals = parseCappedStrings(action.optJSONArray("principals")),
                    criticalOptions = parseCappedOptions(action.optJSONArray("criticalOptions")),
                    extensions = parseCappedOptions(action.optJSONArray("extensions")),
                    serial = action.optNonEmptyString("serial").orEmpty(),
                    validAfter = action.optNonEmptyString("validAfter").orEmpty(),
                    validBefore = action.optNonEmptyString("validBefore").orEmpty(),
                    replacedCertificate = replaced,
                    expires = action.getLong("expiresAt"),
                )
            }
            "cancelCertificate" -> CertificateApprovalActivity.cancel(handle)
            "cancelImport" -> KeystoreManager.shared.cancelImport(handle, action.optNonEmptyString("alias"))
            "notify" -> {
                val remaining = action.optLong("expiresAt") - System.currentTimeMillis() / 1000L
                if (remaining <= 0) return
                PasshkeyMessagingService.showSignNotification(
                    context = context,
                    requestHandle = handle,
                    title = action.optString("title", "SSH Sign-In Request"),
                    body = action.optString("body", "Tap to review and approve"),
                    timeoutMs = remaining.coerceAtMost(600L) * 1000L,
                    allowQuickApprove = action.optBoolean("allowQuickApprove", false),
                )
            }
            "dismiss" -> dismissNotification(context, handle)
            "reject" -> PasshkeyMessagingService.showErrorNotification(
                context = context,
                requestHandle = handle,
                title = action.optString("title", "SSH Request Rejected"),
                body = action.optString("body", "Request rejected"),
            )
        }
    }

    private fun parseCappedStrings(arr: JSONArray?): CappedList<String> {
        if (arr == null || arr.length() == 0) return CappedList.empty()
        val total = arr.length()
        val take = minOf(total, MAX_CERT_LIST_ITEMS)
        val items = List(take) { i ->
            if (arr.isNull(i)) "" else sanitizeCertListItem(arr.optString(i, ""))
        }
        return CappedList(items, total)
    }

    private fun parseCappedOptions(arr: JSONArray?): CappedList<CertificateOption> {
        if (arr == null || arr.length() == 0) return CappedList.empty()
        val total = arr.length()
        val take = minOf(total, MAX_CERT_LIST_ITEMS)
        val items = List(take) { i ->
            val obj = arr.getJSONObject(i)
            CertificateOption(
                name = sanitizeCertListItem(obj.getString("name")),
                value = sanitizeCertListItem(obj.optNonEmptyString("value").orEmpty()),
            )
        }
        return CappedList(items, total)
    }

    internal fun isRequestHandle(handle: String): Boolean = requestHandleRegex.matches(handle)

    internal fun cancelShadeNotification(context: Context, requestHandle: String) {
        val nm = context.getSystemService(NotificationManager::class.java)
        nm.cancel(
            PasshkeyMessagingService.notificationTag(requestHandle),
            PasshkeyMessagingService.SIGN_NOTIF_ID,
        )
    }

    internal fun dismissNotification(context: Context, requestHandle: String) {
        cancelShadeNotification(context, requestHandle)
        SignApprovalActivity.dismissIfShowing(requestHandle)
    }

    // Both the shade and the popup can deny a live request; after process death it fails closed.
    internal fun denyRequest(context: Context, requestHandle: String): String? {
        if (!isRequestHandle(requestHandle)) return "invalid request handle"
        return try {
            registerKeystoreBridge(context)
            val reply = nativeDenyPendingRequest(resolveStateDir(context), requestHandle)
                ?: return "request already handled or unavailable"
            handleReply(context, JSONObject(reply))
        } catch (e: Exception) {
            Log.w(TAG, "Could not publish denial (${e.javaClass.simpleName})")
            "could not publish denial"
        } catch (e: LinkageError) {
            Log.w(TAG, "Denial JNI bridge unavailable (${e.javaClass.simpleName})")
            "could not publish denial"
        } finally {
            PasshkeyPlugin.emitStateChanged()
        }
    }

    internal fun handleReply(context: Context, reply: JSONObject): String? {
        // Dismiss stale prompts even when Rust also returns an error for the current request.
        val handles = reply.optJSONArray("dismissHandles")
        if (handles != null) {
            for (i in 0 until handles.length()) {
                if (!handles.isNull(i)) {
                    handles.optString(i).takeIf { it.isNotEmpty() }?.let { dismissNotification(context, it) }
                }
            }
        }
        reply.optNonEmptyString("error")?.let { return it }
        return when (reply.optString("transport")) {
            "relay" -> null // Rust already sent the reply.
            "bluetooth_le" -> {
                val svc = BleGattService.activeInstance ?: return "BLE GATT service is not running"
                val payload = reply.optString("bleTaggedB64")
                if (payload.isEmpty()) return "missing BLE payload"
                svc.sendResponsePayload(
                    payload,
                    reply.optInt("bleTransferId", 0),
                    reply.optNonEmptyString("bleDeviceAddr"),
                ).exceptionOrNull()?.let { it.message ?: "BLE reply failed" }
            }
            else -> "unsupported reply transport"
        }
    }
}

internal fun JSONObject.optNonEmptyString(key: String): String? =
    optString(key, "").takeIf { it.isNotEmpty() && !isNull(key) }
