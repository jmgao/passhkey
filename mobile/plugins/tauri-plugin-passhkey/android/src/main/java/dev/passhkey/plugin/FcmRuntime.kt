package dev.passhkey.plugin

import android.app.NotificationManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.util.AtomicFile
import android.util.Log
import com.google.android.gms.tasks.Task
import com.google.firebase.FirebaseApp
import com.google.firebase.FirebaseOptions
import com.google.firebase.messaging.FirebaseMessaging
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.tasks.await
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import java.io.File
import java.io.FileNotFoundException

@ConsistentCopyVisibility
internal data class FcmOptions private constructor(
    val projectId: String,
    val appId: String,
    val senderId: String,
    val apiKey: String,
) {
    fun toJson() = JSONObject().apply {
        put("projectId", projectId)
        put("appId", appId)
        put("senderId", senderId)
        put("apiKey", apiKey)
    }

    fun toFirebaseOptions(): FirebaseOptions = FirebaseOptions.Builder()
        .setProjectId(projectId)
        .setApplicationId(appId)
        .setGcmSenderId(senderId)
        .setApiKey(apiKey)
        .build()

    companion object {
        private val PROJECT_ID_REGEX = Regex("[a-z][a-z0-9-]{4,28}[a-z0-9]")
        private val SENDER_ID_REGEX = Regex("[0-9]{1,20}")
        private val APP_ID_SUFFIX_REGEX = Regex("[0-9a-fA-F]{1,64}")
        private val API_KEY_REGEX = Regex("AIza[A-Za-z0-9_-]{35}")

        // Rust validates the broker response. Also check the JNI bridge payload / cold-start copy.
        fun parse(json: JSONObject): FcmOptions? {
            if (json.length() != 4) return null
            val projectId = json.opt("projectId") as? String ?: return null
            val appId = json.opt("appId") as? String ?: return null
            val senderId = json.opt("senderId") as? String ?: return null
            val apiKey = json.opt("apiKey") as? String ?: return null
            val appIdPrefix = "1:$senderId:android:"
            if (!PROJECT_ID_REGEX.matches(projectId) ||
                !SENDER_ID_REGEX.matches(senderId) ||
                !appId.startsWith(appIdPrefix) ||
                !APP_ID_SUFFIX_REGEX.matches(appId.substring(appIdPrefix.length)) ||
                !API_KEY_REGEX.matches(apiKey)
            ) return null
            return FcmOptions(projectId, appId, senderId, apiKey)
        }
    }
}

/** One default FirebaseApp per process. Never attribute an SDK callback to a replacement app. */
internal object FcmRuntime {
    private const val TAG = "PasshkeyFcm"
    private const val STATE_VERSION = 1
    private const val VERSION_KEY = "version"
    private const val SWITCH_ERROR = "Disable FCM, fully restart Passhkey, then enable FCM with the new configuration"
    private val lock = Any()
    private var initialized: FcmOptions? = null
    private var sdk: FirebaseMessaging? = null
    private var disabledHere = false
    private var disableGeneration = 0L
    private var pendingDeletion: Task<Void>? = null

    class Session(val options: FcmOptions, val messaging: FirebaseMessaging)

    @Volatile
    var current: Session? = null
        private set

    class ConfigurationError(message: String) : IllegalStateException(message)

    suspend fun enable(context: Context, options: FcmOptions): Session {
        val (generation, deletion) = synchronized(lock) {
            val saved = checkConfig(context, options)
            val deleting = pendingDeletion?.takeUnless { it.isComplete }
                ?: return current ?: start(context, options, fresh = saved == null)
            disableGeneration to deleting
        }
        // A retry with the same config must not return a token that our previous
        // deleteToken request is still trying to delete. Only enable waits, not disable.
        withTimeoutOrNull(5_000L) {
            try {
                deletion.await()
            } catch (_: Exception) {
                currentCoroutineContext().ensureActive()
                // Remote deletion is best effort; a completed failure is safe to retry.
            }
        } ?: throw ConfigurationError("FCM token cleanup is still in progress. Retry enabling FCM.")

        return synchronized(lock) {
            if (generation != disableGeneration) throw ConfigurationError("FCM was disabled while enabling it")
            val saved = checkConfig(context, options)
            current ?: start(context, options, fresh = saved == null)
        }
    }

    private fun checkConfig(context: Context, options: FcmOptions): FcmOptions? {
        val saved = if (disabledHere) null else current?.options ?: readOptions(context)
        if ((initialized != null && initialized != options) || (saved != null && saved != options)) {
            throw ConfigurationError(SWITCH_ERROR)
        }
        return saved
    }

    fun restoreForMessage(context: Context, senderId: String): Session? =
        restore(context, expectedSenderId = senderId)

    fun restoreForToken(context: Context): Session? =
        restore(context, expectedSenderId = null)

    private fun restore(context: Context, expectedSenderId: String?): Session? = synchronized(lock) {
        if (disabledHere) return null
        val options = current?.options ?: readOptions(context) ?: return null
        if (expectedSenderId != null && expectedSenderId != options.senderId) return null
        current ?: start(context, options, fresh = false)
    }

    fun requestToken(session: Session): Task<String> = synchronized(lock) {
        if (current !== session) throw ConfigurationError("FCM was disabled while retrieving the token")
        session.messaging.token
    }

    private fun start(context: Context, options: FcmOptions, fresh: Boolean): Session {
        revokeNotificationDelegation(context)
        if (fresh) {
            // Firebase Messaging 24.1.0 keys the default app's cache by sender alone.
            // Evict any previously cached token even when `sdk != null` (e.g. re-enabling after
            // an offline disable whose deleteToken failed) so a fresh token is requested.
            check(
                context.getSharedPreferences("com.google.android.gms.appid", Context.MODE_PRIVATE)
                    .edit().remove("|T|${options.senderId}|*").commit(),
            )
        }
        val messaging = sdk ?: run {
            val existing = try { FirebaseApp.getInstance() } catch (_: IllegalStateException) { null }
            if (existing != null) {
                throw ConfigurationError("An unexpected default Firebase app is already initialized. $SWITCH_ERROR")
            }
            FirebaseApp.initializeApp(context.applicationContext, options.toFirebaseOptions())
            initialized = options
            FirebaseMessaging.getInstance().also { sdk = it }
        }
        if (fresh) writeState(context, options.toJson().put(VERSION_KEY, STATE_VERSION))
        setReceiverEnabled(context, true)
        val session = Session(options, messaging)
        current = session
        disabledHere = false
        messaging.isAutoInitEnabled = true
        return session
    }

    fun disable(context: Context) = synchronized(lock) {
        // Invalidate requests/callbacks first. Try all local shutdown steps even if one fails.
        val wasActive = current != null
        current = null
        disableGeneration++
        disabledHere = true
        val stopped = runCatching { sdk?.isAutoInitEnabled = false }
        val saved = runCatching { writeState(context, JSONObject().put(VERSION_KEY, STATE_VERSION)) }
        val receiver = runCatching { setReceiverEnabled(context, false) }
        val delegation = runCatching { revokeNotificationDelegation(context) }

        // Never initialize Firebase just to delete a token. Do not wait on the network task.
        if (wasActive) pendingDeletion = runCatching { sdk?.deleteToken() }.getOrNull()
        if (listOf(stopped, saved, receiver, delegation).any { it.isFailure }) {
            throw ConfigurationError("Could not fully disable FCM on this device. Retry disabling FCM.")
        }
    }

    // Only use for short local actions, never across an SDK task or a Rust network callback.
    fun ifCurrent(session: Session, action: () -> Unit): Boolean = synchronized(lock) {
        if (current !== session) return false
        action()
        true
    }

    private fun revokeNotificationDelegation(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java)
        if (manager.notificationDelegate == "com.google.android.gms") {
            manager.notificationDelegate = null
        }
    }

    private fun setReceiverEnabled(context: Context, enabled: Boolean) {
        val component = ComponentName(context, "com.google.firebase.iid.FirebaseInstanceIdReceiver")
        val pm = context.packageManager
        val mode = if (enabled) PackageManager.COMPONENT_ENABLED_STATE_ENABLED
            else PackageManager.COMPONENT_ENABLED_STATE_DISABLED
        if (pm.getComponentEnabledSetting(component) != mode) {
            pm.setComponentEnabledSetting(component, mode, PackageManager.DONT_KILL_APP)
        }
    }

    private fun stateFile(context: Context) = AtomicFile(File(context.noBackupFilesDir, "passhkey-fcm.json"))

    private fun readOptions(context: Context): FcmOptions? = try {
        val file = stateFile(context)
        val json = JSONObject(file.readFully().decodeToString())
        val version = json.opt(VERSION_KEY) as? Int
        if (version != STATE_VERSION) {
            Log.w(TAG, "Resetting local FCM configuration with unsupported version")
            file.delete()
            null
        } else {
            json.remove(VERSION_KEY)
            if (json.length() == 0) null else FcmOptions.parse(json)
        }
    } catch (_: FileNotFoundException) {
        null
    } catch (e: Exception) {
        // A corrupted or inaccessible copy must not initialize Firebase in a cold process.
        Log.w(TAG, "Could not read local FCM configuration (${e.javaClass.simpleName})")
        null
    }

    private fun writeState(context: Context, json: JSONObject) {
        val file = stateFile(context)
        val bytes = json.toString().encodeToByteArray()
        val stream = file.startWrite()
        try {
            stream.write(bytes)
            stream.fd.sync()
            file.finishWrite(stream)
        } catch (e: Exception) {
            file.failWrite(stream)
            throw e
        }
        // AtomicFile.finishWrite logs rename failures instead of throwing them.
        check(file.readFully().contentEquals(bytes))
    }
}
