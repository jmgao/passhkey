package dev.passhkey.plugin

import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.util.Log
import androidx.core.app.NotificationCompat
import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean

/** FCM only wakes Rust; Rust authenticates requests, resumes connections and sends replies. */
class PasshkeyMessagingService : FirebaseMessagingService() {
    // FirebaseMessagingService normally displays notifications before onMessageReceived.
    // Gate the actual dispatch, including mixed data+notification messages, and keep the
    // SDK's normal acknowledgement path for accepted messages.
    override fun handleIntent(intent: Intent) {
        when (intent.action) {
            "com.google.android.c2dm.intent.RECEIVE" -> {
                val extras = intent.extras ?: return
                if (extras.keySet().any { it.startsWith("gcm.n.") || it.startsWith("gcm.notification.") }) {
                    return
                }
                val type = extras.getString("message_type")
                if (type != null && type != "gcm") return
                val data = RemoteMessage(extras).data
                if (!isReconnect(data) && registrationChallenge(data) == null) return
                val sender = extras.getString("from") ?: return
                try {
                    if (FcmRuntime.restoreForMessage(applicationContext, sender) == null) return
                } catch (e: Exception) {
                    Log.w(TAG, "Could not initialize FCM for incoming data (${e.javaClass.simpleName})")
                    return
                }
            }
            "com.google.firebase.messaging.NEW_TOKEN" -> {
                val token = intent.getStringExtra("token") ?: return
                onNewToken(token)
                return
            }
            else -> return
        }
        super.handleIntent(intent)
    }

    override fun onMessageReceived(message: RemoteMessage) {
        val session = FcmRuntime.current ?: return
        if (message.notification != null) return
        val reconnect = isReconnect(message.data)
        val challenge = registrationChallenge(message.data)
        if (!reconnect && challenge == null) return

        // Keep the FCM worker alive while the persistent sockets do in-band work.
        val context = applicationContext
        val dataDir = runCatching {
            WakeBridge.registerKeystoreBridge(context)
            WakeBridge.resolveStateDir(context)
        }.onFailure { e ->
            Log.e(TAG, "Could not initialize wake bridge (${e.javaClass.simpleName})")
        }.getOrNull() ?: return

        if (FcmRuntime.current !== session) return
        runCatching {
            if (reconnect) WakeBridge.nativeWake(dataDir)
            else if (challenge != null) WakeBridge.nativeConfirm(dataDir, challenge)
        }.onFailure { e ->
            Log.e(TAG, "FCM handler failed (${e.javaClass.simpleName})")
        }
    }

    override fun onNewToken(token: String) {
        if (token.isBlank()) return
        val session = FcmRuntime.current ?: try {
            // Restore only if the user previously opted in (valid persisted passhkey-fcm.json).
            FcmRuntime.restoreForToken(applicationContext)
        } catch (e: Exception) {
            Log.w(TAG, "Could not restore FCM for token rotation (${e.javaClass.simpleName})")
            null
        } ?: return
        PasshkeyPlugin.persistFcmToken(applicationContext, token, session)
    }

    companion object {
        private const val TAG = "PasshkeyMessaging"
        internal const val SIGN_NOTIF_TAG_PREFIX = "pk_req_"
        internal const val CERT_NOTIF_TAG_PREFIX = "pk_cert_"
        internal const val CERT_NOTIF_ID = 1
        internal const val SIGN_NOTIF_ID = 2
        private val challengeFormat = Regex("[0-9a-f]{64}")
        private val staleNotificationsCleared = AtomicBoolean(false)

        // Avoid exposing raw `req_<pairing_id>_<request_id>` handles to NotificationListenerService.
        internal fun notificationTag(requestHandle: String): String {
            val digest = MessageDigest.getInstance("SHA-256")
                .digest("passhkey-notif-tag-v1:$requestHandle".toByteArray(Charsets.UTF_8))
            val hex = buildString(32) {
                for (i in 0 until 16) append("%02x".format(digest[i]))
            }
            return SIGN_NOTIF_TAG_PREFIX + hex
        }

        // Pending requests and TLS channels live only in RAM; clear prior-process approval
        // notifications once on startup without touching the BLE foreground-service notification.
        internal fun clearStaleApprovalNotificationsOnce(context: Context) {
            if (!staleNotificationsCleared.compareAndSet(false, true)) return
            try {
                val nm = context.getSystemService(NotificationManager::class.java) ?: return
                for (sbn in nm.activeNotifications) {
                    val tag = sbn.tag
                    if (tag == null && sbn.id == BleGattService.FOREGROUND_ID) continue
                    if (sbn.notification.channelId != NotificationSettings.AUTH) continue
                    if (sbn.isOngoing || (tag != null && tag.startsWith(CERT_NOTIF_TAG_PREFIX))) {
                        if (tag != null) nm.cancel(tag, sbn.id) else nm.cancel(sbn.id)
                    }
                }
            } catch (e: RuntimeException) {
                Log.w(TAG, "Could not clear stale notifications (${e.javaClass.simpleName})")
            }
        }

        private fun isReconnect(data: Map<String, String>): Boolean =
            data.size == 1 && data["passhkey_wake"] == "reconnect"

        // Separate enrollment message; never treated as a paired wake.
        private fun registrationChallenge(data: Map<String, String>): String? =
            data["passhkey_challenge"]?.takeIf { data.size == 1 && challengeFormat.matches(it) }

        fun showSignNotification(
            context: Context,
            requestHandle: String,
            title: String,
            body: String,
            timeoutMs: Long = 180_000L,
            allowQuickApprove: Boolean = false,
        ) {
            // The notification channel owns sound and vibration. The review card
            // remains available even when notifications are muted or denied.
            val foreground = WakeBridge.isRelayForeground()
            try {
                postSignNotification(context, requestHandle, title, body, timeoutMs, allowQuickApprove)
            } catch (e: Exception) {
                Log.w(TAG, "Could not post sign-in notification (${e.javaClass.simpleName})")
            }
            if (foreground) {
                context.startActivity(SignApprovalActivity.buildLaunchIntent(context, requestHandle))
            }
        }

        private fun postSignNotification(
            context: Context,
            requestHandle: String,
            title: String,
            body: String,
            timeoutMs: Long,
            allowQuickApprove: Boolean,
        ) {
            clearStaleApprovalNotificationsOnce(context)
            if (!NotificationSettings.alertsEnabled(context)) return
            val nm = context.getSystemService(NotificationManager::class.java)
            val tag = notificationTag(requestHandle)
            val requestCode = tag.hashCode()

            // Give every PendingIntent a unique opaque data URI so `Intent.filterEquals()` cannot
            // alias two handles or actions and the raw handle stays out of the URI.
            val openIntent = SignApprovalActivity.buildLaunchIntent(
                context = context,
                requestHandle = requestHandle,
                autoApprove = false,
            ).apply {
                data = Uri.parse("passhkey://notif/open/$tag")
            }
            val contentPendingIntent = PendingIntent.getActivity(
                context,
                requestCode,
                openIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )

            val denyIntent = Intent(context, NotificationDenyReceiver::class.java).apply {
                data = Uri.parse("passhkey://notif/deny/$tag")
                putExtra(SignApprovalActivity.EXTRA_REQUEST_HANDLE, requestHandle)
            }
            val denyPendingIntent = PendingIntent.getBroadcast(
                context,
                requestCode xor 0x2002,
                denyIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )

            val builder = NotificationCompat.Builder(context, NotificationSettings.AUTH)
                .setContentTitle(title)
                .setContentText(body)
                .setStyle(NotificationCompat.BigTextStyle().bigText(body))
                .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
                .setPriority(NotificationCompat.PRIORITY_MAX)
                .setCategory(NotificationCompat.CATEGORY_MESSAGE)
                .setDefaults(NotificationCompat.DEFAULT_ALL)
                .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                .setOnlyAlertOnce(false)
                .setOngoing(true)
                .setAutoCancel(false)
                .setTimeoutAfter(timeoutMs)
                .setContentIntent(contentPendingIntent)

            val publicNotif = NotificationCompat.Builder(context, NotificationSettings.AUTH)
                .setContentTitle("SSH Sign-In Request")
                .setContentText("Unlock device to review")
                .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
                .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
                .build()
            builder.setPublicVersion(publicNotif)

            if (allowQuickApprove) {
                val approveIntent = SignApprovalActivity.buildLaunchIntent(
                    context = context,
                    requestHandle = requestHandle,
                    autoApprove = true,
                ).apply {
                    data = Uri.parse("passhkey://notif/approve/$tag")
                }
                val approvePendingIntent = PendingIntent.getActivity(
                    context,
                    requestCode xor 0x1001,
                    approveIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )
                builder.addAction(0, "Approve", approvePendingIntent)
            }

            builder.addAction(0, "Deny", denyPendingIntent)
            nm.notify(tag, SIGN_NOTIF_ID, builder.build())
        }

        fun showErrorNotification(
            context: Context,
            requestHandle: String,
            title: String,
            body: String,
        ) {
            clearStaleApprovalNotificationsOnce(context)
            if (!NotificationSettings.alertsEnabled(context)) return
            val nm = context.getSystemService(NotificationManager::class.java)
            val tag = notificationTag(requestHandle)
            val requestCode = tag.hashCode()
            val launchIntent = context.packageManager.getLaunchIntentForPackage(context.packageName)?.apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                data = Uri.parse("passhkey://notif/error/$tag")
            }
            val contentPendingIntent = launchIntent?.let {
                PendingIntent.getActivity(
                    context,
                    requestCode xor 0x3003,
                    it,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )
            }

            val builder = NotificationCompat.Builder(context, NotificationSettings.AUTH)
                .setContentTitle(title)
                .setContentText(body)
                .setStyle(NotificationCompat.BigTextStyle().bigText(body))
                .setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setCategory(NotificationCompat.CATEGORY_ERROR)
                .setDefaults(NotificationCompat.DEFAULT_ALL)
                .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                .setOnlyAlertOnce(true)
                .setAutoCancel(true)
                .setTimeoutAfter(60_000L)
            contentPendingIntent?.let { builder.setContentIntent(it) }

            val publicNotif = NotificationCompat.Builder(context, NotificationSettings.AUTH)
                .setContentTitle("SSH Request Rejected")
                .setContentText("Unlock device to view details")
                .setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
                .build()
            builder.setPublicVersion(publicNotif)

            nm.notify(tag, SIGN_NOTIF_ID, builder.build())
        }
    }
}
