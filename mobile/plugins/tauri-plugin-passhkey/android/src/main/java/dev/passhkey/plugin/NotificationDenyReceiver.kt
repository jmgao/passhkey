package dev.passhkey.plugin

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import java.util.concurrent.ConcurrentHashMap

/**
 * Handles the "Deny" action button directly from the Android notification shade without
 * bringing Passhkey to the foreground, always keyed by the exact displayed pairing-qualified
 * `requestHandle` (`req_<pairing_id>_<request_id>`).
 */
class NotificationDenyReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val requestHandle = intent?.getStringExtra(SignApprovalActivity.EXTRA_REQUEST_HANDLE)
        if (requestHandle == null || !WakeBridge.isRequestHandle(requestHandle)) return

        if (denials.containsKey(requestHandle)) return
        val appContext = context.applicationContext
        val pendingResult = goAsync()
        val denial = CoroutineScope(Dispatchers.IO).launch {
            if (WakeBridge.denyRequest(appContext, requestHandle) != null) {
                Log.w("PasshkeyPlugin", "Notification denial unavailable or could not be delivered")
            }
        }
        denials[requestHandle] = denial
        denial.invokeOnCompletion {
            denials.remove(requestHandle, denial)
            pendingResult.finish()
        }
        WakeBridge.dismissNotification(appContext, requestHandle)
    }

    companion object {
        private val denials = ConcurrentHashMap<String, Job>()

        internal suspend fun awaitDenial(handle: String) {
            denials[handle]?.join()
        }
    }
}
