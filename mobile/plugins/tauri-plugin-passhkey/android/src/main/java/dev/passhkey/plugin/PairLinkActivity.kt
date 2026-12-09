package dev.passhkey.plugin

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle

/**
 * Trampoline activity that receives `passhkey://pair?<base43>` deep links from external
 * QR scanners (such as the system camera app) and forwards them to the Passhkey UI.
 */
class PairLinkActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val incoming = intent?.takeIf { it.action == Intent.ACTION_VIEW }
        val data = incoming?.data
        val uri = incoming?.dataString
        if (!isValidPairingUri(data, uri) || uri == null) {
            finish()
            return
        }
        PasshkeyPlugin.handlePairingDeepLink(uri)
        val launch = packageManager.getLaunchIntentForPackage(packageName)?.apply {
            addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP or
                    Intent.FLAG_ACTIVITY_CLEAR_TOP,
            )
        }
        if (launch != null) {
            startActivity(launch)
        }
        finish()
    }

    companion object {
        internal const val MAX_PAIRING_URI_LENGTH = 8192

        internal fun isValidPairingUri(data: Uri?, uri: String?): Boolean =
            data != null &&
                uri != null &&
                uri.length <= MAX_PAIRING_URI_LENGTH &&
                uri.startsWith("passhkey://pair?") &&
                !uri.contains('#') &&
                data.scheme == "passhkey" &&
                data.host == "pair" &&
                data.userInfo == null &&
                data.encodedUserInfo == null &&
                data.port == -1 &&
                data.path.isNullOrEmpty() &&
                data.encodedPath.isNullOrEmpty() &&
                !data.encodedQuery.isNullOrEmpty() &&
                data.fragment == null &&
                data.encodedFragment == null
    }
}
