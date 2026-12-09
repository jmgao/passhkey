package dev.passhkey.plugin

import android.app.NotificationChannel
import android.app.NotificationChannelGroup
import android.app.NotificationManager
import android.content.Context
import android.content.SharedPreferences
import android.media.AudioAttributes
import android.media.RingtoneManager

/** Android presentation preferences only. These do not grant permission or authorize a request. */
internal object NotificationSettings {
    const val AUTH = "passhkey_sign_prompts"
    const val KEEPALIVE = "passhkey_ble_fg"
    private const val PREFS_NAME = "passhkey_notifications"
    private const val VERSION_KEY = "version"
    internal const val SCHEMA_VERSION = 1
    private const val GROUP = "passhkey_notifications"
    private const val MUTED = "muted"
    private const val ASKED = "asked_permission"

    private fun preferences(context: Context): SharedPreferences =
        ensureVersioned(context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE))

    internal fun ensureVersioned(prefs: SharedPreferences): SharedPreferences {
        val stored = try {
            prefs.getInt(VERSION_KEY, -1)
        } catch (_: ClassCastException) {
            -1
        }
        if (stored != SCHEMA_VERSION) {
            prefs.edit().clear().putInt(VERSION_KEY, SCHEMA_VERSION).apply()
        }
        return prefs
    }

    fun setMuted(context: Context, muted: Boolean) {
        preferences(context).edit().putBoolean(MUTED, muted).apply()
    }

    fun previouslyAsked(context: Context) = preferences(context).getBoolean(ASKED, false)

    fun recordRequest(context: Context) {
        preferences(context).edit().putBoolean(ASKED, true).apply()
    }

    // Register before the first settings visit, even when POST_NOTIFICATIONS is denied.
    // Stable channel IDs preserve the user's sound, vibration and importance choices.
    fun register(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannelGroup(NotificationChannelGroup(GROUP, "Passhkey"))
        val audio = AudioAttributes.Builder()
            .setUsage(AudioAttributes.USAGE_NOTIFICATION)
            .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
            .build()
        val auth = NotificationChannel(AUTH, "Authentication requests", NotificationManager.IMPORTANCE_HIGH).apply {
            group = GROUP
            description = "SSH sign-in and certificate approval requests"
            enableVibration(true)
            vibrationPattern = longArrayOf(0L, 250L, 120L, 250L)
            setSound(RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION), audio)
        }
        val keepalive = NotificationChannel(KEEPALIVE, "Bluetooth keepalive", NotificationManager.IMPORTANCE_LOW).apply {
            group = GROUP
            description = "Shown while Passhkey listens for nearby computers"
        }
        manager.createNotificationChannels(listOf(auth, keepalive))
    }

    fun systemAllowsAlerts(context: Context): Boolean {
        val manager = context.getSystemService(NotificationManager::class.java)
        return manager.areNotificationsEnabled() &&
            manager.getNotificationChannel(AUTH)?.importance != NotificationManager.IMPORTANCE_NONE &&
            manager.getNotificationChannelGroup(GROUP)?.isBlocked != true
    }

    fun alertsEnabled(context: Context) =
        !preferences(context).getBoolean(MUTED, false) && systemAllowsAlerts(context)
}
