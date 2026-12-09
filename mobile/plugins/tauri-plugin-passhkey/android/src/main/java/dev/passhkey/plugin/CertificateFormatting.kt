package dev.passhkey.plugin

import java.text.DateFormat
import java.util.Date

internal const val MAX_CERT_LIST_ITEMS = 64
internal const val MAX_CERT_ITEM_CHARS = 512

internal data class CertificateOption(val name: String, val value: String)

internal data class CappedList<T>(val items: List<T>, val totalCount: Int) {
    val omitted: Int get() = (totalCount - items.size).coerceAtLeast(0)
    val isEmpty: Boolean get() = totalCount == 0 && items.isEmpty()

    companion object {
        fun <T> empty(): CappedList<T> = CappedList(emptyList(), 0)
    }
}

internal data class ReplacedCertificate(
    val certFingerprint: String,
    val certKeyId: String,
    val serial: String,
    val validAfter: String,
    val validBefore: String,
    val principals: CappedList<String>,
)

internal fun formatEpochSeconds(raw: String): String {
    val seconds = raw.toULongOrNull() ?: return raw
    if (seconds == ULong.MAX_VALUE) return "No expiry"
    if (seconds == 0uL) return "Beginning of time"
    // Bound the conversion before multiplying unsigned OpenSSH seconds by 1000.
    if (seconds > 253_402_300_799uL) return "Beyond year 9999 ($raw Unix seconds)"
    return DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT)
        .format(Date(seconds.toLong() * 1000L))
}

internal fun sanitizeCertListItem(raw: String, maxChars: Int = MAX_CERT_ITEM_CHARS): String {
    val singleLine = raw.replace("\r", "\\u{000D}").replace("\n", "\\u{000A}")
    return if (singleLine.length <= maxChars) singleLine else singleLine.take(maxChars) + "…"
}

internal fun computeCertificateWarnings(
    serial: String,
    validAfter: String,
    validBefore: String,
    replaced: ReplacedCertificate?,
    nowEpochSeconds: Long,
): List<String> = buildList {
    val now = nowEpochSeconds.coerceAtLeast(0L).toULong()
    val newAfter = validAfter.toULongOrNull()
    val newBefore = validBefore.toULongOrNull()
    val newSerial = serial.toULongOrNull()

    if (newAfter != null && newAfter > now) {
        val oldActive = replaced != null &&
            (replaced.validAfter.toULongOrNull() ?: ULong.MAX_VALUE) <= now &&
            now < (replaced.validBefore.toULongOrNull() ?: 0uL)
        if (oldActive) {
            add("Not yet valid (starts ${formatEpochSeconds(validAfter)}); removes active certificate")
        } else {
            add("Not yet valid (starts ${formatEpochSeconds(validAfter)})")
        }
    }

    if (replaced != null) {
        val oldSerial = replaced.serial.toULongOrNull()
        if (newSerial != null && oldSerial != null && newSerial < oldSerial) {
            add("Serial downgrade: ${replaced.serial} → $serial")
        }
        val oldBefore = replaced.validBefore.toULongOrNull()
        if (newBefore != null && oldBefore != null && newBefore < oldBefore) {
            add(
                "Validity downgrade: expires ${formatEpochSeconds(validBefore)} " +
                    "(was ${formatEpochSeconds(replaced.validBefore)})",
            )
        }
    }
}
