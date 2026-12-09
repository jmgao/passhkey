package dev.passhkey.plugin

import java.text.DateFormat
import java.util.Date
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class CertificateTimeTest {
    @Test
    fun formatsOrdinaryTimesAndOpenSshSentinels() {
        assertEquals("Beginning of time", formatEpochSeconds("0"))
        assertEquals("No expiry", formatEpochSeconds(ULong.MAX_VALUE.toString()))
        val formatter = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT)
        assertEquals(formatter.format(Date(1_800_000_000_000L)), formatEpochSeconds("1800000000"))
    }

    @Test
    fun largeFiniteExpiryCannotWrapToAnOrdinaryDate() {
        for (seconds in listOf(253_402_300_800uL, (1uL shl 61) + 1_800_000_000uL, ULong.MAX_VALUE - 1uL)) {
            assertEquals("Beyond year 9999 ($seconds Unix seconds)", formatEpochSeconds(seconds.toString()))
        }
    }

    @Test
    fun computesNotYetValidAndDowngradeWarnings() {
        val now = 1_800_000_000L
        val old = ReplacedCertificate(
            certFingerprint = "SHA256:old",
            certKeyId = "old-id",
            serial = "10",
            validAfter = "1799999000",
            validBefore = "1800010000",
            principals = CappedList(listOf("alice"), 1),
        )
        assertTrue(
            computeCertificateWarnings("11", "1799999500", "1800020000", old, now).isEmpty(),
        )

        val warnings = computeCertificateWarnings("9", "1800005000", "1800009000", old, now)
        assertEquals(3, warnings.size)
        assertTrue(warnings[0].contains("Not yet valid") && warnings[0].contains("removes active"))
        assertTrue(warnings[1].contains("Serial downgrade: 10"))
        assertTrue(warnings[2].contains("Validity downgrade"))

        // Unsigned 64-bit serial and ULong.MAX_VALUE validity comparisons do not wrap.
        val highOld = old.copy(serial = ULong.MAX_VALUE.toString(), validBefore = ULong.MAX_VALUE.toString())
        val highWarnings = computeCertificateWarnings("1", "0", "1800020000", highOld, now)
        assertEquals(2, highWarnings.size)
    }

    @Test
    fun sanitizesNewlinesAndCapsLongItems() {
        assertEquals("a\\u{000A}• root\\u{000D}", sanitizeCertListItem("a\n• root\r"))
        val truncated = sanitizeCertListItem("x".repeat(600), maxChars = 16)
        assertEquals("x".repeat(16) + "…", truncated)
        assertEquals(10, CappedList(listOf("a", "b"), 12).omitted)
    }
}
