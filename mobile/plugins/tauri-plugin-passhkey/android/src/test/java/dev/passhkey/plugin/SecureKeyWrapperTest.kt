package dev.passhkey.plugin

import android.security.keystore.KeyProperties
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.Parameterized
import java.io.ByteArrayOutputStream
import java.math.BigInteger

@RunWith(Parameterized::class)
class SecureKeyWrapperTest(private val invalidate: Boolean) {
    companion object {
        @JvmStatic
        @Parameterized.Parameters(name = "invalidateOnEnrollment={0}")
        fun policies() = listOf(false, true)
    }

    private val sid = if (invalidate) "02" else "01"
    private val biometricAuth = "bf8376030201${sid}bf837803020102"

    private fun hex(s: String): ByteArray {
        val clean = s.replace(" ", "")
        return ByteArray(clean.length / 2) { i -> clean.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

    private fun tlv(tag: Int, body: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        if (body.size < 0x80) {
            out.write(body.size)
        } else if (body.size <= 0xff) {
            out.write(0x81)
            out.write(body.size)
        } else {
            out.write(0x82)
            out.write((body.size ushr 8) and 0xff)
            out.write(body.size and 0xff)
        }
        out.write(body)
        return out.toByteArray()
    }

    private fun wrap(
        desc: ByteArray,
        version: ByteArray = byteArrayOf(0),
        transportLen: Int = 256,
        ivLen: Int = 12,
        encryptedLen: Int = 48,
        tagLen: Int = 16,
        extra: ByteArray = ByteArray(0),
    ): ByteArray {
        val body = ByteArrayOutputStream()
        body.write(tlv(0x02, version))
        body.write(tlv(0x04, ByteArray(transportLen) { 0x11 }))
        body.write(tlv(0x04, ByteArray(ivLen) { 0x22 }))
        body.write(desc)
        body.write(tlv(0x04, ByteArray(encryptedLen) { 0x33 }))
        body.write(tlv(0x04, ByteArray(tagLen) { 0x44 }))
        body.write(extra)
        return tlv(0x30, body.toByteArray())
    }

    private fun sshRsaBlob(e: BigInteger, nBits: Int = 3072): ByteArray {
        fun ByteArrayOutputStream.putStr(b: ByteArray) {
            write((b.size ushr 24) and 0xff)
            write((b.size ushr 16) and 0xff)
            write((b.size ushr 8) and 0xff)
            write(b.size and 0xff)
            write(b)
        }
        val n = BigInteger.ONE.shiftLeft(nBits - 1).setBit(0)
        return ByteArrayOutputStream().apply {
            putStr("ssh-rsa".toByteArray(Charsets.US_ASCII))
            putStr(e.toByteArray())
            putStr(n.toByteArray())
        }.toByteArray()
    }

    private fun assertRejected(block: () -> Unit) {
        try {
            block()
            fail("Expected IllegalArgumentException")
        } catch (_: IllegalArgumentException) {
        }
    }

    @Test
    fun acceptsCanonicalDescriptionsMatchingWrapperRs() {
        val edDesc = SecureKeyWrapper.signingKeyDescription("ed25519", byteArrayOf(1), invalidate)
        assertTrue(edDesc.toHex().endsWith(biometricAuth))
        SecureKeyWrapper.validateSigning(wrap(edDesc), "ed25519", byteArrayOf(1), 2048, invalidate)

        val p384Desc = SecureKeyWrapper.signingKeyDescription("ecdsa_p384", byteArrayOf(1), invalidate)
        assertTrue(p384Desc.toHex().endsWith(biometricAuth))
        SecureKeyWrapper.validateSigning(wrap(p384Desc), "ecdsa_p384", byteArrayOf(1), 2048, invalidate)

        val rsa3072Blob = sshRsaBlob(BigInteger.valueOf(65537), 3072)
        val rsa3072Desc = SecureKeyWrapper.signingKeyDescription("rsa3072", rsa3072Blob, invalidate)
        assertTrue(rsa3072Desc.toHex().endsWith("bf8148050203010001" + biometricAuth))
        SecureKeyWrapper.validateSigning(wrap(rsa3072Desc), "rsa3072", rsa3072Blob, 2048, invalidate)

        // High-bit u64 RSA exponent encodes with a leading 0x00 sign byte in DER.
        val bigExp = BigInteger("ffffffffffffffff", 16)
        val rsa4096Blob = sshRsaBlob(bigExp, 4096)
        val rsa4096Desc = SecureKeyWrapper.signingKeyDescription("rsa4096", rsa4096Blob, invalidate)
        assertTrue(rsa4096Desc.toHex().endsWith("bf81480b020900ffffffffffffffff" + biometricAuth))
        SecureKeyWrapper.validateSigning(wrap(rsa4096Desc), "rsa4096", rsa4096Blob, 2048, invalidate)

        val aesDesc = SecureKeyWrapper.aesKeyDescription(5, invalidate)
        assertTrue(aesDesc.toHex().endsWith(biometricAuth + "bf837903020105"))
        SecureKeyWrapper.validateHybridAes(wrap(aesDesc, encryptedLen = 32), 5, invalidate)
    }

    @Test
    fun compactWrapRequiresSizeDependentTeeFailure() {
        val tee = KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
        for (type in listOf("ed25519", "ecdsa_p384", "rsa3072", "ml_dsa44_ed25519", "ml_dsa87_p384")) {
            assertFalse(WrappedKeyImporter.needsCompactWrap(type, tee) { error("unexpected probe") })
        }
        for (level in listOf(KeyProperties.SECURITY_LEVEL_STRONGBOX, KeyProperties.SECURITY_LEVEL_SOFTWARE)) {
            assertFalse(WrappedKeyImporter.needsCompactWrap("rsa4096", level) { error("unexpected probe") })
        }
        for (error in listOf(null, -13, -38, -100, -30000)) {
            assertFalse(WrappedKeyImporter.needsCompactWrap("rsa4096", tee) { error })
        }
        val blob = sshRsaBlob(BigInteger.valueOf(65537), 4096)
        val sizes = mutableListOf<Int>()
        assertTrue(WrappedKeyImporter.needsCompactWrap("rsa4096", tee) {
            val probe = SecureKeyWrapper.rsa4096SizeProbe(blob, it, invalidate)
            SecureKeyWrapper.validateSigning(probe, "rsa4096", blob, 2048, invalidate)
            sizes += probe.size
            if (probe.size == 2743) -38 else -13
        })
        assertEquals(listOf(2743, 2168), sizes)
    }

    @Test
    fun transportLengthMustMatchApprovedWrappingKey() {
        val blob = sshRsaBlob(BigInteger.valueOf(65537), 4096)
        val desc = SecureKeyWrapper.signingKeyDescription("rsa4096", blob, invalidate)
        val compact = wrap(desc, transportLen = 128)
        SecureKeyWrapper.validateSigning(compact, "rsa4096", blob, 1024, invalidate)
        assertRejected { SecureKeyWrapper.validateSigning(compact, "rsa4096", blob, 2048, invalidate) }
        assertRejected { SecureKeyWrapper.validateSigning(wrap(desc), "rsa4096", blob, 1024, invalidate) }
        assertRejected {
            SecureKeyWrapper.validateSigning(wrap(desc, transportLen = 192), "rsa4096", blob, 1536, invalidate)
        }
        val smaller = sshRsaBlob(BigInteger.valueOf(65537))
        val smallDesc = SecureKeyWrapper.signingKeyDescription("rsa3072", smaller, invalidate)
        assertRejected {
            SecureKeyWrapper.validateSigning(wrap(smallDesc, transportLen = 128), "rsa3072", smaller, 1024, invalidate)
        }
        val aes = wrap(SecureKeyWrapper.aesKeyDescription(5, invalidate), transportLen = 128, encryptedLen = 32)
        assertRejected { SecureKeyWrapper.validateHybridAes(aes, 5, invalidate) }
    }

    @Test
    fun rejectsTamperedAuthTagsAndExtraTags() {
        val edHex = SecureKeyWrapper.signingKeyDescription("ed25519", byteArrayOf(1), invalidate).toHex()
        val aesHex = SecureKeyWrapper.aesKeyDescription(5, invalidate).toHex()
        fun rejectAuthTag(tag: String, replacement: String) {
            val ed = wrap(hex(edHex.replace(tag, replacement)))
            val aes = wrap(hex(aesHex.replace(tag, replacement)), encryptedLen = 32)
            assertRejected { SecureKeyWrapper.validateSigning(ed, "ed25519", byteArrayOf(1), 2048, invalidate) }
            assertRejected { SecureKeyWrapper.validateHybridAes(aes, 5, invalidate) }
        }
        // Reject the other policy as well as unbound, combined and unknown SID placeholders.
        for (wrongSid in listOf("00", "01", "02", "03", "04") - sid) {
            rejectAuthTag("bf8376030201$sid", "bf8376030201$wrongSid")
        }
        for (auth in listOf("01", "03")) {
            rejectAuthTag("bf837803020102", "bf8378030201$auth")
        }
        // Explicit AUTH_TIMEOUT = 0 on a signing key.
        val edParams = hex(edHex.substring(14)) + hex("bf837903020100")
        val edWithTimeout = tlv(0x30, hex("020101") + tlv(0x30, edParams))
        assertRejected { SecureKeyWrapper.validateSigning(wrap(edWithTimeout), "ed25519", byteArrayOf(1), 2048, invalidate) }

        // Extra ALLOW_WHILE_ON_BODY (tag 506 = bf837a) on a signing key.
        val edWithOnBody = tlv(0x30, hex("020101") + tlv(0x30, hex(edHex.substring(14)) + hex("bf837a020500")))
        assertRejected { SecureKeyWrapper.validateSigning(wrap(edWithOnBody), "ed25519", byteArrayOf(1), 2048, invalidate) }

        // AES wrapper: wrong AUTH_TIMEOUT, omitted AUTH_TIMEOUT, MIN_MAC_LENGTH = 96.
        for (timeout in listOf("00", "01", "02", "06")) {
            val bad = hex(aesHex.replace("bf837903020105", "bf8379030201$timeout"))
            assertRejected { SecureKeyWrapper.validateHybridAes(wrap(bad, encryptedLen = 32), 5, invalidate) }
        }
        val aesShortMacParams = hex(aesHex.substring(14).replace("a80402020080", "a803020160"))
        val aesShortMac = tlv(0x30, hex("020103") + tlv(0x30, aesShortMacParams))
        assertRejected { SecureKeyWrapper.validateHybridAes(wrap(aesShortMac, encryptedLen = 32), 5, invalidate) }
        val aesNoTimeoutParams = hex(aesHex.substring(14).removeSuffix("bf837903020105"))
        val aesNoTimeout = tlv(0x30, hex("020103") + tlv(0x30, aesNoTimeoutParams))
        assertRejected { SecureKeyWrapper.validateHybridAes(wrap(aesNoTimeout, encryptedLen = 32), 5, invalidate) }

        // Mismatched RSA exponent and out-of-order SET OF digests.
        val rsa65537 = sshRsaBlob(BigInteger.valueOf(65537))
        val rsa3 = sshRsaBlob(BigInteger.valueOf(3))
        val rsaDesc = SecureKeyWrapper.signingKeyDescription("rsa3072", rsa65537, invalidate)
        assertRejected { SecureKeyWrapper.validateSigning(wrap(rsaDesc), "rsa3072", rsa3, 2048, invalidate) }
        val swappedDigests = hex(rsaDesc.toHex().replace("3106020104020106", "3106020106020104"))
        assertRejected { SecureKeyWrapper.validateSigning(wrap(swappedDigests), "rsa3072", rsa65537, 2048, invalidate) }
    }

    @Test
    fun rejectsMalformedOuterDerAndLengths() {
        val edDesc = SecureKeyWrapper.signingKeyDescription("ed25519", byteArrayOf(1), invalidate)
        val aesDesc = SecureKeyWrapper.aesKeyDescription(5, invalidate)
        fun rejectSigning(wrapper: ByteArray) {
            assertRejected { SecureKeyWrapper.validateSigning(wrapper, "ed25519", byteArrayOf(1), 2048, invalidate) }
        }
        rejectSigning(wrap(edDesc, version = byteArrayOf(1)))
        rejectSigning(wrap(edDesc, version = byteArrayOf(0, 0)))
        rejectSigning(wrap(edDesc, transportLen = 128))
        rejectSigning(wrap(edDesc, ivLen = 16))
        rejectSigning(wrap(edDesc, encryptedLen = 0))
        rejectSigning(wrap(edDesc, tagLen = 12))
        rejectSigning(wrap(edDesc, extra = hex("0500")))
        rejectSigning(wrap(edDesc) + byteArrayOf(0))
        assertRejected { SecureKeyWrapper.validateHybridAes(wrap(aesDesc, encryptedLen = 16), 5, invalidate) }

        // Non-minimal DER length on version (02 81 01 00) and indefinite length (30 80 ...).
        val valid = wrap(edDesc)
        val inner = valid.copyOfRange(4, valid.size)
        val nonMinimal = tlv(0x30, hex("02810100") + inner.copyOfRange(3, inner.size))
        rejectSigning(nonMinimal)
        val indefinite = hex("3080") + inner + hex("0000")
        rejectSigning(indefinite)

        // Constructed OCTET STRING (0x24) for encryptedTransportKey.
        val constructed = valid.copyOf().also { it[7] = 0x24 }
        rejectSigning(constructed)
    }
}
