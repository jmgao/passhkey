package dev.passhkey.plugin

import java.io.ByteArrayOutputStream
import java.math.BigInteger

/**
 * Strict canonical DER validator for Android KeyMint `SecureKeyWrapper` payloads before
 * `KeyStore.setEntry`. Matches `crates/passhkey/src/import_key/wrapper.rs` byte-for-byte on
 * `keyDescription` so uninspected or downgraded KeyMint tags cannot slip past `KeyInfo`.
 */
internal object SecureKeyWrapper {
    private const val TAG_INTEGER = 0x02
    private const val TAG_OCTET_STRING = 0x04
    private const val TAG_SEQUENCE = 0x30
    private const val TAG_SET = 0x31

    const val DEFAULT_WRAP_BITS = 2048
    const val COMPACT_WRAP_BITS = 1024
    private const val GCM_IV_BYTES = 12
    private const val GCM_TAG_BYTES = 16
    private const val AES_256_KEY_BYTES = 32

    private const val KEY_FORMAT_PKCS8 = 1L
    private const val KEY_FORMAT_RAW = 3L

    private const val KM_TAG_PURPOSE = 1
    private const val KM_TAG_ALGORITHM = 2
    private const val KM_TAG_KEY_SIZE = 3
    private const val KM_TAG_BLOCK_MODE = 4
    private const val KM_TAG_DIGEST = 5
    private const val KM_TAG_PADDING = 6
    private const val KM_TAG_MIN_MAC_LENGTH = 8
    private const val KM_TAG_EC_CURVE = 10
    private const val KM_TAG_RSA_PUBLIC_EXPONENT = 200
    private const val KM_TAG_USER_SECURE_ID = 502
    private const val KM_TAG_USER_AUTH_TYPE = 504
    private const val KM_TAG_AUTH_TIMEOUT = 505

    private const val USER_SECURE_ID_ROOT = 1L
    private const val USER_SECURE_ID_BIOMETRIC = 2L
    private const val USER_AUTH_TYPE_BIOMETRIC = 2L

    fun validateSigning(
        wrapper: ByteArray,
        signingType: String,
        signingPublicBlob: ByteArray,
        wrappingBits: Int,
        invalidateOnEnrollment: Boolean,
    ) {
        require(wrappingBits == DEFAULT_WRAP_BITS || (signingType == "rsa4096" && wrappingBits == COMPACT_WRAP_BITS))
        val expectedDesc = signingKeyDescription(signingType, signingPublicBlob, invalidateOnEnrollment)
        validateOuter(wrapper, expectedDesc, wrappingBits / 8, expectedEncryptedKeySize = null)
    }

    // Same DER framing as a real import, but no transport key, private material or valid tag.
    fun rsa4096SizeProbe(
        signingPublicBlob: ByteArray,
        encryptedBytes: Int,
        invalidateOnEnrollment: Boolean,
    ): ByteArray {
        fun octets(size: Int) = tlv(byteArrayOf(TAG_OCTET_STRING.toByte()), ByteArray(size))
        return sequence(
            listOf(
                derInt(0),
                octets(DEFAULT_WRAP_BITS / 8),
                octets(GCM_IV_BYTES),
                signingKeyDescription("rsa4096", signingPublicBlob, invalidateOnEnrollment),
                octets(encryptedBytes),
                octets(GCM_TAG_BYTES),
            ),
        )
    }

    fun validateHybridAes(wrapper: ByteArray, authWindowSeconds: Int, invalidateOnEnrollment: Boolean) {
        require(authWindowSeconds > 0) { "Invalid hybrid auth window" }
        val expectedDesc = aesKeyDescription(authWindowSeconds, invalidateOnEnrollment)
        validateOuter(wrapper, expectedDesc, DEFAULT_WRAP_BITS / 8, expectedEncryptedKeySize = AES_256_KEY_BYTES)
    }

    // KeyMint substitutes the selected SID; either binding still requires a strong biometric.
    private fun userSecureId(invalidateOnEnrollment: Boolean) = contextInt(
        KM_TAG_USER_SECURE_ID,
        if (invalidateOnEnrollment) USER_SECURE_ID_BIOMETRIC else USER_SECURE_ID_ROOT,
    )

    internal fun signingKeyDescription(
        signingType: String,
        signingPublicBlob: ByteArray,
        invalidateOnEnrollment: Boolean,
    ): ByteArray {
        val params = mutableListOf<ByteArray>()
        params += contextIntSet(KM_TAG_PURPOSE, 2L) // SIGN
        when (signingType) {
            "ed25519" -> {
                params += contextInt(KM_TAG_ALGORITHM, 3L) // EC
                params += contextInt(KM_TAG_KEY_SIZE, 256L)
                params += contextIntSet(KM_TAG_DIGEST, 0L) // NONE
                params += contextInt(KM_TAG_EC_CURVE, 4L) // CURVE_25519
            }
            "ecdsa_p384" -> {
                params += contextInt(KM_TAG_ALGORITHM, 3L) // EC
                params += contextInt(KM_TAG_KEY_SIZE, 384L)
                params += contextIntSet(KM_TAG_DIGEST, 5L) // SHA_2_384
                params += contextInt(KM_TAG_EC_CURVE, 2L) // P_384
            }
            "rsa3072", "rsa4096" -> {
                val bits = if (signingType == "rsa3072") 3072L else 4096L
                val exponent = extractRsaPublicExponent(signingPublicBlob)
                params += contextInt(KM_TAG_ALGORITHM, 1L) // RSA
                params += contextInt(KM_TAG_KEY_SIZE, bits)
                params += contextIntSet(KM_TAG_DIGEST, 4L, 6L) // SHA_2_256, SHA_2_512
                params += contextIntSet(KM_TAG_PADDING, 5L) // RSA_PKCS1_1_5_SIGN
                params += contextBigInt(KM_TAG_RSA_PUBLIC_EXPONENT, exponent)
            }
            else -> throw IllegalArgumentException("Unsupported signing key type")
        }
        params += userSecureId(invalidateOnEnrollment)
        params += contextInt(KM_TAG_USER_AUTH_TYPE, USER_AUTH_TYPE_BIOMETRIC)
        return sequence(listOf(derInt(KEY_FORMAT_PKCS8), sequence(params)))
    }

    internal fun aesKeyDescription(authWindowSeconds: Int, invalidateOnEnrollment: Boolean): ByteArray {
        val params = listOf(
            contextIntSet(KM_TAG_PURPOSE, 1L), // DECRYPT
            contextInt(KM_TAG_ALGORITHM, 32L), // AES
            contextInt(KM_TAG_KEY_SIZE, 256L),
            contextIntSet(KM_TAG_BLOCK_MODE, 32L), // GCM
            contextIntSet(KM_TAG_PADDING, 1L), // NONE
            contextInt(KM_TAG_MIN_MAC_LENGTH, 128L),
            userSecureId(invalidateOnEnrollment),
            contextInt(KM_TAG_USER_AUTH_TYPE, USER_AUTH_TYPE_BIOMETRIC),
            contextInt(KM_TAG_AUTH_TIMEOUT, authWindowSeconds.toLong()),
        )
        return sequence(listOf(derInt(KEY_FORMAT_RAW), sequence(params)))
    }

    private fun validateOuter(
        wrapper: ByteArray,
        expectedDescription: ByteArray,
        transportBytes: Int,
        expectedEncryptedKeySize: Int?,
    ) {
        val root = DerReader(wrapper, 0, wrapper.size)
        val seq = root.readElement(TAG_SEQUENCE)
        require(root.isAtEnd()) { "Trailing bytes after SecureKeyWrapper" }

        val version = seq.readValue(TAG_INTEGER)
        require(version.size == 1 && version[0] == 0.toByte()) {
            "Unsupported SecureKeyWrapper version"
        }

        val encryptedTransportKey = seq.readValue(TAG_OCTET_STRING)
        require(encryptedTransportKey.size == transportBytes) {
            "Unexpected wrapped transport key length"
        }

        val iv = seq.readValue(TAG_OCTET_STRING)
        require(iv.size == GCM_IV_BYTES) { "Unexpected SecureKeyWrapper IV length" }

        val keyDescription = seq.readRawTlv(TAG_SEQUENCE)
        require(keyDescription.contentEquals(expectedDescription)) {
            "SecureKeyWrapper keyDescription does not match required policy"
        }

        val encryptedSecureKey = seq.readValue(TAG_OCTET_STRING)
        if (expectedEncryptedKeySize != null) {
            require(encryptedSecureKey.size == expectedEncryptedKeySize) {
                "Unexpected wrapped key ciphertext length"
            }
        } else {
            require(encryptedSecureKey.isNotEmpty()) { "Empty wrapped key ciphertext" }
        }

        val tag = seq.readValue(TAG_OCTET_STRING)
        require(tag.size == GCM_TAG_BYTES) { "Unexpected SecureKeyWrapper tag length" }
        require(seq.isAtEnd()) { "Unexpected trailing fields in SecureKeyWrapper" }
    }

    private fun extractRsaPublicExponent(blob: ByteArray): BigInteger {
        var pos = 0
        fun readSshString(): ByteArray {
            require(blob.size - pos >= 4) { "Truncated SSH RSA public key" }
            val len = ((blob[pos].toInt() and 0xff) shl 24) or
                ((blob[pos + 1].toInt() and 0xff) shl 16) or
                ((blob[pos + 2].toInt() and 0xff) shl 8) or
                (blob[pos + 3].toInt() and 0xff)
            pos += 4
            require(len >= 0 && len <= blob.size - pos) { "Invalid SSH RSA public key length" }
            val out = blob.copyOfRange(pos, pos + len)
            pos += len
            return out
        }

        val alg = readSshString()
        require(alg.contentEquals("ssh-rsa".toByteArray(Charsets.US_ASCII))) {
            "Expected ssh-rsa public key blob"
        }
        val eBytes = readSshString()
        val nBytes = readSshString()
        require(pos == blob.size && nBytes.isNotEmpty()) { "Invalid SSH RSA public key blob" }
        require(eBytes.isNotEmpty() && (eBytes[0].toInt() and 0x80) == 0) {
            "Invalid SSH RSA exponent"
        }
        if (eBytes[0] == 0.toByte()) {
            require(eBytes.size > 1 && (eBytes[1].toInt() and 0x80) != 0) {
                "Non-canonical SSH RSA exponent"
            }
        }
        val exponent = BigInteger(1, eBytes)
        require(exponent.signum() > 0 && exponent.bitLength() <= 64) {
            "RSA exponent out of u64 range"
        }
        return exponent
    }

    private fun derInt(value: Long): ByteArray = derBigInt(BigInteger.valueOf(value))

    private fun derBigInt(value: BigInteger): ByteArray {
        require(value.signum() >= 0)
        return tlv(byteArrayOf(TAG_INTEGER.toByte()), value.toByteArray())
    }

    private fun contextInt(tagNum: Int, value: Long): ByteArray =
        tlv(contextTag(tagNum), derInt(value))

    private fun contextBigInt(tagNum: Int, value: BigInteger): ByteArray =
        tlv(contextTag(tagNum), derBigInt(value))

    private fun contextIntSet(tagNum: Int, vararg values: Long): ByteArray {
        val encoded = values.map(::derInt).sortedWith(::compareUnsignedBytes)
        return tlv(contextTag(tagNum), tlv(byteArrayOf(TAG_SET.toByte()), concat(encoded)))
    }

    private fun sequence(items: List<ByteArray>): ByteArray =
        tlv(byteArrayOf(TAG_SEQUENCE.toByte()), concat(items))

    private fun contextTag(tagNum: Int): ByteArray {
        require(tagNum >= 0)
        if (tagNum < 31) return byteArrayOf((0xA0 or tagNum).toByte())
        val base128 = ArrayList<Byte>(4)
        var remaining = tagNum
        while (remaining > 0) {
            base128.add((remaining and 0x7f).toByte())
            remaining = remaining ushr 7
        }
        val out = ByteArray(1 + base128.size)
        out[0] = 0xBF.toByte()
        for (i in base128.indices) {
            val b = base128[base128.size - 1 - i].toInt()
            out[1 + i] = if (i < base128.size - 1) (b or 0x80).toByte() else b.toByte()
        }
        return out
    }

    private fun tlv(tag: ByteArray, content: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(tag.size + 5 + content.size)
        out.write(tag)
        val len = content.size
        if (len < 0x80) {
            out.write(len)
        } else {
            val numBytes = when {
                len <= 0xff -> 1
                len <= 0xffff -> 2
                len <= 0xffffff -> 3
                else -> 4
            }
            out.write(0x80 or numBytes)
            for (shift in (numBytes - 1) * 8 downTo 0 step 8) {
                out.write((len ushr shift) and 0xff)
            }
        }
        out.write(content)
        return out.toByteArray()
    }

    private fun concat(items: List<ByteArray>): ByteArray {
        val out = ByteArrayOutputStream(items.sumOf { it.size })
        for (item in items) out.write(item)
        return out.toByteArray()
    }

    private fun compareUnsignedBytes(a: ByteArray, b: ByteArray): Int {
        val n = minOf(a.size, b.size)
        for (i in 0 until n) {
            val diff = (a[i].toInt() and 0xff) - (b[i].toInt() and 0xff)
            if (diff != 0) return diff
        }
        return a.size - b.size
    }

    private class DerReader(private val data: ByteArray, private var pos: Int, private val end: Int) {
        fun isAtEnd(): Boolean = pos == end

        fun readElement(expectedTag: Int): DerReader {
            val (start, length) = readHeader(expectedTag)
            pos = start + length
            return DerReader(data, start, pos)
        }

        fun readValue(expectedTag: Int): ByteArray {
            val (start, length) = readHeader(expectedTag)
            pos = start + length
            return data.copyOfRange(start, pos)
        }

        fun readRawTlv(expectedTag: Int): ByteArray {
            val tlvStart = pos
            val (start, length) = readHeader(expectedTag)
            pos = start + length
            return data.copyOfRange(tlvStart, pos)
        }

        private fun readHeader(expectedTag: Int): Pair<Int, Int> {
            require(pos < end) { "Truncated DER tag" }
            val tag = data[pos++].toInt() and 0xff
            require(tag == expectedTag) { "Unexpected DER tag 0x${tag.toString(16)}" }
            require(pos < end) { "Truncated DER length" }
            val first = data[pos++].toInt() and 0xff
            val length = if (first < 0x80) {
                first
            } else {
                val numBytes = first and 0x7f
                require(numBytes in 1..4) { "Invalid or indefinite DER length" }
                require(end - pos >= numBytes) { "Truncated DER length bytes" }
                require(data[pos] != 0.toByte()) { "Non-minimal DER length" }
                var acc = 0L
                repeat(numBytes) {
                    acc = (acc shl 8) or (data[pos++].toLong() and 0xffL)
                }
                require(acc >= 0x80L && acc <= Int.MAX_VALUE) { "Non-minimal or overflowing DER length" }
                acc.toInt()
            }
            require(length <= end - pos) { "DER length exceeds container" }
            return pos to length
        }
    }
}
