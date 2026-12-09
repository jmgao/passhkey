package dev.passhkey.plugin

import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.MessageDigest
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/**
 * A wrapped hybrid has a KeyMint AES handle, never a software wrapping key. Its persisted public
 * header is the approved SSH blob's SHA-256 digest; the rest is the desktop's nonce/ciphertext/tag.
 * There is no decryption path at install.
 */
internal object WrappedHybrid {
    fun supported(type: String) = type == "ml_dsa44_ed25519" || type == "ml_dsa87_p384"

    fun verifySplitProtection(key: SecretKey, invalidateOnEnrollment: Boolean): KeyInfo {
        val info =
            SecretKeyFactory.getInstance("AES", "AndroidKeyStore")
                .getKeySpec(key, KeyInfo::class.java) as KeyInfo
        require(
            info.origin == KeyProperties.ORIGIN_SECURELY_IMPORTED &&
                info.keySize == 256 &&
                info.purposes == KeyProperties.PURPOSE_DECRYPT &&
                info.blockModes.toSet() == setOf(KeyProperties.BLOCK_MODE_GCM) &&
                info.encryptionPaddings.toSet() == setOf(KeyProperties.ENCRYPTION_PADDING_NONE) &&
                info.digests.isEmpty() &&
                info.signaturePaddings.isEmpty() &&
                info.isUserAuthenticationRequired &&
                info.isUserAuthenticationRequirementEnforcedBySecureHardware &&
                info.userAuthenticationType == KeyProperties.AUTH_BIOMETRIC_STRONG &&
                info.userAuthenticationValidityDurationSeconds == KeystoreManager.HYBRID_WRAP_AUTH_WINDOW_SECS &&
                KeystoreManager.hasUnrestrictedImportedKeyInfo(info)
        ) {
            "Imported AES key lacks required secure-import or short biometric window"
        }
        KeystoreManager.verifyEffectiveEnrollmentInvalidation(
            invalidateOnEnrollment,
            info.isInvalidatedByBiometricEnrollment,
        )
        return info
    }

    fun splitRecord(publicBlob: ByteArray, ciphertext: ByteArray): String {
        require(ciphertext.size == 60) { "Invalid hybrid ciphertext size" }
        val digest = MessageDigest.getInstance("SHA-256").digest(publicBlob)
        return Base64.encodeToString(digest + ciphertext, Base64.NO_WRAP)
    }

    fun decode(record: ByteArray, alias: String): Triple<ByteArray, ByteArray, ByteArray> {
        require(alias.startsWith("split_") && record.size == 92) { "Invalid split seed record" }
        val fp =
            Base64.encodeToString(record.copyOfRange(0, 32), Base64.NO_WRAP or Base64.NO_PADDING)
        val aad = "passhkey-split-hybrid-v1:${alias.removePrefix("split_")}:SHA256:$fp".toByteArray(Charsets.UTF_8)
        return Triple(record.copyOfRange(32, 44), record.copyOfRange(44, record.size), aad)
    }
}
