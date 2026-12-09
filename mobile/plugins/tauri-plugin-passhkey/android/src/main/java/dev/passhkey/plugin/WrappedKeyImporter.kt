package dev.passhkey.plugin

import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.WrappedKeyEntry
import android.util.Base64
import java.security.Key
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import javax.crypto.SecretKey

/** Isolated, fail-closed hardware imports. Never initialize an app-mode decrypt cipher here. */
internal class WrappedKeyImporter(
    private val store: KeyStore,
    private val probeCapabilities: () -> KeystoreCapabilities,
) {
    private val stagingPrefix = "passhkey_transient_import_"
    private val stateLock = Any()

    private data class Grant(
        val requestHandle: String,
        val alias: String,
        val pairing: String,
        val type: String,
        val expected: ByteArray,
        val signingPublic: ByteArray,
        val wrappingBits: Int,
        val invalidateOnEnrollment: Boolean,
        val expires: Long,
    )

    private var grant: Grant? = null
    private var busy = false

    private fun dropWrap(alias: String) {
        store.deleteEntry(stagingPrefix + alias)
    }

    private fun discardStagingKeys() {
        store.aliases().toList().filter { it.startsWith(stagingPrefix) }.forEach { store.deleteEntry(it) }
    }

    // Grants do not survive process death. A temporarily unavailable Keystore
    // must not stop the rest of the app from starting; retry before the next offer.
    init {
        try {
            discardStagingKeys()
        } catch (_: Exception) {
        }
    }

    fun discardGrant(requestHandle: String, alias: String?) {
        val toDrop = synchronized(stateLock) {
            val current = grant ?: return
            if (current.requestHandle != requestHandle || (alias != null && current.alias != alias)) {
                return
            }
            grant = null
            current.alias
        }
        KeystoreManager.deleteAliasQuietly(store, stagingPrefix + toDrop)
    }

    private fun probeImportSize(
        staging: String,
        signingPublic: ByteArray,
        encryptedBytes: Int,
        invalidateOnEnrollment: Boolean,
    ): Int? {
        // SHA-512 is deliberately incompatible with the SHA-256-only staging key.
        // If KeyMint sees the request it rejects the digest before decrypting anything.
        val spec = KeyGenParameterSpec.Builder(staging, KeyProperties.PURPOSE_WRAP_KEY)
            .setDigests(KeyProperties.DIGEST_SHA512)
            .build()
        val probe = SecureKeyWrapper.rsa4096SizeProbe(signingPublic, encryptedBytes, invalidateOnEnrollment)
        val target = "${staging}_probe"
        try {
            store.setEntry(target, WrappedKeyEntry(probe, staging, "RSA/ECB/OAEPPadding", spec), null)
        } catch (e: KeyStoreException) {
            // Android's public numericErrorCode groups unrelated failures together.
            return e.message?.substringAfterLast("Keystore error code: ", "")?.toIntOrNull()
        }
        store.deleteEntry(target)
        error("Keystore accepted an invalid size probe")
    }

    fun prepare(
        requestHandle: String,
        alias: String,
        pairing: String,
        type: String,
        expected: ByteArray,
        signingPublic: ByteArray,
        challenge: ByteArray?,
        invalidateOnEnrollment: Boolean,
        expiresAt: Long,
        isCancelled: () -> Boolean = { false },
    ): List<String> {
        val prefix = if (WrappedHybrid.supported(type)) "split" else "wrapped"
        require(
            alias.matches(Regex("${prefix}_[a-f0-9]{32}")) &&
                (challenge == null || challenge.size == 32) &&
                expected.isNotEmpty() && signingPublic.isNotEmpty()
        )
        require(
            type in setOf("ed25519", "ecdsa_p384", "rsa3072", "rsa4096") ||
                WrappedHybrid.supported(type)
        )
        check(!isCancelled()) { "Import cancelled" }
        require(remainingMillis(expiresAt) > 0L) { "Import expired" }

        synchronized(stateLock) {
            check(!busy && grant?.let { SystemClock.elapsedRealtime() < it.expires } != true) {
                "Another hardware import is awaiting installation"
            }
            grant = null
            busy = true
        }

        val staging = stagingPrefix + alias
        val (encoded, ttl) = try {
            val useStrongBox = targetSecurityLevel(type, probeCapabilities()) == "strong_box"
            check(!isCancelled()) { "Import cancelled" }
            require(remainingMillis(expiresAt) > 0L) { "Import expired" }
            discardStagingKeys()

            fun generateStagingKey(strongBox: Boolean, bits: Int = SecureKeyWrapper.DEFAULT_WRAP_BITS): KeyInfo {
                val kp = KeyPairGenerator.getInstance("RSA", "AndroidKeyStore")
                    .apply {
                        initialize(
                            KeyGenParameterSpec.Builder(staging, KeyProperties.PURPOSE_WRAP_KEY)
                                .setKeySize(bits)
                                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
                                .setDigests(KeyProperties.DIGEST_SHA256)
                                .apply { if (challenge != null) setAttestationChallenge(challenge) }
                                .setIsStrongBoxBacked(strongBox)
                                .build(),
                        )
                    }
                    .generateKeyPair()
                val info = KeystoreManager.readPrivateKeyInfo(kp.private)
                require(
                    info.origin == KeyProperties.ORIGIN_GENERATED &&
                        info.purposes == KeyProperties.PURPOSE_WRAP_KEY &&
                        info.keySize == bits &&
                        KeystoreManager.mapSecurityLevel(info) != "software"
                ) { "No hardware wrapping key" }
                return info
            }

            // importWrappedKey executes on the wrapping key's security level, so only request
            // StrongBox when the target algorithm (and AES-GCM for hybrids) lives in StrongBox.
            var info = if (useStrongBox) {
                KeystoreManager.withStrongBoxFallback(store, staging) { generateStagingKey(it) }
            } else {
                generateStagingKey(false)
            }
            val compact = needsCompactWrap(type, info.securityLevel) {
                probeImportSize(staging, signingPublic, it, invalidateOnEnrollment)
            }
            if (compact) {
                store.deleteEntry(staging)
                check(!isCancelled()) { "Import cancelled" }
                require(remainingMillis(expiresAt) > 0L) { "Import expired" }
                info = generateStagingKey(false, SecureKeyWrapper.COMPACT_WRAP_BITS)
                require(info.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT)
            }
            val chain = if (challenge == null) {
                // The desktop explicitly trusts the paired phone. Only send the public key certificate.
                arrayOf(requireNotNull(store.getCertificate(staging)))
            } else {
                requireNotNull(store.getCertificateChain(staging)).also { require(it.size in 2..10) }
            }
            val ttl = remainingMillis(expiresAt).coerceAtMost(60_000L)
            require(ttl > 0L) { "Import expired" }
            val encoded = chain.map { Base64.encodeToString(it.encoded, Base64.NO_WRAP) }
            synchronized(stateLock) {
                check(!isCancelled()) { "Import cancelled" }
                grant = Grant(
                    requestHandle,
                    alias,
                    pairing,
                    type,
                    expected.clone(),
                    signingPublic.clone(),
                    info.keySize,
                    invalidateOnEnrollment,
                    SystemClock.elapsedRealtime() + ttl,
                )
                busy = false
            }
            encoded to ttl
        } catch (t: Throwable) {
            synchronized(stateLock) {
                if (grant?.requestHandle == requestHandle && grant?.alias == alias) {
                    grant = null
                }
                busy = false
            }
            KeystoreManager.deleteAliasQuietly(store, staging)
            throw t
        }
        Handler(Looper.getMainLooper()).postDelayed(
            { discardGrant(requestHandle, alias) },
            ttl,
        )
        return encoded
    }

    fun install(
        alias: String,
        pairing: String,
        wrapper: ByteArray,
        aesWrapper: ByteArray,
        sealed: ByteArray,
    ): KeyGenOutcome {
        val g = synchronized(stateLock) {
            check(!busy) { "Another hardware import operation is in progress" }
            val current = grant
            require(current != null && current.alias == alias && current.pairing == pairing) {
                "No matching hardware import grant"
            }
            grant = null
            busy = true
            current
        }
        val staging = stagingPrefix + alias
        val created = mutableListOf<String>()
        try {
            val hybrid = WrappedHybrid.supported(g.type)
            val signingType = when (g.type) {
                "ml_dsa44_ed25519" -> "ed25519"
                "ml_dsa87_p384" -> "ecdsa_p384"
                else -> g.type
            }
            val target = when (signingType) {
                "ed25519" -> KeystoreManager.edAlias(alias)
                "ecdsa_p384" -> KeystoreManager.ecAlias(alias)
                "rsa3072", "rsa4096" -> KeystoreManager.rsaAlias(alias)
                else -> error("Unexpected signing algorithm")
            }
            require(SystemClock.elapsedRealtime() < g.expires && wrapper.size in 1..16384)
            require(
                if (hybrid) aesWrapper.size in 1..16384 && sealed.size == 60
                else aesWrapper.isEmpty() && sealed.isEmpty()
            )
            SecureKeyWrapper.validateSigning(
                wrapper, signingType, g.signingPublic, g.wrappingBits, g.invalidateOnEnrollment,
            )
            if (hybrid) {
                SecureKeyWrapper.validateHybridAes(
                    aesWrapper,
                    KeystoreManager.HYBRID_WRAP_AUTH_WINDOW_SECS,
                    g.invalidateOnEnrollment,
                )
            }
            val spec =
                KeyGenParameterSpec.Builder(staging, KeyProperties.PURPOSE_WRAP_KEY)
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .build()
            fun installOne(name: String, der: ByteArray): Key {
                require(!store.containsAlias(name))
                created.add(name)
                store.setEntry(name, WrappedKeyEntry(der, staging, "RSA/ECB/OAEPPadding", spec), null)
                return requireNotNull(store.getKey(name, null))
            }
            val signingKey = installOne(target, wrapper) as PrivateKey
            val info = KeystoreManager.readPrivateKeyInfo(signingKey)
            val security = KeystoreManager.mapSecurityLevel(info)
            val digests = info.digests.toSet()
            val sigPaddings = info.signaturePaddings.toSet()
            val unusedEmpty = info.encryptionPaddings.isEmpty() && info.blockModes.isEmpty()
            val validCryptoParams = unusedEmpty && when (signingType) {
                // Newer AOSP AndroidKeyStoreSecretKeyFactorySpi.getKeyInfo() leaves keySize = -1
                // for ED25519_OID keys; DER validation above enforces tag 3 == 256 and
                // extractRawEd25519PublicKey enforces a 32-byte Ed25519 SPKI.
                "ed25519" -> (info.keySize == 256 || info.keySize == -1) &&
                    digests == setOf(KeyProperties.DIGEST_NONE) &&
                    sigPaddings.isEmpty()
                "ecdsa_p384" -> info.keySize == 384 &&
                    digests == setOf(KeyProperties.DIGEST_SHA384) &&
                    sigPaddings.isEmpty()
                "rsa3072" -> info.keySize == 3072 &&
                    digests == setOf(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA512) &&
                    sigPaddings == setOf(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
                "rsa4096" -> info.keySize == 4096 &&
                    digests == setOf(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA512) &&
                    sigPaddings == setOf(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
                else -> false
            }
            val perOp = KeystoreManager.isStrictPerOperation(info)
            require(
                security != "software" &&
                    info.origin == KeyProperties.ORIGIN_SECURELY_IMPORTED &&
                    perOp &&
                    info.purposes == KeyProperties.PURPOSE_SIGN &&
                    validCryptoParams &&
                    KeystoreManager.hasUnrestrictedImportedKeyInfo(info)
            ) { "Signing key lacks required hardware import/biometric policy" }
            val effectiveInvalidation = KeystoreManager.verifyEffectiveEnrollmentInvalidation(
                g.invalidateOnEnrollment,
                info.isInvalidatedByBiometricEnrollment,
            )
            val publicKey = store.getCertificate(target).publicKey
            require(sshPublic(publicKey, signingType).contentEquals(g.signingPublic)) {
                "Imported signing component does not match approved SSH key"
            }
            val record = if (hybrid) {
                val aesInfo = WrappedHybrid.verifySplitProtection(
                    installOne(KeystoreManager.wrapAlias(alias), aesWrapper) as SecretKey,
                    g.invalidateOnEnrollment,
                )
                require(KeystoreManager.mapSecurityLevel(aesInfo) == security) { "AES key not in expected hardware" }
                WrappedHybrid.splitRecord(g.expected, sealed)
            } else null
            // Android can report permanent invalidation only at initSign.
            val algorithm = when (signingType) {
                "ed25519" -> "Ed25519"
                "ecdsa_p384" -> "SHA384withECDSA"
                else -> "SHA512withRSA"
            }
            // Pin Android's Keystore signing provider so initVerify resets the same SPI
            // and aborts the pending operation instead of switching providers.
            Signature.getInstance(algorithm, "AndroidKeyStoreBCWorkaround").apply {
                initSign(signingKey)
                initVerify(publicKey)
            }
            require(SystemClock.elapsedRealtime() < g.expires)
            dropWrap(alias)
            return KeyGenOutcome(
                hardwarePublicKeyB64 = null,
                sshPublicKeyBlobB64 = Base64.encodeToString(g.expected, Base64.NO_WRAP),
                sealedSeedB64 = record,
                protectionTier = if (hybrid) "hybrid_hardware_plus_sealed_pqc" else "hardware_signing_key",
                securityLevel = security,
                authPolicyKind = if (hybrid) "auth_window" else "per_operation_crypto_object",
                authWindowSeconds = if (hybrid) KeystoreManager.HYBRID_WRAP_AUTH_WINDOW_SECS else null,
                invalidateOnBiometricEnrollment = effectiveInvalidation,
            )
        } catch (t: Throwable) {
            created.forEach { name -> KeystoreManager.deleteAliasQuietly(store, name) }
            KeystoreManager.deleteAliasQuietly(store, staging)
            throw t
        } finally {
            synchronized(stateLock) {
                busy = false
            }
        }
    }

    private fun sshPublic(key: PublicKey, type: String): ByteArray = when (type) {
        "ed25519" -> KeystoreManager.encodeSshEd25519PublicKey(
            KeystoreManager.extractRawEd25519PublicKey(key.encoded),
        )
        "ecdsa_p384" -> {
            key as ECPublicKey
            require(key.params.curve.field.fieldSize == 384)
            KeystoreManager.encodeSshP384PublicKey(key.w.affineX, key.w.affineY)
        }
        else -> {
            key as RSAPublicKey
            KeystoreManager.encodeSshRsaPublicKey(key.publicExponent, key.modulus)
        }
    }

    companion object {
        private const val KM_INVALID_ARGUMENT = -38
        private const val KM_INCOMPATIBLE_DIGEST = -13

        // Trusty's 4000-byte request limit includes the opaque staging key blob. Compare a
        // representative RSA-4096 PKCS#8 ciphertext with a shorter control on the same key.
        internal fun needsCompactWrap(type: String, securityLevel: Int, probe: (Int) -> Int?): Boolean =
            type == "rsa4096" && securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT &&
                probe(2375) == KM_INVALID_ARGUMENT && probe(1800) == KM_INCOMPATIBLE_DIGEST

        internal fun targetSecurityLevel(type: String, caps: KeystoreCapabilities): String {
            val classical = when (type) {
                "ed25519", "ml_dsa44_ed25519" -> caps.ed25519SecurityLevel
                "ecdsa_p384", "ml_dsa87_p384" -> caps.ecP384SecurityLevel
                "rsa3072" -> caps.rsa3072SecurityLevel
                "rsa4096" -> caps.rsa4096SecurityLevel
                else -> throw IllegalArgumentException("Unsupported import key type: $type")
            }
            require(classical != "software") {
                "Hardware Keystore does not support importing $type keys"
            }
            if (WrappedHybrid.supported(type)) {
                require(caps.aesGcmSecurityLevel != "software") {
                    "Hardware Keystore AES-GCM is required to import $type keys"
                }
                return if (classical == "strong_box" && caps.aesGcmSecurityLevel == "strong_box") {
                    "strong_box"
                } else {
                    "tee"
                }
            }
            return if (classical == "strong_box") "strong_box" else "tee"
        }
    }
}
