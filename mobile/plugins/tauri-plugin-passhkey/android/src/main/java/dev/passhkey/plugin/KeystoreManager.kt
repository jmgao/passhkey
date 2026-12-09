package dev.passhkey.plugin

import android.app.Activity
import android.content.Context
import android.content.SharedPreferences
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.security.keystore.UserNotAuthenticatedException
import android.text.BidiFormatter
import android.util.Base64
import android.util.Log
import androidx.fragment.app.FragmentActivity
import java.io.ByteArrayOutputStream
import java.lang.ref.WeakReference
import java.math.BigInteger
import java.security.InvalidAlgorithmParameterException
import java.security.InvalidKeyException
import java.security.InvalidParameterException
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.NoSuchAlgorithmException
import java.security.PrivateKey
import java.security.ProviderException
import java.security.SecureRandom
import java.security.Signature
import java.security.UnrecoverableKeyException
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

data class KeyGenOutcome(
    val hardwarePublicKeyB64: String?,
    val sshPublicKeyBlobB64: String?,
    val sealedSeedB64: String?,
    val protectionTier: String,
    val securityLevel: String,
    val authPolicyKind: String,
    val authWindowSeconds: Int?,
    val invalidateOnBiometricEnrollment: Boolean,
)

data class SignOutcome(
    val hardwareSignatureDerB64: String?,
    val sshSignatureBlobB64: String?,
)

data class KeystoreCapabilities(
    val aesGcmSecurityLevel: String,
    val ed25519SecurityLevel: String,
    val ecP384SecurityLevel: String,
    val rsa3072SecurityLevel: String,
    val rsa4096SecurityLevel: String,
)

data class KeyProbeEntry(
    val alias: String,
    val keyType: String,
    val protectionTier: String,
    val hasSealedSeed: Boolean,
)

/**
 * Android Keystore (StrongBox / KeyMint TEE) + single-tap BiometricPrompt manager.
 *
 * Reports actual runtime `KeyInfo.getSecurityLevel()` and exact protection tier honestly:
 * - `hardware_signing_key`: non-exportable Ed25519, P-384, or RSA-3072/4096 signing key in
 *   TEE/StrongBox (`timeout = 0`)
 * - `hardware_sealed_software_key`: `ssh-mldsa44-ed25519` / `ssh-ed25519` seeds sealed at rest
 *   under a StrongBox/TEE AES-256-GCM wrapping key (`timeout = 0` per-op CryptoObject)
 * - `hybrid_hardware_plus_sealed_pqc`: `ssh-mldsa44-ed25519` / `ssh-mldsa87-p384` (per-operation
 *   `timeout = 0` TEE/StrongBox classical key bound directly to `BiometricPrompt.CryptoObject` and
 *   honoring `setInvalidatedByBiometricEnrollment`, paired with a companion 5s StrongBox/TEE
 *   AES-GCM wrapping key for the PQ seed unlocked by the same biometric tap).
 */
class KeystoreManager internal constructor(
    private val keyStore: KeyStore,
) {
    constructor() : this(KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) })

    private val mainHandler by lazy { Handler(Looper.getMainLooper()) }
    private val signingInProgress = AtomicBoolean(false)
    private val observedKeyFailures = ConcurrentHashMap<String, String>()
    private val failurePrefsLock = Any()
    @Volatile private var failurePrefs: SharedPreferences? = null
    private val pendingDeletedFailures = HashSet<String>()
    private val promptLock = Any()
    private var activeAttempt: PromptAttempt? = null
    private val cancelledImportsLock = Any()
    private val cancelledImports = LinkedHashSet<String>()
    private var activeImportScope: String? = null // Main thread only
    private var cancelImportReview: (() -> Unit)? = null // Main thread only
    private var activeImportActivity: WeakReference<FragmentActivity>? = null // Main thread only

    @Volatile
    private var cachedCapabilities: KeystoreCapabilities? = null

    fun attachContext(context: Context) {
        val appContext = context.applicationContext ?: context
        appContext.getSharedPreferences(KEY_FAILURE_PREFS, Context.MODE_PRIVATE)
            ?.let(::attachFailurePreferences)
    }

    internal fun attachFailurePreferences(prefs: SharedPreferences) {
        if (failurePrefs === prefs) return
        synchronized(failurePrefsLock) {
            if (failurePrefs === prefs) return
            failurePrefs = prefs
            val storedVersion = try {
                prefs.getInt(KEY_FAILURE_PREFS_VERSION_KEY, -1)
            } catch (_: ClassCastException) {
                -1
            }
            var editor: SharedPreferences.Editor? = null
            val reset = storedVersion != KEY_FAILURE_PREFS_VERSION
            if (reset) {
                editor = prefs.edit().clear().putInt(KEY_FAILURE_PREFS_VERSION_KEY, KEY_FAILURE_PREFS_VERSION)
            } else {
                for ((alias, raw) in prefs.all) {
                    if (alias == KEY_FAILURE_PREFS_VERSION_KEY || alias in pendingDeletedFailures) continue
                    val status = raw as? String ?: continue
                    if (!isValidKeyAlias(alias) || !isPermanentFailureStatus(status)) continue
                    observedKeyFailures.putIfAbsent(alias, status)
                }
                for (deleted in pendingDeletedFailures) {
                    if (prefs.contains(deleted) && !observedKeyFailures.containsKey(deleted)) {
                        editor = (editor ?: prefs.edit()).remove(deleted)
                    }
                }
            }
            pendingDeletedFailures.clear()
            for ((alias, status) in observedKeyFailures) {
                if (reset || prefs.getString(alias, null) != status) {
                    editor = (editor ?: prefs.edit()).putString(alias, status)
                }
            }
            editor?.apply()
        }
    }

    internal fun recordKeyFailure(alias: String, status: String) {
        if (!isPermanentFailureStatus(status)) return
        synchronized(failurePrefsLock) {
            pendingDeletedFailures.remove(alias)
            observedKeyFailures[alias] = status
            failurePrefs?.edit()?.putString(alias, status)?.apply()
        }
    }

    private fun clearKeyFailure(alias: String) {
        synchronized(failurePrefsLock) {
            observedKeyFailures.remove(alias)
            val prefs = failurePrefs
            if (prefs == null) {
                pendingDeletedFailures.add(alias)
            } else if (prefs.contains(alias)) {
                prefs.edit().remove(alias).apply()
            }
        }
    }

    /**
     * Live-probe hardware tiers for AES-256-GCM wrapping and Ed25519, P-384, and RSA-3072/4096
     * signing. Temporary probe keys require no authentication and are deleted immediately.
     */
    fun probeCapabilities(): KeystoreCapabilities {
        cachedCapabilities?.let { return it }
        synchronized(this) {
            cachedCapabilities?.let { return it }
            return KeystoreCapabilities(
                aesGcmSecurityLevel = probeSecurityLevel(PROBE_AES_ALIAS) { strongBox ->
                    querySecretKeyInfo(generateAesKey(PROBE_AES_ALIAS, strongBox)).securityLevel
                },
                ed25519SecurityLevel = if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
                    "software"
                } else {
                    probeSecurityLevel(PROBE_ED25519_ALIAS) { strongBox ->
                        val kp = generateEd25519KeyPair(PROBE_ED25519_ALIAS, strongBox)
                        Signature.getInstance("Ed25519").apply {
                            initSign(kp.private)
                            update(byteArrayOf(0))
                            sign()
                        }
                        queryPrivateKeyInfo(kp.private).securityLevel
                    }
                },
                ecP384SecurityLevel = probeSecurityLevel(PROBE_EC_P384_ALIAS) { strongBox ->
                    queryPrivateKeyInfo(generateEcP384KeyPair(PROBE_EC_P384_ALIAS, strongBox).private).securityLevel
                },
                rsa3072SecurityLevel = probeRsaSecurityLevel(3072, PROBE_RSA3072_ALIAS),
                rsa4096SecurityLevel = probeRsaSecurityLevel(4096, PROBE_RSA4096_ALIAS),
            ).also { cachedCapabilities = it }
        }
    }

    internal fun probeRsaSecurityLevel(bitSize: Int, alias: String): String =
        probeSecurityLevel(alias) { strongBox ->
            queryPrivateKeyInfo(generateRsaKeyPair(alias, bitSize, strongBox).private).securityLevel
        }

    internal fun probeSecurityLevel(alias: String, tryProbe: (strongBox: Boolean) -> String): String = try {
        try {
            withStrongBoxFallback(keyStore, alias, tryProbe)
        } catch (e: Exception) {
            if (isUnsupportedKeystoreError(e)) "software" else throw e
        }
    } finally {
        deleteAliasQuietly(keyStore, alias)
    }

    private fun markImportCancelled(requestHandle: String) {
        synchronized(cancelledImportsLock) {
            cancelledImports.remove(requestHandle)
            cancelledImports.add(requestHandle)
            while (cancelledImports.size > MAX_CANCELLED_IMPORTS) {
                val it = cancelledImports.iterator()
                it.next()
                it.remove()
            }
        }
    }

    internal fun isImportCancelled(requestHandle: String): Boolean =
        synchronized(cancelledImportsLock) { requestHandle in cancelledImports }

    fun cancelActivePrompt(scopeTag: String? = null) {
        val target = synchronized(promptLock) {
            activeAttempt?.takeIf { scopeTag == null || it.scopeTag == scopeTag }
        } ?: return
        target.cancel()
    }

    fun cancelPromptForActivity(activity: Activity) {
        val target = synchronized(promptLock) {
            activeAttempt?.takeIf { it.activityRef.get() === activity }
        }
        target?.cancel()
        runOnMain {
            if (activeImportActivity?.get() === activity) {
                cancelImportReview?.invoke()
            }
        }
    }

    fun cancelImport(requestHandle: String, alias: String?) {
        markImportCancelled(requestHandle)
        importer.discardGrant(requestHandle, alias)
        cancelActivePrompt(requestHandle)
        runOnMain {
            if (activeImportScope == requestHandle) {
                cancelImportReview?.invoke()
            }
        }
    }

    private fun securityRank(level: String): Int = when (level) {
        "strong_box" -> 2
        "tee" -> 1
        "software" -> 0
        else -> error("Unknown Android Keystore security level")
    }

    private fun verifySecurityLevel(expected: String, actual: String) {
        check(securityRank(actual) >= securityRank(expected)) { "Keystore security level downgraded" }
    }

    private fun weakerSecurityLevel(a: String, b: String): String =
        if (securityRank(a) <= securityRank(b)) a else b

    private fun runOnMain(block: () -> Unit) {
        if (Looper.myLooper() == Looper.getMainLooper()) block()
        else mainHandler.post(block)
    }

    // AndroidX shares one callback per activity. A framework prompt and cancellation
    // signal per attempt keep a late cancellation from reaching the next request.
    private inner class PromptAttempt(
        private val activity: FragmentActivity,
        val scopeTag: String?,
        private val onError: (String) -> Unit,
    ) {
        val activityRef = WeakReference(activity)
        private val signal = CancellationSignal()
        private val completed = AtomicBoolean(false)
        val isDone get() = completed.get()

        init {
            // Register synchronously so an immediate cancel cannot race a queued main-thread post.
            synchronized(promptLock) {
                activeAttempt = this
            }
        }

        fun finish(cancel: Boolean = false, deliver: () -> Unit): Boolean {
            if (!completed.compareAndSet(false, true)) return false
            if (cancel) {
                try {
                    signal.cancel()
                } catch (e: RuntimeException) {
                    Log.w(TAG, "Biometric cancellation failed (${e.javaClass.simpleName})")
                }
            }
            synchronized(promptLock) {
                if (activeAttempt === this) {
                    activeAttempt = null
                    signingInProgress.set(false)
                }
            }
            runOnMain { deliver() }
            return true
        }

        fun cancel() {
            finish(cancel = true) { onError("Biometric cancelled") }
        }

        fun authenticate(
            title: String,
            subtitle: String?,
            crypto: BiometricPrompt.CryptoObject?,
            executor: Executor,
            confirmationRequired: Boolean = true,
            canPresent: () -> Boolean = { true },
            onAuthenticated: (BiometricPrompt.AuthenticationResult) -> Unit,
        ) {
            runOnMain {
                if (isDone) return@runOnMain
                if (activity.isFinishing || activity.isDestroyed || !canPresent()) {
                    cancel()
                    return@runOnMain
                }
                try {
                    val prompt = BiometricPrompt.Builder(activity)
                        .setTitle(title)
                        .apply { if (!subtitle.isNullOrBlank()) setSubtitle(subtitle) }
                        .setNegativeButton("Cancel", activity.mainExecutor) { _, _ -> cancel() }
                        .setConfirmationRequired(confirmationRequired)
                        .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                        .build()
                    val callback = object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            if (isDone) return
                            try {
                                onAuthenticated(result)
                            } catch (e: Exception) {
                                finish { onError("Biometric operation failed: ${e.message}") }
                            } catch (t: Throwable) {
                                finish { onError("Biometric operation failed (${t.javaClass.simpleName})") }
                                throw t
                            }
                        }

                        override fun onAuthenticationError(code: Int, errString: CharSequence) {
                            val reason = when (code) {
                                BiometricPrompt.BIOMETRIC_ERROR_CANCELED,
                                BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED -> "cancelled"
                                else -> "denied"
                            }
                            finish { onError("Biometric $reason ($code): $errString") }
                        }
                    }
                    if (crypto == null) prompt.authenticate(signal, executor, callback)
                    else prompt.authenticate(crypto, signal, executor, callback)
                } catch (e: Exception) {
                    finish { onError("Failed to start biometric prompt: ${e.message}") }
                } catch (t: Throwable) {
                    finish { onError("Failed to start biometric prompt (${t.javaClass.simpleName})") }
                    throw t
                }
            }
        }
    }

    private fun startPromptAttempt(
        activity: FragmentActivity,
        scopeTag: String?,
        onError: (String) -> Unit,
    ): PromptAttempt = try {
        PromptAttempt(activity, scopeTag, onError)
    } catch (t: Throwable) {
        signingInProgress.set(false)
        throw t
    }

    fun authenticateUser(
        activity: FragmentActivity,
        title: String,
        subtitle: String?,
        scopeTag: String? = null,
        canPresent: () -> Boolean = { true },
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
    ) {
        attachContext(activity)
        if (!signingInProgress.compareAndSet(false, true)) {
            onError("Another biometric prompt is already in progress")
            return
        }
        val attempt = startPromptAttempt(activity, scopeTag, onError)
        try {
            attempt.authenticate(
                title = title,
                subtitle = subtitle,
                crypto = null,
                executor = activity.mainExecutor,
                confirmationRequired = true,
                canPresent = canPresent,
            ) {
                attempt.finish { onSuccess() }
            }
        } catch (t: Throwable) {
            attempt.finish { onError("Failed to start biometric prompt (${t.javaClass.simpleName})") }
            throw t
        }
    }

    private fun validateKeyAlias(alias: String) {
        require(isValidKeyAlias(alias)) {
            "Invalid key alias format"
        }
    }

    private fun anyAliasExists(alias: String): Boolean =
        listOf(ecAlias(alias), edAlias(alias), rsaAlias(alias), wrapAlias(alias))
            .any { keyStore.containsAlias(it) }

    private fun expectedGenerationProtection(
        keyType: String,
        caps: KeystoreCapabilities,
    ): Pair<String, String> = when (keyType) {
        "ed25519" -> when {
            caps.ed25519SecurityLevel != "software" -> "hardware_signing_key" to caps.ed25519SecurityLevel
            caps.aesGcmSecurityLevel != "software" -> "hardware_sealed_software_key" to caps.aesGcmSecurityLevel
            else -> "software_only" to "software"
        }
        "ml_dsa44_ed25519" -> if (caps.ed25519SecurityLevel == "software") {
            if (caps.aesGcmSecurityLevel != "software") {
                "hardware_sealed_software_key" to caps.aesGcmSecurityLevel
            } else {
                "software_only" to "software"
            }
        } else {
            val lvl = weakerSecurityLevel(caps.ed25519SecurityLevel, caps.aesGcmSecurityLevel)
            if (lvl == "software") "software_only" to "software"
            else "hybrid_hardware_plus_sealed_pqc" to lvl
        }
        "ecdsa_p384" -> if (caps.ecP384SecurityLevel != "software") {
            "hardware_signing_key" to caps.ecP384SecurityLevel
        } else {
            "software_only" to "software"
        }
        "rsa3072" -> if (caps.rsa3072SecurityLevel != "software") {
            "hardware_signing_key" to caps.rsa3072SecurityLevel
        } else {
            "software_only" to "software"
        }
        "rsa4096" -> if (caps.rsa4096SecurityLevel != "software") {
            "hardware_signing_key" to caps.rsa4096SecurityLevel
        } else {
            "software_only" to "software"
        }
        "ml_dsa87_p384" -> {
            val lvl = weakerSecurityLevel(caps.ecP384SecurityLevel, caps.aesGcmSecurityLevel)
            if (lvl == "software") "software_only" to "software"
            else "hybrid_hardware_plus_sealed_pqc" to lvl
        }
        else -> throw IllegalArgumentException("Unsupported key type: $keyType")
    }

    private fun algorithmDisplayName(keyType: String): String = when (keyType) {
        "ed25519" -> "ssh-ed25519"
        "ml_dsa44_ed25519" -> "ssh-mldsa44-ed25519"
        "ecdsa_p384" -> "ecdsa-sha2-nistp384"
        "ml_dsa87_p384" -> "ssh-mldsa87-p384"
        "rsa3072" -> "rsa-3072"
        "rsa4096" -> "rsa-4096"
        else -> keyType
    }

    private fun formatTierLabel(tier: String, securityLevel: String): String {
        val hw = when (securityLevel) {
            "strong_box" -> "StrongBox"
            "tee" -> "TEE"
            else -> return "Software-only"
        }
        return when (tier) {
            "hardware_signing_key" -> hw
            "hybrid_hardware_plus_sealed_pqc" -> "$hw + sealed PQ"
            "hardware_sealed_software_key" -> "$hw-sealed software"
            else -> "Software-only"
        }
    }

    private fun formatGenerateSubtitle(tier: String, securityLevel: String, label: String): String {
        // Place the protection tier first so a long label cannot truncate it off the prompt.
        val tierLabel = formatTierLabel(tier, securityLevel)
        val wrapped = BidiFormatter.getInstance().unicodeWrap(label)
        return "$tierLabel • $wrapped"
    }

    private fun enforceSoftwarePolicy(allowSoftware: Boolean, securityLevel: String) {
        if (!allowSoftware && securityLevel == "software") {
            throw IllegalStateException("Hardware Keystore is unavailable for this algorithm")
        }
    }

    fun generateKey(
        activity: FragmentActivity,
        alias: String,
        keyType: String,
        label: String,
        allowSoftware: Boolean,
        invalidateOnEnrollment: Boolean,
        canPresent: () -> Boolean = { true },
        onSuccess: (KeyGenOutcome) -> Unit,
        onError: (String) -> Unit,
    ) {
        attachContext(activity)
        val caps: KeystoreCapabilities
        val expectedTier: String
        val expectedSecLevel: String
        try {
            validateKeyAlias(alias)
            require(alias.startsWith("k_")) { "Generated key alias must use k_ prefix" }
            require(!anyAliasExists(alias)) { "Key alias already exists" }
            caps = probeCapabilities()
            val expected = expectedGenerationProtection(keyType, caps)
            expectedTier = expected.first
            expectedSecLevel = expected.second
            enforceSoftwarePolicy(allowSoftware, expectedSecLevel)
        } catch (e: Exception) {
            onError(e.message ?: "Key generation rejected")
            return
        }
        val algName = algorithmDisplayName(keyType)
        val displayLabel = label.trim().ifEmpty { algName }
        val promptTitle = "Generate $algName key"
        when (keyType) {
            "ed25519" -> {
                // Prefer non-exportable hardware Ed25519 (Android 13+); fall back to sealed seed.
                if (caps.ed25519SecurityLevel != "software") {
                    generateHardwareKey(
                        activity = activity,
                        alias = alias,
                        promptTitle = promptTitle,
                        promptSubtitle = formatGenerateSubtitle(expectedTier, expectedSecLevel, displayLabel),
                        expectedSecLevel = expectedSecLevel,
                        allowSoftware = allowSoftware,
                        invalidateOnEnrollment = invalidateOnEnrollment,
                        canPresent = canPresent,
                        errorPrefix = "Ed25519 keygen failed",
                        onSuccess = onSuccess,
                        onError = onError,
                    ) {
                        val (raw32Pub, edInfo) = generateHardwareEd25519Key(
                            alias = edAlias(alias),
                            invalidateOnEnrollment = invalidateOnEnrollment,
                        )
                        Triple(raw32Pub, encodeSshEd25519PublicKey(raw32Pub), edInfo)
                    }
                    return
                }
                generateSealedSeedKey(
                    activity, alias, keyType, 32, promptTitle, displayLabel,
                    allowSoftware, invalidateOnEnrollment, canPresent, onSuccess, onError,
                )
            }

            "ml_dsa44_ed25519" -> {
                if (caps.ed25519SecurityLevel == "software") {
                    generateSealedSeedKey(
                        activity, alias, keyType, 64, promptTitle, displayLabel,
                        allowSoftware, invalidateOnEnrollment, canPresent, onSuccess, onError,
                    )
                    return
                }
                generateHybridKey(
                    activity = activity,
                    alias = alias,
                    keyType = keyType,
                    promptTitle = promptTitle,
                    displayLabel = displayLabel,
                    allowSoftware = allowSoftware,
                    invalidateOnEnrollment = invalidateOnEnrollment,
                    canPresent = canPresent,
                    errorPrefix = "Hybrid ML-DSA-44 + Ed25519 keygen failed",
                    generateClassical = {
                        generateHardwareEd25519Key(
                            alias = edAlias(alias),
                            invalidateOnEnrollment = invalidateOnEnrollment,
                        )
                    },
                    onSuccess = onSuccess,
                    onError = onError,
                )
            }

            "ecdsa_p384" -> {
                generateHardwareKey(
                    activity = activity,
                    alias = alias,
                    promptTitle = promptTitle,
                    promptSubtitle = formatGenerateSubtitle(expectedTier, expectedSecLevel, displayLabel),
                    expectedSecLevel = expectedSecLevel,
                    allowSoftware = allowSoftware,
                    invalidateOnEnrollment = invalidateOnEnrollment,
                    canPresent = canPresent,
                    errorPrefix = "P-384 keygen failed",
                    onSuccess = onSuccess,
                    onError = onError,
                ) {
                    val (pubUncompressed, ecInfo) = generateHardwareP384Key(
                        alias = ecAlias(alias),
                        invalidateOnEnrollment = invalidateOnEnrollment,
                    )
                    Triple(pubUncompressed, null, ecInfo)
                }
            }

            "rsa3072", "rsa4096" -> {
                val bitSize = if (keyType == "rsa3072") 3072 else 4096
                generateHardwareKey(
                    activity = activity,
                    alias = alias,
                    promptTitle = promptTitle,
                    promptSubtitle = formatGenerateSubtitle(expectedTier, expectedSecLevel, displayLabel),
                    expectedSecLevel = expectedSecLevel,
                    allowSoftware = allowSoftware,
                    invalidateOnEnrollment = invalidateOnEnrollment,
                    canPresent = canPresent,
                    errorPrefix = "RSA-$bitSize keygen failed",
                    onSuccess = onSuccess,
                    onError = onError,
                ) {
                    val (sshPubBlob, rsaInfo) = generateHardwareRsaKey(
                        alias = rsaAlias(alias),
                        bitSize = bitSize,
                        invalidateOnEnrollment = invalidateOnEnrollment,
                    )
                    Triple(sshPubBlob, null, rsaInfo)
                }
            }

            "ml_dsa87_p384" -> {
                generateHybridKey(
                    activity = activity,
                    alias = alias,
                    keyType = keyType,
                    promptTitle = promptTitle,
                    displayLabel = displayLabel,
                    allowSoftware = allowSoftware,
                    invalidateOnEnrollment = invalidateOnEnrollment,
                    canPresent = canPresent,
                    errorPrefix = "Hybrid keygen failed",
                    generateClassical = {
                        generateHardwareP384Key(
                            alias = ecAlias(alias),
                            invalidateOnEnrollment = invalidateOnEnrollment,
                        )
                    },
                    onSuccess = onSuccess,
                    onError = onError,
                )
            }

            else -> onError("Unsupported key type: $keyType")
        }
    }

    private fun generateHardwareKey(
        activity: FragmentActivity,
        alias: String,
        promptTitle: String,
        promptSubtitle: String,
        expectedSecLevel: String,
        allowSoftware: Boolean,
        invalidateOnEnrollment: Boolean,
        canPresent: () -> Boolean,
        errorPrefix: String,
        onSuccess: (KeyGenOutcome) -> Unit,
        onError: (String) -> Unit,
        generate: () -> Triple<ByteArray, ByteArray?, HardwareKeyInfo>,
    ) {
        authenticateUser(
            activity = activity,
            title = promptTitle,
            subtitle = promptSubtitle,
            canPresent = canPresent,
            onSuccess = {
                Thread {
                    try {
                        val (hardwarePub, sshPubBlob, info) = generate()
                        val secLevel = info.securityLevel
                        enforceSoftwarePolicy(allowSoftware, secLevel)
                        verifySecurityLevel(expectedSecLevel, secLevel)
                        verifyPerOperationPolicy(info.keyInfo)
                        val effectiveInvalidated = verifyEffectiveEnrollmentInvalidation(
                            invalidateOnEnrollment,
                            info,
                        )
                        onSuccess(
                            KeyGenOutcome(
                                hardwarePublicKeyB64 = Base64.encodeToString(hardwarePub, Base64.NO_WRAP),
                                sshPublicKeyBlobB64 = sshPubBlob?.let { Base64.encodeToString(it, Base64.NO_WRAP) },
                                sealedSeedB64 = null,
                                protectionTier = if (secLevel == "software") "software_only" else "hardware_signing_key",
                                securityLevel = secLevel,
                                authPolicyKind = "per_operation_crypto_object",
                                authWindowSeconds = null,
                                invalidateOnBiometricEnrollment = effectiveInvalidated,
                            ),
                        )
                    } catch (e: Exception) {
                        deleteKeyQuietly(alias)
                        onError("$errorPrefix: ${e.message}")
                    } catch (t: Throwable) {
                        deleteKeyQuietly(alias)
                        onError("$errorPrefix (${t.javaClass.simpleName})")
                        throw t
                    }
                }.start()
            },
            onError = onError,
        )
    }

    private fun generateHybridKey(
        activity: FragmentActivity,
        alias: String,
        keyType: String,
        promptTitle: String,
        displayLabel: String,
        allowSoftware: Boolean,
        invalidateOnEnrollment: Boolean,
        canPresent: () -> Boolean,
        errorPrefix: String,
        generateClassical: () -> Pair<ByteArray, HardwareKeyInfo>,
        onSuccess: (KeyGenOutcome) -> Unit,
        onError: (String) -> Unit,
    ) {
        if (!signingInProgress.compareAndSet(false, true)) {
            onError("Another biometric prompt is already in progress")
            return
        }
        val classicalPub: ByteArray
        val wrapKey: SecretKey
        val cipher: Cipher
        val effectiveSecLevel: String
        val effectiveTier: String
        val effectiveInvalidated: Boolean
        try {
            val (pub, classicalInfo) = generateClassical()
            classicalPub = pub
            verifyPerOperationPolicy(classicalInfo.keyInfo)
            effectiveInvalidated = verifyEffectiveEnrollmentInvalidation(
                invalidateOnEnrollment,
                classicalInfo,
            )

            wrapKey = withStrongBoxFallback(keyStore, wrapAlias(alias)) { strongBox ->
                generateAesKey(
                    alias = wrapAlias(alias),
                    strongBox = strongBox,
                    authTimeoutSeconds = HYBRID_WRAP_AUTH_WINDOW_SECS,
                    invalidateOnEnrollment = invalidateOnEnrollment,
                )
            }

            val wrapInfo = querySecretKeyInfo(wrapKey)
            val wrapSecLevel = wrapInfo.securityLevel
            verifyHybridWrapPolicy(wrapInfo.keyInfo, invalidateOnEnrollment)
            cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            effectiveSecLevel = weakerSecurityLevel(classicalInfo.securityLevel, wrapSecLevel)
            enforceSoftwarePolicy(allowSoftware, effectiveSecLevel)
            effectiveTier = if (effectiveSecLevel == "software") {
                "software_only"
            } else {
                "hybrid_hardware_plus_sealed_pqc"
            }
        } catch (e: Exception) {
            signingInProgress.set(false)
            deleteKeyQuietly(alias)
            onError("$errorPrefix: ${e.message}")
            return
        } catch (t: Throwable) {
            signingInProgress.set(false)
            deleteKeyQuietly(alias)
            throw t
        }

        val attempt = startPromptAttempt(activity, scopeTag = null) { err ->
            signingExecutor.execute {
                deleteKeyQuietly(alias)
                onError(err)
            }
        }
        try {
            attempt.authenticate(
                title = promptTitle,
                subtitle = formatGenerateSubtitle(effectiveTier, effectiveSecLevel, displayLabel),
                crypto = null,
                executor = signingExecutor,
                confirmationRequired = false,
                canPresent = canPresent,
            ) {
                val seed = ByteArray(32)
                try {
                    cipher.init(Cipher.ENCRYPT_MODE, wrapKey)
                    cipher.updateAAD(seedGcmAad(alias, keyType))
                    SecureRandom().nextBytes(seed)
                    val sealedSeed = encodeSealedSeed(cipher.iv, cipher.doFinal(seed))
                    System.loadLibrary("passhkey_mobile_lib")
                    val sshPubBlob = nativeDerivePublicKeyFromSeed(keyType, seed, classicalPub)
                        ?: throw IllegalStateException("Failed to derive hybrid $keyType public key")
                    val outcome = KeyGenOutcome(
                        hardwarePublicKeyB64 = Base64.encodeToString(classicalPub, Base64.NO_WRAP),
                        sshPublicKeyBlobB64 = Base64.encodeToString(sshPubBlob, Base64.NO_WRAP),
                        sealedSeedB64 = Base64.encodeToString(sealedSeed, Base64.NO_WRAP),
                        protectionTier = effectiveTier,
                        securityLevel = effectiveSecLevel,
                        authPolicyKind = "auth_window",
                        authWindowSeconds = HYBRID_WRAP_AUTH_WINDOW_SECS,
                        invalidateOnBiometricEnrollment = effectiveInvalidated,
                    )
                    if (!attempt.finish { onSuccess(outcome) }) {
                        deleteKeyQuietly(alias)
                    }
                } catch (e: Exception) {
                    deleteKeyQuietly(alias)
                    val msg = if (e is UserNotAuthenticatedException) {
                        "Biometric authorization expired; retry generation"
                    } else {
                        "Hybrid key sealing failed: ${e.message}"
                    }
                    attempt.finish { onError(msg) }
                } catch (t: Throwable) {
                    deleteKeyQuietly(alias)
                    attempt.finish { onError("Hybrid key sealing failed (${t.javaClass.simpleName})") }
                    throw t
                } finally {
                    seed.fill(0)
                }
            }
        } catch (t: Throwable) {
            deleteKeyQuietly(alias)
            attempt.finish { onError("$errorPrefix (${t.javaClass.simpleName})") }
            throw t
        }
    }

    private fun generateSealedSeedKey(
        activity: FragmentActivity,
        alias: String,
        keyType: String,
        seedLen: Int,
        promptTitle: String,
        displayLabel: String,
        allowSoftware: Boolean,
        invalidateOnEnrollment: Boolean,
        canPresent: () -> Boolean,
        onSuccess: (KeyGenOutcome) -> Unit,
        onError: (String) -> Unit,
    ) {
        if (!signingInProgress.compareAndSet(false, true)) {
            onError("Another biometric prompt is already in progress")
            return
        }
        val cipher: Cipher
        val secLevel: String
        val effectiveTier: String
        val effectiveInvalidated: Boolean
        try {
            val key = withStrongBoxFallback(keyStore, wrapAlias(alias)) { strongBox ->
                generateAesKey(
                    alias = wrapAlias(alias),
                    strongBox = strongBox,
                    authTimeoutSeconds = 0,
                    invalidateOnEnrollment = invalidateOnEnrollment,
                )
            }

            val keyInfo = querySecretKeyInfo(key)
            secLevel = keyInfo.securityLevel
            enforceSoftwarePolicy(allowSoftware, secLevel)
            effectiveTier = if (secLevel == "software") "software_only" else "hardware_sealed_software_key"
            verifyPerOperationPolicy(keyInfo.keyInfo)
            effectiveInvalidated = verifyEffectiveEnrollmentInvalidation(invalidateOnEnrollment, keyInfo)
            cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key) }
        } catch (e: Exception) {
            signingInProgress.set(false)
            deleteKeyQuietly(alias)
            onError("Key wrapping failed: ${e.message}")
            return
        } catch (t: Throwable) {
            signingInProgress.set(false)
            deleteKeyQuietly(alias)
            throw t
        }

        val attempt = startPromptAttempt(activity, scopeTag = null) { err ->
            signingExecutor.execute {
                deleteKeyQuietly(alias)
                onError(err)
            }
        }
        try {
            attempt.authenticate(
                title = promptTitle,
                subtitle = formatGenerateSubtitle(effectiveTier, secLevel, displayLabel),
                crypto = BiometricPrompt.CryptoObject(cipher),
                executor = signingExecutor,
                canPresent = canPresent,
            ) { result ->
                val seed = ByteArray(seedLen)
                try {
                    val authedCipher = result.cryptoObject?.cipher
                        ?: throw IllegalStateException("Missing authenticated Cipher")
                    SecureRandom().nextBytes(seed)
                    System.loadLibrary("passhkey_mobile_lib")
                    val blob = nativeDerivePublicKeyFromSeed(keyType, seed, null)
                        ?: throw IllegalStateException("Could not derive SSH public key")
                    val iv = authedCipher.iv
                    require(iv.size == GCM_IV_LEN)
                    authedCipher.updateAAD(seedGcmAad(alias, keyType))
                    val sealed = encodeSealedSeed(iv, authedCipher.doFinal(seed))
                    val outcome = KeyGenOutcome(
                        hardwarePublicKeyB64 = null,
                        sshPublicKeyBlobB64 = Base64.encodeToString(blob, Base64.NO_WRAP),
                        sealedSeedB64 = Base64.encodeToString(sealed, Base64.NO_WRAP),
                        protectionTier = effectiveTier,
                        securityLevel = secLevel,
                        authPolicyKind = "per_operation_crypto_object",
                        authWindowSeconds = null,
                        invalidateOnBiometricEnrollment = effectiveInvalidated,
                    )
                    if (!attempt.finish { onSuccess(outcome) }) {
                        deleteKeyQuietly(alias)
                    }
                } catch (e: Exception) {
                    deleteKeyQuietly(alias)
                    attempt.finish { onError("Key sealing failed: ${e.message}") }
                } catch (t: Throwable) {
                    deleteKeyQuietly(alias)
                    attempt.finish { onError("Key sealing failed (${t.javaClass.simpleName})") }
                    throw t
                } finally {
                    seed.fill(0)
                }
            }
        } catch (t: Throwable) {
            deleteKeyQuietly(alias)
            attempt.finish { onError("Key wrapping failed (${t.javaClass.simpleName})") }
            throw t
        }
    }

    private val importer = WrappedKeyImporter(keyStore, ::probeCapabilities)

    fun prepareImport(
        activity: FragmentActivity,
        requestHandle: String,
        alias: String,
        pairing: String,
        expectedBlob: ByteArray,
        signingPublicBlob: ByteArray,
        keyType: String,
        algorithmName: String,
        desktop: String,
        expiresAt: Long,
        challenge: ByteArray?,
        invalidateOnEnrollment: Boolean,
        canPresent: () -> Boolean = { true },
        approved: (List<String>) -> Unit,
        error: (String) -> Unit,
    ) {
        attachContext(activity)
        if (isImportCancelled(requestHandle)) {
            error("Import cancelled")
            return
        }
        if (remainingMillis(expiresAt) <= 0L) {
            error("Import expired")
            return
        }
        val fingerprint = Base64.encodeToString(
            MessageDigest.getInstance("SHA-256").digest(expectedBlob),
            Base64.NO_WRAP or Base64.NO_PADDING,
        )
        val mode = if (WrappedHybrid.supported(keyType)) {
            "Hardware classical signing; only ML-DSA uses app memory"
        } else {
            "Hardware signing"
        }
        val unverifiedHardware = challenge == null
        // Probe capabilities off the main thread and fail before showing ImportReviewDialog when
        // the target algorithm (or AES-GCM for hybrids) is only available in software.
        Thread {
            try {
                WrappedKeyImporter.targetSecurityLevel(keyType, probeCapabilities())
            } catch (e: Exception) {
                error(e.message ?: "Hardware import unavailable")
                return@Thread
            }
            mainHandler.post {
                if (isImportCancelled(requestHandle)) {
                    error("Import cancelled")
                    return@post
                }
                if (remainingMillis(expiresAt) <= 0L) {
                    error("Import expired")
                    return@post
                }
                if (activity.isFinishing || activity.isDestroyed || !canPresent()) {
                    error("Open Passhkey to import keys")
                    return@post
                }
                if (activeImportScope != null) {
                    error("Another import review is already in progress")
                    return@post
                }
                activeImportScope = requestHandle
                activeImportActivity = WeakReference(activity)
                importReviewVisible = true
                val clearImportScope = {
                    runOnMain {
                        if (activeImportScope == requestHandle) {
                            activeImportScope = null
                            cancelImportReview = null
                            activeImportActivity = null
                            importReviewVisible = false
                        }
                    }
                }
                val cancelFn = ImportReviewDialog.show(
                    activity = activity,
                    algorithmName = algorithmName,
                    mode = mode,
                    desktop = desktop,
                    fingerprintSha256 = fingerprint,
                    unverifiedHardware = unverifiedHardware,
                    invalidateOnEnrollment = invalidateOnEnrollment,
                    expiresAt = expiresAt,
                    onApprove = {
                        if (activeImportScope == requestHandle) {
                            cancelImportReview = null
                            importReviewVisible = false
                        }
                        if (isImportCancelled(requestHandle)) {
                            clearImportScope()
                            error("Import cancelled")
                            return@show
                        }
                        val remMs = remainingMillis(expiresAt)
                        if (remMs <= 0L) {
                            clearImportScope()
                            error("Import expired")
                            return@show
                        }
                        if (activity.isFinishing || activity.isDestroyed || !canPresent()) {
                            clearImportScope()
                            error("Import cancelled")
                            return@show
                        }
                        val expired = AtomicBoolean(false)
                        val expiryRunnable = Runnable {
                            if (expired.compareAndSet(false, true)) {
                                cancelActivePrompt(requestHandle)
                            }
                        }
                        mainHandler.postDelayed(expiryRunnable, remMs.coerceAtMost(MAX_PROMPT_TIMEOUT_MS))
                        authenticateUser(
                            activity = activity,
                            title = "Import $algorithmName key?",
                            subtitle = "From: ${BidiFormatter.getInstance().unicodeWrap(desktop)}",
                            scopeTag = requestHandle,
                            canPresent = canPresent,
                            onSuccess = {
                                mainHandler.removeCallbacks(expiryRunnable)
                                if (isImportCancelled(requestHandle)) {
                                    clearImportScope()
                                    error("Import cancelled")
                                    return@authenticateUser
                                }
                                if (expired.get() || remainingMillis(expiresAt) <= 0L) {
                                    clearImportScope()
                                    error("Import expired")
                                    return@authenticateUser
                                }
                                Thread {
                                    try {
                                        val chain = importer.prepare(
                                            requestHandle = requestHandle,
                                            alias = alias,
                                            pairing = pairing,
                                            type = keyType,
                                            expected = expectedBlob,
                                            signingPublic = signingPublicBlob,
                                            challenge = challenge,
                                            invalidateOnEnrollment = invalidateOnEnrollment,
                                            expiresAt = expiresAt,
                                            isCancelled = { isImportCancelled(requestHandle) },
                                        )
                                        if (isImportCancelled(requestHandle)) {
                                            importer.discardGrant(requestHandle, alias)
                                            clearImportScope()
                                            error("Import cancelled")
                                            return@Thread
                                        }
                                        clearImportScope()
                                        approved(chain)
                                    } catch (e: Exception) {
                                        clearImportScope()
                                        error("Hardware wrapping unavailable: ${e.message}")
                                    } catch (t: Throwable) {
                                        clearImportScope()
                                        error("Hardware wrapping unavailable (${t.javaClass.simpleName})")
                                        throw t
                                    }
                                }.start()
                            },
                            onError = { err ->
                                mainHandler.removeCallbacks(expiryRunnable)
                                clearImportScope()
                                when {
                                    expired.get() -> error("Import expired")
                                    isImportCancelled(requestHandle) -> error("Import cancelled")
                                    else -> error(err)
                                }
                            },
                        )
                    },
                    onCancel = { reason ->
                        clearImportScope()
                        error(reason)
                    },
                )
                if (activeImportScope == requestHandle && importReviewVisible) {
                    cancelImportReview = cancelFn
                }
            }
        }.start()
    }

    fun finishImport(
        alias: String,
        pairing: String,
        wrapper: ByteArray,
        aesWrapper: ByteArray,
        sealed: ByteArray,
    ): KeyGenOutcome = importer.install(alias, pairing, wrapper, aesWrapper, sealed)

    fun signApproved(
        activity: FragmentActivity,
        alias: String,
        keyType: String,
        securityLevel: String,
        invalidateOnEnrollment: Boolean,
        payloadB64: String,
        rawSshDataB64: String?,
        signFlags: Int,
        sealedSeedB64: String?,
        promptTitle: String,
        promptSubtitle: String,
        scopeTag: String? = null,
        onSuccess: (SignOutcome) -> Unit,
        onError: (String) -> Unit,
    ): (() -> Unit)? {
        attachContext(activity)
        // Strictly serialize biometric signing: at most one request may be authorized at a time,
        // and every signing request must complete its own fresh BiometricPrompt confirmation.
        if (!signingInProgress.compareAndSet(false, true)) {
            onError("Another signing request is already awaiting biometrics")
            return null
        }
        val attempt = startPromptAttempt(activity, scopeTag, onError)
        fun finishSuccess(outcome: SignOutcome) {
            attempt.finish {
                clearKeyFailure(alias)
                if (activity.isFinishing || activity.isDestroyed) onError("Biometric cancelled")
                else onSuccess(outcome)
            }
        }
        fun finishError(msg: String) {
            attempt.finish { onError(msg) }
        }
        fun finishKeyError(prefix: String, e: Exception) =
            finishError(classifyAndRecordSignError(alias, prefix, e))

        fun authenticate(
            crypto: BiometricPrompt.CryptoObject?,
            confirmationRequired: Boolean = true,
            onAuthenticated: (BiometricPrompt.AuthenticationResult) -> Unit,
        ) {
            attempt.authenticate(
                title = promptTitle,
                subtitle = promptSubtitle,
                crypto = crypto,
                executor = signingExecutor,
                confirmationRequired = confirmationRequired,
                onAuthenticated = onAuthenticated,
            )
        }

        val task = Runnable {
            if (attempt.isDone) return@Runnable
            try {
                validateKeyAlias(alias)
                require(supportedKeyLayout(alias, keyType, sealedSeedB64 != null)) { "Unsupported key storage layout" }
                require(securityLevel != "software" || alias.startsWith("k_")) {
                    "Imported keys require secure hardware"
                }
                if (alias.startsWith("split_")) {
                    val classicalAlias = when (keyType) {
                        "ml_dsa44_ed25519" -> edAlias(alias)
                        "ml_dsa87_p384" -> ecAlias(alias)
                        else -> error("Invalid split key type")
                    }
                    require(keyStore.containsAlias(classicalAlias))
                }
                if (keyType != "rsa3072" && keyType != "rsa4096" && signFlags != 0) {
                    finishError("Unexpected sign flags 0x${signFlags.toString(16)} for $keyType")
                    return@Runnable
                }
                when (keyType) {
                    "ed25519" -> {
                        if (sealedSeedB64 == null && keyStore.containsAlias(edAlias(alias))) {
                            signHardwareKey(
                                ::authenticate,
                                securityLevel,
                                edAlias(alias),
                                "Ed25519",
                                payloadB64,
                                "Hardware Ed25519 sign failed",
                                ::finishSuccess,
                                ::finishKeyError,
                            )
                        } else {
                            signSealedSeed(
                                ::authenticate, securityLevel, alias, keyType,
                                payloadB64, rawSshDataB64, sealedSeedB64,
                                ::finishSuccess, ::finishKeyError,
                            )
                        }
                    }

                    "ml_dsa44_ed25519" -> {
                        if (keyStore.containsAlias(edAlias(alias))) {
                            signHybridKey(
                                ::authenticate, securityLevel, alias, edAlias(alias), "Ed25519", keyType,
                                invalidateOnEnrollment, payloadB64, rawSshDataB64, sealedSeedB64,
                                ::finishSuccess, ::finishKeyError,
                            )
                        } else {
                            signSealedSeed(
                                ::authenticate, securityLevel, alias, keyType,
                                payloadB64, rawSshDataB64, sealedSeedB64,
                                ::finishSuccess, ::finishKeyError,
                            )
                        }
                    }

                    "ecdsa_p384" -> {
                        signHardwareKey(
                            ::authenticate,
                            securityLevel,
                            ecAlias(alias),
                            "SHA384withECDSA",
                            payloadB64,
                            "Hardware sign failed",
                            ::finishSuccess,
                            ::finishKeyError,
                        )
                    }

                    "rsa3072", "rsa4096" -> {
                        val jcaAlg = when (signFlags) {
                            0x04 -> "SHA512withRSA"
                            0x02 -> "SHA256withRSA"
                            0 -> {
                                finishError("Legacy SHA-1 ssh-rsa signatures are disabled; client must request rsa-sha2-256 or rsa-sha2-512")
                                return@Runnable
                            }
                            else -> {
                                finishError("Invalid or ambiguous RSA sign flags: 0x${signFlags.toString(16)}")
                                return@Runnable
                            }
                        }
                        signHardwareKey(
                            ::authenticate,
                            securityLevel,
                            rsaAlias(alias),
                            jcaAlg,
                            payloadB64,
                            "Hardware RSA sign failed",
                            ::finishSuccess,
                            ::finishKeyError,
                        )
                    }

                    "ml_dsa87_p384" -> {
                        signHybridKey(
                            ::authenticate, securityLevel, alias, ecAlias(alias), "SHA384withECDSA", keyType,
                            invalidateOnEnrollment, payloadB64, rawSshDataB64, sealedSeedB64,
                            ::finishSuccess, ::finishKeyError,
                        )
                    }

                    else -> finishError("Unsupported key type: $keyType")
                }
            } catch (e: Exception) {
                finishKeyError("Failed to prepare biometric prompt", e)
            } catch (t: Throwable) {
                finishError("Failed to prepare biometric prompt (${t.javaClass.simpleName})")
                throw t
            }
        }
        try {
            signingExecutor.execute(task)
        } catch (t: Throwable) {
            finishError("Failed to schedule biometric prompt (${t.javaClass.simpleName})")
            throw t
        }
        return attempt::cancel
    }

    private fun signHardwareKey(
        authenticate: (BiometricPrompt.CryptoObject?, Boolean, (BiometricPrompt.AuthenticationResult) -> Unit) -> Unit,
        securityLevel: String,
        keyAlias: String,
        jcaAlg: String,
        payloadB64: String,
        errorPrefix: String,
        finishSuccess: (SignOutcome) -> Unit,
        finishError: (String, Exception) -> Unit,
    ) {
        val payload = Base64.decode(payloadB64, Base64.NO_WRAP)
        val privateKey = keyStore.getKey(keyAlias, null) as PrivateKey
        val keyInfo = readPrivateKeyInfo(privateKey)
        verifySecurityLevel(securityLevel, mapSecurityLevel(keyInfo))
        verifyPerOperationPolicy(keyInfo)
        val sig = Signature.getInstance(jcaAlg)
        sig.initSign(privateKey)

        authenticate(BiometricPrompt.CryptoObject(sig), true) { result ->
            try {
                val authedSig = result.cryptoObject?.signature
                    ?: throw IllegalStateException("Missing authenticated Signature")
                authedSig.update(payload)
                val signatureBytes = authedSig.sign()
                finishSuccess(SignOutcome(Base64.encodeToString(signatureBytes, Base64.NO_WRAP), null))
            } catch (e: Exception) {
                finishError(errorPrefix, e)
            }
        }
    }

    private fun signHybridKey(
        authenticate: (BiometricPrompt.CryptoObject?, Boolean, (BiometricPrompt.AuthenticationResult) -> Unit) -> Unit,
        securityLevel: String,
        alias: String,
        keyAlias: String,
        jcaAlg: String,
        keyType: String,
        invalidateOnEnrollment: Boolean,
        payloadB64: String,
        rawSshDataB64: String?,
        sealedSeedB64: String?,
        finishSuccess: (SignOutcome) -> Unit,
        finishError: (String, Exception) -> Unit,
    ) {
        val payload = Base64.decode(payloadB64, Base64.NO_WRAP)
        val rawSshData = Base64.decode(rawSshDataB64 ?: payloadB64, Base64.NO_WRAP)
        val sealedBlob = Base64.decode(
            requireNotNull(sealedSeedB64) { "sealedSeedB64 required" },
            Base64.NO_WRAP,
        )
        val privateKey = keyStore.getKey(keyAlias, null) as PrivateKey
        val classicalInfo = readPrivateKeyInfo(privateKey)
        val secretKey = keyStore.getKey(wrapAlias(alias), null) as SecretKey
        val wrapInfo = readSecretKeyInfo(secretKey)
        verifySecurityLevel(securityLevel, mapSecurityLevel(classicalInfo))
        verifySecurityLevel(securityLevel, mapSecurityLevel(wrapInfo))
        verifyPerOperationPolicy(classicalInfo)
        verifyHybridWrapPolicy(wrapInfo, invalidateOnEnrollment)
        val (iv, ct, aad) = decodeSealedSeed(sealedBlob, alias, keyType)
        val params = GCMParameterSpec(GCM_TAG_BITS, iv)

        fun prompt(retried: Boolean) {
            val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            val perOpSig = Signature.getInstance(jcaAlg).apply { initSign(privateKey) }
            authenticate(BiometricPrompt.CryptoObject(perOpSig), false) { result ->
                var plaintextSeed: ByteArray? = null
                try {
                    val sig = result.cryptoObject?.signature
                        ?: throw IllegalStateException("Missing authenticated $jcaAlg Signature")
                    // Start and pass AAD within the short auth window (clockless StrongBox checks
                    // AUTH_TIMEOUT on the first updateAAD/update/finish, not init), while keeping
                    // doFinal after sig.sign() so the ML-DSA seed is never exposed early.
                    cipher.init(Cipher.DECRYPT_MODE, secretKey, params)
                    cipher.updateAAD(aad)
                    sig.update(payload)
                    val classicalSig = sig.sign()
                    plaintextSeed = cipher.doFinal(ct)

                    System.loadLibrary("passhkey_mobile_lib")
                    val sshSigBlob = nativeSignWithSeed(keyType, rawSshData, plaintextSeed, classicalSig)
                        ?: throw IllegalStateException("Native hybrid signing failed")

                    finishSuccess(
                        SignOutcome(
                            hardwareSignatureDerB64 = null,
                            sshSignatureBlobB64 = Base64.encodeToString(sshSigBlob, Base64.NO_WRAP),
                        ),
                    )
                } catch (e: Exception) {
                    if (plaintextSeed == null && shouldRetryHybridAuth(e, retried)) {
                        prompt(retried = true)
                    } else {
                        finishError("Hybrid hardware sign failed", e)
                    }
                } finally {
                    plaintextSeed?.fill(0)
                }
            }
        }
        prompt(retried = false)
    }

    private fun signSealedSeed(
        authenticate: (BiometricPrompt.CryptoObject?, Boolean, (BiometricPrompt.AuthenticationResult) -> Unit) -> Unit,
        securityLevel: String,
        alias: String,
        keyType: String,
        payloadB64: String,
        rawSshDataB64: String?,
        sealedSeedB64: String?,
        finishSuccess: (SignOutcome) -> Unit,
        finishError: (String, Exception) -> Unit,
    ) {
        val rawSshData = Base64.decode(rawSshDataB64 ?: payloadB64, Base64.NO_WRAP)
        val sealedBlob = Base64.decode(
            requireNotNull(sealedSeedB64) { "sealedSeedB64 required" },
            Base64.NO_WRAP,
        )
        val (iv, ct, aad) = decodeSealedSeed(sealedBlob, alias, keyType)
        val secretKey = keyStore.getKey(wrapAlias(alias), null) as SecretKey
        val wrapInfo = readSecretKeyInfo(secretKey)
        verifySecurityLevel(securityLevel, mapSecurityLevel(wrapInfo))
        verifyPerOperationPolicy(wrapInfo)
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))

        authenticate(BiometricPrompt.CryptoObject(cipher), true) { result ->
            var plaintextSeed: ByteArray? = null
            try {
                val authedCipher = result.cryptoObject?.cipher
                    ?: throw IllegalStateException("Missing authenticated Cipher")
                authedCipher.updateAAD(aad)
                plaintextSeed = authedCipher.doFinal(ct)
                System.loadLibrary("passhkey_mobile_lib")
                val sshSigBlob = nativeSignWithSeed(keyType, rawSshData, plaintextSeed, null)
                    ?: throw IllegalStateException("Native seed signing failed")
                finishSuccess(SignOutcome(null, Base64.encodeToString(sshSigBlob, Base64.NO_WRAP)))
            } catch (e: Exception) {
                finishError("Key unwrap/sign failed", e)
            } finally {
                plaintextSeed?.fill(0)
            }
        }
    }

    fun deleteKey(alias: String) {
        validateKeyAlias(alias)
        clearKeyFailure(alias)
        var firstError: Exception? = null
        for (entry in listOf(ecAlias(alias), edAlias(alias), rsaAlias(alias), wrapAlias(alias))) {
            try {
                if (keyStore.containsAlias(entry)) keyStore.deleteEntry(entry)
            } catch (e: Exception) {
                if (firstError == null) firstError = e
            }
        }
        firstError?.let { throw it }
    }

    private fun deleteKeyQuietly(alias: String) {
        try {
            deleteKey(alias)
        } catch (e: Exception) {
            Log.w(TAG, "Failed to delete key alias during cleanup (${e.javaClass.simpleName})")
        }
    }

    internal fun classifyAndRecordSignError(alias: String, prefix: String, e: Exception): String = when {
        isPermanentlyInvalidatedError(e) -> {
            recordKeyFailure(alias, KEY_STATUS_INVALIDATED)
            "Key permanently invalidated by Android Keystore"
        }
        isIncompatibleDigestError(e) -> {
            recordKeyFailure(alias, KEY_STATUS_INCOMPATIBLE)
            "Key has an incompatible Keystore digest; delete and regenerate this key"
        }
        isAuthorizationExpired(e) -> "Biometric authorization expired; retry signing"
        else -> "$prefix: ${e.message}"
    }

    private fun KeyGenParameterSpec.Builder.applyAuthPolicy(
        authTimeoutSeconds: Int?,
        invalidateOnEnrollment: Boolean,
    ): KeyGenParameterSpec.Builder = apply {
        if (authTimeoutSeconds != null) {
            setUserAuthenticationRequired(true)
            setUserAuthenticationParameters(authTimeoutSeconds, KeyProperties.AUTH_BIOMETRIC_STRONG)
            setInvalidatedByBiometricEnrollment(invalidateOnEnrollment)
            setUnlockedDeviceRequired(true)
        } else {
            setUserAuthenticationRequired(false)
        }
    }

    private fun generateAesKey(
        alias: String,
        strongBox: Boolean,
        authTimeoutSeconds: Int? = null,
        invalidateOnEnrollment: Boolean = false,
    ): SecretKey {
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .applyAuthPolicy(authTimeoutSeconds, invalidateOnEnrollment)
            .setIsStrongBoxBacked(strongBox)
            .build()
        gen.init(spec)
        return gen.generateKey()
    }

    private fun generateEd25519KeyPair(
        alias: String,
        strongBox: Boolean,
        authTimeoutSeconds: Int? = null,
        invalidateOnEnrollment: Boolean = false,
    ): KeyPair {
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("ed25519"))
            .setDigests(KeyProperties.DIGEST_NONE)
            .applyAuthPolicy(authTimeoutSeconds, invalidateOnEnrollment)
            .setIsStrongBoxBacked(strongBox)
            .build()
        kpg.initialize(spec)
        return kpg.generateKeyPair()
    }

    private fun generateEcP384KeyPair(
        alias: String,
        strongBox: Boolean,
        authTimeoutSeconds: Int? = null,
        invalidateOnEnrollment: Boolean = false,
    ): KeyPair {
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp384r1"))
            .setDigests(KeyProperties.DIGEST_SHA384)
            .applyAuthPolicy(authTimeoutSeconds, invalidateOnEnrollment)
            .setIsStrongBoxBacked(strongBox)
            .build()
        kpg.initialize(spec)
        return kpg.generateKeyPair()
    }

    private fun generateRsaKeyPair(
        alias: String,
        bitSize: Int,
        strongBox: Boolean,
        authTimeoutSeconds: Int? = null,
        invalidateOnEnrollment: Boolean = false,
    ): KeyPair {
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setKeySize(bitSize)
            .setDigests(KeyProperties.DIGEST_SHA512, KeyProperties.DIGEST_SHA256)
            .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
            .applyAuthPolicy(authTimeoutSeconds, invalidateOnEnrollment)
            .setIsStrongBoxBacked(strongBox)
            .build()
        kpg.initialize(spec)
        return kpg.generateKeyPair()
    }

    private data class HardwareKeyInfo(
        val keyInfo: KeyInfo,
        val securityLevel: String,
        val invalidatedByBiometricEnrollment: Boolean,
    )

    fun probeKeyStatuses(entries: List<KeyProbeEntry>): Map<String, String> =
        entries.associate {
            it.alias to probeKeyStatus(it.alias, it.keyType, it.protectionTier, it.hasSealedSeed)
        }

    // Only generated keys may use generated-seed signing paths.
    private fun supportedKeyLayout(alias: String, keyType: String, hasSealedSeed: Boolean): Boolean = when {
        alias.startsWith("k_") -> true
        alias.startsWith("wrapped_") -> !WrappedHybrid.supported(keyType) && !hasSealedSeed
        alias.startsWith("split_") -> WrappedHybrid.supported(keyType) && hasSealedSeed
        else -> false
    }

    // JCA has no portable abort. A refresh must never open a KeyMint operation that
    // could evict a live CryptoObject. Some HAL errors surface only during real use.
    private fun probeKeyStatus(
        alias: String,
        keyType: String,
        protectionTier: String,
        hasSealedSeed: Boolean,
    ): String {
        validateKeyAlias(alias)
        if (protectionTier !in VALID_PROTECTION_TIERS || !supportedKeyLayout(alias, keyType, hasSealedSeed)) {
            return KEY_STATUS_INCOMPATIBLE
        }
        observedKeyFailures[alias]?.let { return it }
        return try {
            val signing: Pair<String, Set<String>>? = when (keyType) {
                "ed25519" -> when (protectionTier) {
                    "hardware_signing_key" -> {
                        if (hasSealedSeed) return KEY_STATUS_INCOMPATIBLE
                        edAlias(alias) to setOf(KeyProperties.DIGEST_NONE)
                    }
                    "hardware_sealed_software_key" -> {
                        if (!hasSealedSeed) return KEY_STATUS_MISSING
                        null
                    }
                    "software_only" -> if (hasSealedSeed) null else edAlias(alias) to setOf(KeyProperties.DIGEST_NONE)
                    else -> return KEY_STATUS_INCOMPATIBLE
                }
                "ml_dsa44_ed25519" -> {
                    if (protectionTier == "hardware_signing_key") return KEY_STATUS_INCOMPATIBLE
                    val ed = edAlias(alias)
                    val expectsClassical = alias.startsWith("split_") ||
                        protectionTier == "hybrid_hardware_plus_sealed_pqc" ||
                        keyStore.containsAlias(ed)
                    if (expectsClassical) ed to setOf(KeyProperties.DIGEST_NONE) else null
                }
                "ecdsa_p384" -> {
                    if (protectionTier != "hardware_signing_key" && protectionTier != "software_only") {
                        return KEY_STATUS_INCOMPATIBLE
                    }
                    ecAlias(alias) to setOf(KeyProperties.DIGEST_SHA384)
                }
                "ml_dsa87_p384" -> {
                    if (protectionTier != "hybrid_hardware_plus_sealed_pqc" && protectionTier != "software_only") {
                        return KEY_STATUS_INCOMPATIBLE
                    }
                    ecAlias(alias) to setOf(KeyProperties.DIGEST_SHA384)
                }
                "rsa3072", "rsa4096" -> {
                    if (protectionTier != "hardware_signing_key" && protectionTier != "software_only") {
                        return KEY_STATUS_INCOMPATIBLE
                    }
                    rsaAlias(alias) to setOf(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA512)
                }
                else -> return KEY_STATUS_INCOMPATIBLE
            }
            if (signing != null) {
                val (name, requiredDigests) = signing
                val key = keyStore.getKey(name, null) as? PrivateKey ?: return KEY_STATUS_MISSING
                val digests = readPrivateKeyInfo(key).digests.toSet()
                if (!digests.containsAll(requiredDigests)) return KEY_STATUS_INCOMPATIBLE
            }
            if (!hasSealedSeed && WrappedHybrid.supported(keyType)) return KEY_STATUS_MISSING
            if (hasSealedSeed && keyStore.getKey(wrapAlias(alias), null) !is SecretKey) return KEY_STATUS_MISSING
            KEY_STATUS_VALID
        } catch (e: Exception) {
            when {
                isPermanentlyInvalidatedError(e) -> {
                    recordKeyFailure(alias, KEY_STATUS_INVALIDATED)
                    KEY_STATUS_INVALIDATED
                }
                isIncompatibleDigestError(e) || isMalformedUnrecoverableKeyError(e) -> {
                    recordKeyFailure(alias, KEY_STATUS_INCOMPATIBLE)
                    KEY_STATUS_INCOMPATIBLE
                }
                e is UnrecoverableKeyException && isTransientOrLockedKeystoreError(e) -> KEY_STATUS_VALID
                e is UnrecoverableKeyException -> KEY_STATUS_MISSING
                else -> KEY_STATUS_VALID
            }
        }
    }

    private fun isMalformedUnrecoverableKeyError(e: Throwable): Boolean {
        if (e !is UnrecoverableKeyException || e.cause != null) return false
        val msg = e.message ?: return false
        return msg.contains("Key algorithm unknown", ignoreCase = true) ||
            msg.contains("Failed to parse the X.509 certificate", ignoreCase = true)
    }

    private fun isTransientOrLockedKeystoreError(e: Throwable): Boolean =
        generateSequence(e) { it.cause }.take(16).any { cause ->
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                Api33KeyStoreErrors.isTransientOrAuthRequired(cause)
            ) {
                return@any true
            }
            val msg = cause.message ?: return@any false
            msg.contains("User authentication required", ignoreCase = true) ||
                msg.contains("Device locked", ignoreCase = true) ||
                msg.contains("Too many operations", ignoreCase = true) ||
                msg.contains("System error", ignoreCase = true) ||
                msg.contains("Keystore not initialized", ignoreCase = true)
        }

    // AOSP AndroidKeyStoreSpi.engineGetKey catches KeyPermanentlyInvalidatedException and
    // rethrows `new UnrecoverableKeyException(e.getMessage())` with no cause (while
    // KEY_NOT_FOUND returns null and other KeyStoreExceptions preserve initCause).
    internal fun isPermanentlyInvalidatedError(e: Throwable): Boolean =
        generateSequence(e) { it.cause }.take(16).any { cause ->
            cause is KeyPermanentlyInvalidatedException ||
                (cause is UnrecoverableKeyException && cause.cause == null &&
                    !isMalformedUnrecoverableKeyError(cause)) ||
                (cause.message?.contains("KEY_PERMANENTLY_INVALIDATED", ignoreCase = true) == true) ||
                (cause.message?.contains("Key permanently invalidated", ignoreCase = true) == true) ||
                (cause.message?.contains("changed or deleted their auth credentials", ignoreCase = true) == true)
        }

    private fun isIncompatibleDigestError(e: Throwable): Boolean =
        generateSequence(e) { it.cause }.any { cause ->
            val msg = cause.message ?: ""
            msg.contains("Incompatible digest", ignoreCase = true) ||
                msg.contains("INCOMPATIBLE_DIGEST", ignoreCase = true)
        }

    private fun verifyEffectiveEnrollmentInvalidation(
        requested: Boolean,
        info: HardwareKeyInfo,
    ): Boolean = Companion.verifyEffectiveEnrollmentInvalidation(
        requested = requested,
        invalidatedByBiometricEnrollment = info.invalidatedByBiometricEnrollment,
    )

    private fun generateHardwareP384Key(
        alias: String,
        invalidateOnEnrollment: Boolean,
    ): Pair<ByteArray, HardwareKeyInfo> {
        val kp = withStrongBoxFallback(keyStore, alias) { strongBox ->
            generateEcP384KeyPair(alias, strongBox, authTimeoutSeconds = 0, invalidateOnEnrollment)
        }

        val ecPub = kp.public as ECPublicKey
        return encodeUncompressedP384Point(ecPub.w.affineX, ecPub.w.affineY) to queryPrivateKeyInfo(kp.private)
    }

    private fun querySecretKeyInfo(key: SecretKey): HardwareKeyInfo {
        val info = readSecretKeyInfo(key)
        return HardwareKeyInfo(
            keyInfo = info,
            securityLevel = mapSecurityLevel(info),
            invalidatedByBiometricEnrollment = info.isInvalidatedByBiometricEnrollment,
        )
    }

    private fun generateHardwareEd25519Key(
        alias: String,
        invalidateOnEnrollment: Boolean,
    ): Pair<ByteArray, HardwareKeyInfo> {
        // Some HALs can generate Ed25519 but cannot sign. Only use the tier that
        // test-signed successfully; the real per-operation key needs a fresh prompt.
        val level = probeCapabilities().ed25519SecurityLevel
        val kp = generateEd25519KeyPair(
            alias,
            strongBox = level == "strong_box",
            authTimeoutSeconds = 0,
            invalidateOnEnrollment = invalidateOnEnrollment,
        )
        val keyInfo = queryPrivateKeyInfo(kp.private)
        check(keyInfo.securityLevel == level && KeyProperties.DIGEST_NONE in keyInfo.keyInfo.digests) {
            "Generated Ed25519 key does not match the tested hardware policy"
        }
        return extractRawEd25519PublicKey(kp.public.encoded) to keyInfo
    }

    private fun queryPrivateKeyInfo(key: PrivateKey): HardwareKeyInfo {
        val info = readPrivateKeyInfo(key)
        return HardwareKeyInfo(
            keyInfo = info,
            securityLevel = mapSecurityLevel(info),
            invalidatedByBiometricEnrollment = info.isInvalidatedByBiometricEnrollment,
        )
    }

    private fun generateHardwareRsaKey(
        alias: String,
        bitSize: Int,
        invalidateOnEnrollment: Boolean,
    ): Pair<ByteArray, HardwareKeyInfo> {
        val kp = withStrongBoxFallback(keyStore, alias) { strongBox ->
            generateRsaKeyPair(alias, bitSize, strongBox, authTimeoutSeconds = 0, invalidateOnEnrollment)
        }

        val rsaPub = kp.public as RSAPublicKey
        return encodeSshRsaPublicKey(rsaPub.publicExponent, rsaPub.modulus) to queryPrivateKeyInfo(kp.private)
    }

    private fun seedGcmAad(alias: String, keyType: String): ByteArray =
        "passhkey-seed-v1:$alias:$keyType".toByteArray(Charsets.UTF_8)

    private fun encodeSealedSeed(iv: ByteArray, ct: ByteArray): ByteArray =
        SEED_BLOB_MAGIC + iv + ct

    // Versioned magic || IV || ciphertext and tag. Always bind the key to its alias and type.
    private fun decodeSealedSeed(
        sealedBlob: ByteArray,
        alias: String,
        keyType: String,
    ): Triple<ByteArray, ByteArray, ByteArray> {
        if (alias.startsWith("split_")) return WrappedHybrid.decode(sealedBlob, alias)
        val ivStart = SEED_BLOB_MAGIC.size
        val ctStart = ivStart + GCM_IV_LEN
        val seedSize = sealedBlob.size - ctStart - GCM_TAG_BITS / 8
        require(seedSize == 32 || seedSize == 64) { "Invalid sealed seed length" }
        require(sealedBlob.copyOfRange(0, ivStart).contentEquals(SEED_BLOB_MAGIC)) {
            "Unsupported sealed seed format"
        }
        return Triple(
            sealedBlob.copyOfRange(ivStart, ctStart),
            sealedBlob.copyOfRange(ctStart, sealedBlob.size),
            seedGcmAad(alias, keyType),
        )
    }

    companion object {
        val shared: KeystoreManager by lazy { KeystoreManager() }
        private val signingExecutor = Executors.newSingleThreadExecutor()

        private const val TAG = "PasshkeyKeystore"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_IV_LEN = 12
        private const val GCM_TAG_BITS = 128
        internal const val HYBRID_WRAP_AUTH_WINDOW_SECS = 5
        private const val MAX_CANCELLED_IMPORTS = 256
        private const val MAX_PROMPT_TIMEOUT_MS = 86_400_000L
        private val SEED_BLOB_MAGIC = byteArrayOf('P'.code.toByte(), 'K'.code.toByte(), 0x01)
        private const val STATE_WRAP_ALIAS = "passhkey_mobile_state_wrap"
        private const val PAIR_ATTEST_ALIAS = "passhkey_transient_pair_attest"
        private val STATE_GCM_AAD = "passhkey-mobile-state".toByteArray(Charsets.UTF_8)
        private const val KEY_FAILURE_PREFS = "passhkey_key_failures"
        internal const val KEY_FAILURE_PREFS_VERSION_KEY = "version"
        internal const val KEY_FAILURE_PREFS_VERSION = 1
        private const val PROBE_AES_ALIAS = "passhkey_probe_aes_cap"
        private const val PROBE_ED25519_ALIAS = "passhkey_probe_ed25519_cap"
        private const val PROBE_EC_P384_ALIAS = "passhkey_probe_ec384_cap"
        private const val PROBE_RSA3072_ALIAS = "passhkey_probe_rsa3072_cap"
        private const val PROBE_RSA4096_ALIAS = "passhkey_probe_rsa4096_cap"

        @Volatile
        internal var importReviewVisible: Boolean = false
            private set

        private val VALID_PROTECTION_TIERS = setOf(
            "hardware_signing_key",
            "hybrid_hardware_plus_sealed_pqc",
            "hardware_sealed_software_key",
            "software_only",
        )

        private val UNSUPPORTED_KEYSTORE_MESSAGES = listOf(
            "Unsupported algorithm",
            "Unsupported key size",
            "Unsupported block mode",
            "Unsupported padding mode",
            "Unsupported digest",
            "Unsupported purpose",
            "Unsupported tag",
            "Unsupported EC field",
            "Unsupported EC curve",
            "Unsupported key format",
            "Unsupported private key type",
            "Incompatible digest",
            "Not implemented",
            "Requested security level",
            "UNSUPPORTED_ALGORITHM",
            "UNSUPPORTED_KEY_SIZE",
            "UNSUPPORTED_BLOCK_MODE",
            "UNSUPPORTED_PADDING_MODE",
            "UNSUPPORTED_DIGEST",
            "UNSUPPORTED_PURPOSE",
            "UNSUPPORTED_TAG",
            "UNSUPPORTED_EC_FIELD",
            "UNSUPPORTED_EC_CURVE",
            "HARDWARE_TYPE_UNAVAILABLE",
            "KM_ERROR_UNIMPLEMENTED",
        )

        // KeyMint negative error codes for unsupported algorithm/parameter/hardware-type errors.
        private val UNSUPPORTED_KEYSTORE_CODES = setOf(
            "-2", "-4", "-6", "-7", "-9", "-10", "-12", "-17", "-39", "-50", "-61", "-68", "-79", "-100",
        )
        private val UNSUPPORTED_KEYSTORE_CODE_REGEX =
            Regex("""internal Keystore code: -(?:2|4|6|7|9|10|12|17|39|50|61|68|79|100)(?!\d)""")

        const val KEY_STATUS_VALID = "valid"
        const val KEY_STATUS_INVALIDATED = "invalidated"
        const val KEY_STATUS_INCOMPATIBLE = "incompatible"
        const val KEY_STATUS_MISSING = "missing"

        private val ED25519_SPKI_PREFIX = byteArrayOf(
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        )

        private val KEY_ALIAS_REGEX = Regex("^(k_[0-9a-f]{16}|(wrapped|split)_[0-9a-f]{32})$")

        private fun isValidKeyAlias(alias: String): Boolean =
            alias.isNotEmpty() && !alias.contains(':') && KEY_ALIAS_REGEX.matches(alias)

        private fun isPermanentFailureStatus(status: String): Boolean =
            status == KEY_STATUS_INVALIDATED || status == KEY_STATUS_INCOMPATIBLE

        internal fun ecAlias(alias: String) = "passhkey_ec_$alias"
        internal fun edAlias(alias: String) = "passhkey_ed_$alias"
        internal fun rsaAlias(alias: String) = "passhkey_rsa_$alias"
        internal fun wrapAlias(alias: String) = "passhkey_wrap_$alias"

        private fun hasStrongBiometricPolicy(info: KeyInfo): Boolean =
            info.isUserAuthenticationRequired &&
                info.userAuthenticationType == KeyProperties.AUTH_BIOMETRIC_STRONG &&
                (mapSecurityLevel(info) == "software" || info.isUserAuthenticationRequirementEnforcedBySecureHardware)

        // StrongBox can defer the auth check to updateAAD, reported as a cause at doFinal.
        private fun isAuthorizationExpired(e: Exception): Boolean =
            generateSequence<Throwable>(e) { it.cause }.take(16).any { cause ->
                cause is UserNotAuthenticatedException ||
                    (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                        cause is android.security.KeyStoreException &&
                        cause.numericErrorCode == android.security.KeyStoreException.ERROR_USER_AUTHENTICATION_REQUIRED)
            }

        internal fun shouldRetryHybridAuth(e: Exception, retried: Boolean): Boolean =
            !retried && isAuthorizationExpired(e)

        internal fun isStrictPerOperation(info: KeyInfo): Boolean =
            hasStrongBiometricPolicy(info) && info.userAuthenticationValidityDurationSeconds <= 0

        internal fun hasUnrestrictedImportedKeyInfo(info: KeyInfo): Boolean =
            !info.isUserAuthenticationValidWhileOnBody &&
                !info.isUserConfirmationRequired &&
                !info.isTrustedUserPresenceRequired &&
                info.keyValidityStart == null &&
                info.keyValidityForOriginationEnd == null &&
                info.keyValidityForConsumptionEnd == null &&
                info.remainingUsageCount == KeyProperties.UNRESTRICTED_USAGE_COUNT

        private fun verifyPerOperationPolicy(info: KeyInfo) {
            if (!isStrictPerOperation(info)) {
                throw IllegalStateException(
                    "Android Keystore did not enforce per-operation biometric authentication for this key",
                )
            }
        }

        private fun verifyHybridWrapPolicy(
            info: KeyInfo,
            invalidateOnEnrollment: Boolean,
        ) {
            val validWindow = hasStrongBiometricPolicy(info) &&
                info.userAuthenticationValidityDurationSeconds == HYBRID_WRAP_AUTH_WINDOW_SECS
            if (!validWindow) {
                throw IllegalStateException(
                    "Android Keystore did not enforce biometric auth window for hybrid wrap key",
                )
            }
            if (invalidateOnEnrollment && !info.isInvalidatedByBiometricEnrollment) {
                throw IllegalStateException(
                    "Android Keystore did not enforce biometric enrollment invalidation for hybrid wrap key",
                )
            }
        }

        internal fun verifyEffectiveEnrollmentInvalidation(
            requested: Boolean,
            invalidatedByBiometricEnrollment: Boolean,
        ): Boolean {
            if (!requested) {
                // Work around AOSP AndroidKeyStoreSecretKeyFactorySpi.getKeyInfo() comparing unsigned
                // KeymasterArguments.toUint64(USER_SECURE_ID) against signed
                // BigInteger.valueOf(GateKeeper.getSecureUserId()). When the device's 64-bit
                // GateKeeper root SID has its high bit set (~50% of devices), KeyInfo falsely reports
                // isInvalidatedByBiometricEnrollment == true even for root-bound keys. We requested
                // the root SID at generation or checked its exact placeholder in the import DER.
                return false
            }
            if (!invalidatedByBiometricEnrollment) {
                throw IllegalStateException(
                    "Android Keystore did not enforce biometric enrollment invalidation for this key",
                )
            }
            return true
        }

        internal fun readSecretKeyInfo(key: SecretKey): KeyInfo {
            val factory = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
            return factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
        }

        internal fun readPrivateKeyInfo(key: PrivateKey): KeyInfo {
            val algorithm = if (key.algorithm.equals("EdDSA", true) || key.algorithm.equals("Ed25519", true)) {
                KeyProperties.KEY_ALGORITHM_EC
            } else {
                key.algorithm
            }
            val factory = try {
                KeyFactory.getInstance(algorithm, ANDROID_KEYSTORE)
            } catch (_: Exception) {
                KeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
            }
            return factory.getKeySpec(key, KeyInfo::class.java)
        }

        internal fun mapSecurityLevel(info: KeyInfo): String = when (info.securityLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strong_box"
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "tee"
            else -> "software"
        }

        private fun ByteArrayOutputStream.writeSshBytes(bytes: ByteArray) {
            val len = bytes.size
            write((len ushr 24) and 0xff)
            write((len ushr 16) and 0xff)
            write((len ushr 8) and 0xff)
            write(len and 0xff)
            write(bytes)
        }

        internal fun extractRawEd25519PublicKey(spki: ByteArray): ByteArray {
            if (spki.size == 44 && spki.copyOfRange(0, 12).contentEquals(ED25519_SPKI_PREFIX)) {
                return spki.copyOfRange(12, 44)
            }
            throw IllegalStateException("Unexpected Ed25519 SPKI encoding (${spki.size} bytes)")
        }

        internal fun encodeSshEd25519PublicKey(raw32: ByteArray): ByteArray {
            val out = ByteArrayOutputStream()
            out.writeSshBytes("ssh-ed25519".toByteArray(Charsets.US_ASCII))
            out.writeSshBytes(raw32)
            return out.toByteArray()
        }

        internal fun encodeUncompressedP384Point(x: BigInteger, y: BigInteger): ByteArray {
            val out = ByteArray(97)
            out[0] = 0x04
            copyBigIntPadded(x, out, 1, 48)
            copyBigIntPadded(y, out, 49, 48)
            return out
        }

        internal fun encodeSshP384PublicKey(x: BigInteger, y: BigInteger): ByteArray {
            val out = ByteArrayOutputStream()
            out.writeSshBytes("ecdsa-sha2-nistp384".toByteArray(Charsets.US_ASCII))
            out.writeSshBytes("nistp384".toByteArray(Charsets.US_ASCII))
            out.writeSshBytes(encodeUncompressedP384Point(x, y))
            return out.toByteArray()
        }

        internal fun encodeSshRsaPublicKey(e: BigInteger, n: BigInteger): ByteArray {
            val out = ByteArrayOutputStream()
            out.writeSshBytes("ssh-rsa".toByteArray(Charsets.US_ASCII))
            out.writeSshBytes(e.toByteArray())
            out.writeSshBytes(n.toByteArray())
            return out.toByteArray()
        }

        private fun copyBigIntPadded(v: BigInteger, dest: ByteArray, offset: Int, width: Int) {
            val raw = v.toByteArray()
            val srcStart = if (raw.size > width && raw[0] == 0.toByte()) raw.size - width else 0
            val copyLen = raw.size - srcStart
            require(copyLen <= width)
            val destStart = offset + (width - copyLen)
            System.arraycopy(raw, srcStart, dest, destStart, copyLen)
        }

        @JvmStatic
        external fun nativeRegisterKeystoreClass(cls: Class<*>): Boolean

        @JvmStatic
        external fun nativeDerivePublicKeyFromSeed(
            keyType: String,
            seed: ByteArray,
            hwPubKey: ByteArray?,
        ): ByteArray?

        @JvmStatic
        external fun nativeSignWithSeed(
            keyType: String,
            rawSshData: ByteArray,
            seed: ByteArray,
            hwSigDer: ByteArray?,
        ): ByteArray?

        // Called at startup only for uncommitted grants in the authenticated Rust journal.
        @JvmStatic
        fun discardInterruptedSplitKey(grant: ByteArray): ByteArray = runCatching {
            require(grant.size == 16)
            shared.deleteKey("split_" + grant.joinToString("") { "%02x".format(it) })
            byteArrayOf(1)
        }.getOrElse { byteArrayOf(0) }

        private val stateKeyLock = Any()
        private val attestLock = Any()
        @Volatile private var loggedStateKeyLevel: String? = null

        private object Api33KeyStoreErrors {
            fun isTransient(t: Throwable): Boolean =
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                    t is android.security.KeyStoreException &&
                    t.isTransientFailure

            fun isTransientOrAuthRequired(t: Throwable): Boolean =
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                    t is android.security.KeyStoreException &&
                    (t.isTransientFailure ||
                        t.requiresUserAuthentication() ||
                        t.numericErrorCode == android.security.KeyStoreException.ERROR_KEYSTORE_UNINITIALIZED ||
                        t.numericErrorCode == android.security.KeyStoreException.ERROR_INTERNAL_SYSTEM_ERROR)

            fun isUnimplemented(t: Throwable): Boolean =
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                    t is android.security.KeyStoreException &&
                    t.numericErrorCode == android.security.KeyStoreException.ERROR_UNIMPLEMENTED
        }

        internal fun deleteAliasQuietly(keyStore: KeyStore, alias: String) {
            try {
                if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
            } catch (_: Exception) {
                // Best-effort cleanup; never mask the original failure.
            }
        }

        internal fun isUnsupportedKeystoreError(e: Exception): Boolean {
            val chain = generateSequence<Throwable>(e) { it.cause }.take(16).toList()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                chain.any(Api33KeyStoreErrors::isTransient)
            ) {
                return false
            }
            for (cause in chain) {
                when (cause) {
                    is StrongBoxUnavailableException,
                    is InvalidAlgorithmParameterException,
                    is InvalidParameterException,
                    is NoSuchAlgorithmException,
                    is UnsupportedOperationException,
                    -> return true
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                    Api33KeyStoreErrors.isUnimplemented(cause)
                ) {
                    return true
                }
                val isKeystoreMessageCarrier = cause is ProviderException ||
                    cause.javaClass == InvalidKeyException::class.java ||
                    cause.javaClass.name == "android.security.KeyStoreException"
                if (isKeystoreMessageCarrier) {
                    val msg = cause.message ?: continue
                    if (msg.trim() in UNSUPPORTED_KEYSTORE_CODES ||
                        UNSUPPORTED_KEYSTORE_CODE_REGEX.containsMatchIn(msg) ||
                        UNSUPPORTED_KEYSTORE_MESSAGES.any { msg.contains(it, ignoreCase = true) }
                    ) {
                        return true
                    }
                }
            }
            return false
        }

        internal fun <T> withStrongBoxFallback(
            keyStore: KeyStore,
            alias: String,
            generate: (strongBox: Boolean) -> T,
        ): T {
            try {
                return generate(true)
            } catch (e: Exception) {
                deleteAliasQuietly(keyStore, alias)
                if (!isUnsupportedKeystoreError(e)) throw e
            } catch (t: Throwable) {
                deleteAliasQuietly(keyStore, alias)
                throw t
            }
            try {
                return generate(false)
            } catch (t: Throwable) {
                deleteAliasQuietly(keyStore, alias)
                throw t
            }
        }

        /**
         * Generate a throwaway TEE-backed EC P-256 key attested to `challenge` (32 bytes),
         * return its leaf-first base64 (NO_WRAP) DER certificate chain, and delete the key.
         */
        @JvmStatic
        fun attestPairing(challenge: ByteArray): Array<String> {
            require(challenge.size == 32) { "Attestation challenge must be 32 bytes" }
            return synchronized(attestLock) {
                val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
                deleteAliasQuietly(ks, PAIR_ATTEST_ALIAS)
                try {
                    val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
                    val spec = KeyGenParameterSpec.Builder(PAIR_ATTEST_ALIAS, KeyProperties.PURPOSE_SIGN)
                        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                        .setDigests(KeyProperties.DIGEST_SHA256)
                        .setUserAuthenticationRequired(false)
                        .setAttestationChallenge(challenge)
                        .setIsStrongBoxBacked(false)
                        .build()
                    kpg.initialize(spec)
                    val kp = kpg.generateKeyPair()
                    check(mapSecurityLevel(readPrivateKeyInfo(kp.private)) != "software") {
                        "Hardware Keystore attestation is unavailable"
                    }
                    val chain = ks.getCertificateChain(PAIR_ATTEST_ALIAS)
                    check(chain != null && chain.size in 2..10) {
                        "Keystore did not return a valid attestation certificate chain"
                    }
                    Array(chain.size) { i ->
                        Base64.encodeToString(chain[i].encoded, Base64.NO_WRAP)
                    }
                } finally {
                    deleteAliasQuietly(ks, PAIR_ATTEST_ALIAS)
                }
            }
        }

        private fun inspectStateKeySecurityLevel(key: SecretKey): String {
            val level = mapSecurityLevel(readSecretKeyInfo(key))
            if (loggedStateKeyLevel != level) {
                loggedStateKeyLevel = level
                if (level == "software") {
                    Log.w(TAG, "State wrapping key is software-backed; no TEE/StrongBox AES-GCM")
                } else {
                    Log.i(TAG, "State wrapping key security level: $level")
                }
            }
            return level
        }

        /** Returns `"strong_box"`, `"tee"`, `"software"`, or `null` if no state key exists yet. */
        @JvmStatic
        fun stateKeySecurityLevel(): String? = synchronized(stateKeyLock) {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val key = ks.getKey(STATE_WRAP_ALIAS, null) as? SecretKey ?: return null
            inspectStateKeySecurityLevel(key)
        }

        private fun getExistingStateWrappingKey(): SecretKey = synchronized(stateKeyLock) {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val entry = ks.getKey(STATE_WRAP_ALIAS, null)
                ?: throw IllegalStateException("Android Keystore state wrapping key is missing")
            val key = entry as? SecretKey
                ?: throw IllegalStateException("Android Keystore state wrapping entry is not a secret key")
            inspectStateKeySecurityLevel(key)
            key
        }

        private fun getOrCreateStateWrappingKey(): SecretKey = synchronized(stateKeyLock) {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            (ks.getKey(STATE_WRAP_ALIAS, null) as? SecretKey)?.let {
                inspectStateKeySecurityLevel(it)
                return it
            }

            val created = withStrongBoxFallback(ks, STATE_WRAP_ALIAS) { strongBox ->
                val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
                val spec = KeyGenParameterSpec.Builder(
                    STATE_WRAP_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    // Usable by background FCM/BLE services while screen is locked; do not set
                    // setUnlockedDeviceRequired(true).
                    .setUserAuthenticationRequired(false)
                    .setIsStrongBoxBacked(strongBox)
                    .build()
                kg.init(spec)
                kg.generateKey()
            }
            inspectStateKeySecurityLevel(created)
            created
        }

        /**
         * Seal private state or a replay-cache digest using a non-exportable Android Keystore
         * AES-256-GCM key (`IV || ciphertext+tag`) bound to domain-separated AAD.
         */
        @JvmStatic
        fun sealMobileState(plaintext: ByteArray): ByteArray {
            try {
                val key = getOrCreateStateWrappingKey()
                val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
                cipher.init(Cipher.ENCRYPT_MODE, key)
                cipher.updateAAD(STATE_GCM_AAD)
                val iv = cipher.iv
                val ct = cipher.doFinal(plaintext)
                return iv + ct
            } finally {
                plaintext.fill(0)
            }
        }

        /**
         * Unseal private state. The returned plaintext array is immediately copied into a
         * `Zeroizing<Vec<u8>>` and zeroized in place by the Rust JNI caller (`storage.rs`).
         */
        @JvmStatic
        fun unsealMobileState(sealed: ByteArray): ByteArray {
            if (sealed.size < GCM_IV_LEN + GCM_TAG_BITS / 8) {
                throw IllegalArgumentException("Sealed mobile state blob too short")
            }
            val iv = sealed.copyOfRange(0, GCM_IV_LEN)
            val ct = sealed.copyOfRange(GCM_IV_LEN, sealed.size)
            try {
                val key = getExistingStateWrappingKey()
                val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
                cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
                cipher.updateAAD(STATE_GCM_AAD)
                return cipher.doFinal(ct)
            } finally {
                iv.fill(0)
                ct.fill(0)
            }
        }
    }
}
