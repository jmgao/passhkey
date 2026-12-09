package dev.passhkey.plugin

import android.content.SharedPreferences
import android.security.keystore.UserNotAuthenticatedException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.InputStream
import java.io.OutputStream
import java.security.InvalidAlgorithmParameterException
import java.security.Key
import java.security.KeyStore
import java.security.KeyStoreSpi
import java.security.NoSuchAlgorithmException
import java.security.ProviderException
import java.security.UnrecoverableKeyException
import java.security.cert.Certificate
import java.util.Collections
import java.util.Date
import java.util.Enumeration
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.spec.SecretKeySpec

class KeystoreManagerTest {
    private class FakeSharedPreferences : SharedPreferences {
        val data = ConcurrentHashMap<String, Any>()

        override fun getAll(): MutableMap<String, *> = HashMap(data)
        override fun getString(key: String?, defValue: String?): String? =
            (key?.let { data[it] } as? String) ?: defValue

        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? =
            defValues

        override fun getInt(key: String?, defValue: Int): Int {
            val raw = key?.let { data[it] } ?: return defValue
            return raw as Int
        }

        override fun getLong(key: String?, defValue: Long): Long =
            (key?.let { data[it] } as? Long) ?: defValue

        override fun getFloat(key: String?, defValue: Float): Float =
            (key?.let { data[it] } as? Float) ?: defValue

        override fun getBoolean(key: String?, defValue: Boolean): Boolean =
            (key?.let { data[it] } as? Boolean) ?: defValue

        override fun contains(key: String?): Boolean = key != null && data.containsKey(key)

        override fun edit(): SharedPreferences.Editor = EditorImpl()

        override fun registerOnSharedPreferenceChangeListener(
            listener: SharedPreferences.OnSharedPreferenceChangeListener?,
        ) = Unit

        override fun unregisterOnSharedPreferenceChangeListener(
            listener: SharedPreferences.OnSharedPreferenceChangeListener?,
        ) = Unit

        private inner class EditorImpl : SharedPreferences.Editor {
            private val staged = LinkedHashMap<String, Any?>()
            private var clearAll = false

            override fun putString(key: String, value: String?): SharedPreferences.Editor = apply {
                staged[key] = value
            }

            override fun putStringSet(
                key: String,
                values: MutableSet<String>?,
            ): SharedPreferences.Editor = apply {
                staged[key] = values?.toSet()
            }

            override fun putInt(key: String, value: Int): SharedPreferences.Editor = apply {
                staged[key] = value
            }

            override fun putLong(key: String, value: Long): SharedPreferences.Editor = apply {
                staged[key] = value
            }

            override fun putFloat(key: String, value: Float): SharedPreferences.Editor = apply {
                staged[key] = value
            }

            override fun putBoolean(key: String, value: Boolean): SharedPreferences.Editor = apply {
                staged[key] = value
            }

            override fun remove(key: String): SharedPreferences.Editor = apply {
                staged[key] = null
            }

            override fun clear(): SharedPreferences.Editor = apply {
                clearAll = true
            }

            override fun commit(): Boolean {
                apply()
                return true
            }

            override fun apply() {
                if (clearAll) data.clear()
                for ((k, v) in staged) {
                    if (v == null) data.remove(k) else data[k] = v
                }
            }
        }
    }

    private fun newJvmKeystoreManager(): KeystoreManager {
        val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null) }
        return KeystoreManager(ks)
    }

    @Test
    fun hybridAuthWindowIsFiveSeconds() {
        assertEquals(5, KeystoreManager.HYBRID_WRAP_AUTH_WINDOW_SECS)
    }

    @Test
    fun hybridSigningRetriesExpiredAuthorizationOnlyOnce() {
        val expired = UserNotAuthenticatedException()
        val wrapped = javax.crypto.IllegalBlockSizeException().apply { initCause(expired) }
        for (error in listOf(expired, wrapped)) {
            assertTrue(KeystoreManager.shouldRetryHybridAuth(error, retried = false))
            assertFalse(KeystoreManager.shouldRetryHybridAuth(error, retried = true))
        }
        for (error in listOf(
            javax.crypto.AEADBadTagException(),
            ProviderException("KEY_PERMANENTLY_INVALIDATED"),
            java.util.concurrent.CancellationException(),
            java.util.concurrent.TimeoutException(),
        )) {
            assertFalse(KeystoreManager.shouldRetryHybridAuth(error, retried = false))
        }
    }

    @Test
    fun enrollmentPolicyHandlesSignedRootSidWithoutAcceptingMissingInvalidation() {
        assertFalse(KeystoreManager.verifyEffectiveEnrollmentInvalidation(false, false))
        assertFalse(KeystoreManager.verifyEffectiveEnrollmentInvalidation(false, true))
        assertTrue(KeystoreManager.verifyEffectiveEnrollmentInvalidation(true, true))
        assertThrows(IllegalStateException::class.java) {
            KeystoreManager.verifyEffectiveEnrollmentInvalidation(true, false)
        }
    }

    @Test
    fun degradesToInMemoryTrackingWhenNoContextAttached() {
        val manager = newJvmKeystoreManager()
        val invalidatedAlias = "k_0123456789abcdef"
        val incompatibleAlias = "wrapped_0123456789abcdef0123456789abcdef"
        val transientAlias = "k_fedcba9876543210"

        val message = manager.classifyAndRecordSignError(
            invalidatedAlias,
            "Hardware sign failed",
            RuntimeException("Binder error", IllegalStateException("KEY_PERMANENTLY_INVALIDATED")),
        )
        assertEquals("Key permanently invalidated by Android Keystore", message)
        manager.classifyAndRecordSignError(
            incompatibleAlias,
            "Hardware sign failed",
            RuntimeException("INCOMPATIBLE_DIGEST"),
        )
        manager.classifyAndRecordSignError(
            transientAlias,
            "Hardware sign failed",
            RuntimeException("Temporary keystore busy"),
        )

        val statuses = manager.probeKeyStatuses(
            listOf(
                KeyProbeEntry(invalidatedAlias, "ed25519", "hardware_signing_key", hasSealedSeed = false),
                KeyProbeEntry(incompatibleAlias, "ecdsa_p384", "hardware_signing_key", hasSealedSeed = false),
                KeyProbeEntry(transientAlias, "ed25519", "hardware_signing_key", hasSealedSeed = false),
            ),
        )
        assertEquals(KeystoreManager.KEY_STATUS_INVALIDATED, statuses[invalidatedAlias])
        assertEquals(KeystoreManager.KEY_STATUS_INCOMPATIBLE, statuses[incompatibleAlias])
        assertEquals(KeystoreManager.KEY_STATUS_MISSING, statuses[transientAlias])

        manager.deleteKey(invalidatedAlias)
        val afterDelete = manager.probeKeyStatuses(
            listOf(KeyProbeEntry(invalidatedAlias, "ed25519", "hardware_signing_key", hasSealedSeed = false)),
        )
        assertEquals(KeystoreManager.KEY_STATUS_MISSING, afterDelete[invalidatedAlias])
    }

    @Test
    fun permanentKeyFailuresPersistAcrossRestartsAndClearOnDelete() {
        val prefs = FakeSharedPreferences()
        val invalidatedAlias = "k_1111222233334444"
        val incompatibleAlias = "split_0123456789abcdef0123456789abcdef"
        prefs.edit()
            .putInt(KeystoreManager.KEY_FAILURE_PREFS_VERSION_KEY, KeystoreManager.KEY_FAILURE_PREFS_VERSION)
            .putString("bad:alias", KeystoreManager.KEY_STATUS_INVALIDATED)
            .putString("k_5555666677778888", "unknown_status")
            .apply()

        val firstSession = newJvmKeystoreManager()
        firstSession.attachFailurePreferences(prefs)
        firstSession.classifyAndRecordSignError(
            invalidatedAlias,
            "Hybrid hardware sign failed",
            RuntimeException("KEY_PERMANENTLY_INVALIDATED"),
        )
        firstSession.classifyAndRecordSignError(
            incompatibleAlias,
            "Hybrid hardware sign failed",
            RuntimeException("Incompatible digest"),
        )

        // Simulate app restart with a fresh KeystoreManager reading SharedPreferences.
        val secondSession = newJvmKeystoreManager()
        secondSession.attachFailurePreferences(prefs)
        val entries = listOf(
            KeyProbeEntry(invalidatedAlias, "ml_dsa87_p384", "hybrid_hardware_plus_sealed_pqc", hasSealedSeed = true),
            KeyProbeEntry(incompatibleAlias, "ml_dsa44_ed25519", "hybrid_hardware_plus_sealed_pqc", hasSealedSeed = true),
            KeyProbeEntry("k_5555666677778888", "ed25519", "hardware_signing_key", hasSealedSeed = false),
        )
        val restored = secondSession.probeKeyStatuses(entries)
        assertEquals(KeystoreManager.KEY_STATUS_INVALIDATED, restored[invalidatedAlias])
        assertEquals(KeystoreManager.KEY_STATUS_INCOMPATIBLE, restored[incompatibleAlias])
        assertEquals(KeystoreManager.KEY_STATUS_MISSING, restored["k_5555666677778888"])

        secondSession.deleteKey(invalidatedAlias)
        assertFalse(prefs.contains(invalidatedAlias))

        // Simulate a third restart to confirm deleted failure does not reappear.
        val thirdSession = newJvmKeystoreManager()
        thirdSession.attachFailurePreferences(prefs)
        val afterDelete = thirdSession.probeKeyStatuses(entries)
        assertEquals(KeystoreManager.KEY_STATUS_MISSING, afterDelete[invalidatedAlias])
        assertEquals(KeystoreManager.KEY_STATUS_INCOMPATIBLE, afterDelete[incompatibleAlias])
    }

    @Test
    fun preAttachMutationsReconcileCleanlyWhenPreferencesAttach() {
        val staleAlias = "k_aaaa0000bbbb1111"
        val preRecordedAlias = "k_cccc2222dddd3333"
        val prefs = FakeSharedPreferences().apply {
            edit()
                .putInt(KeystoreManager.KEY_FAILURE_PREFS_VERSION_KEY, KeystoreManager.KEY_FAILURE_PREFS_VERSION)
                .putString(staleAlias, KeystoreManager.KEY_STATUS_INVALIDATED)
                .apply()
        }

        val manager = newJvmKeystoreManager()
        manager.deleteKey(staleAlias)
        manager.recordKeyFailure(preRecordedAlias, KeystoreManager.KEY_STATUS_INCOMPATIBLE)
        manager.attachFailurePreferences(prefs)

        assertFalse(prefs.contains(staleAlias))
        assertEquals(KeystoreManager.KEY_STATUS_INCOMPATIBLE, prefs.getString(preRecordedAlias, null))

        val statuses = manager.probeKeyStatuses(
            listOf(
                KeyProbeEntry(staleAlias, "ed25519", "hardware_signing_key", hasSealedSeed = false),
                KeyProbeEntry(preRecordedAlias, "ed25519", "hardware_signing_key", hasSealedSeed = false),
            ),
        )
        assertEquals(KeystoreManager.KEY_STATUS_MISSING, statuses[staleAlias])
        assertEquals(KeystoreManager.KEY_STATUS_INCOMPATIBLE, statuses[preRecordedAlias])
    }

    @Test
    fun unversionedOrUnknownPrefsAreResetCleanly() {
        val oldAlias = "k_0000111122223333"
        val freshAlias = "k_4444555566667777"
        for (version in listOf<Any?>(null, 99, "corrupt")) {
            val prefs = FakeSharedPreferences()
            prefs.data[oldAlias] = KeystoreManager.KEY_STATUS_INVALIDATED
            if (version != null) prefs.data["version"] = version

            val manager = newJvmKeystoreManager()
            manager.recordKeyFailure(freshAlias, KeystoreManager.KEY_STATUS_INCOMPATIBLE)
            manager.attachFailurePreferences(prefs)

            assertEquals(KeystoreManager.KEY_FAILURE_PREFS_VERSION, prefs.getInt("version", -1))
            assertFalse(prefs.contains(oldAlias))
            assertEquals(KeystoreManager.KEY_STATUS_INCOMPATIBLE, prefs.getString(freshAlias, null))
        }

        val notifPrefs = FakeSharedPreferences()
        notifPrefs.data["muted"] = true
        notifPrefs.data["version"] = "bad"
        NotificationSettings.ensureVersioned(notifPrefs)
        assertEquals(NotificationSettings.SCHEMA_VERSION, notifPrefs.getInt("version", -1))
        assertFalse(notifPrefs.contains("muted"))
    }

    private class StubKeyStoreSpi : KeyStoreSpi() {
        val keys = mutableMapOf<String, Key>()
        val getKeyErrors = mutableMapOf<String, Exception>()

        override fun engineGetKey(alias: String, password: CharArray?): Key? {
            getKeyErrors[alias]?.let { throw it }
            return keys[alias]
        }
        override fun engineGetCertificateChain(alias: String): Array<Certificate>? = null
        override fun engineGetCertificate(alias: String): Certificate? = null
        override fun engineGetCreationDate(alias: String): Date? = null
        override fun engineSetKeyEntry(alias: String, key: Key, password: CharArray?, chain: Array<Certificate>?) {
            keys[alias] = key
        }
        override fun engineSetKeyEntry(alias: String, key: ByteArray, chain: Array<Certificate>?) = Unit
        override fun engineSetCertificateEntry(alias: String, cert: Certificate) = Unit
        override fun engineDeleteEntry(alias: String) { keys.remove(alias) }
        override fun engineAliases(): Enumeration<String> = Collections.enumeration(keys.keys.toList())
        override fun engineContainsAlias(alias: String): Boolean = alias in keys
        override fun engineSize(): Int = keys.size
        override fun engineIsKeyEntry(alias: String): Boolean = alias in keys
        override fun engineIsCertificateEntry(alias: String): Boolean = false
        override fun engineGetCertificateAlias(cert: Certificate): String? = null
        override fun engineStore(stream: OutputStream, password: CharArray?) = Unit
        override fun engineLoad(stream: InputStream?, password: CharArray?) = Unit
    }

    private fun stubKeyStore(spi: StubKeyStoreSpi): KeyStore =
        object : KeyStore(spi, null, "Stub") {}.apply { load(null, null) }

    @Test
    fun probeKeyStatusChecksAliasHybridClassicalKeyAndUnrecoverableErrors() {
        val spi = StubKeyStoreSpi()
        val manager = KeystoreManager(stubKeyStore(spi))

        try {
            manager.probeKeyStatuses(listOf(KeyProbeEntry("bad:alias", "ed25519", "hardware_signing_key", false)))
            fail("Expected invalid alias rejection")
        } catch (_: IllegalArgumentException) {
        }

        val hybridAlias = "k_1234567890abcdef"
        val sealedAlias = "k_abcdef1234567890"
        val invalidatedAlias = "k_1111111111111111"
        val malformedAlias = "k_2222222222222222"
        val lockedAlias = "k_3333333333333333"
        val aes = SecretKeySpec(ByteArray(32), "AES")
        spi.keys[KeystoreManager.wrapAlias(hybridAlias)] = aes
        spi.keys[KeystoreManager.wrapAlias(sealedAlias)] = aes
        spi.getKeyErrors[KeystoreManager.edAlias(invalidatedAlias)] =
            UnrecoverableKeyException("User changed or deleted their auth credentials")
        spi.getKeyErrors[KeystoreManager.edAlias(malformedAlias)] =
            UnrecoverableKeyException("Key algorithm unknown")
        spi.getKeyErrors[KeystoreManager.edAlias(lockedAlias)] =
            UnrecoverableKeyException("Failed to obtain information about key").apply {
                initCause(RuntimeException("User authentication required"))
            }

        val statuses = manager.probeKeyStatuses(
            listOf(
                KeyProbeEntry(hybridAlias, "ml_dsa44_ed25519", "hybrid_hardware_plus_sealed_pqc", true),
                KeyProbeEntry(sealedAlias, "ml_dsa44_ed25519", "hardware_sealed_software_key", true),
                KeyProbeEntry(invalidatedAlias, "ed25519", "hardware_signing_key", false),
                KeyProbeEntry(malformedAlias, "ed25519", "hardware_signing_key", false),
                KeyProbeEntry(lockedAlias, "ed25519", "hardware_signing_key", false),
            ),
        )
        assertEquals(KeystoreManager.KEY_STATUS_MISSING, statuses[hybridAlias])
        assertEquals(KeystoreManager.KEY_STATUS_VALID, statuses[sealedAlias])
        assertEquals(KeystoreManager.KEY_STATUS_INVALIDATED, statuses[invalidatedAlias])
        assertEquals(KeystoreManager.KEY_STATUS_INCOMPATIBLE, statuses[malformedAlias])
        assertEquals(KeystoreManager.KEY_STATUS_VALID, statuses[lockedAlias])
    }

    @Test
    fun strongBoxFallbackOnlyDowngradesOnUnsupportedErrorsAndCleansUpAlias() {
        val spi = StubKeyStoreSpi()
        val ks = stubKeyStore(spi)
        val manager = KeystoreManager(ks)
        val aes = SecretKeySpec(ByteArray(32), "AES")

        val downgraded = KeystoreManager.withStrongBoxFallback(ks, "probe") { strongBox ->
            spi.keys["probe"] = aes
            if (strongBox) throw InvalidAlgorithmParameterException("Unsupported StrongBox EC key size: 384")
            "tee"
        }
        assertEquals("tee", downgraded)
        spi.keys.clear()

        val rsaDowngraded = manager.probeSecurityLevel("probe") { strongBox ->
            spi.keys["probe"] = aes
            if (strongBox) throw ProviderException("Unsupported key size (internal Keystore code: -6)")
            "tee"
        }
        assertEquals("tee", rsaDowngraded)
        assertFalse(ks.containsAlias("probe"))

        val unsupportedBoth = manager.probeSecurityLevel("probe") {
            throw NoSuchAlgorithmException("Ed25519")
        }
        assertEquals("software", unsupportedBoth)

        // Transient KM_ERROR_TOO_MANY_OPERATIONS (-31) must not downgrade and must delete partial alias.
        var triedTee = false
        try {
            manager.probeSecurityLevel("probe") { strongBox ->
                spi.keys["probe"] = aes
                if (!strongBox) triedTee = true
                throw ProviderException("Too many operations (internal Keystore code: -31)")
            }
            fail("Expected transient error to propagate")
        } catch (_: ProviderException) {
        }
        assertFalse(triedTee)
        assertFalse(ks.containsAlias("probe"))

        // Error/Throwable must never be swallowed.
        try {
            KeystoreManager.withStrongBoxFallback(ks, "probe") {
                spi.keys["probe"] = aes
                throw AssertionError("boom")
            }
            fail("Expected Error to propagate")
        } catch (_: AssertionError) {
        }
        assertFalse(ks.containsAlias("probe"))
    }

    @Test
    fun importTargetSecurityLevelMatchesClassicalAndHybridAesCapabilities() {
        val pixelLike = KeystoreCapabilities(
            aesGcmSecurityLevel = "strong_box",
            ed25519SecurityLevel = "tee",
            ecP384SecurityLevel = "tee",
            rsa3072SecurityLevel = "tee",
            rsa4096SecurityLevel = "software",
        )
        assertEquals("tee", WrappedKeyImporter.targetSecurityLevel("ed25519", pixelLike))
        assertEquals("tee", WrappedKeyImporter.targetSecurityLevel("ml_dsa44_ed25519", pixelLike))
        assertEquals("tee", WrappedKeyImporter.targetSecurityLevel("ml_dsa87_p384", pixelLike))
        try {
            WrappedKeyImporter.targetSecurityLevel("rsa4096", pixelLike)
            fail("Expected software-only target rejection")
        } catch (_: IllegalArgumentException) {
        }

        val allStrongBox = pixelLike.copy(ed25519SecurityLevel = "strong_box")
        assertEquals("strong_box", WrappedKeyImporter.targetSecurityLevel("ed25519", allStrongBox))
        assertEquals("strong_box", WrappedKeyImporter.targetSecurityLevel("ml_dsa44_ed25519", allStrongBox))

        val teeAes = allStrongBox.copy(aesGcmSecurityLevel = "tee")
        assertEquals("tee", WrappedKeyImporter.targetSecurityLevel("ml_dsa44_ed25519", teeAes))

        val swAes = allStrongBox.copy(aesGcmSecurityLevel = "software")
        try {
            WrappedKeyImporter.targetSecurityLevel("ml_dsa44_ed25519", swAes)
            fail("Expected software AES rejection for hybrid import")
        } catch (_: IllegalArgumentException) {
        }
        assertTrue(remainingMillis(Long.MAX_VALUE, nowMs = 1_000L) > 0L)
        assertEquals(0L, remainingMillis(0L, nowMs = 1_000L))
    }
}
