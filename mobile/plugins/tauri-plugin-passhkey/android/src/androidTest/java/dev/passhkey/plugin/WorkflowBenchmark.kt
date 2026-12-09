package dev.passhkey.plugin

import android.content.Context
import android.os.Build
import android.os.SystemClock.elapsedRealtimeNanos
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Locale
import java.util.UUID
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/** Self-instrumenting test APK only. Never run production alias operations in the app UID. */
internal class WorkflowBenchmark(private val context: Context, private val report: StringBuilder) {
    fun run(): Boolean {
        report.appendLine("operation,n,p50_ms,p95_ms")
        val result = runCatching {
            val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            check(!store.containsAlias(STATE_ALIAS))
            try {
                stateCosts(store)
                // Each manager starts with an empty process-local capability cache.
                lateinit var caps: KeystoreCapabilities
                measure("setup.probe_all", n = 7, warmups = 0) { caps = KeystoreManager().probeCapabilities() }
                report.appendLine("# AES=${caps.aesGcmSecurityLevel}, Ed25519=${caps.ed25519SecurityLevel}, " +
                    "RSA3072=${caps.rsa3072SecurityLevel}, RSA4096=${caps.rsa4096SecurityLevel}")
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && caps.ed25519SecurityLevel != "software") {
                    ed25519Costs(store)
                }
                val manager = KeystoreManager()
                for (bits in listOf(3072, 4096)) {
                    val alias = UUID.randomUUID().toString()
                    measure("setup.probe_rsa$bits", n = 7, warmups = 0) {
                        manager.probeRsaSecurityLevel(bits, alias)
                    }
                }
            } finally {
                store.deleteEntry(STATE_ALIAS)
            }
        }
        result.exceptionOrNull()?.let { report.appendLine("FAIL: ${it.javaClass.simpleName}") }
        return result.isSuccess
    }

    private inline fun measure(name: String, n: Int = 31, warmups: Int = 3, run: () -> Unit) {
        repeat(warmups) { run() }
        val times = LongArray(n) {
            val start = elapsedRealtimeNanos()
            run()
            elapsedRealtimeNanos() - start
        }.sorted()
        reportTimings(name, times)
    }

    private fun reportTimings(name: String, times: List<Long>) {
        val n = times.size
        fun ms(i: Int) = String.format(Locale.ROOT, "%.3f", times[i] / 1e6)
        val tail = if (n >= 20) ms((95 * n - 1) / 100) else "-"
        report.appendLine("$name,$n,${ms(n / 2)},$tail")
    }

    private fun stateCosts(store: KeyStore) {
        val fresh = ByteArray(512)
        measure("setup.first_seal", n = 1, warmups = 0) { KeystoreManager.sealMobileState(fresh) }
        val key = store.getKey(STATE_ALIAS, null) as SecretKey
        val factory = SecretKeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
        report.appendLine("# State key security level: ${info.securityLevel}")
        // Include representative private MessagePack sizes at 0, 25 and 100 SSH activity entries.
        for (size in listOf(32, 512, 1050, 2048, 5152, 8192, 17452, 32768)) {
            val data = ByteArray(size) { it.toByte() }
            lateinit var sealed: ByteArray
            measure("state.seal.$size") { sealed = KeystoreManager.sealMobileState(data) }
            lateinit var plain: ByteArray
            measure("state.open.$size") { plain = KeystoreManager.unsealMobileState(sealed) }
            check(plain.contentEquals(data))
        }
        // Approximate storage.rs::write_atomic, separately from the Keystore call.
        val dir = context.noBackupFilesDir
        val tmp = File(dir, "bench.tmp")
        val dst = File(dir, "bench.bin")
        val bytes = ByteArray(32768)
        try {
            measure("state.write_sync_rename.32768") {
                tmp.outputStream().use { it.write(bytes); it.fd.sync() }
                Os.rename(tmp.path, dst.path)
                val fd = Os.open(dir.path, OsConstants.O_RDONLY, 0)
                try { Os.fsync(fd) } finally { Os.close(fd) }
            }
        } finally {
            tmp.delete()
            dst.delete()
        }
    }

    // Synthetic non-auth key: isolate provider latency, not the biometric interaction.
    private fun ed25519Costs(store: KeyStore) {
        val id = "k_${UUID.randomUUID().toString().replace("-", "").take(16)}"
        val alias = KeystoreManager.edAlias(id)
        try {
            val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
            generator.initialize(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("ed25519"))
                .setDigests(KeyProperties.DIGEST_NONE).build())
            val key = generator.generateKeyPair()
            // A burst of refreshes must not evict an in-flight signing operation.
            val manager = KeystoreManager()
            val entries = listOf(KeyProbeEntry(id, "ed25519", "hardware_signing_key", false))
            val pending = Signature.getInstance("Ed25519").apply { initSign(key.private) }
            repeat(32) {
                check(manager.probeKeyStatuses(entries)[id] == KeystoreManager.KEY_STATUS_VALID)
            }
            val message = ByteArray(128)
            pending.update(message)
            check(pending.sign().size == 64)
            lateinit var signed: ByteArray
            measure("ssh.ed25519_lookup_init_sign") {
                val sig = Signature.getInstance("Ed25519")
                sig.initSign(store.getKey(alias, null) as PrivateKey)
                sig.update(message)
                signed = sig.sign()
            }
            val sig = Signature.getInstance("Ed25519")
            sig.initVerify(key.public)
            sig.update(message)
            check(sig.verify(signed))
        } finally {
            store.deleteEntry(alias)
        }
    }

    private companion object {
        private const val STATE_ALIAS = "passhkey_mobile_state_wrap"
    }
}
