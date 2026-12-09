package dev.passhkey.plugin

import android.annotation.TargetApi
import android.app.Activity
import android.app.Instrumentation
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/** Standalone instrumentation entry point; no app setup or test framework required. */
class KeystoreAesGcmBenchmark : Instrumentation() {
    private var mode: String? = null

    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        mode = arguments?.getString("keystoreBenchmark")
        start()
    }

    override fun onStart() {
        val report = StringBuilder("\n")
        val ok = when {
            mode != "true" && mode != "workflow" -> {
                report.appendLine("SKIP: pass -e keystoreBenchmark true to run")
                true
            }
            Build.VERSION.SDK_INT < Build.VERSION_CODES.S -> {
                report.appendLine("SKIP: API 31+ is required to verify the key security level")
                true
            }
            context.packageName != TEST_PACKAGE || targetContext.packageName != TEST_PACKAGE -> {
                report.appendLine("FAIL: expected the standalone benchmark APK as the target")
                false
            }
            mode == "workflow" -> WorkflowBenchmark(context, report).run()
            else -> {
                report.appendLine("AES-256-GCM, $WARMUP warmups + $SAMPLES measured pairs per size and backend")
                report.appendLine("backend,bytes,operation,init_median_ns,updateAAD_median_ns,doFinal_median_ns,total_median_ns")
                val teeOk = benchmark(false, report)
                val strongBoxOk = benchmark(true, report)
                teeOk && strongBoxOk
            }
        }
        finish(if (ok) Activity.RESULT_OK else Activity.RESULT_CANCELED, Bundle().apply {
            putString(REPORT_KEY_STREAMRESULT, report.toString())
        })
    }

    @TargetApi(Build.VERSION_CODES.S)
    private fun benchmark(strongBox: Boolean, report: StringBuilder): Boolean {
        val backend = if (strongBox) "StrongBox" else "TEE"
        val expectedLevel = if (strongBox) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX
        } else {
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
        }
        if (strongBox && !context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)) {
            report.appendLine("SKIP StrongBox: feature not available")
            return true
        }

        var stage = "key setup"
        try {
            val store = KeyStore.getInstance(KEYSTORE).apply { load(null) }
            val alias = "passhkey-benchmark-${UUID.randomUUID()}"
            try {
                val key = try {
                    generateKey(alias, strongBox)
                } catch (e: StrongBoxUnavailableException) {
                    if (!strongBox) throw e
                    report.appendLine("SKIP StrongBox: key generation unavailable")
                    return true
                }
                val factory = SecretKeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
                val level = (factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo).securityLevel
                if (level != expectedLevel) {
                    report.appendLine("FAIL $backend: security level $level, expected $expectedLevel")
                    return false
                }
                report.appendLine("VERIFIED $backend: security level $level")
                for (size in SIZES) {
                    stage = "$size bytes"
                    benchmarkSize(key, backend, size, report)
                }
            } finally {
                // Do not enumerate the store or touch any other alias.
                try {
                    store.deleteEntry(alias)
                } catch (e: Exception) {
                    stage = "alias cleanup"
                    throw e
                }
            }
        } catch (e: Exception) {
            // Provider exception messages may include internal details; report only the type.
            report.appendLine("FAIL $backend: $stage (${e.javaClass.simpleName})")
            return false
        }
        return true
    }

    private fun generateKey(alias: String, strongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .setIsStrongBoxBacked(strongBox)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE).apply {
            init(spec)
        }.generateKey()
    }

    private fun benchmarkSize(key: SecretKey, backend: String, size: Int, report: StringBuilder) {
        val plaintext = ByteArray(size) { it.toByte() }
        val aad = ByteArray(32) { (it + 1).toByte() }
        val encryptSamples = ArrayList<Timing>(SAMPLES)
        val decryptSamples = ArrayList<Timing>(SAMPLES)
        repeat(WARMUP + SAMPLES) { i ->
            // Let Keystore generate a fresh IV for every encryption, including warmups.
            val encrypt = Cipher.getInstance(TRANSFORMATION)
            val (ciphertext, encryptTiming) = time(encrypt, aad, plaintext) {
                encrypt.init(Cipher.ENCRYPT_MODE, key)
            }
            val params = GCMParameterSpec(TAG_BITS, encrypt.iv)
            val decrypt = Cipher.getInstance(TRANSFORMATION)
            val (recovered, decryptTiming) = time(decrypt, aad, ciphertext) {
                decrypt.init(Cipher.DECRYPT_MODE, key, params)
            }
            check(recovered.contentEquals(plaintext))
            if (i >= WARMUP) {
                encryptSamples.add(encryptTiming)
                decryptSamples.add(decryptTiming)
            }
        }
        report.appendLine("$backend,$size,encrypt,${medians(encryptSamples)}")
        report.appendLine("$backend,$size,decrypt,${medians(decryptSamples)}")
    }

    private inline fun time(cipher: Cipher, aad: ByteArray, input: ByteArray, init: () -> Unit): Pair<ByteArray, Timing> {
        val start = SystemClock.elapsedRealtimeNanos()
        init()
        val afterInit = SystemClock.elapsedRealtimeNanos()
        cipher.updateAAD(aad)
        val afterAad = SystemClock.elapsedRealtimeNanos()
        val output = cipher.doFinal(input)
        val end = SystemClock.elapsedRealtimeNanos()
        return output to Timing(afterInit - start, afterAad - afterInit, end - afterAad, end - start)
    }

    private data class Timing(val init: Long, val aad: Long, val final: Long, val total: Long)

    private fun medians(samples: List<Timing>): String {
        fun median(phase: (Timing) -> Long) = samples.map(phase).sorted()[samples.size / 2]
        return "${median { it.init }},${median { it.aad }},${median { it.final }},${median { it.total }}"
    }

    private companion object {
        const val TEST_PACKAGE = "dev.passhkey.plugin.keystorebenchmark"
        const val KEYSTORE = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val TAG_BITS = 128
        const val WARMUP = 10
        const val SAMPLES = 31
        val SIZES = intArrayOf(32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 18454, 32768, 65536)
    }
}
