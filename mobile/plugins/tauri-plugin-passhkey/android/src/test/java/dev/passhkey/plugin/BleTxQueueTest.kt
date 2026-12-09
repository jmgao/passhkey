package dev.passhkey.plugin

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import kotlin.concurrent.thread

class BleTxQueueTest {
    @Test
    fun synchronousRejectionFailsCallerAndReleasesCapacity() {
        var accept = false
        val tx = BleTxQueue<String> { _, _ -> accept }
        val payload = ByteArray(65536)
        repeat(3) {
            val res = tx.enqueue("AA:BB:CC:DD:EE:FF", it, payload, 517)
            assertTrue(res.isFailure)
            assertFalse(res.exceptionOrNull()!!.message!!.contains("AA:BB:CC:DD:EE:FF"))
        }
        accept = true
        tx.enqueue("dev1", 4, payload, 517).getOrThrow()
        tx.enqueue("dev2", 5, payload, 517).getOrThrow()
        assertTrue(tx.enqueue("dev3", 6, byteArrayOf(1), 23).isFailure)
        tx.clearAll()
        tx.enqueue("dev3", 6, payload, 517).getOrThrow()
    }

    @Test
    fun supportsFull64KiBAtMinimumMtuAndEnforcesPerDeviceCaps() {
        val frames = mutableListOf<ByteArray>()
        val tx = BleTxQueue<String> { _, frame -> frames.add(frame) }
        assertEquals(5500, BleTxQueue.MAX_BLE_CHUNKS)
        assertEquals(64 * 1024, BleTxQueue.MAX_BLE_MESSAGE_SIZE)

        // 64 KiB at MTU 23 (12 payload bytes/chunk) is 5462 chunks <= 5500.
        val maxPayload = ByteArray(64 * 1024)
        tx.enqueue("dev1", 0, maxPayload, 23).getOrThrow()
        val totalChunks = (frames[0][6].toInt() and 0xff) or ((frames[0][7].toInt() and 0xff) shl 8)
        assertEquals(5462, totalChunks)

        // Over 64 KiB and empty payloads are rejected.
        assertTrue(tx.enqueue("dev2", 1, ByteArray(64 * 1024 + 1), 517).isFailure)
        assertTrue(tx.enqueue("dev2", 2, ByteArray(0), 517).isFailure)

        // Per-device byte cap prevents dev1 from consuming dev2's share of the 128 KiB pool.
        val fullErr = tx.enqueue("dev1", 3, byteArrayOf(1), 23)
        assertTrue(fullErr.isFailure)
        assertFalse(fullErr.exceptionOrNull()!!.message!!.contains("dev1"))
        tx.enqueue("dev2", 4, ByteArray(40 * 1024), 517).getOrThrow()
        assertTrue(tx.enqueue("dev2", 5, ByteArray(25 * 1024), 517).isFailure)
        tx.enqueue("dev2", 6, ByteArray(24 * 1024), 517).getOrThrow()

        // Per-device transfer count cap remains 4.
        tx.clearAll()
        repeat(4) { tx.enqueue("dev1", it, byteArrayOf(1), 23).getOrThrow() }
        assertTrue(tx.enqueue("dev1", 5, byteArrayOf(1), 23).isFailure)
        tx.enqueue("dev2", 0, byteArrayOf(1), 23).getOrThrow()
        tx.complete("dev1", true)
        tx.enqueue("dev1", 5, byteArrayOf(1), 23).getOrThrow()
    }

    @Test
    fun perFrameTimeoutEvictsOnlyStalledDeviceAndReleasesBytes() {
        var now = 1_000L
        val tx = BleTxQueue<Int>(nowMs = { now }, frameTimeoutMs = 10_000L) { _, _ -> true }
        assertNull(tx.nextTimeoutDelayMs())

        tx.enqueue(1, 1, ByteArray(64 * 1024), 23).getOrThrow()
        now = 5_000L
        tx.enqueue(2, 2, ByteArray(64 * 1024), 23).getOrThrow()
        assertEquals(6_000L, tx.nextTimeoutDelayMs())

        // Device 2 makes progress at t=9_000, resetting only its own frame timer.
        now = 9_000L
        tx.complete(2, true)
        assertEquals(2_000L, tx.nextTimeoutDelayMs())
        assertTrue(tx.evictExpired().isEmpty())

        // At t=11_000, device 1 stalls out and its 64 KiB budget returns to the pool.
        now = 11_000L
        assertEquals(listOf(1), tx.evictExpired())
        assertEquals(8_000L, tx.nextTimeoutDelayMs())
        tx.enqueue(3, 3, ByteArray(64 * 1024), 517).getOrThrow()

        // Enqueue also evicts expired devices before checking capacity.
        now = 25_000L
        tx.enqueue(4, 4, ByteArray(64 * 1024), 517).getOrThrow()
        tx.enqueue(5, 5, ByteArray(64 * 1024), 517).getOrThrow()
    }

    @Test
    fun minimumMtuAndLastChunkWaitForCompletion() {
        val frames = mutableListOf<ByteArray>()
        val tx = BleTxQueue<Int> { _, frame -> frames.add(frame) }
        val payload = ByteArray(13) { it.toByte() }
        tx.enqueue(1, 0x12345678, payload, 23).getOrThrow()
        tx.enqueue(1, 2, byteArrayOf(42), 23).getOrThrow()
        assertEquals(1, frames.size)
        assertArrayEquals(byteArrayOf(120, 86, 52, 18, 0, 0, 2, 0) + payload.take(12), frames[0])
        tx.complete(1, true)
        assertEquals(2, frames.size)
        assertArrayEquals(byteArrayOf(120, 86, 52, 18, 1, 0, 2, 0, 12), frames[1])
        tx.complete(1, true)
        assertArrayEquals(byteArrayOf(2, 0, 0, 0, 0, 0, 1, 0, 42), frames[2])
    }

    @Test
    fun failedChunkAbortsOnlyItsTransferAndDisconnectDropsRemainingFrames() {
        val ids = mutableListOf<Int>()
        val tx = BleTxQueue<Int> { _, frame ->
            ids.add(frame[0].toInt())
            ids.size != 2
        }
        for (id in 1..3) tx.enqueue(1, id, ByteArray(40), 23).getOrThrow()
        tx.complete(1, true)
        assertEquals(listOf(1, 1, 2), ids)
        tx.clear(1)
        tx.complete(1, true)
        tx.enqueue(1, 4, ByteArray(40), 23).getOrThrow()
        tx.complete(1, false)
        tx.enqueue(1, 5, ByteArray(40), 23).getOrThrow()
        assertEquals(listOf(1, 1, 2, 4, 5), ids)
    }

    @Test
    fun concurrentEnqueueAndCompletionNeverDoubleSubmit() {
        val frames = mutableListOf<Int>()
        val tx = BleTxQueue<Int> { _, frame -> frames.add(frame[0].toInt()) }
        tx.enqueue(1, 1, ByteArray(24), 23).getOrThrow()
        val start = CountDownLatch(1)
        val callback = thread { start.await(); tx.complete(1, true) }
        val sender = thread { start.await(); tx.enqueue(1, 2, ByteArray(12), 23).getOrThrow() }
        start.countDown()
        callback.join()
        sender.join()
        assertEquals(listOf(1, 1), frames)
        tx.complete(1, true)
        assertEquals(listOf(1, 1, 2), frames)
    }
}
