package dev.passhkey.plugin

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** A nonempty device queue owns one outstanding notification, including the last frame. */
internal class BleTxQueue<D>(
    private val nowMs: () -> Long = { System.nanoTime() / 1_000_000L },
    private val frameTimeoutMs: Long = DEFAULT_FRAME_TIMEOUT_MS,
    private val notify: (D, ByteArray) -> Boolean,
) {
    private class Transfer(val id: Int, val payload: ByteArray, val capacity: Int) {
        val chunks = (payload.size + capacity - 1) / capacity
        var seq = 0

        fun nextFrame(): ByteArray {
            val index = seq++
            val start = index * capacity
            val length = minOf(capacity, payload.size - start)
            return ByteBuffer.allocate(8 + length).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(id).putShort(index.toShort()).putShort(chunks.toShort())
                .put(payload, start, length).array()
        }
    }

    private class DeviceQueue {
        val transfers = ArrayDeque<Transfer>()
        var bytes = 0
        var lastSentAtMs = 0L
    }

    private val queues = mutableMapOf<D, DeviceQueue>()
    private var pendingBytes = 0

    @Synchronized
    fun enqueue(device: D, id: Int, payload: ByteArray, mtu: Int): Result<Unit> {
        if (payload.isEmpty() || payload.size > MAX_BLE_MESSAGE_SIZE) {
            return Result.failure(
                IllegalArgumentException("BLE payload size ${payload.size} out of bounds (1..$MAX_BLE_MESSAGE_SIZE)"),
            )
        }
        // With 251-byte data length, 495 + ATT (3) + L2CAP (4) fits two link packets.
        val transfer = Transfer(id, payload, (mtu - 3).coerceIn(20, 495) - 8)
        if (transfer.chunks > MAX_BLE_CHUNKS) {
            return Result.failure(
                IllegalStateException("BLE chunk count ${transfer.chunks} exceeds protocol max $MAX_BLE_CHUNKS"),
            )
        }
        evictExpiredLocked(nowMs())
        val existing = queues[device]
        if (existing != null) {
            if (existing.transfers.size >= MAX_TX_PENDING_TRANSFERS ||
                existing.bytes + payload.size > MAX_DEVICE_TX_BYTES
            ) {
                return Result.failure(IllegalStateException("BLE response queue full for device"))
            }
        }
        if (pendingBytes + payload.size > MAX_AGGREGATE_TX_BYTES) {
            return Result.failure(IllegalStateException("BLE response queue full"))
        }
        val queue = existing ?: DeviceQueue().also { queues[device] = it }
        pendingBytes += payload.size
        queue.bytes += payload.size
        queue.transfers.addLast(transfer)
        if (queue.transfers.size == 1 && !submit(device, queue)) {
            return Result.failure(IllegalStateException("BLE notification rejected"))
        }
        return Result.success(Unit)
    }

    @Synchronized
    fun complete(device: D, success: Boolean) {
        val queue = queues[device] ?: return
        if (!success) return clear(device)
        val head = queue.transfers.first()
        if (head.seq == head.chunks) {
            val removed = queue.transfers.removeFirst().payload.size
            queue.bytes -= removed
            pendingBytes -= removed
        }
        submit(device, queue)
    }

    @Synchronized
    fun evictExpired(): List<D> = evictExpiredLocked(nowMs())

    @Synchronized
    fun nextTimeoutDelayMs(): Long? {
        if (queues.isEmpty()) return null
        val now = nowMs()
        var minDelay = Long.MAX_VALUE
        for (queue in queues.values) {
            val remaining = (frameTimeoutMs - (now - queue.lastSentAtMs)).coerceAtLeast(0L)
            if (remaining < minDelay) minDelay = remaining
        }
        return minDelay
    }

    private fun evictExpiredLocked(now: Long): List<D> {
        if (queues.isEmpty()) return emptyList()
        var evicted: MutableList<D>? = null
        val iterator = queues.entries.iterator()
        while (iterator.hasNext()) {
            val (device, queue) = iterator.next()
            if (now - queue.lastSentAtMs >= frameTimeoutMs) {
                iterator.remove()
                pendingBytes -= queue.bytes
                (evicted ?: mutableListOf<D>().also { evicted = it }).add(device)
            }
        }
        return evicted ?: emptyList()
    }

    private fun submit(device: D, queue: DeviceQueue): Boolean {
        while (queue.transfers.isNotEmpty()) {
            if (notify(device, queue.transfers.first().nextFrame())) {
                queue.lastSentAtMs = nowMs()
                return true
            }
            val removed = queue.transfers.removeFirst().payload.size
            queue.bytes -= removed
            pendingBytes -= removed
        }
        queues.remove(device)
        return false
    }

    @Synchronized
    fun clear(device: D) {
        val queue = queues.remove(device) ?: return
        pendingBytes -= queue.bytes
    }

    @Synchronized
    fun clearAll() {
        queues.clear()
        pendingBytes = 0
    }

    internal companion object {
        const val MAX_TX_PENDING_TRANSFERS = 4
        const val MAX_BLE_MESSAGE_SIZE = 64 * 1024
        const val MAX_DEVICE_TX_BYTES = 64 * 1024
        const val MAX_AGGREGATE_TX_BYTES = 128 * 1024
        // Covers 64 KiB at minimum ATT MTU 23 (12 payload bytes/frame -> 5462 chunks).
        const val MAX_BLE_CHUNKS = 5500
        const val DEFAULT_FRAME_TIMEOUT_MS = 10_000L
    }
}
