package dev.passhkey.plugin

import android.Manifest
import android.annotation.SuppressLint
import android.app.Notification
import android.app.Service
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.BluetoothLeAdvertiser
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.ParcelUuid
import android.os.SystemClock
import android.util.Base64
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

private class DeviceWriteRateWindow {
    var windowStartMs: Long = 0L
    var count: Int = 0
}

private data class PreparedWriteBuffer(
    val stream: ByteArrayOutputStream = ByteArrayOutputStream(),
    var lastUpdatedMs: Long = SystemClock.elapsedRealtime(),
)

/**
 * BLE GATT peripheral server foreground service.
 *
 * Pre-JNI bounds enforced natively:
 * - Contiguous-offset, per-device, aggregate, and idle-timeout limits on ATT prepared writes
 * - Bounded per-device response queues streamed one frame at a time via `onNotificationSent`
 * - Bounded serial RX dispatch outside `GattCallback`'s monitor so crypto/I/O cannot ANR `closeRadio`
 * - Per-connection response routing to the originating `BluetoothDevice`
 */
class BleGattService : Service() {
    @Volatile private var gattCallback: GattCallback? = null
    @Volatile private var gattServer: BluetoothGattServer? = null
    private var serviceReady = false
    private var advertiseCallback: Advertising? = null
    @Volatile private var responseChar: BluetoothGattCharacteristic? = null
    private val subscribedDevices = CopyOnWriteArraySet<BluetoothDevice>()
    private val connectedDevices = CopyOnWriteArraySet<BluetoothDevice>()
    private val deviceMtus = ConcurrentHashMap<BluetoothDevice, Int>()
    private val preparedWrites = ConcurrentHashMap<BluetoothDevice, PreparedWriteBuffer>()
    private val tx = BleTxQueue(
        nowMs = SystemClock::elapsedRealtime,
        notify = ::notifyFrame,
    )
    private val writeRateWindows = ConcurrentHashMap<BluetoothDevice, DeviceWriteRateWindow>()
    private val pendingPreparedWriteBytes = AtomicInteger(0)
    private val pendingRxFrames = AtomicInteger(0)
    private val pendingRxBytes = AtomicInteger(0)
    private val lastLogMs = ConcurrentHashMap<String, Long>()
    private val rxExecutor = ThreadPoolExecutor(
        1,
        1,
        0L,
        TimeUnit.MILLISECONDS,
        // Reserve extra capacity beyond MAX_RX_QUEUE_FRAMES so disconnect notices stay ordered.
        ArrayBlockingQueue(MAX_RX_QUEUE_FRAMES + MAX_TRACKED_DEVICES * 2),
        { runnable -> Thread(runnable, "passhkey-ble-rx").apply { isDaemon = true } },
    )
    private val mainHandler = Handler(Looper.getMainLooper())
    private var config: Configuration? = null

    private class Configuration(args: JSONObject) {
        val service: UUID = UUID.fromString(args.getString("serviceUuid"))
        val request: UUID = UUID.fromString(args.getString("requestCharUuid"))
        val response: UUID = UUID.fromString(args.getString("responseCharUuid"))
        val advertise: Boolean = args.getBoolean("advertise")
    }

    private val adapterReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR)) {
                BluetoothAdapter.STATE_TURNING_OFF, BluetoothAdapter.STATE_OFF -> closeRadio()
                BluetoothAdapter.STATE_ON -> refreshRadio()
            }
        }
    }

    private val refresh = Runnable {
        // Recover even if the stack never delivered a registration/start callback.
        if (!serviceReady) closeRadio()
        refreshRadio()
    }

    private val txTimeoutCheck = object : Runnable {
        override fun run() {
            val evicted = tx.evictExpired()
            if (evicted.isNotEmpty()) {
                logThrottled(Log.WARN, "tx_timeout") {
                    "BLE TX frame timeout; dropped ${evicted.size} stalled device queue(s)"
                }
            }
            scheduleTxTimeoutCheck()
        }
    }

    private fun scheduleRefresh(delayMs: Long) {
        mainHandler.removeCallbacks(refresh)
        mainHandler.postDelayed(refresh, delayMs)
    }

    private fun scheduleTxTimeoutCheck() {
        mainHandler.removeCallbacks(txTimeoutCheck)
        val delay = tx.nextTimeoutDelayMs() ?: return
        mainHandler.postDelayed(txTimeoutCheck, delay.coerceAtLeast(50L))
    }

    private fun logThrottled(priority: Int, key: String, message: () -> String) {
        val now = SystemClock.elapsedRealtime()
        var allow = false
        lastLogMs.compute(key) { _, prev ->
            if (prev == null || now - prev >= LOG_THROTTLE_MS) {
                allow = true
                now
            } else {
                prev
            }
        }
        if (allow) Log.println(priority, TAG, message())
    }

    private fun findTargetDevice(targetAddr: String?): BluetoothDevice? {
        if (targetAddr.isNullOrBlank()) return null
        return subscribedDevices.firstOrNull { it.address.equals(targetAddr, ignoreCase = true) }
            ?: connectedDevices.firstOrNull { it.address.equals(targetAddr, ignoreCase = true) }
    }

    @SuppressLint("MissingPermission")
    private fun sendGattResponse(
        device: BluetoothDevice,
        requestId: Int,
        status: Int,
        offset: Int,
        value: ByteArray?,
    ) {
        synchronized(tx) {
            gattServer?.sendResponse(device, requestId, status, offset, value)
        }
    }

    private fun tryReserve(counter: AtomicInteger, delta: Int, limit: Int): Boolean {
        while (true) {
            val cur = counter.get()
            if (delta < 0 || cur > limit - delta) return false
            if (counter.compareAndSet(cur, cur + delta)) return true
        }
    }

    private fun release(counter: AtomicInteger, delta: Int) {
        if (delta <= 0) return
        counter.updateAndGet { (it - delta).coerceAtLeast(0) }
    }

    private fun enqueueRxFrame(frame: ByteArray, deviceAddr: String) {
        if (!tryReserve(pendingRxFrames, 1, MAX_RX_QUEUE_FRAMES)) {
            logThrottled(Log.WARN, "rx_drop") { "BLE RX frame queue full; dropping frame from ${redactAddr(deviceAddr)}" }
            return
        }
        if (!tryReserve(pendingRxBytes, frame.size, MAX_RX_QUEUE_BYTES)) {
            release(pendingRxFrames, 1)
            logThrottled(Log.WARN, "rx_drop") { "BLE RX byte cap reached; dropping frame from ${redactAddr(deviceAddr)}" }
            return
        }
        try {
            rxExecutor.execute {
                try {
                    PasshkeyPlugin.emitBleFrame(Base64.encodeToString(frame, Base64.NO_WRAP), deviceAddr)
                } finally {
                    release(pendingRxBytes, frame.size)
                    release(pendingRxFrames, 1)
                }
            }
        } catch (_: RejectedExecutionException) {
            release(pendingRxBytes, frame.size)
            release(pendingRxFrames, 1)
            logThrottled(Log.WARN, "rx_drop") { "BLE RX executor rejected frame from ${redactAddr(deviceAddr)}" }
        }
    }

    private fun enqueueDisconnected(deviceAddr: String) {
        try {
            rxExecutor.execute { PasshkeyPlugin.emitBleDisconnected(deviceAddr) }
        } catch (_: RejectedExecutionException) {
            Thread({ PasshkeyPlugin.emitBleDisconnected(deviceAddr) }, "passhkey-ble-disc")
                .apply { isDaemon = true }
                .start()
        }
    }

    private fun evictIdlePreparedWrites(nowMs: Long) {
        val iterator = preparedWrites.entries.iterator()
        while (iterator.hasNext()) {
            val (_, buf) = iterator.next()
            val removedBytes = synchronized(buf) {
                if (nowMs - buf.lastUpdatedMs > PREPARED_WRITE_IDLE_MS) {
                    val size = buf.stream.size()
                    buf.stream.reset()
                    size
                } else {
                    -1
                }
            }
            if (removedBytes >= 0) {
                iterator.remove()
                release(pendingPreparedWriteBytes, removedBytes)
            }
        }
    }

    private fun clearDevicePreparedWrite(device: BluetoothDevice): ByteArray? {
        val buf = preparedWrites.remove(device) ?: return null
        val bytes = synchronized(buf) {
            val data = buf.stream.toByteArray()
            buf.stream.reset()
            data
        }
        release(pendingPreparedWriteBytes, bytes.size)
        return bytes
    }

    private fun allowWriteRate(device: BluetoothDevice, nowMs: Long): Boolean {
        val win = writeRateWindows.computeIfAbsent(device) { DeviceWriteRateWindow() }
        synchronized(win) {
            if (nowMs - win.windowStartMs >= WRITE_RATE_WINDOW_MS) {
                win.windowStartMs = nowMs
                win.count = 1
                return true
            }
            if (win.count >= MAX_WRITES_PER_WINDOW) return false
            win.count += 1
            return true
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        // ACTION_STATE_CHANGED is protected and sent by the Bluetooth process, not system_server.
        ContextCompat.registerReceiver(
            this, adapterReceiver, IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED), ContextCompat.RECEIVER_EXPORTED,
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Always promote before any early stopSelf so startForegroundService callers never hit
        // ForegroundServiceDidNotStartInTimeException when stop() races startup.
        NotificationSettings.register(this)
        val promoted = try {
            startForeground(
                FOREGROUND_ID,
                buildForegroundNotification(),
                ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE,
            )
            true
        } catch (e: RuntimeException) {
            // Android may withdraw foreground eligibility between startForegroundService and promotion.
            Log.w(TAG, "Could not promote BLE service (${e.javaClass.simpleName})")
            false
        }
        val nextConfig = synchronized(Companion) {
            val pending = pendingStart
            pendingStart = null
            if (!promoted || pending == null || !PasshkeyPlugin.nativeRuntimeReady) {
                if (activeInstance === this) activeInstance = null
                null
            } else {
                activeInstance = this
                pending
            }
        }
        if (nextConfig == null) {
            if (promoted) stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf(startId)
            return START_NOT_STICKY
        }
        configure(nextConfig)
        return START_NOT_STICKY
    }

    private fun configure(next: Configuration) {
        val prev = config
        if (prev != null && (prev.service != next.service || prev.request != next.request || prev.response != next.response)) {
            closeRadio()
        }
        config = next
        refreshRadio()
    }

    @SuppressLint("MissingPermission")
    private fun refreshRadio() {
        val current = config ?: return
        val manager = getSystemService(BluetoothManager::class.java)
        try {
            val adapter = manager.adapter ?: return
            if (!adapter.isEnabled) return closeRadio()
            if (!current.advertise) {
                mainHandler.removeCallbacks(refresh)
                stopAdvertising()
                return
            }
            if (gattServer == null) {
                if (!startGattServer(manager, current)) closeRadio()
                scheduleRefresh(RETRY_MS)
                return
            }
            if (!serviceReady) {
                scheduleRefresh(RETRY_MS)
                return
            }
            if (advertiseCallback?.started == true) return
            stopAdvertising()
            scheduleRefresh(RETRY_MS)
            val advertiser = adapter.bluetoothLeAdvertiser ?: return
            startAdvertising(advertiser, current.service)
        } catch (e: RuntimeException) {
            Log.w(TAG, "BLE setup failed (${e.javaClass.simpleName})")
            closeRadio()
            scheduleRefresh(RETRY_MS)
        }
    }

    @SuppressLint("MissingPermission")
    private fun startGattServer(manager: BluetoothManager, current: Configuration): Boolean {
        val reqChar = BluetoothGattCharacteristic(
            current.request,
            BluetoothGattCharacteristic.PROPERTY_WRITE or BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
            BluetoothGattCharacteristic.PERMISSION_WRITE,
        )

        // Use ONLY PROPERTY_NOTIFY (not PROPERTY_INDICATE): Windows WinRT `btleplug` prefers
        // indications when PROPERTY_INDICATE is advertised, whereas we deliver via notifications.
        val respChar = BluetoothGattCharacteristic(
            current.response,
            BluetoothGattCharacteristic.PROPERTY_NOTIFY,
            BluetoothGattCharacteristic.PERMISSION_READ,
        )
        val cccd = BluetoothGattDescriptor(
            CCCD_UUID,
            BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE,
        )
        respChar.addDescriptor(cccd)

        val service = BluetoothGattService(current.service, BluetoothGattService.SERVICE_TYPE_PRIMARY)
        service.addCharacteristic(reqChar)
        service.addCharacteristic(respChar)

        val callback = GattCallback(current.request, current.response)
        val server = manager.openGattServer(this, callback) ?: return false
        synchronized(tx) {
            responseChar = respChar
            gattServer = server
            gattCallback = callback
        }
        return server.addService(service)
    }

    private inner class Advertising(val advertiser: BluetoothLeAdvertiser) : AdvertiseCallback() {
        var started = false

        @SuppressLint("MissingPermission")
        override fun onStartSuccess(settingsInEffect: AdvertiseSettings?) {
            if (advertiseCallback !== this || config?.advertise != true) {
                if (advertiseCallback === this) advertiseCallback = null
                stop()
                return
            }
            started = true
            mainHandler.removeCallbacks(refresh)
        }

        @SuppressLint("MissingPermission")
        fun stop() {
            try {
                advertiser.stopAdvertising(this)
            } catch (e: RuntimeException) {
                Log.w(TAG, "Could not stop BLE advertising (${e.javaClass.simpleName})")
            }
        }

        override fun onStartFailure(errorCode: Int) {
            if (advertiseCallback !== this) return
            Log.w(TAG, "BLE advertising failed errorCode=$errorCode")
            advertiseCallback = null
            if (config?.advertise == true) scheduleRefresh(RETRY_MS)
        }
    }

    private fun stopAdvertising() {
        val callback = advertiseCallback ?: return
        advertiseCallback = null
        callback.stop()
    }

    @SuppressLint("MissingPermission")
    private fun startAdvertising(adv: BluetoothLeAdvertiser, serviceUuid: UUID) {
        val callback = Advertising(adv)
        advertiseCallback = callback
        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
            .setConnectable(true)
            .setTimeout(0)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_HIGH)
            .build()
        val data = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .addServiceUuid(ParcelUuid(serviceUuid))
            .build()
        adv.startAdvertising(settings, data, callback)
    }

    /**
     * Queue a tagged binary BLE response payload for streaming delivery to `targetAddr`.
     * Generates one frame in flight at a time so post-quantum responses succeed at minimum
     * ATT MTU 23 while keeping memory bounded.
     */
    @SuppressLint("MissingPermission")
    fun sendResponsePayload(
        payloadB64: String,
        transferId: Int,
        targetAddr: String?,
    ): Result<Unit> {
        val payload = try {
            Base64.decode(payloadB64, Base64.NO_WRAP)
        } catch (e: Exception) {
            return Result.failure(IllegalArgumentException("invalid BLE payload base64: ${e.message}"))
        }
        if (payload.isEmpty() || payload.size > BleTxQueue.MAX_BLE_MESSAGE_SIZE) {
            return Result.failure(
                IllegalArgumentException(
                    "BLE payload size ${payload.size} out of bounds (1..${BleTxQueue.MAX_BLE_MESSAGE_SIZE})",
                ),
            )
        }
        val result = synchronized(tx) {
            val device = findTargetDevice(targetAddr)
                ?: return Result.failure(IllegalStateException("BLE target device is not connected"))
            tx.enqueue(device, transferId, payload, deviceMtus[device] ?: 23)
        }
        if (result.isSuccess) {
            mainHandler.post { scheduleTxTimeoutCheck() }
        }
        return result
    }

    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    private fun notifyFrame(device: BluetoothDevice, frame: ByteArray): Boolean = synchronized(tx) {
        val server = gattServer ?: return false
        val char = responseChar ?: return false
        val sent = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                server.notifyCharacteristicChanged(device, char, false, frame) == BluetoothStatusCodes.SUCCESS
            } else {
                // BleTxQueue serializes access to the shared legacy characteristic value.
                char.value = frame
                server.notifyCharacteristicChanged(device, char, false)
            }
        } catch (e: RuntimeException) {
            logThrottled(Log.WARN, "notify_failed") { "BLE notification failed (${e.javaClass.simpleName})" }
            return false
        }
        if (!sent) {
            logThrottled(Log.WARN, "notify_rejected") { "BLE notification rejected for ${redactAddr(device.address)}" }
        }
        sent
    }

    private fun handlePreparedWrite(
        device: BluetoothDevice,
        requestId: Int,
        responseNeeded: Boolean,
        offset: Int,
        value: ByteArray?,
        nowMs: Long,
    ) {
        fun respond(status: Int, data: ByteArray? = null) {
            if (responseNeeded) sendGattResponse(device, requestId, status, offset, data)
        }
        if (value == null || value.isEmpty() || offset < 0) {
            respond(BluetoothGatt.GATT_INVALID_OFFSET)
            return
        }
        if (!preparedWrites.containsKey(device) && preparedWrites.size >= MAX_PREPARED_WRITE_DEVICES) {
            respond(BluetoothGatt.GATT_FAILURE)
            return
        }
        val buf = preparedWrites.computeIfAbsent(device) { PreparedWriteBuffer() }
        val errorStatus: Int? = synchronized(buf) {
            val prevSize = buf.stream.size()
            if (offset == 0) {
                buf.stream.reset()
                release(pendingPreparedWriteBytes, prevSize)
            } else if (offset != prevSize) {
                return@synchronized BluetoothGatt.GATT_INVALID_OFFSET
            }
            val nextDeviceLen = buf.stream.size() + value.size
            if (nextDeviceLen > MAX_PREPARED_WRITE_BYTES ||
                !tryReserve(pendingPreparedWriteBytes, value.size, MAX_AGGREGATE_PREPARED_BYTES)
            ) {
                BluetoothGatt.GATT_INVALID_ATTRIBUTE_LENGTH
            } else {
                buf.stream.write(value)
                buf.lastUpdatedMs = nowMs
                null
            }
        }
        if (errorStatus != null) {
            clearDevicePreparedWrite(device)
            respond(errorStatus)
            return
        }
        respond(BluetoothGatt.GATT_SUCCESS, value)
    }

    // Lock order is strictly GattCallback -> tx; never acquire GattCallback while holding tx.
    private inner class GattCallback(val request: UUID, val response: UUID) : BluetoothGattServerCallback() {
        override fun onServiceAdded(status: Int, service: BluetoothGattService) {
            mainHandler.post {
                if (gattCallback !== this) return@post
                if (status != BluetoothGatt.GATT_SUCCESS) {
                    Log.w(TAG, "BLE service registration failed status=$status")
                    closeRadio()
                    if (config?.advertise == true) scheduleRefresh(RETRY_MS)
                    return@post
                }
                serviceReady = true
                refreshRadio()
            }
        }

        @SuppressLint("MissingPermission")
        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
            var disconnectedAddr: String? = null
            synchronized(this) {
                if (gattCallback !== this) return
                logThrottled(Log.DEBUG, "conn_state") {
                    "onConnectionStateChange peer=${redactAddr(device.address)} status=$status newState=$newState"
                }
                if (newState == BluetoothProfile.STATE_CONNECTED) {
                    if (!connectedDevices.contains(device) && connectedDevices.size >= MAX_TRACKED_DEVICES) {
                        logThrottled(Log.WARN, "conn_cap") {
                            "rejecting BLE connection above cap peer=${redactAddr(device.address)}"
                        }
                        synchronized(tx) {
                            runCatching { gattServer?.cancelConnection(device) }
                        }
                        return
                    }
                    connectedDevices.add(device)
                    // A preference, not a requirement: the central can retain 1M.
                    // Request once per connection, not on every message.
                    try {
                        if (getSystemService(BluetoothManager::class.java).adapter?.isLe2MPhySupported == true) {
                            synchronized(tx) {
                                gattServer?.setPreferredPhy(
                                    device,
                                    BluetoothDevice.PHY_LE_2M_MASK,
                                    BluetoothDevice.PHY_LE_2M_MASK,
                                    BluetoothDevice.PHY_OPTION_NO_PREFERRED,
                                )
                            }
                        }
                    } catch (_: RuntimeException) {
                        logThrottled(Log.DEBUG, "phy_pref") { "2M PHY preference unavailable" }
                    }
                } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                    synchronized(tx) {
                        connectedDevices.remove(device)
                        subscribedDevices.remove(device)
                        deviceMtus.remove(device)
                        tx.clear(device)
                    }
                    writeRateWindows.remove(device)
                    clearDevicePreparedWrite(device)
                    disconnectedAddr = device.address
                }
            }
            disconnectedAddr?.let(::enqueueDisconnected)
        }

        override fun onPhyUpdate(device: BluetoothDevice, txPhy: Int, rxPhy: Int, status: Int) {
            logThrottled(Log.DEBUG, "phy_update") { "PHY update tx=$txPhy rx=$rxPhy status=$status" }
        }

        @Synchronized
        override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
            if (gattCallback !== this) return
            logThrottled(Log.DEBUG, "mtu") { "onMtuChanged peer=${redactAddr(device.address)} mtu=$mtu" }
            if (connectedDevices.contains(device) || deviceMtus.size < MAX_TRACKED_DEVICES) {
                deviceMtus[device] = mtu
            }
        }

        override fun onNotificationSent(device: BluetoothDevice, status: Int) {
            synchronized(tx) {
                if (gattCallback !== this) return
                if (status != BluetoothGatt.GATT_SUCCESS) {
                    logThrottled(Log.WARN, "notify_sent_err") { "onNotificationSent failed status=$status" }
                }
                tx.complete(device, status == BluetoothGatt.GATT_SUCCESS)
            }
        }

        @Synchronized
        override fun onCharacteristicReadRequest(
            device: BluetoothDevice,
            requestId: Int,
            offset: Int,
            characteristic: BluetoothGattCharacteristic,
        ) {
            if (gattCallback !== this) return
            sendGattResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, ByteArray(0))
        }

        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            characteristic: BluetoothGattCharacteristic,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray?,
        ) {
            val accepted: ByteArray = synchronized(this) {
                if (gattCallback !== this) return
                if (characteristic.uuid != request) {
                    if (responseNeeded) {
                        sendGattResponse(device, requestId, BluetoothGatt.GATT_WRITE_NOT_PERMITTED, offset, null)
                    }
                    return
                }
                if (!connectedDevices.contains(device)) {
                    if (connectedDevices.size >= MAX_TRACKED_DEVICES) {
                        if (responseNeeded) {
                            sendGattResponse(device, requestId, BluetoothGatt.GATT_FAILURE, offset, null)
                        }
                        return
                    }
                    connectedDevices.add(device)
                }
                val nowMs = SystemClock.elapsedRealtime()
                if (!allowWriteRate(device, nowMs)) {
                    logThrottled(Log.WARN, "rate_limit") {
                        "BLE write rate limit exceeded peer=${redactAddr(device.address)}"
                    }
                    if (responseNeeded) {
                        sendGattResponse(device, requestId, BluetoothGatt.GATT_FAILURE, offset, null)
                    }
                    return
                }
                evictIdlePreparedWrites(nowMs)

                if (preparedWrite) {
                    handlePreparedWrite(device, requestId, responseNeeded, offset, value, nowMs)
                    return
                }
                if (offset != 0) {
                    if (responseNeeded) {
                        sendGattResponse(device, requestId, BluetoothGatt.GATT_INVALID_OFFSET, offset, null)
                    }
                    return
                }
                if (value == null || value.isEmpty() || value.size > MAX_SINGLE_WRITE_BYTES) {
                    if (value != null && value.size > MAX_SINGLE_WRITE_BYTES) {
                        logThrottled(Log.WARN, "oversized_write") {
                            "dropping oversized BLE write len=${value.size} peer=${redactAddr(device.address)}"
                        }
                    }
                    if (responseNeeded) {
                        sendGattResponse(
                            device,
                            requestId,
                            BluetoothGatt.GATT_INVALID_ATTRIBUTE_LENGTH,
                            offset,
                            null,
                        )
                    }
                    return
                }
                if (responseNeeded) {
                    sendGattResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, null)
                }
                // Infer negotiated ATT MTU if Android did not deliver onMtuChanged for an existing ACL link.
                val inferredMtu = value.size + 3
                deviceMtus.compute(device) { _, prev -> maxOf(prev ?: 23, inferredMtu) }
                value.copyOf()
            }
            enqueueRxFrame(accepted, device.address)
        }

        override fun onExecuteWrite(device: BluetoothDevice, requestId: Int, execute: Boolean) {
            val full: ByteArray = synchronized(this) {
                if (gattCallback !== this) return
                val data = clearDevicePreparedWrite(device)
                sendGattResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, 0, null)
                if (!execute || data == null || data.isEmpty() || data.size > MAX_PREPARED_WRITE_BYTES) {
                    return
                }
                logThrottled(Log.DEBUG, "exec_write") {
                    "onExecuteWrite peer=${redactAddr(device.address)} bytes=${data.size}"
                }
                data
            }
            enqueueRxFrame(full, device.address)
        }

        @Synchronized
        override fun onDescriptorReadRequest(
            device: BluetoothDevice,
            requestId: Int,
            offset: Int,
            descriptor: BluetoothGattDescriptor,
        ) {
            if (gattCallback !== this) return
            val bytes = if (descriptor.uuid == CCCD_UUID && subscribedDevices.contains(device)) {
                BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
            } else {
                BluetoothGattDescriptor.DISABLE_NOTIFICATION_VALUE
            }
            sendGattResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, bytes)
        }

        @Synchronized
        override fun onDescriptorWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            descriptor: BluetoothGattDescriptor,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray?,
        ) {
            if (gattCallback !== this) return
            if (descriptor.uuid != CCCD_UUID || descriptor.characteristic?.uuid != response) {
                if (responseNeeded) {
                    sendGattResponse(device, requestId, BluetoothGatt.GATT_WRITE_NOT_PERMITTED, offset, null)
                }
                return
            }
            if (preparedWrite) {
                if (responseNeeded) {
                    sendGattResponse(device, requestId, BluetoothGatt.GATT_REQUEST_NOT_SUPPORTED, offset, null)
                }
                return
            }
            if (offset != 0) {
                if (responseNeeded) {
                    sendGattResponse(device, requestId, BluetoothGatt.GATT_INVALID_OFFSET, offset, null)
                }
                return
            }
            if (value == null || value.size != 2) {
                if (responseNeeded) {
                    sendGattResponse(device, requestId, BluetoothGatt.GATT_INVALID_ATTRIBUTE_LENGTH, offset, null)
                }
                return
            }
            val enable = value.contentEquals(BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE) ||
                value.contentEquals(BluetoothGattDescriptor.ENABLE_INDICATION_VALUE)
            logThrottled(Log.DEBUG, "cccd") { "CCCD write peer=${redactAddr(device.address)} enable=$enable" }
            if (enable) {
                if (!subscribedDevices.contains(device) && subscribedDevices.size >= MAX_TRACKED_DEVICES) {
                    if (responseNeeded) {
                        sendGattResponse(device, requestId, BluetoothGatt.GATT_FAILURE, offset, null)
                    }
                    return
                }
                subscribedDevices.add(device)
            } else {
                subscribedDevices.remove(device)
            }
            if (responseNeeded) {
                sendGattResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, null)
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun closeRadio() {
        mainHandler.removeCallbacks(refresh)
        mainHandler.removeCallbacks(txTimeoutCheck)
        stopAdvertising()
        serviceReady = false
        // Retire the old callback before reopening: Binder can still deliver events after close().
        gattCallback?.let { callback -> synchronized(callback) { gattCallback = null } }
        val disconnected: Set<BluetoothDevice>
        synchronized(tx) {
            disconnected = connectedDevices + subscribedDevices
            tx.clearAll()
            subscribedDevices.clear()
            connectedDevices.clear()
            deviceMtus.clear()
            responseChar = null
            val server = gattServer
            gattServer = null
            if (server != null) {
                try {
                    server.close()
                } catch (e: RuntimeException) {
                    Log.w(TAG, "Could not close BLE server (${e.javaClass.simpleName})")
                }
            }
        }
        writeRateWindows.clear()
        preparedWrites.clear()
        pendingPreparedWriteBytes.set(0)
        for (device in disconnected) enqueueDisconnected(device.address)
    }

    override fun onDestroy() {
        synchronized(Companion) {
            if (activeInstance === this) activeInstance = null
        }
        unregisterReceiver(adapterReceiver)
        closeRadio()
        rxExecutor.shutdown()
        super.onDestroy()
    }

    private fun buildForegroundNotification(): Notification {
        return NotificationCompat.Builder(this, NotificationSettings.KEEPALIVE)
            .setContentTitle("Passhkey BLE ready")
            .setContentText("Listening for local Bluetooth SSH signing requests")
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setOngoing(true)
            .build()
    }

    companion object {
        private const val TAG = "PasshkeyBle"
        private const val RETRY_MS = 10_000L
        private const val LOG_THROTTLE_MS = 5_000L
        private val CCCD_UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
        private val logSalt = ByteArray(16).also { SecureRandom().nextBytes(it) }

        internal const val FOREGROUND_ID = 1001

        // Native pre-JNI memory & DoS bounds.
        private const val MAX_TRACKED_DEVICES = 16
        private const val WRITE_RATE_WINDOW_MS = 1_000L
        private const val MAX_WRITES_PER_WINDOW = 1024
        private const val MAX_SINGLE_WRITE_BYTES = 1024
        private const val MAX_PREPARED_WRITE_BYTES = 32 * 1024
        private const val MAX_AGGREGATE_PREPARED_BYTES = 64 * 1024
        private const val MAX_PREPARED_WRITE_DEVICES = 4
        private const val PREPARED_WRITE_IDLE_MS = 15_000L
        private const val MAX_RX_QUEUE_FRAMES = 512
        private const val MAX_RX_QUEUE_BYTES = 256 * 1024

        @Volatile
        var activeInstance: BleGattService? = null
            private set

        internal val requiredPermissions = listOf(
            Manifest.permission.BLUETOOTH_ADVERTISE,
            Manifest.permission.BLUETOOTH_CONNECT,
        )

        // Coalesce configuration changes during startup.
        private var pendingStart: Configuration? = null

        private fun redactAddr(addr: String?): String {
            if (addr.isNullOrBlank()) return "<none>"
            val md = MessageDigest.getInstance("SHA-256")
            md.update(logSalt)
            md.update(addr.uppercase(Locale.ROOT).toByteArray(Charsets.UTF_8))
            val digest = md.digest()
            return buildString(8) {
                for (i in 0 until 4) append("%02x".format(digest[i]))
            }
        }

        @Synchronized
        internal fun isRunning(): Boolean = activeInstance != null || pendingStart != null

        @Synchronized
        internal fun stop(context: Context) {
            context.stopService(Intent(context, BleGattService::class.java))
            activeInstance = null
            pendingStart = null
        }

        @Synchronized
        internal fun startOrUpdate(context: Context, args: JSONObject) {
            check(requiredPermissions.all { context.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }) {
                "Enable Bluetooth in Passhkey settings and allow Nearby devices"
            }
            val config = Configuration(args)
            val service = activeInstance
            if (service == null) {
                if (pendingStart == null) {
                    val intent = Intent(context, BleGattService::class.java)
                    checkNotNull(context.startForegroundService(intent)) { "BLE service unavailable" }
                }
                pendingStart = config
            } else {
                service.mainHandler.post {
                    if (activeInstance === service) service.configure(config)
                }
            }
        }
    }
}
