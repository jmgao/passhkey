//! Cross-platform Bluetooth LE GATT Central transport using `btleplug` (Linux/macOS/Windows).
//!
//! One GATT characteristic pair carries the pairing TLS handshake, encrypted
//! acknowledgment and PairComplete on a single link, as well as the separate
//! post-pairing `KeySync` / `SignRequest` / `CancelRequest` channel.
//!
//! On Windows, uses WinRT `GetGattServicesForUuidWithCacheModeAsync` directly after scanning so
//! GATT discovery queries ONLY the Passhkey service & its 2 characteristics instead of enumerating
//! every Android system service (~10x faster connect/discover).

use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use btleplug::api::{
    Central, CentralEvent, Manager as _, Peripheral as _, RetrievePeripheralsOptions, ScanFilter,
    WriteType,
};
#[cfg(not(target_os = "windows"))]
use btleplug::api::{CharPropFlags, Characteristic, ConnectionParameterPreset};
use btleplug::platform::{Adapter, Manager, Peripheral, PeripheralId};
use futures_util::{Stream, StreamExt};
use passhkey_protocol::ble::{
    BleReassembler, BleWireKind, MAX_BLE_CHUNK_SIZE, PASSHKEY_REQUEST_CHAR_UUID,
    PASSHKEY_RESPONSE_CHAR_UUID, PASSHKEY_SERVICE_UUID, chunk_message, tag_ble_message,
    untag_ble_message,
};
use passhkey_protocol::channel::data_route;
use passhkey_protocol::envelope::PasshkeyEnvelope;
use passhkey_protocol::pairing::{AgentPairHello, PairFlight};
use tracing::{info, warn};
use uuid::Uuid;

use crate::pairing_flow::is_rejected_pair_flight;
use crate::state::PairedPhone;
use crate::transport::{BoxFuture, Exchange, NotDispatched, PhoneTransport};
use crate::util::sanitize_log_str;

const BLE_CONNECT_TIMEOUT: Duration =
    Duration::from_secs(if cfg!(target_os = "windows") { 12 } else { 8 });
const BLE_SUBSCRIBE_TIMEOUT: Duration = Duration::from_secs(10);
const BLE_HELLO_REPLY_TIMEOUT: Duration = Duration::from_secs(4);
const PAIRING_PEER_HELLO_TIMEOUT: Duration = Duration::from_secs(15);
const PAIRING_PEER_COOLDOWN: Duration = Duration::from_secs(5);

#[derive(Debug)]
struct WinrtUnreachable;

impl std::fmt::Display for WinrtUnreachable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WinRT GATT service unreachable")
    }
}

// One cold Windows service lookup can outlast the entire scan budget.
// Give explicit syncs and signatures a fresh scan before any application
// write. The original coordinator deadline and cancellation still apply.
async fn initial_connection<T, F>(exchange: Exchange, mut connect: impl FnMut() -> F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    let result = match connect().await {
        Err(e)
            if matches!(exchange, Exchange::Sign | Exchange::Sync { .. })
                && e.is::<WinrtUnreachable>() =>
        {
            info!("WinRT BLE service unreachable; retrying connection with a fresh scan budget");
            connect().await
        }
        result => result,
    };
    result.context(NotDispatched)
}

type BleNotifStream = Pin<Box<dyn Stream<Item = Vec<u8>> + Send>>;

#[cfg(not(target_os = "windows"))]
struct GattLink {
    peripheral: Peripheral,
    subscription: Option<Characteristic>,
    runtime: Option<tokio::runtime::Handle>,
}

// BlueZ Disconnect tears down the physical link, including sessions on
// other D-Bus connections. Don't let a losing flight close its successor.
#[cfg(target_os = "linux")]
static BLUEZ_LINKS: std::sync::LazyLock<tokio::sync::Mutex<HashMap<PeripheralId, usize>>> =
    std::sync::LazyLock::new(Default::default);

#[cfg(not(target_os = "windows"))]
impl GattLink {
    fn close(&mut self) -> Option<tokio::task::JoinHandle<()>> {
        let runtime = self.runtime.take()?;
        let peripheral = self.peripheral.clone();
        let subscription = self.subscription.take();
        Some(runtime.spawn(async move {
            if let Some(characteristic) = subscription {
                let _ = tokio::time::timeout(
                    Duration::from_secs(1),
                    peripheral.unsubscribe(&characteristic),
                )
                .await;
            }
            #[cfg(target_os = "linux")]
            let mut links = BLUEZ_LINKS.lock().await;
            #[cfg(target_os = "linux")]
            {
                let id = peripheral.id();
                let count = links.get_mut(&id).expect("registered BlueZ link");
                *count -= 1;
                if *count > 0 {
                    return;
                }
                links.remove(&id);
            }
            let _ = tokio::time::timeout(Duration::from_secs(2), peripheral.disconnect()).await;
        }))
    }
}

#[cfg(not(target_os = "windows"))]
impl Drop for GattLink {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(not(target_os = "windows"))]
struct LiveBleConn {
    link: GattLink,
    req_char: Characteristic,
    resp_char: Characteristic,
    resp_uuid: Uuid,
}

#[cfg(not(target_os = "windows"))]
impl LiveBleConn {
    async fn connect(
        peripheral: Peripheral,
        _service_uuid: Uuid,
        req_uuid: Uuid,
        resp_uuid: Uuid,
    ) -> Result<(Self, u128, u128)> {
        let t_conn = tokio::time::Instant::now();
        #[cfg(target_os = "linux")]
        {
            *BLUEZ_LINKS.lock().await.entry(peripheral.id()).or_default() += 1;
        }
        let link = GattLink {
            peripheral,
            subscription: None,
            runtime: Some(tokio::runtime::Handle::current()),
        };
        let peripheral = &link.peripheral;
        if !peripheral.is_connected().await.unwrap_or(false) {
            peripheral.connect().await.context("BLE connect")?;
        }
        let connect_ms = t_conn.elapsed().as_millis();
        let _ = peripheral
            .request_connection_parameters(ConnectionParameterPreset::ThroughputOptimized)
            .await;

        let t_disc = tokio::time::Instant::now();
        peripheral
            .discover_services()
            .await
            .context("BLE discover_services")?;
        let discover_ms = t_disc.elapsed().as_millis();

        let chars = peripheral.characteristics();
        let req_char = chars
            .iter()
            .find(|c| c.uuid == req_uuid)
            .cloned()
            .ok_or_else(|| anyhow!("Passhkey REQUEST characteristic missing"))?;
        let resp_char = chars
            .iter()
            .find(|c| c.uuid == resp_uuid)
            .cloned()
            .ok_or_else(|| anyhow!("Passhkey RESPONSE characteristic missing"))?;
        Ok((
            Self {
                link,
                req_char,
                resp_char,
                resp_uuid,
            },
            connect_ms,
            discover_ms,
        ))
    }

    fn mtu(&self) -> u16 {
        self.link.peripheral.mtu()
    }

    async fn is_connected(&self) -> bool {
        self.link.peripheral.is_connected().await.unwrap_or(false)
    }

    fn supports_commands(&self) -> bool {
        self.req_char
            .properties
            .contains(CharPropFlags::WRITE_WITHOUT_RESPONSE)
    }

    async fn write_chunk(&self, frame: &[u8], mode: WriteType) -> Result<()> {
        self.link
            .peripheral
            .write(&self.req_char, frame, mode)
            .await
            .context("BLE characteristic write")
    }

    async fn subscribe(&mut self) -> Result<BleNotifStream> {
        self.link.subscription = Some(self.resp_char.clone());
        self.link
            .peripheral
            .subscribe(&self.resp_char)
            .await
            .context("BLE subscribe")?;
        let stream = self
            .link
            .peripheral
            .notifications()
            .await
            .context("BLE notifications")?;
        let resp_uuid = self.resp_uuid;
        Ok(Box::pin(stream.filter_map(move |n| async move {
            (n.uuid == resp_uuid).then_some(n.value)
        })))
    }

    async fn unsubscribe(&mut self) {
        let _ = tokio::time::timeout(
            Duration::from_secs(1),
            self.link.peripheral.unsubscribe(&self.resp_char),
        )
        .await;
        self.link.subscription = None;
    }

    async fn disconnect(mut self) {
        if let Some(cleanup) = self.link.close() {
            let _ = cleanup.await;
        }
    }
}

// A fresh slot for every idle period: an old timer cannot release a
// checked-out or re-cached lease, and never keeps a dropped link alive.
struct IdleLease<T>(std::sync::Arc<std::sync::Mutex<Option<T>>>);

impl<T: Send + 'static> IdleLease<T> {
    fn new(value: T, timeout: Duration) -> Self {
        let slot = std::sync::Arc::new(std::sync::Mutex::new(Some(value)));
        let weak = std::sync::Arc::downgrade(&slot);
        let until = tokio::time::Instant::now() + timeout;
        tokio::spawn(async move {
            tokio::time::sleep_until(until).await;
            if let Some(slot) = weak.upgrade() {
                let expired = slot.lock().unwrap().take();
                drop(expired);
            }
        });
        Self(slot)
    }

    fn is_live(&self) -> bool {
        self.0.lock().unwrap().is_some()
    }

    fn take(self) -> Option<T> {
        self.0.lock().unwrap().take()
    }
}

#[cfg(target_os = "windows")]
mod winrt_fast {
    use super::*;
    use anyhow::bail;
    use std::future::IntoFuture;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::mpsc;
    use windows::Devices::Bluetooth::{
        BluetoothCacheMode, BluetoothConnectionStatus, BluetoothLEConnectionPhyInfo,
        BluetoothLEDevice, BluetoothLEPreferredConnectionParameters,
        BluetoothLEPreferredConnectionParametersRequest,
        GenericAttributeProfile::{
            GattCharacteristic, GattCharacteristicProperties,
            GattClientCharacteristicConfigurationDescriptorValue, GattCommunicationStatus,
            GattDeviceService, GattSession, GattValueChangedEventArgs, GattWriteOption,
        },
    };
    use windows::Foundation::TypedEventHandler;
    use windows::Storage::Streams::{DataReader, DataWriter};
    use windows::core::{GUID, Ref};

    fn to_guid(uuid: &Uuid) -> GUID {
        let (d1, d2, d3, d4) = uuid.as_fields();
        GUID::from_values(d1, d2, d3, *d4)
    }

    // Closing the preference between sync pages can schedule a downgrade
    // to 60 ms that lands mid-transfer, even after a new 15 ms request.
    // A downgrade and subsequent upgrade cost about half a second, even
    // when the next request lands just as the downgrade starts.
    const THROUGHPUT_GRACE: Duration = Duration::from_secs(30);
    const MAX_BLE_NOTIFICATION_BYTES: usize = 517;

    pub(super) struct ThroughputLease(BluetoothLEPreferredConnectionParametersRequest);

    impl Drop for ThroughputLease {
        fn drop(&mut self) {
            let _ = self.0.Close();
        }
    }

    pub(super) struct LiveBleConn {
        device: BluetoothLEDevice,
        gatt_session: GattSession,
        initial_throughput: Option<ThroughputLease>,
        idle_throughput: Option<IdleLease<ThroughputLease>>,
        service: GattDeviceService,
        req_char: GattCharacteristic,
        resp_char: GattCharacteristic,
        notify_token: Option<i64>,
        status_token: Option<i64>,
        params_token: Option<i64>,
        notify_enabled: Arc<AtomicBool>,
    }

    impl Drop for LiveBleConn {
        fn drop(&mut self) {
            if let Some(tok) = self.params_token.take() {
                let _ = self.device.RemoveConnectionParametersChanged(tok);
            }
            self.idle_throughput.take();
            self.initial_throughput.take();
            if let Some(tok) = self.status_token.take() {
                let _ = self.device.RemoveConnectionStatusChanged(tok);
            }
            if let Some(tok) = self.notify_token.take() {
                let _ = self.resp_char.RemoveValueChanged(tok);
            }
            let _ = self.service.Close();
            let _ = self.gatt_session.Close();
            let _ = self.device.Close();
        }
    }

    impl LiveBleConn {
        pub(super) async fn connect(
            peripheral: Peripheral,
            service_uuid: Uuid,
            req_uuid: Uuid,
            resp_uuid: Uuid,
        ) -> Result<(Self, u128, u128)> {
            let addr: u64 = peripheral.address().into();
            let t_conn = tokio::time::Instant::now();

            let device = BluetoothLEDevice::FromBluetoothAddressAsync(addr)
                .map_err(|e| anyhow!("WinRT FromBluetoothAddressAsync: {e:?}"))?
                .into_future()
                .await
                .map_err(|e| anyhow!("WinRT FromBluetoothAddressAsync await: {e:?}"))?;

            let gatt_session = GattSession::FromDeviceIdAsync(
                &device
                    .BluetoothDeviceId()
                    .map_err(|e| anyhow!("WinRT BluetoothDeviceId: {e:?}"))?,
            )
            .map_err(|e| anyhow!("WinRT GattSession::FromDeviceIdAsync: {e:?}"))?
            .into_future()
            .await
            .map_err(|e| anyhow!("WinRT GattSession await: {e:?}"))?;

            // Discover only the Passhkey GATT service, skipping unrelated Android system services.
            let svc_res = device
                .GetGattServicesForUuidWithCacheModeAsync(
                    to_guid(&service_uuid),
                    BluetoothCacheMode::Uncached,
                )
                .map_err(|e| anyhow!("WinRT GetGattServicesForUuid: {e:?}"))?
                .into_future()
                .await
                .map_err(|e| anyhow!("WinRT GetGattServicesForUuid await: {e:?}"))?;
            let connect_ms = t_conn.elapsed().as_millis();

            let svc_status = svc_res
                .Status()
                .map_err(|e| anyhow!("WinRT service status: {e:?}"))?;
            if svc_status == GattCommunicationStatus::Unreachable {
                return Err(anyhow!("BLE connect: {svc_status:?}").context(WinrtUnreachable));
            }
            if svc_status != GattCommunicationStatus::Success {
                bail!("BLE connect: {svc_status:?}");
            }
            let service = svc_res
                .Services()
                .map_err(|e| anyhow!("WinRT Services(): {e:?}"))?
                .into_iter()
                .next()
                .context("Passhkey GATT service not found on peripheral")?;

            // Start the interval update as soon as we have a connected device.
            // Keep this same lease through the first exchange.
            let initial_throughput = Self::request_throughput(&device);
            let t_disc = tokio::time::Instant::now();
            // Both characteristics belong to this one service. Resolve them
            // with one fresh query rather than two serial uncached queries.
            let result = service
                .GetCharacteristicsWithCacheModeAsync(BluetoothCacheMode::Uncached)
                .map_err(|e| anyhow!("WinRT characteristic discovery: {e:?}"))?
                .into_future()
                .await
                .map_err(|e| anyhow!("WinRT characteristic discovery await: {e:?}"))?;
            let status = result.Status()?;
            if status == GattCommunicationStatus::Unreachable {
                return Err(
                    anyhow!("BLE characteristic discovery: {status:?}").context(WinrtUnreachable)
                );
            }
            if status != GattCommunicationStatus::Success {
                bail!("BLE characteristic discovery: {status:?}");
            }
            let mut req_char = None;
            let mut resp_char = None;
            for characteristic in result.Characteristics()? {
                let id = characteristic.Uuid()?;
                if id == to_guid(&req_uuid) {
                    req_char = Some(characteristic);
                } else if id == to_guid(&resp_uuid) {
                    resp_char = Some(characteristic);
                }
            }
            let req_char = req_char.context("Passhkey REQUEST characteristic missing")?;
            let resp_char = resp_char.context("Passhkey RESPONSE characteristic missing")?;
            let discover_ms = t_disc.elapsed().as_millis();

            // Windows can reconnect while a link is cached. A new connection
            // needs a fresh CCCD write even if ConnectionStatus is Connected again.
            let notify_enabled = Arc::new(AtomicBool::new(false));
            let invalidate = notify_enabled.clone();
            let status_token = device
                .ConnectionStatusChanged(&TypedEventHandler::new(
                    move |_: Ref<BluetoothLEDevice>, _: Ref<windows::core::IInspectable>| {
                        invalidate.store(false, Ordering::Release);
                        Ok(())
                    },
                ))
                .ok();

            let params_token = device
                .ConnectionParametersChanged(&TypedEventHandler::new(
                    |dev: Ref<BluetoothLEDevice>, _: Ref<windows::core::IInspectable>| {
                        if let Ok(dev) = dev.ok()
                            && let Ok(params) = dev.GetConnectionParameters()
                            && let Ok(interval) = params.ConnectionInterval()
                        {
                            info!(
                                interval_ms = f64::from(interval) * 1.25,
                                "WinRT BLE interval changed"
                            );
                        }
                        Ok(())
                    },
                ))
                .ok();

            Ok((
                Self {
                    device,
                    gatt_session,
                    initial_throughput,
                    idle_throughput: None,
                    service,
                    req_char,
                    resp_char,
                    notify_token: None,
                    status_token,
                    params_token,
                    notify_enabled,
                },
                connect_ms,
                discover_ms,
            ))
        }

        pub(super) fn take_throughput(&mut self) -> Option<ThroughputLease> {
            if let Some(lease) = self.idle_throughput.take().and_then(IdleLease::take)
                && self.notify_enabled.load(Ordering::Acquire)
            {
                info!("reusing WinRT BLE throughput request");
                return Some(lease);
            }
            self.initial_throughput
                .take()
                .or_else(|| Self::request_throughput(&self.device))
        }

        pub(super) fn keep_throughput(&mut self, lease: Option<ThroughputLease>) {
            use windows::Devices::Bluetooth::BluetoothLEPreferredConnectionParametersRequestStatus as Status;
            if self.notify_enabled.load(Ordering::Acquire)
                && let Some(lease) = lease
                && lease.0.Status().ok() == Some(Status::Success)
            {
                self.idle_throughput = Some(IdleLease::new(lease, THROUGHPUT_GRACE));
            }
        }

        fn request_throughput(device: &BluetoothLEDevice) -> Option<ThroughputLease> {
            match BluetoothLEPreferredConnectionParameters::ThroughputOptimized()
                .and_then(|params| device.RequestPreferredConnectionParameters(&params))
            {
                Ok(request) => {
                    info!(status = ?request.Status().map(|s| s.0), "WinRT BLE throughput request (1 = success)");
                    Some(ThroughputLease(request))
                }
                Err(e) => {
                    tracing::debug!("WinRT BLE throughput preference unavailable: {e:?}");
                    None
                }
            }
        }

        pub(super) fn log_link(&self, phase: &'static str) {
            fn phy(info: Option<BluetoothLEConnectionPhyInfo>) -> &'static str {
                match info {
                    Some(p) if p.IsUncoded2MPhy().unwrap_or(false) => "2M",
                    Some(p) if p.IsUncoded1MPhy().unwrap_or(false) => "1M",
                    Some(p) if p.IsCodedPhy().unwrap_or(false) => "coded",
                    _ => "unknown",
                }
            }

            let params = self.device.GetConnectionParameters().ok();
            let radio = self.device.GetConnectionPhy().ok();
            info!(
                phase,
                interval_ms = ?params.as_ref().and_then(|p| p.ConnectionInterval().ok()).map(|i| f64::from(i) * 1.25),
                peripheral_latency = ?params.and_then(|p| p.ConnectionLatency().ok()),
                tx_phy = phy(radio.as_ref().and_then(|p| p.TransmitInfo().ok())),
                rx_phy = phy(radio.and_then(|p| p.ReceiveInfo().ok())),
                "WinRT BLE link"
            );
        }

        pub(super) fn mtu(&self) -> u16 {
            self.gatt_session.MaxPduSize().unwrap_or(23)
        }

        pub(super) async fn is_connected(&self) -> bool {
            self.device.ConnectionStatus().ok() == Some(BluetoothConnectionStatus::Connected)
        }

        pub(super) fn supports_commands(&self) -> bool {
            self.req_char.CharacteristicProperties().is_ok_and(|props| {
                props.contains(GattCharacteristicProperties::WriteWithoutResponse)
            })
        }

        pub(super) async fn write_chunk(&self, frame: &[u8], mode: WriteType) -> Result<()> {
            let option = match mode {
                WriteType::WithResponse => GattWriteOption::WriteWithResponse,
                WriteType::WithoutResponse => GattWriteOption::WriteWithoutResponse,
            };
            let op = {
                let writer =
                    DataWriter::new().map_err(|e| anyhow!("WinRT DataWriter::new: {e:?}"))?;
                writer
                    .WriteBytes(frame)
                    .map_err(|e| anyhow!("WinRT WriteBytes: {e:?}"))?;
                let buf = writer
                    .DetachBuffer()
                    .map_err(|e| anyhow!("WinRT DetachBuffer: {e:?}"))?;
                self.req_char
                    .WriteValueWithOptionAsync(&buf, option)
                    .map_err(|e| anyhow!("WinRT WriteValueWithOptionAsync: {e:?}"))?
            };
            let status = op
                .into_future()
                .await
                .map_err(|e| anyhow!("WinRT WriteValueWithOptionAsync await: {e:?}"))?;
            if status != GattCommunicationStatus::Success {
                bail!("WinRT BLE write failed: {status:?}");
            }
            Ok(())
        }

        pub(super) async fn subscribe(&mut self) -> Result<BleNotifStream> {
            // Replace the local receiver per exchange; don't accumulate stale
            // notifications while the connection is idle. Bound capacity so a
            // misbehaving peripheral cannot exhaust memory before reassembly.
            let (tx, mut rx) =
                mpsc::channel::<Vec<u8>>(passhkey_protocol::ble::MAX_BLE_CHUNKS as usize);
            let overflowed = Arc::new(AtomicBool::new(false));
            let overflow_flag = overflowed.clone();
            let token = {
                let handler = TypedEventHandler::new(
                    move |_: Ref<GattCharacteristic>, args: Ref<GattValueChangedEventArgs>| {
                        if tx.is_closed() || overflow_flag.load(Ordering::Acquire) {
                            return Ok(());
                        }
                        if let Ok(args) = args.ok() {
                            let value = args.CharacteristicValue()?;
                            let reader = DataReader::FromBuffer(&value)?;
                            let len = reader.UnconsumedBufferLength()? as usize;
                            if len > MAX_BLE_NOTIFICATION_BYTES {
                                return Ok(());
                            }
                            let mut data = vec![0u8; len];
                            reader.ReadBytes(&mut data)?;
                            if matches!(tx.try_send(data), Err(mpsc::error::TrySendError::Full(_)))
                                && !overflow_flag.swap(true, Ordering::AcqRel)
                            {
                                warn!("WinRT BLE notification queue overflowed; closing stream");
                            }
                        }
                        Ok(())
                    },
                );
                self.resp_char
                    .ValueChanged(&handler)
                    .map_err(|e| anyhow!("WinRT ValueChanged: {e:?}"))?
            };
            let stream = futures_util::stream::poll_fn(move |cx| {
                if overflowed.load(Ordering::Acquire) {
                    rx.close();
                    return std::task::Poll::Ready(None);
                }
                rx.poll_recv(cx)
            });
            if let Some(previous) = self.notify_token.replace(token) {
                let _ = self.resp_char.RemoveValueChanged(previous);
                if self.notify_enabled.load(Ordering::Acquire) {
                    return Ok(Box::pin(stream));
                }
            }

            // Without a status-change listener, always write the CCCD.
            // Mark before awaiting so a concurrent disconnect invalidates it.
            self.notify_enabled
                .store(self.status_token.is_some(), Ordering::Release);
            let status = self
                .resp_char
                .WriteClientCharacteristicConfigurationDescriptorAsync(
                    GattClientCharacteristicConfigurationDescriptorValue::Notify,
                )
                .map_err(|e| anyhow!("WinRT CCCD write: {e:?}"))?
                .into_future()
                .await
                .map_err(|e| anyhow!("WinRT CCCD write await: {e:?}"))?;
            if status != GattCommunicationStatus::Success {
                self.notify_enabled.store(false, Ordering::Release);
                if let Some(tok) = self.notify_token.take() {
                    let _ = self.resp_char.RemoveValueChanged(tok);
                }
                bail!("WinRT BLE subscribe failed: {status:?}");
            }

            Ok(Box::pin(stream))
        }

        pub(super) async fn unsubscribe(&mut self) {
            self.notify_enabled.store(false, Ordering::Release);
            if let Some(tok) = self.notify_token.take() {
                let _ = self.resp_char.RemoveValueChanged(tok);
            }
            if let Ok(op) = self
                .resp_char
                .WriteClientCharacteristicConfigurationDescriptorAsync(
                    GattClientCharacteristicConfigurationDescriptorValue::None,
                )
            {
                let _ = tokio::time::timeout(Duration::from_secs(1), op.into_future()).await;
            }
        }

        pub(super) async fn disconnect(mut self) {
            self.unsubscribe().await;
            // Drop closes service, gatt_session, and device.
        }
    }
}

#[cfg(target_os = "windows")]
use winrt_fast::LiveBleConn;

/// Live BLE connection kept open after receiving `PhonePairAck` so `PairComplete` is written
/// immediately on the same link without re-scanning or re-connecting.
pub struct PairingLink {
    conn: LiveBleConn,
}

impl PairingLink {
    pub async fn send_pair_complete_and_close(self, envelope: &PasshkeyEnvelope) -> Result<()> {
        let conn = self.conn;
        #[cfg(target_os = "windows")]
        let mut conn = conn;
        #[cfg(target_os = "windows")]
        let _throughput = conn.take_throughput();
        let res = write_tagged_conn(&conn, BleWireKind::EncryptedBlob, &envelope.to_bytes()).await;
        conn.disconnect().await;
        res
    }

    pub async fn close(self) {
        self.conn.disconnect().await;
    }
}

fn eligible_peripherals<T, Id: Eq + std::hash::Hash>(
    peripherals: Vec<T>,
    exclude_ids: &HashSet<Id>,
    id: impl Fn(&T) -> Id,
) -> impl Iterator<Item = T> {
    peripherals
        .into_iter()
        .filter(move |p| !exclude_ids.contains(&id(p)))
}

type DataRoute = ([u8; 16], u64);
type ReplyKey = ([u8; 16], [u8; 16]);

const MAX_PENDING_CONNS: usize = 4;
const REPLY_HANDOFF: Duration = Duration::from_secs(2);
const REJECTED_PERIPHERAL_TTL: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum ActivePairing {
    #[default]
    Unset,
    Pairing(Option<[u8; 16]>),
}

/// Holds only TLS-authenticated BLE connections in `cached`. Newly connected
/// peripherals sit in `pending` until `confirm_reply` signals TLS success;
/// `invalidate_reply` disconnects and temporarily rejects only the offending
/// peripheral ID so rogue devices cannot poison reuse or evict an honest peer.
struct VerifiedConnCache<Id, Conn> {
    active_pairing: ActivePairing,
    cached: Option<([u8; 16], Id, Conn)>,
    waiting: HashMap<ReplyKey, (Option<DataRoute>, Id, Conn)>,
    pending: HashMap<ReplyKey, (Option<DataRoute>, Id, IdleLease<Conn>)>,
    rejected: HashMap<Id, tokio::time::Instant>,
}

impl<Id: Eq + std::hash::Hash + Clone, Conn> Default for VerifiedConnCache<Id, Conn> {
    fn default() -> Self {
        Self {
            active_pairing: ActivePairing::Unset,
            cached: None,
            waiting: HashMap::new(),
            pending: HashMap::new(),
            rejected: HashMap::new(),
        }
    }
}

// The reply waiter owns the notification stream. Leave the link reachable by
// channel so cancel can claim it on either side of JoinSet's asynchronous abort.
struct ReplyWait<'a, Id, Conn: Send + 'static> {
    cache: &'a Mutex<VerifiedConnCache<Id, Conn>>,
    key: ReplyKey,
}

impl<'a, Id, Conn: Send + 'static> ReplyWait<'a, Id, Conn> {
    fn new(
        cache: &'a Mutex<VerifiedConnCache<Id, Conn>>,
        key: ReplyKey,
        route: Option<DataRoute>,
        id: Id,
        conn: Conn,
    ) -> Self {
        cache.lock().unwrap().waiting.insert(key, (route, id, conn));
        Self { cache, key }
    }

    fn failed(self) -> Option<Conn> {
        self.cache
            .lock()
            .unwrap()
            .waiting
            .remove(&self.key)
            .map(|(_, _, conn)| conn)
    }
}

impl<Id, Conn: Send + 'static> Drop for ReplyWait<'_, Id, Conn> {
    fn drop(&mut self) {
        let mut cache = self.cache.lock().unwrap();
        if let Some((route, id, conn)) = cache.waiting.remove(&self.key) {
            cache.stash_pending(self.key, route, id, conn);
        }
    }
}

impl<Id, Conn: Send + 'static> VerifiedConnCache<Id, Conn> {
    fn stash_pending(&mut self, key: ReplyKey, route: Option<DataRoute>, id: Id, conn: Conn) {
        self.pending.retain(|_, (_, _, lease)| lease.is_live());
        if self.pending.len() >= MAX_PENDING_CONNS
            && let Some(key) = self.pending.keys().next().copied()
        {
            self.pending.remove(&key);
        }
        self.pending
            .insert(key, (route, id, IdleLease::new(conn, REPLY_HANDOFF)));
    }

    fn take_pending(&mut self, pairing_id: [u8; 16], reply_handle: [u8; 16]) -> Option<(Id, Conn)> {
        let (_, id, lease) = self.pending.remove(&(pairing_id, reply_handle))?;
        Some((id, lease.take()?))
    }

    fn take_for_cancel(&mut self, pairing: [u8; 16], cancel: DataRoute) -> Option<(Id, Conn)> {
        let (channel, seq) = cancel;
        let target = Some((channel, seq.checked_sub(1)?));
        if let Some(key) = self
            .waiting
            .iter()
            .find_map(|(&key, (route, _, _))| (key.0 == pairing && *route == target).then_some(key))
        {
            return self.waiting.remove(&key).map(|(_, id, conn)| (id, conn));
        }
        let handle = self
            .pending
            .iter()
            .find_map(|(&(p, handle), (route, _, _))| {
                (p == pairing && *route == target).then_some(handle)
            })?;
        self.take_pending(pairing, handle)
    }
}

impl<Id: Eq + std::hash::Hash + Clone, Conn: Send + 'static> VerifiedConnCache<Id, Conn> {
    fn is_superseded(&self, pairing_id: [u8; 16]) -> bool {
        matches!(self.active_pairing, ActivePairing::Pairing(active) if active != Some(pairing_id))
    }

    fn set_active_pairing(&mut self, active: Option<[u8; 16]>) -> Vec<Conn> {
        let next = ActivePairing::Pairing(active);
        let changed = self.active_pairing != next;
        self.active_pairing = next;
        let mut dropped = Vec::new();
        if self
            .cached
            .as_ref()
            .is_some_and(|(pid, _, _)| Some(*pid) != active)
            && let Some((_, _, conn)) = self.cached.take()
        {
            dropped.push(conn);
        }
        // Keep `route.is_some()` entries briefly so in-flight cancels can still
        // claim their own link via `take_for_cancel` before `REPLY_HANDOFF` expires.
        let stale_pending: Vec<ReplyKey> = self
            .pending
            .iter()
            .filter_map(|(&key, (route, _, _))| {
                (Some(key.0) != active && route.is_none()).then_some(key)
            })
            .collect();
        for key in stale_pending {
            if let Some((_, _, lease)) = self.pending.remove(&key) {
                dropped.extend(lease.take());
            }
        }
        if changed {
            self.rejected.clear();
        }
        dropped
    }

    fn active_rejected(&mut self, now: tokio::time::Instant) -> Vec<Id> {
        self.rejected.retain(|_, until| *until > now);
        self.rejected.keys().cloned().collect()
    }

    fn take_cached(&mut self) -> Option<([u8; 16], Id, Conn)> {
        self.cached.take()
    }

    fn take_cached_for(&mut self, pairing_id: [u8; 16]) -> Option<(Id, Conn)> {
        if self
            .cached
            .as_ref()
            .is_some_and(|(cached_pid, _, _)| *cached_pid == pairing_id)
        {
            self.cached.take().map(|(_, id, conn)| (id, conn))
        } else {
            None
        }
    }

    fn cache_verified(&mut self, pairing_id: [u8; 16], id: Id, conn: Conn) -> Option<Conn> {
        if self.is_superseded(pairing_id) {
            return Some(conn);
        }
        self.rejected.remove(&id);
        self.cached
            .replace((pairing_id, id, conn))
            .map(|(_, _, old)| old)
    }

    fn cache_verified_for_cancel(
        &mut self,
        pairing_id: [u8; 16],
        id: Id,
        conn: Conn,
    ) -> Option<Conn> {
        if self.is_superseded(pairing_id)
            || self
                .cached
                .as_ref()
                .is_some_and(|(cached_pid, _, _)| *cached_pid != pairing_id)
        {
            return Some(conn);
        }
        self.cache_verified(pairing_id, id, conn)
    }

    fn invalidate(
        &mut self,
        pairing_id: [u8; 16],
        reply_handle: [u8; 16],
        now: tokio::time::Instant,
    ) -> Vec<Conn> {
        self.rejected.retain(|_, until| *until > now);
        let until = now + REJECTED_PERIPHERAL_TTL;
        let mut dropped = Vec::new();
        let offending =
            if let Some((_, pid, lease)) = self.pending.remove(&(pairing_id, reply_handle)) {
                dropped.extend(lease.take());
                Some(pid)
            } else if let Some((_, pid, conn)) = self.waiting.remove(&(pairing_id, reply_handle)) {
                dropped.push(conn);
                Some(pid)
            } else {
                None
            };
        if let Some(pid) = offending {
            self.rejected.insert(pid.clone(), until);
            if self
                .cached
                .as_ref()
                .is_some_and(|(cached_pairing, cached_id, _)| {
                    *cached_pairing == pairing_id && *cached_id == pid
                })
                && let Some((_, _, conn)) = self.cached.take()
            {
                dropped.push(conn);
            }
        }
        dropped
    }
}

pub struct Transport {
    scan_timeout: Duration,
    /// Reused BLE connection cache; peripherals enter `cached` only after TLS verification.
    conn_cache: Mutex<VerifiedConnCache<PeripheralId, LiveBleConn>>,
}

impl Transport {
    pub fn new(scan_timeout: Duration) -> Self {
        Self {
            scan_timeout,
            conn_cache: Mutex::new(VerifiedConnCache::default()),
        }
    }

    async fn get_adapter() -> Result<Adapter> {
        let manager = Manager::new().await.context("initializing BLE manager")?;
        let adapters = manager
            .adapters()
            .await
            .context("enumerating BLE adapters")?;
        adapters
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("no Bluetooth LE adapter available"))
    }

    /// Scan for Passhkey BLE peripherals and return as soon as a fresh advertisement
    /// includes `PASSHKEY_SERVICE_UUID`. If none arrives within `window`, returns
    /// known `PASSHKEY_SERVICE_UUID` peripherals sorted by freshness then RSSI.
    async fn scan_passhkey_candidates(
        adapter: &Adapter,
        service_uuid: Uuid,
        exclude_ids: &HashSet<PeripheralId>,
        window: Duration,
    ) -> Result<Vec<Peripheral>> {
        let mut events = adapter.events().await.ok();
        // btleplug's BlueZ stream begins with synthetic discovery/service events
        // for every cached address, including old RPAs. Drain that ready snapshot
        // before scanning. Cached devices remain in the fallback list if no fresh
        // advertisement is received.
        #[cfg(target_os = "linux")]
        if let Some(stream) = &mut events {
            use futures_util::FutureExt;
            let mut ended = false;
            loop {
                match stream.next().now_or_never() {
                    Some(Some(_)) => {}
                    Some(None) => {
                        ended = true;
                        break;
                    }
                    None => break,
                }
            }
            if ended {
                events = None;
            }
        }
        adapter
            .start_scan(ScanFilter {
                services: vec![service_uuid],
            })
            .await
            .context("starting BLE scan")?;

        let mut fresh_order: HashMap<PeripheralId, u64> = HashMap::new();
        let mut seq = 0u64;
        let deadline = tokio::time::Instant::now() + window;

        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let wait_slice = remaining.min(Duration::from_millis(200));
            if let Some(ref mut ev_stream) = events {
                match tokio::time::timeout(wait_slice, ev_stream.next()).await {
                    Ok(Some(
                        CentralEvent::DeviceDiscovered(id)
                        | CentralEvent::DeviceUpdated(id)
                        | CentralEvent::RssiUpdate { id, .. }
                        | CentralEvent::ServicesAdvertisement { id, .. }
                        | CentralEvent::ManufacturerDataAdvertisement { id, .. },
                    )) => {
                        seq += 1;
                        fresh_order.insert(id.clone(), seq);
                        if !exclude_ids.contains(&id)
                            && let Ok(p) = adapter.peripheral(&id).await
                            && let Ok(Some(props)) = p.properties().await
                            && props.services.contains(&service_uuid)
                        {
                            let _ = adapter.stop_scan().await;
                            return Ok(vec![p]);
                        }
                    }
                    Ok(Some(_)) | Err(_) => {}
                    Ok(None) => {
                        // Stream closed; fall back to sleep-and-poll instead of spinning.
                        events = None;
                    }
                }
            } else {
                tokio::time::sleep(wait_slice).await;
                let peripherals = adapter.peripherals().await.unwrap_or_default();
                let mut matched = Vec::new();
                for p in eligible_peripherals(peripherals, exclude_ids, Peripheral::id) {
                    if let Ok(Some(props)) = p.properties().await
                        && props.services.contains(&service_uuid)
                    {
                        matched.push((props.rssi.unwrap_or(i16::MIN), p));
                    }
                }
                if !matched.is_empty() {
                    matched.sort_by_key(|a| std::cmp::Reverse(a.0));
                    let _ = adapter.stop_scan().await;
                    return Ok(matched.into_iter().map(|(_, p)| p).collect());
                }
            }
        }

        let _ = adapter.stop_scan().await;
        let peripherals = adapter.peripherals().await.unwrap_or_default();
        let mut fallback = Vec::new();
        for p in eligible_peripherals(peripherals, exclude_ids, Peripheral::id) {
            if let Ok(Some(props)) = p.properties().await
                && props.services.contains(&service_uuid)
            {
                let freshness = fresh_order.get(&p.id()).copied().unwrap_or(0);
                fallback.push((freshness, props.rssi.unwrap_or(i16::MIN), p));
            }
        }
        fallback.sort_by_key(|a| std::cmp::Reverse((a.0, a.1)));
        Ok(fallback.into_iter().map(|(_, _, p)| p).collect())
    }

    async fn connect_passhkey_peripheral(
        &self,
        exclude_ids: &HashSet<PeripheralId>,
        deadline: tokio::time::Instant,
    ) -> Result<(PeripheralId, LiveBleConn)> {
        let service_uuid = Uuid::parse_str(PASSHKEY_SERVICE_UUID)?;
        let req_uuid = Uuid::parse_str(PASSHKEY_REQUEST_CHAR_UUID)?;
        let resp_uuid = Uuid::parse_str(PASSHKEY_RESPONSE_CHAR_UUID)?;
        let adapter = Self::get_adapter().await?;

        let mut last_err: Option<anyhow::Error> = None;
        let mut tried_already_connected = false;

        while tokio::time::Instant::now() < deadline {
            let t_scan = tokio::time::Instant::now();
            let mut candidates = Vec::new();
            if !tried_already_connected {
                tried_already_connected = true;
                let already = tokio::time::timeout(
                    Duration::from_millis(600),
                    adapter.retrieve_peripherals(RetrievePeripheralsOptions {
                        identifiers: None,
                        services: Some(vec![service_uuid]),
                    }),
                )
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or_default();
                candidates.extend(eligible_peripherals(already, exclude_ids, Peripheral::id));
            }
            if candidates.is_empty() {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let scan_window = remaining.min(Duration::from_secs(2));
                candidates = Self::scan_passhkey_candidates(
                    &adapter,
                    service_uuid,
                    exclude_ids,
                    scan_window,
                )
                .await?;
            }
            let scan_ms = t_scan.elapsed().as_millis();

            if candidates.is_empty() {
                last_err = Some(anyhow!("no Passhkey BLE peripheral found"));
                continue;
            }

            for peripheral in candidates {
                if tokio::time::Instant::now() >= deadline {
                    break;
                }
                let pid = peripheral.id();
                let connect_res = match tokio::time::timeout(
                    BLE_CONNECT_TIMEOUT,
                    LiveBleConn::connect(peripheral, service_uuid, req_uuid, resp_uuid),
                )
                .await
                {
                    Ok(res) => res,
                    Err(_) => Err(anyhow!(
                        "BLE connect timed out after {BLE_CONNECT_TIMEOUT:?}"
                    )),
                };
                match connect_res {
                    Ok((conn, connect_ms, discover_ms)) => {
                        info!(
                            peripheral = ?pid,
                            mtu = conn.mtu(),
                            scan_ms,
                            connect_ms,
                            discover_ms,
                            "connected to Passhkey BLE peripheral"
                        );
                        return Ok((pid, conn));
                    }
                    Err(e) => {
                        warn!(
                            peripheral = ?pid,
                            scan_ms,
                            "BLE connect attempt failed: {e:#}"
                        );
                        last_err = Some(e);
                    }
                }
            }

            let sleep_left = deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .min(Duration::from_millis(250));
            if !sleep_left.is_zero() {
                tokio::time::sleep(sleep_left).await;
            }
        }

        Err(last_err
            .unwrap_or_else(|| anyhow!("no Passhkey BLE peripheral found within scan timeout")))
    }

    async fn take_or_connect(
        &self,
        pairing_id: [u8; 16],
        exclude_ids: &HashSet<PeripheralId>,
    ) -> Result<(PeripheralId, LiveBleConn, bool)> {
        let (cached, rejected) = {
            let mut cache = self.conn_cache.lock().unwrap();
            if cache.is_superseded(pairing_id) {
                return Err(anyhow!("pairing replaced"));
            }
            let rejected = cache.active_rejected(tokio::time::Instant::now());
            (cache.take_cached(), rejected)
        };
        if let Some((cached_pid, pid, conn)) = cached {
            if cached_pid == pairing_id
                && !exclude_ids.contains(&pid)
                && !rejected.contains(&pid)
                && conn.is_connected().await
            {
                return Ok((pid, conn, true));
            }
            conn.disconnect().await;
        }
        let mut combined_exclude = exclude_ids.clone();
        combined_exclude.extend(rejected);
        let deadline = tokio::time::Instant::now() + self.scan_timeout;
        let (pid, conn) = self
            .connect_passhkey_peripheral(&combined_exclude, deadline)
            .await?;
        Ok((pid, conn, false))
    }

    async fn return_verified_conn(
        &self,
        pairing_id: [u8; 16],
        pid: PeripheralId,
        conn: LiveBleConn,
        for_cancel: bool,
    ) {
        if conn.is_connected().await {
            let replaced = {
                let mut cache = self.conn_cache.lock().unwrap();
                if for_cancel {
                    cache.cache_verified_for_cancel(pairing_id, pid, conn)
                } else {
                    cache.cache_verified(pairing_id, pid, conn)
                }
            };
            if let Some(old) = replaced {
                old.disconnect().await;
            }
        } else {
            conn.disconnect().await;
        }
    }

    /// Drive pairing on one BLE connection at a time. The desktop TLS session
    /// authenticates both phone flights; the channel ID is only a routing hint.
    /// Retries retransmit the current flight verbatim. If a rogue peripheral
    /// sends a bogus server flight before handshake commitment, resets the
    /// pairing attempt to a fresh `AgentPairHello` and fails over.
    pub async fn pair_over_ble_verified<T, C, CF, V, VF, R, RF>(
        &self,
        hello: &AgentPairHello,
        mut continue_handshake: C,
        mut verify: V,
        mut reset_attempt: R,
    ) -> Result<(T, PairingLink)>
    where
        C: FnMut(PairFlight) -> CF,
        CF: std::future::Future<Output = Result<PairFlight>>,
        V: FnMut(PairFlight) -> VF,
        VF: std::future::Future<Output = Result<T>>,
        R: FnMut() -> RF,
        RF: std::future::Future<Output = Result<AgentPairHello>>,
    {
        let deadline = tokio::time::Instant::now() + self.scan_timeout;
        drive_ble_pairing_attempts(
            hello,
            deadline,
            PAIRING_PEER_COOLDOWN,
            async |excluded: &HashSet<PeripheralId>, attempt_deadline: tokio::time::Instant| {
                self.connect_passhkey_peripheral(excluded, attempt_deadline)
                    .await
            },
            async |conn: &mut LiveBleConn,
                   current_hello: &AgentPairHello,
                   continue_handshake: &mut C,
                   verify: &mut V| {
                run_ble_pairing_session(conn, current_hello, deadline, continue_handshake, verify)
                    .await
            },
            async |conn: LiveBleConn| conn.disconnect().await,
            &mut continue_handshake,
            &mut verify,
            &mut reset_attempt,
        )
        .await
        .map(|(verified, conn)| (verified, PairingLink { conn }))
    }

    /// A cancellation may finish its own flight on an unconfirmed link, but cannot verify it
    /// and must never steal or overwrite a newer pairing's cached link.
    async fn send_envelope_no_reply(
        &self,
        pairing_id: [u8; 16],
        envelope: &PasshkeyEnvelope,
    ) -> Result<()> {
        let route = data_route(envelope).context("invalid BLE cancel packet")?;
        let (flight, cached, superseded, rejected) = {
            let mut cache = self.conn_cache.lock().unwrap();
            let flight = cache.take_for_cancel(pairing_id, route);
            let cached = if flight.is_none() {
                cache.take_cached_for(pairing_id)
            } else {
                None
            };
            let superseded = cache.is_superseded(pairing_id);
            let rejected = cache.active_rejected(tokio::time::Instant::now());
            (flight, cached, superseded, rejected)
        };
        let (pid, conn, was_cached) = if let Some((pid, conn)) = flight {
            (pid, conn, false)
        } else if let Some((pid, conn)) = cached {
            if !rejected.contains(&pid) && conn.is_connected().await {
                (pid, conn, true)
            } else {
                conn.disconnect().await;
                if superseded {
                    return Ok(());
                }
                let exclude: HashSet<_> = rejected.into_iter().collect();
                let deadline = tokio::time::Instant::now() + self.scan_timeout;
                let (pid, conn) = self.connect_passhkey_peripheral(&exclude, deadline).await?;
                (pid, conn, false)
            }
        } else if superseded {
            return Ok(());
        } else {
            let exclude: HashSet<_> = rejected.into_iter().collect();
            let deadline = tokio::time::Instant::now() + self.scan_timeout;
            let (pid, conn) = self.connect_passhkey_peripheral(&exclude, deadline).await?;
            (pid, conn, false)
        };
        #[cfg(target_os = "windows")]
        let mut conn = conn;
        #[cfg(target_os = "windows")]
        let throughput = conn.take_throughput();
        let res = write_tagged_conn(&conn, BleWireKind::EncryptedBlob, &envelope.to_bytes()).await;
        if res.is_ok() && was_cached {
            #[cfg(target_os = "windows")]
            conn.keep_throughput(throughput);
            self.return_verified_conn(pairing_id, pid, conn, true).await;
        } else {
            conn.disconnect().await;
        }
        res
    }

    async fn send_envelope_wait_matching(
        &self,
        pairing_id: [u8; 16],
        request: &PasshkeyEnvelope,
        expected_reply_handle: [u8; 16],
        exchange: Exchange,
    ) -> Result<PasshkeyEnvelope> {
        if self.conn_cache.lock().unwrap().is_superseded(pairing_id) {
            return Err(anyhow!("pairing replaced").context(NotDispatched));
        }
        let is_handshake = passhkey_protocol::channel::is_handshake(request);
        let reply_timeout = is_handshake.then_some(BLE_HELLO_REPLY_TIMEOUT);
        let mut deadline = tokio::time::Instant::now() + self.scan_timeout;
        let mut failed_ids: HashSet<PeripheralId> = HashSet::new();
        let mut last_err: Option<anyhow::Error> = None;

        // Try up to 3 peripherals (failover if a rogue/other Passhkey peripheral connects first).
        for attempt in 0..3 {
            let connect = || self.take_or_connect(pairing_id, &failed_ids);
            let (pid, mut conn, was_cached) = if attempt == 0 {
                initial_connection(exchange, connect).await?
            } else {
                // A previous peripheral may already have received the request.
                connect().await?
            };

            let setup = async {
                let started = tokio::time::Instant::now();
                #[cfg(target_os = "windows")]
                let throughput = conn.take_throughput();
                #[cfg(target_os = "windows")]
                conn.log_link("setup");
                let subscribe = tokio::time::Instant::now();
                let stream = tokio::time::timeout(BLE_SUBSCRIBE_TIMEOUT, conn.subscribe())
                    .await
                    .context("BLE subscribe timed out")??;
                info!(
                    setup_ms = started.elapsed().as_millis(),
                    subscribe_ms = subscribe.elapsed().as_millis(),
                    "BLE reply notifications ready"
                );
                write_tagged_conn(&conn, BleWireKind::EncryptedBlob, &request.to_bytes()).await?;
                #[cfg(target_os = "windows")]
                conn.keep_throughput(throughput);
                Ok::<_, anyhow::Error>(stream)
            }
            .await;

            let mut stream = match setup {
                Ok(stream) => stream,
                Err(e) => {
                    conn.disconnect().await;
                    warn!("BLE request setup failed: {e:#}");
                    last_err = Some(e);
                    if attempt == 0 && was_cached {
                        // An idle link can go stale during subscribe or write. Give
                        // the same peripheral a fresh scan even after a slow failure.
                        deadline = tokio::time::Instant::now() + self.scan_timeout;
                    } else {
                        failed_ids.insert(pid);
                        if tokio::time::Instant::now() >= deadline {
                            break;
                        }
                    }
                    continue;
                }
            };

            let wait = ReplyWait::new(
                &self.conn_cache,
                (pairing_id, expected_reply_handle),
                data_route(request),
                pid.clone(),
                conn,
            );
            let outcome = wait_matching_ble_reply(
                &mut stream,
                &request.header.encapsulation,
                expected_reply_handle,
                reply_timeout,
            )
            .await;

            match outcome {
                Ok(env) => return Ok(env),
                Err(e) => {
                    if let Some(conn) = wait.failed() {
                        conn.disconnect().await;
                    }
                    let hello_timed_out = is_handshake && e.is::<tokio::time::error::Elapsed>();
                    failed_ids.insert(pid);
                    warn!("BLE exchange failed on peripheral, checking alternatives: {e:#}");
                    last_err = Some(e);
                    // On a silent peer during HELLO, keep trying remaining candidates up to
                    // the 3-peer cap; `exchange_tls` enforces the overall reachability deadline.
                    if !hello_timed_out && tokio::time::Instant::now() >= deadline {
                        break;
                    }
                }
            }
        }

        Err(last_err.unwrap_or_else(|| anyhow!("BLE exchange failed without matching response")))
    }
}

async fn wait_matching_ble_reply(
    stream: &mut (impl Stream<Item = Vec<u8>> + Unpin),
    request_encapsulation: &[u8],
    expected_reply_handle: [u8; 16],
    reply_timeout: Option<Duration>,
) -> Result<PasshkeyEnvelope> {
    let read = async {
        let mut reasm = BleReassembler::new();
        let sent = tokio::time::Instant::now();
        let mut first_notification = None;
        let mut notifications = 0usize;
        while let Some(val) = stream.next().await {
            notifications += 1;
            let first = first_notification.get_or_insert_with(tokio::time::Instant::now);
            let Some((_, full)) = reasm.push_frame(&val)? else {
                continue;
            };
            let (kind, body) = untag_ble_message(&full)?;
            if kind != BleWireKind::EncryptedBlob {
                continue;
            }
            let Ok(env) = PasshkeyEnvelope::from_bytes(body) else {
                continue;
            };
            if env.header.route_handle != expected_reply_handle
                || !passhkey_protocol::channel::is_packet(&env)
                || env.header.encapsulation != request_encapsulation
            {
                continue;
            }
            info!(
                wait_first_ms = first.duration_since(sent).as_millis(),
                receive_ms = first.elapsed().as_millis(),
                notifications,
                bytes = body.len(),
                "received matching BLE reply"
            );
            return Ok(env);
        }
        Err(anyhow!(
            "BLE notification stream ended without matching response envelope"
        ))
    };
    match reply_timeout {
        Some(limit) => tokio::time::timeout(limit, read)
            .await
            .with_context(|| format!("BLE handshake reply timed out after {limit:?}"))?,
        None => read.await,
    }
}

// Use the full protocol limit on WinRT. Other backends keep commands
// within one 251-byte link packet after ATT and L2CAP headers.
const COMMAND_SIZE: usize = if cfg!(windows) {
    MAX_BLE_CHUNK_SIZE
} else {
    244
};
// Keep at most 19 WinRT operations in flight. Their completion means
// queued locally, not necessarily transmitted to the peer.
const WINRT_DEPTH: usize = 19;
const COMMAND_DEPTH: usize = if cfg!(windows) { WINRT_DEPTH } else { 1 };

fn effective_chunk_size(mtu: u16, commands: bool) -> usize {
    let max = if commands {
        COMMAND_SIZE
    } else {
        MAX_BLE_CHUNK_SIZE
    };
    usize::from(mtu).saturating_sub(3).clamp(20, max)
}

// Bound the number of outstanding ATT commands. A write request at each
// boundary (including the last frame before disconnect) provides backpressure,
// not an application receipt. Responses still require protocol verification.
// At MTU 517 a normal encrypted request takes 38 WinRT frames. Avoid
// draining the queue halfway through it; retain periodic ACKs for larger
// transfers and the existing 20-frame cadence on other backends.
const WINRT_WINDOW: usize = 40;
const WRITE_WINDOW: usize = if cfg!(windows) { WINRT_WINDOW } else { 20 };

async fn write_frames<'a, F>(
    frames: &'a [Vec<u8>],
    mut commands: bool,
    depth: usize,
    window_size: usize,
    mut write: impl FnMut(&'a [u8], WriteType) -> F,
) -> Result<Duration>
where
    F: std::future::Future<Output = Result<()>>,
{
    let mut ack_time = Duration::ZERO;
    let timeout = Duration::from_secs(10);
    for (window_idx, window) in frames.chunks(window_size).enumerate() {
        let mut idx = 0;
        while idx < window.len() {
            let offset = window_idx * window_size + idx;
            if commands && idx + 1 < window.len() {
                // Poll a bounded group of WinRT operations together. Drain all
                // commands before the acknowledged write at the window boundary.
                let end = (idx + depth).min(window.len() - 1);
                let batch = &window[idx..end];
                let pending = batch
                    .iter()
                    .map(|frame| write(frame, WriteType::WithoutResponse));
                let results =
                    tokio::time::timeout(timeout, futures_util::future::join_all(pending))
                        .await
                        .map_err(|_| {
                            anyhow!("BLE command timeout at chunk {offset}/{}", frames.len())
                        })?;
                for (i, result) in results.into_iter().enumerate() {
                    if let Err(e) = result {
                        if commands {
                            warn!("BLE command failed, reverting to acknowledged writes: {e:#}");
                            commands = false;
                        }
                        // Retry only failed sequences. The reassembler accepts
                        // out-of-order chunks and ignores duplicates.
                        let ack = tokio::time::Instant::now();
                        tokio::time::timeout(timeout, write(&batch[i], WriteType::WithResponse))
                            .await
                            .context("BLE command retry timed out")?
                            .context("BLE command retry failed")?;
                        ack_time += ack.elapsed();
                    }
                }
                idx = end;
            } else {
                let ack = tokio::time::Instant::now();
                tokio::time::timeout(timeout, write(&window[idx], WriteType::WithResponse))
                    .await
                    .map_err(|_| anyhow!("BLE write timed out at chunk {offset}/{}", frames.len()))?
                    .with_context(|| {
                        format!(
                            "BLE characteristic write at chunk {offset}/{}",
                            frames.len()
                        )
                    })?;
                ack_time += ack.elapsed();
                idx += 1;
            }
        }
    }
    Ok(ack_time)
}

async fn write_tagged_conn(conn: &LiveBleConn, kind: BleWireKind, body: &[u8]) -> Result<()> {
    let tagged = tag_ble_message(kind, body);
    let transfer_id = u32::from_le_bytes(passhkey_crypto::random_bytes::<4>()?);
    let commands = conn.supports_commands();
    let mtu = conn.mtu();
    let chunk_size = effective_chunk_size(mtu, commands);
    let frames = chunk_message(transfer_id, &tagged, chunk_size)?;
    let start = tokio::time::Instant::now();
    let ack_time = write_frames(
        &frames,
        commands,
        COMMAND_DEPTH,
        WRITE_WINDOW,
        |frame, mode| conn.write_chunk(frame, mode),
    )
    .await?;
    let write_time = start.elapsed();
    #[cfg(target_os = "windows")]
    conn.log_link("sent");
    info!(
        transfer_id,
        command_depth = COMMAND_DEPTH,
        write_window = WRITE_WINDOW,
        kind = ?kind,
        mtu,
        chunk_size,
        commands,
        chunks = frames.len(),
        bytes = tagged.len(),
        write_ms = write_time.as_millis(),
        payload_kbps = (tagged.len() as u128 * 8_000) / write_time.as_micros().max(1),
        ack_ms = ack_time.as_millis(),
        "wrote chunked BLE message"
    );
    Ok(())
}

impl PhoneTransport for Transport {
    fn name(&self) -> &'static str {
        "ble"
    }

    fn send_and_wait<'a>(
        &'a self,
        phone: &'a PairedPhone,
        request: &'a PasshkeyEnvelope,
        reply_handle: [u8; 16],
        exchange: Exchange,
    ) -> BoxFuture<'a, Result<PasshkeyEnvelope>> {
        Box::pin(self.send_envelope_wait_matching(
            phone.pairing_id,
            request,
            reply_handle,
            exchange,
        ))
    }

    fn send_cancel<'a>(
        &'a self,
        phone: &'a PairedPhone,
        cancel: &'a PasshkeyEnvelope,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(self.send_envelope_no_reply(phone.pairing_id, cancel))
    }

    fn confirm_reply<'a>(
        &'a self,
        pairing_id: [u8; 16],
        reply_handle: [u8; 16],
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let pending = self
                .conn_cache
                .lock()
                .unwrap()
                .take_pending(pairing_id, reply_handle);
            if let Some((pid, conn)) = pending {
                #[cfg(not(target_os = "windows"))]
                let mut conn = conn;
                #[cfg(not(target_os = "windows"))]
                conn.unsubscribe().await;
                self.return_verified_conn(pairing_id, pid, conn, false)
                    .await;
            }
        })
    }

    fn invalidate_reply<'a>(
        &'a self,
        pairing_id: [u8; 16],
        reply_handle: [u8; 16],
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let dropped = self.conn_cache.lock().unwrap().invalidate(
                pairing_id,
                reply_handle,
                tokio::time::Instant::now(),
            );
            for conn in dropped {
                conn.disconnect().await;
            }
        })
    }

    fn on_pairing_changed<'a>(&'a self, active_pairing: Option<[u8; 16]>) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let dropped = self
                .conn_cache
                .lock()
                .unwrap()
                .set_active_pairing(active_pairing);
            for conn in dropped {
                conn.disconnect().await;
            }
        })
    }
}

enum PairingSessionOutcome<T> {
    Verified(T),
    /// A committed handshake cannot move to another link under this invitation.
    CommittedError(anyhow::Error),
    /// `continue_handshake` rejected the peer's server flight before handshake commitment;
    /// caller should reset `DesktopPairing` to a fresh `AgentPairHello` before trying another peer.
    ContinueFailed(anyhow::Error),
    OtherError(anyhow::Error),
}

async fn run_ble_pairing_session<T, C, CF, V, VF>(
    conn: &mut LiveBleConn,
    hello: &AgentPairHello,
    deadline: tokio::time::Instant,
    continue_handshake: &mut C,
    verify: &mut V,
) -> PairingSessionOutcome<T>
where
    C: FnMut(PairFlight) -> CF,
    CF: std::future::Future<Output = Result<PairFlight>>,
    V: FnMut(PairFlight) -> VF,
    VF: std::future::Future<Output = Result<T>>,
{
    #[cfg(target_os = "windows")]
    let _throughput = conn.take_throughput();
    let mut stream = match tokio::time::timeout(BLE_SUBSCRIBE_TIMEOUT, conn.subscribe()).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return PairingSessionOutcome::OtherError(e),
        Err(_) => return PairingSessionOutcome::OtherError(anyhow!("BLE subscribe timed out")),
    };
    drive_ble_pairing_session(
        &mut stream,
        hello,
        deadline,
        PAIRING_PEER_HELLO_TIMEOUT,
        async |kind, bytes| write_tagged_conn(conn, kind, bytes).await,
        continue_handshake,
        verify,
    )
    .await
}

async fn drive_ble_pairing_session<T, C, CF, V, VF>(
    stream: &mut (impl Stream<Item = Vec<u8>> + Unpin),
    hello: &AgentPairHello,
    deadline: tokio::time::Instant,
    peer_hello_timeout: Duration,
    mut write: impl AsyncFnMut(BleWireKind, &[u8]) -> Result<()>,
    continue_handshake: &mut C,
    verify: &mut V,
) -> PairingSessionOutcome<T>
where
    C: FnMut(PairFlight) -> CF,
    CF: std::future::Future<Output = Result<PairFlight>>,
    V: FnMut(PairFlight) -> VF,
    VF: std::future::Future<Output = Result<T>>,
{
    let hello_bytes = hello.to_ble_bytes();
    if let Err(e) = write(BleWireKind::PairingHello, &hello_bytes).await {
        return PairingSessionOutcome::OtherError(e);
    }
    info!("BLE pairing hello sent, waiting for server flight");

    let hello_deadline = deadline.min(tokio::time::Instant::now() + peer_hello_timeout);
    let mut continued: Option<(PairFlight, Vec<u8>)> = None;
    let mut reasm = BleReassembler::new();
    let mut next_retry = tokio::time::Instant::now() + Duration::from_secs(8);
    let err = loop {
        let now = tokio::time::Instant::now();
        let phase_deadline = if continued.is_some() {
            deadline
        } else {
            hello_deadline
        };
        let remaining = phase_deadline.saturating_duration_since(now);
        if remaining.is_zero() {
            break if continued.is_some() {
                anyhow!("BLE pairing timed out")
            } else {
                anyhow!("BLE peripheral did not answer pairing hello within {peer_hello_timeout:?}")
            };
        }
        let retry_wait = next_retry.saturating_duration_since(now).min(remaining);
        tokio::select! {
            maybe_val = stream.next() => {
                let Some(val) = maybe_val else {
                    break anyhow!("BLE pairing link closed before PhonePairAck");
                };
                let full = match reasm.push_frame(&val) {
                    Ok(Some((_, full))) => full,
                    Ok(None) => continue,
                    Err(e) => break e.into(),
                };
                let (kind, body) = match untag_ble_message(&full) {
                    Ok(v) => v,
                    Err(e) => break e.into(),
                };
                if kind != BleWireKind::EncryptedBlob {
                    continue;
                }
                let Ok(flight) = PairFlight::from_ble_bytes(body) else {
                    continue;
                };
                if flight.channel_id != hello.channel_id {
                    continue;
                }
                if let Some((server, _)) = &continued {
                    // A retried hello can leave another copy of the server
                    // flight in the notification queue. It is not an ACK.
                    if &flight == server {
                        continue;
                    }
                    match verify(flight)
                        .await
                        .context("verifying BLE pairing acknowledgement")
                    {
                        Ok(verified) => {
                            info!("verified BLE pairing acknowledgement");
                            return PairingSessionOutcome::Verified(verified);
                        }
                        Err(e) if is_rejected_pair_flight(&e) => {
                            warn!(
                                "ignoring unauthenticated BLE pairing flight: {}",
                                sanitize_log_str(&format!("{e:#}"))
                            );
                            continue;
                        }
                        Err(e) => return PairingSessionOutcome::CommittedError(e),
                    }
                }
                let finished = match continue_handshake(flight.clone())
                    .await
                    .context("verifying BLE pairing server flight")
                {
                    Ok(f) => f,
                    Err(e) => return PairingSessionOutcome::ContinueFailed(e),
                };
                let bytes = finished.to_ble_bytes();
                if let Err(e) = write(BleWireKind::PairingContinue, &bytes).await {
                    return PairingSessionOutcome::CommittedError(e);
                }
                continued = Some((flight, bytes));
                next_retry = tokio::time::Instant::now() + Duration::from_secs(8);
            }
            _ = tokio::time::sleep(retry_wait) => {
                if tokio::time::Instant::now() >= phase_deadline {
                    break if continued.is_some() {
                        anyhow!("BLE pairing timed out")
                    } else {
                        anyhow!(
                            "BLE peripheral did not answer pairing hello within {peer_hello_timeout:?}"
                        )
                    };
                }
                let (kind, bytes) = match &continued {
                    Some((_, finished)) => (BleWireKind::PairingContinue, finished.as_slice()),
                    None => (BleWireKind::PairingHello, hello_bytes.as_slice()),
                };
                if let Err(e) = write(kind, bytes).await {
                    break e;
                }
                next_retry = tokio::time::Instant::now() + Duration::from_secs(8);
            }
        }
    };
    if continued.is_some() {
        PairingSessionOutcome::CommittedError(err)
    } else {
        PairingSessionOutcome::OtherError(err)
    }
}

#[allow(clippy::too_many_arguments)]
async fn drive_ble_pairing_attempts<Id, Conn, T, C, CF, V, VF, R, RF>(
    initial_hello: &AgentPairHello,
    deadline: tokio::time::Instant,
    other_error_cooldown: Duration,
    mut connect: impl AsyncFnMut(&HashSet<Id>, tokio::time::Instant) -> Result<(Id, Conn)>,
    mut run_session: impl AsyncFnMut(
        &mut Conn,
        &AgentPairHello,
        &mut C,
        &mut V,
    ) -> PairingSessionOutcome<T>,
    mut disconnect: impl AsyncFnMut(Conn),
    continue_handshake: &mut C,
    verify: &mut V,
    reset_attempt: &mut R,
) -> Result<(T, Conn)>
where
    Id: Eq + std::hash::Hash + Clone,
    C: FnMut(PairFlight) -> CF,
    CF: std::future::Future<Output = Result<PairFlight>>,
    V: FnMut(PairFlight) -> VF,
    VF: std::future::Future<Output = Result<T>>,
    R: FnMut() -> RF,
    RF: std::future::Future<Output = Result<AgentPairHello>>,
{
    let mut current_hello = initial_hello.clone();
    let mut last_err: Option<anyhow::Error> = None;
    let mut rejected_ids: HashSet<Id> = HashSet::new();
    let mut cooldowns: HashMap<Id, tokio::time::Instant> = HashMap::new();
    let retry_backoff = Duration::from_millis(500).min(other_error_cooldown / 4);

    while tokio::time::Instant::now() < deadline {
        let now = tokio::time::Instant::now();
        cooldowns.retain(|_, until| *until > now);
        let next_cooldown = cooldowns.values().copied().min();
        let attempt_deadline = next_cooldown.map_or(deadline, |until| deadline.min(until));
        let mut excluded = rejected_ids.clone();
        excluded.extend(cooldowns.keys().cloned());

        let (pid, mut conn) = match connect(&excluded, attempt_deadline).await {
            Ok(v) => v,
            Err(e) => {
                last_err = Some(e);
                let now = tokio::time::Instant::now();
                if let Some(until) = next_cooldown
                    && now < deadline
                {
                    let wake = until.min(deadline);
                    if wake > now {
                        tokio::time::sleep_until(wake).await;
                    }
                    continue;
                }
                break;
            }
        };

        let outcome = run_session(&mut conn, &current_hello, continue_handshake, verify).await;
        match outcome {
            PairingSessionOutcome::Verified(verified) => return Ok((verified, conn)),
            PairingSessionOutcome::CommittedError(e) => {
                disconnect(conn).await;
                return Err(e);
            }
            PairingSessionOutcome::ContinueFailed(e) => {
                disconnect(conn).await;
                rejected_ids.insert(pid);
                warn!("BLE pairing server flight rejected, resetting attempt for failover: {e:#}");
                last_err = Some(e);
                match reset_attempt().await {
                    Ok(fresh_hello) => current_hello = fresh_hello,
                    Err(reset_err) => {
                        return Err(reset_err.context(
                            "failed to reset pairing attempt after rejected BLE server flight",
                        ));
                    }
                }
            }
            PairingSessionOutcome::OtherError(e) => {
                disconnect(conn).await;
                cooldowns.insert(pid, tokio::time::Instant::now() + other_error_cooldown);
                warn!("BLE pairing session interrupted, retrying after cooldown: {e:#}");
                last_err = Some(e);
            }
        }

        let sleep_left = deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .min(retry_backoff);
        if !sleep_left.is_zero() {
            tokio::time::sleep(sleep_left).await;
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow!("BLE pairing ended without PhonePairAck")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use WriteType::{WithResponse, WithoutResponse};

    #[tokio::test]
    async fn idle_lease_expires_without_revoking_a_reused_lease() {
        use std::sync::Arc;
        let marker = Arc::new(());
        let idle = IdleLease::new(marker.clone(), Duration::ZERO);
        let reused = IdleLease::new(idle.take().unwrap(), Duration::from_secs(60));
        let expiring = IdleLease::new(marker.clone(), Duration::ZERO);
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(Arc::strong_count(&marker), 2);
        assert!(expiring.take().is_none());
        assert!(Arc::ptr_eq(&reused.take().unwrap(), &marker));
        let dropped = IdleLease::new(marker.clone(), Duration::from_secs(60));
        drop(dropped);
        assert_eq!(Arc::strong_count(&marker), 1);
    }

    #[tokio::test]
    async fn only_retry_unreachable_initial_sign_or_explicit_sync_connection_once() {
        for (exchange, transient, attempts) in [
            (Exchange::Sign, true, 2),
            (Exchange::Sign, false, 1),
            (Exchange::Sync { page: 0 }, true, 2),
            (Exchange::Sync { page: 1 }, true, 2),
            (Exchange::Sync { page: 0 }, false, 1),
            (Exchange::BackgroundSync, true, 1),
        ] {
            let mut calls = 0;
            let error = initial_connection::<(), _>(exchange, || {
                calls += 1;
                let e = anyhow!("connect failed");
                std::future::ready(Err(if transient {
                    e.context(WinrtUnreachable)
                } else {
                    e
                }))
            })
            .await
            .unwrap_err();
            assert_eq!(calls, attempts);
            assert!(error.is::<NotDispatched>());
        }
        let mut results = [Err(anyhow!("first").context(WinrtUnreachable)), Ok(42)].into_iter();
        let link = initial_connection(Exchange::Sign, || {
            std::future::ready(results.next().unwrap())
        })
        .await
        .unwrap();
        assert_eq!(link, 42);
    }

    #[test]
    fn scan_fallback_never_returns_failed_or_rejected_peripherals() {
        let excluded = HashSet::from(["failed", "rejected"]);
        let candidates = |ids| eligible_peripherals(ids, &excluded, |id| *id).collect::<Vec<_>>();
        assert!(candidates(vec!["failed", "rejected"]).is_empty());
        assert_eq!(
            candidates(vec!["rejected", "phone", "failed"]),
            vec!["phone"]
        );
    }

    #[tokio::test]
    async fn cancel_can_claim_only_its_own_link_before_or_after_waiter_abort() {
        let pair = [1; 16];
        let channel = [2; 16];
        let handle = [3; 16];
        for abort_first in [true, false] {
            let cache = Mutex::new(VerifiedConnCache::default());
            let mut wait = Some(ReplyWait::new(
                &cache,
                (pair, handle),
                Some((channel, 7)),
                "phone",
                "link",
            ));
            if abort_first {
                drop(wait.take());
            }
            {
                let mut cache = cache.lock().unwrap();
                assert!(cache.take_for_cancel([9; 16], (channel, 8)).is_none());
                assert!(cache.take_for_cancel(pair, ([9; 16], 8)).is_none());
                assert!(cache.take_for_cancel(pair, (channel, 7)).is_none());
                assert_eq!(
                    cache.take_for_cancel(pair, (channel, 8)),
                    Some(("phone", "link"))
                );
            }
            drop(wait);
            let mut cache = cache.lock().unwrap();
            assert!(cache.take_pending(pair, handle).is_none());
            assert!(cache.take_cached().is_none());
        }
    }

    #[tokio::test]
    async fn abandoned_reply_expires_without_tls_or_cancel() {
        let key = ([1; 16], [2; 16]);
        let cache = Mutex::new(VerifiedConnCache::default());
        let (link, dropped) = tokio::sync::oneshot::channel::<()>();
        drop(ReplyWait::new(&cache, key, None, "phone", link));
        assert!(
            tokio::time::timeout(REPLY_HANDOFF + Duration::from_secs(1), dropped)
                .await
                .unwrap()
                .is_err()
        );
        let mut cache = cache.lock().unwrap();
        assert!(cache.take_pending(key.0, key.1).is_none());
        assert!(cache.take_cached().is_none());
    }

    #[tokio::test]
    async fn failed_wait_removes_link_without_handoff() {
        let key = ([1; 16], [2; 16]);
        let cache = Mutex::new(VerifiedConnCache::default());
        let wait = ReplyWait::new(&cache, key, None, "phone", "link");
        assert_eq!(wait.failed(), Some("link"));
        assert!(cache.lock().unwrap().take_pending(key.0, key.1).is_none());
    }

    #[tokio::test]
    async fn verified_conn_cache_blocks_unconfirmed_peripherals_and_evicts_on_invalidate() {
        let now = tokio::time::Instant::now();
        let pairing_id = [0x11; 16];
        let handle_rogue = [0x22; 16];
        let handle_honest = [0x33; 16];

        let mut cache = VerifiedConnCache::<&'static str, &'static str>::default();

        // A reply from a rogue peripheral sits in `pending` and MUST NOT enter `cached`.
        cache.stash_pending((pairing_id, handle_rogue), None, "rogue-id", "rogue-conn");
        assert!(cache.take_cached().is_none());

        // Invalidating the failed reply drops the pending conn and temporarily rejects the rogue ID.
        let dropped = cache.invalidate(pairing_id, handle_rogue, now);
        assert_eq!(dropped, vec!["rogue-conn"]);
        assert!(cache.active_rejected(now).contains(&"rogue-id"));
        assert!(cache.take_cached().is_none());

        // Confirming an authenticated reply promotes it into `cached`.
        cache.stash_pending(
            (pairing_id, handle_honest),
            None,
            "honest-id",
            "honest-conn",
        );
        assert!(cache.take_cached().is_none());
        let (pid, conn) = cache.take_pending(pairing_id, handle_honest).unwrap();
        assert_eq!(pid, "honest-id");
        assert!(cache.cache_verified(pairing_id, pid, conn).is_none());
        assert_eq!(
            cache.take_cached(),
            Some((pairing_id, "honest-id", "honest-conn"))
        );

        // Invalidating an unknown handle or a different rogue peer must NOT evict or
        // blacklist an unrelated honest cached link.
        assert!(
            cache
                .cache_verified(pairing_id, "honest-id", "honest-conn")
                .is_none()
        );
        assert!(cache.invalidate(pairing_id, [0x44; 16], now).is_empty());
        assert!(!cache.active_rejected(now).contains(&"honest-id"));

        cache.stash_pending((pairing_id, [0x55; 16]), None, "rogue-2", "rogue-2-conn");
        assert_eq!(
            cache.invalidate(pairing_id, [0x55; 16], now),
            vec!["rogue-2-conn"]
        );
        assert!(cache.active_rejected(now).contains(&"rogue-2"));
        assert!(!cache.active_rejected(now).contains(&"honest-id"));

        // Invalidating a reply from the same peripheral ID does evict and reject it.
        cache.stash_pending((pairing_id, [0x66; 16]), None, "honest-id", "honest-dup");
        assert_eq!(
            cache.invalidate(pairing_id, [0x66; 16], now),
            vec!["honest-dup", "honest-conn"]
        );
        assert!(cache.take_cached().is_none());
        assert!(cache.active_rejected(now).contains(&"honest-id"));
    }

    #[tokio::test]
    async fn pairing_replacement_evicts_old_link_and_blocks_late_cancel_overwrite() {
        let old_pairing = [0x01; 16];
        let new_pairing = [0x02; 16];
        let channel = [0x03; 16];
        let mut cache = VerifiedConnCache::<&'static str, &'static str>::default();

        assert!(
            cache
                .cache_verified(old_pairing, "old-id", "old-conn")
                .is_none()
        );
        cache.stash_pending((old_pairing, [0x10; 16]), None, "old-hs", "old-hs-conn");
        cache.stash_pending(
            (old_pairing, [0x11; 16]),
            Some((channel, 1)),
            "old-data",
            "old-data-conn",
        );

        let dropped = cache.set_active_pairing(Some(new_pairing));
        assert_eq!(dropped, vec!["old-conn", "old-hs-conn"]);
        assert!(cache.is_superseded(old_pairing));
        assert!(!cache.is_superseded(new_pairing));

        // In-flight cancel for the old pairing can still claim its own DATA link.
        assert_eq!(
            cache.take_for_cancel(old_pairing, (channel, 2)),
            Some(("old-data", "old-data-conn"))
        );

        // Cache the new pairing's link; a late old-pairing cancel must not steal or overwrite it.
        assert!(
            cache
                .cache_verified(new_pairing, "new-id", "new-conn")
                .is_none()
        );
        assert!(cache.take_cached_for(old_pairing).is_none());
        assert_eq!(
            cache.cache_verified(old_pairing, "old-id", "late-old"),
            Some("late-old")
        );
        assert_eq!(
            cache.cache_verified_for_cancel(old_pairing, "old-id", "late-cancel"),
            Some("late-cancel")
        );
        assert_eq!(
            cache.take_cached_for(new_pairing),
            Some(("new-id", "new-conn"))
        );

        // Even before `set_active_pairing` runs, a cancel must not overwrite another pairing's link.
        let mut unset = VerifiedConnCache::<&'static str, &'static str>::default();
        assert!(
            unset
                .cache_verified(new_pairing, "new-id", "new-conn")
                .is_none()
        );
        assert_eq!(
            unset.cache_verified_for_cancel(old_pairing, "old-id", "late-cancel"),
            Some("late-cancel")
        );
        assert_eq!(
            unset.take_cached_for(new_pairing),
            Some(("new-id", "new-conn"))
        );
    }

    #[tokio::test]
    async fn committed_pairing_link_loss_requires_a_fresh_invitation() -> Result<()> {
        let state = crate::state::AgentState::in_memory()?;
        let session = crate::pairing_flow::PairingSession::start_with_policy(
            &state,
            "desktop".into(),
            None,
            true,
            true,
        )
        .await?;
        let mut disconnected = false;
        let result = drive_ble_pairing_attempts(
            &session.hello,
            tokio::time::Instant::now() + Duration::from_secs(5),
            Duration::from_millis(50),
            async |failed: &HashSet<()>, _| {
                assert!(failed.is_empty(), "must not reconnect");
                Ok(((), ()))
            },
            async |_, _, _, _| PairingSessionOutcome::<()>::CommittedError(anyhow!("link lost")),
            async |_| disconnected = true,
            &mut |_| async { unreachable!() },
            &mut |_| async { unreachable!() },
            &mut || async { panic!("must not reset a committed handshake") },
        )
        .await;
        assert_eq!(result.unwrap_err().to_string(), "link lost");
        assert!(disconnected);
        Ok(())
    }

    #[tokio::test]
    async fn ble_pairing_other_error_uses_cooldown_instead_of_permanent_exclusion() -> Result<()> {
        let state = crate::state::AgentState::in_memory()?;
        let session = crate::pairing_flow::PairingSession::start_with_policy(
            &state,
            "desktop".into(),
            None,
            true,
            true,
        )
        .await?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let cooldown = Duration::from_millis(160);
        let mut saw_excluded = false;
        let mut saw_clamped_deadline = false;
        let mut attempts = 0usize;

        let (val, conn) = drive_ble_pairing_attempts(
            &session.hello,
            deadline,
            cooldown,
            async |excluded: &HashSet<&'static str>, attempt_deadline| {
                if excluded.contains("phone") {
                    saw_excluded = true;
                    saw_clamped_deadline |= attempt_deadline < deadline;
                    Err(anyhow!("no peripheral"))
                } else {
                    Ok(("phone", "link"))
                }
            },
            async |_, _, _, _| {
                attempts += 1;
                if attempts == 1 {
                    PairingSessionOutcome::OtherError(anyhow!("transient disconnect"))
                } else {
                    PairingSessionOutcome::Verified(99u32)
                }
            },
            async |_| {},
            &mut |_| async { unreachable!() },
            &mut |_| async { unreachable!() },
            &mut || async { unreachable!() },
        )
        .await?;
        assert_eq!((val, conn), (99, "link"));
        assert_eq!(attempts, 2);
        assert!(saw_excluded && saw_clamped_deadline);
        Ok(())
    }

    #[tokio::test]
    async fn ble_pairing_session_bounds_hello_wait_and_ignores_rejected_ack_flight() -> Result<()> {
        use crate::pairing_flow::PairingSession;
        use passhkey_crypto::identity::DeviceIdentityKeyPair;
        use passhkey_protocol::pairing::PhonePairing;
        use passhkey_protocol::unix_now;

        let state = crate::state::AgentState::in_memory()?;
        let session =
            PairingSession::start_with_policy(&state, "desktop".into(), None, true, true).await?;
        let hello = session.hello.clone();
        let qr = session.qr.clone();

        // Silent peer must fail with OtherError after peer_hello_timeout, not the full deadline.
        let mut silent = futures_util::stream::pending::<Vec<u8>>();
        let started = tokio::time::Instant::now();
        let outcome = drive_ble_pairing_session::<(), _, _, _, _>(
            &mut silent,
            &hello,
            started + Duration::from_secs(30),
            Duration::from_millis(80),
            async |_, _| Ok(()),
            &mut |_| async { unreachable!() },
            &mut |_| async { unreachable!() },
        )
        .await;
        assert!(matches!(outcome, PairingSessionOutcome::OtherError(_)));
        assert!(started.elapsed() < Duration::from_secs(2));

        // After handshake commitment, a tampered outer-HMAC flight is ignored and the
        // genuine ACK still succeeds.
        let now = unix_now();
        let phone_id = DeviceIdentityKeyPair::generate()?;
        let (mut phone, server) = PhonePairing::start(&hello, &qr, now)?;
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let send_flight =
            |tx: &tokio::sync::mpsc::UnboundedSender<Vec<u8>>, id: u32, flight: &PairFlight| {
                let tagged = tag_ble_message(BleWireKind::EncryptedBlob, &flight.to_ble_bytes());
                for frame in chunk_message(id, &tagged, MAX_BLE_CHUNK_SIZE).unwrap() {
                    tx.send(frame).unwrap();
                }
            };
        send_flight(&tx, 1, &server);
        let mut stream = futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx));
        let session = tokio::sync::Mutex::new(session);
        let mut sent_ack = false;
        let outcome = drive_ble_pairing_session(
            &mut stream,
            &hello,
            tokio::time::Instant::now() + Duration::from_secs(5),
            Duration::from_secs(2),
            async |kind, bytes| {
                if kind == BleWireKind::PairingContinue && !sent_ack {
                    sent_ack = true;
                    let finished = PairFlight::from_ble_bytes(bytes)?;
                    phone.verify_finished(&finished, &phone_id.public_key()?, now)?;
                    let accepted = phone.acknowledge(
                        &finished,
                        &phone_id,
                        "pixel".into(),
                        vec![],
                        None,
                        vec![],
                        now,
                    )?;
                    let mut bogus = accepted.ack.clone();
                    *bogus.bytes.last_mut().unwrap() ^= 0x01;
                    send_flight(&tx, 2, &bogus);
                    send_flight(&tx, 3, &accepted.ack);
                }
                Ok(())
            },
            &mut |srv| {
                let session = &session;
                async move { session.lock().await.continue_handshake(&srv, now) }
            },
            &mut |ack| {
                let session = &session;
                async move { session.lock().await.verify_ack(&ack, now) }
            },
        )
        .await;
        assert!(matches!(outcome, PairingSessionOutcome::Verified(v) if v.phone_name == "pixel"));
        Ok(())
    }

    #[tokio::test]
    async fn wait_matching_ble_reply_enforces_hello_timeout() {
        let mut silent = futures_util::stream::pending::<Vec<u8>>();
        let err = wait_matching_ble_reply(
            &mut silent,
            &[1; 16],
            [2; 16],
            Some(Duration::from_millis(50)),
        )
        .await
        .unwrap_err();
        assert!(err.is::<tokio::time::error::Elapsed>());
    }

    #[tokio::test]
    async fn ble_pairing_failover_resets_attempt_and_succeeds_on_honest_peripheral() -> Result<()> {
        use crate::pairing_flow::PairingSession;
        use crate::state::AgentState;
        use passhkey_crypto::identity::DeviceIdentityKeyPair;
        use passhkey_protocol::pairing::PhonePairing;
        use passhkey_protocol::unix_now;

        let state = AgentState::in_memory()?;
        let session =
            PairingSession::start_with_policy(&state, "desktop".into(), None, true, true).await?;
        let initial_hello = session.hello.clone();
        let qr = session.qr.clone();
        let session = tokio::sync::Mutex::new(session);
        let phone_id = DeviceIdentityKeyPair::generate()?;
        let seen_hellos = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_hellos_run = seen_hellos.clone();
        let disconnected = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let disconnected_cb = disconnected.clone();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut continue_hs = |server: PairFlight| {
            let session = &session;
            async move { session.lock().await.continue_handshake(&server, unix_now()) }
        };
        let mut verify = |ack: PairFlight| {
            let session = &session;
            async move { session.lock().await.verify_ack(&ack, unix_now()) }
        };
        let mut reset_attempt = || {
            let session = &session;
            async move { session.lock().await.reset_attempt() }
        };

        let (verified, winning_conn) = drive_ble_pairing_attempts(
            &initial_hello,
            deadline,
            Duration::from_millis(100),
            async |failed_ids: &HashSet<&'static str>, _| {
                if !failed_ids.contains("rogue") {
                    Ok(("rogue", "rogue-link"))
                } else if !failed_ids.contains("honest") {
                    Ok(("honest", "honest-link"))
                } else {
                    Err(anyhow!("no more peripherals"))
                }
            },
            async |conn: &mut &'static str,
                   hello: &AgentPairHello,
                   continue_hs: &mut _,
                   verify: &mut _| {
                let kind = *conn;
                seen_hellos_run
                    .lock()
                    .unwrap()
                    .push((kind, hello.client_hello.clone()));
                if kind == "rogue-link" {
                    let bogus = PairFlight {
                        channel_id: hello.channel_id,
                        bytes: vec![0xDE, 0xAD, 0xBE, 0xEF],
                    };
                    return match continue_hs(bogus).await {
                        Ok(_) => PairingSessionOutcome::OtherError(anyhow!(
                            "rogue flight unexpectedly succeeded"
                        )),
                        Err(e) => PairingSessionOutcome::ContinueFailed(e),
                    };
                }
                let now = unix_now();
                let (mut phone, server) = match PhonePairing::start(hello, &qr, now) {
                    Ok(v) => v,
                    Err(e) => return PairingSessionOutcome::OtherError(e),
                };
                let finished = match continue_hs(server).await {
                    Ok(f) => f,
                    Err(e) => return PairingSessionOutcome::ContinueFailed(e),
                };
                let phone_pk = match phone_id.public_key() {
                    Ok(pk) => pk,
                    Err(e) => return PairingSessionOutcome::OtherError(e.into()),
                };
                if let Err(e) = phone.verify_finished(&finished, &phone_pk, now) {
                    return PairingSessionOutcome::OtherError(e);
                }
                let accepted = match phone.acknowledge(
                    &finished,
                    &phone_id,
                    "honest-phone".into(),
                    vec![],
                    None,
                    vec![],
                    now,
                ) {
                    Ok(v) => v,
                    Err(e) => return PairingSessionOutcome::OtherError(e),
                };
                match verify(accepted.ack).await {
                    Ok(v) => PairingSessionOutcome::Verified(v),
                    Err(e) => PairingSessionOutcome::OtherError(e),
                }
            },
            async |conn: &'static str| {
                disconnected_cb.lock().unwrap().push(conn);
            },
            &mut continue_hs,
            &mut verify,
            &mut reset_attempt,
        )
        .await?;

        assert_eq!(winning_conn, "honest-link");
        assert_eq!(verified.phone_name, "honest-phone");
        assert_eq!(*disconnected.lock().unwrap(), vec!["rogue-link"]);
        let hellos = seen_hellos.lock().unwrap();
        assert_eq!(hellos.len(), 2);
        assert_eq!(hellos[0].0, "rogue-link");
        assert_eq!(hellos[1].0, "honest-link");
        assert_ne!(
            hellos[0].1, hellos[1].1,
            "failover must use a freshly reset AgentPairHello"
        );
        Ok(())
    }

    #[test]
    fn writes_fit_mtu_and_command_cap() {
        assert_eq!(effective_chunk_size(23, true), 20);
        assert_eq!(effective_chunk_size(185, true), 182);
        assert_eq!(effective_chunk_size(247, true), 244);
        assert_eq!(
            effective_chunk_size(517, true),
            if cfg!(windows) {
                MAX_BLE_CHUNK_SIZE
            } else {
                244
            }
        );
        assert_eq!(effective_chunk_size(517, false), MAX_BLE_CHUNK_SIZE);
    }

    #[tokio::test]
    async fn winrt_sign_request_only_drains_at_final_frame() {
        let payload = vec![42; 18_761];
        let frames = chunk_message(7, &payload, MAX_BLE_CHUNK_SIZE).unwrap();
        assert_eq!(frames.len(), 38);
        let mut reasm = BleReassembler::new();
        let mut acks = 0;
        write_frames(&frames, true, WINRT_DEPTH, WINRT_WINDOW, |frame, mode| {
            let complete = reasm.push_frame(frame).unwrap();
            if mode == WithResponse {
                acks += 1;
                let (id, body) = complete.expect("only acknowledge the last frame");
                assert_eq!(id, 7);
                assert_eq!(body, payload);
            } else {
                assert!(complete.is_none());
            }
            std::future::ready(Ok(()))
        })
        .await
        .unwrap();
        assert_eq!(acks, 1);
    }

    #[tokio::test]
    async fn pipeline_drains_commands_before_retry_and_final_ack() {
        let frames: Vec<_> = (0..7).map(|i| vec![i]).collect();
        let active = std::cell::Cell::new(0);
        let peak = std::cell::Cell::new(0);
        let writes = std::cell::RefCell::new(Vec::new());
        write_frames(&frames, true, 5, WRITE_WINDOW, |frame, mode| {
            let (active, peak, writes) = (&active, &peak, &writes);
            async move {
                writes.borrow_mut().push((frame[0], mode));
                if mode == WithResponse {
                    assert_eq!(active.get(), 0);
                    return Ok(());
                }
                active.set(active.get() + 1);
                peak.set(peak.get().max(active.get()));
                tokio::task::yield_now().await;
                active.set(active.get() - 1);
                if frame[0] == 1 {
                    anyhow::bail!("busy");
                }
                Ok(())
            }
        })
        .await
        .unwrap();
        assert_eq!(peak.get(), 5);
        assert_eq!(
            &writes.borrow()[5..],
            &[(1, WithResponse), (5, WithResponse), (6, WithResponse)]
        );
    }

    #[tokio::test]
    async fn writes_acknowledge_window_boundaries_and_final_frame() {
        for n in [1, WRITE_WINDOW, WRITE_WINDOW + 1, 2 * WRITE_WINDOW + 3] {
            let frames = vec![vec![0]; n];
            for commands in [false, true] {
                let mut modes = Vec::new();
                write_frames(&frames, commands, COMMAND_DEPTH, WRITE_WINDOW, |_, mode| {
                    modes.push(mode);
                    std::future::ready(Ok(()))
                })
                .await
                .unwrap();
                assert_eq!(modes.len(), n);
                assert_eq!(modes.last(), Some(&WithResponse));
                for window in modes.chunks(WRITE_WINDOW) {
                    assert_eq!(window.last(), Some(&WithResponse));
                    let expected = if commands {
                        WithoutResponse
                    } else {
                        WithResponse
                    };
                    assert!(
                        window[..window.len() - 1]
                            .iter()
                            .all(|&mode| mode == expected)
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn rejected_command_retries_same_frame_and_switches_to_requests() {
        let frames = vec![vec![1], vec![2], vec![3], vec![4]];
        let mut writes = Vec::new();
        write_frames(&frames, true, 1, WRITE_WINDOW, |frame, mode| {
            writes.push((frame[0], mode));
            std::future::ready(if frame[0] == 2 && mode == WithoutResponse {
                Err(anyhow!("command not supported"))
            } else {
                Ok(())
            })
        })
        .await
        .unwrap();
        assert_eq!(
            writes,
            [
                (1, WithoutResponse),
                (2, WithoutResponse),
                (2, WithResponse),
                (3, WithResponse),
                (4, WithResponse),
            ]
        );
        assert!(
            write_frames(&frames, true, 5, WRITE_WINDOW, |_, _| std::future::ready(
                Err(anyhow!("disconnected"))
            ))
            .await
            .is_err()
        );
    }
}
