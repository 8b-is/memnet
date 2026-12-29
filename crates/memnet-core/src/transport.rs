//! Pluggable `#![no_std]` neighbor-link transport layer for MemNet.
//!
//! MemNet is designed to reach any reachable neighbor over **any** physical
//! medium — Ethernet L2, Wi-Fi Action frames, ESP-NOW, LoRa, BLE, USB/Serial,
//! acoustic chirps, optical light pulses, or UDP/WAN — and survive router
//! viruses or ISP outages by failing over automatically to router-independent
//! local neighbor links.
//!
//! All link-quality scoring uses pure zero-float integer arithmetic anchored on
//! the `g8t.is` Crown capsule [`ilog2_1p_q4`]
//! (`id: 539985bf48ce0e5110f9f306d45aef8c`, `sample_and_boundary80`).

#[cfg(feature = "alloc")]
use alloc::collections::VecDeque;

#[cfg(feature = "alloc")]
use crate::flip_router::TransportKind;

/// Maximum wire payload carried inside a single [`NeighborFrame`].
///
/// Covers `64B` Subway cars, `128B` Flip/CircleFlip cars, and `250B` ESP-NOW /
/// LoRa / BLE / serial frames without heap allocation.
pub const MAX_NEIGHBOR_FRAME_BYTES: usize = 256;

/// `g8t.is` Crown capsule `ilog2_1p_q4` (`(u64)->u8`, `id: 539985bf48ce0e5110f9f306d45aef8c`,
/// `boundary_digest_blake3: 46c9c4f0b4631eb62cb7bd0f27f97a3a5315f70a6f5b0ce789a47f2e1676d33b`).
///
/// Computes Q4 fixed-point `log2(1 + v)` saturated to `u8::MAX` (`255`).
#[must_use]
pub const fn ilog2_1p_q4(v: u64) -> u8 {
    let x = v.saturating_add(1);
    let lz = x.leading_zeros();
    let exp = 63u32.saturating_sub(lz);
    let mantissa =
        if exp >= 4 { ((x >> (exp - 4)) & 0x0F) as u32 } else { ((x << (4 - exp)) & 0x0F) as u32 };
    let q4 = (exp << 4) | mantissa;
    if q4 > 255 {
        255
    } else {
        q4 as u8
    }
}

/// Physical or logical neighbor-link medium supported by a [`MemNetLink`] adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TransportMedium {
    /// Raw Layer-2 Ethernet (`EtherType 0x88B5` local neighbor frames; no IP/router required).
    EthernetL2 = 1,
    /// Raw IEEE 802.11 vendor-specific Action frames (AP-less neighbor radio).
    WifiAction = 2,
    /// ESP-NOW connectionless peer-to-peer Wi-Fi frames (ESP32 / ESP8266).
    EspNow = 3,
    /// Sub-GHz LoRa radio packets (long-range low-power neighbor relay).
    LoRa = 4,
    /// Bluetooth Low Energy GATT / L2CAP / advertising bursts.
    Ble = 5,
    /// Direct USB CDC-ACM, UART serial, or USB4 peer-to-peer ring link.
    UsbSerial = 6,
    /// Audible / near-ultrasonic acoustic chirp modem (speakers + microphone).
    AcousticChirp = 7,
    /// Optical light modem (LED / screen flash + camera / photodiode).
    OpticalLight = 8,
    /// Wide-area UDP/IP tunnel (the ONLY medium dependent on ISP/router infrastructure).
    UdpWan = 9,
}

impl TransportMedium {
    /// Compact 1-byte wire discriminator (`1..=9`).
    #[must_use]
    pub const fn wire_id(self) -> u8 {
        self as u8
    }

    /// Decode a wire discriminator back into a [`TransportMedium`].
    #[must_use]
    pub const fn from_wire_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(Self::EthernetL2),
            2 => Some(Self::WifiAction),
            3 => Some(Self::EspNow),
            4 => Some(Self::LoRa),
            5 => Some(Self::Ble),
            6 => Some(Self::UsbSerial),
            7 => Some(Self::AcousticChirp),
            8 => Some(Self::OpticalLight),
            9 => Some(Self::UdpWan),
            _ => None,
        }
    }

    /// Default safe payload MTU in bytes for this physical medium.
    #[must_use]
    pub const fn default_mtu_bytes(self) -> u16 {
        match self {
            Self::EthernetL2 => 1_500,
            Self::WifiAction => 1_400,
            Self::EspNow => 250,
            Self::LoRa => 222,
            Self::Ble => 185,
            Self::UsbSerial => 256,
            Self::AcousticChirp => 128,
            Self::OpticalLight => 256,
            Self::UdpWan => 1_280,
        }
    }

    /// Whether this medium depends on an external IP router or ISP backbone.
    ///
    /// Returns `false` for all 8 direct neighbor-to-neighbor media so MemNet
    /// survives a router-virus or WAN outage automatically.
    #[must_use]
    pub const fn requires_internet_router(self) -> bool {
        matches!(self, Self::UdpWan)
    }

    /// Map this medium into the compact [`TransportKind`] carried in
    /// `flip_router` / `circle_flip` hop headers.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub const fn to_flip_transport_kind(self) -> TransportKind {
        match self {
            Self::EthernetL2 | Self::UsbSerial | Self::OpticalLight => TransportKind::MemNetL2,
            Self::WifiAction | Self::EspNow | Self::Ble => TransportKind::MemNetEspNow,
            Self::LoRa | Self::AcousticChirp => TransportKind::FreeLoRa,
            Self::UdpWan => TransportKind::FragTunnelWan,
        }
    }
}

/// Pure-integer link telemetry for deterministic neighbor-link ranking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkMetrics {
    /// Received signal strength in dBm (e.g. `-30` strong, `-120` noise floor).
    pub rssi_dbm: i32,
    /// Round-trip time estimate in microseconds.
    pub rtt_us: u32,
    /// Estimated usable throughput in bits per second.
    pub bandwidth_bps: u32,
    /// Packet loss in parts per million (`0` = lossless, `1_000_000` = 100% dead).
    pub loss_ppm: u32,
    /// Effective MTU in bytes for this link.
    pub mtu_bytes: u16,
}

impl LinkMetrics {
    /// Deterministic zero-float composite link quality score scaled to `Q16` (`0..=65_536+`).
    ///
    /// Returns `0` when the link is dead (`loss_ppm >= 1_000_000`, `bandwidth_bps == 0`,
    /// or `mtu_bytes == 0`). Otherwise combines:
    /// - logarithmic bandwidth score via `g8t.is` Crown [`ilog2_1p_q4`],
    /// - logarithmic latency inverse bonus via [`ilog2_1p_q4`],
    /// - clamped RSSI strength bonus (`-120..-20 dBm`),
    /// - exact integer delivery ratio `(1_000_000 - loss_ppm) / 1_000_000`.
    #[must_use]
    pub const fn score_q16(self) -> u32 {
        if self.loss_ppm >= 1_000_000 || self.bandwidth_bps == 0 || self.mtu_bytes == 0 {
            return 0;
        }
        let bw_kib = (self.bandwidth_bps as u64) >> 10;
        let bw_q4 = ilog2_1p_q4(bw_kib) as u64; // 0..=255
        let rtt_bucket = (self.rtt_us as u64) >> 8;
        let rtt_pen = ilog2_1p_q4(rtt_bucket) as u64; // 0..=255
        let latency_bonus = 255u64.saturating_sub(rtt_pen);

        let rssi_clamped = if self.rssi_dbm < -120 {
            0u64
        } else if self.rssi_dbm > -20 {
            100u64
        } else {
            (self.rssi_dbm + 120) as u64
        };

        // Weighted raw quality in [1 .. ~610 * 256]
        let raw_quality = (bw_q4 * 180) + (latency_bonus * 60) + (rssi_clamped * 40) + 1;
        let delivery_ppm = (1_000_000u32 - self.loss_ppm) as u64;
        // Scale by delivery ratio in exact integer arithmetic.
        let scaled = (raw_quality * delivery_ppm) / 1_000_000u64;
        if scaled == 0 {
            1
        } else if scaled > u32::MAX as u64 {
            u32::MAX
        } else {
            scaled as u32
        }
    }
}

/// Errors returned by [`NeighborFrame`] construction or [`MemNetLink`] I/O.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkError {
    /// Attempted to wrap or send a zero-byte frame.
    EmptyFrame,
    /// Payload exceeds [`MAX_NEIGHBOR_FRAME_BYTES`] or the link's MTU.
    FrameTooLarge,
    /// Link transmit queue is full (`EAGAIN` / backpressure).
    QueueFull,
    /// Physical link is down or disconnected.
    LinkDown,
}

/// Fixed-capacity `#![no_std]` frame passed across a [`MemNetLink`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NeighborFrame {
    medium: TransportMedium,
    neighbor_tag: u8,
    len: u16,
    payload: [u8; MAX_NEIGHBOR_FRAME_BYTES],
}

impl NeighborFrame {
    /// Wrap `bytes` into a bounded [`NeighborFrame`].
    pub fn from_slice(
        medium: TransportMedium,
        neighbor_tag: u8,
        bytes: &[u8],
    ) -> Result<Self, LinkError> {
        if bytes.is_empty() {
            return Err(LinkError::EmptyFrame);
        }
        if bytes.len() > MAX_NEIGHBOR_FRAME_BYTES {
            return Err(LinkError::FrameTooLarge);
        }
        let mut payload = [0u8; MAX_NEIGHBOR_FRAME_BYTES];
        payload[..bytes.len()].copy_from_slice(bytes);
        Ok(Self { medium, neighbor_tag, len: bytes.len() as u16, payload })
    }

    /// Physical/logical medium associated with this frame.
    #[must_use]
    pub const fn medium(&self) -> TransportMedium {
        self.medium
    }

    /// Compact 1-byte local neighbor station tag.
    #[must_use]
    pub const fn neighbor_tag(&self) -> u8 {
        self.neighbor_tag
    }

    /// Valid payload byte slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.payload[..self.len as usize]
    }
}

/// Platform-agnostic `#![no_std]` neighbor-link trait implemented by AyeOS
/// Ring-0 drivers, Linux/Windows/macOS `memnetd` adapters, and ESP32/Arduino
/// firmware radios.
pub trait MemNetLink {
    /// Medium carried by this link.
    fn medium(&self) -> TransportMedium;

    /// Effective MTU in bytes for a single frame on this link.
    fn mtu_bytes(&self) -> u16;

    /// Current pure-integer link telemetry.
    fn metrics(&self) -> LinkMetrics;

    /// Enqueue or transmit a single [`NeighborFrame`] to a neighbor.
    fn send_frame(&mut self, frame: &NeighborFrame) -> Result<(), LinkError>;

    /// Poll for the next received [`NeighborFrame`], if any.
    fn recv_frame(&mut self) -> Result<Option<NeighborFrame>, LinkError>;
}

/// Select the index of the highest-scoring healthy link capable of carrying
/// `payload_bytes`.
///
/// When `require_router_independent` is `true` (e.g., during a router virus or
/// WAN partition), links whose [`TransportMedium::requires_internet_router`] is
/// `true` are excluded unconditionally.
#[must_use]
pub fn select_best_neighbor_link<L: MemNetLink>(
    links: &[L],
    payload_bytes: u16,
    require_router_independent: bool,
) -> Option<usize> {
    let mut best_idx: Option<usize> = None;
    let mut best_score: u32 = 0;

    for (idx, link) in links.iter().enumerate() {
        if require_router_independent && link.medium().requires_internet_router() {
            continue;
        }
        if link.mtu_bytes() < payload_bytes {
            continue;
        }
        let score = link.metrics().score_q16();
        if score > best_score {
            best_score = score;
            best_idx = Some(idx);
        }
    }
    best_idx
}

/// Bounded in-memory loopback [`MemNetLink`] for deterministic simulation,
/// bare-metal self-tests, and multi-medium failover verification.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug)]
pub struct LoopbackLink {
    medium: TransportMedium,
    metrics: LinkMetrics,
    queue: VecDeque<NeighborFrame>,
    capacity: usize,
}

#[cfg(feature = "alloc")]
impl LoopbackLink {
    /// Create a loopback link with default bounded queue capacity (`32` frames).
    #[must_use]
    pub fn new(medium: TransportMedium, metrics: LinkMetrics) -> Self {
        Self { medium, metrics, queue: VecDeque::new(), capacity: 32 }
    }

    /// Update live telemetry (e.g., simulate a router virus cutting WAN or a radio fading).
    pub fn set_metrics(&mut self, metrics: LinkMetrics) {
        self.metrics = metrics;
    }
}

#[cfg(feature = "alloc")]
impl MemNetLink for LoopbackLink {
    fn medium(&self) -> TransportMedium {
        self.medium
    }

    fn mtu_bytes(&self) -> u16 {
        self.metrics.mtu_bytes
    }

    fn metrics(&self) -> LinkMetrics {
        self.metrics
    }

    fn send_frame(&mut self, frame: &NeighborFrame) -> Result<(), LinkError> {
        if self.metrics.loss_ppm >= 1_000_000 {
            return Err(LinkError::LinkDown);
        }
        if frame.as_slice().len() > self.metrics.mtu_bytes as usize {
            return Err(LinkError::FrameTooLarge);
        }
        if self.queue.len() >= self.capacity {
            return Err(LinkError::QueueFull);
        }
        self.queue.push_back(*frame);
        Ok(())
    }

    fn recv_frame(&mut self) -> Result<Option<NeighborFrame>, LinkError> {
        Ok(self.queue.pop_front())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ilog2_1p_q4_matches_monotonic_bounds() {
        assert_eq!(ilog2_1p_q4(0), 0);
        assert_eq!(ilog2_1p_q4(1), 16);
        assert!(ilog2_1p_q4(10) < ilog2_1p_q4(100));
        assert!(ilog2_1p_q4(100) < ilog2_1p_q4(10_000));
        assert_eq!(ilog2_1p_q4(u64::MAX), 255);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn loopback_rejects_oversized_and_down_link() {
        let mut link = LoopbackLink::new(
            TransportMedium::AcousticChirp,
            LinkMetrics {
                rssi_dbm: -70,
                rtt_us: 90_000,
                bandwidth_bps: 2_400,
                loss_ppm: 1_000_000,
                mtu_bytes: 128,
            },
        );
        let frame =
            NeighborFrame::from_slice(TransportMedium::AcousticChirp, 1, &[7u8; 64]).unwrap();
        assert_eq!(link.send_frame(&frame), Err(LinkError::LinkDown));

        link.set_metrics(LinkMetrics {
            rssi_dbm: -70,
            rtt_us: 90_000,
            bandwidth_bps: 2_400,
            loss_ppm: 0,
            mtu_bytes: 64,
        });
        let big =
            NeighborFrame::from_slice(TransportMedium::AcousticChirp, 1, &[7u8; 128]).unwrap();
        assert_eq!(link.send_frame(&big), Err(LinkError::FrameTooLarge));
    }
}
