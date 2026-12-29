//! **MemNet Subway (`memnet-subway`)** — 1-Byte Local-Hop Sovereign Transport & Multiplexed
//! Encrypted Subway-Car Protocol (`#![no_std]`, `#![forbid(unsafe_code)]`, zero floats, zero C).
//!
//! # Why Subway? (Dunbar-Bounded Local Addressing, Zero Global Bloat)
//!
//! Legacy IPv4/IPv6 + Ethernet + TCP drags 54–74 bytes of global locator metadata on every packet.
//! In MemNet Subway, a node only tracks its direct neighborhood (`1..=254` Dunbar peers, addressed
//! by a **1-byte `u8` local slot**):
//!
//! 1. **2-Byte `"I'm Here"` Presence Whisper (`[0xA0 | caps4, station_tag]`):**
//!    Minimal presence pulse usable verbatim over raw 802.11 Vendor Action Frames / ESP-NOW /
//!    LoRa / serial (2 payload bytes!) or raw Ethernet L2 (`EtherType 0x8B08`, zero IPv4/IPv6/ARP/
//!    DHCP/UDP/TCP, traverses standard L2 switches transparently).
//! 2. **10-Byte Reachability Whisper (`[0xB0 | caps4, station_tag, bloom_u64_le]`):**
//!    Compact 64-bit Bloom map so a neighbor whispers *"I know the way to `google.com` / `8b.is` —
//!    pass it through me!"* without exposing global IP addresses.
//! 3. **128-Byte Uniform Encrypted Subway Car (`SUBWAY_CAR_BYTES == 128`):**
//!    Packs up to 16 variable-length "Passengers" heading for the same 1-byte next-hop station
//!    into ONE fixed-size BLAKE3-XOF encrypted + 128-bit BLAKE3-MAC authenticated carriage.
//!    At each stop, passengers for that station disembark, transit passengers transfer onto the
//!    next 1-byte hop's carriage, and new local passengers board before departure.
//!
//! # Honest Security & Physical-Layer Boundaries (`FAMILY_CONTEXT.md` §6)
//!
//! - **Cryptographic guarantees**: Confidentiality via keyed BLAKE3-XOF counter-mode stream
//!   encryption; integrity & authenticity via 128-bit keyed BLAKE3-MAC checked in constant time
//!   (`ct_eq`) before decryption or `ReplayWindow64` commit; directional per-link key derivation.
//! - **Physical-layer reality**: Raw L2 Ethernet NICs still prepend a 14-byte MAC header and pad
//!   frames to 60 bytes on the wire; 802.11 radios still emit a 24-byte MAC header + 4-byte FCS
//!   around Vendor Action Frames (`OUI 8B:15:08`). MemNet Subway removes 100% of IPv4/IPv6/ARP/
//!   DHCP/TCP/UDP/DNS bloat and keeps all routing strictly 1-byte hop-by-hop with zero global
//!   addresses inside Subway payloads.

use alloc::vec::Vec;

use crate::blake3_xof::{self, ct_eq, KEY_LEN};
use crate::replay::ReplayWindow64;
use crate::x25519_pure::{x25519_diffie_hellman, x25519_public_key};

pub use crate::subway_dns::{
    build_upstream_dns_query, decode_gateway_dns_resp, encode_gateway_dns_req,
    encode_gateway_dns_resp, extract_vm_dns_query, extract_vm_dns_query_ipv4, internet_checksum,
    is_valid_gateway_domain, parse_upstream_dns_a_answer, synthesize_vm_dns_reply_frame,
    GatewayDnsCompletion, GatewayDnsResp, GatewayDnsTable, RequesterDnsCompletion,
    RequesterDnsTable, VmDnsIntercept, DNS_PENDING_SLOTS, DNS_PENDING_TIMEOUT_MS,
    DNS_RCODE_FORMERR, DNS_RCODE_NOERROR, DNS_RCODE_NOTIMP, DNS_RCODE_NXDOMAIN, DNS_RCODE_SERVFAIL,
    GATEWAY_DNS_PORT_BASE, GATEWAY_DNS_PORT_COUNT, GATEWAY_DNS_RESP_BYTES, GATEWAY_RESP_FLAG_TC,
    GATEWAY_RESP_RCODE_MASK, MAX_GATEWAY_QNAME,
};

/// Sovereign raw Layer-2 EtherType for MemNet Subway (`0x8B08` — "8b-08").
/// Sails cleanly through standard L2 Ethernet switches (e.g. UniFi) with zero IP/ARP/UDP/TCP.
pub const ETHERTYPE_SUBWAY: u16 = 0x8B08;

/// 3-byte OUI prefix for raw 802.11 Vendor-Specific Action Frames / ESP-NOW Subway frames.
pub const WIFI_OUI_SUBWAY: [u8; 3] = [0x8B, 0x15, 0x08];

/// Broadcast MAC for L2 Ethernet `"I'm here"` presence whispers.
pub const BROADCAST_MAC: [u8; 6] = [0xFF; 6];

/// Exact byte length of a minimal `"I'm here"` presence whisper (2 bytes!).
pub const SUBWAY_WHISPER_BYTES: usize = 2;
/// Exact byte length of a `"I'm here + 64-bit Bloom reachability"` whisper (10 bytes).
pub const SUBWAY_REACH_BYTES: usize = 10;
/// Exact wire length of every encrypted MemNet Subway Car (matches `FRAG_WIRE_BYTES = 128`).
pub const SUBWAY_CAR_BYTES: usize = 128;

/// Whisper tag high nibble (`0xA0..=0xAF`): 2-byte `"I'm here"`.
pub const TAG_WHISPER_HI: u8 = 0xA0;
/// Reachability whisper high nibble (`0xB0..=0xBF`): 10-byte `"I'm here + reach_bloom"`.
pub const TAG_REACH_HI: u8 = 0xB0;
/// Subway Car magic byte (`'['` = `0x5B`, strictly disjoint from `0xA*` and `0xB*`).
pub const SUBWAY_CAR_MAGIC: u8 = 0x5B;

/// Capability bit 0: speaks raw Ethernet L2 (`EtherType 0x8B08`).
pub const CAP_ETH_L2: u8 = 1 << 0;
/// Capability bit 1: speaks raw 802.11 Action / ESP-NOW Wi-Fi frames.
pub const CAP_WIFI_RAW: u8 = 1 << 1;
/// Capability bit 2: gateway exit ("I know the way to legacy Internet / Google!").
pub const CAP_GATEWAY_EXIT: u8 = 1 << 2;
/// Capability bit 3: ready to receive & multiplex 128-byte encrypted Subway Cars.
pub const CAP_CARRIAGE_READY: u8 = 1 << 3;

/// Subway Car header flags: cabin is BLAKE3-XOF encrypted + 128-bit BLAKE3-MAC sealed.
pub const CAR_FLAG_ENCRYPTED: u8 = 1 << 0;

/// Subway Car structural bounds (C64 discipline).
pub const CAR_HEADER_BYTES: usize = 12;
pub const CAR_CABIN_BYTES: usize = 100;
pub const CAR_MAC_BYTES: usize = 16;
pub const MAX_PASSENGERS_PER_CAR: usize = 16;
pub const PASSENGER_HDR_BYTES: usize = 4;
pub const MAX_PASSENGER_PAYLOAD: usize = CAR_CABIN_BYTES - 2 - PASSENGER_HDR_BYTES; // 94 bytes
pub const MAX_SUBWAY_TTL: u8 = 16;
pub const MAX_DUNBAR_PEERS: usize = 254;
pub const MAX_BOARDING_QUEUE: usize = 64;
pub const MAX_INBOX_RETAINED: usize = 32;

/// Local broadcast destination tag (`0xFFFF`).
pub const DEST_BROADCAST: u16 = 0xFFFF;

/// Built-in Subway passenger service IDs (1 byte).
pub const SVC_PING: u8 = 0x01;
pub const SVC_PONG: u8 = 0x02;
pub const SVC_MSG: u8 = 0x03;
pub const SVC_ROUTE_HINT: u8 = 0x04;
pub const SVC_GATEWAY_REQ: u8 = 0x05;
pub const SVC_GATEWAY_RESP: u8 = 0x06;
pub const SVC_WAVE_PULSE: u8 = 0x07;
/// Encrypted household Wi-Fi credential request over authenticated Subway Car (`0x8B08`).
pub const SVC_WIFI_CRED_REQ: u8 = 0x0D;
/// Encrypted household Wi-Fi credential response over authenticated Subway Car (`0x8B08`).
pub const SVC_WIFI_CRED_RESP: u8 = 0x0E;

/// Pinned `g8t.is` crown capsule `splitmix64` (`id=ba8b4fd5d497648ef48e1c303b5e1ac1`,
/// `evidence_level=sample_and_boundary80`, `0` counterexamples, 16 x86_64 instructions).
#[inline]
#[must_use]
pub const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Deterministic FNV-1a 64-bit ASCII case-folded hash of a symbolic destination name
/// (e.g. `"google.com"`, `"8b.is"`, `"ayefire.local"`).
#[inline]
#[must_use]
pub const fn hash_dest_name_64(name: &str) -> u64 {
    let bytes = name.as_bytes();
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    let mut i = 0usize;
    while i < bytes.len() {
        let mut b = bytes[i];
        if b >= b'A' && b <= b'Z' {
            b += 32;
        }
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
        i += 1;
    }
    splitmix64(h)
}

/// Map a symbolic destination name (e.g. `"google.com"`) to a compact 2-byte Subway destination
/// tag in `256..=65534`, strictly disjoint from direct 1-byte station slots `1..=254` and
/// broadcast `0xFFFF`.
#[inline]
#[must_use]
pub const fn dest_tag16(name: &str) -> u16 {
    let h = hash_dest_name_64(name);
    let span = 65_534u64 - 256 + 1; // 65_279
    (256 + (h % span)) as u16
}

/// Derive a deterministic 1-byte station handle (`1..=254`) from a 6-byte hardware MAC/node ID.
#[inline]
#[must_use]
pub const fn station_tag_from_mac(mac: [u8; 6]) -> u8 {
    let raw = ((mac[0] as u64) << 40)
        | ((mac[1] as u64) << 32)
        | ((mac[2] as u64) << 24)
        | ((mac[3] as u64) << 16)
        | ((mac[4] as u64) << 8)
        | (mac[5] as u64);
    let mixed = splitmix64(raw ^ 0x8B08_5355_4257_4159);
    (1 + (mixed % 254)) as u8
}

/// Compute the 3-bit 64-bit Bloom reachability mask for a 16-bit Subway destination tag.
#[inline]
#[must_use]
pub const fn bloom_bits_for_tag(dst_tag: u16) -> u64 {
    let h1 = splitmix64((dst_tag as u64) ^ 0x5B01_0001);
    let h2 = splitmix64(h1 ^ 0x5B02_0002);
    let b0 = (h1 & 63) as u32;
    let b1 = ((h1 >> 8) & 63) as u32;
    let b2 = (h2 & 63) as u32;
    (1u64 << b0) | (1u64 << b1) | (1u64 << b2)
}

/// Compute the 3-bit Bloom reachability mask directly from a destination name (`"google.com"`).
#[inline]
#[must_use]
pub const fn bloom_bits_for_name(name: &str) -> u64 {
    bloom_bits_for_tag(dest_tag16(name))
}

/// Derive the 256-bit Subway link key from a shared cluster secret (e.g. `AYEOS_WICI_AUTH_KEY_HEX`).
#[must_use]
pub fn derive_cluster_link_key(cluster_secret: &[u8]) -> [u8; KEY_LEN] {
    blake3_xof::derive_key("ayeos-memnet-subway-cluster-link-v1", cluster_secret)
}

/// Derive a directional 256-bit encryption + MAC key pair from a peer link key and endpoints.
fn derive_directional_keys(
    link_key: &[u8; KEY_LEN],
    tx_station: u8,
    rx_station: u8,
) -> ([u8; KEY_LEN], [u8; KEY_LEN]) {
    let mut mat_enc = [0u8; KEY_LEN + 3];
    mat_enc[..KEY_LEN].copy_from_slice(link_key);
    mat_enc[KEY_LEN] = tx_station;
    mat_enc[KEY_LEN + 1] = rx_station;
    mat_enc[KEY_LEN + 2] = 0xE1;
    let enc_key = blake3_xof::derive_key("ayeos-subway-xof-enc-v1", &mat_enc);

    let mut mat_mac = mat_enc;
    mat_mac[KEY_LEN + 2] = 0xA2;
    let mac_key = blake3_xof::derive_key("ayeos-subway-b3-mac-v1", &mat_mac);
    (enc_key, mac_key)
}

/// Decoded presence whisper (either 2-byte `"I'm here"` or 10-byte `"I'm here + reach_bloom"`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WhisperFrame {
    pub caps: u8,
    pub station_tag: u8,
    pub reach_bloom: Option<u64>,
}

/// Encode a minimal **2-byte `"I'm here"`** presence whisper.
#[inline]
#[must_use]
pub const fn encode_whisper_2b(caps: u8, station_tag: u8) -> [u8; SUBWAY_WHISPER_BYTES] {
    [TAG_WHISPER_HI | (caps & 0x0F), station_tag]
}

/// Encode a **10-byte `"I'm here + 64-bit Bloom reachability"`** whisper.
#[inline]
#[must_use]
pub const fn encode_reach_whisper_10b(
    caps: u8,
    station_tag: u8,
    reach_bloom: u64,
) -> [u8; SUBWAY_REACH_BYTES] {
    let b = reach_bloom.to_le_bytes();
    [TAG_REACH_HI | (caps & 0x0F), station_tag, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]
}

/// Parse a 2-byte `"I'm here"` or 10-byte reach whisper (tolerating trailing Ethernet L2 padding).
#[must_use]
pub fn parse_whisper(bytes: &[u8]) -> Option<WhisperFrame> {
    if bytes.len() < SUBWAY_WHISPER_BYTES {
        return None;
    }
    let hi = bytes[0] & 0xF0;
    let caps = bytes[0] & 0x0F;
    let station_tag = bytes[1];
    if station_tag == 0 || station_tag == 0xFF {
        return None;
    }
    if hi == TAG_WHISPER_HI {
        return Some(WhisperFrame { caps, station_tag, reach_bloom: None });
    }
    if hi == TAG_REACH_HI && bytes.len() >= SUBWAY_REACH_BYTES {
        let bloom = u64::from_le_bytes([
            bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9],
        ]);
        return Some(WhisperFrame { caps, station_tag, reach_bloom: Some(bloom) });
    }
    None
}

/// Wrap any Subway payload (2-byte whisper, 10-byte reach, or 128-byte Subway Car) in a raw
/// Layer-2 Ethernet frame (`EtherType 0x8B08`) — zero IPv4, zero IPv6, zero ARP, zero UDP/TCP.
#[must_use]
pub fn wrap_ethernet_l2(dst_mac: [u8; 6], src_mac: [u8; 6], payload: &[u8]) -> Vec<u8> {
    let min_payload = 46usize;
    let total = 14 + payload.len().max(min_payload);
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&dst_mac);
    out.extend_from_slice(&src_mac);
    out.extend_from_slice(&ETHERTYPE_SUBWAY.to_be_bytes());
    out.extend_from_slice(payload);
    while out.len() < 60 {
        out.push(0);
    }
    out
}

/// Unwrap an incoming Layer-2 Ethernet frame if it carries `EtherType 0x8B08`.
/// Returns `(src_mac, subway_payload)`.
#[must_use]
pub fn unwrap_ethernet_l2(frame: &[u8]) -> Option<([u8; 6], &[u8])> {
    if frame.len() < 14 + SUBWAY_WHISPER_BYTES {
        return None;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype != ETHERTYPE_SUBWAY {
        return None;
    }
    let src_mac = [frame[6], frame[7], frame[8], frame[9], frame[10], frame[11]];
    Some((src_mac, &frame[14..]))
}

/// Wrap a Subway payload in a 3-byte OUI Vendor-Specific 802.11 Action / ESP-NOW body.
#[must_use]
pub fn wrap_wifi_action_payload(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(WIFI_OUI_SUBWAY.len() + payload.len());
    out.extend_from_slice(&WIFI_OUI_SUBWAY);
    out.extend_from_slice(payload);
    out
}

/// Unwrap an 802.11 Vendor-Specific Action / ESP-NOW Subway payload.
#[must_use]
pub fn unwrap_wifi_action_payload(body: &[u8]) -> Option<&[u8]> {
    if body.len() < WIFI_OUI_SUBWAY.len() + SUBWAY_WHISPER_BYTES {
        return None;
    }
    if body[0..3] != WIFI_OUI_SUBWAY {
        return None;
    }
    Some(&body[3..])
}

/// One passenger riding inside a 128-byte encrypted Subway Car.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Passenger {
    /// Target destination: `1..=254` (direct 1-byte station), `256..=65534` (`dest_tag16`),
    /// or `0xFFFF` (local station broadcast).
    pub dst_tag: u16,
    /// 1-byte service selector (`SVC_*`).
    pub service: u8,
    /// Remaining hop budget (`1..=16`).
    pub ttl: u8,
    /// Origin station handle (`1..=254`, informational inside encrypted cabin).
    pub origin_station: u8,
    /// Passenger payload (`<= MAX_PASSENGER_PAYLOAD = 94` bytes).
    pub payload: Vec<u8>,
}

impl Passenger {
    /// Construct a validated passenger (`payload.len() <= 94`, `ttl` clamped `1..=16`).
    pub fn new(
        dst_tag: u16,
        service: u8,
        origin_station: u8,
        ttl: u8,
        payload: &[u8],
    ) -> Result<Self, SubwayError> {
        if payload.len() > MAX_PASSENGER_PAYLOAD {
            return Err(SubwayError::PayloadTooLarge);
        }
        if dst_tag == 0 {
            return Err(SubwayError::InvalidDestination);
        }
        Ok(Self {
            dst_tag,
            service,
            ttl: ttl.clamp(1, MAX_SUBWAY_TTL),
            origin_station,
            payload: payload.to_vec(),
        })
    }

    #[inline]
    #[must_use]
    pub fn wire_len(&self) -> usize {
        PASSENGER_HDR_BYTES + self.payload.len()
    }
}

/// A passenger that disembarked locally at this station.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveredPassenger {
    pub via_slot: u8,
    pub from_station: u8,
    pub dst_tag: u16,
    pub service: u8,
    pub payload: Vec<u8>,
    pub received_ms: u64,
}

/// Fail-closed Subway error codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubwayError {
    PayloadTooLarge,
    InvalidDestination,
    NoRoute,
    QueueFull,
    UnknownPeer,
    BadMagic,
    ExpiredTtl,
    ReplayRejected,
    AuthFailed,
    MalformedCabin,
}

/// Wire discriminator for authenticated 64-byte per-boot ephemeral X25519 Subway rekey frames.
pub const REKEY_MAGIC: [u8; 2] = [0x8B, 0xE1];
/// Fixed wire size of a per-boot ephemeral X25519 rekey frame (`64 B`).
pub const SUBWAY_REKEY_BYTES: usize = 64;
const REKEY_FLAG_RESPONSE: u8 = 0x01;

/// One Dunbar neighbor bound to a 1-byte local station slot (`1..=254`).
#[derive(Clone, Debug)]
pub struct SubwayPeer {
    pub slot: u8,
    pub remote_station: u8,
    pub link_addr: [u8; 6],
    pub caps: u8,
    pub reach_bloom: u64,
    pub last_heard_ms: u64,
    pub whispers_rx: u64,
    pub cars_rx: u64,
    pub cars_tx: u64,
    pub passengers_rx: u64,
    pub passengers_tx: u64,
    pub tx_seq: u64,
    pub rx_replay: ReplayWindow64,
    pub link_key: [u8; KEY_LEN],
    pub remote_boot_nonce: [u8; 8],
    pub ephemeral_session_active: bool,
}

/// Summary returned after authenticating, decrypting, and processing one incoming 128-byte car.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArrivalReport {
    pub via_slot: u8,
    pub from_station: u8,
    pub car_seq: u64,
    pub disembarked: usize,
    pub transferred: usize,
    pub dropped_no_route: usize,
    pub auto_pongs_queued: usize,
}

/// Snapshot counters for telemetry (`GET /api/subway` and `aye> subway status`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SubwayStats {
    pub whispers_tx: u64,
    pub whispers_rx: u64,
    pub cars_tx: u64,
    pub cars_rx: u64,
    pub passengers_boarded: u64,
    pub passengers_disembarked: u64,
    pub passengers_transferred: u64,
    pub auth_failures: u64,
    pub replay_drops: u64,
    pub route_drops: u64,
    /// Passengers per transmitted car: index `0..=6` counts cars that left with `1..=7`
    /// passengers, index `7` counts cars with 8 or more.
    pub passengers_per_car_hist: [u64; 8],
}

#[derive(Clone, Debug)]
struct QueuedBoarding {
    hop_slot: u8,
    passenger: Passenger,
}

/// One MemNet Subway Station: manages `<= 254` Dunbar 1-byte neighbors, small-world greedy
/// routing via 64-bit Bloom reachability, passenger boarding/disembarking/transfers, and
/// uniform 128-byte BLAKE3-XOF + BLAKE3-MAC encrypted carriages.
pub struct SubwayStation {
    pub station_tag: u8,
    pub caps: u8,
    pub local_reach_bloom: u64,
    pub default_link_key: [u8; KEY_LEN],
    boot_x25519_sk: [u8; KEY_LEN],
    boot_x25519_pub: [u8; KEY_LEN],
    boot_nonce: [u8; 8],
    peers: Vec<SubwayPeer>,
    boarding: Vec<QueuedBoarding>,
    inbox: Vec<DeliveredPassenger>,
    pub stats: SubwayStats,
}

fn derive_boot_material(boot_seed: &[u8; 32], station_tag: u8) -> ([u8; 32], [u8; 32], [u8; 8]) {
    let mut mat = [0u8; 33];
    mat[..32].copy_from_slice(boot_seed);
    mat[32] = station_tag;
    let sk = blake3_xof::derive_key("ayeos-subway-boot-x25519-sk-v2", &mat);
    let pk = x25519_public_key(&sk);
    let nonce_full = blake3_xof::derive_key("ayeos-subway-boot-nonce-v2", &mat);
    let mut nonce = [0u8; 8];
    nonce.copy_from_slice(&nonce_full[..8]);
    if nonce == [0u8; 8] {
        nonce[0] = 1;
    }
    (sk, pk, nonce)
}

fn derive_ephemeral_session_key(
    cluster_key: &[u8; KEY_LEN],
    x25519_shared: &[u8; 32],
    station_a: u8,
    nonce_a: [u8; 8],
    station_b: u8,
    nonce_b: [u8; 8],
) -> [u8; KEY_LEN] {
    let (s_lo, n_lo, s_hi, n_hi) = if (station_a, nonce_a) <= (station_b, nonce_b) {
        (station_a, nonce_a, station_b, nonce_b)
    } else {
        (station_b, nonce_b, station_a, nonce_a)
    };
    let mut mat = [0u8; KEY_LEN + 32 + 18];
    mat[0..32].copy_from_slice(cluster_key);
    mat[32..64].copy_from_slice(x25519_shared);
    mat[64] = s_lo;
    mat[65..73].copy_from_slice(&n_lo);
    mat[73] = s_hi;
    mat[74..82].copy_from_slice(&n_hi);
    blake3_xof::derive_key("ayeos-subway-ephemeral-session-v2", &mat)
}

impl SubwayStation {
    /// Create a new station with a 1-byte handle (`1..=254`), capability bits, and 256-bit link key.
    ///
    /// Hardware nodes should call [`Self::new_with_boot_seed`] or [`Self::set_boot_entropy`] with
    /// fresh hardware entropy on every boot so ephemeral X25519 rekeying rotates session keys
    /// across reboots.
    #[must_use]
    pub fn new(station_tag: u8, caps: u8, default_link_key: [u8; KEY_LEN]) -> Self {
        let mut fallback_seed = default_link_key;
        fallback_seed[0] ^= station_tag;
        Self::new_with_boot_seed(station_tag, caps, default_link_key, fallback_seed)
    }

    /// Create a new station initialized with fresh per-boot hardware entropy (`boot_seed`)
    /// for ephemeral X25519 link-key rotation across reboots.
    #[must_use]
    pub fn new_with_boot_seed(
        station_tag: u8,
        caps: u8,
        default_link_key: [u8; KEY_LEN],
        boot_seed: [u8; 32],
    ) -> Self {
        let tag = if station_tag == 0 || station_tag == 0xFF { 1 } else { station_tag };
        let (boot_x25519_sk, boot_x25519_pub, boot_nonce) = derive_boot_material(&boot_seed, tag);
        let mut st = Self {
            station_tag: tag,
            caps: caps & 0x0F,
            local_reach_bloom: 0,
            default_link_key,
            boot_x25519_sk,
            boot_x25519_pub,
            boot_nonce,
            peers: Vec::new(),
            boarding: Vec::new(),
            inbox: Vec::new(),
            stats: SubwayStats::default(),
        };
        st.advertise_tag(u16::from(tag));
        st
    }

    /// Re-seed per-boot ephemeral X25519 keypair and boot nonce from fresh hardware entropy.
    pub fn set_boot_entropy(&mut self, boot_seed: [u8; 32]) {
        let (sk, pk, nonce) = derive_boot_material(&boot_seed, self.station_tag);
        self.boot_x25519_sk = sk;
        self.boot_x25519_pub = pk;
        self.boot_nonce = nonce;
    }

    fn build_rekey_frame(
        &self,
        is_response: bool,
        peer_echo_lo: [u8; 4],
    ) -> [u8; SUBWAY_REKEY_BYTES] {
        let mut wire = [0u8; SUBWAY_REKEY_BYTES];
        wire[0..2].copy_from_slice(&REKEY_MAGIC);
        wire[2] = self.station_tag;
        wire[3] = if is_response { REKEY_FLAG_RESPONSE } else { 0 };
        wire[4..12].copy_from_slice(&self.boot_nonce);
        wire[12..16].copy_from_slice(&peer_echo_lo);
        wire[16..48].copy_from_slice(&self.boot_x25519_pub);
        let mac_key = blake3_xof::derive_key("ayeos-subway-rekey-mac-v2", &self.default_link_key);
        let tag = blake3_xof::keyed_hash(&mac_key, &wire[0..48]);
        wire[48..64].copy_from_slice(&tag[..16]);
        wire
    }

    /// Emit an authenticated 64-byte per-boot ephemeral X25519 rekey Init frame.
    #[must_use]
    pub fn emit_boot_rekey_init(&self) -> [u8; SUBWAY_REKEY_BYTES] {
        self.build_rekey_frame(false, [0u8; 4])
    }

    /// Ingest an authenticated 64-byte per-boot ephemeral X25519 rekey frame from `link_addr`.
    ///
    /// On a fresh `remote_boot_nonce` (initial connect or neighbor reboot after power outage):
    /// - derives a brand-new forward-secure ephemeral `peer.link_key` via X25519 + cluster PSK,
    /// - resets `peer.tx_seq` and `peer.rx_replay` so rebooted neighbors never hit replay lockout
    ///   and never reuse XOF keystreams!
    ///
    /// Replayed Init frames carrying the SAME `remote_boot_nonce` do NOT reset `rx_replay`.
    pub fn ingest_boot_rekey(
        &mut self,
        link_addr: [u8; 6],
        wire: &[u8],
    ) -> Result<Option<[u8; SUBWAY_REKEY_BYTES]>, SubwayError> {
        if wire.len() < SUBWAY_REKEY_BYTES || wire[0..2] != REKEY_MAGIC {
            return Err(SubwayError::BadMagic);
        }
        let mac_key = blake3_xof::derive_key("ayeos-subway-rekey-mac-v2", &self.default_link_key);
        let expected = blake3_xof::keyed_hash(&mac_key, &wire[0..48]);
        if !ct_eq(&expected[..16], &wire[48..64]) {
            self.stats.auth_failures = self.stats.auth_failures.saturating_add(1);
            return Err(SubwayError::AuthFailed);
        }

        let remote_station = wire[2];
        if remote_station == 0 || remote_station == 0xFF || remote_station == self.station_tag {
            return Err(SubwayError::UnknownPeer);
        }
        let is_response = (wire[3] & REKEY_FLAG_RESPONSE) != 0;
        let mut remote_boot_nonce = [0u8; 8];
        remote_boot_nonce.copy_from_slice(&wire[4..12]);
        if remote_boot_nonce == [0u8; 8] {
            return Err(SubwayError::AuthFailed);
        }
        if is_response && !ct_eq(&wire[12..16], &self.boot_nonce[0..4]) {
            return Err(SubwayError::AuthFailed);
        }
        let mut remote_pub = [0u8; 32];
        remote_pub.copy_from_slice(&wire[16..48]);
        let shared = x25519_diffie_hellman(&self.boot_x25519_sk, &remote_pub).map_err(|_| {
            self.stats.auth_failures = self.stats.auth_failures.saturating_add(1);
            SubwayError::AuthFailed
        })?;

        let peer_idx = self
            .peers
            .iter()
            .position(|p| p.link_addr == link_addr)
            .ok_or(SubwayError::UnknownPeer)?;
        let already_same_boot = self.peers[peer_idx].ephemeral_session_active
            && ct_eq(&self.peers[peer_idx].remote_boot_nonce, &remote_boot_nonce);

        if !already_same_boot {
            let session_key = derive_ephemeral_session_key(
                &self.default_link_key,
                &shared,
                self.station_tag,
                self.boot_nonce,
                remote_station,
                remote_boot_nonce,
            );
            let peer = &mut self.peers[peer_idx];
            peer.remote_station = remote_station;
            peer.link_key = session_key;
            peer.tx_seq = 0;
            peer.rx_replay = ReplayWindow64::new();
            peer.remote_boot_nonce = remote_boot_nonce;
            peer.ephemeral_session_active = true;
        }

        if !is_response {
            let mut echo = [0u8; 4];
            echo.copy_from_slice(&remote_boot_nonce[0..4]);
            Ok(Some(self.build_rekey_frame(true, echo)))
        } else {
            Ok(None)
        }
    }

    /// Whether `slot` has completed per-boot ephemeral X25519 session rotation.
    #[must_use]
    pub fn boot_session_established(&self, slot: u8) -> bool {
        self.peer_by_slot(slot).is_some_and(|p| p.ephemeral_session_active)
    }

    /// Advertise that THIS station knows how to reach a symbolic destination (e.g. `"google.com"`).
    pub fn advertise_name(&mut self, name: &str) {
        self.advertise_tag(dest_tag16(name));
    }

    /// Advertise a numeric destination tag in this station's 64-bit reachability Bloom filter.
    pub fn advertise_tag(&mut self, dst_tag: u16) {
        self.local_reach_bloom |= bloom_bits_for_tag(dst_tag);
    }

    /// Test whether a destination tag matches this station's advertised local reachability.
    #[inline]
    #[must_use]
    pub const fn matches_local_reach(&self, dst_tag: u16) -> bool {
        let bits = bloom_bits_for_tag(dst_tag);
        (self.local_reach_bloom & bits) == bits
    }

    /// Build a minimal **2-byte `"I'm here"`** presence whisper and bump TX counter.
    pub fn emit_whisper_2b(&mut self) -> [u8; SUBWAY_WHISPER_BYTES] {
        self.stats.whispers_tx = self.stats.whispers_tx.saturating_add(1);
        encode_whisper_2b(self.caps, self.station_tag)
    }

    /// Build a **10-byte `"I'm here + reach_bloom"`** whisper and bump TX counter.
    pub fn emit_reach_whisper_10b(&mut self) -> [u8; SUBWAY_REACH_BYTES] {
        self.stats.whispers_tx = self.stats.whispers_tx.saturating_add(1);
        encode_reach_whisper_10b(self.caps, self.station_tag, self.local_reach_bloom)
    }

    /// Read-only view of all active 1-byte Dunbar neighbors.
    #[must_use]
    pub fn peers(&self) -> &[SubwayPeer] {
        &self.peers
    }

    /// Read-only view of recently disembarked local passengers.
    #[must_use]
    pub fn inbox(&self) -> &[DeliveredPassenger] {
        &self.inbox
    }

    /// Zeroize and clear retained inbox payloads for a sensitive service (e.g. `SVC_WIFI_CRED_RESP`)
    /// immediately after the kernel consumes them so credentials never linger in telemetry queues.
    pub fn redact_inbox_service(&mut self, service: u8) {
        for msg in &mut self.inbox {
            if msg.service == service && !msg.payload.is_empty() {
                msg.payload.fill(0);
                msg.payload.clear();
            }
        }
    }

    /// Pending outbound passengers waiting for the next departing subway car.
    #[must_use]
    pub fn boarding_len(&self) -> usize {
        self.boarding.len()
    }

    /// Lookup peer by its 1-byte local slot (`1..=254`).
    #[must_use]
    pub fn peer_by_slot(&self, slot: u8) -> Option<&SubwayPeer> {
        self.peers.iter().find(|p| p.slot == slot)
    }

    /// Override a specific 1-byte neighbor's link key (e.g. after X25519 key agreement).
    pub fn set_peer_key(&mut self, slot: u8, key: [u8; KEY_LEN]) -> bool {
        if let Some(p) = self.peers.iter_mut().find(|p| p.slot == slot) {
            p.link_key = key;
            true
        } else {
            false
        }
    }

    /// Manually teach this station that 1-byte peer `slot` knows the way to `name` (`"google.com"`).
    pub fn add_peer_route_hint(&mut self, slot: u8, name: &str) -> bool {
        if let Some(p) = self.peers.iter_mut().find(|p| p.slot == slot) {
            p.reach_bloom |= bloom_bits_for_name(name);
            true
        } else {
            false
        }
    }

    /// Register or refresh a 1-byte Dunbar neighbor from an incoming 2-byte or 10-byte whisper.
    /// Returns the peer's assigned 1-byte local slot (`1..=254`).
    pub fn ingest_whisper(&mut self, link_addr: [u8; 6], bytes: &[u8], now_ms: u64) -> Option<u8> {
        let w = parse_whisper(bytes)?;
        // Never bind our own echoed broadcast frame.
        if link_addr == [0; 6] || link_addr == BROADCAST_MAC {
            return None;
        }
        self.stats.whispers_rx = self.stats.whispers_rx.saturating_add(1);
        let reach = w.reach_bloom.unwrap_or(0) | bloom_bits_for_tag(u16::from(w.station_tag));

        if let Some(existing) = self.peers.iter_mut().find(|p| p.link_addr == link_addr) {
            existing.remote_station = w.station_tag;
            existing.caps = w.caps;
            existing.reach_bloom |= reach;
            existing.last_heard_ms = now_ms;
            existing.whispers_rx = existing.whispers_rx.saturating_add(1);
            return Some(existing.slot);
        }

        if self.peers.len() >= MAX_DUNBAR_PEERS {
            // Evict the stalest neighbor to keep Dunbar table strictly bounded (`<= 254`).
            if let Some((stale_idx, _)) =
                self.peers.iter().enumerate().min_by_key(|(_, p)| p.last_heard_ms)
            {
                let reused_slot = self.peers[stale_idx].slot;
                self.peers[stale_idx] = SubwayPeer {
                    slot: reused_slot,
                    remote_station: w.station_tag,
                    link_addr,
                    caps: w.caps,
                    reach_bloom: reach,
                    last_heard_ms: now_ms,
                    whispers_rx: 1,
                    cars_rx: 0,
                    cars_tx: 0,
                    passengers_rx: 0,
                    passengers_tx: 0,
                    tx_seq: 0,
                    rx_replay: ReplayWindow64::new(),
                    link_key: self.default_link_key,
                    remote_boot_nonce: [0u8; 8],
                    ephemeral_session_active: false,
                };
                return Some(reused_slot);
            }
            return None;
        }

        // Allocate the lowest free 1-byte slot in `1..=254`.
        let mut next_slot = 1u8;
        while next_slot < 255 && self.peers.iter().any(|p| p.slot == next_slot) {
            next_slot += 1;
        }
        if next_slot == 255 {
            return None;
        }
        self.peers.push(SubwayPeer {
            slot: next_slot,
            remote_station: w.station_tag,
            link_addr,
            caps: w.caps,
            reach_bloom: reach,
            last_heard_ms: now_ms,
            whispers_rx: 1,
            cars_rx: 0,
            cars_tx: 0,
            passengers_rx: 0,
            passengers_tx: 0,
            tx_seq: 0,
            rx_replay: ReplayWindow64::new(),
            link_key: self.default_link_key,
            remote_boot_nonce: [0u8; 8],
            ephemeral_session_active: false,
        });
        Some(next_slot)
    }

    /// Small-World Greedy Next-Hop selector: returns the 1-byte local slot (`1..=254`) that
    /// knows the way to `dst_tag` (direct station -> Bloom reach match -> `CAP_GATEWAY_EXIT`).
    #[must_use]
    pub fn choose_next_hop(&self, dst_tag: u16, exclude_slot: Option<u8>) -> Option<u8> {
        if dst_tag == 0 {
            return None;
        }
        // 1. Direct 1-byte local slot or remote station tag match.
        if dst_tag <= 254 {
            let target = dst_tag as u8;
            if let Some(p) =
                self.peers.iter().find(|p| Some(p.slot) != exclude_slot && p.slot == target)
            {
                return Some(p.slot);
            }
            if let Some(p) = self
                .peers
                .iter()
                .find(|p| Some(p.slot) != exclude_slot && p.remote_station == target)
            {
                return Some(p.slot);
            }
        }
        // 2. Small-World Bloom Reachability match ("Peer #7 knows the way to google.com!").
        let need = bloom_bits_for_tag(dst_tag);
        if let Some(best) = self
            .peers
            .iter()
            .filter(|p| Some(p.slot) != exclude_slot && (p.reach_bloom & need) == need)
            .max_by_key(|p| p.last_heard_ms)
        {
            return Some(best.slot);
        }
        // 3. Gateway Exit fallback for symbolic destinations ("AyeFire knows the way!").
        if dst_tag >= 256 && dst_tag != DEST_BROADCAST {
            if let Some(gw) = self
                .peers
                .iter()
                .filter(|p| Some(p.slot) != exclude_slot && (p.caps & CAP_GATEWAY_EXIT) != 0)
                .max_by_key(|p| p.last_heard_ms)
            {
                return Some(gw.slot);
            }
        }
        None
    }

    /// Most recently heard `CAP_GATEWAY_EXIT` neighbor that whispered or sent a car within
    /// `max_age_ms`. Returns its 1-byte local slot.
    #[must_use]
    pub fn gateway_exit_slot(&self, now_ms: u64, max_age_ms: u64) -> Option<u8> {
        self.peers
            .iter()
            .filter(|p| {
                (p.caps & CAP_GATEWAY_EXIT) != 0
                    && now_ms.saturating_sub(p.last_heard_ms) <= max_age_ms
            })
            .max_by_key(|p| p.last_heard_ms)
            .map(|p| p.slot)
    }

    /// Board a passenger onto a specific 1-byte neighbor slot's outbound carriage.
    pub fn board_for_slot(
        &mut self,
        hop_slot: u8,
        passenger: Passenger,
    ) -> Result<u8, SubwayError> {
        if self.peer_by_slot(hop_slot).is_none() {
            return Err(SubwayError::UnknownPeer);
        }
        if self.boarding.len() >= MAX_BOARDING_QUEUE {
            return Err(SubwayError::QueueFull);
        }
        self.boarding.push(QueuedBoarding { hop_slot, passenger });
        self.stats.passengers_boarded = self.stats.passengers_boarded.saturating_add(1);
        Ok(hop_slot)
    }

    /// Board a passenger by symbolic destination name (`"google.com"`, `"8b.is"`) — zero IP needed!
    pub fn board_for_name(
        &mut self,
        name: &str,
        service: u8,
        payload: &[u8],
    ) -> Result<(u8, u16), SubwayError> {
        let tag = dest_tag16(name);
        let hop = self.choose_next_hop(tag, None).ok_or(SubwayError::NoRoute)?;
        let p = Passenger::new(tag, service, self.station_tag, MAX_SUBWAY_TTL, payload)?;
        self.board_for_slot(hop, p)?;
        Ok((hop, tag))
    }

    /// Board a passenger directly for a 1-byte Dunbar peer slot (`1..=254`).
    pub fn board_direct(
        &mut self,
        slot: u8,
        service: u8,
        payload: &[u8],
    ) -> Result<u8, SubwayError> {
        let remote_tag = self.peer_by_slot(slot).ok_or(SubwayError::UnknownPeer)?.remote_station;
        let p = Passenger::new(
            u16::from(remote_tag),
            service,
            self.station_tag,
            MAX_SUBWAY_TTL,
            payload,
        )?;
        self.board_for_slot(slot, p)
    }

    /// Pack all waiting passengers into uniform **128-byte encrypted Subway Cars**, coalescing
    /// multiple small passengers heading to the same 1-byte `hop_slot` into ONE carriage!
    /// Returns `(hop_slot, peer_link_addr, wire_128_bytes)` for each departing carriage.
    pub fn depart_carriages(&mut self) -> Vec<(u8, [u8; 6], [u8; SUBWAY_CAR_BYTES])> {
        let mut departed = Vec::new();
        while !self.boarding.is_empty() {
            let hop_slot = self.boarding[0].hop_slot;
            // Collect as many passengers for `hop_slot` as fit into one 100-byte cabin!
            let mut batch: Vec<Passenger> = Vec::new();
            let mut used = 2usize; // [passenger_count, origin_station]
            let mut min_ttl = MAX_SUBWAY_TTL;
            let mut remaining = Vec::with_capacity(self.boarding.len());

            for item in core::mem::take(&mut self.boarding) {
                if item.hop_slot == hop_slot
                    && batch.len() < MAX_PASSENGERS_PER_CAR
                    && used + item.passenger.wire_len() <= CAR_CABIN_BYTES
                {
                    used += item.passenger.wire_len();
                    if item.passenger.ttl < min_ttl {
                        min_ttl = item.passenger.ttl;
                    }
                    batch.push(item.passenger);
                } else {
                    remaining.push(item);
                }
            }
            self.boarding = remaining;
            if batch.is_empty() {
                continue;
            }

            let Some(peer) = self.peers.iter_mut().find(|p| p.slot == hop_slot) else {
                continue;
            };
            peer.tx_seq = peer.tx_seq.wrapping_add(1).max(1);
            let seq = peer.tx_seq;
            let remote_station = peer.remote_station;
            let link_addr = peer.link_addr;
            let link_key = peer.link_key;
            let pass_count = batch.len();

            let car = seal_carriage(
                &link_key,
                self.station_tag,
                remote_station,
                hop_slot,
                min_ttl,
                seq,
                &batch,
            );
            peer.cars_tx = peer.cars_tx.saturating_add(1);
            peer.passengers_tx = peer.passengers_tx.saturating_add(pass_count as u64);
            self.stats.cars_tx = self.stats.cars_tx.saturating_add(1);
            let bucket = pass_count.clamp(1, 8) - 1;
            self.stats.passengers_per_car_hist[bucket] =
                self.stats.passengers_per_car_hist[bucket].saturating_add(1);
            departed.push((hop_slot, link_addr, car));
        }
        departed
    }

    /// Authenticate, decrypt, disembark local passengers, auto-pong `SVC_PING`, and seamlessly
    /// transfer transit passengers onto the next 1-byte hop's outbound subway car!
    pub fn receive_carriage(
        &mut self,
        link_addr: [u8; 6],
        wire: &[u8],
        now_ms: u64,
    ) -> Result<ArrivalReport, SubwayError> {
        if wire.len() < SUBWAY_CAR_BYTES {
            return Err(SubwayError::BadMagic);
        }
        if wire[0] != SUBWAY_CAR_MAGIC {
            return Err(SubwayError::BadMagic);
        }
        let ttl = wire[3];
        if ttl == 0 || ttl > MAX_SUBWAY_TTL {
            return Err(SubwayError::ExpiredTtl);
        }
        let car_seq = u64::from_le_bytes([
            wire[4], wire[5], wire[6], wire[7], wire[8], wire[9], wire[10], wire[11],
        ]);

        let Some(peer_idx) = self.peers.iter().position(|p| p.link_addr == link_addr) else {
            return Err(SubwayError::UnknownPeer);
        };

        // 1. Check replay window BEFORE MAC (fail-closed cheap filter), commit ONLY AFTER MAC OK!
        if !self.peers[peer_idx].rx_replay.check(car_seq) {
            self.stats.replay_drops = self.stats.replay_drops.saturating_add(1);
            return Err(SubwayError::ReplayRejected);
        }

        let peer_slot = self.peers[peer_idx].slot;
        let peer_remote = self.peers[peer_idx].remote_station;
        let link_key = self.peers[peer_idx].link_key;

        // 2. Verify 128-bit keyed BLAKE3-MAC in constant time BEFORE decryption or replay commit!
        let (enc_key, mac_key) = derive_directional_keys(&link_key, peer_remote, self.station_tag);
        let expected_full =
            blake3_xof::keyed_hash(&mac_key, &wire[..CAR_HEADER_BYTES + CAR_CABIN_BYTES]);
        if !ct_eq(
            &expected_full[..CAR_MAC_BYTES],
            &wire[CAR_HEADER_BYTES + CAR_CABIN_BYTES..SUBWAY_CAR_BYTES],
        ) {
            self.stats.auth_failures = self.stats.auth_failures.saturating_add(1);
            return Err(SubwayError::AuthFailed);
        }

        // 3. MAC verified! Commit replay sequence & decrypt 100-byte cabin.
        self.peers[peer_idx].rx_replay.commit(car_seq);
        self.peers[peer_idx].last_heard_ms = now_ms;
        self.peers[peer_idx].cars_rx = self.peers[peer_idx].cars_rx.saturating_add(1);
        self.stats.cars_rx = self.stats.cars_rx.saturating_add(1);

        let mut cabin = [0u8; CAR_CABIN_BYTES];
        cabin.copy_from_slice(&wire[CAR_HEADER_BYTES..CAR_HEADER_BYTES + CAR_CABIN_BYTES]);
        if (wire[2] & CAR_FLAG_ENCRYPTED) != 0 {
            let mut nonce = [0u8; 12];
            nonce[0..8].copy_from_slice(&car_seq.to_le_bytes());
            nonce[8] = wire[1]; // hop_slot
            nonce[9] = wire[2]; // car_flags
            nonce[10] = peer_remote;
            nonce[11] = self.station_tag;
            blake3_xof::xof_keyed_xor_in_place(
                &enc_key,
                b"aye-subway-cabin",
                &nonce,
                0,
                &mut cabin,
            );
        }

        // 4. Unpack multiplexed passengers from the 100-byte cabin.
        let p_count = cabin[0] as usize;
        let from_station = cabin[1];
        if p_count > MAX_PASSENGERS_PER_CAR {
            return Err(SubwayError::MalformedCabin);
        }
        let mut cursor = 2usize;
        let mut passengers = Vec::with_capacity(p_count);
        for _ in 0..p_count {
            if cursor + PASSENGER_HDR_BYTES > CAR_CABIN_BYTES {
                return Err(SubwayError::MalformedCabin);
            }
            let dst_tag = u16::from_le_bytes([cabin[cursor], cabin[cursor + 1]]);
            let service = cabin[cursor + 2];
            let plen = cabin[cursor + 3] as usize;
            cursor += PASSENGER_HDR_BYTES;
            if cursor + plen > CAR_CABIN_BYTES {
                return Err(SubwayError::MalformedCabin);
            }
            passengers.push(Passenger {
                dst_tag,
                service,
                ttl: ttl.saturating_sub(1),
                origin_station: from_station,
                payload: cabin[cursor..cursor + plen].to_vec(),
            });
            cursor += plen;
        }
        self.peers[peer_idx].passengers_rx =
            self.peers[peer_idx].passengers_rx.saturating_add(passengers.len() as u64);

        let mut report = ArrivalReport {
            via_slot: peer_slot,
            from_station,
            car_seq,
            ..ArrivalReport::default()
        };

        // 5. Station stop logic: Disembark local passengers, transfer transit passengers!
        for p in passengers {
            let is_for_me = p.dst_tag == u16::from(self.station_tag)
                || p.dst_tag == DEST_BROADCAST
                || ((self.caps & CAP_GATEWAY_EXIT) != 0
                    && (self.matches_local_reach(p.dst_tag)
                        // A gateway exit is the terminus for every name-addressed gateway
                        // request, not only the handful of names in its reach Bloom.
                        || (p.service == SVC_GATEWAY_REQ
                            && p.dst_tag >= 256
                            && p.dst_tag != DEST_BROADCAST)));

            if is_for_me {
                // Auto-reply to `SVC_PING` with `SVC_PONG` back onto the incoming 1-byte stop!
                if p.service == SVC_PING {
                    if let Ok(pong) = Passenger::new(
                        u16::from(from_station),
                        SVC_PONG,
                        self.station_tag,
                        MAX_SUBWAY_TTL,
                        &p.payload,
                    ) {
                        if self.board_for_slot(peer_slot, pong).is_ok() {
                            report.auto_pongs_queued += 1;
                        }
                    }
                }
                if self.inbox.len() >= MAX_INBOX_RETAINED {
                    self.inbox.remove(0);
                }
                self.inbox.push(DeliveredPassenger {
                    via_slot: peer_slot,
                    from_station,
                    dst_tag: p.dst_tag,
                    service: p.service,
                    payload: p.payload,
                    received_ms: now_ms,
                });
                report.disembarked += 1;
                self.stats.passengers_disembarked =
                    self.stats.passengers_disembarked.saturating_add(1);
            } else if p.ttl > 0 {
                // Transfer passenger to the next 1-byte station that knows the way!
                if let Some(next_slot) = self.choose_next_hop(p.dst_tag, Some(peer_slot)) {
                    if self.board_for_slot(next_slot, p).is_ok() {
                        report.transferred += 1;
                        self.stats.passengers_transferred =
                            self.stats.passengers_transferred.saturating_add(1);
                    } else {
                        report.dropped_no_route += 1;
                        self.stats.route_drops = self.stats.route_drops.saturating_add(1);
                    }
                } else {
                    report.dropped_no_route += 1;
                    self.stats.route_drops = self.stats.route_drops.saturating_add(1);
                }
            } else {
                report.dropped_no_route += 1;
                self.stats.route_drops = self.stats.route_drops.saturating_add(1);
            }
        }

        Ok(report)
    }
}

/// Seal a batch of passengers into one uniform 128-byte encrypted + MAC-authenticated Subway Car.
fn seal_carriage(
    link_key: &[u8; KEY_LEN],
    tx_station: u8,
    rx_station: u8,
    hop_slot: u8,
    ttl: u8,
    car_seq: u64,
    passengers: &[Passenger],
) -> [u8; SUBWAY_CAR_BYTES] {
    let mut wire = [0u8; SUBWAY_CAR_BYTES];
    wire[0] = SUBWAY_CAR_MAGIC;
    wire[1] = hop_slot;
    wire[2] = CAR_FLAG_ENCRYPTED;
    wire[3] = ttl.clamp(1, MAX_SUBWAY_TTL);
    wire[4..12].copy_from_slice(&car_seq.to_le_bytes());

    let mut cabin = [0u8; CAR_CABIN_BYTES];
    cabin[0] = passengers.len().min(MAX_PASSENGERS_PER_CAR) as u8;
    cabin[1] = tx_station;
    let mut cursor = 2usize;
    for p in passengers.iter().take(MAX_PASSENGERS_PER_CAR) {
        if cursor + p.wire_len() > CAR_CABIN_BYTES {
            break;
        }
        cabin[cursor..cursor + 2].copy_from_slice(&p.dst_tag.to_le_bytes());
        cabin[cursor + 2] = p.service;
        cabin[cursor + 3] = p.payload.len() as u8;
        cursor += PASSENGER_HDR_BYTES;
        cabin[cursor..cursor + p.payload.len()].copy_from_slice(&p.payload);
        cursor += p.payload.len();
    }

    let (enc_key, mac_key) = derive_directional_keys(link_key, tx_station, rx_station);
    let mut nonce = [0u8; 12];
    nonce[0..8].copy_from_slice(&car_seq.to_le_bytes());
    nonce[8] = wire[1];
    nonce[9] = wire[2];
    nonce[10] = tx_station;
    nonce[11] = rx_station;
    blake3_xof::xof_keyed_xor_in_place(&enc_key, b"aye-subway-cabin", &nonce, 0, &mut cabin);

    wire[CAR_HEADER_BYTES..CAR_HEADER_BYTES + CAR_CABIN_BYTES].copy_from_slice(&cabin);
    let mac = blake3_xof::keyed_hash(&mac_key, &wire[..CAR_HEADER_BYTES + CAR_CABIN_BYTES]);
    wire[CAR_HEADER_BYTES + CAR_CABIN_BYTES..SUBWAY_CAR_BYTES]
        .copy_from_slice(&mac[..CAR_MAC_BYTES]);
    wire
}

/// Convert an unmodified guest VM's legacy IPv4/UDP DNS query packet (raw IPv4 bytes starting at
/// `0x45...`) into a compact MemNet Subway `SVC_GATEWAY_REQ` passenger addressed by `dest_tag16`
/// (stripping 28 bytes of IPv4+UDP headers and zeroing out legacy IP addressing!).
/// Returns `(dest_name_tag16, Passenger)` ready to board the next 128-byte encrypted Subway Car
/// toward a `CAP_GATEWAY_EXIT` station (e.g. AyeFire `.67`).
pub fn legacy_vm_dns_to_subway_passenger(
    ipv4_pkt: &[u8],
    origin_station: u8,
) -> Result<(u16, Passenger), SubwayError> {
    if ipv4_pkt.len() < 20 + 8 + 12 || (ipv4_pkt[0] >> 4) != 4 || ipv4_pkt[9] != 17 {
        return Err(SubwayError::MalformedCabin);
    }
    let ihl = ((ipv4_pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || ipv4_pkt.len() < ihl + 8 + 12 {
        return Err(SubwayError::MalformedCabin);
    }
    let dst_port = u16::from_be_bytes([ipv4_pkt[ihl + 2], ipv4_pkt[ihl + 3]]);
    if dst_port != 53 {
        return Err(SubwayError::InvalidDestination);
    }
    let dns = &ipv4_pkt[ihl + 8..];
    let txid = [dns[0], dns[1]];
    // Parse QNAME labels starting at offset 12 (strictly bounded, no pointers in query QNAME).
    let mut pos = 12usize;
    let mut name_buf = [0u8; 88];
    let mut name_len = 0usize;
    while pos < dns.len() {
        let lbl = dns[pos] as usize;
        pos += 1;
        if lbl == 0 {
            break;
        }
        if lbl > 63 || pos + lbl > dns.len() {
            return Err(SubwayError::MalformedCabin);
        }
        if name_len > 0 {
            if name_len >= name_buf.len() {
                return Err(SubwayError::PayloadTooLarge);
            }
            name_buf[name_len] = b'.';
            name_len += 1;
        }
        if name_len + lbl > name_buf.len() {
            return Err(SubwayError::PayloadTooLarge);
        }
        name_buf[name_len..name_len + lbl].copy_from_slice(&dns[pos..pos + lbl]);
        name_len += lbl;
        pos += lbl;
    }
    if name_len == 0 || pos + 4 > dns.len() {
        return Err(SubwayError::MalformedCabin);
    }
    let qtype = [dns[pos], dns[pos + 1]];
    let name_str =
        core::str::from_utf8(&name_buf[..name_len]).map_err(|_| SubwayError::MalformedCabin)?;
    let dst_tag = dest_tag16(name_str);

    // Compact Subway Gateway DNS passenger payload: `[txid(2), qtype(2), ascii_qname]` (4 + N bytes!)
    let mut payload = Vec::with_capacity(4 + name_len);
    payload.extend_from_slice(&txid);
    payload.extend_from_slice(&qtype);
    payload.extend_from_slice(&name_buf[..name_len]);

    let p = Passenger::new(dst_tag, SVC_GATEWAY_REQ, origin_station, MAX_SUBWAY_TTL, &payload)?;
    Ok((dst_tag, p))
}

/// Decode a compact `SVC_GATEWAY_REQ` DNS passenger at an AyeFire `CAP_GATEWAY_EXIT` station
/// so AyeFire can translate to legacy IPv4/IPv6 ONLY at the WAN boundary.
#[must_use]
pub fn decode_gateway_dns_passenger(payload: &[u8]) -> Option<(u16, u16, &str)> {
    if payload.len() < 5 {
        return None;
    }
    let txid = u16::from_be_bytes([payload[0], payload[1]]);
    let qtype = u16::from_be_bytes([payload[2], payload[3]]);
    let name = core::str::from_utf8(&payload[4..]).ok()?;
    Some((txid, qtype, name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_byte_im_here_whisper_and_wifi_eth_wrappers_roundtrip() {
        let w2 = encode_whisper_2b(CAP_WIFI_RAW | CAP_CARRIAGE_READY, 42);
        assert_eq!(w2.len(), 2);
        let parsed = parse_whisper(&w2).expect("valid 2-byte whisper");
        assert_eq!(parsed.station_tag, 42);
        assert_eq!(parsed.caps, CAP_WIFI_RAW | CAP_CARRIAGE_READY);
        assert_eq!(parsed.reach_bloom, None);

        // Raw 802.11 Action / ESP-NOW payload adds ONLY 3-byte OUI -> 5 bytes total!
        let wifi = wrap_wifi_action_payload(&w2);
        assert_eq!(wifi.len(), 5);
        assert_eq!(unwrap_wifi_action_payload(&wifi), Some(&w2[..]));

        // Raw Ethernet L2 (EtherType 0x8B08) pads to 60 bytes cleanly and parses identically!
        let mac_a = [0x98, 0xFC, 0x84, 0xED, 0x70, 0xCC];
        let eth = wrap_ethernet_l2(BROADCAST_MAC, mac_a, &w2);
        assert_eq!(eth.len(), 60);
        let (src, payload) = unwrap_ethernet_l2(&eth).expect("valid 0x8B08");
        assert_eq!(src, mac_a);
        assert_eq!(parse_whisper(payload), Some(parsed));
    }

    #[test]
    fn subway_car_multiplexes_passengers_and_routes_three_hops_to_google_with_zero_ips() {
        // Topology: Laptop (A) --1B--> Relay/Peer #1 (B) --1B--> AyeFire Gateway Exit (C, knows "google.com")
        // Notice: ZERO IPv4, ZERO IPv6, ZERO MACs inside any Subway payload!
        let key = derive_cluster_link_key(b"hue-family-subway-secret-key-2026");
        let mac_a = [0x98, 0xFC, 0x84, 0xED, 0x70, 0xCC];
        let mac_b = [0x02, 0x8B, 0x15, 0x00, 0x00, 0x02];
        let mac_c = [0x58, 0x47, 0xCA, 0x7E, 0x83, 0x39];

        let mut st_a = SubwayStation::new(11, CAP_ETH_L2 | CAP_CARRIAGE_READY, key);
        let mut st_b = SubwayStation::new(22, CAP_ETH_L2 | CAP_WIFI_RAW | CAP_CARRIAGE_READY, key);
        let mut st_c =
            SubwayStation::new(33, CAP_ETH_L2 | CAP_GATEWAY_EXIT | CAP_CARRIAGE_READY, key);

        // Station C knows the way to google.com and 8b.is!
        st_c.advertise_name("google.com");
        st_c.advertise_name("8b.is");
        // Station B hears C's 10-byte reach whisper and propagates google.com reach to A!
        let w_c = st_c.emit_reach_whisper_10b();
        let slot_bc = st_b.ingest_whisper(mac_c, &w_c, 1000).unwrap();
        assert_eq!(slot_bc, 1);
        st_b.advertise_name("google.com");

        let w_b = st_b.emit_reach_whisper_10b();
        let slot_ab = st_a.ingest_whisper(mac_b, &w_b, 1010).unwrap();
        assert_eq!(slot_ab, 1);
        // B also hears A's 2-byte "I'm here" whisper, and C hears B's 2-byte whisper.
        let _ = st_b.ingest_whisper(mac_a, &st_a.emit_whisper_2b(), 1020).unwrap();
        let _ = st_c.ingest_whisper(mac_b, &st_b.emit_whisper_2b(), 1030).unwrap();

        // Now Station A loads TWO passengers onto ONE 128-byte Subway Car:
        //   Passenger 1: direct chat for B ("hi peer #1!")
        //   Passenger 2: "google.com" request (A does NOT know C or Google's IP!)
        st_a.board_direct(slot_ab, SVC_MSG, b"hi peer #1!").unwrap();
        let (hop_g, tag_g) = st_a.board_for_name("google.com", SVC_GATEWAY_REQ, b"GET /").unwrap();
        assert_eq!(hop_g, slot_ab);
        assert!(tag_g >= 256);

        // Both passengers coalesce into ONE single 128-byte encrypted Subway Car!
        let cars_a = st_a.depart_carriages();
        assert_eq!(cars_a.len(), 1, "two passengers for the same 1-byte stop must share 1 car");
        let (hop, dst_mac, wire_ab) = cars_a[0];
        assert_eq!(hop, 1);
        assert_eq!(dst_mac, mac_b);
        assert_eq!(wire_ab.len(), SUBWAY_CAR_BYTES);
        // Plaintext must NOT appear anywhere in the encrypted 128-byte carriage!
        assert!(!wire_ab.windows(5).any(|w| w == b"GET /"));
        assert!(!wire_ab.windows(7).any(|w| w == b"hi peer"));

        // Station B receives the car: Passenger 1 disembarks at B, Passenger 2 transfers for C!
        let rep_b = st_b.receive_carriage(mac_a, &wire_ab, 1100).unwrap();
        assert_eq!(rep_b.disembarked, 1);
        assert_eq!(rep_b.transferred, 1);
        assert_eq!(st_b.inbox()[0].payload, b"hi peer #1!");

        // Station B also boards its own local passenger for C onto the SAME departing Subway Car!
        st_b.board_direct(slot_bc, SVC_PING, b"ping-from-B").unwrap();
        let cars_b = st_b.depart_carriages();
        assert_eq!(cars_b.len(), 1, "transit passenger + new local passenger share 1 car!");
        let (_, dst_mac_c, wire_bc) = cars_b[0];
        assert_eq!(dst_mac_c, mac_c);

        // Station C (Gateway Exit) disembarks BOTH: A's "google.com" request AND B's ping (+ queues auto-pong)!
        let rep_c = st_c.receive_carriage(mac_b, &wire_bc, 1200).unwrap();
        assert_eq!(rep_c.disembarked, 2);
        assert_eq!(rep_c.auto_pongs_queued, 1);
        assert_eq!(st_c.inbox()[0].dst_tag, tag_g);
        assert_eq!(st_c.inbox()[0].payload, b"GET /");
        assert_eq!(st_c.inbox()[1].service, SVC_PING);
        assert_eq!(st_c.inbox()[1].payload, b"ping-from-B");
    }

    #[test]
    fn tamper_and_replay_fail_closed_before_decryption_or_state_mutation() {
        let key = derive_cluster_link_key(b"tamper-proof-key");
        let mac_a = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
        let mac_b = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let mut st_a = SubwayStation::new(7, CAP_ETH_L2, key);
        let mut st_b = SubwayStation::new(9, CAP_ETH_L2, key);
        let slot_ab = st_a.ingest_whisper(mac_b, &st_b.emit_whisper_2b(), 10).unwrap();
        let _ = st_b.ingest_whisper(mac_a, &st_a.emit_whisper_2b(), 10).unwrap();

        st_a.board_direct(slot_ab, SVC_MSG, b"secret cargo").unwrap();
        let (_, _, car) = st_a.depart_carriages()[0];

        // 1. Single bit-flip in ciphertext must fail AuthFailed without advancing replay window!
        let mut tampered = car;
        tampered[25] ^= 0x01;
        assert_eq!(st_b.receive_carriage(mac_a, &tampered, 20), Err(SubwayError::AuthFailed));
        assert_eq!(st_b.stats.auth_failures, 1);
        assert!(st_b.inbox().is_empty());

        // 2. Original authentic car STILL succeeds because tampered packet did NOT commit replay!
        let ok = st_b.receive_carriage(mac_a, &car, 21).unwrap();
        assert_eq!(ok.disembarked, 1);

        // 3. Exact replay of the accepted car MUST fail ReplayRejected!
        assert_eq!(st_b.receive_carriage(mac_a, &car, 22), Err(SubwayError::ReplayRejected));
        assert_eq!(st_b.stats.replay_drops, 1);
    }

    #[test]
    fn vm_legacy_ipv4_dns_packet_compresses_into_subway_passenger_for_ayefire_gateway() {
        // Synthetic 56-byte IPv4 + UDP :53 DNS query for "google.com" (A record, txid=0x1337)
        let mut pkt = Vec::new();
        // 20-byte IPv4 header (proto=17 UDP)
        pkt.extend_from_slice(&[
            0x45, 0x00, 0x00, 0x38, 0x00, 0x01, 0x00, 0x00, 0x40, 17, 0x00, 0x00, 10, 47, 110, 2,
            8, 8, 8, 8,
        ]);
        // 8-byte UDP header (sport=55555, dport=53)
        pkt.extend_from_slice(&[0xD9, 0x03, 0x00, 53, 0x00, 0x24, 0x00, 0x00]);
        // 28-byte DNS header + QNAME("\x06google\x03com\x00") + QTYPE=1 + QCLASS=1
        pkt.extend_from_slice(&[
            0x13, 0x37, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 6, b'g', b'o',
            b'o', b'g', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01,
        ]);
        let (tag, pass) = legacy_vm_dns_to_subway_passenger(&pkt, 11).unwrap();
        assert_eq!(tag, dest_tag16("google.com"));
        // 56-byte IPv4+UDP+DNS compressed down to a 14-byte Subway passenger payload (4x smaller)!
        assert_eq!(pass.payload.len(), 14);
        let (txid, qtype, qname) = decode_gateway_dns_passenger(&pass.payload).unwrap();
        assert_eq!(txid, 0x1337);
        assert_eq!(qtype, 1);
        assert_eq!(qname, "google.com");
    }
}
