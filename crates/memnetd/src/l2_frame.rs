//! Pure-Rust IEEE 802.3 Ethernet Layer-2 frame codec (`EtherType 0x8B08` Subway/CircleFlip).
//!
//! Byte-for-byte compatible with AyeOS Ring-0 `memnet_subway.rs` (`0x8B08`) and
//! legacy `memnet.rs` (`0x8B15`) — zero IP, ARP, DHCP, TCP, or UDP required.

use memnet_core::transport::LinkError;

/// Canonical MemNet Subway & CircleFlip EtherType (`0x8B08`).
pub const ETHERTYPE_MEMNET_SUBWAY: u16 = 0x8B08;
/// Legacy AyeOS MemNet EtherType (`0x8B15`).
pub const ETHERTYPE_MEMNET_LEGACY: u16 = 0x8B15;
/// IEEE 802.3 Ethernet header length (`6B dst + 6B src + 2B ethertype`).
pub const ETH_HEADER_LEN: usize = 14;
/// Standard Ethernet payload MTU.
pub const ETH_MAX_PAYLOAD: usize = 1_500;

/// Encode a raw Layer-2 Ethernet frame carrying `payload` under `ethertype`.
pub fn encode_eth_l2_frame(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    ethertype: u16,
    payload: &[u8],
) -> Result<Vec<u8>, LinkError> {
    if payload.is_empty() {
        return Err(LinkError::EmptyFrame);
    }
    if payload.len() > ETH_MAX_PAYLOAD {
        return Err(LinkError::FrameTooLarge);
    }
    let mut frame = Vec::with_capacity(ETH_HEADER_LEN + payload.len());
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Decode a raw Layer-2 Ethernet frame into `(src_mac, ethertype, payload)`.
pub fn decode_eth_l2_frame(frame: &[u8]) -> Result<([u8; 6], u16, &[u8]), LinkError> {
    if frame.len() <= ETH_HEADER_LEN {
        return Err(LinkError::EmptyFrame);
    }
    let mut src_mac = [0u8; 6];
    src_mac.copy_from_slice(&frame[6..12]);
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    Ok((src_mac, ethertype, &frame[ETH_HEADER_LEN..]))
}
