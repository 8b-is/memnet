//! Compact **`<= 64 B` Total-on-Air** LoRa/RF Wire Profile (`lora_compact`).
//!
//! Designed directly from Joe Miller's RF link budget:
//! - At **SF9 / 125 kHz (CR 4/5)**, total airtime stays **under 400 ms** only up to ~64–66 bytes
//!   **total on air** (header + security tag + payload combined).
//! - This compact profile uses **22 bytes total overhead** (`1B flags + 1B hop/ttl + 6B nonce +
//!   4B blinded circle_hint + 2B encrypted author_id + 8B keyed BLAKE3-MAC`), leaving up to
//!   **42 bytes of encrypted payload** inside a strict **`<= 64 B`** on-air frame!
//! - Fits **3 full frames** inside a single `250 B` ESP-NOW packet.
//! - Emergency alerts that require per-author non-repudiation use a **2-frame linked burst**
//!   ([`seal_signed_lora_alert`] / [`open_signed_lora_alert`]): Frame 0 (`<= 64 B` encrypted alert)
//!   + Frame 1 (`64 B` exact Ed25519 signature), keeping BOTH frames `<= 64 B` (`< 400 ms` each)
//!     while preventing Circle insider spoofing!

use alloc::vec::Vec;

use crate::blake3_xof::{ct_eq, derive_key, xof_keyed_xor_in_place, Hasher};
use crate::circle_flip::{
    CircleAuthorSigner, CircleAuthorVerifier, CircleFlipError, CircleKey, CircleKeyRing,
    AUTHOR_SIG_BYTES, MAX_CIRCLE_FLIP_HOPS,
};

/// Strict maximum total on-air size (header + payload + MAC) for SF9/125kHz `<400ms` LoRa.
pub const LORA_COMPACT_MAX_ON_AIR: usize = 64;
/// Fixed wire overhead (`1B magic/flags + 1B hop_ttl + 6B nonce + 4B hint + 2B author_id + 8B mac`).
pub const LORA_COMPACT_OVERHEAD: usize = 22;
/// Maximum encrypted payload bytes carried in one `<= 64 B` LoRa frame (`64 - 22 = 42 B`).
pub const LORA_COMPACT_MAX_PAYLOAD: usize = LORA_COMPACT_MAX_ON_AIR - LORA_COMPACT_OVERHEAD;

const COMPACT_MAGIC_HI: u8 = 0x80;
const COMPACT_MAC_LEN: usize = 8;

/// Compact LoRa frame flag bits (stored in low nibble of byte 0).
pub struct CompactLoRaFlags;
impl CompactLoRaFlags {
    pub const CIRCLE_ENCRYPTED: u8 = 0x01;
    pub const EMERGENCY_LIFELINE: u8 = 0x02;
    pub const DETACHED_SIG_FOLLOWUP: u8 = 0x04;
}

/// Decrypted contents of a compact `<= 64 B` LoRa frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenedCompactLoRa {
    pub flags: u8,
    pub hop_count: u8,
    pub ttl: u8,
    pub nonce6: [u8; 6],
    pub circle_id: [u8; 32],
    pub epoch: u64,
    pub author_id: u16,
    payload: Vec<u8>,
}

impl OpenedCompactLoRa {
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

fn compact_subkeys(key: &CircleKey) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut mat = [0u8; 72];
    mat[..32].copy_from_slice(&key.circle_id);
    mat[32..64].copy_from_slice(&key.secret);
    mat[64..72].copy_from_slice(&key.epoch.to_le_bytes());
    (
        derive_key("memnet-lora64-enc-v1", &mat),
        derive_key("memnet-lora64-mac-v1", &mat),
        derive_key("memnet-lora64-hint-v1", &mat),
    )
}

fn compact_hint4(hint_key: &[u8; 32], nonce6: &[u8; 6]) -> [u8; 4] {
    let mut h = Hasher::new_keyed(hint_key);
    h.update(b"lora64-hint");
    h.update(nonce6);
    let d = h.finalize();
    [d[0], d[1], d[2], d[3]]
}

fn expand_nonce12(nonce6: &[u8; 6], epoch: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0..6].copy_from_slice(nonce6);
    let ep = epoch.to_le_bytes();
    out[6..12].copy_from_slice(&ep[0..6]);
    out
}

/// Seal a payload (`<= 42 B`) into a **`<= 64 B` TOTAL-ON-AIR** Circle-encrypted LoRa frame.
pub fn seal_compact_lora_frame(
    circle_key: &CircleKey,
    flags: u8,
    ttl: u8,
    nonce6: [u8; 6],
    author_id: u16,
    payload: &[u8],
) -> Result<Vec<u8>, CircleFlipError> {
    if payload.len() > LORA_COMPACT_MAX_PAYLOAD {
        return Err(CircleFlipError::TooLarge);
    }
    if ttl == 0 || ttl > MAX_CIRCLE_FLIP_HOPS {
        return Err(CircleFlipError::ExpiredTtl);
    }
    let (enc_key, mac_key, hint_key) = compact_subkeys(circle_key);
    let hint4 = compact_hint4(&hint_key, &nonce6);

    let mut enc_body = Vec::with_capacity(2 + payload.len());
    enc_body.extend_from_slice(&author_id.to_le_bytes());
    enc_body.extend_from_slice(payload);
    let nonce12 = expand_nonce12(&nonce6, circle_key.epoch);
    xof_keyed_xor_in_place(&enc_key, b"memnet-lora64-body", &nonce12, 0, &mut enc_body);

    let mut wire = Vec::with_capacity(LORA_COMPACT_OVERHEAD + payload.len());
    wire.push(COMPACT_MAGIC_HI | (flags & 0x0F));
    wire.push(ttl & 0x0F); // hop_count = 0 in high nibble
    wire.extend_from_slice(&nonce6);
    wire.extend_from_slice(&hint4);
    wire.extend_from_slice(&enc_body);

    // MAC authenticates flags, nonce, blinded hint, and ciphertext (excluding mutable hop/ttl byte 1
    // so blind relays can decrement TTL without breaking end-to-end Circle MAC!).
    let mut mh = Hasher::new_keyed(&mac_key);
    mh.update(b"memnet-lora64-mac");
    mh.update(&[wire[0]]);
    mh.update(&wire[2..]);
    let tag = mh.finalize();
    wire.extend_from_slice(&tag[..COMPACT_MAC_LEN]);
    Ok(wire)
}

/// Open and authenticate a compact `<= 64 B` LoRa frame using any non-revoked key in `ring`.
pub fn open_compact_lora_frame(
    wire: &[u8],
    ring: &CircleKeyRing,
) -> Result<OpenedCompactLoRa, CircleFlipError> {
    if wire.len() < LORA_COMPACT_OVERHEAD || wire.len() > LORA_COMPACT_MAX_ON_AIR {
        return Err(CircleFlipError::MalformedBlob);
    }
    if (wire[0] & 0xF0) != COMPACT_MAGIC_HI {
        return Err(CircleFlipError::MalformedBlob);
    }
    let flags = wire[0] & 0x0F;
    let hop_count = wire[1] >> 4;
    let ttl = wire[1] & 0x0F;
    if ttl == 0 || ttl > MAX_CIRCLE_FLIP_HOPS {
        return Err(CircleFlipError::ExpiredTtl);
    }
    let nonce6: [u8; 6] = wire[2..8].try_into().map_err(|_| CircleFlipError::MalformedBlob)?;
    let hint4: [u8; 4] = wire[8..12].try_into().map_err(|_| CircleFlipError::MalformedBlob)?;
    let mac_off = wire.len() - COMPACT_MAC_LEN;
    let rx_mac = &wire[mac_off..];

    let mut matched: Option<&CircleKey> = None;
    for k in ring.keys() {
        let (_, _, hk) = compact_subkeys(k);
        if ct_eq(&compact_hint4(&hk, &nonce6), &hint4) {
            matched = Some(k);
            break;
        }
    }
    let Some(key) = matched else {
        return Err(CircleFlipError::NotInCircle);
    };
    if let Some(floor) = ring.min_epoch(&key.circle_id) {
        if key.epoch < floor {
            return Err(CircleFlipError::RevokedEpoch);
        }
    }

    let (enc_key, mac_key, _) = compact_subkeys(key);
    let mut mh = Hasher::new_keyed(&mac_key);
    mh.update(b"memnet-lora64-mac");
    mh.update(&[wire[0]]);
    mh.update(&wire[2..mac_off]);
    let expected = mh.finalize();
    if !ct_eq(&expected[..COMPACT_MAC_LEN], rx_mac) {
        return Err(CircleFlipError::Authentication);
    }

    let mut body = wire[12..mac_off].to_vec();
    let nonce12 = expand_nonce12(&nonce6, key.epoch);
    xof_keyed_xor_in_place(&enc_key, b"memnet-lora64-body", &nonce12, 0, &mut body);
    let author_id = u16::from_le_bytes([body[0], body[1]]);
    let payload = body[2..].to_vec();

    Ok(OpenedCompactLoRa {
        flags,
        hop_count,
        ttl,
        nonce6,
        circle_id: key.circle_id,
        epoch: key.epoch,
        author_id,
        payload,
    })
}

/// Deterministic signing transcript binding a compact LoRa emergency alert to its exact
/// Circle, epoch, author pubkey, and immutable encrypted frame bytes.
#[must_use]
pub fn compact_alert_signing_transcript(
    circle_id: &[u8; 32],
    epoch: u64,
    author_pubkey: &[u8; 32],
    frame0: &[u8],
) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(b"memnet-lora64-signed-alert-v1");
    h.update(circle_id);
    h.update(&epoch.to_le_bytes());
    h.update(author_pubkey);
    if !frame0.is_empty() {
        h.update(&[frame0[0]]);
    }
    if frame0.len() > 2 {
        h.update(&frame0[2..]);
    }
    h.finalize()
}

/// Seal a 2-frame signed LoRa emergency alert:
/// - Frame 0 (`<= 64 B`): compact Circle-encrypted alert frame
/// - Frame 1 (`64 B` exact): per-author Ed25519 signature preventing Circle insider spoofing.
pub fn seal_signed_lora_alert<S: CircleAuthorSigner>(
    circle_key: &CircleKey,
    signer: &S,
    ttl: u8,
    nonce6: [u8; 6],
    author_id: u16,
    payload: &[u8],
) -> Result<(Vec<u8>, [u8; AUTHOR_SIG_BYTES]), CircleFlipError> {
    let flags = CompactLoRaFlags::CIRCLE_ENCRYPTED
        | CompactLoRaFlags::EMERGENCY_LIFELINE
        | CompactLoRaFlags::DETACHED_SIG_FOLLOWUP;
    let frame0 = seal_compact_lora_frame(circle_key, flags, ttl, nonce6, author_id, payload)?;
    let author_pub = signer.author_pubkey();
    let transcript = compact_alert_signing_transcript(
        &circle_key.circle_id,
        circle_key.epoch,
        &author_pub,
        &frame0,
    );
    let sig = signer.sign_circle_transcript(&transcript);
    Ok((frame0, sig))
}

/// Open AND verify a 2-frame signed LoRa emergency alert, failing closed with
/// [`CircleFlipError::InvalidAuthorSignature`] if any Circle insider spoofs `expected_author_pubkey`.
pub fn open_signed_lora_alert<V: CircleAuthorVerifier>(
    frame0: &[u8],
    sig_frame1: &[u8; AUTHOR_SIG_BYTES],
    expected_author_pubkey: &[u8; 32],
    ring: &CircleKeyRing,
    verifier: &V,
) -> Result<OpenedCompactLoRa, CircleFlipError> {
    let opened = open_compact_lora_frame(frame0, ring)?;
    if (opened.flags & CompactLoRaFlags::DETACHED_SIG_FOLLOWUP) == 0 {
        return Err(CircleFlipError::InvalidAuthorSignature);
    }
    let transcript = compact_alert_signing_transcript(
        &opened.circle_id,
        opened.epoch,
        expected_author_pubkey,
        frame0,
    );
    if !verifier.verify_circle_transcript(expected_author_pubkey, &transcript, sig_frame1) {
        return Err(CircleFlipError::InvalidAuthorSignature);
    }
    Ok(opened)
}
