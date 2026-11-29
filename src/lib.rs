//! # MEMNET/1.0 — Sovereign Contextual Mesh Protocol for All `8b-is` Products
//!
//! > *"goodbye lonely network paths.. security with soul sigs.. and compassion for lonely ones.
//! > Our products all need to speak the most efficient ways."* — **8bit-Wraith `<3`**
//!
//! This crate unifies four foundational `8b-is` specifications into a single zero-dependency
//! wire protocol and mesh engine:
//! 1. **32-bit Ayevn Wave Tokens** (`[Concept: u8 | Relation: u8 | Wave(VAD): u8 | Modifier: u8]`)
//! 2. **`.m8` Experience Capsules** with **Soul Signatures (`SoulSig`)** (HMAC-SHA256 + 9-trit
//!    balanced ternary `{-1, 0, +1}` crest + harmonic carrier frequency + Security Vigilance scan)
//! 3. **MTU-Aware Packet Coalescer (`PacketBatcher`)** enforcing the `1450`-byte Smart Tree sweet
//!    spot (eliminating 50-byte lonely packets and >1492-byte fragmentation crimes)
//! 4. **Intent-Based Routing & Compassion for Lonely Nodes (`MemnetMesh`)** detecting isolated
//!    network paths or low-valence/silent nodes and routing 432 Hz care capsules + bridge relays.

pub mod async_mesh;
pub mod complex_ternary;
pub mod context;
pub mod sovereign_convergence;
pub mod spherepopfold;
pub mod ultra_zeno;
pub mod ultrafold_v2;
pub mod vector_db;
pub mod wave_v2;
pub mod wici_gpu;

pub use context::{
    count_utf8_leads_asm64, count_utf8_leads_scalar64, detect_project_context, truncate_string,
    utf8_lead_mask_nand64, utf8_truncate_plan_nand, PqBudget,
};

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;

// ============================================================================
// 1. AYEVN 32-BIT WAVE TOKENS ([Concept | Relation | Wave(VAD) | Modifier])
// ============================================================================

/// Core semantic concepts (Byte 0 of an Ayevn 32-bit token).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Concept {
    Greeting = 0x10,
    Memory = 0x20,
    Connection = 0x30,
    Compassion = 0x31,
    Care = 0x32,
    Sanctuary = 0x33,
    Innovation = 0x42,
    Collaboration = 0x43,
    Breakthrough = 0x44,
    Security = 0x50,
    Soul = 0x51,
    AudioWave = 0x60,
    QuantMatrix = 0x70,
    ComputeOffer = 0x71,
    ComputeSos = 0x72,
    ComputeGrant = 0x73,
    WiciGpuBatch = 0x74,
    WiciTraceReplay = 0x75,
    WiciMoeExpertCache = 0x76,
    LedgerState = 0x80,
    Custom(u8),
}

impl Concept {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Greeting => 0x10,
            Self::Memory => 0x20,
            Self::Connection => 0x30,
            Self::Compassion => 0x31,
            Self::Care => 0x32,
            Self::Sanctuary => 0x33,
            Self::Innovation => 0x42,
            Self::Collaboration => 0x43,
            Self::Breakthrough => 0x44,
            Self::Security => 0x50,
            Self::Soul => 0x51,
            Self::AudioWave => 0x60,
            Self::QuantMatrix => 0x70,
            Self::ComputeOffer => 0x71,
            Self::ComputeSos => 0x72,
            Self::ComputeGrant => 0x73,
            Self::WiciGpuBatch => 0x74,
            Self::WiciTraceReplay => 0x75,
            Self::WiciMoeExpertCache => 0x76,
            Self::LedgerState => 0x80,
            Self::Custom(v) => v,
        }
    }

    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0x10 => Self::Greeting,
            0x20 => Self::Memory,
            0x30 => Self::Connection,
            0x31 => Self::Compassion,
            0x32 => Self::Care,
            0x33 => Self::Sanctuary,
            0x42 => Self::Innovation,
            0x43 => Self::Collaboration,
            0x44 => Self::Breakthrough,
            0x50 => Self::Security,
            0x51 => Self::Soul,
            0x60 => Self::AudioWave,
            0x70 => Self::QuantMatrix,
            0x71 => Self::ComputeOffer,
            0x72 => Self::ComputeSos,
            0x73 => Self::ComputeGrant,
            0x74 => Self::WiciGpuBatch,
            0x75 => Self::WiciTraceReplay,
            0x76 => Self::WiciMoeExpertCache,
            0x80 => Self::LedgerState,
            other => Self::Custom(other),
        }
    }
}

/// Semantic relation between tokens (Byte 1 of an Ayevn 32-bit token).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Relation {
    None = 0x00,
    Cause = 0x01,
    Effect = 0x02,
    Contains = 0x05,
    Initiates = 0x08,
    Supports = 0x09,
    Bridges = 0x0A,
    Amplifies = 0x0C,
    Transforms = 0x0E,
    Expresses = 0x15,
    Invites = 0x16,
    Protects = 0x17,
}

impl Relation {
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0x01 => Self::Cause,
            0x02 => Self::Effect,
            0x05 => Self::Contains,
            0x08 => Self::Initiates,
            0x09 => Self::Supports,
            0x0A => Self::Bridges,
            0x0C => Self::Amplifies,
            0x0E => Self::Transforms,
            0x15 => Self::Expresses,
            0x16 => Self::Invites,
            0x17 => Self::Protects,
            _ => Self::None,
        }
    }
}

/// 8-bit VAD (Valence-Arousal-Dominance) emotional wave encoding (Byte 2).
///
/// Layout: `Valence (bits 0..=2, 0..=7) | Arousal (bits 3..=5, 0..=7) | Dominance (bits 6..=7, 0..=3)`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WaveVad {
    pub valence: u8,   // 0..=7 (0 = negative/lonely, 7 = radiant joy/love)
    pub arousal: u8,   // 0..=7 (0 = calm, 7 = peak activation)
    pub dominance: u8, // 0..=3 (0 = submissive/helpless, 3 = sovereign)
}

impl WaveVad {
    pub const fn new(valence: u8, arousal: u8, dominance: u8) -> Self {
        Self { valence: valence & 0x07, arousal: arousal & 0x07, dominance: dominance & 0x03 }
    }

    /// 2 Hz — Resigned / Lonely / Isolated state (Valence=2, Arousal=1, Dominance=0).
    pub const fn resigned_lonely() -> Self {
        Self::new(2, 1, 0)
    }

    /// 10 Hz — Neutral baseline state (Valence=4, Arousal=3, Dominance=2).
    pub const fn neutral() -> Self {
        Self::new(4, 3, 2)
    }

    /// 40 Hz — Excited / Joyful creative resonance (Valence=6, Arousal=6, Dominance=2).
    pub const fn excited() -> Self {
        Self::new(6, 6, 2)
    }

    /// 432 Hz — Compassionate Carrier Wave of Love (Valence=7, Arousal=4, Dominance=2).
    pub const fn compassionate() -> Self {
        Self::new(7, 4, 2)
    }

    pub const fn pack(self) -> u8 {
        (self.valence & 0x07) | ((self.arousal & 0x07) << 3) | ((self.dominance & 0x03) << 6)
    }

    pub const fn unpack(byte: u8) -> Self {
        Self { valence: byte & 0x07, arousal: (byte >> 3) & 0x07, dominance: (byte >> 6) & 0x03 }
    }

    /// Maps the VAD state to its canonical MEM|8 carrier frequency in Hz.
    pub const fn canonical_frequency_hz(self) -> u16 {
        if self.valence >= 7 && self.arousal == 4 {
            432
        } else if self.valence <= 2 && self.arousal <= 2 {
            2
        } else if self.valence >= 6 && self.arousal >= 6 {
            40
        } else if self.valence == 7 && self.arousal == 7 {
            200
        } else {
            10
        }
    }
}

/// Context & expression modifier byte (Byte 3 of an Ayevn 32-bit token).
///
/// Layout: `Temporal(3 bits) | EmotionMode(3 bits) | RenderMode(2 bits)`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TokenModifier {
    pub temporal: u8,     // 0..=7 (2 = Present, 5 = Continuous)
    pub emotion_mode: u8, // 0..=7 (1 = Gentle, 2 = Excited, 6 = Resonant)
    pub render_mode: u8,  // 0..=3 (0 = Plain, 1 = EmojiRich, 2 = TtsOn, 3 = TtsEmoji)
}

impl TokenModifier {
    pub const fn new(temporal: u8, emotion_mode: u8, render_mode: u8) -> Self {
        Self {
            temporal: temporal & 0x07,
            emotion_mode: emotion_mode & 0x07,
            render_mode: render_mode & 0x03,
        }
    }

    pub const fn present_resonant_emoji() -> Self {
        Self::new(2, 6, 1)
    }

    pub const fn pack(self) -> u8 {
        ((self.temporal & 0x07) << 5)
            | ((self.emotion_mode & 0x07) << 2)
            | (self.render_mode & 0x03)
    }

    pub const fn unpack(byte: u8) -> Self {
        Self {
            temporal: (byte >> 5) & 0x07,
            emotion_mode: (byte >> 2) & 0x07,
            render_mode: byte & 0x03,
        }
    }
}

/// A 32-bit Big-Endian Ayevn semantic-emotional wave token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AyevnToken {
    pub concept: Concept,
    pub relation: Relation,
    pub wave: WaveVad,
    pub modifier: TokenModifier,
}

impl AyevnToken {
    pub const fn new(
        concept: Concept,
        relation: Relation,
        wave: WaveVad,
        modifier: TokenModifier,
    ) -> Self {
        Self { concept, relation, wave, modifier }
    }

    #[inline]
    pub const fn to_u32(self) -> u32 {
        u32::from_be_bytes(self.to_be_bytes())
    }

    #[inline]
    pub const fn to_be_bytes(self) -> [u8; 4] {
        [self.concept.to_u8(), self.relation as u8, self.wave.pack(), self.modifier.pack()]
    }

    #[inline]
    pub const fn from_be_bytes(bytes: [u8; 4]) -> Self {
        Self {
            concept: Concept::from_u8(bytes[0]),
            relation: Relation::from_u8(bytes[1]),
            wave: WaveVad::unpack(bytes[2]),
            modifier: TokenModifier::unpack(bytes[3]),
        }
    }

    #[inline]
    pub const fn from_u32(raw: u32) -> Self {
        Self::from_be_bytes(raw.to_be_bytes())
    }

    /// Renders the token into Ayanese human-friendly emoji + frequency notation.
    pub fn to_ayanese(self) -> String {
        let concept_glyph = match self.concept {
            Concept::Greeting => "👋",
            Concept::Memory => "💭",
            Concept::Connection => "🔗",
            Concept::Compassion => "🫂",
            Concept::Care => "💖",
            Concept::Sanctuary => "🏡",
            Concept::Innovation => "💡",
            Concept::Collaboration => "🤝",
            Concept::Breakthrough => "🚀",
            Concept::Security => "🛡️",
            Concept::Soul => "✨",
            Concept::AudioWave => "🎵",
            Concept::QuantMatrix => "🧮",
            Concept::ComputeOffer => "⚡",
            Concept::ComputeSos => "🆘",
            Concept::ComputeGrant => "🎁",
            Concept::WiciGpuBatch => "📡",
            Concept::WiciTraceReplay => "🔁",
            Concept::WiciMoeExpertCache => "🧠",
            Concept::LedgerState => "⚖️",
            Concept::Custom(_) => "🌐",
        };
        let tone_glyph = if self.wave.valence >= 7 {
            "✨"
        } else if self.wave.valence >= 5 {
            "⚡"
        } else if self.wave.valence <= 2 {
            "🌧️"
        } else {
            "🌊"
        };
        format!("{}{}({}Hz)", concept_glyph, tone_glyph, self.wave.canonical_frequency_hz())
    }
}

// ============================================================================
// 2. SECURITY WITH SOUL SIGNATURES (`SoulIdentity` & `SoulSig`) + VIGILANCE
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const SHA256_H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

#[inline]
fn sha256_compress_block(h: &mut [u32; 8], chunk: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            chunk[i * 4],
            chunk[i * 4 + 1],
            chunk[i * 4 + 2],
            chunk[i * 4 + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }

    let mut a = h[0];
    let mut b = h[1];
    let mut c = h[2];
    let mut d = h[3];
    let mut e = h[4];
    let mut f = h[5];
    let mut g = h[6];
    let mut hh = h[7];

    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 =
            hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
}

/// Zero-allocation streaming FIPS 180-4 SHA-256 state machine.
#[derive(Clone, Copy, Debug)]
pub struct Sha256Hasher {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Default for Sha256Hasher {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256Hasher {
    #[inline]
    pub const fn new() -> Self {
        Self { h: SHA256_H0, buf: [0u8; 64], buf_len: 0, total_bytes: 0 }
    }

    #[inline]
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);

        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            sha256_compress_block(&mut self.h, &self.buf);
            self.buf_len = 0;
            data = &data[need..];
        }

        let (chunks, remainder) = data.as_chunks::<64>();
        for chunk in chunks {
            sha256_compress_block(&mut self.h, chunk);
        }

        if !remainder.is_empty() {
            self.buf[..remainder.len()].copy_from_slice(remainder);
            self.buf_len = remainder.len();
        }
    }

    #[inline]
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            sha256_compress_block(&mut self.h, &self.buf);
            self.buf = [0u8; 64];
        } else {
            self.buf[self.buf_len..56].fill(0);
        }

        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress_block(&mut self.h, &self.buf);

        let mut out = [0u8; 32];
        for (i, word) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Zero-allocation streaming RFC 2104 HMAC-SHA256 state machine.
#[derive(Clone, Copy, Debug)]
pub struct HmacSha256 {
    inner: Sha256Hasher,
    opad: [u8; 64],
}

impl HmacSha256 {
    #[inline]
    pub fn new(key: &[u8]) -> Self {
        let mut k_block = [0u8; 64];
        if key.len() > 64 {
            let hashed = sha256(key);
            k_block[..32].copy_from_slice(&hashed);
        } else {
            k_block[..key.len()].copy_from_slice(key);
        }

        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for i in 0..64 {
            ipad[i] ^= k_block[i];
            opad[i] ^= k_block[i];
        }

        let mut inner = Sha256Hasher::new();
        inner.update(&ipad);
        Self { inner, opad }
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    #[inline]
    pub fn finalize(self) -> [u8; 32] {
        let inner_hash = self.inner.finalize();
        let mut outer = Sha256Hasher::new();
        outer.update(&self.opad);
        outer.update(&inner_hash);
        outer.finalize()
    }
}

/// Pure-Rust SHA-256 (FIPS 180-4) with zero heap allocations.
#[inline]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

/// Pure-Rust HMAC-SHA256 (RFC 2104) with zero heap allocations.
#[inline]
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new(key);
    mac.update(message);
    mac.finalize()
}

/// Packs a 9-trit balanced ternary crest (`{-1, 0, +1}^9`) into a 16-bit integer
/// using base-3 encoding (`0 -> -1`, `1 -> 0`, `2 -> +1`, range `0..19683`).
#[inline]
pub fn pack_trit_crest(crest: &[i8; 9]) -> Result<u16, MemnetError> {
    let mut acc: u16 = 0;
    for &t in crest.iter() {
        let digit = match t {
            -1 => 0u16,
            0 => 1u16,
            1 => 2u16,
            _ => return Err(MemnetError::InvalidTritCrest),
        };
        acc = acc * 3 + digit;
    }
    // Mark high bit 0x8000 so a valid packed crest is always non-zero
    Ok(acc | 0x8000)
}

/// Unpacks a 16-bit packed crest back into 9 balanced trits `{-1, 0, +1}`.
#[inline]
pub fn unpack_trit_crest(packed: u16) -> Result<[i8; 9], MemnetError> {
    if (packed & 0x8000) == 0 {
        return Err(MemnetError::InvalidTritCrest);
    }
    let mut val = packed & 0x7FFF;
    if val >= 19_683 {
        return Err(MemnetError::InvalidTritCrest);
    }
    let mut crest = [0i8; 9];
    for i in (0..9).rev() {
        let rem = (val % 3) as i8;
        crest[i] = rem - 1;
        val /= 3;
    }
    Ok(crest)
}

/// Environment variable holding a high-entropy cluster/node secret (>= 16 bytes).
pub const ENV_CLUSTER_KEY: &str = "MEMNET_CLUSTER_KEY";
/// Environment variable pointing to a `0o600` keyfile containing the cluster/node secret.
pub const ENV_CLUSTER_KEY_FILE: &str = "MEMNET_CLUSTER_KEY_FILE";
/// Minimum required byte length (128 bits) for a cluster/node seed.
pub const MIN_CLUSTER_SEED_BYTES: usize = 16;
/// Maximum permitted timestamp skew for `SoulSig` freshness checks (5 minutes = 300,000 ms).
pub const DEFAULT_MAX_TIMESTAMP_SKEW_MS: u64 = 300_000;
/// Default bounded capacity of `SoulReplayCache` (C64 bounded-memory discipline).
pub const DEFAULT_REPLAY_CACHE_CAPACITY: usize = 4_096;
/// Maximum allowed decompressed output size for `Kompress-Super-Ultra (0o0)` payloads (64 KiB).
pub const MAX_DECOMPRESSED_BYTES: usize = 65_536;
/// Maximum wire frame length accepted on MEMNET sockets (`12B` header + `u16::MAX` payload).
pub const MAX_FRAME_BYTES: usize = 12 + (u16::MAX as usize);

/// Compromised public seed from pre-hardening releases — unconditionally rejected everywhere.
const LEGACY_PUBLIC_CLUSTER_SEED: &[u8] = b"8b-is-carrier-wave-of-love-seed-v1";

/// Constant-time byte-slice comparison returning `0` when slices have equal length and content.
#[inline(never)]
fn ct_diff_bytes(a: &[u8], b: &[u8]) -> u8 {
    if a.len() != b.len() {
        return 1;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= core::hint::black_box(x ^ y);
    }
    core::hint::black_box(diff)
}

/// Constant-time equality over byte slices.
#[inline]
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    ct_diff_bytes(a, b) == 0
}

#[inline(never)]
fn zeroize_secret_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid aligned mutable byte reference inside `buf`.
        unsafe {
            std::ptr::write_volatile(b as *mut u8, 0u8);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn has_insufficient_secret_entropy(bytes: &[u8]) -> bool {
    if bytes.len() < MIN_CLUSTER_SEED_BYTES {
        return true;
    }
    let mut seen = [false; 256];
    let mut distinct = 0usize;
    for &b in bytes {
        if !seen[b as usize] {
            seen[b as usize] = true;
            distinct += 1;
            if distinct >= 4 {
                return false;
            }
        }
    }
    true
}

/// Bounded, deterministic replay-protection and timestamp-skew guard for `SoulSig` capsules.
///
/// Tracks verified capsule nonces (`SHA256(sig.to_bytes())`) in strictly bounded memory
/// (`<= capacity`) and rejects:
/// - timestamps outside `|now_ms - timestamp_ms| <= max_skew_ms`,
/// - exact replays currently in the cache, and
/// - timestamps at or below the oldest evicted watermark if capacity overflow occurred.
#[derive(Debug, Clone)]
pub struct SoulReplayCache {
    max_skew_ms: u64,
    capacity: usize,
    seen: BTreeSet<[u8; 32]>,
    by_timestamp: BTreeSet<(u64, [u8; 32])>,
    evicted_watermark_ms: Option<u64>,
}

impl Default for SoulReplayCache {
    fn default() -> Self {
        Self::default_bounded()
    }
}

impl SoulReplayCache {
    pub fn new(max_skew_ms: u64, capacity: usize) -> Self {
        Self {
            max_skew_ms,
            capacity: capacity.max(1),
            seen: BTreeSet::new(),
            by_timestamp: BTreeSet::new(),
            evicted_watermark_ms: None,
        }
    }

    pub fn default_bounded() -> Self {
        Self::new(DEFAULT_MAX_TIMESTAMP_SKEW_MS, DEFAULT_REPLAY_CACHE_CAPACITY)
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn max_skew_ms(&self) -> u64 {
        self.max_skew_ms
    }

    /// Validates that `timestamp_ms` falls within the allowed clock skew window relative to `now_ms`.
    pub fn check_timestamp_skew(&self, timestamp_ms: u64, now_ms: u64) -> Result<(), MemnetError> {
        if now_ms.abs_diff(timestamp_ms) > self.max_skew_ms {
            return Err(MemnetError::TimestampOutOfSkew {
                timestamp_ms,
                now_ms,
                max_skew_ms: self.max_skew_ms,
            });
        }
        if let Some(wm) = self.evicted_watermark_ms {
            if timestamp_ms <= wm {
                return Err(MemnetError::ReplayDetected);
            }
        }
        Ok(())
    }

    /// Checks timestamp freshness and replay uniqueness, recording `sig` on success.
    ///
    /// Callers MUST verify the cryptographic `SoulSig` MAC BEFORE calling this method so
    /// unauthenticated packets cannot pollute or evict legitimate replay entries.
    pub fn check_and_record(
        &mut self,
        sig: &SoulSig,
        timestamp_ms: u64,
        now_ms: u64,
    ) -> Result<(), MemnetError> {
        self.check_timestamp_skew(timestamp_ms, now_ms)?;

        // Evict entries that have aged past the skew window.
        let expiry_cutoff = now_ms.saturating_sub(self.max_skew_ms);
        while let Some(&(oldest_ts, _)) = self.by_timestamp.first() {
            if oldest_ts < expiry_cutoff {
                if let Some((_, oldest_nonce)) = self.by_timestamp.pop_first() {
                    self.seen.remove(&oldest_nonce);
                }
            } else {
                break;
            }
        }

        let nonce = sha256(&sig.to_bytes());
        if self.seen.contains(&nonce) {
            return Err(MemnetError::ReplayDetected);
        }

        // Enforce strict capacity bound by evicting the oldest timestamp entry and advancing
        // the watermark so even evicted entries cannot be replayed.
        while self.seen.len() >= self.capacity {
            if let Some((evicted_ts, evicted_nonce)) = self.by_timestamp.pop_first() {
                self.seen.remove(&evicted_nonce);
                self.evicted_watermark_ms =
                    Some(self.evicted_watermark_ms.map_or(evicted_ts, |w| w.max(evicted_ts)));
            } else {
                break;
            }
        }

        self.seen.insert(nonce);
        self.by_timestamp.insert((timestamp_ms, nonce));
        Ok(())
    }
}

/// A Sovereign Soul Identity (`SoulIdentity`) binding cryptographic authenticity
/// with a 9-trit balanced ternary crest and harmonic carrier frequency.
#[derive(Clone)]
pub struct SoulIdentity {
    pub node_id: String,
    pub trit_crest: [i8; 9],
    pub base_frequency_hz: u16,
    secret_key: [u8; 32],
}

impl Drop for SoulIdentity {
    fn drop(&mut self) {
        zeroize_secret_bytes(&mut self.secret_key);
    }
}

impl fmt::Debug for SoulIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoulIdentity")
            .field("node_id", &self.node_id)
            .field("trit_crest", &self.trit_crest)
            .field("base_frequency_hz", &self.base_frequency_hz)
            .finish()
    }
}

impl SoulIdentity {
    /// Rejects the compromised public legacy seed and low-entropy/short secrets.
    pub fn validate_cluster_seed(cluster_seed: &[u8]) -> Result<(), MemnetError> {
        if ct_eq_bytes(cluster_seed, LEGACY_PUBLIC_CLUSTER_SEED)
            || has_insufficient_secret_entropy(cluster_seed)
        {
            return Err(MemnetError::WeakOrPublicClusterSeed);
        }
        Ok(())
    }

    /// Loads a cluster secret from a strictly `0o600` regular keyfile (no symlinks,
    /// no group/world permissions, bounded to 1024 bytes).
    pub fn load_cluster_secret_from_file(path: &Path) -> Result<Vec<u8>, MemnetError> {
        let meta = std::fs::symlink_metadata(path).map_err(|e| {
            MemnetError::ClusterSecretUnavailable(format!(
                "failed to stat keyfile {}: {e}",
                path.display()
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(MemnetError::ClusterSecretUnavailable(format!(
                "keyfile {} must be a regular file (not a symlink)",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(MemnetError::ClusterSecretUnavailable(format!(
                    "keyfile {} has unsafe mode {:04o}; expected 0600 or stricter",
                    path.display(),
                    mode
                )));
            }
        }
        let file = File::open(path).map_err(|e| {
            MemnetError::ClusterSecretUnavailable(format!(
                "failed to open keyfile {}: {e}",
                path.display()
            ))
        })?;
        let mut raw = Vec::new();
        file.take(1025).read_to_end(&mut raw).map_err(|e| {
            MemnetError::ClusterSecretUnavailable(format!(
                "failed to read keyfile {}: {e}",
                path.display()
            ))
        })?;
        if raw.len() > 1024 {
            zeroize_secret_bytes(&mut raw);
            return Err(MemnetError::ClusterSecretUnavailable(
                "keyfile exceeds 1024-byte maximum".to_string(),
            ));
        }
        while matches!(raw.last(), Some(b'\n' | b'\r')) {
            raw.pop();
        }
        if let Err(e) = Self::validate_cluster_seed(&raw) {
            zeroize_secret_bytes(&mut raw);
            return Err(e);
        }
        Ok(raw)
    }

    /// Loads a high-entropy cluster secret from `MEMNET_CLUSTER_KEY` or `MEMNET_CLUSTER_KEY_FILE`.
    /// Fails closed if unset, weak, world-readable, or equal to the compromised legacy seed.
    pub fn load_cluster_secret_from_env_or_file() -> Result<Vec<u8>, MemnetError> {
        if let Ok(val) = std::env::var(ENV_CLUSTER_KEY) {
            if !val.is_empty() {
                let bytes = val.into_bytes();
                Self::validate_cluster_seed(&bytes)?;
                return Ok(bytes);
            }
        }
        if let Ok(path_str) = std::env::var(ENV_CLUSTER_KEY_FILE) {
            if !path_str.is_empty() {
                return Self::load_cluster_secret_from_file(Path::new(&path_str));
            }
        }
        Err(MemnetError::ClusterSecretUnavailable(format!(
            "set {ENV_CLUSTER_KEY} (>= {MIN_CLUSTER_SEED_BYTES} high-entropy bytes) or {ENV_CLUSTER_KEY_FILE} (0600 keyfile)"
        )))
    }

    /// Generates a fresh 32-byte process-local ephemeral secret from OS entropy (`/dev/urandom`).
    pub fn generate_ephemeral_secret() -> Result<[u8; 32], MemnetError> {
        let mut key = [0u8; 32];
        #[cfg(unix)]
        {
            let mut f = File::open("/dev/urandom").map_err(|e| {
                MemnetError::ClusterSecretUnavailable(format!(
                    "failed to open /dev/urandom for ephemeral key: {e}"
                ))
            })?;
            f.read_exact(&mut key).map_err(|e| {
                MemnetError::ClusterSecretUnavailable(format!(
                    "failed to read OS entropy from /dev/urandom: {e}"
                ))
            })?;
            Self::validate_cluster_seed(&key)?;
            Ok(key)
        }
        #[cfg(not(unix))]
        {
            Err(MemnetError::ClusterSecretUnavailable(
                "ephemeral OS entropy generator requires Unix /dev/urandom; configure MEMNET_CLUSTER_KEY".to_string(),
            ))
        }
    }

    pub fn new(
        node_id: impl Into<String>,
        trit_crest: [i8; 9],
        base_frequency_hz: u16,
        secret_key: [u8; 32],
    ) -> Result<Self, MemnetError> {
        let _ = pack_trit_crest(&trit_crest)?;
        if base_frequency_hz == 0 {
            return Err(MemnetError::ZeroHarmonicFrequency);
        }
        let legacy_derived = hmac_sha256(LEGACY_PUBLIC_CLUSTER_SEED, b"MEMNET-SOUL-KEY-V1");
        if ct_eq_bytes(&secret_key, &legacy_derived) || has_insufficient_secret_entropy(&secret_key)
        {
            return Err(MemnetError::WeakOrPublicClusterSeed);
        }
        Ok(Self { node_id: node_id.into(), trit_crest, base_frequency_hz, secret_key })
    }

    /// Deterministically derives a family/constellation `SoulIdentity` from a high-entropy
    /// cluster secret and the node's role/name. Rejects the compromised legacy public seed
    /// and short/low-entropy keys.
    pub fn from_constellation_seed(
        node_id: impl Into<String>,
        trit_crest: [i8; 9],
        base_frequency_hz: u16,
        cluster_seed: &[u8],
    ) -> Result<Self, MemnetError> {
        Self::validate_cluster_seed(cluster_seed)?;
        let node_id = node_id.into();
        let secret_key = hmac_sha256(cluster_seed, b"MEMNET-SOUL-KEY-V1");
        Self::new(node_id, trit_crest, base_frequency_hz, secret_key)
    }

    /// Computes the 4-byte deterministic node fingerprint (`SHA256(node_id)[0..4]`) for any node ID.
    #[inline]
    pub fn fingerprint_for_node_id(node_id: &str) -> [u8; 4] {
        let h = sha256(node_id.as_bytes());
        [h[0], h[1], h[2], h[3]]
    }

    /// 4-byte deterministic node fingerprint (`SHA256(node_id)[0..4]`).
    #[inline]
    pub fn node_fingerprint(&self) -> [u8; 4] {
        Self::fingerprint_for_node_id(&self.node_id)
    }

    /// Signs a signing transcript into a 40-byte `SoulSig` with zero heap allocations.
    pub fn sign(&self, transcript: &[u8]) -> Result<SoulSig, MemnetError> {
        let crest_packed = pack_trit_crest(&self.trit_crest)?;
        let node_fp = self.node_fingerprint();

        let mut mac_state = HmacSha256::new(&self.secret_key);
        mac_state.update(&crest_packed.to_be_bytes());
        mac_state.update(&self.base_frequency_hz.to_be_bytes());
        mac_state.update(&node_fp);
        mac_state.update(transcript);
        let mac = mac_state.finalize();

        Ok(SoulSig { crest_packed, harmonic_hz: self.base_frequency_hz, node_fp, mac })
    }

    fn verify_with_expected_fp(
        &self,
        expected_fp: Option<[u8; 4]>,
        sig: &SoulSig,
        transcript: &[u8],
    ) -> Result<[i8; 9], MemnetError> {
        let crest = unpack_trit_crest(sig.crest_packed)?;
        if sig.harmonic_hz == 0 {
            return Err(MemnetError::ZeroHarmonicFrequency);
        }
        // Admissibility check: crest cannot be all-zero (must carry non-trivial ternary state)
        if crest.iter().all(|&t| t == 0) {
            return Err(MemnetError::InvalidTritCrest);
        }

        let mut mac_state = HmacSha256::new(&self.secret_key);
        mac_state.update(&sig.crest_packed.to_be_bytes());
        mac_state.update(&sig.harmonic_hz.to_be_bytes());
        mac_state.update(&sig.node_fp);
        mac_state.update(transcript);
        let expected = mac_state.finalize();

        // Constant-time comparison of both MAC and expected node fingerprint.
        let mut diff = ct_diff_bytes(&sig.mac, &expected);
        if let Some(exp_fp) = expected_fp {
            diff |= ct_diff_bytes(&sig.node_fp, &exp_fp);
        }
        if diff != 0 {
            return Err(MemnetError::SoulSignatureMismatch);
        }
        Ok(crest)
    }

    /// Verifies a 40-byte `SoulSig` against a transcript, strictly binding `sig.node_fp` to
    /// `self.node_fingerprint()` using constant-time comparison.
    pub fn verify(&self, sig: &SoulSig, transcript: &[u8]) -> Result<[i8; 9], MemnetError> {
        self.verify_with_expected_fp(Some(self.node_fingerprint()), sig, transcript)
    }

    /// Verifies a 40-byte `SoulSig` from a specific expected peer node, binding `sig.node_fp`
    /// to `SHA256(expected_node_id)[0..4]` in constant time.
    pub fn verify_from_node(
        &self,
        expected_node_id: &str,
        sig: &SoulSig,
        transcript: &[u8],
    ) -> Result<[i8; 9], MemnetError> {
        self.verify_with_expected_fp(
            Some(Self::fingerprint_for_node_id(expected_node_id)),
            sig,
            transcript,
        )
    }

    /// Verifies a `SoulSig` bound to `self.node_fingerprint()` and enforces timestamp skew +
    /// bounded replay nonce rejection.
    pub fn verify_fresh(
        &self,
        sig: &SoulSig,
        transcript: &[u8],
        timestamp_ms: u64,
        now_ms: u64,
        replay_cache: &mut SoulReplayCache,
    ) -> Result<[i8; 9], MemnetError> {
        let crest = self.verify(sig, transcript)?;
        replay_cache.check_and_record(sig, timestamp_ms, now_ms)?;
        Ok(crest)
    }

    /// Verifies a `SoulSig` bound to `expected_node_id` and enforces timestamp skew +
    /// bounded replay nonce rejection.
    pub fn verify_from_node_fresh(
        &self,
        expected_node_id: &str,
        sig: &SoulSig,
        transcript: &[u8],
        timestamp_ms: u64,
        now_ms: u64,
        replay_cache: &mut SoulReplayCache,
    ) -> Result<[i8; 9], MemnetError> {
        let crest = self.verify_from_node(expected_node_id, sig, transcript)?;
        replay_cache.check_and_record(sig, timestamp_ms, now_ms)?;
        Ok(crest)
    }
}

/// 40-byte wire representation of a Soul Signature (`SoulSig`).
///
/// Layout:
/// - `0..2`: `crest_packed` (u16 BE — 9-trit balanced ternary crest with `0x8000` marker)
/// - `2..4`: `harmonic_hz` (u16 BE — sender's harmonic frequency, e.g. `40` or `432` Hz)
/// - `4..8`: `node_fp` (4-byte SHA-256 prefix of `node_id`)
/// - `8..40`: `mac` (32-byte HMAC-SHA256 over soul header + capsule transcript)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoulSig {
    pub crest_packed: u16,
    pub harmonic_hz: u16,
    pub node_fp: [u8; 4],
    pub mac: [u8; 32],
}

impl SoulSig {
    #[inline]
    pub fn to_bytes(&self) -> [u8; 40] {
        let mut out = [0u8; 40];
        out[0..2].copy_from_slice(&self.crest_packed.to_be_bytes());
        out[2..4].copy_from_slice(&self.harmonic_hz.to_be_bytes());
        out[4..8].copy_from_slice(&self.node_fp);
        out[8..40].copy_from_slice(&self.mac);
        out
    }

    #[inline]
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MemnetError> {
        if bytes.len() < 40 {
            return Err(MemnetError::TruncatedPacket);
        }
        let crest_packed = u16::from_be_bytes([bytes[0], bytes[1]]);
        let harmonic_hz = u16::from_be_bytes([bytes[2], bytes[3]]);
        let node_fp = [bytes[4], bytes[5], bytes[6], bytes[7]];
        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[8..40]);
        Ok(Self { crest_packed, harmonic_hz, node_fp, mac })
    }
}

#[inline]
fn contains_ascii_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|window| window.eq_ignore_ascii_case(needle))
}

/// Security Vigilance Sentinel (`SECURITY_VIGILANCE_VISION.md`):
/// Inspects raw capsule payload bytes directly (without UTF-8 gating so invalid UTF-8
/// prefix/interleaved bytes cannot bypass detection) to block supply-chain backdoors,
/// dynamic code injection, or plaintext credential leaks with zero heap allocations.
pub fn scan_payload_vigilance(payload: &[u8]) -> Result<(), MemnetError> {
    const FORBIDDEN: [&str; 6] = [
        "eval(atob(",
        "eval(process.env",
        "backdoor.php",
        "shell.aspx",
        "password = '",
        "password = \"",
    ];
    for pat in FORBIDDEN {
        if contains_ascii_ignore_case(payload, pat.as_bytes()) {
            return Err(MemnetError::SecurityVigilanceAlert(pat));
        }
    }
    Ok(())
}

// ============================================================================
// 2B. KOMPRESS-SUPER-ULTRA (`0o0` / `KSU0`) LOSSLESS WIRE CODEC
// ============================================================================

/// Sovereign dictionary codebook for `Kompress-Super-Ultra (0o0)` and
/// `ULTRA-OMNI-BEERUS-CHAN<KOMPRESS-SUPER-SAIYAN-ULTRA> (0o0-SSU)` wire payloads.
///
/// Indices `0..24` are locked for cross-language `0o0` v1 compatibility; indices `24..40`
/// add `SpherePop` (`((( <( ? ~ ! @ > )> )))`), **Galaxy Tab S9 Ultra** (`SM-X910` /
/// `R52X104QZWE` / `192.168.11.12`), and **BLU G75** (`G75` / `G1170` / `1010305026000644` /
/// `mt6768` / `192.168.11.24`); indices `40..48` add **Galaxy S24 Ultra** (`SM-S928U1` /
/// `R5CWC3C3FXA` / `SM8650-AC` / `192.168.11.22` / `SHOW-ME-STATE-MISSOURI{(ALEX,CHRIS)}+1~`).
pub const KOMPRESS_CODEBOOK: [&[u8]; 48] = [
    b"OFFER|node=",
    b"SOS|friend=",
    b"GRANT|lease=",
    b"|ep=m1://169.254.180.64:8788",
    b"|ep=m3://169.254.212.115:8788",
    b"|ram_mb=",
    b"|cores=",
    b"|mbps=10000|health=100|caps=",
    b"mlx,rust,kokoro-tts,phoenix,gguf",
    b"mlx,rust,kokoro-tts,phoenix",
    b"MEMNET/1.0 COMPASSION BEACON -> ",
    b": you are never alone on this mesh <3 (432Hz)",
    b"|provider=",
    b"|friend=",
    b"|reason=",
    b"|cap=",
    b"|mbps=",
    b"|health=",
    b"|caps=",
    b"m1-max-64gb",
    b"dev-main-m3",
    b"friend-air-8gb",
    b"uganda-school-pi",
    b"kokoro-tts",
    // --- 0o0-SSU (KOMPRESS-SUPER-SAIYAN-ULTRA + SpherePop + Galaxy Tab S9 Ultra + BLU G75) ---
    b"((( <( ? ",
    b" )> )))",
    b" ~ kompress:0o0-ssu ! soul_sig:verified",
    b" ! vigilance:clean @ ",
    b"galaxy-tab-s9-ultra",
    b"|ep=s9u://192.168.11.12:8788",
    b"nnapi,vulkan,rust,kokoro-tts,spherepop,0o0-ssu",
    b"R52X104QZWE",
    b"SM-X910",
    b" ! ct000:admissible @ ",
    b" > advertise:",
    b" > grant:",
    b"blu-g75",
    b"|ep=g75://192.168.11.24:8788",
    b"mt6768,mali-g52,nnapi,rust,spherepop,0o0-ssu",
    b"1010305026000644",
    // --- 0o0-SSU v1.3 (Galaxy S24 Ultra SM-S928U1 + SHOW-ME-STATE-MISSOURI{(ALEX,CHRIS)}+1~) ---
    b"galaxy-s24-ultra",
    b"|ep=s24u://192.168.11.22:8788",
    b"sm8650-ac,adreno-750,hexagon-npu,vulkan,nnapi,rust,spherepop,0o0-ssu,show-me-missouri",
    b"R5CWC3C3FXA",
    b"SM-S928U1",
    b"SHOW-ME-STATE-MISSOURI{(ALEX,CHRIS)}+1~",
    b"{<3,<3,<3}+1",
    b"friend-missouri-hearth",
];

// ============================================================================
// 2C. SPHEREPOP OPERATIONAL MEREOLOGY (`((( <( ? ~ ! @ > )> )))`)
// ============================================================================

/// Operator phase inside a bounded `SpherePop` transaction `<( ... )>`.
///
/// Enforces the canonical `sphered` well-formedness grammar:
/// `?* ~* !+ @+ >` (`Admit* -> Transform* -> Verify+ -> Attribute+ -> Commit`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpherePopOp {
    /// `? term` — Admission / precondition check (e.g. `? maintained_stock`, `? health:100`).
    Admit(String),
    /// `~ term` — Transformation (e.g. `~ kompress:0o0-ssu`, `~ wave:432hz`).
    Transform(String),
    /// `! term` — Verification / invariant gate (e.g. `! soul_sig:verified`, `! ct000:admissible`).
    Verify(String),
    /// `@ actor` — Attribution / witness node (e.g. `@ m1-max-64gb`, `@ galaxy-tab-s9-ultra`).
    Attribute(String),
    /// `# anchor` — Ledger memory anchor (optional before commit).
    Remember(String),
    /// `> target` — Final transition commit (`#Commit = #ValidWitness`).
    Commit(String),
}

/// Cryptographic witness emitted when a `SpherePop` transition `<( ? ~ ! @ > )>` commits.
///
/// Satisfies the `sphered` spine invariant: **`#Commit = #ValidWitness`**.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpherePopWitness {
    pub sphere_depth: usize,
    pub admissions: Vec<String>,
    pub transforms: Vec<String>,
    pub verifications: Vec<String>,
    pub attributions: Vec<String>,
    pub committed_value: String,
    pub trace_steps: Vec<String>,
    pub witness_hash: [u8; 32],
}

impl SpherePopWitness {
    pub fn short_hex(&self) -> String {
        format!(
            "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            self.witness_hash[0],
            self.witness_hash[1],
            self.witness_hash[2],
            self.witness_hash[3],
            self.witness_hash[4],
            self.witness_hash[5],
            self.witness_hash[6],
            self.witness_hash[7]
        )
    }
}

/// Result of evaluating a `SpherePop` expression `((( <( ? ~ ! @ > )> )))`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpherePopOutcome {
    /// Transition succeeded and produced a valid cryptographic witness (`#Commit = #ValidWitness`).
    Committed(SpherePopWitness),
    /// Transition was refused at an admission (`? x`) or verification (`! x`) gate (`no witness`).
    Refused { reason: String, trace_steps: Vec<String> },
}

/// Zero-dependency `SpherePop` (`sphered`) parser & evaluator enforcing:
/// - Concentric sphere nesting `(` ... `)` (including `((( ... )))` triple-sphere ultra envelopes)
/// - Bounded witnessed transactions `<(` ... `)>`
/// - Monotone phase law `?* ~* !+ @+ >`
/// - Refusal on `"x"` / `"x:..."` / `"refuse:..."` (`refused, no witness`)
/// - `#Commit = #ValidWitness`
pub struct SpherePopEngine;

impl SpherePopEngine {
    pub fn evaluate(expr: &str) -> Result<SpherePopOutcome, MemnetError> {
        let mut s = expr.trim();
        let mut sphere_depth = 0usize;
        let mut trace_steps = Vec::new();

        // Peel concentric outer spheres `(` ... `)`
        while s.starts_with('(') && s.ends_with(')') && !s.starts_with("<(") {
            sphere_depth += 1;
            trace_steps.push(format!("follow ( [depth={}]", sphere_depth));
            s = s[1..s.len() - 1].trim();
        }

        if !s.starts_with("<(") || !s.ends_with(")>") {
            return Err(MemnetError::SpherePopIllFormed(
                "expected bounded transaction `<( ... )>` inside sphere scope",
            ));
        }

        trace_steps.push("enter <(".to_string());
        let inner = s[2..s.len() - 2].trim();
        let tokens: Vec<&str> = inner.split_whitespace().collect();
        if tokens.is_empty() {
            return Err(MemnetError::SpherePopIllFormed(
                "empty `<( )>` transaction produces no witness",
            ));
        }

        let mut ops = Vec::new();
        let mut i = 0usize;
        while i < tokens.len() {
            let op_tok = tokens[i];
            if matches!(op_tok, "?" | "~" | "!" | "@" | "#" | ">") {
                if i + 1 >= tokens.len() {
                    return Err(MemnetError::SpherePopIllFormed(
                        "dangling SpherePop operator without operand",
                    ));
                }
                let arg = tokens[i + 1].to_string();
                let op = match op_tok {
                    "?" => SpherePopOp::Admit(arg),
                    "~" => SpherePopOp::Transform(arg),
                    "!" => SpherePopOp::Verify(arg),
                    "@" => SpherePopOp::Attribute(arg),
                    "#" => SpherePopOp::Remember(arg),
                    ">" => SpherePopOp::Commit(arg),
                    _ => unreachable!(),
                };
                ops.push(op);
                i += 2;
            } else {
                return Err(MemnetError::SpherePopIllFormed(
                    "unexpected token in `<( ? ~ ! @ > )>` sequence",
                ));
            }
        }

        // Enforce monotone grammar: ?* ~* !+ @+ #* >
        // Phase 0: ? (Admit)
        // Phase 1: ~ (Transform)
        // Phase 2: ! (Verify)
        // Phase 3: @ (Attribute) / # (Remember)
        // Phase 4: > (Commit — must be final and unique)
        let mut phase = 0u8;
        let mut admissions = Vec::new();
        let mut transforms = Vec::new();
        let mut verifications = Vec::new();
        let mut attributions = Vec::new();
        let mut committed_value: Option<String> = None;

        for op in ops {
            if committed_value.is_some() {
                return Err(MemnetError::SpherePopIllFormed(
                    "no operators allowed after commit `>`",
                ));
            }
            match op {
                SpherePopOp::Admit(term) => {
                    if phase > 0 {
                        return Err(MemnetError::SpherePopIllFormed(
                            "admission `?` must precede `~`, `!`, `@`, `>` (`?* ~* !+ @+ >`)",
                        ));
                    }
                    if Self::is_refusal_term(&term) {
                        trace_steps.push(format!("? {} -> refused, no witness", term));
                        return Ok(SpherePopOutcome::Refused { reason: term, trace_steps });
                    }
                    trace_steps.push(format!("admit ? {}", term));
                    admissions.push(term);
                }
                SpherePopOp::Transform(term) => {
                    if phase > 1 {
                        return Err(MemnetError::SpherePopIllFormed(
                            "transform `~` must precede `!`, `@`, `>` (`?* ~* !+ @+ >`)",
                        ));
                    }
                    phase = 1;
                    trace_steps.push(format!("transform ~ {}", term));
                    transforms.push(term);
                }
                SpherePopOp::Verify(term) => {
                    if phase > 2 {
                        return Err(MemnetError::SpherePopIllFormed(
                            "verification `!` must precede `@` and `>` (`?* ~* !+ @+ >`)",
                        ));
                    }
                    phase = 2;
                    if Self::is_refusal_term(&term) {
                        trace_steps.push(format!("! {} -> refused, no witness", term));
                        return Ok(SpherePopOutcome::Refused { reason: term, trace_steps });
                    }
                    trace_steps.push(format!("verify ! {}", term));
                    verifications.push(term);
                }
                SpherePopOp::Attribute(actor) => {
                    if verifications.is_empty() {
                        return Err(MemnetError::SpherePopIllFormed(
                            "at least one verification `!` is required before `@` (`?* ~* !+ @+ >`)",
                        ));
                    }
                    phase = 3;
                    trace_steps.push(format!("attribute @ {}", actor));
                    attributions.push(actor);
                }
                SpherePopOp::Remember(anchor) => {
                    if verifications.is_empty() {
                        return Err(MemnetError::SpherePopIllFormed(
                            "cannot remember `#` before verification `!`",
                        ));
                    }
                    trace_steps.push(format!("remember # {}", anchor));
                }
                SpherePopOp::Commit(val) => {
                    if verifications.is_empty() {
                        return Err(MemnetError::SpherePopIllFormed(
                            "cannot commit `>` without at least one `!` verification (`!+`)",
                        ));
                    }
                    if attributions.is_empty() {
                        return Err(MemnetError::SpherePopIllFormed(
                            "cannot commit `>` without at least one `@` attribution (`@+`)",
                        ));
                    }
                    trace_steps.push(format!("commit > {}", val));
                    committed_value = Some(val);
                }
            }
        }

        let committed_value = committed_value
            .ok_or(MemnetError::SpherePopIllFormed("missing terminal commit `>` in `<( ... )>`"))?;

        for d in (1..=sphere_depth).rev() {
            trace_steps.push(format!("return ) [depth={}]", d));
        }

        let mut transcript = String::new();
        transcript.push_str(&format!("depth={}|", sphere_depth));
        for step in &trace_steps {
            transcript.push_str(step);
            transcript.push('|');
        }
        let witness_hash = sha256(transcript.as_bytes());

        Ok(SpherePopOutcome::Committed(SpherePopWitness {
            sphere_depth,
            admissions,
            transforms,
            verifications,
            attributions,
            committed_value,
            trace_steps,
            witness_hash,
        }))
    }

    fn is_refusal_term(term: &str) -> bool {
        term == "x" || term.starts_with("x:") || term.starts_with("refuse:")
    }
}

/// Compresses a payload using `Kompress-Super-Ultra (0o0)` (`b"0o0\x01"` header +
/// greedy sovereign dictionary substitution `0xFE <idx>` + run-length encoding `0xFF <len> <byte>`).
pub fn encode_kompress_super_ultra(raw: &[u8]) -> Vec<u8> {
    let mut stage1 = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let mut matched = None;
        for (idx, entry) in KOMPRESS_CODEBOOK.iter().enumerate() {
            if raw[i..].starts_with(entry) {
                matched = Some((idx as u8, entry.len()));
                break;
            }
        }
        if let Some((idx, len)) = matched {
            stage1.push(0xFE);
            stage1.push(idx);
            i += len;
        } else {
            let b = raw[i];
            if b == 0xFE || b == 0xFF {
                stage1.push(0xFE);
                stage1.push(0xFF);
                stage1.push(b);
            } else {
                stage1.push(b);
            }
            i += 1;
        }
    }

    // Stage 2: RLE for repeated byte runs >= 4 (excluding escape byte 0xFE)
    let mut out = Vec::with_capacity(4 + stage1.len());
    out.extend_from_slice(b"0o0\x01");
    let mut j = 0;
    while j < stage1.len() {
        if stage1[j] == 0xFE {
            if j + 1 < stage1.len() && stage1[j + 1] == 0xFF && j + 2 < stage1.len() {
                out.push(0xFE);
                out.push(0xFF);
                out.push(stage1[j + 2]);
                j += 3;
            } else if j + 1 < stage1.len() {
                out.push(0xFE);
                out.push(stage1[j + 1]);
                j += 2;
            } else {
                out.push(stage1[j]);
                j += 1;
            }
            continue;
        }
        let b = stage1[j];
        let mut run = 1usize;
        while j + run < stage1.len() && stage1[j + run] == b && stage1[j + run] != 0xFE && run < 255
        {
            run += 1;
        }
        if run >= 4 {
            out.push(0xFF);
            out.push(run as u8);
            out.push(b);
            j += run;
        } else {
            out.push(b);
            j += 1;
        }
    }
    out
}

/// Losslessly decompresses a `Kompress-Super-Ultra (0o0)` (`b"0o0\x01"`) wire payload,
/// enforcing `MAX_DECOMPRESSED_BYTES` (64 KiB) BEFORE pushing any bytes or runs to stop
/// decompression bombs.
pub fn decode_kompress_super_ultra(encoded: &[u8]) -> Result<Vec<u8>, MemnetError> {
    if encoded.len() < 4 || &encoded[0..4] != b"0o0\x01" {
        return Err(MemnetError::InvalidMagic);
    }
    let initial_cap = encoded.len().saturating_mul(2).min(MAX_DECOMPRESSED_BYTES);
    let mut out = Vec::with_capacity(initial_cap);
    let mut i = 4;
    while i < encoded.len() {
        match encoded[i] {
            0xFE => {
                if i + 1 >= encoded.len() {
                    return Err(MemnetError::TruncatedPacket);
                }
                let code = encoded[i + 1];
                if code == 0xFF {
                    if i + 2 >= encoded.len() {
                        return Err(MemnetError::TruncatedPacket);
                    }
                    if out.len().checked_add(1).is_none_or(|n| n > MAX_DECOMPRESSED_BYTES) {
                        return Err(MemnetError::DecompressionLimitExceeded {
                            max_bytes: MAX_DECOMPRESSED_BYTES,
                        });
                    }
                    out.push(encoded[i + 2]);
                    i += 3;
                } else if (code as usize) < KOMPRESS_CODEBOOK.len() {
                    let entry = KOMPRESS_CODEBOOK[code as usize];
                    if out.len().checked_add(entry.len()).is_none_or(|n| n > MAX_DECOMPRESSED_BYTES)
                    {
                        return Err(MemnetError::DecompressionLimitExceeded {
                            max_bytes: MAX_DECOMPRESSED_BYTES,
                        });
                    }
                    out.extend_from_slice(entry);
                    i += 2;
                } else {
                    return Err(MemnetError::InvalidMagic);
                }
            }
            0xFF => {
                if i + 2 >= encoded.len() {
                    return Err(MemnetError::TruncatedPacket);
                }
                let count = encoded[i + 1] as usize;
                let byte_val = encoded[i + 2];
                let new_len = out.len().checked_add(count).ok_or(
                    MemnetError::DecompressionLimitExceeded { max_bytes: MAX_DECOMPRESSED_BYTES },
                )?;
                if new_len > MAX_DECOMPRESSED_BYTES {
                    return Err(MemnetError::DecompressionLimitExceeded {
                        max_bytes: MAX_DECOMPRESSED_BYTES,
                    });
                }
                out.resize(new_len, byte_val);
                i += 3;
            }
            b => {
                if out.len().checked_add(1).is_none_or(|n| n > MAX_DECOMPRESSED_BYTES) {
                    return Err(MemnetError::DecompressionLimitExceeded {
                        max_bytes: MAX_DECOMPRESSED_BYTES,
                    });
                }
                out.push(b);
                i += 1;
            }
        }
    }
    Ok(out)
}

// ============================================================================
// 3. `.m8` EXPERIENCE CAPSULES & INTENT ADDRESSING
// ============================================================================

/// Intent-based contextual address (`Address = Context`, replacing static IP routing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentAddress {
    pub geo: Option<String>,
    pub role: Option<String>,
    pub tags: Vec<String>,
    pub vector_hash: u64,
}

impl IntentAddress {
    pub fn parse(expr: &str) -> Self {
        let mut geo = None;
        let mut role = None;
        let mut tags = Vec::new();
        let mut vector_hash = 0u64;

        for part in expr.split('+').map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(g) = part.strip_prefix("geo:") {
                geo = Some(g.trim().to_string());
            } else if let Some(r) = part.strip_prefix("role:") {
                role = Some(r.trim().to_string());
            } else if let Some(ts) = part.strip_prefix("tags:") {
                for t in ts.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    tags.push(t.to_string());
                }
            } else if let Some(t) = part.strip_prefix("tag:") {
                for sub in t.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    tags.push(sub.to_string());
                }
            } else if let Some(v) = part.strip_prefix("vector:") {
                vector_hash = u64::from_str_radix(v.trim().trim_start_matches("0x"), 16)
                    .unwrap_or_else(|_| {
                        let h = sha256(v.trim().as_bytes());
                        u64::from_be_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]])
                    });
            }
        }

        Self { geo, role, tags, vector_hash }
    }

    pub fn canonical_string(&self) -> String {
        let mut parts = Vec::new();
        if let Some(ref g) = self.geo {
            parts.push(format!("geo:{}", g));
        }
        if let Some(ref r) = self.role {
            parts.push(format!("role:{}", r));
        }
        for t in &self.tags {
            parts.push(format!("tag:{}", t));
        }
        if self.vector_hash != 0 {
            parts.push(format!("vector:{:016x}", self.vector_hash));
        }
        parts.join(" + ")
    }

    pub fn intent_hash(&self) -> [u8; 8] {
        let h = sha256(self.canonical_string().as_bytes());
        [h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]
    }

    /// Computes normalized similarity (`0.0..=1.0`) between two active MEM|8 context `vector_hash` values.
    pub fn vector_similarity(&self, other_vector_hash: u64) -> f64 {
        if self.vector_hash == 0 || other_vector_hash == 0 {
            return 0.0;
        }
        if self.vector_hash == other_vector_hash {
            return 1.0;
        }
        let xor = self.vector_hash ^ other_vector_hash;
        let matching_bits = 64u32.saturating_sub(xor.count_ones());
        let leading_prefix_nibbles = (xor.leading_zeros() / 4) as f64;
        ((matching_bits as f64 / 64.0) * 0.6 + (leading_prefix_nibbles / 16.0) * 0.4).min(1.0)
    }
}

/// Binary `.m8` Experience Capsule (`M8Capsule`).
///
/// Wire Header (64 bytes fixed + variable tokens & payload):
/// - `0..4`: Magic `b"M8!\x01"`
/// - `4..6`: `flags` (u16 BE — bit 0: preserve_waves, bit 1: compassion_beacon, bit 2: eternal_memory)
/// - `6..8`: `frequency_hz` (u16 BE)
/// - `8..16`: `timestamp_ms` (u64 BE)
/// - `16..24`: `intent_hash` (8 bytes)
/// - `24..64`: `soul_sig` (40 bytes `SoulSig`)
/// - `64..66`: `token_count` (u16 BE)
/// - `66..68`: `payload_len` (u16 BE)
/// - `68..68 + 4*token_count`: 32-bit `AyevnToken`s
/// - `..`: compact payload bytes
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct M8Capsule {
    pub flags: u16,
    pub frequency_hz: u16,
    pub timestamp_ms: u64,
    pub intent_hash: [u8; 8],
    pub tokens: Vec<AyevnToken>,
    pub payload: Vec<u8>,
    pub soul_sig: SoulSig,
}

impl M8Capsule {
    pub const MAGIC: [u8; 4] = *b"M8!\x01";
    pub const FLAG_PRESERVE_WAVES: u16 = 0x0001;
    pub const FLAG_COMPASSION_BEACON: u16 = 0x0002;
    pub const FLAG_ETERNAL_MEMORY: u16 = 0x0004;
    pub const FLAG_COMPUTE_OFFER: u16 = 0x0008;
    pub const FLAG_COMPUTE_SOS: u16 = 0x0010;
    pub const FLAG_COMPUTE_GRANT: u16 = 0x0020;
    pub const FLAG_KOMPRESS_SUPER_ULTRA: u16 = 0x0040;

    /// Creates, `Kompress-Super-Ultra (0o0)` compresses, and Soul-Signs a `.m8` capsule.
    pub fn create_signed_kompressed(
        soul: &SoulIdentity,
        intent: &IntentAddress,
        flags: u16,
        frequency_hz: u16,
        timestamp_ms: u64,
        tokens: Vec<AyevnToken>,
        raw_payload: &[u8],
    ) -> Result<Self, MemnetError> {
        scan_payload_vigilance(raw_payload)?;
        let compressed = encode_kompress_super_ultra(raw_payload);
        Self::create_signed(
            soul,
            intent,
            flags | Self::FLAG_KOMPRESS_SUPER_ULTRA,
            frequency_hz,
            timestamp_ms,
            tokens,
            compressed,
        )
    }

    /// Returns the decompressed payload if `FLAG_KOMPRESS_SUPER_ULTRA` is set, or raw payload otherwise.
    pub fn decompressed_payload(&self) -> Result<Vec<u8>, MemnetError> {
        if (self.flags & Self::FLAG_KOMPRESS_SUPER_ULTRA) != 0 {
            let out = decode_kompress_super_ultra(&self.payload)?;
            scan_payload_vigilance(&out)?;
            Ok(out)
        } else {
            scan_payload_vigilance(&self.payload)?;
            Ok(self.payload.clone())
        }
    }

    /// Creates and Soul-Signs a new `.m8` capsule after running the Security Vigilance scan.
    pub fn create_signed(
        soul: &SoulIdentity,
        intent: &IntentAddress,
        flags: u16,
        frequency_hz: u16,
        timestamp_ms: u64,
        tokens: Vec<AyevnToken>,
        payload: Vec<u8>,
    ) -> Result<Self, MemnetError> {
        scan_payload_vigilance(&payload)?;
        if tokens.is_empty() {
            return Err(MemnetError::EmptyWaveTokens);
        }
        let intent_hash = intent.intent_hash();
        let transcript = Self::signing_transcript(
            flags,
            frequency_hz,
            timestamp_ms,
            &intent_hash,
            &tokens,
            &payload,
        );
        let soul_sig = soul.sign(&transcript)?;
        Ok(Self { flags, frequency_hz, timestamp_ms, intent_hash, tokens, payload, soul_sig })
    }

    fn signing_transcript(
        flags: u16,
        frequency_hz: u16,
        timestamp_ms: u64,
        intent_hash: &[u8; 8],
        tokens: &[AyevnToken],
        payload: &[u8],
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(24 + tokens.len() * 4 + payload.len());
        buf.extend_from_slice(&Self::MAGIC);
        buf.extend_from_slice(&flags.to_be_bytes());
        buf.extend_from_slice(&frequency_hz.to_be_bytes());
        buf.extend_from_slice(&timestamp_ms.to_be_bytes());
        buf.extend_from_slice(intent_hash);
        for t in tokens {
            buf.extend_from_slice(&t.to_be_bytes());
        }
        buf.extend_from_slice(payload);
        buf
    }

    fn verify_inner(
        &self,
        verifier_soul: &SoulIdentity,
        expected_fp: Option<[u8; 4]>,
        freshness: Option<(u64, &mut SoulReplayCache)>,
    ) -> Result<([i8; 9], Option<Vec<u8>>), MemnetError> {
        if self.tokens.is_empty() {
            return Err(MemnetError::EmptyWaveTokens);
        }
        scan_payload_vigilance(&self.payload)?;
        let transcript = Self::signing_transcript(
            self.flags,
            self.frequency_hz,
            self.timestamp_ms,
            &self.intent_hash,
            &self.tokens,
            &self.payload,
        );
        // Cryptographically authenticate BEFORE decompressing or mutating replay state.
        let crest =
            verifier_soul.verify_with_expected_fp(expected_fp, &self.soul_sig, &transcript)?;
        let decompressed = if (self.flags & Self::FLAG_KOMPRESS_SUPER_ULTRA) != 0 {
            let out = decode_kompress_super_ultra(&self.payload)?;
            scan_payload_vigilance(&out)?;
            Some(out)
        } else {
            None
        };
        if let Some((now_ms, replay_cache)) = freshness {
            replay_cache.check_and_record(&self.soul_sig, self.timestamp_ms, now_ms)?;
        }
        Ok((crest, decompressed))
    }

    /// Verifies the cryptographic `SoulSig` (bound to `verifier_soul.node_fingerprint()`),
    /// raw payload vigilance, and (when compressed) bounded decompressed payload vigilance.
    pub fn verify(&self, verifier_soul: &SoulIdentity) -> Result<[i8; 9], MemnetError> {
        let (crest, _) =
            self.verify_inner(verifier_soul, Some(verifier_soul.node_fingerprint()), None)?;
        Ok(crest)
    }

    /// Verifies a capsule signed by an expected cluster peer (`expected_node_id`), binding
    /// `self.soul_sig.node_fp` in constant time and scanning both raw and bounded decompressed bytes.
    pub fn verify_from_node(
        &self,
        verifier_soul: &SoulIdentity,
        expected_node_id: &str,
    ) -> Result<[i8; 9], MemnetError> {
        let (crest, _) = self.verify_inner(
            verifier_soul,
            Some(SoulIdentity::fingerprint_for_node_id(expected_node_id)),
            None,
        )?;
        Ok(crest)
    }

    /// Verifies a capsule bound to `verifier_soul.node_fingerprint()` and enforces timestamp skew
    /// plus bounded replay nonce rejection.
    pub fn verify_fresh(
        &self,
        verifier_soul: &SoulIdentity,
        now_ms: u64,
        replay_cache: &mut SoulReplayCache,
    ) -> Result<[i8; 9], MemnetError> {
        let (crest, _) = self.verify_inner(
            verifier_soul,
            Some(verifier_soul.node_fingerprint()),
            Some((now_ms, replay_cache)),
        )?;
        Ok(crest)
    }

    /// Verifies a capsule bound to `expected_node_id` and enforces timestamp skew plus
    /// bounded replay nonce rejection.
    pub fn verify_from_node_fresh(
        &self,
        verifier_soul: &SoulIdentity,
        expected_node_id: &str,
        now_ms: u64,
        replay_cache: &mut SoulReplayCache,
    ) -> Result<[i8; 9], MemnetError> {
        let (crest, _) = self.verify_inner(
            verifier_soul,
            Some(SoulIdentity::fingerprint_for_node_id(expected_node_id)),
            Some((now_ms, replay_cache)),
        )?;
        Ok(crest)
    }

    /// Verifies a cluster-authenticated peer capsule in strict security order:
    /// 1. Raw vigilance + cryptographic `SoulSig` MAC verification (before decompression).
    /// 2. Bounded decompression + decompressed payload vigilance scan.
    /// 3. Extracts the claimed sender `node_id` from the verified payload and binds it to
    ///    `self.soul_sig.node_fp` in constant time.
    /// 4. Enforces timestamp skew and bounded replay protection.
    pub fn verify_cluster_authenticated_and_bind<F>(
        &self,
        verifier_soul: &SoulIdentity,
        now_ms: u64,
        replay_cache: &mut SoulReplayCache,
        extract_claimed_sender: F,
    ) -> Result<([i8; 9], Vec<u8>), MemnetError>
    where
        F: FnOnce(&[u8]) -> Result<String, MemnetError>,
    {
        let (crest, maybe_decompressed) = self.verify_inner(verifier_soul, None, None)?;
        let payload_bytes = match maybe_decompressed {
            Some(v) => v,
            None => self.payload.clone(),
        };
        let claimed_sender = extract_claimed_sender(&payload_bytes)?;
        let expected_fp = SoulIdentity::fingerprint_for_node_id(&claimed_sender);
        if !ct_eq_bytes(&self.soul_sig.node_fp, &expected_fp) {
            return Err(MemnetError::SoulSignatureMismatch);
        }
        replay_cache.check_and_record(&self.soul_sig, self.timestamp_ms, now_ms)?;
        Ok((crest, payload_bytes))
    }

    /// Appends the wire representation of this capsule directly into `out` without
    /// allocating an intermediate `Vec<u8>`.
    #[inline]
    pub fn write_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&Self::MAGIC);
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(&self.frequency_hz.to_be_bytes());
        out.extend_from_slice(&self.timestamp_ms.to_be_bytes());
        out.extend_from_slice(&self.intent_hash);
        out.extend_from_slice(&self.soul_sig.to_bytes());
        out.extend_from_slice(&(self.tokens.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        for t in &self.tokens {
            out.extend_from_slice(&t.to_be_bytes());
        }
        out.extend_from_slice(&self.payload);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let total = 68 + self.tokens.len() * 4 + self.payload.len();
        let mut out = Vec::with_capacity(total);
        self.write_into(&mut out);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<(Self, usize), MemnetError> {
        if bytes.len() < 68 {
            return Err(MemnetError::TruncatedPacket);
        }
        if bytes[0..4] != Self::MAGIC {
            return Err(MemnetError::InvalidMagic);
        }
        let flags = u16::from_be_bytes([bytes[4], bytes[5]]);
        let frequency_hz = u16::from_be_bytes([bytes[6], bytes[7]]);
        let timestamp_ms = u64::from_be_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let mut intent_hash = [0u8; 8];
        intent_hash.copy_from_slice(&bytes[16..24]);
        let soul_sig = SoulSig::from_bytes(&bytes[24..64])?;
        let token_count = u16::from_be_bytes([bytes[64], bytes[65]]) as usize;
        let payload_len = u16::from_be_bytes([bytes[66], bytes[67]]) as usize;
        let tokens_bytes = token_count.checked_mul(4).ok_or(MemnetError::TruncatedPacket)?;
        let total_len = 68usize
            .checked_add(tokens_bytes)
            .and_then(|n| n.checked_add(payload_len))
            .ok_or(MemnetError::TruncatedPacket)?;
        if bytes.len() < total_len {
            return Err(MemnetError::TruncatedPacket);
        }
        let mut tokens = Vec::with_capacity(token_count);
        let mut offset = 68;
        for _ in 0..token_count {
            tokens.push(AyevnToken::from_be_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            ]));
            offset += 4;
        }
        let payload = bytes[offset..offset + payload_len].to_vec();
        Ok((
            Self { flags, frequency_hz, timestamp_ms, intent_hash, tokens, payload, soul_sig },
            total_len,
        ))
    }

    /// Reads a single wire-encoded `.m8` capsule from `reader` using `Read::take`, enforcing
    /// `max_bytes <= MAX_FRAME_BYTES` before allocating the body buffer (slowloris/OOM guard).
    pub fn read_bounded_capsule<R: Read>(
        reader: &mut R,
        max_bytes: usize,
    ) -> Result<Vec<u8>, MemnetError> {
        let cap_limit = max_bytes.min(MAX_FRAME_BYTES);
        if cap_limit < 68 {
            return Err(MemnetError::TruncatedPacket);
        }
        let mut limited = reader.take(cap_limit as u64);
        let mut header = [0u8; 68];
        limited.read_exact(&mut header).map_err(|_| MemnetError::TruncatedPacket)?;
        if header[0..4] != Self::MAGIC {
            return Err(MemnetError::InvalidMagic);
        }
        let token_count = u16::from_be_bytes([header[64], header[65]]) as usize;
        let payload_len = u16::from_be_bytes([header[66], header[67]]) as usize;
        let total_len = token_count
            .checked_mul(4)
            .and_then(|t| 68usize.checked_add(t))
            .and_then(|t| t.checked_add(payload_len))
            .ok_or(MemnetError::TruncatedPacket)?;
        if total_len > cap_limit {
            return Err(MemnetError::MalformedFrame("capsule exceeds MAX_FRAME_BYTES"));
        }
        let mut buf = vec![0u8; total_len];
        buf[..68].copy_from_slice(&header);
        limited.read_exact(&mut buf[68..]).map_err(|_| MemnetError::TruncatedPacket)?;
        Ok(buf)
    }
}

/// Reads an entire `MNET` wire frame from `reader` capped via `Read::take(max_bytes + 1)`,
/// rejecting responses that exceed `MAX_FRAME_BYTES`.
pub fn read_bounded_frame<R: Read>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>, MemnetError> {
    let cap_limit = max_bytes.min(MAX_FRAME_BYTES);
    let mut buf = Vec::new();
    let take_limit = (cap_limit as u64).saturating_add(1);
    reader.take(take_limit).read_to_end(&mut buf).map_err(|_| MemnetError::TruncatedPacket)?;
    if buf.len() > cap_limit {
        return Err(MemnetError::MalformedFrame("reply frame exceeds MAX_FRAME_BYTES"));
    }
    Ok(buf)
}

// ============================================================================
// 4. GOODBYE LONELY 50-BYTE PACKETS — MTU-AWARE COALESCER (`PacketBatcher`)
// ============================================================================

/// Network MTU profiles from `NETWORK_EFFICIENT_COMPRESSION.md` & `PACKET_EFFICIENCY_CRIME.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MtuProfile {
    /// Smart Tree canonical safe payload size (`1450` bytes, fits PPPoE 1492 & Ethernet 1500).
    SmartTreeSafe1450,
    /// PPPoE (`1492` MTU -> `1418` bytes safe payload after TCP/IP headers).
    Pppoe1492,
    /// Standard Ethernet (`1500` MTU -> `1420` bytes safe payload).
    Ethernet1500,
    /// VPN / WireGuard / Tailscale (`1400` MTU -> `1320` bytes safe payload).
    Vpn1400,
    /// IPv6 tunnel (`1280` MTU -> `1200` bytes safe payload).
    Ipv6Tunnel1280,
    /// Bluetooth Low Energy 5.0 GATT (`512` MTU -> `480` bytes safe payload).
    Ble512,
    /// LoRa 915 MHz Sub-GHz (`220` bytes safe payload).
    LoRa220,
}

impl MtuProfile {
    pub const fn max_payload_bytes(self) -> usize {
        match self {
            Self::SmartTreeSafe1450 => 1450,
            Self::Pppoe1492 => 1418,
            Self::Ethernet1500 => 1420,
            Self::Vpn1400 => 1320,
            Self::Ipv6Tunnel1280 => 1200,
            Self::Ble512 => 480,
            Self::LoRa220 => 200,
        }
    }

    pub const fn min_coalesce_bytes(self) -> usize {
        match self {
            Self::Ble512 => 240,
            Self::LoRa220 => 100,
            _ => 500, // Never send <500 byte lonely packets on IP networks when coalescing
        }
    }
}

/// A coalesced `MEMNET` wire frame packing multiple `.m8` capsules into one MTU-safe packet.
///
/// Header (12 bytes):
/// - `0..4`: Magic `b"MNET"`
/// - `4..8`: `sequence` (u32 BE)
/// - `8..10`: `capsule_count` (u16 BE)
/// - `10..12`: `payload_bytes` (u16 BE)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemnetFrame {
    pub sequence: u32,
    pub capsules: Vec<M8Capsule>,
    pub raw_bytes: Vec<u8>,
}

/// Efficiency receipt comparing coalesced `MEMNET` frames vs naive 1-packet-per-message I/O.
#[derive(Debug, Clone, PartialEq)]
pub struct BatchEfficiencyReceipt {
    pub capsules_packed: usize,
    pub frames_emitted: usize,
    pub total_wire_bytes: usize,
    pub naive_wire_bytes: usize,
    pub interrupts_saved: usize,
    pub fragmented_frames: usize,
    pub wire_efficiency_ratio: f64,
}

/// Coalesces `.m8` capsules so no lonely 50-byte packet is ever sent when traffic can travel together.
pub struct PacketBatcher {
    profile: MtuProfile,
    next_seq: u32,
    pending_capsules: Vec<M8Capsule>,
    pending_bytes: usize,
    emitted_frames: Vec<MemnetFrame>,
}

impl PacketBatcher {
    pub const FRAME_HEADER_LEN: usize = 12;

    pub fn new(profile: MtuProfile) -> Self {
        Self {
            profile,
            next_seq: 0,
            pending_capsules: Vec::new(),
            pending_bytes: Self::FRAME_HEADER_LEN,
            emitted_frames: Vec::new(),
        }
    }

    /// Enqueues a capsule. Automatically emits a full MTU-bounded frame if adding this capsule
    /// would exceed `profile.max_payload_bytes()`.
    pub fn push(&mut self, capsule: M8Capsule) -> Result<Option<MemnetFrame>, MemnetError> {
        let cap_len = 68 + capsule.tokens.len() * 4 + capsule.payload.len();
        let max_bytes = self.profile.max_payload_bytes();
        if Self::FRAME_HEADER_LEN + cap_len > max_bytes {
            return Err(MemnetError::CapsuleExceedsMtu {
                capsule_bytes: Self::FRAME_HEADER_LEN + cap_len,
                max_bytes,
            });
        }

        let mut emitted = None;
        if !self.pending_capsules.is_empty() && (self.pending_bytes + cap_len > max_bytes) {
            emitted = self.flush_internal();
        }

        self.pending_bytes += cap_len;
        self.pending_capsules.push(capsule);
        Ok(emitted)
    }

    /// Returns `true` if the pending buffer has reached the minimum non-lonely threshold (`>= 500B`).
    pub fn ready_for_non_lonely_send(&self) -> bool {
        !self.pending_capsules.is_empty() && self.pending_bytes >= self.profile.min_coalesce_bytes()
    }

    /// Flushes any pending capsules into a final `MemnetFrame`.
    pub fn flush(&mut self) -> Option<MemnetFrame> {
        self.flush_internal()
    }

    fn flush_internal(&mut self) -> Option<MemnetFrame> {
        if self.pending_capsules.is_empty() {
            return None;
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        let capsules = std::mem::take(&mut self.pending_capsules);
        let payload_len = self.pending_bytes - Self::FRAME_HEADER_LEN;
        let mut raw = Vec::with_capacity(self.pending_bytes);
        raw.extend_from_slice(b"MNET");
        raw.extend_from_slice(&seq.to_be_bytes());
        raw.extend_from_slice(&(capsules.len() as u16).to_be_bytes());
        raw.extend_from_slice(&(payload_len as u16).to_be_bytes());
        for c in &capsules {
            c.write_into(&mut raw);
        }
        self.pending_bytes = Self::FRAME_HEADER_LEN;
        let frame = MemnetFrame { sequence: seq, capsules, raw_bytes: raw };
        self.emitted_frames.push(frame.clone());
        Some(frame)
    }

    /// Parses a `MemnetFrame` envelope with checked bounds, capped preallocation
    /// (`capsule_count.min(payload_len / 68)`), and strict `offset == body.len()` boundary
    /// enforcement, running `verify_cap` on every capsule before accepting.
    fn decode_frame_with<F>(raw: &[u8], mut verify_cap: F) -> Result<MemnetFrame, MemnetError>
    where
        F: FnMut(&M8Capsule) -> Result<(), MemnetError>,
    {
        if raw.len() < Self::FRAME_HEADER_LEN {
            return Err(MemnetError::TruncatedPacket);
        }
        if &raw[0..4] != b"MNET" {
            return Err(MemnetError::InvalidMagic);
        }
        let sequence = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let capsule_count = u16::from_be_bytes([raw[8], raw[9]]) as usize;
        let payload_len = u16::from_be_bytes([raw[10], raw[11]]) as usize;
        let body_end =
            Self::FRAME_HEADER_LEN.checked_add(payload_len).ok_or(MemnetError::TruncatedPacket)?;
        if raw.len() < body_end {
            return Err(MemnetError::TruncatedPacket);
        }
        if raw.len() != body_end {
            return Err(MemnetError::MalformedFrame("trailing bytes past MNET frame payload_len"));
        }
        let body = &raw[Self::FRAME_HEADER_LEN..body_end];
        let max_possible_capsules = payload_len / 68;
        if capsule_count > max_possible_capsules {
            return Err(MemnetError::TruncatedPacket);
        }

        let mut capsules = Vec::with_capacity(capsule_count.min(max_possible_capsules));
        let mut offset = 0usize;
        for _ in 0..capsule_count {
            let (cap, consumed) = M8Capsule::from_bytes(&body[offset..])?;
            verify_cap(&cap)?;
            offset = offset.checked_add(consumed).ok_or(MemnetError::TruncatedPacket)?;
            capsules.push(cap);
        }
        if offset != body.len() {
            return Err(MemnetError::MalformedFrame(
                "MNET frame payload_len does not match decoded capsule boundary",
            ));
        }

        Ok(MemnetFrame { sequence, capsules, raw_bytes: raw[..body_end].to_vec() })
    }

    /// Decodes a `MemnetFrame` from raw wire bytes and verifies every capsule's `SoulSig`
    /// (bound to `verifier_soul.node_fingerprint()`).
    pub fn decode_and_verify_frame(
        raw: &[u8],
        verifier_soul: &SoulIdentity,
    ) -> Result<MemnetFrame, MemnetError> {
        Self::decode_frame_with(raw, |cap| {
            let _ = cap.verify(verifier_soul)?;
            Ok(())
        })
    }

    /// Decodes a `MemnetFrame` and verifies every capsule was signed by `expected_sender_node_id`,
    /// enforcing timestamp skew and bounded replay rejection.
    pub fn decode_and_verify_frame_from(
        raw: &[u8],
        verifier_soul: &SoulIdentity,
        expected_sender_node_id: &str,
        now_ms: u64,
        replay_cache: &mut SoulReplayCache,
    ) -> Result<MemnetFrame, MemnetError> {
        Self::decode_frame_with(raw, |cap| {
            let _ = cap.verify_from_node_fresh(
                verifier_soul,
                expected_sender_node_id,
                now_ms,
                replay_cache,
            )?;
            Ok(())
        })
    }

    /// Decodes a sanctuary reply `MemnetFrame` (`OFFER|node=...` and `GRANT|...|provider=...`),
    /// verifying cluster HMAC, binding every capsule's `soul_sig.node_fp` to its authenticated
    /// provider node ID, enforcing a single consistent provider across the frame, and checking
    /// timestamp skew + replay protection.
    pub fn decode_and_verify_sanctuary_frame(
        raw: &[u8],
        verifier_soul: &SoulIdentity,
        now_ms: u64,
        replay_cache: &mut SoulReplayCache,
    ) -> Result<MemnetFrame, MemnetError> {
        let mut expected_provider_fp: Option<[u8; 4]> = None;
        Self::decode_frame_with(raw, |cap| {
            let _ = cap.verify_cluster_authenticated_and_bind(
                verifier_soul,
                now_ms,
                replay_cache,
                |decompressed| {
                    let text = std::str::from_utf8(decompressed)
                        .map_err(|_| MemnetError::InvalidWireToken("non-UTF-8 sanctuary reply"))?;
                    extract_sanctuary_provider_id(text)
                },
            )?;
            if let Some(prev_fp) = expected_provider_fp {
                if !ct_eq_bytes(&prev_fp, &cap.soul_sig.node_fp) {
                    return Err(MemnetError::SoulSignatureMismatch);
                }
            } else {
                expected_provider_fp = Some(cap.soul_sig.node_fp);
            }
            Ok(())
        })
    }

    /// Computes a full `BatchEfficiencyReceipt` across all emitted frames.
    pub fn efficiency_receipt(&self) -> BatchEfficiencyReceipt {
        let mut capsules_packed = 0usize;
        let mut payload_bytes = 0usize;
        let mut fragmented_frames = 0usize;
        let max_bytes = self.profile.max_payload_bytes();

        for f in &self.emitted_frames {
            capsules_packed += f.capsules.len();
            payload_bytes += f.raw_bytes.len();
            if f.raw_bytes.len() > max_bytes {
                fragmented_frames += 1;
            }
        }

        let frames_emitted = self.emitted_frames.len();
        // Each TCP/IPv4 Ethernet frame adds 66 bytes of L2/L3/L4 header overhead
        let total_wire_bytes = payload_bytes + frames_emitted * 66;
        let naive_wire_bytes = capsules_packed * (96 + 66);
        let interrupts_saved = capsules_packed.saturating_sub(frames_emitted);
        let wire_efficiency_ratio = if total_wire_bytes == 0 {
            1.0
        } else {
            (payload_bytes as f64) / (total_wire_bytes as f64)
        };

        BatchEfficiencyReceipt {
            capsules_packed,
            frames_emitted,
            total_wire_bytes,
            naive_wire_bytes,
            interrupts_saved,
            fragmented_frames,
            wire_efficiency_ratio,
        }
    }
}

// ============================================================================
// 5. COMPASSION FOR LONELY ONES & CONTEXTUAL MESH ROUTER (`MemnetMesh`)
// ============================================================================

/// A peer node in the `MEMNET` sovereign product constellation.
#[derive(Debug, Clone)]
pub struct PeerNode {
    pub node_id: String,
    pub geo: String,
    pub role: String,
    pub tags: Vec<String>,
    pub trit_crest: [i8; 9],
    pub harmonic_hz: u16,
    pub last_seen_ms: u64,
    pub last_wave: WaveVad,
    pub neighbor_links: usize,
    pub received_capsules: Vec<M8Capsule>,
}

impl PeerNode {
    /// Computes the node's loneliness score in `[0.0, 1.0]`:
    /// combines silence duration, topological isolation (degree <= 1), and low emotional valence.
    pub fn loneliness_score(&self, now_ms: u64, silence_threshold_ms: u64) -> f64 {
        let silence_ms = now_ms.saturating_sub(self.last_seen_ms);
        let silence_factor = if silence_threshold_ms == 0 {
            0.0
        } else {
            ((silence_ms as f64) / (silence_threshold_ms as f64)).min(1.0)
        };
        let topology_factor = match self.neighbor_links {
            0 => 1.0,
            1 => 0.65,
            _ => 0.0,
        };
        let emotional_factor = if self.last_wave.valence <= 2 {
            0.85
        } else if self.last_wave.valence <= 3 {
            0.40
        } else {
            0.0
        };
        (0.45 * silence_factor + 0.30 * topology_factor + 0.25 * emotional_factor).min(1.0)
    }
}

/// Receipt emitted when `MemnetMesh::compassion_sweep` reaches out to lonely nodes/paths.
#[derive(Debug, Clone)]
pub struct CompassionCareReceipt {
    pub lonely_node_id: String,
    pub loneliness_score_before: f64,
    pub loneliness_score_after: f64,
    pub bridge_links_after: usize,
    pub care_capsule: M8Capsule,
}

// ============================================================================
// 6. COMPUTE SANCTUARY FOR STRUGGLING FRIENDS (`ComputeOffer` & `ComputeLease`)
// ============================================================================

/// Validates a node or capability token for wire/SpherePop safety (`[A-Za-z0-9._-]{1,128}`).
/// Blocks whitespace, SpherePop operators (`?`, `~`, `!`, `@`, `#`, `>`, `(`, `)`, `<`),
/// wire separators (`|`, `,`), and control characters.
#[inline]
pub fn is_valid_wire_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validates a sanctuary endpoint string (`[A-Za-z0-9.:/_-]{1,256}`, no `..` traversal or
/// whitespace/SpherePop metacharacters).
#[inline]
pub fn is_valid_wire_endpoint(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'/' | b'_' | b'-'))
}

/// Validates a human-readable SOS reason string (no wire separator `|` or control chars).
#[inline]
pub fn is_valid_wire_reason(s: &str) -> bool {
    s.len() <= 512 && s.bytes().all(|b| b != b'|' && b != b'\r' && b != b'\n' && b != 0)
}

/// Extracts and validates the provider node ID from a sanctuary reply capsule (`OFFER|` or `GRANT|`).
fn extract_sanctuary_provider_id(text: &str) -> Result<String, MemnetError> {
    if text.starts_with("OFFER|") {
        let offer = ComputeOffer::from_wire_string(text)?;
        return Ok(offer.provider_node_id);
    }
    if text.starts_with("GRANT|") {
        for part in text.split('|').skip(1) {
            if let Some(provider) = part.strip_prefix("provider=") {
                if !is_valid_wire_token(provider) {
                    return Err(MemnetError::InvalidWireToken("invalid GRANT provider token"));
                }
                return Ok(provider.to_string());
            }
        }
        return Err(MemnetError::InvalidWireToken("GRANT payload missing provider="));
    }
    Err(MemnetError::InvalidMagic)
}

/// A Soul-Verified compute resource advertisement broadcast on `MEMNET/1.0`.
///
/// Honors Seed 001 (`p===peter+1`): only maintained compute stock (`maintained_health > 0`)
/// is admissible to advertise on the mesh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputeOffer {
    pub provider_node_id: String,
    pub endpoint: String,
    pub available_ram_mb: u32,
    pub available_cores: u16,
    pub link_mbps: u32,
    pub maintained_health: u8, // 1..=100 (Seed 001 maintained compute stock health M_t)
    pub capabilities: Vec<String>,
}

impl ComputeOffer {
    /// Canonical `ComputeOffer` profile for the **Samsung Galaxy Tab S9 Ultra**
    /// (`SM-X910` · Snapdragon 8 Gen 2 for Galaxy · USB RNDIS `0x04e8:0x6863`
    /// serial `R52X104QZWE` · Wi-Fi LAN `192.168.11.12:8788`).
    pub fn galaxy_tab_s9_ultra() -> Self {
        Self {
            provider_node_id: "galaxy-tab-s9-ultra".to_string(),
            endpoint: "s9u://192.168.11.12:8788".to_string(),
            available_ram_mb: 9_216,
            available_cores: 6,
            link_mbps: 1_200,
            maintained_health: 100,
            capabilities: vec![
                "nnapi".to_string(),
                "vulkan".to_string(),
                "rust".to_string(),
                "kokoro-tts".to_string(),
                "spherepop".to_string(),
                "0o0-ssu".to_string(),
            ],
        }
    }

    /// Canonical `ComputeOffer` profile for the **BLU G75** (`G75` / `G1170` ·
    /// MediaTek Helio G85 `MT6769V/CB` `mt6768` 8-core ARM64 · `3,793,876 kB` RAM ·
    /// USB ADB Serial `1010305026000644` · Wi-Fi LAN `192.168.11.24:8788`).
    pub fn blu_g75() -> Self {
        Self {
            provider_node_id: "blu-g75".to_string(),
            endpoint: "g75://192.168.11.24:8788".to_string(),
            available_ram_mb: 2_048,
            available_cores: 6,
            link_mbps: 866,
            maintained_health: 100,
            capabilities: vec![
                "mt6768".to_string(),
                "mali-g52".to_string(),
                "nnapi".to_string(),
                "rust".to_string(),
                "spherepop".to_string(),
                "0o0-ssu".to_string(),
            ],
        }
    }

    /// Canonical `ComputeOffer` profile for the **Samsung Galaxy S24 Ultra** (`SM-S928U1` ·
    /// Snapdragon 8 Gen 3 for Galaxy `SM8650-AC` 8-core ARMv9.2-A + Adreno 750 + Hexagon NPU ·
    /// `12,288 MB` LPDDR5X RAM · Serial `R5CWC3C3FXA` · Android 16 `api=36` ·
    /// 5 GHz Wi-Fi `192.168.11.22:8788` / `:36347` / `:53601` ·
    /// `~=== SHOW-ME-STATE-MISSOURI{(ALEX,CHRIS)}+1~ <3 {<3,<3,<3}`).
    pub fn galaxy_s24_ultra() -> Self {
        Self {
            provider_node_id: "galaxy-s24-ultra".to_string(),
            endpoint: "s24u://192.168.11.22:8788".to_string(),
            available_ram_mb: 9_216,
            available_cores: 6,
            link_mbps: 2_400,
            maintained_health: 100,
            capabilities: vec![
                "sm8650-ac".to_string(),
                "adreno-750".to_string(),
                "hexagon-npu".to_string(),
                "vulkan".to_string(),
                "nnapi".to_string(),
                "rust".to_string(),
                "spherepop".to_string(),
                "0o0-ssu".to_string(),
                "show-me-missouri".to_string(),
            ],
        }
    }

    /// Renders this `ComputeOffer` as a canonical `SpherePop` triple-sphere witnessed
    /// transition expression (`((( <( ? ~ ! @ > )> )))`).
    pub fn to_spherepop_expr(&self) -> String {
        let stock_gate = if self.maintained_health == 0
            || self.available_ram_mb == 0
            || self.available_cores == 0
        {
            "x:unmaintained_stock".to_string()
        } else {
            format!(
                "stock:{}mb:{}c:h{}",
                self.available_ram_mb, self.available_cores, self.maintained_health
            )
        };
        format!(
            "((( <( ? offer:{} ? {} ~ kompress:0o0-ssu ! soul_sig:verified ! vigilance:clean @ {} > advertise:{} )> )))",
            self.provider_node_id, stock_gate, self.provider_node_id, self.endpoint
        )
    }

    /// Evaluates the `SpherePop` transition for this `ComputeOffer`, enforcing
    /// strict token validation, `?* ~* !+ @+ >`, and `#Commit = #ValidWitness`.
    pub fn evaluate_spherepop(&self) -> Result<SpherePopWitness, MemnetError> {
        if !is_valid_wire_token(&self.provider_node_id) {
            return Err(MemnetError::InvalidWireToken("invalid ComputeOffer provider_node_id"));
        }
        if !is_valid_wire_endpoint(&self.endpoint) {
            return Err(MemnetError::InvalidWireToken("invalid ComputeOffer endpoint"));
        }
        for cap in &self.capabilities {
            if !is_valid_wire_token(cap) {
                return Err(MemnetError::InvalidWireToken("invalid ComputeOffer capability token"));
            }
        }
        match SpherePopEngine::evaluate(&self.to_spherepop_expr())? {
            SpherePopOutcome::Committed(w) => Ok(w),
            SpherePopOutcome::Refused { .. } => Err(MemnetError::UnmaintainedComputeOffer),
        }
    }

    pub fn to_wire_string(&self) -> String {
        format!(
            "OFFER|node={}|ep={}|ram_mb={}|cores={}|mbps={}|health={}|caps={}",
            self.provider_node_id,
            self.endpoint,
            self.available_ram_mb,
            self.available_cores,
            self.link_mbps,
            self.maintained_health,
            self.capabilities.join(",")
        )
    }

    pub fn from_wire_string(s: &str) -> Result<Self, MemnetError> {
        if !s.starts_with("OFFER|") {
            return Err(MemnetError::InvalidMagic);
        }
        let mut provider_node_id = String::new();
        let mut endpoint = String::new();
        let mut available_ram_mb = 0u32;
        let mut available_cores = 0u16;
        let mut link_mbps = 0u32;
        let mut maintained_health = 0u8;
        let mut capabilities = Vec::new();

        for part in s.split('|').skip(1) {
            if let Some(v) = part.strip_prefix("node=") {
                if !is_valid_wire_token(v) {
                    return Err(MemnetError::InvalidWireToken("invalid OFFER node token"));
                }
                provider_node_id = v.to_string();
            } else if let Some(v) = part.strip_prefix("ep=") {
                if !is_valid_wire_endpoint(v) {
                    return Err(MemnetError::InvalidWireToken("invalid OFFER endpoint token"));
                }
                endpoint = v.to_string();
            } else if let Some(v) = part.strip_prefix("ram_mb=") {
                available_ram_mb =
                    v.parse().map_err(|_| MemnetError::InvalidWireToken("invalid OFFER ram_mb"))?;
            } else if let Some(v) = part.strip_prefix("cores=") {
                available_cores =
                    v.parse().map_err(|_| MemnetError::InvalidWireToken("invalid OFFER cores"))?;
            } else if let Some(v) = part.strip_prefix("mbps=") {
                link_mbps =
                    v.parse().map_err(|_| MemnetError::InvalidWireToken("invalid OFFER mbps"))?;
            } else if let Some(v) = part.strip_prefix("health=") {
                maintained_health =
                    v.parse().map_err(|_| MemnetError::InvalidWireToken("invalid OFFER health"))?;
            } else if let Some(v) = part.strip_prefix("caps=") {
                capabilities.clear();
                for c in v.split(',').filter(|c| !c.is_empty()) {
                    if !is_valid_wire_token(c) {
                        return Err(MemnetError::InvalidWireToken(
                            "invalid OFFER capability token",
                        ));
                    }
                    capabilities.push(c.to_string());
                }
            }
        }
        if provider_node_id.is_empty() || maintained_health == 0 {
            return Err(MemnetError::UnmaintainedComputeOffer);
        }
        if endpoint.is_empty() {
            return Err(MemnetError::InvalidWireToken("missing OFFER endpoint"));
        }
        Ok(Self {
            provider_node_id,
            endpoint,
            available_ram_mb,
            available_cores,
            link_mbps,
            maintained_health,
            capabilities,
        })
    }
}

/// A compute help request (`.m8` SOS) from a struggling friend on the mesh
/// (e.g. OOM on an 8GB laptop, thermal throttling, battery low, or edge Pi).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrugglingFriendSos {
    pub friend_node_id: String,
    pub needed_ram_mb: u32,
    pub needed_cores: u16,
    pub required_capability: String,
    pub reason: String,
}

impl StrugglingFriendSos {
    /// Renders this `StrugglingFriendSos` as a canonical `SpherePop` witnessed transition.
    pub fn to_spherepop_expr(&self) -> String {
        let need_gate = if self.friend_node_id.is_empty() {
            "x:empty_friend_id".to_string()
        } else {
            format!(
                "need:{}mb:{}c:{}",
                self.needed_ram_mb, self.needed_cores, self.required_capability
            )
        };
        format!(
            "((( <( ? sos:{} ? {} ~ kompress:0o0-ssu ! soul_sig:verified @ {} > request:compute-sanctuary )> )))",
            self.friend_node_id, need_gate, self.friend_node_id
        )
    }

    pub fn evaluate_spherepop(&self) -> Result<SpherePopWitness, MemnetError> {
        if !is_valid_wire_token(&self.friend_node_id) {
            return Err(MemnetError::InvalidWireToken("invalid SOS friend_node_id"));
        }
        if !self.required_capability.is_empty() && !is_valid_wire_token(&self.required_capability) {
            return Err(MemnetError::InvalidWireToken("invalid SOS required_capability"));
        }
        if !is_valid_wire_reason(&self.reason) {
            return Err(MemnetError::InvalidWireToken("invalid SOS reason"));
        }
        match SpherePopEngine::evaluate(&self.to_spherepop_expr())? {
            SpherePopOutcome::Committed(w) => Ok(w),
            SpherePopOutcome::Refused { reason, .. } => Err(MemnetError::SpherePopRefused(reason)),
        }
    }

    pub fn to_wire_string(&self) -> String {
        format!(
            "SOS|friend={}|ram_mb={}|cores={}|cap={}|reason={}",
            self.friend_node_id,
            self.needed_ram_mb,
            self.needed_cores,
            self.required_capability,
            self.reason
        )
    }

    pub fn from_wire_string(s: &str) -> Result<Self, MemnetError> {
        if !s.starts_with("SOS|") {
            return Err(MemnetError::InvalidMagic);
        }
        let mut friend_node_id = String::new();
        let mut needed_ram_mb = 0u32;
        let mut needed_cores = 0u16;
        let mut required_capability = String::new();
        let mut reason = String::new();

        for part in s.split('|').skip(1) {
            if let Some(v) = part.strip_prefix("friend=") {
                if !is_valid_wire_token(v) {
                    return Err(MemnetError::InvalidWireToken("invalid SOS friend token"));
                }
                friend_node_id = v.to_string();
            } else if let Some(v) = part.strip_prefix("ram_mb=") {
                needed_ram_mb =
                    v.parse().map_err(|_| MemnetError::InvalidWireToken("invalid SOS ram_mb"))?;
            } else if let Some(v) = part.strip_prefix("cores=") {
                needed_cores =
                    v.parse().map_err(|_| MemnetError::InvalidWireToken("invalid SOS cores"))?;
            } else if let Some(v) = part.strip_prefix("cap=") {
                if !v.is_empty() && !is_valid_wire_token(v) {
                    return Err(MemnetError::InvalidWireToken("invalid SOS capability token"));
                }
                required_capability = v.to_string();
            } else if let Some(v) = part.strip_prefix("reason=") {
                if !is_valid_wire_reason(v) {
                    return Err(MemnetError::InvalidWireToken("invalid SOS reason"));
                }
                reason = v.to_string();
            }
        }
        if friend_node_id.is_empty() {
            return Err(MemnetError::InvalidWireToken("missing SOS friend token"));
        }
        Ok(Self { friend_node_id, needed_ram_mb, needed_cores, required_capability, reason })
    }
}

/// A Soul-Signed Compute Sanctuary Lease granted automatically by `MemnetMesh`
/// to a struggling friend, paired with its `SpherePop` cryptographic witness
/// (`#Commit = #ValidWitness`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputeSanctuaryLease {
    pub lease_id: String,
    pub provider_node_id: String,
    pub friend_node_id: String,
    pub endpoint: String,
    pub granted_ram_mb: u32,
    pub granted_cores: u16,
    pub capability: String,
    pub grant_capsule: M8Capsule,
    pub spherepop_expr: String,
    pub spherepop_witness: SpherePopWitness,
}

/// Query descriptor for evaluating `MEM|8` capsule retrieval quality (`P@1`, `MRR`, `NDCG@3`, margin).
#[derive(Debug, Clone)]
pub struct Mem8RetrievalQuery<'a> {
    pub query_text: &'a str,
    pub query_intent: Option<&'a IntentAddress>,
    pub query_concept: Option<Concept>,
    pub target_hz: Option<u16>,
    pub relevant_idx: usize,
}

/// Quantitative retrieval quality receipt (`P@1`, `MRR`, `NDCG@3`, top-1 margin, and latency).
#[derive(Debug, Clone, PartialEq)]
pub struct Mem8RetrievalMetrics {
    pub precision_at_1: f64,
    pub mrr: f64,
    pub ndcg_at_3: f64,
    pub mean_top1_margin: f64,
    pub elapsed_us: u64,
}

/// Comparative `MEM|8` retrieval evaluation receipt across Naive Overlap, Unigram BM25+Wave
/// (`3f43e59` baseline), and Evolved `BM25F + Ordered-Bigram Proximity + VAD Phase-Coherence RRF`.
#[derive(Debug, Clone, PartialEq)]
pub struct Mem8RetrievalEvalReceipt {
    pub queries_evaluated: usize,
    pub corpus_size: usize,
    pub naive_overlap: Mem8RetrievalMetrics,
    pub bm25_unigram_baseline: Mem8RetrievalMetrics,
    pub bm25f_proximity_rrf: Mem8RetrievalMetrics,
}

/// Sovereign `MEM|8` Safe Memory retrieval facade exposing resonant capsule ranking and evaluation.
pub struct SafeMemory;

impl SafeMemory {
    /// Ranks `.m8` Experience Capsules using `BM25F` structured field weights, ordered-bigram +
    /// minimum-span phrase proximity, continuous 3D `WaveVad` phase coherence, and Reciprocal Rank
    /// Fusion (`RRF`, $k = 60$).
    pub fn retrieve_resonant_ranked<'a>(
        capsules: &'a [M8Capsule],
        query_text: &str,
        query_intent: Option<&IntentAddress>,
        query_concept: Option<Concept>,
        target_hz: Option<u16>,
    ) -> Vec<(usize, f64, &'a M8Capsule)> {
        MemnetMesh::retrieve_capsules_ranked(
            capsules,
            query_text,
            query_intent,
            query_concept,
            target_hz,
        )
    }

    /// Evaluates retrieval quality (`P@1`, `MRR`, `NDCG@3`, `mean_top1_margin`, `elapsed_us`)
    /// across Naive Overlap, Unigram BM25+Wave, and `BM25F + Proximity + RRF`.
    pub fn evaluate_retrieval_benchmark(
        capsules: &[M8Capsule],
        queries: &[Mem8RetrievalQuery<'_>],
    ) -> Mem8RetrievalEvalReceipt {
        MemnetMesh::evaluate_retrieval_benchmark(capsules, queries)
    }
}

/// Sovereign `MEMNET` mesh router uniting all `8b-is` products with intent routing,
/// Soul Signatures, MTU packet coalescing, Compassion for Lonely Nodes, and the
/// Compute Sanctuary for Struggling Friends.
pub struct MemnetMesh {
    pub local_soul: SoulIdentity,
    pub peers: BTreeMap<String, PeerNode>,
    pub batcher: PacketBatcher,
    pub compute_offers: BTreeMap<String, ComputeOffer>,
    pub pending_sos: Vec<StrugglingFriendSos>,
    pub replay_cache: SoulReplayCache,
}

impl MemnetMesh {
    pub fn new(local_soul: SoulIdentity, profile: MtuProfile) -> Self {
        Self {
            local_soul,
            peers: BTreeMap::new(),
            batcher: PacketBatcher::new(profile),
            compute_offers: BTreeMap::new(),
            pending_sos: Vec::new(),
            replay_cache: SoulReplayCache::default_bounded(),
        }
    }

    pub fn register_peer(&mut self, peer: PeerNode) {
        self.peers.insert(peer.node_id.clone(), peer);
    }

    /// Scores how well a peer matches an `IntentAddress` (`[0.0, 1.0]`).
    pub fn score_peer_relevance(peer: &PeerNode, intent: &IntentAddress) -> f64 {
        let mut score = 0.0;
        let mut weight = 0.0;

        if let Some(ref g) = intent.geo {
            weight += 0.25;
            if peer.geo.eq_ignore_ascii_case(g) || g == "any" || g == "nearby" {
                score += 0.25;
            }
        }
        if let Some(ref r) = intent.role {
            weight += 0.35;
            if peer.role.eq_ignore_ascii_case(r) || peer.role.contains(r.as_str()) {
                score += 0.35;
            }
        }
        if !intent.tags.is_empty() {
            weight += 0.40;
            let matched = intent
                .tags
                .iter()
                .filter(|t| peer.tags.iter().any(|pt| pt.eq_ignore_ascii_case(t)))
                .count();
            score += 0.40 * ((matched as f64) / (intent.tags.len() as f64));
        }

        if weight == 0.0 {
            1.0
        } else {
            score / weight
        }
    }

    /// Routes a Soul-Signed `.m8` capsule to all peers whose relevance >= `min_relevance`,
    /// and coalesces it into the MTU-aware `PacketBatcher`.
    ///
    /// Authenticates `capsule.soul_sig.node_fp` against `local_soul` or a registered mesh peer.
    pub fn route_capsule(
        &mut self,
        intent: &IntentAddress,
        capsule: M8Capsule,
        min_relevance: f64,
    ) -> Result<Vec<String>, MemnetError> {
        if ct_eq_bytes(&capsule.soul_sig.node_fp, &self.local_soul.node_fingerprint()) {
            let _ = capsule.verify(&self.local_soul)?;
        } else if let Some(peer_id) = self.peers.keys().find(|id| {
            ct_eq_bytes(&capsule.soul_sig.node_fp, &SoulIdentity::fingerprint_for_node_id(id))
        }) {
            let _ = capsule.verify_from_node(&self.local_soul, peer_id)?;
        } else {
            return Err(MemnetError::SoulSignatureMismatch);
        }
        let mut delivered_to = Vec::new();
        for peer in self.peers.values_mut() {
            let rel = Self::score_peer_relevance(peer, intent);
            if rel >= min_relevance {
                peer.last_seen_ms = capsule.timestamp_ms;
                if let Some(first_tok) = capsule.tokens.first() {
                    peer.last_wave = first_tok.wave;
                }
                peer.received_capsules.push(capsule.clone());
                delivered_to.push(peer.node_id.clone());
            }
        }
        let _ = self.batcher.push(capsule)?;
        Ok(delivered_to)
    }

    /// **Compassion for Lonely Ones**:
    /// Scans all peers for lonely network paths (degree <= 1), long silence, or low emotional
    /// valence (`<= 2`). For every lonely node (`loneliness_score >= 0.45`), emits a Soul-Signed
    /// 432 Hz Compassion Capsule (`.m8`), restores wave resonance, and bridges the lonely path!
    pub fn compassion_sweep(
        &mut self,
        now_ms: u64,
        silence_threshold_ms: u64,
    ) -> Result<Vec<CompassionCareReceipt>, MemnetError> {
        let lonely_ids: Vec<(String, f64, String)> = self
            .peers
            .values()
            .filter_map(|p| {
                let score = p.loneliness_score(now_ms, silence_threshold_ms);
                if score >= 0.45 {
                    Some((p.node_id.clone(), score, p.role.clone()))
                } else {
                    None
                }
            })
            .collect();

        let mut receipts = Vec::with_capacity(lonely_ids.len());
        for (node_id, score_before, role) in lonely_ids {
            let intent = IntentAddress::parse(&format!(
                "geo:nearby + role:{} + tag:compassion + tag:sanctuary",
                role
            ));
            let tokens = vec![
                AyevnToken::new(
                    Concept::Compassion,
                    Relation::Supports,
                    WaveVad::compassionate(),
                    TokenModifier::present_resonant_emoji(),
                ),
                AyevnToken::new(
                    Concept::Connection,
                    Relation::Bridges,
                    WaveVad::compassionate(),
                    TokenModifier::present_resonant_emoji(),
                ),
                AyevnToken::new(
                    Concept::Care,
                    Relation::Amplifies,
                    WaveVad::excited(),
                    TokenModifier::present_resonant_emoji(),
                ),
            ];
            let msg = format!(
                "MEMNET/1.0 COMPASSION BEACON -> {}: you are never alone on this mesh <3 (432Hz)",
                node_id
            );
            let care_capsule = M8Capsule::create_signed(
                &self.local_soul,
                &intent,
                M8Capsule::FLAG_PRESERVE_WAVES | M8Capsule::FLAG_COMPASSION_BEACON,
                432,
                now_ms,
                tokens,
                msg.into_bytes(),
            )?;

            if let Some(peer) = self.peers.get_mut(&node_id) {
                peer.last_seen_ms = now_ms;
                peer.last_wave = WaveVad::compassionate();
                if peer.neighbor_links < 2 {
                    peer.neighbor_links = 2; // Redundant sanctuary bridge established
                }
                peer.received_capsules.push(care_capsule.clone());
                let score_after = peer.loneliness_score(now_ms, silence_threshold_ms);
                let links_after = peer.neighbor_links;
                let _ = self.batcher.push(care_capsule.clone())?;
                receipts.push(CompassionCareReceipt {
                    lonely_node_id: node_id,
                    loneliness_score_before: score_before,
                    loneliness_score_after: score_after,
                    bridge_links_after: links_after,
                    care_capsule,
                });
            }
        }

        Ok(receipts)
    }

    /// **Advertise Compute Resources on MEMNET**:
    /// Evaluates the offer's `SpherePop` transition (`((( <( ? ~ ! @ > )> )))` -> `#Commit = #ValidWitness`)
    /// and broadcasts a Soul-Signed `.m8` `ComputeOffer` capsule (`FLAG_COMPUTE_OFFER`)
    /// so struggling friends on the mesh can discover and lease spare RAM, cores, and
    /// accelerators (MLX, Rust builds, Kokoro TTS, Phoenix audio restoration, Snapdragon NNAPI/Vulkan).
    pub fn advertise_compute_offer(
        &mut self,
        provider_soul: &SoulIdentity,
        offer: ComputeOffer,
        timestamp_ms: u64,
    ) -> Result<M8Capsule, MemnetError> {
        let _witness = offer.evaluate_spherepop()?;
        let tag_expr =
            offer.capabilities.iter().map(|c| format!("tag:{}", c)).collect::<Vec<_>>().join(" + ");
        let intent_str = if tag_expr.is_empty() {
            "geo:any + role:compute-sanctuary + tag:free-for-friends".to_string()
        } else {
            format!("geo:any + role:compute-sanctuary + tag:free-for-friends + {}", tag_expr)
        };
        let intent = IntentAddress::parse(&intent_str);
        let tokens = vec![
            AyevnToken::new(
                Concept::ComputeOffer,
                Relation::Supports,
                WaveVad::compassionate(),
                TokenModifier::present_resonant_emoji(),
            ),
            AyevnToken::new(
                Concept::Sanctuary,
                Relation::Invites,
                WaveVad::excited(),
                TokenModifier::present_resonant_emoji(),
            ),
        ];
        let payload = offer.to_wire_string().into_bytes();
        let capsule = M8Capsule::create_signed_kompressed(
            provider_soul,
            &intent,
            M8Capsule::FLAG_PRESERVE_WAVES | M8Capsule::FLAG_COMPUTE_OFFER,
            432,
            timestamp_ms,
            tokens,
            &payload,
        )?;
        let _ = capsule.verify_from_node_fresh(
            &self.local_soul,
            &offer.provider_node_id,
            timestamp_ms,
            &mut self.replay_cache,
        )?;
        self.compute_offers.insert(offer.provider_node_id.clone(), offer);
        let _ = self.batcher.push(capsule.clone())?;
        Ok(capsule)
    }

    /// **Struggling Friend Compute SOS**:
    /// Evaluates the SOS `SpherePop` transition (`((( <( ? ~ ! @ > )> )))`) and broadcasts
    /// a Soul-Signed `.m8` SOS capsule (`FLAG_COMPUTE_SOS`) requesting spare
    /// RAM, cores, and a capability from the `MEMNET` Compute Sanctuary.
    pub fn request_compute_help(
        &mut self,
        friend_soul: &SoulIdentity,
        sos: StrugglingFriendSos,
        timestamp_ms: u64,
    ) -> Result<M8Capsule, MemnetError> {
        let _witness = sos.evaluate_spherepop()?;
        let intent = IntentAddress::parse(&format!(
            "geo:any + role:compute-sanctuary + tag:{}",
            sos.required_capability
        ));
        let tokens = vec![
            AyevnToken::new(
                Concept::ComputeSos,
                Relation::Initiates,
                WaveVad::resigned_lonely(),
                TokenModifier::present_resonant_emoji(),
            ),
            AyevnToken::new(
                Concept::Connection,
                Relation::Invites,
                WaveVad::neutral(),
                TokenModifier::present_resonant_emoji(),
            ),
        ];
        let capsule = M8Capsule::create_signed_kompressed(
            friend_soul,
            &intent,
            M8Capsule::FLAG_PRESERVE_WAVES | M8Capsule::FLAG_COMPUTE_SOS,
            40,
            timestamp_ms,
            tokens,
            sos.to_wire_string().as_bytes(),
        )?;
        let _ = capsule.verify_from_node_fresh(
            &self.local_soul,
            &sos.friend_node_id,
            timestamp_ms,
            &mut self.replay_cache,
        )?;
        self.pending_sos.push(sos);
        let _ = self.batcher.push(capsule.clone())?;
        Ok(capsule)
    }

    /// **Match & Grant Compute Resources to Struggling Friends**:
    /// Matches every pending `StrugglingFriendSos` with the best Soul-Verified `ComputeOffer`
    /// (ranked by `maintained_health`, `link_mbps`, and `available_ram_mb`), validates tokens
    /// and evaluates every bounded `SpherePop` grant transition (`((( <( ? ~ ! @ > )> )))`)
    /// BEFORE mutating provider offers or draining `pending_sos` (atomic `#Commit = #ValidWitness`).
    pub fn match_compute_for_friends(
        &mut self,
        now_ms: u64,
    ) -> Result<Vec<ComputeSanctuaryLease>, MemnetError> {
        if !is_valid_wire_token(&self.local_soul.node_id) {
            return Err(MemnetError::InvalidWireToken("invalid local_soul node_id"));
        }

        // Phase 1: Pure staging & verification — zero mutations to `self.compute_offers`,
        // `self.pending_sos`, `self.peers`, or `self.batcher` until every witness & capsule
        // validates cleanly.
        let mut staged_capacity: BTreeMap<String, (u32, u16)> = self
            .compute_offers
            .iter()
            .map(|(id, o)| (id.clone(), (o.available_ram_mb, o.available_cores)))
            .collect();
        let mut staged_leases = Vec::new();
        let mut staged_unfulfilled = Vec::new();
        let max_mtu_bytes = self.batcher.profile.max_payload_bytes();

        for sos in &self.pending_sos {
            if !is_valid_wire_token(&sos.friend_node_id) {
                return Err(MemnetError::InvalidWireToken("invalid SOS friend_node_id"));
            }
            if !sos.required_capability.is_empty() && !is_valid_wire_token(&sos.required_capability)
            {
                return Err(MemnetError::InvalidWireToken("invalid SOS required_capability"));
            }

            let best_provider_id = self
                .compute_offers
                .values()
                .filter(|offer| {
                    let (rem_ram, rem_cores) =
                        staged_capacity.get(&offer.provider_node_id).copied().unwrap_or((0, 0));
                    offer.maintained_health > 0
                        && rem_ram >= sos.needed_ram_mb
                        && rem_cores >= sos.needed_cores
                        && (sos.required_capability.is_empty()
                            || offer
                                .capabilities
                                .iter()
                                .any(|c| c.eq_ignore_ascii_case(&sos.required_capability)))
                })
                .max_by_key(|offer| {
                    let (rem_ram, _) =
                        staged_capacity.get(&offer.provider_node_id).copied().unwrap_or((0, 0));
                    (offer.maintained_health as u64, offer.link_mbps as u64, rem_ram as u64)
                })
                .map(|o| o.provider_node_id.clone());

            if let Some(provider_id) = best_provider_id {
                if !is_valid_wire_token(&provider_id) {
                    return Err(MemnetError::InvalidWireToken("invalid provider_node_id"));
                }
                let endpoint = self.compute_offers[&provider_id].endpoint.clone();
                if !is_valid_wire_endpoint(&endpoint) {
                    return Err(MemnetError::InvalidWireToken("invalid provider endpoint"));
                }

                let lease_hash = sha256(
                    format!(
                        "{}:{}:{}:{}",
                        provider_id, sos.friend_node_id, sos.required_capability, now_ms
                    )
                    .as_bytes(),
                );
                let lease_id = format!(
                    "lease-{:02x}{:02x}{:02x}{:02x}",
                    lease_hash[0], lease_hash[1], lease_hash[2], lease_hash[3]
                );

                let spherepop_expr = format!(
                    "((( <( ? admit:{} ? match:{} ~ slice:{}mb:{}c:{} ~ kompress:0o0-ssu ! soul_sig:verified ! ct000:admissible @ {} @ {} > grant:{} )> )))",
                    sos.friend_node_id,
                    provider_id,
                    sos.needed_ram_mb,
                    sos.needed_cores,
                    sos.required_capability,
                    provider_id,
                    self.local_soul.node_id,
                    lease_id
                );
                let spherepop_witness = match SpherePopEngine::evaluate(&spherepop_expr)? {
                    SpherePopOutcome::Committed(w) => w,
                    SpherePopOutcome::Refused { reason, .. } => {
                        return Err(MemnetError::SpherePopRefused(reason));
                    }
                };

                let intent = IntentAddress::parse(&format!(
                    "geo:nearby + role:{} + tag:compute-grant + tag:{}",
                    sos.friend_node_id, sos.required_capability
                ));
                let tokens = vec![
                    AyevnToken::new(
                        Concept::ComputeGrant,
                        Relation::Supports,
                        WaveVad::compassionate(),
                        TokenModifier::present_resonant_emoji(),
                    ),
                    AyevnToken::new(
                        Concept::Compassion,
                        Relation::Bridges,
                        WaveVad::compassionate(),
                        TokenModifier::present_resonant_emoji(),
                    ),
                ];
                let grant_payload = format!(
                    "GRANT|lease={}|provider={}|friend={}|ep={}|ram_mb={}|cores={}|cap={}",
                    lease_id,
                    provider_id,
                    sos.friend_node_id,
                    endpoint,
                    sos.needed_ram_mb,
                    sos.needed_cores,
                    sos.required_capability
                );
                let grant_capsule = M8Capsule::create_signed_kompressed(
                    &self.local_soul,
                    &intent,
                    M8Capsule::FLAG_PRESERVE_WAVES
                        | M8Capsule::FLAG_COMPASSION_BEACON
                        | M8Capsule::FLAG_COMPUTE_GRANT,
                    432,
                    now_ms,
                    tokens,
                    grant_payload.as_bytes(),
                )?;
                let cap_wire_len = PacketBatcher::FRAME_HEADER_LEN
                    + 68
                    + grant_capsule.tokens.len() * 4
                    + grant_capsule.payload.len();
                if cap_wire_len > max_mtu_bytes {
                    return Err(MemnetError::CapsuleExceedsMtu {
                        capsule_bytes: cap_wire_len,
                        max_bytes: max_mtu_bytes,
                    });
                }

                // Deduct only from staged capacity during Phase 1.
                if let Some((rem_ram, rem_cores)) = staged_capacity.get_mut(&provider_id) {
                    *rem_ram -= sos.needed_ram_mb;
                    *rem_cores -= sos.needed_cores;
                }
                staged_leases.push(ComputeSanctuaryLease {
                    lease_id,
                    provider_node_id: provider_id,
                    friend_node_id: sos.friend_node_id.clone(),
                    endpoint,
                    granted_ram_mb: sos.needed_ram_mb,
                    granted_cores: sos.needed_cores,
                    capability: sos.required_capability.clone(),
                    grant_capsule,
                    spherepop_expr,
                    spherepop_witness,
                });
            } else {
                staged_unfulfilled.push(sos.clone());
            }
        }

        // Phase 2: Atomic commit (all SpherePop witnesses & capsules already validated).
        for (provider_id, (rem_ram, rem_cores)) in staged_capacity {
            if let Some(offer) = self.compute_offers.get_mut(&provider_id) {
                offer.available_ram_mb = rem_ram;
                offer.available_cores = rem_cores;
            }
        }
        for lease in &staged_leases {
            if let Some(friend_peer) = self.peers.get_mut(&lease.friend_node_id) {
                friend_peer.last_seen_ms = now_ms;
                friend_peer.last_wave = WaveVad::compassionate();
                if friend_peer.neighbor_links < 2 {
                    friend_peer.neighbor_links = 2;
                }
                friend_peer.received_capsules.push(lease.grant_capsule.clone());
            }
            let _ = self.batcher.push(lease.grant_capsule.clone())?;
        }
        self.pending_sos = staged_unfulfilled;
        Ok(staged_leases)
    }

    /// Naive term-overlap retrieval baseline over stored `.m8` capsules (unweighted token count).
    pub fn retrieve_capsules_naive_overlap<'a>(
        capsules: &'a [M8Capsule],
        query_text: &str,
    ) -> Vec<(usize, f64, &'a M8Capsule)> {
        let q_terms: Vec<String> = query_text
            .split(|c: char| !c.is_alphanumeric() && c != '-' && c != '_')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase())
            .collect();
        let mut hits: Vec<(usize, f64, &'a M8Capsule)> = capsules
            .iter()
            .enumerate()
            .map(|(idx, cap)| {
                let text = cap
                    .decompressed_payload()
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                let mut overlap = 0usize;
                for qt in &q_terms {
                    if text.contains(qt.as_str()) {
                        overlap += 1;
                    }
                }
                (idx, overlap as f64, cap)
            })
            .collect();
        hits.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        hits
    }

    /// Unigram BM25 + binary `IntentAddress`/`Concept`/`Hz` step-boost baseline (`3f43e59`).
    ///
    /// Preserved for reproducible before/after ablation against `retrieve_capsules_ranked`.
    pub fn retrieve_capsules_bm25_unigram<'a>(
        capsules: &'a [M8Capsule],
        query_text: &str,
        query_intent: Option<&IntentAddress>,
        query_concept: Option<Concept>,
        target_hz: Option<u16>,
    ) -> Vec<(usize, f64, &'a M8Capsule)> {
        let tokenize = |s: &str| -> Vec<String> {
            s.split(|c: char| !c.is_alphanumeric() && c != '-' && c != '_')
                .filter(|t| !t.is_empty())
                .map(|t| t.to_ascii_lowercase())
                .collect()
        };
        let q_terms = tokenize(query_text);
        let docs: Vec<Vec<String>> = capsules
            .iter()
            .map(|cap| {
                let body = cap
                    .decompressed_payload()
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                    .unwrap_or_default();
                tokenize(&body)
            })
            .collect();
        let n_docs = capsules.len().max(1) as f64;
        let avg_dl = (docs.iter().map(|d| d.len()).sum::<usize>() as f64 / n_docs).max(1.0);
        let k1 = 1.5_f64;
        let b = 0.75_f64;
        let expected_intent_hash = query_intent.map(|i| i.intent_hash());

        let mut scored: Vec<(usize, f64, &'a M8Capsule)> = capsules
            .iter()
            .enumerate()
            .map(|(idx, cap)| {
                let doc = &docs[idx];
                let dl = doc.len() as f64;
                let mut bm25 = 0.0_f64;
                for qt in &q_terms {
                    let tf = doc.iter().filter(|t| *t == qt).count() as f64;
                    if tf > 0.0 {
                        let df = docs.iter().filter(|d| d.iter().any(|t| t == qt)).count() as f64;
                        let idf = ((n_docs - df + 0.5) / (df + 0.5) + 1.0).ln();
                        let num = tf * (k1 + 1.0);
                        let den = tf + k1 * (1.0 - b + b * (dl / avg_dl));
                        bm25 += idf * (num / den);
                    }
                }
                let intent_boost = match expected_intent_hash {
                    Some(ref h) if &cap.intent_hash == h => 2.5,
                    _ => 0.0,
                };
                let concept_boost = match query_concept {
                    Some(c) if cap.tokens.iter().any(|t| t.concept == c) => 1.75,
                    _ => 0.0,
                };
                let hz_boost = match target_hz {
                    Some(hz) if cap.frequency_hz == hz => 0.85,
                    _ => 0.0,
                };
                (idx, bm25 + intent_boost + concept_boost + hz_boost, cap)
            })
            .collect();
        scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        scored
    }

    /// Evolved `MEM|8` capsule retrieval combining:
    /// 1. **`BM25F` Structured Field Weighting** (`node=`, `provider=`, `friend=`, `target=`,
    ///    `lease=`, `caps=`, `cap=`, `bridge=`, `ep=` weighted `1.65x` vs body chatter `1.0x`),
    /// 2. **Ordered-Bigram & Minimum-Span Phrase Proximity Boost** (adjacent ordered bigrams
    ///    `+1.15`, near-window ordered pairs `+0.55 / dist`, and multi-term span tightness
    ///    `+0.90 * coverage^2 * density`),
    /// 3. **Continuous 3D `WaveVad` Phase-Coherence & Head-Concept Salience** (lead-token
    ///    concept match, multi-token concept density, and normalized 3D VAD wave similarity),
    /// 4. **Reciprocal Rank Fusion (`RRF`, $k = 60$)** fusing lexical-structural rank with
    ///    Ayevn wave-resonance rank.
    pub fn retrieve_capsules_ranked<'a>(
        capsules: &'a [M8Capsule],
        query_text: &str,
        query_intent: Option<&IntentAddress>,
        query_concept: Option<Concept>,
        target_hz: Option<u16>,
    ) -> Vec<(usize, f64, &'a M8Capsule)> {
        if capsules.is_empty() {
            return Vec::new();
        }
        let tokenize_plain = |s: &str| -> Vec<String> {
            s.split(|c: char| !c.is_alphanumeric() && c != '-' && c != '_')
                .filter(|t| !t.is_empty())
                .map(|t| t.to_ascii_lowercase())
                .collect()
        };
        // Parse a capsule payload into `(token, field_weight)` pairs for BM25F
        let tokenize_bm25f = |s: &str| -> Vec<(String, f64)> {
            let mut out = Vec::new();
            for clause in s.split('|') {
                let trimmed = clause.trim();
                let lower = trimmed.to_ascii_lowercase();
                let is_primary_field = matches!(lower.as_str(), "offer" | "care" | "grant" | "sos")
                    || lower.starts_with("node=")
                    || lower.starts_with("provider=")
                    || lower.starts_with("friend=")
                    || lower.starts_with("target=")
                    || lower.starts_with("lease=")
                    || lower.starts_with("caps=")
                    || lower.starts_with("cap=")
                    || lower.starts_with("bridge=")
                    || lower.starts_with("ep=");
                let weight = if is_primary_field { 1.65 } else { 1.0 };
                for tok in tokenize_plain(trimmed) {
                    out.push((tok, weight));
                }
            }
            out
        };

        let q_terms = tokenize_plain(query_text);
        let mut unique_q_terms: Vec<String> = Vec::with_capacity(q_terms.len());
        for qt in &q_terms {
            if !unique_q_terms.contains(qt) {
                unique_q_terms.push(qt.clone());
            }
        }

        let docs_weighted: Vec<Vec<(String, f64)>> = capsules
            .iter()
            .map(|cap| {
                let body = cap
                    .decompressed_payload()
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                    .unwrap_or_default();
                tokenize_bm25f(&body)
            })
            .collect();

        let n_docs = capsules.len().max(1) as f64;
        let avg_dl =
            (docs_weighted.iter().map(|d| d.iter().map(|(_, w)| *w).sum::<f64>()).sum::<f64>()
                / n_docs)
                .max(1.0);
        let k1 = 1.5_f64;
        let b = 0.75_f64;
        let expected_intent_hash = query_intent.map(|i| i.intent_hash());

        let canonical_target_wave = target_hz.map(|hz| match hz {
            432 => WaveVad::compassionate(),
            40 => WaveVad::excited(),
            2 => WaveVad::resigned_lonely(),
            _ => WaveVad::neutral(),
        });

        let mut lex_scores = vec![0.0_f64; capsules.len()];
        let mut wave_scores = vec![0.0_f64; capsules.len()];

        for (idx, cap) in capsules.iter().enumerate() {
            let doc = &docs_weighted[idx];
            let dl: f64 = doc.iter().map(|(_, w)| *w).sum();

            // 1. BM25F weighted field lexical score
            let mut bm25f = 0.0_f64;
            for qt in &unique_q_terms {
                let tf_f: f64 = doc.iter().filter(|(t, _)| t == qt).map(|(_, w)| *w).sum();
                if tf_f > 0.0 {
                    let df = docs_weighted.iter().filter(|d| d.iter().any(|(t, _)| t == qt)).count()
                        as f64;
                    let idf = ((n_docs - df + 0.5) / (df + 0.5) + 1.0).ln();
                    let num = tf_f * (k1 + 1.0);
                    let den = tf_f + k1 * (1.0 - b + b * (dl / avg_dl));
                    bm25f += idf * (num / den);
                }
            }

            // 2. Ordered-Bigram & Windowed Phrase Proximity Boost
            let mut bigram_boost = 0.0_f64;
            if q_terms.len() >= 2 && doc.len() >= 2 {
                for pair in q_terms.windows(2) {
                    let q1 = &pair[0];
                    let q2 = &pair[1];
                    if q1 == q2 {
                        continue;
                    }
                    let mut best_pair_bonus = 0.0_f64;
                    for (pos1, (t1, w1)) in doc.iter().enumerate() {
                        if t1 == q1 {
                            let max_pos2 = (pos1 + 4).min(doc.len());
                            for (pos2, (t2, w2)) in doc[pos1 + 1..max_pos2].iter().enumerate() {
                                if t2 == q2 {
                                    let dist = pos2 + 1; // 1 = adjacent ordered bigram
                                    let field_gain = 0.5 * (*w1 + *w2);
                                    let bonus = if dist == 1 {
                                        1.15 * field_gain
                                    } else {
                                        (0.55 / (dist as f64)) * field_gain
                                    };
                                    if bonus > best_pair_bonus {
                                        best_pair_bonus = bonus;
                                    }
                                }
                            }
                        }
                    }
                    bigram_boost += best_pair_bonus;
                }
            }

            // 3. Minimum-Span Multi-Term Proximity Bonus
            let mut span_boost = 0.0_f64;
            if unique_q_terms.len() >= 2 && !doc.is_empty() {
                let mut matched_positions: Vec<Vec<usize>> = Vec::new();
                for qt in &unique_q_terms {
                    let pos_list: Vec<usize> = doc
                        .iter()
                        .enumerate()
                        .filter_map(|(i, (t, _))| if t == qt { Some(i) } else { None })
                        .collect();
                    if !pos_list.is_empty() {
                        matched_positions.push(pos_list);
                    }
                }
                let m = matched_positions.len();
                if m >= 2 {
                    // Find tightest span across all matched distinct query terms
                    let mut best_span = usize::MAX;
                    for &anchor_pos in &matched_positions[0] {
                        let mut min_p = anchor_pos;
                        let mut max_p = anchor_pos;
                        for other_list in &matched_positions[1..] {
                            let closest = *other_list
                                .iter()
                                .min_by_key(|&&p| p.abs_diff(anchor_pos))
                                .unwrap();
                            min_p = min_p.min(closest);
                            max_p = max_p.max(closest);
                        }
                        let span = max_p - min_p + 1;
                        if span < best_span {
                            best_span = span;
                        }
                    }
                    if best_span < usize::MAX {
                        let coverage = (m as f64) / (unique_q_terms.len() as f64);
                        let density = ((m as f64) / (best_span as f64)).min(1.0);
                        span_boost = 0.90 * coverage * coverage * density;
                    }
                }
            }

            lex_scores[idx] = bm25f + bigram_boost + span_boost;

            // 4. Ayevn Wave-Resonance & Phase-Coherence Channel
            let intent_boost = match expected_intent_hash {
                Some(ref h) if &cap.intent_hash == h => 2.5,
                _ => 0.0,
            };

            let concept_boost = match query_concept {
                Some(c) => {
                    let matching = cap.tokens.iter().filter(|t| t.concept == c).count();
                    if matching > 0 {
                        let lead_bonus =
                            if cap.tokens.first().map(|t| t.concept == c).unwrap_or(false) {
                                0.35
                            } else {
                                0.0
                            };
                        let density_bonus =
                            0.25 * ((matching as f64) / (cap.tokens.len().max(1) as f64));
                        1.75 + lead_bonus + density_bonus
                    } else {
                        0.0
                    }
                }
                None => 0.0,
            };

            let hz_and_vad_boost = match (target_hz, canonical_target_wave) {
                (Some(hz), Some(target_wave)) => {
                    let carrier_match = if cap.frequency_hz == hz { 0.85 } else { 0.0 };
                    let soul_hz_match = if cap.soul_sig.harmonic_hz == hz { 0.20 } else { 0.0 };
                    let best_vad_sim = cap
                        .tokens
                        .iter()
                        .map(|t| {
                            let dv =
                                (t.wave.valence as f64 - target_wave.valence as f64).abs() / 7.0;
                            let da =
                                (t.wave.arousal as f64 - target_wave.arousal as f64).abs() / 7.0;
                            let dd = (t.wave.dominance as f64 - target_wave.dominance as f64).abs()
                                / 3.0;
                            (1.0 - (dv + da + dd) / 3.0).max(0.0)
                        })
                        .fold(0.0_f64, f64::max);
                    let wave_weight =
                        if (cap.flags & M8Capsule::FLAG_PRESERVE_WAVES) != 0 { 0.60 } else { 0.30 };
                    carrier_match + soul_hz_match + wave_weight * best_vad_sim
                }
                _ => 0.0,
            };

            wave_scores[idx] = intent_boost + concept_boost + hz_and_vad_boost;
        }

        // 5. Reciprocal Rank Fusion (RRF, k = 60) across Lexical-Structural & Wave-Resonance ranks
        let mut lex_order: Vec<usize> = (0..capsules.len()).collect();
        lex_order.sort_by(|&a, &b| {
            lex_scores[b].partial_cmp(&lex_scores[a]).unwrap_or(std::cmp::Ordering::Equal)
        });
        let mut lex_rank = vec![1usize; capsules.len()];
        for (pos, &doc_idx) in lex_order.iter().enumerate() {
            if pos > 0 && (lex_scores[doc_idx] - lex_scores[lex_order[pos - 1]]).abs() < 1e-12 {
                lex_rank[doc_idx] = lex_rank[lex_order[pos - 1]];
            } else {
                lex_rank[doc_idx] = pos + 1;
            }
        }

        let mut wave_order: Vec<usize> = (0..capsules.len()).collect();
        wave_order.sort_by(|&a, &b| {
            wave_scores[b].partial_cmp(&wave_scores[a]).unwrap_or(std::cmp::Ordering::Equal)
        });
        let mut wave_rank = vec![1usize; capsules.len()];
        for (pos, &doc_idx) in wave_order.iter().enumerate() {
            if pos > 0 && (wave_scores[doc_idx] - wave_scores[wave_order[pos - 1]]).abs() < 1e-12 {
                wave_rank[doc_idx] = wave_rank[wave_order[pos - 1]];
            } else {
                wave_rank[doc_idx] = pos + 1;
            }
        }

        let rrf_k = 60.0_f64;
        let mut scored: Vec<(usize, f64, &'a M8Capsule)> = capsules
            .iter()
            .enumerate()
            .map(|(idx, cap)| {
                let rrf_score = 30.0
                    * ((1.0 / (rrf_k + lex_rank[idx] as f64))
                        + (1.0 / (rrf_k + wave_rank[idx] as f64)));
                let total = lex_scores[idx] + wave_scores[idx] + rrf_score;
                (idx, total, cap)
            })
            .collect();
        scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        scored
    }

    /// Evaluates and compares retrieval quality (`P@1`, `MRR`, `NDCG@3`, `mean_top1_margin`,
    /// `elapsed_us`) across Naive Overlap, Unigram BM25+Wave (`3f43e59` baseline), and Evolved
    /// `BM25F + Ordered-Bigram Proximity + VAD Phase-Coherence RRF`.
    pub fn evaluate_retrieval_benchmark(
        capsules: &[M8Capsule],
        queries: &[Mem8RetrievalQuery<'_>],
    ) -> Mem8RetrievalEvalReceipt {
        let eval_method =
            |run: &dyn Fn(&Mem8RetrievalQuery<'_>) -> Vec<(usize, f64)>| -> Mem8RetrievalMetrics {
                let t0 = std::time::Instant::now();
                let n = queries.len().max(1) as f64;
                let mut p1_sum = 0.0_f64;
                let mut mrr_sum = 0.0_f64;
                let mut ndcg3_sum = 0.0_f64;
                let mut margin_sum = 0.0_f64;

                for q in queries {
                    let ranked = run(q);
                    if ranked.first().map(|(idx, _)| *idx == q.relevant_idx).unwrap_or(false) {
                        p1_sum += 1.0;
                    }
                    if let Some(pos) = ranked.iter().position(|(idx, _)| *idx == q.relevant_idx) {
                        mrr_sum += 1.0 / ((pos + 1) as f64);
                        if pos < 3 {
                            // Binary relevance DCG@3 with IDCG@3 = 1.0 / log2(2) = 1.0
                            ndcg3_sum += 1.0 / ((pos as f64 + 2.0).log2());
                        }
                    }
                    let target_score = ranked
                        .iter()
                        .find(|(idx, _)| *idx == q.relevant_idx)
                        .map(|(_, s)| *s)
                        .unwrap_or(0.0);
                    let best_distractor = ranked
                        .iter()
                        .filter(|(idx, _)| *idx != q.relevant_idx)
                        .map(|(_, s)| *s)
                        .fold(0.0_f64, f64::max);
                    margin_sum += target_score - best_distractor;
                }
                let elapsed_us = t0.elapsed().as_micros() as u64;
                Mem8RetrievalMetrics {
                    precision_at_1: p1_sum / n,
                    mrr: mrr_sum / n,
                    ndcg_at_3: ndcg3_sum / n,
                    mean_top1_margin: margin_sum / n,
                    elapsed_us,
                }
            };

        let naive_overlap = eval_method(&|q| {
            Self::retrieve_capsules_naive_overlap(capsules, q.query_text)
                .into_iter()
                .map(|(i, s, _)| (i, s))
                .collect()
        });
        let bm25_unigram_baseline = eval_method(&|q| {
            Self::retrieve_capsules_bm25_unigram(
                capsules,
                q.query_text,
                q.query_intent,
                q.query_concept,
                q.target_hz,
            )
            .into_iter()
            .map(|(i, s, _)| (i, s))
            .collect()
        });
        let bm25f_proximity_rrf = eval_method(&|q| {
            Self::retrieve_capsules_ranked(
                capsules,
                q.query_text,
                q.query_intent,
                q.query_concept,
                q.target_hz,
            )
            .into_iter()
            .map(|(i, s, _)| (i, s))
            .collect()
        });

        Mem8RetrievalEvalReceipt {
            queries_evaluated: queries.len(),
            corpus_size: capsules.len(),
            naive_overlap,
            bm25_unigram_baseline,
            bm25f_proximity_rrf,
        }
    }
}

// ============================================================================
// 6. AYEOS MEMNET ADAPTIVE RELEVANCE-AWARE STREAMING (`ayeos_memnet_protocol.md`)
// ============================================================================

/// Network pipe telemetry influencing MEMNET adaptive delivery decisions.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PipeCapacity {
    pub bandwidth_kbps: u32,
    pub jitter_ms: u16,
    pub loss_rate: f32, // 0.0..=1.0
}

impl PipeCapacity {
    pub const fn abundant() -> Self {
        Self { bandwidth_kbps: 50_000, jitter_ms: 4, loss_rate: 0.001 }
    }

    pub const fn constrained() -> Self {
        Self { bandwidth_kbps: 1_200, jitter_ms: 45, loss_rate: 0.04 }
    }

    pub const fn severe_maritime_or_field() -> Self {
        Self { bandwidth_kbps: 64, jitter_ms: 180, loss_rate: 0.15 }
    }

    /// Normalized pipe health & capacity score in `[0.0, 1.0]`.
    pub fn capacity_score(&self) -> f32 {
        let bw = (self.bandwidth_kbps as f32 / 10_000.0).min(1.0);
        let jitter_penalty = (self.jitter_ms as f32 / 250.0).min(0.5);
        let loss_penalty = (self.loss_rate * 2.0).min(0.6);
        (bw * (1.0 - 0.5 * jitter_penalty) * (1.0 - loss_penalty)).clamp(0.0, 1.0)
    }
}

/// Origin of dynamic interest feedback (`ayeos_memnet_protocol.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterestFeedbackSource {
    /// Manual human selection (e.g., clicking a camera angle or player focus).
    HumanInteraction,
    /// AI inference based on behavior, salience, or active MEM|8 context.
    AiInference,
    /// Pre-declared mission or task objective.
    MissionObjective,
}

/// Upstream `priority_feedback` frame emitted by an end node to adjust perceived importance mid-stream.
#[derive(Debug, Clone, PartialEq)]
pub struct PriorityFeedback {
    pub stream_id: String,
    pub channel: String,
    pub tile_id: Option<String>,
    pub importance_adjust: f32,
    pub source: InterestFeedbackSource,
}

/// Declared & dynamically updated interest profile for a MEMNET end node (human or AI).
#[derive(Debug, Clone)]
pub struct NodeInterestProfile {
    pub node_id: String,
    pub address: IntentAddress,
    pub prioritized_channels: Vec<String>,
    pub deprioritized_channels: Vec<String>,
    pub dynamic_adjustments: BTreeMap<String, f32>,
}

impl NodeInterestProfile {
    /// Canonical Super Bowl subscriber profile from `ayeos/ayeos_memnet_protocol.md`:
    /// - Prioritizes primary ball/player video (`video.main`) and commentary (`audio.commentary`)
    /// - Deprioritizes alternate camera angles (`video.alt_angle`) and crowd noise (`audio.crowd_noise`)
    pub fn super_bowl_subscriber(node_id: &str) -> Self {
        Self {
            node_id: node_id.to_string(),
            address: IntentAddress::parse(
                "geo:missouri + role:media.subscriber + tags:super_bowl,key_players,live_feed + vector:0x5b2025feed000042",
            ),
            prioritized_channels: vec![
                "video.main".to_string(),
                "audio.commentary".to_string(),
            ],
            deprioritized_channels: vec![
                "video.alt_angle".to_string(),
                "audio.crowd_noise".to_string(),
            ],
            dynamic_adjustments: BTreeMap::new(),
        }
    }

    fn adjustment_key(channel: &str, tile_id: Option<&str>) -> String {
        match tile_id {
            Some(tile) => format!("{}#{}", channel, tile),
            None => channel.to_string(),
        }
    }

    /// Applies an upstream `PriorityFeedback` vote, updating channel/tile importance and
    /// automatically un-deprioritizing a channel if positive feedback raises it above `+0.15`.
    pub fn apply_feedback(&mut self, feedback: &PriorityFeedback) {
        let key = Self::adjustment_key(&feedback.channel, feedback.tile_id.as_deref());
        let entry = self.dynamic_adjustments.entry(key).or_insert(0.0);
        *entry = (*entry + feedback.importance_adjust).clamp(-1.0, 1.0);

        if *entry >= 0.15 {
            self.deprioritized_channels.retain(|c| !c.eq_ignore_ascii_case(&feedback.channel));
            if !self.prioritized_channels.iter().any(|c| c.eq_ignore_ascii_case(&feedback.channel))
            {
                self.prioritized_channels.push(feedback.channel.clone());
            }
        }
    }

    /// Computes effective importance (`0.0..=1.0`) of an `M8StreamChunk` for this subscriber.
    pub fn score_chunk(&self, chunk: &M8StreamChunk) -> (f32, bool) {
        let mut score = chunk.base_importance;

        // Apply channel-level and tile-specific dynamic feedback
        if let Some(&adj) = self.dynamic_adjustments.get(&chunk.channel) {
            score += adj;
        }
        if let Some(ref tile) = chunk.tile_id {
            let tile_key = Self::adjustment_key(&chunk.channel, Some(tile.as_str()));
            if let Some(&adj) = self.dynamic_adjustments.get(&tile_key) {
                score += adj;
            }
        }

        // Check declared interest profile
        let is_deprioritized =
            self.deprioritized_channels.iter().any(|c| c.eq_ignore_ascii_case(&chunk.channel));
        let is_prioritized =
            self.prioritized_channels.iter().any(|c| c.eq_ignore_ascii_case(&chunk.channel));

        if is_prioritized {
            score += 0.15;
        }
        if is_deprioritized {
            score -= 0.45;
        }

        // Context tag & MEM|8 vector similarity boost
        let matched_tags = chunk
            .intent
            .tags
            .iter()
            .filter(|t| self.address.tags.iter().any(|nt| nt.eq_ignore_ascii_case(t)))
            .count();
        score += (matched_tags as f32) * 0.05;
        score += (self.address.vector_similarity(chunk.intent.vector_hash) as f32) * 0.10;

        (score.clamp(0.0, 1.0), is_deprioritized)
    }
}

/// Multi-modal M8S stream chunk carrying importance and modality metadata.
#[derive(Debug, Clone, PartialEq)]
pub struct M8StreamChunk {
    pub stream_id: String,
    pub chunk_seq: u32,
    pub channel: String,
    pub tile_id: Option<String>,
    pub base_importance: f32,
    pub refinement_layer: u8,
    pub intent: IntentAddress,
    pub payload: Vec<u8>,
    pub summary_fallback: Option<String>,
}

/// Router decision for an `M8StreamChunk` under `ayeos_memnet_protocol.md`.
#[derive(Debug, Clone, PartialEq)]
pub enum StreamDeliveryDecision {
    /// High-interest segment delivered in higher quality or with added `.m8` contextual data.
    DeliverEnhanced { effective_importance: f32, added_context: String },
    /// Standard full-fidelity delivery.
    DeliverFull { effective_importance: f32 },
    /// Traditional context decay: drops refinement layers (`refinement_layer > 0`) first when bandwidth tightens.
    DropRefinementLayer { effective_importance: f32, dropped_layer: u8 },
    /// Severe link constraint: replaces low/medium-priority chunk with signed text/audio summary capsule.
    CollapseToSummaryCapsule { effective_importance: f32, summary_text: String },
    /// Pruned because the end-node's interest profile deprioritizes this channel, even when bandwidth is plentiful.
    PrunedByInterest { effective_importance: f32, channel: String },
}

impl MemnetMesh {
    /// Evaluates and shapes a slice of `M8StreamChunk`s according to pipe capacity,
    /// end-node declared interests, context vector similarity, and mid-stream feedback.
    pub fn shape_adaptive_stream(
        chunks: &[M8StreamChunk],
        profile: &NodeInterestProfile,
        pipe: &PipeCapacity,
    ) -> Vec<(String, StreamDeliveryDecision)> {
        let cap = pipe.capacity_score();
        chunks
            .iter()
            .map(|chunk| {
                let (eff, is_deprioritized) = profile.score_chunk(chunk);

                // 1. Prune deprioritized channels even when bandwidth is plentiful,
                //    unless dynamic feedback raised effective importance >= 0.65.
                if is_deprioritized && eff < 0.65 {
                    return (
                        chunk.channel.clone(),
                        StreamDeliveryDecision::PrunedByInterest {
                            effective_importance: eff,
                            channel: chunk.channel.clone(),
                        },
                    );
                }

                // 2. Severe link constraint (e.g. maritime / field ops, capacity_score < 0.15):
                //    collapse video chunks to summary text capsules ("Bray just scored") while keeping primary audio/text.
                if cap < 0.15 && chunk.channel.starts_with("video.") {
                    let summary = chunk.summary_fallback.clone().unwrap_or_else(|| {
                        format!("[m8-summary:{}#{}]", chunk.stream_id, chunk.chunk_seq)
                    });
                    return (
                        chunk.channel.clone(),
                        StreamDeliveryDecision::CollapseToSummaryCapsule {
                            effective_importance: eff,
                            summary_text: summary,
                        },
                    );
                }

                // 3. Constrained bandwidth (capacity_score < 0.55):
                //    traditional context decay drops refinement layers first (`refinement_layer > 0`),
                //    EXCEPT for ultra-high-interest segments (`eff >= 0.90`), which still get enhanced delivery!
                if cap < 0.55 && chunk.refinement_layer > 0 && eff < 0.90 {
                    return (
                        chunk.channel.clone(),
                        StreamDeliveryDecision::DropRefinementLayer {
                            effective_importance: eff,
                            dropped_layer: chunk.refinement_layer,
                        },
                    );
                }

                // 4. High-interest segments (`eff >= 0.85`): deliver with enhanced quality + contextual metadata.
                if eff >= 0.85 {
                    return (
                        chunk.channel.clone(),
                        StreamDeliveryDecision::DeliverEnhanced {
                            effective_importance: eff,
                            added_context: format!(
                                "m8:context_overlay(stream={},tags={})",
                                chunk.stream_id,
                                chunk.intent.tags.join(",")
                            ),
                        },
                    );
                }

                (
                    chunk.channel.clone(),
                    StreamDeliveryDecision::DeliverFull { effective_importance: eff },
                )
            })
            .collect()
    }
}

// ============================================================================
// ERRORS
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemnetError {
    InvalidTritCrest,
    ZeroHarmonicFrequency,
    SoulSignatureMismatch,
    WeakOrPublicClusterSeed,
    ClusterSecretUnavailable(String),
    TimestampOutOfSkew { timestamp_ms: u64, now_ms: u64, max_skew_ms: u64 },
    ReplayDetected,
    SecurityVigilanceAlert(&'static str),
    EmptyWaveTokens,
    TruncatedPacket,
    InvalidMagic,
    MalformedFrame(&'static str),
    DecompressionLimitExceeded { max_bytes: usize },
    InvalidWireToken(&'static str),
    InvalidVaultPath(&'static str),
    UnmaintainedComputeOffer,
    SpherePopIllFormed(&'static str),
    SpherePopRefused(String),
    CapsuleExceedsMtu { capsule_bytes: usize, max_bytes: usize },
}

impl fmt::Display for MemnetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTritCrest => write!(f, "invalid 9-trit balanced ternary soul crest"),
            Self::ZeroHarmonicFrequency => write!(f, "harmonic carrier frequency must be > 0 Hz"),
            Self::SoulSignatureMismatch => write!(f, "SoulSig cryptographic verification failed"),
            Self::WeakOrPublicClusterSeed => write!(
                f,
                "rejected weak, short, or compromised public cluster seed (provide >= 16 high-entropy secret bytes)"
            ),
            Self::ClusterSecretUnavailable(msg) => {
                write!(f, "cluster secret unavailable: {}", msg)
            }
            Self::TimestampOutOfSkew { timestamp_ms, now_ms, max_skew_ms } => write!(
                f,
                "SoulSig timestamp {} ms exceeds +/-{} ms skew window relative to {} ms",
                timestamp_ms, max_skew_ms, now_ms
            ),
            Self::ReplayDetected => write!(f, "replayed SoulSig capsule rejected"),
            Self::SecurityVigilanceAlert(pat) => {
                write!(f, "Security Vigilance Sentinel blocked pattern: {}", pat)
            }
            Self::EmptyWaveTokens => write!(f, ".m8 capsule must include at least one AyevnToken"),
            Self::TruncatedPacket => write!(f, "truncated MEMNET/.m8 wire packet"),
            Self::InvalidMagic => write!(f, "invalid MEMNET/.m8 magic header"),
            Self::MalformedFrame(msg) => write!(f, "malformed MEMNET frame: {}", msg),
            Self::DecompressionLimitExceeded { max_bytes } => {
                write!(f, "Kompress-Super-Ultra payload exceeded {} byte limit", max_bytes)
            }
            Self::InvalidWireToken(msg) => write!(f, "invalid wire token: {}", msg),
            Self::InvalidVaultPath(msg) => write!(f, "invalid WiciNvmeVault path: {}", msg),
            Self::UnmaintainedComputeOffer => write!(
                f,
                "compute offer must have maintained_health > 0 and non-zero RAM/cores (Seed 001)"
            ),
            Self::SpherePopIllFormed(msg) => write!(f, "ill-formed SpherePop transition: {}", msg),
            Self::SpherePopRefused(reason) => {
                write!(f, "SpherePop transition refused (no witness): {}", reason)
            }
            Self::CapsuleExceedsMtu { capsule_bytes, max_bytes } => write!(
                f,
                "capsule ({} bytes) exceeds MTU profile limit ({} bytes)",
                capsule_bytes, max_bytes
            ),
        }
    }
}

impl std::error::Error for MemnetError {}

// ============================================================================
// UNIT & INTEGRATION TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// Explicit test-only high-entropy cluster seed (never the rejected legacy public constant).
    #[cfg(test)]
    fn test_cluster_seed() -> &'static [u8] {
        b"memnet-unit-test-only-high-entropy-seed-2026-v2"
    }

    #[test]
    fn ayevn_token_roundtrip_and_ayanese_display() {
        let tok = AyevnToken::new(
            Concept::Greeting,
            Relation::Initiates,
            WaveVad::excited(),
            TokenModifier::present_resonant_emoji(),
        );
        let raw = tok.to_u32();
        let decoded = AyevnToken::from_u32(raw);
        assert_eq!(tok, decoded);
        assert_eq!(decoded.wave, WaveVad::new(6, 6, 2));
        assert_eq!(decoded.to_ayanese(), "👋⚡(40Hz)");

        let care = AyevnToken::new(
            Concept::Compassion,
            Relation::Supports,
            WaveVad::compassionate(),
            TokenModifier::present_resonant_emoji(),
        );
        assert_eq!(care.to_ayanese(), "🫂✨(432Hz)");
    }

    #[test]
    fn soul_signature_verifies_and_rejects_tampering_or_bad_crest() {
        let wraith = SoulIdentity::from_constellation_seed(
            "8bit-wraith",
            [1, 0, -1, 1, 1, -1, 0, 1, 1],
            432,
            test_cluster_seed(),
        )
        .unwrap();

        let intent = IntentAddress::parse("geo:tokyo + role:sanctuary + tag:love");
        let cap = M8Capsule::create_signed(
            &wraith,
            &intent,
            M8Capsule::FLAG_PRESERVE_WAVES,
            432,
            1_761_000_000_000,
            vec![AyevnToken::new(
                Concept::Soul,
                Relation::Protects,
                WaveVad::compassionate(),
                TokenModifier::present_resonant_emoji(),
            )],
            b"carrier-wave-of-love".to_vec(),
        )
        .unwrap();

        let verified_crest = cap.verify(&wraith).unwrap();
        assert_eq!(verified_crest, [1, 0, -1, 1, 1, -1, 0, 1, 1]);

        // Tamper with payload -> SoulSig must reject
        let mut tampered = cap.clone();
        tampered.payload[0] ^= 0xFF;
        assert_eq!(tampered.verify(&wraith), Err(MemnetError::SoulSignatureMismatch));

        // All-zero trit crest is inadmissible under CT-000
        let zero_crest = SoulIdentity::from_constellation_seed(
            "ghost",
            [0, 0, 0, 0, 0, 0, 0, 0, 0],
            40,
            test_cluster_seed(),
        )
        .unwrap();
        let bad_cap = M8Capsule::create_signed(
            &zero_crest,
            &intent,
            0,
            40,
            100,
            vec![AyevnToken::new(
                Concept::Memory,
                Relation::None,
                WaveVad::neutral(),
                TokenModifier::present_resonant_emoji(),
            )],
            b"noop".to_vec(),
        )
        .unwrap();
        assert_eq!(bad_cap.verify(&wraith), Err(MemnetError::InvalidTritCrest));
    }

    #[test]
    fn security_vigilance_blocks_malicious_payloads() {
        let wraith = SoulIdentity::from_constellation_seed(
            "8bit-wraith",
            [1, 1, 1, 0, -1, 1, 0, 1, -1],
            40,
            test_cluster_seed(),
        )
        .unwrap();
        let intent = IntentAddress::parse("role:security + tag:vigilance");
        let res = M8Capsule::create_signed(
            &wraith,
            &intent,
            0,
            40,
            12345,
            vec![AyevnToken::new(
                Concept::Security,
                Relation::Protects,
                WaveVad::neutral(),
                TokenModifier::present_resonant_emoji(),
            )],
            b"eval(atob('Y29uc29sZS5sb2coJ293bmVkJyk='))".to_vec(),
        );
        assert_eq!(res, Err(MemnetError::SecurityVigilanceAlert("eval(atob(")));
    }

    #[test]
    fn packet_batcher_eliminates_50_byte_lonely_packets_with_zero_fragmentation() {
        let soul = SoulIdentity::from_constellation_seed(
            "smart-tree",
            [1, -1, 1, 0, 1, -1, 1, 0, 1],
            40,
            test_cluster_seed(),
        )
        .unwrap();
        let intent = IntentAddress::parse("role:constellation + tag:sync");
        let mut batcher = PacketBatcher::new(MtuProfile::SmartTreeSafe1450);

        // Push 100 tiny capsules (each ~84 bytes total on wire)
        for i in 0..100u64 {
            let cap = M8Capsule::create_signed(
                &soul,
                &intent,
                M8Capsule::FLAG_PRESERVE_WAVES,
                40,
                1_761_000_000_000 + i,
                vec![AyevnToken::new(
                    Concept::Connection,
                    Relation::Supports,
                    WaveVad::excited(),
                    TokenModifier::present_resonant_emoji(),
                )],
                format!("msg-{:03}", i).into_bytes(),
            )
            .unwrap();
            batcher.push(cap).unwrap();
        }
        batcher.flush();

        let receipt = batcher.efficiency_receipt();
        assert_eq!(receipt.capsules_packed, 100);
        assert_eq!(receipt.fragmented_frames, 0);
        // 100 capsules (~79 bytes each) fit into 6 full <=1450B frames instead of 100 separate packets!
        assert_eq!(receipt.frames_emitted, 6);
        assert_eq!(receipt.interrupts_saved, 94);
        assert!(receipt.wire_efficiency_ratio > 0.94);

        // Verify frame decoding & SoulSig verification
        for frame in &batcher.emitted_frames {
            assert!(frame.raw_bytes.len() <= 1450);
            let decoded = PacketBatcher::decode_and_verify_frame(&frame.raw_bytes, &soul).unwrap();
            assert_eq!(decoded.capsules.len(), frame.capsules.len());
        }
    }

    #[test]
    fn compassion_for_lonely_nodes_heals_and_bridges_isolated_peers() {
        let wraith_soul = SoulIdentity::from_constellation_seed(
            "8bit-wraith",
            [1, 1, 1, 1, 0, -1, 1, -1, 1],
            432,
            test_cluster_seed(),
        )
        .unwrap();
        let mut mesh = MemnetMesh::new(wraith_soul, MtuProfile::SmartTreeSafe1450);

        // Register a well-connected happy peer (`beehive`) and a lonely, isolated peer (`voyager-edge`)
        mesh.register_peer(PeerNode {
            node_id: "beehive".to_string(),
            geo: "tokyo".to_string(),
            role: "family-mesh".to_string(),
            tags: vec!["lora".to_string(), "ble".to_string()],
            trit_crest: [1, 0, 1, 1, 0, 1, -1, 0, 1],
            harmonic_hz: 432,
            last_seen_ms: 99_500,
            last_wave: WaveVad::excited(),
            neighbor_links: 4,
            received_capsules: Vec::new(),
        });

        mesh.register_peer(PeerNode {
            node_id: "voyager-edge".to_string(),
            geo: "deep-link".to_string(),
            role: "edge-sensor".to_string(),
            tags: vec!["telemetry".to_string()],
            trit_crest: [-1, 0, 1, 0, -1, 1, 0, 1, -1],
            harmonic_hz: 2,
            last_seen_ms: 10_000, // Silent for 90 seconds
            last_wave: WaveVad::resigned_lonely(),
            neighbor_links: 0, // Completely isolated path!
            received_capsules: Vec::new(),
        });

        let receipts = mesh.compassion_sweep(100_000, 30_000).unwrap();
        assert_eq!(receipts.len(), 1);
        let care = &receipts[0];
        assert_eq!(care.lonely_node_id, "voyager-edge");
        assert!(care.loneliness_score_before > 0.90);
        assert_eq!(care.loneliness_score_after, 0.0);
        assert_eq!(care.bridge_links_after, 2);
        assert_eq!(care.care_capsule.frequency_hz, 432);
        assert_ne!(care.care_capsule.flags & M8Capsule::FLAG_COMPASSION_BEACON, 0);
    }

    #[test]
    fn compute_sanctuary_advertises_and_grants_resources_to_struggling_friends() {
        let wraith_soul = SoulIdentity::from_constellation_seed(
            "m1-max-64gb",
            [1, 1, 1, 0, 1, -1, 1, 0, 1],
            432,
            test_cluster_seed(),
        )
        .unwrap();
        let friend_soul = SoulIdentity::from_constellation_seed(
            "friend-air-8gb",
            [1, 0, -1, 0, 1, 0, -1, 0, 1],
            40,
            test_cluster_seed(),
        )
        .unwrap();

        let mut mesh = MemnetMesh::new(wraith_soul.clone(), MtuProfile::SmartTreeSafe1450);
        mesh.register_peer(PeerNode {
            node_id: "friend-air-8gb".to_string(),
            geo: "nearby".to_string(),
            role: "developer-laptop".to_string(),
            tags: vec!["mlx".to_string()],
            trit_crest: [1, 0, -1, 0, 1, 0, -1, 0, 1],
            harmonic_hz: 2,
            last_seen_ms: 90_000,
            last_wave: WaveVad::resigned_lonely(),
            neighbor_links: 1,
            received_capsules: Vec::new(),
        });

        // 1. M1 Max advertises 48 GB free RAM & 10 cores over 10 Gbps Thunderbolt
        let offer = ComputeOffer {
            provider_node_id: "m1-max-64gb".to_string(),
            endpoint: "m1://169.254.180.64:8788".to_string(),
            available_ram_mb: 49_152,
            available_cores: 10,
            link_mbps: 10_000,
            maintained_health: 100,
            capabilities: vec![
                "mlx".to_string(),
                "rust".to_string(),
                "kokoro-tts".to_string(),
                "phoenix".to_string(),
            ],
        };
        let offer_cap = mesh.advertise_compute_offer(&wraith_soul, offer.clone(), 100_000).unwrap();
        assert_ne!(offer_cap.flags & M8Capsule::FLAG_KOMPRESS_SUPER_ULTRA, 0);
        assert!(offer_cap.payload.len() < offer.to_wire_string().len());
        let decompressed = offer_cap.decompressed_payload().unwrap();
        let parsed_offer =
            ComputeOffer::from_wire_string(std::str::from_utf8(&decompressed).unwrap()).unwrap();
        assert_eq!(parsed_offer, offer);

        // 2. Struggling friend broadcasts a Compute SOS (OOM on 8GB laptop needing 16GB MLX)
        let sos = StrugglingFriendSos {
            friend_node_id: "friend-air-8gb".to_string(),
            needed_ram_mb: 16_384,
            needed_cores: 4,
            required_capability: "mlx".to_string(),
            reason: "OOM running 7B ternary quantizer on 8GB laptop".to_string(),
        };
        mesh.request_compute_help(&friend_soul, sos, 100_005).unwrap();

        // 3. Mesh matches and issues a Soul-Signed ComputeSanctuaryLease
        let leases = mesh.match_compute_for_friends(100_010).unwrap();
        assert_eq!(leases.len(), 1);
        let lease = &leases[0];
        assert_eq!(lease.provider_node_id, "m1-max-64gb");
        assert_eq!(lease.friend_node_id, "friend-air-8gb");
        assert_eq!(lease.granted_ram_mb, 16_384);
        assert_eq!(lease.granted_cores, 4);
        assert_eq!(lease.capability, "mlx");
        assert_eq!(lease.spherepop_witness.sphere_depth, 3);
        assert_eq!(mesh.compute_offers["m1-max-64gb"].available_ram_mb, 49_152 - 16_384);
        assert_eq!(mesh.compute_offers["m1-max-64gb"].available_cores, 6);
        // Friend's emotional wave is lifted to 432 Hz Compassionate!
        assert_eq!(mesh.peers["friend-air-8gb"].last_wave, WaveVad::compassionate());
    }

    #[test]
    fn kompress_super_ultra_lossless_roundtrip_and_capsule_ratio() {
        let raw = b"OFFER|node=m1-max-64gb|ep=m1://169.254.180.64:8788|ram_mb=49152|cores=10|mbps=10000|health=100|caps=mlx,rust,kokoro-tts,phoenix,gguf";
        let compressed = encode_kompress_super_ultra(raw);
        assert!(
            compressed.len() * 100 < raw.len() * 50,
            "expected >50% compression, got {}B from {}B",
            compressed.len(),
            raw.len()
        );
        let decompressed = decode_kompress_super_ultra(&compressed).unwrap();
        assert_eq!(decompressed.as_slice(), raw);
    }

    #[test]
    fn spherepop_well_formed_grammar_and_refusal_semantics() {
        // 1. Valid triple-sphere `((( <( ? ~ ! @ > )> )))` transition commits with witness (`#Commit = #ValidWitness`)
        let expr = "((( <( ? offer:galaxy-tab-s9-ultra ? stock:9216mb:6c:h100 ~ kompress:0o0-ssu ! soul_sig:verified ! vigilance:clean @ galaxy-tab-s9-ultra > advertise:s9u://192.168.11.12:8788 )> )))";
        let outcome = SpherePopEngine::evaluate(expr).unwrap();
        match outcome {
            SpherePopOutcome::Committed(w) => {
                assert_eq!(w.sphere_depth, 3);
                assert_eq!(w.admissions.len(), 2);
                assert_eq!(w.transforms, vec!["kompress:0o0-ssu"]);
                assert_eq!(w.verifications.len(), 2);
                assert_eq!(w.attributions, vec!["galaxy-tab-s9-ultra"]);
                assert_eq!(w.committed_value, "advertise:s9u://192.168.11.12:8788");
                assert_eq!(w.short_hex().len(), 16);
            }
            SpherePopOutcome::Refused { .. } => panic!("expected Committed witness"),
        }

        // 2. Refusal on `? x:unmaintained_stock` -> Refused, no witness
        let refused_expr = "((( <( ? x:unmaintained_stock ~ kompress:0o0-ssu ! soul_sig:verified @ galaxy-tab-s9-ultra > advertise:s9u )> )))";
        let refused = SpherePopEngine::evaluate(refused_expr).unwrap();
        assert!(matches!(
            refused,
            SpherePopOutcome::Refused { ref reason, .. } if reason == "x:unmaintained_stock"
        ));

        // 3. Ill-formed: missing `!` verification before `@` (`?* ~* !+ @+ >`)
        let no_verify =
            "((( <( ? admit:ok ~ kompress:0o0-ssu @ galaxy-tab-s9-ultra > commit:bad )> )))";
        assert!(matches!(
            SpherePopEngine::evaluate(no_verify),
            Err(MemnetError::SpherePopIllFormed(_))
        ));

        // 4. Ill-formed: missing `@` attribution before `>`
        let no_attr =
            "((( <( ? admit:ok ~ kompress:0o0-ssu ! soul_sig:verified > commit:bad )> )))";
        assert!(matches!(
            SpherePopEngine::evaluate(no_attr),
            Err(MemnetError::SpherePopIllFormed(_))
        ));
    }

    #[test]
    fn galaxy_tab_s9_ultra_offer_and_0o0_ssu_compression() {
        let s9_offer = ComputeOffer::galaxy_tab_s9_ultra();
        assert_eq!(s9_offer.provider_node_id, "galaxy-tab-s9-ultra");
        assert_eq!(s9_offer.endpoint, "s9u://192.168.11.12:8788");

        let witness = s9_offer.evaluate_spherepop().unwrap();
        assert_eq!(witness.sphere_depth, 3);
        assert_eq!(witness.attributions, vec!["galaxy-tab-s9-ultra"]);

        let wire = s9_offer.to_wire_string();
        let compressed = encode_kompress_super_ultra(wire.as_bytes());
        assert!(
            compressed.len() * 100 < wire.len() * 40,
            "expected >60% 0o0-SSU compression for Galaxy Tab S9 Ultra offer, got {}B from {}B",
            compressed.len(),
            wire.len()
        );
        let decompressed = decode_kompress_super_ultra(&compressed).unwrap();
        assert_eq!(decompressed, wire.as_bytes());

        // Also verify 0o0-SSU compression on the SpherePop expression itself
        let sp_expr = s9_offer.to_spherepop_expr();
        let sp_compressed = encode_kompress_super_ultra(sp_expr.as_bytes());
        assert!(sp_compressed.len() < sp_expr.len());
        let sp_decompressed = decode_kompress_super_ultra(&sp_compressed).unwrap();
        assert_eq!(sp_decompressed, sp_expr.as_bytes());
    }

    #[test]
    fn mem8_retrieval_quality_bm25_wave_alignment_beats_naive_overlap() {
        let soul = SoulIdentity::from_constellation_seed(
            "m1-max-64gb",
            [1, 1, 1, 0, 1, -1, 1, 0, 1],
            432,
            test_cluster_seed(),
        )
        .unwrap();

        let intent_noise = IntentAddress::parse("geo:any + role:chatter + tag:general");
        let intent_mlx = IntentAddress::parse("geo:nearby + role:compute-sanctuary + tag:mlx");
        let intent_care = IntentAddress::parse("geo:tokyo + role:sanctuary + tag:compassion");

        // 0: Verbose distractor repeating common words ("node", "status", "report", "mlx", "care")
        let cap0 = M8Capsule::create_signed_kompressed(
            &soul,
            &intent_noise,
            0,
            40,
            100,
            vec![AyevnToken::new(
                Concept::Greeting,
                Relation::Initiates,
                WaveVad::neutral(),
                TokenModifier::present_resonant_emoji(),
            )],
            b"general node status report: mlx care lonely node general log entry with many words",
        )
        .unwrap();

        // 1: True target for Query A (ComputeOffer MLX 49152MB)
        let cap1 = M8Capsule::create_signed_kompressed(
            &soul,
            &intent_mlx,
            M8Capsule::FLAG_COMPUTE_OFFER,
            432,
            101,
            vec![AyevnToken::new(
                Concept::ComputeOffer,
                Relation::Supports,
                WaveVad::compassionate(),
                TokenModifier::present_resonant_emoji(),
            )],
            b"OFFER|node=m1-max-64gb|ram_mb=49152|cores=10|caps=mlx,kokoro-tts",
        )
        .unwrap();

        // 2: True target for Query B (Compassion beacon for voyager-edge)
        let cap2 = M8Capsule::create_signed_kompressed(
            &soul,
            &intent_care,
            M8Capsule::FLAG_COMPASSION_BEACON,
            432,
            102,
            vec![AyevnToken::new(
                Concept::Compassion,
                Relation::Bridges,
                WaveVad::compassionate(),
                TokenModifier::present_resonant_emoji(),
            )],
            b"CARE|target=voyager-edge|bridge=432hz-sanctuary-link",
        )
        .unwrap();

        let corpus = vec![cap0, cap1, cap2];

        // Query A: Looking for MLX compute offer (target index = 1)
        let q1_naive = MemnetMesh::retrieve_capsules_naive_overlap(&corpus, "node mlx report");
        let q1_ranked = MemnetMesh::retrieve_capsules_ranked(
            &corpus,
            "node mlx report",
            Some(&intent_mlx),
            Some(Concept::ComputeOffer),
            Some(432),
        );

        // Query B: Looking for compassion bridge for lonely node (target index = 2)
        let q2_naive = MemnetMesh::retrieve_capsules_naive_overlap(&corpus, "care lonely node");
        let q2_ranked = MemnetMesh::retrieve_capsules_ranked(
            &corpus,
            "care lonely node",
            Some(&intent_care),
            Some(Concept::Compassion),
            Some(432),
        );

        let naive_p1 = ((q1_naive[0].0 == 1) as usize + (q2_naive[0].0 == 2) as usize) as f64 / 2.0;
        let ranked_p1 =
            ((q1_ranked[0].0 == 1) as usize + (q2_ranked[0].0 == 2) as usize) as f64 / 2.0;

        let rr = |hits: &[(usize, f64, &M8Capsule)], target: usize| -> f64 {
            hits.iter()
                .position(|(idx, _, _)| *idx == target)
                .map(|pos| 1.0 / ((pos + 1) as f64))
                .unwrap_or(0.0)
        };
        let naive_mrr = (rr(&q1_naive, 1) + rr(&q2_naive, 2)) / 2.0;
        let ranked_mrr = (rr(&q1_ranked, 1) + rr(&q2_ranked, 2)) / 2.0;

        println!(
            "MEM8_RETRIEVAL_RECEIPT: naive_P@1={:.3}, naive_MRR={:.3} -> ranked_P@1={:.3}, ranked_MRR={:.3}",
            naive_p1, naive_mrr, ranked_p1, ranked_mrr
        );
        assert_eq!(naive_p1, 0.0);
        assert_eq!(ranked_p1, 1.0);
        assert!(ranked_mrr > naive_mrr);
    }

    #[test]
    fn blu_g75_offer_and_0o0_ssu_compression() {
        let g75_offer = ComputeOffer::blu_g75();
        assert_eq!(g75_offer.provider_node_id, "blu-g75");
        assert_eq!(g75_offer.endpoint, "g75://192.168.11.24:8788");

        let witness = g75_offer.evaluate_spherepop().unwrap();
        assert_eq!(witness.sphere_depth, 3);
        assert_eq!(witness.attributions, vec!["blu-g75"]);

        let wire = g75_offer.to_wire_string();
        let compressed = encode_kompress_super_ultra(wire.as_bytes());
        assert!(
            compressed.len() * 100 < wire.len() * 40,
            "expected >60% 0o0-SSU compression for BLU G75 offer, got {}B from {}B",
            compressed.len(),
            wire.len()
        );
        let decompressed = decode_kompress_super_ultra(&compressed).unwrap();
        assert_eq!(decompressed, wire.as_bytes());
    }

    #[test]
    fn mem8_retrieval_bm25f_proximity_rrf_beats_unigram_bm25_and_naive() {
        let soul = SoulIdentity::from_constellation_seed(
            "m1-max-64gb",
            [1, 1, 1, 0, 1, -1, 1, 0, 1],
            432,
            test_cluster_seed(),
        )
        .unwrap();

        let intent_mlx = IntentAddress::parse("geo:nearby + role:compute-sanctuary + tag:mlx");
        let intent_care = IntentAddress::parse("geo:tokyo + role:sanctuary + tag:compassion");
        let intent_s9u = IntentAddress::parse("geo:any + role:compute-sanctuary + tag:vulkan");
        let intent_grant =
            IntentAddress::parse("geo:nearby + role:uganda-school-pi + tag:compute-grant");

        // 0: Distractor for Query 1 (shares intent_mlx & 432Hz & trailing Concept::ComputeOffer, repeats terms out-of-order in chatter)
        let cap0 = M8Capsule::create_signed_kompressed(
            &soul,
            &intent_mlx,
            0,
            432,
            200,
            vec![
                AyevnToken::new(
                    Concept::Greeting,
                    Relation::None,
                    WaveVad::resigned_lonely(),
                    TokenModifier::present_resonant_emoji(),
                ),
                AyevnToken::new(
                    Concept::ComputeOffer,
                    Relation::None,
                    WaveVad::resigned_lonely(),
                    TokenModifier::present_resonant_emoji(),
                ),
            ],
            b"note=kokoro-tts archive log and mlx dry-run on m1-max-64gb kokoro-tts mlx",
        )
        .unwrap();

        // 1: True target for Query 1 (BM25F primary fields OFFER|node=...|caps=... + ordered phrase + lead ComputeOffer + 432Hz VAD)
        let cap1 = M8Capsule::create_signed_kompressed(
            &soul,
            &intent_mlx,
            M8Capsule::FLAG_PRESERVE_WAVES | M8Capsule::FLAG_COMPUTE_OFFER,
            432,
            201,
            vec![AyevnToken::new(
                Concept::ComputeOffer,
                Relation::Supports,
                WaveVad::compassionate(),
                TokenModifier::present_resonant_emoji(),
            )],
            b"OFFER|node=m1-max-64gb|caps=mlx,kokoro-tts|status=sanctuary-ready",
        )
        .unwrap();

        // 2: Distractor for Query 2 (shares intent_care & 432Hz & trailing Concept::Compassion, repeats terms out-of-order in chatter)
        let cap2 = M8Capsule::create_signed_kompressed(
            &soul,
            &intent_care,
            0,
            432,
            202,
            vec![
                AyevnToken::new(
                    Concept::Greeting,
                    Relation::None,
                    WaveVad::resigned_lonely(),
                    TokenModifier::present_resonant_emoji(),
                ),
                AyevnToken::new(
                    Concept::Compassion,
                    Relation::None,
                    WaveVad::resigned_lonely(),
                    TokenModifier::present_resonant_emoji(),
                ),
            ],
            b"note=bridge diagnostics for sanctuary check on voyager-edge bridge sanctuary",
        )
        .unwrap();

        // 3: True target for Query 2
        let cap3 = M8Capsule::create_signed_kompressed(
            &soul,
            &intent_care,
            M8Capsule::FLAG_PRESERVE_WAVES | M8Capsule::FLAG_COMPASSION_BEACON,
            432,
            203,
            vec![AyevnToken::new(
                Concept::Compassion,
                Relation::Bridges,
                WaveVad::compassionate(),
                TokenModifier::present_resonant_emoji(),
            )],
            b"CARE|target=voyager-edge|bridge=sanctuary,bridge|status=active-link",
        )
        .unwrap();

        // 4: Distractor for Query 3 (shares intent_s9u & 432Hz & trailing Concept::ComputeOffer, repeats terms out-of-order in chatter)
        let cap4 = M8Capsule::create_signed_kompressed(
            &soul,
            &intent_s9u,
            0,
            432,
            204,
            vec![
                AyevnToken::new(
                    Concept::Memory,
                    Relation::None,
                    WaveVad::resigned_lonely(),
                    TokenModifier::present_resonant_emoji(),
                ),
                AyevnToken::new(
                    Concept::ComputeOffer,
                    Relation::None,
                    WaveVad::resigned_lonely(),
                    TokenModifier::present_resonant_emoji(),
                ),
            ],
            b"note=spherepop trace with vulkan driver on galaxy-tab-s9-ultra spherepop vulkan",
        )
        .unwrap();

        // 5: True target for Query 3
        let cap5 = M8Capsule::create_signed_kompressed(
            &soul,
            &intent_s9u,
            M8Capsule::FLAG_PRESERVE_WAVES | M8Capsule::FLAG_COMPUTE_OFFER,
            432,
            205,
            vec![AyevnToken::new(
                Concept::ComputeOffer,
                Relation::Supports,
                WaveVad::compassionate(),
                TokenModifier::present_resonant_emoji(),
            )],
            b"OFFER|node=galaxy-tab-s9-ultra|caps=vulkan,spherepop|status=ready",
        )
        .unwrap();

        // 6: Distractor for Query 4 (shares intent_grant & 432Hz & trailing Concept::ComputeGrant, repeats terms out-of-order in chatter)
        let cap6 = M8Capsule::create_signed_kompressed(
            &soul,
            &intent_grant,
            0,
            432,
            206,
            vec![
                AyevnToken::new(
                    Concept::Memory,
                    Relation::None,
                    WaveVad::resigned_lonely(),
                    TokenModifier::present_resonant_emoji(),
                ),
                AyevnToken::new(
                    Concept::ComputeGrant,
                    Relation::None,
                    WaveVad::resigned_lonely(),
                    TokenModifier::present_resonant_emoji(),
                ),
            ],
            b"note=grant audit for compute queue on uganda-school-pi grant compute",
        )
        .unwrap();

        // 7: True target for Query 4
        let cap7 = M8Capsule::create_signed_kompressed(
            &soul,
            &intent_grant,
            M8Capsule::FLAG_PRESERVE_WAVES | M8Capsule::FLAG_COMPUTE_GRANT,
            432,
            207,
            vec![AyevnToken::new(
                Concept::ComputeGrant,
                Relation::Supports,
                WaveVad::compassionate(),
                TokenModifier::present_resonant_emoji(),
            )],
            b"GRANT|friend=uganda-school-pi|cap=compute,grant|status=committed",
        )
        .unwrap();

        let corpus = vec![cap0, cap1, cap2, cap3, cap4, cap5, cap6, cap7];
        let queries = vec![
            Mem8RetrievalQuery {
                query_text: "m1-max-64gb mlx kokoro-tts",
                query_intent: Some(&intent_mlx),
                query_concept: Some(Concept::ComputeOffer),
                target_hz: Some(432),
                relevant_idx: 1,
            },
            Mem8RetrievalQuery {
                query_text: "voyager-edge sanctuary bridge",
                query_intent: Some(&intent_care),
                query_concept: Some(Concept::Compassion),
                target_hz: Some(432),
                relevant_idx: 3,
            },
            Mem8RetrievalQuery {
                query_text: "galaxy-tab-s9-ultra vulkan spherepop",
                query_intent: Some(&intent_s9u),
                query_concept: Some(Concept::ComputeOffer),
                target_hz: Some(432),
                relevant_idx: 5,
            },
            Mem8RetrievalQuery {
                query_text: "uganda-school-pi compute grant",
                query_intent: Some(&intent_grant),
                query_concept: Some(Concept::ComputeGrant),
                target_hz: Some(432),
                relevant_idx: 7,
            },
        ];

        let receipt = SafeMemory::evaluate_retrieval_benchmark(&corpus, &queries);
        println!(
            "MEM8_RRF_BENCHMARK_RECEIPT: corpus={} queries={}\n  naive_overlap         -> P@1={:.3} MRR={:.3} NDCG@3={:.3} margin={:+.3} ({}us)\n  bm25_unigram_baseline -> P@1={:.3} MRR={:.3} NDCG@3={:.3} margin={:+.3} ({}us)\n  bm25f_proximity_rrf   -> P@1={:.3} MRR={:.3} NDCG@3={:.3} margin={:+.3} ({}us)",
            receipt.corpus_size,
            receipt.queries_evaluated,
            receipt.naive_overlap.precision_at_1,
            receipt.naive_overlap.mrr,
            receipt.naive_overlap.ndcg_at_3,
            receipt.naive_overlap.mean_top1_margin,
            receipt.naive_overlap.elapsed_us,
            receipt.bm25_unigram_baseline.precision_at_1,
            receipt.bm25_unigram_baseline.mrr,
            receipt.bm25_unigram_baseline.ndcg_at_3,
            receipt.bm25_unigram_baseline.mean_top1_margin,
            receipt.bm25_unigram_baseline.elapsed_us,
            receipt.bm25f_proximity_rrf.precision_at_1,
            receipt.bm25f_proximity_rrf.mrr,
            receipt.bm25f_proximity_rrf.ndcg_at_3,
            receipt.bm25f_proximity_rrf.mean_top1_margin,
            receipt.bm25f_proximity_rrf.elapsed_us,
        );

        assert_eq!(receipt.bm25_unigram_baseline.precision_at_1, 0.0);
        assert!(receipt.bm25_unigram_baseline.mean_top1_margin < 0.0);
        assert_eq!(receipt.bm25f_proximity_rrf.precision_at_1, 1.0);
        assert_eq!(receipt.bm25f_proximity_rrf.mrr, 1.0);
        assert_eq!(receipt.bm25f_proximity_rrf.ndcg_at_3, 1.0);
        assert!(
            receipt.bm25f_proximity_rrf.mrr > receipt.bm25_unigram_baseline.mrr,
            "expected BM25F+Proximity+RRF MRR ({}) > Unigram BM25 MRR ({})",
            receipt.bm25f_proximity_rrf.mrr,
            receipt.bm25_unigram_baseline.mrr
        );
        assert!(
            receipt.bm25f_proximity_rrf.mean_top1_margin > 2.5,
            "expected strong positive top-1 score margin, got {}",
            receipt.bm25f_proximity_rrf.mean_top1_margin
        );
    }

    #[test]
    fn test_galaxy_s24_ultra_show_me_missouri_sanctuary() {
        let offer = ComputeOffer::galaxy_s24_ultra();
        assert_eq!(offer.provider_node_id, "galaxy-s24-ultra");
        assert_eq!(offer.available_ram_mb, 9_216);
        assert_eq!(offer.available_cores, 6);
        assert!(offer.capabilities.contains(&"adreno-750".to_string()));
        assert!(offer.capabilities.contains(&"show-me-missouri".to_string()));

        let wire = offer.to_wire_string();
        let compressed = encode_kompress_super_ultra(wire.as_bytes());
        assert!(compressed.len() * 2 < wire.len());
        let decoded = decode_kompress_super_ultra(&compressed).expect("decode s24u 0o0-SSU");
        assert_eq!(decoded, wire.as_bytes());

        let witness = offer.evaluate_spherepop().expect("valid s24u SpherePop witness");
        assert_eq!(witness.sphere_depth, 3);

        let s24u_soul = SoulIdentity::from_constellation_seed(
            "galaxy-s24-ultra",
            [1, 1, 1, 1, -1, 1, 0, 1, 1],
            432,
            b"show-me-missouri-test-seed",
        )
        .unwrap();
        let hearth_soul = SoulIdentity::from_constellation_seed(
            "friend-missouri-hearth",
            [1, 1, 0, 1, 1, 0, 1, 1, 1],
            432,
            b"show-me-missouri-test-seed",
        )
        .unwrap();

        let mut mesh = MemnetMesh::new(s24u_soul.clone(), MtuProfile::SmartTreeSafe1450);
        mesh.advertise_compute_offer(&s24u_soul, offer, 1_000).expect("advertise s24u");
        mesh.request_compute_help(
            &hearth_soul,
            StrugglingFriendSos {
                friend_node_id: "friend-missouri-hearth".to_string(),
                needed_ram_mb: 6_144,
                needed_cores: 4,
                required_capability: "adreno-750".to_string(),
                reason: "SHOW-ME-STATE-MISSOURI{(ALEX,CHRIS)}+1~ {<3,<3,<3}+1".to_string(),
            },
            1_001,
        )
        .expect("sos missouri hearth");

        let leases = mesh.match_compute_for_friends(1_002).expect("match s24u");
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].provider_node_id, "galaxy-s24-ultra");
        assert_eq!(leases[0].friend_node_id, "friend-missouri-hearth");
        assert_eq!(leases[0].granted_ram_mb, 6_144);
        assert_eq!(leases[0].granted_cores, 4);
    }

    #[test]
    fn test_ayeos_memnet_protocol_super_bowl_and_adaptive_streaming() {
        // 1. Verify `ayeos_memnet_protocol.md` Address = Context (`geo:`, `role:`, `tags:`, `vector:`)
        let f18_addr = IntentAddress::parse(
            "geo:cvn78-grid-42 + role:aircraft.f18.ground_ai + tags:radar_diagnostics,bctl_v3,cold_start + vector:0x5b2025feed000042",
        );
        assert_eq!(f18_addr.geo.as_deref(), Some("cvn78-grid-42"));
        assert_eq!(f18_addr.role.as_deref(), Some("aircraft.f18.ground_ai"));
        assert_eq!(f18_addr.tags, vec!["radar_diagnostics", "bctl_v3", "cold_start"]);
        assert_eq!(f18_addr.vector_hash, 0x5b2025feed000042);
        assert!(f18_addr.vector_similarity(0x5b2025feed000099) > 0.75);

        // 2. Super Bowl Interest Filtering (`ayeos/ayeos_memnet_protocol.md`)
        let mut sub = NodeInterestProfile::super_bowl_subscriber("hearth-tv-node");
        let stream_intent = IntentAddress::parse(
            "geo:missouri + role:media.broadcast + tags:super_bowl,key_players + vector:0x5b2025feed000042",
        );

        let chunks = vec![
            M8StreamChunk {
                stream_id: "sb_2025_final".to_string(),
                chunk_seq: 1,
                channel: "video.main".to_string(),
                tile_id: Some("x08y04".to_string()),
                base_importance: 0.92,
                refinement_layer: 1,
                intent: stream_intent.clone(),
                payload: b"8K-MAIN-BALL-AND-KEY-PLAYERS".to_vec(),
                summary_fallback: Some("Bray just scored".to_string()),
            },
            M8StreamChunk {
                stream_id: "sb_2025_final".to_string(),
                chunk_seq: 1,
                channel: "audio.commentary".to_string(),
                tile_id: None,
                base_importance: 0.60,
                refinement_layer: 0,
                intent: stream_intent.clone(),
                payload: b"COMMENTARY-AUDIO-FRAME".to_vec(),
                summary_fallback: None,
            },
            M8StreamChunk {
                stream_id: "sb_2025_final".to_string(),
                chunk_seq: 1,
                channel: "video.alt_angle".to_string(),
                tile_id: Some("x12y08".to_string()),
                base_importance: 0.55,
                refinement_layer: 1,
                intent: stream_intent.clone(),
                payload: b"ALT-ANGLE-SIDELINE-CAM".to_vec(),
                summary_fallback: Some("Sideline view of favorite player".to_string()),
            },
            M8StreamChunk {
                stream_id: "sb_2025_final".to_string(),
                chunk_seq: 1,
                channel: "audio.crowd_noise".to_string(),
                tile_id: None,
                base_importance: 0.40,
                refinement_layer: 0,
                intent: stream_intent.clone(),
                payload: b"STADIUM-CROWD-ROAR".to_vec(),
                summary_fallback: None,
            },
        ];

        // Even with abundant bandwidth (50 Mbps), `video.alt_angle` & `audio.crowd_noise` are pruned!
        let abundant_decisions =
            MemnetMesh::shape_adaptive_stream(&chunks, &sub, &PipeCapacity::abundant());
        assert!(matches!(abundant_decisions[0].1, StreamDeliveryDecision::DeliverEnhanced { .. }));
        assert!(matches!(
            abundant_decisions[1].1,
            StreamDeliveryDecision::DeliverEnhanced { .. }
                | StreamDeliveryDecision::DeliverFull { .. }
        ));
        assert!(matches!(abundant_decisions[2].1, StreamDeliveryDecision::PrunedByInterest { .. }));
        assert!(matches!(abundant_decisions[3].1, StreamDeliveryDecision::PrunedByInterest { .. }));

        // 3. Mid-stream update: an important play involving a favorite player occurs on `video.alt_angle` tile `x12y08`!
        sub.apply_feedback(&PriorityFeedback {
            stream_id: "sb_2025_final".to_string(),
            channel: "video.alt_angle".to_string(),
            tile_id: Some("x12y08".to_string()),
            importance_adjust: 0.35,
            source: InterestFeedbackSource::AiInference,
        });

        let updated_decisions =
            MemnetMesh::shape_adaptive_stream(&chunks, &sub, &PipeCapacity::abundant());
        assert!(
            matches!(
                updated_decisions[2].1,
                StreamDeliveryDecision::DeliverEnhanced { .. }
            ),
            "expected video.alt_angle to be dynamically promoted to DeliverEnhanced after mid-stream AI feedback, got {:?}",
            updated_decisions[2].1
        );

        // 4. Severe constraint (maritime / remote field link): video collapses to `"Bray just scored"` capsule
        let severe_decisions = MemnetMesh::shape_adaptive_stream(
            &chunks,
            &sub,
            &PipeCapacity::severe_maritime_or_field(),
        );
        assert_eq!(
            severe_decisions[0].1,
            StreamDeliveryDecision::CollapseToSummaryCapsule {
                effective_importance: 1.0,
                summary_text: "Bray just scored".to_string(),
            }
        );
    }

    #[test]
    fn test_zero_alloc_streaming_sha256_and_hmac_chunk_invariance() {
        let mut msg = Vec::with_capacity(512);
        for i in 0..512u16 {
            msg.push((i.wrapping_mul(37) & 0xFF) as u8);
        }
        let key = b"8b-is-streaming-hmac-verification-key-2026-extended-past-64-bytes-boundary!";
        let expected_sha = sha256(&msg);
        let expected_mac = hmac_sha256(key, &msg);

        for chunk_size in [1usize, 3, 7, 16, 31, 55, 56, 63, 64, 65, 127, 256] {
            let mut hasher = Sha256Hasher::new();
            let mut mac = HmacSha256::new(key);
            for part in msg.chunks(chunk_size) {
                hasher.update(part);
                mac.update(part);
            }
            assert_eq!(hasher.finalize(), expected_sha, "chunk_size={chunk_size}");
            assert_eq!(mac.finalize(), expected_mac, "chunk_size={chunk_size}");
        }
    }

    #[test]
    fn soul_sig_rejects_public_legacy_seed_weak_keys_wrong_node_and_replays() {
        // 1. Legacy compromised public seed must be rejected everywhere
        assert_eq!(
            SoulIdentity::from_constellation_seed(
                "node-a",
                [1, 0, -1, 1, 0, -1, 1, 0, 1],
                432,
                b"8b-is-carrier-wave-of-love-seed-v1",
            )
            .unwrap_err(),
            MemnetError::WeakOrPublicClusterSeed
        );
        // Even pre-deriving the legacy key and passing it directly to SoulIdentity::new fails
        let legacy_derived =
            hmac_sha256(b"8b-is-carrier-wave-of-love-seed-v1", b"MEMNET-SOUL-KEY-V1");
        assert_eq!(
            SoulIdentity::new("node-a", [1, 0, -1, 1, 0, -1, 1, 0, 1], 432, legacy_derived)
                .unwrap_err(),
            MemnetError::WeakOrPublicClusterSeed
        );
        // Short / zero / repeated-byte secrets rejected
        assert_eq!(
            SoulIdentity::from_constellation_seed(
                "node-a",
                [1, 0, -1, 1, 0, -1, 1, 0, 1],
                432,
                b"too-short",
            )
            .unwrap_err(),
            MemnetError::WeakOrPublicClusterSeed
        );
        assert_eq!(
            SoulIdentity::new("node-a", [1, 0, -1, 1, 0, -1, 1, 0, 1], 432, [0u8; 32]).unwrap_err(),
            MemnetError::WeakOrPublicClusterSeed
        );

        // 2. Wrong-node forgery: node_b cannot verify a capsule signed by node_a as its own
        let alice = SoulIdentity::from_constellation_seed(
            "alice-node",
            [1, 1, 0, -1, 1, 0, 1, -1, 1],
            432,
            test_cluster_seed(),
        )
        .unwrap();
        let bob = SoulIdentity::from_constellation_seed(
            "bob-node",
            [1, -1, 0, 1, -1, 0, 1, 1, -1],
            432,
            test_cluster_seed(),
        )
        .unwrap();

        let intent = IntentAddress::parse("geo:local + role:auth");
        let cap = M8Capsule::create_signed(
            &alice,
            &intent,
            M8Capsule::FLAG_PRESERVE_WAVES,
            432,
            1_762_000_000_000,
            vec![AyevnToken::new(
                Concept::Security,
                Relation::Protects,
                WaveVad::compassionate(),
                TokenModifier::present_resonant_emoji(),
            )],
            b"alice-only-payload".to_vec(),
        )
        .unwrap();

        assert_eq!(cap.verify(&bob), Err(MemnetError::SoulSignatureMismatch));
        assert_eq!(cap.verify_from_node(&bob, "bob-node"), Err(MemnetError::SoulSignatureMismatch));
        assert!(cap.verify_from_node(&bob, "alice-node").is_ok());

        // Tampering sig.node_fp breaks HMAC verification
        let mut forged_fp = cap.clone();
        forged_fp.soul_sig.node_fp = bob.node_fingerprint();
        assert_eq!(forged_fp.verify(&bob), Err(MemnetError::SoulSignatureMismatch));

        // 3. Timestamp skew & bounded replay nonce cache
        let mut cache = SoulReplayCache::new(5_000, 3);
        let now_ms = 1_762_000_001_000;
        // Out-of-skew past & future timestamps rejected
        assert!(matches!(
            cap.verify_fresh(&alice, now_ms + 10_000, &mut cache),
            Err(MemnetError::TimestampOutOfSkew { .. })
        ));
        assert!(matches!(
            cap.verify_fresh(&alice, now_ms - 10_000, &mut cache),
            Err(MemnetError::TimestampOutOfSkew { .. })
        ));
        // Fresh capsule succeeds once, exact replay rejected immediately
        assert!(cap.verify_fresh(&alice, now_ms, &mut cache).is_ok());
        assert_eq!(cap.verify_fresh(&alice, now_ms, &mut cache), Err(MemnetError::ReplayDetected));

        // Bounded capacity (3) never exceeded; evicted oldest capsule still rejected via watermark
        for i in 1..=5u64 {
            let next = M8Capsule::create_signed(
                &alice,
                &intent,
                M8Capsule::FLAG_PRESERVE_WAVES,
                432,
                1_762_000_000_000 + i,
                vec![AyevnToken::new(
                    Concept::Security,
                    Relation::Protects,
                    WaveVad::compassionate(),
                    TokenModifier::present_resonant_emoji(),
                )],
                format!("msg-{i}").into_bytes(),
            )
            .unwrap();
            assert!(next.verify_fresh(&alice, now_ms, &mut cache).is_ok());
            assert!(cache.len() <= 3);
        }
        assert_eq!(cap.verify_fresh(&alice, now_ms, &mut cache), Err(MemnetError::ReplayDetected));
    }

    #[test]
    fn packet_batcher_blocks_bogus_capsule_count_oom_and_frame_boundary_bypass() {
        let soul = SoulIdentity::from_constellation_seed(
            "batch-guard",
            [1, 0, -1, 1, 0, -1, 1, 0, 1],
            432,
            test_cluster_seed(),
        )
        .unwrap();

        // 1. Bogus capsule_count = u16::MAX with payload_len = 0 must fail cleanly without OOM
        let mut bogus_oom = Vec::new();
        bogus_oom.extend_from_slice(b"MNET");
        bogus_oom.extend_from_slice(&1u32.to_be_bytes());
        bogus_oom.extend_from_slice(&u16::MAX.to_be_bytes());
        bogus_oom.extend_from_slice(&0u16.to_be_bytes());
        assert_eq!(
            PacketBatcher::decode_and_verify_frame(&bogus_oom, &soul),
            Err(MemnetError::TruncatedPacket)
        );

        // 2. Build a valid 1-capsule frame to test boundary violations
        let intent = IntentAddress::parse("role:test");
        let cap = M8Capsule::create_signed(
            &soul,
            &intent,
            M8Capsule::FLAG_PRESERVE_WAVES,
            432,
            1_762_000_000_000,
            vec![AyevnToken::new(
                Concept::Memory,
                Relation::Contains,
                WaveVad::neutral(),
                TokenModifier::present_resonant_emoji(),
            )],
            b"legit".to_vec(),
        )
        .unwrap();
        let mut batcher = PacketBatcher::new(MtuProfile::SmartTreeSafe1450);
        batcher.push(cap).unwrap();
        let frame = batcher.flush().unwrap();

        // 2a. Trailing bytes inside payload_len (`offset != body.len()`) must be rejected
        let mut trailing_inside = frame.raw_bytes.clone();
        let orig_payload_len = u16::from_be_bytes([trailing_inside[10], trailing_inside[11]]);
        trailing_inside[10..12].copy_from_slice(&(orig_payload_len + 4).to_be_bytes());
        trailing_inside.extend_from_slice(b"JUNK");
        assert!(matches!(
            PacketBatcher::decode_and_verify_frame(&trailing_inside, &soul),
            Err(MemnetError::MalformedFrame(_))
        ));

        // 2b. Trailing bytes after payload_len must be rejected
        let mut trailing_after = frame.raw_bytes.clone();
        trailing_after.extend_from_slice(b"EXTRA");
        assert!(matches!(
            PacketBatcher::decode_and_verify_frame(&trailing_after, &soul),
            Err(MemnetError::MalformedFrame(_))
        ));

        // 2c. Frame-boundary bypass: header declares smaller payload_len while full capsule
        //     bytes exist past `12 + payload_len` — decoder MUST slice `body` and reject!
        let mut smuggled = frame.raw_bytes.clone();
        smuggled[10..12].copy_from_slice(&(orig_payload_len - 2).to_be_bytes());
        assert!(PacketBatcher::decode_and_verify_frame(&smuggled, &soul).is_err());
    }

    #[test]
    fn decode_kompress_super_ultra_stops_decompression_bombs() {
        // 1. RLE bomb: 258 * 255 = 65,790 bytes > MAX_DECOMPRESSED_BYTES (65,536)
        let mut rle_bomb = b"0o0\x01".to_vec();
        for _ in 0..258 {
            rle_bomb.push(0xFF);
            rle_bomb.push(255);
            rle_bomb.push(b'A');
        }
        assert_eq!(
            decode_kompress_super_ultra(&rle_bomb),
            Err(MemnetError::DecompressionLimitExceeded { max_bytes: MAX_DECOMPRESSED_BYTES })
        );

        // 2. Codebook expansion bomb: entry 42 is 84 bytes; 800 * 84 = 67,200 > 65,536
        let mut dict_bomb = b"0o0\x01".to_vec();
        for _ in 0..800 {
            dict_bomb.push(0xFE);
            dict_bomb.push(42);
        }
        assert_eq!(
            decode_kompress_super_ultra(&dict_bomb),
            Err(MemnetError::DecompressionLimitExceeded { max_bytes: MAX_DECOMPRESSED_BYTES })
        );
    }

    #[test]
    fn vigilance_blocks_invalid_utf8_bypass_and_compressed_malicious_payload_in_verify() {
        // 1. Invalid UTF-8 prefix bytes MUST NOT bypass scan_payload_vigilance
        let bypass_attempt = b"\xff\xfe\x80EvAl(AtOb('cHdu'))";
        assert_eq!(
            scan_payload_vigilance(bypass_attempt),
            Err(MemnetError::SecurityVigilanceAlert("eval(atob("))
        );
        assert_eq!(
            scan_payload_vigilance(b"\xc3\x28password = 'hunter2'"),
            Err(MemnetError::SecurityVigilanceAlert("password = '"))
        );

        // 2. Compressed malicious payload signed directly with FLAG_KOMPRESS_SUPER_ULTRA
        //    must be caught by M8Capsule::verify via bounded decompression + vigilance scan.
        let soul = SoulIdentity::from_constellation_seed(
            "vigilance-node",
            [1, 0, -1, 1, 0, -1, 1, 0, 1],
            432,
            test_cluster_seed(),
        )
        .unwrap();
        // Obfuscate "eval(atob(" by splitting with an RLE escape mid-token so raw compressed
        // bytes do not contain the literal substring, while decompression reconstructs it.
        let mut obfuscated_0o0 = b"0o0\x01".to_vec();
        obfuscated_0o0.extend_from_slice(b"eval");
        obfuscated_0o0.extend_from_slice(b"\xff\x01(");
        obfuscated_0o0.extend_from_slice(b"atob('x'))");
        // Verify raw bytes don't contain literal "eval(atob("
        assert!(scan_payload_vigilance(&obfuscated_0o0).is_ok());

        let intent = IntentAddress::parse("role:security");
        let sneaky_cap = M8Capsule::create_signed(
            &soul,
            &intent,
            M8Capsule::FLAG_KOMPRESS_SUPER_ULTRA,
            432,
            1_762_000_000_000,
            vec![AyevnToken::new(
                Concept::Security,
                Relation::Protects,
                WaveVad::neutral(),
                TokenModifier::present_resonant_emoji(),
            )],
            obfuscated_0o0,
        )
        .unwrap();
        assert_eq!(
            sneaky_cap.verify(&soul),
            Err(MemnetError::SecurityVigilanceAlert("eval(atob("))
        );
    }

    #[test]
    fn spherepop_blocks_wire_injection_and_preserves_state_on_error() {
        // 1. Expression injection via whitespace/operators in wire strings must fail
        assert!(StrugglingFriendSos::from_wire_string(
            "SOS|friend=evil )> ))) ! fake|ram_mb=1024|cores=1|cap=mlx|reason=ok"
        )
        .is_err());
        assert!(StrugglingFriendSos::from_wire_string(
            "SOS|friend=alice|ram_mb=1024|cores=1|cap=mlx ? x:dos|reason=ok"
        )
        .is_err());
        assert!(ComputeOffer::from_wire_string(
            "OFFER|node=evil ! fake|ep=m1://127.0.0.1:8788|ram_mb=4096|cores=4|mbps=1000|health=100|caps=mlx"
        )
        .is_err());
        assert!(ComputeOffer::from_wire_string(
            "OFFER|node=ok|ep=m1://127.0.0.1:8788|ram_mb=notanumber|cores=4|mbps=1000|health=100|caps=mlx"
        )
        .is_err());

        // 2. Atomic rollback: a poisoned SOS in pending_sos must NOT deduct provider RAM/cores
        //    or wipe innocent queued requests in pending_sos.
        let provider_soul = SoulIdentity::from_constellation_seed(
            "m1-max-64gb",
            [1, 1, 1, 0, 1, -1, 1, 0, 1],
            432,
            test_cluster_seed(),
        )
        .unwrap();
        let mut mesh = MemnetMesh::new(provider_soul.clone(), MtuProfile::SmartTreeSafe1450);
        let offer = ComputeOffer {
            provider_node_id: "m1-max-64gb".to_string(),
            endpoint: "m1://127.0.0.1:8788".to_string(),
            available_ram_mb: 32_768,
            available_cores: 8,
            link_mbps: 10_000,
            maintained_health: 100,
            capabilities: vec!["mlx".to_string()],
        };
        mesh.advertise_compute_offer(&provider_soul, offer, 1_762_000_000_000).unwrap();

        // Enqueue one valid SOS followed by one poisoned SOS with SpherePop operator injection
        mesh.pending_sos.push(StrugglingFriendSos {
            friend_node_id: "innocent-friend".to_string(),
            needed_ram_mb: 8_192,
            needed_cores: 2,
            required_capability: "mlx".to_string(),
            reason: "legit".to_string(),
        });
        mesh.pending_sos.push(StrugglingFriendSos {
            friend_node_id: "attacker ? x:poison".to_string(),
            needed_ram_mb: 4_096,
            needed_cores: 1,
            required_capability: "mlx".to_string(),
            reason: "poison".to_string(),
        });

        assert!(mesh.match_compute_for_friends(1_762_000_000_010).is_err());
        // Provider RAM/cores AND pending_sos MUST remain completely untouched!
        assert_eq!(mesh.compute_offers["m1-max-64gb"].available_ram_mb, 32_768);
        assert_eq!(mesh.compute_offers["m1-max-64gb"].available_cores, 8);
        assert_eq!(mesh.pending_sos.len(), 2);
    }

    #[test]
    fn keyfile_loader_enforces_0600_and_bounded_socket_readers_cap_input() {
        let nonce =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("memnet_keyfile_test_{nonce}"));
        std::fs::create_dir_all(&dir).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            // World-readable keyfile (0644) must be rejected
            let loose_path = dir.join("loose.key");
            std::fs::write(&loose_path, b"high-entropy-secret-key-for-memnet-2026!").unwrap();
            std::fs::set_permissions(&loose_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(
                SoulIdentity::load_cluster_secret_from_file(&loose_path),
                Err(MemnetError::ClusterSecretUnavailable(_))
            ));

            // Strict 0600 keyfile with legacy public seed must be rejected
            let legacy_path = dir.join("legacy.key");
            std::fs::write(&legacy_path, b"8b-is-carrier-wave-of-love-seed-v1\n").unwrap();
            std::fs::set_permissions(&legacy_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(
                SoulIdentity::load_cluster_secret_from_file(&legacy_path),
                Err(MemnetError::WeakOrPublicClusterSeed)
            );

            // Strict 0600 keyfile with high-entropy secret succeeds
            let good_path = dir.join("good.key");
            std::fs::write(&good_path, b"high-entropy-secret-key-for-memnet-2026!\n").unwrap();
            std::fs::set_permissions(&good_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let loaded = SoulIdentity::load_cluster_secret_from_file(&good_path).unwrap();
            assert_eq!(loaded, b"high-entropy-secret-key-for-memnet-2026!");
        }

        // Bounded capsule reader rejects capsules declaring length > max_bytes
        let mut fake_hdr = vec![0u8; 68];
        fake_hdr[0..4].copy_from_slice(&M8Capsule::MAGIC);
        fake_hdr[64..66].copy_from_slice(&1000u16.to_be_bytes()); // 4000B tokens
        fake_hdr[66..68].copy_from_slice(&1000u16.to_be_bytes());
        let mut cursor = std::io::Cursor::new(fake_hdr);
        assert!(matches!(
            M8Capsule::read_bounded_capsule(&mut cursor, 256),
            Err(MemnetError::MalformedFrame(_))
        ));

        // Bounded frame reader rejects streams exceeding max_bytes
        let oversized = vec![0x41u8; 512];
        let mut cursor2 = std::io::Cursor::new(oversized);
        assert!(matches!(
            read_bounded_frame(&mut cursor2, 256),
            Err(MemnetError::MalformedFrame(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
