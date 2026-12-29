//! Pinned `g8t.is` hardware-verified pure-Rust zero-float Crown leaf capsules.
//!
//! Available in strictly zero-alloc `#![no_std]` builds (`default-features = false`)
//! so even 2 KB RAM microcontrollers (Arduino, ESP32, bare-metal Ring-0) share
//! bit-identical kernels with AyeOS and `memnetd`.
//!
//! Governance: all `g8t.is` wins and nominations remain `advisory_only = true`
//! and `authorizes_device_install = false` (see `g8t.lock.toml`).

pub use crate::cobs::crc32;
pub use crate::transport::ilog2_1p_q4;

/// `g8t.is` Crown `splitmix64` (`(u64)->u64`, `id: ba8b4fd5d497648ef48e1c303b5e1ac1`,
/// `boundary_digest_blake3: e7ca2abe29d8de8610035d53e3721469496b919c2c6cce959b8793c92ee53594`).
#[must_use]
pub const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// `g8t.is` Crown `clamp_i64` (`(i64,i64,i64)->i64`, `id: df236abba949ddd4b1863f1415fe682c`,
/// `boundary_digest_blake3: be0e3fdff056d6e1383cdcfefb1cb0cd0b15678159b4f9a527f15d761645c133`).
#[must_use]
pub const fn clamp_i64(v: i64, lo: i64, hi: i64) -> i64 {
    if v < lo {
        lo
    } else if v > hi {
        hi
    } else {
        v
    }
}

/// `g8t.is` Crown `ospop_dolma_bloom_probe_mask_u64` (`(u64,u64)->u64`,
/// `id: 9f7647738fd0c71d65febc4fc7227fe2`,
/// `boundary_digest_blake3: 3099feecbb85919111864ce0ffd41c54c2fd7e39b52f46e518b2b4eaba1f7da4`).
#[must_use]
pub const fn ospop_dolma_bloom_probe_mask_u64(h1: u64, h2: u64) -> u64 {
    let mut mask = 0u64;
    let mut i = 0u64;
    while i < 4 {
        let bit = h1.wrapping_add(i.wrapping_mul(h2)) & 63;
        mask |= 1u64 << bit;
        i += 1;
    }
    mask
}
