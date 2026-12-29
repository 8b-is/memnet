//! Harvested pure-Rust `#![no_std]` zero-float leaf integer capsules prepared
//! for `g8t.is` verification & publication once `id1.is` Bearer auth is active.
//!
//! Every routine in this module:
//! - uses strictly bounded integer arithmetic (zero floats, zero heap allocation,
//!   zero `unsafe`, zero panics on any input),
//! - matches an exact `g8t.is` pin signature,
//! - is documented in `g8t.lock.toml` with deterministic units and boundary vectors.

/// Exact cache eviction retention rank (`(i64,u64,u32)->u64`).
///
/// Higher score means **retain longer**; lowest score evicts first.
/// Combines signed reciprocity balance (`balance` clamped to `[-1_000_000, +1_000_000]`),
/// read hit count (`read_hits`), and recency (`age_ms` penalty) in pure integer math.
#[must_use]
pub const fn memnet_reciprocity_eviction_rank(balance: i64, age_ms: u64, read_hits: u32) -> u64 {
    let clamped_bal = if balance < -1_000_000 {
        -1_000_000i64
    } else if balance > 1_000_000 {
        1_000_000i64
    } else {
        balance
    };
    // Shift signed balance into non-negative domain [0 ..= 2_000_000].
    let bal_score = (clamped_bal + 1_000_000) as u64;
    let hit_bonus = (read_hits as u64).saturating_mul(50_000);
    let age_penalty = age_ms / 1_000;
    bal_score.saturating_add(hit_bonus).saturating_sub(age_penalty)
}

/// Bounded sliding read-renewing TTL (`(u64,u64,u64,u64)->u64`).
///
/// Computes `min(now_ms.saturating_add(base_ttl_ms), created_ms.saturating_add(max_ttl_ms))`
/// so popular cached chunks stay alive on reads without ever exceeding their hard cap.
#[must_use]
pub const fn memnet_sliding_ttl_renew(
    created_ms: u64,
    now_ms: u64,
    base_ttl_ms: u64,
    max_ttl_ms: u64,
) -> u64 {
    let renewed = now_ms.saturating_add(base_ttl_ms);
    let hard_cap = created_ms.saturating_add(max_ttl_ms);
    if renewed < hard_cap {
        renewed
    } else {
        hard_cap
    }
}

/// Deterministic non-zero `1..=254` neighbor station tag from a 48-bit MAC (`(u64)->u8`).
///
/// Mixes the lower 48 bits via SplitMix64 avalanche and folds into `1..=254`
/// (reserving `0` and `255` for invalid/broadcast).
#[must_use]
pub const fn memnet_station_tag_from_mac(mac48: u64) -> u8 {
    let mut z = (mac48 & 0x0000_FFFF_FFFF_FFFF).wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    ((z % 254) as u8) + 1
}

/// Exact COBS wire frame length including trailing `0x00` delimiter (`(&[u8])->u32`).
///
/// Counts exact code bytes emitted without allocating any output buffer.
#[must_use]
pub const fn cobs_frame_encode_len(data: &[u8]) -> u32 {
    let mut out_len: u64 = 1; // Initial code byte.
    let mut code: u8 = 1;
    let mut i: usize = 0;
    while i < data.len() {
        if data[i] == 0 {
            out_len += 1;
            code = 1;
        } else {
            out_len += 1;
            code += 1;
            if code == 0xFF {
                out_len += 1;
                code = 1;
            }
        }
        i += 1;
    }
    // Add 1 byte for trailing 0x00 packet delimiter.
    let total = out_len + 1;
    if total > u32::MAX as u64 {
        u32::MAX
    } else {
        total as u32
    }
}

/// Pure-integer Semtech SX126x/SX127x LoRa Time-on-Air estimate in microseconds
/// (`(u32,u8,u8,u8)->u32`).
///
/// Inputs:
/// - `payload_bytes`: LoRa MAC payload length (`0..=255`)
/// - `sf`: spreading factor (`5..=12`)
/// - `bw_khz`: bandwidth in kHz (`125`, `250`, or `500`; any non-zero `bw_khz` accepted)
/// - `cr_denom_minus_4`: coding rate denominator minus 4 (`1..=4` for CR `4/5..4/8`)
///
/// Assumes standard explicit header, CRC enabled, 8-symbol preamble, and automatic
/// low-data-rate optimization (LDRO) when symbol duration `>= 16_000 us`.
/// Returns `0` on invalid parameters (zero panic / zero division).
#[must_use]
pub const fn lora_time_on_air_us(
    payload_bytes: u32,
    sf: u8,
    bw_khz: u8,
    cr_denom_minus_4: u8,
) -> u32 {
    if sf < 5 || sf > 12 || bw_khz == 0 || cr_denom_minus_4 < 1 || cr_denom_minus_4 > 4 {
        return 0;
    }
    // Symbol duration rounded UP (ceil, never truncated down — per RF compliance):
    // T_sym_us = ceil((2^SF * 1000) / bw_khz)
    let bw = bw_khz as u64;
    let sym_us: u64 = ((1u64 << sf) * 1_000).div_ceil(bw);
    let de: u64 = if sym_us >= 16_000 { 1 } else { 0 };

    // Preamble = 8 + 4.25 = 12.25 symbols -> ceil((49 * sym_us) / 4)
    let preamble_us: u64 = (49 * sym_us).div_ceil(4);

    // Semtech payload symbol count:
    // n_payload = 8 + max(ceil((8*PL - 4*SF + 28 + 16) / (4*(SF - 2*DE))) * (CR + 4), 0)
    let numerator: i64 = (8 * (payload_bytes as i64)) - (4 * (sf as i64)) + 44;
    let denom: i64 = 4 * ((sf as i64) - 2 * (de as i64));
    let payload_syms: u64 = if numerator <= 0 || denom <= 0 {
        8
    } else {
        let blocks = ((numerator + denom - 1) / denom) as u64;
        8 + blocks * (4 + cr_denom_minus_4 as u64)
    };

    let total_us = preamble_us.saturating_add(payload_syms.saturating_mul(sym_us));
    if total_us > u32::MAX as u64 {
        u32::MAX
    } else {
        total_us as u32
    }
}

/// Branchless-friendly Russian-peasant multiplication in `GF(2^8)` with primitive
/// polynomial `x^8 + x^4 + x^3 + x^2 + 1` (`0x11D`) (`(u8,u8)->u8`).
///
/// Harvested `g8t.is` Candidate #6 (exhaustively checkable across all `65,536` `(u8, u8)` inputs).
#[must_use]
pub const fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc: u8 = 0;
    let mut i: u8 = 0;
    while i < 8 {
        if (b & 1) != 0 {
            acc ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1D;
        }
        b >>= 1;
        i += 1;
    }
    acc
}
