//! `#![no_std]` zero-float C-ABI bridge for ESP32, Arduino, and bare-metal C/C++ MemNet nodes.
//!
//! All implementations delegate directly to pure `#![no_std]` zero-float
//! `memnet_core` kernels and pinned `g8t.is` Crown capsules.

#![no_std]
#![deny(clippy::float_arithmetic)]

#[cfg(not(target_os = "none"))]
extern crate std;

#[cfg(target_os = "none")]
#[panic_handler]
fn memnet_baremetal_panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

use core::slice;

/// `g8t.is` Crown `crc32` (`075e67d06ade2f4d8c620e43d169fa82`).
/// Returns `0` if `data` is null and `len > 0`.
///
/// # Safety
/// If `len > 0`, `data` must be valid for reads of `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn memnet_crc32(data: *const u8, len: usize) -> u32 {
    if len == 0 {
        return memnet_core::cobs::crc32(&[]);
    }
    if data.is_null() {
        return 0;
    }
    // SAFETY: Caller passed non-null pointer valid for `len` bytes per C-ABI contract.
    let bytes = unsafe { slice::from_raw_parts(data, len) };
    memnet_core::cobs::crc32(bytes)
}

/// `g8t.is` Crown `splitmix64` (`ba8b4fd5d497648ef48e1c303b5e1ac1`).
#[no_mangle]
pub extern "C" fn memnet_splitmix64(x: u64) -> u64 {
    memnet_core::crowns::splitmix64(x)
}

/// `g8t.is` Crown `clamp_i64` (`df236abba949ddd4b1863f1415fe682c`).
#[no_mangle]
pub extern "C" fn memnet_clamp_i64(v: i64, lo: i64, hi: i64) -> i64 {
    memnet_core::crowns::clamp_i64(v, lo, hi)
}

/// `g8t.is` Crown `ospop_dolma_bloom_probe_mask_u64` (`9f7647738fd0c71d65febc4fc7227fe2`).
#[no_mangle]
pub extern "C" fn memnet_bloom_probe_mask_u64(h1: u64, h2: u64) -> u64 {
    memnet_core::crowns::ospop_dolma_bloom_probe_mask_u64(h1, h2)
}

/// `g8t.is` Crown `ilog2_1p_q4` (`539985bf48ce0e5110f9f306d45aef8c`).
#[no_mangle]
pub extern "C" fn memnet_ilog2_1p_q4(v: u64) -> u8 {
    memnet_core::transport::ilog2_1p_q4(v)
}

/// Compute 32-byte BLAKE3 digest into `out_32`. Returns `0` on success, `-1` on invalid pointer.
///
/// # Safety
/// `out_32` must be valid for writes of 32 bytes; if `len > 0`, `data` must be valid for reads of `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn memnet_blake3_hash(data: *const u8, len: usize, out_32: *mut u8) -> i32 {
    if out_32.is_null() || (len > 0 && data.is_null()) {
        return -1;
    }
    let input = if len == 0 {
        &[][..]
    } else {
        // SAFETY: Non-null pointer valid for `len` bytes per C-ABI contract.
        unsafe { slice::from_raw_parts(data, len) }
    };
    let digest = memnet_core::blake3_xof::hash(input);
    // SAFETY: Non-null pointer valid for 32 writable bytes per C-ABI contract.
    let out = unsafe { slice::from_raw_parts_mut(out_32, 32) };
    out.copy_from_slice(&digest);
    0
}

/// Seal `payload` with IEEE CRC-32 + COBS + `0x00` delimiter into `out`.
/// Returns encoded byte count (`> 0`) on success, or negative error code on failure.
///
/// # Safety
/// `out` must be valid for writes of `out_cap` bytes; if `payload_len > 0`, `payload` must be valid for reads of `payload_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn memnet_cobs_seal_frame(
    payload: *const u8,
    payload_len: usize,
    out: *mut u8,
    out_cap: usize,
) -> i32 {
    if out.is_null() || out_cap == 0 || (payload_len > 0 && payload.is_null()) {
        return -1;
    }
    let input = if payload_len == 0 {
        &[][..]
    } else {
        // SAFETY: Non-null pointer valid for `payload_len` bytes per C-ABI contract.
        unsafe { slice::from_raw_parts(payload, payload_len) }
    };
    // SAFETY: Non-null pointer valid for `out_cap` writable bytes per C-ABI contract.
    let dst = unsafe { slice::from_raw_parts_mut(out, out_cap) };
    match memnet_core::cobs::cobs_seal_frame(input, dst) {
        Ok(n) if n <= i32::MAX as usize => n as i32,
        _ => -2,
    }
}

/// Open a `0x00`-terminated COBS + CRC-32 frame into `out`.
/// Returns decoded byte count (`>= 0`) on success, or negative error code on corruption/bounds error.
///
/// # Safety
/// `frame` must be valid for reads of `frame_len` bytes; if `out_cap > 0`, `out` must be valid for writes of `out_cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn memnet_cobs_open_frame(
    frame: *const u8,
    frame_len: usize,
    out: *mut u8,
    out_cap: usize,
) -> i32 {
    if frame.is_null() || frame_len == 0 || (out_cap > 0 && out.is_null()) {
        return -1;
    }
    // SAFETY: Non-null pointer valid for `frame_len` bytes per C-ABI contract.
    let wire = unsafe { slice::from_raw_parts(frame, frame_len) };
    let dst = if out_cap == 0 {
        &mut [][..]
    } else {
        // SAFETY: Non-null pointer valid for `out_cap` writable bytes per C-ABI contract.
        unsafe { slice::from_raw_parts_mut(out, out_cap) }
    };
    match memnet_core::cobs::cobs_open_frame(wire, dst) {
        Ok(n) if n <= i32::MAX as usize => n as i32,
        Err(memnet_core::cobs::CobsError::CrcMismatch) => -3,
        Err(memnet_core::cobs::CobsError::OutputTooSmall) => -2,
        _ => -4,
    }
}

/// Deterministic `1..=254` neighbor station tag from 48-bit MAC.
#[no_mangle]
pub extern "C" fn memnet_station_tag_from_mac(mac48: u64) -> u8 {
    memnet_core::g8t_candidates::memnet_station_tag_from_mac(mac48)
}

/// Sliding read-renewing TTL clamp: `min(now + base_ttl, created + max_ttl)`.
#[no_mangle]
pub extern "C" fn memnet_sliding_ttl_renew(
    created_ms: u64,
    now_ms: u64,
    base_ttl_ms: u64,
    max_ttl_ms: u64,
) -> u64 {
    memnet_core::g8t_candidates::memnet_sliding_ttl_renew(
        created_ms,
        now_ms,
        base_ttl_ms,
        max_ttl_ms,
    )
}

/// Pure-integer LoRa Time-on-Air estimate in microseconds (`0` on invalid parameters).
#[no_mangle]
pub extern "C" fn memnet_lora_time_on_air_us(
    payload_bytes: u32,
    sf: u8,
    bw_khz: u8,
    cr_denom_minus_4: u8,
) -> u32 {
    memnet_core::g8t_candidates::lora_time_on_air_us(payload_bytes, sf, bw_khz, cr_denom_minus_4)
}
