//! TDD tests for `memnet-c-abi` ESP32 / Arduino C-ABI functions.

use memnet_c_abi::{
    memnet_blake3_hash, memnet_bloom_probe_mask_u64, memnet_clamp_i64, memnet_cobs_open_frame,
    memnet_cobs_seal_frame, memnet_crc32, memnet_ilog2_1p_q4, memnet_lora_time_on_air_us,
    memnet_sliding_ttl_renew, memnet_splitmix64, memnet_station_tag_from_mac,
};

#[test]
fn c_abi_g8t_crowns_and_hashes_match_rust_core() {
    let data = b"123456789";
    assert_eq!(unsafe { memnet_crc32(data.as_ptr(), data.len()) }, 0xCBF4_3926);
    assert_eq!(unsafe { memnet_crc32(core::ptr::null(), 10) }, 0);

    assert_eq!(memnet_clamp_i64(500, -10, 100), 100);
    assert_eq!(memnet_ilog2_1p_q4(1), 16);
    assert_eq!(memnet_splitmix64(0), memnet_core::crowns::splitmix64(0));
    assert_eq!(
        memnet_bloom_probe_mask_u64(0x1234, 0x5678).count_ones(),
        memnet_core::crowns::ospop_dolma_bloom_probe_mask_u64(0x1234, 0x5678).count_ones()
    );

    let mut digest = [0u8; 32];
    assert_eq!(unsafe { memnet_blake3_hash(data.as_ptr(), data.len(), digest.as_mut_ptr()) }, 0);
    assert_eq!(digest, memnet_core::blake3_xof::hash(data));
    // Null output pointer fails closed with -1.
    assert_eq!(unsafe { memnet_blake3_hash(data.as_ptr(), data.len(), core::ptr::null_mut()) }, -1);
}

#[test]
fn c_abi_cobs_frame_seal_open_and_lora_helpers_work_and_fail_closed() {
    let msg = b"esp32\x00lora\x00memnet";
    let mut wire = [0u8; 64];
    let n =
        unsafe { memnet_cobs_seal_frame(msg.as_ptr(), msg.len(), wire.as_mut_ptr(), wire.len()) };
    assert!(n > 0);

    let mut out = [0u8; 64];
    let m =
        unsafe { memnet_cobs_open_frame(wire.as_ptr(), n as usize, out.as_mut_ptr(), out.len()) };
    assert_eq!(m, msg.len() as i32);
    assert_eq!(&out[..m as usize], msg);

    // Undersized output buffer or corrupted wire fails closed (< 0).
    assert!(unsafe { memnet_cobs_open_frame(wire.as_ptr(), n as usize, out.as_mut_ptr(), 4) } < 0);
    wire[2] ^= 0xFF;
    assert!(
        unsafe { memnet_cobs_open_frame(wire.as_ptr(), n as usize, out.as_mut_ptr(), out.len()) }
            < 0
    );

    let tag = memnet_station_tag_from_mac(0xAA_BB_CC_DD_EE_FF);
    assert!((1..=254).contains(&tag));
    assert_eq!(memnet_sliding_ttl_renew(100, 250, 500, 1000), 750);
    assert!(memnet_lora_time_on_air_us(64, 7, 125, 1) > 0);
}
