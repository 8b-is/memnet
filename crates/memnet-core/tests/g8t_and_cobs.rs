//! TDD suite for `#![no_std]` COBS + `g8t.is` Crown CRC-32 + 5 harvested `g8t.is` leaf capsules.

use memnet_core::cobs::{cobs_decode, cobs_encode, cobs_open_frame, cobs_seal_frame, crc32};
use memnet_core::g8t_candidates::{
    cobs_frame_encode_len, lora_time_on_air_us, memnet_reciprocity_eviction_rank,
    memnet_sliding_ttl_renew, memnet_station_tag_from_mac,
};

#[test]
fn g8t_crown_crc32_matches_standard_ieee_check_vector() {
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32(b""), 0x0000_0000);
}

#[test]
fn cobs_encode_decode_handles_zeros_runs_and_frame_crc_tampering() {
    let cases: &[&[u8]] = &[
        b"",
        b"\x00",
        b"\x00\x00\x00",
        b"memnet\x00circle\x00flip",
        &[0xFFu8; 254],
        &[0x00u8; 256],
    ];
    for &input in cases {
        let mut enc = [0u8; 320];
        let enc_len = cobs_encode(input, &mut enc).unwrap();
        assert!(!enc[..enc_len].contains(&0));
        assert_eq!(cobs_frame_encode_len(input) as usize, enc_len + 1);

        let mut dec = [0u8; 320];
        let dec_len = cobs_decode(&enc[..enc_len], &mut dec).unwrap();
        assert_eq!(&dec[..dec_len], input);
    }

    // Framed seal/open with trailing CRC-32 and 0x00 delimiter must reject 1-bit corruption.
    let mut wire = [0u8; 256];
    let n = cobs_seal_frame(b"router-virus-survivor\x00v2", &mut wire).unwrap();
    assert_eq!(wire[n - 1], 0x00);
    assert!(!wire[..n - 1].contains(&0x00));

    let mut out = [0u8; 256];
    let m = cobs_open_frame(&wire[..n], &mut out).unwrap();
    assert_eq!(&out[..m], b"router-virus-survivor\x00v2");

    // Corrupt 1 byte -> must fail CRC check.
    wire[5] ^= 0x01;
    assert!(cobs_open_frame(&wire[..n], &mut out).is_err());
}

#[test]
fn harvested_g8t_leaf_capsules_obey_exact_integer_invariants() {
    // 1. Sliding TTL renewal respects both base_ttl and max_ttl cap.
    assert_eq!(memnet_sliding_ttl_renew(1_000, 1_500, 1_000, 5_000), 2_500);
    assert_eq!(memnet_sliding_ttl_renew(1_000, 5_800, 1_000, 5_000), 6_000);
    assert_eq!(memnet_sliding_ttl_renew(1_000, 9_000, 1_000, 5_000), 6_000);

    // 2. Station tag from 48-bit MAC is ALWAYS in 1..=254 (never 0 or 255).
    for mac in [0u64, 1, 0xFFFF_FFFF_FFFF, 0x0011_2233_4455, 0xDEAD_BEEF_CAFE] {
        let tag = memnet_station_tag_from_mac(mac);
        assert!((1..=254).contains(&tag));
    }

    // 3. Reciprocity eviction rank: positive contributor outranks freeloader; higher hits help.
    let freeloader = memnet_reciprocity_eviction_rank(-500, 10_000, 1);
    let neutral = memnet_reciprocity_eviction_rank(0, 10_000, 1);
    let contributor = memnet_reciprocity_eviction_rank(500, 10_000, 1);
    let hot_contributor = memnet_reciprocity_eviction_rank(500, 10_000, 20);
    assert!(freeloader < neutral);
    assert!(neutral < contributor);
    assert!(contributor < hot_contributor);

    // 4. LoRa pure-integer Time-on-Air (us): SF7 125kHz 128B < SF10 125kHz 128B < SF12 125kHz 128B.
    let toa_sf7 = lora_time_on_air_us(128, 7, 125, 1);
    let toa_sf10 = lora_time_on_air_us(128, 10, 125, 1);
    let toa_sf12 = lora_time_on_air_us(128, 12, 125, 1);
    assert!(toa_sf7 > 50_000 && toa_sf7 < 400_000);
    assert!(toa_sf7 < toa_sf10);
    assert!(toa_sf10 < toa_sf12);
    // Invalid SF / BW returns 0 safely (no panic/div0).
    assert_eq!(lora_time_on_air_us(64, 4, 125, 1), 0);
    assert_eq!(lora_time_on_air_us(64, 7, 0, 1), 0);
}
