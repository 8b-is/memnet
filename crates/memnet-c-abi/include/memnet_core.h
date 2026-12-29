/*
 * memnet_core.h — #![no_std] Zero-Float C-ABI Bridge for MemNet
 *
 * Canonical repo: https://git.8s.is/8b-is/memnet
 * Verified leaf integer capsules: https://g8t.is (pinned in g8t.lock.toml)
 *
 * Targets: ESP32-C3 / C6 (riscv32imafc-unknown-none-elf), ARM Cortex-M / AArch64,
 * Arduino C/C++, and bare-metal firmware. Zero floats, zero heap allocation required
 * for all C-ABI functions declared below.
 */

#ifndef MEMNET_CORE_H
#define MEMNET_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- g8t.is Verified Crown Integer Capsules ---- */

/* g8t.is Crown crc32 (id: 075e67d06ade2f4d8c620e43d169fa82) */
uint32_t memnet_crc32(const uint8_t *data, size_t len);

/* g8t.is Crown splitmix64 (id: ba8b4fd5d497648ef48e1c303b5e1ac1) */
uint64_t memnet_splitmix64(uint64_t x);

/* g8t.is Crown clamp_i64 (id: df236abba949ddd4b1863f1415fe682c) */
int64_t memnet_clamp_i64(int64_t v, int64_t lo, int64_t hi);

/* g8t.is Crown ospop_dolma_bloom_probe_mask_u64 (id: 9f7647738fd0c71d65febc4fc7227fe2) */
uint64_t memnet_bloom_probe_mask_u64(uint64_t h1, uint64_t h2);

/* g8t.is Crown ilog2_1p_q4 (id: 539985bf48ce0e5110f9f306d45aef8c) */
uint8_t memnet_ilog2_1p_q4(uint64_t v);

/* ---- BLAKE3 Content Hashing ---- */

/* Computes 32-byte BLAKE3 hash into out_32. Returns 0 on success, -1 on null pointer. */
int32_t memnet_blake3_hash(const uint8_t *data, size_t len, uint8_t *out_32);

/* ---- COBS + CRC-32 Framed Serial / LoRa / ESP-NOW Codec ---- */

/*
 * Seals `payload[0..payload_len]` with a 4-byte IEEE CRC-32 trailer, COBS-encodes it,
 * and appends a trailing `0x00` packet delimiter into `out[0..out_cap]`.
 * Returns encoded byte count (> 0) on success, or negative error code on failure.
 */
int32_t memnet_cobs_seal_frame(
    const uint8_t *payload,
    size_t payload_len,
    uint8_t *out,
    size_t out_cap
);

/*
 * Decodes a `0x00`-terminated COBS frame and verifies its trailing IEEE CRC-32.
 * Writes raw payload into `out[0..out_cap]`.
 * Returns decoded byte count (>= 0) on success, or negative error code on corruption/bounds error.
 */
int32_t memnet_cobs_open_frame(
    const uint8_t *frame,
    size_t frame_len,
    uint8_t *out,
    size_t out_cap
);

/* ---- Harvested MemNet Leaf Integer Helpers ---- */

/* Deterministic non-zero 1..=254 neighbor station tag derived from 48-bit MAC. */
uint8_t memnet_station_tag_from_mac(uint64_t mac48);

/* Sliding read-renewing cache TTL: min(now_ms + base_ttl_ms, created_ms + max_ttl_ms). */
uint64_t memnet_sliding_ttl_renew(
    uint64_t created_ms,
    uint64_t now_ms,
    uint64_t base_ttl_ms,
    uint64_t max_ttl_ms
);

/* Pure-integer Semtech SX126x/SX127x LoRa Time-on-Air estimate in microseconds (0 on invalid params). */
uint32_t memnet_lora_time_on_air_us(
    uint32_t payload_bytes,
    uint8_t sf,
    uint8_t bw_khz,
    uint8_t cr_denom_minus_4
);

#ifdef __cplusplus
}
#endif

#endif /* MEMNET_CORE_H */
