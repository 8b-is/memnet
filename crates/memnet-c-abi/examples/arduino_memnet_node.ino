/*
 * arduino_memnet_node.ino — Minimal ESP32 / Arduino MemNet Neighbor Node Example
 *
 * Links against `libmemnet_c_abi.a` (compiled via:
 *   cargo build --release -p memnet-c-abi --target riscv32imafc-unknown-none-elf)
 * and speaks COBS + CRC-32 framed MemNet packets over Hardware Serial / USB-UART,
 * ESP-NOW, or LoRa with zero floating-point arithmetic.
 */

#include <Arduino.h>
#include "memnet_core.h"

static uint8_t rx_wire[300];
static size_t rx_pos = 0;
static uint8_t local_station = 1;

void setup() {
  Serial.begin(115200);

  /* Derive deterministic 1..=254 MemNet station tag from chip MAC / ID. */
  uint64_t mac48 = 0x028B15000001ULL;
  local_station = memnet_station_tag_from_mac(mac48);

  /* Compute pure-integer LoRa SF7 125kHz CR4/5 airtime budget for a 128B CircleFlip car. */
  uint32_t toa_us = memnet_lora_time_on_air_us(128, 7, 125, 1);

  /* Send an initial COBS + CRC-32 framed neighbor beacon over Serial. */
  const uint8_t beacon[16] = {
    0x5C, 0x0F, local_station, 0x01,
    'M', 'E', 'M', 'N', 'E', 'T', '-', 'E', 'S', 'P', '3', '2'
  };
  uint8_t tx_wire[64];
  int32_t tx_len = memnet_cobs_seal_frame(beacon, sizeof(beacon), tx_wire, sizeof(tx_wire));
  if (tx_len > 0) {
    Serial.write(tx_wire, (size_t)tx_len);
  }
  (void)toa_us;
}

void loop() {
  while (Serial.available() > 0) {
    uint8_t b = (uint8_t)Serial.read();
    if (rx_pos < sizeof(rx_wire)) {
      rx_wire[rx_pos++] = b;
    } else {
      rx_pos = 0; /* Bounded drop on runaway line noise. */
      continue;
    }

    if (b == 0x00) {
      uint8_t decoded[256];
      int32_t n = memnet_cobs_open_frame(rx_wire, rx_pos, decoded, sizeof(decoded));
      rx_pos = 0;
      if (n > 0) {
        /* Compute BLAKE3 content hash of received neighbor payload (zero floats). */
        uint8_t hash32[32];
        if (memnet_blake3_hash(decoded, (size_t)n, hash32) == 0) {
          /* Ready to index in local HAVE_HASH Bloom or forward over ESP-NOW / LoRa. */
          uint64_t h1 = 0, h2 = 0;
          for (int i = 0; i < 8; ++i) {
            h1 |= ((uint64_t)hash32[i]) << (i * 8);
            h2 |= ((uint64_t)hash32[i + 8]) << (i * 8);
          }
          uint64_t bloom_mask = memnet_bloom_probe_mask_u64(h1, h2);
          (void)bloom_mask;
        }
      }
    }
  }
}
