# MemNet Core Architecture (`crates/memnet-core`)

> **Canonical repository:** `https://git.8s.is/8b-is/memnet` (mirrored to GitHub)
> **Verified leaf integer capsules:** `https://g8t.is` (pinned in [`g8t.lock.toml`](../g8t.lock.toml))

MemNet is a **sovereign neighbor-to-neighbor mesh protocol** built around one concrete invariant:

> **If a global router virus or ISP outage cuts the internet tomorrow, neighboring devices still find each other over whatever physical medium works — Ethernet, Wi-Fi, ESP-NOW, LoRa, BLE, USB/Serial, acoustic chirps, or optical light — share resources with peers who contribute back, cache hashed data with read-renewing TTLs, and protect messages with Circle-aware flipping encryption.**

---

## 1. Crate Structure & Hard Constraints

`crates/memnet-core` is a standalone, portable core crate designed to compile identically across:
- **AyeOS** bare-metal Ring-0 (`x86_64-unknown-none`, `aarch64-unknown-none-softfloat`)
- **ESP32-C3 / C6 / RISC-V & ARM microcontrollers** (`riscv32imafc-unknown-none-elf`, Arduino C-ABI bridge planned)
- **Desktop / Server daemons** (`memnetd` on Linux, Windows, macOS)

Hard engineering invariants enforced at compile time:
- `#![no_std]` (`extern crate alloc;`, zero OS or runtime dependencies)
- `#![forbid(unsafe_code)]`
- `#![deny(clippy::float_arithmetic)]` (exact integers, reduced `p/q` rationals `RationalPQ`, balanced ternary `Trit`, and fixed-point `Q4`/`Q15`/`Q16`/`Q30` only)
- **Zero external crate dependencies** (pure-Rust constant-time BLAKE3 + X25519 built in)
- **`g8t.is` leaf convergence:** leaf integer kernels are pinned to hardware-verified `g8t.is` Crowns in [`g8t.lock.toml`](../g8t.lock.toml) with portable `#![no_std]` fallback oracles. All `g8t.is` wins and nominations remain strictly `advisory_only = true` and `authorizes_device_install = false`.

---

## 2. Core Protocol Subsystems

| Module | Role | Key Guarantees |
| --- | --- | --- |
| `blake3_xof` | Constant-time BLAKE3 hash, keyed MAC, KDF, XOF stream | Constant-time `ct_eq`, `ct_is_all_zero`, zero external deps |
| `x25519_pure` | Pure-Rust RFC 7748 X25519 ECDH | Rejects low-order / all-zero shared secrets |
| `replay` | `ReplayWindow64` 64-packet sliding anti-replay window | Strict check-before-commit discipline |
| `subway` / `subway_dns` | Fixed `64B` (`0x8B`) covert frames & DNS tunnel | Pins `g8t.is` Crown `splitmix64` |
| `flip_router` | `128B` uniform 7-hop per-hop flipping router | Re-encrypts outer envelope on every hop; hides route length |
| `circle_flip` | Circle-aware flipping encryption (`5c 0f`) | Outer link-key flip hides inner author & nonce; any downstream Circle member decrypts via `CircleKeyRing` with monotonic revocation floor + blinded 8B `circle_hint`; `64B`-friendly `ChunkManifest` multi-chunk sealing |
| `resource_exchange` / `community_lifeline` / `reciprocity` | Verified-exposure priority & anti-free-rider loop | Exposing verified resources (`P0..P3`) earns priority; bluffs and free-riders drop to `P3` / throttle; separate credit/debit dedup rings + zero-unit guard; unconditional `1/100` (`1%`) emergency `LifelineControl` floor; pins `g8t.is` Crown `clamp_i64` |
| `memnet_cache` | BLAKE3 content-addressed mesh cache | Read-renewing sliding TTL (`min(now + base_ttl, created + max_ttl)`); rejects hash poisoning (`HashMismatch`); duplicate-`put` anti-gaming guard; reciprocity-aware LRU eviction; `pinned` protection; 64-bit `HAVE_HASH` Bloom via `g8t.is` Crown `ospop_dolma_bloom_probe_mask_u64` |
| `transport` | Pluggable `#![no_std]` `MemNetLink` trait | Unified `TransportMedium` (`EthernetL2`, `WifiAction`, `EspNow`, `LoRa`, `Ble`, `UsbSerial`, `AcousticChirp`, `OpticalLight`, `UdpWan`), pure-integer `LinkMetrics::score_q16` via `g8t.is` Crown `ilog2_1p_q4`, automatic router-independent failover |

---

## 3. Router-Virus Survival & Multi-Medium Failover

```text
  [Author Node] ──(CircleFlipCar 128B)──▶ [Relay A] ──(outer flip)──▶ [Relay B] ──▶ [Circle Member C]
                                            │                           │
        WAN / ISP Router DEAD (virus) ──────X                           │
        Automatic Failover via MemNetLink:                              ▼
          Ethernet L2 (0x88B5) / Wi-Fi Action / ESP-NOW / LoRa /    Outer hop MAC verified;
          BLE / USB-Serial / Acoustic Chirp / Optical Light         Relay CANNOT read inner body;
                                                                    C matches blinded circle_hint
                                                                    and decrypts with CircleKey!
```

1. **No router required:** 8 of the 9 `TransportMedium` variants have `requires_internet_router() == false`. Only `UdpWan` depends on an IP router.
2. **Relay blindness + Circle reach:** Each intermediate hop decrypts only its outer pairwise-link layer, verifies the outer MAC, decrements TTL, re-encrypts (`flip_forward_v2`) under the next neighbor's link key, and forwards. Only a node holding the Circle key with `epoch >= min_epoch` (never revoked) can decrypt the inner envelope — whether 1 hop or 7 hops downstream.
3. **Cache persistence while popular:** Hashed chunks cached along the path automatically renew their TTL on verified reads (`get_and_renew`) up to a hard `max_ttl_ms` cap, while stale unpopular chunks evict first and free-riders' cached items evict before contributors' items.

---

## 4. Platform Roadmap (`[VERIFIED]` vs `[PROPOSED]`)

| Layer / Platform | Status | Notes |
| --- | --- | --- |
| `crates/memnet-core` protocol core (`#![no_std]`, zero-float, zero-unsafe) | `[VERIFIED]` | Tested on host and compiled bare-metal for `x86_64-unknown-none`, `aarch64-unknown-none-softfloat`, and `riscv32imafc-unknown-none-elf` |
| `crates/memnetd` cross-platform neighbor daemon (`UDP`, `L2 0x8B08` codec, `COBS` serial, zero-float Acoustic BFSK & Optical OOK modems, `demo-survival` CLI) | `[VERIFIED]` | Zero-float, zero-unsafe, zero external deps; cross-checked for Linux (`gnu` + static `musl` + `aarch64`) and Windows (`x86_64-pc-windows-gnu`) |
| `crates/memnet-c-abi` ESP32 / Arduino C-ABI `staticlib` + `memnet_core.h` + `.ino` sketch | `[VERIFIED]` | Compiles `#![no_std]` on `riscv32imafc-unknown-none-elf` (ESP32-C3/C6) + host C-ABI tests |
| Root `memnet` crate + Node/Python `SoulSig` SDKs (fail-closed seed validation) | `[VERIFIED]` | Cross-language interop + legacy public seed rejection verified |
| `g8t.is` Crown pinning (`splitmix64`, `clamp_i64`, `ospop_dolma_bloom_probe_mask_u64`, `ilog2_1p_q4`, `crc32`) | `[VERIFIED]` | 5 Crowns pinned with BLAKE3 equivalence digests in `g8t.lock.toml` |
| 5 harvested `g8t.is` leaf integer capsules (`crates/memnet-core/src/g8t_candidates.rs`) | `[VERIFIED LOCALLY]` | Ready to publish to `https://g8t.is` once `id1.is` Bearer verification endpoint is reachable |
| AyeOS Ring-0 live wiring (`ayeos-kernel` `memnet_exchange`, `memnet_subway`, `memnet_circle_cache`) | `[VERIFIED IN AYEOS WORKTREE]` | Wired on `agy/memnet-core-phase1` (bare-metal `x86_64` verified; awaiting owner review for fleet rollout) |
| Physical NIC raw sockets (`AF_PACKET`/WinTUN/utun), ESP-NOW/SX1262 radio HAL, physical speaker/mic & LED/camera I/O | `[PROPOSED]` | Next hardware-driver layer plugging directly into `memnet_core::transport::MemNetLink` and Joe Miller's RF framing guidance |
