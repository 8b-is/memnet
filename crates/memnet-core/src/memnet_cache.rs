//! **MemNet Content-Addressed In-Network Cache (`MemNetCache`)**
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, `#![deny(clippy::float_arithmetic)]`).
//!
//! Turns every MemNet neighbor into a self-healing, bounded living memory:
//! - **Content-addressed by `BLAKE3-256(bytes)`:** Untrusted relays verify every chunk's hash
//!   before storing (`CacheError::HashMismatch` on poisoning), and can cache/serve Circle
//!   ciphertext blindly without holding any Circle decryption key.
//! - **Sliding read-renewing TTL:** Every live neighbor read refreshes `expires_ms = now + base_ttl`
//!   (optionally capped by `max_ttl_ms`, or unbounded sliding when `max_ttl_ms == 0` while hot
//!   within the storage budget). Cold unread blobs expire naturally; popular or emergency Circle
//!   data survives across neighbors even when the original publisher and the internet are offline.
//! - **Reciprocity-aware eviction:** When full, expires dead entries first, then evicts non-pinned
//!   entries starting with the lowest [`ReciprocityEngine::cache_eviction_rank`] originator and
//!   oldest `last_read_ms` (LRU).
//! - **64-bit `HAVE_HASH` neighbor Bloom summary:** Uses pinned `g8t.is` Crown
//!   `ospop_dolma_bloom_probe_mask_u64` (`9f7647738fd0c71d65febc4fc7227fe2`) so neighbors can
//!   advertise cached hashes inside compact 10-byte Subway reach whispers or DTN sync beacons.

#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

use alloc::vec::Vec;

use crate::blake3_xof::{ct_eq, hash};
use crate::reciprocity::ReciprocityEngine;

/// Pinned `g8t.is` crown capsule `ospop_dolma_bloom_probe_mask_u64`
/// (`id=9f7647738fd0c71d65febc4fc7227fe2`, `evidence_level=sample_and_boundary80`,
/// `0` counterexamples, 11 x86_64 instructions).
#[inline]
#[must_use]
pub const fn ospop_dolma_bloom_probe_mask_u64(h1: u64, h2_odd: u64) -> u64 {
    let s = h2_odd | 1;
    let b0 = h1 & 63;
    let b1 = h1.wrapping_add(s) & 63;
    let b2 = h1.wrapping_add(s.wrapping_mul(2)) & 63;
    let b3 = h1.wrapping_add(s.wrapping_mul(3)) & 63;
    (1u64 << b0) | (1u64 << b1) | (1u64 << b2) | (1u64 << b3)
}

/// Hard configuration bounds for [`MemNetCache`] (C64 discipline).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheConfig {
    pub max_entries: usize,
    pub max_bytes: usize,
    pub default_ttl_ms: u64,
    /// `0` means unbounded sliding renewal while hot & within quota.
    pub max_ttl_ms: u64,
}

/// Insertion parameters for one content-addressed blob.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CachePutParams {
    /// If `Some(h)`, the cache verifies `BLAKE3(data) == h` before accepting.
    pub expected_hash: Option<[u8; 32]>,
    pub origin_peer: [u8; 32],
    /// `0` uses `CacheConfig::default_ttl_ms`.
    pub base_ttl_ms: u64,
    /// `0` uses `CacheConfig::max_ttl_ms` (`0` = unbounded sliding while hot).
    pub max_ttl_ms: u64,
    /// Pinned entries (e.g. owner's own Circles or lifeline docs) never expire or auto-evict.
    pub pinned: bool,
}

/// Fail-closed cache insertion errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheError {
    EmptyData,
    TooLargeForQuota,
    HashMismatch,
    FullWithPinnedEntries,
}

/// Result returned on a live cache read hit (triggers TTL renewal and credit accounting).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheReadHit<'a> {
    pub hash: [u8; 32],
    pub data: &'a [u8],
    pub read_hits: u64,
    pub new_expires_ms: u64,
    pub bytes_served: u64,
}

#[derive(Clone, Debug)]
struct CacheEntry {
    hash: [u8; 32],
    data: Vec<u8>,
    origin_peer: [u8; 32],
    created_ms: u64,
    last_read_ms: u64,
    base_ttl_ms: u64,
    max_ttl_ms: u64,
    expires_ms: u64,
    read_hits: u64,
    pinned: bool,
}

impl CacheEntry {
    const fn is_expired(&self, now_ms: u64) -> bool {
        !self.pinned && now_ms >= self.expires_ms
    }

    fn renew_on_read(&mut self, now_ms: u64) {
        self.last_read_ms = now_ms;
        self.read_hits = self.read_hits.saturating_add(1);
        if self.pinned {
            return;
        }
        let renewed = now_ms.saturating_add(self.base_ttl_ms);
        self.expires_ms = if self.max_ttl_ms == 0 {
            renewed
        } else {
            let cap = self.created_ms.saturating_add(self.max_ttl_ms);
            if renewed < cap {
                renewed
            } else {
                cap
            }
        };
    }
}

/// Bounded `#![no_std]` content-addressed cache with read-renewing TTL.
#[derive(Clone, Debug)]
pub struct MemNetCache {
    cfg: CacheConfig,
    entries: Vec<CacheEntry>,
    used_bytes: usize,
    pub total_puts: u64,
    pub total_hits: u64,
    pub total_misses: u64,
    pub total_evictions: u64,
    pub hash_rejections: u64,
}

impl MemNetCache {
    #[must_use]
    pub const fn new(cfg: CacheConfig) -> Self {
        Self {
            cfg,
            entries: Vec::new(),
            used_bytes: 0,
            total_puts: 0,
            total_hits: 0,
            total_misses: 0,
            total_evictions: 0,
            hash_rejections: 0,
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub const fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    /// Compute the 4-bit 64-bit Bloom probe mask for one 32-byte BLAKE3 content hash.
    #[must_use]
    pub const fn bloom_mask_for_hash(content_hash: &[u8; 32]) -> u64 {
        let h1 = u64::from_le_bytes([
            content_hash[0],
            content_hash[1],
            content_hash[2],
            content_hash[3],
            content_hash[4],
            content_hash[5],
            content_hash[6],
            content_hash[7],
        ]);
        let h2 = u64::from_le_bytes([
            content_hash[8],
            content_hash[9],
            content_hash[10],
            content_hash[11],
            content_hash[12],
            content_hash[13],
            content_hash[14],
            content_hash[15],
        ]);
        ospop_dolma_bloom_probe_mask_u64(h1, h2)
    }

    /// True if a neighbor's 64-bit `HAVE_HASH` Bloom summary may contain `content_hash`.
    #[must_use]
    pub const fn bloom_may_contain(bloom: u64, content_hash: &[u8; 32]) -> bool {
        let mask = Self::bloom_mask_for_hash(content_hash);
        (bloom & mask) == mask
    }

    /// Build a 64-bit `HAVE_HASH` Bloom summary of all currently live entries at `now_ms`.
    #[must_use]
    pub fn have_bloom(&self, now_ms: u64) -> u64 {
        let mut bloom = 0u64;
        for e in &self.entries {
            if !e.is_expired(now_ms) {
                bloom |= Self::bloom_mask_for_hash(&e.hash);
            }
        }
        bloom
    }

    /// Remove all expired non-pinned entries at `now_ms` and return how many were purged.
    pub fn purge_expired(&mut self, now_ms: u64) -> usize {
        let mut removed = 0usize;
        let mut i = 0usize;
        while i < self.entries.len() {
            if self.entries[i].is_expired(now_ms) {
                let e = self.entries.swap_remove(i);
                self.used_bytes = self.used_bytes.saturating_sub(e.data.len());
                self.total_evictions = self.total_evictions.saturating_add(1);
                removed += 1;
            } else {
                i += 1;
            }
        }
        removed
    }

    /// Insert (or refresh) a content-addressed blob after verifying `BLAKE3(data)`.
    pub fn put(
        &mut self,
        params: CachePutParams,
        data: &[u8],
        now_ms: u64,
        reciprocity: Option<&ReciprocityEngine>,
    ) -> Result<[u8; 32], CacheError> {
        if data.is_empty() {
            return Err(CacheError::EmptyData);
        }
        if data.len() > self.cfg.max_bytes || self.cfg.max_entries == 0 {
            return Err(CacheError::TooLargeForQuota);
        }

        let actual_hash = hash(data);
        if let Some(want) = params.expected_hash {
            if !ct_eq(&actual_hash, &want) {
                self.hash_rejections = self.hash_rejections.saturating_add(1);
                return Err(CacheError::HashMismatch);
            }
        }

        self.purge_expired(now_ms);

        // Idempotent put on an existing live hash: never inflate `read_hits` (anti-eviction-gaming).
        if let Some(existing) = self.entries.iter_mut().find(|e| ct_eq(&e.hash, &actual_hash)) {
            if params.pinned {
                existing.pinned = true;
            }
            return Ok(actual_hash);
        }

        // Evict lowest-reciprocity, coldest non-pinned entries until both caps fit.
        while self.entries.len() >= self.cfg.max_entries
            || self.used_bytes.saturating_add(data.len()) > self.cfg.max_bytes
        {
            let victim_idx = self.pick_eviction_victim(reciprocity);
            let Some(idx) = victim_idx else {
                return Err(CacheError::FullWithPinnedEntries);
            };
            let evicted = self.entries.swap_remove(idx);
            self.used_bytes = self.used_bytes.saturating_sub(evicted.data.len());
            self.total_evictions = self.total_evictions.saturating_add(1);
        }

        let base_ttl =
            if params.base_ttl_ms == 0 { self.cfg.default_ttl_ms } else { params.base_ttl_ms };
        let max_ttl = if params.max_ttl_ms == 0 { self.cfg.max_ttl_ms } else { params.max_ttl_ms };
        let mut expires = now_ms.saturating_add(base_ttl);
        if max_ttl > 0 {
            let cap = now_ms.saturating_add(max_ttl);
            if expires > cap {
                expires = cap;
            }
        }

        self.used_bytes = self.used_bytes.saturating_add(data.len());
        self.total_puts = self.total_puts.saturating_add(1);
        self.entries.push(CacheEntry {
            hash: actual_hash,
            data: data.to_vec(),
            origin_peer: params.origin_peer,
            created_ms: now_ms,
            last_read_ms: now_ms,
            base_ttl_ms: base_ttl,
            max_ttl_ms: max_ttl,
            expires_ms: expires,
            read_hits: 0,
            pinned: params.pinned,
        });
        Ok(actual_hash)
    }

    fn pick_eviction_victim(&self, reciprocity: Option<&ReciprocityEngine>) -> Option<usize> {
        let mut best: Option<(usize, i64, u64, u64)> = None;
        for (idx, e) in self.entries.iter().enumerate() {
            if e.pinned {
                continue;
            }
            let rank = reciprocity.map_or(0, |r| r.cache_eviction_rank(&e.origin_peer));
            let candidate = (rank, e.read_hits, e.last_read_ms);
            let worse = match best {
                None => true,
                Some((_, b_rank, b_hits, b_last)) => candidate < (b_rank, b_hits, b_last),
            };
            if worse {
                best = Some((idx, rank, e.read_hits, e.last_read_ms));
            }
        }
        best.map(|(idx, _, _, _)| idx)
    }

    /// Read a cached blob by `content_hash`, renewing its TTL on a live hit.
    /// Expired non-pinned entries are evicted immediately and return `None`.
    pub fn read(&mut self, content_hash: &[u8; 32], now_ms: u64) -> Option<CacheReadHit<'_>> {
        let pos = self.entries.iter().position(|e| ct_eq(&e.hash, content_hash))?;
        if self.entries[pos].is_expired(now_ms) {
            let expired = self.entries.swap_remove(pos);
            self.used_bytes = self.used_bytes.saturating_sub(expired.data.len());
            self.total_evictions = self.total_evictions.saturating_add(1);
            self.total_misses = self.total_misses.saturating_add(1);
            return None;
        }
        self.total_hits = self.total_hits.saturating_add(1);
        let entry = &mut self.entries[pos];
        entry.renew_on_read(now_ms);
        Some(CacheReadHit {
            hash: entry.hash,
            data: &entry.data,
            read_hits: entry.read_hits,
            new_expires_ms: entry.expires_ms,
            bytes_served: entry.data.len() as u64,
        })
    }
}
