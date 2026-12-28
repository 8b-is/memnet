//! **MemNet Verified Exposure Priority, Free-Rider Penalty & Lifeline Gate**
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, `#![deny(clippy::float_arithmetic)]`).
//!
//! Closes the reciprocity loop on top of [`crate::resource_exchange`] and
//! [`crate::community_lifeline`]:
//! - **Exposing resources earns priority:** Peers that advertise resources *and* fulfill
//!   verified compute, relay, or cache-hit work climb to [`ReciprocityTier::Contributor`]
//!   and [`ReciprocityTier::Champion`], earning priority promotion, higher queue weights,
//!   and full share quotas.
//! - **Lying or freeloading gets penalized:** Advertising resources without fulfilling
//!   them, sending forged witnesses, or consuming beyond the cold-start grace budget
//!   without sharing demotes the peer to [`ReciprocityTier::Penalized`] (`P3Opportunistic`,
//!   non-lifeline leases denied, outbound [`PriUpdateHint`]).
//! - **No verified neighbor is left at 0% help:** Non-revoked Ed25519-verified peers
//!   retain [`crate::community_lifeline`]'s `1/100` (1%) emergency `LifelineControl` floor.
//! - **Anti-Sybil & anti-double-mint:** Accounts are keyed by 32-byte Ed25519 public key
//!   (not churnable 1-byte station slots) and deduplicate receipt IDs in a bounded ring.

#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

use alloc::vec::Vec;

use crate::community_lifeline::{
    admit_traffic, AdmitDecision, PeerAdmitInput, TrafficClass, COMMUNITY_LIFELINE_MIN_DEN,
    COMMUNITY_LIFELINE_MIN_NUM,
};
use crate::resource_exchange::WorkloadPriority;

/// Bounded peer account table (C64 discipline).
pub const MAX_RECIPROCITY_PEERS: usize = 64;
/// Bounded per-peer receipt deduplication ring (prevents retry credit double-minting).
pub const MAX_SEEN_RECEIPTS: usize = 32;
/// Cold-start net consumption grace (milli-work units) before penalizing a non-sharing peer.
pub const PROBATION_GRACE_UNITS: u64 = 1_000;
/// Verified units awarded per KiB served from a peer's content-addressed cache.
pub const CACHE_CREDIT_PER_KIB: u64 = 25;
/// Minimum units awarded for a verified small cache hit (< 1 KiB).
pub const CACHE_CREDIT_MIN_HIT: u64 = 10;

/// Bitflags describing resources a neighbor advertises exposing to MemNet.
pub const EXPOSE_CPU_COMPUTE: u16 = 1 << 0;
pub const EXPOSE_GPU_NPU: u16 = 1 << 1;
pub const EXPOSE_CACHE_STORAGE: u16 = 1 << 2;
pub const EXPOSE_RELAY: u16 = 1 << 3;
pub const EXPOSE_SENSOR_GNSS_SDR: u16 = 1 << 4;
pub const EXPOSE_GATEWAY_EXIT: u16 = 1 << 5;

/// Pinned `g8t.is` crown capsule `clamp_i64` (`id=df236abba949ddd4b1863f1415fe682c`,
/// `evidence_level=sample_and_boundary80`, `0` counterexamples, 6 x86_64 instructions).
#[inline]
#[must_use]
pub const fn clamp_i64(v: i64, min_v: i64, max_v: i64) -> i64 {
    if v < min_v {
        min_v
    } else if v > max_v {
        max_v
    } else {
        v
    }
}

/// Compact neighbor resource-exposure advertisement.
///
/// Advertising alone never confers `Champion` status: fulfillment is verified against real
/// work receipts, relay deliveries, and cache hits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerExposureAdvert {
    pub peer_pubkey: [u8; 32],
    pub exposed_mask: u16,
    pub cache_quota_kib: u32,
    pub relay_bps_class: u8,
    pub advertised_ms: u64,
}

/// Standing of a neighbor based on verified resource sharing and honesty.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum ReciprocityTier {
    Penalized = 0,
    Probationary = 1,
    Contributor = 2,
    Champion = 3,
}

impl ReciprocityTier {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Penalized => "penalized",
            Self::Probationary => "probationary",
            Self::Contributor => "contributor",
            Self::Champion => "champion",
        }
    }

    /// Integer weighted-fair-queue scheduler weight.
    #[must_use]
    pub const fn queue_weight(self) -> u16 {
        match self {
            Self::Penalized => 1,
            Self::Probationary => 4,
            Self::Contributor => 8,
            Self::Champion => 16,
        }
    }
}

/// Explicit denial reason when reciprocity or community policy refuses a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ReciprocityDeny {
    CommunityPolicyDenied = 1,
    FreeRiderPenalized = 2,
    ForgedWitnesses = 3,
}

impl ReciprocityDeny {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CommunityPolicyDenied => "community_policy_denied",
            Self::FreeRiderPenalized => "free_rider_penalized",
            Self::ForgedWitnesses => "forged_witnesses",
        }
    }
}

/// Outbound priority-floor feedback hint (`PRI_UPDATE`) telling a throttled peer why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PriUpdateHint {
    pub min_pri_allowed: u8,
    pub reason: ReciprocityDeny,
}

/// Final admission, priority, and scheduler-weight verdict for one peer request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReciprocityVerdict {
    pub admitted: bool,
    pub tier: ReciprocityTier,
    pub effective_priority: WorkloadPriority,
    pub max_share_pq: (u64, u64),
    pub queue_weight: u16,
    pub deny_reason: Option<ReciprocityDeny>,
    pub pri_update_hint: Option<PriUpdateHint>,
}

/// Bounded per-peer reciprocity and exposure account keyed by Ed25519 public key.
#[derive(Clone, Debug)]
pub struct PeerAccount {
    pub peer_pubkey: [u8; 32],
    pub exposed_mask: u16,
    pub cache_quota_kib: u32,
    pub relay_bps_class: u8,
    pub last_advert_ms: u64,
    /// Verified work/relay/cache units this peer served *for us*.
    pub work_served_for_us_units: u64,
    /// Work/relay/cache units *we* served for this peer.
    pub work_we_served_units: u64,
    pub cache_hits_served_for_us: u64,
    pub cache_hits_we_served: u64,
    pub valid_witnesses: u64,
    pub declined_or_timeouts: u64,
    pub forged_or_bad_proofs: u64,
    seen_credit_ids: [u64; MAX_SEEN_RECEIPTS],
    seen_credit_count: usize,
    seen_credit_cursor: usize,
    seen_debit_ids: [u64; MAX_SEEN_RECEIPTS],
    seen_debit_count: usize,
    seen_debit_cursor: usize,
}

impl PeerAccount {
    fn new(peer_pubkey: [u8; 32]) -> Self {
        Self {
            peer_pubkey,
            exposed_mask: 0,
            cache_quota_kib: 0,
            relay_bps_class: 0,
            last_advert_ms: 0,
            work_served_for_us_units: 0,
            work_we_served_units: 0,
            cache_hits_served_for_us: 0,
            cache_hits_we_served: 0,
            valid_witnesses: 0,
            declined_or_timeouts: 0,
            forged_or_bad_proofs: 0,
            seen_credit_ids: [0; MAX_SEEN_RECEIPTS],
            seen_credit_count: 0,
            seen_credit_cursor: 0,
            seen_debit_ids: [0; MAX_SEEN_RECEIPTS],
            seen_debit_count: 0,
            seen_debit_cursor: 0,
        }
    }

    /// Record a non-zero receipt ID in a bounded dedup ring; returns `false` if zero or already seen.
    fn claim_id(
        ring: &mut [u64; MAX_SEEN_RECEIPTS],
        count: &mut usize,
        cursor: &mut usize,
        receipt_id: u64,
    ) -> bool {
        if receipt_id == 0 {
            return false;
        }
        if ring[..*count].contains(&receipt_id) {
            return false;
        }
        ring[*cursor] = receipt_id;
        *cursor = (*cursor + 1) % MAX_SEEN_RECEIPTS;
        if *count < MAX_SEEN_RECEIPTS {
            *count += 1;
        }
        true
    }

    fn claim_credit_id(&mut self, receipt_id: u64) -> bool {
        Self::claim_id(
            &mut self.seen_credit_ids,
            &mut self.seen_credit_count,
            &mut self.seen_credit_cursor,
            receipt_id,
        )
    }

    fn claim_debit_id(&mut self, receipt_id: u64) -> bool {
        Self::claim_id(
            &mut self.seen_debit_ids,
            &mut self.seen_debit_count,
            &mut self.seen_debit_cursor,
            receipt_id,
        )
    }

    /// Signed net contribution from our viewpoint: positive means peer has given more than taken.
    #[must_use]
    pub const fn net_contribution_units(&self) -> i64 {
        let diff = (self.work_served_for_us_units as i128) - (self.work_we_served_units as i128);
        if diff > i64::MAX as i128 {
            i64::MAX
        } else if diff < i64::MIN as i128 {
            i64::MIN
        } else {
            diff as i64
        }
    }

    /// Number of distinct resource classes advertised.
    #[must_use]
    pub const fn exposed_class_count(&self) -> u32 {
        self.exposed_mask.count_ones()
    }

    /// Exact integer fulfillment ratio `(num, den)`:
    /// `valid_witnesses / (valid_witnesses + declined_or_timeouts + 4 * forged_or_bad_proofs)`.
    #[must_use]
    pub const fn fulfillment_pq(&self) -> (u64, u64) {
        let penalty = self.forged_or_bad_proofs.saturating_mul(4);
        let den =
            self.valid_witnesses.saturating_add(self.declined_or_timeouts).saturating_add(penalty);
        if den == 0 {
            (0, 1)
        } else {
            (self.valid_witnesses, den)
        }
    }

    /// Compute the peer's current [`ReciprocityTier`] and penalty reason if penalized.
    #[must_use]
    pub const fn classify(&self) -> (ReciprocityTier, Option<ReciprocityDeny>) {
        // 1. Any forged witness immediately penalizes the peer.
        if self.forged_or_bad_proofs > 0 {
            return (ReciprocityTier::Penalized, Some(ReciprocityDeny::ForgedWitnesses));
        }

        // 2. Bluffing / chronic refusal: declined/timed out >= 3 times with zero fulfilled work.
        if self.declined_or_timeouts >= 3 && self.valid_witnesses == 0 {
            return (ReciprocityTier::Penalized, Some(ReciprocityDeny::FreeRiderPenalized));
        }

        // 3. Free-riding: took more than earned + cold-start grace without reciprocating.
        let allowed_draw = self.work_served_for_us_units.saturating_add(PROBATION_GRACE_UNITS);
        if self.work_we_served_units > allowed_draw {
            return (ReciprocityTier::Penalized, Some(ReciprocityDeny::FreeRiderPenalized));
        }

        // 4. Verified fulfillment required before leaving Probationary (advertising alone is not enough).
        if self.valid_witnesses == 0 {
            return (ReciprocityTier::Probationary, None);
        }

        // 5. Fulfillment check: `num * 4 >= den * 3` (>= 75% fulfilled).
        let (f_num, f_den) = self.fulfillment_pq();
        let high_fulfillment =
            (f_num as u128).saturating_mul(4) >= (f_den as u128).saturating_mul(3);

        if high_fulfillment
            && self.valid_witnesses >= 2
            && self.work_served_for_us_units >= 1_000
            && (self.exposed_class_count() >= 2 || self.net_contribution_units() >= 1_000)
        {
            return (ReciprocityTier::Champion, None);
        }

        if (f_num as u128).saturating_mul(2) >= (f_den as u128) {
            return (ReciprocityTier::Contributor, None);
        }

        (ReciprocityTier::Probationary, None)
    }

    /// Integer eviction rank for cache management: higher = protect longer, lower = evict first.
    #[must_use]
    pub const fn eviction_rank(&self) -> i64 {
        let (tier, _) = self.classify();
        let tier_base: i64 = match tier {
            ReciprocityTier::Penalized => -10_000,
            ReciprocityTier::Probationary => 0,
            ReciprocityTier::Contributor => 5_000,
            ReciprocityTier::Champion => 20_000,
        };
        let bonus = clamp_i64(self.net_contribution_units(), -5_000, 10_000);
        tier_base.saturating_add(bonus)
    }
}

/// Bounded reciprocity, exposure-priority, and free-rider penalty engine.
#[derive(Clone, Debug, Default)]
pub struct ReciprocityEngine {
    accounts: Vec<PeerAccount>,
    pub overflow_dropped: u64,
}

impl ReciprocityEngine {
    #[must_use]
    pub const fn new() -> Self {
        Self { accounts: Vec::new(), overflow_dropped: 0 }
    }

    #[must_use]
    pub fn account(&self, peer_pubkey: &[u8; 32]) -> Option<&PeerAccount> {
        self.accounts.iter().find(|a| &a.peer_pubkey == peer_pubkey)
    }

    fn account_mut(&mut self, peer_pubkey: &[u8; 32]) -> Option<&mut PeerAccount> {
        if let Some(idx) = self.accounts.iter().position(|a| &a.peer_pubkey == peer_pubkey) {
            return self.accounts.get_mut(idx);
        }
        if self.accounts.len() >= MAX_RECIPROCITY_PEERS {
            self.overflow_dropped = self.overflow_dropped.saturating_add(1);
            return None;
        }
        self.accounts.push(PeerAccount::new(*peer_pubkey));
        self.accounts.last_mut()
    }

    /// Record a neighbor's resource exposure advertisement.
    pub fn record_exposure_advert(&mut self, advert: PeerExposureAdvert) -> bool {
        let Some(acct) = self.account_mut(&advert.peer_pubkey) else {
            return false;
        };
        acct.exposed_mask = advert.exposed_mask;
        acct.cache_quota_kib = advert.cache_quota_kib;
        acct.relay_bps_class = advert.relay_bps_class;
        acct.last_advert_ms = advert.advertised_ms;
        true
    }

    /// Credit a peer for verified work or relay forwarding served *for us*.
    /// Returns `false` if `receipt_id == 0`, `units == 0`, already seen (replay), or table full.
    pub fn record_peer_served_us(
        &mut self,
        peer_pubkey: &[u8; 32],
        receipt_id: u64,
        units: u64,
        witness_verified: bool,
    ) -> bool {
        let Some(acct) = self.account_mut(peer_pubkey) else {
            return false;
        };
        if !witness_verified {
            acct.forged_or_bad_proofs = acct.forged_or_bad_proofs.saturating_add(1);
            return false;
        }
        if units == 0 || !acct.claim_credit_id(receipt_id) {
            return false;
        }
        acct.work_served_for_us_units = acct.work_served_for_us_units.saturating_add(units);
        acct.valid_witnesses = acct.valid_witnesses.saturating_add(1);
        true
    }

    /// Credit a peer for serving a verified content-addressed cache hit to us.
    pub fn record_cache_hit_served_for_us(
        &mut self,
        peer_pubkey: &[u8; 32],
        receipt_id: u64,
        bytes_served: u64,
    ) -> bool {
        let kib = bytes_served.div_ceil(1_024);
        let units = kib.saturating_mul(CACHE_CREDIT_PER_KIB).max(CACHE_CREDIT_MIN_HIT);
        let ok = self.record_peer_served_us(peer_pubkey, receipt_id, units, true);
        if ok {
            if let Some(acct) = self.account_mut(peer_pubkey) {
                acct.cache_hits_served_for_us = acct.cache_hits_served_for_us.saturating_add(1);
            }
        }
        ok
    }

    /// Debit a peer for verified work/relay/cache resources *we* served for them.
    pub fn record_we_served_peer(
        &mut self,
        peer_pubkey: &[u8; 32],
        receipt_id: u64,
        units: u64,
    ) -> bool {
        let Some(acct) = self.account_mut(peer_pubkey) else {
            return false;
        };
        if units == 0 || !acct.claim_debit_id(receipt_id) {
            return false;
        }
        acct.work_we_served_units = acct.work_we_served_units.saturating_add(units);
        true
    }

    /// Debit a peer for a cache hit *we* served to them (with deduplicated receipt ID).
    pub fn record_cache_hit_we_served(
        &mut self,
        peer_pubkey: &[u8; 32],
        receipt_id: u64,
        bytes_served: u64,
    ) -> bool {
        let kib = bytes_served.div_ceil(1_024);
        let units = kib.saturating_mul(CACHE_CREDIT_PER_KIB).max(CACHE_CREDIT_MIN_HIT);
        let ok = self.record_we_served_peer(peer_pubkey, receipt_id, units);
        if ok {
            if let Some(acct) = self.account_mut(peer_pubkey) {
                acct.cache_hits_we_served = acct.cache_hits_we_served.saturating_add(1);
            }
        }
        ok
    }

    /// Record that a peer declined or timed out on a lease we sent them.
    pub fn record_peer_failed_or_declined(&mut self, peer_pubkey: &[u8; 32]) {
        if let Some(acct) = self.account_mut(peer_pubkey) {
            acct.declined_or_timeouts = acct.declined_or_timeouts.saturating_add(1);
        }
    }

    /// Record a forged or invalid witness from a peer (triggers immediate penalty).
    pub fn record_peer_forged_witness(&mut self, peer_pubkey: &[u8; 32]) {
        if let Some(acct) = self.account_mut(peer_pubkey) {
            acct.forged_or_bad_proofs = acct.forged_or_bad_proofs.saturating_add(1);
        }
    }

    /// Cache eviction priority rank for `peer_pubkey` (higher = keep longer, lower = evict first).
    #[must_use]
    pub fn cache_eviction_rank(&self, peer_pubkey: &[u8; 32]) -> i64 {
        self.account(peer_pubkey).map_or(0, PeerAccount::eviction_rank)
    }

    /// Evaluate a peer request combining [`community_lifeline::admit_traffic`] with verified
    /// exposure priority and free-rider penalties.
    #[must_use]
    pub fn evaluate_request(
        &self,
        peer_pubkey: &[u8; 32],
        requested_priority: WorkloadPriority,
        community: PeerAdmitInput,
    ) -> ReciprocityVerdict {
        let (tier, penalty_reason) = self
            .account(peer_pubkey)
            .map_or((ReciprocityTier::Probationary, None), PeerAccount::classify);

        // 1. Community policy runs first: revocation, unverified Ed25519, local law, private data.
        let base_cap = match admit_traffic(community) {
            AdmitDecision::Allow { max_share_pq } => max_share_pq,
            AdmitDecision::Deny(_) => {
                return ReciprocityVerdict {
                    admitted: false,
                    tier,
                    effective_priority: WorkloadPriority::P3Opportunistic,
                    max_share_pq: (0, 1),
                    queue_weight: 0,
                    deny_reason: Some(ReciprocityDeny::CommunityPolicyDenied),
                    pri_update_hint: None,
                };
            }
        };

        // 2. Unconditional 1/100 wilderness lifeline for verified non-revoked peers.
        if matches!(community.class, TrafficClass::LifelineControl) {
            let share = if tier == ReciprocityTier::Penalized {
                (COMMUNITY_LIFELINE_MIN_NUM, COMMUNITY_LIFELINE_MIN_DEN)
            } else {
                base_cap
            };
            return ReciprocityVerdict {
                admitted: true,
                tier,
                effective_priority: requested_priority,
                max_share_pq: share,
                queue_weight: tier.queue_weight(),
                deny_reason: None,
                pri_update_hint: penalty_reason.map(|reason| PriUpdateHint {
                    min_pri_allowed: WorkloadPriority::P3Opportunistic.code(),
                    reason,
                }),
            };
        }

        // 3. Enforce reciprocity tier on non-lifeline resource requests.
        match tier {
            ReciprocityTier::Penalized => {
                let reason = penalty_reason.unwrap_or(ReciprocityDeny::FreeRiderPenalized);
                ReciprocityVerdict {
                    admitted: false,
                    tier,
                    effective_priority: WorkloadPriority::P3Opportunistic,
                    max_share_pq: (0, 1),
                    queue_weight: tier.queue_weight(),
                    deny_reason: Some(reason),
                    pri_update_hint: Some(PriUpdateHint {
                        min_pri_allowed: WorkloadPriority::P3Opportunistic.code(),
                        reason,
                    }),
                }
            }
            ReciprocityTier::Probationary => {
                // Cap cold-start peers at P2 and 1/4 share until they verify real sharing.
                let eff = match requested_priority {
                    WorkloadPriority::P0Interactive | WorkloadPriority::P1ActiveUser => {
                        WorkloadPriority::P2Background
                    }
                    other => other,
                };
                let share = cap_share_pq(base_cap, (1, 4));
                ReciprocityVerdict {
                    admitted: true,
                    tier,
                    effective_priority: eff,
                    max_share_pq: share,
                    queue_weight: tier.queue_weight(),
                    deny_reason: None,
                    pri_update_hint: None,
                }
            }
            ReciprocityTier::Contributor => ReciprocityVerdict {
                admitted: true,
                tier,
                effective_priority: requested_priority,
                max_share_pq: base_cap,
                queue_weight: tier.queue_weight(),
                deny_reason: None,
                pri_update_hint: None,
            },
            ReciprocityTier::Champion => {
                // Champions earn a 1-step priority promotion on background/opportunistic work.
                let promoted = match requested_priority {
                    WorkloadPriority::P3Opportunistic => WorkloadPriority::P2Background,
                    WorkloadPriority::P2Background => WorkloadPriority::P1ActiveUser,
                    other => other,
                };
                ReciprocityVerdict {
                    admitted: true,
                    tier,
                    effective_priority: promoted,
                    max_share_pq: base_cap,
                    queue_weight: tier.queue_weight(),
                    deny_reason: None,
                    pri_update_hint: None,
                }
            }
        }
    }
}

/// Return the smaller of two non-negative `(num, den)` rationals without overflow.
#[must_use]
const fn cap_share_pq(a: (u64, u64), b: (u64, u64)) -> (u64, u64) {
    if a.1 == 0 || b.1 == 0 {
        return (0, 1);
    }
    if (a.0 as u128) * (b.1 as u128) <= (b.0 as u128) * (a.1 as u128) {
        a
    } else {
        b
    }
}
