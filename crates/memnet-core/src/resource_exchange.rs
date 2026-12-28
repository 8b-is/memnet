//! Persistence-first resource exchange for MemNet Subway (`0x8B08`).
//!
//! Three separate pieces, kept apart on purpose:
//!
//! 1. **Cost** ([`NodePersistenceCost`]): an 8-byte advert of how expensive it is to disturb a
//!    node right now. Heat and battery are slow substrates (silicon lifetime, charge cycles,
//!    cooling headroom), so they multiply the cost steeply instead of adding to it.
//! 2. **Routing** ([`route`]): picks where a job of a given [`WorkloadPriority`] should run, or
//!    returns an explicit [`RouteDecision::Defer`] rather than run low-priority work on a hot
//!    or battery-powered node. Routing only chooses; it never decides whether work was done.
//! 3. **Adjudication** ([`adjudicate_receipt`]): checks a [`WorkReceipt`] against the
//!    [`CapabilityLease`] that authorised it, using only those two records and the exchange
//!    key. It knows nothing about the router, so a peer the router liked still gets rejected
//!    if its receipt is forged, over budget or from the wrong station.
//!
//! # What the tags do and do not prove
//!
//! Lease and receipt tags are 64-bit keyed BLAKE3 MACs under a key derived from the cluster
//! link key. They prove the record was made by *a holder of the cluster key* and was not
//! altered, and the receipt tag binds a receipt to one exact lease. They do **not** identify
//! which cluster member made it: every member holds the same key. `energy_mj` in a receipt is
//! the executor's own estimate, bounded by the lease but not independently measured.
//!
//! Pure integer, `#![no_std]`, no `unsafe`, bounded tables.

use crate::blake3_xof::{self, ct_eq, KEY_LEN};
use alloc::vec::Vec;

/// Passenger service: 8-byte [`NodePersistenceCost`] advert.
/// (`0x07` is already `SVC_WAVE_PULSE`, so the exchange services start at `0x08`.)
pub const SVC_NODE_COST: u8 = 0x08;
/// Passenger service: 30-byte tagged [`CapabilityLease`].
pub const SVC_WORK_LEASE: u8 = 0x09;
/// Passenger service: 28-byte tagged [`WorkReceipt`].
pub const SVC_WORK_RECEIPT: u8 = 0x0A;

pub const NODE_COST_BYTES: usize = 8;
pub const LEASE_BODY_BYTES: usize = 22;
pub const RECEIPT_BODY_BYTES: usize = 20;
pub const EXCHANGE_TAG_BYTES: usize = 8;
pub const LEASE_WIRE_BYTES: usize = LEASE_BODY_BYTES + EXCHANGE_TAG_BYTES;
pub const RECEIPT_WIRE_BYTES: usize = RECEIPT_BODY_BYTES + EXCHANGE_TAG_BYTES;

pub const ZONE_COOL: u8 = 0;
pub const ZONE_WARM: u8 = 1;
pub const ZONE_HOT: u8 = 2;

pub const POWER_ON_BATTERY: u8 = 1 << 0;
pub const POWER_AC: u8 = 1 << 1;
pub const POWER_ACCEPTS_BATCH: u8 = 1 << 2;
pub const POWER_HAS_GPU_OR_NPU: u8 = 1 << 3;

/// `battery_pct` value meaning "no battery" (desktop) or "not known".
pub const BATTERY_NONE: u8 = 255;
pub const MAX_ADVERTISED_TEMP_C: u8 = 125;

/// A peer cost advert older than this is not trusted for routing.
pub const COST_FRESH_MS: u64 = 30_000;
/// A lease the executor has not answered within this long is written off.
pub const LEASE_TIMEOUT_MS: u64 = 10_000;
pub const MAX_PENDING_LEASES: usize = 16;
/// Bounded ledger table (C64 rule: 64 peer stations).
pub const MAX_LEDGER_PEERS: usize = 64;

/// Bounded deterministic probe: BLAKE3 iterated this many times over the lease payload hash.
pub const WORK_KIND_DIGEST: u8 = 1;
/// Trivial probe: the digest is the payload hash itself with every byte inverted.
pub const WORK_KIND_ECHO: u8 = 2;
pub const DIGEST_PROBE_ROUNDS: u32 = 2_048;

/// Modelled milliwatts per `watt_tier` unit, used only to estimate receipt energy.
pub const MODEL_MILLIWATTS_PER_TIER: u64 = 2_500;

/// How expensive it is to disturb a node right now (8 bytes on the wire).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodePersistenceCost {
    pub station_tag: u8,
    /// `0` cool, `1` warm, `2` hot. Unknown values are treated as hot.
    pub thermal_zone: u8,
    /// Degrees Celsius, clamped to `0..=125`.
    pub temp_c: u8,
    /// `POWER_*` bits.
    pub power_flags: u8,
    /// `0..=100`, or [`BATTERY_NONE`].
    pub battery_pct: u8,
    pub idle_e_cores: u8,
    pub idle_p_cores: u8,
    /// Hardware power class: `1` MCU / E-core only, `2` desktop, `4` laptop, up to `16`.
    /// State (heat, battery) is *not* folded in here; [`Self::cost_milli`] applies it.
    pub watt_tier: u8,
}

impl NodePersistenceCost {
    #[must_use]
    pub fn encode(&self) -> [u8; NODE_COST_BYTES] {
        [
            self.station_tag,
            self.thermal_zone,
            self.temp_c.min(MAX_ADVERTISED_TEMP_C),
            self.power_flags,
            self.battery_pct,
            self.idle_e_cores,
            self.idle_p_cores,
            self.watt_tier,
        ]
    }

    /// Decode an advert. Rejects a wrong length, station `0`/`255`, and a battery percentage
    /// that is neither `0..=100` nor [`BATTERY_NONE`]. Out-of-range zone and temperature are
    /// kept pessimistic (hot, 125) rather than rejected.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != NODE_COST_BYTES {
            return None;
        }
        if bytes[0] == 0 || bytes[0] == 255 {
            return None;
        }
        if bytes[4] > 100 && bytes[4] != BATTERY_NONE {
            return None;
        }
        Some(Self {
            station_tag: bytes[0],
            thermal_zone: bytes[1].min(ZONE_HOT),
            temp_c: bytes[2].min(MAX_ADVERTISED_TEMP_C),
            power_flags: bytes[3],
            battery_pct: bytes[4],
            idle_e_cores: bytes[5],
            idle_p_cores: bytes[6],
            watt_tier: bytes[7],
        })
    }

    #[must_use]
    pub const fn on_battery(&self) -> bool {
        self.power_flags & POWER_ON_BATTERY != 0
    }

    #[must_use]
    pub const fn accepts_batch(&self) -> bool {
        self.power_flags & POWER_ACCEPTS_BATCH != 0
    }

    #[must_use]
    pub const fn idle_cores(&self) -> u16 {
        self.idle_e_cores as u16 + self.idle_p_cores as u16
    }

    #[must_use]
    pub const fn zone_name(&self) -> &'static str {
        match self.thermal_zone {
            ZONE_COOL => "cool",
            ZONE_WARM => "warm",
            _ => "hot",
        }
    }

    /// Thermal multiplier: cool x1, warm x4, hot x16.
    #[must_use]
    pub const fn thermal_multiplier(&self) -> u32 {
        match self.thermal_zone {
            ZONE_COOL => 1,
            ZONE_WARM => 4,
            _ => 16,
        }
    }

    /// Battery multiplier: x1 on AC; on battery x6 at >= 80 %, x10 at >= 50 %, x16 at >= 20 %,
    /// x32 below 20 % or when the level is unknown.
    #[must_use]
    pub const fn battery_multiplier(&self) -> u32 {
        if !self.on_battery() {
            return 1;
        }
        match self.battery_pct {
            80..=100 => 6,
            50..=79 => 10,
            20..=49 => 16,
            _ => 32,
        }
    }

    /// Persistence score in milli-units; higher means more costly to disturb.
    ///
    /// `(watt_tier * 1000 + 40 per degree above 50 C) * thermal * battery`, doubled when no
    /// core is idle. Heat and battery multiply, so a hot node on battery is far worse than
    /// either alone. The result fits `u32` for every possible input
    /// (`(16*1000 + 75*40) * 16 * 32 * 2 = 19_456_000`).
    #[must_use]
    pub const fn cost_milli(&self) -> u32 {
        let tier = if self.watt_tier == 0 {
            1
        } else if self.watt_tier > 16 {
            16
        } else {
            self.watt_tier as u32
        };
        let temp = if self.temp_c > MAX_ADVERTISED_TEMP_C {
            MAX_ADVERTISED_TEMP_C as u32
        } else {
            self.temp_c as u32
        };
        let headroom = if temp > 50 { (temp - 50) * 40 } else { 0 };
        let busy = if self.idle_cores() == 0 { 2 } else { 1 };
        (tier * 1_000 + headroom) * self.thermal_multiplier() * self.battery_multiplier() * busy
    }
}

/// Workload priority classes, most urgent first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum WorkloadPriority {
    /// Voice, HID, barge-in. Latency first: stays local unless local is hot.
    P0Interactive,
    /// Foreground task. Balances latency against persistence cost.
    P1ActiveUser,
    /// Indexing, sync. AC power only, never hot; prefers idle E-cores.
    P2Background,
    /// Training, soak tests. Cool, AC-powered, batch-accepting nodes only; otherwise deferred.
    P3Opportunistic,
}

impl WorkloadPriority {
    pub const ALL: [Self; 4] =
        [Self::P0Interactive, Self::P1ActiveUser, Self::P2Background, Self::P3Opportunistic];

    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::P0Interactive => 0,
            Self::P1ActiveUser => 1,
            Self::P2Background => 2,
            Self::P3Opportunistic => 3,
        }
    }

    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::P0Interactive),
            1 => Some(Self::P1ActiveUser),
            2 => Some(Self::P2Background),
            3 => Some(Self::P3Opportunistic),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::P0Interactive => "p0",
            Self::P1ActiveUser => "p1",
            Self::P2Background => "p2",
            Self::P3Opportunistic => "p3",
        }
    }

    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| text.eq_ignore_ascii_case(p.as_str()))
    }

    /// Milli-units added to a peer's score for the latency of going one hop away.
    #[must_use]
    pub const fn offload_penalty_milli(self) -> u32 {
        match self {
            Self::P0Interactive => 4_000,
            Self::P1ActiveUser => 1_500,
            Self::P2Background => 250,
            Self::P3Opportunistic => 0,
        }
    }

    /// `true` for classes that wait rather than run on an unsuitable node.
    #[must_use]
    pub const fn may_defer(self) -> bool {
        matches!(self, Self::P2Background | Self::P3Opportunistic)
    }
}

/// Why a node was passed over, or why a job was deferred or degraded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FallbackReason {
    ThermalHot,
    ThermalWarm,
    OnBattery,
    LowBattery,
    NoIdleCores,
    BatchNotAccepted,
    StaleCost,
    /// No node, local or remote, satisfies the priority's rules.
    NoEligibleNode,
}

impl FallbackReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ThermalHot => "thermal_hot",
            Self::ThermalWarm => "thermal_warm",
            Self::OnBattery => "on_battery",
            Self::LowBattery => "low_battery",
            Self::NoIdleCores => "no_idle_cores",
            Self::BatchNotAccepted => "batch_not_accepted",
            Self::StaleCost => "stale_cost",
            Self::NoEligibleNode => "no_eligible_node",
        }
    }
}

/// Whether `node` may run `priority` work. `is_local` relaxes the rules that only make sense
/// for someone else's machine (a node does not need its own permission to run its own batch).
///
/// | Class | Hot | Warm | On battery | Idle core needed | Peer must accept batch |
/// |-------|-----|------|------------|------------------|------------------------|
/// | P0 | no | local only | yes, >= 20 % | no | no |
/// | P1 | no | yes | yes, >= 20 % | no | no |
/// | P2 | no | yes (cost x4) | no | yes | yes |
/// | P3 | no | no | no | yes | yes |
pub fn eligibility(
    priority: WorkloadPriority,
    node: &NodePersistenceCost,
    is_local: bool,
) -> Result<(), FallbackReason> {
    use WorkloadPriority::{P0Interactive, P1ActiveUser, P2Background, P3Opportunistic};
    if node.thermal_zone >= ZONE_HOT {
        return Err(FallbackReason::ThermalHot);
    }
    let warm = node.thermal_zone == ZONE_WARM;
    match priority {
        P0Interactive | P1ActiveUser => {
            if warm && priority == P0Interactive && !is_local {
                return Err(FallbackReason::ThermalWarm);
            }
            if node.on_battery() && (node.battery_pct > 100 || node.battery_pct < 20) {
                return Err(FallbackReason::LowBattery);
            }
        }
        P2Background | P3Opportunistic => {
            if warm && priority == P3Opportunistic {
                return Err(FallbackReason::ThermalWarm);
            }
            if node.on_battery() {
                return Err(FallbackReason::OnBattery);
            }
            if node.idle_cores() == 0 {
                return Err(FallbackReason::NoIdleCores);
            }
            if !is_local && !node.accepts_batch() {
                return Err(FallbackReason::BatchNotAccepted);
            }
        }
    }
    Ok(())
}

/// Score used to compare eligible nodes for one priority: the persistence cost, less a 25 %
/// discount for background classes on a node with an idle E-core, plus the one-hop penalty
/// for peers.
#[must_use]
pub fn route_score(priority: WorkloadPriority, node: &NodePersistenceCost, is_local: bool) -> u32 {
    let mut score = node.cost_milli();
    if priority.may_defer() && node.idle_e_cores > 0 {
        score -= score / 4;
    }
    if !is_local {
        score = score.saturating_add(priority.offload_penalty_milli());
    }
    score
}

/// A neighbor's last advert as the router sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCost {
    /// Local 1-byte Dunbar slot the advert arrived on (where a lease would be sent).
    pub slot: u8,
    pub cost: NodePersistenceCost,
    pub age_ms: u64,
}

/// The router's choice. It says where to run, never whether the work was done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteDecision {
    /// Run here. `degraded` is set when local broke the priority's own rules but an urgent
    /// class has nowhere better to go (the explicit fallback).
    Local { score_milli: u32, degraded: Option<FallbackReason> },
    /// Lease the work to the peer on `slot`.
    Offload { slot: u8, station: u8, score_milli: u32 },
    /// Do not run now. `reason` is why the local node was unsuitable.
    Defer { reason: FallbackReason },
}

/// Choose where `priority` work should run.
///
/// The lowest [`route_score`] among eligible nodes wins and ties go to local. P0 is
/// latency-first: an eligible local node always wins, and a peer is used only when local is
/// not eligible. When nothing is eligible, P0 and P1 run locally marked degraded, while P2
/// and P3 are deferred.
#[must_use]
pub fn route(
    priority: WorkloadPriority,
    local: &NodePersistenceCost,
    peers: &[PeerCost],
) -> RouteDecision {
    let local_verdict = eligibility(priority, local, true);
    let local_score = route_score(priority, local, true);

    let mut best_peer: Option<(u32, &PeerCost)> = None;
    for peer in peers {
        if peer.age_ms > COST_FRESH_MS || peer.cost.station_tag == local.station_tag {
            continue;
        }
        if eligibility(priority, &peer.cost, false).is_err() {
            continue;
        }
        let score = route_score(priority, &peer.cost, false);
        let better = match best_peer {
            None => true,
            // Deterministic tie-break: lower score, then lower slot.
            Some((best, held)) => score < best || (score == best && peer.slot < held.slot),
        };
        if better {
            best_peer = Some((score, peer));
        }
    }

    match (local_verdict, best_peer) {
        (Ok(()), Some((score, peer)))
            if priority != WorkloadPriority::P0Interactive && score < local_score =>
        {
            RouteDecision::Offload {
                slot: peer.slot,
                station: peer.cost.station_tag,
                score_milli: score,
            }
        }
        (Ok(()), _) => RouteDecision::Local { score_milli: local_score, degraded: None },
        (Err(_), Some((score, peer))) => RouteDecision::Offload {
            slot: peer.slot,
            station: peer.cost.station_tag,
            score_milli: score,
        },
        (Err(reason), None) => {
            if priority.may_defer() {
                RouteDecision::Defer { reason }
            } else {
                RouteDecision::Local { score_milli: local_score, degraded: Some(reason) }
            }
        }
    }
}

/// Derive the exchange MAC key from the cluster link key (domain-separated from car MACs).
#[must_use]
pub fn derive_exchange_key(cluster_link_key: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    blake3_xof::derive_key("ayeos memnet subway resource exchange v1", cluster_link_key)
}

fn tag8(key: &[u8; KEY_LEN], domain: &[u8], parts: &[&[u8]]) -> [u8; EXCHANGE_TAG_BYTES] {
    let mut hasher = blake3_xof::Hasher::new_keyed(key);
    hasher.update(domain);
    for part in parts {
        hasher.update(part);
    }
    let full = hasher.finalize();
    let mut out = [0u8; EXCHANGE_TAG_BYTES];
    out.copy_from_slice(&full[..EXCHANGE_TAG_BYTES]);
    out
}

/// A bounded grant: "station `target` may spend at most `max_ms` and `max_energy_mj` on this
/// one piece of work for station `issuer`".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapabilityLease {
    pub lease_id: u32,
    pub issuer_station: u8,
    pub target_station: u8,
    pub priority: WorkloadPriority,
    pub work_kind: u8,
    pub max_ms: u16,
    pub max_energy_mj: u32,
    pub payload_hash: [u8; 8],
}

impl CapabilityLease {
    #[must_use]
    pub fn body(&self) -> [u8; LEASE_BODY_BYTES] {
        let mut out = [0u8; LEASE_BODY_BYTES];
        out[0..4].copy_from_slice(&self.lease_id.to_le_bytes());
        out[4] = self.issuer_station;
        out[5] = self.target_station;
        out[6] = self.priority.code();
        out[7] = self.work_kind;
        out[8..10].copy_from_slice(&self.max_ms.to_le_bytes());
        out[10..14].copy_from_slice(&self.max_energy_mj.to_le_bytes());
        out[14..22].copy_from_slice(&self.payload_hash);
        out
    }

    /// 30-byte wire form: 22-byte body + 8-byte keyed tag.
    #[must_use]
    pub fn encode(&self, key: &[u8; KEY_LEN]) -> [u8; LEASE_WIRE_BYTES] {
        let body = self.body();
        let mut out = [0u8; LEASE_WIRE_BYTES];
        out[..LEASE_BODY_BYTES].copy_from_slice(&body);
        out[LEASE_BODY_BYTES..].copy_from_slice(&tag8(key, b"lease", &[&body]));
        out
    }

    /// Decode and authenticate. `None` for a wrong length, bad tag, unknown priority, zero
    /// lease id, zero stations, or issuer == target.
    #[must_use]
    pub fn decode(wire: &[u8], key: &[u8; KEY_LEN]) -> Option<Self> {
        if wire.len() != LEASE_WIRE_BYTES {
            return None;
        }
        let (body, tag) = wire.split_at(LEASE_BODY_BYTES);
        if !ct_eq(&tag8(key, b"lease", &[body]), tag) {
            return None;
        }
        let lease = Self {
            lease_id: u32::from_le_bytes([body[0], body[1], body[2], body[3]]),
            issuer_station: body[4],
            target_station: body[5],
            priority: WorkloadPriority::from_code(body[6])?,
            work_kind: body[7],
            max_ms: u16::from_le_bytes([body[8], body[9]]),
            max_energy_mj: u32::from_le_bytes([body[10], body[11], body[12], body[13]]),
            payload_hash: body[14..22].try_into().ok()?,
        };
        if lease.lease_id == 0
            || lease.issuer_station == 0
            || lease.target_station == 0
            || lease.issuer_station == lease.target_station
        {
            return None;
        }
        Some(lease)
    }
}

/// Executor's outcome for one lease.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkStatus {
    Ok,
    /// Work was done, but on a node that was outside the class's preferred state (warm).
    DegradedFallback,
    /// Executor declined: its own cost rules forbid this class right now. No work was done.
    RejectedOverCost,
    /// Executor stopped because the lease's time or energy bound was reached.
    BudgetExceeded,
}

impl WorkStatus {
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::DegradedFallback => 1,
            Self::RejectedOverCost => 2,
            Self::BudgetExceeded => 3,
        }
    }

    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Ok),
            1 => Some(Self::DegradedFallback),
            2 => Some(Self::RejectedOverCost),
            3 => Some(Self::BudgetExceeded),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::DegradedFallback => "degraded_fallback",
            Self::RejectedOverCost => "rejected_over_cost",
            Self::BudgetExceeded => "budget_exceeded",
        }
    }
}

/// What the executor says happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkReceipt {
    pub lease_id: u32,
    pub executor_station: u8,
    pub status: WorkStatus,
    pub elapsed_ms: u16,
    /// Executor's estimate (see module docs), not a measurement.
    pub energy_mj: u32,
    pub result_digest: [u8; 8],
}

impl WorkReceipt {
    #[must_use]
    pub fn body(&self) -> [u8; RECEIPT_BODY_BYTES] {
        let mut out = [0u8; RECEIPT_BODY_BYTES];
        out[0..4].copy_from_slice(&self.lease_id.to_le_bytes());
        out[4] = self.executor_station;
        out[5] = self.status.code();
        out[6..8].copy_from_slice(&self.elapsed_ms.to_le_bytes());
        out[8..12].copy_from_slice(&self.energy_mj.to_le_bytes());
        out[12..20].copy_from_slice(&self.result_digest);
        out
    }

    /// Witness tag: binds this receipt to the exact lease body it answers.
    #[must_use]
    pub fn witness_tag(&self, lease: &CapabilityLease, key: &[u8; KEY_LEN]) -> [u8; 8] {
        tag8(key, b"receipt", &[&lease.body(), &self.body()])
    }

    /// 28-byte wire form: 20-byte body + 8-byte witness tag.
    #[must_use]
    pub fn encode(&self, lease: &CapabilityLease, key: &[u8; KEY_LEN]) -> [u8; RECEIPT_WIRE_BYTES] {
        let mut out = [0u8; RECEIPT_WIRE_BYTES];
        out[..RECEIPT_BODY_BYTES].copy_from_slice(&self.body());
        out[RECEIPT_BODY_BYTES..].copy_from_slice(&self.witness_tag(lease, key));
        out
    }

    /// Parse the fields and return the unverified witness tag alongside. The tag can only be
    /// checked once the matching lease is known, which is [`adjudicate_receipt`]'s job.
    #[must_use]
    pub fn decode(wire: &[u8]) -> Option<(Self, [u8; EXCHANGE_TAG_BYTES])> {
        if wire.len() != RECEIPT_WIRE_BYTES {
            return None;
        }
        let (body, tag) = wire.split_at(RECEIPT_BODY_BYTES);
        Some((
            Self {
                lease_id: u32::from_le_bytes([body[0], body[1], body[2], body[3]]),
                executor_station: body[4],
                status: WorkStatus::from_code(body[5])?,
                elapsed_ms: u16::from_le_bytes([body[6], body[7]]),
                energy_mj: u32::from_le_bytes([body[8], body[9], body[10], body[11]]),
                result_digest: body[12..20].try_into().ok()?,
            },
            tag.try_into().ok()?,
        ))
    }
}

/// The deterministic result of a lease's work, for kinds the issuer can recompute.
/// `None` for an unknown `work_kind`.
#[must_use]
pub fn expected_digest(lease: &CapabilityLease) -> Option<[u8; 8]> {
    match lease.work_kind {
        WORK_KIND_DIGEST => Some(digest_probe(&lease.payload_hash, DIGEST_PROBE_ROUNDS)),
        WORK_KIND_ECHO => {
            let mut out = lease.payload_hash;
            for b in &mut out {
                *b = !*b;
            }
            Some(out)
        }
        _ => None,
    }
}

/// `rounds` chained BLAKE3 hashes seeded with `payload_hash`, truncated to 8 bytes. Never
/// all-zero: a zero result is replaced by `0x01` in the first byte.
#[must_use]
pub fn digest_probe(payload_hash: &[u8; 8], rounds: u32) -> [u8; 8] {
    let mut state = blake3_xof::hash(payload_hash);
    for round in 0..rounds {
        let mut hasher = blake3_xof::Hasher::new();
        hasher.update(&state).update(&round.to_le_bytes());
        state = hasher.finalize();
    }
    let mut out = [0u8; 8];
    out.copy_from_slice(&state[..8]);
    if out == [0u8; 8] {
        out[0] = 1;
    }
    out
}

/// Modelled energy for running `elapsed_us` on a node of `watt_tier`
/// (`tier * 2500 mW`), in millijoules, rounded up so real work never costs zero.
#[must_use]
pub fn estimate_energy_mj(elapsed_us: u64, watt_tier: u8) -> u32 {
    let milliwatts = u64::from(watt_tier.clamp(1, 16)) * MODEL_MILLIWATTS_PER_TIER;
    let micro_mj = elapsed_us.saturating_mul(milliwatts); // mW * us = nJ
    let mj = micro_mj.div_ceil(1_000_000);
    u32::try_from(mj).unwrap_or(u32::MAX)
}

/// Why a receipt was not accepted as a valid witness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdjudicationError {
    LeaseIdMismatch,
    /// The receipt names a station other than the lease's target.
    WrongExecutor,
    /// The witness tag does not bind this receipt to this lease under the exchange key.
    BadWitnessTag,
    /// The executor reported that it declined or ran out of budget; nothing is owed.
    ExecutorDeclined(WorkStatus),
    OverTime,
    OverEnergy,
    ZeroDigest,
    /// The digest is not what this lease's deterministic work produces.
    DigestMismatch,
}

impl AdjudicationError {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LeaseIdMismatch => "lease_id_mismatch",
            Self::WrongExecutor => "wrong_executor",
            Self::BadWitnessTag => "bad_witness_tag",
            Self::ExecutorDeclined(WorkStatus::RejectedOverCost) => "executor_rejected_over_cost",
            Self::ExecutorDeclined(_) => "executor_budget_exceeded",
            Self::OverTime => "over_time",
            Self::OverEnergy => "over_energy",
            Self::ZeroDigest => "zero_digest",
            Self::DigestMismatch => "digest_mismatch",
        }
    }
}

/// A receipt that passed every check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidWitness {
    pub lease_id: u32,
    pub executor_station: u8,
    pub status: WorkStatus,
    pub elapsed_ms: u16,
    pub energy_mj: u32,
    /// `true` when the digest was recomputed and matched; `false` when the work kind is one
    /// the issuer cannot recompute and only the bounds and tag were checked.
    pub digest_recomputed: bool,
}

/// Decide whether `receipt` is a valid witness for `lease`.
///
/// Uses only the lease, the receipt, its tag and the exchange key: no routing state, no cost
/// table, no clock. Checks, in order: lease id, executor station == lease target, witness tag,
/// executor status, `elapsed_ms <= max_ms`, `energy_mj <= max_energy_mj`, non-zero digest, and
/// for recomputable work kinds the digest value itself.
pub fn adjudicate_receipt(
    lease: &CapabilityLease,
    receipt: &WorkReceipt,
    witness_tag: &[u8; EXCHANGE_TAG_BYTES],
    key: &[u8; KEY_LEN],
) -> Result<ValidWitness, AdjudicationError> {
    if receipt.lease_id != lease.lease_id {
        return Err(AdjudicationError::LeaseIdMismatch);
    }
    if receipt.executor_station != lease.target_station {
        return Err(AdjudicationError::WrongExecutor);
    }
    if !ct_eq(&receipt.witness_tag(lease, key), witness_tag) {
        return Err(AdjudicationError::BadWitnessTag);
    }
    if matches!(receipt.status, WorkStatus::RejectedOverCost | WorkStatus::BudgetExceeded) {
        return Err(AdjudicationError::ExecutorDeclined(receipt.status));
    }
    if receipt.elapsed_ms > lease.max_ms {
        return Err(AdjudicationError::OverTime);
    }
    if receipt.energy_mj > lease.max_energy_mj {
        return Err(AdjudicationError::OverEnergy);
    }
    if receipt.result_digest == [0u8; 8] {
        return Err(AdjudicationError::ZeroDigest);
    }
    let expected = expected_digest(lease);
    if let Some(want) = expected {
        if !ct_eq(&want, &receipt.result_digest) {
            return Err(AdjudicationError::DigestMismatch);
        }
    }
    Ok(ValidWitness {
        lease_id: receipt.lease_id,
        executor_station: receipt.executor_station,
        status: receipt.status,
        elapsed_ms: receipt.elapsed_ms,
        energy_mj: receipt.energy_mj,
        digest_recomputed: expected.is_some(),
    })
}

/// Executor side: decide and perform the work for an authenticated lease addressed to
/// `local`. `elapsed_us_of` runs the probe and returns `(digest, elapsed_us)`; it is only
/// called when the executor's own cost rules admit the lease's priority.
///
/// Returns the receipt to send back. A declined lease gets a zero-energy, zero-digest receipt
/// with [`WorkStatus::RejectedOverCost`], so the issuer learns why instead of timing out.
pub fn execute_lease(
    lease: &CapabilityLease,
    local: &NodePersistenceCost,
    run: impl FnOnce(&CapabilityLease) -> ([u8; 8], u64),
) -> WorkReceipt {
    let declined = |status| WorkReceipt {
        lease_id: lease.lease_id,
        executor_station: local.station_tag,
        status,
        elapsed_ms: 0,
        energy_mj: 0,
        result_digest: [0u8; 8],
    };
    if lease.target_station != local.station_tag
        || eligibility(lease.priority, local, false).is_err()
        || expected_digest(lease).is_none()
    {
        return declined(WorkStatus::RejectedOverCost);
    }
    let (digest, elapsed_us) = run(lease);
    let elapsed_ms_wide = elapsed_us.div_ceil(1_000);
    let energy_mj = estimate_energy_mj(elapsed_us, local.watt_tier);
    if elapsed_ms_wide > u64::from(lease.max_ms) || energy_mj > lease.max_energy_mj {
        let mut receipt = declined(WorkStatus::BudgetExceeded);
        receipt.elapsed_ms = u16::try_from(elapsed_ms_wide).unwrap_or(u16::MAX);
        receipt.energy_mj = energy_mj;
        return receipt;
    }
    WorkReceipt {
        lease_id: lease.lease_id,
        executor_station: local.station_tag,
        status: if local.thermal_zone == ZONE_COOL {
            WorkStatus::Ok
        } else {
            WorkStatus::DegradedFallback
        },
        elapsed_ms: elapsed_ms_wide as u16,
        energy_mj,
        result_digest: digest,
    }
}

/// Leases this node issued and is still waiting on (bounded, oldest evicted last).
#[derive(Clone, Debug, Default)]
pub struct LeaseBook {
    pending: Vec<(CapabilityLease, u8, u64)>,
    next_id: u32,
    pub issued: u64,
    pub timed_out: u64,
}

impl LeaseBook {
    #[must_use]
    pub const fn new() -> Self {
        Self { pending: Vec::new(), next_id: 0, issued: 0, timed_out: 0 }
    }

    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Allocate the next lease id (never zero, never one that is still pending).
    pub fn next_lease_id(&mut self, seed: u32) -> u32 {
        if self.next_id == 0 {
            self.next_id = seed | 1;
        }
        loop {
            self.next_id = self.next_id.wrapping_add(1);
            let id = self.next_id;
            if id != 0 && !self.pending.iter().any(|(l, _, _)| l.lease_id == id) {
                return id;
            }
        }
    }

    /// Record a lease sent on `slot`. `false` when the book is full.
    pub fn register(&mut self, lease: CapabilityLease, slot: u8, now_ms: u64) -> bool {
        if self.pending.len() >= MAX_PENDING_LEASES
            || self.pending.iter().any(|(l, _, _)| l.lease_id == lease.lease_id)
        {
            return false;
        }
        self.pending.push((lease, slot, now_ms));
        self.issued = self.issued.saturating_add(1);
        true
    }

    /// Remove and return the pending lease with `lease_id`, with the slot it was sent on and
    /// when. A receipt for a lease that is not pending (never issued, already answered, or
    /// timed out) gets `None`, which is what stops a replayed receipt being credited twice.
    pub fn take(&mut self, lease_id: u32) -> Option<(CapabilityLease, u8, u64)> {
        let idx = self.pending.iter().position(|(l, _, _)| l.lease_id == lease_id)?;
        Some(self.pending.remove(idx))
    }

    /// Undo a `register` whose passenger could not be boarded.
    pub fn cancel(&mut self, lease_id: u32) {
        if self.take(lease_id).is_some() {
            self.issued = self.issued.saturating_sub(1);
        }
    }

    /// Drop leases older than [`LEASE_TIMEOUT_MS`]; returns the ones dropped.
    pub fn expire(&mut self, now_ms: u64) -> Vec<CapabilityLease> {
        let mut dropped = Vec::new();
        self.pending.retain(|(lease, _, sent_ms)| {
            if now_ms.saturating_sub(*sent_ms) > LEASE_TIMEOUT_MS {
                dropped.push(*lease);
                false
            } else {
                true
            }
        });
        self.timed_out = self.timed_out.saturating_add(dropped.len() as u64);
        dropped
    }
}

/// Per-peer exchange account. Energy figures are receipt estimates in millijoules.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LedgerEntry {
    pub station: u8,
    /// Energy this node spent working for `station` (receipts we sent with work done).
    pub credits_earned_mj: u64,
    /// Energy `station` spent working for us, counted only for adjudicated-valid receipts.
    pub credits_spent_mj: u64,
    pub jobs_offloaded: u64,
    /// Locally accounted flip forwarding work, in profile milli-work units.
    pub relay_work_earned_milli: u64,
    pub relay_work_spent_milli: u64,
    pub jobs_executed_for_peer: u64,
    pub jobs_declined_for_peer: u64,
    pub receipts_valid: u64,
    pub receipts_rejected: u64,
    pub leases_timed_out: u64,
}

impl LedgerEntry {
    /// Positive when the peer owes us, negative when we owe the peer (millijoules).
    #[must_use]
    pub fn balance_mj(&self) -> i128 {
        i128::from(self.credits_earned_mj) - i128::from(self.credits_spent_mj)
    }
}

/// Off-chain integer credit ledger, at most [`MAX_LEDGER_PEERS`] stations.
#[derive(Clone, Debug, Default)]
pub struct ResourceLedger {
    entries: Vec<LedgerEntry>,
    pub jobs_routed_local: u64,
    pub jobs_offloaded: u64,
    pub jobs_deferred_persistence: u64,
    pub jobs_degraded_local: u64,
    /// Events for stations that did not fit in the bounded table.
    pub overflow_dropped: u64,
}

impl ResourceLedger {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            jobs_routed_local: 0,
            jobs_offloaded: 0,
            jobs_deferred_persistence: 0,
            jobs_degraded_local: 0,
            overflow_dropped: 0,
        }
    }

    #[must_use]
    pub fn entries(&self) -> &[LedgerEntry] {
        &self.entries
    }

    #[must_use]
    pub fn entry(&self, station: u8) -> Option<&LedgerEntry> {
        self.entries.iter().find(|e| e.station == station)
    }

    fn entry_mut(&mut self, station: u8) -> Option<&mut LedgerEntry> {
        if let Some(idx) = self.entries.iter().position(|e| e.station == station) {
            return self.entries.get_mut(idx);
        }
        if self.entries.len() >= MAX_LEDGER_PEERS {
            self.overflow_dropped = self.overflow_dropped.saturating_add(1);
            return None;
        }
        self.entries.push(LedgerEntry { station, ..LedgerEntry::default() });
        self.entries.last_mut()
    }

    pub fn record_relay_work(&mut self, station: u8, earned: u32, spent: u32) {
        if let Some(e) = self.entry_mut(station) {
            e.relay_work_earned_milli = e.relay_work_earned_milli.saturating_add(u64::from(earned));
            e.relay_work_spent_milli = e.relay_work_spent_milli.saturating_add(u64::from(spent));
        }
    }

    /// Record the router's decision for one job.
    pub fn record_decision(&mut self, decision: &RouteDecision) {
        match decision {
            RouteDecision::Local { degraded, .. } => {
                self.jobs_routed_local = self.jobs_routed_local.saturating_add(1);
                if degraded.is_some() {
                    self.jobs_degraded_local = self.jobs_degraded_local.saturating_add(1);
                }
            }
            RouteDecision::Offload { station, .. } => {
                self.jobs_offloaded = self.jobs_offloaded.saturating_add(1);
                if let Some(e) = self.entry_mut(*station) {
                    e.jobs_offloaded = e.jobs_offloaded.saturating_add(1);
                }
            }
            RouteDecision::Defer { .. } => {
                self.jobs_deferred_persistence = self.jobs_deferred_persistence.saturating_add(1);
            }
        }
    }

    /// Issuer side: apply the adjudicator's verdict on a receipt from `station`.
    pub fn record_verdict(
        &mut self,
        station: u8,
        verdict: &Result<ValidWitness, AdjudicationError>,
    ) {
        let Some(e) = self.entry_mut(station) else {
            return;
        };
        match verdict {
            Ok(w) => {
                e.receipts_valid = e.receipts_valid.saturating_add(1);
                e.credits_spent_mj = e.credits_spent_mj.saturating_add(u64::from(w.energy_mj));
            }
            Err(_) => e.receipts_rejected = e.receipts_rejected.saturating_add(1),
        }
    }

    /// Executor side: record the receipt this node is about to send to `issuer`.
    pub fn record_executed(&mut self, issuer: u8, receipt: &WorkReceipt) {
        let Some(e) = self.entry_mut(issuer) else {
            return;
        };
        match receipt.status {
            WorkStatus::Ok | WorkStatus::DegradedFallback => {
                e.jobs_executed_for_peer = e.jobs_executed_for_peer.saturating_add(1);
                e.credits_earned_mj =
                    e.credits_earned_mj.saturating_add(u64::from(receipt.energy_mj));
            }
            WorkStatus::RejectedOverCost | WorkStatus::BudgetExceeded => {
                e.jobs_declined_for_peer = e.jobs_declined_for_peer.saturating_add(1);
            }
        }
    }

    pub fn record_timeout(&mut self, station: u8) {
        if let Some(e) = self.entry_mut(station) {
            e.leases_timed_out = e.leases_timed_out.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subway::{
        Passenger, SubwayStation, CAP_CARRIAGE_READY, CAP_ETH_L2, MAX_PASSENGER_PAYLOAD,
        MAX_SUBWAY_TTL, SUBWAY_CAR_BYTES,
    };

    const KEY: [u8; KEY_LEN] = [0x5A; KEY_LEN];

    fn node(station: u8, zone: u8, temp: u8) -> NodePersistenceCost {
        NodePersistenceCost {
            station_tag: station,
            thermal_zone: zone,
            temp_c: temp,
            power_flags: POWER_AC | POWER_ACCEPTS_BATCH,
            battery_pct: BATTERY_NONE,
            idle_e_cores: 4,
            idle_p_cores: 2,
            watt_tier: 4,
        }
    }

    fn on_battery(mut n: NodePersistenceCost, pct: u8) -> NodePersistenceCost {
        n.power_flags = (n.power_flags & !POWER_AC) | POWER_ON_BATTERY;
        n.battery_pct = pct;
        n
    }

    fn peer(slot: u8, cost: NodePersistenceCost) -> PeerCost {
        PeerCost { slot, cost, age_ms: 1_000 }
    }

    fn lease(issuer: u8, target: u8) -> CapabilityLease {
        CapabilityLease {
            lease_id: 0x1234_5678,
            issuer_station: issuer,
            target_station: target,
            priority: WorkloadPriority::P3Opportunistic,
            work_kind: WORK_KIND_DIGEST,
            max_ms: 500,
            max_energy_mj: 5_000,
            payload_hash: *b"ayeos-40",
        }
    }

    fn honest_receipt(l: &CapabilityLease) -> WorkReceipt {
        WorkReceipt {
            lease_id: l.lease_id,
            executor_station: l.target_station,
            status: WorkStatus::Ok,
            elapsed_ms: 3,
            energy_mj: 30,
            result_digest: expected_digest(l).unwrap(),
        }
    }

    #[test]
    fn cool_ac_beats_warm_ac_beats_battery_beats_hot() {
        let cool = node(1, ZONE_COOL, 45);
        let warm = node(1, ZONE_WARM, 85);
        let battery = on_battery(node(1, ZONE_COOL, 45), 70);
        let hot = node(1, ZONE_HOT, 94);
        assert_eq!(cool.cost_milli(), 4_000);
        assert_eq!(warm.cost_milli(), (4_000 + 35 * 40) * 4);
        assert_eq!(battery.cost_milli(), 4_000 * 10);
        assert_eq!(hot.cost_milli(), (4_000 + 44 * 40) * 16);
        assert!(cool.cost_milli() < warm.cost_milli());
        assert!(warm.cost_milli() < battery.cost_milli());
        assert!(battery.cost_milli() < hot.cost_milli());
        // The ordering holds at every battery level from full down to 20 %, and at every
        // temperature inside each zone.
        for pct in 20..=100 {
            let b = on_battery(node(1, ZONE_COOL, 45), pct).cost_milli();
            for warm_t in 76..=89 {
                assert!(node(1, ZONE_WARM, warm_t).cost_milli() < b, "pct={pct} warm={warm_t}");
            }
            for hot_t in 83..=125 {
                assert!(b < node(1, ZONE_HOT, hot_t).cost_milli(), "pct={pct} hot={hot_t}");
            }
        }
        // Heat and battery multiply rather than add.
        let hot_battery = on_battery(hot, 70);
        assert_eq!(hot_battery.cost_milli(), hot.cost_milli() * 10);
        // Draining the battery never makes a node cheaper.
        let mut last = 0;
        for pct in (0..=100u8).rev() {
            let c = on_battery(cool, pct).cost_milli();
            assert!(c >= last, "pct={pct}");
            last = c;
        }
        // Unknown level on battery is treated as worst case.
        assert_eq!(on_battery(cool, BATTERY_NONE).battery_multiplier(), 32);
    }

    #[test]
    fn cost_is_monotonic_in_temperature_and_never_overflows() {
        for zone in [ZONE_COOL, ZONE_WARM, ZONE_HOT] {
            let mut last = 0;
            for temp in 0..=255u8 {
                let c = node(1, zone, temp).cost_milli();
                assert!(c >= last);
                last = c;
            }
        }
        let worst = NodePersistenceCost {
            station_tag: 1,
            thermal_zone: 200,
            temp_c: 255,
            power_flags: POWER_ON_BATTERY,
            battery_pct: 0,
            idle_e_cores: 0,
            idle_p_cores: 0,
            watt_tier: 255,
        };
        assert_eq!(worst.cost_milli(), 19_456_000);
        // A busy node costs twice an idle one; tier 0 is read as tier 1.
        let mut busy = node(1, ZONE_COOL, 40);
        busy.idle_e_cores = 0;
        busy.idle_p_cores = 0;
        assert_eq!(busy.cost_milli(), 2 * node(1, ZONE_COOL, 40).cost_milli());
        let mut mcu = node(1, ZONE_COOL, 40);
        mcu.watt_tier = 0;
        assert_eq!(mcu.cost_milli(), 1_000);
    }

    #[test]
    fn node_cost_round_trips_in_eight_bytes_and_rejects_garbage() {
        let n = on_battery(node(77, ZONE_WARM, 84), 63);
        let wire = n.encode();
        assert_eq!(wire.len(), 8);
        assert_eq!(NodePersistenceCost::decode(&wire), Some(n));
        assert!(NodePersistenceCost::decode(&wire[..7]).is_none());
        assert!(NodePersistenceCost::decode(&[0u8; 9]).is_none());
        for (idx, bad) in [(0usize, 0u8), (0, 255), (4, 101), (4, 254)] {
            let mut w = wire;
            w[idx] = bad;
            assert!(NodePersistenceCost::decode(&w).is_none(), "byte {idx}={bad}");
        }
        // Out-of-range zone and temperature decode pessimistically.
        let mut w = wire;
        w[1] = 9;
        w[2] = 250;
        let d = NodePersistenceCost::decode(&w).unwrap();
        assert_eq!((d.thermal_zone, d.temp_c), (ZONE_HOT, 125));
        // Encoding clamps the temperature too.
        assert_eq!(node(1, ZONE_HOT, 200).encode()[2], 125);
    }

    #[test]
    fn eligibility_table_matches_the_documented_rules() {
        use FallbackReason::*;
        use WorkloadPriority::*;
        let cool = node(2, ZONE_COOL, 40);
        let warm = node(2, ZONE_WARM, 84);
        let hot = node(2, ZONE_HOT, 95);
        let batt = on_battery(cool, 70);
        let low = on_battery(cool, 15);
        let mut busy = cool;
        busy.idle_e_cores = 0;
        busy.idle_p_cores = 0;
        let mut no_batch = cool;
        no_batch.power_flags &= !POWER_ACCEPTS_BATCH;

        for p in WorkloadPriority::ALL {
            for local in [true, false] {
                assert_eq!(eligibility(p, &cool, local), Ok(()));
                assert_eq!(eligibility(p, &hot, local), Err(ThermalHot));
            }
        }
        assert_eq!(eligibility(P0Interactive, &warm, true), Ok(()));
        assert_eq!(eligibility(P0Interactive, &warm, false), Err(ThermalWarm));
        assert_eq!(eligibility(P1ActiveUser, &warm, false), Ok(()));
        assert_eq!(eligibility(P2Background, &warm, false), Ok(()));
        assert_eq!(eligibility(P3Opportunistic, &warm, true), Err(ThermalWarm));
        assert_eq!(eligibility(P3Opportunistic, &warm, false), Err(ThermalWarm));

        assert_eq!(eligibility(P0Interactive, &batt, true), Ok(()));
        assert_eq!(eligibility(P1ActiveUser, &batt, false), Ok(()));
        assert_eq!(eligibility(P0Interactive, &low, true), Err(LowBattery));
        assert_eq!(eligibility(P1ActiveUser, &low, false), Err(LowBattery));
        // Background classes never touch a battery, even a full one.
        for pct in [100, 99, 80, 50, 1] {
            let b = on_battery(cool, pct);
            assert_eq!(eligibility(P2Background, &b, true), Err(OnBattery));
            assert_eq!(eligibility(P3Opportunistic, &b, false), Err(OnBattery));
        }
        assert_eq!(eligibility(P2Background, &busy, true), Err(NoIdleCores));
        assert_eq!(eligibility(P0Interactive, &busy, true), Ok(()));
        assert_eq!(eligibility(P3Opportunistic, &no_batch, false), Err(BatchNotAccepted));
        assert_eq!(eligibility(P3Opportunistic, &no_batch, true), Ok(()));
        assert_eq!(eligibility(P1ActiveUser, &no_batch, false), Ok(()));
    }

    #[test]
    fn p3_defers_when_every_node_is_warm_hot_or_on_battery() {
        use WorkloadPriority::P3Opportunistic as P3;
        let hot_local = node(1, ZONE_HOT, 92);
        let peers = [
            peer(1, node(2, ZONE_WARM, 84)),
            peer(2, node(3, ZONE_HOT, 96)),
            peer(3, on_battery(node(4, ZONE_COOL, 40), 100)),
        ];
        assert_eq!(
            route(P3, &hot_local, &peers),
            RouteDecision::Defer { reason: FallbackReason::ThermalHot }
        );
        assert_eq!(
            route(P3, &node(1, ZONE_WARM, 83), &peers),
            RouteDecision::Defer { reason: FallbackReason::ThermalWarm }
        );
        assert_eq!(
            route(P3, &on_battery(node(1, ZONE_COOL, 40), 95), &peers),
            RouteDecision::Defer { reason: FallbackReason::OnBattery }
        );
        // No peers at all: still a deferral, never a forced local run.
        assert_eq!(
            route(P3, &hot_local, &[]),
            RouteDecision::Defer { reason: FallbackReason::ThermalHot }
        );
        // One cool AC peer appears: the job leaves the hot node.
        let mut with_cool = peers.to_vec();
        with_cool.push(peer(9, node(5, ZONE_COOL, 41)));
        assert_eq!(
            route(P3, &hot_local, &with_cool),
            RouteDecision::Offload { slot: 9, station: 5, score_milli: 3_000 }
        );
        // The same cool peer with a stale advert, or refusing batch work, is not used.
        let mut stale = peer(9, node(5, ZONE_COOL, 41));
        stale.age_ms = COST_FRESH_MS + 1;
        assert!(matches!(route(P3, &hot_local, &[stale]), RouteDecision::Defer { .. }));
        let mut refusing = node(5, ZONE_COOL, 41);
        refusing.power_flags &= !POWER_ACCEPTS_BATCH;
        assert!(matches!(route(P3, &hot_local, &[peer(9, refusing)]), RouteDecision::Defer { .. }));
        // An advert claiming to be the local station is ignored.
        assert!(matches!(
            route(P3, &hot_local, &[peer(9, node(1, ZONE_COOL, 30))]),
            RouteDecision::Defer { .. }
        ));
    }

    #[test]
    fn p0_stays_local_until_hot_then_falls_back_to_a_cool_neighbor() {
        use WorkloadPriority::P0Interactive as P0;
        let cheap_peer = peer(3, {
            let mut n = node(7, ZONE_COOL, 30);
            n.watt_tier = 1;
            n
        });
        // Cool or warm local: latency wins, even though the peer is far cheaper.
        for local in [node(1, ZONE_COOL, 40), node(1, ZONE_WARM, 88)] {
            assert!(matches!(
                route(P0, &local, &[cheap_peer]),
                RouteDecision::Local { degraded: None, .. }
            ));
        }
        // Hot local: move to the cool neighbor.
        let hot = node(1, ZONE_HOT, 93);
        assert_eq!(
            route(P0, &hot, &[cheap_peer]),
            RouteDecision::Offload { slot: 3, station: 7, score_milli: 1_000 + 4_000 }
        );
        // Hot local and only a warm neighbor: P0 does not go to a warm peer, and it cannot
        // wait, so it runs locally and says so.
        assert_eq!(
            route(P0, &hot, &[peer(3, node(7, ZONE_WARM, 84))]),
            RouteDecision::Local {
                score_milli: hot.cost_milli(),
                degraded: Some(FallbackReason::ThermalHot)
            }
        );
        // P1 in the same spot does use the warm neighbor.
        assert!(matches!(
            route(WorkloadPriority::P1ActiveUser, &hot, &[peer(3, node(7, ZONE_WARM, 84))]),
            RouteDecision::Offload { station: 7, .. }
        ));
    }

    #[test]
    fn costlier_nodes_get_less_work_as_priority_drops() {
        use WorkloadPriority::*;
        // A warm laptop next to a cool desktop.
        let laptop = node(1, ZONE_WARM, 84);
        let mut desktop = node(2, ZONE_COOL, 38);
        desktop.watt_tier = 2;
        let peers = [peer(4, desktop)];
        assert!(matches!(route(P0Interactive, &laptop, &peers), RouteDecision::Local { .. }));
        for p in [P1ActiveUser, P2Background, P3Opportunistic] {
            assert!(
                matches!(route(p, &laptop, &peers), RouteDecision::Offload { station: 2, .. }),
                "{p:?}"
            );
        }
        // Two equally cool nodes: P1 stays local (the hop costs more than it saves), and a
        // tie always goes to local.
        let a = node(1, ZONE_COOL, 40);
        let b = node(2, ZONE_COOL, 40);
        assert!(matches!(route(P1ActiveUser, &a, &[peer(4, b)]), RouteDecision::Local { .. }));
        assert!(matches!(route(P3Opportunistic, &a, &[peer(4, b)]), RouteDecision::Local { .. }));
        // Background work prefers the node with idle E-cores.
        let mut p_only = node(2, ZONE_COOL, 40);
        p_only.idle_e_cores = 0;
        let mut local_p_only = a;
        local_p_only.idle_e_cores = 0;
        assert!(matches!(
            route(P2Background, &local_p_only, &[peer(4, b)]),
            RouteDecision::Offload { station: 2, .. }
        ));
        assert!(matches!(route(P2Background, &a, &[peer(4, p_only)]), RouteDecision::Local { .. }));
        // Among several eligible peers the cheapest wins; equal scores pick the lower slot.
        let hot = node(1, ZONE_HOT, 95);
        let d = route(
            P3Opportunistic,
            &hot,
            &[
                peer(8, node(5, ZONE_COOL, 60)),
                peer(6, node(6, ZONE_COOL, 40)),
                peer(2, node(7, ZONE_COOL, 40)),
            ],
        );
        assert_eq!(d, RouteDecision::Offload { slot: 2, station: 7, score_milli: 3_000 });
    }

    #[test]
    fn lease_and_receipt_round_trip_and_reject_tampering() {
        let l = lease(10, 20);
        let wire = l.encode(&KEY);
        assert_eq!(wire.len(), 30);
        assert_eq!(CapabilityLease::decode(&wire, &KEY), Some(l));
        // Every single-bit flip anywhere in the lease is caught.
        for byte in 0..wire.len() {
            for bit in 0..8 {
                let mut w = wire;
                w[byte] ^= 1 << bit;
                assert!(CapabilityLease::decode(&w, &KEY).is_none(), "byte {byte} bit {bit}");
            }
        }
        assert!(CapabilityLease::decode(&wire, &[0x5B; KEY_LEN]).is_none());
        assert!(CapabilityLease::decode(&wire[..29], &KEY).is_none());
        // Structurally invalid leases are refused even with a correct tag.
        for bad in [
            CapabilityLease { lease_id: 0, ..l },
            CapabilityLease { issuer_station: 0, ..l },
            CapabilityLease { target_station: 0, ..l },
            CapabilityLease { target_station: 10, ..l },
        ] {
            assert!(CapabilityLease::decode(&bad.encode(&KEY), &KEY).is_none());
        }
        let mut bad_priority = l.body();
        bad_priority[6] = 9;
        let mut forged = [0u8; LEASE_WIRE_BYTES];
        forged[..22].copy_from_slice(&bad_priority);
        forged[22..].copy_from_slice(&tag8(&KEY, b"lease", &[&bad_priority]));
        assert!(CapabilityLease::decode(&forged, &KEY).is_none());

        let r = honest_receipt(&l);
        let rw = r.encode(&l, &KEY);
        assert_eq!(rw.len(), 28);
        let (back, tag) = WorkReceipt::decode(&rw).unwrap();
        assert_eq!(back, r);
        assert!(adjudicate_receipt(&l, &back, &tag, &KEY).is_ok());
        assert!(WorkReceipt::decode(&rw[..27]).is_none());
        let mut bad_status = rw;
        bad_status[5] = 4;
        assert!(WorkReceipt::decode(&bad_status).is_none());
        // A lease tag is not a valid receipt tag for the same bytes (domain separation).
        assert_ne!(tag8(&KEY, b"lease", &[&l.body()]), tag8(&KEY, b"receipt", &[&l.body()]));
        assert_ne!(derive_exchange_key(&KEY), KEY);
    }

    #[test]
    fn lease_cost_and_receipt_ride_in_one_128_byte_encrypted_car() {
        let link_key = [0x11; KEY_LEN];
        let xkey = derive_exchange_key(&link_key);
        let mut a = SubwayStation::new(10, CAP_ETH_L2 | CAP_CARRIAGE_READY, link_key);
        let mut b = SubwayStation::new(20, CAP_ETH_L2 | CAP_CARRIAGE_READY, link_key);
        let (mac_a, mac_b) = ([2, 0, 0, 0, 0, 10], [2, 0, 0, 0, 0, 20]);
        let wa = a.emit_reach_whisper_10b();
        let wb = b.emit_reach_whisper_10b();
        let slot_b = a.ingest_whisper(mac_b, &wb, 1).unwrap();
        let slot_a = b.ingest_whisper(mac_a, &wa, 1).unwrap();

        let l = lease(10, 20);
        const _: () = assert!(LEASE_WIRE_BYTES <= MAX_PASSENGER_PAYLOAD);
        const _: () = assert!(RECEIPT_WIRE_BYTES <= MAX_PASSENGER_PAYLOAD);
        // A cost advert and a lease share one car from A to B.
        a.board_direct(slot_b, SVC_NODE_COST, &node(10, ZONE_HOT, 92).encode()).unwrap();
        a.board_direct(slot_b, SVC_WORK_LEASE, &l.encode(&xkey)).unwrap();
        let cars = a.depart_carriages();
        assert_eq!(cars.len(), 1);
        let (_, _, car) = cars[0];
        assert_eq!(car.len(), SUBWAY_CAR_BYTES);
        // The lease bytes are not visible in the encrypted car.
        let lease_wire = l.encode(&xkey);
        assert!(!car.windows(8).any(|w| w == &lease_wire[14..22]));
        let rep = b.receive_carriage(mac_a, &car, 2).unwrap();
        assert_eq!(rep.disembarked, 2);
        let inbox = b.inbox();
        let cost_in = inbox.iter().find(|m| m.service == SVC_NODE_COST).unwrap();
        assert_eq!(NodePersistenceCost::decode(&cost_in.payload).unwrap().thermal_zone, ZONE_HOT);
        let lease_in = inbox.iter().find(|m| m.service == SVC_WORK_LEASE).unwrap();
        let got = CapabilityLease::decode(&lease_in.payload, &xkey).unwrap();
        assert_eq!((got, lease_in.from_station), (l, 10));

        // B executes and answers in one car; A adjudicates.
        let receipt = execute_lease(&got, &node(20, ZONE_COOL, 41), |ls| {
            (expected_digest(ls).unwrap(), 2_400)
        });
        b.board_direct(slot_a, SVC_WORK_RECEIPT, &receipt.encode(&got, &xkey)).unwrap();
        let cars = b.depart_carriages();
        assert_eq!(cars.len(), 1);
        a.receive_carriage(mac_b, &cars[0].2, 3).unwrap();
        let rc = a.inbox().iter().find(|m| m.service == SVC_WORK_RECEIPT).unwrap();
        let (r, tag) = WorkReceipt::decode(&rc.payload).unwrap();
        let witness = adjudicate_receipt(&l, &r, &tag, &xkey).unwrap();
        assert_eq!(
            (witness.elapsed_ms, witness.energy_mj, witness.digest_recomputed),
            (3, 24, true)
        );
        // Two leases fit one car (2 * (4 + 30) + 2 <= 100); a third would need a second.
        for _ in 0..2 {
            let p =
                Passenger::new(20, SVC_WORK_LEASE, 10, MAX_SUBWAY_TTL, &l.encode(&xkey)).unwrap();
            a.board_for_slot(slot_b, p).unwrap();
        }
        assert_eq!(a.depart_carriages().len(), 1);
    }

    #[test]
    fn adjudication_is_independent_of_routing_and_rejects_bad_receipts() {
        // The router is happy to pick this peer...
        let hot_local = node(10, ZONE_HOT, 93);
        let peers = [peer(5, node(20, ZONE_COOL, 40))];
        assert!(matches!(
            route(WorkloadPriority::P3Opportunistic, &hot_local, &peers),
            RouteDecision::Offload { station: 20, .. }
        ));
        // ...and none of that helps a bad receipt.
        let l = lease(10, 20);
        let good = honest_receipt(&l);
        let tag = good.witness_tag(&l, &KEY);
        assert!(adjudicate_receipt(&l, &good, &tag, &KEY).is_ok());

        let judge = |r: WorkReceipt, resign: bool| {
            let t = if resign { r.witness_tag(&l, &KEY) } else { tag };
            adjudicate_receipt(&l, &r, &t, &KEY)
        };
        use AdjudicationError::*;
        // Forged: fields changed after tagging.
        assert_eq!(judge(WorkReceipt { energy_mj: 1, ..good }, false), Err(BadWitnessTag));
        assert_eq!(judge(WorkReceipt { elapsed_ms: 1, ..good }, false), Err(BadWitnessTag));
        // Forged: tagged under a different key (not a cluster member).
        let outsider = good.witness_tag(&l, &[9; KEY_LEN]);
        assert_eq!(adjudicate_receipt(&l, &good, &outsider, &KEY), Err(BadWitnessTag));
        // Replayed against a different lease: tag was for another lease body.
        let other = CapabilityLease { max_ms: 9_999, ..l };
        assert_eq!(adjudicate_receipt(&other, &good, &tag, &KEY), Err(BadWitnessTag));
        let other_id = CapabilityLease { lease_id: 7, ..l };
        assert_eq!(adjudicate_receipt(&other_id, &good, &tag, &KEY), Err(LeaseIdMismatch));
        // Wrong station, even correctly tagged by a real cluster member.
        assert_eq!(judge(WorkReceipt { executor_station: 21, ..good }, true), Err(WrongExecutor));
        assert_eq!(judge(WorkReceipt { executor_station: 10, ..good }, true), Err(WrongExecutor));
        // Over budget, correctly tagged.
        assert_eq!(judge(WorkReceipt { elapsed_ms: 501, ..good }, true), Err(OverTime));
        assert_eq!(judge(WorkReceipt { energy_mj: 5_001, ..good }, true), Err(OverEnergy));
        // Exactly on the bound is fine.
        assert!(judge(WorkReceipt { elapsed_ms: 500, energy_mj: 5_000, ..good }, true).is_ok());
        // No result, or the wrong result.
        assert_eq!(judge(WorkReceipt { result_digest: [0; 8], ..good }, true), Err(ZeroDigest));
        assert_eq!(judge(WorkReceipt { result_digest: [7; 8], ..good }, true), Err(DigestMismatch));
        // Executor said no: nothing is owed.
        for status in [WorkStatus::RejectedOverCost, WorkStatus::BudgetExceeded] {
            assert_eq!(judge(WorkReceipt { status, ..good }, true), Err(ExecutorDeclined(status)));
        }
        // Degraded-but-done work is still a valid witness.
        let degraded = judge(WorkReceipt { status: WorkStatus::DegradedFallback, ..good }, true);
        assert_eq!(degraded.unwrap().status, WorkStatus::DegradedFallback);
        // An unknown work kind cannot be recomputed: bounds and tag only, and it says so.
        let opaque = CapabilityLease { work_kind: 200, ..l };
        let r = WorkReceipt { result_digest: [3; 8], ..good };
        let w = adjudicate_receipt(&opaque, &r, &r.witness_tag(&opaque, &KEY), &KEY).unwrap();
        assert!(!w.digest_recomputed);
    }

    #[test]
    fn executor_refuses_work_its_own_cost_rules_forbid() {
        let l = lease(10, 20);
        let ran = core::cell::Cell::new(0u32);
        let run = |ls: &CapabilityLease| {
            ran.set(ran.get() + 1);
            (expected_digest(ls).unwrap(), 1_500u64)
        };
        // Cool AC executor: runs, 1.5 ms rounds up to 2 ms, 4 * 2.5 W * 1.5 ms = 15 mJ.
        let ok = execute_lease(&l, &node(20, ZONE_COOL, 40), run);
        assert_eq!((ok.status, ok.elapsed_ms, ok.energy_mj), (WorkStatus::Ok, 2, 15));
        assert_eq!(ran.get(), 1);
        // The issuer's router may have used a stale advert; the executor went hot, warm or
        // onto battery since, and declines P3 without running anything.
        for local in [
            node(20, ZONE_HOT, 95),
            node(20, ZONE_WARM, 84),
            on_battery(node(20, ZONE_COOL, 40), 100),
            node(21, ZONE_COOL, 40),
        ] {
            let r = execute_lease(&l, &local, run);
            assert_eq!(r.status, WorkStatus::RejectedOverCost);
            assert_eq!((r.energy_mj, r.elapsed_ms, r.result_digest), (0, 0, [0; 8]));
            let verdict = adjudicate_receipt(&l, &r, &r.witness_tag(&l, &KEY), &KEY);
            assert!(verdict.is_err());
        }
        assert_eq!(ran.get(), 1, "declined leases never ran the work");
        // Unknown work kind is declined rather than guessed at.
        let odd = CapabilityLease { work_kind: 99, ..l };
        assert_eq!(
            execute_lease(&odd, &node(20, ZONE_COOL, 40), run).status,
            WorkStatus::RejectedOverCost
        );
        // A P1 lease on a warm executor runs, flagged degraded.
        let p1 = CapabilityLease { priority: WorkloadPriority::P1ActiveUser, ..l };
        assert_eq!(
            execute_lease(&p1, &node(20, ZONE_WARM, 84), run).status,
            WorkStatus::DegradedFallback
        );
        // Work that overruns the lease is reported as such and adjudicated as nothing owed.
        let slow = execute_lease(&l, &node(20, ZONE_COOL, 40), |ls| {
            (expected_digest(ls).unwrap(), 600_000)
        });
        assert_eq!((slow.status, slow.elapsed_ms), (WorkStatus::BudgetExceeded, 600));
        let tight = CapabilityLease { max_energy_mj: 10, ..l };
        assert_eq!(
            execute_lease(&tight, &node(20, ZONE_COOL, 40), run).status,
            WorkStatus::BudgetExceeded
        );
    }

    #[test]
    fn digest_probe_and_energy_model_are_deterministic_integers() {
        let a = digest_probe(b"ayeos-40", DIGEST_PROBE_ROUNDS);
        assert_eq!(a, digest_probe(b"ayeos-40", DIGEST_PROBE_ROUNDS));
        assert_ne!(a, digest_probe(b"ayeos-41", DIGEST_PROBE_ROUNDS));
        assert_ne!(a, digest_probe(b"ayeos-40", DIGEST_PROBE_ROUNDS - 1));
        assert_ne!(a, [0; 8]);
        assert_eq!(
            expected_digest(&CapabilityLease { work_kind: WORK_KIND_ECHO, ..lease(1, 2) }),
            Some([!b'a', !b'y', !b'e', !b'o', !b's', !b'-', !b'4', !b'0'])
        );
        assert_eq!(estimate_energy_mj(0, 4), 0);
        assert_eq!(estimate_energy_mj(1, 1), 1, "any real work rounds up to 1 mJ");
        assert_eq!(estimate_energy_mj(1_000_000, 4), 10_000);
        assert_eq!(estimate_energy_mj(1_000_000, 0), 2_500);
        assert_eq!(estimate_energy_mj(1_000_000, 200), 40_000);
        assert_eq!(estimate_energy_mj(u64::MAX, 16), u32::MAX);
    }

    #[test]
    fn lease_book_is_bounded_and_a_receipt_can_only_be_claimed_once() {
        let mut book = LeaseBook::new();
        let id = book.next_lease_id(0);
        assert_ne!(id, 0);
        let l = CapabilityLease { lease_id: id, ..lease(10, 20) };
        assert!(book.register(l, 4, 1_000));
        assert!(!book.register(l, 4, 1_000), "duplicate id");
        assert_eq!(book.take(id), Some((l, 4, 1_000)));
        assert_eq!(book.take(id), None, "a replayed receipt finds nothing to claim");
        assert_eq!(book.take(0xDEAD), None, "a receipt for a lease never issued");

        // Ids are unique while pending, and the book stops at 16.
        let mut ids = Vec::new();
        for _ in 0..MAX_PENDING_LEASES {
            let id = book.next_lease_id(0);
            assert!(!ids.contains(&id));
            ids.push(id);
            assert!(book.register(CapabilityLease { lease_id: id, ..l }, 4, 2_000));
        }
        let extra = book.next_lease_id(0);
        assert!(!book.register(CapabilityLease { lease_id: extra, ..l }, 4, 2_000));
        assert_eq!(book.pending_len(), MAX_PENDING_LEASES);
        // Nothing expires at exactly the timeout; everything does 1 ms later.
        assert!(book.expire(2_000 + LEASE_TIMEOUT_MS).is_empty());
        assert_eq!(book.expire(2_001 + LEASE_TIMEOUT_MS).len(), MAX_PENDING_LEASES);
        assert_eq!((book.pending_len(), book.timed_out), (0, 16));
        assert_eq!(book.take(ids[0]), None, "a late receipt after timeout is not credited");
        // cancel() undoes a registration that never left.
        let id = book.next_lease_id(0);
        let before = book.issued;
        book.register(CapabilityLease { lease_id: id, ..l }, 4, 0);
        book.cancel(id);
        assert_eq!((book.issued, book.pending_len()), (before, 0));
        // The id counter wrapping past zero never hands out zero.
        let mut wrap = LeaseBook::new();
        wrap.next_id = u32::MAX - 1;
        assert_eq!(wrap.next_lease_id(0), u32::MAX);
        assert_eq!(wrap.next_lease_id(0), 1);
    }

    #[test]
    fn ledger_conserves_energy_between_two_stations() {
        // Station 10 (hot) leases 50 jobs to station 20 (cool); 20 leases 7 back.
        let mut ledger_a = ResourceLedger::new();
        let mut ledger_b = ResourceLedger::new();
        let (cost_a, cost_b) = (node(10, ZONE_COOL, 40), node(20, ZONE_COOL, 40));
        let run_jobs = |issuer: u8,
                        target: u8,
                        n: u32,
                        issuer_ledger: &mut ResourceLedger,
                        exec_ledger: &mut ResourceLedger,
                        exec_cost: &NodePersistenceCost| {
            for i in 0..n {
                let l = CapabilityLease {
                    lease_id: 1 + i,
                    payload_hash: (u64::from(i) * 0x9E37_79B9).to_le_bytes(),
                    ..lease(issuer, target)
                };
                issuer_ledger.record_decision(&RouteDecision::Offload {
                    slot: 1,
                    station: target,
                    score_milli: 0,
                });
                let r = execute_lease(&l, exec_cost, |ls| {
                    (expected_digest(ls).unwrap(), 900 + u64::from(i) * 137)
                });
                exec_ledger.record_executed(issuer, &r);
                let (back, tag) = WorkReceipt::decode(&r.encode(&l, &KEY)).unwrap();
                issuer_ledger.record_verdict(target, &adjudicate_receipt(&l, &back, &tag, &KEY));
            }
        };
        run_jobs(10, 20, 50, &mut ledger_a, &mut ledger_b, &cost_b);
        run_jobs(20, 10, 7, &mut ledger_b, &mut ledger_a, &cost_a);

        let a_view = *ledger_a.entry(20).unwrap();
        let b_view = *ledger_b.entry(10).unwrap();
        // What A says it spent at B is exactly what B says it earned from A, and vice versa.
        assert_eq!(a_view.credits_spent_mj, b_view.credits_earned_mj);
        assert_eq!(a_view.credits_earned_mj, b_view.credits_spent_mj);
        assert_eq!(a_view.balance_mj(), -b_view.balance_mj());
        assert!(a_view.credits_spent_mj > a_view.credits_earned_mj);
        assert_eq!(
            (a_view.jobs_offloaded, a_view.receipts_valid, a_view.receipts_rejected),
            (50, 50, 0)
        );
        assert_eq!((b_view.jobs_executed_for_peer, b_view.jobs_offloaded), (50, 7));
        assert_eq!((ledger_a.jobs_offloaded, ledger_b.jobs_offloaded), (50, 7));

        // A rejected receipt moves no credit on the issuer's side.
        let l = lease(10, 20);
        let forged = WorkReceipt { energy_mj: 4_999, ..honest_receipt(&l) };
        let spent_before = ledger_a.entry(20).unwrap().credits_spent_mj;
        ledger_a.record_verdict(20, &adjudicate_receipt(&l, &forged, &[0; 8], &KEY));
        let e = ledger_a.entry(20).unwrap();
        assert_eq!((e.credits_spent_mj, e.receipts_rejected), (spent_before, 1));
        // A declined lease earns the executor nothing.
        let declined = execute_lease(&l, &node(20, ZONE_HOT, 95), |_| ([1; 8], 1));
        let earned_before = ledger_b.entry(10).unwrap().credits_earned_mj;
        ledger_b.record_executed(10, &declined);
        let e = ledger_b.entry(10).unwrap();
        assert_eq!((e.credits_earned_mj, e.jobs_declined_for_peer), (earned_before, 1));
    }

    #[test]
    fn ledger_counts_decisions_saturates_and_stays_bounded() {
        let mut ledger = ResourceLedger::new();
        ledger.record_decision(&RouteDecision::Local { score_milli: 1, degraded: None });
        ledger.record_decision(&RouteDecision::Local {
            score_milli: 1,
            degraded: Some(FallbackReason::ThermalHot),
        });
        ledger.record_decision(&RouteDecision::Defer { reason: FallbackReason::ThermalHot });
        ledger.record_timeout(9);
        assert_eq!(
            (
                ledger.jobs_routed_local,
                ledger.jobs_degraded_local,
                ledger.jobs_deferred_persistence
            ),
            (2, 1, 1)
        );
        assert_eq!(ledger.entry(9).unwrap().leases_timed_out, 1);

        // 64 stations fit; the 65th is counted as dropped and allocates nothing.
        let mut ledger = ResourceLedger::new();
        for station in 1..=200u8 {
            ledger.record_timeout(station);
        }
        assert_eq!(ledger.entries().len(), MAX_LEDGER_PEERS);
        assert_eq!(ledger.overflow_dropped, 200 - MAX_LEDGER_PEERS as u64);
        assert!(ledger.entry(65).is_none());

        // Saturating math: u64::MAX credit plus more stays at u64::MAX.
        let mut ledger = ResourceLedger::new();
        let w = ValidWitness {
            lease_id: 1,
            executor_station: 2,
            status: WorkStatus::Ok,
            elapsed_ms: 1,
            energy_mj: u32::MAX,
            digest_recomputed: true,
        };
        ledger.record_verdict(2, &Ok(w));
        ledger.entry_mut(2).unwrap().credits_spent_mj = u64::MAX - 5;
        ledger.record_verdict(2, &Ok(w));
        let e = ledger.entry(2).unwrap();
        assert_eq!(e.credits_spent_mj, u64::MAX);
        assert_eq!(e.balance_mj(), -i128::from(u64::MAX));
    }

    #[test]
    fn priority_codes_names_and_parsing_are_stable() {
        for p in WorkloadPriority::ALL {
            assert_eq!(WorkloadPriority::from_code(p.code()), Some(p));
            assert_eq!(WorkloadPriority::parse(p.as_str()), Some(p));
        }
        assert_eq!(WorkloadPriority::parse("P3"), Some(WorkloadPriority::P3Opportunistic));
        assert_eq!(WorkloadPriority::parse("p4"), None);
        assert_eq!(WorkloadPriority::from_code(4), None);
        for code in 0..4 {
            assert_eq!(WorkStatus::from_code(code).unwrap().code(), code);
        }
        assert!(WorkloadPriority::P0Interactive < WorkloadPriority::P3Opportunistic);
        // Service ids do not collide with the existing Subway services 0x01..=0x07.
        for svc in [SVC_NODE_COST, SVC_WORK_LEASE, SVC_WORK_RECEIPT] {
            assert!(svc > crate::subway::SVC_WAVE_PULSE);
        }
    }
}
