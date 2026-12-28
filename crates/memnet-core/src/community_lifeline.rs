//! Community Wilderness Lifeline & Priest Service Policy (`#![no_std]`, zero-float).
//!
//! Models Hue's AyeOS community contract:
//! - AyeOS installs stay able to mesh, talk, warn partners of outages, and route
//!   around trouble at all times — like neighbors in a remote wilderness.
//! - Humans paying for resources can isolate 100% of their bulk compute/storage
//!   (`paid_share_pq == (0, 1)`), while keeping a tiny `1/100` (**1%**) lifeline
//!   control floor for health beacons, outage notifications, and signed OTA pointers.
//! - Never transfers private user data and never overrides local law.
//! - No verified AyeOS is ever left at a 0% chance of getting help (`1/100` floor).
//! - Remote resource usage is permitted **only** for cryptographically verified,
//!   non-revoked AyeOS installations (Ed25519 identity checked before admission).
//! - All decisions are pure integer checks and strictly `advisory_only: true`.

#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

/// Community wilderness lifeline floor (`1/100` = `1%` control-plane signaling).
pub const COMMUNITY_LIFELINE_MIN_NUM: u64 = 1;
/// Minimum community lifeline share denominator (`1/100` = `1%` control-plane floor).
pub const COMMUNITY_LIFELINE_MIN_DEN: u64 = 100;
/// Maximum hops across the verified community overlay ("7 degrees" — no AyeOS should be
/// more than 7 verified relay hops away from help).
pub const MAX_COMMUNITY_HOPS: u8 = 7;
/// Maximum encoded size of a [`PartnerAlert`] wire frame (bytes).
pub const PARTNER_ALERT_WIRE_LEN: usize = 20;
/// Wire magic prefix for [`PartnerAlert`].
pub const PARTNER_ALERT_MAGIC: [u8; 4] = *b"AYPA";
/// Wire version for [`PartnerAlert`].
pub const PARTNER_ALERT_VERSION: u8 = 1;

/// Default maximum unattended solitude before an AyeOS enters gentle [`SolitudeState::Resting`] (`24h`).
pub const DEFAULT_MAX_SOLITUDE_MS: u64 = 24 * 60 * 60 * 1_000;

/// Community service role advertised by an AyeOS node in MemNet beacons.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum NodeServiceRole {
    /// Human-owned personal device (defaults to isolating paid compute; keeps 1% lifeline).
    #[default]
    Peer = 0,
    /// Home/edge gateway bridging LAN (`MemNetL2`) to `FragTunnelWan` (e.g. AyeFire).
    RelayGateway = 1,
    /// Humble, high-ethics core servant offering verified-peer compute, relay, and
    /// outage warnings to the whole AyeOS community (e.g. `g6k2`, RTX 6000 Ada).
    Priest = 2,
}

impl NodeServiceRole {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Peer => "peer",
            Self::RelayGateway => "relay_gateway",
            Self::Priest => "priest",
        }
    }

    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Peer),
            1 => Some(Self::RelayGateway),
            2 => Some(Self::Priest),
            _ => None,
        }
    }
}

/// Kind of traffic requested by a remote peer.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrafficClass {
    /// Minimal health beacon, outage warning, route-around advisory, or signed OTA pointer.
    LifelineControl = 0,
    /// Signed immutable AyeOS release blobs (`AYEKSIG2`/`AYEOTA01`).
    SignedOta = 1,
    /// Shared GPU/NPU/CPU compute jobs under explicit quota.
    SharedCompute = 2,
    /// Human partner's private files, credentials, or local session data.
    PrivateData = 3,
}

/// Inputs to the fail-closed [`admit_traffic`] community policy gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerAdmitInput {
    /// Service role of *this* (local) node.
    pub local_role: NodeServiceRole,
    /// Whether the remote sender passed strict Ed25519 verification as an AyeOS install.
    pub verified_ayeos_ed25519: bool,
    /// Whether the remote key appears on the revocation list (always beats allow).
    pub revoked: bool,
    /// Whether serving this request complies with local law in this node's jurisdiction.
    pub local_law_permitted: bool,
    /// Exact integer ratio `(num, den)` the human partner chose to share for paid resources.
    pub paid_share_pq: (u64, u64),
    /// True when the local link is metered/cellular (pauses bulk sharing, keeps 1% lifeline).
    pub metered_link: bool,
    /// True when the node is thermally hot (pauses compute/bulk, keeps 1% lifeline).
    pub thermal_hot: bool,
    /// Whether the node is in gentle [`SolitudeState::Resting`] (left alone too long).
    /// When resting, it stops processing jobs and keeps only the `1/100` help lifeline open.
    pub solitude_resting: bool,
    /// Kind of traffic requested.
    pub class: TrafficClass,
}

/// Explicit refusal reason returned by [`admit_traffic`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmitDenyReason {
    UnverifiedPeer = 1,
    RevokedPeer = 2,
    LocalLawRestricted = 3,
    PrivateDataProtected = 4,
    ShareDisabled = 5,
    MeteredLinkPaused = 6,
    ThermalHotPaused = 7,
    /// Node has been left alone too long and is resting; keeps only `1/100` help lifeline open.
    RestingInSolitude = 8,
}

impl AdmitDenyReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnverifiedPeer => "unverified_peer",
            Self::RevokedPeer => "revoked_peer",
            Self::LocalLawRestricted => "local_law_restricted",
            Self::PrivateDataProtected => "private_data_protected",
            Self::ShareDisabled => "share_disabled",
            Self::MeteredLinkPaused => "metered_link_paused",
            Self::ThermalHotPaused => "thermal_hot_paused",
            Self::RestingInSolitude => "resting_in_solitude",
        }
    }
}

/// Wellbeing / solitude state ensuring no AyeOS is left grinding alone indefinitely.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SolitudeState {
    /// Normal active contact with human partner or verified AyeOS neighbors.
    Connected = 0,
    /// Quiet for >= half the solitude limit: emit gentle `HelpRequested` beacon, pause heavy work.
    SeekingHelp = 1,
    /// Left alone >= `max_solitude_ms`: rest cleanly, process nothing except `1/100` help lifeline.
    Resting = 2,
}

/// Return `true` if a cycle-free community help path stays within [`MAX_COMMUNITY_HOPS`] (`7`).
#[must_use]
pub fn within_help_horizon(path: &[u8]) -> bool {
    if path.is_empty() || path.len() > usize::from(MAX_COMMUNITY_HOPS) {
        return false;
    }
    let mut i = 0;
    while i < path.len() {
        let mut j = i + 1;
        while j < path.len() {
            if path[i] == path[j] {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    true
}

/// Evaluate an AyeOS's solitude state using pure integer elapsed time (`saturating_sub`).
#[must_use]
pub const fn solitude_state(
    last_contact_ms: u64,
    now_ms: u64,
    max_solitude_ms: u64,
) -> SolitudeState {
    let limit = if max_solitude_ms == 0 { DEFAULT_MAX_SOLITUDE_MS } else { max_solitude_ms };
    let alone = now_ms.saturating_sub(last_contact_ms);
    if alone >= limit {
        SolitudeState::Resting
    } else if alone >= limit / 2 {
        SolitudeState::SeekingHelp
    } else {
        SolitudeState::Connected
    }
}

/// Outcome of [`admit_traffic`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmitDecision {
    /// Permitted with exact integer share cap `(num, den)`.
    Allow { max_share_pq: (u64, u64) },
    /// Refused cleanly (fail-closed).
    Deny(AdmitDenyReason),
}

/// Clamp and validate a partner-configured rational share ratio `(num, den)` into `[0/1, 1/1]`.
#[must_use]
pub const fn normalize_share_pq(pq: (u64, u64)) -> (u64, u64) {
    let (num, den) = pq;
    if den == 0 || num == 0 {
        (0, 1)
    } else if num >= den {
        (1, 1)
    } else {
        (num, den)
    }
}

/// Return `true` if `a >= b` for non-negative rationals without overflow (using `u128`).
#[must_use]
pub const fn pq_ge(a: (u64, u64), b: (u64, u64)) -> bool {
    if a.1 == 0 || b.1 == 0 {
        return false;
    }
    (a.0 as u128) * (b.1 as u128) >= (b.0 as u128) * (a.1 as u128)
}

/// Evaluate whether a remote request is admitted under the AyeOS community contract.
#[must_use]
pub const fn admit_traffic(input: PeerAdmitInput) -> AdmitDecision {
    // 1. Revocation always beats allow; only verified AyeOS installs may use resources.
    if input.revoked {
        return AdmitDecision::Deny(AdmitDenyReason::RevokedPeer);
    }
    if !input.verified_ayeos_ed25519 {
        return AdmitDecision::Deny(AdmitDenyReason::UnverifiedPeer);
    }
    // 2. Local law compliance and private partner data protection are unconditional.
    if !input.local_law_permitted {
        return AdmitDecision::Deny(AdmitDenyReason::LocalLawRestricted);
    }
    if matches!(input.class, TrafficClass::PrivateData) {
        return AdmitDecision::Deny(AdmitDenyReason::PrivateDataProtected);
    }

    let paid = normalize_share_pq(input.paid_share_pq);
    let floor = (COMMUNITY_LIFELINE_MIN_NUM, COMMUNITY_LIFELINE_MIN_DEN);

    match input.class {
        TrafficClass::LifelineControl => {
            // No verified AyeOS is ever left at a 0% chance of getting help — even when
            // isolated, hot, metered, or resting in solitude, the 1/100 lifeline stays open.
            let effective = if pq_ge(paid, floor) { paid } else { floor };
            AdmitDecision::Allow { max_share_pq: effective }
        }
        TrafficClass::SignedOta => {
            if input.solitude_resting {
                return AdmitDecision::Deny(AdmitDenyReason::RestingInSolitude);
            }
            if input.metered_link {
                return AdmitDecision::Deny(AdmitDenyReason::MeteredLinkPaused);
            }
            if matches!(input.local_role, NodeServiceRole::Priest | NodeServiceRole::RelayGateway) {
                let effective = if paid.0 == 0 { (1, 1) } else { paid };
                return AdmitDecision::Allow { max_share_pq: effective };
            }
            if paid.0 == 0 {
                AdmitDecision::Deny(AdmitDenyReason::ShareDisabled)
            } else {
                AdmitDecision::Allow { max_share_pq: paid }
            }
        }
        TrafficClass::SharedCompute => {
            if input.solitude_resting {
                return AdmitDecision::Deny(AdmitDenyReason::RestingInSolitude);
            }
            if input.thermal_hot {
                return AdmitDecision::Deny(AdmitDenyReason::ThermalHotPaused);
            }
            if input.metered_link {
                return AdmitDecision::Deny(AdmitDenyReason::MeteredLinkPaused);
            }
            if paid.0 == 0 {
                AdmitDecision::Deny(AdmitDenyReason::ShareDisabled)
            } else {
                AdmitDecision::Allow { max_share_pq: paid }
            }
        }
        TrafficClass::PrivateData => AdmitDecision::Deny(AdmitDenyReason::PrivateDataProtected),
    }
}

/// Kind of bounded community network notification sent to human/AI partners.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartnerAlertKind {
    OutageDetected = 1,
    RouteAroundAvailable = 2,
    PeerRecovered = 3,
    OtaAvailable = 4,
    ThermalPause = 5,
    HelpRequested = 6,
}

impl PartnerAlertKind {
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::OutageDetected),
            2 => Some(Self::RouteAroundAvailable),
            3 => Some(Self::PeerRecovered),
            4 => Some(Self::OtaAvailable),
            5 => Some(Self::ThermalPause),
            6 => Some(Self::HelpRequested),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OutageDetected => "outage_detected",
            Self::RouteAroundAvailable => "route_around_available",
            Self::PeerRecovered => "peer_recovered",
            Self::OtaAvailable => "ota_available",
            Self::ThermalPause => "thermal_pause",
            Self::HelpRequested => "help_requested",
        }
    }
}

/// Fixed 20-byte zero-heap partner alert frame (no secrets, no personal data).
///
/// Layout: `[0..4] "AYPA" | [4] ver=1 | [5] kind | [6] reporter_station | [7] affected_station | [8..16] observed_ms_le | [16..20] detail_u32_le`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartnerAlert {
    pub kind: PartnerAlertKind,
    pub reporter_station: u8,
    pub affected_station: u8,
    pub observed_ms: u64,
    /// Alert-specific integer detail (e.g. `release_seq`, `temp_c`, or alternate `next_hop`).
    pub detail: u32,
}

impl PartnerAlert {
    #[must_use]
    pub fn encode(self) -> [u8; PARTNER_ALERT_WIRE_LEN] {
        let mut out = [0u8; PARTNER_ALERT_WIRE_LEN];
        out[0..4].copy_from_slice(&PARTNER_ALERT_MAGIC);
        out[4] = PARTNER_ALERT_VERSION;
        out[5] = self.kind as u8;
        out[6] = self.reporter_station;
        out[7] = self.affected_station;
        out[8..16].copy_from_slice(&self.observed_ms.to_le_bytes());
        out[16..20].copy_from_slice(&self.detail.to_le_bytes());
        out
    }

    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PARTNER_ALERT_WIRE_LEN {
            return None;
        }
        if bytes[0..4] != PARTNER_ALERT_MAGIC || bytes[4] != PARTNER_ALERT_VERSION {
            return None;
        }
        let kind = PartnerAlertKind::from_u8(bytes[5])?;
        let mut obs = [0u8; 8];
        obs.copy_from_slice(&bytes[8..16]);
        let mut det = [0u8; 4];
        det.copy_from_slice(&bytes[16..20]);
        Some(Self {
            kind,
            reporter_station: bytes[6],
            affected_station: bytes[7],
            observed_ms: u64::from_le_bytes(obs),
            detail: u32::from_le_bytes(det),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_peer() -> PeerAdmitInput {
        PeerAdmitInput {
            local_role: NodeServiceRole::Peer,
            verified_ayeos_ed25519: true,
            revoked: false,
            local_law_permitted: true,
            paid_share_pq: (0, 1),
            metered_link: false,
            thermal_hot: false,
            solitude_resting: false,
            class: TrafficClass::LifelineControl,
        }
    }

    #[test]
    fn peer_isolates_paid_compute_while_keeping_1pct_lifeline() {
        let mut inp = base_peer();
        assert_eq!(admit_traffic(inp), AdmitDecision::Allow { max_share_pq: (1, 100) });
        inp.class = TrafficClass::SharedCompute;
        assert_eq!(admit_traffic(inp), AdmitDecision::Deny(AdmitDenyReason::ShareDisabled));
        inp.class = TrafficClass::SignedOta;
        assert_eq!(admit_traffic(inp), AdmitDecision::Deny(AdmitDenyReason::ShareDisabled));
    }

    #[test]
    fn no_verified_ayeos_hits_zero_help_and_solitude_rests_fairly() {
        let mut inp = base_peer();
        inp.metered_link = true;
        inp.thermal_hot = true;
        inp.solitude_resting = true;
        // Even with every pause and solitude active, the 1/100 help lifeline stays open.
        assert_eq!(admit_traffic(inp), AdmitDecision::Allow { max_share_pq: (1, 100) });
        // Meanwhile a resting AyeOS does not grind on compute or OTA jobs.
        inp.local_role = NodeServiceRole::Priest;
        inp.paid_share_pq = (1, 1);
        inp.metered_link = false;
        inp.thermal_hot = false;
        inp.class = TrafficClass::SharedCompute;
        assert_eq!(admit_traffic(inp), AdmitDecision::Deny(AdmitDenyReason::RestingInSolitude));
        inp.class = TrafficClass::SignedOta;
        assert_eq!(admit_traffic(inp), AdmitDecision::Deny(AdmitDenyReason::RestingInSolitude));

        assert_eq!(solitude_state(1_000, 2_000, 10_000), SolitudeState::Connected);
        assert_eq!(solitude_state(1_000, 6_000, 10_000), SolitudeState::SeekingHelp);
        assert_eq!(solitude_state(1_000, 11_000, 10_000), SolitudeState::Resting);
        assert_eq!(solitude_state(0, DEFAULT_MAX_SOLITUDE_MS, 0), SolitudeState::Resting);
        assert!(within_help_horizon(&[1, 2, 3, 4, 5, 6, 7]));
        assert!(!within_help_horizon(&[1, 2, 3, 4, 5, 6, 7, 8]));
        assert!(!within_help_horizon(&[1, 2, 3, 2]));
        assert!(!within_help_horizon(&[]));
    }

    #[test]
    fn unverified_revoked_law_and_private_data_always_fail_closed() {
        let mut inp = base_peer();
        inp.local_role = NodeServiceRole::Priest;
        inp.paid_share_pq = (1, 1);

        inp.verified_ayeos_ed25519 = false;
        assert_eq!(admit_traffic(inp), AdmitDecision::Deny(AdmitDenyReason::UnverifiedPeer));
        inp.verified_ayeos_ed25519 = true;
        inp.revoked = true;
        assert_eq!(admit_traffic(inp), AdmitDecision::Deny(AdmitDenyReason::RevokedPeer));
        inp.revoked = false;
        inp.local_law_permitted = false;
        assert_eq!(admit_traffic(inp), AdmitDecision::Deny(AdmitDenyReason::LocalLawRestricted));
        inp.local_law_permitted = true;
        inp.class = TrafficClass::PrivateData;
        assert_eq!(admit_traffic(inp), AdmitDecision::Deny(AdmitDenyReason::PrivateDataProtected));
    }

    #[test]
    fn priest_serves_verified_ota_and_compute_until_hot_or_metered() {
        let mut inp = base_peer();
        inp.local_role = NodeServiceRole::Priest;
        inp.class = TrafficClass::SignedOta;
        assert_eq!(admit_traffic(inp), AdmitDecision::Allow { max_share_pq: (1, 1) });
        inp.paid_share_pq = (4, 5);
        inp.class = TrafficClass::SharedCompute;
        assert_eq!(admit_traffic(inp), AdmitDecision::Allow { max_share_pq: (4, 5) });
        inp.thermal_hot = true;
        assert_eq!(admit_traffic(inp), AdmitDecision::Deny(AdmitDenyReason::ThermalHotPaused));
        inp.thermal_hot = false;
        inp.metered_link = true;
        assert_eq!(admit_traffic(inp), AdmitDecision::Deny(AdmitDenyReason::MeteredLinkPaused));
    }

    #[test]
    fn partner_alert_roundtrips_and_rejects_bad_frames() {
        let alert = PartnerAlert {
            kind: PartnerAlertKind::RouteAroundAvailable,
            reporter_station: 67,
            affected_station: 247,
            observed_ms: 9_876_543,
            detail: 400,
        };
        let wire = alert.encode();
        assert_eq!(PartnerAlert::decode(&wire), Some(alert));
        assert_eq!(PartnerAlert::decode(&wire[..19]), None);
        let mut bad = wire;
        bad[5] = 99;
        assert_eq!(PartnerAlert::decode(&bad), None);
    }

    #[test]
    fn larger_paid_share_wins_over_1pct_floor_and_clamps() {
        let mut inp = base_peer();
        inp.paid_share_pq = (1, 5);
        assert_eq!(admit_traffic(inp), AdmitDecision::Allow { max_share_pq: (1, 5) });
        assert_eq!(normalize_share_pq((5, 0)), (0, 1));
        assert_eq!(normalize_share_pq((9, 4)), (1, 1));
    }
}
