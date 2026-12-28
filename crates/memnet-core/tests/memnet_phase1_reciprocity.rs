//! TDD tests for MemNet Phase 1: Verified Exposure Priority, Free-Rider Penalty,
//! Anti-Sybil Receipt Deduplication, and Unconditional 1/100 Community Lifeline Floor.

use memnet_core::community_lifeline::{
    NodeServiceRole, PeerAdmitInput, TrafficClass, COMMUNITY_LIFELINE_MIN_DEN,
    COMMUNITY_LIFELINE_MIN_NUM,
};
use memnet_core::reciprocity::{
    PeerExposureAdvert, ReciprocityDeny, ReciprocityEngine, ReciprocityTier, EXPOSE_CACHE_STORAGE,
    EXPOSE_CPU_COMPUTE, EXPOSE_GPU_NPU, EXPOSE_RELAY, EXPOSE_SENSOR_GNSS_SDR,
};
use memnet_core::resource_exchange::WorkloadPriority;

fn pubkey(tag: u8) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[0] = tag;
    k[31] = tag ^ 0xA5;
    k
}

fn base_community(class: TrafficClass) -> PeerAdmitInput {
    PeerAdmitInput {
        local_role: NodeServiceRole::Peer,
        verified_ayeos_ed25519: true,
        revoked: false,
        local_law_permitted: true,
        paid_share_pq: (1, 1),
        metered_link: false,
        thermal_hot: false,
        solitude_resting: false,
        class,
    }
}

#[test]
fn exposing_and_fulfilling_resources_elevates_priority_and_weight() {
    let mut eng = ReciprocityEngine::new();
    let alice = pubkey(1);

    eng.record_exposure_advert(PeerExposureAdvert {
        peer_pubkey: alice,
        exposed_mask: EXPOSE_GPU_NPU | EXPOSE_CACHE_STORAGE | EXPOSE_RELAY | EXPOSE_SENSOR_GNSS_SDR,
        cache_quota_kib: 64 * 1024,
        relay_bps_class: 4,
        advertised_ms: 1_000,
    });

    // Advertising alone without verified fulfillment keeps peer Probationary (anti-bluffing).
    let pre = eng.evaluate_request(
        &alice,
        WorkloadPriority::P2Background,
        base_community(TrafficClass::SharedCompute),
    );
    assert_eq!(pre.tier, ReciprocityTier::Probationary);
    assert!(pre.admitted);

    // Once Alice fulfills real work and serves cache hits, she climbs to Champion and earns priority boost.
    eng.record_peer_served_us(&alice, 101, 600, true);
    eng.record_peer_served_us(&alice, 102, 600, true);
    eng.record_cache_hit_served_for_us(&alice, 103, 4096);

    let post = eng.evaluate_request(
        &alice,
        WorkloadPriority::P2Background,
        base_community(TrafficClass::SharedCompute),
    );
    assert!(post.admitted);
    assert_eq!(post.tier, ReciprocityTier::Champion);
    // Exposing + fulfilling boosts P2Background -> P1ActiveUser!
    assert_eq!(post.effective_priority, WorkloadPriority::P1ActiveUser);
    assert!(post.queue_weight > pre.queue_weight);
    assert_eq!(post.max_share_pq, (1, 1));
}

#[test]
fn lying_about_exposed_resources_while_declining_or_forging_triggers_penalty() {
    let mut eng = ReciprocityEngine::new();
    let bluffer = pubkey(2);

    // Claims to expose everything...
    eng.record_exposure_advert(PeerExposureAdvert {
        peer_pubkey: bluffer,
        exposed_mask: EXPOSE_CPU_COMPUTE | EXPOSE_GPU_NPU | EXPOSE_CACHE_STORAGE | EXPOSE_RELAY,
        cache_quota_kib: 128 * 1024,
        relay_bps_class: 5,
        advertised_ms: 1_000,
    });
    // ...but repeatedly declines/times out and sends a forged witness!
    eng.record_peer_failed_or_declined(&bluffer);
    eng.record_peer_failed_or_declined(&bluffer);
    eng.record_peer_forged_witness(&bluffer);

    let verdict = eng.evaluate_request(
        &bluffer,
        WorkloadPriority::P1ActiveUser,
        base_community(TrafficClass::SharedCompute),
    );
    assert_eq!(verdict.tier, ReciprocityTier::Penalized);
    assert!(!verdict.admitted);
    assert_eq!(verdict.deny_reason, Some(ReciprocityDeny::ForgedWitnesses));
    assert_eq!(verdict.effective_priority, WorkloadPriority::P3Opportunistic);
}

#[test]
fn non_sharing_freerider_is_penalized_and_denied_bulk_compute_but_keeps_1pct_lifeline() {
    let mut eng = ReciprocityEngine::new();
    let leech = pubkey(3);

    // Leech exposes nothing and consumes beyond the probationary grace budget.
    eng.record_we_served_peer(&leech, 201, 500);
    eng.record_we_served_peer(&leech, 202, 500);
    eng.record_we_served_peer(&leech, 203, 500);

    // SharedCompute request must be denied as FreeRiderPenalized and demoted to P3.
    let compute = eng.evaluate_request(
        &leech,
        WorkloadPriority::P1ActiveUser,
        base_community(TrafficClass::SharedCompute),
    );
    assert_eq!(compute.tier, ReciprocityTier::Penalized);
    assert!(!compute.admitted);
    assert_eq!(compute.deny_reason, Some(ReciprocityDeny::FreeRiderPenalized));
    assert_eq!(compute.effective_priority, WorkloadPriority::P3Opportunistic);
    assert!(compute.pri_update_hint.is_some());

    // Emergency LifelineControl MUST STILL be admitted at the 1/100 wilderness floor!
    let lifeline = eng.evaluate_request(
        &leech,
        WorkloadPriority::P0Interactive,
        base_community(TrafficClass::LifelineControl),
    );
    assert!(lifeline.admitted);
    assert_eq!(lifeline.max_share_pq, (COMMUNITY_LIFELINE_MIN_NUM, COMMUNITY_LIFELINE_MIN_DEN));

    // Revoked peer gets HARD DENY even for LifelineControl!
    let mut revoked_inp = base_community(TrafficClass::LifelineControl);
    revoked_inp.revoked = true;
    let revoked_verdict =
        eng.evaluate_request(&leech, WorkloadPriority::P0Interactive, revoked_inp);
    assert!(!revoked_verdict.admitted);
    assert_eq!(revoked_verdict.deny_reason, Some(ReciprocityDeny::CommunityPolicyDenied));
}

#[test]
fn duplicate_receipt_ids_cannot_double_mint_credits() {
    let mut eng = ReciprocityEngine::new();
    let bob = pubkey(4);

    assert!(eng.record_peer_served_us(&bob, 9001, 400, true));
    // Replaying the exact same receipt ID must be rejected and mint 0 additional credit!
    assert!(!eng.record_peer_served_us(&bob, 9001, 400, true));

    let acct = eng.account(&bob).expect("bob account exists");
    assert_eq!(acct.work_served_for_us_units, 400);
    assert_eq!(acct.valid_witnesses, 1);

    // Zero-unit credit spam must NOT inflate valid_witnesses or flush dedup ring!
    assert!(!eng.record_peer_served_us(&bob, 9002, 0, true));
    assert_eq!(eng.account(&bob).unwrap().valid_witnesses, 1);

    // Same receipt ID in debit ring is independent of credit ring (separate rings).
    assert!(eng.record_we_served_peer(&bob, 9001, 100));
    assert!(!eng.record_we_served_peer(&bob, 9001, 100));
    assert_eq!(eng.account(&bob).unwrap().work_we_served_units, 100);
}
