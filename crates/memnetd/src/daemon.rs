//! Cross-platform `memnetd` node engine and live 4-node router-virus survival proof.

use memnet_core::circle_flip::{
    chunk_and_seal_circle, derive_hop_key, open_hop, originate_hop, reassemble_and_open_circle,
    CircleFlipError, CircleKey, CircleKeyRing, HopHeader, InnerMode, SealedCircleBlob,
};
use memnet_core::community_lifeline::{
    NodeServiceRole, PeerAdmitInput, TrafficClass, COMMUNITY_LIFELINE_MIN_DEN,
    COMMUNITY_LIFELINE_MIN_NUM,
};
use memnet_core::memnet_cache::{CacheConfig, CachePutParams, MemNetCache};
use memnet_core::reciprocity::{
    PeerExposureAdvert, ReciprocityEngine, EXPOSE_CACHE_STORAGE, EXPOSE_RELAY,
};
use memnet_core::resource_exchange::WorkloadPriority;
use memnet_core::transport::{
    select_best_neighbor_link, LinkMetrics, MemNetLink, NeighborFrame, TransportMedium,
};

use crate::modem::OpticalOokLink;
use crate::udp_link::UdpNeighborLink;

/// Structured receipt returned by [`run_router_virus_survival_demo`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SurvivalSummary {
    pub wan_cut_survived: bool,
    pub selected_failover_medium: TransportMedium,
    pub relay_stayed_blind: bool,
    pub circle_member_decrypted_after_author_offline: bool,
    pub ttl_renewed_on_read: bool,
    pub freerider_bulk_denied: bool,
    pub freerider_lifeline_preserved: bool,
    pub recovered_payload: Vec<u8>,
}

fn demo_key(seed: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = seed.wrapping_mul(29).wrapping_add(i as u8);
    }
    out
}

fn community_policy(class: TrafficClass) -> PeerAdmitInput {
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

/// Run a real live 4-node MemNet survival proof across real OS UDP sockets and
/// zero-float Optical OOK modulation:
///
/// - **WAN router virus strikes** (`UdpWan` hits 100% loss).
/// - **Author `A` (station 1)** fails over to router-independent neighbor links,
///   seals a Circle-encrypted emergency message, and transmits over real OS UDP
///   to **Blind Relay/Cache `B` (station 2)**.
/// - **Relay `B`** opens only the outer hop, caches the opaque BLAKE3 chunk with
///   a sliding TTL, proves it CANNOT decrypt the Circle payload (`NotInCircle`),
///   and **Author `A` goes completely offline**.
/// - **Circle Member `C` (station 3)** fetches the cached chunk over **Optical Light**
///   (`OpticalOokLink` Manchester pulses), renewing `B`'s cache TTL on read, and
///   decrypts the original payload using its `CircleKeyRing`.
/// - **Free-Rider `D`** (who exposes nothing and drains compute) is denied bulk
///   compute while retaining the unconditional `1/100` (1%) emergency lifeline.
pub fn run_router_virus_survival_demo() -> Result<SurvivalSummary, String> {
    // 1. Bind real OS UDP links: a dead WAN link + live local neighbor link A <-> B.
    let mut dead_wan = UdpNeighborLink::bind("127.0.0.1:0", TransportMedium::UdpWan)
        .map_err(|e| format!("bind wan: {e}"))?;
    dead_wan.set_metrics(LinkMetrics {
        rssi_dbm: -120,
        rtt_us: 3_000_000,
        bandwidth_bps: 50_000_000,
        loss_ppm: 1_000_000, // Router virus killed WAN!
        mtu_bytes: 1_280,
    });

    let mut link_a_to_b = UdpNeighborLink::bind("127.0.0.1:0", TransportMedium::EthernetL2)
        .map_err(|e| format!("bind A: {e}"))?;
    let mut link_b_rx = UdpNeighborLink::bind("127.0.0.1:0", TransportMedium::EthernetL2)
        .map_err(|e| format!("bind B: {e}"))?;
    let addr_b = link_b_rx.local_addr().map_err(|e| format!("addr B: {e}"))?;
    link_a_to_b.set_peer(addr_b);

    let mut links = [dead_wan, link_a_to_b];
    let chosen = select_best_neighbor_link(&links, 160, true)
        .ok_or_else(|| String::from("no surviving local neighbor link"))?;
    let selected_failover_medium = links[chosen].medium();
    let wan_cut_survived = !selected_failover_medium.requires_internet_router();

    // 2. Circle setup & sealing at Author A.
    let circle_key = CircleKey { circle_id: demo_key(0xC1), epoch: 3, secret: demo_key(0x77) };
    let author_pub = demo_key(0xAA);
    let relay_pub = demo_key(0xBB);
    let member_pub = demo_key(0xCC);
    let leech_pub = demo_key(0xDD);
    let msg = b"MEMNET-LIVE: Router virus hit; meet at Solar Shed #3.";

    let (manifest, blobs) =
        chunk_and_seal_circle(&circle_key, &author_pub, msg, 128, demo_key(0x19))
            .map_err(|e| format!("seal circle: {e:?}"))?;
    let blob = &blobs[0];

    let k_ab = derive_hop_key(&demo_key(0xAB), 1, 2);
    let hop_ab = originate_hop(
        HopHeader {
            next_station: 2,
            dst_station: 3,
            ttl: 4,
            priority: WorkloadPriority::P1ActiveUser,
            transport: selected_failover_medium.to_flip_transport_kind(),
            mode: InnerMode::Circle,
            chunk_index: 0,
            chunk_total: 1,
            content_hash: blob.content_hash,
        },
        &blob.wire,
        &k_ab,
        [0x11; 16],
    )
    .map_err(|e| format!("originate hop: {e:?}"))?;

    // Send over real OS UDP neighbor socket from A -> B.
    let tx_ab = NeighborFrame::from_slice(selected_failover_medium, 2, &hop_ab)
        .map_err(|e| format!("frame ab: {e:?}"))?;
    links[chosen].send_frame(&tx_ab).map_err(|e| format!("send ab: {e:?}"))?;
    // Author A now goes completely offline!
    drop(links);

    // 3. Blind Relay & Cache B receives over real OS UDP, caches opaque blob, fails to decrypt.
    let rx_b = link_b_rx
        .recv_frame_blocking_ms(1_000)
        .map_err(|e| format!("recv b: {e:?}"))?
        .ok_or_else(|| String::from("relay B received nothing"))?;
    let opened_b = open_hop(rx_b.as_slice(), 2, &k_ab).map_err(|e| format!("open b: {e:?}"))?;
    if !opened_b.verify_payload_hash() {
        return Err(String::from("payload hash verification failed at relay B"));
    }

    let empty_ring = CircleKeyRing::new();
    let sealed_at_b = SealedCircleBlob::from_wire(opened_b.payload.clone());
    let relay_stayed_blind =
        sealed_at_b.try_open_circle(&empty_ring) == Err(CircleFlipError::NotInCircle);

    let mut reciprocity = ReciprocityEngine::new();
    reciprocity.record_exposure_advert(PeerExposureAdvert {
        peer_pubkey: author_pub,
        exposed_mask: EXPOSE_CACHE_STORAGE | EXPOSE_RELAY,
        cache_quota_kib: 64,
        relay_bps_class: 3,
        advertised_ms: 1_000,
    });
    reciprocity.record_peer_served_us(&author_pub, 101, 500, true);
    reciprocity.record_exposure_advert(PeerExposureAdvert {
        peer_pubkey: relay_pub,
        exposed_mask: EXPOSE_CACHE_STORAGE | EXPOSE_RELAY,
        cache_quota_kib: 64,
        relay_bps_class: 3,
        advertised_ms: 1_000,
    });
    reciprocity.record_peer_served_us(&member_pub, 102, 400, true);
    // Free-rider D drains without sharing past grace.
    reciprocity.record_we_served_peer(&leech_pub, 201, 600);
    reciprocity.record_we_served_peer(&leech_pub, 202, 600);

    let mut cache_b = MemNetCache::new(CacheConfig {
        max_entries: 32,
        max_bytes: 64 * 1024,
        default_ttl_ms: 10_000,
        max_ttl_ms: 60_000,
    });
    let t0 = 10_000u64;
    let initial_exp = t0 + 10_000;
    cache_b
        .put(
            CachePutParams {
                expected_hash: Some(opened_b.header.content_hash),
                origin_peer: author_pub,
                base_ttl_ms: 10_000,
                max_ttl_ms: 60_000,
                pinned: false,
            },
            &opened_b.payload,
            t0,
            Some(&reciprocity),
        )
        .map_err(|e| format!("cache put: {e:?}"))?;

    // 4. Later (t = 17_000 ms, while A is offline), Circle Member C reads from B over Optical OOK!
    let t_read = 17_000u64;
    let hit = cache_b
        .read(&opened_b.header.content_hash, t_read)
        .ok_or_else(|| String::from("cache miss at B"))?;
    let ttl_renewed_on_read = hit.new_expires_ms > initial_exp;
    let cached_blob = hit.data.to_vec();

    let mut optical_bc = OpticalOokLink::new();
    let tx_bc = NeighborFrame::from_slice(TransportMedium::OpticalLight, 3, &cached_blob)
        .map_err(|e| format!("frame bc: {e:?}"))?;
    optical_bc.send_frame(&tx_bc).map_err(|e| format!("send optical: {e:?}"))?;
    let rx_c = optical_bc
        .recv_frame()
        .map_err(|e| format!("recv optical: {e:?}"))?
        .ok_or_else(|| String::from("optical rx empty"))?;

    let mut ring_c = CircleKeyRing::new();
    ring_c.install(circle_key, 3);
    let (recovered_author, recovered_payload) =
        reassemble_and_open_circle(&manifest, &[rx_c.as_slice()], &ring_c)
            .map_err(|e| format!("decrypt at C: {e:?}"))?;
    let circle_member_decrypted_after_author_offline = recovered_author == author_pub;

    // 5. Verify Free-Rider D bulk denial + unconditional 1% emergency lifeline floor.
    let bulk_d = reciprocity.evaluate_request(
        &leech_pub,
        WorkloadPriority::P2Background,
        community_policy(TrafficClass::SharedCompute),
    );
    let lifeline_d = reciprocity.evaluate_request(
        &leech_pub,
        WorkloadPriority::P0Interactive,
        community_policy(TrafficClass::LifelineControl),
    );

    Ok(SurvivalSummary {
        wan_cut_survived,
        selected_failover_medium,
        relay_stayed_blind,
        circle_member_decrypted_after_author_offline,
        ttl_renewed_on_read,
        freerider_bulk_denied: !bulk_d.admitted,
        freerider_lifeline_preserved: lifeline_d.admitted
            && lifeline_d.max_share_pq == (COMMUNITY_LIFELINE_MIN_NUM, COMMUNITY_LIFELINE_MIN_DEN),
        recovered_payload,
    })
}
