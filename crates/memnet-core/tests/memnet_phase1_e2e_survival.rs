//! End-to-End Router-Virus Survival Proof for MemNet Phase 1:
//!
//! Scenario (zero IP, zero DHCP, zero DNS, zero internet):
//! - Alice (A, station 1, Circle member) seals a 512-byte neighborhood emergency map into
//!   64-byte LoRa/Sound-friendly Circle chunks and sends them via Flip v2 to neighbor Bob (B,
//!   station 2 — NOT in the Circle!).
//! - Bob verifies each chunk's BLAKE3 hash and stores it blindly in his `MemNetCache`
//!   (confirming Bob CANNOT decrypt a single byte: `NotInCircle`).
//! - Alice goes COMPLETELY OFFLINE (power/link lost).
//! - Later (t = 8,000 ms), Carol (C, station 3 — IN the Circle, 2 hops away) spots the chunks
//!   in Bob's 64-bit `HAVE_HASH` Bloom summary and reads them from Bob:
//!   1. Every read renews Bob's sliding TTL (10,000 ms -> 18,000 ms), keeping the emergency map
//!      alive past its original expiry!
//!   2. Bob re-flips each chunk over a fresh hop key (say `FreeLoRa`) to Carol.
//!   3. Carol decrypts and reassembles the exact 512-byte map with `K_circle[epoch]` and
//!      verifies Alice's hidden `author_pubkey`!
//!   4. Carol credits Bob's cache-serve work in her `ReciprocityEngine`, elevating Bob from
//!      `Probationary` -> `Champion` (priority boost + full quota)!
//! - Meanwhile, Dave (D — freeloader exposing zero resources, consuming beyond grace) asks Bob
//!   for SharedCompute -> Dave is DENIED (`FreeRiderPenalized`) and demoted to `P3`, while his
//!   verified emergency `LifelineControl` beacon is STILL admitted at the 1/100 floor!

use memnet_core::circle_flip::{
    chunk_and_seal_circle, derive_hop_key, flip_forward, open_hop, originate_hop,
    reassemble_and_open_circle, CircleFlipError, CircleKey, CircleKeyRing, HopHeader, InnerMode,
    DST_CIRCLE_ANYCAST,
};
use memnet_core::community_lifeline::{
    NodeServiceRole, PeerAdmitInput, TrafficClass, COMMUNITY_LIFELINE_MIN_DEN,
    COMMUNITY_LIFELINE_MIN_NUM,
};
use memnet_core::flip_router::TransportKind;
use memnet_core::memnet_cache::{CacheConfig, CachePutParams, MemNetCache};
use memnet_core::reciprocity::{
    PeerExposureAdvert, ReciprocityDeny, ReciprocityEngine, ReciprocityTier, EXPOSE_CACHE_STORAGE,
    EXPOSE_RELAY,
};
use memnet_core::resource_exchange::WorkloadPriority;

fn key32(seed: u8) -> [u8; 32] {
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = seed.wrapping_mul(17).wrapping_add(i as u8);
    }
    k
}

fn community(class: TrafficClass) -> PeerAdmitInput {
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
fn router_virus_survival_blind_cache_circle_decrypt_ttl_renewal_and_freerider_penalty() {
    let family_circle = CircleKey { circle_id: key32(0x8B), epoch: 12, secret: key32(0xF1) };
    let alice_pub = key32(0xA1);
    let bob_pub = key32(0xB2);
    let dave_pub = key32(0xD4);

    // 512-byte emergency family map (8 x 64B micro-chunks).
    let emergency_map: Vec<u8> = (0..512u16)
        .map(|i| b"NEIGHBOR-MESH-MAP-NORTH-RIDGE-SOLAR-WELL-"[(i as usize) % 41])
        .collect();

    // 1. Alice seals the map into 64-byte Circle chunks and flips them to Bob over raw L2.
    let (manifest, sealed_chunks) =
        chunk_and_seal_circle(&family_circle, &alice_pub, &emergency_map, 64, key32(0x33)).unwrap();
    assert_eq!(sealed_chunks.len(), 8);

    let k_ab = derive_hop_key(&key32(0xAB), 1, 2);
    let k_bc = derive_hop_key(&key32(0xBC), 2, 3);

    // Bob is NOT in Alice's Circle, runs a bounded 16 KiB MemNetCache, and exposes cache + relay.
    let bob_empty_ring = CircleKeyRing::new();
    let mut bob_cache = MemNetCache::new(CacheConfig {
        max_entries: 32,
        max_bytes: 16 * 1024,
        default_ttl_ms: 10_000,
        max_ttl_ms: 0,
    });
    let mut bob_recip = ReciprocityEngine::new();
    let mut carol_recip = ReciprocityEngine::new();
    carol_recip.record_exposure_advert(PeerExposureAdvert {
        peer_pubkey: bob_pub,
        exposed_mask: EXPOSE_CACHE_STORAGE | EXPOSE_RELAY,
        cache_quota_kib: 16,
        relay_bps_class: 3,
        advertised_ms: 0,
    });

    // At t=0: Alice sends all 8 flipped hops to Bob, who validates hashes and caches blindly.
    for (idx, chunk) in sealed_chunks.iter().enumerate() {
        let mut nonce = [0u8; 16];
        nonce[0] = idx as u8;
        let hop_ab = originate_hop(
            HopHeader {
                next_station: 2,
                dst_station: DST_CIRCLE_ANYCAST,
                ttl: 7,
                priority: WorkloadPriority::P1ActiveUser,
                transport: TransportKind::MemNetL2,
                mode: InnerMode::Circle,
                chunk_index: idx as u16,
                chunk_total: sealed_chunks.len() as u16,
                content_hash: chunk.content_hash,
            },
            &chunk.wire,
            &k_ab,
            nonce,
        )
        .unwrap();

        let open_at_bob = open_hop(&hop_ab, 2, &k_ab).unwrap();
        assert!(open_at_bob.verify_payload_hash());

        // Confirm Bob CANNOT decrypt Alice's Circle data!
        let blind =
            memnet_core::circle_flip::SealedCircleBlob::from_wire(open_at_bob.payload.clone());
        assert_eq!(blind.try_open_circle(&bob_empty_ring), Err(CircleFlipError::NotInCircle));

        // Bob caches the opaque encrypted chunk blindly at t=0 (expires at t=10_000 if unread).
        bob_cache
            .put(
                CachePutParams {
                    expected_hash: Some(open_at_bob.header.content_hash),
                    origin_peer: alice_pub,
                    base_ttl_ms: 10_000,
                    max_ttl_ms: 0,
                    pinned: false,
                },
                &open_at_bob.payload,
                0,
                Some(&bob_recip),
            )
            .unwrap();
    }

    // --- ALICE IS NOW OFFLINE; INTERNET ROUTERS ARE DEAD ---
    drop(sealed_chunks);

    // 2. At t=8_000 ms, Carol (in the Circle!) sees Bob's 64-bit HAVE_HASH Bloom summary.
    let bob_bloom = bob_cache.have_bloom(8_000);
    for h in &manifest.chunk_hashes {
        assert!(MemNetCache::bloom_may_contain(bob_bloom, h));
    }

    // Carol fetches all 8 chunks from Bob's cache over FreeLoRa -> TTL renews to 18_000 ms!
    let mut carol_chunks: Vec<Vec<u8>> = Vec::with_capacity(manifest.chunk_hashes.len());
    for (idx, h) in manifest.chunk_hashes.iter().enumerate() {
        let hit = bob_cache.read(h, 8_000).expect("chunk live in Bob's cache");
        assert_eq!(hit.new_expires_ms, 18_000);
        let bytes_served = hit.bytes_served;

        // Bob wraps the cached opaque chunk in a fresh outer hop to Carol over FreeLoRa!
        let opened_stub = memnet_core::circle_flip::OpenedHop {
            header: HopHeader {
                next_station: 2,
                dst_station: 3,
                ttl: 6,
                priority: WorkloadPriority::P1ActiveUser,
                transport: TransportKind::MemNetL2,
                mode: InnerMode::Circle,
                chunk_index: idx as u16,
                chunk_total: manifest.chunk_hashes.len() as u16,
                content_hash: *h,
            },
            payload: hit.data.to_vec(),
        };
        let mut nonce = [0x99u8; 16];
        nonce[15] = idx as u8;
        let hop_bc = flip_forward(&opened_stub, 3, TransportKind::FreeLoRa, &k_bc, nonce).unwrap();

        let open_at_carol = open_hop(&hop_bc, 3, &k_bc).unwrap();
        assert!(open_at_carol.verify_payload_hash());
        carol_chunks.push(open_at_carol.payload);

        // Carol credits Bob's verified cache + relay contribution (deduplicated receipt ID).
        assert!(carol_recip.record_cache_hit_served_for_us(
            &bob_pub,
            500 + idx as u64,
            bytes_served
        ));
        assert!(carol_recip.record_peer_served_us(&bob_pub, 600 + idx as u64, 150, true));
    }

    // 3. Carol decrypts and reassembles Alice's emergency map with her CircleKeyRing!
    let mut carol_ring = CircleKeyRing::new();
    assert!(carol_ring.install(family_circle, 12));
    let raw_refs: Vec<&[u8]> = carol_chunks.iter().map(|c| c.as_slice()).collect();
    let (author, recovered) =
        reassemble_and_open_circle(&manifest, &raw_refs, &carol_ring).unwrap();
    assert_eq!(author, alice_pub);
    assert_eq!(recovered, emergency_map);

    // 4. Confirm Bob's cache stayed ALIVE past original t=10_000 expiry because Carol read it!
    assert!(bob_cache.read(&manifest.chunk_hashes[0], 15_000).is_some());

    // 5. Confirm Bob earned Champion tier & priority promotion on Carol's node!
    let bob_verdict = carol_recip.evaluate_request(
        &bob_pub,
        WorkloadPriority::P2Background,
        community(TrafficClass::SharedCompute),
    );
    assert!(bob_verdict.admitted);
    assert_eq!(bob_verdict.tier, ReciprocityTier::Champion);
    assert_eq!(bob_verdict.effective_priority, WorkloadPriority::P1ActiveUser);

    // 6. Meanwhile, freeloader Dave exposes nothing and drains Bob past grace -> PENALIZED!
    bob_recip.record_we_served_peer(&dave_pub, 701, 600);
    bob_recip.record_we_served_peer(&dave_pub, 702, 600);
    let dave_compute = bob_recip.evaluate_request(
        &dave_pub,
        WorkloadPriority::P1ActiveUser,
        community(TrafficClass::SharedCompute),
    );
    assert!(!dave_compute.admitted);
    assert_eq!(dave_compute.tier, ReciprocityTier::Penalized);
    assert_eq!(dave_compute.deny_reason, Some(ReciprocityDeny::FreeRiderPenalized));
    assert_eq!(dave_compute.effective_priority, WorkloadPriority::P3Opportunistic);

    // Yet Dave's verified emergency LifelineControl beacon STILL gets the 1/100 floor!
    let dave_lifeline = bob_recip.evaluate_request(
        &dave_pub,
        WorkloadPriority::P0Interactive,
        community(TrafficClass::LifelineControl),
    );
    assert!(dave_lifeline.admitted);
    assert_eq!(
        dave_lifeline.max_share_pq,
        (COMMUNITY_LIFELINE_MIN_NUM, COMMUNITY_LIFELINE_MIN_DEN)
    );
}
