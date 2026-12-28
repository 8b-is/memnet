//! TDD tests for MemNet Phase 1: Content-Addressed In-Network Cache (`MemNetCache`)
//! with BLAKE3 hash verification, sliding read-renewing TTL, reciprocity-aware eviction,
//! pinned Circle entries, and g8t.is Crown 64-bit `HAVE_HASH` Bloom summary.

use memnet_core::blake3_xof::hash;
use memnet_core::memnet_cache::{CacheConfig, CacheError, CachePutParams, MemNetCache};
use memnet_core::reciprocity::{
    PeerExposureAdvert, ReciprocityEngine, EXPOSE_CACHE_STORAGE, EXPOSE_RELAY,
};

fn key32(tag: u8) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[0] = tag;
    k[31] = tag ^ 0x5A;
    k
}

#[test]
fn read_renews_ttl_while_unread_entries_expire_cleanly() {
    let mut cache = MemNetCache::new(CacheConfig {
        max_entries: 16,
        max_bytes: 16_384,
        default_ttl_ms: 10_000,
        max_ttl_ms: 0, // unbounded sliding while hot!
    });
    let hot_data = b"hot emergency map chunk";
    let cold_data = b"cold unread chunk";
    let hot_hash = hash(hot_data);
    let cold_hash = hash(cold_data);

    let peer = key32(1);
    cache
        .put(
            CachePutParams {
                expected_hash: Some(hot_hash),
                origin_peer: peer,
                base_ttl_ms: 10_000,
                max_ttl_ms: 0,
                pinned: false,
            },
            hot_data,
            0,
            None,
        )
        .unwrap();
    cache
        .put(
            CachePutParams {
                expected_hash: Some(cold_hash),
                origin_peer: peer,
                base_ttl_ms: 10_000,
                max_ttl_ms: 0,
                pinned: false,
            },
            cold_data,
            0,
            None,
        )
        .unwrap();

    // Reading `hot_hash` at t=8_000 renews its expiry from 10_000 -> 18_000!
    let hit1 = cache.read(&hot_hash, 8_000).expect("hot hit at t=8s");
    assert_eq!(hit1.data, hot_data);
    assert_eq!(hit1.read_hits, 1);
    assert_eq!(hit1.new_expires_ms, 18_000);

    // At t=12_000: unread `cold_hash` is expired, while `hot_hash` is STILL ALIVE and renews to 22_000!
    assert!(cache.read(&cold_hash, 12_000).is_none());
    let hit2 = cache.read(&hot_hash, 12_000).expect("hot still alive at t=12s");
    assert_eq!(hit2.read_hits, 2);
    assert_eq!(hit2.new_expires_ms, 22_000);
}

#[test]
fn hash_poisoning_is_rejected_and_max_ttl_cap_and_pins_work() {
    let mut cache = MemNetCache::new(CacheConfig {
        max_entries: 8,
        max_bytes: 8_192,
        default_ttl_ms: 10_000,
        max_ttl_ms: 15_000,
    });
    let peer = key32(2);
    let real = b"authentic chunk";
    let real_hash = hash(real);

    // Attempting to store tampered bytes under `real_hash` MUST fail closed!
    assert_eq!(
        cache.put(
            CachePutParams {
                expected_hash: Some(real_hash),
                origin_peer: peer,
                base_ttl_ms: 10_000,
                max_ttl_ms: 15_000,
                pinned: false,
            },
            b"poisoned chunk!",
            0,
            None,
        ),
        Err(CacheError::HashMismatch)
    );

    // Valid put with max_ttl_ms=15_000: read at t=9_000 caps expiry at 15_000 (not 19_000).
    cache
        .put(
            CachePutParams {
                expected_hash: Some(real_hash),
                origin_peer: peer,
                base_ttl_ms: 10_000,
                max_ttl_ms: 15_000,
                pinned: false,
            },
            real,
            0,
            None,
        )
        .unwrap();
    let hit = cache.read(&real_hash, 9_000).unwrap();
    assert_eq!(hit.new_expires_ms, 15_000);
    assert!(cache.read(&real_hash, 15_000).is_none());

    // Pinned Circle entry survives well past base_ttl_ms!
    let pinned_data = b"pinned circle guide";
    let pinned_hash = hash(pinned_data);
    cache
        .put(
            CachePutParams {
                expected_hash: Some(pinned_hash),
                origin_peer: peer,
                base_ttl_ms: 5_000,
                max_ttl_ms: 5_000,
                pinned: true,
            },
            pinned_data,
            0,
            None,
        )
        .unwrap();
    assert!(cache.read(&pinned_hash, 999_999).is_some());
}

#[test]
fn quota_eviction_drops_freerider_before_champion_and_bloom_tracks_live_hashes() {
    let mut recip = ReciprocityEngine::new();
    let champ = key32(10);
    let leech = key32(20);

    recip.record_exposure_advert(PeerExposureAdvert {
        peer_pubkey: champ,
        exposed_mask: EXPOSE_CACHE_STORAGE | EXPOSE_RELAY,
        cache_quota_kib: 10_240,
        relay_bps_class: 3,
        advertised_ms: 0,
    });
    recip.record_peer_served_us(&champ, 1, 800, true);
    recip.record_peer_served_us(&champ, 2, 800, true);

    recip.record_we_served_peer(&leech, 3, 2_000);

    // Tight byte cap: room for only 2 chunks of 100 bytes each (200 B).
    let mut cache = MemNetCache::new(CacheConfig {
        max_entries: 4,
        max_bytes: 200,
        default_ttl_ms: 60_000,
        max_ttl_ms: 0,
    });

    let c_chunk = [0xAAu8; 100];
    let l_chunk = [0xBBu8; 100];
    let new_chunk = [0xCCu8; 100];
    let c_hash = hash(&c_chunk);
    let l_hash = hash(&l_chunk);
    let n_hash = hash(&new_chunk);

    // Champion stores first (older timestamp!), Leech stores second (newer timestamp!).
    cache
        .put(
            CachePutParams {
                expected_hash: Some(c_hash),
                origin_peer: champ,
                base_ttl_ms: 60_000,
                max_ttl_ms: 0,
                pinned: false,
            },
            &c_chunk,
            100,
            Some(&recip),
        )
        .unwrap();
    cache
        .put(
            CachePutParams {
                expected_hash: Some(l_hash),
                origin_peer: leech,
                base_ttl_ms: 60_000,
                max_ttl_ms: 0,
                pinned: false,
            },
            &l_chunk,
            200,
            Some(&recip),
        )
        .unwrap();

    // Third 100 B chunk triggers eviction -> Leech's chunk MUST be evicted instead of Champion's!
    cache
        .put(
            CachePutParams {
                expected_hash: Some(n_hash),
                origin_peer: champ,
                base_ttl_ms: 60_000,
                max_ttl_ms: 0,
                pinned: false,
            },
            &new_chunk,
            300,
            Some(&recip),
        )
        .unwrap();

    assert!(cache.read(&c_hash, 301).is_some());
    assert!(cache.read(&n_hash, 301).is_some());
    assert!(cache.read(&l_hash, 301).is_none());

    // Bloom summary matches live hashes and clears once expired.
    let bloom = cache.have_bloom(302);
    assert!(MemNetCache::bloom_may_contain(bloom, &c_hash));
    assert!(MemNetCache::bloom_may_contain(bloom, &n_hash));
    assert_eq!(cache.have_bloom(100_000), 0);
}

#[test]
fn duplicate_put_cannot_game_read_hits_and_all_pinned_cache_fails_closed() {
    let mut cache = MemNetCache::new(CacheConfig {
        max_entries: 1,
        max_bytes: 128,
        default_ttl_ms: 10_000,
        max_ttl_ms: 0,
    });
    let peer = key32(30);
    let data = b"pinned-only";
    let h = hash(data);

    // Duplicate puts must NOT renew expiry or inflate read_hits.
    cache
        .put(
            CachePutParams {
                expected_hash: Some(h),
                origin_peer: peer,
                base_ttl_ms: 10_000,
                max_ttl_ms: 0,
                pinned: false,
            },
            data,
            0,
            None,
        )
        .unwrap();
    cache
        .put(
            CachePutParams {
                expected_hash: Some(h),
                origin_peer: peer,
                base_ttl_ms: 10_000,
                max_ttl_ms: 0,
                pinned: false,
            },
            data,
            9_000,
            None,
        )
        .unwrap();
    // Should still expire at original t=10_000 because duplicate put is not a read!
    assert!(cache.read(&h, 10_000).is_none());

    // Now pin an entry filling max_entries=1; second put MUST fail closed without evicting pin.
    cache
        .put(
            CachePutParams {
                expected_hash: Some(h),
                origin_peer: peer,
                base_ttl_ms: 10_000,
                max_ttl_ms: 0,
                pinned: true,
            },
            data,
            10_001,
            None,
        )
        .unwrap();
    assert_eq!(
        cache.put(
            CachePutParams {
                expected_hash: None,
                origin_peer: peer,
                base_ttl_ms: 10_000,
                max_ttl_ms: 0,
                pinned: false,
            },
            b"evictor",
            10_002,
            None,
        ),
        Err(CacheError::FullWithPinnedEntries)
    );
    assert!(cache.read(&h, 10_003).is_some());
}
