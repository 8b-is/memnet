//! TDD tests for MemNet Phase 1: Circle-Aware Flipping Encryption v2
//! (7-hop horizon, hidden inner author/nonce, AYECAUT1 Circle epoch keys,
//! revocation floor, blind relay caching, and multi-chunk reassembly).

use memnet_core::circle_flip::{
    chunk_and_seal_circle, derive_hop_key, flip_forward, open_hop, originate_hop,
    reassemble_and_open_circle, CircleFlipError, CircleKey, CircleKeyRing, HopHeader, InnerMode,
    MAX_CIRCLE_FLIP_HOPS,
};
use memnet_core::flip_router::TransportKind;
use memnet_core::resource_exchange::WorkloadPriority;

fn key32(seed: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = seed.wrapping_mul(31).wrapping_add(i as u8);
    }
    out
}

#[test]
fn five_hop_flip_rewraps_outer_bytes_hides_author_and_lets_circle_member_decrypt() {
    let circle_id = key32(0xC1);
    let circle_key = CircleKey { circle_id, epoch: 7, secret: key32(0x77) };
    let author_pub = key32(0xAA);
    let msg = b"Emergency family meetup at North Ridge cabin; battery bank at 92%.";

    // Seal a single Circle blob (blind to non-members, content-addressed by BLAKE3 hash).
    let (manifest, sealed_chunks) =
        chunk_and_seal_circle(&circle_key, &author_pub, msg, 128, key32(0x19)).unwrap();
    assert_eq!(sealed_chunks.len(), 1);
    let blob = &sealed_chunks[0];

    // Confirm raw plaintext & author pubkey do NOT appear in cleartext inside the sealed blob!
    assert!(!blob.wire.windows(6).any(|w| w == b"North "));
    assert!(!blob.wire.windows(32).any(|w| w == author_pub.as_slice()));

    // Non-member relays B1..B4 hold NO Circle key -> decrypt fails closed with NotInCircle.
    let empty_ring = CircleKeyRing::new();
    assert_eq!(blob.try_open_circle(&empty_ring), Err(CircleFlipError::NotInCircle));

    // Originate hop 1: station 1 -> 2 -> 3 -> 4 -> 5 -> 6 (5 hops <= MAX_CIRCLE_FLIP_HOPS=7).
    let k12 = derive_hop_key(&key32(0x12), 1, 2);
    let k23 = derive_hop_key(&key32(0x23), 2, 3);
    let k34 = derive_hop_key(&key32(0x34), 3, 4);
    let k45 = derive_hop_key(&key32(0x45), 4, 5);
    let k56 = derive_hop_key(&key32(0x56), 5, 6);

    let hop1 = originate_hop(
        HopHeader {
            next_station: 2,
            dst_station: 6,
            ttl: 5,
            priority: WorkloadPriority::P1ActiveUser,
            transport: TransportKind::MemNetL2,
            mode: InnerMode::Circle,
            chunk_index: 0,
            chunk_total: 1,
            content_hash: blob.content_hash,
        },
        &blob.wire,
        &k12,
        [0x11; 16],
    )
    .unwrap();

    // Relay chain: each hop opens outer envelope, verifies content_hash, and re-flips!
    let open2 = open_hop(&hop1, 2, &k12).unwrap();
    assert_eq!(open2.header.content_hash, blob.content_hash);
    assert!(open2.verify_payload_hash());
    let hop2 = flip_forward(&open2, 3, TransportKind::FreeLoRa, &k23, [0x22; 16]).unwrap();
    // Outer wire bytes MUST completely flip between hops (no static outer header).
    assert_ne!(hop1[..48], hop2[..48]);

    let open3 = open_hop(&hop2, 3, &k23).unwrap();
    let hop3 = flip_forward(&open3, 4, TransportKind::MemNetEspNow, &k34, [0x33; 16]).unwrap();
    let open4 = open_hop(&hop3, 4, &k34).unwrap();
    let hop4 = flip_forward(&open4, 5, TransportKind::MemNetL2, &k45, [0x44; 16]).unwrap();
    let open5 = open_hop(&hop4, 5, &k45).unwrap();
    let hop5 = flip_forward(&open5, 6, TransportKind::MemNetL2, &k56, [0x55; 16]).unwrap();

    // Station 6 is a Circle member anywhere down the line -> opens outer hop AND decrypts Circle!
    let open6 = open_hop(&hop5, 6, &k56).unwrap();
    assert_eq!(open6.header.dst_station, 6);
    assert_eq!(open6.header.ttl, 1);

    let mut member_ring = CircleKeyRing::new();
    assert!(member_ring.install(circle_key, 7));

    let (recovered_author, recovered_msg) =
        reassemble_and_open_circle(&manifest, &[open6.payload.as_slice()], &member_ring).unwrap();
    assert_eq!(recovered_author, author_pub);
    assert_eq!(recovered_msg.as_slice(), msg);
    assert_eq!(MAX_CIRCLE_FLIP_HOPS, 7);
}

#[test]
fn revoked_circle_epoch_and_tampered_ciphertext_fail_closed() {
    let circle_id = key32(0xC2);
    let old_key = CircleKey { circle_id, epoch: 3, secret: key32(0x33) };
    let new_key = CircleKey { circle_id, epoch: 4, secret: key32(0x44) };
    let author = key32(0xBB);

    let (_, mut chunks) =
        chunk_and_seal_circle(&old_key, &author, b"old secret", 64, key32(1)).unwrap();
    let old_blob = chunks.remove(0);

    // Ring bumps min_epoch to 4 (device revoked at epoch 4!) -> epoch 3 MUST fail closed!
    let mut ring = CircleKeyRing::new();
    assert!(ring.install(old_key, 3));
    assert!(ring.install(new_key.clone(), 4));
    assert_eq!(old_blob.try_open_circle(&ring), Err(CircleFlipError::RevokedEpoch));

    // Tampering 1 bit of a valid epoch-4 blob MUST fail authentication!
    let (_, mut fresh) =
        chunk_and_seal_circle(&new_key, &author, b"fresh secret", 64, key32(2)).unwrap();
    let mut tampered = fresh.remove(0);
    tampered.wire[40] ^= 0x01;
    assert_eq!(tampered.try_open_circle(&ring), Err(CircleFlipError::Authentication));
}

#[test]
fn multi_chunk_64b_lora_friendly_reassembly_verifies_root_hash() {
    let circle_key = CircleKey { circle_id: key32(0xC3), epoch: 1, secret: key32(0x99) };
    let author = key32(0xCC);
    let payload: Vec<u8> = (0..500u16).map(|i| (i.wrapping_mul(13) & 0xFF) as u8).collect();

    // 64-byte plaintext chunks -> 8 chunks for 500 bytes (fits LoRa/Sound micro-frames!).
    let (manifest, chunks) =
        chunk_and_seal_circle(&circle_key, &author, &payload, 64, key32(0x7A)).unwrap();
    assert_eq!(chunks.len(), 8);
    assert_eq!(manifest.chunk_hashes.len(), 8);

    let mut ring = CircleKeyRing::new();
    assert!(ring.install(circle_key, 1));

    let raw_slices: Vec<&[u8]> = chunks.iter().map(|c| c.wire.as_slice()).collect();
    let (got_author, got_payload) =
        reassemble_and_open_circle(&manifest, &raw_slices, &ring).unwrap();
    assert_eq!(got_author, author);
    assert_eq!(got_payload, payload);

    // Swapping two chunks out of manifest order MUST fail hash verification!
    let mut swapped = raw_slices;
    swapped.swap(0, 1);
    assert_eq!(
        reassemble_and_open_circle(&manifest, &swapped, &ring),
        Err(CircleFlipError::HashMismatch)
    );
}

#[test]
fn flip_v2_negative_controls_ttl_expiry_wrong_key_and_bounds() {
    let circle_key = CircleKey { circle_id: key32(0xC4), epoch: 1, secret: key32(0x88) };
    let author = key32(0xDD);

    // Invalid chunk_size & oversized object fail closed.
    assert_eq!(
        chunk_and_seal_circle(&circle_key, &author, b"hi", 8, key32(1)),
        Err(CircleFlipError::InvalidChunkSize)
    );
    let huge = vec![0u8; 16 * 1024 + 1];
    assert_eq!(
        chunk_and_seal_circle(&circle_key, &author, &huge, 64, key32(1)),
        Err(CircleFlipError::TooLarge)
    );

    // Empty object roundtrips cleanly.
    let (m_empty, c_empty) =
        chunk_and_seal_circle(&circle_key, &author, b"", 64, key32(2)).unwrap();
    let mut ring = CircleKeyRing::new();
    assert!(ring.install(circle_key, 1));
    let (a, body) =
        reassemble_and_open_circle(&m_empty, &[c_empty[0].wire.as_slice()], &ring).unwrap();
    assert_eq!(a, author);
    assert!(body.is_empty());

    // Hop with ttl=1 opens at station 2, and refuses further forwarding with ExpiredTtl.
    let k12 = derive_hop_key(&key32(0x11), 1, 2);
    let wrong_k = derive_hop_key(&key32(0x99), 1, 2);
    let hop = originate_hop(
        HopHeader {
            next_station: 2,
            dst_station: 3,
            ttl: 1,
            priority: WorkloadPriority::P1ActiveUser,
            transport: TransportKind::MemNetL2,
            mode: InnerMode::Circle,
            chunk_index: 0,
            chunk_total: 1,
            content_hash: c_empty[0].content_hash,
        },
        &c_empty[0].wire,
        &k12,
        [0x42; 16],
    )
    .unwrap();
    assert_eq!(open_hop(&hop, 2, &wrong_k), Err(CircleFlipError::Authentication));
    let opened = open_hop(&hop, 2, &k12).unwrap();
    assert_eq!(
        flip_forward(&opened, 3, TransportKind::FreeLoRa, &wrong_k, [0x43; 16]),
        Err(CircleFlipError::ExpiredTtl)
    );
}
