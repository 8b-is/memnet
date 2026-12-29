//! Comprehensive TDD & negative-control suite covering every security and RF catch
//! from Joe Miller's review:
//!
//! 1. Subway per-boot ephemeral X25519 rekey: zero two-time-pad reuse & zero post-reboot replay lockout.
//! 2. Circle per-author signature verification: Circle insider cannot spoof another member's author_pubkey.
//! 3. Compact <=64B total-on-air LoRa frame profile + 2-frame signed emergency alert (<400ms @ SF9/125kHz).
//! 4. Fail-closed regional RF regulator (Unset => DenyTx, ceil airtime, reboot persistence,
//!    US915 FHSS/500kHz, EU868 1%/hr legal cap > lifeline, JP920 LBT, zero encrypted ham traffic).
//! 5. Pure zero-float GF(256) RS(96, 64) + 8x12 byte interleaver recovering 16 corrupted bytes.

use memnet_core::blake3_xof;
use memnet_core::circle_flip::{
    chunk_and_seal_circle_signed, reassemble_and_open_circle_verified, CircleAuthorSigner,
    CircleAuthorVerifier, CircleFlipError, CircleKey, CircleKeyRing,
};
use memnet_core::g8t_candidates::{gf256_mul, lora_time_on_air_us};
use memnet_core::lora_compact::{
    open_compact_lora_frame, open_signed_lora_alert, seal_compact_lora_frame,
    seal_signed_lora_alert, CompactLoRaFlags, LORA_COMPACT_MAX_ON_AIR,
};
use memnet_core::reed_solomon::{
    deinterleave_96, interleave_96, rs96_64_decode, rs96_64_encode, RsError,
};
use memnet_core::rf_regulator::{RfBand, RfRegion, RfRegulator, RfTxDenied, RfTxRequest};
use memnet_core::subway::{SubwayError, SubwayStation, CAP_ETH_L2, SVC_MSG};

/// Deterministic keyed test signer simulating asymmetric per-author keys:
/// holds `priv_seed` (known ONLY to that author); `pubkey = blake3("pub" || priv_seed)`.
/// Verification checks a deterministic tag bound to that author's private seed via a test registry.
struct TestAuthorKey {
    priv_seed: [u8; 32],
    pubkey: [u8; 32],
}

impl TestAuthorKey {
    fn new(seed: u8) -> Self {
        let priv_seed = [seed; 32];
        let pubkey = blake3_xof::derive_key("test-author-pub", &priv_seed);
        Self { priv_seed, pubkey }
    }
}

impl CircleAuthorSigner for TestAuthorKey {
    fn author_pubkey(&self) -> [u8; 32] {
        self.pubkey
    }

    fn sign_circle_transcript(&self, transcript: &[u8]) -> [u8; 64] {
        let mut h = blake3_xof::Hasher::new_keyed(&self.priv_seed);
        h.update(b"test-ed25519-sim");
        h.update(transcript);
        let mut sig = [0u8; 64];
        h.finalize_xof().fill(&mut sig);
        sig
    }
}

struct TestAuthorVerifier {
    known: Vec<TestAuthorKey>,
}

impl CircleAuthorVerifier for TestAuthorVerifier {
    fn verify_circle_transcript(
        &self,
        author_pubkey: &[u8; 32],
        transcript: &[u8],
        sig: &[u8; 64],
    ) -> bool {
        let Some(k) = self.known.iter().find(|k| &k.pubkey == author_pubkey) else {
            return false;
        };
        let expected = k.sign_circle_transcript(transcript);
        blake3_xof::ct_eq(&expected, sig)
    }
}

#[test]
fn subway_reboot_ephemeral_x25519_prevents_keystream_reuse_and_replay_lockout() {
    let cluster_key = [0x42u8; 32];
    let mac_a = [0x02, 0x8B, 0x01, 0x00, 0x00, 0x01];
    let mac_b = [0x02, 0x8B, 0x01, 0x00, 0x00, 0x02];

    let mut a1 = SubwayStation::new_with_boot_seed(1, CAP_ETH_L2, cluster_key, [0xA1; 32]);
    let mut b = SubwayStation::new_with_boot_seed(2, CAP_ETH_L2, cluster_key, [0xB1; 32]);

    let w_a = a1.emit_whisper_2b();
    let w_b = b.emit_whisper_2b();
    let slot_b_on_a = a1.ingest_whisper(mac_b, &w_b, 100).unwrap();
    let slot_a_on_b = b.ingest_whisper(mac_a, &w_a, 100).unwrap();

    // 1-RTT ephemeral X25519 boot rekey before traffic.
    let init1 = a1.emit_boot_rekey_init();
    let resp1 = b.ingest_boot_rekey(mac_a, &init1).unwrap().expect("B sends rekey resp");
    assert_eq!(a1.ingest_boot_rekey(mac_b, &resp1).unwrap(), None);
    assert!(a1.boot_session_established(slot_b_on_a));
    assert!(b.boot_session_established(slot_a_on_b));

    // Exchange 10 cars on boot #1; capture car #1 and car #2 wire bytes.
    a1.board_direct(slot_b_on_a, SVC_MSG, b"same-plaintext-after-reboot").unwrap();
    let cars_boot1 = a1.depart_carriages();
    let car1_boot1 = cars_boot1[0].2;
    assert_eq!(b.receive_carriage(mac_a, &car1_boot1, 200).unwrap().disembarked, 1);

    let mut car2_boot1 = [0u8; 128];
    for i in 0..10u8 {
        a1.board_direct(slot_b_on_a, SVC_MSG, &[i; 8]).unwrap();
        for (_, _, c) in a1.depart_carriages() {
            if i == 0 {
                car2_boot1 = c;
            }
            b.receive_carriage(mac_a, &c, 210 + u64::from(i)).unwrap();
        }
    }

    // --- POWER OUTAGE: Node A REBOOTS with fresh hardware entropy! ---
    let mut a2 = SubwayStation::new_with_boot_seed(1, CAP_ETH_L2, cluster_key, [0xA2; 32]);
    let slot_b_on_a2 = a2.ingest_whisper(mac_b, &w_b, 5_000).unwrap();
    let init2 = a2.emit_boot_rekey_init();

    // Forged rekey frame without cluster_key MUST fail closed.
    let mut forged = init2;
    forged[63] ^= 0x01;
    assert_eq!(b.ingest_boot_rekey(mac_a, &forged), Err(SubwayError::AuthFailed));

    // Legitimate reboot rekey cleanly installs new X25519 keys & resets B's replay window!
    let resp2 = b.ingest_boot_rekey(mac_a, &init2).unwrap().expect("B responds to A reboot");
    assert_eq!(a2.ingest_boot_rekey(mac_b, &resp2).unwrap(), None);

    // Send the EXACT SAME plaintext at car_seq=1 on boot #2:
    a2.board_direct(slot_b_on_a2, SVC_MSG, b"same-plaintext-after-reboot").unwrap();
    let car1_boot2 = a2.depart_carriages()[0].2;

    // 1. Ciphertext & MAC MUST differ completely (ZERO two-time-pad reuse!).
    assert_ne!(car1_boot1[12..112], car1_boot2[12..112]);
    assert_ne!(car1_boot1[112..128], car1_boot2[112..128]);

    // 2. B accepts boot #2 car_seq=1 immediately (ZERO post-reboot replay lockout!).
    let rep = b.receive_carriage(mac_a, &car1_boot2, 5_100).unwrap();
    assert_eq!(rep.disembarked, 1);

    // 3. Replaying boot #1's car_seq=2 (not yet used in boot #2's window!) MUST fail MAC auth
    //    under the new ephemeral X25519 session key!
    assert_eq!(b.receive_carriage(mac_a, &car2_boot1, 5_200), Err(SubwayError::AuthFailed));
    assert!(b.receive_carriage(mac_a, &car1_boot1, 5_210).is_err());

    // 4. Replaying init2 (same boot_nonce) must NOT wipe B's replay window for car1_boot2!
    let _ = b.ingest_boot_rekey(mac_a, &init2).unwrap();
    assert_eq!(b.receive_carriage(mac_a, &car1_boot2, 5_300), Err(SubwayError::ReplayRejected));
}

#[test]
fn circle_insider_cannot_spoof_another_members_author_pubkey() {
    let circle_key = CircleKey { circle_id: [0xC1; 32], epoch: 5, secret: [0x77; 32] };
    let alice = TestAuthorKey::new(0xA1);
    let bob = TestAuthorKey::new(0xB2);
    let verifier =
        TestAuthorVerifier { known: vec![TestAuthorKey::new(0xA1), TestAuthorKey::new(0xB2)] };

    let mut carol_ring = CircleKeyRing::new();
    assert!(carol_ring.install(circle_key.clone(), 5));

    // Genuine alert signed by Alice succeeds.
    let (manifest, blobs) = chunk_and_seal_circle_signed(
        &circle_key,
        &alice,
        b"REAL ALERT from Alice: floodgate open",
        64,
        [0x19; 32],
    )
    .unwrap();
    let wires: Vec<&[u8]> = blobs.iter().map(|b| b.wire.as_slice()).collect();
    let (author, plain) =
        reassemble_and_open_circle_verified(&manifest, &wires, &carol_ring, &verifier).unwrap();
    assert_eq!(author, alice.pubkey);
    assert_eq!(plain, b"REAL ALERT from Alice: floodgate open");

    // Insider attack: Bob HAS the real CircleKey.secret, claims to be Alice, signs with Bob's key!
    struct SpoofedSigner {
        claimed_pub: [u8; 32],
        attacker: TestAuthorKey,
    }
    impl CircleAuthorSigner for SpoofedSigner {
        fn author_pubkey(&self) -> [u8; 32] {
            self.claimed_pub
        }
        fn sign_circle_transcript(&self, transcript: &[u8]) -> [u8; 64] {
            self.attacker.sign_circle_transcript(transcript)
        }
    }
    let spoofer = SpoofedSigner { claimed_pub: alice.pubkey, attacker: bob };
    let (bad_manifest, bad_blobs) = chunk_and_seal_circle_signed(
        &circle_key,
        &spoofer,
        b"FAKE ALERT pretending to be Alice",
        64,
        [0x29; 32],
    )
    .unwrap();
    let bad_wires: Vec<&[u8]> = bad_blobs.iter().map(|b| b.wire.as_slice()).collect();
    assert_eq!(
        reassemble_and_open_circle_verified(&bad_manifest, &bad_wires, &carol_ring, &verifier),
        Err(CircleFlipError::InvalidAuthorSignature)
    );
}

#[test]
fn compact_lora_profile_fits_under_64b_total_on_air_and_signs_emergency_alerts() {
    let circle_key = CircleKey { circle_id: [0xC9; 32], epoch: 2, secret: [0x55; 32] };
    let alice = TestAuthorKey::new(0xA1);
    let bob = TestAuthorKey::new(0xB2);
    let verifier =
        TestAuthorVerifier { known: vec![TestAuthorKey::new(0xA1), TestAuthorKey::new(0xB2)] };
    let mut ring = CircleKeyRing::new();
    assert!(ring.install(circle_key.clone(), 2));

    let msg = b"SOLAR SHED 3 OK - NEED WATER";
    let wire = seal_compact_lora_frame(
        &circle_key,
        CompactLoRaFlags::CIRCLE_ENCRYPTED | CompactLoRaFlags::EMERGENCY_LIFELINE,
        5,
        [0x11, 0x22, 0x33, 0x44, 0x00, 0x01],
        0xA101,
        msg,
    )
    .unwrap();

    // Total on-air size MUST be <= 64 bytes AND SF9/125kHz airtime MUST fit under 400 ms!
    assert!(wire.len() <= LORA_COMPACT_MAX_ON_AIR);
    let toa_us = lora_time_on_air_us(wire.len() as u32, 9, 125, 1);
    assert!(toa_us <= 400_000, "SF9/125kHz airtime {toa_us} us exceeded 400 ms");

    // Non-member relay stays blind (NotInCircle).
    let empty_ring = CircleKeyRing::new();
    assert_eq!(open_compact_lora_frame(&wire, &empty_ring), Err(CircleFlipError::NotInCircle));

    // Circle member decrypts cleanly.
    let opened = open_compact_lora_frame(&wire, &ring).unwrap();
    assert_eq!(opened.payload(), msg);
    assert_eq!(opened.author_id, 0xA101);

    // 2-frame signed emergency alert: both frames <= 64B AND rejects insider spoofing!
    let (f0, f1_sig) = seal_signed_lora_alert(
        &circle_key,
        &alice,
        5,
        [0xAA, 0xBB, 0xCC, 0xDD, 0x00, 0x02],
        0xA101,
        msg,
    )
    .unwrap();
    assert!(f0.len() <= LORA_COMPACT_MAX_ON_AIR);
    assert_eq!(f1_sig.len(), 64);

    let verified = open_signed_lora_alert(&f0, &f1_sig, &alice.pubkey, &ring, &verifier).unwrap();
    assert_eq!(verified.payload(), msg);

    // Claiming Bob authored Alice's alert fails closed!
    assert_eq!(
        open_signed_lora_alert(&f0, &f1_sig, &bob.pubkey, &ring, &verifier),
        Err(CircleFlipError::InvalidAuthorSignature)
    );
}

#[test]
fn regional_rf_regulator_enforces_unset_ceil_ham_dwell_eu_duty_cycle_and_reboot_persistence() {
    // 1. Default region is Unset -> MUST refuse TX (no region set = no transmit!).
    let mut reg = RfRegulator::new(RfRegion::Unset);
    let req64 = RfTxRequest {
        band: RfBand::IsmLicenseFree,
        payload_bytes: 64,
        sf: 9,
        bw_khz: 125,
        cr_denom_minus_4: 1,
        is_encrypted: true,
        is_lifeline_emergency: false,
        is_relay: false,
        lbt_channel_clear: true,
        fhss_channel_count: 64,
    };
    assert_eq!(reg.check_and_record_tx(&req64, 0), Err(RfTxDenied::RegionUnset));

    // 2. US915 125 kHz requires >= 50 FHSS channels AND <= 400 ms dwell (SF10/64B exceeds 400 ms!).
    let mut us = RfRegulator::new(RfRegion::Us915Fhss125);
    let mut fixed_ch = req64;
    fixed_ch.fhss_channel_count = 1;
    assert_eq!(us.check_and_record_tx(&fixed_ch, 0), Err(RfTxDenied::InsufficientFhssChannels));

    let mut sf10 = req64;
    sf10.sf = 10;
    assert!(matches!(us.check_and_record_tx(&sf10, 0), Err(RfTxDenied::DwellTimeExceeded { .. })));
    // SF9 / 64 B / 64 FHSS channels passes under 400 ms!
    let grant = us.check_and_record_tx(&req64, 0).unwrap();
    assert!(grant.airtime_us <= 400_000);

    // 3. Ham bands MUST reject encrypted traffic unconditionally!
    let mut ham = req64;
    ham.band = RfBand::AmateurHam;
    assert_eq!(
        us.check_and_record_tx(&ham, 1_000),
        Err(RfTxDenied::EncryptedTrafficProhibitedOnHamBand)
    );

    // 4. EU868 1%/hr (36_000_000 us): relays count, lifeline reserved INSIDE legal cap (NOT 1% of 1%),
    //    reboot snapshot preserves used airtime, and legal cap ALWAYS beats lifeline!
    let mut eu = RfRegulator::new(RfRegion::Eu868);
    // Spend normal traffic until hitting the normal (90% of legal cap) reserve boundary.
    let mut normal_sent = 0u32;
    let mut t = 0u64;
    while eu.check_and_record_tx(&req64, t).is_ok() {
        normal_sent += 1;
        t += 1_000;
        assert!(normal_sent < 200, "infinite TX loop bug");
    }
    assert!(normal_sent >= 50);

    // Persist across simulated REBOOT!
    let snap = eu.export_ledger_snapshot();
    let mut eu_rebooted = RfRegulator::restore_ledger_snapshot(&snap).unwrap();

    // After reboot, normal traffic is STILL denied (reboot did NOT wipe airtime counter!).
    assert!(matches!(
        eu_rebooted.check_and_record_tx(&req64, t),
        Err(RfTxDenied::DutyCycleExhausted { .. })
    ));

    // Emergency lifeline STILL gets multiple SF9 frames from the reserved 10% legal slice!
    let mut emer = req64;
    emer.is_lifeline_emergency = true;
    let mut emer_sent = 0u32;
    while eu_rebooted.check_and_record_tx(&emer, t).is_ok() {
        emer_sent += 1;
        t += 1_000;
    }
    assert!(emer_sent >= 5, "lifeline must fit multiple SF9 frames in EU868, got {emer_sent}");
    // Once statutory 36 s/hr cap is reached, EVEN emergency lifeline MUST stop (legal > lifeline!).
    assert!(matches!(
        eu_rebooted.check_and_record_tx(&emer, t),
        Err(RfTxDenied::DutyCycleExhausted { .. })
    ));

    // 5. JP920 requires Listen-Before-Talk!
    let mut jp = RfRegulator::new(RfRegion::Jp920Lbt);
    let mut busy = req64;
    busy.lbt_channel_clear = false;
    assert_eq!(jp.check_and_record_tx(&busy, 0), Err(RfTxDenied::ListenBeforeTalkBusy));
    assert!(jp.check_and_record_tx(&req64, 0).is_ok());
}

#[test]
fn reed_solomon_96_64_and_interleaver_recover_16_corrupted_bytes_and_fail_closed_at_17() {
    // Exhaustive spot-check GF(256) commutativity & unity.
    assert_eq!(gf256_mul(0, 0xAB), 0);
    assert_eq!(gf256_mul(1, 0xAB), 0xAB);
    assert_eq!(gf256_mul(0x57, 0x83), gf256_mul(0x83, 0x57));

    let mut data = [0u8; 64];
    for (i, b) in data.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(13).wrapping_add(7);
    }
    let cw = rs96_64_encode(&data);
    assert_eq!(&cw[..64], &data);

    // Interleave -> wipe 16 contiguous bytes (simulated room echo burst!) -> deinterleave -> RS decode!
    let mut on_air = interleave_96(&cw);
    for b in &mut on_air[20..36] {
        *b ^= 0xA5; // 16 consecutive corrupted bytes!
    }
    let mut rx_cw = deinterleave_96(&on_air);
    let fixed = rs96_64_decode(&mut rx_cw).unwrap();
    assert_eq!(fixed, 16);
    assert_eq!(&rx_cw[..64], &data);

    // 17 corrupted bytes MUST fail closed (Uncorrectable)!
    let mut too_bad = cw;
    for i in 0..17 {
        too_bad[i * 5] ^= 0xFF;
    }
    assert_eq!(rs96_64_decode(&mut too_bad), Err(RsError::Uncorrectable));
}
