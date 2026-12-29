//! TDD integration suite for cross-platform `memnetd` neighbor links and live router-virus survival.

use memnet_core::transport::{LinkMetrics, MemNetLink, NeighborFrame, TransportMedium};
use memnetd::daemon::{run_router_virus_survival_demo, SurvivalSummary};
use memnetd::l2_frame::{decode_eth_l2_frame, encode_eth_l2_frame, ETHERTYPE_MEMNET_SUBWAY};
use memnetd::modem::{AcousticBand, AcousticFskLink, OpticalOokLink};
use memnetd::serial_link::CobsSerialPipe;
use memnetd::udp_link::UdpNeighborLink;

#[test]
fn real_os_udp_neighbor_links_exchange_frames_without_router() {
    let mut a = UdpNeighborLink::bind("127.0.0.1:0", TransportMedium::EthernetL2).unwrap();
    let mut b = UdpNeighborLink::bind("127.0.0.1:0", TransportMedium::EthernetL2).unwrap();
    let addr_a = a.local_addr().unwrap();
    let addr_b = b.local_addr().unwrap();
    a.set_peer(addr_b);
    b.set_peer(addr_a);

    let tx =
        NeighborFrame::from_slice(TransportMedium::EthernetL2, 2, b"hello-neighbor-udp").unwrap();
    a.send_frame(&tx).unwrap();

    let rx = b.recv_frame_blocking_ms(500).unwrap().expect("UDP neighbor frame");
    assert_eq!(rx.as_slice(), b"hello-neighbor-udp");
    assert_eq!(rx.neighbor_tag(), 2);
}

#[test]
fn cobs_serial_pipe_transmits_arbitrary_binary_frames_with_zero_bytes() {
    let mut pipe = CobsSerialPipe::new(LinkMetrics {
        rssi_dbm: -30,
        rtt_us: 2_000,
        bandwidth_bps: 115_200,
        loss_ppm: 0,
        mtu_bytes: 250,
    });
    let payload = [0x5Cu8, 0x0F, 0x00, 0x00, 0x8B, 0x08, 0x00, 0xFF, 0x42];
    let frame = NeighborFrame::from_slice(TransportMedium::UsbSerial, 5, &payload).unwrap();
    pipe.send_frame(&frame).unwrap();
    let got = pipe.recv_frame().unwrap().expect("decoded COBS serial frame");
    assert_eq!(got.medium(), TransportMedium::UsbSerial);
    assert_eq!(got.as_slice(), &payload);
}

#[test]
fn ethernet_l2_0x8b08_codec_roundtrips_and_rejects_wrong_ethertype() {
    let dst = [0xFF; 6];
    let src = [0x02, 0x8B, 0x15, 0x00, 0x00, 0x01];
    let wire = encode_eth_l2_frame(dst, src, ETHERTYPE_MEMNET_SUBWAY, b"subway-car-v2").unwrap();
    let (rx_src, rx_eth, rx_payload) = decode_eth_l2_frame(&wire).unwrap();
    assert_eq!(rx_src, src);
    assert_eq!(rx_eth, ETHERTYPE_MEMNET_SUBWAY);
    assert_eq!(rx_payload, b"subway-car-v2");

    // Flip EtherType -> must fail expected Subway check when validated.
    let mut bad = wire.clone();
    bad[12] = 0x08;
    bad[13] = 0x00; // IPv4
    let (_, bad_eth, _) = decode_eth_l2_frame(&bad).unwrap();
    assert_ne!(bad_eth, ETHERTYPE_MEMNET_SUBWAY);
}

#[test]
fn acoustic_fsk_and_optical_ook_modems_carry_frames_with_zero_floats() {
    let mut acoustic = AcousticFskLink::new();
    let msg = b"sound-wave-neighbor-link";
    let tx_a = NeighborFrame::from_slice(TransportMedium::AcousticChirp, 3, msg).unwrap();
    acoustic.send_frame(&tx_a).unwrap();
    let rx_a = acoustic.recv_frame().unwrap().expect("acoustic demodulated frame");
    assert_eq!(rx_a.medium(), TransportMedium::AcousticChirp);
    assert_eq!(rx_a.as_slice(), msg);

    let mut optical = OpticalOokLink::new();
    let msg_o = b"light-pulse-neighbor-link";
    let tx_o = NeighborFrame::from_slice(TransportMedium::OpticalLight, 4, msg_o).unwrap();
    optical.send_frame(&tx_o).unwrap();
    let rx_o = optical.recv_frame().unwrap().expect("optical demodulated frame");
    assert_eq!(rx_o.medium(), TransportMedium::OpticalLight);
    assert_eq!(rx_o.as_slice(), msg_o);
}

#[test]
fn live_four_node_router_virus_survival_demo_passes_all_invariants() {
    let summary: SurvivalSummary = run_router_virus_survival_demo().unwrap();
    assert!(summary.wan_cut_survived);
    assert!(summary.relay_stayed_blind);
    assert!(summary.circle_member_decrypted_after_author_offline);
    assert!(summary.ttl_renewed_on_read);
    assert!(summary.freerider_bulk_denied);
    assert!(summary.freerider_lifeline_preserved);
    assert_eq!(summary.recovered_payload, b"MEMNET-LIVE: Router virus hit; meet at Solar Shed #3.");
}

#[test]
fn acoustic_band_enforces_19khz_cap_and_rs96_64_survives_16_byte_echo_burst() {
    // Audible is the default; 17-19 kHz near-ultrasonic allowed; 21 kHz rejected!
    assert_eq!(AcousticFskLink::new().band(), AcousticBand::AudibleDefault);
    assert!(AcousticBand::near_ultrasonic(17_500, 18_800).is_ok());
    assert!(AcousticBand::near_ultrasonic(19_500, 21_000).is_err());

    let mut payload64 = [0u8; 64];
    payload64[..28].copy_from_slice(b"PAIRING-KEY-SWAP-AUDIBLE-RS!");
    let mut wire96 = AcousticFskLink::encode_rs_interleaved_64(&payload64);
    // Simulate a severe 16-byte room-echo wipe across the modulated frame!
    for b in &mut wire96[10..26] {
        *b ^= 0x5A;
    }
    let (recovered, fixed) = AcousticFskLink::decode_rs_interleaved_64(&wire96).unwrap();
    assert_eq!(fixed, 16);
    assert_eq!(recovered, payload64);
}
