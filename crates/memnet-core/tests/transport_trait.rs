//! TDD suite for `#![no_std]` pluggable multi-medium neighbor links (`memnet_core::transport`).

use memnet_core::circle_flip::{
    chunk_and_seal_circle, derive_hop_key, open_hop, originate_hop, reassemble_and_open_circle,
    CircleKey, CircleKeyRing, HopHeader, InnerMode,
};
use memnet_core::flip_router::TransportKind;
use memnet_core::resource_exchange::WorkloadPriority;
use memnet_core::transport::{
    select_best_neighbor_link, LinkError, LinkMetrics, LoopbackLink, MemNetLink, NeighborFrame,
    TransportMedium, MAX_NEIGHBOR_FRAME_BYTES,
};

#[test]
fn all_neighbor_media_roundtrip_wire_ids_and_router_independence() {
    let media = [
        (TransportMedium::EthernetL2, false),
        (TransportMedium::WifiAction, false),
        (TransportMedium::EspNow, false),
        (TransportMedium::LoRa, false),
        (TransportMedium::Ble, false),
        (TransportMedium::UsbSerial, false),
        (TransportMedium::AcousticChirp, false),
        (TransportMedium::OpticalLight, false),
        (TransportMedium::UdpWan, true),
    ];

    for (medium, needs_router) in media {
        let id = medium.wire_id();
        assert_eq!(TransportMedium::from_wire_id(id), Some(medium));
        assert_eq!(
            medium.requires_internet_router(),
            needs_router,
            "medium {medium:?} router dependency mismatch"
        );
        assert!(medium.default_mtu_bytes() >= 64);
    }
    assert_eq!(TransportMedium::from_wire_id(0), None);
    assert_eq!(TransportMedium::from_wire_id(255), None);

    assert_eq!(TransportMedium::EthernetL2.to_flip_transport_kind(), TransportKind::MemNetL2);
    assert_eq!(TransportMedium::WifiAction.to_flip_transport_kind(), TransportKind::MemNetEspNow);
    assert_eq!(TransportMedium::EspNow.to_flip_transport_kind(), TransportKind::MemNetEspNow);
    assert_eq!(TransportMedium::LoRa.to_flip_transport_kind(), TransportKind::FreeLoRa);
    assert_eq!(TransportMedium::UdpWan.to_flip_transport_kind(), TransportKind::FragTunnelWan);
}

#[test]
fn neighbor_frame_enforces_empty_and_capacity_bounds() {
    assert_eq!(
        NeighborFrame::from_slice(TransportMedium::LoRa, 2, &[]),
        Err(LinkError::EmptyFrame)
    );

    let oversized = [0xAAu8; MAX_NEIGHBOR_FRAME_BYTES + 1];
    assert_eq!(
        NeighborFrame::from_slice(TransportMedium::EthernetL2, 3, &oversized),
        Err(LinkError::FrameTooLarge)
    );

    let payload = [0x5Cu8; 128];
    let frame = NeighborFrame::from_slice(TransportMedium::AcousticChirp, 7, &payload).unwrap();
    assert_eq!(frame.medium(), TransportMedium::AcousticChirp);
    assert_eq!(frame.neighbor_tag(), 7);
    assert_eq!(frame.as_slice(), &payload);
}

#[test]
fn link_metrics_pure_integer_scoring_prefers_healthy_fast_low_loss_links() {
    let ethernet = LinkMetrics {
        rssi_dbm: -30,
        rtt_us: 400,
        bandwidth_bps: 100_000_000,
        loss_ppm: 0,
        mtu_bytes: 1500,
    };
    let acoustic = LinkMetrics {
        rssi_dbm: -75,
        rtt_us: 120_000,
        bandwidth_bps: 2_400,
        loss_ppm: 50_000,
        mtu_bytes: 128,
    };
    let dead_wan = LinkMetrics {
        rssi_dbm: -120,
        rtt_us: 5_000_000,
        bandwidth_bps: 10_000_000,
        loss_ppm: 1_000_000,
        mtu_bytes: 1280,
    };

    assert_eq!(dead_wan.score_q16(), 0);
    assert!(acoustic.score_q16() > 0);
    assert!(ethernet.score_q16() > acoustic.score_q16());
}

#[test]
fn router_virus_outage_fails_over_circle_car_across_local_neighbor_media() {
    let dead_wan = LoopbackLink::new(
        TransportMedium::UdpWan,
        LinkMetrics {
            rssi_dbm: -120,
            rtt_us: 2_000_000,
            bandwidth_bps: 50_000_000,
            loss_ppm: 1_000_000, // 100% loss: router virus cut WAN
            mtu_bytes: 1280,
        },
    );
    let lora = LoopbackLink::new(
        TransportMedium::LoRa,
        LinkMetrics {
            rssi_dbm: -92,
            rtt_us: 80_000,
            bandwidth_bps: 11_000,
            loss_ppm: 20_000,
            mtu_bytes: 222,
        },
    );
    let optical = LoopbackLink::new(
        TransportMedium::OpticalLight,
        LinkMetrics {
            rssi_dbm: -45,
            rtt_us: 5_000,
            bandwidth_bps: 1_000_000,
            loss_ppm: 1_000,
            mtu_bytes: 256,
        },
    );
    let mut links = [dead_wan, lora, optical];

    // Router-independent failover must pick OpticalLight over LoRa and ignore dead UdpWan.
    let chosen = select_best_neighbor_link(&links, 128, true).expect("local neighbor link alive");
    assert_eq!(chosen, 2);
    assert_eq!(links[chosen].medium(), TransportMedium::OpticalLight);

    // Seal a Circle-encrypted hop frame and transmit it across the chosen OpticalLight MemNetLink.
    let circle_key = CircleKey { circle_id: [0xC1; 32], epoch: 1, secret: [0x77; 32] };
    let author_pub = [0xAA; 32];
    let mut ring = CircleKeyRing::new();
    assert!(ring.install(circle_key.clone(), 1));
    let link_key = derive_hop_key(&[0x42; 32], 1, 2);

    let (manifest, blobs) =
        chunk_and_seal_circle(&circle_key, &author_pub, b"optical-light-survivor", 64, [0x19; 32])
            .unwrap();
    let blob = &blobs[0];

    let wire = originate_hop(
        HopHeader {
            next_station: 2,
            dst_station: 2,
            ttl: 3,
            priority: WorkloadPriority::P1ActiveUser,
            transport: links[chosen].medium().to_flip_transport_kind(),
            mode: InnerMode::Circle,
            chunk_index: 0,
            chunk_total: 1,
            content_hash: blob.content_hash,
        },
        &blob.wire,
        &link_key,
        [0x11; 16],
    )
    .unwrap();

    let tx_frame = NeighborFrame::from_slice(links[chosen].medium(), 2, &wire).unwrap();
    links[chosen].send_frame(&tx_frame).unwrap();

    let rx_frame = links[chosen].recv_frame().unwrap().expect("frame received");
    assert_eq!(rx_frame.medium(), TransportMedium::OpticalLight);
    let opened = open_hop(rx_frame.as_slice(), 2, &link_key).unwrap();
    assert!(opened.verify_payload_hash());
    let (author, payload) =
        reassemble_and_open_circle(&manifest, &[opened.payload.as_slice()], &ring).unwrap();
    assert_eq!(author, author_pub);
    assert_eq!(payload.as_slice(), b"optical-light-survivor");
}
