//! `memnetd` CLI — Sovereign Neighbor-to-Neighbor Mesh Daemon (Linux / Windows / macOS).

#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

use std::env;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use memnet_core::transport::{MemNetLink, NeighborFrame, TransportMedium};
use memnetd::daemon::run_router_virus_survival_demo;
use memnetd::udp_link::UdpNeighborLink;

fn print_usage() {
    eprintln!("memnetd v0.2.0 — Sovereign MemNet Neighbor Daemon (zero-float, zero-unsafe)");
    eprintln!("Usage:");
    eprintln!("  memnetd status");
    eprintln!("  memnetd demo-survival");
    eprintln!(
        "  memnetd node --station <1..254> --bind <ip:port> [--peer <ip:port>] [--ticks <N>]"
    );
}

fn cmd_status() -> ExitCode {
    println!(
        "memnetd v0.2.0 (canonical: https://git.8s.is/8b-is/memnet | kernels: https://g8t.is)"
    );
    println!("media: EthernetL2(0x8B08), WifiAction, EspNow, LoRa, Ble, UsbSerial(COBS+CRC32), AcousticChirp(BFSK), OpticalLight(Manchester OOK), UdpWan");
    println!("g8t.is pinned Crowns: splitmix64, clamp_i64, ospop_dolma_bloom_probe_mask_u64, ilog2_1p_q4, crc32");
    ExitCode::SUCCESS
}

fn cmd_demo_survival() -> ExitCode {
    match run_router_virus_survival_demo() {
        Ok(s) => {
            println!("MEMNET ROUTER-VIRUS SURVIVAL PROOF: PASS");
            println!("  wan_cut_survived={}", s.wan_cut_survived);
            println!("  failover_medium={:?}", s.selected_failover_medium);
            println!("  relay_stayed_blind={}", s.relay_stayed_blind);
            println!(
                "  circle_decrypt_after_author_offline={}",
                s.circle_member_decrypted_after_author_offline
            );
            println!("  ttl_renewed_on_read={}", s.ttl_renewed_on_read);
            println!("  freerider_bulk_denied={}", s.freerider_bulk_denied);
            println!("  freerider_1pct_lifeline_preserved={}", s.freerider_lifeline_preserved);
            println!("  recovered=\"{}\"", String::from_utf8_lossy(&s.recovered_payload));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("MEMNET ROUTER-VIRUS SURVIVAL PROOF: FAIL ({e})");
            ExitCode::FAILURE
        }
    }
}

fn cmd_node(args: &[String]) -> ExitCode {
    let mut station: u8 = 1;
    let mut bind_addr = String::from("0.0.0.0:8808");
    let mut peer_addr: Option<SocketAddr> = None;
    let mut max_ticks: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--station" if i + 1 < args.len() => {
                station = args[i + 1].parse().unwrap_or(1).clamp(1, 254);
                i += 2;
            }
            "--bind" if i + 1 < args.len() => {
                bind_addr = args[i + 1].clone();
                i += 2;
            }
            "--peer" if i + 1 < args.len() => {
                peer_addr = args[i + 1].parse().ok();
                i += 2;
            }
            "--ticks" if i + 1 < args.len() => {
                max_ticks = args[i + 1].parse().ok();
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }

    let mut link = match UdpNeighborLink::bind(&bind_addr, TransportMedium::EthernetL2) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[memnetd] failed to bind {bind_addr}: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(p) = peer_addr {
        link.set_peer(p);
    }
    let bound = link.local_addr().map(|a| a.to_string()).unwrap_or(bind_addr);
    println!("[memnetd] station #{station} listening on {bound} (peer={peer_addr:?})");

    let mut tick: u64 = 0;
    loop {
        if let Ok(Some(rx)) = link.recv_frame() {
            println!(
                "[memnetd] rx medium={:?} tag={} bytes={}",
                rx.medium(),
                rx.neighbor_tag(),
                rx.as_slice().len()
            );
        }
        if tick % 10 == 0 && peer_addr.is_some() {
            let beacon = [0x8Bu8, 0x08, station, (tick & 0xFF) as u8];
            if let Ok(frame) =
                NeighborFrame::from_slice(TransportMedium::EthernetL2, station, &beacon)
            {
                let _ = link.send_frame(&frame);
            }
        }
        tick += 1;
        if let Some(limit) = max_ticks {
            if tick >= limit {
                break;
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("status") => cmd_status(),
        Some("demo-survival") => cmd_demo_survival(),
        Some("node") => cmd_node(&args[2..]),
        _ => {
            print_usage();
            ExitCode::SUCCESS
        }
    }
}
