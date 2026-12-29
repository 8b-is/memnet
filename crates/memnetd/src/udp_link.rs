//! Cross-platform OS UDP neighbor-link adapter (`Linux`, `Windows`, `macOS`).
//!
//! Uses standard non-blocking `std::net::UdpSocket` with zero external crates
//! and zero floating-point arithmetic.

use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::Duration;

use memnet_core::transport::{
    LinkError, LinkMetrics, MemNetLink, NeighborFrame, TransportMedium, MAX_NEIGHBOR_FRAME_BYTES,
};

/// Wire header prefixed onto UDP neighbor envelopes: `[medium_id, neighbor_tag]`.
const UDP_HEADER_LEN: usize = 2;

/// Cross-platform UDP [`MemNetLink`] adapter.
pub struct UdpNeighborLink {
    socket: UdpSocket,
    medium: TransportMedium,
    peer: Option<SocketAddr>,
    metrics: LinkMetrics,
}

impl UdpNeighborLink {
    /// Bind a local UDP socket in non-blocking mode for neighbor traffic.
    pub fn bind<A: ToSocketAddrs>(addr: A, medium: TransportMedium) -> io::Result<Self> {
        let socket = UdpSocket::bind(addr)?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            medium,
            peer: None,
            metrics: LinkMetrics {
                rssi_dbm: -35,
                rtt_us: 800,
                bandwidth_bps: 100_000_000,
                loss_ppm: 0,
                mtu_bytes: medium.default_mtu_bytes(),
            },
        })
    }

    /// Return the local bound socket address (useful when bound to port `0`).
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Set the remote neighbor UDP address.
    pub fn set_peer(&mut self, peer: SocketAddr) {
        self.peer = Some(peer);
    }

    /// Update live integer telemetry (e.g. simulate WAN router failure with `loss_ppm = 1_000_000`).
    pub fn set_metrics(&mut self, metrics: LinkMetrics) {
        self.metrics = metrics;
    }

    /// Blocking receive with an explicit millisecond timeout (for tests and interactive loops).
    pub fn recv_frame_blocking_ms(
        &mut self,
        timeout_ms: u64,
    ) -> Result<Option<NeighborFrame>, LinkError> {
        self.socket.set_nonblocking(false).map_err(|_| LinkError::LinkDown)?;
        let _ = self.socket.set_read_timeout(Some(Duration::from_millis(timeout_ms)));
        let res = self.recv_inner();
        let _ = self.socket.set_nonblocking(true);
        res
    }

    fn recv_inner(&mut self) -> Result<Option<NeighborFrame>, LinkError> {
        let mut buf = [0u8; MAX_NEIGHBOR_FRAME_BYTES + UDP_HEADER_LEN];
        match self.socket.recv_from(&mut buf) {
            Ok((n, src)) => {
                if self.peer.is_none() {
                    self.peer = Some(src);
                }
                if n <= UDP_HEADER_LEN {
                    return Err(LinkError::EmptyFrame);
                }
                let medium = TransportMedium::from_wire_id(buf[0]).unwrap_or(self.medium);
                let tag = buf[1];
                NeighborFrame::from_slice(medium, tag, &buf[UDP_HEADER_LEN..n]).map(Some)
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                Ok(None)
            }
            Err(_) => Err(LinkError::LinkDown),
        }
    }
}

impl MemNetLink for UdpNeighborLink {
    fn medium(&self) -> TransportMedium {
        self.medium
    }

    fn mtu_bytes(&self) -> u16 {
        self.metrics.mtu_bytes
    }

    fn metrics(&self) -> LinkMetrics {
        self.metrics
    }

    fn send_frame(&mut self, frame: &NeighborFrame) -> Result<(), LinkError> {
        if self.metrics.loss_ppm >= 1_000_000 {
            return Err(LinkError::LinkDown);
        }
        let Some(peer) = self.peer else {
            return Err(LinkError::LinkDown);
        };
        let payload = frame.as_slice();
        if payload.len() > self.metrics.mtu_bytes as usize {
            return Err(LinkError::FrameTooLarge);
        }
        let mut wire = [0u8; MAX_NEIGHBOR_FRAME_BYTES + UDP_HEADER_LEN];
        wire[0] = frame.medium().wire_id();
        wire[1] = frame.neighbor_tag();
        wire[UDP_HEADER_LEN..UDP_HEADER_LEN + payload.len()].copy_from_slice(payload);
        self.socket
            .send_to(&wire[..UDP_HEADER_LEN + payload.len()], peer)
            .map_err(|_| LinkError::LinkDown)?;
        Ok(())
    }

    fn recv_frame(&mut self) -> Result<Option<NeighborFrame>, LinkError> {
        self.recv_inner()
    }
}
