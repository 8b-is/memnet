//! COBS + `g8t.is` Crown CRC-32 framed USB / UART / Serial [`MemNetLink`] adapters.
//!
//! Works over any `std::io::Read + Write` stream (`/dev/ttyUSB*`, `/dev/cu.usb*`,
//! `COM*`, pipes, or ESP32/Arduino UART links) using `0x00` packet delimiters.

use std::collections::VecDeque;
use std::io::{Read, Write};

use memnet_core::cobs::{cobs_open_frame, cobs_seal_frame, MAX_COBS_FRAME_PAYLOAD};
use memnet_core::transport::{LinkError, LinkMetrics, MemNetLink, NeighborFrame, TransportMedium};

/// Generic byte-stream COBS serial [`MemNetLink`] (USB-CDC, FTDI, UART, pipe).
pub struct CobsSerialStream<R: Read, W: Write> {
    reader: R,
    writer: W,
    metrics: LinkMetrics,
    rx_buf: Vec<u8>,
}

impl<R: Read, W: Write> CobsSerialStream<R, W> {
    /// Wrap any `Read` + `Write` serial/stream endpoints.
    #[must_use]
    pub fn new(reader: R, writer: W, metrics: LinkMetrics) -> Self {
        Self { reader, writer, metrics, rx_buf: Vec::with_capacity(MAX_COBS_FRAME_PAYLOAD + 16) }
    }
}

impl<R: Read, W: Write> MemNetLink for CobsSerialStream<R, W> {
    fn medium(&self) -> TransportMedium {
        TransportMedium::UsbSerial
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
        let body = frame.as_slice();
        if body.len() + 1 > MAX_COBS_FRAME_PAYLOAD || body.len() > self.metrics.mtu_bytes as usize {
            return Err(LinkError::FrameTooLarge);
        }
        let mut raw = [0u8; MAX_COBS_FRAME_PAYLOAD];
        raw[0] = frame.neighbor_tag();
        raw[1..1 + body.len()].copy_from_slice(body);

        let mut wire = [0u8; MAX_COBS_FRAME_PAYLOAD + 16];
        let n = cobs_seal_frame(&raw[..1 + body.len()], &mut wire)
            .map_err(|_| LinkError::FrameTooLarge)?;
        self.writer.write_all(&wire[..n]).map_err(|_| LinkError::LinkDown)?;
        let _ = self.writer.flush();
        Ok(())
    }

    fn recv_frame(&mut self) -> Result<Option<NeighborFrame>, LinkError> {
        let mut byte = [0u8; 1];
        loop {
            match self.reader.read(&mut byte) {
                Ok(0) => return Ok(None),
                Ok(_) => {
                    if self.rx_buf.len() >= MAX_COBS_FRAME_PAYLOAD + 16 {
                        self.rx_buf.clear();
                    }
                    self.rx_buf.push(byte[0]);
                    if byte[0] == 0x00 {
                        let mut decoded = [0u8; MAX_COBS_FRAME_PAYLOAD];
                        let res = cobs_open_frame(&self.rx_buf, &mut decoded);
                        self.rx_buf.clear();
                        if let Ok(n) = res {
                            if n >= 2 {
                                return NeighborFrame::from_slice(
                                    TransportMedium::UsbSerial,
                                    decoded[0],
                                    &decoded[1..n],
                                )
                                .map(Some);
                            }
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(None),
                Err(_) => return Err(LinkError::LinkDown),
            }
        }
    }
}

/// Deterministic in-memory COBS byte-stream loopback link for tests and simulations.
pub struct CobsSerialPipe {
    metrics: LinkMetrics,
    wire_bytes: VecDeque<u8>,
}

impl CobsSerialPipe {
    #[must_use]
    pub fn new(metrics: LinkMetrics) -> Self {
        Self { metrics, wire_bytes: VecDeque::new() }
    }
}

impl MemNetLink for CobsSerialPipe {
    fn medium(&self) -> TransportMedium {
        TransportMedium::UsbSerial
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
        let body = frame.as_slice();
        if body.len() + 1 > MAX_COBS_FRAME_PAYLOAD || body.len() > self.metrics.mtu_bytes as usize {
            return Err(LinkError::FrameTooLarge);
        }
        let mut raw = [0u8; MAX_COBS_FRAME_PAYLOAD];
        raw[0] = frame.neighbor_tag();
        raw[1..1 + body.len()].copy_from_slice(body);
        let mut wire = [0u8; MAX_COBS_FRAME_PAYLOAD + 16];
        let n = cobs_seal_frame(&raw[..1 + body.len()], &mut wire)
            .map_err(|_| LinkError::FrameTooLarge)?;
        self.wire_bytes.extend(&wire[..n]);
        Ok(())
    }

    fn recv_frame(&mut self) -> Result<Option<NeighborFrame>, LinkError> {
        let mut frame_wire = Vec::new();
        while let Some(b) = self.wire_bytes.pop_front() {
            frame_wire.push(b);
            if b == 0x00 {
                let mut decoded = [0u8; MAX_COBS_FRAME_PAYLOAD];
                let n =
                    cobs_open_frame(&frame_wire, &mut decoded).map_err(|_| LinkError::LinkDown)?;
                if n < 2 {
                    return Err(LinkError::EmptyFrame);
                }
                return NeighborFrame::from_slice(
                    TransportMedium::UsbSerial,
                    decoded[0],
                    &decoded[1..n],
                )
                .map(Some);
            }
        }
        Ok(None)
    }
}
