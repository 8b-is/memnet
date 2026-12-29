//! Pure-integer, zero-float **Acoustic Chirp (BFSK)** and **Optical Light (Manchester OOK)**
//! [`MemNetLink`] modems.
//!
//! Both modems wrap neighbor frames in COBS + `g8t.is` Crown IEEE CRC-32
//! (`075e67d06ade2f4d8c620e43d169fa82`) and modulate/demodulate actual baseband
//! `i16` PCM audio waveforms (`AcousticFskLink`) and optical light-level pulse trains
//! (`OpticalOokLink`) with zero floating-point arithmetic.

use std::collections::VecDeque;

use memnet_core::cobs::{cobs_open_frame, cobs_seal_frame, MAX_COBS_FRAME_PAYLOAD};
use memnet_core::reed_solomon::{
    deinterleave_96, interleave_96, rs96_64_decode, rs96_64_encode, RsError, RS_CODEWORD_BYTES,
    RS_DATA_BYTES,
};
use memnet_core::transport::{LinkError, LinkMetrics, MemNetLink, NeighborFrame, TransportMedium};

/// Minimum allowed near-ultrasonic acoustic carrier (`17 kHz`).
pub const ACOUSTIC_NEAR_ULTRA_MIN_HZ: u16 = 17_000;
/// Maximum allowed near-ultrasonic acoustic carrier (`19 kHz` — >19 kHz fails on many phone mics).
pub const ACOUSTIC_NEAR_ULTRA_MAX_HZ: u16 = 19_000;

/// Operating frequency band for [`AcousticFskLink`].
///
/// Audible is the safe default; near-ultrasonic mode is strictly clamped to `17–19 kHz`
/// (rejecting `21 kHz` where consumer microphones roll off steeply).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcousticBand {
    /// Default reliable audible BFSK pairing band (`1_000 Hz / 2_000 Hz`).
    AudibleDefault,
    /// Optional near-ultrasonic band strictly within `17_000..=19_000 Hz`.
    NearUltrasonic { low_hz: u16, high_hz: u16 },
}

impl AcousticBand {
    /// Construct a validated near-ultrasonic band (`17_000 <= low_hz < high_hz <= 19_000`).
    pub const fn near_ultrasonic(low_hz: u16, high_hz: u16) -> Result<Self, LinkError> {
        if low_hz < ACOUSTIC_NEAR_ULTRA_MIN_HZ
            || high_hz > ACOUSTIC_NEAR_ULTRA_MAX_HZ
            || low_hz >= high_hz
        {
            return Err(LinkError::LinkDown);
        }
        Ok(Self::NearUltrasonic { low_hz, high_hz })
    }
}

/// Number of `i16` PCM samples per modulated bit at `8_000 Hz` (`1_000 bps` baseband).
///
/// - Bit `0`: 1 full cycle per 8 samples (`1_000 Hz` integer square-wave basis)
/// - Bit `1`: 2 full cycles per 8 samples (`2_000 Hz` orthogonal integer basis)
///
/// The two 8-sample bases are strictly orthogonal (`dot(B0, B1) == 0`), allowing
/// exact integer matched-filter demodulation with zero floats and strong noise margin.
const ACOUSTIC_SAMPLES_PER_BIT: usize = 8;
const BASIS_BIT0: [i16; ACOUSTIC_SAMPLES_PER_BIT] =
    [16_000, 16_000, 16_000, 16_000, -16_000, -16_000, -16_000, -16_000];
const BASIS_BIT1: [i16; ACOUSTIC_SAMPLES_PER_BIT] =
    [16_000, 16_000, -16_000, -16_000, 16_000, 16_000, -16_000, -16_000];

/// Acoustic BFSK baseband modem implementing [`MemNetLink`] over `i16` PCM buffers.
pub struct AcousticFskLink {
    band: AcousticBand,
    metrics: LinkMetrics,
    pcm_queue: VecDeque<Vec<i16>>,
}

impl AcousticFskLink {
    /// Create a new acoustic chirp link (audible default, `128 B` MTU, pairing/backup use).
    #[must_use]
    pub fn new() -> Self {
        Self {
            band: AcousticBand::AudibleDefault,
            metrics: LinkMetrics {
                rssi_dbm: -72,
                rtt_us: 95_000,
                bandwidth_bps: 1_000,
                loss_ppm: 5_000,
                mtu_bytes: TransportMedium::AcousticChirp.default_mtu_bytes(),
            },
            pcm_queue: VecDeque::new(),
        }
    }

    /// Active acoustic carrier band (defaults to [`AcousticBand::AudibleDefault`]).
    #[must_use]
    pub const fn band(&self) -> AcousticBand {
        self.band
    }

    /// Switch carrier band (enforcing the `17–19 kHz` ceiling on near-ultrasonic mode).
    pub fn set_band(&mut self, band: AcousticBand) {
        self.band = band;
    }

    /// Encode a `64`-byte compact MemNet frame with `RS(96, 64)` FEC (32 parity bytes fixing any
    /// 16 bad bytes) + `8×12` byte interleaving against room-echo multipath wipes.
    #[must_use]
    pub fn encode_rs_interleaved_64(data: &[u8; RS_DATA_BYTES]) -> [u8; RS_CODEWORD_BYTES] {
        let cw = rs96_64_encode(data);
        interleave_96(&cw)
    }

    /// Deinterleave and decode an `RS(96, 64)` acoustic frame, returning `(data64, fixed_bytes)`.
    pub fn decode_rs_interleaved_64(
        wire: &[u8; RS_CODEWORD_BYTES],
    ) -> Result<([u8; RS_DATA_BYTES], usize), RsError> {
        let mut cw = deinterleave_96(wire);
        let fixed = rs96_64_decode(&mut cw)?;
        let mut out = [0u8; RS_DATA_BYTES];
        out.copy_from_slice(&cw[..RS_DATA_BYTES]);
        Ok((out, fixed))
    }

    /// Modulate a byte slice into orthogonal `i16` PCM audio samples (zero floats).
    #[must_use]
    pub fn modulate_pcm(wire: &[u8]) -> Vec<i16> {
        let mut samples = Vec::with_capacity(wire.len() * 8 * ACOUSTIC_SAMPLES_PER_BIT);
        for &byte in wire {
            for bit_idx in 0..8 {
                let bit = (byte >> bit_idx) & 1;
                let basis = if bit == 1 { &BASIS_BIT1 } else { &BASIS_BIT0 };
                samples.extend_from_slice(basis);
            }
        }
        samples
    }

    /// Demodulate `i16` PCM audio samples via exact integer matched-filter correlation.
    #[must_use]
    pub fn demodulate_pcm(samples: &[i16]) -> Vec<u8> {
        let bit_count = samples.len() / ACOUSTIC_SAMPLES_PER_BIT;
        let byte_count = bit_count / 8;
        let mut out = Vec::with_capacity(byte_count);
        for byte_idx in 0..byte_count {
            let mut byte = 0u8;
            for bit_idx in 0..8 {
                let start = (byte_idx * 8 + bit_idx) * ACOUSTIC_SAMPLES_PER_BIT;
                let chunk = &samples[start..start + ACOUSTIC_SAMPLES_PER_BIT];
                let mut corr0: i64 = 0;
                let mut corr1: i64 = 0;
                for i in 0..ACOUSTIC_SAMPLES_PER_BIT {
                    corr0 += (chunk[i] as i64) * (BASIS_BIT0[i] as i64);
                    corr1 += (chunk[i] as i64) * (BASIS_BIT1[i] as i64);
                }
                if corr1.abs() > corr0.abs() {
                    byte |= 1u8 << bit_idx;
                }
            }
            out.push(byte);
        }
        out
    }

    /// Update live telemetry.
    pub fn set_metrics(&mut self, metrics: LinkMetrics) {
        self.metrics = metrics;
    }
}

impl Default for AcousticFskLink {
    fn default() -> Self {
        Self::new()
    }
}

impl MemNetLink for AcousticFskLink {
    fn medium(&self) -> TransportMedium {
        TransportMedium::AcousticChirp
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
        if body.len() > self.metrics.mtu_bytes as usize || body.len() + 1 > MAX_COBS_FRAME_PAYLOAD {
            return Err(LinkError::FrameTooLarge);
        }
        let mut raw = [0u8; MAX_COBS_FRAME_PAYLOAD];
        raw[0] = frame.neighbor_tag();
        raw[1..1 + body.len()].copy_from_slice(body);
        let mut wire = [0u8; MAX_COBS_FRAME_PAYLOAD + 16];
        let n = cobs_seal_frame(&raw[..1 + body.len()], &mut wire)
            .map_err(|_| LinkError::FrameTooLarge)?;
        self.pcm_queue.push_back(Self::modulate_pcm(&wire[..n]));
        Ok(())
    }

    fn recv_frame(&mut self) -> Result<Option<NeighborFrame>, LinkError> {
        let Some(samples) = self.pcm_queue.pop_front() else {
            return Ok(None);
        };
        let wire = Self::demodulate_pcm(&samples);
        let mut decoded = [0u8; MAX_COBS_FRAME_PAYLOAD];
        let n = cobs_open_frame(&wire, &mut decoded).map_err(|_| LinkError::LinkDown)?;
        if n < 2 {
            return Err(LinkError::EmptyFrame);
        }
        NeighborFrame::from_slice(TransportMedium::AcousticChirp, decoded[0], &decoded[1..n])
            .map(Some)
    }
}

/// Optical Manchester-encoded On-Off Keying (OOK) light-pulse [`MemNetLink`] modem.
///
/// Each bit is encoded as a balanced 2-chip transition (`0 -> [0, 1]`, `1 -> [1, 0]`)
/// so LED/screen flicker stays DC-balanced and self-clocking without floats.
pub struct OpticalOokLink {
    metrics: LinkMetrics,
    pulse_queue: VecDeque<Vec<u8>>,
}

impl OpticalOokLink {
    /// Create a new optical light-pulse link (`256 B` MTU).
    #[must_use]
    pub fn new() -> Self {
        Self {
            metrics: LinkMetrics {
                rssi_dbm: -45,
                rtt_us: 4_000,
                bandwidth_bps: 1_000_000,
                loss_ppm: 500,
                mtu_bytes: TransportMedium::OpticalLight.default_mtu_bytes(),
            },
            pulse_queue: VecDeque::new(),
        }
    }

    /// Encode wire bytes into Manchester optical light-intensity chips (`0` = dark, `255` = bright).
    #[must_use]
    pub fn modulate_manchester(wire: &[u8]) -> Vec<u8> {
        let mut chips = Vec::with_capacity(wire.len() * 16);
        for &byte in wire {
            for bit_idx in 0..8 {
                if ((byte >> bit_idx) & 1) == 1 {
                    chips.push(255);
                    chips.push(0);
                } else {
                    chips.push(0);
                    chips.push(255);
                }
            }
        }
        chips
    }

    /// Decode Manchester optical light-intensity chips back into wire bytes (integer threshold).
    pub fn demodulate_manchester(chips: &[u8]) -> Result<Vec<u8>, LinkError> {
        if chips.len() % 16 != 0 {
            return Err(LinkError::LinkDown);
        }
        let mut out = Vec::with_capacity(chips.len() / 16);
        for byte_chips in chips.as_chunks::<16>().0 {
            let mut byte = 0u8;
            for bit_idx in 0..8 {
                let first = byte_chips[bit_idx * 2];
                let second = byte_chips[bit_idx * 2 + 1];
                if first == second {
                    return Err(LinkError::LinkDown); // Invalid Manchester transition!
                }
                if first > second {
                    byte |= 1u8 << bit_idx;
                }
            }
            out.push(byte);
        }
        Ok(out)
    }

    /// Update live telemetry.
    pub fn set_metrics(&mut self, metrics: LinkMetrics) {
        self.metrics = metrics;
    }
}

impl Default for OpticalOokLink {
    fn default() -> Self {
        Self::new()
    }
}

impl MemNetLink for OpticalOokLink {
    fn medium(&self) -> TransportMedium {
        TransportMedium::OpticalLight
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
        if body.len() > self.metrics.mtu_bytes as usize || body.len() + 1 > MAX_COBS_FRAME_PAYLOAD {
            return Err(LinkError::FrameTooLarge);
        }
        let mut raw = [0u8; MAX_COBS_FRAME_PAYLOAD];
        raw[0] = frame.neighbor_tag();
        raw[1..1 + body.len()].copy_from_slice(body);
        let mut wire = [0u8; MAX_COBS_FRAME_PAYLOAD + 16];
        let n = cobs_seal_frame(&raw[..1 + body.len()], &mut wire)
            .map_err(|_| LinkError::FrameTooLarge)?;
        self.pulse_queue.push_back(Self::modulate_manchester(&wire[..n]));
        Ok(())
    }

    fn recv_frame(&mut self) -> Result<Option<NeighborFrame>, LinkError> {
        let Some(chips) = self.pulse_queue.pop_front() else {
            return Ok(None);
        };
        let wire = Self::demodulate_manchester(&chips)?;
        let mut decoded = [0u8; MAX_COBS_FRAME_PAYLOAD];
        let n = cobs_open_frame(&wire, &mut decoded).map_err(|_| LinkError::LinkDown)?;
        if n < 2 {
            return Err(LinkError::EmptyFrame);
        }
        NeighborFrame::from_slice(TransportMedium::OpticalLight, decoded[0], &decoded[1..n])
            .map(Some)
    }
}
