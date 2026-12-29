//! Fail-closed Regional RF Duty-Cycle, Dwell-Time, and Band Compliance Regulator.
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero-float, zero-alloc.
//!
//! Core invariants (per Joe Miller's RF review):
//! 1. **No region set = NO TRANSMIT** ([`RfRegion::Unset`] fails closed).
//! 2. **Airtime ALWAYS rounds UP (`ceil`)** via [`crate::g8t_candidates::lora_time_on_air_us`].
//! 3. **Airtime counters persist across reboots** via CRC-32-sealed [`RfRegulator::export_ledger_snapshot`].
//! 4. **Legal statutory limit ALWAYS overrides the emergency lifeline**:
//!    In EU868 (`1%/hr = 36_000_000 us` per hour, relays included), normal traffic caps at
//!    `90%` (`32_400_000 us`) so `10%` (`3_600_000 us` ≈ 9 SF9 frames/hr) stays reserved for
//!    `LifelineControl` emergencies, and once `36_000_000 us` is reached, EVEN emergencies stop.
//! 5. **Zero encrypted traffic on amateur / ham bands** (`RfBand::AmateurHam`).

use crate::cobs::crc32;
use crate::g8t_candidates::lora_time_on_air_us;

/// One-hour sliding/rolling accounting window in milliseconds (`3_600_000 ms`).
pub const RF_HOUR_WINDOW_MS: u64 = 3_600_000;
/// US915 125 kHz FHSS & JP920 maximum single-packet dwell time (`400 ms`).
pub const MAX_DWELL_400MS_US: u32 = 400_000;
/// Minimum FHSS hopping channels required for FCC Part 15.247 US915 125 kHz operation.
pub const US915_MIN_FHSS_CHANNELS: u8 = 50;
/// EU868 statutory 1% per hour airtime cap (`36 seconds = 36_000_000 us`, relays included).
pub const EU868_HOURLY_CAP_US: u64 = 36_000_000;
/// EU868 normal-traffic cap (`90%` of statutory cap), leaving `3_600_000 us` (`~9` SF9 frames)
/// reserved strictly inside the legal cap for emergency lifeline alerts.
pub const EU868_NORMAL_CAP_US: u64 = 32_400_000;

const LEDGER_MAGIC: [u8; 4] = *b"RFL1";

/// Statutory regional RF profile. Default is [`RfRegion::Unset`] (TX refused!).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum RfRegion {
    /// Fail-closed default: operator MUST configure a legal region before transmitting.
    #[default]
    Unset = 0,
    /// FCC Part 15.247 US915 125 kHz FHSS: requires `>= 50` hop channels and `<= 400 ms` dwell.
    Us915Fhss125 = 1,
    /// FCC Part 15.247 US915 500 kHz DTS: no 400 ms dwell ceiling.
    Us915Dts500 = 2,
    /// ETSI EN 300 220 EU868: `1%` per hour (`36 s/hr`) duty cycle including relays.
    Eu868 = 3,
    /// ARIB STD-T108 JP920: Listen-Before-Talk (LBT) required + `<= 400 ms` max TX.
    Jp920Lbt = 4,
}

impl RfRegion {
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Unset),
            1 => Some(Self::Us915Fhss125),
            2 => Some(Self::Us915Dts500),
            3 => Some(Self::Eu868),
            4 => Some(Self::Jp920Lbt),
            _ => None,
        }
    }
}

/// Frequency band classification to enforce encryption legality.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RfBand {
    /// License-free ISM / Part 15 / SRD bands (encrypted MemNet traffic permitted).
    IsmLicenseFree = 0,
    /// Amateur / Ham radio allocation (encrypted traffic unconditionally prohibited!).
    AmateurHam = 1,
}

/// Parameters describing one candidate RF transmission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RfTxRequest {
    pub band: RfBand,
    pub payload_bytes: u32,
    pub sf: u8,
    pub bw_khz: u8,
    pub cr_denom_minus_4: u8,
    pub is_encrypted: bool,
    pub is_lifeline_emergency: bool,
    pub is_relay: bool,
    pub lbt_channel_clear: bool,
    pub fhss_channel_count: u8,
}

/// Fail-closed denial reasons returned by [`RfRegulator::check_and_record_tx`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RfTxDenied {
    RegionUnset,
    EncryptedTrafficProhibitedOnHamBand,
    InvalidModemParams,
    InsufficientFhssChannels,
    DwellTimeExceeded { airtime_us: u32, max_dwell_us: u32 },
    DutyCycleExhausted { used_us: u64, airtime_us: u32, cap_us: u64 },
    ListenBeforeTalkBusy,
}

/// Approved transmit grant with exact ceiling-rounded airtime in microseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RfTxGrant {
    pub airtime_us: u32,
    pub window_used_us: u64,
}

/// Errors returned when restoring a persisted airtime snapshot across reboots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LedgerRestoreError {
    BadMagic,
    CrcMismatch,
    UnknownRegion,
}

/// Stateful, reboot-persistable regional RF compliance gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RfRegulator {
    region: RfRegion,
    window_start_ms: u64,
    used_airtime_us: u64,
    relay_airtime_us: u64,
}

impl Default for RfRegulator {
    fn default() -> Self {
        Self::new(RfRegion::Unset)
    }
}

impl RfRegulator {
    /// Create a fresh regulator. Pass [`RfRegion::Unset`] until operator configures a region.
    #[must_use]
    pub const fn new(region: RfRegion) -> Self {
        Self { region, window_start_ms: 0, used_airtime_us: 0, relay_airtime_us: 0 }
    }

    #[must_use]
    pub const fn region(&self) -> RfRegion {
        self.region
    }

    #[must_use]
    pub const fn used_airtime_us(&self) -> u64 {
        self.used_airtime_us
    }

    #[must_use]
    pub const fn relay_airtime_us(&self) -> u64 {
        self.relay_airtime_us
    }

    /// Evaluate legality & duty cycle for `req` at monotonic `now_ms`.
    /// On `Ok`, atomically debits the ceiling-rounded airtime from the active window.
    pub fn check_and_record_tx(
        &mut self,
        req: &RfTxRequest,
        now_ms: u64,
    ) -> Result<RfTxGrant, RfTxDenied> {
        if self.region == RfRegion::Unset {
            return Err(RfTxDenied::RegionUnset);
        }
        if req.band == RfBand::AmateurHam && req.is_encrypted {
            return Err(RfTxDenied::EncryptedTrafficProhibitedOnHamBand);
        }

        let airtime_us =
            lora_time_on_air_us(req.payload_bytes, req.sf, req.bw_khz, req.cr_denom_minus_4);
        if airtime_us == 0 {
            return Err(RfTxDenied::InvalidModemParams);
        }

        // Roll hourly duty-cycle window only when a full hour has genuinely elapsed.
        if now_ms.saturating_sub(self.window_start_ms) >= RF_HOUR_WINDOW_MS {
            self.window_start_ms = now_ms;
            self.used_airtime_us = 0;
            self.relay_airtime_us = 0;
        }

        match self.region {
            RfRegion::Unset => return Err(RfTxDenied::RegionUnset),
            RfRegion::Us915Fhss125 => {
                if req.fhss_channel_count < US915_MIN_FHSS_CHANNELS {
                    return Err(RfTxDenied::InsufficientFhssChannels);
                }
                if airtime_us > MAX_DWELL_400MS_US {
                    return Err(RfTxDenied::DwellTimeExceeded {
                        airtime_us,
                        max_dwell_us: MAX_DWELL_400MS_US,
                    });
                }
            }
            RfRegion::Us915Dts500 => {
                // 500 kHz DTS has no 400 ms dwell ceiling.
            }
            RfRegion::Eu868 => {
                // Statutory 1%/hr (relays included) ALWAYS beats lifeline; normal traffic
                // stops at 90% so 10% (~9 SF9 frames/hr) stays available for emergencies
                // strictly inside the legal cap.
                let cap_us = if req.is_lifeline_emergency {
                    EU868_HOURLY_CAP_US
                } else {
                    EU868_NORMAL_CAP_US
                };
                if self.used_airtime_us.saturating_add(u64::from(airtime_us)) > cap_us {
                    return Err(RfTxDenied::DutyCycleExhausted {
                        used_us: self.used_airtime_us,
                        airtime_us,
                        cap_us,
                    });
                }
            }
            RfRegion::Jp920Lbt => {
                if !req.lbt_channel_clear {
                    return Err(RfTxDenied::ListenBeforeTalkBusy);
                }
                if airtime_us > MAX_DWELL_400MS_US {
                    return Err(RfTxDenied::DwellTimeExceeded {
                        airtime_us,
                        max_dwell_us: MAX_DWELL_400MS_US,
                    });
                }
            }
        }

        self.used_airtime_us = self.used_airtime_us.saturating_add(u64::from(airtime_us));
        if req.is_relay {
            self.relay_airtime_us = self.relay_airtime_us.saturating_add(u64::from(airtime_us));
        }

        Ok(RfTxGrant { airtime_us, window_used_us: self.used_airtime_us })
    }

    /// Export a 32-byte CRC-32-protected airtime snapshot for non-volatile storage so
    /// reboots NEVER wipe the duty-cycle ledger.
    #[must_use]
    pub fn export_ledger_snapshot(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..4].copy_from_slice(&LEDGER_MAGIC);
        out[4] = self.region as u8;
        // Bytes 5..8 reserved zero.
        out[8..16].copy_from_slice(&self.window_start_ms.to_le_bytes());
        out[16..24].copy_from_slice(&self.used_airtime_us.to_le_bytes());
        out[24..28]
            .copy_from_slice(&(self.relay_airtime_us.min(u32::MAX as u64) as u32).to_le_bytes());
        let tag = crc32(&out[..28]);
        out[28..32].copy_from_slice(&tag.to_le_bytes());
        out
    }

    /// Restore an airtime ledger snapshot across reboot, rejecting corrupted snapshots fail-closed.
    pub fn restore_ledger_snapshot(bytes: &[u8; 32]) -> Result<Self, LedgerRestoreError> {
        if bytes[0..4] != LEDGER_MAGIC {
            return Err(LedgerRestoreError::BadMagic);
        }
        let expected_crc = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if crc32(&bytes[..28]) != expected_crc {
            return Err(LedgerRestoreError::CrcMismatch);
        }
        let region = RfRegion::from_u8(bytes[4]).ok_or(LedgerRestoreError::UnknownRegion)?;
        let window_start_ms = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let used_airtime_us = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let relay_airtime_us =
            u64::from(u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]));
        Ok(Self { region, window_start_ms, used_airtime_us, relay_airtime_us })
    }
}
