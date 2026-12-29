//! `memnet-core`: `#![no_std]`, `#![forbid(unsafe_code)]`, zero-float,
//! zero-dependency core protocol crate for **MemNet** — sovereign
//! neighbor-to-neighbor mesh networking built to survive router viruses,
//! ISP outages, and fragmented links across AyeOS, Linux, Windows, macOS,
//! ESP32, and Arduino nodes.
//!
//! # Exact Arithmetic Law
//!
//! Zero floating-point arithmetic (`#![deny(clippy::float_arithmetic)]`).
//! All reciprocity ratios, link quality scores, TTL bounds, and fixed-point
//! metrics use exact integers, checked reduced `p/q` rationals
//! ([`RationalPQ`]), balanced ternary ([`Trit`]), and `g8t.is`-verified
//! integer leaf capsules pinned in `g8t.lock.toml`.
//!
//! # Core Modules
//! - [`blake3_xof`]: Pure-Rust constant-time BLAKE3, keyed MAC, KDF, and XOF stream.
//! - [`x25519_pure`]: Pure-Rust constant-time RFC 7748 X25519 ECDH.
//! - [`replay`]: 64-packet check-before-commit sliding anti-replay window.
//! - [`subway`] / [`subway_dns`]: Fixed 64-byte (`0x8B` magic) covert Subway frames and DNS tunnel.
//! - [`flip_router`]: 7-hop per-hop flipping router (`128B` uniform wire frames).
//! - [`circle_flip`]: Circle-aware flipping encryption (`5c 0f`) with hidden author,
//!   monotonic epoch revocation, blinded `circle_hint`, and `64B` chunk manifests.
//! - [`resource_exchange`] / [`community_lifeline`] / [`reciprocity`]:
//!   Verified-exposure priority (`P0..P3`), free-rider throttling, anti-bluffing,
//!   and unconditional `1/100` (1%) emergency lifeline floor.
//! - [`memnet_cache`]: BLAKE3 content-addressed cache with read-renewing TTL,
//!   reciprocity-aware eviction, and `g8t.is` 64-bit `HAVE_HASH` Bloom summaries.
//! - [`transport`]: Pluggable `#![no_std]` [`transport::MemNetLink`] trait spanning
//!   Ethernet L2, Wi-Fi Action, ESP-NOW, LoRa, BLE, USB/Serial, Acoustic Chirp,
//!   Optical Light, and UDP/WAN links.

#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod blake3_xof;
#[cfg(feature = "alloc")]
pub mod circle_flip;
pub mod cobs;
pub mod community_lifeline;
pub mod crowns;
#[cfg(feature = "alloc")]
pub mod flip_router;
pub mod g8t_candidates;
#[cfg(feature = "alloc")]
pub mod lora_compact;
#[cfg(feature = "alloc")]
pub mod memnet_cache;
#[cfg(feature = "alloc")]
pub mod reciprocity;
pub mod reed_solomon;
pub mod replay;
#[cfg(feature = "alloc")]
pub mod resource_exchange;
pub mod rf_regulator;
#[cfg(feature = "alloc")]
pub mod subway;
#[cfg(feature = "alloc")]
pub mod subway_dns;
pub mod transport;
pub mod x25519_pure;

use core::cmp::Ordering;

/// Fixed wire frame size in bytes for uniform Flip / CircleFlip wire cars.
pub const FRAG_WIRE_BYTES: usize = 128;

/// Fixed-point Q15 unity scale (`2^15 = 32768`; peak signed amplitude uses `32767`).
pub const Q15_SCALE: i32 = 32_768;
/// Maximum positive signed Q15 amplitude (`i16::MAX`).
pub const Q15_MAX: i16 = 32_767;
/// Fixed-point Q16 unity scale (`2^16 = 65536`).
pub const Q16_SCALE: i64 = 65_536;
/// Fixed-point Q30 unity scale (`2^30 = 1_073_741_824`).
pub const Q30_SCALE: i64 = 1_073_741_824;

/// Exact unsigned Euclidean greatest common divisor.
#[must_use]
pub const fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// Exact unsigned Euclidean GCD on `u128` for overflow-free intermediate reduction.
#[must_use]
pub const fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// Exact reduced rational number `num / den` with positive nonzero denominator
/// (`den > 0`) and `gcd(|num|, den) == 1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RationalPQ {
    num: i64,
    den: u64,
}

impl RationalPQ {
    /// Exact zero (`0/1`).
    pub const ZERO: Self = Self { num: 0, den: 1 };
    /// Exact one (`1/1`).
    pub const ONE: Self = Self { num: 1, den: 1 };

    /// Construct a reduced rational `num / den`. Returns `None` if `den == 0`.
    #[must_use]
    pub const fn new(num: i64, den: u64) -> Option<Self> {
        if den == 0 {
            return None;
        }
        if num == 0 {
            return Some(Self::ZERO);
        }
        let abs_num = num.unsigned_abs();
        let g = gcd_u64(abs_num, den);
        let reduced_den = den / g;
        let reduced_num = if g == 1 {
            num
        } else {
            let mag = abs_num / g;
            if num < 0 {
                -(mag as i64)
            } else {
                mag as i64
            }
        };
        Some(Self { num: reduced_num, den: reduced_den })
    }

    /// Construct a reduced rational from signed numerator and signed denominator.
    /// Returns `None` if `den == 0` or sign flip overflows `i64`.
    #[must_use]
    pub const fn from_signed(num: i64, den: i64) -> Option<Self> {
        if den == 0 {
            return None;
        }
        if den > 0 {
            Self::new(num, den as u64)
        } else {
            match num.checked_neg() {
                Some(neg_num) => Self::new(neg_num, den.unsigned_abs()),
                None => None,
            }
        }
    }

    /// Construct a reduced rational from `i128 / u128`, returning `None` if `den == 0`
    /// or the reduced value does not fit in `(i64, u64)`.
    #[must_use]
    pub const fn from_i128(num: i128, den: u128) -> Option<Self> {
        if den == 0 {
            return None;
        }
        if num == 0 {
            return Some(Self::ZERO);
        }
        let abs_num = num.unsigned_abs();
        let g = gcd_u128(abs_num, den);
        let r_den = den / g;
        let r_abs = abs_num / g;
        if r_den > u64::MAX as u128 {
            return None;
        }
        let r_num = if num < 0 {
            if r_abs > (i64::MAX as u128) + 1 {
                return None;
            }
            if r_abs == (i64::MAX as u128) + 1 {
                i64::MIN
            } else {
                -(r_abs as i64)
            }
        } else {
            if r_abs > i64::MAX as u128 {
                return None;
            }
            r_abs as i64
        };
        Some(Self { num: r_num, den: r_den as u64 })
    }

    /// Exact integer constructor `n / 1`.
    #[must_use]
    pub const fn from_int(n: i64) -> Self {
        Self { num: n, den: 1 }
    }

    /// Signed numerator `p`.
    #[must_use]
    pub const fn num(self) -> i64 {
        self.num
    }

    /// Positive nonzero denominator `q`.
    #[must_use]
    pub const fn den(self) -> u64 {
        self.den
    }

    /// Checked addition `self + rhs`.
    #[must_use]
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        let a = (self.num as i128).checked_mul(rhs.den as i128);
        let b = (rhs.num as i128).checked_mul(self.den as i128);
        let d = (self.den as u128).checked_mul(rhs.den as u128);
        match (a, b, d) {
            (Some(av), Some(bv), Some(dv)) => match av.checked_add(bv) {
                Some(n) => Self::from_i128(n, dv),
                None => None,
            },
            _ => None,
        }
    }

    /// Checked subtraction `self - rhs`.
    #[must_use]
    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        let a = (self.num as i128).checked_mul(rhs.den as i128);
        let b = (rhs.num as i128).checked_mul(self.den as i128);
        let d = (self.den as u128).checked_mul(rhs.den as u128);
        match (a, b, d) {
            (Some(av), Some(bv), Some(dv)) => match av.checked_sub(bv) {
                Some(n) => Self::from_i128(n, dv),
                None => None,
            },
            _ => None,
        }
    }

    /// Checked multiplication `self * rhs`.
    #[must_use]
    pub const fn checked_mul(self, rhs: Self) -> Option<Self> {
        let n = (self.num as i128).checked_mul(rhs.num as i128);
        let d = (self.den as u128).checked_mul(rhs.den as u128);
        match (n, d) {
            (Some(nv), Some(dv)) => Self::from_i128(nv, dv),
            _ => None,
        }
    }

    /// Checked division `self / rhs`. Returns `None` on zero divisor or overflow.
    #[must_use]
    pub const fn checked_div(self, rhs: Self) -> Option<Self> {
        if rhs.num == 0 {
            return None;
        }
        let sign_neg = rhs.num < 0;
        let rhs_abs = rhs.num.unsigned_abs() as u128;
        let mut n = match (self.num as i128).checked_mul(rhs.den as i128) {
            Some(v) => v,
            None => return None,
        };
        if sign_neg {
            n = match n.checked_neg() {
                Some(v) => v,
                None => return None,
            };
        }
        let d = match (self.den as u128).checked_mul(rhs_abs) {
            Some(v) => v,
            None => return None,
        };
        Self::from_i128(n, d)
    }

    /// Exact absolute value. Returns `None` only if `num == i64::MIN`.
    #[must_use]
    pub const fn checked_abs(self) -> Option<Self> {
        match self.num.checked_abs() {
            Some(n) => Some(Self { num: n, den: self.den }),
            None => None,
        }
    }

    /// Scale to fixed-point integer with explicit denominator `scale` (truncating toward zero).
    #[must_use]
    pub const fn to_fixed_trunc(self, scale: i64) -> Option<i64> {
        match (self.num as i128).checked_mul(scale as i128) {
            Some(scaled) => {
                let q = scaled / (self.den as i128);
                if q >= i64::MIN as i128 && q <= i64::MAX as i128 {
                    Some(q as i64)
                } else {
                    None
                }
            }
            None => None,
        }
    }

    /// Exact comparison via `i128` cross-multiplication (`self.num * rhs.den` vs `rhs.num * self.den`).
    #[must_use]
    pub const fn cmp_exact(self, rhs: Self) -> Ordering {
        let lhs_cross = (self.num as i128) * (rhs.den as i128);
        let rhs_cross = (rhs.num as i128) * (self.den as i128);
        if lhs_cross < rhs_cross {
            Ordering::Less
        } else if lhs_cross > rhs_cross {
            Ordering::Greater
        } else {
            Ordering::Equal
        }
    }
}

impl Ord for RationalPQ {
    fn cmp(&self, other: &Self) -> Ordering {
        self.cmp_exact(*other)
    }
}

impl PartialOrd for RationalPQ {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Balanced ternary trit in `{-1, 0, +1}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(i8)]
pub enum Trit {
    Neg = -1,
    Zero = 0,
    Pos = 1,
}

impl Trit {
    /// Convert from signed integer by sign (`< 0 => Neg`, `0 => Zero`, `> 0 => Pos`).
    #[must_use]
    pub const fn from_sign(v: i64) -> Self {
        if v < 0 {
            Self::Neg
        } else if v > 0 {
            Self::Pos
        } else {
            Self::Zero
        }
    }

    /// Exact conversion from `{-1, 0, +1}`.
    #[must_use]
    pub const fn from_i8(v: i8) -> Option<Self> {
        match v {
            -1 => Some(Self::Neg),
            0 => Some(Self::Zero),
            1 => Some(Self::Pos),
            _ => None,
        }
    }

    /// Exact signed integer representation `{-1, 0, +1}`.
    #[must_use]
    pub const fn to_i8(self) -> i8 {
        self as i8
    }

    #[must_use]
    const fn to_digit(self) -> u8 {
        match self {
            Self::Neg => 0,
            Self::Zero => 1,
            Self::Pos => 2,
        }
    }

    #[must_use]
    const fn from_digit(d: u8) -> Option<Self> {
        match d {
            0 => Some(Self::Neg),
            1 => Some(Self::Zero),
            2 => Some(Self::Pos),
            _ => None,
        }
    }
}

/// Pack 5 balanced trits into a single byte in `0..243` (`3^5 = 243`).
#[must_use]
pub const fn pack_trits5(trits: [Trit; 5]) -> u8 {
    let mut acc: u8 = 0;
    let mut weight: u8 = 1;
    let mut i = 0;
    while i < 5 {
        acc += trits[i].to_digit() * weight;
        if i < 4 {
            weight *= 3;
        }
        i += 1;
    }
    acc
}

/// Unpack a single base-243 byte (`< 243`) back into 5 balanced trits.
/// Returns `None` for out-of-range values `243..=255`.
#[must_use]
pub const fn unpack_trits5(byte: u8) -> Option<[Trit; 5]> {
    if byte >= 243 {
        return None;
    }
    let mut rem = byte;
    let mut out = [Trit::Zero; 5];
    let mut i = 0;
    while i < 5 {
        let d = rem % 3;
        rem /= 3;
        out[i] = match Trit::from_digit(d) {
            Some(t) => t,
            None => return None,
        };
        i += 1;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rational_reduction_and_ordering() {
        assert_eq!(RationalPQ::new(10, 0), None);
        let a = RationalPQ::new(6, 9).unwrap();
        assert_eq!((a.num(), a.den()), (2, 3));
        let b = RationalPQ::new(-4, 6).unwrap();
        assert_eq!((b.num(), b.den()), (-2, 3));
        assert!(b < a);
        assert_eq!(a.checked_add(b), Some(RationalPQ::ZERO));
        let c = a.checked_mul(RationalPQ::new(3, 4).unwrap()).unwrap();
        assert_eq!((c.num(), c.den()), (1, 2));
        let d = c.checked_div(RationalPQ::new(2, 5).unwrap()).unwrap();
        assert_eq!((d.num(), d.den()), (5, 4));
    }

    #[test]
    fn trit_pack5_bijection_and_bounds() {
        for b in 0u8..243 {
            let unpacked = unpack_trits5(b).expect("valid base-243 byte");
            assert_eq!(pack_trits5(unpacked), b);
        }
        for b in 243u8..=255 {
            assert_eq!(unpack_trits5(b), None);
        }
    }
}
