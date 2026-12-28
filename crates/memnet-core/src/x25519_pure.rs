//! Pure-Rust `#![no_std]`, `#![forbid(unsafe_code)]`, constant-time RFC 7748
//! X25519 Montgomery ladder on Curve25519 (`p = 2^255 - 19`).
//!
//! Uses 5 x 51-bit unsigned limbs (`[u64; 5]`) with `u128` widening products,
//! branchless conditional swaps, constant-time canonical reduction modulo `p`,
//! and mandatory small-order / all-zero shared-secret rejection per RFC 7748 §6.1.

use crate::blake3_xof::ct_is_all_zero;

/// Canonical X25519 basepoint `u = 9` (little-endian).
pub const X25519_BASEPOINT: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// Errors returned by contributory X25519 Diffie-Hellman agreement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum X25519Error {
    /// Peer public key yielded an all-zero shared secret (low-order / invalid point, RFC 7748 §6.1).
    NonContributoryPeerKey,
}

const MASK51: u64 = (1u64 << 51) - 1;
/// RFC 7748 §5 constant `a24 = (486662 - 2) / 4 = 121665`.
const A24: u64 = 121_665;

/// Field element in `GF(2^255 - 19)` represented as 5 x 51-bit limbs.
/// Invariant after every operation: each limb `< 2^52`.
#[derive(Clone, Copy, Debug)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    /// Decode a 32-byte little-endian `u`-coordinate, masking the high bit (bit 255)
    /// as required by RFC 7748 §5.
    #[inline]
    fn from_bytes(b: &[u8; 32]) -> Self {
        let load64 = |offset: usize| -> u64 {
            u64::from_le_bytes([
                b[offset],
                b[offset + 1],
                b[offset + 2],
                b[offset + 3],
                b[offset + 4],
                b[offset + 5],
                b[offset + 6],
                b[offset + 7],
            ])
        };

        let l0 = load64(0) & MASK51;
        let l1 = (load64(6) >> 3) & MASK51;
        let l2 = (load64(12) >> 6) & MASK51;
        let l3 = (load64(19) >> 1) & MASK51;
        // Byte 24 = bit 192; >> 12 starts at bit 204; `& MASK51` keeps bits 204..255
        // and clears bit 255 automatically.
        let l4 = (load64(24) >> 12) & MASK51;
        Self([l0, l1, l2, l3, l4])
    }

    /// Constant-time canonical encoding modulo `p = 2^255 - 19`.
    fn to_bytes(self) -> [u8; 32] {
        let mut t = self.0;

        // Two carry passes reduce limbs into [0, 2^51 - 1], so value lies in [0, 2^255 - 1].
        for _ in 0..2 {
            let c0 = t[0] >> 51;
            t[0] &= MASK51;
            t[1] += c0;
            let c1 = t[1] >> 51;
            t[1] &= MASK51;
            t[2] += c1;
            let c2 = t[2] >> 51;
            t[2] &= MASK51;
            t[3] += c2;
            let c3 = t[3] >> 51;
            t[3] &= MASK51;
            t[4] += c3;
            let c4 = t[4] >> 51;
            t[4] &= MASK51;
            t[0] += c4 * 19;
        }

        // Compute q = 1 iff t >= 2^255 - 19, else q = 0 (branchless).
        let mut q = (t[0] + 19) >> 51;
        q = (t[1] + q) >> 51;
        q = (t[2] + q) >> 51;
        q = (t[3] + q) >> 51;
        q = (t[4] + q) >> 51;

        // Add 19 * q and discard top carry at 2^255 (subtracts p iff q == 1).
        t[0] += 19 * q;
        let c0 = t[0] >> 51;
        t[0] &= MASK51;
        t[1] += c0;
        let c1 = t[1] >> 51;
        t[1] &= MASK51;
        t[2] += c1;
        let c2 = t[2] >> 51;
        t[2] &= MASK51;
        t[3] += c2;
        let c3 = t[3] >> 51;
        t[3] &= MASK51;
        t[4] += c3;
        t[4] &= MASK51;

        let mut out = [0u8; 32];
        let w0 = t[0] | (t[1] << 51);
        let w1 = (t[1] >> 13) | (t[2] << 38);
        let w2 = (t[2] >> 26) | (t[3] << 25);
        let w3 = (t[3] >> 39) | (t[4] << 12);
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    #[inline]
    fn reduce_weak(mut t: [u64; 5]) -> Self {
        let c0 = t[0] >> 51;
        t[0] &= MASK51;
        t[1] += c0;
        let c1 = t[1] >> 51;
        t[1] &= MASK51;
        t[2] += c1;
        let c2 = t[2] >> 51;
        t[2] &= MASK51;
        t[3] += c2;
        let c3 = t[3] >> 51;
        t[3] &= MASK51;
        t[4] += c3;
        let c4 = t[4] >> 51;
        t[4] &= MASK51;
        t[0] += c4 * 19;
        let c0b = t[0] >> 51;
        t[0] &= MASK51;
        t[1] += c0b;
        Self(t)
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self::reduce_weak([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        // Add 4*p to prevent underflow even if rhs limbs are up to 2^52.
        const FOUR_P0: u64 = 4 * ((1u64 << 51) - 19);
        const FOUR_PI: u64 = 4 * ((1u64 << 51) - 1);
        Self::reduce_weak([
            (self.0[0] + FOUR_P0) - rhs.0[0],
            (self.0[1] + FOUR_PI) - rhs.0[1],
            (self.0[2] + FOUR_PI) - rhs.0[2],
            (self.0[3] + FOUR_PI) - rhs.0[3],
            (self.0[4] + FOUR_PI) - rhs.0[4],
        ])
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        let a0 = self.0[0] as u128;
        let a1 = self.0[1] as u128;
        let a2 = self.0[2] as u128;
        let a3 = self.0[3] as u128;
        let a4 = self.0[4] as u128;

        let b0 = rhs.0[0] as u128;
        let b1 = rhs.0[1] as u128;
        let b2 = rhs.0[2] as u128;
        let b3 = rhs.0[3] as u128;
        let b4 = rhs.0[4] as u128;

        let b1_19 = b1 * 19;
        let b2_19 = b2 * 19;
        let b3_19 = b3 * 19;
        let b4_19 = b4 * 19;

        let c0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut c1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut c2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut c3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut c4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        let mut t0 = (c0 as u64) & MASK51;
        c1 += c0 >> 51;
        let mut t1 = (c1 as u64) & MASK51;
        c2 += c1 >> 51;
        let mut t2 = (c2 as u64) & MASK51;
        c3 += c2 >> 51;
        let t3 = (c3 as u64) & MASK51;
        c4 += c3 >> 51;
        let t4 = (c4 as u64) & MASK51;
        let c4_hi = c4 >> 51;

        // Keep `c4_hi * 19` in u128 to prevent u64 overflow.
        let t0_wrap = (t0 as u128) + c4_hi * 19;
        t0 = (t0_wrap as u64) & MASK51;
        let t1_wrap = t1 + (t0_wrap >> 51) as u64;
        t1 = t1_wrap & MASK51;
        t2 += t1_wrap >> 51;

        Self([t0, t1, t2, t3, t4])
    }

    #[inline]
    fn sq(self) -> Self {
        self.mul(self)
    }

    #[inline]
    fn mul_a24(self) -> Self {
        let a24 = A24 as u128;
        let c0 = (self.0[0] as u128) * a24;
        let mut c1 = (self.0[1] as u128) * a24;
        let mut c2 = (self.0[2] as u128) * a24;
        let mut c3 = (self.0[3] as u128) * a24;
        let mut c4 = (self.0[4] as u128) * a24;

        let mut t0 = (c0 as u64) & MASK51;
        c1 += c0 >> 51;
        let mut t1 = (c1 as u64) & MASK51;
        c2 += c1 >> 51;
        let mut t2 = (c2 as u64) & MASK51;
        c3 += c2 >> 51;
        let t3 = (c3 as u64) & MASK51;
        c4 += c3 >> 51;
        let t4 = (c4 as u64) & MASK51;
        let c4_hi = c4 >> 51;

        let t0_wrap = (t0 as u128) + c4_hi * 19;
        t0 = (t0_wrap as u64) & MASK51;
        let t1_wrap = t1 + (t0_wrap >> 51) as u64;
        t1 = t1_wrap & MASK51;
        t2 += t1_wrap >> 51;

        Self([t0, t1, t2, t3, t4])
    }

    /// Constant-time modular inverse `self^(p - 2) = self^(2^255 - 21) mod p`.
    fn invert(self) -> Self {
        let sq_n = |mut x: Fe, n: usize| -> Fe {
            for _ in 0..n {
                x = x.sq();
            }
            x
        };

        let z2 = self.sq();
        let z9 = sq_n(z2, 2).mul(self);
        let z11 = z9.mul(z2);
        let z2_5_0 = z11.sq().mul(z9); // 2^5 - 1
        let z2_10_0 = sq_n(z2_5_0, 5).mul(z2_5_0); // 2^10 - 1
        let z2_20_0 = sq_n(z2_10_0, 10).mul(z2_10_0); // 2^20 - 1
        let z2_40_0 = sq_n(z2_20_0, 20).mul(z2_20_0); // 2^40 - 1
        let z2_50_0 = sq_n(z2_40_0, 10).mul(z2_10_0); // 2^50 - 1
        let z2_100_0 = sq_n(z2_50_0, 50).mul(z2_50_0); // 2^100 - 1
        let z2_200_0 = sq_n(z2_100_0, 100).mul(z2_100_0); // 2^200 - 1
        let z2_250_0 = sq_n(z2_200_0, 50).mul(z2_50_0); // 2^250 - 1
        sq_n(z2_250_0, 5).mul(z11) // 2^255 - 21
    }
}

/// Constant-time conditional swap of two field elements (`swap` must be `0` or `1`).
#[inline]
fn cswap(swap: u64, a: &mut Fe, b: &mut Fe) {
    let mask = 0u64.wrapping_sub(swap & 1);
    for i in 0..5 {
        let delta = mask & (a.0[i] ^ b.0[i]);
        a.0[i] ^= delta;
        b.0[i] ^= delta;
    }
}

/// Clamp a 32-byte X25519 scalar per RFC 7748 §5.
#[must_use]
pub const fn clamp_scalar(mut k: [u8; 32]) -> [u8; 32] {
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    k
}

/// Raw RFC 7748 §5 X25519 scalar multiplication `X25519(scalar, u_coord)`.
///
/// NOTE: For Diffie-Hellman key agreement, prefer [`x25519_diffie_hellman`]
/// which enforces RFC 7748 §6.1 all-zero shared-secret rejection.
#[must_use]
pub fn x25519_raw(scalar: &[u8; 32], u_coord: &[u8; 32]) -> [u8; 32] {
    let k = clamp_scalar(*scalar);
    let x_1 = Fe::from_bytes(u_coord);
    let mut x_2 = Fe::ONE;
    let mut z_2 = Fe::ZERO;
    let mut x_3 = x_1;
    let mut z_3 = Fe::ONE;
    let mut swap: u64 = 0;

    let mut t: isize = 254;
    while t >= 0 {
        let bit_idx = t as usize;
        let k_t = ((k[bit_idx >> 3] >> (bit_idx & 7)) & 1) as u64;
        swap ^= k_t;
        cswap(swap, &mut x_2, &mut x_3);
        cswap(swap, &mut z_2, &mut z_3);
        swap = k_t;

        let a = x_2.add(z_2);
        let aa = a.sq();
        let b = x_2.sub(z_2);
        let bb = b.sq();
        let e = aa.sub(bb);
        let c = x_3.add(z_3);
        let d = x_3.sub(z_3);
        let da = d.mul(a);
        let cb = c.mul(b);

        x_3 = da.add(cb).sq();
        z_3 = x_1.mul(da.sub(cb).sq());
        x_2 = aa.mul(bb);
        z_2 = e.mul(aa.add(e.mul_a24()));

        t -= 1;
    }

    cswap(swap, &mut x_2, &mut x_3);
    cswap(swap, &mut z_2, &mut z_3);

    x_2.mul(z_2.invert()).to_bytes()
}

/// Derive an X25519 public key from a 32-byte secret scalar (`X25519(secret, 9)`).
#[must_use]
pub fn x25519_public_key(secret: &[u8; 32]) -> [u8; 32] {
    x25519_raw(secret, &X25519_BASEPOINT)
}

/// Contributory RFC 7748 §6.1 X25519 Diffie-Hellman key agreement.
/// Rejects all-zero shared secrets in constant time.
pub fn x25519_diffie_hellman(
    secret: &[u8; 32],
    peer_public: &[u8; 32],
) -> Result<[u8; 32], X25519Error> {
    let shared = x25519_raw(secret, peer_public);
    if ct_is_all_zero(&shared) {
        return Err(X25519Error::NonContributoryPeerKey);
    }
    Ok(shared)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(s: &str) -> [u8; 32] {
        let b = s.as_bytes();
        assert_eq!(b.len(), 64);
        let mut out = [0u8; 32];
        for i in 0..32 {
            let hi = (b[2 * i] as char).to_digit(16).unwrap() as u8;
            let lo = (b[2 * i + 1] as char).to_digit(16).unwrap() as u8;
            out[i] = (hi << 4) | lo;
        }
        out
    }

    #[test]
    fn rfc7748_section_5_2_vector_1() {
        let scalar = hex32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u_in = hex32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        let expected = hex32("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
        assert_eq!(x25519_raw(&scalar, &u_in), expected);
    }

    #[test]
    fn rfc7748_section_5_2_vector_2() {
        let scalar = hex32("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
        let u_in = hex32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
        let expected = hex32("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
        assert_eq!(x25519_raw(&scalar, &u_in), expected);
    }

    #[test]
    fn rfc7748_section_5_2_iterated_1_and_1000() {
        let mut k = X25519_BASEPOINT;
        let mut u = X25519_BASEPOINT;

        let out_1 = x25519_raw(&k, &u);
        assert_eq!(
            out_1,
            hex32("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
        );
        u = k;
        k = out_1;

        for _ in 1..1000 {
            let next = x25519_raw(&k, &u);
            u = k;
            k = next;
        }
        assert_eq!(k, hex32("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"));
    }

    #[test]
    fn rfc7748_section_6_1_diffie_hellman() {
        let alice_priv = hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_pub_expected =
            hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let bob_priv = hex32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let bob_pub_expected =
            hex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared_expected =
            hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

        let alice_pub = x25519_public_key(&alice_priv);
        let bob_pub = x25519_public_key(&bob_priv);
        assert_eq!(alice_pub, alice_pub_expected);
        assert_eq!(bob_pub, bob_pub_expected);

        let shared_a = x25519_diffie_hellman(&alice_priv, &bob_pub).unwrap();
        let shared_b = x25519_diffie_hellman(&bob_priv, &alice_pub).unwrap();
        assert_eq!(shared_a, shared_expected);
        assert_eq!(shared_b, shared_expected);
    }

    #[test]
    fn rejects_low_order_and_non_canonical_high_bit() {
        let secret = hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        // Low-order Curve25519 u-coordinates (RFC 7748 / SafeCurves):
        let low_order_points: [[u8; 32]; 5] = [
            [0u8; 32],
            hex32("0100000000000000000000000000000000000000000000000000000000000000"),
            hex32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            hex32("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
            hex32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        ];
        for pt in &low_order_points {
            assert_eq!(
                x25519_diffie_hellman(&secret, pt),
                Err(X25519Error::NonContributoryPeerKey)
            );
        }

        // High bit (bit 255) on u-coordinate MUST be masked off per RFC 7748 §5.
        let mut base_with_high_bit = X25519_BASEPOINT;
        base_with_high_bit[31] |= 0x80;
        assert_eq!(
            x25519_raw(&secret, &base_with_high_bit),
            x25519_raw(&secret, &X25519_BASEPOINT)
        );

        // Non-canonical u-coordinates in [2^255 - 19, 2^255 - 1] MUST reduce mod p (RFC 7748 §5):
        // p = 2^255 - 19 => reduces to 0; p + 9 = 2^255 - 10 => reduces to 9 (basepoint).
        let p_bytes = hex32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
        assert_eq!(x25519_raw(&secret, &p_bytes), [0u8; 32]);
        let p_plus_9 = hex32("f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
        assert_eq!(x25519_raw(&secret, &p_plus_9), x25519_raw(&secret, &X25519_BASEPOINT));
    }
}
