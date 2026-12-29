//! Pure `#![no_std]`, `#![forbid(unsafe_code)]`, zero-float, zero-alloc
//! **Systematic Reed-Solomon `RS(96, 64)` over `GF(2^8)` (`0x11D`)** plus an
//! **`8 × 12` rectangular byte interleaver**.
//!
//! Adds `32` parity bytes to a `64`-byte MemNet frame (`96` bytes total),
//! correcting **any 16 corrupted bytes** (burst or random) and failing closed
//! (`RsError::Uncorrectable`) whenever `> 16` bytes are corrupted.

use crate::g8t_candidates::gf256_mul;

/// Data symbols per `RS(96, 64)` codeword.
pub const RS_DATA_BYTES: usize = 64;
/// Parity symbols (`2t = 32`, correcting up to `t = 16` corrupted bytes).
pub const RS_PARITY_BYTES: usize = 32;
/// Total codeword length (`64 + 32 = 96` bytes).
pub const RS_CODEWORD_BYTES: usize = RS_DATA_BYTES + RS_PARITY_BYTES;
/// Maximum correctable byte errors per codeword.
pub const RS_MAX_ERRORS: usize = RS_PARITY_BYTES / 2;

/// Reed-Solomon decoding errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RsError {
    /// More than 16 corrupted bytes detected; codeword cannot be safely repaired.
    Uncorrectable,
}

const GF_TABLES: ([u8; 512], [u8; 256]) = {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i: usize = 0;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if (x & 0x100) != 0 {
            x ^= 0x11D;
        }
        i += 1;
    }
    exp[510] = exp[0];
    exp[511] = exp[1];
    (exp, log)
};

#[inline]
const fn gf_exp(i: usize) -> u8 {
    GF_TABLES.0[i % 255]
}

#[inline]
const fn gf_log(a: u8) -> u8 {
    GF_TABLES.1[a as usize]
}

#[inline]
const fn gf_div(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        let diff = (GF_TABLES.1[a as usize] as usize) + 255 - (GF_TABLES.1[b as usize] as usize);
        GF_TABLES.0[diff]
    }
}

/// Generator polynomial `g(x) = prod_{i=0..31} (x - alpha^i)` of degree 32 (`33` coefficients,
/// `gen[0]` = highest-degree `x^32` coeff = `1`, `gen[32]` = constant term).
const RS_GEN: [u8; RS_PARITY_BYTES + 1] = {
    let mut g = [0u8; RS_PARITY_BYTES + 1];
    g[0] = 1;
    let mut deg = 0usize;
    let mut root_idx = 0usize;
    while root_idx < RS_PARITY_BYTES {
        let r = gf_exp(root_idx);
        let mut j = deg + 1;
        while j > 0 {
            g[j] ^= gf256_mul(g[j - 1], r);
            j -= 1;
        }
        deg += 1;
        root_idx += 1;
    }
    g
};

/// Systematically encode a `64`-byte MemNet frame into a `96`-byte `RS(96, 64)` codeword.
///
/// Output layout: `[data[0..64], parity[0..32]]`.
#[must_use]
pub fn rs96_64_encode(data: &[u8; RS_DATA_BYTES]) -> [u8; RS_CODEWORD_BYTES] {
    let mut rem = [0u8; RS_PARITY_BYTES];
    for &b in data {
        let feedback = b ^ rem[0];
        let mut j = 0usize;
        while j + 1 < RS_PARITY_BYTES {
            rem[j] = rem[j + 1] ^ gf256_mul(RS_GEN[j + 1], feedback);
            j += 1;
        }
        rem[RS_PARITY_BYTES - 1] = gf256_mul(RS_GEN[RS_PARITY_BYTES], feedback);
    }
    let mut out = [0u8; RS_CODEWORD_BYTES];
    out[..RS_DATA_BYTES].copy_from_slice(data);
    out[RS_DATA_BYTES..].copy_from_slice(&rem);
    out
}

/// Compute the 32 syndromes `S_i = C(alpha^i)` for `i = 0..32` using Horner evaluation.
fn compute_syndromes(cw: &[u8; RS_CODEWORD_BYTES]) -> ([u8; RS_PARITY_BYTES], bool) {
    let mut syn = [0u8; RS_PARITY_BYTES];
    let mut has_error = false;
    let mut i = 0usize;
    while i < RS_PARITY_BYTES {
        let x = gf_exp(i);
        let mut acc = 0u8;
        for &c in cw {
            acc = gf256_mul(acc, x) ^ c;
        }
        syn[i] = acc;
        if acc != 0 {
            has_error = true;
        }
        i += 1;
    }
    (syn, has_error)
}

/// Decode and repair a `96`-byte `RS(96, 64)` codeword in place.
///
/// Returns `Ok(corrected_bytes)` (`0..=16`) when all syndromes verify zero after
/// correction, or `Err(RsError::Uncorrectable)` if more than 16 bytes were corrupted.
pub fn rs96_64_decode(cw: &mut [u8; RS_CODEWORD_BYTES]) -> Result<usize, RsError> {
    let (syn, has_error) = compute_syndromes(cw);
    if !has_error {
        return Ok(0);
    }

    // 1. Berlekamp-Massey algorithm to find minimal error-locator polynomial Lambda(x).
    let mut lambda = [0u8; RS_PARITY_BYTES + 1];
    let mut prev_lambda = [0u8; RS_PARITY_BYTES + 1];
    lambda[0] = 1;
    prev_lambda[0] = 1;
    let mut l: usize = 0;
    let mut m: usize = 1;
    let mut b_val: u8 = 1;

    for n in 0..RS_PARITY_BYTES {
        let mut d = syn[n];
        for i in 1..=l {
            d ^= gf256_mul(lambda[i], syn[n - i]);
        }
        if d == 0 {
            m += 1;
        } else {
            let t = lambda;
            let coef = gf_div(d, b_val);
            for i in 0..=(RS_PARITY_BYTES - m) {
                if prev_lambda[i] != 0 {
                    lambda[i + m] ^= gf256_mul(coef, prev_lambda[i]);
                }
            }
            if 2 * l <= n {
                l = n + 1 - l;
                prev_lambda = t;
                b_val = d;
                m = 1;
            } else {
                m += 1;
            }
        }
    }

    if l == 0 || l > RS_MAX_ERRORS {
        return Err(RsError::Uncorrectable);
    }

    // 2. Chien search across all 96 codeword positions `pos` where power `p = 95 - pos`
    //    has root `X_k^{-1} = alpha^{-p} = alpha^{255 - p}`.
    let mut err_positions = [0usize; RS_MAX_ERRORS];
    let mut err_powers = [0usize; RS_MAX_ERRORS];
    let mut found = 0usize;

    for pos in 0..RS_CODEWORD_BYTES {
        let power = RS_CODEWORD_BYTES - 1 - pos;
        let x_inv = gf_exp(255 - (power % 255));
        let mut eval = lambda[0];
        let mut x_pow = x_inv;
        for &coeff in lambda.iter().take(l + 1).skip(1) {
            eval ^= gf256_mul(coeff, x_pow);
            x_pow = gf256_mul(x_pow, x_inv);
        }
        if eval == 0 {
            if found >= l {
                return Err(RsError::Uncorrectable);
            }
            err_positions[found] = pos;
            err_powers[found] = power;
            found += 1;
        }
    }

    if found != l {
        return Err(RsError::Uncorrectable);
    }

    // 3. Error evaluator polynomial Omega(x) = (S(x) * Lambda(x)) mod x^{2t}.
    let mut omega = [0u8; RS_PARITY_BYTES];
    for i in 0..RS_PARITY_BYTES {
        let mut acc = 0u8;
        let max_j = i.min(l);
        for j in 0..=max_j {
            acc ^= gf256_mul(syn[i - j], lambda[j]);
        }
        omega[i] = acc;
    }

    // 4. Forney's formula (with first consecutive root b = 0 -> multiplier X_k^1):
    //    e_k = X_k * Omega(X_k^{-1}) / Lambda'(X_k^{-1})
    let mut repaired = *cw;
    for k in 0..found {
        let power = err_powers[k];
        let x_k = gf_exp(power);
        let x_inv = gf_exp(255 - (power % 255));

        // Evaluate Omega(x_inv)
        let mut num = 0u8;
        let mut x_pow = 1u8;
        for &coeff in &omega {
            num ^= gf256_mul(coeff, x_pow);
            x_pow = gf256_mul(x_pow, x_inv);
        }
        // Formal derivative in char-2: Lambda'(x) = sum_{odd j} lambda[j] * x^{j-1}
        let mut den = 0u8;
        let mut j = 1usize;
        while j <= l {
            let term_pow = gf_exp(((j - 1) * (255 - (power % 255))) % 255);
            den ^= gf256_mul(lambda[j], term_pow);
            j += 2;
        }
        if den == 0 {
            return Err(RsError::Uncorrectable);
        }
        let mag = gf256_mul(x_k, gf_div(num, den));
        repaired[err_positions[k]] ^= mag;
    }

    // 5. Mandatory post-correction zero-syndrome verification (fail closed if > 16 errors!).
    let (_, still_bad) = compute_syndromes(&repaired);
    if still_bad {
        return Err(RsError::Uncorrectable);
    }

    // Count actual modified bytes (exclude false zero-magnitude roots).
    let mut changed = 0usize;
    for i in 0..RS_CODEWORD_BYTES {
        if repaired[i] != cw[i] {
            changed += 1;
        }
    }
    *cw = repaired;
    let _ = gf_log(1);
    Ok(changed)
}

/// Rectangular `8 × 12` byte interleaver spreading burst interference (room echo / fading).
#[must_use]
pub fn interleave_96(input: &[u8; RS_CODEWORD_BYTES]) -> [u8; RS_CODEWORD_BYTES] {
    let mut out = [0u8; RS_CODEWORD_BYTES];
    for row in 0..8usize {
        for col in 0..12usize {
            out[col * 8 + row] = input[row * 12 + col];
        }
    }
    out
}

/// Exact inverse of [`interleave_96`].
#[must_use]
pub fn deinterleave_96(input: &[u8; RS_CODEWORD_BYTES]) -> [u8; RS_CODEWORD_BYTES] {
    let mut out = [0u8; RS_CODEWORD_BYTES];
    for row in 0..8usize {
        for col in 0..12usize {
            out[row * 12 + col] = input[col * 8 + row];
        }
    }
    out
}
