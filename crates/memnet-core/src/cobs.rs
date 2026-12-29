//! Pure `#![no_std]`, `#![forbid(unsafe_code)]`, zero-float Consistent Overhead
//! Byte Stuffing (COBS) and `g8t.is` Crown IEEE CRC-32 packet framing.
//!
//! Used across USB-Serial, UART, ESP32/Arduino bridges, and optical/acoustic
//! byte streams where `0x00` serves as an unambiguous packet delimiter.

/// Errors returned by COBS encoding, decoding, or framed CRC-32 verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CobsError {
    /// Destination buffer is too small for the encoded or decoded output.
    OutputTooSmall,
    /// Input wire frame is malformed (empty, missing `0x00`, or truncated run).
    InvalidEncoding,
    /// Trailing 32-bit IEEE CRC-32 check failed (corrupted wire bytes).
    CrcMismatch,
}

/// `g8t.is` Crown capsule `crc32` (`(&[u8])->u32`, `id: 075e67d06ade2f4d8c620e43d169fa82`,
/// `boundary_digest_blake3: c35776116fc37ada61573d481661b65c2a9fa74407eee9683bcb7b339d8a310a`).
///
/// Slicing-by-4 IEEE CRC-32 (`0xEDB8_8320`) verified bit-identical to the bit-by-bit oracle.
#[must_use]
pub fn crc32(data: &[u8]) -> u32 {
    const TABLE: [[u32; 256]; 4] = {
        let mut t = [[0u32; 256]; 4];
        let mut i = 0usize;
        while i < 256 {
            let mut c = i as u32;
            let mut k = 0;
            while k < 8 {
                c = if (c & 1) != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
                k += 1;
            }
            t[0][i] = c;
            i += 1;
        }
        let mut s = 1usize;
        while s < 4 {
            let mut j = 0usize;
            while j < 256 {
                let prev = t[s - 1][j];
                t[s][j] = (prev >> 8) ^ t[0][(prev & 0xFF) as usize];
                j += 1;
            }
            s += 1;
        }
        t
    };
    let mut crc = 0xFFFF_FFFFu32;
    let mut i = 0usize;
    let n = data.len();
    while i + 4 <= n {
        let w = crc ^ u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        crc = TABLE[3][(w & 0xFF) as usize]
            ^ TABLE[2][((w >> 8) & 0xFF) as usize]
            ^ TABLE[1][((w >> 16) & 0xFF) as usize]
            ^ TABLE[0][(w >> 24) as usize];
        i += 4;
    }
    while i < n {
        crc = (crc >> 8) ^ TABLE[0][((crc ^ data[i] as u32) & 0xFF) as usize];
        i += 1;
    }
    !crc
}

/// COBS-encode `src` into `dst` (without trailing `0x00` delimiter).
///
/// The encoded slice contains zero `0x00` bytes. Returns the number of bytes written.
pub fn cobs_encode(src: &[u8], dst: &mut [u8]) -> Result<usize, CobsError> {
    if dst.is_empty() {
        return Err(CobsError::OutputTooSmall);
    }
    let mut code_idx: usize = 0;
    let mut write_idx: usize = 1;
    let mut code: u8 = 1;

    for &b in src {
        if b == 0 {
            dst[code_idx] = code;
            code_idx = write_idx;
            write_idx += 1;
            if write_idx > dst.len() {
                return Err(CobsError::OutputTooSmall);
            }
            code = 1;
        } else {
            if write_idx >= dst.len() {
                return Err(CobsError::OutputTooSmall);
            }
            dst[write_idx] = b;
            write_idx += 1;
            code += 1;
            if code == 0xFF {
                dst[code_idx] = code;
                code_idx = write_idx;
                write_idx += 1;
                if write_idx > dst.len() {
                    return Err(CobsError::OutputTooSmall);
                }
                code = 1;
            }
        }
    }
    dst[code_idx] = code;
    Ok(write_idx)
}

/// COBS-decode `src` (without trailing `0x00` delimiter) into `dst`.
pub fn cobs_decode(src: &[u8], dst: &mut [u8]) -> Result<usize, CobsError> {
    if src.is_empty() {
        return Err(CobsError::InvalidEncoding);
    }
    let mut read_idx: usize = 0;
    let mut write_idx: usize = 0;

    while read_idx < src.len() {
        let code = src[read_idx];
        if code == 0 {
            return Err(CobsError::InvalidEncoding);
        }
        read_idx += 1;
        let run = (code - 1) as usize;
        if read_idx + run > src.len() {
            return Err(CobsError::InvalidEncoding);
        }
        for _ in 0..run {
            let b = src[read_idx];
            if b == 0 {
                return Err(CobsError::InvalidEncoding);
            }
            if write_idx >= dst.len() {
                return Err(CobsError::OutputTooSmall);
            }
            dst[write_idx] = b;
            write_idx += 1;
            read_idx += 1;
        }
        if code < 0xFF && read_idx < src.len() {
            if write_idx >= dst.len() {
                return Err(CobsError::OutputTooSmall);
            }
            dst[write_idx] = 0;
            write_idx += 1;
        }
    }
    Ok(write_idx)
}

/// Maximum raw payload bytes supported by [`cobs_seal_frame`] / [`cobs_open_frame`].
pub const MAX_COBS_FRAME_PAYLOAD: usize = 256;

/// Seal `payload` with a 4-byte IEEE CRC-32 trailer (`g8t.is` Crown `crc32`),
/// COBS-encode it, and append a trailing `0x00` frame delimiter into `out`.
pub fn cobs_seal_frame(payload: &[u8], out: &mut [u8]) -> Result<usize, CobsError> {
    if payload.len() > MAX_COBS_FRAME_PAYLOAD {
        return Err(CobsError::OutputTooSmall);
    }
    let mut scratch = [0u8; MAX_COBS_FRAME_PAYLOAD + 4];
    scratch[..payload.len()].copy_from_slice(payload);
    let tag = crc32(payload);
    scratch[payload.len()..payload.len() + 4].copy_from_slice(&tag.to_le_bytes());

    let encoded_len = cobs_encode(&scratch[..payload.len() + 4], out)?;
    if encoded_len >= out.len() {
        return Err(CobsError::OutputTooSmall);
    }
    out[encoded_len] = 0x00;
    Ok(encoded_len + 1)
}

/// Decode a `0x00`-terminated COBS frame, verify its trailing IEEE CRC-32,
/// and write the verified payload into `out`.
pub fn cobs_open_frame(wire: &[u8], out: &mut [u8]) -> Result<usize, CobsError> {
    if wire.len() < 2 || wire[wire.len() - 1] != 0x00 {
        return Err(CobsError::InvalidEncoding);
    }
    let body = &wire[..wire.len() - 1];
    let mut scratch = [0u8; MAX_COBS_FRAME_PAYLOAD + 4];
    let dec_len = cobs_decode(body, &mut scratch)?;
    if dec_len < 4 {
        return Err(CobsError::InvalidEncoding);
    }
    let payload_len = dec_len - 4;
    let payload = &scratch[..payload_len];
    let expected_crc = u32::from_le_bytes([
        scratch[payload_len],
        scratch[payload_len + 1],
        scratch[payload_len + 2],
        scratch[payload_len + 3],
    ]);
    if crc32(payload) != expected_crc {
        return Err(CobsError::CrcMismatch);
    }
    if payload_len > out.len() {
        return Err(CobsError::OutputTooSmall);
    }
    out[..payload_len].copy_from_slice(payload);
    Ok(payload_len)
}
