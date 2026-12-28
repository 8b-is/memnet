//! Pure-Rust `#![no_std]`, `#![forbid(unsafe_code)]` BLAKE3 implementation:
//! - Standard hashing (`hash`)
//! - Keyed BLAKE3-MAC (`KEYED_HASH` mode: `keyed_hash`)
//! - Domain-separated KDF (`DERIVE_KEY_CONTEXT` / `DERIVE_KEY_MATERIAL`: `derive_key`)
//! - Arbitrary-length BLAKE3-XOF counter stream (`OutputReader::seek` + `fill`)
//! - Constant-time byte comparison (`ct_eq`) and all-zero check (`ct_is_all_zero`)
//!
//! Zero external dependencies, zero heap allocations (fixed 54-entry CV stack,
//! sufficient for inputs up to `2^64 - 1` bytes).

use core::hint::black_box;

/// Standard BLAKE3 output length in bytes.
pub const OUT_LEN: usize = 32;
/// BLAKE3 keyed-hash key length in bytes.
pub const KEY_LEN: usize = 32;
/// BLAKE3 compression block length in bytes.
pub const BLOCK_LEN: usize = 64;
/// BLAKE3 chunk length in bytes.
pub const CHUNK_LEN: usize = 1024;

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;
const KEYED_HASH: u32 = 1 << 4;
const DERIVE_KEY_CONTEXT: u32 = 1 << 5;
const DERIVE_KEY_MATERIAL: u32 = 1 << 6;

const IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

#[inline]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

#[inline]
fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    // Columns
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    // Diagonals
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

#[inline]
fn permute(m: &mut [u32; 16]) {
    let mut permuted = [0u32; 16];
    let mut i = 0;
    while i < 16 {
        permuted[i] = m[MSG_PERMUTATION[i]];
        i += 1;
    }
    *m = permuted;
}

fn compress(
    chaining_value: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        chaining_value[0],
        chaining_value[1],
        chaining_value[2],
        chaining_value[3],
        chaining_value[4],
        chaining_value[5],
        chaining_value[6],
        chaining_value[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut block = *block_words;

    round(&mut state, &block); // round 1
    permute(&mut block);
    round(&mut state, &block); // round 2
    permute(&mut block);
    round(&mut state, &block); // round 3
    permute(&mut block);
    round(&mut state, &block); // round 4
    permute(&mut block);
    round(&mut state, &block); // round 5
    permute(&mut block);
    round(&mut state, &block); // round 6
    permute(&mut block);
    round(&mut state, &block); // round 7

    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= chaining_value[i];
    }
    state
}

#[inline]
fn first_8_words(out: [u32; 16]) -> [u32; 8] {
    [out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7]]
}

#[inline]
fn words_from_le_bytes_32(bytes: &[u8; 32]) -> [u32; 8] {
    let mut out = [0u32; 8];
    let mut i = 0;
    while i < 8 {
        let o = i * 4;
        out[i] = u32::from_le_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]]);
        i += 1;
    }
    out
}

#[inline]
fn words_from_le_bytes_64(bytes: &[u8; 64]) -> [u32; 16] {
    let mut out = [0u32; 16];
    let mut i = 0;
    while i < 16 {
        let o = i * 4;
        out[i] = u32::from_le_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]]);
        i += 1;
    }
    out
}

#[derive(Clone, Copy)]
struct Output {
    input_chaining_value: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Output {
    fn chaining_value(&self) -> [u32; 8] {
        first_8_words(compress(
            &self.input_chaining_value,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        ))
    }

    fn root_block(&self, output_block_counter: u64) -> [u8; 64] {
        let words = compress(
            &self.input_chaining_value,
            &self.block_words,
            output_block_counter,
            self.block_len,
            self.flags | ROOT,
        );
        let mut out = [0u8; 64];
        for (i, w) in words.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }
}

/// Seekable arbitrary-length BLAKE3-XOF counter stream reader.
#[derive(Clone, Copy)]
pub struct OutputReader {
    output: Output,
    position: u64,
}

impl OutputReader {
    fn new(output: Output) -> Self {
        Self { output, position: 0 }
    }

    /// Seek to an exact byte offset in the XOF stream.
    pub fn seek(&mut self, byte_position: u64) {
        self.position = byte_position;
    }

    /// Current byte position in the XOF stream.
    #[must_use]
    pub const fn position(&self) -> u64 {
        self.position
    }

    /// Fill `out` with XOF bytes starting from the current stream position.
    pub fn fill(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            let block_counter = self.position / 64;
            let offset_in_block = (self.position % 64) as usize;
            let block = self.output.root_block(block_counter);
            let available = 64 - offset_in_block;
            let take = available.min(out.len());
            out[..take].copy_from_slice(&block[offset_in_block..offset_in_block + take]);
            self.position = self.position.saturating_add(take as u64);
            out = &mut out[take..];
        }
    }

    /// XOR `buf` in-place with XOF keystream bytes starting from the current position.
    pub fn xor_in_place(&mut self, mut buf: &mut [u8]) {
        while !buf.is_empty() {
            let block_counter = self.position / 64;
            let offset_in_block = (self.position % 64) as usize;
            let block = self.output.root_block(block_counter);
            let available = 64 - offset_in_block;
            let take = available.min(buf.len());
            for i in 0..take {
                buf[i] ^= block[offset_in_block + i];
            }
            self.position = self.position.saturating_add(take as u64);
            buf = &mut buf[take..];
        }
    }
}

#[derive(Clone, Copy)]
struct ChunkState {
    chaining_value: [u32; 8],
    chunk_counter: u64,
    block: [u8; BLOCK_LEN],
    block_len: u8,
    blocks_compressed: u8,
    flags: u32,
}

impl ChunkState {
    fn new(key_words: [u32; 8], chunk_counter: u64, flags: u32) -> Self {
        Self {
            chaining_value: key_words,
            chunk_counter,
            block: [0u8; BLOCK_LEN],
            block_len: 0,
            blocks_compressed: 0,
            flags,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        BLOCK_LEN * (self.blocks_compressed as usize) + (self.block_len as usize)
    }

    #[inline]
    fn start_flag(&self) -> u32 {
        if self.blocks_compressed == 0 {
            CHUNK_START
        } else {
            0
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.block_len as usize == BLOCK_LEN {
                let block_words = words_from_le_bytes_64(&self.block);
                self.chaining_value = first_8_words(compress(
                    &self.chaining_value,
                    &block_words,
                    self.chunk_counter,
                    BLOCK_LEN as u32,
                    self.flags | self.start_flag(),
                ));
                self.blocks_compressed += 1;
                self.block = [0u8; BLOCK_LEN];
                self.block_len = 0;
            }
            let want = BLOCK_LEN - (self.block_len as usize);
            let take = want.min(input.len());
            let start = self.block_len as usize;
            self.block[start..start + take].copy_from_slice(&input[..take]);
            self.block_len += take as u8;
            input = &input[take..];
        }
    }

    fn output(&self) -> Output {
        Output {
            input_chaining_value: self.chaining_value,
            block_words: words_from_le_bytes_64(&self.block),
            counter: self.chunk_counter,
            block_len: self.block_len as u32,
            flags: self.flags | self.start_flag() | CHUNK_END,
        }
    }
}

fn parent_output(left_cv: [u32; 8], right_cv: [u32; 8], key_words: [u32; 8], flags: u32) -> Output {
    let mut block_words = [0u32; 16];
    block_words[..8].copy_from_slice(&left_cv);
    block_words[8..16].copy_from_slice(&right_cv);
    Output {
        input_chaining_value: key_words,
        block_words,
        counter: 0,
        block_len: BLOCK_LEN as u32,
        flags: PARENT | flags,
    }
}

fn parent_cv(left_cv: [u32; 8], right_cv: [u32; 8], key_words: [u32; 8], flags: u32) -> [u32; 8] {
    parent_output(left_cv, right_cv, key_words, flags).chaining_value()
}

/// Incremental zero-alloc BLAKE3 hasher supporting standard hash, keyed MAC,
/// KDF (`derive_key`), and seekable XOF output.
#[derive(Clone)]
pub struct Hasher {
    chunk_state: ChunkState,
    key_words: [u32; 8],
    cv_stack: [[u32; 8]; 54],
    cv_stack_len: u8,
    flags: u32,
}

impl Default for Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Hasher {
    fn new_internal(key_words: [u32; 8], flags: u32) -> Self {
        Self {
            chunk_state: ChunkState::new(key_words, 0, flags),
            key_words,
            cv_stack: [[0u32; 8]; 54],
            cv_stack_len: 0,
            flags,
        }
    }

    /// Create a standard BLAKE3 hasher.
    #[must_use]
    pub fn new() -> Self {
        Self::new_internal(IV, 0)
    }

    /// Create a keyed BLAKE3-MAC hasher (`KEYED_HASH` mode).
    #[must_use]
    pub fn new_keyed(key: &[u8; KEY_LEN]) -> Self {
        Self::new_internal(words_from_le_bytes_32(key), KEYED_HASH)
    }

    /// Create a domain-separated BLAKE3 KDF hasher (`DERIVE_KEY_CONTEXT` / `DERIVE_KEY_MATERIAL`).
    #[must_use]
    pub fn new_derive_key(context: &str) -> Self {
        let mut ctx_hasher = Self::new_internal(IV, DERIVE_KEY_CONTEXT);
        ctx_hasher.update(context.as_bytes());
        let ctx_key = ctx_hasher.finalize();
        Self::new_internal(words_from_le_bytes_32(&ctx_key), DERIVE_KEY_MATERIAL)
    }

    #[inline]
    fn push_stack(&mut self, cv: [u32; 8]) {
        self.cv_stack[self.cv_stack_len as usize] = cv;
        self.cv_stack_len += 1;
    }

    #[inline]
    fn pop_stack(&mut self) -> [u32; 8] {
        self.cv_stack_len -= 1;
        self.cv_stack[self.cv_stack_len as usize]
    }

    fn add_chunk_chaining_value(&mut self, mut new_cv: [u32; 8], mut total_chunks: u64) {
        while total_chunks & 1 == 0 {
            let left = self.pop_stack();
            new_cv = parent_cv(left, new_cv, self.key_words, self.flags);
            total_chunks >>= 1;
        }
        self.push_stack(new_cv);
    }

    /// Absorb `input` bytes into the hasher state.
    pub fn update(&mut self, mut input: &[u8]) -> &mut Self {
        while !input.is_empty() {
            if self.chunk_state.len() == CHUNK_LEN {
                let chunk_cv = self.chunk_state.output().chaining_value();
                let total_chunks = self.chunk_state.chunk_counter + 1;
                self.add_chunk_chaining_value(chunk_cv, total_chunks);
                self.chunk_state = ChunkState::new(self.key_words, total_chunks, self.flags);
            }
            let want = CHUNK_LEN - self.chunk_state.len();
            let take = want.min(input.len());
            self.chunk_state.update(&input[..take]);
            input = &input[take..];
        }
        self
    }

    /// Finalize into a 32-byte digest without mutating `self`.
    #[must_use]
    pub fn finalize(&self) -> [u8; OUT_LEN] {
        let mut out = [0u8; OUT_LEN];
        self.finalize_xof().fill(&mut out);
        out
    }

    /// Finalize into a seekable arbitrary-length XOF stream reader without mutating `self`.
    #[must_use]
    pub fn finalize_xof(&self) -> OutputReader {
        let mut output = self.chunk_state.output();
        let mut parent_nodes_remaining = self.cv_stack_len as usize;
        while parent_nodes_remaining > 0 {
            parent_nodes_remaining -= 1;
            output = parent_output(
                self.cv_stack[parent_nodes_remaining],
                output.chaining_value(),
                self.key_words,
                self.flags,
            );
        }
        OutputReader::new(output)
    }
}

/// Compute standard 32-byte BLAKE3 hash.
#[must_use]
pub fn hash(data: &[u8]) -> [u8; OUT_LEN] {
    let mut h = Hasher::new();
    h.update(data);
    h.finalize()
}

/// Compute 32-byte keyed BLAKE3-MAC (`KEYED_HASH` mode).
#[must_use]
pub fn keyed_hash(key: &[u8; KEY_LEN], data: &[u8]) -> [u8; OUT_LEN] {
    let mut h = Hasher::new_keyed(key);
    h.update(data);
    h.finalize()
}

/// Derive a 32-byte domain-separated key (`DERIVE_KEY` mode).
#[must_use]
pub fn derive_key(context: &str, key_material: &[u8]) -> [u8; OUT_LEN] {
    let mut h = Hasher::new_derive_key(context);
    h.update(key_material);
    h.finalize()
}

/// Fill `out` with arbitrary-length keyed BLAKE3-XOF counter stream starting at `seek_bytes`.
pub fn xof_keyed_stream(
    key: &[u8; KEY_LEN],
    domain: &[u8],
    nonce: &[u8],
    seek_bytes: u64,
    out: &mut [u8],
) {
    let mut h = Hasher::new_keyed(key);
    h.update(domain);
    h.update(nonce);
    let mut reader = h.finalize_xof();
    reader.seek(seek_bytes);
    reader.fill(out);
}

/// XOR `buf` in-place with a keyed BLAKE3-XOF counter keystream starting at `seek_bytes`.
pub fn xof_keyed_xor_in_place(
    key: &[u8; KEY_LEN],
    domain: &[u8],
    nonce: &[u8],
    seek_bytes: u64,
    buf: &mut [u8],
) {
    let mut h = Hasher::new_keyed(key);
    h.update(domain);
    h.update(nonce);
    let mut reader = h.finalize_xof();
    reader.seek(seek_bytes);
    reader.xor_in_place(buf);
}

/// Constant-time byte-slice equality. Uses `core::hint::black_box` to inhibit
/// branch/short-circuit optimizations on secret MAC tags.
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    let mut i = 0;
    while i < a.len() {
        diff |= black_box(a[i]) ^ black_box(b[i]);
        i += 1;
    }
    black_box(diff) == 0
}

/// Constant-time all-zero check (used for RFC 7748 §6.1 contributory check).
#[must_use]
pub fn ct_is_all_zero(buf: &[u8]) -> bool {
    let mut acc: u8 = 0;
    let mut i = 0;
    while i < buf.len() {
        acc |= black_box(buf[i]);
        i += 1;
    }
    black_box(acc) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode(s: &str, out: &mut [u8]) {
        let b = s.as_bytes();
        assert_eq!(b.len(), out.len() * 2);
        for (i, slot) in out.iter_mut().enumerate() {
            let hi = (b[2 * i] as char).to_digit(16).unwrap() as u8;
            let lo = (b[2 * i + 1] as char).to_digit(16).unwrap() as u8;
            *slot = (hi << 4) | lo;
        }
    }

    fn hex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        hex_decode(s, &mut out);
        out
    }

    fn fill_pattern(buf: &mut [u8]) {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
    }

    #[test]
    fn official_blake3_vectors_hash_keyed_derive_multi_chunk() {
        const KEY: [u8; 32] = *b"whats the Elvish word for friend";
        const CTX: &str = "BLAKE3 2019-12-27 16:29:52 test vectors context";

        let cases: &[(usize, &str, &str, &str)] = &[
            (
                0,
                "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
                "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26",
                "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d",
            ),
            (
                1,
                "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
                "6d7878dfff2f485635d39013278ae14f1454b8c0a3a2d34bc1ab38228a80c95b",
                "b3e2e340a117a499c6cf2398a19ee0d29cca2bb7404c73063382693bf66cb06c",
            ),
            (
                63,
                "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b",
                "bb1eb5d4afa793c1ebdd9fb08def6c36d10096986ae0cfe148cd101170ce37ae",
                "b6451e30b953c206e34644c6803724e9d2725e0893039cfc49584f991f451af3",
            ),
            (
                64,
                "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
                "ba8ced36f327700d213f120b1a207a3b8c04330528586f414d09f2f7d9ccb7e6",
                "a5c4a7053fa86b64746d4bb688d06ad1f02a18fce9afd3e818fefaa7126bf73e",
            ),
            (
                65,
                "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee",
                "c0a4edefa2d2accb9277c371ac12fcdbb52988a86edc54f0716e1591b4326e72",
                "51fd05c3c1cfbc8ed67d139ad76f5cf8236cd2acd26627a30c104dfd9d3ff8a8",
            ),
            (
                1024,
                "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
                "75c46f6f3d9eb4f55ecaaee480db732e6c2105546f1e675003687c31719c7ba4",
                "7356cd7720d5b66b6d0697eb3177d9f8d73a4a5c5e968896eb6a689684302706",
            ),
            (
                1025,
                "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
                "357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69",
                "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb",
            ),
            (
                2048,
                "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
                "879cf1fa2ea0e79126cb1063617a05b6ad9d0b696d0d757cf053439f60a99dd1",
                "7b2945cb4fef70885cc5d78a87bf6f6207dd901ff239201351ffac04e1088a23",
            ),
            (
                3072,
                "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2",
                "044a0e7b172a312dc02a4c9a818c036ffa2776368d7f528268d2e6b5df191770",
                "050df97f8c2ead654d9bb3ab8c9178edcd902a32f8495949feadcc1e0480c46b",
            ),
            (
                4096, // 4 chunks (power of 2 >= 4)
                "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969",
                "befc660aea2f1718884cd8deb9902811d332f4fc4a38cf7c7300d597a081bfc0",
                "1e0d7f3db8c414c97c6307cbda6cd27ac3b030949da8e23be1a1a924ad2f25b9",
            ),
            (
                8192, // 8 chunks (power of 2)
                "aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63",
                "dc9637c8845a770b4cbf76b8daec0eebf7dc2eac11498517f08d44c8fc00d58a",
                "ad01d7ae4ad059b0d33baa3c01319dcf8088094d0359e5fd45d6aeaa8b2d0c3d",
            ),
            (
                16384, // 16 chunks (power of 2)
                "f875d6646de28985646f34ee13be9a576fd515f76b5b0a26bb324735041ddde4",
                "9e9fc4eb7cf081ea7c47d1807790ed211bfec56aa25bb7037784c13c4b707b0d",
                "160e18b5878cd0df1c3af85eb25a0db5344d43a6fbd7a8ef4ed98d0714c3f7e1",
            ),
        ];

        let mut buf = [0u8; 16384];
        fill_pattern(&mut buf);

        for &(len, h_hex, k_hex, d_hex) in cases {
            let input = &buf[..len];
            assert_eq!(hash(input), hex32(h_hex), "hash mismatch at len={len}");
            assert_eq!(keyed_hash(&KEY, input), hex32(k_hex), "keyed_hash mismatch at len={len}");
            assert_eq!(derive_key(CTX, input), hex32(d_hex), "derive_key mismatch at len={len}");

            // Also test chunked incremental updates (7-byte steps).
            let mut inc = Hasher::new();
            for chunk in input.chunks(7) {
                inc.update(chunk);
            }
            assert_eq!(inc.finalize(), hex32(h_hex), "incremental mismatch len={len}");
        }
    }

    #[test]
    fn official_blake3_xof_and_seek_vectors() {
        const KEY: [u8; 32] = *b"whats the Elvish word for friend";
        let mut buf = [0u8; 4096];
        fill_pattern(&mut buf);

        let mut h = Hasher::new();
        h.update(&buf[..2048]);
        let mut xof_out = [0u8; 131];
        h.finalize_xof().fill(&mut xof_out);
        let mut expected_131 = [0u8; 131];
        hex_decode(
            "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a\
             9a60bf80001410ec9eea6698cd537939fad4749edd484cb541aced55cd9bf547\
             64d063f23f6f1e32e12958ba5cfeb1bf618ad094266d4fc3c968c2088f677454\
             c288c67ba0dba337b9d91c7e1ba586dc9a5bc2d5e90c14f53a8863ac75655461\
             cea8f9",
            &mut expected_131,
        );
        assert_eq!(xof_out, expected_131);

        let mut reader = h.finalize_xof();
        reader.seek(73);
        let mut seek_out = [0u8; 40];
        reader.fill(&mut seek_out);
        let mut expected_seek = [0u8; 40];
        hex_decode(
            "2958ba5cfeb1bf618ad094266d4fc3c968c2088f677454c288c67ba0dba337b9d91c7e1ba586dc9a",
            &mut expected_seek,
        );
        assert_eq!(seek_out, expected_seek);
        assert_eq!(seek_out, expected_131[73..113]);

        let mut kh = Hasher::new_keyed(&KEY);
        kh.update(&buf[..4096]);
        let mut kr = kh.finalize_xof();
        kr.seek(1000);
        let mut kseek_out = [0u8; 32];
        kr.fill(&mut kseek_out);
        assert_eq!(
            kseek_out,
            hex32("b68ffaaec98fb2a4397b02c92d7e3e33b3687504da3245902ab0e82a48719b5d")
        );
    }

    #[test]
    fn ct_eq_and_xor_roundtrip() {
        let a = [0xAAu8; 16];
        let mut b = [0xAAu8; 16];
        assert!(ct_eq(&a, &b));
        b[15] ^= 1;
        assert!(!ct_eq(&a, &b));
        assert!(!ct_eq(&a, &b[..15]));

        let key = [0x42u8; 32];
        let mut data = *b"ayeos-frag-tunnel-xof-stream-test";
        let orig = data;
        xof_keyed_xor_in_place(&key, b"dom", b"nonce123", 17, &mut data);
        assert_ne!(data, orig);
        xof_keyed_xor_in_place(&key, b"dom", b"nonce123", 17, &mut data);
        assert_eq!(data, orig);
    }
}
