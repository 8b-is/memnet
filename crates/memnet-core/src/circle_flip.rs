//! **MemNet Circle-Aware Flipping Encryption v2 (`circle_flip`)**
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, `#![deny(clippy::float_arithmetic)]`).
//!
//! Upgrades [`crate::flip_router`] with three core MemNet capabilities:
//! 1. **Outer per-hop flipping (`K_AB -> K_BC -> ...` up to 7 hops):** Every forwarding hop
//!    authenticates the outer envelope, decrements TTL, and re-wraps the outer header and MAC
//!    under the next neighbor's hop key and a fresh 16-byte nonce. Transit relays see ONLY
//!    routing metadata (`next_station`, `dst_station`, `ttl`, `priority`, `transport`, `mode`,
//!    chunk indices) and the outer `content_hash` needed for blind caching.
//! 2. **Circle decryption anywhere down the line (`InnerMode::Circle`):** Inner payload and
//!    32-byte `author_pubkey` are encrypted under an epoch-ratcheted `CircleKey` (aligned with
//!    AyeOS `AYECAUT1`'s 32-byte `circle_id` and monotonic revocation floor) with a per-chunk
//!    blinded 8-byte `circle_hint` so non-members cannot even link chunks to a Circle, while
//!    any Circle member down the line — or reading from an untrusted relay's cache later — can
//!    decrypt and verify integrity.
//! 3. **Bounded multi-chunk framing (`ChunkManifest`):** Splits objects up to `16 KiB` into
//!    LoRa/Sound-friendly chunks (`64..=1024 B`) anchored by a BLAKE3 `root_hash`.

#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

use alloc::vec::Vec;

use crate::blake3_xof::{ct_eq, derive_key, hash, xof_keyed_xor_in_place, Hasher};
use crate::community_lifeline::MAX_COMMUNITY_HOPS;
use crate::flip_router::{valid_station, TransportKind};
use crate::resource_exchange::WorkloadPriority;

/// Maximum hop horizon for Circle Flip v2 (aligned with `community_lifeline::MAX_COMMUNITY_HOPS`).
pub const MAX_CIRCLE_FLIP_HOPS: u8 = MAX_COMMUNITY_HOPS;
/// Outer Flip v2 wire discriminator (`5c 0f`).
pub const FLIP2_MAGIC: [u8; 2] = [0x5c, 0x0f];
/// Canonical Ring-0 alias for [`FLIP2_MAGIC`] (`[0x5C, 0x0F]`) on EtherType `0x8B08`.
pub const CIRCLE_FLIP_MAGIC: [u8; 2] = FLIP2_MAGIC;
/// Inner Circle blob magic (`"CF"`).
pub const CIRCLE_BLOB_MAGIC: [u8; 2] = *b"CF";
pub const CIRCLE_BLOB_VERSION: u8 = 2;
/// Outer encrypted hop header length (bytes).
pub const HOP_HDR_BYTES: usize = 46;
/// Outer envelope overhead (`magic 2 + nonce 16 + hdr 46 + mac 16 = 80 B`).
pub const HOP_OVERHEAD_BYTES: usize = 2 + 16 + HOP_HDR_BYTES + 16;
/// Inner Circle blob header (`magic 2 + ver 1 + mode 1 + epoch 8 + hint 8 + nonce 16 + len 2 = 38 B`).
pub const CIRCLE_BLOB_HDR_BYTES: usize = 38;
pub const CIRCLE_BLOB_MAC_BYTES: usize = 16;
pub const AUTHOR_PUBKEY_BYTES: usize = 32;
/// Per-author asymmetric signature length (Ed25519 = 64 bytes).
pub const AUTHOR_SIG_BYTES: usize = 64;
/// Maximum chunk plaintext size (C64 bounded).
pub const MAX_CHUNK_PLAIN_BYTES: usize = 1_024;
/// Maximum total object size for multi-chunk sealing (`16 KiB`).
pub const MAX_OBJECT_BYTES: usize = 16 * 1_024;
/// Maximum Circle keys held in a [`CircleKeyRing`].
pub const MAX_CIRCLES: usize = 16;
/// Anycast station destination (`0xFF` = "any eligible member of this Circle").
pub const DST_CIRCLE_ANYCAST: u8 = 0xFF;

/// Inner encryption / visibility mode carried inside a Flip v2 car.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum InnerMode {
    Public = 0,
    Pairwise = 1,
    Circle = 2,
}

impl InnerMode {
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Public),
            1 => Some(Self::Pairwise),
            2 => Some(Self::Circle),
            _ => None,
        }
    }
}

/// Fail-closed Circle Flip v2 errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CircleFlipError {
    Authentication,
    InvalidAuthorSignature,
    AuthorMismatch,
    InvalidHeader,
    InvalidChunkSize,
    ExpiredTtl,
    TooLarge,
    NotInCircle,
    RevokedEpoch,
    HashMismatch,
    MalformedBlob,
}

/// Zero-dependency pluggable per-author asymmetric signer (e.g. Ed25519 in AyeOS / `memnetd`).
///
/// Prevents any Circle insider holding the shared symmetric `CircleKey.secret` from spoofing
/// another member's `author_pubkey` on emergency alerts or signed objects.
pub trait CircleAuthorSigner {
    /// Signer's 32-byte public identity key.
    fn author_pubkey(&self) -> [u8; 32];
    /// Produce a 64-byte asymmetric signature over `transcript`.
    fn sign_circle_transcript(&self, transcript: &[u8]) -> [u8; AUTHOR_SIG_BYTES];
}

/// Zero-dependency pluggable per-author asymmetric verifier (`ed25519_dalek::verify_strict` in AyeOS).
pub trait CircleAuthorVerifier {
    /// Verify a 64-byte signature over `transcript` under `author_pubkey`.
    fn verify_circle_transcript(
        &self,
        author_pubkey: &[u8; 32],
        transcript: &[u8],
        sig: &[u8; AUTHOR_SIG_BYTES],
    ) -> bool;
}

/// Epoch-scoped Circle encryption key bound to a 32-byte `AYECAUT1` `circle_id`.
#[derive(Clone, PartialEq, Eq)]
pub struct CircleKey {
    pub circle_id: [u8; 32],
    pub epoch: u64,
    pub secret: [u8; 32],
}

impl Drop for CircleKey {
    fn drop(&mut self) {
        for b in &mut self.secret {
            *b = core::hint::black_box(0u8);
        }
        core::hint::black_box(&mut self.secret);
    }
}

impl core::fmt::Debug for CircleKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CircleKey")
            .field("circle_id_prefix", &&self.circle_id[..4])
            .field("epoch", &self.epoch)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl CircleKey {
    fn derive_subkeys(&self) -> ([u8; 32], [u8; 32], [u8; 32]) {
        let mut mat = [0u8; 32 + 32 + 8];
        mat[..32].copy_from_slice(&self.circle_id);
        mat[32..64].copy_from_slice(&self.secret);
        mat[64..72].copy_from_slice(&self.epoch.to_le_bytes());

        let enc = derive_key("memnet-circle-enc-v2", &mat);
        let mac = derive_key("memnet-circle-mac-v2", &mat);
        let hint = derive_key("memnet-circle-hint-v2", &mat);
        (enc, mac, hint)
    }

    fn blinded_hint(&self, chunk_nonce: &[u8; 16]) -> [u8; 8] {
        let (_, _, hint_key) = self.derive_subkeys();
        let mut h = Hasher::new_keyed(&hint_key);
        h.update(b"circle-hint-v2");
        h.update(&self.epoch.to_le_bytes());
        h.update(chunk_nonce);
        let digest = h.finalize();
        let mut out = [0u8; 8];
        out.copy_from_slice(&digest[..8]);
        out
    }
}

/// Bounded ring of Circle keys plus monotonic per-Circle revocation floors (`min_epoch`).
#[derive(Clone, Debug, Default)]
pub struct CircleKeyRing {
    keys: Vec<CircleKey>,
    floors: Vec<([u8; 32], u64)>,
}

impl CircleKeyRing {
    #[must_use]
    pub const fn new() -> Self {
        Self { keys: Vec::new(), floors: Vec::new() }
    }

    /// Number of installed epoch-scoped Circle keys.
    #[must_use]
    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// Number of tracked Circle revocation floors.
    #[must_use]
    pub fn circle_count(&self) -> usize {
        self.floors.len()
    }

    /// Current monotonic revocation floor for `circle_id`, if tracked.
    #[must_use]
    pub fn min_epoch(&self, circle_id: &[u8; 32]) -> Option<u64> {
        self.floors.iter().find(|(cid, _)| cid == circle_id).map(|(_, f)| *f)
    }

    /// Read-only slice of installed Circle keys.
    #[must_use]
    pub fn keys(&self) -> &[CircleKey] {
        &self.keys
    }

    /// Install a [`CircleKey`] and raise `circle_id`'s monotonic revocation floor to at least `min_epoch`.
    pub fn install(&mut self, key: CircleKey, min_epoch: u64) -> bool {
        if key.circle_id == [0u8; 32] || key.secret == [0u8; 32] {
            return false;
        }
        if let Some((_, floor)) = self.floors.iter_mut().find(|(cid, _)| *cid == key.circle_id) {
            if min_epoch > *floor {
                *floor = min_epoch;
            }
        } else {
            if self.floors.len() >= MAX_CIRCLES {
                return false;
            }
            self.floors.push((key.circle_id, min_epoch));
        }

        if let Some(existing) =
            self.keys.iter_mut().find(|k| k.circle_id == key.circle_id && k.epoch == key.epoch)
        {
            *existing = key;
            return true;
        }
        if self.keys.len() >= MAX_CIRCLES * 2 {
            return false;
        }
        self.keys.push(key);
        true
    }

    /// Explicitly bump the revocation floor for `circle_id` so older epochs are rejected.
    pub fn revoke_below(&mut self, circle_id: [u8; 32], new_min_epoch: u64) -> bool {
        if let Some((_, floor)) = self.floors.iter_mut().find(|(cid, _)| *cid == circle_id) {
            if new_min_epoch > *floor {
                *floor = new_min_epoch;
            }
            return true;
        }
        if self.floors.len() >= MAX_CIRCLES {
            return false;
        }
        self.floors.push((circle_id, new_min_epoch));
        true
    }
}

/// Content-addressed opaque Circle blob (`content_hash == BLAKE3(wire)`).
/// Untrusted relays can verify `content_hash` and cache `wire` without holding any Circle key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedCircleBlob {
    pub content_hash: [u8; 32],
    pub wire: Vec<u8>,
}

impl SealedCircleBlob {
    /// Construct from raw wire bytes (computing canonical `BLAKE3(wire)`).
    #[must_use]
    pub fn from_wire(wire: Vec<u8>) -> Self {
        let content_hash = hash(&wire);
        Self { content_hash, wire }
    }

    /// Seal `(author_pubkey, plaintext)` for any member of `circle_key`.
    pub fn seal(
        circle_key: &CircleKey,
        author_pubkey: &[u8; 32],
        plaintext: &[u8],
        chunk_nonce: [u8; 16],
    ) -> Result<Self, CircleFlipError> {
        if plaintext.len() > MAX_CHUNK_PLAIN_BYTES {
            return Err(CircleFlipError::TooLarge);
        }
        let (enc_key, mac_key, _) = circle_key.derive_subkeys();
        let hint = circle_key.blinded_hint(&chunk_nonce);

        let inner_len = AUTHOR_PUBKEY_BYTES + plaintext.len();
        let total = CIRCLE_BLOB_HDR_BYTES + inner_len + CIRCLE_BLOB_MAC_BYTES;
        let mut wire = Vec::with_capacity(total);

        wire.extend_from_slice(&CIRCLE_BLOB_MAGIC);
        wire.push(CIRCLE_BLOB_VERSION);
        wire.push(InnerMode::Circle as u8);
        wire.extend_from_slice(&circle_key.epoch.to_le_bytes());
        wire.extend_from_slice(&hint);
        wire.extend_from_slice(&chunk_nonce);
        wire.extend_from_slice(&(plaintext.len() as u16).to_le_bytes());

        let body_start = wire.len();
        wire.extend_from_slice(author_pubkey);
        wire.extend_from_slice(plaintext);

        xof_keyed_xor_in_place(
            &enc_key,
            b"memnet-circle-body-v2",
            &chunk_nonce,
            0,
            &mut wire[body_start..],
        );

        let mut mac_h = Hasher::new_keyed(&mac_key);
        mac_h.update(b"memnet-circle-blob-mac-v2");
        mac_h.update(&wire);
        let mac = mac_h.finalize();
        wire.extend_from_slice(&mac[..CIRCLE_BLOB_MAC_BYTES]);

        Ok(Self::from_wire(wire))
    }

    /// Attempt to decrypt this opaque blob using any matching non-revoked key in `ring`.
    pub fn try_open_circle(
        &self,
        ring: &CircleKeyRing,
    ) -> Result<([u8; 32], Vec<u8>), CircleFlipError> {
        open_circle_wire(&self.wire, ring)
    }
}

/// Decrypt a raw Circle blob wire slice using `ring`.
pub fn open_circle_wire(
    wire: &[u8],
    ring: &CircleKeyRing,
) -> Result<([u8; 32], Vec<u8>), CircleFlipError> {
    if wire.len() < CIRCLE_BLOB_HDR_BYTES + AUTHOR_PUBKEY_BYTES + CIRCLE_BLOB_MAC_BYTES {
        return Err(CircleFlipError::MalformedBlob);
    }
    if wire[0..2] != CIRCLE_BLOB_MAGIC
        || wire[2] != CIRCLE_BLOB_VERSION
        || wire[3] != InnerMode::Circle as u8
    {
        return Err(CircleFlipError::MalformedBlob);
    }
    let epoch =
        u64::from_le_bytes(wire[4..12].try_into().map_err(|_| CircleFlipError::MalformedBlob)?);
    let hint: [u8; 8] = wire[12..20].try_into().map_err(|_| CircleFlipError::MalformedBlob)?;
    let chunk_nonce: [u8; 16] =
        wire[20..36].try_into().map_err(|_| CircleFlipError::MalformedBlob)?;
    let plain_len =
        u16::from_le_bytes(wire[36..38].try_into().map_err(|_| CircleFlipError::MalformedBlob)?)
            as usize;
    let expected_len =
        CIRCLE_BLOB_HDR_BYTES + AUTHOR_PUBKEY_BYTES + plain_len + CIRCLE_BLOB_MAC_BYTES;
    if plain_len > MAX_CHUNK_PLAIN_BYTES || wire.len() != expected_len {
        return Err(CircleFlipError::MalformedBlob);
    }

    // Match blinded hint against installed keys.
    let mut matched_key: Option<&CircleKey> = None;
    for k in &ring.keys {
        if k.epoch == epoch && ct_eq(&k.blinded_hint(&chunk_nonce), &hint) {
            matched_key = Some(k);
            break;
        }
    }
    let Some(key) = matched_key else {
        return Err(CircleFlipError::NotInCircle);
    };

    // Enforce monotonic Circle revocation floor BEFORE decrypting!
    if let Some(floor) = ring.min_epoch(&key.circle_id) {
        if epoch < floor {
            return Err(CircleFlipError::RevokedEpoch);
        }
    }

    let (enc_key, mac_key, _) = key.derive_subkeys();
    let mac_off = wire.len() - CIRCLE_BLOB_MAC_BYTES;
    let mut mac_h = Hasher::new_keyed(&mac_key);
    mac_h.update(b"memnet-circle-blob-mac-v2");
    mac_h.update(&wire[..mac_off]);
    let expected_mac = mac_h.finalize();
    if !ct_eq(&expected_mac[..CIRCLE_BLOB_MAC_BYTES], &wire[mac_off..]) {
        return Err(CircleFlipError::Authentication);
    }

    let mut plain_buf = wire[CIRCLE_BLOB_HDR_BYTES..mac_off].to_vec();
    xof_keyed_xor_in_place(&enc_key, b"memnet-circle-body-v2", &chunk_nonce, 0, &mut plain_buf);

    let mut author = [0u8; 32];
    author.copy_from_slice(&plain_buf[..AUTHOR_PUBKEY_BYTES]);
    let payload = plain_buf[AUTHOR_PUBKEY_BYTES..].to_vec();
    Ok((author, payload))
}

/// Content-addressed manifest binding an ordered list of encrypted chunks to a `root_hash`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkManifest {
    pub root_hash: [u8; 32],
    pub total_plain_bytes: u32,
    pub chunk_hashes: Vec<[u8; 32]>,
}

/// Per-author signed manifest preventing Circle insiders from spoofing another member's identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedChunkManifest {
    pub circle_id: [u8; 32],
    pub epoch: u64,
    pub author_pubkey: [u8; 32],
    pub author_sig: [u8; AUTHOR_SIG_BYTES],
    pub manifest: ChunkManifest,
}

/// Deterministic signing transcript binding `(circle_id, epoch, author_pubkey, root_hash, total_len)`.
#[must_use]
pub fn circle_author_signing_transcript(
    circle_id: &[u8; 32],
    epoch: u64,
    author_pubkey: &[u8; 32],
    root_hash: &[u8; 32],
    total_plain_bytes: u32,
) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(b"memnet-circle-author-sig-v2");
    h.update(circle_id);
    h.update(&epoch.to_le_bytes());
    h.update(author_pubkey);
    h.update(root_hash);
    h.update(&total_plain_bytes.to_le_bytes());
    h.finalize()
}

/// Seal `object` into Circle-encrypted chunks AND sign the manifest under `signer`'s
/// asymmetric author key so no other Circle member can impersonate `signer`.
pub fn chunk_and_seal_circle_signed<S: CircleAuthorSigner>(
    circle_key: &CircleKey,
    signer: &S,
    object: &[u8],
    chunk_size: usize,
    nonce_seed: [u8; 32],
) -> Result<(SignedChunkManifest, Vec<SealedCircleBlob>), CircleFlipError> {
    let author_pubkey = signer.author_pubkey();
    let (manifest, blobs) =
        chunk_and_seal_circle(circle_key, &author_pubkey, object, chunk_size, nonce_seed)?;
    let transcript = circle_author_signing_transcript(
        &circle_key.circle_id,
        circle_key.epoch,
        &author_pubkey,
        &manifest.root_hash,
        manifest.total_plain_bytes,
    );
    let author_sig = signer.sign_circle_transcript(&transcript);
    Ok((
        SignedChunkManifest {
            circle_id: circle_key.circle_id,
            epoch: circle_key.epoch,
            author_pubkey,
            author_sig,
            manifest,
        },
        blobs,
    ))
}

/// Verify asymmetric per-author signature, verify Circle revocation floor & chunk hashes,
/// confirm every chunk's inner `author_pubkey` matches `signed.author_pubkey`, and return plaintext.
pub fn reassemble_and_open_circle_verified<V: CircleAuthorVerifier>(
    signed: &SignedChunkManifest,
    raw_chunks: &[&[u8]],
    ring: &CircleKeyRing,
    verifier: &V,
) -> Result<([u8; 32], Vec<u8>), CircleFlipError> {
    let transcript = circle_author_signing_transcript(
        &signed.circle_id,
        signed.epoch,
        &signed.author_pubkey,
        &signed.manifest.root_hash,
        signed.manifest.total_plain_bytes,
    );
    if !verifier.verify_circle_transcript(&signed.author_pubkey, &transcript, &signed.author_sig) {
        return Err(CircleFlipError::InvalidAuthorSignature);
    }
    let (inner_author, plain) = reassemble_and_open_circle(&signed.manifest, raw_chunks, ring)?;
    if !ct_eq(&inner_author, &signed.author_pubkey) {
        return Err(CircleFlipError::AuthorMismatch);
    }
    Ok((inner_author, plain))
}

/// Split `object` into `chunk_size` pieces (`16..=MAX_CHUNK_PLAIN_BYTES`), seal each for
/// `circle_key` with a unique derived nonce, and return `(ChunkManifest, Vec<SealedCircleBlob>)`.
pub fn chunk_and_seal_circle(
    circle_key: &CircleKey,
    author_pubkey: &[u8; 32],
    object: &[u8],
    chunk_size: usize,
    nonce_seed: [u8; 32],
) -> Result<(ChunkManifest, Vec<SealedCircleBlob>), CircleFlipError> {
    if !(16..=MAX_CHUNK_PLAIN_BYTES).contains(&chunk_size) {
        return Err(CircleFlipError::InvalidChunkSize);
    }
    if object.len() > MAX_OBJECT_BYTES {
        return Err(CircleFlipError::TooLarge);
    }

    let mut chunks = Vec::new();
    let mut hashes = Vec::new();
    let iter_chunks: Vec<&[u8]> =
        if object.is_empty() { alloc::vec![&[][..]] } else { object.chunks(chunk_size).collect() };

    for (idx, slice) in iter_chunks.into_iter().enumerate() {
        let mut nh = Hasher::new_keyed(&nonce_seed);
        nh.update(b"memnet-chunk-nonce-v2");
        nh.update(&(idx as u32).to_le_bytes());
        nh.update(&circle_key.epoch.to_le_bytes());
        let d = nh.finalize();
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&d[..16]);

        let blob = SealedCircleBlob::seal(circle_key, author_pubkey, slice, nonce)?;
        hashes.push(blob.content_hash);
        chunks.push(blob);
    }

    let mut root_h = Hasher::new();
    root_h.update(b"memnet-chunk-manifest-v2");
    root_h.update(&(object.len() as u32).to_le_bytes());
    for h in &hashes {
        root_h.update(h);
    }
    let root_hash = root_h.finalize();

    Ok((
        ChunkManifest { root_hash, total_plain_bytes: object.len() as u32, chunk_hashes: hashes },
        chunks,
    ))
}

/// Verify every chunk hash against `manifest`, decrypt every chunk via `ring`, verify consistent
/// author across chunks, and reassemble the original object.
pub fn reassemble_and_open_circle(
    manifest: &ChunkManifest,
    raw_chunks: &[&[u8]],
    ring: &CircleKeyRing,
) -> Result<([u8; 32], Vec<u8>), CircleFlipError> {
    if raw_chunks.len() != manifest.chunk_hashes.len() || raw_chunks.is_empty() {
        return Err(CircleFlipError::HashMismatch);
    }
    let mut out = Vec::with_capacity(manifest.total_plain_bytes as usize);
    let mut expected_author: Option<[u8; 32]> = None;

    for (raw, want_hash) in raw_chunks.iter().zip(manifest.chunk_hashes.iter()) {
        let got_hash = hash(raw);
        if !ct_eq(&got_hash, want_hash) {
            return Err(CircleFlipError::HashMismatch);
        }
        let (author, plain) = open_circle_wire(raw, ring)?;
        match expected_author {
            None => expected_author = Some(author),
            Some(prev) if !ct_eq(&prev, &author) => return Err(CircleFlipError::Authentication),
            _ => {}
        }
        out.extend_from_slice(&plain);
    }

    if out.len() != manifest.total_plain_bytes as usize {
        return Err(CircleFlipError::MalformedBlob);
    }
    Ok((expected_author.ok_or(CircleFlipError::MalformedBlob)?, out))
}

// ============================================================================
// Outer Per-Hop Flipping Envelope (up to 7 hops)
// ============================================================================

/// Derive a symmetric per-hop flipping key between two neighbor stations from a shared secret
/// (e.g. X25519 pairwise DH result or cluster secret).
#[must_use]
pub fn derive_hop_key(shared_secret: &[u8; 32], a: u8, b: u8) -> [u8; 32] {
    let mut h = Hasher::new_keyed(shared_secret);
    h.update(b"memnet-flip2-hop-key-v2");
    h.update(&[a.min(b), a.max(b)]);
    h.finalize()
}

/// Outer hop header visible ONLY to the immediate next-hop neighbor after MAC verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HopHeader {
    pub next_station: u8,
    pub dst_station: u8,
    pub ttl: u8,
    pub priority: WorkloadPriority,
    pub transport: TransportKind,
    pub mode: InnerMode,
    pub chunk_index: u16,
    pub chunk_total: u16,
    pub content_hash: [u8; 32],
}

/// Authenticated outer hop opened by a relay or destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenedHop {
    pub header: HopHeader,
    pub payload: Vec<u8>,
}

impl OpenedHop {
    /// True iff `BLAKE3(payload) == header.content_hash` (enables safe blind caching at relays).
    #[must_use]
    pub fn verify_payload_hash(&self) -> bool {
        ct_eq(&hash(&self.payload), &self.header.content_hash)
    }
}

fn valid_dst(dst: u8) -> bool {
    valid_station(dst) || dst == DST_CIRCLE_ANYCAST
}

/// Wrap `payload` in an outer Flip v2 hop envelope for `header.next_station`.
pub fn originate_hop(
    header: HopHeader,
    payload: &[u8],
    hop_key: &[u8; 32],
    hop_nonce: [u8; 16],
) -> Result<Vec<u8>, CircleFlipError> {
    if !valid_station(header.next_station)
        || !valid_dst(header.dst_station)
        || !(1..=MAX_CIRCLE_FLIP_HOPS).contains(&header.ttl)
        || header.chunk_total == 0
        || header.chunk_index >= header.chunk_total
    {
        return Err(CircleFlipError::InvalidHeader);
    }
    let payload_len = u16::try_from(payload.len()).map_err(|_| CircleFlipError::TooLarge)?;
    if payload.len()
        > MAX_CHUNK_PLAIN_BYTES
            + CIRCLE_BLOB_HDR_BYTES
            + AUTHOR_PUBKEY_BYTES
            + CIRCLE_BLOB_MAC_BYTES
    {
        return Err(CircleFlipError::TooLarge);
    }

    let mut hdr = [0u8; HOP_HDR_BYTES];
    hdr[0] = header.next_station;
    hdr[1] = header.dst_station;
    hdr[2] = header.ttl;
    hdr[3] = header.priority.code();
    hdr[4] = header.transport as u8;
    hdr[5] = header.mode as u8;
    hdr[6..8].copy_from_slice(&header.chunk_index.to_le_bytes());
    hdr[8..10].copy_from_slice(&header.chunk_total.to_le_bytes());
    hdr[10..12].copy_from_slice(&payload_len.to_le_bytes());
    hdr[12..14].copy_from_slice(&[0, 0]);
    hdr[14..46].copy_from_slice(&header.content_hash);

    xof_keyed_xor_in_place(hop_key, b"memnet-flip2-hdr-v2", &hop_nonce, 0, &mut hdr);

    let mut wire = Vec::with_capacity(HOP_OVERHEAD_BYTES + payload.len());
    wire.extend_from_slice(&FLIP2_MAGIC);
    wire.extend_from_slice(&hop_nonce);
    wire.extend_from_slice(&hdr);
    wire.extend_from_slice(payload);

    let mut mac_h = Hasher::new_keyed(hop_key);
    mac_h.update(b"memnet-flip2-mac-v2");
    mac_h.update(&wire);
    let mac = mac_h.finalize();
    wire.extend_from_slice(&mac[..16]);

    Ok(wire)
}

/// Authenticate and open an incoming Flip v2 outer hop addressed to `local_station`.
pub fn open_hop(
    wire: &[u8],
    local_station: u8,
    hop_key: &[u8; 32],
) -> Result<OpenedHop, CircleFlipError> {
    if wire.len() < HOP_OVERHEAD_BYTES || wire[0..2] != FLIP2_MAGIC {
        return Err(CircleFlipError::Authentication);
    }
    let mac_off = wire.len() - 16;
    let mut mac_h = Hasher::new_keyed(hop_key);
    mac_h.update(b"memnet-flip2-mac-v2");
    mac_h.update(&wire[..mac_off]);
    let expected_mac = mac_h.finalize();
    if !ct_eq(&expected_mac[..16], &wire[mac_off..]) {
        return Err(CircleFlipError::Authentication);
    }

    let hop_nonce: [u8; 16] = wire[2..18].try_into().map_err(|_| CircleFlipError::InvalidHeader)?;
    let mut hdr = [0u8; HOP_HDR_BYTES];
    hdr.copy_from_slice(&wire[18..18 + HOP_HDR_BYTES]);
    xof_keyed_xor_in_place(hop_key, b"memnet-flip2-hdr-v2", &hop_nonce, 0, &mut hdr);

    let next_station = hdr[0];
    let dst_station = hdr[1];
    let ttl = hdr[2];
    let priority = WorkloadPriority::from_code(hdr[3]).ok_or(CircleFlipError::InvalidHeader)?;
    let transport = TransportKind::decode(hdr[4]).ok_or(CircleFlipError::InvalidHeader)?;
    let mode = InnerMode::from_u8(hdr[5]).ok_or(CircleFlipError::InvalidHeader)?;
    let chunk_index = u16::from_le_bytes([hdr[6], hdr[7]]);
    let chunk_total = u16::from_le_bytes([hdr[8], hdr[9]]);
    let payload_len = u16::from_le_bytes([hdr[10], hdr[11]]) as usize;
    if hdr[12] != 0 || hdr[13] != 0 {
        return Err(CircleFlipError::InvalidHeader);
    }
    if next_station != local_station || !valid_dst(dst_station) {
        return Err(CircleFlipError::InvalidHeader);
    }
    if !(1..=MAX_CIRCLE_FLIP_HOPS).contains(&ttl) {
        return Err(CircleFlipError::ExpiredTtl);
    }
    let payload_slice = &wire[18 + HOP_HDR_BYTES..mac_off];
    if payload_slice.len() != payload_len {
        return Err(CircleFlipError::InvalidHeader);
    }
    let mut content_hash = [0u8; 32];
    content_hash.copy_from_slice(&hdr[14..46]);

    Ok(OpenedHop {
        header: HopHeader {
            next_station,
            dst_station,
            ttl,
            priority,
            transport,
            mode,
            chunk_index,
            chunk_total,
            content_hash,
        },
        payload: payload_slice.to_vec(),
    })
}

/// Flip an authenticated outer hop onto the next neighbor link with decremented TTL and fresh nonce.
pub fn flip_forward(
    opened: &OpenedHop,
    next_station: u8,
    next_transport: TransportKind,
    next_hop_key: &[u8; 32],
    next_hop_nonce: [u8; 16],
) -> Result<Vec<u8>, CircleFlipError> {
    if opened.header.ttl <= 1 {
        return Err(CircleFlipError::ExpiredTtl);
    }
    if !valid_station(next_station) || next_station == opened.header.next_station {
        return Err(CircleFlipError::InvalidHeader);
    }
    let next_hdr = HopHeader {
        next_station,
        ttl: opened.header.ttl - 1,
        transport: next_transport,
        ..opened.header
    };
    originate_hop(next_hdr, &opened.payload, next_hop_key, next_hop_nonce)
}
