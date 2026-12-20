//! Post-algebraic / hash-only cryptographic primitives and L1 emergency recovery codec (`MCQR` v1).
//!
//! Normative specification: `doc/mastercoin/HASH-ONLY-CRYPTO-RESILIENCE.md` (§3.2, §3.3, §4.1, §4.2).
//!
//! Every primitive in this module relies **exclusively on `SHA-256` and `HMAC-SHA256`**
//! (`std`-only, zero external dependencies, zero elliptic-curve, RSA, or lattice assumptions):
//! - `WOTS+-SHA256` (`w = 16`, `n = 32`, `len = 67` chains: 64 message nibbles + 3 checksum nibbles)
//!   with domain-separated tweakable chain hashing (RFC 8391 / NIST FIPS 205 `SLH-DSA-SHA2` style),
//!   volatile secret zeroization on `Drop`, and a fail-closed one-time-use latch.
//! - `HashMerkleKeypair` & `HashMerkleSignature` (XMSS-style binary SHA-256 Merkle tree of height
//!   `1..=10` over `2^h` deterministic `WOTS+-SHA256` leaves, yielding up to `1,024` signatures
//!   verified against a single 32-byte public root).
//! - `hash_commit_256` (collision-resistant, 256-bit hiding hash commitment for `shielded v3`)
//!   and `derive_psk_hybrid_key` (three-way `HMAC-SHA256` combiner mixing classical KEM, PQ KEM,
//!   and an optional 256-bit symmetric Pre-Shared Key).
//! - `McqrBinding` (`MCQR` v1 over mainnet-live Type 200 `AnyData`, 38 bytes) + `mcqr_claim_digest`
//!   for zero-consensus-fork L1 hash-only ownership pre-binding.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{compiler_fence, Ordering};
use std::sync::Mutex;

use crate::address::Network;
use crate::error::WireError;
use crate::hash::{hmac_sha256, Sha256};
use crate::payload::OmniPayload;
use crate::vote::network_tag;

/// Winternitz parameter `w = 16` (4 bits per chain digit).
pub const WOTS_W: usize = 16;
/// Hash output / security parameter `n = 32` bytes (256-bit SHA-256).
pub const WOTS_N: usize = 32;
/// Number of base-16 message digits for a 256-bit digest (`256 / 4 = 64`).
pub const WOTS_LEN1: usize = 64;
/// Number of base-16 checksum digits (`floor(log_16(64 * 15)) + 1 = 3`, max checksum `960 < 16^3`).
pub const WOTS_LEN2: usize = 3;
/// Total number of `WOTS+-SHA256` chains (`64 + 3 = 67`).
pub const WOTS_LEN: usize = WOTS_LEN1 + WOTS_LEN2;
/// Serialized byte length of a `WOTS+-SHA256` signature (`67 * 32 = 2,144` bytes).
pub const WOTS_SIG_BYTES: usize = WOTS_LEN * WOTS_N;

/// Minimum supported `HashMerkleKeypair` tree height (`2^1 = 2` leaves).
pub const MIN_HASH_MERKLE_HEIGHT: u8 = 1;
/// Maximum supported `HashMerkleKeypair` tree height (`2^10 = 1,024` leaves).
pub const MAX_HASH_MERKLE_HEIGHT: u8 = 10;

/// 4-byte protocol magic `"MCQR"` (`Mastercoin Quantum Recovery`) inside Type 200 `AnyData`.
pub const MCQR_MAGIC: [u8; 4] = *b"MCQR";
/// Protocol version for `MCQR` v1 (`0x01`).
pub const MCQR_VERSION: u8 = 1;
/// Exact `AnyData` payload length for `MCQR` v1 (`4 + 1 + 1 + 32 = 38` bytes).
pub const MCQR_ANYDATA_LEN: usize = 38;

const DOMAIN_WOTS_SK: &[u8] = b"Mastercoin:WOTS+:SecretKey:v1";
const DOMAIN_WOTS_CHAIN: &[u8] = b"Mastercoin:WOTS+:Chain:v1";
const DOMAIN_WOTS_PK: &[u8] = b"Mastercoin:WOTS+:PublicKey:v1";
const DOMAIN_MERKLE_PUBSEED: &[u8] = b"Mastercoin:HashMerkle:PubSeed:v1";
const DOMAIN_MERKLE_LEAF_SK: &[u8] = b"Mastercoin:HashMerkle:LeafSk:v1";
const DOMAIN_MERKLE_NODE: &[u8] = b"Mastercoin:HashMerkle:Node:v1";
const DOMAIN_HASH_COMMIT: &[u8] = b"Mastercoin:NoteCommit:v3";
const DOMAIN_PSK_HYBRID_KDF: &[u8] = b"Mastercoin:PSK-Hybrid-KDF:v1";
const DOMAIN_MCQR_CLAIM: &[u8] = b"Mastercoin:MCQR:Claim:v1";

#[inline(never)]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to a `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Non-`Copy` RAII 32-byte secret seed wrapper that volatile-zeroizes its buffer on [`Drop`],
/// preventing accidental stack copies or early-return secret residue.
pub struct ZeroizingSeed([u8; 32]);

impl Drop for ZeroizingSeed {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

impl fmt::Debug for ZeroizingSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizingSeed([redacted])")
    }
}

impl ZeroizingSeed {
    /// Wrap a non-zero 32-byte secret seed, zeroizing the caller's mutable source buffer in place.
    pub fn from_mut_array(src: &mut [u8; 32]) -> Result<Self, WireError> {
        if ct_eq_32(src, &[0u8; 32]) {
            zeroize_bytes(src);
            return Err(WireError::InvalidPayload(
                "secret seed must not be all-zero".into(),
            ));
        }
        let mut inner = [0u8; 32];
        inner.copy_from_slice(src);
        zeroize_bytes(src);
        Ok(Self(inner))
    }

    /// Decode a 64-character hex string into a [`ZeroizingSeed`], scrubbing temporary decode bytes
    /// on both success and failure paths.
    pub fn from_hex_str(hex_str: &str) -> Result<Self, WireError> {
        let trimmed = hex_str.trim();
        if trimmed.len() != 64 {
            return Err(WireError::InvalidPayload(
                "expected 64 hex chars (32 bytes)".into(),
            ));
        }
        let mut decoded = crate::hex::decode(trimmed)?;
        if decoded.len() != 32 {
            zeroize_bytes(&mut decoded);
            return Err(WireError::InvalidPayload(
                "expected 32-byte seed".into(),
            ));
        }
        let mut tmp = [0u8; 32];
        tmp.copy_from_slice(&decoded);
        zeroize_bytes(&mut decoded);
        Self::from_mut_array(&mut tmp)
    }

    /// Load a 32-byte secret seed from disk (accepting either raw 32 bytes or a 64-character
    /// ASCII hex string with optional trailing whitespace), scrubbing the file buffer on all paths.
    pub fn from_file(path: &std::path::Path) -> Result<Self, WireError> {
        let mut raw = std::fs::read(path).map_err(|e| {
            WireError::InvalidPayload(format!("failed to read seed file '{}': {}", path.display(), e))
        })?;
        // Reject oversized files before inspecting contents
        if raw.len() > 256 {
            zeroize_bytes(&mut raw);
            return Err(WireError::InvalidPayload(
                "seed file exceeds 256 bytes (expected 32 raw bytes or 64 hex chars)".into(),
            ));
        }
        if raw.len() == 32 {
            let mut tmp = [0u8; 32];
            tmp.copy_from_slice(&raw);
            zeroize_bytes(&mut raw);
            return Self::from_mut_array(&mut tmp);
        }
        let res = match std::str::from_utf8(&raw) {
            Ok(s) => Self::from_hex_str(s),
            Err(_) => Err(WireError::InvalidPayload(
                "seed file must contain either 32 raw bytes or 64 ASCII hex characters".into(),
            )),
        };
        zeroize_bytes(&mut raw);
        res
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Constant-time 32-byte equality comparison.
#[inline(never)]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Encode a 32-byte message digest into `67` base-16 Winternitz digits (`64` message nibbles +
/// `3` big-endian base-16 checksum nibbles).
fn wots_base16_with_checksum(msg_hash: &[u8; 32]) -> [u8; WOTS_LEN] {
    let mut digits = [0u8; WOTS_LEN];
    let mut csum: u32 = 0;
    for (i, &byte) in msg_hash.iter().enumerate() {
        let hi = byte >> 4;
        let lo = byte & 0x0f;
        digits[2 * i] = hi;
        digits[2 * i + 1] = lo;
        csum += (WOTS_W as u32 - 1) - (hi as u32);
        csum += (WOTS_W as u32 - 1) - (lo as u32);
    }
    // Max csum = 64 * 15 = 960 < 4096 (16^3), encoded in 3 base-16 digits (big-endian).
    digits[WOTS_LEN1] = ((csum >> 8) & 0x0f) as u8;
    digits[WOTS_LEN1 + 1] = ((csum >> 4) & 0x0f) as u8;
    digits[WOTS_LEN1 + 2] = (csum & 0x0f) as u8;
    digits
}

/// Domain-separated tweakable `WOTS+-SHA256` chain step:
/// binds `pub_seed`, `leaf_index`, `chain_index`, and `step_index` so chain hashes cannot be
/// transplanted across trees, leaves, chains, or step positions.
fn wots_chain(
    start: &[u8; 32],
    start_step: u8,
    steps: u8,
    pub_seed: &[u8; 32],
    leaf_index: u32,
    chain_index: u8,
) -> [u8; 32] {
    let mut cur = *start;
    for s in start_step..(start_step + steps) {
        // Derive per-position randomization mask & keyed compression from `pub_seed` + address.
        let mut mask_h = Sha256::new();
        mask_h.update(DOMAIN_WOTS_CHAIN);
        mask_h.update(&[0x00]);
        mask_h.update(pub_seed);
        mask_h.update(&leaf_index.to_be_bytes());
        mask_h.update(&[chain_index, s]);
        let bitmask = mask_h.finalize();

        let mut masked = [0u8; 32];
        for j in 0..32 {
            masked[j] = cur[j] ^ bitmask[j];
        }

        let mut step_h = Sha256::new();
        step_h.update(DOMAIN_WOTS_CHAIN);
        step_h.update(&[0x01]);
        step_h.update(pub_seed);
        step_h.update(&leaf_index.to_be_bytes());
        step_h.update(&[chain_index, s]);
        step_h.update(&masked);
        cur = step_h.finalize();
    }
    cur
}

fn derive_wots_chain_sk(
    sk_seed: &[u8; 32],
    pub_seed: &[u8; 32],
    leaf_index: u32,
    chain_index: u8,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_WOTS_SK);
    h.update(pub_seed);
    h.update(&leaf_index.to_be_bytes());
    h.update(&[chain_index]);
    let mut addr_digest = h.finalize();
    let out = hmac_sha256(sk_seed, &addr_digest);
    zeroize_bytes(&mut addr_digest);
    out
}

fn compress_wots_pk_ends(pub_seed: &[u8; 32], leaf_index: u32, ends: &[[u8; 32]; WOTS_LEN]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_WOTS_PK);
    h.update(pub_seed);
    h.update(&leaf_index.to_be_bytes());
    for end in ends {
        h.update(end);
    }
    h.finalize()
}

fn compute_wots_pk_digest(sk_seed: &[u8; 32], pub_seed: &[u8; 32], leaf_index: u32) -> [u8; 32] {
    let mut ends = [[0u8; 32]; WOTS_LEN];
    for (i, end) in ends.iter_mut().enumerate() {
        let mut sk_i = derive_wots_chain_sk(sk_seed, pub_seed, leaf_index, i as u8);
        *end = wots_chain(
            &sk_i,
            0,
            (WOTS_W - 1) as u8,
            pub_seed,
            leaf_index,
            i as u8,
        );
        zeroize_bytes(&mut sk_i);
    }
    compress_wots_pk_ends(pub_seed, leaf_index, &ends)
}

/// Compact `WOTS+-SHA256` one-time public key (`pub_seed` + compressed 32-byte `pk_digest`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WotsPlusPublicKey {
    pub pub_seed: [u8; 32],
    pub leaf_index: u32,
    pub pk_digest: [u8; 32],
}

/// `WOTS+-SHA256` signature (`67 * 32 = 2,144` bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct WotsPlusSignature {
    pub chains: [[u8; 32]; WOTS_LEN],
}

impl fmt::Debug for WotsPlusSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WotsPlusSignature({} chains, {} bytes)", WOTS_LEN, WOTS_SIG_BYTES)
    }
}

impl WotsPlusSignature {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(WOTS_SIG_BYTES);
        for c in &self.chains {
            out.extend_from_slice(c);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() != WOTS_SIG_BYTES {
            return Err(WireError::InvalidPayload(format!(
                "WOTS+ signature must be {} bytes, got {}",
                WOTS_SIG_BYTES,
                bytes.len()
            )));
        }
        let mut chains = [[0u8; 32]; WOTS_LEN];
        for (i, slot) in chains.iter_mut().enumerate() {
            slot.copy_from_slice(&bytes[i * 32..(i + 1) * 32]);
        }
        Ok(Self { chains })
    }
}

/// One-time `WOTS+-SHA256` secret key with volatile zeroization on [`Drop`], an eagerly cached
/// `pk_digest` (safe to read even after [`WotsPlusSecretKey::sign_once`] scrubs `sk_seed`), and a
/// fail-closed one-time-use latch so callers cannot accidentally sign two distinct digests.
pub struct WotsPlusSecretKey {
    sk_seed: [u8; 32],
    pub_seed: [u8; 32],
    leaf_index: u32,
    pk_digest: [u8; 32],
    used: bool,
}

impl Drop for WotsPlusSecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.sk_seed);
    }
}

impl fmt::Debug for WotsPlusSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WotsPlusSecretKey")
            .field("sk_seed", &"[redacted]")
            .field("leaf_index", &self.leaf_index)
            .field("pk_digest", &self.pk_digest)
            .field("used", &self.used)
            .finish()
    }
}

impl WotsPlusSecretKey {
    /// Construct a deterministic `WOTS+-SHA256` one-time key from a non-zero 32-byte `sk_seed`,
    /// 32-byte `pub_seed`, and `leaf_index`, precomputing `pk_digest` eagerly.
    pub fn from_seeds(sk_seed: [u8; 32], pub_seed: [u8; 32], leaf_index: u32) -> Result<Self, WireError> {
        if ct_eq_32(&sk_seed, &[0u8; 32]) {
            return Err(WireError::InvalidPayload(
                "WOTS+ sk_seed must not be all-zero".into(),
            ));
        }
        let pk_digest = compute_wots_pk_digest(&sk_seed, &pub_seed, leaf_index);
        Ok(Self {
            sk_seed,
            pub_seed,
            leaf_index,
            pk_digest,
            used: false,
        })
    }

    /// Return the cached compact `WotsPlusPublicKey` (remains identical before and after [`Self::sign_once`]).
    pub fn public_key(&self) -> WotsPlusPublicKey {
        WotsPlusPublicKey {
            pub_seed: self.pub_seed,
            leaf_index: self.leaf_index,
            pk_digest: self.pk_digest,
        }
    }

    /// Sign a 32-byte message digest once and zeroize `sk_seed` immediately so this one-time key
    /// can never sign a second message.
    pub fn sign_once(&mut self, msg_hash: &[u8; 32]) -> Result<WotsPlusSignature, WireError> {
        if self.used {
            return Err(WireError::InvalidPayload(
                "WOTS+ one-time secret key has already been used".into(),
            ));
        }
        self.used = true;
        let sig = sign_wots_internal(&self.sk_seed, &self.pub_seed, self.leaf_index, msg_hash);
        zeroize_bytes(&mut self.sk_seed);
        Ok(sig)
    }
}

fn sign_wots_internal(
    sk_seed: &[u8; 32],
    pub_seed: &[u8; 32],
    leaf_index: u32,
    msg_hash: &[u8; 32],
) -> WotsPlusSignature {
    let digits = wots_base16_with_checksum(msg_hash);
    let mut chains = [[0u8; 32]; WOTS_LEN];
    for i in 0..WOTS_LEN {
        let mut sk_i = derive_wots_chain_sk(sk_seed, pub_seed, leaf_index, i as u8);
        chains[i] = wots_chain(&sk_i, 0, digits[i], pub_seed, leaf_index, i as u8);
        zeroize_bytes(&mut sk_i);
    }
    WotsPlusSignature { chains }
}

/// Complete a `WOTS+-SHA256` signature up to step `w - 1` and return the implied compressed
/// leaf public-key digest (`pk_digest`).
pub fn wots_recover_pk_digest(
    pub_seed: &[u8; 32],
    leaf_index: u32,
    msg_hash: &[u8; 32],
    sig: &WotsPlusSignature,
) -> [u8; 32] {
    let digits = wots_base16_with_checksum(msg_hash);
    let mut ends = [[0u8; 32]; WOTS_LEN];
    for i in 0..WOTS_LEN {
        let rem = (WOTS_W as u8 - 1) - digits[i];
        ends[i] = wots_chain(
            &sig.chains[i],
            digits[i],
            rem,
            pub_seed,
            leaf_index,
            i as u8,
        );
    }
    compress_wots_pk_ends(pub_seed, leaf_index, &ends)
}

impl WotsPlusPublicKey {
    /// Constant-time verification of a `WOTS+-SHA256` signature against `self.pk_digest`.
    pub fn verify(&self, msg_hash: &[u8; 32], sig: &WotsPlusSignature) -> bool {
        let recovered = wots_recover_pk_digest(&self.pub_seed, self.leaf_index, msg_hash, sig);
        ct_eq_32(&recovered, &self.pk_digest)
    }
}

fn merkle_parent(pub_seed: &[u8; 32], level: u8, node_index: u32, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_MERKLE_NODE);
    h.update(pub_seed);
    h.update(&[level]);
    h.update(&node_index.to_be_bytes());
    h.update(left);
    h.update(right);
    h.finalize()
}

/// Many-time pure-hash signature produced by [`HashMerkleKeypair`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashMerkleSignature {
    pub height: u8,
    pub leaf_index: u32,
    pub pub_seed: [u8; 32],
    pub wots_sig: WotsPlusSignature,
    pub auth_path: Vec<[u8; 32]>,
}

impl HashMerkleSignature {
    /// Serialize as `height (1B) || leaf_index_u32_be (4B) || pub_seed (32B) || wots_sig (2144B) || auth_path (32*h B)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 4 + 32 + WOTS_SIG_BYTES + self.auth_path.len() * 32);
        out.push(self.height);
        out.extend_from_slice(&self.leaf_index.to_be_bytes());
        out.extend_from_slice(&self.pub_seed);
        out.extend_from_slice(&self.wots_sig.to_bytes());
        for sibling in &self.auth_path {
            out.extend_from_slice(sibling);
        }
        out
    }

    /// Parse and bounds-check a serialized [`HashMerkleSignature`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < 1 + 4 + 32 + WOTS_SIG_BYTES {
            return Err(WireError::UnexpectedEof);
        }
        let height = bytes[0];
        if !(MIN_HASH_MERKLE_HEIGHT..=MAX_HASH_MERKLE_HEIGHT).contains(&height) {
            return Err(WireError::InvalidPayload(format!(
                "HashMerkle height {} out of range {}..={}",
                height, MIN_HASH_MERKLE_HEIGHT, MAX_HASH_MERKLE_HEIGHT
            )));
        }
        let expected_len = 1 + 4 + 32 + WOTS_SIG_BYTES + (height as usize) * 32;
        if bytes.len() != expected_len {
            return Err(WireError::InvalidPayload(format!(
                "HashMerkle signature expected {} bytes for height {}, got {}",
                expected_len,
                height,
                bytes.len()
            )));
        }
        let leaf_index = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        let max_leaves = 1u32 << height;
        if leaf_index >= max_leaves {
            return Err(WireError::InvalidPayload(format!(
                "HashMerkle leaf_index {} >= 2^{} ({})",
                leaf_index, height, max_leaves
            )));
        }
        let mut pub_seed = [0u8; 32];
        pub_seed.copy_from_slice(&bytes[5..37]);
        let wots_end = 37 + WOTS_SIG_BYTES;
        let wots_sig = WotsPlusSignature::from_bytes(&bytes[37..wots_end])?;
        let mut auth_path = Vec::with_capacity(height as usize);
        for lvl in 0..(height as usize) {
            let off = wots_end + lvl * 32;
            let mut sib = [0u8; 32];
            sib.copy_from_slice(&bytes[off..off + 32]);
            auth_path.push(sib);
        }
        Ok(Self {
            height,
            leaf_index,
            pub_seed,
            wots_sig,
            auth_path,
        })
    }
}

/// XMSS-style binary SHA-256 Merkle signature tree over `2^height` deterministic `WOTS+-SHA256`
/// one-time keys (`height in 1..=10`), verified against a single 32-byte public `root`.
pub struct HashMerkleKeypair {
    master_seed: [u8; 32],
    pub_seed: [u8; 32],
    height: u8,
    /// Flat level-by-level Merkle tree nodes (`levels[0]` = `2^h` leaves, `levels[h][0]` = `root`).
    levels: Vec<Vec<[u8; 32]>>,
    next_leaf: u32,
    /// Resume floor: leaves below this index were consumed before this instance existed
    /// (persisted externally) and refuse to sign in `sign_at_leaf` as well as `sign_next`.
    leaf_floor: u32,
    /// One digest per leaf, shared by `sign_at_leaf` and `sign_next` (#623): a leaf is
    /// reserved in this map *before* its WOTS+ chains are computed, so two digests can
    /// never be signed at one leaf even through `&self` / `Arc` handles on many threads.
    signed_leaves: Mutex<BTreeMap<u32, [u8; 32]>>,
}

impl Drop for HashMerkleKeypair {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.master_seed);
    }
}

impl fmt::Debug for HashMerkleKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HashMerkleKeypair")
            .field("master_seed", &"[redacted]")
            .field("height", &self.height)
            .field("root", &self.root())
            .field("next_leaf", &self.next_leaf)
            .field("leaf_floor", &self.leaf_floor)
            .finish()
    }
}

impl HashMerkleKeypair {
    /// Deterministically derive a `2^height`-leaf `WOTS+-SHA256` Merkle tree from a [`ZeroizingSeed`].
    pub fn from_zeroizing_seed(seed: &ZeroizingSeed, height: u8) -> Result<Self, WireError> {
        Self::from_seed(*seed.as_bytes(), height)
    }

    /// Resume a tree whose first `next_leaf` leaves were already consumed (and persisted
    /// externally, e.g. in a `SingleUseStore`). Leaves below `next_leaf` refuse to sign.
    pub fn from_zeroizing_seed_with_next_leaf(
        seed: &ZeroizingSeed,
        height: u8,
        next_leaf: u32,
    ) -> Result<Self, WireError> {
        Self::from_seed_with_next_leaf(*seed.as_bytes(), height, next_leaf)
    }

    /// Deterministically derive a `2^height`-leaf `WOTS+-SHA256` Merkle tree from a non-zero
    /// 32-byte `master_seed`, scrubbing temporary `leaf_sk` buffers and early-error `master_seed`.
    pub fn from_seed(master_seed: [u8; 32], height: u8) -> Result<Self, WireError> {
        Self::from_seed_with_next_leaf(master_seed, height, 0)
    }

    /// [`Self::from_seed`] resumed at leaf cursor `next_leaf` (`0..=2^height`); leaves
    /// below the cursor are a hard floor for both signing entry points.
    pub fn from_seed_with_next_leaf(
        mut master_seed: [u8; 32],
        height: u8,
        next_leaf: u32,
    ) -> Result<Self, WireError> {
        if ct_eq_32(&master_seed, &[0u8; 32]) {
            zeroize_bytes(&mut master_seed);
            return Err(WireError::InvalidPayload(
                "HashMerkle master_seed must not be all-zero".into(),
            ));
        }
        if !(MIN_HASH_MERKLE_HEIGHT..=MAX_HASH_MERKLE_HEIGHT).contains(&height) {
            zeroize_bytes(&mut master_seed);
            return Err(WireError::InvalidPayload(format!(
                "HashMerkle height {} out of range {}..={}",
                height, MIN_HASH_MERKLE_HEIGHT, MAX_HASH_MERKLE_HEIGHT
            )));
        }
        if next_leaf > (1u32 << height) {
            zeroize_bytes(&mut master_seed);
            return Err(WireError::InvalidPayload(format!(
                "HashMerkle next_leaf {} > 2^{} ({})",
                next_leaf,
                height,
                1u32 << height
            )));
        }
        let pub_seed = hmac_sha256(&master_seed, DOMAIN_MERKLE_PUBSEED);
        let num_leaves = 1usize << height;
        let mut leaves = Vec::with_capacity(num_leaves);
        for idx in 0..num_leaves {
            let leaf_u32 = idx as u32;
            let mut leaf_sk = derive_merkle_leaf_sk(&master_seed, leaf_u32);
            let wots_res = WotsPlusSecretKey::from_seeds(leaf_sk, pub_seed, leaf_u32);
            zeroize_bytes(&mut leaf_sk);
            let wots_sk = match wots_res {
                Ok(k) => k,
                Err(e) => {
                    zeroize_bytes(&mut master_seed);
                    return Err(e);
                }
            };
            leaves.push(wots_sk.public_key().pk_digest);
        }

        let mut levels = Vec::with_capacity((height as usize) + 1);
        levels.push(leaves);
        for lvl in 0..(height as usize) {
            let prev = &levels[lvl];
            let mut next = Vec::with_capacity(prev.len() / 2);
            for pair_idx in 0..(prev.len() / 2) {
                next.push(merkle_parent(
                    &pub_seed,
                    lvl as u8,
                    pair_idx as u32,
                    &prev[2 * pair_idx],
                    &prev[2 * pair_idx + 1],
                ));
            }
            levels.push(next);
        }

        Ok(Self {
            master_seed,
            pub_seed,
            height,
            levels,
            next_leaf,
            leaf_floor: next_leaf,
            signed_leaves: Mutex::new(BTreeMap::new()),
        })
    }

    pub fn height(&self) -> u8 {
        self.height
    }

    pub fn max_signatures(&self) -> u32 {
        1u32 << self.height
    }

    pub fn remaining_signatures(&self) -> u32 {
        self.max_signatures().saturating_sub(self.next_leaf)
    }

    /// Current `sign_next` cursor. Persist this (crash-consistently, before broadcast)
    /// and resume with [`Self::from_seed_with_next_leaf`] so no leaf is ever reused.
    pub fn next_leaf(&self) -> u32 {
        self.next_leaf
    }

    pub fn pub_seed(&self) -> [u8; 32] {
        self.pub_seed
    }

    /// 32-byte pure-hash Merkle public key root (committed on-chain in `MCQR` v1 `pq_root`).
    pub fn root(&self) -> [u8; 32] {
        self.levels[self.height as usize][0]
    }

    /// Sign `msg_hash` using the next unused leaf index, advancing the stateful monotonic
    /// cursor. Leaves already reserved via [`Self::sign_at_leaf`] for a *different* digest
    /// are skipped, never reused; a leaf reserved for this same digest returns its
    /// (deterministic, identical) signature.
    pub fn sign_next(&mut self, msg_hash: &[u8; 32]) -> Result<HashMerkleSignature, WireError> {
        loop {
            let idx = self.next_leaf;
            if idx >= self.max_signatures() {
                return Err(WireError::InvalidPayload(
                    "HashMerkle keypair exhausted all one-time WOTS+ leaves".into(),
                ));
            }
            self.next_leaf = idx + 1;
            let reserved = {
                let signed = self.signed_leaves.lock().map_err(|_| {
                    WireError::InvalidPayload("HashMerkle signed-leaf lock poisoned".into())
                })?;
                signed.get(&idx).copied()
            };
            match reserved {
                None => return self.sign_at_leaf(idx, msg_hash),
                Some(d) if d == *msg_hash => return self.sign_at_leaf(idx, msg_hash),
                Some(_) => continue, // leaf burned for another digest: skip it forever
            }
        }
    }

    /// Sign `msg_hash` at an explicit `leaf_index` (for stateless CLI callers that persist
    /// the monotonic leaf counter externally). The leaf is reserved to `msg_hash` in the
    /// shared `signed_leaves` map before signing: re-signing the same digest is idempotent
    /// (WOTS+ is deterministic), but a second, different digest at this leaf is refused on
    /// every handle and thread, as is any leaf below the resume floor.
    pub fn sign_at_leaf(
        &self,
        leaf_index: u32,
        msg_hash: &[u8; 32],
    ) -> Result<HashMerkleSignature, WireError> {
        if leaf_index >= self.max_signatures() {
            return Err(WireError::InvalidPayload(format!(
                "HashMerkle leaf_index {} >= {}",
                leaf_index,
                self.max_signatures()
            )));
        }
        if leaf_index < self.leaf_floor {
            return Err(WireError::InvalidPayload(format!(
                "HashMerkle leaf_index {} below resumed cursor floor {}",
                leaf_index, self.leaf_floor
            )));
        }
        {
            let mut signed = self.signed_leaves.lock().map_err(|_| {
                WireError::InvalidPayload("HashMerkle signed-leaf lock poisoned".into())
            })?;
            match signed.get(&leaf_index) {
                Some(d) if d == msg_hash => {}
                Some(_) => {
                    return Err(WireError::InvalidPayload(format!(
                        "HashMerkle leaf {} already signed a different digest (WOTS+ one-time reuse refused)",
                        leaf_index
                    )));
                }
                None => {
                    signed.insert(leaf_index, *msg_hash);
                }
            }
        }
        let mut leaf_sk = derive_merkle_leaf_sk(&self.master_seed, leaf_index);
        let wots_sig = sign_wots_internal(&leaf_sk, &self.pub_seed, leaf_index, msg_hash);
        zeroize_bytes(&mut leaf_sk);

        let mut auth_path = Vec::with_capacity(self.height as usize);
        let mut idx = leaf_index as usize;
        for lvl in 0..(self.height as usize) {
            let sibling_idx = idx ^ 1;
            auth_path.push(self.levels[lvl][sibling_idx]);
            idx >>= 1;
        }

        Ok(HashMerkleSignature {
            height: self.height,
            leaf_index,
            pub_seed: self.pub_seed,
            wots_sig,
            auth_path,
        })
    }
}

fn derive_merkle_leaf_sk(master_seed: &[u8; 32], leaf_index: u32) -> [u8; 32] {
    let mut info = [0u8; 35];
    info[..31].copy_from_slice(DOMAIN_MERKLE_LEAF_SK);
    info[31..35].copy_from_slice(&leaf_index.to_be_bytes());
    hmac_sha256(master_seed, &info)
}

/// Verify a [`HashMerkleSignature`] against a 32-byte `expected_root` using only `SHA-256`.
pub fn verify_hash_merkle_signature(
    expected_root: &[u8; 32],
    msg_hash: &[u8; 32],
    sig: &HashMerkleSignature,
) -> bool {
    if !(MIN_HASH_MERKLE_HEIGHT..=MAX_HASH_MERKLE_HEIGHT).contains(&sig.height) {
        return false;
    }
    if sig.auth_path.len() != sig.height as usize {
        return false;
    }
    if sig.leaf_index >= (1u32 << sig.height) {
        return false;
    }

    let mut cur = wots_recover_pk_digest(&sig.pub_seed, sig.leaf_index, msg_hash, &sig.wots_sig);
    let mut idx = sig.leaf_index;
    for (lvl, sibling) in sig.auth_path.iter().enumerate() {
        let parent_idx = idx >> 1;
        cur = if (idx & 1) == 0 {
            merkle_parent(&sig.pub_seed, lvl as u8, parent_idx, &cur, sibling)
        } else {
            merkle_parent(&sig.pub_seed, lvl as u8, parent_idx, sibling, &cur)
        };
        idx = parent_idx;
    }
    ct_eq_32(&cur, expected_root)
}

/// Hash-only value & asset commitment (`HASH-ONLY-CRYPTO-RESILIENCE.md` §4.2):
/// collision-resistant computational binding with 256-bit blinding entropy, immune to discrete-log
/// (Shor) breaks.
pub fn hash_commit_256(asset_id: u32, amount: u64, blinding: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_HASH_COMMIT);
    h.update(&asset_id.to_be_bytes());
    h.update(&amount.to_be_bytes());
    h.update(blinding);
    h.finalize()
}

/// Constant-time verification of a [`hash_commit_256`] opening.
pub fn verify_hash_commit_256(
    commitment: &[u8; 32],
    asset_id: u32,
    amount: u64,
    blinding: &[u8; 32],
) -> bool {
    let expected = hash_commit_256(asset_id, amount, blinding);
    ct_eq_32(commitment, &expected)
}

/// Maximum allowed byte length per input slice (`classical_ss`, `pq_kem_ss`, `context`) in
/// [`derive_psk_hybrid_key`] (`65,536` bytes), preventing unbounded allocation or `u32` truncation.
pub const MAX_PSK_HYBRID_INPUT_LEN: usize = 65_536;

/// Three-way `HMAC-SHA256` hybrid envelope key combiner (`HASH-ONLY-CRYPTO-RESILIENCE.md` §4.1).
///
/// Combines classical KEM shared secret (`X25519`), post-quantum KEM shared secret (`ML-KEM-768`),
/// and an optional 256-bit symmetric Pre-Shared Key (`psk`) so confidentiality survives even under
/// **Tier-3 simultaneous ECC + lattice failure** whenever `psk` is configured.
pub fn derive_psk_hybrid_key(
    classical_ss: &[u8],
    pq_kem_ss: &[u8],
    psk: Option<&[u8; 32]>,
    context: &[u8],
) -> Result<[u8; 32], WireError> {
    if classical_ss.is_empty() && pq_kem_ss.is_empty() && psk.is_none() {
        return Err(WireError::InvalidPayload(
            "derive_psk_hybrid_key requires at least one non-empty secret input".into(),
        ));
    }
    if classical_ss.len() > MAX_PSK_HYBRID_INPUT_LEN
        || pq_kem_ss.len() > MAX_PSK_HYBRID_INPUT_LEN
        || context.len() > MAX_PSK_HYBRID_INPUT_LEN
    {
        return Err(WireError::InvalidPayload(format!(
            "derive_psk_hybrid_key input exceeds {} bytes",
            MAX_PSK_HYBRID_INPUT_LEN
        )));
    }
    if let Some(k) = psk {
        if ct_eq_32(k, &[0u8; 32]) {
            return Err(WireError::InvalidPayload(
                "symmetric PSK must not be all-zero".into(),
            ));
        }
    }

    let mut ikm = Vec::with_capacity(4 + classical_ss.len() + 4 + pq_kem_ss.len() + 33 + 4 + context.len());
    ikm.extend_from_slice(&(classical_ss.len() as u32).to_be_bytes());
    ikm.extend_from_slice(classical_ss);
    ikm.extend_from_slice(&(pq_kem_ss.len() as u32).to_be_bytes());
    ikm.extend_from_slice(pq_kem_ss);
    match psk {
        Some(k) => {
            ikm.push(0x01);
            ikm.extend_from_slice(k);
        }
        None => {
            ikm.push(0x00);
            ikm.extend_from_slice(&[0u8; 32]);
        }
    }
    ikm.extend_from_slice(&(context.len() as u32).to_be_bytes());
    ikm.extend_from_slice(context);

    let mut prk = hmac_sha256(DOMAIN_PSK_HYBRID_KDF, &ikm);
    zeroize_bytes(&mut ikm);
    let okm = hmac_sha256(&prk, b"expand\x01");
    zeroize_bytes(&mut prk);
    Ok(okm)
}

/// Pure-hash recovery scheme identifier carried in `MCQR` v1 (`AnyData` Type 200).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum McqrScheme {
    /// 32-byte `HashMerkleKeypair` (`WOTS+-SHA256`) public root.
    HashMerkleWotsSha256 = 0x01,
    /// Reserved: 32-byte NIST FIPS 205 `SLH-DSA-SHA2-128s` public root.
    SlhDsaSha2_128s = 0x02,
    /// 32-byte `SHA256(qsb_script_pubkey)` commitment binding a full QSB script.
    QsbScriptSha256 = 0x03,
}

impl McqrScheme {
    pub fn from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            0x01 => Ok(Self::HashMerkleWotsSha256),
            0x02 => Ok(Self::SlhDsaSha2_128s),
            0x03 => Ok(Self::QsbScriptSha256),
            other => Err(WireError::InvalidPayload(format!(
                "unknown MCQR scheme 0x{:02x}",
                other
            ))),
        }
    }
}

/// `MCQR` v1 L1 Quantum-Emergency Recovery Binding (`HASH-ONLY-CRYPTO-RESILIENCE.md` §3.3).
///
/// Encodes into `38` bytes inside mainnet-live Type 200 `AnyData` (`42` bytes total Class C
/// payload), binding the transaction's authenticated L1 sender (`vin[0]`) to a 32-byte pure-hash
/// recovery root with zero L1 consensus changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct McqrBinding {
    pub scheme: McqrScheme,
    pub pq_root: [u8; 32],
}

impl McqrBinding {
    pub fn new(scheme: McqrScheme, pq_root: [u8; 32]) -> Result<Self, WireError> {
        if ct_eq_32(&pq_root, &[0u8; 32]) {
            return Err(WireError::InvalidPayload(
                "MCQR pq_root must not be all-zero".into(),
            ));
        }
        Ok(Self { scheme, pq_root })
    }

    pub fn validate(&self) -> Result<(), WireError> {
        if ct_eq_32(&self.pq_root, &[0u8; 32]) {
            return Err(WireError::InvalidPayload(
                "MCQR pq_root must not be all-zero".into(),
            ));
        }
        Ok(())
    }

    /// Encode the 38-byte inner `AnyData` payload (`"MCQR" || 0x01 || scheme || pq_root`).
    pub fn encode_anydata_bytes(&self) -> Result<[u8; MCQR_ANYDATA_LEN], WireError> {
        self.validate()?;
        let mut out = [0u8; MCQR_ANYDATA_LEN];
        out[0..4].copy_from_slice(&MCQR_MAGIC);
        out[4] = MCQR_VERSION;
        out[5] = self.scheme as u8;
        out[6..38].copy_from_slice(&self.pq_root);
        Ok(out)
    }

    /// Wrap into `OmniPayload::AnyData` (Type 200).
    pub fn to_omni_payload(&self) -> Result<OmniPayload, WireError> {
        Ok(OmniPayload::AnyData {
            data: self.encode_anydata_bytes()?.to_vec(),
        })
    }

    /// Try to decode an `AnyData` payload: returns `Ok(None)` if the payload does not start with
    /// `"MCQR"` (so unrelated `AnyData` messages such as `"MCVT"` are ignored cleanly), and
    /// `Err(...)` if it carries `"MCQR"` magic with malformed version, scheme, length, or root.
    pub fn try_decode_anydata(data: &[u8]) -> Result<Option<Self>, WireError> {
        if data.len() < 4 || data[0..4] != MCQR_MAGIC {
            return Ok(None);
        }
        if data.len() != MCQR_ANYDATA_LEN {
            return Err(WireError::InvalidPayload(format!(
                "MCQR v1 AnyData must be {} bytes, got {}",
                MCQR_ANYDATA_LEN,
                data.len()
            )));
        }
        let version = data[4];
        if version != MCQR_VERSION {
            return Err(WireError::InvalidPayload(format!(
                "unsupported MCQR version {}",
                version
            )));
        }
        let scheme = McqrScheme::from_u8(data[5])?;
        let mut pq_root = [0u8; 32];
        pq_root.copy_from_slice(&data[6..38]);
        let binding = Self::new(scheme, pq_root)?;
        Ok(Some(binding))
    }
}

/// Compute the deterministic 32-byte emergency claim digest signed by a holder's pure-hash
/// `HashMerkle` / `SLH-DSA` / `QSB` key (`HASH-ONLY-CRYPTO-RESILIENCE.md` §3.3), taking an
/// explicit canonical network tag (`"mainnet" | "testnet" | "signet" | "regtest"` — preserving
/// Signet vs Testnet domain separation).
pub fn mcqr_claim_digest_with_network_tag(
    network_tag_str: &str,
    sender_address: &str,
    cutoff_height: u32,
    new_pq_destination: &str,
) -> Result<[u8; 32], WireError> {
    let net = match network_tag_str.trim().to_ascii_lowercase().as_str() {
        "mainnet" | "main" => "mainnet",
        "testnet" | "test" => "testnet",
        "signet" => "signet",
        "regtest" => "regtest",
        other => {
            return Err(WireError::InvalidPayload(format!(
                "unknown MCQR network tag '{}' (expected mainnet, testnet, signet, or regtest)",
                other
            )))
        }
    };
    let sender = sender_address.trim();
    let dest = new_pq_destination.trim();
    if sender.is_empty() || sender.len() > 128 {
        return Err(WireError::InvalidAddress(
            "sender_address length out of range 1..=128".into(),
        ));
    }
    if dest.is_empty() || dest.len() > 256 {
        return Err(WireError::InvalidAddress(
            "new_pq_destination length out of range 1..=256".into(),
        ));
    }
    let mut h = Sha256::new();
    h.update(DOMAIN_MCQR_CLAIM);
    h.update(&(net.len() as u16).to_be_bytes());
    h.update(net.as_bytes());
    h.update(&(sender.len() as u16).to_be_bytes());
    h.update(sender.as_bytes());
    h.update(&cutoff_height.to_be_bytes());
    h.update(&(dest.len() as u16).to_be_bytes());
    h.update(dest.as_bytes());
    Ok(h.finalize())
}

/// Compute the deterministic 32-byte emergency claim digest for an [`Address`] [`Network`] enum.
/// For Signet claims (where addresses share `tb1`/`m`/`n`/`2` prefixes with Testnet), prefer
/// [`mcqr_claim_digest_with_network_tag`] with `"signet"`.
pub fn mcqr_claim_digest(
    network: Network,
    sender_address: &str,
    cutoff_height: u32,
    new_pq_destination: &str,
) -> Result<[u8; 32], WireError> {
    mcqr_claim_digest_with_network_tag(
        network_tag(network),
        sender_address,
        cutoff_height,
        new_pq_destination,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::sha256;
    use crate::script::{omni_class_c_script, MAX_OP_RETURN_RELAY};

    #[test]
    fn test_wots_plus_roundtrip_tamper_rejection_and_one_time_latch() {
        let sk_seed = sha256(b"wots-test-sk-seed");
        let pub_seed = sha256(b"wots-test-pub-seed");
        let msg = sha256(b"mastercoin-hash-only-message-1");

        assert!(WotsPlusSecretKey::from_seeds([0u8; 32], pub_seed, 0).is_err());

        let mut sk = WotsPlusSecretKey::from_seeds(sk_seed, pub_seed, 7).unwrap();
        assert!(format!("{:?}", sk).contains("[redacted]"));
        let pk = sk.public_key();
        let sig = sk.sign_once(&msg).unwrap();
        // Regression test (QA Finding 1): calling public_key() AFTER sign_once() zeroizes sk_seed
        // MUST still return the exact pre-sign public key rather than a zero-seed key!
        assert_eq!(sk.public_key(), pk);
        assert!(pk.verify(&msg, &sig));

        // Second sign_once call on the same one-time WOTS+ key MUST fail closed!
        assert!(sk.sign_once(&msg).is_err());

        // Serialization roundtrip
        let raw = sig.to_bytes();
        assert_eq!(raw.len(), WOTS_SIG_BYTES);
        let parsed = WotsPlusSignature::from_bytes(&raw).unwrap();
        assert!(pk.verify(&msg, &parsed));

        // Tampered message, tampered chain byte, or wrong leaf_index all fail verification
        let wrong_msg = sha256(b"mastercoin-hash-only-message-2");
        assert!(!pk.verify(&wrong_msg, &sig));

        let mut bad_sig = sig.clone();
        bad_sig.chains[33][15] ^= 0x01;
        assert!(!pk.verify(&msg, &bad_sig));

        let mut wrong_leaf_pk = pk;
        wrong_leaf_pk.leaf_index = 8;
        assert!(!wrong_leaf_pk.verify(&msg, &sig));
    }

    #[test]
    fn test_zeroizing_seed_from_hex_and_file_formats() {
        let mut raw_arr = [0x42u8; 32];
        let zs = ZeroizingSeed::from_mut_array(&mut raw_arr).unwrap();
        // Source buffer was scrubbed in place
        assert_eq!(raw_arr, [0u8; 32]);
        assert!(format!("{:?}", zs).contains("[redacted]"));

        let mut zero_arr = [0u8; 32];
        assert!(ZeroizingSeed::from_mut_array(&mut zero_arr).is_err());
        assert!(ZeroizingSeed::from_hex_str(&"00".repeat(32)).is_err());
        assert!(ZeroizingSeed::from_hex_str("deadbeef").is_err());

        let zs_hex = ZeroizingSeed::from_hex_str(&format!("  {} \n", "42".repeat(32))).unwrap();
        assert_eq!(zs_hex.as_bytes(), &[0x42u8; 32]);

        let tmp_dir = std::env::temp_dir();
        let pid = std::process::id();
        let raw_path = tmp_dir.join(format!("mc_pq_seed_raw_{}.bin", pid));
        let hex_path = tmp_dir.join(format!("mc_pq_seed_hex_{}.txt", pid));
        std::fs::write(&raw_path, [0x77u8; 32]).unwrap();
        std::fs::write(&hex_path, format!("{}\n", "77".repeat(32))).unwrap();

        let from_raw = ZeroizingSeed::from_file(&raw_path).unwrap();
        let from_hex = ZeroizingSeed::from_file(&hex_path).unwrap();
        let _ = std::fs::remove_file(&raw_path);
        let _ = std::fs::remove_file(&hex_path);

        let kp1 = HashMerkleKeypair::from_zeroizing_seed(&from_raw, 2).unwrap();
        let kp2 = HashMerkleKeypair::from_zeroizing_seed(&from_hex, 2).unwrap();
        assert_eq!(kp1.root(), kp2.root());
    }

    #[test]
    fn test_hash_merkle_many_time_signatures_and_exhaustion() {
        let seed = sha256(b"merkle-master-seed");
        assert!(HashMerkleKeypair::from_seed([0u8; 32], 2).is_err());
        assert!(HashMerkleKeypair::from_seed(seed, 0).is_err());
        assert!(HashMerkleKeypair::from_seed(seed, MAX_HASH_MERKLE_HEIGHT + 1).is_err());

        let mut kp = HashMerkleKeypair::from_seed(seed, 2).unwrap(); // 2^2 = 4 leaves
        let root = kp.root();
        assert_eq!(kp.max_signatures(), 4);
        assert_eq!(kp.remaining_signatures(), 4);

        for i in 0u8..4 {
            let m = sha256(&[b'M', i]);
            let sig = kp.sign_next(&m).unwrap();
            assert_eq!(sig.leaf_index, i as u32);
            assert!(verify_hash_merkle_signature(&root, &m, &sig));

            // Wire serialization roundtrip + exact spec byte size check
            let bytes = sig.to_bytes();
            assert_eq!(bytes.len(), 1 + 4 + 32 + WOTS_SIG_BYTES + 2 * 32);
            let decoded = HashMerkleSignature::from_bytes(&bytes).unwrap();
            assert!(verify_hash_merkle_signature(&root, &m, &decoded));

            let mut tampered_path = decoded.clone();
            tampered_path.auth_path[0][0] ^= 0x80;
            assert!(!verify_hash_merkle_signature(&root, &m, &tampered_path));

            let mut wrong_root = root;
            wrong_root[31] ^= 0x01;
            assert!(!verify_hash_merkle_signature(&wrong_root, &m, &decoded));
        }

        assert_eq!(kp.remaining_signatures(), 0);
        // 5th signature on height-2 tree MUST fail closed rather than reusing a WOTS+ leaf!
        assert!(kp.sign_next(&sha256(b"overflow")).is_err());
    }

    #[test]
    fn test_hash_commit_and_psk_hybrid_kdf_domain_separation() {
        let blind = sha256(b"blinding-256");
        let c = hash_commit_256(1, 500_0000_0000, &blind);
        assert!(verify_hash_commit_256(&c, 1, 500_0000_0000, &blind));
        assert!(!verify_hash_commit_256(&c, 2, 500_0000_0000, &blind));
        assert!(!verify_hash_commit_256(&c, 1, 500_0000_0001, &blind));

        let x25519_ss = [0x11u8; 32];
        let mlkem_ss = [0x22u8; 32];
        let psk = [0x33u8; 32];
        let k_no_psk = derive_psk_hybrid_key(&x25519_ss, &mlkem_ss, None, b"note-v2").unwrap();
        let k_with_psk =
            derive_psk_hybrid_key(&x25519_ss, &mlkem_ss, Some(&psk), b"note-v2").unwrap();
        let k_diff_ctx =
            derive_psk_hybrid_key(&x25519_ss, &mlkem_ss, Some(&psk), b"note-v3").unwrap();
        assert_ne!(k_no_psk, k_with_psk);
        assert_ne!(k_with_psk, k_diff_ctx);

        // Reject all-empty inputs, all-zero PSK, and oversized slices (> 65_536 bytes)
        assert!(derive_psk_hybrid_key(&[], &[], None, b"ctx").is_err());
        assert!(derive_psk_hybrid_key(&x25519_ss, &mlkem_ss, Some(&[0u8; 32]), b"ctx").is_err());
        let oversized = vec![0xaa; MAX_PSK_HYBRID_INPUT_LEN + 1];
        assert!(derive_psk_hybrid_key(&oversized, &mlkem_ss, None, b"ctx").is_err());
        assert!(derive_psk_hybrid_key(&x25519_ss, &oversized, None, b"ctx").is_err());
        assert!(derive_psk_hybrid_key(&x25519_ss, &mlkem_ss, None, &oversized).is_err());
    }

    #[test]
    fn test_mcqr_anydata_codec_class_c_fit_and_claim_digest() {
        let root = sha256(b"pq-merkle-root");
        assert!(McqrBinding::new(McqrScheme::HashMerkleWotsSha256, [0u8; 32]).is_err());

        let binding = McqrBinding::new(McqrScheme::HashMerkleWotsSha256, root).unwrap();
        let payload = binding.to_omni_payload().unwrap();
        let encoded = payload.encode();
        // 4B Type 200 header + 38B MCQR = 42B payload -> 48B Class C OP_RETURN (< 83B relay cap!)
        assert_eq!(encoded.len(), 42);
        let script = omni_class_c_script(&encoded, false).unwrap();
        assert!(script.len() <= MAX_OP_RETURN_RELAY);

        if let OmniPayload::AnyData { data } = OmniPayload::decode(&encoded).unwrap() {
            let parsed = McqrBinding::try_decode_anydata(&data).unwrap().unwrap();
            assert_eq!(parsed, binding);
        } else {
            panic!("expected AnyData");
        }

        // Unrelated AnyData (e.g. MCVT voting) returns Ok(None)
        assert_eq!(
            McqrBinding::try_decode_anydata(b"MCVT\x01\x02trailing").unwrap(),
            None
        );
        // Corrupted MCQR version / trailing bytes fail closed
        let mut bad = binding.encode_anydata_bytes().unwrap().to_vec();
        bad[4] = 99;
        assert!(McqrBinding::try_decode_anydata(&bad).is_err());
        let mut trailing = binding.encode_anydata_bytes().unwrap().to_vec();
        trailing.push(0x00);
        assert!(McqrBinding::try_decode_anydata(&trailing).is_err());

        // Claim digest domain separation (including Signet vs Testnet!)
        let d1 = mcqr_claim_digest(
            Network::Mainnet,
            "1BitcoinEaterAddressDontSendf59kuE",
            950_000,
            "qs1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq3p7x3v",
        )
        .unwrap();
        let d2 = mcqr_claim_digest(
            Network::Testnet,
            "1BitcoinEaterAddressDontSendf59kuE",
            950_000,
            "qs1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq3p7x3v",
        )
        .unwrap();
        let d_signet = mcqr_claim_digest_with_network_tag(
            "signet",
            "1BitcoinEaterAddressDontSendf59kuE",
            950_000,
            "qs1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq3p7x3v",
        )
        .unwrap();
        assert_ne!(d1, d2);
        assert_ne!(d2, d_signet);
        assert!(mcqr_claim_digest_with_network_tag("bogusnet", "1A", 1, "qs1a").is_err());
    }
}
