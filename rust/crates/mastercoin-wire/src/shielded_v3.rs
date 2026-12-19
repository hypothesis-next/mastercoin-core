//! Pure-hash (`SHA-256` / `HMAC-SHA256` / `WOTS+-SHA256`) `shielded v3` cryptographic primitives.
//!
//! Implements the post-algebraic `shielded v3` foundation specified in
//! `doc/mastercoin/HASH-ONLY-CRYPTO-RESILIENCE.md` §4.2:
//! - **Zero elliptic curves, zero RSA, zero structured lattices** — security reduces strictly to
//!   `SHA-256` collision/second-preimage resistance and `HMAC-SHA256` PRF/preimage security
//!   (128-bit Grover post-quantum bound).
//! - **[`NoteOpeningV3`]** (`Drop`-zeroized blinding entropy): commits to `(asset_id, amount,
//!   owner_pq_root, prf_seed_hash, blinding)` via `SHA256("Mastercoin:NoteCommit:v3\0" || ...)`.
//!   Committing the domain-separated hash of the owner's nullifier PRF seed binds the seed to
//!   the note, so a note cannot be re-spent under fresh seeds for fresh nullifiers; it also
//!   eliminates the Tier-2/Tier-3 Pedersen discrete-log supply-forgery vector (`log_G(H_asset)`).
//! - **[`derive_nullifier_v3`]**: domain-separated `HMAC-SHA256` PRF binding the owner's dedicated
//!   nullifier PRF seed, the 32-byte note commitment, and the 32-bit tree leaf position. The seed
//!   is only meaningful because [`ShieldedV3Bundle::verify_with_openings`] checks it against the
//!   `prf_seed_hash` committed in the note (see [`prf_seed_hash_v3`]).
//! - **[`NoteMerkleFrontierV3`], [`SparseNoteTreeV3`], and [`NoteMerkleProofV3`]**: depth-20
//!   (`1,048,576`-note) append-only binary Merkle tree with strict leaf/empty/level domain
//!   separation and a `640`-byte $O(\text{depth})$ incremental frontier.
//! - **[`ShieldedV3Bundle`]**: cross-network-replay-protected (`network_id`), pure-`SHA-256`
//!   `HashMerkleSignature`-authorized transfer bundle enforcing Merkle inclusion, intra-bundle
//!   nullifier uniqueness, intra-bundle WOTS+ `(owner_pq_root, leaf_index)` uniqueness, and
//!   `i64::MAX`-bounded value conservation. Cross-bundle guarantees are settlement-layer duties,
//!   not bundle-local ones: see [`ShieldedV3Bundle::verify_public_authorization`].

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};

use crate::error::WireError;
use crate::hash::{hmac_sha256, sha256};
use crate::pq_hash::{
    ct_eq_32, verify_hash_merkle_signature, HashMerkleSignature, ZeroizingSeed,
};
use crate::Network;

/// Fixed binary Merkle tree height for `shielded v3` note commitments (`2^20 = 1,048,576` leaves).
pub const SHIELDED_V3_MERKLE_DEPTH: usize = 20;

/// Maximum leaves addressable in a single `shielded v3` epoch commitment tree (`1,048,576`).
pub const MAX_SHIELDED_V3_TREE_LEAVES: u32 = 1u32 << SHIELDED_V3_MERKLE_DEPTH;

/// Maximum leaves retained in an in-memory [`SparseNoteTreeV3`] witness generator.
pub const MAX_SPARSE_TREE_LEAVES: u32 = 16_384;

/// Maximum Omni/Mastercoin indivisible token quantity (`i64::MAX = 9,223,372,036,854,775,807`).
pub const MAX_SHIELDED_V3_AMOUNT: u64 = i64::MAX as u64;

/// Fixed serialized byte length of a [`NoteMerkleProofV3`] (`4 + 32 + 20 * 32 = 676` bytes).
pub const NOTE_MERKLE_PROOF_V3_BYTES: usize = 4 + 32 + SHIELDED_V3_MERKLE_DEPTH * 32;

/// Maximum shielded note inputs permitted in a single [`ShieldedV3Bundle`].
pub const MAX_SHIELDED_V3_INPUTS: usize = 8;

/// Maximum shielded note outputs permitted in a single [`ShieldedV3Bundle`].
pub const MAX_SHIELDED_V3_OUTPUTS: usize = 8;

/// Wire version byte for `shielded v3` bundles.
pub const SHIELDED_V3_VERSION: u8 = 3;

const DOMAIN_NOTE_COMMIT_V3: &[u8] = b"Mastercoin:NoteCommit:v3\0";
const DOMAIN_PRF_SEED_HASH_V3: &[u8] = b"Mastercoin:ShieldedV3:PrfSeedHash:v1\0";
const DOMAIN_NULLIFIER_PRF_SEED_V3: &[u8] = b"Mastercoin:ShieldedV3:NullifierPrfKey:v1";
const DOMAIN_NULLIFIER_V3: &[u8] = b"Mastercoin:Nullifier:v3";
const DOMAIN_EMPTY_LEAF_V3: &[u8] = b"Mastercoin:ShieldedV3:EmptyLeaf:v1\0";
const DOMAIN_NOTE_LEAF_V3: &[u8] = b"Mastercoin:ShieldedV3:NoteLeaf:v1\0";
const DOMAIN_MERKLE_NODE_V3: &[u8] = b"Mastercoin:ShieldedV3:Node:v1\0";
const DOMAIN_BUNDLE_SIGHASH_V3: &[u8] = b"Mastercoin:ShieldedV3:BundleSighash:v1\0";

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, uniquely borrowed mutable reference.
        unsafe { ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Explicit 1-byte network discriminator for `shielded v3` bundle sighashes (distinguishing
/// `Signet` from `Testnet` even though Bitcoin Base58 shares version bytes across both).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ShieldedV3Network {
    Mainnet = 0,
    Testnet = 1,
    Signet = 2,
    Regtest = 3,
}

impl ShieldedV3Network {
    pub fn from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            0 => Ok(Self::Mainnet),
            1 => Ok(Self::Testnet),
            2 => Ok(Self::Signet),
            3 => Ok(Self::Regtest),
            other => Err(WireError::InvalidPayload(format!(
                "unknown ShieldedV3Network id {}",
                other
            ))),
        }
    }

    pub fn from_wire_network(net: Network) -> Self {
        match net {
            Network::Mainnet => Self::Mainnet,
            Network::Testnet => Self::Testnet,
            Network::Regtest => Self::Regtest,
        }
    }
}

/// Secret note opening for a pure-hash `shielded v3` note commitment.
///
/// Zeroizes `blinding` and `amount` via volatile writes on `Drop` and redacts `blinding` in `Debug`.
/// `prf_seed_hash` is [`prf_seed_hash_v3`] of the owner's nullifier PRF seed: committing it binds
/// the seed to the note, so settlement can refuse a spend that presents any other seed.
#[derive(Clone)]
pub struct NoteOpeningV3 {
    pub asset_id: u32,
    pub amount: u64,
    pub owner_pq_root: [u8; 32],
    pub prf_seed_hash: [u8; 32],
    blinding: [u8; 32],
}

impl Drop for NoteOpeningV3 {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.blinding);
        // SAFETY: `&mut self.amount` is valid and aligned for `u64`.
        unsafe { ptr::write_volatile(&mut self.amount, 0) };
        compiler_fence(Ordering::SeqCst);
    }
}

impl fmt::Debug for NoteOpeningV3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoteOpeningV3")
            .field("asset_id", &self.asset_id)
            .field("amount", &self.amount)
            .field("owner_pq_root", &self.owner_pq_root)
            .field("prf_seed_hash", &self.prf_seed_hash)
            .field("blinding", &"[redacted]")
            .finish()
    }
}

impl NoteOpeningV3 {
    /// Construct a validated `shielded v3` note opening, scrubbing `blinding` on any error.
    ///
    /// `prf_seed_hash` must be [`prf_seed_hash_v3`] of the owner's nullifier PRF seed; it is
    /// committed in [`Self::commitment`] and re-checked at spend time, binding the seed to the note.
    pub fn new(
        asset_id: u32,
        amount: u64,
        owner_pq_root: [u8; 32],
        prf_seed_hash: [u8; 32],
        mut blinding: [u8; 32],
    ) -> Result<Self, WireError> {
        if asset_id == 0 {
            zeroize_bytes(&mut blinding);
            return Err(WireError::InvalidPayload(
                "NoteOpeningV3 asset_id must be non-zero".into(),
            ));
        }
        if amount > MAX_SHIELDED_V3_AMOUNT {
            zeroize_bytes(&mut blinding);
            return Err(WireError::InvalidPayload(format!(
                "NoteOpeningV3 amount {} exceeds MAX_INT_8_BYTES ({})",
                amount, MAX_SHIELDED_V3_AMOUNT
            )));
        }
        if ct_eq_32(&owner_pq_root, &[0u8; 32]) {
            zeroize_bytes(&mut blinding);
            return Err(WireError::InvalidPayload(
                "NoteOpeningV3 owner_pq_root must not be all-zero".into(),
            ));
        }
        if ct_eq_32(&prf_seed_hash, &[0u8; 32]) {
            zeroize_bytes(&mut blinding);
            return Err(WireError::InvalidPayload(
                "NoteOpeningV3 prf_seed_hash must not be all-zero".into(),
            ));
        }
        if ct_eq_32(&blinding, &[0u8; 32]) {
            zeroize_bytes(&mut blinding);
            return Err(WireError::InvalidPayload(
                "NoteOpeningV3 256-bit blinding randomness must not be all-zero".into(),
            ));
        }
        Ok(Self {
            asset_id,
            amount,
            owner_pq_root,
            prf_seed_hash,
            blinding,
        })
    }

    pub fn blinding_bytes(&self) -> &[u8; 32] {
        &self.blinding
    }

    pub fn validate(&self) -> Result<(), WireError> {
        if self.asset_id == 0 {
            return Err(WireError::InvalidPayload(
                "NoteOpeningV3 asset_id must be non-zero".into(),
            ));
        }
        if self.amount > MAX_SHIELDED_V3_AMOUNT {
            return Err(WireError::InvalidPayload(format!(
                "NoteOpeningV3 amount {} exceeds MAX_INT_8_BYTES ({})",
                self.amount, MAX_SHIELDED_V3_AMOUNT
            )));
        }
        if ct_eq_32(&self.owner_pq_root, &[0u8; 32]) {
            return Err(WireError::InvalidPayload(
                "NoteOpeningV3 owner_pq_root must not be all-zero".into(),
            ));
        }
        if ct_eq_32(&self.prf_seed_hash, &[0u8; 32]) {
            return Err(WireError::InvalidPayload(
                "NoteOpeningV3 prf_seed_hash must not be all-zero".into(),
            ));
        }
        if ct_eq_32(&self.blinding, &[0u8; 32]) {
            return Err(WireError::InvalidPayload(
                "NoteOpeningV3 blinding must not be all-zero".into(),
            ));
        }
        Ok(())
    }

    /// Compute `SHA256("Mastercoin:NoteCommit:v3\0" || asset_id_u32_be || amount_u64_be || owner_pq_root_32 || prf_seed_hash_32 || blinding_32)`.
    pub fn commitment(&self) -> Result<[u8; 32], WireError> {
        self.validate()?;
        let d_len = DOMAIN_NOTE_COMMIT_V3.len();
        let mut buf = [0u8; DOMAIN_NOTE_COMMIT_V3.len() + 4 + 8 + 32 + 32 + 32];
        buf[..d_len].copy_from_slice(DOMAIN_NOTE_COMMIT_V3);
        buf[d_len..d_len + 4].copy_from_slice(&self.asset_id.to_be_bytes());
        buf[d_len + 4..d_len + 12].copy_from_slice(&self.amount.to_be_bytes());
        buf[d_len + 12..d_len + 44].copy_from_slice(&self.owner_pq_root);
        buf[d_len + 44..d_len + 76].copy_from_slice(&self.prf_seed_hash);
        buf[d_len + 76..d_len + 108].copy_from_slice(&self.blinding);
        let out = sha256(&buf);
        zeroize_bytes(&mut buf);
        Ok(out)
    }

    /// Constant-time verification that `self` opens `expected_commitment`.
    pub fn verify_commitment(&self, expected_commitment: &[u8; 32]) -> Result<bool, WireError> {
        let actual = self.commitment()?;
        Ok(ct_eq_32(&actual, expected_commitment))
    }
}

/// Deterministically derive a domain-separated 32-byte nullifier PRF seed from an owner's
/// `HashMerkle` master seed so WOTS+ chain keys and nullifier PRF keys remain independent.
pub fn derive_nullifier_prf_seed(
    pq_master_seed: &ZeroizingSeed,
) -> Result<ZeroizingSeed, WireError> {
    let raw = hmac_sha256(pq_master_seed.as_bytes(), DOMAIN_NULLIFIER_PRF_SEED_V3);
    let mut raw = raw;
    ZeroizingSeed::from_mut_array(&mut raw)
}

/// Domain-separated hash of an owner's nullifier PRF seed, committed in every
/// [`NoteOpeningV3`] so the spend-time seed is bound to the note it claims to open:
/// `SHA256("Mastercoin:ShieldedV3:PrfSeedHash:v1\0" || nullifier_prf_seed_32)`.
pub fn prf_seed_hash_v3(nullifier_prf_seed: &ZeroizingSeed) -> [u8; 32] {
    let d_len = DOMAIN_PRF_SEED_HASH_V3.len();
    let mut buf = [0u8; DOMAIN_PRF_SEED_HASH_V3.len() + 32];
    buf[..d_len].copy_from_slice(DOMAIN_PRF_SEED_HASH_V3);
    buf[d_len..d_len + 32].copy_from_slice(nullifier_prf_seed.as_bytes());
    let out = sha256(&buf);
    zeroize_bytes(&mut buf);
    out
}

/// Single-use L1 funding reference (`txid:vout`) for a `shielded v3` public deposit.
///
/// A bundle with a non-zero `public_deposit_amount` must carry the [`L1DepositId`] of the L1
/// output that funds it; settlement records each accepted id and refuses any later bundle
/// that references the same one, so a deposit-only bundle cannot settle twice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct L1DepositId {
    pub txid: [u8; 32],
    pub vout: u32,
}

/// Compute the deterministic `shielded v3` nullifier:
/// `HMAC-SHA256(key = "Mastercoin:Nullifier:v3", msg = nullifier_prf_seed_32 || note_commitment_32 || leaf_position_u32_be)`.
pub fn derive_nullifier_v3(
    nullifier_prf_seed: &ZeroizingSeed,
    note_commitment: &[u8; 32],
    leaf_position: u32,
) -> Result<[u8; 32], WireError> {
    if ct_eq_32(note_commitment, &[0u8; 32]) {
        return Err(WireError::InvalidPayload(
            "derive_nullifier_v3: note_commitment must not be all-zero".into(),
        ));
    }
    if leaf_position >= MAX_SHIELDED_V3_TREE_LEAVES {
        return Err(WireError::InvalidPayload(format!(
            "derive_nullifier_v3: leaf_position {} >= tree capacity {}",
            leaf_position, MAX_SHIELDED_V3_TREE_LEAVES
        )));
    }
    let mut msg = [0u8; 32 + 32 + 4];
    msg[0..32].copy_from_slice(nullifier_prf_seed.as_bytes());
    msg[32..64].copy_from_slice(note_commitment);
    msg[64..68].copy_from_slice(&leaf_position.to_be_bytes());
    let nf = hmac_sha256(DOMAIN_NULLIFIER_V3, &msg);
    zeroize_bytes(&mut msg);
    Ok(nf)
}

/// Domain-separated hash of an unpopulated leaf slot in the `shielded v3` commitment tree.
pub fn empty_leaf_hash_v3() -> [u8; 32] {
    sha256(DOMAIN_EMPTY_LEAF_V3)
}

/// Domain-separated hash of a populated note commitment leaf at `leaf_position`.
pub fn note_leaf_hash_v3(leaf_position: u32, note_commitment: &[u8; 32]) -> [u8; 32] {
    let d_len = DOMAIN_NOTE_LEAF_V3.len();
    let mut buf = [0u8; DOMAIN_NOTE_LEAF_V3.len() + 4 + 32];
    buf[..d_len].copy_from_slice(DOMAIN_NOTE_LEAF_V3);
    buf[d_len..d_len + 4].copy_from_slice(&leaf_position.to_be_bytes());
    buf[d_len + 4..d_len + 36].copy_from_slice(note_commitment);
    sha256(&buf)
}

/// Domain-separated internal parent hash at `level in 0..SHIELDED_V3_MERKLE_DEPTH` (`0` = above leaves).
pub fn merkle_node_hash_v3(level: u8, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let d_len = DOMAIN_MERKLE_NODE_V3.len();
    let mut buf = [0u8; DOMAIN_MERKLE_NODE_V3.len() + 1 + 32 + 32];
    buf[..d_len].copy_from_slice(DOMAIN_MERKLE_NODE_V3);
    buf[d_len] = level;
    buf[d_len + 1..d_len + 33].copy_from_slice(left);
    buf[d_len + 33..d_len + 65].copy_from_slice(right);
    sha256(&buf)
}

/// Precompute empty subtree hashes for `levels 0..=SHIELDED_V3_MERKLE_DEPTH`
/// (`empty[0]` = empty leaf, `empty[SHIELDED_V3_MERKLE_DEPTH]` = empty tree root).
pub fn precompute_empty_subtree_hashes_v3() -> [[u8; 32]; SHIELDED_V3_MERKLE_DEPTH + 1] {
    let mut empty = [[0u8; 32]; SHIELDED_V3_MERKLE_DEPTH + 1];
    empty[0] = empty_leaf_hash_v3();
    for lvl in 0..SHIELDED_V3_MERKLE_DEPTH {
        let child = empty[lvl];
        empty[lvl + 1] = merkle_node_hash_v3(lvl as u8, &child, &child);
    }
    empty
}

/// $O(\text{depth})$ (`640`-byte frontier) incremental commitment Merkle tree for `shielded v3`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteMerkleFrontierV3 {
    count: u32,
    frontier: [[u8; 32]; SHIELDED_V3_MERKLE_DEPTH],
    empty_hashes: [[u8; 32]; SHIELDED_V3_MERKLE_DEPTH + 1],
    current_root: [u8; 32],
}

impl Default for NoteMerkleFrontierV3 {
    fn default() -> Self {
        Self::new()
    }
}

impl NoteMerkleFrontierV3 {
    pub fn new() -> Self {
        let empty_hashes = precompute_empty_subtree_hashes_v3();
        let current_root = empty_hashes[SHIELDED_V3_MERKLE_DEPTH];
        Self {
            count: 0,
            frontier: [[0u8; 32]; SHIELDED_V3_MERKLE_DEPTH],
            empty_hashes,
            current_root,
        }
    }

    pub fn len(&self) -> u32 {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn root(&self) -> [u8; 32] {
        self.current_root
    }

    /// Append a non-zero 32-byte `note_commitment`, returning `(leaf_position, new_root)`.
    pub fn append(&mut self, note_commitment: [u8; 32]) -> Result<(u32, [u8; 32]), WireError> {
        if ct_eq_32(&note_commitment, &[0u8; 32]) {
            return Err(WireError::InvalidPayload(
                "NoteMerkleFrontierV3::append: note_commitment must not be all-zero".into(),
            ));
        }
        if self.count >= MAX_SHIELDED_V3_TREE_LEAVES {
            return Err(WireError::InvalidPayload(format!(
                "NoteMerkleFrontierV3 full ({} leaves)",
                MAX_SHIELDED_V3_TREE_LEAVES
            )));
        }
        let pos = self.count;
        let mut cur = note_leaf_hash_v3(pos, &note_commitment);
        let mut idx = pos;
        for lvl in 0..SHIELDED_V3_MERKLE_DEPTH {
            if (idx & 1) == 0 {
                self.frontier[lvl] = cur;
                cur = merkle_node_hash_v3(lvl as u8, &cur, &self.empty_hashes[lvl]);
            } else {
                cur = merkle_node_hash_v3(lvl as u8, &self.frontier[lvl], &cur);
            }
            idx >>= 1;
        }
        self.count = pos + 1;
        self.current_root = cur;
        Ok((pos, cur))
    }
}

/// Fixed-size (`676`-byte) pure-`SHA-256` Merkle inclusion proof for a `shielded v3` note commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteMerkleProofV3 {
    pub leaf_position: u32,
    pub note_commitment: [u8; 32],
    pub siblings: [[u8; 32]; SHIELDED_V3_MERKLE_DEPTH],
}

impl NoteMerkleProofV3 {
    pub fn to_bytes(&self) -> [u8; NOTE_MERKLE_PROOF_V3_BYTES] {
        let mut out = [0u8; NOTE_MERKLE_PROOF_V3_BYTES];
        out[0..4].copy_from_slice(&self.leaf_position.to_be_bytes());
        out[4..36].copy_from_slice(&self.note_commitment);
        for (lvl, sib) in self.siblings.iter().enumerate() {
            let off = 36 + lvl * 32;
            out[off..off + 32].copy_from_slice(sib);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() != NOTE_MERKLE_PROOF_V3_BYTES {
            return Err(WireError::InvalidPayload(format!(
                "NoteMerkleProofV3 expected {} bytes, got {}",
                NOTE_MERKLE_PROOF_V3_BYTES,
                bytes.len()
            )));
        }
        let leaf_position = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if leaf_position >= MAX_SHIELDED_V3_TREE_LEAVES {
            return Err(WireError::InvalidPayload(format!(
                "NoteMerkleProofV3 leaf_position {} >= {}",
                leaf_position, MAX_SHIELDED_V3_TREE_LEAVES
            )));
        }
        let mut note_commitment = [0u8; 32];
        note_commitment.copy_from_slice(&bytes[4..36]);
        if ct_eq_32(&note_commitment, &[0u8; 32]) {
            return Err(WireError::InvalidPayload(
                "NoteMerkleProofV3 note_commitment must not be all-zero".into(),
            ));
        }
        let mut siblings = [[0u8; 32]; SHIELDED_V3_MERKLE_DEPTH];
        for (lvl, slot) in siblings.iter_mut().enumerate() {
            let off = 36 + lvl * 32;
            slot.copy_from_slice(&bytes[off..off + 32]);
        }
        Ok(Self {
            leaf_position,
            note_commitment,
            siblings,
        })
    }

    /// Recompute the implied depth-20 Merkle root from `(leaf_position, note_commitment, siblings)`.
    pub fn implied_root(&self) -> Result<[u8; 32], WireError> {
        if self.leaf_position >= MAX_SHIELDED_V3_TREE_LEAVES {
            return Err(WireError::InvalidPayload(format!(
                "NoteMerkleProofV3 leaf_position {} >= {}",
                self.leaf_position, MAX_SHIELDED_V3_TREE_LEAVES
            )));
        }
        if ct_eq_32(&self.note_commitment, &[0u8; 32]) {
            return Err(WireError::InvalidPayload(
                "NoteMerkleProofV3 note_commitment must not be all-zero".into(),
            ));
        }
        let mut cur = note_leaf_hash_v3(self.leaf_position, &self.note_commitment);
        let mut idx = self.leaf_position;
        for lvl in 0..SHIELDED_V3_MERKLE_DEPTH {
            if (idx & 1) == 0 {
                cur = merkle_node_hash_v3(lvl as u8, &cur, &self.siblings[lvl]);
            } else {
                cur = merkle_node_hash_v3(lvl as u8, &self.siblings[lvl], &cur);
            }
            idx >>= 1;
        }
        Ok(cur)
    }

    /// Constant-time check that `self` proves inclusion under `expected_anchor_root`.
    pub fn verify(&self, expected_anchor_root: &[u8; 32]) -> Result<bool, WireError> {
        if ct_eq_32(expected_anchor_root, &[0u8; 32]) {
            return Err(WireError::InvalidPayload(
                "NoteMerkleProofV3 expected_anchor_root must not be all-zero".into(),
            ));
        }
        let root = self.implied_root()?;
        Ok(ct_eq_32(&root, expected_anchor_root))
    }
}

/// Bounded sparse depth-20 commitment tree storing only populated nodes (up to
/// [`MAX_SPARSE_TREE_LEAVES`]) so wallets and verifiers can generate [`NoteMerkleProofV3`]
/// witnesses for any appended leaf without allocating $2^{20}$ hashes.
#[derive(Clone, Debug)]
pub struct SparseNoteTreeV3 {
    count: u32,
    commitments: Vec<[u8; 32]>,
    nodes: HashMap<(u8, u32), [u8; 32]>,
    empty_hashes: [[u8; 32]; SHIELDED_V3_MERKLE_DEPTH + 1],
}

impl Default for SparseNoteTreeV3 {
    fn default() -> Self {
        Self::new()
    }
}

impl SparseNoteTreeV3 {
    pub fn new() -> Self {
        Self {
            count: 0,
            commitments: Vec::new(),
            nodes: HashMap::new(),
            empty_hashes: precompute_empty_subtree_hashes_v3(),
        }
    }

    pub fn len(&self) -> u32 {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn root(&self) -> [u8; 32] {
        self.node_at(SHIELDED_V3_MERKLE_DEPTH as u8, 0)
    }

    fn node_at(&self, level: u8, index: u32) -> [u8; 32] {
        self.nodes
            .get(&(level, index))
            .copied()
            .unwrap_or(self.empty_hashes[level as usize])
    }

    pub fn append(&mut self, note_commitment: [u8; 32]) -> Result<(u32, [u8; 32]), WireError> {
        if ct_eq_32(&note_commitment, &[0u8; 32]) {
            return Err(WireError::InvalidPayload(
                "SparseNoteTreeV3::append: note_commitment must not be all-zero".into(),
            ));
        }
        if self.count >= MAX_SPARSE_TREE_LEAVES {
            return Err(WireError::InvalidPayload(format!(
                "SparseNoteTreeV3 witness store cap ({}) reached",
                MAX_SPARSE_TREE_LEAVES
            )));
        }
        let pos = self.count;
        self.commitments.push(note_commitment);
        let mut cur = note_leaf_hash_v3(pos, &note_commitment);
        let mut idx = pos;
        self.nodes.insert((0, pos), cur);
        for lvl in 0..SHIELDED_V3_MERKLE_DEPTH {
            let sib_idx = idx ^ 1;
            let sib = self.node_at(lvl as u8, sib_idx);
            cur = if (idx & 1) == 0 {
                merkle_node_hash_v3(lvl as u8, &cur, &sib)
            } else {
                merkle_node_hash_v3(lvl as u8, &sib, &cur)
            };
            idx >>= 1;
            self.nodes.insert(((lvl + 1) as u8, idx), cur);
        }
        self.count = pos + 1;
        Ok((pos, cur))
    }

    pub fn prove(&self, leaf_position: u32) -> Result<NoteMerkleProofV3, WireError> {
        if leaf_position >= self.count {
            return Err(WireError::InvalidPayload(format!(
                "SparseNoteTreeV3::prove: leaf_position {} >= current count {}",
                leaf_position, self.count
            )));
        }
        let note_commitment = self.commitments[leaf_position as usize];
        let mut siblings = [[0u8; 32]; SHIELDED_V3_MERKLE_DEPTH];
        let mut idx = leaf_position;
        for (lvl, slot) in siblings.iter_mut().enumerate() {
            *slot = self.node_at(lvl as u8, idx ^ 1);
            idx >>= 1;
        }
        Ok(NoteMerkleProofV3 {
            leaf_position,
            note_commitment,
            siblings,
        })
    }
}

/// Pure-hash (`WOTS+-SHA256` / `HashMerkleSignature`) authorized input inside a [`ShieldedV3Bundle`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShieldedV3AuthorizedInput {
    pub merkle_proof: NoteMerkleProofV3,
    pub nullifier: [u8; 32],
    pub owner_pq_root: [u8; 32],
    pub pq_signature: HashMerkleSignature,
}

/// Post-algebraic `shielded v3` transfer bundle binding Merkle inclusion, nullifiers, pure-`SHA-256`
/// `HashMerkleSignature` spend authorization, cross-network replay protection, and public L1 flow.
///
/// `l1_deposit_id` is `Some` exactly when `public_deposit_amount` is non-zero: it names the
/// single-use L1 output funding the deposit, and is covered by [`Self::sighash`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShieldedV3Bundle {
    pub version: u8,
    pub network: ShieldedV3Network,
    pub asset_id: u32,
    pub anchor_root: [u8; 32],
    pub inputs: Vec<ShieldedV3AuthorizedInput>,
    pub output_commitments: Vec<[u8; 32]>,
    pub public_deposit_amount: u64,
    pub public_withdraw_amount: u64,
    pub public_binding_context: [u8; 32],
    pub l1_deposit_id: Option<L1DepositId>,
}

impl ShieldedV3Bundle {
    /// Validate structural bounds, non-zero commitments/roots, intra-bundle nullifier & leaf
    /// uniqueness, and intra-bundle WOTS+ `(owner_pq_root, pq_signature.leaf_index)` uniqueness.
    pub fn validate_structure(&self) -> Result<(), WireError> {
        if self.version != SHIELDED_V3_VERSION {
            return Err(WireError::InvalidPayload(format!(
                "unsupported ShieldedV3Bundle version {} (expected {})",
                self.version, SHIELDED_V3_VERSION
            )));
        }
        if self.asset_id == 0 {
            return Err(WireError::InvalidPayload(
                "ShieldedV3Bundle asset_id must be non-zero".into(),
            ));
        }
        if self.inputs.len() > MAX_SHIELDED_V3_INPUTS {
            return Err(WireError::InvalidPayload(format!(
                "ShieldedV3Bundle input count {} exceeds max {}",
                self.inputs.len(),
                MAX_SHIELDED_V3_INPUTS
            )));
        }
        if self.output_commitments.len() > MAX_SHIELDED_V3_OUTPUTS {
            return Err(WireError::InvalidPayload(format!(
                "ShieldedV3Bundle output count {} exceeds max {}",
                self.output_commitments.len(),
                MAX_SHIELDED_V3_OUTPUTS
            )));
        }
        if self.inputs.is_empty() && self.public_deposit_amount == 0 {
            return Err(WireError::InvalidPayload(
                "ShieldedV3Bundle must have at least one shielded input or non-zero public_deposit_amount"
                    .into(),
            ));
        }
        if self.output_commitments.is_empty() && self.public_withdraw_amount == 0 {
            return Err(WireError::InvalidPayload(
                "ShieldedV3Bundle must have at least one shielded output or non-zero public_withdraw_amount"
                    .into(),
            ));
        }
        if self.public_deposit_amount > MAX_SHIELDED_V3_AMOUNT
            || self.public_withdraw_amount > MAX_SHIELDED_V3_AMOUNT
        {
            return Err(WireError::InvalidPayload(
                "ShieldedV3Bundle public deposit/withdraw exceeds MAX_INT_8_BYTES".into(),
            ));
        }
        if self.public_deposit_amount > 0 && self.l1_deposit_id.is_none() {
            return Err(WireError::InvalidPayload(
                "ShieldedV3Bundle with non-zero public_deposit_amount must reference its single-use L1DepositId"
                    .into(),
            ));
        }
        if self.public_deposit_amount == 0 && self.l1_deposit_id.is_some() {
            return Err(WireError::InvalidPayload(
                "ShieldedV3Bundle l1_deposit_id must be None when public_deposit_amount is zero"
                    .into(),
            ));
        }
        if !self.inputs.is_empty() && ct_eq_32(&self.anchor_root, &[0u8; 32]) {
            return Err(WireError::InvalidPayload(
                "ShieldedV3Bundle anchor_root must not be all-zero when spending shielded inputs"
                    .into(),
            ));
        }

        let mut seen_nullifiers: BTreeSet<[u8; 32]> = BTreeSet::new();
        let mut seen_leaf_positions: BTreeSet<u32> = BTreeSet::new();
        let mut seen_wots_leaves: BTreeSet<([u8; 32], u32)> = BTreeSet::new();
        for (idx, inp) in self.inputs.iter().enumerate() {
            if ct_eq_32(&inp.nullifier, &[0u8; 32]) {
                return Err(WireError::InvalidPayload(format!(
                    "ShieldedV3Bundle input[{}] nullifier must not be all-zero",
                    idx
                )));
            }
            if ct_eq_32(&inp.owner_pq_root, &[0u8; 32]) {
                return Err(WireError::InvalidPayload(format!(
                    "ShieldedV3Bundle input[{}] owner_pq_root must not be all-zero",
                    idx
                )));
            }
            if !seen_nullifiers.insert(inp.nullifier) {
                return Err(WireError::InvalidPayload(format!(
                    "ShieldedV3Bundle duplicate nullifier at input[{}]",
                    idx
                )));
            }
            if !seen_leaf_positions.insert(inp.merkle_proof.leaf_position) {
                return Err(WireError::InvalidPayload(format!(
                    "ShieldedV3Bundle duplicate leaf_position {} at input[{}]",
                    inp.merkle_proof.leaf_position, idx
                )));
            }
            if !seen_wots_leaves.insert((inp.owner_pq_root, inp.pq_signature.leaf_index)) {
                return Err(WireError::InvalidPayload(format!(
                    "ShieldedV3Bundle WOTS+ one-time leaf_index {} reused on same owner_pq_root at input[{}]",
                    inp.pq_signature.leaf_index, idx
                )));
            }
        }

        for (idx, out_c) in self.output_commitments.iter().enumerate() {
            if ct_eq_32(out_c, &[0u8; 32]) {
                return Err(WireError::InvalidPayload(format!(
                    "ShieldedV3Bundle output_commitments[{}] must not be all-zero",
                    idx
                )));
            }
        }
        Ok(())
    }

    /// Deterministic domain-separated bundle digest signed by every input's `HashMerkleSignature`.
    pub fn sighash(&self) -> Result<[u8; 32], WireError> {
        self.validate_structure()?;
        let mut preimage = Vec::with_capacity(
            DOMAIN_BUNDLE_SIGHASH_V3.len()
                + 64
                + 1
                + 36
                + self.inputs.len() * 100
                + self.output_commitments.len() * 32,
        );
        preimage.extend_from_slice(DOMAIN_BUNDLE_SIGHASH_V3);
        preimage.push(self.version);
        preimage.push(self.network as u8);
        preimage.extend_from_slice(&self.asset_id.to_be_bytes());
        preimage.extend_from_slice(&self.anchor_root);
        preimage.extend_from_slice(&(self.inputs.len() as u16).to_be_bytes());
        for inp in &self.inputs {
            preimage.extend_from_slice(&inp.merkle_proof.leaf_position.to_be_bytes());
            preimage.extend_from_slice(&inp.merkle_proof.note_commitment);
            preimage.extend_from_slice(&inp.nullifier);
            preimage.extend_from_slice(&inp.owner_pq_root);
        }
        preimage.extend_from_slice(&(self.output_commitments.len() as u16).to_be_bytes());
        for out_c in &self.output_commitments {
            preimage.extend_from_slice(out_c);
        }
        preimage.extend_from_slice(&self.public_deposit_amount.to_be_bytes());
        match &self.l1_deposit_id {
            None => preimage.push(0),
            Some(id) => {
                preimage.push(1);
                preimage.extend_from_slice(&id.txid);
                preimage.extend_from_slice(&id.vout.to_be_bytes());
            }
        }
        preimage.extend_from_slice(&self.public_withdraw_amount.to_be_bytes());
        preimage.extend_from_slice(&self.public_binding_context);
        Ok(sha256(&preimage))
    }

    /// Verify the public pure-`SHA-256` invariants on `self` (structure, spent-set nullifier
    /// non-membership, depth-20 Merkle inclusion against `anchor_root`, and `WOTS+-SHA256`
    /// `HashMerkleSignature` spend authorization on every input).
    ///
    /// Scope limit — this is NOT a settlement gate on its own. It does not check nullifier
    /// derivation: a fabricated nullifier passes here, and the same note could then be spent
    /// again under its true nullifier. Nullifier derivation is checked only by
    /// [`Self::verify_with_openings`] (and, in production, by the future STARK relation).
    /// Likewise, WOTS+ `(owner_pq_root, leaf_index)` uniqueness is enforced only within this
    /// bundle; cross-bundle leaf reuse is prevented by wallet `sign_next` state and must be
    /// tracked at settlement by recording used `(owner_pq_root, leaf_index)` pairs.
    /// Settlement must therefore never rely on this function alone.
    pub fn verify_public_authorization(
        &self,
        spent_nullifiers: &BTreeSet<[u8; 32]>,
    ) -> Result<bool, WireError> {
        let digest = self.sighash()?;
        for inp in &self.inputs {
            if spent_nullifiers.contains(&inp.nullifier) {
                return Ok(false);
            }
            if !inp.merkle_proof.verify(&self.anchor_root)? {
                return Ok(false);
            }
            if !verify_hash_merkle_signature(&inp.owner_pq_root, &digest, &inp.pq_signature) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Full pure-`SHA-256` verification including note openings, nullifier PRF seed binding,
    /// nullifier PRF derivation, asset-ID binding, and `i64::MAX`-bounded value conservation (used
    /// directly for audited / bridge settlements and mirroring the exact relation enforced by a
    /// `shielded v3` STARK proof).
    ///
    /// Each input witness seed is hashed with [`prf_seed_hash_v3`] and compared against the
    /// `prf_seed_hash` committed in that note's opening, so a note can only be spent with the
    /// seed it was created for — presenting any other seed fails even though it would derive a
    /// fresh, unspent nullifier.
    pub fn verify_with_openings(
        &self,
        input_witnesses: &[(NoteOpeningV3, ZeroizingSeed)],
        output_openings: &[NoteOpeningV3],
        spent_nullifiers: &BTreeSet<[u8; 32]>,
    ) -> Result<bool, WireError> {
        if input_witnesses.len() != self.inputs.len()
            || output_openings.len() != self.output_commitments.len()
        {
            return Ok(false);
        }
        if !self.verify_public_authorization(spent_nullifiers)? {
            return Ok(false);
        }

        let mut total_in: u128 = self.public_deposit_amount as u128;
        for (inp, (opening, prf_seed)) in self.inputs.iter().zip(input_witnesses.iter()) {
            if opening.asset_id != self.asset_id {
                return Ok(false);
            }
            if !ct_eq_32(&opening.owner_pq_root, &inp.owner_pq_root) {
                return Ok(false);
            }
            if !ct_eq_32(&prf_seed_hash_v3(prf_seed), &opening.prf_seed_hash) {
                return Ok(false);
            }
            if !opening.verify_commitment(&inp.merkle_proof.note_commitment)? {
                return Ok(false);
            }
            let expected_nf = derive_nullifier_v3(
                prf_seed,
                &inp.merkle_proof.note_commitment,
                inp.merkle_proof.leaf_position,
            )?;
            if !ct_eq_32(&expected_nf, &inp.nullifier) {
                return Ok(false);
            }
            total_in += opening.amount as u128;
        }

        let mut total_out: u128 = self.public_withdraw_amount as u128;
        for (out_c, opening) in self.output_commitments.iter().zip(output_openings.iter()) {
            if opening.asset_id != self.asset_id {
                return Ok(false);
            }
            if !opening.verify_commitment(out_c)? {
                return Ok(false);
            }
            total_out += opening.amount as u128;
        }

        if total_in > MAX_SHIELDED_V3_AMOUNT as u128 || total_out > MAX_SHIELDED_V3_AMOUNT as u128 {
            return Ok(false);
        }
        Ok(total_in == total_out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq_hash::HashMerkleKeypair;

    #[test]
    fn incremental_frontier_matches_sparse_tree_and_merkle_proof_roundtrips() {
        let mut frontier = NoteMerkleFrontierV3::new();
        let mut sparse = SparseNoteTreeV3::new();
        assert_eq!(frontier.root(), sparse.root());

        let owner_kp = HashMerkleKeypair::from_seed([0x41; 32], 3).unwrap();
        let mut openings = Vec::new();
        let mut commitments = Vec::new();
        for idx in 0u8..7 {
            let mut blind = [0u8; 32];
            blind[0] = 0xa0 + idx;
            blind[31] = idx + 1;
            let op = NoteOpeningV3::new(
                3,
                1_000_000 * ((idx as u64) + 1),
                owner_kp.root(),
                [0x5e; 32],
                blind,
            )
            .unwrap();
            let c = op.commitment().unwrap();
            let (p1, r1) = frontier.append(c).unwrap();
            let (p2, r2) = sparse.append(c).unwrap();
            assert_eq!(p1, idx as u32);
            assert_eq!(p1, p2);
            assert_eq!(r1, r2);
            openings.push(op);
            commitments.push(c);
        }

        let anchor = frontier.root();
        for idx in 0u32..7 {
            let proof = sparse.prove(idx).unwrap();
            assert!(proof.verify(&anchor).unwrap());
            let encoded = proof.to_bytes();
            let decoded = NoteMerkleProofV3::from_bytes(&encoded).unwrap();
            assert_eq!(decoded, proof);
            assert!(decoded.verify(&anchor).unwrap());

            // Tampering leaf_position or sibling must fail closed
            let mut bad_pos = decoded.clone();
            bad_pos.leaf_position ^= 1;
            assert!(!bad_pos.verify(&anchor).unwrap());

            let mut bad_sib = decoded;
            bad_sib.siblings[5][0] ^= 0x01;
            assert!(!bad_sib.verify(&anchor).unwrap());
        }

        // Debug output on NoteOpeningV3 must redact blinding bytes
        let dbg = format!("{:?}", openings[0]);
        assert!(dbg.contains("[redacted]"), "dbg: {dbg}");
    }

    #[test]
    fn pure_hash_shielded_v3_bundle_conservation_double_spend_wots_reuse_and_replay_defenses() {
        let alice_seed = ZeroizingSeed::from_mut_array(&mut [0x51; 32]).unwrap();
        let bob_seed = ZeroizingSeed::from_mut_array(&mut [0x62; 32]).unwrap();
        let mut alice_kp = HashMerkleKeypair::from_zeroizing_seed(&alice_seed, 3).unwrap();
        let bob_kp = HashMerkleKeypair::from_zeroizing_seed(&bob_seed, 2).unwrap();
        let alice_prf = derive_nullifier_prf_seed(&alice_seed).unwrap();
        let bob_prf = derive_nullifier_prf_seed(&bob_seed).unwrap();
        let alice_prf_hash = prf_seed_hash_v3(&alice_prf);
        let bob_prf_hash = prf_seed_hash_v3(&bob_prf);

        // Alice holds two shielded notes of asset #3 (60.0 + 40.0 = 100.0 units)
        let in_op_0 =
            NoteOpeningV3::new(3, 60_0000_0000, alice_kp.root(), alice_prf_hash, [0x11; 32])
                .unwrap();
        let in_op_1 =
            NoteOpeningV3::new(3, 40_0000_0000, alice_kp.root(), alice_prf_hash, [0x22; 32])
                .unwrap();
        let c_in_0 = in_op_0.commitment().unwrap();
        let c_in_1 = in_op_1.commitment().unwrap();

        let mut tree = SparseNoteTreeV3::new();
        let (pos_0, _) = tree.append(c_in_0).unwrap();
        let (pos_1, anchor) = tree.append(c_in_1).unwrap();
        let proof_0 = tree.prove(pos_0).unwrap();
        let proof_1 = tree.prove(pos_1).unwrap();
        let nf_0 = derive_nullifier_v3(&alice_prf, &c_in_0, pos_0).unwrap();
        let nf_1 = derive_nullifier_v3(&alice_prf, &c_in_1, pos_1).unwrap();
        assert_ne!(nf_0, nf_1);

        // Alice pays 75.0 to Bob in-pool, keeps 15.0 shielded change, and withdraws 10.0 to L1
        let out_bob =
            NoteOpeningV3::new(3, 75_0000_0000, bob_kp.root(), bob_prf_hash, [0x33; 32])
                .unwrap();
        let out_chg =
            NoteOpeningV3::new(3, 15_0000_0000, alice_kp.root(), alice_prf_hash, [0x44; 32])
                .unwrap();
        let c_out_bob = out_bob.commitment().unwrap();
        let c_out_chg = out_chg.commitment().unwrap();

        let dummy_sig = alice_kp.sign_at_leaf(0, &[0x99; 32]).unwrap();
        let dummy_sig_1 = alice_kp.sign_at_leaf(1, &[0x99; 32]).unwrap();
        let mut bundle = ShieldedV3Bundle {
            version: SHIELDED_V3_VERSION,
            network: ShieldedV3Network::Mainnet,
            asset_id: 3,
            anchor_root: anchor,
            inputs: vec![
                ShieldedV3AuthorizedInput {
                    merkle_proof: proof_0,
                    nullifier: nf_0,
                    owner_pq_root: alice_kp.root(),
                    pq_signature: dummy_sig,
                },
                ShieldedV3AuthorizedInput {
                    merkle_proof: proof_1,
                    nullifier: nf_1,
                    owner_pq_root: alice_kp.root(),
                    pq_signature: dummy_sig_1,
                },
            ],
            output_commitments: vec![c_out_bob, c_out_chg],
            public_deposit_amount: 0,
            public_withdraw_amount: 10_0000_0000,
            public_binding_context: sha256(b"l1-withdraw-qs1q..."),
            l1_deposit_id: None,
        };

        let sighash = bundle.sighash().unwrap();
        bundle.inputs[0].pq_signature = alice_kp.sign_next(&sighash).unwrap(); // leaf 0
        bundle.inputs[1].pq_signature = alice_kp.sign_next(&sighash).unwrap(); // leaf 1

        let mut spent_nullifiers = BTreeSet::new();
        let input_witnesses = vec![
            (in_op_0.clone(), ZeroizingSeed::from_mut_array(&mut alice_prf.as_bytes().clone()).unwrap()),
            (in_op_1.clone(), ZeroizingSeed::from_mut_array(&mut alice_prf.as_bytes().clone()).unwrap()),
        ];
        let output_openings = vec![out_bob.clone(), out_chg.clone()];

        assert!(bundle
            .verify_with_openings(&input_witnesses, &output_openings, &spent_nullifiers)
            .unwrap());

        // 1. Supply inflation attempt (75 + 15 + 11 = 101 > 100) MUST fail conservation!
        let mut inflated = bundle.clone();
        inflated.public_withdraw_amount = 11_0000_0000;
        let inf_hash = inflated.sighash().unwrap();
        inflated.inputs[0].pq_signature = alice_kp.sign_next(&inf_hash).unwrap();
        inflated.inputs[1].pq_signature = alice_kp.sign_next(&inf_hash).unwrap();
        assert!(!inflated
            .verify_with_openings(&input_witnesses, &output_openings, &spent_nullifiers)
            .unwrap());

        // 2. Cross-asset confusion attempt (output committed under asset #1 instead of asset #3) MUST fail!
        let wrong_asset_out =
            NoteOpeningV3::new(1, 75_0000_0000, bob_kp.root(), bob_prf_hash, [0x33; 32])
                .unwrap();
        assert!(!bundle
            .verify_with_openings(
                &input_witnesses,
                &[wrong_asset_out, out_chg.clone()],
                &spent_nullifiers
            )
            .unwrap());

        // 3. Cross-network replay (`Mainnet` signatures replayed on `Signet`) MUST fail sighash verify!
        let mut signet_replay = bundle.clone();
        signet_replay.network = ShieldedV3Network::Signet;
        assert!(!signet_replay
            .verify_public_authorization(&spent_nullifiers)
            .unwrap());

        // 4. Intra-bundle WOTS+ leaf reuse (both inputs signed with leaf 0 of `alice_kp`) MUST fail structure check!
        let mut wots_reuse = bundle.clone();
        wots_reuse.inputs[1].pq_signature = wots_reuse.inputs[0].pq_signature.clone();
        assert!(wots_reuse.validate_structure().is_err());

        // 5. Global nullifier double-spend MUST fail closed!
        spent_nullifiers.insert(nf_1);
        assert!(!bundle
            .verify_public_authorization(&spent_nullifiers)
            .unwrap());
    }
}
