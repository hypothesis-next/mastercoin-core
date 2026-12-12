//! Incremental Append-Only SHA-256 Merkle Note Tree (Depth 32, Milestone 2).
//!
//! Replaces O(N) full-rehash state roots with O(log N) append-only frontier updates
//! and compact 32-sibling light-client inclusion proofs.
//!
//! Domain separation (matches Python `poc/v2.py` byte-for-byte):
//!   - Leaf hash:  SHA256(0x00 || note_commitment_33B || note_pk_33B)
//!   - Node hash:  SHA256(0x01 || left_32B || right_32B)
//!   - Empty leaf: SHA256("Mastercoin:MerkleEmptyLeaf:v2")

use crate::sha256::Sha256;
use std::sync::OnceLock;

pub const MERKLE_DEPTH: usize = 32;

pub fn hash_note_leaf(commitment: &[u8; 33], note_pk: &[u8; 33]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(&[0x00]);
    h.update(commitment);
    h.update(note_pk);
    h.finalize()
}

pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(&[0x01]);
    h.update(left);
    h.update(right);
    h.finalize()
}

pub fn zero_hashes() -> &'static [[u8; 32]; MERKLE_DEPTH + 1] {
    static ZEROS: OnceLock<[[u8; 32]; MERKLE_DEPTH + 1]> = OnceLock::new();
    ZEROS.get_or_init(|| {
        let mut z = [[0u8; 32]; MERKLE_DEPTH + 1];
        let mut h = Sha256::new();
        h.update(b"Mastercoin:MerkleEmptyLeaf:v2");
        z[0] = h.finalize();
        for level in 0..MERKLE_DEPTH {
            z[level + 1] = hash_node(&z[level], &z[level]);
        }
        z
    })
}

#[derive(Clone, Debug)]
pub struct MerkleProof {
    pub index: u64,
    pub siblings: [[u8; 32]; MERKLE_DEPTH],
}

pub fn verify_merkle_proof(leaf: [u8; 32], proof: &MerkleProof, expected_root: &[u8; 32]) -> bool {
    let mut cur = leaf;
    let mut idx = proof.index;
    for level in 0..MERKLE_DEPTH {
        if (idx & 1) == 0 {
            cur = hash_node(&cur, &proof.siblings[level]);
        } else {
            cur = hash_node(&proof.siblings[level], &cur);
        }
        idx >>= 1;
    }
    &cur == expected_root
}

/// Append-only incremental Merkle tree storing the O(log N) frontier plus leaf list
/// for generating inclusion proofs.
#[derive(Clone, Debug)]
pub struct IncrementalMerkleTree {
    pub leaves: Vec<[u8; 32]>,
    frontier: [[u8; 32]; MERKLE_DEPTH],
}

impl IncrementalMerkleTree {
    pub fn new() -> Self {
        let z = zero_hashes();
        let mut frontier = [[0u8; 32]; MERKLE_DEPTH];
        frontier.copy_from_slice(&z[..MERKLE_DEPTH]);
        Self {
            leaves: Vec::new(),
            frontier,
        }
    }

    pub fn append(&mut self, leaf: [u8; 32]) -> u64 {
        let index = self.leaves.len() as u64;
        self.leaves.push(leaf);

        let mut cur = leaf;
        let mut idx = index;
        for level in 0..MERKLE_DEPTH {
            if (idx & 1) == 0 {
                self.frontier[level] = cur;
                break;
            } else {
                cur = hash_node(&self.frontier[level], &cur);
                idx >>= 1;
            }
        }
        index
    }

    /// Compute the current Merkle root in O(MERKLE_DEPTH) time from the frontier.
    pub fn root(&self) -> [u8; 32] {
        let z = zero_hashes();
        let mut cur = z[0];
        let mut n = self.leaves.len() as u64;
        for level in 0..MERKLE_DEPTH {
            if (n & 1) == 1 {
                cur = hash_node(&self.frontier[level], &cur);
            } else {
                cur = hash_node(&cur, &z[level]);
            }
            n >>= 1;
        }
        cur
    }

    /// Generate a 32-level inclusion proof for `index`.
    pub fn prove(&self, index: u64) -> Option<MerkleProof> {
        // Compare in u64 space: casting `index` to usize first would
        // truncate indices >= 2^32 on 32-bit targets and could wrap an
        // out-of-range index back into range.
        if index >= self.leaves.len() as u64 {
            return None;
        }
        let z = zero_hashes();
        let mut siblings = [[0u8; 32]; MERKLE_DEPTH];
        let mut layer = self.leaves.clone();
        // Safe: index < leaves.len() <= usize::MAX (checked above).
        let mut idx = index as usize;

        for level in 0..MERKLE_DEPTH {
            let sib_idx = idx ^ 1;
            siblings[level] = if sib_idx < layer.len() {
                layer[sib_idx]
            } else {
                z[level]
            };
            // Build next layer up
            let next_len = (layer.len() + 1) / 2;
            let mut next_layer = Vec::with_capacity(next_len);
            for pair in 0..next_len {
                let left = layer[2 * pair];
                let right = if 2 * pair + 1 < layer.len() {
                    layer[2 * pair + 1]
                } else {
                    z[level]
                };
                next_layer.push(hash_node(&left, &right));
            }
            layer = next_layer;
            idx >>= 1;
        }
        Some(MerkleProof { index, siblings })
    }
}
