//! RFC 9162 §2.1 ordered non-padded binary Merkle trees, hash-chained `SettlementJournal`,
//! rotatable witness `OrderedTrustManifest`, selective-disclosure receipt proof exporter, and
//! standalone zero-network offline receipt verifier.
//!
//! Adopted from Ductor (github.com/ductor-io/ductor, PRs #173, #199, #205, #209, #211) by Alex Gibson (realtydev), Apache-2.0, re-implemented in std-only Rust for mastercoin-core.
//!
//! Key cryptographic invariants:
//! - **RFC 9162 §2.1 tree & domain separation (`#211`):**
//!   - Non-padded ordered split at `k = largest power of two strictly less than count`.
//!   - `leaf_hash = SHA256(0x00 || b"msc-chain-hash-v1\n" || canonical_64_lower_hex)`.
//!   - `node_hash = SHA256(0x01 || left[32] || right[32])`.
//! - **Full-history export gate (`#211`):** [`export_selective_receipt_proof`] verifies the entire
//!   append-only journal hash chain `0..checkpoint.entry_count` from genesis (`[0u8; 32]`) against
//!   the signed witness anchor *before* emitting a selective proof for a single receipt's entries.
//!   Any missing or mutated earlier unrelated posting causes export refusal.
//! - **Witness key rotation (`#205`):** [`OrderedTrustManifest`] preserves the genesis `v1` witness
//!   public-key SHA-256 fingerprint as the stream identity while validating both `v1` genesis
//!   checkpoints and rotated `v2` (`key_id` + monotonic `generation`) checkpoints, rejecting
//!   unknown, unlisted, or revoked generations.
//! - **Zero-network offline verification (`#199`):** [`verify_offline_receipt_proof`] validates the
//!   receipt signature/policy digest, witness checkpoint trust manifest, RFC 9162 Merkle inclusion
//!   paths from recomputed entry hashes, and exact payout/fee/refund split parity completely offline.

use std::fmt;

use mastercoin_tx::crypto::{validate_compressed_pubkey, verify_ecdsa_der, SecretKey};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::OutPoint;

/// Maximum number of journal entries permitted inside a witnessed Merkle prefix window.
pub const MAX_WITNESS_PREFIX_ENTRIES: usize = 50_000;

/// Maximum UTF-8 byte length of a witness `key_id` identifier.
pub const MAX_WITNESS_KEY_ID_BYTES: usize = 128;

/// Genesis `prev_chain_hash` anchoring `seq == 0` of a [`SettlementJournal`].
pub const GENESIS_CHAIN_HASH: [u8; 32] = [0u8; 32];

/// Inner protocol label inside RFC 9162 `0x00`-prefixed Merkle leaves (`#211`).
pub const LEAF_CHAIN_HASH_LABEL: &[u8] = b"msc-chain-hash-v1\n";

const JOURNAL_PAYLOAD_DOMAIN: &[u8] = b"msc-journal-payload-v1\0";
const JOURNAL_CHAIN_DOMAIN: &[u8] = b"msc-journal-chain-v1\0";
const WITNESS_CHECKPOINT_V1_DOMAIN: &[u8] = b"msc-witness-checkpoint-v1\0";
const WITNESS_CHECKPOINT_V2_DOMAIN: &[u8] = b"msc-witness-checkpoint-v2\0";
const SETTLEMENT_RECEIPT_DOMAIN: &[u8] = b"msc-settlement-receipt-v1\0";
const MAX_INT_8_BYTES: u64 = i64::MAX as u64;

/// Errors returned by RFC 9162 Merkle proofs, journal verification, witness trust manifests,
/// selective proof export, and offline receipt verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiptProofError {
    /// Tree entry count is `0` or exceeds [`MAX_WITNESS_PREFIX_ENTRIES`].
    InvalidTreeSize { count: usize },
    /// Leaf index is `>= count`.
    IndexOutOfWindow { index: usize, count: usize },
    /// Inclusion path length does not match the exact RFC 9162 tree depth for `(index, count)`.
    InvalidInclusionPathLength { expected: usize, actual: usize },
    /// Leaf hash input is not a canonical 32-byte digest / 64-char lowercase hex string.
    MalformedLeafHash,
    /// Sibling hash in an inclusion path is not a canonical 32-byte digest / 64-char lowercase hex.
    MalformedSiblingHash,
    /// Invalid witness trust manifest configuration or non-monotonic key rotation.
    InvalidTrustManifest(String),
    /// Checkpoint stream fingerprint does not match the manifest's genesis `v1` stream identity.
    StreamFingerprintMismatch,
    /// Checkpoint references an unknown, unlisted, or revoked witness `(key_id, generation)`.
    UntrustedWitnessGeneration { key_id: String, generation: u32 },
    /// Witness checkpoint ECDSA signature failed verification.
    InvalidCheckpointSignature,
    /// Receipt signer public key is not in the verifier's trusted `receipt_pubkeys` set.
    UntrustedReceiptSigner,
    /// Receipt failed structural bounds or ECDSA payload signature verification.
    InvalidReceiptSignature,
    /// Receipt structural fields (amounts, sequences, IDs) are malformed.
    InvalidReceiptPayload(String),
    /// Full-chain journal audit (`0..count`) detected a missing, reordered, or tampered entry.
    CorruptedJournalHistory { seq: u64, reason: String },
    /// Disclosed entry's recomputed RFC 9162 Merkle root did not match the signed checkpoint root.
    CheckpointMerkleMismatch { seq: u64 },
    /// Disclosed entry's stored `payload_hash` or `chain_hash` disagrees with its fields.
    DisclosedEntryHashMismatch { seq: u64 },
    /// Disclosed entries do not exactly match the receipt's referenced postings or payout totals.
    ReceiptJournalMismatch(String),
}

impl fmt::Display for ReceiptProofError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReceiptProofError::InvalidTreeSize { count } => write!(
                f,
                "invalid Merkle tree entry count {} (must be in 1..={})",
                count, MAX_WITNESS_PREFIX_ENTRIES
            ),
            ReceiptProofError::IndexOutOfWindow { index, count } => write!(
                f,
                "Merkle leaf index {} out of window for entry_count {}",
                index, count
            ),
            ReceiptProofError::InvalidInclusionPathLength { expected, actual } => write!(
                f,
                "invalid RFC 9162 inclusion path length: expected {}, got {}",
                expected, actual
            ),
            ReceiptProofError::MalformedLeafHash => {
                write!(f, "malformed 32-byte Merkle leaf hash")
            }
            ReceiptProofError::MalformedSiblingHash => {
                write!(f, "malformed 32-byte Merkle sibling hash")
            }
            ReceiptProofError::InvalidTrustManifest(msg) => {
                write!(f, "invalid witness trust manifest: {}", msg)
            }
            ReceiptProofError::StreamFingerprintMismatch => {
                write!(f, "witness checkpoint stream fingerprint mismatch")
            }
            ReceiptProofError::UntrustedWitnessGeneration { key_id, generation } => write!(
                f,
                "untrusted or revoked witness key generation (key_id='{}', generation={})",
                key_id, generation
            ),
            ReceiptProofError::InvalidCheckpointSignature => {
                write!(f, "invalid witness checkpoint signature")
            }
            ReceiptProofError::UntrustedReceiptSigner => {
                write!(f, "receipt signer public key is not trusted")
            }
            ReceiptProofError::InvalidReceiptSignature => {
                write!(f, "invalid settlement receipt signature")
            }
            ReceiptProofError::InvalidReceiptPayload(msg) => {
                write!(f, "invalid settlement receipt payload: {}", msg)
            }
            ReceiptProofError::CorruptedJournalHistory { seq, reason } => write!(
                f,
                "corrupted settlement journal history at seq {}: {}",
                seq, reason
            ),
            ReceiptProofError::CheckpointMerkleMismatch { seq } => write!(
                f,
                "RFC 9162 Merkle root mismatch against witness checkpoint for seq {}",
                seq
            ),
            ReceiptProofError::DisclosedEntryHashMismatch { seq } => write!(
                f,
                "disclosed journal entry at seq {} has inconsistent internal hash",
                seq
            ),
            ReceiptProofError::ReceiptJournalMismatch(msg) => {
                write!(f, "receipt vs disclosed journal entries mismatch: {}", msg)
            }
        }
    }
}

impl std::error::Error for ReceiptProofError {}

/// Trait converting either raw 32-byte digests or canonical 64-character lowercase hex strings
/// into validated `[u8; 32]` values for Merkle hashing and inclusion path verification.
pub trait MerkleHashInput {
    fn to_hash32(&self) -> Result<[u8; 32], ()>;
}

impl<T: MerkleHashInput + ?Sized> MerkleHashInput for &T {
    fn to_hash32(&self) -> Result<[u8; 32], ()> {
        (**self).to_hash32()
    }
}

impl MerkleHashInput for [u8; 32] {
    fn to_hash32(&self) -> Result<[u8; 32], ()> {
        Ok(*self)
    }
}

impl MerkleHashInput for [u8] {
    fn to_hash32(&self) -> Result<[u8; 32], ()> {
        if self.len() != 32 {
            return Err(());
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(self);
        Ok(out)
    }
}

impl MerkleHashInput for Vec<u8> {
    fn to_hash32(&self) -> Result<[u8; 32], ()> {
        self.as_slice().to_hash32()
    }
}

fn parse_canonical_lower_hex_32(s: &str) -> Result<[u8; 32], ()> {
    if s.len() != 64 {
        return Err(());
    }
    if !s
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(());
    }
    let decoded = hex::decode(s).map_err(|_| ())?;
    if decoded.len() != 32 {
        return Err(());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

impl MerkleHashInput for str {
    fn to_hash32(&self) -> Result<[u8; 32], ()> {
        parse_canonical_lower_hex_32(self)
    }
}

impl MerkleHashInput for String {
    fn to_hash32(&self) -> Result<[u8; 32], ()> {
        parse_canonical_lower_hex_32(self.as_str())
    }
}

/// RFC 9162 §2.1 left-subtree split size (`largest power of two strictly less than count`).
///
/// Returns `0` when `count <= 1`. Identical to Ductor's `receiptMerkleSplit`.
#[inline]
pub fn receipt_merkle_split(count: usize) -> usize {
    if count <= 1 {
        0
    } else {
        1usize << (usize::BITS - 1 - (count - 1).leading_zeros())
    }
}

/// Compute the domain-separated RFC 9162 §2.1 leaf hash from a 32-byte journal `chain_hash`:
/// `SHA256(0x00 || b"msc-chain-hash-v1\n" || canonical_64_lower_hex)`.
pub fn leaf_hash_bytes(entry_chain_hash: &[u8; 32]) -> [u8; 32] {
    let canonical_hex = hex::encode(entry_chain_hash);
    let mut preimage = Vec::with_capacity(1 + LEAF_CHAIN_HASH_LABEL.len() + 64);
    preimage.push(0x00);
    preimage.extend_from_slice(LEAF_CHAIN_HASH_LABEL);
    preimage.extend_from_slice(canonical_hex.as_bytes());
    sha256(&preimage)
}

/// Compute the domain-separated RFC 9162 §2.1 leaf hash from either raw 32-byte `chain_hash`
/// bytes or a canonical 64-character lowercase hex string:
/// `SHA256(0x00 || b"msc-chain-hash-v1\n" || canonical_chain_hash_hex)`.
pub fn leaf_hash<H: MerkleHashInput>(
    entry_chain_hash_hex_or_bytes: H,
) -> Result<[u8; 32], ReceiptProofError> {
    let bytes = entry_chain_hash_hex_or_bytes
        .to_hash32()
        .map_err(|_| ReceiptProofError::MalformedLeafHash)?;
    Ok(leaf_hash_bytes(&bytes))
}

/// Compute the domain-separated RFC 9162 §2.1 internal node hash:
/// `SHA256(0x01 || left[32] || right[32])`.
#[inline]
pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut preimage = [0u8; 1 + 32 + 32];
    preimage[0] = 0x01;
    preimage[1..33].copy_from_slice(left);
    preimage[33..65].copy_from_slice(right);
    sha256(&preimage)
}

fn mth_slice(leaves: &[[u8; 32]]) -> [u8; 32] {
    debug_assert!(!leaves.is_empty());
    let n = leaves.len();
    if n == 1 {
        leaves[0]
    } else {
        let k = receipt_merkle_split(n);
        let left = mth_slice(&leaves[..k]);
        let right = mth_slice(&leaves[k..]);
        node_hash(&left, &right)
    }
}

fn build_path_slice(index: usize, leaves: &[[u8; 32]], out: &mut Vec<[u8; 32]>) {
    let n = leaves.len();
    if n <= 1 {
        return;
    }
    let k = receipt_merkle_split(n);
    if index < k {
        build_path_slice(index, &leaves[..k], out);
        out.push(mth_slice(&leaves[k..]));
    } else {
        build_path_slice(index - k, &leaves[k..], out);
        out.push(mth_slice(&leaves[..k]));
    }
}

/// Ordered, non-padded RFC 9162 §2.1 binary Merkle tree over witnessed journal leaves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptMerkleTree {
    leaves: Vec<[u8; 32]>,
    root: [u8; 32],
}

impl ReceiptMerkleTree {
    /// Construct an RFC 9162 Merkle tree from ordered journal `chain_hash` values (`0..count`).
    pub fn from_chain_hashes(chain_hashes: &[[u8; 32]]) -> Result<Self, ReceiptProofError> {
        let count = chain_hashes.len();
        if count == 0 || count > MAX_WITNESS_PREFIX_ENTRIES {
            return Err(ReceiptProofError::InvalidTreeSize { count });
        }
        let leaves: Vec<[u8; 32]> = chain_hashes.iter().map(leaf_hash_bytes).collect();
        Self::from_leaf_hashes(leaves)
    }

    /// Construct an RFC 9162 Merkle tree from pre-hashed 32-byte leaf digests (`0..count`).
    pub fn from_leaf_hashes(leaves: Vec<[u8; 32]>) -> Result<Self, ReceiptProofError> {
        let count = leaves.len();
        if count == 0 || count > MAX_WITNESS_PREFIX_ENTRIES {
            return Err(ReceiptProofError::InvalidTreeSize { count });
        }
        let root = mth_slice(&leaves);
        Ok(Self { leaves, root })
    }

    pub fn count(&self) -> usize {
        self.leaves.len()
    }

    pub fn leaf_hashes(&self) -> &[[u8; 32]] {
        &self.leaves
    }

    pub fn root(&self) -> [u8; 32] {
        self.root
    }

    pub fn root_hex(&self) -> String {
        hex::encode(&self.root)
    }

    /// Generate the bottom-up (leaf-to-root) RFC 9162 §2.1.1 `PATH(index, D_count)` sibling list.
    pub fn inclusion_path(&self, index: usize) -> Result<Vec<[u8; 32]>, ReceiptProofError> {
        let count = self.leaves.len();
        if index >= count {
            return Err(ReceiptProofError::IndexOutOfWindow { index, count });
        }
        let mut out = Vec::with_capacity(16);
        build_path_slice(index, &self.leaves, &mut out);
        Ok(out)
    }

    /// Generate the bottom-up RFC 9162 §2.1.1 sibling list encoded as canonical lowercase hex.
    pub fn inclusion_path_hex(&self, index: usize) -> Result<Vec<String>, ReceiptProofError> {
        Ok(self
            .inclusion_path(index)?
            .iter()
            .map(|h| hex::encode(h))
            .collect())
    }
}

/// Offline RFC 9162 §2.1.3 Merkle root reconstruction from `(index, count, leaf_hash, path)`.
///
/// Strictly rejects:
/// - `count == 0` or `count > MAX_WITNESS_PREFIX_ENTRIES`
/// - `index >= count`
/// - non-empty `path` when `count == 1`
/// - empty or wrong-length `path` when `count > 1`
/// - malformed leaf or sibling hashes (wrong byte length or non-canonical hex)
pub fn verify_inclusion_path<L: MerkleHashInput, S: MerkleHashInput>(
    index: usize,
    count: usize,
    leaf_hash_input: L,
    path: &[S],
) -> Result<[u8; 32], ReceiptProofError> {
    if count == 0 || count > MAX_WITNESS_PREFIX_ENTRIES {
        return Err(ReceiptProofError::InvalidTreeSize { count });
    }
    if index >= count {
        return Err(ReceiptProofError::IndexOutOfWindow { index, count });
    }
    let mut acc = leaf_hash_input
        .to_hash32()
        .map_err(|_| ReceiptProofError::MalformedLeafHash)?;

    // Record exact top-down split directions for (index, count).
    // `is_right_child[d] == true` means our node is the right child and `path` holds the left sibling.
    let mut is_right_child = [false; usize::BITS as usize];
    let mut depth = 0usize;
    let mut cur_idx = index;
    let mut cur_cnt = count;
    while cur_cnt > 1 {
        let k = receipt_merkle_split(cur_cnt);
        if cur_idx < k {
            is_right_child[depth] = false;
            cur_cnt = k;
        } else {
            is_right_child[depth] = true;
            cur_idx -= k;
            cur_cnt -= k;
        }
        depth += 1;
    }

    if path.len() != depth {
        return Err(ReceiptProofError::InvalidInclusionPathLength {
            expected: depth,
            actual: path.len(),
        });
    }

    // Parse all sibling hashes upfront and fold bottom-up (leaf -> root).
    for (step, sib_raw) in path.iter().enumerate() {
        let sib = sib_raw
            .to_hash32()
            .map_err(|_| ReceiptProofError::MalformedSiblingHash)?;
        let right_child = is_right_child[depth - 1 - step];
        acc = if right_child {
            node_hash(&sib, &acc)
        } else {
            node_hash(&acc, &sib)
        };
    }

    Ok(acc)
}

/// Input specification for appending one posting to a [`SettlementJournal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalPostingInput {
    pub receipt_id: [u8; 32],
    pub funding_outpoint: OutPoint,
    pub property_id: u32,
    pub buyer_refund: u64,
    pub seller_payout: u64,
    pub captured_fee: u64,
    pub memo_hash: [u8; 32],
}

/// Single hash-chained posting inside an append-only [`SettlementJournal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalEntry {
    pub seq: u64,
    pub receipt_id: [u8; 32],
    pub funding_outpoint: OutPoint,
    pub property_id: u32,
    pub buyer_refund: u64,
    pub seller_payout: u64,
    pub captured_fee: u64,
    pub memo_hash: [u8; 32],
    pub prev_chain_hash: [u8; 32],
    pub payload_hash: [u8; 32],
    pub chain_hash: [u8; 32],
}

impl JournalEntry {
    /// Compute the domain-separated digest over this entry's business payload fields.
    pub fn compute_payload_hash(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(160);
        buf.extend_from_slice(JOURNAL_PAYLOAD_DOMAIN);
        buf.extend_from_slice(&self.receipt_id);
        buf.extend_from_slice(&self.funding_outpoint.txid);
        buf.extend_from_slice(&self.funding_outpoint.vout.to_be_bytes());
        buf.extend_from_slice(&self.property_id.to_be_bytes());
        buf.extend_from_slice(&self.buyer_refund.to_be_bytes());
        buf.extend_from_slice(&self.seller_payout.to_be_bytes());
        buf.extend_from_slice(&self.captured_fee.to_be_bytes());
        buf.extend_from_slice(&self.memo_hash);
        sha256(&buf)
    }

    /// Recompute the canonical `chain_hash` chaining `(seq, prev_chain_hash, compute_payload_hash())`.
    pub fn compute_canonical_chain_hash(&self) -> [u8; 32] {
        let payload = self.compute_payload_hash();
        compute_journal_chain_hash(self.seq, &self.prev_chain_hash, &payload)
    }

    /// Checked total base units (`buyer_refund + seller_payout + captured_fee`) in this posting.
    pub fn total_amount(&self) -> Option<u64> {
        self.buyer_refund
            .checked_add(self.seller_payout)
            .and_then(|s| s.checked_add(self.captured_fee))
    }
}

/// Domain-separated journal hash chain step chaining `(seq, prev_chain_hash, entry_payload_hash)`.
pub fn compute_journal_chain_hash(
    seq: u64,
    prev_chain_hash: &[u8; 32],
    entry_payload_hash: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(JOURNAL_CHAIN_DOMAIN.len() + 8 + 32 + 32);
    buf.extend_from_slice(JOURNAL_CHAIN_DOMAIN);
    buf.extend_from_slice(&seq.to_be_bytes());
    buf.extend_from_slice(prev_chain_hash);
    buf.extend_from_slice(entry_payload_hash);
    sha256(&buf)
}

/// Append-only hash-chained settlement journal anchored from [`GENESIS_CHAIN_HASH`] (`[0u8; 32]`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SettlementJournal {
    pub entries: Vec<JournalEntry>,
}

impl SettlementJournal {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Append a validated settlement posting to the journal and chain it to the previous entry.
    pub fn append_posting(
        &mut self,
        input: JournalPostingInput,
    ) -> Result<JournalEntry, ReceiptProofError> {
        if self.entries.len() >= MAX_WITNESS_PREFIX_ENTRIES {
            return Err(ReceiptProofError::InvalidTreeSize {
                count: self.entries.len() + 1,
            });
        }
        if input.receipt_id == [0u8; 32] {
            return Err(ReceiptProofError::InvalidReceiptPayload(
                "posting receipt_id must be non-zero".to_string(),
            ));
        }
        if input.property_id == 0 {
            return Err(ReceiptProofError::InvalidReceiptPayload(
                "posting property_id must be non-zero".to_string(),
            ));
        }
        let total = input
            .buyer_refund
            .checked_add(input.seller_payout)
            .and_then(|s| s.checked_add(input.captured_fee))
            .ok_or_else(|| {
                ReceiptProofError::InvalidReceiptPayload("posting amount overflow".to_string())
            })?;
        if total == 0 || total > MAX_INT_8_BYTES {
            return Err(ReceiptProofError::InvalidReceiptPayload(
                "posting total must be in 1..=MAX_INT_8_BYTES".to_string(),
            ));
        }

        let seq = self.entries.len() as u64;
        let prev_chain_hash = match self.entries.last() {
            None => GENESIS_CHAIN_HASH,
            Some(last) => {
                if last.seq + 1 != seq {
                    return Err(ReceiptProofError::CorruptedJournalHistory {
                        seq: last.seq,
                        reason: "non-contiguous journal sequence before append".to_string(),
                    });
                }
                last.chain_hash
            }
        };

        let mut entry = JournalEntry {
            seq,
            receipt_id: input.receipt_id,
            funding_outpoint: input.funding_outpoint,
            property_id: input.property_id,
            buyer_refund: input.buyer_refund,
            seller_payout: input.seller_payout,
            captured_fee: input.captured_fee,
            memo_hash: input.memo_hash,
            prev_chain_hash,
            payload_hash: [0u8; 32],
            chain_hash: [0u8; 32],
        };
        entry.payload_hash = entry.compute_payload_hash();
        entry.chain_hash =
            compute_journal_chain_hash(entry.seq, &entry.prev_chain_hash, &entry.payload_hash);
        self.entries.push(entry.clone());
        Ok(entry)
    }

    /// Audit the linear hash chain `0..count` from genesis (`[0u8; 32]`) and construct its
    /// [`ReceiptMerkleTree`]. Fails if any entry in `0..count` is missing, out-of-sequence, or
    /// has a mutated field/hash.
    pub fn verify_prefix_tree(&self, count: usize) -> Result<ReceiptMerkleTree, ReceiptProofError> {
        if count == 0 || count > MAX_WITNESS_PREFIX_ENTRIES {
            return Err(ReceiptProofError::InvalidTreeSize { count });
        }
        if self.entries.len() < count {
            return Err(ReceiptProofError::CorruptedJournalHistory {
                seq: self.entries.len() as u64,
                reason: format!(
                    "journal contains {} entries, fewer than witnessed prefix {}",
                    self.entries.len(),
                    count
                ),
            });
        }

        let mut chain_hashes = Vec::with_capacity(count);
        let mut expected_prev = GENESIS_CHAIN_HASH;

        for idx in 0..count {
            let entry = &self.entries[idx];
            let expected_seq = idx as u64;
            if entry.seq != expected_seq {
                return Err(ReceiptProofError::CorruptedJournalHistory {
                    seq: expected_seq,
                    reason: format!("expected seq {}, found seq {}", expected_seq, entry.seq),
                });
            }
            if entry.prev_chain_hash != expected_prev {
                return Err(ReceiptProofError::CorruptedJournalHistory {
                    seq: expected_seq,
                    reason: "prev_chain_hash link broken".to_string(),
                });
            }
            if entry.receipt_id == [0u8; 32] || entry.property_id == 0 {
                return Err(ReceiptProofError::CorruptedJournalHistory {
                    seq: expected_seq,
                    reason: "zero receipt_id or property_id".to_string(),
                });
            }
            match entry.total_amount() {
                Some(t) if t > 0 && t <= MAX_INT_8_BYTES => {}
                _ => {
                    return Err(ReceiptProofError::CorruptedJournalHistory {
                        seq: expected_seq,
                        reason: "invalid or overflowed posting amounts".to_string(),
                    });
                }
            }
            let expected_payload = entry.compute_payload_hash();
            if entry.payload_hash != expected_payload {
                return Err(ReceiptProofError::CorruptedJournalHistory {
                    seq: expected_seq,
                    reason: "payload_hash does not match entry fields".to_string(),
                });
            }
            let expected_chain =
                compute_journal_chain_hash(expected_seq, &expected_prev, &expected_payload);
            if entry.chain_hash != expected_chain {
                return Err(ReceiptProofError::CorruptedJournalHistory {
                    seq: expected_seq,
                    reason: "chain_hash does not match (seq, prev_chain_hash, payload_hash)"
                        .to_string(),
                });
            }
            expected_prev = expected_chain;
            chain_hashes.push(expected_chain);
        }

        ReceiptMerkleTree::from_chain_hashes(&chain_hashes)
    }

    /// Audit the entire prefix `0..count` from genesis AND confirm its RFC 9162 Merkle root matches
    /// `expected_merkle_root` (detects full-chain rewrite attacks against the witness anchor).
    pub fn verify_prefix_against_anchor(
        &self,
        count: usize,
        expected_merkle_root: &[u8; 32],
    ) -> Result<ReceiptMerkleTree, ReceiptProofError> {
        let tree = self.verify_prefix_tree(count)?;
        if &tree.root() != expected_merkle_root {
            return Err(ReceiptProofError::CorruptedJournalHistory {
                seq: 0,
                reason: "reconstructed journal Merkle root does not match signed witness anchor"
                    .to_string(),
            });
        }
        Ok(tree)
    }
}

/// Compute the 32-byte SHA-256 stream identity fingerprint of a genesis `v1` witness public key.
pub fn witness_pubkey_fingerprint(pubkey: &[u8; 33]) -> [u8; 32] {
    sha256(pubkey)
}

/// One generation entry inside an [`OrderedTrustManifest`] (`#205`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessKeyGeneration {
    pub key_id: String,
    pub generation: u32,
    pub pubkey: [u8; 33],
}

impl WitnessKeyGeneration {
    pub fn validate(&self) -> Result<(), ReceiptProofError> {
        if self.key_id.is_empty() || self.key_id.len() > MAX_WITNESS_KEY_ID_BYTES {
            return Err(ReceiptProofError::InvalidTrustManifest(
                "key_id must be 1..=128 bytes".to_string(),
            ));
        }
        if self.generation == 0 {
            return Err(ReceiptProofError::InvalidTrustManifest(
                "witness key generation must be >= 1".to_string(),
            ));
        }
        validate_compressed_pubkey(&self.pubkey)
            .map_err(ReceiptProofError::InvalidTrustManifest)?;
        Ok(())
    }
}

/// Ordered witness key rotation trust manifest (`#205`) supporting both `v1` (genesis key) and
/// rotated `v2` (`key_id` + monotonic `generation`) witness checkpoint signatures while
/// preserving the genesis `v1` pubkey SHA-256 fingerprint as the immutable stream identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderedTrustManifest {
    genesis_pubkey: [u8; 33],
    stream_fingerprint: [u8; 32],
    highest_generation: u32,
    active_generations: Vec<WitnessKeyGeneration>,
}

/// Convenience alias for [`OrderedTrustManifest`].
pub type TrustManifest = OrderedTrustManifest;

impl OrderedTrustManifest {
    /// Initialize a manifest from its `generation == 1` genesis witness key.
    pub fn new(genesis: WitnessKeyGeneration) -> Result<Self, ReceiptProofError> {
        genesis.validate()?;
        if genesis.generation != 1 {
            return Err(ReceiptProofError::InvalidTrustManifest(format!(
                "genesis witness key must have generation == 1, got {}",
                genesis.generation
            )));
        }
        let genesis_pubkey = genesis.pubkey;
        let stream_fingerprint = witness_pubkey_fingerprint(&genesis_pubkey);
        Ok(Self {
            genesis_pubkey,
            stream_fingerprint,
            highest_generation: 1,
            active_generations: vec![genesis],
        })
    }

    /// Construct a manifest from an explicit `genesis_pubkey` (preserving the `v1` stream
    /// identity even if `generation == 1` was later retired/unlisted) and an ordered list of
    /// active generations with strictly monotonically increasing `generation` numbers.
    pub fn from_ordered_generations(
        genesis_pubkey: [u8; 33],
        active_generations: Vec<WitnessKeyGeneration>,
    ) -> Result<Self, ReceiptProofError> {
        validate_compressed_pubkey(&genesis_pubkey)
            .map_err(ReceiptProofError::InvalidTrustManifest)?;
        if active_generations.is_empty() {
            return Err(ReceiptProofError::InvalidTrustManifest(
                "trust manifest must contain at least one active witness key generation"
                    .to_string(),
            ));
        }
        let mut prev_gen = 0u32;
        for (idx, item) in active_generations.iter().enumerate() {
            item.validate()?;
            if item.generation <= prev_gen {
                return Err(ReceiptProofError::InvalidTrustManifest(
                    "witness generations must be strictly monotonically increasing".to_string(),
                ));
            }
            if item.generation == 1 && item.pubkey != genesis_pubkey {
                return Err(ReceiptProofError::InvalidTrustManifest(
                    "generation 1 pubkey must match genesis_pubkey".to_string(),
                ));
            }
            for earlier in &active_generations[..idx] {
                if earlier.key_id == item.key_id || earlier.pubkey == item.pubkey {
                    return Err(ReceiptProofError::InvalidTrustManifest(
                        "duplicate key_id or pubkey across witness generations".to_string(),
                    ));
                }
            }
            prev_gen = item.generation;
        }

        let stream_fingerprint = witness_pubkey_fingerprint(&genesis_pubkey);
        Ok(Self {
            genesis_pubkey,
            stream_fingerprint,
            highest_generation: prev_gen,
            active_generations,
        })
    }

    /// Immutable genesis `v1` witness public key.
    pub fn genesis_pubkey(&self) -> [u8; 33] {
        self.genesis_pubkey
    }

    /// Immutable SHA-256 fingerprint of `genesis_pubkey` identifying this witness stream.
    pub fn stream_fingerprint(&self) -> [u8; 32] {
        self.stream_fingerprint
    }

    /// Currently active (non-revoked) witness key generations in strictly ascending order.
    pub fn active_generations(&self) -> &[WitnessKeyGeneration] {
        &self.active_generations
    }

    /// Append a newly rotated witness key generation (`next.generation > highest_generation`).
    /// Preserves [`Self::stream_fingerprint`] unchanged.
    pub fn rotate_key(&mut self, next: WitnessKeyGeneration) -> Result<(), ReceiptProofError> {
        next.validate()?;
        if next.generation <= self.highest_generation {
            return Err(ReceiptProofError::InvalidTrustManifest(format!(
                "rotated generation {} must exceed highest generation {}",
                next.generation, self.highest_generation
            )));
        }
        if next.pubkey == self.genesis_pubkey
            || self
                .active_generations
                .iter()
                .any(|g| g.key_id == next.key_id || g.pubkey == next.pubkey)
        {
            return Err(ReceiptProofError::InvalidTrustManifest(
                "rotated witness key must use a fresh key_id and pubkey".to_string(),
            ));
        }
        self.highest_generation = next.generation;
        self.active_generations.push(next);
        Ok(())
    }

    /// Revoke/unlist a compromised or retired witness generation while preserving the genesis
    /// stream identity fingerprint.
    pub fn revoke_generation(&mut self, generation: u32) -> bool {
        let before = self.active_generations.len();
        self.active_generations
            .retain(|g| g.generation != generation);
        self.active_generations.len() != before
    }

    fn resolve_v1_pubkey(&self) -> Result<[u8; 33], ReceiptProofError> {
        self.active_generations
            .iter()
            .find(|g| g.generation == 1 && g.pubkey == self.genesis_pubkey)
            .map(|g| g.pubkey)
            .ok_or_else(|| ReceiptProofError::UntrustedWitnessGeneration {
                key_id: "genesis-v1".to_string(),
                generation: 1,
            })
    }

    fn resolve_v2_pubkey(
        &self,
        key_id: &str,
        generation: u32,
    ) -> Result<[u8; 33], ReceiptProofError> {
        self.active_generations
            .iter()
            .find(|g| g.generation == generation && g.key_id == key_id)
            .map(|g| g.pubkey)
            .ok_or_else(|| ReceiptProofError::UntrustedWitnessGeneration {
                key_id: key_id.to_string(),
                generation,
            })
    }
}

/// Witness checkpoint signature format (`v1` genesis vs `v2` rotated generation key; `#205`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitnessCheckpointScheme {
    /// Pre-rotation `v1` checkpoint signed directly by the genesis `generation == 1` witness key.
    V1Genesis,
    /// Rotated `v2` checkpoint binding `(key_id, generation)` while preserving `stream_fingerprint`.
    V2Rotated { key_id: String, generation: u32 },
}

/// Signed witness checkpoint anchoring the RFC 9162 Merkle root of journal prefix `0..entry_count`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedWitnessCheckpoint {
    pub scheme: WitnessCheckpointScheme,
    /// Genesis `v1` witness public-key SHA-256 fingerprint identifying the journal stream.
    pub stream_fingerprint: [u8; 32],
    pub entry_count: usize,
    pub merkle_root: [u8; 32],
    pub witnessed_at_unix: u64,
    pub signature: Vec<u8>,
}

impl SignedWitnessCheckpoint {
    /// Canonical domain-separated digest signed by the witness key.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(160);
        match &self.scheme {
            WitnessCheckpointScheme::V1Genesis => {
                buf.extend_from_slice(WITNESS_CHECKPOINT_V1_DOMAIN);
                buf.push(1);
                buf.extend_from_slice(&self.stream_fingerprint);
            }
            WitnessCheckpointScheme::V2Rotated { key_id, generation } => {
                buf.extend_from_slice(WITNESS_CHECKPOINT_V2_DOMAIN);
                buf.push(2);
                buf.extend_from_slice(&self.stream_fingerprint);
                buf.extend_from_slice(&(key_id.len() as u32).to_be_bytes());
                buf.extend_from_slice(key_id.as_bytes());
                buf.extend_from_slice(&generation.to_be_bytes());
            }
        }
        buf.extend_from_slice(&(self.entry_count as u64).to_be_bytes());
        buf.extend_from_slice(&self.merkle_root);
        buf.extend_from_slice(&self.witnessed_at_unix.to_be_bytes());
        sha256(&buf)
    }

    /// Audit `journal[0..entry_count]` from genesis and sign a `v1` genesis witness checkpoint.
    pub fn sign_v1(
        journal: &SettlementJournal,
        entry_count: usize,
        witnessed_at_unix: u64,
        genesis_witness_sk: &SecretKey,
    ) -> Result<Self, ReceiptProofError> {
        let tree = journal.verify_prefix_tree(entry_count)?;
        let stream_fingerprint =
            witness_pubkey_fingerprint(&genesis_witness_sk.compressed_pubkey());
        let mut ckpt = Self {
            scheme: WitnessCheckpointScheme::V1Genesis,
            stream_fingerprint,
            entry_count,
            merkle_root: tree.root(),
            witnessed_at_unix,
            signature: Vec::new(),
        };
        let digest = ckpt.signing_digest();
        ckpt.signature = genesis_witness_sk.sign_ecdsa_der(&digest);
        Ok(ckpt)
    }

    /// Audit `journal[0..entry_count]` from genesis and sign a `v2` rotated witness checkpoint
    /// preserving `genesis_pubkey`'s SHA-256 fingerprint as the stream identity.
    pub fn sign_v2(
        journal: &SettlementJournal,
        entry_count: usize,
        witnessed_at_unix: u64,
        genesis_pubkey: &[u8; 33],
        key_id: impl Into<String>,
        generation: u32,
        rotated_witness_sk: &SecretKey,
    ) -> Result<Self, ReceiptProofError> {
        validate_compressed_pubkey(genesis_pubkey)
            .map_err(ReceiptProofError::InvalidTrustManifest)?;
        let key_id = key_id.into();
        if key_id.is_empty() || key_id.len() > MAX_WITNESS_KEY_ID_BYTES || generation == 0 {
            return Err(ReceiptProofError::InvalidTrustManifest(
                "invalid v2 key_id or generation".to_string(),
            ));
        }
        let tree = journal.verify_prefix_tree(entry_count)?;
        let stream_fingerprint = witness_pubkey_fingerprint(genesis_pubkey);
        let mut ckpt = Self {
            scheme: WitnessCheckpointScheme::V2Rotated { key_id, generation },
            stream_fingerprint,
            entry_count,
            merkle_root: tree.root(),
            witnessed_at_unix,
            signature: Vec::new(),
        };
        let digest = ckpt.signing_digest();
        ckpt.signature = rotated_witness_sk.sign_ecdsa_der(&digest);
        Ok(ckpt)
    }

    /// Verify checkpoint bounds, stream identity fingerprint, key generation trust, and ECDSA
    /// signature against `manifest`.
    pub fn verify(&self, manifest: &OrderedTrustManifest) -> Result<(), ReceiptProofError> {
        if self.entry_count == 0 || self.entry_count > MAX_WITNESS_PREFIX_ENTRIES {
            return Err(ReceiptProofError::InvalidTreeSize {
                count: self.entry_count,
            });
        }
        if self.stream_fingerprint != manifest.stream_fingerprint() {
            return Err(ReceiptProofError::StreamFingerprintMismatch);
        }
        let witness_pubkey = match &self.scheme {
            WitnessCheckpointScheme::V1Genesis => manifest.resolve_v1_pubkey()?,
            WitnessCheckpointScheme::V2Rotated { key_id, generation } => {
                if key_id.is_empty() || key_id.len() > MAX_WITNESS_KEY_ID_BYTES || *generation == 0
                {
                    return Err(ReceiptProofError::UntrustedWitnessGeneration {
                        key_id: key_id.clone(),
                        generation: *generation,
                    });
                }
                manifest.resolve_v2_pubkey(key_id, *generation)?
            }
        };
        let ok = verify_ecdsa_der(&witness_pubkey, &self.signing_digest(), &self.signature)
            .map_err(|_| ReceiptProofError::InvalidCheckpointSignature)?;
        if !ok {
            return Err(ReceiptProofError::InvalidCheckpointSignature);
        }
        Ok(())
    }
}

/// Signed portable settlement receipt binding worker/policy definition digest, referenced journal
/// posting sequences, and exact payout/refund/fee split totals (`#199` / `#209` / `#211`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSettlementReceipt {
    pub version: u8,
    pub receipt_id: [u8; 32],
    pub funding_outpoint: OutPoint,
    pub property_id: u32,
    /// SHA-256 digest of the worker / arbitration policy definition governing this settlement.
    pub worker_policy_hash: [u8; 32],
    pub total_amount: u64,
    pub buyer_refund: u64,
    pub seller_payout: u64,
    pub captured_fee: u64,
    /// Strictly ascending journal sequence numbers (`seq`) belonging to this receipt.
    pub referenced_seqs: Vec<u64>,
    pub issued_at_unix: u64,
    pub signer_pubkey: [u8; 33],
    pub signature: Vec<u8>,
}

impl SignedSettlementReceipt {
    /// Construct and sign a validated [`SignedSettlementReceipt`].
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        receipt_id: [u8; 32],
        funding_outpoint: OutPoint,
        property_id: u32,
        worker_policy_hash: [u8; 32],
        total_amount: u64,
        buyer_refund: u64,
        seller_payout: u64,
        captured_fee: u64,
        referenced_seqs: Vec<u64>,
        issued_at_unix: u64,
        signer_sk: &SecretKey,
    ) -> Result<Self, ReceiptProofError> {
        let mut receipt = Self {
            version: 1,
            receipt_id,
            funding_outpoint,
            property_id,
            worker_policy_hash,
            total_amount,
            buyer_refund,
            seller_payout,
            captured_fee,
            referenced_seqs,
            issued_at_unix,
            signer_pubkey: signer_sk.compressed_pubkey(),
            signature: Vec::new(),
        };
        receipt.validate_payload()?;
        let digest = receipt.signing_digest();
        receipt.signature = signer_sk.sign_ecdsa_der(&digest);
        Ok(receipt)
    }

    /// Validate structural invariants (non-zero IDs, exact split conservation, strictly ascending
    /// non-empty `referenced_seqs`, valid compressed `signer_pubkey`).
    pub fn validate_payload(&self) -> Result<(), ReceiptProofError> {
        if self.version != 1 {
            return Err(ReceiptProofError::InvalidReceiptPayload(format!(
                "unsupported settlement receipt version {}",
                self.version
            )));
        }
        if self.receipt_id == [0u8; 32] {
            return Err(ReceiptProofError::InvalidReceiptPayload(
                "receipt_id must be non-zero".to_string(),
            ));
        }
        if self.property_id == 0 {
            return Err(ReceiptProofError::InvalidReceiptPayload(
                "property_id must be non-zero".to_string(),
            ));
        }
        if self.worker_policy_hash == [0u8; 32] {
            return Err(ReceiptProofError::InvalidReceiptPayload(
                "worker_policy_hash must be non-zero".to_string(),
            ));
        }
        if self.total_amount == 0 || self.total_amount > MAX_INT_8_BYTES {
            return Err(ReceiptProofError::InvalidReceiptPayload(
                "total_amount must be in 1..=MAX_INT_8_BYTES".to_string(),
            ));
        }
        let sum = self
            .buyer_refund
            .checked_add(self.seller_payout)
            .and_then(|s| s.checked_add(self.captured_fee))
            .ok_or_else(|| {
                ReceiptProofError::InvalidReceiptPayload("receipt split overflow".to_string())
            })?;
        if sum != self.total_amount {
            return Err(ReceiptProofError::InvalidReceiptPayload(
                "buyer_refund + seller_payout + captured_fee != total_amount".to_string(),
            ));
        }
        if self.referenced_seqs.is_empty()
            || self.referenced_seqs.len() > MAX_WITNESS_PREFIX_ENTRIES
        {
            return Err(ReceiptProofError::InvalidReceiptPayload(
                "referenced_seqs must be non-empty and within witness prefix cap".to_string(),
            ));
        }
        for pair in self.referenced_seqs.windows(2) {
            if pair[0] >= pair[1] {
                return Err(ReceiptProofError::InvalidReceiptPayload(
                    "referenced_seqs must be strictly ascending without duplicates".to_string(),
                ));
            }
        }
        validate_compressed_pubkey(&self.signer_pubkey)
            .map_err(ReceiptProofError::InvalidReceiptPayload)?;
        Ok(())
    }

    /// Canonical domain-separated signing digest binding all receipt fields including
    /// `worker_policy_hash`, `referenced_seqs`, and payout split amounts.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(200 + self.referenced_seqs.len() * 8);
        buf.extend_from_slice(SETTLEMENT_RECEIPT_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.receipt_id);
        buf.extend_from_slice(&self.funding_outpoint.txid);
        buf.extend_from_slice(&self.funding_outpoint.vout.to_be_bytes());
        buf.extend_from_slice(&self.property_id.to_be_bytes());
        buf.extend_from_slice(&self.worker_policy_hash);
        buf.extend_from_slice(&self.total_amount.to_be_bytes());
        buf.extend_from_slice(&self.buyer_refund.to_be_bytes());
        buf.extend_from_slice(&self.seller_payout.to_be_bytes());
        buf.extend_from_slice(&self.captured_fee.to_be_bytes());
        buf.extend_from_slice(&(self.referenced_seqs.len() as u32).to_be_bytes());
        for &seq in &self.referenced_seqs {
            buf.extend_from_slice(&seq.to_be_bytes());
        }
        buf.extend_from_slice(&self.issued_at_unix.to_be_bytes());
        buf.extend_from_slice(&self.signer_pubkey);
        sha256(&buf)
    }

    /// Verify payload invariants and the receipt's DER ECDSA signature against `self.signer_pubkey`.
    pub fn verify_self(&self) -> Result<(), ReceiptProofError> {
        self.validate_payload()?;
        let ok = verify_ecdsa_der(&self.signer_pubkey, &self.signing_digest(), &self.signature)
            .map_err(|_| ReceiptProofError::InvalidReceiptSignature)?;
        if !ok {
            return Err(ReceiptProofError::InvalidReceiptSignature);
        }
        Ok(())
    }
}

/// One selectively disclosed [`JournalEntry`] paired with its RFC 9162 §2.1.1 sibling path
/// (encoded as canonical 64-character lowercase hex digests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisclosedJournalEntry {
    pub entry: JournalEntry,
    pub inclusion_path: Vec<String>,
}

/// Self-contained selective-disclosure receipt proof bundle verifiable completely offline (`#211`).
///
/// Unrelated postings from other trades in the same [`SettlementJournal`] remain omitted and
/// private; only their internal Merkle subtree digests appear along `inclusion_path`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectiveReceiptProof {
    pub receipt: SignedSettlementReceipt,
    pub checkpoint: SignedWitnessCheckpoint,
    pub disclosed_entries: Vec<DisclosedJournalEntry>,
}

/// Export a selective-disclosure RFC 9162 receipt proof (`#211`).
///
/// **Security invariant:** Verifies `checkpoint` against `witness_trust_manifest` AND audits the
/// **entire** journal hash chain from genesis (`0..checkpoint.entry_count`) against
/// `checkpoint.merkle_root` *before* emitting the selective proof. If any earlier unrelated
/// posting in `0..checkpoint.entry_count` is missing, out-of-order, or tampered with, this
/// function refuses with [`ReceiptProofError::CorruptedJournalHistory`] and produces no proof.
pub fn export_selective_receipt_proof(
    journal: &SettlementJournal,
    checkpoint: &SignedWitnessCheckpoint,
    witness_trust_manifest: &OrderedTrustManifest,
    receipt: &SignedSettlementReceipt,
) -> Result<SelectiveReceiptProof, ReceiptProofError> {
    // 1. Verify witness checkpoint trust & signature.
    checkpoint.verify(witness_trust_manifest)?;

    // 2. Audit the ENTIRE journal chain 0..checkpoint.entry_count from genesis against anchor!
    let tree =
        journal.verify_prefix_against_anchor(checkpoint.entry_count, &checkpoint.merkle_root)?;

    // 3. Verify receipt payload & signature.
    receipt.verify_self()?;

    // 4. Extract only the disclosed subset of entries referenced by `receipt` and check completeness.
    let mut disclosed_entries = Vec::with_capacity(receipt.referenced_seqs.len());
    let mut sum_buyer_refund = 0u64;
    let mut sum_seller_payout = 0u64;
    let mut sum_captured_fee = 0u64;

    for &seq in &receipt.referenced_seqs {
        let idx = usize::try_from(seq).map_err(|_| ReceiptProofError::IndexOutOfWindow {
            index: usize::MAX,
            count: checkpoint.entry_count,
        })?;
        if idx >= checkpoint.entry_count {
            return Err(ReceiptProofError::IndexOutOfWindow {
                index: idx,
                count: checkpoint.entry_count,
            });
        }
        let entry = journal.entries[idx].clone();
        if entry.receipt_id != receipt.receipt_id
            || entry.funding_outpoint != receipt.funding_outpoint
            || entry.property_id != receipt.property_id
        {
            return Err(ReceiptProofError::ReceiptJournalMismatch(format!(
                "journal entry seq {} metadata does not match receipt",
                seq
            )));
        }
        sum_buyer_refund = sum_buyer_refund
            .checked_add(entry.buyer_refund)
            .ok_or_else(|| {
                ReceiptProofError::ReceiptJournalMismatch("buyer_refund sum overflow".to_string())
            })?;
        sum_seller_payout = sum_seller_payout
            .checked_add(entry.seller_payout)
            .ok_or_else(|| {
                ReceiptProofError::ReceiptJournalMismatch("seller_payout sum overflow".to_string())
            })?;
        sum_captured_fee = sum_captured_fee
            .checked_add(entry.captured_fee)
            .ok_or_else(|| {
                ReceiptProofError::ReceiptJournalMismatch("captured_fee sum overflow".to_string())
            })?;

        let inclusion_path = tree.inclusion_path_hex(idx)?;
        disclosed_entries.push(DisclosedJournalEntry {
            entry,
            inclusion_path,
        });
    }

    // Ensure no journal entry in 0..checkpoint.entry_count belonging to `receipt.receipt_id` was omitted.
    let matching_in_window = journal.entries[..checkpoint.entry_count]
        .iter()
        .filter(|e| e.receipt_id == receipt.receipt_id)
        .count();
    if matching_in_window != receipt.referenced_seqs.len() {
        return Err(ReceiptProofError::ReceiptJournalMismatch(
            "receipt omits one or more journal postings sharing receipt_id in checkpoint window"
                .to_string(),
        ));
    }

    if sum_buyer_refund != receipt.buyer_refund
        || sum_seller_payout != receipt.seller_payout
        || sum_captured_fee != receipt.captured_fee
    {
        return Err(ReceiptProofError::ReceiptJournalMismatch(
            "disclosed journal postings do not sum to receipt payout split".to_string(),
        ));
    }

    Ok(SelectiveReceiptProof {
        receipt: receipt.clone(),
        checkpoint: checkpoint.clone(),
        disclosed_entries,
    })
}

/// Audit the full journal chain `0..checkpoint.entry_count` against `checkpoint` *before* signing
/// the settlement receipt and exporting the selective proof (`#211`).
#[allow(clippy::too_many_arguments)]
pub fn sign_and_export_selective_receipt_proof(
    journal: &SettlementJournal,
    checkpoint: &SignedWitnessCheckpoint,
    witness_trust_manifest: &OrderedTrustManifest,
    receipt_id: [u8; 32],
    funding_outpoint: OutPoint,
    property_id: u32,
    worker_policy_hash: [u8; 32],
    total_amount: u64,
    buyer_refund: u64,
    seller_payout: u64,
    captured_fee: u64,
    referenced_seqs: Vec<u64>,
    issued_at_unix: u64,
    receipt_signer_sk: &SecretKey,
) -> Result<SelectiveReceiptProof, ReceiptProofError> {
    checkpoint.verify(witness_trust_manifest)?;
    journal.verify_prefix_against_anchor(checkpoint.entry_count, &checkpoint.merkle_root)?;
    let receipt = SignedSettlementReceipt::create_signed(
        receipt_id,
        funding_outpoint,
        property_id,
        worker_policy_hash,
        total_amount,
        buyer_refund,
        seller_payout,
        captured_fee,
        referenced_seqs,
        issued_at_unix,
        receipt_signer_sk,
    )?;
    export_selective_receipt_proof(journal, checkpoint, witness_trust_manifest, &receipt)
}

/// Verify a [`SelectiveReceiptProof`] completely offline with zero RPC, DB, or network access
/// (`#199` / `#205` / `#209` / `#211`).
///
/// Checks in strict order:
/// 1. Receipt signer authorization against `receipt_pubkeys`, payload invariants, and ECDSA
///    signature (binding `worker_policy_hash` and payout split amounts).
/// 2. Witness checkpoint signature & stream fingerprint against `witness_trust_manifest`
///    (supporting both `v1` genesis key and rotated `v2` generation keys, rejecting unknown or
///    revoked/unlisted generations).
/// 3. Every disclosed entry's RFC 9162 Merkle inclusion path against `(checkpoint.merkle_root,
///    checkpoint.entry_count)` using the entry's recomputed canonical `chain_hash`.
/// 4. Exact match between the receipt's referenced sequence numbers & split totals (`buyer_refund`,
///    `seller_payout`, `captured_fee`, `total_amount`) and the disclosed journal entries.
pub fn verify_offline_receipt_proof(
    proof: &SelectiveReceiptProof,
    receipt_pubkeys: &[[u8; 33]],
    witness_trust_manifest: &OrderedTrustManifest,
) -> Result<(), ReceiptProofError> {
    // 1. Receipt signer trust & ECDSA payload signature check.
    if receipt_pubkeys.is_empty() {
        return Err(ReceiptProofError::UntrustedReceiptSigner);
    }
    for pk in receipt_pubkeys {
        validate_compressed_pubkey(pk).map_err(|_| ReceiptProofError::UntrustedReceiptSigner)?;
    }
    if !receipt_pubkeys.contains(&proof.receipt.signer_pubkey) {
        return Err(ReceiptProofError::UntrustedReceiptSigner);
    }
    proof.receipt.verify_self()?;

    // 2. Witness checkpoint trust manifest & signature check.
    proof.checkpoint.verify(witness_trust_manifest)?;

    // 3. Disclosed entry count/order & RFC 9162 Merkle inclusion path verification.
    if proof.disclosed_entries.is_empty() {
        return Err(ReceiptProofError::ReceiptJournalMismatch(
            "proof contains zero disclosed entries".to_string(),
        ));
    }

    for (pos, disclosed) in proof.disclosed_entries.iter().enumerate() {
        let entry = &disclosed.entry;
        let idx = usize::try_from(entry.seq).map_err(|_| ReceiptProofError::IndexOutOfWindow {
            index: usize::MAX,
            count: proof.checkpoint.entry_count,
        })?;

        if entry.seq == 0 && entry.prev_chain_hash != GENESIS_CHAIN_HASH {
            return Err(ReceiptProofError::CheckpointMerkleMismatch { seq: 0 });
        }
        if pos > 0 {
            let prev_entry = &proof.disclosed_entries[pos - 1].entry;
            if prev_entry.seq >= entry.seq {
                return Err(ReceiptProofError::ReceiptJournalMismatch(
                    "disclosed_entries must be strictly ascending by seq".to_string(),
                ));
            }
            if prev_entry.seq + 1 == entry.seq && entry.prev_chain_hash != prev_entry.chain_hash {
                return Err(ReceiptProofError::DisclosedEntryHashMismatch { seq: entry.seq });
            }
        }

        // Recompute canonical payload_hash and chain_hash directly from the entry's disclosed
        // fields so ANY mutation to payout/fee/refund amounts alters the leaf hash and fails the
        // RFC 9162 checkpoint root check even if the attacker left `entry.chain_hash` stale!
        let canonical_payload_hash = entry.compute_payload_hash();
        let canonical_chain_hash = compute_journal_chain_hash(
            entry.seq,
            &entry.prev_chain_hash,
            &canonical_payload_hash,
        );
        let computed_leaf = leaf_hash_bytes(&canonical_chain_hash);
        let reconstructed_root = verify_inclusion_path(
            idx,
            proof.checkpoint.entry_count,
            &computed_leaf,
            &disclosed.inclusion_path,
        )?;
        if reconstructed_root != proof.checkpoint.merkle_root {
            return Err(ReceiptProofError::CheckpointMerkleMismatch { seq: entry.seq });
        }
        if entry.payload_hash != canonical_payload_hash || entry.chain_hash != canonical_chain_hash
        {
            return Err(ReceiptProofError::DisclosedEntryHashMismatch { seq: entry.seq });
        }
    }

    // 4. Exact match between receipt referenced postings / payout totals and disclosed entries.
    if proof.disclosed_entries.len() != proof.receipt.referenced_seqs.len() {
        return Err(ReceiptProofError::ReceiptJournalMismatch(format!(
            "receipt references {} postings, proof discloses {}",
            proof.receipt.referenced_seqs.len(),
            proof.disclosed_entries.len()
        )));
    }

    let mut sum_buyer_refund = 0u64;
    let mut sum_seller_payout = 0u64;
    let mut sum_captured_fee = 0u64;

    for (expected_seq, disclosed) in proof
        .receipt
        .referenced_seqs
        .iter()
        .zip(proof.disclosed_entries.iter())
    {
        let entry = &disclosed.entry;
        if entry.seq != *expected_seq {
            return Err(ReceiptProofError::ReceiptJournalMismatch(format!(
                "expected disclosed seq {}, found {}",
                expected_seq, entry.seq
            )));
        }
        if entry.receipt_id != proof.receipt.receipt_id
            || entry.funding_outpoint != proof.receipt.funding_outpoint
            || entry.property_id != proof.receipt.property_id
        {
            return Err(ReceiptProofError::ReceiptJournalMismatch(format!(
                "disclosed seq {} metadata does not match receipt",
                entry.seq
            )));
        }
        sum_buyer_refund = sum_buyer_refund
            .checked_add(entry.buyer_refund)
            .ok_or_else(|| {
                ReceiptProofError::ReceiptJournalMismatch("buyer_refund sum overflow".to_string())
            })?;
        sum_seller_payout = sum_seller_payout
            .checked_add(entry.seller_payout)
            .ok_or_else(|| {
                ReceiptProofError::ReceiptJournalMismatch("seller_payout sum overflow".to_string())
            })?;
        sum_captured_fee = sum_captured_fee
            .checked_add(entry.captured_fee)
            .ok_or_else(|| {
                ReceiptProofError::ReceiptJournalMismatch("captured_fee sum overflow".to_string())
            })?;
    }

    let sum_total = sum_buyer_refund
        .checked_add(sum_seller_payout)
        .and_then(|s| s.checked_add(sum_captured_fee))
        .ok_or_else(|| {
            ReceiptProofError::ReceiptJournalMismatch("total sum overflow".to_string())
        })?;

    if sum_buyer_refund != proof.receipt.buyer_refund
        || sum_seller_payout != proof.receipt.seller_payout
        || sum_captured_fee != proof.receipt.captured_fee
        || sum_total != proof.receipt.total_amount
    {
        return Err(ReceiptProofError::ReceiptJournalMismatch(
            "disclosed entry totals do not match signed receipt payout split".to_string(),
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispute::{DisputeOutcome, HeldEscrowCoordinator};
    use crate::flow::EscrowTerms;
    use crate::multisig::EscrowTopology;
    use mastercoin_wire::address::{Address, Network};

    fn test_sk(seed: u8) -> SecretKey {
        let mut bytes = [0u8; 32];
        bytes[31] = seed;
        SecretKey::from_bytes(bytes, Network::Regtest).expect("valid key")
    }

    fn synth_chain_hash(i: usize) -> [u8; 32] {
        sha256(&(i as u64).to_be_bytes())
    }

    #[test]
    fn rfc9162_merkle_tree_sizes_1_2_3_5_7_8_13_and_negative_bounds() {
        // Verify exact RFC 9162 §2.1 split points for non-power-of-two and power-of-two counts.
        assert_eq!(receipt_merkle_split(1), 0);
        assert_eq!(receipt_merkle_split(2), 1);
        assert_eq!(receipt_merkle_split(3), 2);
        assert_eq!(receipt_merkle_split(5), 4);
        assert_eq!(receipt_merkle_split(7), 4);
        assert_eq!(receipt_merkle_split(8), 4);
        assert_eq!(receipt_merkle_split(13), 8);

        for &size in &[1usize, 2, 3, 5, 7, 8, 13] {
            let chain_hashes: Vec<[u8; 32]> = (0..size).map(synth_chain_hash).collect();
            let tree = ReceiptMerkleTree::from_chain_hashes(&chain_hashes).unwrap();
            assert_eq!(tree.count(), size);

            // For count == 1, root equals the single 0x00-domain leaf hash and path is empty.
            if size == 1 {
                assert_eq!(tree.root(), leaf_hash_bytes(&chain_hashes[0]));
                assert!(tree.inclusion_path(0).unwrap().is_empty());
            }

            // Every leaf index 0..size reconstructs the exact tree root via both byte & hex paths.
            for idx in 0..size {
                let leaf = leaf_hash(&hex::encode(&chain_hashes[idx])).unwrap();
                assert_eq!(leaf, leaf_hash_bytes(&chain_hashes[idx]));

                let path_bytes = tree.inclusion_path(idx).unwrap();
                let path_hex = tree.inclusion_path_hex(idx).unwrap();

                let rec_from_bytes =
                    verify_inclusion_path(idx, size, &leaf, &path_bytes).unwrap();
                let rec_from_hex = verify_inclusion_path(idx, size, &leaf, &path_hex).unwrap();
                assert_eq!(rec_from_bytes, tree.root());
                assert_eq!(rec_from_hex, tree.root());

                // Flipping 1 bit in any sibling hash changes the reconstructed root.
                if !path_bytes.is_empty() {
                    let mut flipped = path_bytes.clone();
                    flipped[0][31] ^= 0x01;
                    let bad_root = verify_inclusion_path(idx, size, &leaf, &flipped).unwrap();
                    assert_ne!(bad_root, tree.root());
                }

                // Wrong path length (truncating or appending an extra sibling) is rejected!
                let mut extra = path_bytes.clone();
                extra.push([0xaa; 32]);
                assert!(matches!(
                    verify_inclusion_path(idx, size, &leaf, &extra),
                    Err(ReceiptProofError::InvalidInclusionPathLength { .. })
                ));
                if !path_bytes.is_empty() {
                    let empty: Vec<[u8; 32]> = Vec::new();
                    assert!(matches!(
                        verify_inclusion_path(idx, size, &leaf, &empty),
                        Err(ReceiptProofError::InvalidInclusionPathLength { .. })
                    ));
                    let truncated = &path_bytes[..path_bytes.len() - 1];
                    assert!(matches!(
                        verify_inclusion_path(idx, size, &leaf, truncated),
                        Err(ReceiptProofError::InvalidInclusionPathLength { .. })
                    ));
                }
            }

            // Out-of-window index rejection (index == size and index > size).
            assert_eq!(
                tree.inclusion_path(size),
                Err(ReceiptProofError::IndexOutOfWindow {
                    index: size,
                    count: size,
                })
            );
            assert_eq!(
                verify_inclusion_path(size, size, &[0x11; 32], &[] as &[[u8; 32]]),
                Err(ReceiptProofError::IndexOutOfWindow {
                    index: size,
                    count: size,
                })
            );
        }

        // Invalid tree sizes (0 and MAX_WITNESS_PREFIX_ENTRIES + 1) rejected.
        assert_eq!(
            ReceiptMerkleTree::from_chain_hashes(&[]),
            Err(ReceiptProofError::InvalidTreeSize { count: 0 })
        );
        assert_eq!(
            verify_inclusion_path(0, 0, &[0x11; 32], &[] as &[[u8; 32]]),
            Err(ReceiptProofError::InvalidTreeSize { count: 0 })
        );
        assert_eq!(
            verify_inclusion_path(
                0,
                MAX_WITNESS_PREFIX_ENTRIES + 1,
                &[0x11; 32],
                &[] as &[[u8; 32]]
            ),
            Err(ReceiptProofError::InvalidTreeSize {
                count: MAX_WITNESS_PREFIX_ENTRIES + 1
            })
        );

        // Malformed sibling hashes (non-hex, uppercase non-canonical, wrong byte length) rejected.
        let leaf0 = leaf_hash_bytes(&synth_chain_hash(0));
        let bad_hex = vec!["zzzz".to_string()];
        assert_eq!(
            verify_inclusion_path(0, 2, &leaf0, &bad_hex),
            Err(ReceiptProofError::MalformedSiblingHash)
        );
        let upper_hex = vec!["AA".repeat(32)];
        assert_eq!(
            verify_inclusion_path(0, 2, &leaf0, &upper_hex),
            Err(ReceiptProofError::MalformedSiblingHash)
        );
        let short_bytes = vec![vec![0x42u8; 31]];
        assert_eq!(
            verify_inclusion_path(0, 2, &leaf0, &short_bytes),
            Err(ReceiptProofError::MalformedSiblingHash)
        );
        assert_eq!(
            leaf_hash("not-64-lower-hex"),
            Err(ReceiptProofError::MalformedLeafHash)
        );
    }

    #[test]
    fn rfc9162_domain_separation_prevents_leaf_vs_internal_node_second_preimage() {
        // An internal node over two leaves uses 0x01 || L0 || L1.
        // Attempting to reinterpret L0 || L1 (or any 32-byte digest) as a single leaf (`0x00`
        // prefix + "msc-chain-hash-v1\n" + canonical hex) can never collide with node_hash.
        let c0 = synth_chain_hash(0);
        let c1 = synth_chain_hash(1);
        let l0 = leaf_hash_bytes(&c0);
        let l1 = leaf_hash_bytes(&c1);
        let internal = node_hash(&l0, &l1);

        // Even if an attacker crafts a 1-leaf tree from `internal`, `l0`, or `c0`, its 1-leaf
        // root is `SHA256(0x00 || label || hex)` which differs from `SHA256(0x01 || l0 || l1)`.
        assert_ne!(leaf_hash_bytes(&internal), internal);
        assert_ne!(leaf_hash_bytes(&l0), internal);
        let tree_2 = ReceiptMerkleTree::from_chain_hashes(&[c0, c1]).unwrap();
        let tree_1 = ReceiptMerkleTree::from_chain_hashes(&[internal]).unwrap();
        assert_ne!(tree_2.root(), tree_1.root());
    }

    #[test]
    fn pr199_offline_receipt_verification_and_1_unit_payout_and_policy_tamper_regressions() {
        let witness_sk = test_sk(51);
        let receipt_sk = test_sk(52);
        let untrusted_sk = test_sk(53);

        let manifest = OrderedTrustManifest::new(WitnessKeyGeneration {
            key_id: "witness-gen-1".to_string(),
            generation: 1,
            pubkey: witness_sk.compressed_pubkey(),
        })
        .unwrap();

        let mut journal = SettlementJournal::new();
        // Entries #0, #1, #2: unrelated earlier trades that MUST remain undisclosed in the proof.
        for i in 0..3u8 {
            journal
                .append_posting(JournalPostingInput {
                    receipt_id: [0x10 + i; 32],
                    funding_outpoint: OutPoint {
                        txid: [0x20 + i; 32],
                        vout: 0,
                    },
                    property_id: 1,
                    buyer_refund: 0,
                    seller_payout: 50_000_000,
                    captured_fee: 5_000_000,
                    memo_hash: [0u8; 32],
                })
                .unwrap();
        }

        // Target trade (#199 $4.20 equivalent = 420_000_000 units = 378_000_000 payout + 42_000_000 fee)
        // split across posting #3 (payout) and posting #5 (fee), with unrelated posting #4 in between!
        let target_receipt_id = [0xa4; 32];
        let target_outpoint = OutPoint {
            txid: [0xb4; 32],
            vout: 1,
        };
        let policy_hash = sha256(b"worker-policy-v1:standard-10pct-fee");

        journal
            .append_posting(JournalPostingInput {
                receipt_id: target_receipt_id,
                funding_outpoint: target_outpoint.clone(),
                property_id: 31, // USDT / pegged asset
                buyer_refund: 0,
                seller_payout: 378_000_000,
                captured_fee: 0,
                memo_hash: sha256(b"leg:seller-payout"),
            })
            .unwrap(); // seq 3

        // Unrelated interleaved trade at seq 4
        journal
            .append_posting(JournalPostingInput {
                receipt_id: [0x9f; 32],
                funding_outpoint: OutPoint {
                    txid: [0x8f; 32],
                    vout: 2,
                },
                property_id: 1,
                buyer_refund: 0,
                seller_payout: 90_000_000,
                captured_fee: 10_000_000,
                memo_hash: [0u8; 32],
            })
            .unwrap(); // seq 4

        journal
            .append_posting(JournalPostingInput {
                receipt_id: target_receipt_id,
                funding_outpoint: target_outpoint.clone(),
                property_id: 31,
                buyer_refund: 0,
                seller_payout: 0,
                captured_fee: 42_000_000,
                memo_hash: sha256(b"leg:platform-fee"),
            })
            .unwrap(); // seq 5

        let ckpt =
            SignedWitnessCheckpoint::sign_v1(&journal, journal.len(), 1_700_100_000, &witness_sk)
                .unwrap();

        let proof = sign_and_export_selective_receipt_proof(
            &journal,
            &ckpt,
            &manifest,
            target_receipt_id,
            target_outpoint.clone(),
            31,
            policy_hash,
            420_000_000,
            0,
            378_000_000,
            42_000_000,
            vec![3, 5],
            1_700_100_005,
            &receipt_sk,
        )
        .unwrap();

        // Only entries #3 and #5 are disclosed; unrelated entries #0, #1, #2, #4 stay private!
        assert_eq!(proof.disclosed_entries.len(), 2);
        assert_eq!(proof.disclosed_entries[0].entry.seq, 3);
        assert_eq!(proof.disclosed_entries[1].entry.seq, 5);

        // Standalone offline verification succeeds with zero RPC/DB/network.
        let trusted_receipt_pks = [receipt_sk.compressed_pubkey()];
        assert_eq!(
            verify_offline_receipt_proof(&proof, &trusted_receipt_pks, &manifest),
            Ok(())
        );

        // Untrusted receipt signer key fails.
        assert_eq!(
            verify_offline_receipt_proof(
                &proof,
                &[untrusted_sk.compressed_pubkey()],
                &manifest
            ),
            Err(ReceiptProofError::UntrustedReceiptSigner)
        );

        // Regression 1 (#199): 1-unit mutation to disclosed payout (378_000_000 -> 378_000_001)
        // fails checkpoint/Merkle match — both when leaving chain_hash stale AND when recomputing it!
        let mut payout_tampered_stale = proof.clone();
        payout_tampered_stale.disclosed_entries[0].entry.seller_payout += 1;
        assert_eq!(
            verify_offline_receipt_proof(&payout_tampered_stale, &trusted_receipt_pks, &manifest),
            Err(ReceiptProofError::CheckpointMerkleMismatch { seq: 3 })
        );

        let mut payout_tampered_rehashed = payout_tampered_stale.clone();
        let e0 = &mut payout_tampered_rehashed.disclosed_entries[0].entry;
        e0.payload_hash = e0.compute_payload_hash();
        e0.chain_hash = e0.compute_canonical_chain_hash();
        assert_eq!(
            verify_offline_receipt_proof(
                &payout_tampered_rehashed,
                &trusted_receipt_pks,
                &manifest
            ),
            Err(ReceiptProofError::CheckpointMerkleMismatch { seq: 3 })
        );

        // Regression 2 (#199): mutation to worker/policy definition hash fails receipt payload signature check!
        let mut policy_tampered = proof.clone();
        policy_tampered.receipt.worker_policy_hash[0] ^= 0xff;
        assert_eq!(
            verify_offline_receipt_proof(&policy_tampered, &trusted_receipt_pks, &manifest),
            Err(ReceiptProofError::InvalidReceiptSignature)
        );

        // Regression 3: compromised receipt signer re-signs lied split amounts against unmodified
        // witnessed journal entries -> rejected at step 4 (ReceiptJournalMismatch)!
        let lied_receipt = SignedSettlementReceipt::create_signed(
            target_receipt_id,
            target_outpoint,
            31,
            policy_hash,
            420_000_000,
            0,
            378_000_001,
            41_999_999,
            vec![3, 5],
            1_700_100_005,
            &receipt_sk,
        )
        .unwrap();
        let mut lied_proof = proof.clone();
        lied_proof.receipt = lied_receipt;
        assert!(matches!(
            verify_offline_receipt_proof(&lied_proof, &trusted_receipt_pks, &manifest),
            Err(ReceiptProofError::ReceiptJournalMismatch(_))
        ));
    }

    #[test]
    fn pr205_witness_key_rotation_mixed_v1_and_v2_verify_and_untrusted_or_revoked_rejected() {
        let witness_gen1_sk = test_sk(61);
        let witness_gen2_sk = test_sk(62);
        let witness_gen3_unlisted_sk = test_sk(63);
        let receipt_sk = test_sk(64);

        let genesis_pk = witness_gen1_sk.compressed_pubkey();
        let mut manifest = OrderedTrustManifest::new(WitnessKeyGeneration {
            key_id: "witness-2026-q1".to_string(),
            generation: 1,
            pubkey: genesis_pk,
        })
        .unwrap();
        let original_stream_fp = manifest.stream_fingerprint();

        // Rotate to generation 2 while preserving genesis v1 stream fingerprint.
        manifest
            .rotate_key(WitnessKeyGeneration {
                key_id: "witness-2026-q2".to_string(),
                generation: 2,
                pubkey: witness_gen2_sk.compressed_pubkey(),
            })
            .unwrap();
        assert_eq!(manifest.stream_fingerprint(), original_stream_fp);

        // Non-monotonic rotation (generation <= 2) and duplicate key_id are rejected.
        assert!(manifest
            .rotate_key(WitnessKeyGeneration {
                key_id: "witness-dup-gen".to_string(),
                generation: 2,
                pubkey: witness_gen3_unlisted_sk.compressed_pubkey(),
            })
            .is_err());

        let mut journal = SettlementJournal::new();
        let r1 = [0x11; 32];
        let op1 = OutPoint {
            txid: [0x21; 32],
            vout: 0,
        };
        journal
            .append_posting(JournalPostingInput {
                receipt_id: r1,
                funding_outpoint: op1.clone(),
                property_id: 1,
                buyer_refund: 0,
                seller_payout: 90_000_000,
                captured_fee: 10_000_000,
                memo_hash: [0u8; 32],
            })
            .unwrap();

        // Proof 1: anchored by pre-rotation v1 genesis checkpoint.
        let ckpt_v1 =
            SignedWitnessCheckpoint::sign_v1(&journal, 1, 1_700_200_000, &witness_gen1_sk).unwrap();
        let proof_v1 = sign_and_export_selective_receipt_proof(
            &journal,
            &ckpt_v1,
            &manifest,
            r1,
            op1,
            1,
            sha256(b"policy-v1"),
            100_000_000,
            0,
            90_000_000,
            10_000_000,
            vec![0],
            1_700_200_001,
            &receipt_sk,
        )
        .unwrap();

        // Append second trade and witness with rotated v2 generation-2 key!
        let r2 = [0x12; 32];
        let op2 = OutPoint {
            txid: [0x22; 32],
            vout: 1,
        };
        journal
            .append_posting(JournalPostingInput {
                receipt_id: r2,
                funding_outpoint: op2.clone(),
                property_id: 1,
                buyer_refund: 0,
                seller_payout: 180_000_000,
                captured_fee: 20_000_000,
                memo_hash: [0u8; 32],
            })
            .unwrap();

        let ckpt_v2 = SignedWitnessCheckpoint::sign_v2(
            &journal,
            2,
            1_700_200_100,
            &genesis_pk,
            "witness-2026-q2",
            2,
            &witness_gen2_sk,
        )
        .unwrap();
        assert_eq!(ckpt_v2.stream_fingerprint, original_stream_fp);

        let proof_v2 = sign_and_export_selective_receipt_proof(
            &journal,
            &ckpt_v2,
            &manifest,
            r2,
            op2.clone(),
            1,
            sha256(b"policy-v1"),
            200_000_000,
            0,
            180_000_000,
            20_000_000,
            vec![1],
            1_700_200_101,
            &receipt_sk,
        )
        .unwrap();

        let receipt_pks = [receipt_sk.compressed_pubkey()];
        // Both historical v1 genesis proof and rotated v2 generation-2 proof verify under manifest!
        assert_eq!(
            verify_offline_receipt_proof(&proof_v1, &receipt_pks, &manifest),
            Ok(())
        );
        assert_eq!(
            verify_offline_receipt_proof(&proof_v2, &receipt_pks, &manifest),
            Ok(())
        );

        // Untrusted generation-3 checkpoint is rejected!
        let ckpt_untrusted = SignedWitnessCheckpoint::sign_v2(
            &journal,
            2,
            1_700_200_200,
            &genesis_pk,
            "witness-2026-q3-unlisted",
            3,
            &witness_gen3_unlisted_sk,
        )
        .unwrap();
        let mut proof_untrusted = proof_v2.clone();
        proof_untrusted.checkpoint = ckpt_untrusted;
        assert_eq!(
            verify_offline_receipt_proof(&proof_untrusted, &receipt_pks, &manifest),
            Err(ReceiptProofError::UntrustedWitnessGeneration {
                key_id: "witness-2026-q3-unlisted".to_string(),
                generation: 3,
            })
        );

        // Revoking generation 1 invalidates v1 proofs while preserving stream fingerprint and v2 proofs!
        assert!(manifest.revoke_generation(1));
        assert_eq!(manifest.stream_fingerprint(), original_stream_fp);
        assert_eq!(
            verify_offline_receipt_proof(&proof_v1, &receipt_pks, &manifest),
            Err(ReceiptProofError::UntrustedWitnessGeneration {
                key_id: "genesis-v1".to_string(),
                generation: 1,
            })
        );
        assert_eq!(
            verify_offline_receipt_proof(&proof_v2, &receipt_pks, &manifest),
            Ok(())
        );
    }

    #[test]
    fn pr211_corrupted_history_at_entry_0_refuses_selective_export_for_entry_4() {
        let witness_sk = test_sk(71);
        let receipt_sk = test_sk(72);

        let manifest = OrderedTrustManifest::new(WitnessKeyGeneration {
            key_id: "witness-gen-1".to_string(),
            generation: 1,
            pubkey: witness_sk.compressed_pubkey(),
        })
        .unwrap();

        let mut journal = SettlementJournal::new();
        for i in 0..5u8 {
            journal
                .append_posting(JournalPostingInput {
                    receipt_id: [0x30 + i; 32],
                    funding_outpoint: OutPoint {
                        txid: [0x40 + i; 32],
                        vout: i as u32,
                    },
                    property_id: 1,
                    buyer_refund: 0,
                    seller_payout: 10_000_000 * ((i as u64) + 1),
                    captured_fee: 1_000_000,
                    memo_hash: [0u8; 32],
                })
                .unwrap();
        }

        let ckpt =
            SignedWitnessCheckpoint::sign_v1(&journal, 5, 1_700_300_000, &witness_sk).unwrap();

        let receipt_4 = SignedSettlementReceipt::create_signed(
            [0x34; 32],
            OutPoint {
                txid: [0x44; 32],
                vout: 4,
            },
            1,
            sha256(b"policy-v1"),
            51_000_000,
            0,
            50_000_000,
            1_000_000,
            vec![4],
            1_700_300_010,
            &receipt_sk,
        )
        .unwrap();

        // Sanity check: uncorrupted journal exports selective proof for entry #4 cleanly.
        let valid_proof =
            export_selective_receipt_proof(&journal, &ckpt, &manifest, &receipt_4).unwrap();
        assert_eq!(valid_proof.disclosed_entries.len(), 1);
        assert_eq!(valid_proof.disclosed_entries[0].entry.seq, 4);

        // Corruption A: mutating unrelated entry #0's payout on disk refuses export for entry #4!
        let mut mutated_0 = journal.clone();
        mutated_0.entries[0].seller_payout += 1;
        assert!(matches!(
            export_selective_receipt_proof(&mutated_0, &ckpt, &manifest, &receipt_4),
            Err(ReceiptProofError::CorruptedJournalHistory { seq: 0, .. })
        ));

        // Corruption B: mutating entry #0 AND recomputing the entire chain 0..5 on disk STILL
        // refuses export for entry #4 because reconstructed root mismatches the witness anchor!
        let mut rechained = mutated_0.clone();
        let mut prev = GENESIS_CHAIN_HASH;
        for entry in &mut rechained.entries {
            entry.prev_chain_hash = prev;
            entry.payload_hash = entry.compute_payload_hash();
            entry.chain_hash =
                compute_journal_chain_hash(entry.seq, &entry.prev_chain_hash, &entry.payload_hash);
            prev = entry.chain_hash;
        }
        assert!(matches!(
            export_selective_receipt_proof(&rechained, &ckpt, &manifest, &receipt_4),
            Err(ReceiptProofError::CorruptedJournalHistory { .. })
        ));

        // Corruption C: deleting entry #0 (even after appending a 6th entry so len >= 5!) refuses export!
        let mut deleted_0 = journal.clone();
        deleted_0
            .append_posting(JournalPostingInput {
                receipt_id: [0x35; 32],
                funding_outpoint: OutPoint {
                    txid: [0x45; 32],
                    vout: 5,
                },
                property_id: 1,
                buyer_refund: 0,
                seller_payout: 60_000_000,
                captured_fee: 1_000_000,
                memo_hash: [0u8; 32],
            })
            .unwrap();
        deleted_0.entries.remove(0);
        assert!(matches!(
            export_selective_receipt_proof(&deleted_0, &ckpt, &manifest, &receipt_4),
            Err(ReceiptProofError::CorruptedJournalHistory { seq: 0, .. })
        ));
    }

    #[test]
    fn end_to_end_refund_partial_dispute_ruling_selective_proof_verifies_offline() {
        let buyer_sk = test_sk(81);
        let seller_sk = test_sk(82);
        let agent_sk = test_sk(83);
        let witness_sk = test_sk(84);

        let terms = EscrowTerms {
            network: Network::Regtest,
            property_id: 1,
            amount: 420_000_000,
            topology: EscrowTopology::Standard2Of3 {
                buyer: buyer_sk.compressed_pubkey(),
                seller: seller_sk.compressed_pubkey(),
                agent: agent_sk.compressed_pubkey(),
            },
            buyer_address: Address::p2pkh_from_pubkey(
                &buyer_sk.compressed_pubkey(),
                Network::Regtest,
            ),
            seller_address: Address::p2pkh_from_pubkey(
                &seller_sk.compressed_pubkey(),
                Network::Regtest,
            ),
            agent_fee_amount: 42_000_000, // 10%
            agent_fee_address: Some(Address::p2pkh_from_pubkey(
                &agent_sk.compressed_pubkey(),
                Network::Regtest,
            )),
            refund_locktime: 500_000,
        };
        let funding_op = OutPoint {
            txid: [0xd5; 32],
            vout: 1,
        };
        let dispute_id = [0xe5; 32];

        let mut journal = SettlementJournal::new();
        // Unrelated posting #0
        journal
            .append_posting(JournalPostingInput {
                receipt_id: [0x01; 32],
                funding_outpoint: OutPoint {
                    txid: [0x02; 32],
                    vout: 0,
                },
                property_id: 1,
                buyer_refund: 0,
                seller_payout: 10_000_000,
                captured_fee: 0,
                memo_hash: [0u8; 32],
            })
            .unwrap();

        // RefundPartial { buyer_refund: 105_000_000 } (25% refund):
        // captured_gross = 315_000_000; prorated fee = 31_500_000; seller_payout = 283_500_000.
        journal
            .append_posting(JournalPostingInput {
                receipt_id: dispute_id,
                funding_outpoint: funding_op.clone(),
                property_id: 1,
                buyer_refund: 105_000_000,
                seller_payout: 0,
                captured_fee: 0,
                memo_hash: sha256(b"leg:buyer-partial-refund"),
            })
            .unwrap(); // seq 1
        journal
            .append_posting(JournalPostingInput {
                receipt_id: dispute_id,
                funding_outpoint: funding_op.clone(),
                property_id: 1,
                buyer_refund: 0,
                seller_payout: 283_500_000,
                captured_fee: 31_500_000,
                memo_hash: sha256(b"leg:seller-and-prorated-fee"),
            })
            .unwrap(); // seq 2

        let manifest = OrderedTrustManifest::new(WitnessKeyGeneration {
            key_id: "witness-gen-1".to_string(),
            generation: 1,
            pubkey: witness_sk.compressed_pubkey(),
        })
        .unwrap();
        let ckpt =
            SignedWitnessCheckpoint::sign_v1(&journal, 3, 1_700_400_000, &witness_sk).unwrap();

        // Resolve coordinator binding `ckpt.merkle_root` into `SignedDisputeReceipt`.
        let mut coord = HeldEscrowCoordinator::new(funding_op.clone(), terms.clone()).unwrap();
        coord
            .open_dispute(dispute_id, buyer_sk.compressed_pubkey(), 1_700_399_900)
            .unwrap();
        let resolution = coord
            .resolve_dispute(
                DisputeOutcome::RefundPartial {
                    buyer_refund: 105_000_000,
                },
                &agent_sk,
                ckpt.merkle_root,
            )
            .unwrap();
        assert!(resolution
            .receipt
            .verify_against_terms(&terms, &funding_op)
            .unwrap());

        let selective_proof = sign_and_export_selective_receipt_proof(
            &journal,
            &ckpt,
            &manifest,
            dispute_id,
            funding_op,
            1,
            sha256(b"arbiter-policy-v1"),
            resolution.total_amount,
            resolution.buyer_refund,
            resolution.seller_payout,
            resolution.captured_fee,
            vec![1, 2],
            1_700_400_001,
            &agent_sk,
        )
        .unwrap();

        assert_eq!(
            verify_offline_receipt_proof(
                &selective_proof,
                &[agent_sk.compressed_pubkey()],
                &manifest
            ),
            Ok(())
        );
    }
}
