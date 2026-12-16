//! Settlement-layer duties for `shielded v3` (issue #271, doc §4.2).
//!
//! [`crate::shielded_v3::ShieldedV3Bundle::verify_public_authorization`] is explicitly NOT a
//! settlement gate: it does not check nullifier derivation, and it enforces WOTS+
//! `(owner_pq_root, leaf_index)` uniqueness only within a single bundle. This module is the
//! layer that closes those gaps — plus anchor, deposit-replay, and network binding — for the
//! wire/reference implementation:
//!
//! - [`verify_for_settlement`] refuses to settle any spend bundle on public authorization
//!   alone. Settlement requires the openings path
//!   ([`crate::shielded_v3::ShieldedV3Bundle::verify_with_openings`]), which verifies each
//!   nullifier against the note commitment and the owner's nullifier PRF seed under the
//!   `Mastercoin:Nullifier:v3` domain separation, checks the seed against the
//!   [`crate::shielded_v3::prf_seed_hash_v3`] hash committed in the note (so no fresh seed can
//!   mint a fresh nullifier for an already-created note), plus value conservation. Seed
//!   binding also bears on issue #349 open question Q3.
//! - [`SettlementRegistryV3`] tracks cross-bundle state: the spent-nullifier set, the used
//!   WOTS+ `(owner_pq_root, leaf_index)` pairs, the consumed single-use L1 deposit ids, and
//!   the accepted note-tree anchor roots — all scoped to one
//!   [`crate::shielded_v3::ShieldedV3Network`]. A bundle that spends shielded inputs must use
//!   an anchor the registry itself produced by settling earlier outputs; a bundle whose
//!   network differs from the registry's is refused; a bundle reusing an accepted L1 deposit
//!   id is refused.
//!
//! Scope: wire/reference only. No activation, no consensus changes, no STARK relation — in
//! production the same duties are discharged by the STARK relation plus the settlement
//! chain's spent/used sets; this module is the auditable pure-`SHA-256` reference for them.
//!
//! Replay / reorg semantics (deterministic, stated not hand-waved):
//! - Bundles are accepted strictly in registry order; every accepted bundle appends one
//!   journal record `(bundle_sighash, nullifiers, used_leaves, output_commitments, l1_deposit)`
//!   in acceptance order.
//! - The spent/used sets, the note tree, and the accepted-anchor set are a pure function of
//!   the journal: replaying the journal in order from an empty registry reproduces exactly
//!   the same state.
//! - A reorg that drops the last `k` accepted bundles is handled by
//!   [`SettlementRegistryV3::rollback_to`] with the acceptance length from before those
//!   bundles: the journal is truncated and all state is rebuilt from the surviving journal,
//!   so nullifiers, WOTS+ leaves, L1 deposit ids, and anchors from orphaned bundles become
//!   usable again, and no other bundle's entries are affected.
//! - Rollback resurrects WOTS+ leaves whose signatures may already be public. Wallets may
//!   therefore only resubmit the IDENTICAL bundle after a rollback — never a different bundle
//!   reusing a freed leaf — or a one-time leaf signs two messages and its security collapses.

use std::collections::BTreeSet;

use crate::error::WireError;
use crate::pq_hash::ZeroizingSeed;
use crate::shielded_v3::{
    L1DepositId, NoteMerkleFrontierV3, NoteOpeningV3, ShieldedV3Bundle, ShieldedV3Network,
    MAX_SHIELDED_V3_INPUTS, MAX_SHIELDED_V3_OUTPUTS,
};

const REGISTRY_SNAPSHOT_MAGIC: &[u8; 8] = b"MCS3REG2";

/// Minimum bytes any journal record can occupy in a snapshot: sighash (32) + nullifier
/// count (4) + leaf count (4) + output count (4) + L1 flag (1).
const MIN_SNAPSHOT_RECORD_BYTES: usize = 32 + 4 + 4 + 4 + 1;

/// One accepted bundle's contribution to the settlement registry, in acceptance order.
#[derive(Clone, Debug, PartialEq, Eq)]
struct AcceptedBundle {
    sighash: [u8; 32],
    nullifiers: Vec<[u8; 32]>,
    used_leaves: Vec<([u8; 32], u32)>,
    output_commitments: Vec<[u8; 32]>,
    l1_deposit: Option<L1DepositId>,
}

/// Cross-bundle settlement state for `shielded v3`: spent nullifiers, used WOTS+ leaves,
/// consumed L1 deposit ids, and accepted note-tree anchors, all scoped to one network.
///
/// In-memory, with a deterministic snapshot serialization ([`Self::to_bytes`] /
/// [`Self::from_bytes`]) so a node can persist it and restart without losing double-spend,
/// leaf-reuse, deposit-replay, or anchor protection. Sets iterate in sorted order, so
/// snapshots are byte-for-byte reproducible for the same acceptance history. The note tree
/// and anchor set are NOT serialized separately — they are rebuilt from the journal on load,
/// which keeps snapshot and tree from ever disagreeing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettlementRegistryV3 {
    network: ShieldedV3Network,
    spent_nullifiers: BTreeSet<[u8; 32]>,
    used_leaves: BTreeSet<([u8; 32], u32)>,
    used_l1_deposits: BTreeSet<L1DepositId>,
    note_frontier: NoteMerkleFrontierV3,
    accepted_anchors: BTreeSet<[u8; 32]>,
    journal: Vec<AcceptedBundle>,
}

impl Default for SettlementRegistryV3 {
    fn default() -> Self {
        Self::new()
    }
}

impl SettlementRegistryV3 {
    pub fn new() -> Self {
        Self::new_with_network(ShieldedV3Network::Mainnet)
    }

    pub fn new_with_network(network: ShieldedV3Network) -> Self {
        Self {
            network,
            spent_nullifiers: BTreeSet::new(),
            used_leaves: BTreeSet::new(),
            used_l1_deposits: BTreeSet::new(),
            note_frontier: NoteMerkleFrontierV3::new(),
            accepted_anchors: BTreeSet::new(),
            journal: Vec::new(),
        }
    }

    /// Network this registry settles for; bundles for any other network are refused.
    pub fn network(&self) -> ShieldedV3Network {
        self.network
    }

    /// Number of bundles accepted into this registry (the reorg checkpoint unit).
    pub fn acceptance_len(&self) -> usize {
        self.journal.len()
    }

    pub fn spent_nullifier_count(&self) -> usize {
        self.spent_nullifiers.len()
    }

    pub fn used_leaf_count(&self) -> usize {
        self.used_leaves.len()
    }

    pub fn used_l1_deposit_count(&self) -> usize {
        self.used_l1_deposits.len()
    }

    pub fn accepted_anchor_count(&self) -> usize {
        self.accepted_anchors.len()
    }

    /// Number of note commitments appended to the registry tree by settled bundles.
    pub fn note_count(&self) -> u32 {
        self.note_frontier.len()
    }

    pub fn is_nullifier_spent(&self, nullifier: &[u8; 32]) -> bool {
        self.spent_nullifiers.contains(nullifier)
    }

    pub fn is_leaf_used(&self, owner_pq_root: &[u8; 32], leaf_index: u32) -> bool {
        self.used_leaves.contains(&(*owner_pq_root, leaf_index))
    }

    pub fn is_l1_deposit_used(&self, id: &L1DepositId) -> bool {
        self.used_l1_deposits.contains(id)
    }

    pub fn is_anchor_accepted(&self, root: &[u8; 32]) -> bool {
        self.accepted_anchors.contains(root)
    }

    /// Check a bundle against the cross-bundle sets WITHOUT mutating anything.
    /// Returns `false` if the bundle's network differs from the registry's, any shielded
    /// spend uses an anchor the registry never produced, any input nullifier is already
    /// spent, any input's `(owner_pq_root, leaf_index)` pair was used by an earlier accepted
    /// bundle, or the bundle's L1 deposit id was already consumed.
    pub fn check_bundle_against_registry(&self, bundle: &ShieldedV3Bundle) -> bool {
        if bundle.network != self.network {
            return false;
        }
        if !bundle.inputs.is_empty() && !self.accepted_anchors.contains(&bundle.anchor_root) {
            return false;
        }
        if let Some(id) = &bundle.l1_deposit_id {
            if self.used_l1_deposits.contains(id) {
                return false;
            }
        }
        for inp in &bundle.inputs {
            if self.spent_nullifiers.contains(&inp.nullifier) {
                return false;
            }
            if self
                .used_leaves
                .contains(&(inp.owner_pq_root, inp.pq_signature.leaf_index))
            {
                return false;
            }
        }
        true
    }

    /// Record an already-verified bundle. Callers must run [`verify_for_settlement`] first;
    /// [`settle_bundle`] does both atomically. Recording is all-or-nothing per bundle.
    fn record_bundle(&mut self, bundle: &ShieldedV3Bundle) -> Result<(), WireError> {
        let sighash = bundle.sighash()?;
        // Stage the note-tree appends on a clone so a full tree fails closed WITHOUT any
        // partial mutation of the registry.
        let mut staged = self.note_frontier.clone();
        let mut new_roots = Vec::with_capacity(bundle.output_commitments.len());
        for commitment in &bundle.output_commitments {
            let (_, root) = staged.append(*commitment)?;
            new_roots.push(root);
        }
        let rec = AcceptedBundle {
            sighash,
            nullifiers: bundle.inputs.iter().map(|i| i.nullifier).collect(),
            used_leaves: bundle
                .inputs
                .iter()
                .map(|i| (i.owner_pq_root, i.pq_signature.leaf_index))
                .collect(),
            output_commitments: bundle.output_commitments.clone(),
            l1_deposit: bundle.l1_deposit_id,
        };
        for nf in &rec.nullifiers {
            self.spent_nullifiers.insert(*nf);
        }
        for leaf in &rec.used_leaves {
            self.used_leaves.insert(*leaf);
        }
        if let Some(id) = rec.l1_deposit {
            self.used_l1_deposits.insert(id);
        }
        self.note_frontier = staged;
        for root in new_roots {
            self.accepted_anchors.insert(root);
        }
        self.journal.push(rec);
        Ok(())
    }

    /// Reorg rollback: truncate the journal to `target_len` accepted bundles and rebuild all
    /// settlement state (spent/used sets, L1 ids, note tree, anchors) from the surviving
    /// journal. Entries contributed solely by orphaned bundles become usable again; shared
    /// entries cannot exist (a nullifier, leaf, or L1 id is accepted at most once), so
    /// rebuilding is exact.
    pub fn rollback_to(&mut self, target_len: usize) -> Result<(), WireError> {
        if target_len > self.journal.len() {
            return Err(WireError::InvalidPayload(format!(
                "SettlementRegistryV3::rollback_to: target {} beyond acceptance length {}",
                target_len,
                self.journal.len()
            )));
        }
        self.journal.truncate(target_len);
        self.spent_nullifiers.clear();
        self.used_leaves.clear();
        self.used_l1_deposits.clear();
        self.note_frontier = NoteMerkleFrontierV3::new();
        self.accepted_anchors.clear();
        for idx in 0..self.journal.len() {
            let rec = self.journal[idx].clone();
            for nf in &rec.nullifiers {
                self.spent_nullifiers.insert(*nf);
            }
            for leaf in &rec.used_leaves {
                self.used_leaves.insert(*leaf);
            }
            if let Some(id) = rec.l1_deposit {
                self.used_l1_deposits.insert(id);
            }
            for commitment in &rec.output_commitments {
                let (_, root) = self.note_frontier.append(*commitment).map_err(|e| {
                    WireError::InvalidPayload(format!(
                        "SettlementRegistryV3::rollback_to: journal replay failed: {}",
                        e
                    ))
                })?;
                self.accepted_anchors.insert(root);
            }
        }
        Ok(())
    }

    /// Deterministic snapshot: magic, network id, journal length, then per record the
    /// sighash, nullifier count + nullifiers, leaf count + `(root, leaf_index)` pairs,
    /// output count + commitments, and the L1 flag + optional `(txid, vout)`, all
    /// big-endian. The sets, tree, and anchors are NOT serialized separately — they are
    /// rebuilt from the journal on load, which keeps snapshot and sets from ever disagreeing.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(REGISTRY_SNAPSHOT_MAGIC);
        out.push(self.network as u8);
        out.extend_from_slice(&(self.journal.len() as u32).to_be_bytes());
        for rec in &self.journal {
            out.extend_from_slice(&rec.sighash);
            out.extend_from_slice(&(rec.nullifiers.len() as u32).to_be_bytes());
            for nf in &rec.nullifiers {
                out.extend_from_slice(nf);
            }
            out.extend_from_slice(&(rec.used_leaves.len() as u32).to_be_bytes());
            for (root, leaf) in &rec.used_leaves {
                out.extend_from_slice(root);
                out.extend_from_slice(&leaf.to_be_bytes());
            }
            out.extend_from_slice(&(rec.output_commitments.len() as u32).to_be_bytes());
            for commitment in &rec.output_commitments {
                out.extend_from_slice(commitment);
            }
            match &rec.l1_deposit {
                None => out.push(0),
                Some(id) => {
                    out.push(1);
                    out.extend_from_slice(&id.txid);
                    out.extend_from_slice(&id.vout.to_be_bytes());
                }
            }
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WireError> {
        fn take<'a>(bytes: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], WireError> {
            if bytes.len() - *pos < n {
                return Err(WireError::InvalidPayload(
                    "SettlementRegistryV3 snapshot truncated".into(),
                ));
            }
            let s = &bytes[*pos..*pos + n];
            *pos += n;
            Ok(s)
        }
        fn take_u8(bytes: &[u8], pos: &mut usize) -> Result<u8, WireError> {
            Ok(take(bytes, pos, 1)?[0])
        }
        fn take_u32(bytes: &[u8], pos: &mut usize) -> Result<u32, WireError> {
            let s = take(bytes, pos, 4)?;
            Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
        }
        fn take_32(bytes: &[u8], pos: &mut usize) -> Result<[u8; 32], WireError> {
            let s = take(bytes, pos, 32)?;
            let mut a = [0u8; 32];
            a.copy_from_slice(s);
            Ok(a)
        }

        let mut pos = 0usize;
        if take(bytes, &mut pos, 8)? != REGISTRY_SNAPSHOT_MAGIC {
            return Err(WireError::InvalidPayload(
                "SettlementRegistryV3 snapshot bad magic".into(),
            ));
        }
        let network = ShieldedV3Network::from_u8(take_u8(bytes, &mut pos)?)?;
        let n_records = take_u32(bytes, &mut pos)? as usize;
        // A registry can hold any number of accepted bundles, so the record count is NOT
        // capped at MAX_SHIELDED_V3_INPUTS — but a count the remaining bytes cannot possibly
        // contain is rejected BEFORE looping or allocating.
        if n_records > (bytes.len() - pos) / MIN_SNAPSHOT_RECORD_BYTES {
            return Err(WireError::InvalidPayload(
                "SettlementRegistryV3 snapshot record count exceeds remaining bytes".into(),
            ));
        }
        let mut reg = Self::new_with_network(network);
        for _ in 0..n_records {
            let sighash = take_32(bytes, &mut pos)?;
            let n_nf = take_u32(bytes, &mut pos)? as usize;
            if n_nf > MAX_SHIELDED_V3_INPUTS {
                return Err(WireError::InvalidPayload(format!(
                    "SettlementRegistryV3 snapshot nullifier count {} exceeds max {}",
                    n_nf, MAX_SHIELDED_V3_INPUTS
                )));
            }
            if bytes.len() - pos < n_nf * 32 {
                return Err(WireError::InvalidPayload(
                    "SettlementRegistryV3 snapshot truncated".into(),
                ));
            }
            let mut nullifiers = Vec::with_capacity(n_nf);
            for _ in 0..n_nf {
                nullifiers.push(take_32(bytes, &mut pos)?);
            }
            let n_leaves = take_u32(bytes, &mut pos)? as usize;
            if n_leaves > MAX_SHIELDED_V3_INPUTS {
                return Err(WireError::InvalidPayload(format!(
                    "SettlementRegistryV3 snapshot leaf count {} exceeds max {}",
                    n_leaves, MAX_SHIELDED_V3_INPUTS
                )));
            }
            if bytes.len() - pos < n_leaves * 36 {
                return Err(WireError::InvalidPayload(
                    "SettlementRegistryV3 snapshot truncated".into(),
                ));
            }
            let mut used_leaves = Vec::with_capacity(n_leaves);
            for _ in 0..n_leaves {
                let root = take_32(bytes, &mut pos)?;
                let leaf = take_u32(bytes, &mut pos)?;
                used_leaves.push((root, leaf));
            }
            let n_outs = take_u32(bytes, &mut pos)? as usize;
            if n_outs > MAX_SHIELDED_V3_OUTPUTS {
                return Err(WireError::InvalidPayload(format!(
                    "SettlementRegistryV3 snapshot output count {} exceeds max {}",
                    n_outs, MAX_SHIELDED_V3_OUTPUTS
                )));
            }
            if bytes.len() - pos < n_outs * 32 {
                return Err(WireError::InvalidPayload(
                    "SettlementRegistryV3 snapshot truncated".into(),
                ));
            }
            let mut output_commitments = Vec::with_capacity(n_outs);
            for _ in 0..n_outs {
                output_commitments.push(take_32(bytes, &mut pos)?);
            }
            let l1_deposit = match take_u8(bytes, &mut pos)? {
                0 => None,
                1 => {
                    let txid = take_32(bytes, &mut pos)?;
                    let vout = take_u32(bytes, &mut pos)?;
                    Some(L1DepositId { txid, vout })
                }
                flag => {
                    return Err(WireError::InvalidPayload(format!(
                        "SettlementRegistryV3 snapshot bad L1 flag {}",
                        flag
                    )));
                }
            };
            // A snapshot produced by to_bytes can never contain a double-accept; reject
            // hand-crafted ones rather than silently merging them.
            for nf in &nullifiers {
                if !reg.spent_nullifiers.insert(*nf) {
                    return Err(WireError::InvalidPayload(
                        "SettlementRegistryV3 snapshot repeats a nullifier".into(),
                    ));
                }
            }
            for leaf in &used_leaves {
                if !reg.used_leaves.insert(*leaf) {
                    return Err(WireError::InvalidPayload(
                        "SettlementRegistryV3 snapshot repeats a used leaf".into(),
                    ));
                }
            }
            if let Some(id) = l1_deposit {
                if !reg.used_l1_deposits.insert(id) {
                    return Err(WireError::InvalidPayload(
                        "SettlementRegistryV3 snapshot repeats an L1 deposit".into(),
                    ));
                }
            }
            for commitment in &output_commitments {
                let (_, root) = reg.note_frontier.append(*commitment).map_err(|e| {
                    WireError::InvalidPayload(format!(
                        "SettlementRegistryV3 snapshot note tree append failed: {}",
                        e
                    ))
                })?;
                reg.accepted_anchors.insert(root);
            }
            reg.journal.push(AcceptedBundle {
                sighash,
                nullifiers,
                used_leaves,
                output_commitments,
                l1_deposit,
            });
        }
        if pos != bytes.len() {
            return Err(WireError::InvalidPayload(
                "SettlementRegistryV3 snapshot has trailing bytes".into(),
            ));
        }
        Ok(reg)
    }
}

/// Full settlement verification for one bundle against the registry.
///
/// This is the ONLY spend-settlement entry point in the reference implementation, and it
/// cannot be satisfied by public data alone: for any bundle with shielded inputs it runs
/// the openings path (`verify_with_openings`), which checks every nullifier's PRF-seed
/// binding and PRF derivation against its note commitment and leaf position, every
/// opening's commitment, and value conservation — on top of the public authorization
/// checks and the registry's cross-bundle network match, accepted-anchor membership,
/// spent-nullifier / used-leaf / consumed-L1-deposit sets. Deposit-only bundles (no
/// shielded inputs) settle on structure + public checks + L1-deposit single-use, as there
/// is no nullifier, leaf, or anchor to gate.
pub fn verify_for_settlement(
    bundle: &ShieldedV3Bundle,
    input_witnesses: &[(NoteOpeningV3, ZeroizingSeed)],
    output_openings: &[NoteOpeningV3],
    registry: &SettlementRegistryV3,
) -> Result<bool, WireError> {
    if !registry.check_bundle_against_registry(bundle) {
        return Ok(false);
    }
    // verify_with_openings internally re-runs verify_public_authorization against the
    // registry's spent set, then the seed-binding, nullifier-derivation and conservation checks.
    bundle.verify_with_openings(input_witnesses, output_openings, &registry.spent_nullifiers)
}

/// Verify and, only on success, record a bundle in the registry (atomic per bundle:
/// a rejected bundle leaves the registry untouched).
pub fn settle_bundle(
    bundle: &ShieldedV3Bundle,
    input_witnesses: &[(NoteOpeningV3, ZeroizingSeed)],
    output_openings: &[NoteOpeningV3],
    registry: &mut SettlementRegistryV3,
) -> Result<bool, WireError> {
    if !verify_for_settlement(bundle, input_witnesses, output_openings, registry)? {
        return Ok(false);
    }
    registry.record_bundle(bundle)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::sha256;
    use crate::pq_hash::HashMerkleKeypair;
    use crate::shielded_v3::{
        derive_nullifier_prf_seed, derive_nullifier_v3, prf_seed_hash_v3,
        NoteMerkleProofV3, ShieldedV3AuthorizedInput, ShieldedV3Network, SparseNoteTreeV3,
        MAX_SHIELDED_V3_AMOUNT, SHIELDED_V3_VERSION,
    };

    struct TestKeys {
        alice_kp: HashMerkleKeypair,
        bob_kp: HashMerkleKeypair,
        alice_prf: ZeroizingSeed,
        alice_hash: [u8; 32],
        bob_hash: [u8; 32],
    }

    fn test_keys() -> TestKeys {
        let alice_seed = ZeroizingSeed::from_mut_array(&mut [0x51; 32]).unwrap();
        let bob_seed = ZeroizingSeed::from_mut_array(&mut [0x62; 32]).unwrap();
        let alice_kp = HashMerkleKeypair::from_zeroizing_seed(&alice_seed, 3).unwrap();
        let bob_kp = HashMerkleKeypair::from_zeroizing_seed(&bob_seed, 2).unwrap();
        let alice_prf = derive_nullifier_prf_seed(&alice_seed).unwrap();
        let bob_prf = derive_nullifier_prf_seed(&bob_seed).unwrap();
        let alice_hash = prf_seed_hash_v3(&alice_prf);
        let bob_hash = prf_seed_hash_v3(&bob_prf);
        TestKeys {
            alice_kp,
            bob_kp,
            alice_prf,
            alice_hash,
            bob_hash,
        }
    }

    fn l1_id(byte: u8, vout: u32) -> L1DepositId {
        L1DepositId {
            txid: [byte; 32],
            vout,
        }
    }

    fn alice_note(keys: &TestKeys, amount: u64, blinding: [u8; 32]) -> NoteOpeningV3 {
        NoteOpeningV3::new(3, amount, keys.alice_kp.root(), keys.alice_hash, blinding).unwrap()
    }

    /// Full registry state fingerprint for "unchanged after refusal" assertions.
    fn registry_counts(reg: &SettlementRegistryV3) -> (usize, usize, usize, usize, usize, u32) {
        (
            reg.acceptance_len(),
            reg.spent_nullifier_count(),
            reg.used_leaf_count(),
            reg.used_l1_deposit_count(),
            reg.accepted_anchor_count(),
            reg.note_count(),
        )
    }

    /// Deposit-only bundle minting `opening` from L1 deposit `l1`.
    fn build_deposit_for_opening(
        opening: &NoteOpeningV3,
        l1: L1DepositId,
        network: ShieldedV3Network,
    ) -> (ShieldedV3Bundle, Vec<NoteOpeningV3>) {
        let bundle = ShieldedV3Bundle {
            version: SHIELDED_V3_VERSION,
            network,
            asset_id: opening.asset_id,
            anchor_root: [0u8; 32],
            inputs: Vec::new(),
            output_commitments: vec![opening.commitment().unwrap()],
            public_deposit_amount: opening.amount,
            public_withdraw_amount: 0,
            public_binding_context: sha256(b"settlement-test-deposit"),
            l1_deposit_id: Some(l1),
        };
        (bundle, vec![opening.clone()])
    }

    /// Append `opening` to `mirror`, settle its deposit bundle into `reg`, and return
    /// `(proof, anchor, deposit_bundle, deposit_openings)`. The mirror must see the same
    /// append history as the registry for proofs to match accepted anchors.
    fn deposit_note(
        opening: &NoteOpeningV3,
        l1: L1DepositId,
        network: ShieldedV3Network,
        mirror: &mut SparseNoteTreeV3,
        reg: &mut SettlementRegistryV3,
    ) -> (
        NoteMerkleProofV3,
        [u8; 32],
        ShieldedV3Bundle,
        Vec<NoteOpeningV3>,
    ) {
        let commitment = opening.commitment().unwrap();
        let (pos, anchor) = mirror.append(commitment).unwrap();
        let proof = mirror.prove(pos).unwrap();
        let (dep, outs) = build_deposit_for_opening(opening, l1, network);
        assert!(settle_bundle(&dep, &[], &outs, reg).unwrap());
        (proof, anchor, dep, outs)
    }

    struct SpendFixture {
        bundle: ShieldedV3Bundle,
        witnesses: Vec<(NoteOpeningV3, ZeroizingSeed)>,
        outputs: Vec<NoteOpeningV3>,
    }

    /// Single-input spend of `input` (`proof`/`anchor` from a mirror tree with the same
    /// append history as the registry) to Bob (`bob_amount`) plus Alice change, signed with
    /// WOTS+ leaf `sign_leaf` of Alice's root.
    #[allow(clippy::too_many_arguments)]
    fn build_spend(
        keys: &TestKeys,
        input: &NoteOpeningV3,
        input_prf: &ZeroizingSeed,
        proof: NoteMerkleProofV3,
        anchor: [u8; 32],
        sign_leaf: u32,
        bob_amount: u64,
        change_amount: u64,
        out_blinding: u8,
        network: ShieldedV3Network,
        fabricate_nullifier: bool,
    ) -> SpendFixture {
        let nf = if fabricate_nullifier {
            // The owner signs the bundle sighash (which covers the nullifier), so a
            // fabricated nullifier is fully authorized at the public layer.
            sha256(b"fabricated-nullifier")
        } else {
            derive_nullifier_v3(input_prf, &proof.note_commitment, proof.leaf_position).unwrap()
        };
        let out_bob = NoteOpeningV3::new(
            3,
            bob_amount,
            keys.bob_kp.root(),
            keys.bob_hash,
            [out_blinding; 32],
        )
        .unwrap();
        let out_chg = NoteOpeningV3::new(
            3,
            change_amount,
            keys.alice_kp.root(),
            keys.alice_hash,
            [out_blinding.wrapping_add(1); 32],
        )
        .unwrap();
        let c_out_bob = out_bob.commitment().unwrap();
        let c_out_chg = out_chg.commitment().unwrap();

        let dummy = keys.alice_kp.sign_at_leaf(sign_leaf, &[0x99; 32]).unwrap();
        let mut bundle = ShieldedV3Bundle {
            version: SHIELDED_V3_VERSION,
            network,
            asset_id: 3,
            anchor_root: anchor,
            inputs: vec![ShieldedV3AuthorizedInput {
                merkle_proof: proof,
                nullifier: nf,
                owner_pq_root: keys.alice_kp.root(),
                pq_signature: dummy,
            }],
            output_commitments: vec![c_out_bob, c_out_chg],
            public_deposit_amount: 0,
            public_withdraw_amount: 0,
            public_binding_context: sha256(b"settlement-test"),
            l1_deposit_id: None,
        };
        let sighash = bundle.sighash().unwrap();
        bundle.inputs[0].pq_signature =
            keys.alice_kp.sign_at_leaf(sign_leaf, &sighash).unwrap();

        let prf_copy = ZeroizingSeed::from_mut_array(&mut input_prf.as_bytes().clone()).unwrap();
        SpendFixture {
            bundle,
            witnesses: vec![(input.clone(), prf_copy)],
            outputs: vec![out_bob, out_chg],
        }
    }

    #[test]
    fn fabricated_nullifier_passes_public_but_is_rejected_at_settlement() {
        let keys = test_keys();
        let mut reg = SettlementRegistryV3::new();
        let mut mirror = SparseNoteTreeV3::new();
        // Deposit first, so the spend anchor is accepted and the refusal below is pinned to
        // nullifier derivation rather than the anchor gate.
        let input = alice_note(&keys, 100_0000_0000, [0x11; 32]);
        let (proof, anchor, _, _) = deposit_note(
            &input,
            l1_id(0xD0, 0),
            ShieldedV3Network::Mainnet,
            &mut mirror,
            &mut reg,
        );
        let fx = build_spend(
            &keys,
            &input,
            &keys.alice_prf,
            proof,
            anchor,
            0,
            75_0000_0000,
            25_0000_0000,
            0x33,
            ShieldedV3Network::Mainnet,
            true,
        );
        // The owner key signed this bundle (sighash covers the fabricated nullifier), so
        // public authorization passes with an empty spent set — proving the public layer
        // alone is not a settlement gate.
        let empty = BTreeSet::new();
        assert!(fx.bundle.verify_public_authorization(&empty).unwrap());
        // Settlement must refuse: the nullifier is not the PRF derivation for this note.
        assert!(!verify_for_settlement(&fx.bundle, &fx.witnesses, &fx.outputs, &reg).unwrap());
        let before = registry_counts(&reg);
        assert!(!settle_bundle(&fx.bundle, &fx.witnesses, &fx.outputs, &mut reg).unwrap());
        assert_eq!(registry_counts(&reg), before);
    }

    #[test]
    fn settle_then_double_spend_and_cross_bundle_leaf_reuse_rejected() {
        let keys = test_keys();
        let mut reg = SettlementRegistryV3::new();
        let mut mirror = SparseNoteTreeV3::new();
        let alice_root = keys.alice_kp.root();

        let note_a = alice_note(&keys, 100_0000_0000, [0x11; 32]);
        let (proof_a, anchor_a, dep_a, outs_a) = deposit_note(
            &note_a,
            l1_id(0xA1, 0),
            ShieldedV3Network::Mainnet,
            &mut mirror,
            &mut reg,
        );
        let note_b = alice_note(&keys, 100_0000_0000, [0x77; 32]);
        let (proof_b, anchor_b, dep_b, outs_b) = deposit_note(
            &note_b,
            l1_id(0xB1, 0),
            ShieldedV3Network::Mainnet,
            &mut mirror,
            &mut reg,
        );
        assert_ne!(
            note_a.commitment().unwrap(),
            note_b.commitment().unwrap()
        );

        let fx = build_spend(
            &keys,
            &note_a,
            &keys.alice_prf,
            proof_a,
            anchor_a,
            0,
            75_0000_0000,
            25_0000_0000,
            0x33,
            ShieldedV3Network::Mainnet,
            false,
        );
        assert!(settle_bundle(&fx.bundle, &fx.witnesses, &fx.outputs, &mut reg).unwrap());
        assert_eq!(reg.acceptance_len(), 3);
        assert!(reg.is_nullifier_spent(&fx.bundle.inputs[0].nullifier));
        assert!(reg.is_leaf_used(&alice_root, 0));

        // Exact replay = double-spend: rejected, registry untouched.
        let before = registry_counts(&reg);
        assert!(!settle_bundle(&fx.bundle, &fx.witnesses, &fx.outputs, &mut reg).unwrap());
        assert_eq!(registry_counts(&reg), before);

        // A different note (different commitment + nullifier) signed with the SAME WOTS+
        // leaf 0 of the same owner root: valid in isolation, rejected at settlement.
        let fx2 = build_spend(
            &keys,
            &note_b,
            &keys.alice_prf,
            proof_b.clone(),
            anchor_b,
            0,
            75_0000_0000,
            25_0000_0000,
            0x55,
            ShieldedV3Network::Mainnet,
            false,
        );
        let mut fresh = SettlementRegistryV3::new();
        assert!(settle_bundle(&dep_a, &[], &outs_a, &mut fresh).unwrap());
        assert!(settle_bundle(&dep_b, &[], &outs_b, &mut fresh).unwrap());
        assert!(verify_for_settlement(&fx2.bundle, &fx2.witnesses, &fx2.outputs, &fresh).unwrap());
        assert!(!settle_bundle(&fx2.bundle, &fx2.witnesses, &fx2.outputs, &mut reg).unwrap());
        assert_eq!(registry_counts(&reg), before);

        // The same second note signed with a fresh leaf settles fine.
        let fx3 = build_spend(
            &keys,
            &note_b,
            &keys.alice_prf,
            proof_b,
            anchor_b,
            1,
            75_0000_0000,
            25_0000_0000,
            0x55,
            ShieldedV3Network::Mainnet,
            false,
        );
        assert!(settle_bundle(&fx3.bundle, &fx3.witnesses, &fx3.outputs, &mut reg).unwrap());
        assert_eq!(reg.acceptance_len(), 4);
    }

    #[test]
    fn registry_snapshot_round_trip_and_reorg_rollback() {
        let keys = test_keys();
        let mut reg = SettlementRegistryV3::new();
        let mut mirror = SparseNoteTreeV3::new();
        let input = alice_note(&keys, 100_0000_0000, [0x11; 32]);
        let l1 = l1_id(0xD0, 0);
        let (proof, anchor, dep, dep_outs) = deposit_note(
            &input,
            l1,
            ShieldedV3Network::Mainnet,
            &mut mirror,
            &mut reg,
        );
        let fx = build_spend(
            &keys,
            &input,
            &keys.alice_prf,
            proof,
            anchor,
            0,
            75_0000_0000,
            25_0000_0000,
            0x33,
            ShieldedV3Network::Mainnet,
            false,
        );
        assert!(settle_bundle(&fx.bundle, &fx.witnesses, &fx.outputs, &mut reg).unwrap());

        let snap = reg.to_bytes();
        let restored = SettlementRegistryV3::from_bytes(&snap).unwrap();
        assert_eq!(restored, reg);
        assert_eq!(restored.to_bytes(), snap);
        // Restored registry still blocks the double-spend and still knows the anchor + L1 id.
        assert!(!verify_for_settlement(&fx.bundle, &fx.witnesses, &fx.outputs, &restored).unwrap());
        assert!(restored.is_anchor_accepted(&anchor));
        assert!(restored.is_l1_deposit_used(&l1));
        assert_eq!(restored.note_count(), 3);

        // Reorg: roll back everything; the spend anchor is revoked with the deposit.
        reg.rollback_to(0).unwrap();
        assert_eq!(registry_counts(&reg), (0, 0, 0, 0, 0, 0));
        assert!(!reg.is_anchor_accepted(&anchor));
        // The orphaned spend is now refused (unknown anchor), leaving the registry empty.
        assert!(!settle_bundle(&fx.bundle, &fx.witnesses, &fx.outputs, &mut reg).unwrap());
        assert_eq!(reg.acceptance_len(), 0);
        // The same deposit + spend can settle again on the new fork.
        assert!(settle_bundle(&dep, &[], &dep_outs, &mut reg).unwrap());
        assert!(settle_bundle(&fx.bundle, &fx.witnesses, &fx.outputs, &mut reg).unwrap());
        assert!(reg.rollback_to(3).is_err());
    }

    #[test]
    fn same_note_with_fresh_prf_seed_each_time_settles_only_once() {
        // Finding 1 regression: one 100-token note spent 8x with a fresh PRF seed (hence a
        // fresh nullifier) and a fresh signature leaf each time. Only the first settles.
        let keys = test_keys();
        let mut reg = SettlementRegistryV3::new();
        let mut mirror = SparseNoteTreeV3::new();
        let input = alice_note(&keys, 100_0000_0000, [0x11; 32]);
        let (proof, anchor, _, _) = deposit_note(
            &input,
            l1_id(0xD1, 0),
            ShieldedV3Network::Mainnet,
            &mut mirror,
            &mut reg,
        );

        let first = build_spend(
            &keys,
            &input,
            &keys.alice_prf,
            proof.clone(),
            anchor,
            0,
            75_0000_0000,
            25_0000_0000,
            0x33,
            ShieldedV3Network::Mainnet,
            false,
        );
        assert!(settle_bundle(&first.bundle, &first.witnesses, &first.outputs, &mut reg).unwrap());
        let after_first = registry_counts(&reg);
        assert_eq!(reg.spent_nullifier_count(), 1);

        for i in 1..8u32 {
            let mut seed_bytes = [0xE0u8; 32];
            seed_bytes[0] = i as u8;
            seed_bytes[31] = i as u8 + 0x10;
            let rogue_seed = ZeroizingSeed::from_mut_array(&mut seed_bytes).unwrap();
            let attempt = build_spend(
                &keys,
                &input,
                &rogue_seed,
                proof.clone(),
                anchor,
                i,
                75_0000_0000,
                25_0000_0000,
                0x33,
                ShieldedV3Network::Mainnet,
                false,
            );
            // Each rogue seed derives a distinct, unspent nullifier — the old code settled these.
            assert_ne!(
                attempt.bundle.inputs[0].nullifier,
                first.bundle.inputs[0].nullifier
            );
            assert!(
                !settle_bundle(&attempt.bundle, &attempt.witnesses, &attempt.outputs, &mut reg)
                    .unwrap(),
                "rogue-seed spend {} must be refused",
                i
            );
            assert_eq!(
                registry_counts(&reg),
                after_first,
                "registry changed by refused spend {}",
                i
            );
        }
        // Only 100 tokens ever left the note: one spend settled, seven refused.
        assert_eq!(reg.spent_nullifier_count(), 1);
        assert_eq!(reg.acceptance_len(), 2);
    }

    #[test]
    fn spend_with_anchor_unknown_to_registry_is_refused() {
        // Finding 2 regression: the anchor must be a root the registry itself produced.
        let keys = test_keys();

        // (a) Empty registry: a note minted in a private tree cannot be withdrawn, not even
        // i64::MAX units.
        let mut reg = SettlementRegistryV3::new();
        let mut private = SparseNoteTreeV3::new();
        let evil = alice_note(&keys, MAX_SHIELDED_V3_AMOUNT, [0xEE; 32]);
        let (pos, anchor) = private.append(evil.commitment().unwrap()).unwrap();
        assert_eq!(pos, 0);
        let proof = private.prove(pos).unwrap();
        let bob_take = MAX_SHIELDED_V3_AMOUNT - 25_0000_0000;
        let fx = build_spend(
            &keys,
            &evil,
            &keys.alice_prf,
            proof,
            anchor,
            0,
            bob_take,
            25_0000_0000,
            0x33,
            ShieldedV3Network::Mainnet,
            false,
        );
        // The bundle is internally consistent (proof verifies against its own anchor)...
        assert!(fx.bundle.inputs[0]
            .merkle_proof
            .verify(&fx.bundle.anchor_root)
            .unwrap());
        // ...but the registry never produced that anchor, so settlement refuses it untouched.
        assert!(!settle_bundle(&fx.bundle, &fx.witnesses, &fx.outputs, &mut reg).unwrap());
        assert_eq!(registry_counts(&reg), (0, 0, 0, 0, 0, 0));

        // (b) After a genuine deposit the same-shaped spend settles — and after rolling the
        // deposit back, the note can no longer be withdrawn.
        let mut reg2 = SettlementRegistryV3::new();
        let mut mirror = SparseNoteTreeV3::new();
        let (proof2, anchor2, _, _) = deposit_note(
            &evil,
            l1_id(0xF1, 0),
            ShieldedV3Network::Mainnet,
            &mut mirror,
            &mut reg2,
        );
        assert_eq!(anchor2, anchor);
        let fx2 = build_spend(
            &keys,
            &evil,
            &keys.alice_prf,
            proof2,
            anchor2,
            0,
            bob_take,
            25_0000_0000,
            0x33,
            ShieldedV3Network::Mainnet,
            false,
        );
        assert!(settle_bundle(&fx2.bundle, &fx2.witnesses, &fx2.outputs, &mut reg2).unwrap());
        reg2.rollback_to(0).unwrap();
        assert!(!reg2.is_anchor_accepted(&anchor2));
        assert!(!settle_bundle(&fx2.bundle, &fx2.witnesses, &fx2.outputs, &mut reg2).unwrap());
        assert_eq!(registry_counts(&reg2), (0, 0, 0, 0, 0, 0));
    }

    #[test]
    fn deposit_only_bundle_with_same_l1_deposit_settles_only_once() {
        // Finding 3 regression: a deposit-only bundle references a single-use L1 deposit.
        let keys = test_keys();
        let mut reg = SettlementRegistryV3::new();
        let note = alice_note(&keys, 50_0000_0000, [0xD0; 32]);
        let (dep, outs) =
            build_deposit_for_opening(&note, l1_id(0x11, 7), ShieldedV3Network::Mainnet);
        assert!(settle_bundle(&dep, &[], &outs, &mut reg).unwrap());
        let after_first = registry_counts(&reg);
        assert_eq!(reg.acceptance_len(), 1);
        assert_eq!(reg.note_count(), 1);

        // Same L1 deposit again: refused, registry untouched (no second 50-token note).
        assert!(!settle_bundle(&dep, &[], &outs, &mut reg).unwrap());
        assert_eq!(registry_counts(&reg), after_first);

        // The gate is the L1 id, not the note: a distinct L1 deposit settles normally.
        let (dep2, outs2) =
            build_deposit_for_opening(&note, l1_id(0x22, 7), ShieldedV3Network::Mainnet);
        assert!(settle_bundle(&dep2, &[], &outs2, &mut reg).unwrap());
        assert_eq!(reg.acceptance_len(), 2);
    }

    #[test]
    fn bundle_signed_for_another_network_is_refused() {
        // Finding 4 regression: a registry settles only its own network's bundles.
        let keys = test_keys();
        let mut main_reg = SettlementRegistryV3::new();
        let mut regtest_reg = SettlementRegistryV3::new_with_network(ShieldedV3Network::Regtest);
        assert_eq!(main_reg.network(), ShieldedV3Network::Mainnet);

        let input = alice_note(&keys, 100_0000_0000, [0x11; 32]);
        let mut mirror = SparseNoteTreeV3::new();
        let (pos, anchor) = mirror.append(input.commitment().unwrap()).unwrap();
        let proof = mirror.prove(pos).unwrap();

        // Same note honestly deposited on both networks (distinct L1 deposits).
        let (main_dep, main_outs) =
            build_deposit_for_opening(&input, l1_id(0xC1, 0), ShieldedV3Network::Mainnet);
        assert!(settle_bundle(&main_dep, &[], &main_outs, &mut main_reg).unwrap());
        let (rt_dep, rt_outs) =
            build_deposit_for_opening(&input, l1_id(0xC2, 0), ShieldedV3Network::Regtest);
        assert!(settle_bundle(&rt_dep, &[], &rt_outs, &mut regtest_reg).unwrap());

        // A regtest-signed spend is valid on regtest...
        let rt_spend = build_spend(
            &keys,
            &input,
            &keys.alice_prf,
            proof,
            anchor,
            0,
            75_0000_0000,
            25_0000_0000,
            0x33,
            ShieldedV3Network::Regtest,
            false,
        );
        assert!(settle_bundle(
            &rt_spend.bundle,
            &rt_spend.witnesses,
            &rt_spend.outputs,
            &mut regtest_reg
        )
        .unwrap());

        // ...but refused by the mainnet registry even though its anchor is known there.
        assert!(main_reg.is_anchor_accepted(&anchor));
        let before = registry_counts(&main_reg);
        assert!(!settle_bundle(
            &rt_spend.bundle,
            &rt_spend.witnesses,
            &rt_spend.outputs,
            &mut main_reg
        )
        .unwrap());
        assert_eq!(registry_counts(&main_reg), before);
        // Deposits are network-gated too.
        assert!(!settle_bundle(&rt_dep, &[], &rt_outs, &mut main_reg).unwrap());
        assert_eq!(registry_counts(&main_reg), before);
    }

    #[test]
    fn snapshot_with_impossible_counts_is_rejected_without_huge_allocation() {
        // Finding 5 regression: every count is capped / feasibility-checked before allocating.
        fn header(n_records: u32) -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"MCS3REG2");
            v.push(ShieldedV3Network::Mainnet as u8);
            v.extend_from_slice(&n_records.to_be_bytes());
            v
        }
        // 48-byte-style vector: one record header with a huge nullifier count.
        let mut v = header(1);
        v.extend_from_slice(&[0xAA; 32]);
        v.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(SettlementRegistryV3::from_bytes(&v).is_err());

        // Huge leaf count.
        let mut v = header(1);
        v.extend_from_slice(&[0xAA; 32]);
        v.extend_from_slice(&0u32.to_be_bytes());
        v.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(SettlementRegistryV3::from_bytes(&v).is_err());

        // Huge output count.
        let mut v = header(1);
        v.extend_from_slice(&[0xAA; 32]);
        v.extend_from_slice(&0u32.to_be_bytes());
        v.extend_from_slice(&0u32.to_be_bytes());
        v.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(SettlementRegistryV3::from_bytes(&v).is_err());

        // Huge record count the remaining bytes cannot possibly contain.
        let mut v = header(u32::MAX);
        v.extend_from_slice(&[0u8; 40]);
        assert!(SettlementRegistryV3::from_bytes(&v).is_err());

        // Unknown network id fails closed.
        let mut v = header(0);
        v[8] = 0xFF;
        assert!(SettlementRegistryV3::from_bytes(&v).is_err());

        // Bad L1 flag fails closed.
        let mut v = header(1);
        v.extend_from_slice(&[0xAA; 32]);
        v.extend_from_slice(&0u32.to_be_bytes());
        v.extend_from_slice(&0u32.to_be_bytes());
        v.extend_from_slice(&0u32.to_be_bytes());
        v.push(0x02);
        assert!(SettlementRegistryV3::from_bytes(&v).is_err());

        // A registry with MORE than MAX_SHIELDED_V3_INPUTS accepted bundles must still load:
        // the journal length is bounded by the remaining bytes, not capped at 8.
        let keys = test_keys();
        let mut reg = SettlementRegistryV3::new();
        for i in 0..10u32 {
            let mut blind = [0xB0u8; 32];
            blind[0] = i as u8;
            blind[31] = (i as u8).wrapping_add(1);
            let note = alice_note(&keys, 1_0000_0000, blind);
            let (dep, outs) =
                build_deposit_for_opening(&note, l1_id(0xD0, i), ShieldedV3Network::Mainnet);
            assert!(settle_bundle(&dep, &[], &outs, &mut reg).unwrap());
        }
        assert_eq!(reg.acceptance_len(), 10);
        let snap = reg.to_bytes();
        let restored = SettlementRegistryV3::from_bytes(&snap).unwrap();
        assert_eq!(restored, reg);
    }
}
