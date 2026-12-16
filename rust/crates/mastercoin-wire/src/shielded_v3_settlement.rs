//! Settlement-layer duties for `shielded v3` (issue #271, doc §4.2).
//!
//! [`crate::shielded_v3::ShieldedV3Bundle::verify_public_authorization`] is explicitly NOT a
//! settlement gate: it does not check nullifier derivation, and it enforces WOTS+
//! `(owner_pq_root, leaf_index)` uniqueness only within a single bundle. This module is the
//! layer that closes both gaps for the wire/reference implementation:
//!
//! - [`verify_for_settlement`] refuses to settle any spend bundle on public authorization
//!   alone. Settlement requires the openings path
//!   ([`crate::shielded_v3::ShieldedV3Bundle::verify_with_openings`]), which verifies each
//!   nullifier against the note commitment and the owner's nullifier PRF seed under the
//!   `Mastercoin:Nullifier:v3` domain separation, plus value conservation.
//! - [`SettlementRegistryV3`] tracks cross-bundle state: the spent-nullifier set and the
//!   used WOTS+ `(owner_pq_root, leaf_index)` pairs, so a leaf or a nullifier accepted in one
//!   bundle can never be accepted again in a later bundle.
//!
//! Scope: wire/reference only. No activation, no consensus changes, no STARK relation — in
//! production the same two duties are discharged by the STARK relation plus the settlement
//! chain's spent/used sets; this module is the auditable pure-`SHA-256` reference for them.
//!
//! Replay / reorg semantics (deterministic, stated not hand-waved):
//! - Bundles are accepted strictly in registry order; every accepted bundle appends one
//!   journal record `(bundle_sighash, nullifiers, used_leaves)` in acceptance order.
//! - The spent/used sets are a pure function of the journal: replaying the journal in order
//!   from an empty registry reproduces exactly the same sets.
//! - A reorg that drops the last `k` accepted bundles is handled by
//!   [`SettlementRegistryV3::rollback_to`] with the acceptance length from before those
//!   bundles: the journal is truncated and the sets are rebuilt from the surviving journal,
//!   so nullifiers and WOTS+ leaves from orphaned bundles become spendable again, and no
//!   other bundle's entries are affected.

use std::collections::BTreeSet;

use crate::error::WireError;
use crate::pq_hash::ZeroizingSeed;
use crate::shielded_v3::{NoteOpeningV3, ShieldedV3Bundle};

const REGISTRY_SNAPSHOT_MAGIC: &[u8; 8] = b"MCS3REG1";

/// One accepted bundle's contribution to the settlement registry, in acceptance order.
#[derive(Clone, Debug, PartialEq, Eq)]
struct AcceptedBundle {
    sighash: [u8; 32],
    nullifiers: Vec<[u8; 32]>,
    used_leaves: Vec<([u8; 32], u32)>,
}

/// Cross-bundle settlement state for `shielded v3`: spent nullifiers + used WOTS+ leaves.
///
/// In-memory, with a deterministic snapshot serialization ([`Self::to_bytes`] /
/// [`Self::from_bytes`]) so a node can persist it and restart without losing double-spend
/// or leaf-reuse protection. Sets iterate in sorted order, so snapshots are byte-for-byte
/// reproducible for the same acceptance history.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettlementRegistryV3 {
    spent_nullifiers: BTreeSet<[u8; 32]>,
    used_leaves: BTreeSet<([u8; 32], u32)>,
    journal: Vec<AcceptedBundle>,
}

impl SettlementRegistryV3 {
    pub fn new() -> Self {
        Self::default()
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

    pub fn is_nullifier_spent(&self, nullifier: &[u8; 32]) -> bool {
        self.spent_nullifiers.contains(nullifier)
    }

    pub fn is_leaf_used(&self, owner_pq_root: &[u8; 32], leaf_index: u32) -> bool {
        self.used_leaves.contains(&(*owner_pq_root, leaf_index))
    }

    /// Check a bundle against the cross-bundle sets WITHOUT mutating anything.
    /// Returns `false` if any input nullifier is already spent or any input's
    /// `(owner_pq_root, leaf_index)` pair was used by an earlier accepted bundle.
    pub fn check_bundle_against_registry(&self, bundle: &ShieldedV3Bundle) -> bool {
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
        let rec = AcceptedBundle {
            sighash: bundle.sighash()?,
            nullifiers: bundle.inputs.iter().map(|i| i.nullifier).collect(),
            used_leaves: bundle
                .inputs
                .iter()
                .map(|i| (i.owner_pq_root, i.pq_signature.leaf_index))
                .collect(),
        };
        for nf in &rec.nullifiers {
            self.spent_nullifiers.insert(*nf);
        }
        for leaf in &rec.used_leaves {
            self.used_leaves.insert(*leaf);
        }
        self.journal.push(rec);
        Ok(())
    }

    /// Reorg rollback: truncate the journal to `target_len` accepted bundles and rebuild
    /// the spent/used sets from the surviving journal. Entries contributed solely by
    /// orphaned bundles become spendable again; shared entries cannot exist (a nullifier
    /// or leaf is accepted at most once), so rebuilding is exact.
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
        for rec in &self.journal {
            for nf in &rec.nullifiers {
                self.spent_nullifiers.insert(*nf);
            }
            for leaf in &rec.used_leaves {
                self.used_leaves.insert(*leaf);
            }
        }
        Ok(())
    }

    /// Deterministic snapshot: magic, journal length, then per record the sighash,
    /// nullifier count + nullifiers, leaf count + `(root, leaf_index)` pairs, all
    /// big-endian. The sets are NOT serialized separately — they are rebuilt from the
    /// journal on load, which keeps snapshot and sets from ever disagreeing.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(REGISTRY_SNAPSHOT_MAGIC);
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
        let n_records = take_u32(bytes, &mut pos)? as usize;
        let mut reg = Self::new();
        for _ in 0..n_records {
            let sighash = take_32(bytes, &mut pos)?;
            let n_nf = take_u32(bytes, &mut pos)? as usize;
            let mut nullifiers = Vec::with_capacity(n_nf);
            for _ in 0..n_nf {
                nullifiers.push(take_32(bytes, &mut pos)?);
            }
            let n_leaves = take_u32(bytes, &mut pos)? as usize;
            let mut used_leaves = Vec::with_capacity(n_leaves);
            for _ in 0..n_leaves {
                let root = take_32(bytes, &mut pos)?;
                let leaf = take_u32(bytes, &mut pos)?;
                used_leaves.push((root, leaf));
            }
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
            reg.journal.push(AcceptedBundle {
                sighash,
                nullifiers,
                used_leaves,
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
/// the openings path (`verify_with_openings`), which checks every nullifier's PRF
/// derivation against its note commitment and leaf position, every opening's commitment,
/// and value conservation — on top of the public authorization checks and the registry's
/// cross-bundle spent-nullifier / used-leaf sets. Deposit-only bundles (no shielded
/// inputs) settle on structure + public checks, as there is no nullifier or leaf to gate.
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
    // registry's spent set, then the nullifier-derivation and conservation checks.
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
        derive_nullifier_prf_seed, derive_nullifier_v3, ShieldedV3AuthorizedInput,
        ShieldedV3Network, SparseNoteTreeV3, SHIELDED_V3_VERSION,
    };

    struct Fixture {
        bundle: ShieldedV3Bundle,
        witnesses: Vec<(NoteOpeningV3, ZeroizingSeed)>,
        outputs: Vec<NoteOpeningV3>,
        alice_prf_bytes: [u8; 32],
        note_commitment: [u8; 32],
        leaf_position: u32,
        alice_root: [u8; 32],
    }

    /// One-input bundle: Alice spends a 100.0 note of asset 3 to Bob (75.0) with 25.0 change,
    /// signed with WOTS+ leaf `sign_leaf` of a fresh keypair on Alice's root.
    fn build_bundle(sign_leaf: u32, blinding: [u8; 32], out_blinding: u8) -> Fixture {
        build_bundle_inner(sign_leaf, blinding, out_blinding, false)
    }

    fn build_bundle_inner(
        sign_leaf: u32,
        blinding: [u8; 32],
        out_blinding: u8,
        fabricate_nullifier: bool,
    ) -> Fixture {
        let alice_seed = ZeroizingSeed::from_mut_array(&mut [0x51; 32]).unwrap();
        let bob_seed = ZeroizingSeed::from_mut_array(&mut [0x62; 32]).unwrap();
        let alice_kp = HashMerkleKeypair::from_zeroizing_seed(&alice_seed, 3).unwrap();
        let bob_kp = HashMerkleKeypair::from_zeroizing_seed(&bob_seed, 2).unwrap();
        let alice_prf = derive_nullifier_prf_seed(&alice_seed).unwrap();
        let alice_prf_bytes = *alice_prf.as_bytes();

        let in_op = NoteOpeningV3::new(3, 100_0000_0000, alice_kp.root(), blinding).unwrap();
        let c_in = in_op.commitment().unwrap();
        let mut tree = SparseNoteTreeV3::new();
        let (pos, anchor) = tree.append(c_in).unwrap();
        let proof = tree.prove(pos).unwrap();
        let nf = if fabricate_nullifier {
            // The owner signs the bundle sighash (which covers the nullifier), so a
            // fabricated nullifier is fully authorized at the public layer.
            sha256(b"fabricated-nullifier")
        } else {
            derive_nullifier_v3(&alice_prf, &c_in, pos).unwrap()
        };

        let out_bob = NoteOpeningV3::new(3, 75_0000_0000, bob_kp.root(), [out_blinding; 32]).unwrap();
        let out_chg = NoteOpeningV3::new(3, 25_0000_0000, alice_kp.root(), [out_blinding.wrapping_add(1); 32]).unwrap();
        let c_out_bob = out_bob.commitment().unwrap();
        let c_out_chg = out_chg.commitment().unwrap();

        let dummy = alice_kp.sign_at_leaf(sign_leaf, &[0x99; 32]).unwrap();
        let mut bundle = ShieldedV3Bundle {
            version: SHIELDED_V3_VERSION,
            network: ShieldedV3Network::Mainnet,
            asset_id: 3,
            anchor_root: anchor,
            inputs: vec![ShieldedV3AuthorizedInput {
                merkle_proof: proof,
                nullifier: nf,
                owner_pq_root: alice_kp.root(),
                pq_signature: dummy,
            }],
            output_commitments: vec![c_out_bob, c_out_chg],
            public_deposit_amount: 0,
            public_withdraw_amount: 0,
            public_binding_context: sha256(b"settlement-test"),
        };
        let sighash = bundle.sighash().unwrap();
        bundle.inputs[0].pq_signature = alice_kp.sign_at_leaf(sign_leaf, &sighash).unwrap();

        let prf_copy = ZeroizingSeed::from_mut_array(&mut alice_prf_bytes.clone()).unwrap();
        Fixture {
            bundle,
            witnesses: vec![(in_op, prf_copy)],
            outputs: vec![out_bob, out_chg],
            alice_prf_bytes,
            note_commitment: c_in,
            leaf_position: pos,
            alice_root: alice_kp.root(),
        }
    }

    #[test]
    fn fabricated_nullifier_passes_public_but_is_rejected_at_settlement() {
        let fx = build_bundle_inner(0, [0x11; 32], 0x33, true);
        // The owner key signed this bundle (sighash covers the fabricated nullifier), so
        // public authorization passes with an empty spent set — proving the public layer
        // alone is not a settlement gate.
        let empty = BTreeSet::new();
        assert!(fx.bundle.verify_public_authorization(&empty).unwrap());
        // Settlement must refuse: the nullifier is not the PRF derivation for this note.
        let reg = SettlementRegistryV3::new();
        assert!(!verify_for_settlement(&fx.bundle, &fx.witnesses, &fx.outputs, &reg).unwrap());
    }

    #[test]
    fn settle_then_double_spend_and_cross_bundle_leaf_reuse_rejected() {
        let fx = build_bundle(0, [0x11; 32], 0x33);
        let mut reg = SettlementRegistryV3::new();
        assert!(settle_bundle(&fx.bundle, &fx.witnesses, &fx.outputs, &mut reg).unwrap());
        assert_eq!(reg.acceptance_len(), 1);
        assert!(reg.is_nullifier_spent(&fx.bundle.inputs[0].nullifier));
        assert!(reg.is_leaf_used(&fx.alice_root, 0));

        // Exact replay = double-spend: rejected, registry untouched.
        assert!(!settle_bundle(&fx.bundle, &fx.witnesses, &fx.outputs, &mut reg).unwrap());
        assert_eq!(reg.acceptance_len(), 1);

        // A different note (different commitment + nullifier) signed with the SAME WOTS+
        // leaf 0 of the same owner root: valid in isolation, rejected at settlement.
        let fx2 = build_bundle(0, [0x77; 32], 0x55);
        assert_ne!(fx2.note_commitment, fx.note_commitment);
        let fresh = SettlementRegistryV3::new();
        assert!(verify_for_settlement(&fx2.bundle, &fx2.witnesses, &fx2.outputs, &fresh).unwrap());
        assert!(!settle_bundle(&fx2.bundle, &fx2.witnesses, &fx2.outputs, &mut reg).unwrap());
        assert_eq!(reg.acceptance_len(), 1);

        // The same second note signed with a fresh leaf settles fine.
        let fx3 = build_bundle(1, [0x77; 32], 0x55);
        assert_eq!(fx3.leaf_position, fx2.leaf_position);
        assert!(settle_bundle(&fx3.bundle, &fx3.witnesses, &fx3.outputs, &mut reg).unwrap());
        assert_eq!(reg.acceptance_len(), 2);
        let _ = fx.alice_prf_bytes;
    }

    #[test]
    fn registry_snapshot_round_trip_and_reorg_rollback() {
        let fx = build_bundle(0, [0x11; 32], 0x33);
        let mut reg = SettlementRegistryV3::new();
        assert!(settle_bundle(&fx.bundle, &fx.witnesses, &fx.outputs, &mut reg).unwrap());

        let snap = reg.to_bytes();
        let restored = SettlementRegistryV3::from_bytes(&snap).unwrap();
        assert_eq!(restored, reg);
        assert_eq!(restored.to_bytes(), snap);
        // Restored registry still blocks the double-spend.
        assert!(!verify_for_settlement(&fx.bundle, &fx.witnesses, &fx.outputs, &restored).unwrap());

        // Reorg: roll back the only accepted bundle; its nullifier and leaf free up and
        // the same bundle can settle again on the new fork.
        reg.rollback_to(0).unwrap();
        assert_eq!(reg.spent_nullifier_count(), 0);
        assert_eq!(reg.used_leaf_count(), 0);
        assert!(settle_bundle(&fx.bundle, &fx.witnesses, &fx.outputs, &mut reg).unwrap());
        assert!(reg.rollback_to(2).is_err());
    }
}
