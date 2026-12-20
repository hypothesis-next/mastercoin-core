//! Adversarial tests for the authenticated ingest path of
//! `RustL1AnchorVerifier` (P41): a checkpoint is recorded only
//! after its operator quorum signatures verify. An unsigned or
//! invalidly signed checkpoint is refused and records nothing, so
//! an attacker cannot poison an epoch slot or trigger equivocation
//! handling with a forged payload; two valid conflicting signed
//! checkpoints still surface as equivocation.

use std::collections::BTreeMap;

use mastercoin_shielded::force_exit::{synthetic_pubkey, synthetic_secret};
use mastercoin_shielded::l1_bridge::RustL1AnchorVerifier;
use mastercoin_shielded::operator::{checkpoint_signing_context, QuorumCheckpoint};
use mastercoin_shielded::shielded::prove_schnorr;

fn signed(pool: &[u8; 32], epoch: u32, root: &[u8; 32], signers: &[&[u8]]) -> QuorumCheckpoint {
    let ctx = checkpoint_signing_context(pool, epoch, root);
    let mut attestations = BTreeMap::new();
    for label in signers {
        let sig = prove_schnorr(synthetic_secret(label), &ctx).serialize();
        attestations.insert(String::from_utf8_lossy(label).into_owned(), sig);
    }
    QuorumCheckpoint {
        pool_id: *pool,
        epoch,
        state_root: *root,
        attestations,
    }
}

fn pubkeys() -> BTreeMap<String, [u8; 33]> {
    ["op1", "op2", "op3"]
        .iter()
        .map(|id| (id.to_string(), synthetic_pubkey(id.as_bytes())))
        .collect()
}

#[test]
fn unsigned_or_invalid_checkpoint_refused_and_records_nothing() {
    let pool = [7u8; 32];
    let root = [11u8; 32];
    let keys = pubkeys();
    let mut v = RustL1AnchorVerifier::default();
    // No attestations at all.
    let unsigned = QuorumCheckpoint {
        pool_id: pool,
        epoch: 3,
        state_root: root,
        attestations: BTreeMap::new(),
    };
    assert!(v.ingest_quorum_checkpoint(100, &unsigned, &keys, 2).is_err());
    // Operator ids named, garbage signature bytes.
    let mut garbage = unsigned.clone();
    garbage.attestations.insert("op1".to_string(), vec![0xABu8; 65]);
    garbage.attestations.insert("op2".to_string(), vec![0xCDu8; 65]);
    assert!(v.ingest_quorum_checkpoint(100, &garbage, &keys, 2).is_err());
    // Properly signed, but by non-operators.
    let outsiders: [&[u8]; 2] = [b"mallory", b"eve"];
    let forged = signed(&pool, 3, &root, &outsiders);
    assert!(v.ingest_quorum_checkpoint(100, &forged, &keys, 2).is_err());
    // One genuine operator is below quorum.
    let one: [&[u8]; 1] = [b"op1"];
    let below_quorum = signed(&pool, 3, &root, &one);
    assert!(v.ingest_quorum_checkpoint(100, &below_quorum, &keys, 2).is_err());
    // None of the refused checkpoints touched recorded state: the
    // epoch slot is not poisoned and the honest checkpoint records.
    assert!(v.anchored.is_empty());
    let two: [&[u8]; 2] = [b"op1", b"op2"];
    let honest = signed(&pool, 3, &root, &two);
    assert!(v.ingest_quorum_checkpoint(100, &honest, &keys, 2).is_ok());
    assert_eq!(v.anchored.len(), 1);
}

#[test]
fn two_valid_conflicting_signed_checkpoints_still_equivocation() {
    let pool = [7u8; 32];
    let keys = pubkeys();
    let two: [&[u8]; 2] = [b"op1", b"op2"];
    let mut v = RustL1AnchorVerifier::default();
    let first = signed(&pool, 3, &[11u8; 32], &two);
    assert!(v.ingest_quorum_checkpoint(100, &first, &keys, 2).is_ok());
    // A forged conflicting checkpoint is refused as
    // unauthenticated — it must not trigger equivocation handling,
    // and the recorded root stays the honest one.
    let forged_conflict = signed(&pool, 3, &[22u8; 32], &[b"mallory", b"eve"]);
    let err = v.ingest_quorum_checkpoint(101, &forged_conflict, &keys, 2).unwrap_err();
    assert!(err.contains("not authenticated"), "got: {err}");
    assert!(!err.contains("equivocation"), "got: {err}");
    assert!(v.anchored.values().all(|(_, r)| *r == [11u8; 32]));
    // A genuine conflicting quorum checkpoint is equivocation.
    let real_conflict = signed(&pool, 3, &[22u8; 32], &[b"op2", b"op3"]);
    let err = v.ingest_quorum_checkpoint(101, &real_conflict, &keys, 2).unwrap_err();
    assert!(err.contains("equivocation"), "got: {err}");
}
