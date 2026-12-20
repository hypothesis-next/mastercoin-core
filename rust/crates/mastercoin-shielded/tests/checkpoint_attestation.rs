//! Adversarial tests for finding N3 from the PR #475 re-audit of
//! PR #416: a quorum checkpoint's attestation must be signature
//! verification, not key-listing. Operator pubkeys are public, so
//! anyone can *name* them; only a signature that verifies under an
//! expected operator key over the checkpoint payload counts.
//!
//! (a) listing operator pubkeys with no valid signatures: refused;
//! (b) signed by fewer than the 2-of-3 threshold: refused;
//! (c) correctly signed by a quorum: accepted.

use mastercoin_shielded::force_exit::*;
use mastercoin_shielded::secp256k1::Scalar;
use mastercoin_shielded::sha256::sha256;

fn ops() -> [[u8; 33]; 3] {
    [synthetic_pubkey(b"op1"), synthetic_pubkey(b"op2"), synthetic_pubkey(b"op3")]
}
fn op_secrets() -> [Scalar; 3] {
    [synthetic_secret(b"op1"), synthetic_secret(b"op2"), synthetic_secret(b"op3")]
}
fn fixture() -> (BindingRegistry, BindingProof, [u8; 32]) {
    let mut reg = BindingRegistry::new(0);
    let mut note = [0u8; 33];
    note[0] = 0x02;
    note[1..].copy_from_slice(&sha256(&[5u8; 32]));
    let vault = Outpoint { tx_hash: [9u8; 32], vout: 0 };
    let idx = reg.bind(&note, &vault, 100_000).unwrap();
    let proof = BindingProof {
        note_commitment: note,
        vault_outpoint: vault,
        denomination_sats: 100_000,
        network_tag: 0,
        merkle: reg.prove(idx).unwrap(),
    };
    (reg, proof, [42u8; 32])
}

/// (a) A checkpoint listing both operator pubkeys over the correct
/// payload but bearing no valid signatures is refused.
#[test]
fn n3_a_checkpoint_listing_operator_pubkeys_without_signatures_refused() {
    let (reg, proof, pool) = fixture();
    for signature in [Vec::new(), vec![0u8; 65], vec![0xABu8; 65]] {
        let forged = QuorumCheckpoint {
            payload: anchor_binding_root(&pool, 1, &reg).to_vec(),
            attestations: vec![
                CheckpointAttestation { pubkey: ops()[0], signature: signature.clone() },
                CheckpointAttestation { pubkey: ops()[1], signature },
            ],
        };
        assert_eq!(
            wallet_verify_binding(&proof, &forged, &pool, &ops(), 1),
            Err(ForceExitError::CheckpointNotAuthenticated)
        );
    }
    assert_eq!(
        wallet_verify_binding(&proof, &unsigned_checkpoint(&pool, 1, &reg), &pool, &ops(), 1),
        Err(ForceExitError::CheckpointNotAuthenticated)
    );
}

/// (b) A checkpoint signed by fewer than the quorum threshold —
/// one operator, one operator twice, or two non-operators — is
/// refused.
#[test]
fn n3_b_checkpoint_signed_below_quorum_threshold_refused() {
    let (reg, proof, pool) = fixture();
    let secrets = op_secrets();
    let outsiders = [synthetic_secret(b"mallory"), synthetic_secret(b"eve")];
    for forged in [
        quorum_checkpoint(&pool, 1, &reg, &secrets[..1]),
        quorum_checkpoint(&pool, 1, &reg, &[secrets[0], secrets[0]]),
        quorum_checkpoint(&pool, 1, &reg, &outsiders),
        // One genuine operator plus one outsider is still 1-of-3.
        quorum_checkpoint(&pool, 1, &reg, &[secrets[0], outsiders[0]]),
    ] {
        assert_eq!(
            wallet_verify_binding(&proof, &forged, &pool, &ops(), 1),
            Err(ForceExitError::CheckpointNotAuthenticated)
        );
    }
    // Genuine quorum signatures transplanted onto another epoch's
    // payload do not authenticate it (context binds pool/epoch/root).
    let mut transplanted = quorum_checkpoint(&pool, 1, &reg, &secrets[..2]);
    transplanted.payload = anchor_binding_root(&pool, 2, &reg).to_vec();
    assert_eq!(
        wallet_verify_binding(&proof, &transplanted, &pool, &ops(), 2),
        Err(ForceExitError::CheckpointNotAuthenticated)
    );
}

fn conflicting_registry() -> BindingRegistry {
    // A different root for the same pool/epoch: the empty registry.
    BindingRegistry::new(0)
}

/// Equivocation, unsigned side: an attacker with no operator key
/// encodes a conflicting MSC1 payload (the pool tag is publicly
/// derivable) and presents it against the honest signed
/// checkpoint. It must not be treated as equivocation, in either
/// argument position, and neither must two unsigned payloads.
#[test]
fn equiv_unsigned_conflicting_payload_not_treated_as_equivocation() {
    let (reg, _proof, pool) = fixture();
    let secrets = op_secrets();
    let honest = quorum_checkpoint(&pool, 1, &reg, &secrets[..2]);
    let unsigned_conflict = unsigned_checkpoint(&pool, 1, &conflicting_registry());
    assert!(detect_equivocation(&honest, &unsigned_conflict, &pool, &ops()).is_none());
    assert!(detect_equivocation(&unsigned_conflict, &honest, &pool, &ops()).is_none());
    let unsigned_honest = unsigned_checkpoint(&pool, 1, &reg);
    assert!(detect_equivocation(&unsigned_honest, &unsigned_conflict, &pool, &ops()).is_none());
    assert_eq!(
        verify_checkpoint_quorum(&unsigned_conflict, &pool, &ops()),
        Err(ForceExitError::CheckpointNotAuthenticated)
    );
}

/// Equivocation, invalid-signature side: a conflicting checkpoint
/// that names the public operator keys but carries garbage
/// signatures, valid outsider signatures, a single operator
/// signature, or genuine signatures transplanted from another
/// root must be refused as evidence — none registers as
/// equivocation against the honest checkpoint.
#[test]
fn equiv_invalid_signature_conflicting_payload_refused() {
    let (reg, _proof, pool) = fixture();
    let secrets = op_secrets();
    let honest = quorum_checkpoint(&pool, 1, &reg, &secrets[..2]);
    let conflict_reg = conflicting_registry();
    let listing_only = QuorumCheckpoint {
        payload: anchor_binding_root(&pool, 1, &conflict_reg).to_vec(),
        attestations: vec![
            CheckpointAttestation { pubkey: ops()[0], signature: vec![0xABu8; 65] },
            CheckpointAttestation { pubkey: ops()[1], signature: vec![0xCDu8; 65] },
        ],
    };
    let outsiders = [synthetic_secret(b"mallory"), synthetic_secret(b"eve")];
    let mut transplanted = quorum_checkpoint(&pool, 1, &reg, &secrets[..2]);
    transplanted.payload = anchor_binding_root(&pool, 1, &conflict_reg).to_vec();
    for forged in [
        listing_only,
        quorum_checkpoint(&pool, 1, &conflict_reg, &outsiders),
        quorum_checkpoint(&pool, 1, &conflict_reg, &secrets[..1]),
        quorum_checkpoint(&pool, 1, &conflict_reg, &[secrets[0], secrets[0]]),
        transplanted,
    ] {
        assert_eq!(
            verify_checkpoint_quorum(&forged, &pool, &ops()),
            Err(ForceExitError::CheckpointNotAuthenticated)
        );
        assert!(detect_equivocation(&honest, &forged, &pool, &ops()).is_none());
        assert!(detect_equivocation(&forged, &honest, &pool, &ops()).is_none());
    }
}

/// Equivocation, genuine case: two conflicting checkpoints, each
/// validly quorum-signed for the same pool and epoch, are still
/// detected — including when disjoint operator pairs signed them.
/// The evidence carries both signed checkpoints and re-verifies.
/// Same root or different epoch is not equivocation.
#[test]
fn equiv_two_valid_conflicting_signed_checkpoints_still_detected() {
    let (reg, _proof, pool) = fixture();
    let secrets = op_secrets();
    let a = quorum_checkpoint(&pool, 1, &reg, &secrets[..2]);
    let b = quorum_checkpoint(&pool, 1, &conflicting_registry(), &[secrets[1], secrets[2]]);
    let ev = detect_equivocation(&a, &b, &pool, &ops()).expect("equivocation detected");
    assert_eq!(ev.epoch, 1);
    assert_eq!(ev.root_a, reg.root());
    assert_eq!(ev.root_b, conflicting_registry().root());
    assert_ne!(ev.root_a, ev.root_b);
    assert_eq!(ev.checkpoint_a, a);
    assert_eq!(ev.checkpoint_b, b);
    // Publishable evidence: a third party re-verifies both sides.
    assert!(verify_checkpoint_quorum(&ev.checkpoint_a, &pool, &ops()).is_ok());
    assert!(verify_checkpoint_quorum(&ev.checkpoint_b, &pool, &ops()).is_ok());
    // Same authenticated root: no equivocation.
    let a_again = quorum_checkpoint(&pool, 1, &reg, &[secrets[0], secrets[2]]);
    assert!(detect_equivocation(&a, &a_again, &pool, &ops()).is_none());
    // Different epoch: no equivocation.
    let later = quorum_checkpoint(&pool, 2, &conflicting_registry(), &secrets[..2]);
    assert!(detect_equivocation(&a, &later, &pool, &ops()).is_none());
    // Wrong expected operator set authenticates neither side.
    let strangers = [
        synthetic_pubkey(b"opX"),
        synthetic_pubkey(b"opY"),
        synthetic_pubkey(b"opZ"),
    ];
    assert!(detect_equivocation(&a, &b, &pool, &strangers).is_none());
}

/// (c) A correctly signed checkpoint (2-of-3 or 3-of-3 distinct
/// expected operators) is accepted.
#[test]
fn n3_c_correctly_signed_checkpoint_accepted() {
    let (reg, proof, pool) = fixture();
    let secrets = op_secrets();
    let two = quorum_checkpoint(&pool, 1, &reg, &secrets[..2]);
    assert!(wallet_verify_binding(&proof, &two, &pool, &ops(), 1).is_ok());
    // A different pair, and the full set, also form a quorum.
    let other_pair = quorum_checkpoint(&pool, 1, &reg, &[secrets[1], secrets[2]]);
    assert!(wallet_verify_binding(&proof, &other_pair, &pool, &ops(), 1).is_ok());
    let three = quorum_checkpoint(&pool, 1, &reg, &secrets);
    assert!(wallet_verify_binding(&proof, &three, &pool, &ops(), 1).is_ok());
    assert_eq!(three.signer_pubkeys().len(), 3);
}
