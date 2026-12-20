//! Regression tests for the tier-(c) QA findings on PR #416
//! (verdict on head 79ecbb2). Each `finding_*` test is derived from
//! the QA probe of the same number (Q1/Q2/Q4/Q6) flipped to assert
//! the fixed behaviour; the `minor_*` tests cover the mechanical
//! minors fixed in the same pass. All fail (or fail to compile
//! against the removed vulnerable APIs) on the old head.

use mastercoin_shielded::force_exit::*;
use mastercoin_shielded::sha256::sha256;

fn ops() -> [[u8; 33]; 3] {
    [synthetic_pubkey(b"op1"), synthetic_pubkey(b"op2"), synthetic_pubkey(b"op3")]
}
fn holder() -> [u8; 33] { synthetic_pubkey(b"holder-A") }
fn note(seed: u8) -> [u8; 33] {
    let mut n = [0u8; 33]; n[0] = 0x02;
    n[1..].copy_from_slice(&sha256(&[seed; 32])); n
}
fn op_secrets() -> [mastercoin_shielded::secp256k1::Scalar; 3] {
    [synthetic_secret(b"op1"), synthetic_secret(b"op2"), synthetic_secret(b"op3")]
}
fn quorum(pool: &[u8; 32], epoch: u32, reg: &BindingRegistry) -> QuorumCheckpoint {
    let secrets = op_secrets();
    quorum_checkpoint(pool, epoch, reg, &secrets[..2])
}

/// Finding 1 (F4 / probe Q4): rotation-output verification must bind
/// the recipient. A rotation back to the old holder with the old
/// preimage hash must be refused when the intended recipient differs.
#[test]
fn finding_f4_rotation_must_name_intended_recipient() {
    let seed = [3u8; 32];
    let plan = plan_direct_pegin(100_000, holder(), ops(), 800_000, &seed).unwrap();
    let old = &plan.vaults[0].1;
    let recipient = synthetic_pubkey(b"holder-B");
    let recipient_hash = sha256(&[42u8; 32]);
    let good = old.rebind(recipient, recipient_hash).unwrap();
    assert!(verify_rotation_outputs(old, &good, &recipient, &recipient_hash).is_ok());
    // Sneaky rotation to the old holder with the old preimage hash.
    let sneaky = old.rebind(*old.holder_pubkey(), *old.exit_preimage_hash()).unwrap();
    assert_eq!(
        verify_rotation_outputs(old, &sneaky, &recipient, &recipient_hash),
        Err(ForceExitError::ScriptMismatch)
    );
    // Right holder, wrong preimage hash is likewise refused.
    assert_eq!(
        verify_rotation_outputs(old, &good, &recipient, &sha256(&[1u8; 32])),
        Err(ForceExitError::ScriptMismatch)
    );
}

/// Finding 2 (F5 / probe Q2): one note, one vault, through the only
/// construction path. The registry exposes no mutable state, `bind`
/// refuses the second vault, the audit holds, and only one proof
/// for the note can ever verify.
#[test]
fn finding_f5_registry_offers_no_double_binding_path() {
    let mut reg = BindingRegistry::new(0);
    let n = note(7);
    let va = Outpoint { tx_hash: [0xA1; 32], vout: 0 };
    let vb = Outpoint { tx_hash: [0xB2; 32], vout: 1 };
    let idx = reg.bind(&n, &va, 100_000).unwrap();
    assert_eq!(reg.bind(&n, &vb, 100_000), Err(ForceExitError::DoubleClaim));
    assert_eq!(reg.leaf_count(), 1);
    assert_eq!(reg.binding_index_for_note(&n), Some(idx));
    assert_eq!(reg.binding_index_for_vault(&va), Some(idx));
    assert_eq!(reg.binding_index_for_vault(&vb), None);
    assert!(reg.audit().is_ok());
    // Only the single bound proof verifies (against a quorum checkpoint).
    let pool = [42u8; 32];
    let checkpoint = quorum(&pool, 1, &reg);
    let proof_a = BindingProof { note_commitment: n, vault_outpoint: va,
        denomination_sats: 100_000, network_tag: 0, merkle: reg.prove(idx).unwrap() };
    assert!(wallet_verify_binding(&proof_a, &checkpoint, &pool, &ops(), 1).is_ok());
    let proof_b = BindingProof { note_commitment: n, vault_outpoint: vb,
        denomination_sats: 100_000, network_tag: 0, merkle: reg.prove(idx).unwrap() };
    assert_eq!(
        wallet_verify_binding(&proof_b, &checkpoint, &pool, &ops(), 1),
        Err(ForceExitError::BindingMismatch)
    );
}

/// Finding 3a (F6 / probe Q6, strengthened by N3 / PR #475): a
/// bare, publicly derivable anchor is not authentication, and
/// neither is a checkpoint that merely *lists* the public operator
/// keys. Fewer than 2 distinct expected operators with signatures
/// that verify — including none, key-listing only, one valid
/// signer, a duplicated single signer, and properly signed
/// non-operators — is refused even over the correct root.
#[test]
fn finding_f6_bare_anchor_is_not_authenticated() {
    let mut reg = BindingRegistry::new(0);
    let op = Outpoint { tx_hash: [9u8; 32], vout: 0 };
    let idx = reg.bind(&note(5), &op, 100_000).unwrap();
    let pool = [42u8; 32];
    let proof = BindingProof { note_commitment: note(5), vault_outpoint: op,
        denomination_sats: 100_000, network_tag: 0, merkle: reg.prove(idx).unwrap() };
    let secrets = op_secrets();
    let payload = anchor_binding_root(&pool, 1, &reg).to_vec();
    // N3 core case: both operator pubkeys listed, no valid signature.
    let listing_only = QuorumCheckpoint {
        payload,
        attestations: vec![
            CheckpointAttestation { pubkey: ops()[0], signature: Vec::new() },
            CheckpointAttestation { pubkey: ops()[1], signature: vec![0xABu8; 65] },
        ],
    };
    let outsiders = [synthetic_secret(b"mallory"), synthetic_secret(b"eve")];
    for forged in [
        unsigned_checkpoint(&pool, 1, &reg),
        listing_only,
        quorum_checkpoint(&pool, 1, &reg, &secrets[..1]),
        quorum_checkpoint(&pool, 1, &reg, &[secrets[0], secrets[0]]),
        quorum_checkpoint(&pool, 1, &reg, &outsiders),
    ] {
        assert_eq!(
            wallet_verify_binding(&proof, &forged, &pool, &ops(), 1),
            Err(ForceExitError::CheckpointNotAuthenticated)
        );
    }
    assert!(wallet_verify_binding(&proof, &quorum(&pool, 1, &reg), &pool, &ops(), 1).is_ok());
}

/// Finding 3b (F6 epoch / probe Q6): a stale-epoch checkpoint is
/// refused even with a full quorum; only the current epoch verifies.
#[test]
fn finding_f6_stale_epoch_checkpoint_refused() {
    let mut reg = BindingRegistry::new(0);
    let op = Outpoint { tx_hash: [9u8; 32], vout: 0 };
    let idx = reg.bind(&note(5), &op, 100_000).unwrap();
    let pool = [42u8; 32];
    let proof = BindingProof { note_commitment: note(5), vault_outpoint: op,
        denomination_sats: 100_000, network_tag: 0, merkle: reg.prove(idx).unwrap() };
    let stale = quorum(&pool, 1, &reg);
    assert_eq!(
        wallet_verify_binding(&proof, &stale, &pool, &ops(), 99),
        Err(ForceExitError::StaleCheckpoint)
    );
    assert!(wallet_verify_binding(&proof, &quorum(&pool, 99, &reg), &pool, &ops(), 99).is_ok());
}

/// Blocking Q1/F3 (probe Q1 flipped): exiting one vault publishing
/// another note's nullifier must fail, burn nothing, and leave the
/// victim's genuine exit and the attacker's real pair usable.
#[test]
fn blocking_q1_cross_vault_nullifier_burn_refused() {
    let seed = [31u8; 32];
    let plan = plan_direct_pegin(200_000, holder(), ops(), 800_000, &seed).unwrap();
    let victim = plan.exit_packages[0].clone();
    let mut attacker = plan.exit_packages[1].clone();
    let attacker_real_nf = attacker.nullifier;
    attacker.nullifier = victim.nullifier; // publish victim's nf from own vault
    let mut l1 = L1Harness::new(800_000);
    for (op, v) in &plan.vaults { l1.fund_vault(*op, v.clone()); }
    l1.advance_to(plan.vaults[0].1.cltv_height());
    // The pair is verified as a pair: the forged exit is refused.
    assert_eq!(l1.mine_unilateral_exit(&attacker, 2), Err(ForceExitError::BindingMismatch));
    assert!(l1.is_unspent(&attacker.vault_outpoint), "refused exit must not consume backing");
    assert!(!l1.ledger.is_nullifier_spent(&victim.nullifier), "victim must not be burned");
    // Direct pair-forged import is likewise refused: evidence naming
    // the victim's vault but publishing the attacker's nullifier
    // does not match the registry's bound pair for that vault.
    let mut ledger = ExitLedger::new();
    let mut reg = BindingRegistry::new(0);
    reg.bind(&victim.note_commitment, &victim.vault_outpoint, victim.vault.denomination_sats()).unwrap();
    let mut payload = EXIT_MARKER.to_vec();
    payload.extend_from_slice(&attacker_real_nf);
    let forged_ev = ConfirmedExitEvidence::from_l1_observation(victim.vault_outpoint, payload).unwrap();
    assert_eq!(
        ledger.import_confirmed_exit(&reg, Some(&forged_ev)),
        Err(ForceExitError::BindingMismatch)
    );
    assert!(!ledger.is_nullifier_spent(&attacker_real_nf));
    // Victim's genuine exit still succeeds, exactly once.
    let tx = l1.mine_unilateral_exit(&victim, 2).unwrap();
    assert!(tx.payout_sats > 0);
    assert_eq!(tx.sequence, EXIT_SEQUENCE);
    assert_eq!(l1.mine_unilateral_exit(&victim, 2), Err(ForceExitError::DoubleClaim));
}

/// Minor M1 (probe Q3): degenerate quorum keys are refused at
/// construction — duplicate operators and holder-as-operator.
#[test]
fn minor_m1_degenerate_operator_keys_refused() {
    let k = synthetic_pubkey(b"op1");
    assert_eq!(
        VaultDescriptor::new(VaultOuterForm::P2wsh, 100_000, holder(), [k, k, k], 800_000, sha256(&[9u8; 32])),
        Err(ForceExitError::DegenerateQuorum)
    );
    assert_eq!(
        VaultDescriptor::new(VaultOuterForm::P2wsh, 100_000, k, ops(), 800_000, sha256(&[9u8; 32])),
        Err(ForceExitError::DegenerateQuorum)
    );
}

/// Minor M2 (probe Q8): a zero-payout exit must not build.
#[test]
fn minor_m2_zero_payout_exit_refused() {
    let seed = [8u8; 32];
    let plan = plan_direct_pegin(10_000, holder(), ops(), 800_000, &seed).unwrap();
    assert_eq!(
        build_unilateral_exit(&plan.exit_packages[0], 50, plan.vaults[0].1.cltv_height()),
        Err(ForceExitError::ZeroAmount)
    );
}

/// Minor M3 (probe Q9): different pools at the same epoch are not
/// equivocation; the same pool at the same epoch still is — but
/// only for quorum-signed checkpoints. An unsigned conflicting
/// payload is attacker-chosen bytes, never equivocation.
#[test]
fn minor_m3_equivocation_is_per_pool() {
    let mut r1 = BindingRegistry::new(0);
    r1.bind(&note(1), &Outpoint { tx_hash: [1u8; 32], vout: 0 }, 100_000).unwrap();
    let a = quorum(&[1u8; 32], 7, &r1);
    let b = quorum(&[2u8; 32], 7, &BindingRegistry::new(0));
    assert!(detect_equivocation(&a, &b, &[1u8; 32], &ops()).is_none());
    assert!(detect_equivocation(&a, &b, &[2u8; 32], &ops()).is_none());
    let c = quorum(&[1u8; 32], 7, &BindingRegistry::new(0));
    assert!(detect_equivocation(&a, &c, &[1u8; 32], &ops()).is_some());
    let unsigned_c = unsigned_checkpoint(&[1u8; 32], 7, &BindingRegistry::new(0));
    assert!(detect_equivocation(&a, &unsigned_c, &[1u8; 32], &ops()).is_none());
}
