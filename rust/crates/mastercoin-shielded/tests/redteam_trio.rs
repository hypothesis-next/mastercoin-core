//! Red-team trio for #306 force-exit (PR #416), corresponding to the
//! 20261217-2359 red-team job (whose file lives unpushed in the Mac lane
//! scratch clone; this is the in-crate version on the PR branch). Sweep
//! and supersession attacks must fail (protections hold); the two
//! FINDING tests (`f1_*`, `f2_*`) asserted the vulnerable behaviour
//! against head be303219 and now assert the FIXED behaviour: the
//! double-claim attack is refused.

use mastercoin_shielded::force_exit::*;
use mastercoin_shielded::sha256::sha256;

fn ops() -> [[u8; 33]; 3] {
    [synthetic_pubkey(b"op1"), synthetic_pubkey(b"op2"), synthetic_pubkey(b"op3")]
}
fn op_secrets() -> [mastercoin_shielded::secp256k1::Scalar; 3] {
    [synthetic_secret(b"op1"), synthetic_secret(b"op2"), synthetic_secret(b"op3")]
}
fn quorum(pool: &[u8; 32], epoch: u32, reg: &BindingRegistry) -> QuorumCheckpoint {
    let secrets = op_secrets();
    quorum_checkpoint(pool, epoch, reg, &secrets[..2])
}
fn holder() -> [u8; 33] {
    synthetic_pubkey(b"holder-A")
}
fn note(seed: u8) -> [u8; 33] {
    let mut n = [0u8; 33];
    n[0] = 0x02;
    n[1..].copy_from_slice(&sha256(&[seed; 32]));
    n
}
fn vault(denom: u64, preimage: [u8; 32]) -> VaultDescriptor {
    VaultDescriptor::new(
        VaultOuterForm::P2wsh,
        denom,
        holder(),
        ops(),
        800_000,
        sha256(&preimage),
    )
    .unwrap()
}

// ---------------------------------------------------------------- F1

/// FINDING F1 (flipped): one note must not bind to two vaults. On the
/// pinned head the second `bind` succeeded and both proofs verified.
#[test]
fn f1_note_double_binding_to_two_vaults_refused() {
    let mut reg = BindingRegistry::new(0);
    let n = note(1);
    let vault_a = Outpoint { tx_hash: [0xA1; 32], vout: 0 };
    let vault_b = Outpoint { tx_hash: [0xB2; 32], vout: 1 };
    let idx_a = reg.bind(&n, &vault_a, 100_000).unwrap();
    assert_eq!(
        reg.bind(&n, &vault_b, 100_000),
        Err(ForceExitError::DoubleClaim),
        "same note bound to a second vault must be refused"
    );
    // Re-binding to the same vault is likewise refused (no duplicate leaf).
    assert_eq!(reg.bind(&n, &vault_a, 100_000), Err(ForceExitError::DoubleClaim));
    // A proof for vault A does not verify when presented for vault B.
    let pool_id = [42u8; 32];
    let checkpoint = quorum(&pool_id, 1, &reg);
    let proof_a = BindingProof {
        note_commitment: n,
        vault_outpoint: vault_a,
        denomination_sats: 100_000,
        network_tag: 0,
        merkle: reg.prove(idx_a).unwrap(),
    };
    assert!(wallet_verify_binding(&proof_a, &checkpoint, &pool_id, &ops(), 1).is_ok());
    let proof_b = BindingProof {
        note_commitment: n,
        vault_outpoint: vault_b,
        denomination_sats: 100_000,
        network_tag: 0,
        merkle: reg.prove(idx_a).unwrap(),
    };
    assert_eq!(
        wallet_verify_binding(&proof_b, &checkpoint, &pool_id, &ops(), 1),
        Err(ForceExitError::BindingMismatch)
    );
    // Distinct notes still bind to distinct vaults (no over-blocking).
    assert!(reg.bind(&note(2), &vault_b, 100_000).is_ok());
}

// ---------------------------------------------------------------- F2

/// L1 scan evidence for a confirmed spend of `vault` publishing
/// `nullifier` (round-2 import API: evidence + registry, no
/// caller-supplied note).
fn evidence(vault: Outpoint, nullifier: [u8; 32]) -> ConfirmedExitEvidence {
    let mut payload = EXIT_MARKER.to_vec();
    payload.extend_from_slice(&nullifier);
    ConfirmedExitEvidence::from_l1_observation(vault, payload).unwrap()
}

/// FINDING F2 (flipped): a nullifier is unique GLOBALLY across vaults.
/// On the pinned head the same nullifier was accepted once per vault.
#[test]
fn f2_nullifier_reuse_across_vaults_refused() {
    let mut ledger = ExitLedger::new();
    let vault_a = Outpoint { tx_hash: [0xA1; 32], vout: 0 };
    let vault_b = Outpoint { tx_hash: [0xB2; 32], vout: 1 };
    // Registry is the source of bound pairs for import verification.
    let mut reg = BindingRegistry::new(0);
    reg.bind(&note(7), &vault_a, 100_000).unwrap();
    reg.bind(&note(8), &vault_b, 100_000).unwrap();
    let nf = derive_nullifier(&note(7), &vault_a);
    assert_eq!(ledger.import_confirmed_exit(&reg, Some(&evidence(vault_a, nf))), Ok(true));
    // Same pair again is the global double claim.
    assert_eq!(
        ledger.import_confirmed_exit(&reg, Some(&evidence(vault_a, nf))),
        Err(ForceExitError::DoubleClaim),
        "same (vault, nullifier) pair presented twice must be refused"
    );
    // Same nullifier against a second vault fails pair verification
    // (vault B's bound pair derives a different nullifier).
    assert!(
        ledger.import_confirmed_exit(&reg, Some(&evidence(vault_b, nf))).is_err(),
        "same nullifier presented against a second vault must be refused"
    );
    assert!(ledger.is_nullifier_spent(&nf));
    assert!(ledger.is_exit_spent(&vault_b, &nf), "note is exit-spent globally");
    // A different note's own pair against vault B is unaffected.
    let nf_b = derive_nullifier(&note(8), &vault_b);
    assert_eq!(ledger.import_confirmed_exit(&reg, Some(&evidence(vault_b, nf_b))), Ok(true));

    // End to end: the second vault's exit cannot be mined with the same
    // nullifier, and its backing is left unspent by the failed attempt.
    let seed = [11u8; 32];
    let plan = plan_direct_pegin(200_000, holder(), ops(), 800_000, &seed).unwrap();
    assert_eq!(plan.exit_packages.len(), 2);
    let mut pkg_b = plan.exit_packages[1].clone();
    pkg_b.nullifier = plan.exit_packages[0].nullifier; // attacker reuses nf
    let mut l1 = L1Harness::new(800_000);
    for (op, v) in &plan.vaults {
        l1.fund_vault(*op, v.clone());
    }
    l1.advance_to(plan.vaults[0].1.cltv_height());
    l1.mine_unilateral_exit(&plan.exit_packages[0], 2).unwrap();
    assert_eq!(
        l1.mine_unilateral_exit(&pkg_b, 2),
        Err(ForceExitError::DoubleClaim)
    );
    assert!(l1.is_unspent(&plan.vaults[1].0), "refused exit must not consume backing");
}

// ------------------------------------------------------------- sweep

#[test]
fn sweep_operator_only_spend_refused_at_any_quorum() {
    let v = vault(100_000, [9u8; 32]);
    for signers in [0usize, 1, 2, 3, 99] {
        assert_eq!(
            verify_spend(&v, u32::MAX, &SpendAttempt::OperatorOnly { operator_signers: signers }),
            Err(ForceExitError::OperatorOnlyPath)
        );
    }
}

#[test]
fn sweep_cooperative_without_holder_refused() {
    let v = vault(100_000, [9u8; 32]);
    assert_eq!(
        verify_spend(
            &v,
            u32::MAX,
            &SpendAttempt::Cooperative { holder_signs: false, operator_signers: 3 }
        ),
        Err(ForceExitError::MissingHolderSig)
    );
    assert_eq!(
        verify_spend(
            &v,
            u32::MAX,
            &SpendAttempt::Cooperative { holder_signs: true, operator_signers: 1 }
        ),
        Err(ForceExitError::MissingOperatorQuorum)
    );
}

#[test]
fn sweep_tampered_vault_script_refused_by_wallet() {
    let v = vault(100_000, [9u8; 32]);
    let spk = v.script_pubkey().unwrap();
    let ws = v.witness_script();
    assert!(wallet_verify_vault(&v, &spk, &ws).is_ok());
    let mut tampered = ws.clone();
    tampered.push(0x69); // OP_VERIFY appended: no longer canonical v2
    assert_eq!(
        wallet_verify_vault(&v, &spk, &tampered),
        Err(ForceExitError::ScriptMismatch)
    );
    assert_eq!(
        wallet_verify_vault(&v, &ws, &ws),
        Err(ForceExitError::ScriptMismatch)
    );
}

// ------------------------------------------------------- supersession

#[test]
fn supersession_stale_exit_after_rotation_refused() {
    let seed = [3u8; 32];
    let plan = plan_direct_pegin(100_000, holder(), ops(), 800_000, &seed).unwrap();
    let old_pkg = plan.exit_packages[0].clone();
    let new_op = Outpoint { tx_hash: [0xAB; 32], vout: 0 };
    let rot = plan_rotation(
        &plan.vaults[0],
        new_op,
        synthetic_pubkey(b"holder-B"),
        sha256(&[5u8; 32]),
    )
    .unwrap();
    // Rotation confirmed: old UTXO spent, only the new vault is funded.
    let mut l1 = L1Harness::new(800_000);
    l1.fund_vault(new_op, rot.new_vault.clone());
    l1.advance_to(plan.vaults[0].1.cltv_height() + 10);
    assert_eq!(
        l1.mine_unilateral_exit(&old_pkg, 2),
        Err(ForceExitError::BackingSpent)
    );
}

#[test]
fn supersession_previous_holder_material_cannot_exit_rotated_vault() {
    let seed = [13u8; 32];
    let plan = plan_direct_pegin(100_000, holder(), ops(), 800_000, &seed).unwrap();
    let old_pkg = plan.exit_packages[0].clone();
    let new_op = Outpoint { tx_hash: [0xCD; 32], vout: 0 };
    let rot = plan_rotation(
        &plan.vaults[0],
        new_op,
        synthetic_pubkey(b"holder-B"),
        sha256(&[21u8; 32]),
    )
    .unwrap();
    // Old holder's preimage does not open the rotated vault's hashlock,
    // and a package naming the new outpoint with the old vault script
    // mismatches the on-chain (rotated) vault.
    assert_eq!(
        verify_spend(
            &rot.new_vault,
            rot.new_vault.cltv_height(),
            &SpendAttempt::UnilateralExit { holder_signs: true, preimage: Some(old_pkg.preimage) }
        ),
        Err(ForceExitError::BadPreimage)
    );
    let mut forged = old_pkg.clone();
    forged.vault_outpoint = new_op;
    let mut l1 = L1Harness::new(900_000);
    l1.fund_vault(new_op, rot.new_vault.clone());
    assert_eq!(
        l1.mine_unilateral_exit(&forged, 2),
        Err(ForceExitError::ScriptMismatch)
    );
}

// --------------------------------------------------------- double-claim
// (protections that already held, kept green alongside F1/F2)

#[test]
fn double_assignment_of_one_vault_to_two_notes_refused() {
    let mut reg = BindingRegistry::new(0);
    let op = Outpoint { tx_hash: [1u8; 32], vout: 0 };
    assert!(reg.bind(&note(1), &op, 100_000).is_ok());
    assert_eq!(
        reg.bind(&note(2), &op, 100_000),
        Err(ForceExitError::DoubleClaim)
    );
}

#[test]
fn bare_nullifier_publication_burns_nothing() {
    let mut ledger = ExitLedger::new();
    let op = Outpoint { tx_hash: [1u8; 32], vout: 0 };
    let nf = derive_nullifier(&note(2), &op);
    let mut reg = BindingRegistry::new(0);
    reg.bind(&note(2), &op, 100_000).unwrap();
    assert_eq!(ledger.import_confirmed_exit(&reg, None), Ok(false));
    assert!(!ledger.is_nullifier_spent(&nf));
    assert!(!ledger.is_exit_spent(&op, &nf));
    // The victim's real exit still counts afterwards, exactly once.
    assert_eq!(ledger.import_confirmed_exit(&reg, Some(&evidence(op, nf))), Ok(true));
    assert_eq!(
        ledger.import_confirmed_exit(&reg, Some(&evidence(op, nf))),
        Err(ForceExitError::DoubleClaim)
    );
}

#[test]
fn accept_note_requires_proof_for_the_accepted_vault_and_note() {
    let seed = [17u8; 32];
    let plan = plan_direct_pegin(200_000, holder(), ops(), 800_000, &seed).unwrap();
    let pool_id = [42u8; 32];
    let mut reg = BindingRegistry::new(0);
    let mut idxs = Vec::new();
    for pkg in &plan.exit_packages {
        idxs.push(
            reg.bind(&pkg.note_commitment, &pkg.vault_outpoint, pkg.vault.denomination_sats())
                .unwrap(),
        );
    }
    let checkpoint = quorum(&pool_id, 3, &reg);
    let (op0, v0) = &plan.vaults[0];
    let spk = v0.script_pubkey().unwrap();
    let ws = v0.witness_script();
    let proof0 = BindingProof {
        note_commitment: plan.exit_packages[0].note_commitment,
        vault_outpoint: *op0,
        denomination_sats: v0.denomination_sats(),
        network_tag: 0,
        merkle: reg.prove(idxs[0]).unwrap(),
    };
    assert!(accept_note(
        v0,
        op0,
        &plan.exit_packages[0].note_commitment,
        &spk,
        &ws,
        &proof0,
        &checkpoint,
        &pool_id,
        &ops(),
        3,
        true
    )
    .is_ok());
    // A valid proof for the OTHER vault/note must not validate this one.
    let (op1, v1) = &plan.vaults[1];
    let proof1 = BindingProof {
        note_commitment: plan.exit_packages[1].note_commitment,
        vault_outpoint: *op1,
        denomination_sats: v1.denomination_sats(),
        network_tag: 0,
        merkle: reg.prove(idxs[1]).unwrap(),
    };
    assert!(wallet_verify_binding(&proof1, &checkpoint, &pool_id, &ops(), 3).is_ok());
    assert_eq!(
        accept_note(
            v0,
            op0,
            &plan.exit_packages[0].note_commitment,
            &spk,
            &ws,
            &proof1,
            &checkpoint,
            &pool_id,
            &ops(),
            3,
            true
        ),
        Err(ForceExitError::BindingMismatch)
    );
}

#[test]
fn binding_wrong_pool_or_epoch_equivocation_detected() {
    let mut reg = BindingRegistry::new(0);
    let op = Outpoint { tx_hash: [9u8; 32], vout: 0 };
    let idx = reg.bind(&note(5), &op, 100_000).unwrap();
    let pool_id = [42u8; 32];
    let anchor = anchor_binding_root(&pool_id, 7, &reg);
    let checkpoint = quorum(&pool_id, 7, &reg);
    let proof = BindingProof {
        note_commitment: note(5),
        vault_outpoint: op,
        denomination_sats: 100_000,
        network_tag: 0,
        merkle: reg.prove(idx).unwrap(),
    };
    assert_eq!(checkpoint.payload, anchor.to_vec());
    assert!(wallet_verify_binding(&proof, &checkpoint, &pool_id, &ops(), 7).is_ok());
    assert_eq!(
        wallet_verify_binding(&proof, &checkpoint, &[99u8; 32], &ops(), 7),
        Err(ForceExitError::BindingMismatch)
    );
    let other = quorum(&pool_id, 7, &BindingRegistry::new(0));
    let ev = detect_equivocation(&checkpoint, &other, &pool_id, &ops())
        .expect("equivocation detected");
    assert_eq!(ev.epoch, 7);
    // The bare anchor for the conflicting root is not evidence:
    // unsigned, it must not register as equivocation at all.
    let unsigned_other = unsigned_checkpoint(&pool_id, 7, &BindingRegistry::new(0));
    assert_eq!(unsigned_other.payload, anchor_binding_root(&pool_id, 7, &BindingRegistry::new(0)).to_vec());
    assert!(detect_equivocation(&checkpoint, &unsigned_other, &pool_id, &ops()).is_none());
}

#[test]
fn exit_before_cltv_or_with_wrong_preimage_refused() {
    let v = vault(100_000, [9u8; 32]);
    assert_eq!(
        verify_spend(
            &v,
            v.cltv_height() - 1,
            &SpendAttempt::UnilateralExit { holder_signs: true, preimage: Some([9u8; 32]) }
        ),
        Err(ForceExitError::CltvNotMature)
    );
    assert_eq!(
        verify_spend(
            &v,
            v.cltv_height(),
            &SpendAttempt::UnilateralExit { holder_signs: true, preimage: Some([1u8; 32]) }
        ),
        Err(ForceExitError::BadPreimage)
    );
    assert_eq!(
        verify_spend(
            &v,
            v.cltv_height(),
            &SpendAttempt::UnilateralExit { holder_signs: true, preimage: None }
        ),
        Err(ForceExitError::MissingPreimage)
    );
}
