//! Regression tests for fix round 2 on PR #416 (delta re-QA fresh
//! attacks N1/N3/N5/N2 against head 4343802092, probes preserved in
//! job 20261218-1912 `delta_reqa_probes.rs`). Each test is the
//! corresponding `n_*` probe flipped to assert the fixed behaviour:
//!
//! - A (N1): `import_confirmed_exit` trusted the caller's spend
//!   assertion and supplied note, so presenting the genuine
//!   (publicly computable) pair burned a victim with no vault spend.
//! - B (N3/N5): spent-set uniqueness was per-(note, vault) pair, so
//!   one note carried by two pair-consistent packages exited twice.
//! - C (N2): degenerate-quorum vaults were constructible without
//!   `VaultDescriptor::new` (struct literal, `rebind` to an operator).
//!
//! On head 4343802092 the B-mine and C-rebind tests compile and FAIL
//! (the attacks succeed there, as the `n_*` probes asserted); the
//! A / B-import / C-accessor tests fail to compile there because
//! they exercise the replacement APIs (registry+evidence import,
//! `is_note_spent`, vault accessors) that remove the vulnerable
//! surfaces. All pass on the fixed head.

use mastercoin_shielded::force_exit::*;
use mastercoin_shielded::sha256::sha256;

fn ops() -> [[u8; 33]; 3] {
    [synthetic_pubkey(b"op1"), synthetic_pubkey(b"op2"), synthetic_pubkey(b"op3")]
}
fn holder() -> [u8; 33] { synthetic_pubkey(b"holder-A") }

fn evidence(vault: Outpoint, nullifier: [u8; 32]) -> ConfirmedExitEvidence {
    let mut payload = EXIT_MARKER.to_vec();
    payload.extend_from_slice(&nullifier);
    ConfirmedExitEvidence::from_l1_observation(vault, payload).unwrap()
}

// ---------- A (probe n1 flipped) ----------

/// A fabricated "confirmed" spend must not burn anyone: with no
/// bound pair in the registry, with a nullifier that is not the
/// bound pair's, or with a tampered OP_RETURN, import is refused
/// and spends nothing. Only evidence matching the vault's bound
/// (note, nullifier) pair counts — exactly once.
#[test]
fn round2_a_fabricated_spend_import_refused_and_consumes_nothing() {
    let plan = plan_direct_pegin(200_000, holder(), ops(), 800_000, &[31u8; 32]).unwrap();
    let victim = plan.exit_packages[0].clone();
    let attacker = plan.exit_packages[1].clone();
    // The victim's nullifier is computable from public data alone.
    let computed = derive_nullifier(&victim.note_commitment, &victim.vault_outpoint);
    assert_eq!(computed, victim.nullifier);

    let mut reg = BindingRegistry::new(0);
    for pkg in &plan.exit_packages {
        reg.bind(&pkg.note_commitment, &pkg.vault_outpoint, pkg.vault.denomination_sats()).unwrap();
    }
    let mut ledger = ExitLedger::new();
    // Fabricated spend against a registry with NO bound pair for
    // the vault (the n1 lying-caller shape): refused.
    let empty_reg = BindingRegistry::new(0);
    assert_eq!(
        ledger.import_confirmed_exit(&empty_reg, Some(&evidence(victim.vault_outpoint, computed))),
        Err(ForceExitError::BindingMismatch),
        "evidence for an unbound vault must burn nothing"
    );
    // Genuine bound pair in the registry, wrong nullifier in the
    // evidence (attacker's): refused.
    assert_eq!(
        ledger.import_confirmed_exit(&reg, Some(&evidence(victim.vault_outpoint, attacker.nullifier))),
        Err(ForceExitError::BindingMismatch)
    );
    // Correct nullifier but tampered OP_RETURN publication: refused.
    let mut bad_payload = EXIT_MARKER.to_vec();
    bad_payload.extend_from_slice(&attacker.nullifier);
    let tampered = ConfirmedExitEvidence {
        vault_outpoint: victim.vault_outpoint,
        nullifier: victim.nullifier,
        nullifier_opreturn: bad_payload,
    };
    assert_eq!(
        ledger.import_confirmed_exit(&reg, Some(&tampered)),
        Err(ForceExitError::BindingMismatch)
    );
    // Bare publication (no evidence) still burns nothing.
    assert_eq!(ledger.import_confirmed_exit(&reg, None), Ok(false));
    assert!(!ledger.is_nullifier_spent(&victim.nullifier), "refusals must spend nothing");
    assert!(!ledger.is_note_spent(&victim.note_commitment));
    assert!(ledger.spent_nullifiers().is_empty() && ledger.spent_notes().is_empty());

    // Positive control: the victim's real mined exit, imported
    // into a sync ledger from its confirmed transaction, counts
    // exactly once.
    let mut l1 = L1Harness::new(800_000);
    for (op, v) in &plan.vaults { l1.fund_vault(*op, v.clone()); }
    l1.advance_to(plan.vaults[0].1.cltv_height());
    let tx = l1.mine_unilateral_exit(&victim, 2).unwrap();
    let ev = ConfirmedExitEvidence::from_confirmed_tx(&tx);
    assert_eq!(ledger.import_confirmed_exit(&reg, Some(&ev)), Ok(true));
    assert!(ledger.is_note_spent(&victim.note_commitment));
    assert_eq!(
        ledger.import_confirmed_exit(&reg, Some(&ev)),
        Err(ForceExitError::DoubleClaim)
    );
}

/// The imported note comes from the registry's bound pair, never
/// from the caller: under a registry view binding the victim's
/// vault to a different note, the victim's (publicly computable)
/// nullifier is refused, and the pair-consistent evidence burns
/// only that other note.
#[test]
fn round2_a_import_burns_only_the_registrys_bound_note() {
    let plan = plan_direct_pegin(200_000, holder(), ops(), 800_000, &[31u8; 32]).unwrap();
    let victim = &plan.exit_packages[0];
    let attacker = &plan.exit_packages[1];
    let mut reg = BindingRegistry::new(0);
    reg.bind(&attacker.note_commitment, &victim.vault_outpoint, 100_000).unwrap();
    let mut ledger = ExitLedger::new();
    // Victim's nullifier does not match this vault's bound pair.
    assert_eq!(
        ledger.import_confirmed_exit(&reg, Some(&evidence(victim.vault_outpoint, victim.nullifier))),
        Err(ForceExitError::BindingMismatch)
    );
    assert!(!ledger.is_note_spent(&victim.note_commitment));
    // The pair-consistent nullifier for the bound pair spends the
    // bound (attacker) note only.
    let bound_nf = derive_nullifier(&attacker.note_commitment, &victim.vault_outpoint);
    assert_eq!(
        ledger.import_confirmed_exit(&reg, Some(&evidence(victim.vault_outpoint, bound_nf))),
        Ok(true)
    );
    assert!(ledger.is_note_spent(&attacker.note_commitment));
    assert!(!ledger.is_note_spent(&victim.note_commitment), "victim note must stay unspent");
    // Malformed scan evidence never reaches the ledger.
    assert_eq!(
        ConfirmedExitEvidence::from_l1_observation(victim.vault_outpoint, b"MCEXshort".to_vec()),
        Err(ForceExitError::BindingMismatch)
    );
}

// ---------- B (probes n3 / n5 flipped) ----------

/// Mine side (n3 flipped): two pair-consistent packages for the
/// SAME note at two funded vaults — the second exit is refused as
/// a double claim and its backing stays unspent. Uses only APIs
/// present on head 4343802092, where the second mine succeeded.
#[test]
fn round2_b_one_note_two_vaults_second_mine_refused() {
    let plan = plan_direct_pegin(200_000, holder(), ops(), 800_000, &[31u8; 32]).unwrap();
    let shared_note = plan.exit_packages[0].note_commitment;
    let mut l1 = L1Harness::new(800_000);
    for (op, v) in &plan.vaults { l1.fund_vault(*op, v.clone()); }
    let mut pkgs = Vec::new();
    for pkg in &plan.exit_packages {
        pkgs.push(ExitPackage::new(pkg.vault_outpoint, pkg.vault.clone(), pkg.preimage,
            derive_nullifier(&shared_note, &pkg.vault_outpoint), shared_note).unwrap());
    }
    assert_ne!(pkgs[0].nullifier, pkgs[1].nullifier, "pair derivation splits the nullifier");
    l1.advance_to(900_000);
    assert!(l1.mine_unilateral_exit(&pkgs[0], 2).is_ok());
    assert_eq!(
        l1.mine_unilateral_exit(&pkgs[1], 2),
        Err(ForceExitError::DoubleClaim),
        "second exit of the same note must be refused regardless of vault"
    );
    assert!(l1.is_unspent(&pkgs[1].vault_outpoint), "refused exit must not consume backing");
    assert!(l1.ledger.is_nullifier_spent(&pkgs[0].nullifier));
    assert!(!l1.ledger.is_nullifier_spent(&pkgs[1].nullifier));
    // A genuinely different note at the second vault still exits.
    assert!(l1.mine_unilateral_exit(&plan.exit_packages[1], 2).is_ok());
}

/// Import side (n5 flipped): per-note uniqueness lives in the
/// ledger, not in any single registry — even presenting a second
/// registry that binds the same note to a second vault (with the
/// re-derived pair nullifier) cannot exit-spend the note twice.
#[test]
fn round2_b_import_per_note_uniqueness_across_registries() {
    let plan = plan_direct_pegin(200_000, holder(), ops(), 800_000, &[31u8; 32]).unwrap();
    let p0 = &plan.exit_packages[0];
    let p1 = &plan.exit_packages[1];
    let shared_note = p0.note_commitment;
    let mut reg1 = BindingRegistry::new(0);
    reg1.bind(&shared_note, &p0.vault_outpoint, 100_000).unwrap();
    let mut ledger = ExitLedger::new();
    let nf0 = derive_nullifier(&shared_note, &p0.vault_outpoint);
    assert_eq!(ledger.import_confirmed_exit(&reg1, Some(&evidence(p0.vault_outpoint, nf0))), Ok(true));
    // Original nullifier under the other vault: pair check refuses.
    assert_eq!(
        ledger.import_confirmed_exit(&reg1, Some(&evidence(p1.vault_outpoint, nf0))),
        Err(ForceExitError::BindingMismatch)
    );
    // Re-derived pair for the same note, via a second registry
    // binding it to the second vault: the ledger's per-note set
    // refuses (on 4343802092 this second import returned Ok(true)).
    let mut reg2 = BindingRegistry::new(0);
    reg2.bind(&shared_note, &p1.vault_outpoint, 100_000).unwrap();
    let rederived = derive_nullifier(&shared_note, &p1.vault_outpoint);
    assert_eq!(
        ledger.import_confirmed_exit(&reg2, Some(&evidence(p1.vault_outpoint, rederived))),
        Err(ForceExitError::DoubleClaim),
        "same note must not exit-spend a second time under its second pair"
    );
    assert!(!ledger.is_nullifier_spent(&rederived), "refused import spends nothing");
    assert!(ledger.is_note_spent(&shared_note));
}

// ---------- C (probe n2 flipped) ----------

/// Rotation path (n2 flipped): re-binding to an operator key —
/// holder == operator — is refused by `rebind` and by
/// `plan_rotation`; an honest re-bind still works and verifies.
/// Uses only APIs present on head 4343802092, where both
/// degenerate rotations succeeded.
#[test]
fn round2_c_rebind_to_operator_key_refused() {
    let good = VaultDescriptor::new(
        VaultOuterForm::P2wsh, 100_000, holder(), ops(), 800_000, sha256(&[9u8; 32]),
    ).unwrap();
    assert_eq!(
        good.rebind(ops()[0], sha256(&[7u8; 32])),
        Err(ForceExitError::DegenerateQuorum),
        "rotation to an operator key must be refused (holder==operator)"
    );
    let old_pair = (Outpoint { tx_hash: [0xA1; 32], vout: 0 }, good.clone());
    let new_op = Outpoint { tx_hash: [0xB2; 32], vout: 0 };
    assert_eq!(
        plan_rotation(&old_pair, new_op, ops()[1], sha256(&[7u8; 32])),
        Err(ForceExitError::DegenerateQuorum),
        "plan_rotation must not launder a degenerate recipient either"
    );
    // Batched rotation surfaces the same refusal per-vault.
    let (ok, bad) = plan_batched_rotation(&[(
        old_pair.0, good.clone(), new_op, ops()[2], sha256(&[7u8; 32]),
    )]);
    assert!(ok.is_empty());
    assert_eq!(bad, vec![(old_pair.0, ForceExitError::DegenerateQuorum)]);
    // Honest control: re-bind to a fresh non-operator holder works
    // and passes full rotation-output verification.
    let recipient = synthetic_pubkey(b"holder-B");
    let recipient_hash = sha256(&[42u8; 32]);
    let rotated = good.rebind(recipient, recipient_hash).unwrap();
    assert!(verify_rotation_outputs(&good, &rotated, &recipient, &recipient_hash).is_ok());
}

/// Construction surface (n2 flipped): `VaultDescriptor` fields are
/// private, so the struct-literal degenerate vault the probe
/// built no longer compiles; every value obtainable through the
/// public constructors passes `validate`, and `::new` still
/// refuses every degenerate shape.
#[test]
fn round2_c_every_constructible_vault_validates() {
    let k = synthetic_pubkey(b"op1");
    for (h, o) in [
        (holder(), [k, k, k]),
        (holder(), [k, k, ops()[2]]),
        (holder(), [ops()[0], ops()[0], ops()[2]]),
        (k, ops()),
        (ops()[2], ops()),
    ] {
        assert_eq!(
            VaultDescriptor::new(VaultOuterForm::P2wsh, 100_000, h, o, 800_000, sha256(&[9u8; 32])),
            Err(ForceExitError::DegenerateQuorum)
        );
    }
    // Peg-in plan vaults and a re-bind chain all validate, keep
    // the operator set, and walk the CLTV ladder exactly.
    let plan = plan_direct_pegin(200_000, holder(), ops(), 800_000, &[31u8; 32]).unwrap();
    for (_, v) in &plan.vaults {
        assert!(v.validate().is_ok());
        assert_eq!(v.operator_pubkeys(), &ops());
        assert_eq!(v.holder_pubkey(), &holder());
    }
    let mut v = plan.vaults[0].1.clone();
    let start_cltv = v.cltv_height();
    for i in 1..=3u32 {
        v = v.rebind(synthetic_pubkey(format!("holder-next-{i}").as_bytes()), sha256(&[2u8; 32])).unwrap();
        assert!(v.validate().is_ok());
        assert_eq!(v.rebind_count(), i);
        assert_eq!(v.cltv_height(), start_cltv - i * CLTV_DECREMENT_STEP);
        assert_eq!(v.operator_pubkeys(), &ops());
    }
    // Wallet verification and spend evaluation accept the honest
    // (validated) vault exactly as before.
    let honest = &plan.vaults[0].1;
    let spk = honest.script_pubkey().unwrap();
    let ws = honest.witness_script();
    assert!(wallet_verify_vault(honest, &spk, &ws).is_ok());
    assert!(verify_spend(honest, 0,
        &SpendAttempt::Cooperative { holder_signs: true, operator_signers: 2 }).is_ok());
}
