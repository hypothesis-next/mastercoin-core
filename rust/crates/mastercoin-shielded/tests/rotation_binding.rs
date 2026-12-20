//! Rotation-binding tests (verdict follow-on N1 on PR #416).
//!
//! The shipped registry was append-only: `bind` refused a second
//! binding with `DoubleClaim` and `plan_rotation` returned only the
//! L1 rotation, so a shielded note could not be re-bound to its
//! rotated vault and FORCE-EXIT.md ss9.4 circulation was not
//! implementable. These tests pin the registry half now provided by
//! `BindingRegistry::rotate` / `plan_note_rotation`:
//!
//! - one note, one live binding, at all times (in-place leaf move,
//!   stable leaf index, superseded pair kept as history only);
//! - a note spent before rotation stays spent and cannot rotate;
//! - rotation needs the old holder's authority (no operator-only
//!   re-binding) and a rotated vault the stated holder controls;
//! - an exit against the old vault is refused after rotation while
//!   the fresh exit package against the new vault works;
//! - rotating twice in sequence works with only the latest live.

use mastercoin_shielded::force_exit::*;
use mastercoin_shielded::sha256::sha256;

fn ops() -> [[u8; 33]; 3] {
    [synthetic_pubkey(b"op1"), synthetic_pubkey(b"op2"), synthetic_pubkey(b"op3")]
}
fn holder_a() -> [u8; 33] { synthetic_pubkey(b"holder-A") }
fn holder_b() -> [u8; 33] { synthetic_pubkey(b"holder-B") }
fn holder_c() -> [u8; 33] { synthetic_pubkey(b"holder-C") }

fn evidence(vault: Outpoint, nullifier: [u8; 32]) -> ConfirmedExitEvidence {
    let mut payload = EXIT_MARKER.to_vec();
    payload.extend_from_slice(&nullifier);
    ConfirmedExitEvidence::from_l1_observation(vault, payload).unwrap()
}

/// One bound note/vault plus its registry, ready to rotate.
struct Fixture {
    plan: PeginPlan,
    reg: BindingRegistry,
    idx: u64,
}

fn fixture() -> Fixture {
    let plan = plan_direct_pegin(100_000, holder_a(), ops(), 800_000, &[41u8; 32]).unwrap();
    assert_pegin_mints_exit_alongside(&plan).unwrap();
    let pkg = &plan.exit_packages[0];
    let mut reg = BindingRegistry::new(0);
    let idx = reg
        .bind(&pkg.note_commitment, &pkg.vault_outpoint, pkg.vault.denomination_sats())
        .unwrap();
    Fixture { plan, reg, idx }
}

fn op(byte: u8, vout: u32) -> Outpoint {
    Outpoint { tx_hash: [byte; 32], vout }
}

/// Happy path + atomicity: the live binding moves in place, the
/// index and leaf count never change, the old pair survives only as
/// superseded history, the anchored root commits only to the new
/// binding, and the returned exit package is minted against the
/// new vault with the new pair-derived nullifier.
#[test]
fn rotation_moves_the_one_live_binding_and_mints_a_fresh_exit() {
    let mut f = fixture();
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, old_vault) = f.plan.vaults[0].clone();
    let old_root = f.reg.root();
    let ledger = ExitLedger::new();

    let new_op = op(0xB1, 0);
    let nr = plan_note_rotation(
        &mut f.reg,
        &ledger,
        &old_pkg.note_commitment,
        &(old_op, old_vault.clone()),
        new_op,
        holder_b(),
        [51u8; 32],
        &holder_a(),
    )
    .unwrap();

    // One live binding, same leaf, no growth.
    assert_eq!(nr.binding_index, f.idx);
    assert_eq!(f.reg.leaf_count(), 1);
    assert_eq!(f.reg.binding_index_for_note(&old_pkg.note_commitment), Some(f.idx));
    assert_eq!(f.reg.bound_vault_for_note(&old_pkg.note_commitment), Some(new_op));
    assert_eq!(f.reg.bound_note_for_vault(&new_op), Some(old_pkg.note_commitment));
    assert_eq!(f.reg.binding_index_for_vault(&new_op), Some(f.idx));
    // Old vault: no live binding; history only.
    assert_eq!(f.reg.bound_note_for_vault(&old_op), None);
    assert_eq!(f.reg.binding_index_for_vault(&old_op), None);
    assert!(f.reg.is_superseded_vault(&old_op));
    assert_eq!(
        f.reg.superseded_bindings(),
        &[(old_pkg.note_commitment, old_op, 100_000u64)][..]
    );
    assert!(f.reg.audit().is_ok());
    assert_ne!(f.reg.root(), old_root);

    // Fresh pre-positioned exit against the new vault.
    let new_pkg = &nr.new_exit_package;
    assert_eq!(new_pkg.vault_outpoint, new_op);
    assert_eq!(new_pkg.note_commitment, old_pkg.note_commitment);
    assert_eq!(new_pkg.nullifier, derive_nullifier(&old_pkg.note_commitment, &new_op));
    assert_ne!(new_pkg.nullifier, old_pkg.nullifier);
    assert_eq!(new_pkg.vault.holder_pubkey(), &holder_b());
    assert_eq!(*new_pkg.vault.exit_preimage_hash(), sha256(&[51u8; 32]));
    assert!(nr.rotation.new_vault.cltv_height() < old_vault.cltv_height());

    // The anchored root now proves the NEW binding; a proof for the
    // old pair at the same index no longer verifies against it.
    let pool_id = [42u8; 32];
    let checkpoint = quorum_checkpoint(
        &pool_id,
        7,
        &f.reg,
        &[synthetic_secret(b"op1"), synthetic_secret(b"op2")],
    );
    let proof_new = BindingProof {
        note_commitment: old_pkg.note_commitment,
        vault_outpoint: new_op,
        denomination_sats: 100_000,
        network_tag: 0,
        merkle: f.reg.prove(f.idx).unwrap(),
    };
    assert!(wallet_verify_binding(&proof_new, &checkpoint, &pool_id, &ops(), 7).is_ok());
    let proof_old = BindingProof { vault_outpoint: old_op, ..proof_new.clone() };
    assert_eq!(
        wallet_verify_binding(&proof_old, &checkpoint, &pool_id, &ops(), 7),
        Err(ForceExitError::BindingMismatch)
    );

    // `bind` still refuses: a second live binding for the note, and
    // any re-binding of the retired vault to any note.
    let other_note = synthetic_pubkey(b"some-other-note");
    assert_eq!(
        f.reg.bind(&old_pkg.note_commitment, &op(0xB2, 0), 100_000),
        Err(ForceExitError::DoubleClaim)
    );
    assert_eq!(
        f.reg.bind(&other_note, &old_op, 100_000),
        Err(ForceExitError::DoubleClaim),
        "a rotated-away vault backs nothing ever again"
    );
    assert_eq!(
        f.reg.bind(&other_note, &new_op, 100_000),
        Err(ForceExitError::DoubleClaim)
    );
}

/// Exit against the old vault after rotation is refused (import has
/// no live bound pair; mining finds the old UTXO spent), the fresh
/// package against the new vault exits, and after that exit the
/// note is spent under BOTH pairs (per-note uniqueness).
#[test]
fn exit_against_old_vault_refused_after_rotation_new_vault_works() {
    let mut f = fixture();
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, old_vault) = f.plan.vaults[0].clone();
    let mut ledger = ExitLedger::new();

    let new_op = op(0xC1, 1);
    let nr = plan_note_rotation(
        &mut f.reg,
        &ledger,
        &old_pkg.note_commitment,
        &(old_op, old_vault.clone()),
        new_op,
        holder_b(),
        [52u8; 32],
        &holder_a(),
    )
    .unwrap();
    let new_pkg = nr.new_exit_package.clone();

    // Import path: old-vault evidence is refused and spends nothing.
    assert_eq!(
        ledger.import_confirmed_exit(
            &f.reg,
            Some(&evidence(old_op, old_pkg.nullifier)),
        ),
        Err(ForceExitError::BindingMismatch)
    );
    assert!(!ledger.is_note_spent(&old_pkg.note_commitment));
    assert!(!ledger.is_nullifier_spent(&old_pkg.nullifier));

    // L1 path: rotation consumed the old UTXO and funded the new.
    let mut l1 = L1Harness::new(800_000);
    l1.fund_vault(old_op, old_vault.clone());
    l1.try_cooperative_spend(&old_op, true).unwrap(); // the rotation spend
    l1.fund_vault(new_op, nr.rotation.new_vault.clone());
    l1.kill_all_operators();
    l1.advance_to(old_vault.cltv_height() + 10);
    assert_eq!(
        l1.mine_unilateral_exit(&old_pkg, 2),
        Err(ForceExitError::BackingSpent),
        "the stale exit package is void, not merely old"
    );
    let tx = l1.mine_unilateral_exit(&new_pkg, 2).unwrap();
    assert!(tx.payout_sats > 0);
    assert_eq!(tx.nullifier, new_pkg.nullifier);
    // Per-note uniqueness across the rotation: neither package can
    // exit a second time, under either pair.
    assert_eq!(l1.mine_unilateral_exit(&new_pkg, 2), Err(ForceExitError::DoubleClaim));
    assert_eq!(l1.mine_unilateral_exit(&old_pkg, 2), Err(ForceExitError::DoubleClaim));

    // The genuine new-vault exit imports exactly once; the old pair
    // stays refused even after the note is spent.
    assert_eq!(
        ledger.import_confirmed_exit(&f.reg, Some(&evidence(new_op, new_pkg.nullifier))),
        Ok(true)
    );
    assert_eq!(
        ledger.import_confirmed_exit(&f.reg, Some(&evidence(new_op, new_pkg.nullifier))),
        Err(ForceExitError::DoubleClaim)
    );
    assert!(ledger
        .import_confirmed_exit(&f.reg, Some(&evidence(old_op, old_pkg.nullifier)))
        .is_err());
    assert!(ledger.is_note_spent(&old_pkg.note_commitment));
}

/// Adversarial: a note spent before rotation cannot be rotated, and
/// the refused rotation moves nothing (holder never worse off).
#[test]
fn rotate_a_spent_note_is_refused_and_moves_nothing() {
    let mut f = fixture();
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, old_vault) = f.plan.vaults[0].clone();
    let mut ledger = ExitLedger::new();
    assert_eq!(
        ledger.import_confirmed_exit(&f.reg, Some(&evidence(old_op, old_pkg.nullifier))),
        Ok(true)
    );
    let root_before = f.reg.root();

    assert_eq!(
        plan_note_rotation(
            &mut f.reg,
            &ledger,
            &old_pkg.note_commitment,
            &(old_op, old_vault.clone()),
            op(0xD1, 0),
            holder_b(),
            [53u8; 32],
            &holder_a(),
        ),
        Err(ForceExitError::DoubleClaim)
    );
    assert_eq!(f.reg.root(), root_before);
    assert_eq!(f.reg.bound_vault_for_note(&old_pkg.note_commitment), Some(old_op));
    assert!(f.reg.superseded_bindings().is_empty());
    assert!(f.reg.audit().is_ok());
    // Spent stays spent, under the old pair and any rotated pair.
    assert!(ledger.is_note_spent(&old_pkg.note_commitment));
    assert!(ledger.is_nullifier_spent(&old_pkg.nullifier));
}

/// Adversarial: no operator-only re-binding. An operator key, the
/// recipient's key alone, or a stranger's key cannot authorize a
/// rotation; only the old holder can. Refusals move nothing.
#[test]
fn rotate_without_the_old_holders_authority_is_refused() {
    let mut f = fixture();
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, old_vault) = f.plan.vaults[0].clone();
    let ledger = ExitLedger::new();
    let root_before = f.reg.root();

    for (label, authorizer) in [
        ("operator", ops()[0]),
        ("recipient alone", holder_b()),
        ("stranger", synthetic_pubkey(b"mallory")),
    ] {
        assert_eq!(
            plan_note_rotation(
                &mut f.reg,
                &ledger,
                &old_pkg.note_commitment,
                &(old_op, old_vault.clone()),
                op(0xE1, 0),
                holder_b(),
                [54u8; 32],
                &authorizer,
            ),
            Err(ForceExitError::MissingHolderSig),
            "{label} must not re-bind someone else's note"
        );
    }
    assert_eq!(f.reg.root(), root_before);
    assert_eq!(f.reg.bound_vault_for_note(&old_pkg.note_commitment), Some(old_op));
    assert!(f.reg.superseded_bindings().is_empty());
}

/// Adversarial: rotating to a vault the stated holder does not
/// control is refused — the registry-level `rotate` demands the
/// new vault name exactly the expected new holder and be exactly
/// one verified step from the old vault. Also refused: rotating a
/// note with no live binding, from the wrong old vault, back onto
/// a live or retired vault, or onto the same outpoint.
#[test]
fn rotate_to_a_vault_the_holder_does_not_control_is_refused() {
    let mut f = fixture();
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, old_vault) = f.plan.vaults[0].clone();
    let ledger = ExitLedger::new();
    let root_before = f.reg.root();

    // A well-formed rotated vault, but naming the ATTACKER as holder
    // while the caller states holder-B as the intended recipient.
    let attacker_vault = old_vault
        .rebind(synthetic_pubkey(b"mallory"), sha256(&[55u8; 32]))
        .unwrap();
    assert_eq!(
        f.reg.rotate(
            &old_pkg.note_commitment,
            &old_op,
            &old_vault,
            &op(0xF1, 0),
            &attacker_vault,
            &holder_b(),
            &holder_a(),
            &ledger,
        ),
        Err(ForceExitError::ScriptMismatch),
        "the new vault must name the holder the rotation states"
    );
    // Same attack through the planner with a degenerate recipient:
    // an operator as new holder fails vault validation outright.
    assert!(plan_note_rotation(
        &mut f.reg,
        &ledger,
        &old_pkg.note_commitment,
        &(old_op, old_vault.clone()),
        op(0xF1, 0),
        ops()[1],
        [55u8; 32],
        &holder_a(),
    )
    .is_err());

    let good_new_vault = old_vault.rebind(holder_b(), sha256(&[55u8; 32])).unwrap();
    // Unknown note / wrong old vault / same outpoint / live vault.
    let unknown_note = synthetic_pubkey(b"never-bound");
    assert_eq!(
        f.reg.rotate(&unknown_note, &old_op, &old_vault, &op(0xF2, 0),
            &good_new_vault, &holder_b(), &holder_a(), &ledger),
        Err(ForceExitError::BindingMismatch)
    );
    assert_eq!(
        f.reg.rotate(&old_pkg.note_commitment, &op(0xF3, 0), &old_vault, &op(0xF2, 0),
            &good_new_vault, &holder_b(), &holder_a(), &ledger),
        Err(ForceExitError::BindingMismatch)
    );
    assert_eq!(
        f.reg.rotate(&old_pkg.note_commitment, &old_op, &old_vault, &old_op,
            &good_new_vault, &holder_b(), &holder_a(), &ledger),
        Err(ForceExitError::BindingMismatch)
    );
    assert_eq!(
        f.reg.rotate(&old_pkg.note_commitment, &old_op, &old_vault, &old_op,
            &good_new_vault, &holder_b(), &holder_a(), &ledger),
        Err(ForceExitError::BindingMismatch)
    );
    assert_eq!(f.reg.root(), root_before);
    assert!(f.reg.superseded_bindings().is_empty());
    assert!(f.reg.audit().is_ok());
}

/// Rotate twice in sequence: A -> B -> C. Only the latest binding
/// is live; both earlier vaults are history; exits against either
/// old vault are refused and the exit against the latest works.
/// Also: rotating back onto a retired vault is refused.
#[test]
fn rotate_twice_in_sequence_only_the_latest_binding_is_live() {
    let mut f = fixture();
    let old_pkg = f.plan.exit_packages[0].clone();
    let (op_a, vault_a) = f.plan.vaults[0].clone();
    let ledger = ExitLedger::new();

    let op_b = op(0xA1, 0);
    let first = plan_note_rotation(
        &mut f.reg, &ledger, &old_pkg.note_commitment,
        &(op_a, vault_a.clone()), op_b, holder_b(), [61u8; 32], &holder_a(),
    )
    .unwrap();
    let pkg_b = first.new_exit_package.clone();

    let op_c = op(0xA2, 0);
    let second = plan_note_rotation(
        &mut f.reg, &ledger, &old_pkg.note_commitment,
        &(op_b, first.rotation.new_vault.clone()), op_c, holder_c(), [62u8; 32], &holder_b(),
    )
    .unwrap();
    let pkg_c = second.new_exit_package.clone();

    // Still one live binding at the original leaf; only C resolves.
    assert_eq!(f.reg.leaf_count(), 1);
    assert_eq!(second.binding_index, f.idx);
    assert_eq!(f.reg.bound_vault_for_note(&old_pkg.note_commitment), Some(op_c));
    assert_eq!(f.reg.bound_note_for_vault(&op_a), None);
    assert_eq!(f.reg.bound_note_for_vault(&op_b), None);
    assert_eq!(f.reg.bound_note_for_vault(&op_c), Some(old_pkg.note_commitment));
    assert_eq!(
        f.reg.superseded_bindings(),
        &[
            (old_pkg.note_commitment, op_a, 100_000u64),
            (old_pkg.note_commitment, op_b, 100_000u64),
        ][..]
    );
    assert!(f.reg.audit().is_ok());
    assert!(pkg_c.vault.cltv_height() < pkg_b.vault.cltv_height());
    assert!(pkg_b.vault.cltv_height() < vault_a.cltv_height());

    // Rotating back onto a retired vault (or the live one) refuses.
    for target in [op_a, op_b, op_c] {
        assert!(plan_note_rotation(
            &mut f.reg, &ledger, &old_pkg.note_commitment,
            &(op_c, second.rotation.new_vault.clone()), target, holder_a(), [63u8; 32], &holder_c(),
        )
        .is_err(), "target {target:?} must refuse");
    }

    // Old exits refused at import; the latest imports once.
    let mut import_ledger = ExitLedger::new();
    for (vault, nf) in [(op_a, old_pkg.nullifier), (op_b, pkg_b.nullifier)] {
        assert!(import_ledger
            .import_confirmed_exit(&f.reg, Some(&evidence(vault, nf)))
            .is_err());
    }
    assert!(!import_ledger.is_note_spent(&old_pkg.note_commitment));
    assert_eq!(
        import_ledger.import_confirmed_exit(&f.reg, Some(&evidence(op_c, pkg_c.nullifier))),
        Ok(true)
    );

    // And on L1 only the latest vault can actually be exited.
    let mut l1 = L1Harness::new(900_000);
    l1.fund_vault(op_c, second.rotation.new_vault.clone());
    l1.kill_all_operators();
    assert_eq!(l1.mine_unilateral_exit(&old_pkg, 2), Err(ForceExitError::BackingSpent));
    assert_eq!(l1.mine_unilateral_exit(&pkg_b, 2), Err(ForceExitError::BackingSpent));
    assert!(l1.mine_unilateral_exit(&pkg_c, 2).is_ok());
}

/// Deterministic off-curve / invalid compressed keys (494-F3).
fn off_curve_keys() -> Vec<(&'static str, [u8; 33])> {
    // x = 0: y^2 = 7 is a quadratic non-residue mod p.
    let mut x0 = [0u8; 33];
    x0[0] = 0x02;
    // x = 5: y^2 = 132 is a quadratic non-residue mod p.
    let mut x5 = [0u8; 33];
    x5[0] = 0x02;
    x5[32] = 5;
    // x >= p (out of field range).
    let mut too_big = [0xffu8; 33];
    too_big[0] = 0x02;
    // Bad prefix on an otherwise valid x.
    let mut bad_prefix = holder_a();
    bad_prefix[0] = 0x04;
    vec![
        ("x=0 off-curve", x0),
        ("x=5 off-curve", x5),
        ("x >= p", too_big),
        ("bad prefix 0x04", bad_prefix),
        ("all-zero (infinity)", [0u8; 33]),
    ]
}

/// Adversarial (494-F3): rotating to an off-curve `new_holder` must
/// be refused with `InvalidPubkey` on every path — `rebind`,
/// `plan_rotation`, and `plan_note_rotation` — and must move
/// nothing, because a vault naming such a key could never be spent
/// on its holder path and would burn the rotated BTC. Vault
/// construction with an off-curve holder or operator key is
/// refused the same way. Deleting the on-curve check in
/// `validate_quorum` makes this test fail (each call would succeed).
#[test]
fn rotation_to_off_curve_new_holder_is_refused_and_moves_nothing() {
    // Honest synthetic keys stay valid, so the happy paths above
    // are not collateral damage of the curve gate.
    for key in ops() {
        assert!(is_valid_compressed_pubkey(&key), "operator key must be on-curve");
    }
    assert!(is_valid_compressed_pubkey(&holder_a()));
    assert!(is_valid_compressed_pubkey(&holder_b()));
    assert!(is_valid_compressed_pubkey(&holder_c()));

    let mut f = fixture();
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, old_vault) = f.plan.vaults[0].clone();
    let ledger = ExitLedger::new();
    let root_before = f.reg.root();

    for (label, bad) in off_curve_keys() {
        assert!(!is_valid_compressed_pubkey(&bad), "{label} must be rejected");
        // Construction: off-curve holder.
        assert_eq!(
            VaultDescriptor::new(
                VaultOuterForm::P2wsh,
                100_000,
                bad,
                ops(),
                800_000,
                sha256(&[9u8; 32]),
            ),
            Err(ForceExitError::InvalidPubkey),
            "off-curve holder ({label}) must not construct a vault"
        );
        // Construction: off-curve operator in a distinct slot.
        let mut bad_ops = ops();
        bad_ops[2] = bad;
        assert_eq!(
            VaultDescriptor::new(
                VaultOuterForm::P2wsh,
                100_000,
                holder_a(),
                bad_ops,
                800_000,
                sha256(&[9u8; 32]),
            ),
            Err(ForceExitError::InvalidPubkey),
            "off-curve operator ({label}) must not construct a vault"
        );
        // The L1 half itself refuses: no rotated vault descriptor.
        assert_eq!(
            old_vault.rebind(bad, sha256(&[71u8; 32])),
            Err(ForceExitError::InvalidPubkey),
            "rebind to {label} must refuse"
        );
        assert_eq!(
            plan_rotation(
                &(old_op, old_vault.clone()),
                op(0x71, 0),
                bad,
                sha256(&[71u8; 32]),
            ),
            Err(ForceExitError::InvalidPubkey),
            "plan_rotation to {label} must refuse"
        );
        // The full note rotation refuses before the registry is
        // touched — no L1 output naming `bad` can exist.
        assert_eq!(
            plan_note_rotation(
                &mut f.reg,
                &ledger,
                &old_pkg.note_commitment,
                &(old_op, old_vault.clone()),
                op(0x71, 0),
                bad,
                [71u8; 32],
                &holder_a(),
            ),
            Err(ForceExitError::InvalidPubkey),
            "plan_note_rotation to {label} must refuse"
        );
    }
    assert_eq!(f.reg.root(), root_before);
    assert_eq!(f.reg.bound_vault_for_note(&old_pkg.note_commitment), Some(old_op));
    assert!(f.reg.superseded_bindings().is_empty());
    assert!(f.reg.audit().is_ok());
}
