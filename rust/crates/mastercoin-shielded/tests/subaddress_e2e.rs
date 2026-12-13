//! End-to-End integration tests for PQ-Safe Monero-Style Shielded Subaddresses (`msc1...` v2 + Envelope v3):
//! - Deterministic multi-account `(major, minor)` subaddress derivation from a single parent seed
//! - Full off-chain unlinkability across subaddresses (`D_i`, `C_i`, `mlkem768_ek_i`, `msc1...`)
//! - O(1) scanning with automatic Monero-style lookahead gap-limit expansion
//! - Read-only `SubaddressViewKey` (watch-only / auditor) decrypting all accounts without `spend_sk`
//! - Real `ShieldedPoolState` Triptych + 64-bit Bulletproofs + Asset Surjection spend of a note
//!   received at Bob's subaddress `(1, 3)` to Alice's subaddress `(2, 7)` with change back to Bob `(0, 0)`
//! - Double-spend rejection, multi-account balance totals, and `mastercoin-shielded-wallet` CLI tests

use std::collections::BTreeSet;
use std::process::Command;

use mastercoin_shielded::pool_server::ShieldedPoolState;
use mastercoin_shielded::secp256k1::{
    pedersen_commit_asset, random_scalar_from_urandom, Scalar,
};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::shielded_m2::{
    prove_transfer_m2, BlindedOutputSpecM2, DecoyInputWitnessM2,
};
use mastercoin_shielded::subaddress::{
    account_unspent_balances, encrypt_subaddress_note_envelope, total_unspent_balances,
    ShieldedSubaddress, SubaddressIndex, SubaddressWallet, MAX_LOOKAHEAD_ENTRIES,
};
use mastercoin_wire::hex;

#[test]
fn test_subaddress_real_pool_triptych_spend_and_auditor_view_key() {
    let pool_id = sha256(b"mastercoin-subaddr-e2e-pool");
    let allowed_assets = vec![1u32, 3u32, 31u32];
    let mut pool = ShieldedPoolState::new(pool_id, allowed_assets.clone(), 8, None).unwrap();

    let mut bob = SubaddressWallet::from_seed(&sha256(b"bob-parent-seed")).unwrap();
    let mut alice = SubaddressWallet::from_seed(&sha256(b"alice-parent-seed")).unwrap();
    let mut decoy = SubaddressWallet::from_seed(&sha256(b"decoy-parent-seed")).unwrap();

    let mut bob_auditor = bob.export_view_key().unwrap();
    let mut alice_auditor = alice.export_view_key().unwrap();

    // Bob issues distinct subaddresses across accounts 0 and 1
    let bob_change = bob.primary_subaddress().unwrap();
    let bob_acc0_addr1 = bob.subaddress(SubaddressIndex::new(0, 1)).unwrap();
    let bob_acc1_addr3 = bob.subaddress(SubaddressIndex::new(1, 3)).unwrap();
    let alice_acc2_addr7 = alice.subaddress(SubaddressIndex::new(2, 7)).unwrap();

    // All encoded msc1... v2 addresses roundtrip and are pairwise unlinkable
    let mut seen_addrs = BTreeSet::new();
    for addr in [&bob_change, &bob_acc0_addr1, &bob_acc1_addr3, &alice_acc2_addr7] {
        let s = addr.encode_unified().unwrap();
        assert!(s.starts_with("msc1"));
        assert!(seen_addrs.insert(s.clone()), "subaddress collision!");
        assert_eq!(ShieldedSubaddress::decode_unified(&s).unwrap(), *addr);
    }

    // Peg in 8 notes into the pool:
    //   - index 2: 400 cUSD (#3) to Bob (0, 1)
    //   - index 5: 600 cUSD (#3) to Bob (1, 3)
    //   - others: decoy notes
    for i in 0..8usize {
        let bl = random_scalar_from_urandom();
        let (target_addr, asset_id, amount, memo): (&ShieldedSubaddress, u32, u64, &[u8]) =
            match i {
                2 => (&bob_acc0_addr1, 3, 400_000_000, b"shop-order-1"),
                5 => (&bob_acc1_addr3, 3, 600_000_000, b"consulting-invoice-3"),
                _ => {
                    let d = decoy.subaddress(SubaddressIndex::new(0, i as u32)).unwrap();
                    let (pk, env) =
                        encrypt_subaddress_note_envelope(&d, 3, 100_000_000 + i as u64, bl, b"decoy")
                            .unwrap();
                    let c = pedersen_commit_asset(100_000_000 + i as u64, bl, 3).to_bytes();
                    pool.peg_in(c, pk, env).unwrap();
                    continue;
                }
            };
        let (pk, env) =
            encrypt_subaddress_note_envelope(target_addr, asset_id, amount, bl, memo).unwrap();
        let c = pedersen_commit_asset(amount, bl, asset_id).to_bytes();
        pool.peg_in(c, pk, env).unwrap();
    }

    // Bob scans all 8 pool notes in O(1) per note -> finds both (0, 1) and (1, 3)
    let mut bob_notes = Vec::new();
    for (idx, rec) in pool.notes.iter().enumerate() {
        if let Some(owned) =
            bob.scan_pool_note(idx, &rec.commitment, &rec.note_pk, &rec.envelope_bytes, &pool.nullifiers)
        {
            // Confirm Bob's read-only auditor view key matches identically
            let aud = bob_auditor
                .try_decrypt_note(&rec.note_pk, &rec.envelope_bytes)
                .expect("auditor decrypts Bob note");
            assert_eq!(aud.index, owned.subaddress);
            assert_eq!(aud.amount, owned.amount);
            assert_eq!(aud.memo, owned.memo);
            bob_notes.push(owned);
        }
        // Alice sees ZERO notes so far
        assert!(alice
            .scan_pool_note(idx, &rec.commitment, &rec.note_pk, &rec.envelope_bytes, &pool.nullifiers)
            .is_none());
    }
    assert_eq!(bob_notes.len(), 2);
    assert_eq!(bob_notes[0].subaddress, SubaddressIndex::new(0, 1));
    assert_eq!(bob_notes[1].subaddress, SubaddressIndex::new(1, 3));

    // Parent wallet totals all subaddresses together AND breaks them down by account
    let totals = total_unspent_balances(&bob_notes);
    assert_eq!(totals.get(&3), Some(&1_000_000_000));
    let by_acc = account_unspent_balances(&bob_notes);
    assert_eq!(by_acc.get(&(0, 3)), Some(&400_000_000));
    assert_eq!(by_acc.get(&(1, 3)), Some(&600_000_000));

    // Now Bob spends the note received on subaddress (1, 3) (600 cUSD) via a real M2 Triptych +
    // Bulletproofs + Surjection transfer:
    //   - 250 cUSD to Alice's subaddress (2, 7)
    //   - 350 cUSD change back to Bob's primary/change subaddress (0, 0)
    let spend_note = &bob_notes[1];
    let ring_indices: Vec<u32> = (0..8).collect();
    let witness = DecoyInputWitnessM2 {
        ring_indices,
        secret_pos_in_ring: spend_note.pool_index,
        amount: spend_note.amount,
        asset_id: spend_note.asset_id,
        blinding: spend_note.total_blinding.expose(),
        note_sk: spend_note.note_sk.expose(),
    };

    let pay_amount = 250_000_000u64;
    let change_amount = 350_000_000u64;

    let r_a_pay = random_scalar_from_urandom();
    let r_v_pay = random_scalar_from_urandom();
    let tot_bl_pay = Scalar::from_u64(pay_amount).mul(r_a_pay).add(r_v_pay);
    let (pay_pk, pay_env) = encrypt_subaddress_note_envelope(
        &alice_acc2_addr7,
        3,
        pay_amount,
        tot_bl_pay,
        b"paid-to-alice-2:7",
    )
    .unwrap();

    let r_a_chg = random_scalar_from_urandom();
    let r_v_chg = random_scalar_from_urandom();
    let tot_bl_chg = Scalar::from_u64(change_amount).mul(r_a_chg).add(r_v_chg);
    let (chg_pk, chg_env) = encrypt_subaddress_note_envelope(
        &bob_change,
        3,
        change_amount,
        tot_bl_chg,
        b"change-to-bob-0:0",
    )
    .unwrap();

    let ring_pts = pool.ring_points().unwrap();
    let (tx, _out_blindings) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed_assets,
        &[witness],
        &[
            BlindedOutputSpecM2 {
                amount: pay_amount,
                asset_id: 3,
                note_pk: pay_pk,
                envelope_bytes: pay_env,
                r_a: Some(r_a_pay),
                r_v: Some(r_v_pay),
            },
            BlindedOutputSpecM2 {
                amount: change_amount,
                asset_id: 3,
                note_pk: chg_pk,
                envelope_bytes: chg_env,
                r_a: Some(r_a_chg),
                r_v: Some(r_v_chg),
            },
        ],
        &[],
    )
    .expect("prove M2 transfer spending subaddress note");

    let tx_bytes = tx.serialize();
    pool.submit_transfer_m2(&tx_bytes)
        .expect("pool accepts Triptych spend of subaddress note");

    // Replaying the same spend MUST fail (Triptych nullifier double-spend protection)
    assert!(
        pool.submit_transfer_m2(&tx_bytes).is_err(),
        "double-spending a subaddress note must be rejected"
    );

    // Alice scans new notes (indices 8..10) -> finds 250 cUSD credited to (2, 7)
    let mut alice_found = Vec::new();
    for idx in 8..pool.notes.len() {
        let rec = &pool.notes[idx];
        if let Some(owned) =
            alice.scan_pool_note(idx, &rec.commitment, &rec.note_pk, &rec.envelope_bytes, &pool.nullifiers)
        {
            let aud = alice_auditor
                .try_decrypt_note(&rec.note_pk, &rec.envelope_bytes)
                .expect("Alice auditor decrypts subaddress payment");
            assert_eq!(aud.index, SubaddressIndex::new(2, 7));
            assert_eq!(aud.amount, pay_amount);
            assert_eq!(aud.memo, b"paid-to-alice-2:7");
            alice_found.push(owned);
        }
    }
    assert_eq!(alice_found.len(), 1);
    assert_eq!(alice_found[0].subaddress, SubaddressIndex::new(2, 7));
    assert_eq!(alice_found[0].amount, pay_amount);

    // Bob rescans new notes -> finds 350 cUSD change at (0, 0), and (1, 3) is now spent
    bob_notes[1].spent = pool.nullifiers.contains(&bob_notes[1].nullifier);
    assert!(bob_notes[1].spent);
    for idx in 8..pool.notes.len() {
        let rec = &pool.notes[idx];
        if let Some(owned) =
            bob.scan_pool_note(idx, &rec.commitment, &rec.note_pk, &rec.envelope_bytes, &pool.nullifiers)
        {
            bob_notes.push(owned);
        }
    }
    assert_eq!(total_unspent_balances(&bob_notes).get(&3), Some(&750_000_000));
    assert_eq!(
        account_unspent_balances(&bob_notes).get(&(0, 3)),
        Some(&750_000_000)
    );
    assert_eq!(account_unspent_balances(&bob_notes).get(&(1, 3)), None);
}

#[test]
fn test_subaddress_gap_limit_auto_expansion_and_lookahead_cap() {
    let seed = sha256(b"gap-limit-wallet");
    let mut issuer = SubaddressWallet::from_seed(&seed).unwrap();
    // Fresh restored wallet with only default lookahead (4 accounts x 50 minors = 200 entries)
    let mut restored = SubaddressWallet::from_seed(&seed).unwrap();
    assert_eq!(restored.registered_subaddress_count(), 200);

    // Payment lands at (0, 45) — near top of initial 50-minor window -> triggers auto gap expansion
    let addr_45 = issuer.subaddress(SubaddressIndex::new(0, 45)).unwrap();
    let bl = random_scalar_from_urandom();
    let (pk45, env45) = encrypt_subaddress_note_envelope(&addr_45, 1, 123_456, bl, b"near-edge").unwrap();
    let c45 = pedersen_commit_asset(123_456, bl, 1).to_bytes();
    let n45 = restored
        .scan_pool_note(0, &c45, &pk45, &env45, &BTreeSet::new())
        .expect("restored wallet detects (0, 45)");
    assert_eq!(n45.subaddress, SubaddressIndex::new(0, 45));
    // Gap limit expanded account 0 up to 45 + 20 + 1 = 66, so (0, 60) is NOW automatically scannable!
    assert!(restored.registered_subaddress_count() >= 216);

    let addr_60 = issuer.subaddress(SubaddressIndex::new(0, 60)).unwrap();
    let bl2 = random_scalar_from_urandom();
    let (pk60, env60) =
        encrypt_subaddress_note_envelope(&addr_60, 1, 654_321, bl2, b"expanded-gap").unwrap();
    let c60 = pedersen_commit_asset(654_321, bl2, 1).to_bytes();
    let n60 = restored
        .scan_pool_note(1, &c60, &pk60, &env60, &BTreeSet::new())
        .expect("auto-expanded gap detects (0, 60)");
    assert_eq!(n60.subaddress, SubaddressIndex::new(0, 60));

    // Requesting lookahead beyond MAX_LOOKAHEAD_ENTRIES is rejected cleanly (anti-OOM)
    assert!(restored
        .precompute_lookahead(100, (MAX_LOOKAHEAD_ENTRIES / 100 + 1) as u32)
        .is_err());
}

#[test]
fn test_subaddress_cli_derive_and_verify_smoke() {
    let bin = env!("CARGO_BIN_EXE_mastercoin-shielded-wallet");
    let seed_hex = hex::encode(&sha256(b"cli-subaddr-seed"));

    // 1. Derive (0, 1) and (0, 2) via CLI
    let out1 = Command::new(bin)
        .args(["subaddress", "--seed-hex", &seed_hex, "--account", "0", "--index", "1"])
        .output()
        .expect("run subaddress CLI");
    assert!(out1.status.success(), "stderr: {}", String::from_utf8_lossy(&out1.stderr));
    let s1 = String::from_utf8(out1.stdout).unwrap();
    assert!(s1.contains("\"version\":2"));
    assert!(s1.contains("\"account\":0"));
    assert!(s1.contains("\"index\":1"));

    let addr1 = s1
        .split("\"address\":\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    assert!(addr1.starts_with("msc1"));

    let out2 = Command::new(bin)
        .args(["subaddress", "--seed-hex", &seed_hex, "--account", "0", "--index", "2"])
        .output()
        .expect("run subaddress CLI #2");
    assert!(out2.status.success());
    let s2 = String::from_utf8(out2.stdout).unwrap();
    let addr2 = s2
        .split("\"address\":\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    assert_ne!(addr1, addr2);

    // 2. Verify valid address via CLI
    let ver = Command::new(bin)
        .args(["subaddress-verify", "--address", addr1])
        .output()
        .expect("run subaddress-verify CLI");
    assert!(ver.status.success(), "stderr: {}", String::from_utf8_lossy(&ver.stderr));
    let vs = String::from_utf8(ver.stdout).unwrap();
    assert!(vs.contains("\"valid\":true"));
    assert!(vs.contains("\"mlkem768_ek_bytes\":1184"));

    // 3. Adversarial CLI rejections: corrupted address, signed +1 account, 0x-prefixed seed, unknown flag
    let mut bad_addr = addr1.to_string().into_bytes();
    let last = bad_addr.len() - 1;
    bad_addr[last] = if bad_addr[last] == b'q' { b'p' } else { b'q' };
    let bad_ver = Command::new(bin)
        .args(["subaddress-verify", "--address", &String::from_utf8(bad_addr).unwrap()])
        .output()
        .unwrap();
    assert!(!bad_ver.status.success());

    let bad_acc = Command::new(bin)
        .args(["subaddress", "--seed-hex", &seed_hex, "--account", "+1"])
        .output()
        .unwrap();
    assert!(!bad_acc.status.success());

    let bad_seed = Command::new(bin)
        .args(["subaddress", "--seed-hex", &format!("0x{}", &seed_hex[2..])])
        .output()
        .unwrap();
    assert!(!bad_seed.status.success());

    let bad_flag = Command::new(bin)
        .args(["subaddress", "--seed-hex", &seed_hex, "--bogus", "1"])
        .output()
        .unwrap();
    assert!(!bad_flag.status.success());

    // 4. Encrypted --wallet-file + --passphrase derives identical subaddress as --seed-hex,
    //    and combining --seed-hex + --wallet-file is rejected
    let seed_bytes = sha256(b"cli-subaddr-seed");
    let wf_path = std::env::temp_dir().join("mc_subaddr_cli_test.mcw");
    let _ = std::fs::remove_file(&wf_path);
    mastercoin_shielded::wallet_store::save_encrypted_wallet(
        &wf_path,
        &seed_bytes,
        "127.0.0.1:18700",
        "test-passphrase-123",
        10_000,
    )
    .expect("save encrypted wallet");

    let out_wf = Command::new(bin)
        .args([
            "subaddress",
            "--wallet-file",
            wf_path.to_str().unwrap(),
            "--passphrase",
            "test-passphrase-123",
            "--account",
            "0",
            "--index",
            "1",
        ])
        .output()
        .expect("run subaddress CLI with --wallet-file");
    assert!(
        out_wf.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_wf.stderr)
    );
    let swf = String::from_utf8(out_wf.stdout).unwrap();
    assert!(swf.contains(addr1), "wallet-file output must match seed-hex address");

    let both_err = Command::new(bin)
        .args([
            "subaddress",
            "--seed-hex",
            &seed_hex,
            "--wallet-file",
            wf_path.to_str().unwrap(),
            "--passphrase",
            "test-passphrase-123",
        ])
        .output()
        .unwrap();
    assert!(!both_err.status.success());

    let _ = std::fs::remove_file(&wf_path);
}
