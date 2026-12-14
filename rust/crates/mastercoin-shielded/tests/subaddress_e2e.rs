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
        blinding: *spend_note.total_blinding.expose_ref(),
        note_sk: *spend_note.note_sk.expose_ref(),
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

fn json_str_field<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!(r#""{key}":"#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let inner = rest.strip_prefix('"')?;
    let end = inner.find('"')?;
    Some(&inner[..end])
}

#[test]
fn test_live_wallet_daemon_subaddress_http_e2e() {
    use mastercoin_shielded::pool_server::ShieldedPoolServer;
    use mastercoin_shielded::subaddress::{SubaddressViewKey, ENV_VERSION_SUBADDR_V3};
    use mastercoin_shielded::wallet_daemon::{
        http_request, ShieldedWallet, ShieldedWalletServer,
    };

    let pool_id = sha256(b"live-daemon-subaddr-pool");
    let admin_token = sha256(b"live-daemon-admin");
    let admin_hex = hex::encode(&admin_token);
    let pool_state = ShieldedPoolState::new(pool_id, vec![1u32, 3u32], 4, None).unwrap();
    let mut pool_srv = ShieldedPoolServer::start("127.0.0.1:0", pool_state, admin_token, None)
        .expect("start pool server");

    let alice_tok = sha256(b"alice-daemon-token");
    let alice_tok_hex = hex::encode(&alice_tok);
    let bob_tok = sha256(b"bob-daemon-token");
    let bob_tok_hex = hex::encode(&bob_tok);

    let alice_w = ShieldedWallet::from_seed(&sha256(b"alice-daemon-seed"), &pool_srv.bind_addr);
    let bob_w = ShieldedWallet::from_seed(&sha256(b"bob-daemon-seed"), &pool_srv.bind_addr);

    let mut alice_srv = ShieldedWalletServer::start("127.0.0.1:0", alice_w, alice_tok)
        .expect("start Alice wallet daemon");
    let mut bob_srv = ShieldedWalletServer::start("127.0.0.1:0", bob_w, bob_tok)
        .expect("start Bob wallet daemon");

    // 1. Bob issues fresh unlinkable subaddresses via POST /wallet/subaddress
    let bob_s1_json = http_request(
        &bob_srv.bind_addr,
        "POST",
        "/wallet/subaddress",
        Some(&bob_tok_hex),
        Some("{}"),
    )
    .expect("issue Bob (0, 1)");
    assert!(bob_s1_json.contains(r#""ok":true"#));
    assert!(bob_s1_json.contains(r#""version":2"#));
    assert!(bob_s1_json.contains(r#""account":0,"index":1"#));
    let bob_0_1 = json_str_field(&bob_s1_json, "address")
        .expect("bob_0_1 address")
        .to_string();
    assert!(bob_0_1.starts_with("msc1"));
    assert!(ShieldedSubaddress::decode_unified(&bob_0_1).is_ok());

    let bob_s2_json = http_request(
        &bob_srv.bind_addr,
        "POST",
        "/wallet/subaddress",
        Some(&bob_tok_hex),
        Some(r#"{"account":0}"#),
    )
    .expect("issue Bob (0, 2)");
    assert!(bob_s2_json.contains(r#""account":0,"index":2"#));
    let bob_0_2 = json_str_field(&bob_s2_json, "address")
        .expect("bob_0_2 address")
        .to_string();
    assert_ne!(bob_0_1, bob_0_2, "consecutive subaddresses must be distinct");

    let bob_s3_json = http_request(
        &bob_srv.bind_addr,
        "POST",
        "/wallet/subaddress",
        Some(&bob_tok_hex),
        Some(r#"{"account":2,"index":5}"#),
    )
    .expect("derive Bob (2, 5)");
    assert!(bob_s3_json.contains(r#""account":2,"index":5"#));
    let bob_2_5 = json_str_field(&bob_s3_json, "address")
        .expect("bob_2_5 address")
        .to_string();
    assert_ne!(bob_0_1, bob_2_5);

    // Negative /wallet/subaddress checks (strict JSON validation, incl. QA parser regressions)
    for bad_body in [
        r#"{"bogus":1}"#,
        r#"{"account":4294967296}"#,
        r#"{"index":4294967296}"#,
        r#"{"account":-1}"#,
        r#"{"account":"0"}"#,
        r#"{"account":0,"account":1}"#,
        r#"{"\u+061ccount":0}"#,
        r#"{"account":[1,2}}"#,
        r#"{"account":not_json}"#,
        r#"{not-json"#,
    ] {
        let err = http_request(
            &bob_srv.bind_addr,
            "POST",
            "/wallet/subaddress",
            Some(&bob_tok_hex),
            Some(bad_body),
        )
        .expect_err(&format!("expected 400 for {bad_body}"));
        assert!(err.contains("400"), "expected 400 for {bad_body}, got {err}");
    }

    // GET /wallet/subaddresses lists all 3 issued subaddresses & lookahead count
    let bob_list = http_request(
        &bob_srv.bind_addr,
        "GET",
        "/wallet/subaddresses",
        Some(&bob_tok_hex),
        None,
    )
    .expect("GET /wallet/subaddresses");
    assert!(bob_list.contains(&bob_0_1));
    assert!(bob_list.contains(&bob_0_2));
    assert!(bob_list.contains(&bob_2_5));
    assert!(bob_list.contains(r#""registered_lookahead":"#));

    // 2. Alice generates an Envelope v3 peg-in payload to her own subaddress (0, 1)
    let pegin_resp = http_request(
        &alice_srv.bind_addr,
        "POST",
        "/wallet/pegin-payload",
        Some(&alice_tok_hex),
        Some(r#"{"asset_id":3,"amount":500,"account":0,"index":1,"memo":"alice-subaddr-pegin"}"#),
    )
    .expect("Alice subaddress pegin-payload");
    let pegin_env_hex = json_str_field(&pegin_resp, "envelope_hex").expect("envelope_hex");
    assert!(
        pegin_env_hex.starts_with(&format!("{:02x}", ENV_VERSION_SUBADDR_V3)),
        "subaddress peg-in must emit Envelope v3"
    );

    // Combining address + account or sending unknown fields on /wallet/pegin-payload MUST be rejected
    for bad_pegin_body in [
        format!(r#"{{"asset_id":3,"amount":500,"address":"{bob_0_1}","account":0}}"#),
        format!(r#"{{"asset_id":3,"amount":500,"recipient":"{bob_0_1}"}}"#),
        r#"{"asset_id":3,"amount":500,"acct":2,"idx":5}"#.to_string(),
        r#"{"asset_id":3,"amount":500,"junk":[1,2}}"#.to_string(),
        r#"{"asset_id":3,"amount":500,"memo":"\u+041"}"#.to_string(),
    ] {
        let bad_pegin = http_request(
            &alice_srv.bind_addr,
            "POST",
            "/wallet/pegin-payload",
            Some(&alice_tok_hex),
            Some(&bad_pegin_body),
        )
        .expect_err(&format!("expected 400 for {bad_pegin_body}"));
        assert!(
            bad_pegin.contains("400"),
            "expected 400 for {bad_pegin_body}, got {bad_pegin}"
        );
    }

    // Submit Alice's subaddress peg-in + 3 decoy peg-ins into the live pool
    let pegin_c = json_str_field(&pegin_resp, "commitment").unwrap();
    let pegin_pk = json_str_field(&pegin_resp, "note_pk").unwrap();
    http_request(
        &pool_srv.bind_addr,
        "POST",
        "/v2/pegin",
        Some(&admin_hex),
        Some(&format!(
            r#"{{"commitment":"{pegin_c}","note_pk":"{pegin_pk}","envelope_hex":"{pegin_env_hex}"}}"#
        )),
    )
    .expect("pool accepts Alice subaddress peg-in");

    let mut decoy = SubaddressWallet::from_seed(&sha256(b"decoy-daemon-seed")).unwrap();
    for i in 0..3u32 {
        let d_addr = decoy.subaddress(SubaddressIndex::new(0, i)).unwrap();
        let bl = random_scalar_from_urandom();
        let (pk, env) =
            encrypt_subaddress_note_envelope(&d_addr, 3, 100 + i as u64, bl, b"decoy").unwrap();
        let c = pedersen_commit_asset(100 + i as u64, bl, 3).to_bytes();
        http_request(
            &pool_srv.bind_addr,
            "POST",
            "/v2/pegin",
            Some(&admin_hex),
            Some(&format!(
                r#"{{"commitment":"{}","note_pk":"{}","envelope_hex":"{}"}}"#,
                hex::encode(&c),
                hex::encode(&pk),
                hex::encode(&env)
            )),
        )
        .expect("pool accepts decoy peg-in");
    }

    // 3. Alice syncs via HTTP -> detects Envelope v3 note on (0, 1)
    let alice_sync = http_request(
        &alice_srv.bind_addr,
        "POST",
        "/wallet/sync",
        Some(&alice_tok_hex),
        Some("{}"),
    )
    .expect("Alice sync");
    assert!(alice_sync.contains(r#""new_notes":1"#), "alice_sync: {alice_sync}");
    let alice_bal = http_request(
        &alice_srv.bind_addr,
        "GET",
        "/wallet/balance",
        Some(&alice_tok_hex),
        None,
    )
    .expect("Alice balance");
    assert!(alice_bal.contains(r#""3":500"#), "alice_bal: {alice_bal}");
    assert!(
        alice_bal.contains(r#""subaddress_note_count":1"#),
        "alice_bal: {alice_bal}"
    );

    // 4. Alice sends 200 to Bob's subaddress (2, 5) via direct POST /wallet/send
    let send1 = http_request(
        &alice_srv.bind_addr,
        "POST",
        "/wallet/send",
        Some(&alice_tok_hex),
        Some(&format!(
            r#"{{"address":"{bob_2_5}","asset_id":3,"amount":200,"memo":"inv-2-5","batched":false}}"#
        )),
    )
    .expect("Alice direct send to Bob (2, 5)");
    assert!(send1.contains(r#""ok":true"#), "send1: {send1}");

    // Verify BOTH outputs of Alice's subaddress send use uniform Envelope v3 (indices 4 & 5)
    {
        let st = pool_srv.state.lock().unwrap();
        assert_eq!(st.notes.len(), 6);
        assert_eq!(st.notes[4].envelope_bytes[0], ENV_VERSION_SUBADDR_V3);
        assert_eq!(st.notes[5].envelope_bytes[0], ENV_VERSION_SUBADDR_V3);
    }

    // Bob syncs -> sees 200 on account 2
    let bob_sync1 = http_request(
        &bob_srv.bind_addr,
        "POST",
        "/wallet/sync",
        Some(&bob_tok_hex),
        Some("{}"),
    )
    .expect("Bob sync 1");
    assert!(bob_sync1.contains(r#""new_notes":1"#), "bob_sync1: {bob_sync1}");
    let bob_subs1 = http_request(
        &bob_srv.bind_addr,
        "GET",
        "/wallet/subaddresses",
        Some(&bob_tok_hex),
        None,
    )
    .expect("Bob subaddresses 1");
    assert!(
        bob_subs1.contains(r#""account_balances":{"2":{"3":200}}"#),
        "bob_subs1: {bob_subs1}"
    );

    // Alice syncs -> recovers 300 Envelope v3 change on (0, 0)
    let alice_sync2 = http_request(
        &alice_srv.bind_addr,
        "POST",
        "/wallet/sync",
        Some(&alice_tok_hex),
        Some("{}"),
    )
    .expect("Alice sync 2");
    assert!(alice_sync2.contains(r#""3":300"#), "alice_sync2: {alice_sync2}");

    // 5. Alice sends 100 to Bob's subaddress (0, 1) via shuffled epoch batching (`batched: true`)
    let send2 = http_request(
        &alice_srv.bind_addr,
        "POST",
        "/wallet/send",
        Some(&alice_tok_hex),
        Some(&format!(
            r#"{{"address":"{bob_0_1}","asset_id":3,"amount":100,"memo":"batched-0-1","batched":true}}"#
        )),
    )
    .expect("Alice batched send to Bob (0, 1)");
    assert!(send2.contains(r#""batched":true"#), "send2: {send2}");

    http_request(
        &pool_srv.bind_addr,
        "POST",
        "/v2/epoch/flush",
        Some(&admin_hex),
        Some("{}"),
    )
    .expect("flush epoch");

    // Bob syncs again -> total balance is 300 across Account 0 (100) + Account 2 (200)
    let bob_sync2 = http_request(
        &bob_srv.bind_addr,
        "POST",
        "/wallet/sync",
        Some(&bob_tok_hex),
        Some("{}"),
    )
    .expect("Bob sync 2");
    assert!(bob_sync2.contains(r#""3":300"#), "bob_sync2: {bob_sync2}");
    let bob_subs2 = http_request(
        &bob_srv.bind_addr,
        "GET",
        "/wallet/subaddresses",
        Some(&bob_tok_hex),
        None,
    )
    .expect("Bob subaddresses 2");
    assert!(
        bob_subs2.contains(r#""0":{"3":100}"#) && bob_subs2.contains(r#""2":{"3":200}"#),
        "bob_subs2: {bob_subs2}"
    );
    assert!(
        bob_subs2.contains(r#""total_balances":{"3":300}"#),
        "bob_subs2: {bob_subs2}"
    );

    // 6. QA regression: Bob sends cover traffic -> MUST emit uniform Envelope v3 outputs,
    //    preserve Account 2 balance (200) + Account 0 balance (100), and remain auditor-visible!
    let pre_cover_len = { pool_srv.state.lock().unwrap().notes.len() };
    let cover_resp = http_request(
        &bob_srv.bind_addr,
        "POST",
        "/wallet/cover",
        Some(&bob_tok_hex),
        Some(r#"{"asset_id":3}"#),
    )
    .expect("Bob Envelope v3 cover traffic");
    assert!(cover_resp.contains(r#""cover":true"#), "cover_resp: {cover_resp}");

    http_request(
        &pool_srv.bind_addr,
        "POST",
        "/v2/epoch/flush",
        Some(&admin_hex),
        Some("{}"),
    )
    .expect("flush cover epoch");

    {
        let st = pool_srv.state.lock().unwrap();
        assert_eq!(st.notes.len(), pre_cover_len + 2);
        assert_eq!(
            st.notes[pre_cover_len].envelope_bytes[0], ENV_VERSION_SUBADDR_V3,
            "cover output 0 must be Envelope v3"
        );
        assert_eq!(
            st.notes[pre_cover_len + 1].envelope_bytes[0], ENV_VERSION_SUBADDR_V3,
            "cover output 1 must be Envelope v3"
        );
    }

    let bob_sync3 = http_request(
        &bob_srv.bind_addr,
        "POST",
        "/wallet/sync",
        Some(&bob_tok_hex),
        Some("{}"),
    )
    .expect("Bob sync after cover");
    assert!(bob_sync3.contains(r#""3":300"#), "bob_sync3: {bob_sync3}");
    let bob_subs3 = http_request(
        &bob_srv.bind_addr,
        "GET",
        "/wallet/subaddresses",
        Some(&bob_tok_hex),
        None,
    )
    .expect("Bob subaddresses after cover");
    assert!(
        bob_subs3.contains(r#""0":{"3":100}"#) && bob_subs3.contains(r#""2":{"3":200}"#),
        "cover traffic must preserve per-account balances: {bob_subs3}"
    );

    // 7. Export Bob's read-only audit key via HTTP and confirm SubaddressViewKey decrypts
    //    both original notes AND the new Envelope v3 cover note on (2, 0)
    let bob_ak = http_request(
        &bob_srv.bind_addr,
        "GET",
        "/wallet/audit-key",
        Some(&bob_tok_hex),
        None,
    )
    .expect("Bob audit-key");
    let sp_hex = json_str_field(&bob_ak, "spend_pk").expect("spend_pk");
    let vsk_hex = json_str_field(&bob_ak, "subaddress_view_sk").expect("subaddress_view_sk");
    let prf_hex =
        json_str_field(&bob_ak, "subaddress_view_prf_key").expect("subaddress_view_prf_key");
    let sp_arr: [u8; 33] = hex::decode(sp_hex).unwrap().try_into().unwrap();
    let vsk_arr: [u8; 32] = hex::decode(vsk_hex).unwrap().try_into().unwrap();
    let prf_arr: [u8; 32] = hex::decode(prf_hex).unwrap().try_into().unwrap();
    let vsk = Scalar::from_be_bytes_exact(&vsk_arr).expect("valid view_sk scalar");
    let mut auditor_vk =
        SubaddressViewKey::from_parts(sp_arr, vsk, prf_arr).expect("reconstruct SubaddressViewKey");

    let mut audited_sum = 0u64;
    let mut audited_indices = BTreeSet::new();
    {
        let st = pool_srv.state.lock().unwrap();
        for rec in &st.notes {
            if let Some(dec) = auditor_vk.try_decrypt_note(&rec.note_pk, &rec.envelope_bytes) {
                if dec.amount > 0 {
                    audited_sum += dec.amount;
                    audited_indices.insert(dec.index);
                }
            }
        }
    }
    // 200 (2, 5) + 100 (0, 1) + 200 cover self-send (2, 0) = 500 gross incoming decrypted
    assert_eq!(audited_sum, 500);
    assert!(audited_indices.contains(&SubaddressIndex::new(2, 5)));
    assert!(audited_indices.contains(&SubaddressIndex::new(0, 1)));
    assert!(audited_indices.contains(&SubaddressIndex::new(2, 0)));

    alice_srv.stop();
    bob_srv.stop();
    pool_srv.stop();
}

#[test]
fn test_unified_recipient_decode_does_not_shadow_v2_errors() {
    use mastercoin_shielded::keccak::sha3_256;
    use mastercoin_shielded::subaddress::SHIELDED_SUBADDR_PAYLOAD_BYTES;
    use mastercoin_shielded::wallet_daemon::ShieldedRecipient;

    // Build a syntactically valid 1255-byte (v2-length) payload with a VALID v2 checksum,
    // but an unsupported version byte (99) so v2 validation rejects it on version.
    let mut wire = vec![0u8; SHIELDED_SUBADDR_PAYLOAD_BYTES];
    wire[0] = 99;
    let mut pre = Vec::from(&b"Mastercoin:ShieldedSubaddr:v2:"[..]);
    pre.extend_from_slice(&wire);
    let h = sha3_256(&pre);
    wire.extend_from_slice(&h[..4]);

    // Encode with Bech32 alphabet
    const ALPHA: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let mut out = String::from("msc1");
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &b in &wire {
        acc = (acc << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHA[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHA[((acc << (5 - bits)) & 31) as usize] as char);
    }

    let err = ShieldedRecipient::decode_unified(&out).expect_err("version 99 must fail");
    assert!(
        err.contains("unsupported shielded subaddress version 99"),
        "expected v2 version error without v1 length shadowing, got: {err}"
    );
}


