//! End-to-end CLI integration test for `mastercoin-wot`.
//!
//! Exercises keygen -> card-create -> vouch -> receipt -> 3-step Blind Schnorr anonymous review
//! -> portable Passport Bundle export/import -> evaluate -> live mirror-submit + mirror-sync
//! emergency revocation -> RFC 7686 .onion fail-closed rejection.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use mastercoin_escrow::privacy::fill_os_random;
use mastercoin_escrow::WotMirrorServer;
use mastercoin_wire::hex;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_mastercoin-wot")
}

fn run_ok(args: &[&str]) -> String {
    let out = Command::new(bin())
        .args(args)
        .output()
        .expect("spawn mastercoin-wot");
    assert!(
        out.status.success(),
        "mastercoin-wot {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf8 stdout")
}

fn json_str_field(json: &str, key: &str) -> String {
    let needle = format!("\"{}\":\"", key);
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing '{}' in {}", key, json))
        + needle.len();
    let rest = &json[start..];
    let end = rest
        .find('"')
        .unwrap_or_else(|| panic!("unterminated '{}' in {}", key, json));
    rest[..end].to_string()
}

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let mut rnd = [0u8; 6];
        fill_os_random(&mut rnd).unwrap();
        let p = std::env::temp_dir().join(format!("mc_wot_e2e_{}_{}", tag, hex::encode(&rnd)));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn wot_cli_full_lifecycle_bundle_blind_review_and_mirror_revocation() {
    let dir = TempDir::new("lifecycle");
    let seller_store = dir.0.join("seller_store.json");
    let buyer_store = dir.0.join("buyer_store.json");

    // 1. Keygen for seed, arbiter, seller
    let seed_kg = run_ok(&["keygen", "--network", "regtest"]);
    let seed_wif = json_str_field(&seed_kg, "wif");
    let seed_pk = json_str_field(&seed_kg, "pubkey");

    let arb_kg = run_ok(&["keygen", "--network", "regtest"]);
    let arb_wif = json_str_field(&arb_kg, "wif");
    let arb_pk = json_str_field(&arb_kg, "pubkey");

    let sel_kg = run_ok(&["keygen", "--network", "regtest"]);
    let sel_wif = json_str_field(&sel_kg, "wif");
    let sel_pk = json_str_field(&sel_kg, "pubkey");

    // Write seller WIF to file to test --wif-file hygiene
    let sel_wif_file = dir.0.join("seller.wif");
    fs::write(&sel_wif_file, format!("{}\n", sel_wif)).unwrap();

    // 2. Seller creates IdentityCard
    let card_json = run_ok(&[
        "card-create",
        "--wif-file",
        sel_wif_file.to_str().unwrap(),
        "--role",
        "seller",
        "--name",
        "CLI Sovereign Shop",
        "--onion",
        "clishop123.onion:80",
        "--timestamp",
        "1750000000",
    ]);
    let card_path = dir.0.join("card.json");
    fs::write(&card_path, &card_json).unwrap();

    // 3. Seed vouches for arbiter; arbiter vouches for seller
    let v_arb_json = run_ok(&[
        "vouch",
        "--wif",
        &seed_wif,
        "--subject",
        &arb_pk,
        "--role",
        "arbiter",
        "--weight",
        "100",
        "--timestamp",
        "1750000010",
    ]);
    let v_arb_path = dir.0.join("vouch_arb.json");
    fs::write(&v_arb_path, &v_arb_json).unwrap();

    let v_sel_json = run_ok(&[
        "vouch",
        "--wif",
        &arb_wif,
        "--subject",
        &sel_pk,
        "--role",
        "seller",
        "--weight",
        "100",
        "--timestamp",
        "1750000020",
    ]);
    let v_sel_path = dir.0.join("vouch_sel.json");
    fs::write(&v_sel_path, &v_sel_json).unwrap();

    // 4. Seed signs a blinded trade receipt for seller
    let commitment = "11".repeat(32);
    let receipt_json = run_ok(&[
        "receipt",
        "--wif",
        &seed_wif,
        "--subject",
        &sel_pk,
        "--role",
        "seller",
        "--commitment",
        &commitment,
        "--tier",
        "2",
        "--outcome",
        "happy_path",
        "--timestamp",
        "1750000030",
    ]);
    let receipt_path = dir.0.join("receipt.json");
    fs::write(&receipt_path, &receipt_json).unwrap();

    // 5. Full 3-step anti-retaliation Blind Schnorr anonymous review (arbiter issues blind token)
    let nonce_json = run_ok(&["blind-nonce", "--network", "regtest"]);
    let nonce_wif = json_str_field(&nonce_json, "nonce_wif");
    let issuer_r = json_str_field(&nonce_json, "issuer_r");

    let req_json = run_ok(&[
        "blind-request",
        "--issuer",
        &arb_pk,
        "--subject",
        &sel_pk,
        "--role",
        "seller",
        "--issuer-r",
        &issuer_r,
        "--network",
        "regtest",
    ]);
    let blinded_c = json_str_field(&req_json, "blinded_challenge");
    let token_id = json_str_field(&req_json, "token_id");
    let reviewer_wif = json_str_field(&req_json, "reviewer_wif");
    let blind_r = json_str_field(&req_json, "blind_r");
    let alpha = json_str_field(&req_json, "alpha");

    let nonce_registry = dir.0.join("arbiter_nonce_registry.wal");
    let sign_json = run_ok(&[
        "blind-sign",
        "--wif",
        &arb_wif,
        "--nonce-wif",
        &nonce_wif,
        "--blinded-challenge",
        &blinded_c,
        "--nonce-registry",
        nonce_registry.to_str().unwrap(),
        "--create-nonce-registry",
    ]);
    let blind_s = json_str_field(&sign_json, "blind_s");

    // Alexis 1/2: the same nonce under a second challenge must not sign again (that
    // pair would leak the arbiter key), and blind-sign with no registry must refuse.
    let other_c = "22".repeat(32);
    let replay = Command::new(bin())
        .args([
            "blind-sign",
            "--wif",
            &arb_wif,
            "--nonce-wif",
            &nonce_wif,
            "--blinded-challenge",
            &other_c,
            "--nonce-registry",
            nonce_registry.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!replay.status.success(), "nonce replay must be refused");
    let no_registry = Command::new(bin())
        .args([
            "blind-sign",
            "--wif",
            &arb_wif,
            "--nonce-wif",
            &nonce_wif,
            "--blinded-challenge",
            &blinded_c,
        ])
        .output()
        .unwrap();
    assert!(!no_registry.status.success(), "missing registry flag must be refused");

    let review_json = run_ok(&[
        "blind-review",
        "--issuer",
        &arb_pk,
        "--subject",
        &sel_pk,
        "--role",
        "seller",
        "--token-id",
        &token_id,
        "--reviewer-wif",
        &reviewer_wif,
        "--blind-r",
        &blind_r,
        "--blind-s",
        &blind_s,
        "--alpha",
        &alpha,
        "--rating",
        "5",
        "--comment",
        "fast private settlement",
        "--timestamp",
        "1750000040",
    ]);
    let review_path = dir.0.join("review.json");
    fs::write(&review_path, &review_json).unwrap();

    // 6. Seller ingests own artifacts & exports portable Passport Bundle
    for p in [&card_path, &v_sel_path, &receipt_path, &review_path] {
        run_ok(&[
            "ingest",
            "--store",
            seller_store.to_str().unwrap(),
            "--file",
            p.to_str().unwrap(),
        ]);
    }
    let bundle_json = run_ok(&[
        "bundle-export",
        "--store",
        seller_store.to_str().unwrap(),
        "--pubkey",
        &sel_pk,
        "--role",
        "seller",
    ]);
    let bundle_path = dir.0.join("passport_bundle.json");
    fs::write(&bundle_path, &bundle_json).unwrap();

    // 7. Fresh buyer adds seed + seed's arbiter vouch, then imports seller's Passport Bundle
    run_ok(&[
        "seed-add",
        "--store",
        buyer_store.to_str().unwrap(),
        "--pubkey",
        &seed_pk,
        "--weight",
        "100",
    ]);
    run_ok(&[
        "ingest",
        "--store",
        buyer_store.to_str().unwrap(),
        "--file",
        v_arb_path.to_str().unwrap(),
    ]);
    let ing = run_ok(&[
        "ingest",
        "--store",
        buyer_store.to_str().unwrap(),
        "--file",
        bundle_path.to_str().unwrap(),
    ]);
    assert!(ing.contains("\"accepted\":4"), "unexpected ingest: {}", ing);
    assert!(ing.contains("\"rejected\":0"), "unexpected ingest: {}", ing);

    let ev1 = run_ok(&[
        "evaluate",
        "--store",
        buyer_store.to_str().unwrap(),
        "--pubkey",
        &sel_pk,
        "--role",
        "seller",
    ]);
    assert!(ev1.contains("\"verdict\":\"CAUTIOUS\""), "ev1: {}", ev1);
    assert!(ev1.contains("\"score\":55"), "ev1: {}", ev1);
    assert!(ev1.contains("\"anon_rating_avg_tenths\":50"), "ev1: {}", ev1);

    // 8. Emergency revocation submitted to live mirror -> buyer syncs incrementally -> REVOKED!
    let mirror = WotMirrorServer::bind_in_memory("127.0.0.1:0".parse().unwrap()).unwrap();
    let mirror_addr = mirror.local_addr().to_string();

    let revoke_json = run_ok(&[
        "revoke",
        "--wif",
        &seed_wif,
        "--subject",
        &sel_pk,
        "--role",
        "seller",
        "--reason",
        "compromised-key",
        "--timestamp",
        "1750000100",
    ]);
    let revoke_path = dir.0.join("revoke.json");
    fs::write(&revoke_path, &revoke_json).unwrap();

    let sub = run_ok(&[
        "mirror-submit",
        "--mirror",
        &mirror_addr,
        "--file",
        revoke_path.to_str().unwrap(),
    ]);
    assert!(sub.contains("\"seq\":0"), "sub: {}", sub);

    let synced = run_ok(&[
        "mirror-sync",
        "--store",
        buyer_store.to_str().unwrap(),
        "--mirror",
        &mirror_addr,
        "--since",
        "0",
    ]);
    assert!(synced.contains("\"accepted\":1"), "synced: {}", synced);
    assert!(synced.contains("\"next_since\":1"), "synced: {}", synced);

    let ev2 = run_ok(&[
        "evaluate",
        "--store",
        buyer_store.to_str().unwrap(),
        "--pubkey",
        &sel_pk,
        "--role",
        "seller",
    ]);
    assert!(ev2.contains("\"verdict\":\"REVOKED\""), "ev2: {}", ev2);

    // 9. Negative check: .onion mirror without --socks5 must fail closed
    let bad = Command::new(bin())
        .args([
            "mirror-sync",
            "--store",
            buyer_store.to_str().unwrap(),
            "--mirror",
            "revocationmirror.onion:80",
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success());
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(stderr.contains("RFC 7686"), "stderr: {}", stderr);

    mirror.shutdown();
}

#[test]
fn wot_cli_multi_mirror_broadcast_and_cursors_anti_censorship() {
    let dir = TempDir::new("multimirror");
    let buyer_store = dir.0.join("buyer_store.json");
    let cursors_file = dir.0.join("mirror_cursors.json");

    let m1 = WotMirrorServer::bind_in_memory("127.0.0.1:0".parse().unwrap()).unwrap();
    let m2 = WotMirrorServer::bind_in_memory("127.0.0.1:0".parse().unwrap()).unwrap();
    let m1_addr = m1.local_addr().to_string();
    let m2_addr = m2.local_addr().to_string();
    let both_csv = format!("{},{}", m1_addr, m2_addr);

    let seed_kg = run_ok(&["keygen", "--network", "regtest"]);
    let seed_wif = json_str_field(&seed_kg, "wif");
    let seed_pk = json_str_field(&seed_kg, "pubkey");

    let sel_kg = run_ok(&["keygen", "--network", "regtest"]);
    let sel_pk = json_str_field(&sel_kg, "pubkey");

    // Seed vouches for seller and broadcasts to both mirrors via --mirrors
    let vouch_json = run_ok(&[
        "vouch",
        "--wif",
        &seed_wif,
        "--subject",
        &sel_pk,
        "--role",
        "seller",
        "--weight",
        "100",
        "--timestamp",
        "1750000010",
    ]);
    let vouch_path = dir.0.join("vouch.json");
    fs::write(&vouch_path, &vouch_json).unwrap();

    let bcast = run_ok(&[
        "mirror-submit",
        "--mirrors",
        &both_csv,
        "--file",
        vouch_path.to_str().unwrap(),
    ]);
    assert!(bcast.contains("\"accepted\":2"), "bcast: {}", bcast);

    // Buyer adds seed and syncs across both mirrors with --cursors & --min-mirrors 2
    run_ok(&[
        "seed-add",
        "--store",
        buyer_store.to_str().unwrap(),
        "--pubkey",
        &seed_pk,
        "--weight",
        "100",
    ]);
    let sync1 = run_ok(&[
        "mirror-sync",
        "--store",
        buyer_store.to_str().unwrap(),
        "--mirrors",
        &both_csv,
        "--cursors",
        cursors_file.to_str().unwrap(),
        "--min-mirrors",
        "2",
    ]);
    assert!(sync1.contains("\"healthy_mirrors\":2"), "sync1: {}", sync1);
    let ev1 = run_ok(&[
        "evaluate",
        "--store",
        buyer_store.to_str().unwrap(),
        "--pubkey",
        &sel_pk,
        "--role",
        "seller",
    ]);
    assert!(ev1.contains("\"verdict\":\"TRUSTED\""), "ev1: {}", ev1);

    // Mirror 1 censors the revocation; ONLY Mirror 2 receives it!
    let revoke_json = run_ok(&[
        "revoke",
        "--wif",
        &seed_wif,
        "--subject",
        &sel_pk,
        "--role",
        "seller",
        "--reason",
        "censored-on-m1",
        "--timestamp",
        "1750000050",
    ]);
    let revoke_path = dir.0.join("revoke.json");
    fs::write(&revoke_path, &revoke_json).unwrap();
    run_ok(&[
        "mirror-submit",
        "--mirror",
        &m2_addr,
        "--file",
        revoke_path.to_str().unwrap(),
    ]);

    // Second sync uses persisted cursors (fetches only 1 new artifact from m2) -> REVOKED!
    let sync2 = run_ok(&[
        "mirror-sync",
        "--store",
        buyer_store.to_str().unwrap(),
        "--mirrors",
        &both_csv,
        "--cursors",
        cursors_file.to_str().unwrap(),
        "--min-mirrors",
        "2",
    ]);
    assert!(sync2.contains("\"total_fetched\":1"), "sync2: {}", sync2);
    let ev2 = run_ok(&[
        "evaluate",
        "--store",
        buyer_store.to_str().unwrap(),
        "--pubkey",
        &sel_pk,
        "--role",
        "seller",
    ]);
    assert!(ev2.contains("\"verdict\":\"REVOKED\""), "ev2: {}", ev2);

    m1.shutdown();
    m2.shutdown();
}

#[test]
fn wot_cli_post_algebraic_pq_overlay_and_og_bond_delegation_lifecycle() {
    use mastercoin_escrow::{
        BondCapacityLedger, BondDelegationProof, BondRevocationProof, PostAlgebraicMode,
        PqIdentityBinding, PqWotAttestation, PqWotOverlay, WotRole,
    };
    use mastercoin_tx::crypto::SecretKey;
    use mastercoin_wire::{Address, Network};

    let dir = TempDir::new("pq_bond");

    // 1. Generate keys for trusted seed, OG MSC bond holder, and operator
    let seed_kg = run_ok(&["keygen", "--network", "regtest"]);
    let seed_wif = json_str_field(&seed_kg, "wif");
    let seed_pk_hex = json_str_field(&seed_kg, "pubkey");

    let og_kg = run_ok(&["keygen", "--network", "regtest"]);
    let og_wif = json_str_field(&og_kg, "wif");
    let og_pk_hex = json_str_field(&og_kg, "pubkey");
    let og_sk = SecretKey::from_wif(&og_wif).unwrap();
    let og_bond_addr =
        Address::p2wpkh_from_pubkey(&og_sk.compressed_pubkey(), Network::Regtest).encode();

    let op_kg = run_ok(&["keygen", "--network", "regtest"]);
    let op_wif = json_str_field(&op_kg, "wif");
    let op_pk_hex = json_str_field(&op_kg, "pubkey");

    let seed_wif_file = dir.0.join("seed.wif");
    let op_wif_file = dir.0.join("op.wif");
    let og_wif_file = dir.0.join("og.wif");
    let seed_pq1_file = dir.0.join("seed_pq1.seed");
    let seed_pq2_file = dir.0.join("seed_pq2.seed");
    let op_pq_file = dir.0.join("op_pq.seed");
    let og_pq_file = dir.0.join("og_pq.seed");

    fs::write(&seed_wif_file, format!("{seed_wif}\n")).unwrap();
    fs::write(&op_wif_file, format!("{op_wif}\n")).unwrap();
    fs::write(&og_wif_file, format!("{og_wif}\n")).unwrap();
    fs::write(&seed_pq1_file, format!("{}\n", "11".repeat(32))).unwrap();
    fs::write(&seed_pq2_file, format!("{}\n", "22".repeat(32))).unwrap();
    fs::write(&op_pq_file, format!("{}\n", "33".repeat(32))).unwrap();
    fs::write(&og_pq_file, format!("{}\n", "44".repeat(32))).unwrap();

    // 2. HybridDual initial PQ bindings via `mastercoin-wot pq-bind` + `pq-verify`
    let seed_bind_json = run_ok(&[
        "pq-bind",
        "--wif-file",
        seed_wif_file.to_str().unwrap(),
        "--pq-seed-file",
        seed_pq1_file.to_str().unwrap(),
        "--pq-height",
        "2",
        "--pq-leaf",
        "0",
        "--role",
        "arbiter",
        "--timestamp",
        "1700000100",
    ]);
    let seed_bind_path = dir.0.join("seed_bind.json");
    fs::write(&seed_bind_path, &seed_bind_json).unwrap();
    let ver1 = run_ok(&[
        "pq-verify",
        "--file",
        seed_bind_path.to_str().unwrap(),
        "--mode",
        "hybrid",
    ]);
    assert!(ver1.contains("\"verified\":true"), "ver1: {ver1}");

    let op_bind_json = run_ok(&[
        "pq-bind",
        "--wif-file",
        op_wif_file.to_str().unwrap(),
        "--pq-seed-file",
        op_pq_file.to_str().unwrap(),
        "--pq-height",
        "2",
        "--pq-leaf",
        "0",
        "--role",
        "pool_operator",
        "--timestamp",
        "1700000110",
    ]);
    let op_pq_root_hex = json_str_field(&op_bind_json, "pq_root");

    // 3. Seed vouches at leaf 1, rotates `seed_pq1 -> seed_pq2` in 100% pure-SHA256 mode (`--pubkey`, NO WIF!),
    //    and revokes Operator at `seed_pq2` leaf 1 in pure-SHA256 mode!
    let vouch_json = run_ok(&[
        "pq-vouch",
        "--wif-file",
        seed_wif_file.to_str().unwrap(),
        "--pq-seed-file",
        seed_pq1_file.to_str().unwrap(),
        "--pq-height",
        "2",
        "--pq-leaf",
        "1",
        "--subject",
        &op_pk_hex,
        "--subject-pq-root",
        &op_pq_root_hex,
        "--role",
        "pool_operator",
        "--weight",
        "85",
        "--note",
        "co-op pool operator",
        "--timestamp",
        "1700000200",
    ]);

    let rot_json = run_ok(&[
        "pq-rotate",
        "--pubkey",
        &seed_pk_hex,
        "--prev-pq-seed-file",
        seed_pq1_file.to_str().unwrap(),
        "--prev-pq-height",
        "2",
        "--prev-pq-leaf",
        "2",
        "--new-pq-seed-file",
        seed_pq2_file.to_str().unwrap(),
        "--new-pq-height",
        "2",
        "--new-pq-leaf",
        "0",
        "--role",
        "arbiter",
        "--timestamp",
        "1700000300",
    ]);
    let seed_pq1_root_hex = json_str_field(&seed_bind_json, "pq_root");
    let rot_path = dir.0.join("seed_rot.json");
    fs::write(&rot_path, &rot_json).unwrap();
    let ver_rot = run_ok(&[
        "pq-verify",
        "--file",
        rot_path.to_str().unwrap(),
        "--mode",
        "hash-only",
        "--expected-pq-root",
        &seed_pq1_root_hex,
    ]);
    assert!(ver_rot.contains("\"verified\":true"), "ver_rot: {ver_rot}");

    // Negative check: stateless `--mode hash-only` without `--expected-pq-root` / `--mcqr-root`
    // or with a mismatched root MUST fail closed!
    let unanchored = Command::new(bin())
        .args([
            "pq-verify",
            "--file",
            rot_path.to_str().unwrap(),
            "--mode",
            "hash-only",
        ])
        .output()
        .unwrap();
    assert!(!unanchored.status.success());
    let wrong_root = Command::new(bin())
        .args([
            "pq-verify",
            "--file",
            rot_path.to_str().unwrap(),
            "--mode",
            "hash-only",
            "--expected-pq-root",
            &op_pq_root_hex,
        ])
        .output()
        .unwrap();
    assert!(!wrong_root.status.success());

    let rev_att_json = run_ok(&[
        "pq-revoke",
        "--issuer",
        &seed_pk_hex,
        "--pq-seed-file",
        seed_pq2_file.to_str().unwrap(),
        "--pq-height",
        "2",
        "--pq-leaf",
        "1",
        "--subject",
        &op_pk_hex,
        "--role",
        "pool_operator",
        "--reason",
        "emergency key rotation drill",
        "--timestamp",
        "1700000400",
    ]);

    let mut overlay = PqWotOverlay::new();
    let seed_bind = PqIdentityBinding::from_json(&seed_bind_json).unwrap();
    let seed_pk = seed_bind.identity_pubkey;
    let op_bind = PqIdentityBinding::from_json(&op_bind_json).unwrap();
    let op_pk = op_bind.identity_pubkey;
    overlay
        .ingest_identity_binding(seed_bind, PostAlgebraicMode::HybridDual)
        .unwrap();
    overlay
        .ingest_identity_binding(op_bind, PostAlgebraicMode::HybridDual)
        .unwrap();
    overlay
        .ingest_attestation(
            PqWotAttestation::from_json(&vouch_json).unwrap(),
            WotRole::Arbiter,
            PostAlgebraicMode::HybridDual,
        )
        .unwrap();
    assert_eq!(
        overlay.evaluate_seed_posture(&[(seed_pk, WotRole::Arbiter)], &op_pk, WotRole::PoolOperator),
        (85, false)
    );
    overlay
        .ingest_identity_binding(
            PqIdentityBinding::from_json(&rot_json).unwrap(),
            PostAlgebraicMode::HashOnlyEmergency,
        )
        .unwrap();
    overlay
        .ingest_attestation(
            PqWotAttestation::from_json(&rev_att_json).unwrap(),
            WotRole::Arbiter,
            PostAlgebraicMode::HashOnlyEmergency,
        )
        .unwrap();
    assert_eq!(
        overlay.evaluate_seed_posture(&[(seed_pk, WotRole::Arbiter)], &op_pk, WotRole::PoolOperator),
        (0, true)
    );

    // 4. OG bond delegation (leaf 0) + `pq-verify --mode hash-only --mcqr-root` + pure-SHA256 `bond-revoke` (leaf 1)
    let del_json = run_ok(&[
        "bond-delegate",
        "--wif-file",
        og_wif_file.to_str().unwrap(),
        "--pq-seed-file",
        og_pq_file.to_str().unwrap(),
        "--pq-height",
        "2",
        "--pq-leaf",
        "0",
        "--network",
        "regtest",
        "--bond-address",
        &og_bond_addr.to_ascii_uppercase(),
        "--operator",
        &op_pk_hex,
        "--role",
        "pool_operator",
        "--share-bps",
        "6000",
        "--timestamp",
        "1700000500",
        "--expires-at",
        "1700010000",
    ]);
    let og_mcqr_root_hex = json_str_field(&del_json, "bond_pq_root");
    let del_path = dir.0.join("bond_del.json");
    fs::write(&del_path, &del_json).unwrap();
    let ver_del = run_ok(&[
        "pq-verify",
        "--file",
        del_path.to_str().unwrap(),
        "--mode",
        "hash-only",
        "--mcqr-root",
        &og_mcqr_root_hex,
    ]);
    assert!(ver_del.contains("\"verified\":true"), "ver_del: {ver_del}");

    let bond_rev_json = run_ok(&[
        "bond-revoke",
        "--bond-pubkey",
        &og_pk_hex,
        "--pq-seed-file",
        og_pq_file.to_str().unwrap(),
        "--pq-height",
        "2",
        "--pq-leaf",
        "1",
        "--network",
        "regtest",
        "--bond-address",
        &og_bond_addr,
        "--operator",
        &op_pk_hex,
        "--role",
        "pool_operator",
        "--timestamp",
        "1700000600",
    ]);

    let og_mcqr_root: [u8; 32] = hex::decode(&og_mcqr_root_hex).unwrap().try_into().unwrap();
    let mut ledger = BondCapacityLedger::new();
    ledger
        .ingest_delegation(
            BondDelegationProof::from_json(&del_json).unwrap(),
            1_700_000_550,
            PostAlgebraicMode::HybridDual,
            Some(&og_mcqr_root),
        )
        .unwrap();
    assert_eq!(
        ledger.credited_bond_willets(
            "regtest",
            &og_bond_addr,
            &op_pk,
            WotRole::PoolOperator,
            500_0000_0000,
            1_700_000_550,
            Some(&og_mcqr_root),
        ),
        300_0000_0000
    );
    ledger
        .ingest_revocation(
            BondRevocationProof::from_json(&bond_rev_json).unwrap(),
            PostAlgebraicMode::HashOnlyEmergency,
            Some(&og_mcqr_root),
        )
        .unwrap();
    assert_eq!(
        ledger.credited_bond_willets(
            "regtest",
            &og_bond_addr,
            &op_pk,
            WotRole::PoolOperator,
            500_0000_0000,
            1_700_000_601,
            Some(&og_mcqr_root),
        ),
        0
    );
}

#[test]
fn wot_cli_bond_credit_reports_share_then_revocation_zeroes() {
    // Wave 3B: `bond-credit` CLI subcommand — ingests a BondDelegationProof
    // (plus an optional BondRevocationProof) into a BondCapacityLedger and
    // prints the verified credited bond willets for (operator, role).
    use mastercoin_tx::crypto::SecretKey;
    use mastercoin_wire::{Address, Network};

    let dir = TempDir::new("bond_credit");

    let og_kg = run_ok(&["keygen", "--network", "regtest"]);
    let og_wif = json_str_field(&og_kg, "wif");
    let og_sk = SecretKey::from_wif(&og_wif).unwrap();
    let bond_addr =
        Address::p2wpkh_from_pubkey(&og_sk.compressed_pubkey(), Network::Regtest).encode();

    let op_kg = run_ok(&["keygen", "--network", "regtest"]);
    let op_pk_hex = json_str_field(&op_kg, "pubkey");

    let og_wif_file = dir.0.join("og.wif");
    fs::write(&og_wif_file, format!("{}\n", og_wif)).unwrap();

    // Delegate 60% (6000 bps) of the OG bond to the operator.
    let del_json = run_ok(&[
        "bond-delegate",
        "--wif-file",
        og_wif_file.to_str().unwrap(),
        "--network",
        "regtest",
        "--bond-address",
        &bond_addr,
        "--operator",
        &op_pk_hex,
        "--role",
        "pool_operator",
        "--share-bps",
        "6000",
        "--timestamp",
        "1700000500",
        "--expires-at",
        "1700010000",
    ]);
    let del_path = dir.0.join("bond_del.json");
    fs::write(&del_path, &del_json).unwrap();

    // 60% of 50_000_000_000 confirmed willets = 30_000_000_000 credited;
    // alpha 2500 bps caps per-trade exposure at 7_500_000_000.
    let credit = run_ok(&[
        "bond-credit",
        "--file",
        del_path.to_str().unwrap(),
        "--network",
        "regtest",
        "--bond-address",
        &bond_addr,
        "--operator",
        &op_pk_hex,
        "--role",
        "pool_operator",
        "--confirmed-willets",
        "50000000000",
        "--alpha-bps",
        "2500",
        "--timestamp",
        "1700000550",
    ]);
    assert!(
        credit.contains("\"credited_willets\":30000000000"),
        "credit: {credit}"
    );
    assert!(
        credit.contains("\"max_trade_willets\":7500000000"),
        "credit: {credit}"
    );

    // An operator with no delegation gets zero credit (no self-assertion).
    let stranger_kg = run_ok(&["keygen", "--network", "regtest"]);
    let stranger_pk_hex = json_str_field(&stranger_kg, "pubkey");
    let no_credit = run_ok(&[
        "bond-credit",
        "--file",
        del_path.to_str().unwrap(),
        "--network",
        "regtest",
        "--bond-address",
        &bond_addr,
        "--operator",
        &stranger_pk_hex,
        "--role",
        "pool_operator",
        "--confirmed-willets",
        "50000000000",
        "--timestamp",
        "1700000550",
    ]);
    assert!(
        no_credit.contains("\"credited_willets\":0"),
        "no_credit: {no_credit}"
    );

    // Revoking the delegation zeroes the credit.
    let rev_json = run_ok(&[
        "bond-revoke",
        "--wif-file",
        og_wif_file.to_str().unwrap(),
        "--network",
        "regtest",
        "--bond-address",
        &bond_addr,
        "--operator",
        &op_pk_hex,
        "--role",
        "pool_operator",
        "--timestamp",
        "1700000600",
    ]);
    let rev_path = dir.0.join("bond_rev.json");
    fs::write(&rev_path, &rev_json).unwrap();
    let revoked = run_ok(&[
        "bond-credit",
        "--file",
        del_path.to_str().unwrap(),
        "--revocation-file",
        rev_path.to_str().unwrap(),
        "--network",
        "regtest",
        "--bond-address",
        &bond_addr,
        "--operator",
        &op_pk_hex,
        "--role",
        "pool_operator",
        "--confirmed-willets",
        "50000000000",
        "--timestamp",
        "1700000650",
    ]);
    assert!(
        revoked.contains("\"credited_willets\":0"),
        "revoked: {revoked}"
    );

    // Negative: a corrupted delegation artifact (unknown field injected)
    // must fail closed, never be coerced into credit.
    let corrupt = del_json.replacen('{', "{\"extra\":1,", 1);
    let corrupt_path = dir.0.join("bond_del_corrupt.json");
    fs::write(&corrupt_path, &corrupt).unwrap();
    let out = Command::new(bin())
        .args([
            "bond-credit",
            "--file",
            corrupt_path.to_str().unwrap(),
            "--network",
            "regtest",
            "--bond-address",
            &bond_addr,
            "--operator",
            &op_pk_hex,
            "--role",
            "pool_operator",
            "--confirmed-willets",
            "50000000000",
            "--timestamp",
            "1700000550",
        ])
        .output()
        .expect("spawn mastercoin-wot");
    assert!(
        !out.status.success(),
        "corrupt delegation must be rejected, stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    // Negative: wrong artifact kind in --file (revocation, not delegation).
    let out2 = Command::new(bin())
        .args([
            "bond-credit",
            "--file",
            rev_path.to_str().unwrap(),
            "--network",
            "regtest",
            "--bond-address",
            &bond_addr,
            "--operator",
            &op_pk_hex,
            "--role",
            "pool_operator",
            "--confirmed-willets",
            "50000000000",
            "--timestamp",
            "1700000550",
        ])
        .output()
        .expect("spawn mastercoin-wot");
    assert!(!out2.status.success(), "revocation as --file must fail");
}
