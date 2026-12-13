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

    let sign_json = run_ok(&[
        "blind-sign",
        "--wif",
        &arb_wif,
        "--nonce-wif",
        &nonce_wif,
        "--blinded-challenge",
        &blinded_c,
    ]);
    let blind_s = json_str_field(&sign_json, "blind_s");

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
