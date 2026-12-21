//! End-to-end CLI integration test for `mastercoin-dlc`:
//! exercises keygen, 2-of-3 Schnorr oracle announcements/quorum/attestations,
//! equivocation key extraction, BIP-67 P2SH-P2WSH funding script, winner-take-all
//! and chained split-payout CETs, ECDSA adaptor sign/verify/finalize, abort-proof
//! nLockTime refund signing, and strict negative flag/crypto rejection.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn dlc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_mastercoin-dlc")
}

fn run_ok(args: &[&str]) -> String {
    let out = Command::new(dlc_bin())
        .args(args)
        .output()
        .expect("spawn mastercoin-dlc");
    assert!(
        out.status.success(),
        "mastercoin-dlc {:?} failed ({:?}):\nstdout: {}\nstderr: {}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8(out.stdout).expect("utf8 stdout")
}

fn run_err(args: &[&str]) -> String {
    let out = Command::new(dlc_bin())
        .args(args)
        .output()
        .expect("spawn mastercoin-dlc");
    assert!(
        !out.status.success(),
        "expected failure for {:?}, got success:\n{}",
        args,
        String::from_utf8_lossy(&out.stdout),
    );
    String::from_utf8(out.stderr).expect("utf8 stderr")
}

/// Minimal test helper extracting `"key":"value"` from flat JSON output.
fn json_str<'a>(json: &'a str, key: &str) -> &'a str {
    let needle = format!("\"{}\":\"", key);
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing key '{}' in {}", key, json))
        + needle.len();
    let rest = &json[start..];
    let end = rest.find('"').expect("closing quote");
    &rest[..end]
}

fn json_u64(json: &str, key: &str) -> u64 {
    let needle = format!("\"{}\":", key);
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing key '{}' in {}", key, json))
        + needle.len();
    let rest = &json[start..];
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse::<u64>().expect("parse u64")
}

fn temp_dir(name: &str) -> PathBuf {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("mastercoin-dlc-{}-{}-{}", name, std::process::id(), ns));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn dlc_cli_full_quorum_split_refund_and_equivocation_flow() {
    let dir = temp_dir("flow");

    // 1. Keygen for Alice, Bob, and 3 Oracles (regtest)
    let alice = run_ok(&["keygen", "--network", "regtest"]);
    let bob = run_ok(&["keygen", "--network", "regtest"]);
    let o0 = run_ok(&["keygen", "--network", "regtest"]);
    let o1 = run_ok(&["keygen", "--network", "regtest"]);
    let o2 = run_ok(&["keygen", "--network", "regtest"]);

    let alice_wif = json_str(&alice, "wif");
    let alice_pk = json_str(&alice, "pubkey");
    let alice_addr = json_str(&alice, "p2pkh_address");

    let bob_wif = json_str(&bob, "wif");
    let bob_pk = json_str(&bob, "pubkey");
    let bob_addr = json_str(&bob, "p2pkh_address");

    let o0_wif = json_str(&o0, "wif");
    let o0_secret = json_str(&o0, "secret_hex");
    let o1_wif = json_str(&o1, "wif");
    let o2_wif = json_str(&o2, "wif");

    // 2. 3 Oracle announcements (using --nonce-out for o0 to verify secret file path)
    let o0_nonce_file = dir.join("o0.nonce");
    let o1_nonce_file = dir.join("o1.nonce");
    let o2_nonce_file = dir.join("o2.nonce");

    let ann0 = run_ok(&[
        "oracle-announce",
        "--wif",
        o0_wif,
        "--nonce-out",
        o0_nonce_file.to_str().unwrap(),
        "--event-id",
        "MSC-DLC-CLI-TEST",
        "--outcomes",
        "ALICE,BOB,SPLIT",
        "--maturity-height",
        "500",
    ]);
    assert!(
        !ann0.contains("nonce_secret_hex"),
        "--nonce-out must suppress secret from stdout"
    );
    let ann1 = run_ok(&[
        "oracle-announce",
        "--wif",
        o1_wif,
        "--nonce-out",
        o1_nonce_file.to_str().unwrap(),
        "--event-id",
        "MSC-DLC-CLI-TEST",
        "--outcomes",
        "ALICE,BOB,SPLIT",
        "--maturity-height",
        "500",
    ]);
    let ann2 = run_ok(&[
        "oracle-announce",
        "--wif",
        o2_wif,
        "--nonce-out",
        o2_nonce_file.to_str().unwrap(),
        "--event-id",
        "MSC-DLC-CLI-TEST",
        "--outcomes",
        "ALICE,BOB,SPLIT",
        "--maturity-height",
        "500",
    ]);

    let ann0_path = dir.join("ann0.json");
    let ann1_path = dir.join("ann1.json");
    let ann2_path = dir.join("ann2.json");
    fs::write(&ann0_path, &ann0).unwrap();
    fs::write(&ann1_path, &ann1).unwrap();
    fs::write(&ann2_path, &ann2).unwrap();
    let anns_csv = format!(
        "{},{},{}",
        ann0_path.display(),
        ann1_path.display(),
        ann2_path.display()
    );

    // 3. Precompute 2-of-3 quorum anticipated outcome point for subset [0, 2] on "SPLIT"
    let qpt = run_ok(&[
        "oracle-quorum-point",
        "--threshold",
        "2",
        "--announcements",
        &anns_csv,
        "--indices",
        "0,2",
        "--outcome",
        "SPLIT",
    ]);
    assert!(qpt.contains("\"single_oracle_warning\":false"));
    let adaptor_pt = json_str(&qpt, "anticipated_point");

    // 4. Derive BIP-67 2-of-2 P2SH-P2WSH funding script
    let fund = run_ok(&[
        "funding-script",
        "--pk-a",
        alice_pk,
        "--pk-b",
        bob_pk,
        "--network",
        "regtest",
    ]);
    assert!(json_str(&fund, "address").starts_with('2'));

    // 5. Build chained split-payout CETs (leg1 + leg2)
    let utxo_a = format!("{}:0", "11".repeat(32));
    let utxo_b = format!("{}:1", "22".repeat(32));
    let split = run_ok(&[
        "cet-split-build",
        "--pk-a",
        alice_pk,
        "--pk-b",
        bob_pk,
        "--network",
        "regtest",
        "--property-id",
        "3",
        "--payout-a",
        "60000000",
        "--payout-b",
        "40000000",
        "--utxo-a",
        &utxo_a,
        "--sats-a",
        "20000",
        "--utxo-b",
        &utxo_b,
        "--sats-b",
        "20000",
        "--addr-a",
        alice_addr,
        "--addr-b",
        bob_addr,
        "--leg1-fee-sats",
        "1500",
        "--leg2-fee-sats",
        "1500",
    ]);
    let leg1_txid_unsigned = json_str(&split, "leg1_txid");
    let leg1_hex = json_str(&split, "leg1_tx_hex");
    let leg2_hex = json_str(&split, "leg2_tx_hex");
    let cont_sats = json_u64(&split, "leg1_continuation_sats").to_string();

    // 6. Bob creates ECDSA adaptor sigs on leg1[0], leg1[1], and leg2[0]; Alice verifies all 3
    let bob_a0 = run_ok(&[
        "sign-adaptor",
        "--tx-hex",
        leg1_hex,
        "--input-index",
        "0",
        "--amount-sats",
        "20000",
        "--pk-a",
        alice_pk,
        "--pk-b",
        bob_pk,
        "--network",
        "regtest",
        "--wif",
        bob_wif,
        "--adaptor-point",
        adaptor_pt,
    ]);
    let bob_a1 = run_ok(&[
        "sign-adaptor",
        "--tx-hex",
        leg1_hex,
        "--input-index",
        "1",
        "--amount-sats",
        "20000",
        "--pk-a",
        alice_pk,
        "--pk-b",
        bob_pk,
        "--network",
        "regtest",
        "--wif",
        bob_wif,
        "--adaptor-point",
        adaptor_pt,
    ]);
    let bob_l2 = run_ok(&[
        "sign-adaptor",
        "--tx-hex",
        leg2_hex,
        "--input-index",
        "0",
        "--amount-sats",
        &cont_sats,
        "--pk-a",
        alice_pk,
        "--pk-b",
        bob_pk,
        "--network",
        "regtest",
        "--wif",
        bob_wif,
        "--adaptor-point",
        adaptor_pt,
    ]);
    let sig_a0 = json_str(&bob_a0, "adaptor_sig_hex");
    let sig_a1 = json_str(&bob_a1, "adaptor_sig_hex");
    let sig_l2 = json_str(&bob_l2, "adaptor_sig_hex");

    let ver = run_ok(&[
        "verify-adaptor",
        "--tx-hex",
        leg1_hex,
        "--input-index",
        "0",
        "--amount-sats",
        "20000",
        "--pk-a",
        alice_pk,
        "--pk-b",
        bob_pk,
        "--network",
        "regtest",
        "--peer-pubkey",
        bob_pk,
        "--adaptor-point",
        adaptor_pt,
        "--adaptor-sig",
        sig_a0,
    ]);
    assert!(ver.contains("\"valid\":true"));

    // Tampered adaptor signature MUST fail verification
    let mut tampered = sig_a0.as_bytes().to_vec();
    let idx = tampered.len() - 1;
    tampered[idx] = if tampered[idx] == b'0' { b'1' } else { b'0' };
    let tampered_str = String::from_utf8(tampered).unwrap();
    run_err(&[
        "verify-adaptor",
        "--tx-hex",
        leg1_hex,
        "--input-index",
        "0",
        "--amount-sats",
        "20000",
        "--pk-a",
        alice_pk,
        "--pk-b",
        bob_pk,
        "--network",
        "regtest",
        "--peer-pubkey",
        bob_pk,
        "--adaptor-point",
        adaptor_pt,
        "--adaptor-sig",
        &tampered_str,
    ]);

    // 7. Oracles 0 and 2 attest "SPLIT"; combine into quorum scalar s
    let att0 = run_ok(&[
        "oracle-attest",
        "--wif",
        o0_wif,
        "--nonce-file",
        o0_nonce_file.to_str().unwrap(),
        "--announcement-file",
        ann0_path.to_str().unwrap(),
        "--outcome",
        "SPLIT",
    ]);
    let att2 = run_ok(&[
        "oracle-attest",
        "--wif",
        o2_wif,
        "--nonce-file",
        o2_nonce_file.to_str().unwrap(),
        "--announcement-file",
        ann2_path.to_str().unwrap(),
        "--outcome",
        "SPLIT",
    ]);
    let att0_path = dir.join("att0.json");
    let att2_path = dir.join("att2.json");
    fs::write(&att0_path, &att0).unwrap();
    fs::write(&att2_path, &att2).unwrap();

    let v0 = run_ok(&[
        "oracle-verify",
        "--announcement-file",
        ann0_path.to_str().unwrap(),
        "--attestation-file",
        att0_path.to_str().unwrap(),
    ]);
    assert!(v0.contains("\"valid\":true"));

    let combined = run_ok(&[
        "oracle-quorum-combine",
        "--threshold",
        "2",
        "--announcements",
        &anns_csv,
        "--attestations",
        &format!("{},{}", att2_path.display(), att0_path.display()),
    ]);
    assert_eq!(json_str(&combined, "anticipated_point"), adaptor_pt);
    let quorum_s = json_str(&combined, "combined_scalar_s");

    // 8. Alice unilaterally finalizes leg1 (both inputs) & leg2; verify leg1 txid invariance!
    let leg1_s0 = run_ok(&[
        "finalize-adaptor",
        "--tx-hex",
        leg1_hex,
        "--input-index",
        "0",
        "--amount-sats",
        "20000",
        "--pk-a",
        alice_pk,
        "--pk-b",
        bob_pk,
        "--network",
        "regtest",
        "--wif",
        alice_wif,
        "--peer-pubkey",
        bob_pk,
        "--peer-adaptor-sig",
        sig_a0,
        "--adaptor-point",
        adaptor_pt,
        "--oracle-scalar",
        quorum_s,
    ]);
    let leg1_final = run_ok(&[
        "finalize-adaptor",
        "--tx-hex",
        json_str(&leg1_s0, "tx_hex"),
        "--input-index",
        "1",
        "--amount-sats",
        "20000",
        "--pk-a",
        alice_pk,
        "--pk-b",
        bob_pk,
        "--network",
        "regtest",
        "--wif",
        alice_wif,
        "--peer-pubkey",
        bob_pk,
        "--peer-adaptor-sig",
        sig_a1,
        "--adaptor-point",
        adaptor_pt,
        "--oracle-scalar",
        quorum_s,
    ]);
    assert_eq!(
        json_str(&leg1_final, "txid"),
        leg1_txid_unsigned,
        "P2SH-P2WSH leg1 txid must remain invariant after attaching witnesses"
    );
    let leg2_final = run_ok(&[
        "finalize-adaptor",
        "--tx-hex",
        leg2_hex,
        "--input-index",
        "0",
        "--amount-sats",
        &cont_sats,
        "--pk-a",
        alice_pk,
        "--pk-b",
        bob_pk,
        "--network",
        "regtest",
        "--wif",
        alice_wif,
        "--peer-pubkey",
        bob_pk,
        "--peer-adaptor-sig",
        sig_l2,
        "--adaptor-point",
        adaptor_pt,
        "--oracle-scalar",
        quorum_s,
    ]);
    assert!(leg2_final.contains("\"verified\":true"));

    // 9. Abort-proof nLockTime refund build + regular 2-of-2 signing
    let ref_tx = run_ok(&[
        "refund-build",
        "--pk-a",
        alice_pk,
        "--pk-b",
        bob_pk,
        "--network",
        "regtest",
        "--property-id",
        "3",
        "--amount",
        "50000000",
        "--utxo",
        &utxo_a,
        "--utxo-sats",
        "20000",
        "--refund-address",
        alice_addr,
        "--locktime",
        "600",
        "--fee-sats",
        "1500",
    ]);
    let ref_hex = json_str(&ref_tx, "tx_hex");
    let ref_sa = run_ok(&[
        "sign-regular",
        "--tx-hex",
        ref_hex,
        "--input-index",
        "0",
        "--amount-sats",
        "20000",
        "--pk-a",
        alice_pk,
        "--pk-b",
        bob_pk,
        "--network",
        "regtest",
        "--wif",
        alice_wif,
    ]);
    let ref_sb = run_ok(&[
        "sign-regular",
        "--tx-hex",
        ref_hex,
        "--input-index",
        "0",
        "--amount-sats",
        "20000",
        "--pk-a",
        alice_pk,
        "--pk-b",
        bob_pk,
        "--network",
        "regtest",
        "--wif",
        bob_wif,
    ]);
    let ref_final = run_ok(&[
        "finalize-regular",
        "--tx-hex",
        ref_hex,
        "--input-index",
        "0",
        "--amount-sats",
        "20000",
        "--pk-a",
        alice_pk,
        "--pk-b",
        bob_pk,
        "--network",
        "regtest",
        "--sig-pk-1",
        bob_pk,
        "--sig-1",
        json_str(&ref_sb, "der_sig_hex"),
        "--sig-pk-2",
        alice_pk,
        "--sig-2",
        json_str(&ref_sa, "der_sig_hex"),
    ]);
    assert!(ref_final.contains("\"verified\":true"));

    // 10. Guarded oracle-attest (SR-2 case 4): the same nonce registry refuses a
    // second outcome, so this CLI can no longer equivocate against itself.
    let _err_second = run_err(&[
        "oracle-attest", "--wif", o0_wif, "--nonce-file", o0_nonce_file.to_str().unwrap(),
        "--announcement-file", ann0_path.to_str().unwrap(), "--outcome", "BOB",
    ]);
    // A rogue oracle with fresh local state (fresh --nonce-registry) can still
    // equivocate; extraction must keep slashing such externally-produced pairs.
    let rogue_registry = dir.join("rogue.su");
    let att0_bad = run_ok(&[
        "oracle-attest",
        "--wif",
        o0_wif,
        "--nonce-file",
        o0_nonce_file.to_str().unwrap(),
        "--nonce-registry",
        rogue_registry.to_str().unwrap(),
        "--create-nonce-registry",
        "--announcement-file",
        ann0_path.to_str().unwrap(),
        "--outcome",
        "BOB",
    ]);
    let att0_bad_path = dir.join("att0_bad.json");
    fs::write(&att0_bad_path, &att0_bad).unwrap();
    let slash = run_ok(&[
        "oracle-extract-equivocation",
        "--announcement-file",
        ann0_path.to_str().unwrap(),
        "--att1-file",
        att0_path.to_str().unwrap(),
        "--att2-file",
        att0_bad_path.to_str().unwrap(),
    ]);
    assert_eq!(json_str(&slash, "extracted_secret_hex"), o0_secret);

    // 11. Negative CLI security & validation regressions (H1, H2, M1, M3, L4, L5)
    let err_dup = run_err(&["keygen", "--network", "regtest", "--network", "regtest"]);
    assert!(err_dup.contains("duplicate"));
    let err_unk = run_err(&["keygen", "--bogus", "1"]);
    assert!(err_unk.contains("unknown"));

    // H1: oracle-announce without --nonce-out/--nonce-hex/--nonce-file MUST be rejected
    let err_no_nonce_out = run_err(&[
        "oracle-announce",
        "--wif",
        o0_wif,
        "--event-id",
        "MSC-H1",
        "--outcomes",
        "A,B",
        "--maturity-height",
        "500",
    ]);
    assert!(err_no_nonce_out.contains("--nonce-out"));

    // L5: --nonce-out MUST refuse to overwrite an existing nonce file
    let err_overwrite = run_err(&[
        "oracle-announce",
        "--wif",
        o0_wif,
        "--nonce-out",
        o0_nonce_file.to_str().unwrap(),
        "--event-id",
        "MSC-OVERWRITE",
        "--outcomes",
        "A,B",
        "--maturity-height",
        "500",
    ]);
    assert!(err_overwrite.contains("failed to create secret file"));

    // Conflicting --nonce-out + --nonce-hex rejected
    let err_nonce_conflict = run_err(&[
        "oracle-announce",
        "--wif",
        o0_wif,
        "--nonce-hex",
        &"11".repeat(32),
        "--nonce-out",
        dir.join("unused.nonce").to_str().unwrap(),
        "--event-id",
        "MSC-CONFLICT",
        "--outcomes",
        "A,B",
        "--maturity-height",
        "500",
    ]);
    assert!(err_nonce_conflict.contains("cannot be combined"));

    // L4: conflicting --wif + --wif-file rejected
    let wif_file = dir.join("alice.wif");
    fs::write(&wif_file, alice_wif).unwrap();
    let err_wif_conflict = run_err(&[
        "sign-regular",
        "--tx-hex",
        ref_hex,
        "--input-index",
        "0",
        "--amount-sats",
        "20000",
        "--pk-a",
        alice_pk,
        "--pk-b",
        bob_pk,
        "--network",
        "regtest",
        "--wif",
        alice_wif,
        "--wif-file",
        wif_file.to_str().unwrap(),
    ]);
    assert!(err_wif_conflict.contains("not both"));

    // H2: tampered anticipated_points in announcement JSON rejected by oracle-verify
    let tampered_ann = ann0.replace(
        json_str(&ann0, "ALICE"),
        json_str(&ann0, "BOB"),
    );
    let tampered_ann_path = dir.join("ann0_tampered.json");
    fs::write(&tampered_ann_path, &tampered_ann).unwrap();
    let err_h2 = run_err(&[
        "oracle-verify",
        "--announcement-file",
        tampered_ann_path.to_str().unwrap(),
        "--attestation-file",
        att0_path.to_str().unwrap(),
    ]);
    assert!(err_h2.contains("forged") || err_h2.contains("inconsistent"));

    // M3: missing --network rejected on tx/signing commands, and mainnet WIF rejected on regtest
    let err_no_net = run_err(&[
        "sign-regular",
        "--tx-hex",
        ref_hex,
        "--input-index",
        "0",
        "--amount-sats",
        "20000",
        "--pk-a",
        alice_pk,
        "--pk-b",
        bob_pk,
        "--wif",
        alice_wif,
    ]);
    assert!(err_no_net.contains("--network"));

    let main_key = run_ok(&["keygen", "--network", "mainnet"]);
    let main_wif = json_str(&main_key, "wif");
    let err_net_mismatch = run_err(&[
        "sign-regular",
        "--tx-hex",
        ref_hex,
        "--input-index",
        "0",
        "--amount-sats",
        "20000",
        "--pk-a",
        alice_pk,
        "--pk-b",
        bob_pk,
        "--network",
        "regtest",
        "--wif",
        main_wif,
    ]);
    assert!(err_net_mismatch.contains("WIF network"));

    // M1: out-of-range zero scalar in adaptor signature rejected
    let zero_shat_sig = format!("{}{}{}", &sig_a0[..132], "00".repeat(32), &sig_a0[196..]);
    let err_m1 = run_err(&[
        "verify-adaptor",
        "--tx-hex",
        leg1_hex,
        "--input-index",
        "0",
        "--amount-sats",
        "20000",
        "--pk-a",
        alice_pk,
        "--pk-b",
        bob_pk,
        "--network",
        "regtest",
        "--peer-pubkey",
        bob_pk,
        "--adaptor-point",
        adaptor_pt,
        "--adaptor-sig",
        &zero_shat_sig,
    ]);
    assert!(err_m1.contains("scalar range"));

    let _ = fs::remove_dir_all(&dir);
}
