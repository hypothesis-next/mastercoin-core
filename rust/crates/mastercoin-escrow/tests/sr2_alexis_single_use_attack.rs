//! SR-2 Alexis cases 4 & 6: cross-process single-use refusals via the real CLIs.
//! Each `Command` is a separate process run, so only the persistent
//! `SingleUseStore` (not any in-memory pin) can refuse the second signing.
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(name: &str) -> PathBuf {
    let ns = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let d = std::env::temp_dir().join(format!("mc-sr2-{}-{}-{}", name, std::process::id(), ns));
    fs::create_dir_all(&d).unwrap();
    d
}
fn run(bin: &str, args: &[&str]) -> (bool, String, String) {
    let o = Command::new(bin).args(args).output().unwrap();
    (o.status.success(), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
}
fn json_str<'a>(j: &'a str, k: &str) -> &'a str {
    let n = format!("\"{}\":\"", k);
    let s = j.find(&n).unwrap() + n.len();
    let r = &j[s..];
    &r[..r.find('"').unwrap()]
}

// Case 4: oracle-attest must burn R persistently; a second outcome at the same
// nonce (which would leak the oracle secret key) is refused in a fresh process.
#[test]
fn case4_oracle_attest_second_outcome_refused_across_runs() {
    let dlc = env!("CARGO_BIN_EXE_mastercoin-dlc");
    let dir = temp_dir("case4");
    let (ok, kg, e) = run(dlc, &["keygen", "--network", "regtest"]);
    assert!(ok, "keygen: {}", e);
    let wif = json_str(&kg, "wif").to_string();
    let nonce = dir.join("n.nonce");
    let (ok, ann, e) = run(dlc, &["oracle-announce", "--wif", &wif, "--nonce-out", nonce.to_str().unwrap(), "--event-id", "SR2-C4", "--outcomes", "YES,NO", "--maturity-height", "100"]);
    assert!(ok, "announce: {}", e);
    let ann_p = dir.join("ann.json");
    fs::write(&ann_p, &ann).unwrap();
    let attest = |outcome: &str| run(dlc, &["oracle-attest", "--wif", &wif, "--nonce-file", nonce.to_str().unwrap(), "--announcement-file", ann_p.to_str().unwrap(), "--outcome", outcome]);
    let (ok, _a, e) = attest("YES");
    assert!(ok, "first attest must succeed: {}", e);
    let (ok, _a, e) = attest("NO");
    assert!(!ok, "second outcome at same nonce must be refused (oracle key recovery)");
    assert!(e.contains("already burned"), "stderr: {}", e);
    // --nonce-hex inline without --nonce-registry must fail closed; with an
    // explicit registry it signs once, then refuses the second outcome too.
    let nonce_hex = fs::read_to_string(&nonce).unwrap().trim().to_string();
    let (ok, _a, e) = run(dlc, &["oracle-attest", "--wif", &wif, "--nonce-hex", &nonce_hex, "--announcement-file", ann_p.to_str().unwrap(), "--outcome", "NO"]);
    assert!(!ok && e.contains("--nonce-registry"), "inline nonce without registry: {}", e);
    let reg = dir.join("explicit.su");
    let hex_attest = |outcome: &str| run(dlc, &["oracle-attest", "--wif", &wif, "--nonce-hex", &nonce_hex, "--nonce-registry", reg.to_str().unwrap(), "--create-nonce-registry", "--announcement-file", ann_p.to_str().unwrap(), "--outcome", outcome]);
    assert!(hex_attest("YES").0);
    assert!(!hex_attest("NO").0, "second outcome via explicit registry must be refused");
    let _ = fs::remove_dir_all(&dir);
}

// Case 6: pq-bind twice on one seed / default leaf 0 with different roles
// (different digests) must refuse the second, across separate process runs.
#[test]
fn case6_pq_bind_second_role_same_leaf_refused_across_runs() {
    let wot = env!("CARGO_BIN_EXE_mastercoin-wot");
    let dir = temp_dir("case6");
    let (ok, kg, e) = run(wot, &["keygen", "--network", "regtest"]);
    assert!(ok, "keygen: {}", e);
    let wif = json_str(&kg, "wif").to_string();
    let seed = dir.join("pq.seed");
    fs::write(&seed, format!("{}\n", "77".repeat(32))).unwrap();
    let bind = |role: &str| run(wot, &["pq-bind", "--wif", &wif, "--pq-seed-file", seed.to_str().unwrap(), "--pq-height", "2", "--role", role, "--timestamp", "1700000000"]);
    let (ok, _b, e) = bind("arbiter");
    assert!(ok, "first pq-bind must succeed: {}", e);
    let (ok, _b, e) = bind("seller");
    assert!(!ok, "second pq-bind at default leaf 0 with a different role must be refused");
    assert!(e.contains("already pinned"), "stderr: {}", e);
    // Inline seed hex without --pq-registry must fail closed.
    let (ok, _b, e) = run(wot, &["pq-bind", "--wif", &wif, "--pq-seed-hex", &"88".repeat(32), "--pq-height", "2", "--role", "arbiter", "--timestamp", "1700000000"]);
    assert!(!ok && e.contains("--pq-registry"), "inline seed without registry: {}", e);
    let _ = fs::remove_dir_all(&dir);
}

// --- PR #714 bypass cases from the #703 review (OS file-lock design) --------

// Bypass: replaying the *same* oracle outcome is still a second issuance
// under one nonce, and a corrupted burn registry must fail closed rather
// than be skipped so the attestation slips out unburned.
#[test]
fn bypass714_oracle_same_outcome_replay_and_corrupt_registry_refused() {
    let dlc = env!("CARGO_BIN_EXE_mastercoin-dlc");
    let dir = temp_dir("b714-oracle");
    let (ok, kg, e) = run(dlc, &["keygen", "--network", "regtest"]);
    assert!(ok, "keygen: {}", e);
    let wif = json_str(&kg, "wif").to_string();
    let nonce = dir.join("n.nonce");
    let (ok, ann, e) = run(dlc, &["oracle-announce", "--wif", &wif, "--nonce-out", nonce.to_str().unwrap(), "--event-id", "SR2-714", "--outcomes", "YES,NO", "--maturity-height", "100"]);
    assert!(ok, "announce: {}", e);
    let ann_p = dir.join("ann.json");
    fs::write(&ann_p, &ann).unwrap();
    let attest = |outcome: &str| run(dlc, &["oracle-attest", "--wif", &wif, "--nonce-file", nonce.to_str().unwrap(), "--announcement-file", ann_p.to_str().unwrap(), "--outcome", outcome]);
    let (ok, _a, e) = attest("YES");
    assert!(ok, "first attest must succeed: {}", e);
    let (ok, _a, e) = attest("YES");
    assert!(!ok, "same-outcome replay at one nonce must be refused");
    assert!(e.contains("already burned"), "stderr: {}", e);

    // Corrupt one byte of the sibling .su burn registry: the next run must
    // fail closed (verify-under-lock), never sign past an unreadable WAL.
    let registry = dir.join("n.nonce.su");
    let mut bytes = fs::read(&registry).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    fs::write(&registry, &bytes).unwrap();
    let (ok, _a, e) = attest("YES");
    assert!(!ok, "corrupt registry must refuse, stderr: {}", e);
    assert!(!e.is_empty(), "corrupt registry refusal must explain itself");
    let _ = fs::remove_dir_all(&dir);
}

// Bypass: switching subcommands must not sidestep a leaf pin. `pq-bind`
// pins (root, leaf 0) in the shared sibling .su registry, so `pq-vouch`
// at leaf 0 of the same seed (a different digest) is refused, while the
// same vouch at a fresh leaf still succeeds as a control.
#[test]
fn bypass714_pq_bind_leaf_cannot_be_reused_via_pq_vouch() {
    let wot = env!("CARGO_BIN_EXE_mastercoin-wot");
    let dir = temp_dir("b714-vouch");
    let (ok, kg, e) = run(wot, &["keygen", "--network", "regtest"]);
    assert!(ok, "keygen: {}", e);
    let wif = json_str(&kg, "wif").to_string();
    // A different subject: vouching for oneself is refused before the leaf is checked.
    let (ok, other, e) = run(wot, &["keygen", "--network", "regtest"]);
    assert!(ok, "keygen: {}", e);
    let pubkey = json_str(&other, "pubkey").to_string();
    let seed = dir.join("pq.seed");
    fs::write(&seed, format!("{}\n", "77".repeat(32))).unwrap();
    let (ok, _b, e) = run(wot, &["pq-bind", "--wif", &wif, "--pq-seed-file", seed.to_str().unwrap(), "--pq-height", "2", "--pq-leaf", "0", "--role", "arbiter", "--timestamp", "1700000000"]);
    assert!(ok, "first pq-bind must succeed: {}", e);
    let vouch = |leaf: &str| run(wot, &["pq-vouch", "--wif", &wif, "--pq-seed-file", seed.to_str().unwrap(), "--pq-height", "2", "--pq-leaf", leaf, "--subject", &pubkey, "--role", "arbiter", "--weight", "10", "--timestamp", "1700000100"]);
    let (ok, _v, e) = vouch("0");
    assert!(!ok, "pq-vouch at the leaf pq-bind pinned must be refused");
    assert!(e.contains("already pinned"), "stderr: {}", e);
    let (ok, _v, e) = vouch("1");
    assert!(ok, "control: pq-vouch at a fresh leaf must succeed: {}", e);
    let _ = fs::remove_dir_all(&dir);
}
