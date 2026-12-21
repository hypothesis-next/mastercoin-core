//! SR-2 Alexis case 5: `pq-sign --leaf 0` twice with different messages, in
//! separate process runs, must refuse the second (persistent leaf pin).
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(name: &str) -> PathBuf {
    let ns = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let d = std::env::temp_dir().join(format!("mc-sr2tx-{}-{}-{}", name, std::process::id(), ns));
    fs::create_dir_all(&d).unwrap();
    d
}
fn run(args: &[&str]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_mastercoin-tx")).args(args).output().unwrap();
    (o.status.success(), String::from_utf8_lossy(&o.stderr).into_owned())
}

#[test]
fn case5_pq_sign_leaf0_second_message_refused_across_runs() {
    let dir = temp_dir("case5");
    let seed = dir.join("pq.seed");
    fs::write(&seed, [0x42u8; 32]).unwrap();
    let a = "aa".repeat(32);
    let b = "bb".repeat(32);
    let sign = |mh: &str| run(&["pq-sign", "--seed-file", seed.to_str().unwrap(), "--height", "2", "--leaf", "0", "--msg-hash", mh]);
    assert!(sign(&a).0, "first pq-sign must succeed");
    let (ok, e) = sign(&b);
    assert!(!ok, "second pq-sign at leaf 0 with a different message must be refused");
    assert!(e.contains("already pinned"), "stderr: {}", e);
    // Same leaf, same message is an idempotent retry (deterministic WOTS+).
    assert!(sign(&a).0, "same-message retry at leaf 0 must stay idempotent");
    // Inline seed hex without --leaf-registry must fail closed.
    let seed_hex = "43".repeat(32);
    let (ok, e) = run(&["pq-sign", "--seed-hex", &seed_hex, "--height", "2", "--leaf", "0", "--msg-hash", &a]);
    assert!(!ok && e.contains("--leaf-registry"), "inline seed without registry: {}", e);
    let _ = fs::remove_dir_all(&dir);
}

// --- PR #714 bypass cases from the #703 review (OS file-lock design) --------

// Bypass: respelling the message hash (uppercase hex, `0x` prefix) must not
// mint a second pin for one leaf: the pin key is the decoded digest bytes.
#[test]
fn bypass714_respelled_msg_hash_cannot_alias_a_pinned_leaf() {
    let dir = temp_dir("b714-spell");
    let seed = dir.join("pq.seed");
    fs::write(&seed, [0x42u8; 32]).unwrap();
    let a = "aa".repeat(32);
    let sign = |mh: &str| run(&["pq-sign", "--seed-file", seed.to_str().unwrap(), "--height", "2", "--leaf", "0", "--msg-hash", mh]);
    assert!(sign(&a).0, "first pq-sign must succeed");
    assert!(sign(&a.to_uppercase()).0, "uppercase spelling of the same digest is the same pin");
    let prefixed_b = format!("0x{}", "bb".repeat(32));
    let (ok, e) = sign(&prefixed_b);
    assert!(!ok, "0x-prefixed different digest at the pinned leaf must be refused");
    assert!(e.contains("already pinned"), "stderr: {}", e);
    let _ = fs::remove_dir_all(&dir);
}

// Bypass: `pq-sign` and `pq-sign-claim` share the one sibling .su registry
// for a seed file, so neither subcommand can spend a leaf the other pinned.
// A corrupted registry then fails closed for fresh leaves too.
#[test]
fn bypass714_pq_sign_and_pq_sign_claim_share_one_leaf_registry() {
    let dir = temp_dir("b714-xcmd");
    let seed = dir.join("pq.seed");
    fs::write(&seed, [0x42u8; 32]).unwrap();
    let a = "aa".repeat(32);
    let sign = |leaf: &str, mh: &str| run(&["pq-sign", "--seed-file", seed.to_str().unwrap(), "--height", "2", "--leaf", leaf, "--msg-hash", mh]);
    let claim = |leaf: &str| run(&["pq-sign-claim", "--seed-file", seed.to_str().unwrap(), "--height", "2", "--leaf", leaf, "--network", "signet", "--sender", "mSR2BypassSender1111111111111", "--cutoff-height", "850000", "--destination", "qs1_emergency_vault_dest_01"]);
    assert!(sign("0", &a).0, "first pq-sign must succeed");
    let (ok, e) = claim("0");
    assert!(!ok, "pq-sign-claim at the leaf pq-sign pinned must be refused");
    assert!(e.contains("already pinned"), "stderr: {}", e);
    assert!(claim("1").0, "control: pq-sign-claim at a fresh leaf must succeed");
    let (ok, e) = sign("1", &a);
    assert!(!ok, "pq-sign at the leaf pq-sign-claim pinned must be refused");
    assert!(e.contains("already pinned"), "stderr: {}", e);
    // pq-sign-claim with inline seed hex and no registry fails closed too.
    let seed_hex = "43".repeat(32);
    let (ok, e) = run(&["pq-sign-claim", "--seed-hex", &seed_hex, "--height", "2", "--leaf", "0", "--network", "signet", "--sender", "mSR2BypassSender1111111111111", "--cutoff-height", "850000", "--destination", "qs1_emergency_vault_dest_01"]);
    assert!(!ok && e.contains("--leaf-registry"), "inline claim seed without registry: {}", e);
    // Corrupt the shared registry: even a never-used leaf must refuse.
    let registry = dir.join("pq.seed.su");
    let mut bytes = fs::read(&registry).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    fs::write(&registry, &bytes).unwrap();
    let (ok, e) = sign("2", &a);
    assert!(!ok, "corrupt leaf registry must refuse, stderr: {}", e);
    let _ = fs::remove_dir_all(&dir);
}
