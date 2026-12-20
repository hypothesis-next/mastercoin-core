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
