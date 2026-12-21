//! Case 5 from the review of #703: `mastercoin-tx` must not sign two messages at one WOTS+
//! leaf in separate runs, which the in-memory pin cannot see. If a fix makes a new flag
//! mandatory, add it in `Seed::run`.

use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::PathBuf;
use std::process::{Command, Output};

/// A regtest address; only its format matters here.
const SENDER: &str = "n4XmX91N5FfccY678vaG1ELNtXh6skVES7";

/// A throwaway seed and a private home directory, so that a per-user registry neither carries
/// over between tests nor touches the real one.
struct Seed {
    dir: PathBuf,
    hex: String,
}
impl Seed {
    fn new() -> Self {
        let hex: String = (0..4)
            .map(|_| format!("{:016x}", RandomState::new().build_hasher().finish()))
            .collect();
        let dir = std::env::temp_dir().join(format!("mc_pq_leaf_{}", &hex[..16]));
        fs::create_dir_all(dir.join("home")).unwrap();
        fs::write(dir.join("seed"), &hex).unwrap();
        Self { dir, hex }
    }
    fn path(&self, name: &str) -> String {
        self.dir.join(name).to_str().unwrap().into()
    }
    fn file(&self) -> Vec<String> {
        vec!["--seed-file".into(), self.path("seed")]
    }
    fn inline(&self) -> Vec<String> {
        let registry = self.path("registry");
        vec!["--seed-hex".into(), self.hex.clone(), "--leaf-registry".into(), registry]
    }
    fn run(&self, command: &str, seed: &[String], leaf: &str, rest: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_mastercoin-tx"))
            .arg(command)
            .args(seed)
            .args(["--height", "2", "--leaf", leaf])
            .args(rest)
            .env("HOME", self.dir.join("home"))
            .env("USERPROFILE", self.dir.join("home"))
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_STATE_HOME")
            .output()
            .expect("spawn mastercoin-tx")
    }
}
impl Drop for Seed {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn assert_signed(out: &Output) {
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("sig_hex"),
        "an honest use failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn assert_refused(out: &Output) {
    assert!(
        !out.status.success() && !String::from_utf8_lossy(&out.stdout).contains("sig_hex"),
        "one WOTS+ leaf signed two messages"
    );
}

fn pq_sign_twice(seed: &Seed, flags: Vec<String>) {
    let (first, second) = ("aa".repeat(32), "bb".repeat(32));
    assert_signed(&seed.run("pq-sign", &flags, "0", &["--msg-hash", &first]));
    assert_refused(&seed.run("pq-sign", &flags, "0", &["--msg-hash", &second]));
    // The refusal is about leaf 0 only.
    assert_signed(&seed.run("pq-sign", &flags, "1", &["--msg-hash", &second]));
}

#[test]
fn pq_sign_refuses_a_second_message_at_one_leaf() {
    let seed = Seed::new();
    pq_sign_twice(&seed, seed.file());
}

#[test]
fn pq_sign_with_an_inline_seed_refuses_a_second_message_at_one_leaf() {
    let seed = Seed::new();
    pq_sign_twice(&seed, seed.inline());
}

#[test]
fn pq_sign_claim_refuses_a_second_destination_at_one_leaf() {
    let seed = Seed::new();
    let claim = |destination: &str| {
        seed.run(
            "pq-sign-claim",
            &seed.file(),
            "0",
            &[
                "--network", "regtest", "--sender", SENDER, "--cutoff-height", "850000",
                "--destination", destination,
            ],
        )
    };
    assert_signed(&claim("qs1_emergency_vault_dest_01"));
    assert_refused(&claim("qs1_emergency_vault_dest_02"));
}

/// Case 2 for leaves: losing the registry must not make a spent leaf usable again.
#[test]
fn pq_sign_refuses_when_its_registry_has_gone_missing() {
    let seed = Seed::new();
    let flags = seed.inline();
    let sign = |byte: &str| seed.run("pq-sign", &flags, "0", &["--msg-hash", &byte.repeat(32)]);
    assert_signed(&sign("aa"));
    fs::remove_file(seed.path("registry")).unwrap();
    assert_refused(&sign("bb"));
}

/// Case 1 for leaves: a copy of the seed file must not come with a fresh registry.
#[test]
fn pq_sign_refuses_a_spent_leaf_from_a_copied_seed_file() {
    let seed = Seed::new();
    fs::copy(seed.path("seed"), seed.path("seed-backup")).unwrap();
    let copy = ["--seed-file".to_string(), seed.path("seed-backup")];
    let sign = |flags: &[String], byte: &str| {
        seed.run("pq-sign", flags, "0", &["--msg-hash", &byte.repeat(32)])
    };
    assert_signed(&sign(&seed.file(), "aa"));
    assert_refused(&sign(&copy, "bb"));
}
