//! Ways around the single-use store through the `mastercoin-wot` and `mastercoin-dlc`
//! commands, from the review of #703.
//!
//! Unless noted, a test makes one honest first use, which must succeed, and then a reuse with
//! the same flags, which must be refused. If a fix makes a new flag mandatory, add it to both;
//! a flag that creates a registry (`CREATE`) belongs on the first use only.
//!
//! Secrets are random and the home directory is private to each test, so a per-user registry
//! neither carries over between tests nor touches the real one.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use mastercoin_escrow::privacy::fill_os_random;
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::address::Network;
use mastercoin_wire::hex;

const WOT: &str = env!("CARGO_BIN_EXE_mastercoin-wot");
const DLC: &str = env!("CARGO_BIN_EXE_mastercoin-dlc");
const CREATE: &str = "--create-nonce-registry";

fn random_32() -> [u8; 32] {
    let mut b = [0u8; 32];
    fill_os_random(&mut b).unwrap();
    b[0] &= 0x7f; // below the group order
    b
}

fn secret(scalar: [u8; 32]) -> SecretKey {
    SecretKey::from_bytes(scalar, Network::Regtest).unwrap()
}

/// `n - k` for the secp256k1 group order `n`.
fn negate(k: [u8; 32]) -> [u8; 32] {
    let n = hex::decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141").unwrap();
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = n[i] as i16 - k[i] as i16 - borrow;
        borrow = (d < 0) as i16;
        out[i] = d.rem_euclid(256) as u8;
    }
    assert_eq!(borrow, 0);
    out
}

/// A private directory and one signer.
struct Signer {
    dir: PathBuf,
    wif: String,
}
impl Signer {
    fn new(tag: &str) -> Self {
        let name = format!("mc_su_cli_{}_{}", tag, hex::encode(&random_32()[..6]));
        let dir = std::env::temp_dir().join(name);
        fs::create_dir_all(dir.join("home")).unwrap();
        Self { dir, wif: secret(random_32()).to_wif() }
    }
    fn path(&self, name: &str) -> String {
        self.dir.join(name).to_str().unwrap().to_string()
    }
    fn write(&self, name: &str, content: &str) -> String {
        let path = self.path(name);
        fs::write(&path, content).unwrap();
        path
    }
    fn run(&self, bin: &str, command: &str, rest: &[&str]) -> Output {
        Command::new(bin)
            .args([command, "--wif", &self.wif])
            .args(rest)
            .env("HOME", self.dir.join("home"))
            .env("USERPROFILE", self.dir.join("home"))
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_STATE_HOME")
            .output()
            .expect("spawn CLI")
    }
    /// Sign one challenge, creating the issuer's registry.
    fn blind_sign_first(&self, nonce_flag: &str, nonce: &str) -> Output {
        self.blind_sign(&[nonce_flag, nonce, CREATE], "31")
    }
    /// Sign a different challenge with the registry that should exist by now.
    fn blind_sign_again(&self, nonce_flag: &str, nonce: &str) -> Output {
        self.blind_sign(&[nonce_flag, nonce], "32")
    }
    fn blind_sign(&self, flags: &[&str], challenge_byte: &str) -> Output {
        let (registry, challenge) = (self.path("registry"), challenge_byte.repeat(32));
        let rest = ["--nonce-registry", &registry, "--blinded-challenge", &challenge];
        self.run(WOT, "blind-sign", &[flags, &rest].concat())
    }
    /// Announce a YES/NO event. Returns the nonce file and the announcement file.
    fn announce(&self) -> (String, String) {
        let nonce_file = self.path("nonce");
        let out = self.run(
            DLC,
            "oracle-announce",
            &[
                "--nonce-out", &nonce_file, "--event-id", "event", "--outcomes", "YES,NO",
                "--maturity-height", "100",
            ],
        );
        let json = first_use(out, "nonce_pubkey");
        (nonce_file, self.write("announcement.json", &json))
    }
    fn attest(&self, announcement: &str, nonce: &[&str], outcome: &str) -> Output {
        let rest = ["--announcement-file", announcement, "--outcome", outcome];
        self.run(DLC, "oracle-attest", &[nonce, &rest].concat())
    }
}
impl Drop for Signer {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// `field` is the JSON field that carries the signature.
fn first_use(out: Output, field: &str) -> String {
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        out.status.success() && stdout.contains(field),
        "the honest first use failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    stdout
}

fn assert_refused(out: Output, field: &str, why: &str) {
    assert!(
        !out.status.success() && !String::from_utf8_lossy(&out.stdout).contains(field),
        "{}",
        why
    );
}

/// Control: the plain reuse.
#[test]
fn blind_sign_refuses_one_nonce_twice_in_one_registry() {
    let s = Signer::new("control");
    let nonce = secret(random_32()).to_wif();
    first_use(s.blind_sign_first("--nonce-wif", &nonce), "blind_s");
    assert_refused(s.blind_sign_again("--nonce-wif", &nonce), "blind_s", "nonce reused");
}

fn blind_sign_from_a_copy(copy: &str) {
    let s = Signer::new("copy");
    fs::create_dir(s.path("backup")).unwrap();
    let nonce = secret(random_32()).to_wif();
    let (original, copy) = (s.write("nonce", &nonce), s.write(copy, &nonce));
    first_use(s.blind_sign_first("--nonce-wif-file", &original), "blind_s");
    assert_refused(
        s.blind_sign_again("--nonce-wif-file", &copy),
        "blind_s",
        "a copy of a burned nonce signed again: the issuer key is now recoverable",
    );
}

/// Case 1: the burn must not depend on the name of the nonce file.
#[test]
fn blind_sign_refuses_a_copied_nonce_file() {
    blind_sign_from_a_copy("nonce-backup");
}

/// Case 1: nor on the folder it is in.
#[test]
fn blind_sign_refuses_a_nonce_file_copied_to_another_folder() {
    blind_sign_from_a_copy("backup/nonce");
}

/// Case 2: a registry that has gone missing must not be replaced by an empty one.
#[test]
fn blind_sign_refuses_when_its_registry_has_gone_missing() {
    let s = Signer::new("missing");
    let nonce = secret(random_32()).to_wif();
    first_use(s.blind_sign_first("--nonce-wif", &nonce), "blind_s");
    fs::remove_file(s.path("registry")).unwrap();
    assert_refused(
        s.blind_sign_again("--nonce-wif", &nonce),
        "blind_s",
        "the registry came back empty: the issuer key is now recoverable",
    );
}

/// Case 3: `n - k` gives the nonce point `-R`, which leaks the key just as `R` does.
#[test]
fn blind_sign_refuses_the_negated_nonce() {
    let s = Signer::new("negated");
    let k = random_32();
    first_use(s.blind_sign_first("--nonce-wif", &secret(k).to_wif()), "blind_s");
    assert_refused(
        s.blind_sign_again("--nonce-wif", &secret(negate(k)).to_wif()),
        "blind_s",
        "n-k signed after k: the issuer key is now recoverable",
    );
}

const ORACLE_LEAK: &str = "the oracle attested both outcomes: its key is now recoverable";

/// Case 4: one announcement can attest one outcome.
#[test]
fn oracle_attest_refuses_a_second_outcome() {
    let s = Signer::new("oracle");
    let (nonce_file, announcement) = s.announce();
    let nonce = fs::read_to_string(&nonce_file).unwrap();
    first_use(s.attest(&announcement, &["--nonce-file", &nonce_file], "YES"), "scalar_s");
    // Put back, so that deleting the nonce file after use is not what stops the second run.
    s.write("nonce", &nonce);
    assert_refused(
        s.attest(&announcement, &["--nonce-file", &nonce_file], "NO"),
        "scalar_s",
        ORACLE_LEAK,
    );
}

/// Cases 1 and 4 together.
#[test]
fn oracle_attest_refuses_a_second_outcome_from_a_copied_nonce_file() {
    let s = Signer::new("oracle-copy");
    let (nonce_file, announcement) = s.announce();
    let copy = s.write("nonce-backup", &fs::read_to_string(&nonce_file).unwrap());
    first_use(s.attest(&announcement, &["--nonce-file", &nonce_file], "YES"), "scalar_s");
    assert_refused(
        s.attest(&announcement, &["--nonce-file", &copy], "NO"),
        "scalar_s",
        ORACLE_LEAK,
    );
}

/// Case 4: `--nonce-registry` is listed in the command's help, so it has to be accepted, and
/// the burn has to land in the registry it names.
#[test]
fn oracle_attest_uses_the_registry_it_is_given() {
    let s = Signer::new("oracle-flag");
    let (nonce_file, announcement) = s.announce();
    let copy = s.write("nonce-backup", &fs::read_to_string(&nonce_file).unwrap());
    let registry = s.path("registry");
    let flags = |nonce_file| ["--nonce-file", nonce_file, "--nonce-registry", registry.as_str()];
    let create = [&flags(nonce_file.as_str())[..], &[CREATE]].concat();
    first_use(s.attest(&announcement, &create, "YES"), "scalar_s");
    assert!(fs::metadata(&registry).is_ok(), "the named registry was not used");
    assert_refused(s.attest(&announcement, &flags(&copy), "NO"), "scalar_s", ORACLE_LEAK);
}

/// Run one leaf-signing command twice on one leaf, changing only the last flag's value.
fn assert_one_message_per_leaf(command: &str, seed_flag: &str, flags: &[&str], values: [&str; 2]) {
    let s = Signer::new(command);
    let seed = hex::encode(&random_32());
    let seed = if seed_flag.ends_with("-file") { s.write("seed", &seed) } else { seed };
    let subject = hex::encode(&secret(random_32()).compressed_pubkey());
    let new_seed = s.write("new-seed", &hex::encode(&random_32()));
    let registry = s.path("registry");
    let run = |value: &str| {
        let mut args = vec![seed_flag, seed.as_str(), "--timestamp", "1766000000"];
        if seed_flag.ends_with("-hex") {
            args.extend(["--pq-registry", registry.as_str()]);
        }
        args.extend(flags.iter().map(|f| match *f {
            "<subject>" => subject.as_str(),
            "<new-seed>" => new_seed.as_str(),
            other => other,
        }));
        args.push(value);
        s.run(WOT, command, &args)
    };
    first_use(run(values[0]), "pq_signature");
    assert_refused(
        run(values[1]),
        "pq_signature",
        &format!("{} signed two messages at one WOTS+ leaf", command),
    );
}

/// Case 6: two bindings on the default leaf are two messages under one one-time key.
#[test]
fn pq_bind_refuses_a_second_binding_on_the_default_leaf() {
    assert_one_message_per_leaf("pq-bind", "--pq-seed-file", &["--role"], ["seller", "arbiter"]);
}

/// Case 6 for the other ways to supply the seed and the other commands that sign at a leaf.
#[test]
fn pq_bind_with_an_inline_seed_refuses_a_second_binding() {
    assert_one_message_per_leaf("pq-bind", "--pq-seed-hex", &["--role"], ["seller", "arbiter"]);
}

#[test]
fn pq_vouch_refuses_a_second_message_at_one_leaf() {
    assert_one_message_per_leaf(
        "pq-vouch",
        "--pq-seed-file",
        &["--pq-leaf", "1", "--subject", "<subject>", "--role", "seller", "--weight"],
        ["10", "20"],
    );
}

#[test]
fn pq_revoke_refuses_a_second_message_at_one_leaf() {
    assert_one_message_per_leaf(
        "pq-revoke",
        "--pq-seed-file",
        &["--pq-leaf", "1", "--subject", "<subject>", "--role", "seller", "--reason"],
        ["first", "second"],
    );
}

#[test]
fn pq_rotate_refuses_a_second_message_at_one_leaf() {
    assert_one_message_per_leaf(
        "pq-rotate",
        "--prev-pq-seed-file",
        &["--prev-pq-leaf", "1", "--new-pq-seed-file", "<new-seed>", "--role"],
        ["seller", "arbiter"],
    );
}

/// A rotation also signs at a leaf of the new key, so later commands that use the new key on
/// its own must see that leaf as spent.
#[test]
fn pq_rotate_spends_the_leaf_of_the_new_key() {
    let s = Signer::new("rotate-new");
    let old_seed = s.write("old-seed", &hex::encode(&random_32()));
    let new_seed = s.write("new-seed", &hex::encode(&random_32()));
    let time = ["--timestamp", "1766000000", "--role", "seller"];
    let rotate = [
        "--prev-pq-seed-file", &old_seed, "--prev-pq-leaf", "1", "--new-pq-seed-file", &new_seed,
        "--new-pq-leaf", "0",
    ];
    first_use(s.run(WOT, "pq-rotate", &[&rotate[..], &time].concat()), "pq_signature");
    let bind = ["--pq-seed-file", new_seed.as_str(), "--pq-leaf", "0"];
    assert_refused(
        s.run(WOT, "pq-bind", &[&bind[..], &time].concat()),
        "pq_signature",
        "the new key's leaf 0 signed the rotation and then a binding",
    );
}

/// Case 2 for leaves: losing the registry must not make a spent leaf usable again.
#[test]
fn pq_bind_refuses_when_its_registry_has_gone_missing() {
    let s = Signer::new("pq-missing");
    let seed = s.write("seed", &hex::encode(&random_32()));
    let registry = s.path("registry");
    let bind = |role: &str| {
        let flags = ["--pq-seed-file", &seed, "--pq-registry", &registry, "--role", role];
        s.run(WOT, "pq-bind", &[&flags[..], &["--timestamp", "1766000000"]].concat())
    };
    first_use(bind("seller"), "pq_signature");
    fs::remove_file(&registry).unwrap();
    assert_refused(
        bind("arbiter"),
        "pq_signature",
        "the leaf registry came back empty and WOTS+ leaf 0 signed again",
    );
}
