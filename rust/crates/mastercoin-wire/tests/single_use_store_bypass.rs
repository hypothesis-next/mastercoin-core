//! Ways around `SingleUseStore` found in the review of #702/#703. Each test performs one
//! honest first use, which must succeed, and then a reuse, which must be refused. A store that
//! refuses linked files outright also passes the link tests.
//!
//! Public API only, so the tests do not depend on how the store is fixed.

use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Barrier};

use mastercoin_wire::single_use::{NoncePoint33, SingleUseStore};

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let p = std::env::temp_dir().join(format!("mcsu1-bypass-{}-{}-{}", tag, std::process::id(), n));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Distinct well-formed nonce identities; the store never needs the matching scalar.
fn nonce(i: u32) -> NoncePoint33 {
    let mut b = [0x07u8; 33];
    b[0] = 0x02;
    b[1..5].copy_from_slice(&i.to_be_bytes());
    NoncePoint33::from_array(b).unwrap()
}

/// Race one nonce through two handles, 50 times. Returns the number of winners in each round.
fn race(a: SingleUseStore, b: SingleUseStore) -> Vec<usize> {
    let stores = [Arc::new(a), Arc::new(b)];
    (0..50)
        .map(|i| {
            let barrier = Arc::new(Barrier::new(2));
            let claims: Vec<_> = stores
                .iter()
                .map(|store| {
                    let (store, barrier) = (store.clone(), barrier.clone());
                    std::thread::spawn(move || {
                        barrier.wait();
                        store.claim_burn_once(nonce(i)).is_ok() as usize
                    })
                })
                .collect();
            claims.into_iter().map(|h| h.join().unwrap()).sum()
        })
        .collect()
}

/// No nonce may be claimed twice through two names of one file.
fn assert_link_is_safe(store: &Path, alias: &Path) {
    if let (Ok(a), Ok(b)) = (SingleUseStore::open(store), SingleUseStore::open(alias)) {
        let twice = race(a, b).into_iter().filter(|&wins| wins > 1).count();
        assert_eq!(twice, 0, "{} of 50 nonces were claimed twice", twice);
    }
}

/// Case 2 at the store: losing the file must not make every burned nonce usable again.
#[test]
fn an_open_store_refuses_claims_after_its_file_disappears() {
    let dir = TempDir::new("missing");
    let path = dir.path("store");
    let store = SingleUseStore::create(&path).unwrap();
    store.claim_burn_once(nonce(1)).unwrap();
    assert!(store.claim_burn_once(nonce(1)).is_err());

    fs::remove_file(&path).unwrap();
    assert!(
        store.claim_burn_once(nonce(1)).is_err(),
        "the store came back empty and accepted a burned nonce"
    );
}

/// Case 3 at the store: `R` and `-R` share an x-coordinate and come from `k` and `n-k`, so
/// signing once with each reveals the key exactly as reusing `k` does.
#[test]
fn a_nonce_and_its_negation_are_one_nonce() {
    let dir = TempDir::new("negated");
    let store = SingleUseStore::create(dir.path("store")).unwrap();
    let even = nonce(1);
    let mut odd = even.to_bytes();
    odd[0] = 0x03;

    store.claim_burn_once(even).unwrap();
    // Refusing to build the second point is as good as refusing the claim.
    if let Ok(odd) = NoncePoint33::from_array(odd) {
        assert!(store.claim_burn_once(odd).is_err(), "-R was accepted after R");
    }
}

/// Control for case 7: one name for the file.
#[test]
fn racing_claims_through_one_path_have_one_winner() {
    let dir = TempDir::new("same");
    SingleUseStore::create(dir.path("store")).unwrap();
    let open = || SingleUseStore::open(dir.path("store")).unwrap();
    assert_eq!(race(open(), open()), vec![1; 50]);
}

/// Case 7: a symlink must lead to the same lock as the file it points to.
#[cfg(unix)]
#[test]
fn a_symlink_cannot_claim_a_nonce_twice() {
    let dir = TempDir::new("symlink");
    SingleUseStore::create(dir.path("store")).unwrap();
    std::os::unix::fs::symlink(dir.path("store"), dir.path("alias")).unwrap();
    assert_link_is_safe(&dir.path("store"), &dir.path("alias"));
}

/// Case 7: the same for a hard link, which resolving the path does not catch.
#[test]
fn a_hard_link_cannot_claim_a_nonce_twice() {
    let dir = TempDir::new("hardlink");
    SingleUseStore::create(dir.path("store")).unwrap();
    fs::hard_link(dir.path("store"), dir.path("alias")).unwrap();
    assert_link_is_safe(&dir.path("store"), &dir.path("alias"));
}

const HOLD_ENV: &str = "MCSU_BYPASS_HOLD_LOCK";

/// Not a test of its own: `lock_holder` runs it in a second process, where it holds the store's
/// OS lock until its stdin closes or it is killed.
#[test]
fn lock_holder_process() {
    let Some(path) = std::env::var_os(HOLD_ENV) else { return };
    let file = fs::OpenOptions::new().read(true).write(true).open(path).unwrap();
    file.lock().unwrap();
    println!("\nholding");
    let _ = std::io::stdin().read(&mut [0u8]);
}

/// Start a second process and wait until it holds the lock on `store`.
fn lock_holder(store: &Path) -> Child {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "lock_holder_process", "--nocapture"])
        .env(HOLD_ENV, store)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    while line.trim() != "holding" {
        line.clear();
        assert_ne!(stdout.read_line(&mut line).unwrap(), 0, "the holder exited early");
    }
    child.stdout = Some(stdout.into_inner()); // keep the pipe open for the holder's last output
    child
}

/// Ruled on #714: the OS lock decides. A live holder blocks claims; once it is gone, claims
/// proceed and burned nonces stay burned.
fn assert_lock_follows_its_holder(tag: &str, end: fn(&mut Child)) {
    let dir = TempDir::new(tag);
    let path = dir.path("store");
    let store = SingleUseStore::create(&path).unwrap();
    store.claim_burn_once(nonce(1)).unwrap();

    let mut holder = lock_holder(&path);
    let while_held = store.claim_burn_once(nonce(2));
    end(&mut holder);
    holder.wait().unwrap();

    assert!(while_held.is_err(), "a claim went through while another process held the store");
    assert!(store.claim_burn_once(nonce(1)).is_err(), "a burned nonce was forgotten");
    store
        .claim_burn_once(nonce(2))
        .expect("the lock outlived its holder, or the refused claim burned the nonce");
}

#[test]
fn a_live_process_blocks_claims_until_it_exits() {
    assert_lock_follows_its_holder("lock-exit", |holder| drop(holder.stdin.take()));
}

#[test]
fn a_live_process_blocks_claims_until_it_is_killed() {
    assert_lock_follows_its_holder("lock-kill", |holder| holder.kill().unwrap());
}
