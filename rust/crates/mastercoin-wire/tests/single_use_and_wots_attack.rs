//! SR-1 attack tests (Rule A): canonical replay keys, the locked `SingleUseStore`, and
//! the #623 WOTS+ one-time leaf pin. Each test shows a concrete replay/aliasing attack
//! being refused. Public API only.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Barrier};

use mastercoin_wire::hash::sha256;
use mastercoin_wire::pq_hash::{verify_hash_merkle_signature, HashMerkleKeypair};
use mastercoin_wire::single_use::{
    parse_txid_hex_lowercase, parse_vout_canonical, CanonicalDepositKey, CanonicalOutpoint,
    NoncePoint33, SingleUseStore, WotsLeafKey, WotsLeafPinSet,
};

fn temp_store_path(tag: &str) -> PathBuf {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!(
        "mcsu1-attack-{}-{}-{}.wal",
        tag,
        std::process::id(),
        n
    ));
    let _ = std::fs::remove_file(&p);
    let mut lock = p.clone().into_os_string();
    lock.push(".lock");
    let _ = std::fs::remove_file(PathBuf::from(lock));
    p
}

fn nonce(x_byte: u8) -> NoncePoint33 {
    let mut b = [0u8; 33];
    b[0] = 0x02;
    b[1..].copy_from_slice(&[x_byte; 32]);
    NoncePoint33::from_array(b).unwrap()
}

const TXID_HEX: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

// --- Attack 1: non-canonical spellings and cross-domain aliasing -------------

#[test]
fn uppercase_hex_and_leading_zero_vout_are_refused_not_normalized() {
    // Uppercase spelling of the same txid must not become a second replay key.
    assert!(parse_txid_hex_lowercase(&TXID_HEX.to_uppercase()).is_err());
    assert!(parse_txid_hex_lowercase(TXID_HEX).is_ok());
    assert!(parse_txid_hex_lowercase(&TXID_HEX[..63]).is_err()); // truncated
    assert!(CanonicalOutpoint::parse_str(&format!("{}:0", TXID_HEX.to_uppercase())).is_err());

    // ":00" / ":01" aliasing of vout 0 / 1, signs, blanks, and overflow all refuse.
    assert!(parse_vout_canonical("00").is_err());
    assert!(parse_vout_canonical("01").is_err());
    assert!(parse_vout_canonical("+1").is_err());
    assert!(parse_vout_canonical("").is_err());
    assert!(parse_vout_canonical(" 1").is_err());
    assert!(parse_vout_canonical("4294967296").is_err()); // u32::MAX + 1
    assert_eq!(parse_vout_canonical("0").unwrap(), 0);
    assert_eq!(parse_vout_canonical("4294967295").unwrap(), u32::MAX);
    assert!(CanonicalOutpoint::parse_str(&format!("{}:00", TXID_HEX)).is_err());
    assert!(CanonicalOutpoint::parse_str(&format!("{}:0:0", TXID_HEX)).is_err());
    assert!(CanonicalOutpoint::parse_str(TXID_HEX).is_err()); // missing vout

    // The one canonical form round-trips byte-for-byte.
    let op = CanonicalOutpoint::parse_str(&format!("{}:7", TXID_HEX)).unwrap();
    assert_eq!(op.to_canonical_string(), format!("{}:7", TXID_HEX));
    assert_eq!(CanonicalOutpoint::from_bytes(&op.to_bytes()).unwrap(), op);
    assert_eq!(op.to_bytes().len(), 36);
    assert!(CanonicalOutpoint::from_bytes(&op.to_bytes()[..35]).is_err());
}

#[test]
fn omni_txid_can_never_alias_a_btc_outpoint() {
    let txid = [0xaa; 32];
    let omni = CanonicalDepositKey::OmniTx(txid);
    let btc = CanonicalDepositKey::BtcOutpoint(CanonicalOutpoint::new(txid, 0));

    // Same 32 txid bytes, different keys: domain tag + length separate them forever.
    assert_ne!(omni, btc);
    assert_eq!(omni.to_bytes().len(), 33);
    assert_eq!(omni.to_bytes()[0], 0x01);
    assert_eq!(btc.to_bytes().len(), 37);
    assert_eq!(btc.to_bytes()[0], 0x02);
    assert_ne!(omni.to_bytes(), btc.to_bytes());

    // Strict decode: no truncated, extended, retagged, or tag-stripped forms.
    assert_eq!(
        CanonicalDepositKey::from_bytes(&omni.to_bytes()).unwrap(),
        omni
    );
    assert_eq!(
        CanonicalDepositKey::from_bytes(&btc.to_bytes()).unwrap(),
        btc
    );
    assert!(CanonicalDepositKey::from_bytes(&txid).is_err()); // bare txid, no tag
    let mut retagged = omni.to_bytes();
    retagged[0] = 0x02;
    assert!(CanonicalDepositKey::from_bytes(&retagged).is_err()); // wrong length for tag
    let mut extended = omni.to_bytes();
    extended.extend_from_slice(&[0, 0, 0, 0]);
    assert!(CanonicalDepositKey::from_bytes(&extended).is_err()); // not a stealth vout=0
    assert!(CanonicalDepositKey::from_bytes(&omni.to_bytes()[..32]).is_err());

    // String constructors go through the same strict parsers.
    assert!(CanonicalDepositKey::omni_tx_from_hex(&TXID_HEX.to_uppercase()).is_err());
    assert!(CanonicalDepositKey::btc_outpoint_from_str(&format!("{}:00", TXID_HEX)).is_err());
}

#[test]
fn nonce_point_rejects_noncanonical_points() {
    let mut bad_prefix = [1u8; 33];
    bad_prefix[0] = 0x04; // uncompressed-point prefix is not a compressed R
    assert!(NoncePoint33::from_array(bad_prefix).is_err());
    let mut zero_x = [0u8; 33];
    zero_x[0] = 0x02;
    assert!(NoncePoint33::from_array(zero_x).is_err()); // identity / zero x
    assert!(NoncePoint33::from_bytes(&[0x02; 32]).is_err()); // truncated
    let ok = nonce(0x11);
    assert_eq!(NoncePoint33::from_bytes(ok.as_bytes()).unwrap(), ok);
}

#[test]
fn wots_pin_set_refuses_second_digest_and_overflow() {
    let root = [0x42; 32];
    let leaf0 = WotsLeafKey::new(root, 0);
    let d1 = sha256(b"digest-1");
    let d2 = sha256(b"digest-2");

    let mut set = WotsLeafPinSet::with_capacity(1);
    assert!(set.pin_or_verify(leaf0, d1).is_ok());
    assert!(set.pin_or_verify(leaf0, d1).is_ok()); // idempotent retry
    assert!(set.pin_or_verify(leaf0, d2).is_err()); // the WOTS-reuse attack
    assert!(set.pin_or_verify(WotsLeafKey::new(root, 1), d2).is_err()); // capacity cap

    // Snapshot round-trips, and tampered snapshots fail closed.
    let snap = set.to_snapshot_bytes();
    let back = WotsLeafPinSet::from_snapshot_bytes(&snap).unwrap();
    assert_eq!(back.get(&leaf0), Some(&d1));
    assert!(WotsLeafPinSet::from_snapshot_bytes(&snap[..snap.len() - 1]).is_err());
    let mut lying_count = snap.clone();
    lying_count[9] = 2; // claims 2 entries, carries 1
    assert!(WotsLeafPinSet::from_snapshot_bytes(&lying_count).is_err());
    assert!(WotsLeafPinSet::from_snapshot_bytes_capped(&snap, 0).is_err()); // count > cap
}

// --- Attack 2: racing handles on one nonce -----------------------------------

#[test]
fn racing_burn_claims_exactly_one_wins() {
    let path = temp_store_path("race");
    SingleUseStore::create(&path).unwrap();
    let target = nonce(0x77);
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let p = path.clone();
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let store = SingleUseStore::open(&p).unwrap();
            b.wait();
            store.claim_burn_once(target)
        }));
    }
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(
        results.iter().filter(|r| r.is_ok()).count(),
        1,
        "{:?}",
        results
    );
    assert_eq!(results.iter().filter(|r| r.is_err()).count(), 1);

    // File intact and still enforcing after the race: replay refuses, fresh nonce works.
    let store = SingleUseStore::open(&path).unwrap();
    assert!(store.claim_burn_once(target).is_err());
    assert!(store.claim_burn_once(nonce(0x78)).is_ok());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn pin_claims_are_idempotent_only_for_the_same_digest() {
    let path = temp_store_path("pin");
    let store = SingleUseStore::create(&path).unwrap();
    let leaf = WotsLeafKey::new([0x42; 32], 3);
    let d1 = sha256(b"pin-1");
    assert!(store.claim_pin_digest(leaf, d1).is_ok());
    assert!(store.claim_pin_digest(leaf, d1).is_ok()); // crash-retry after sync
    assert!(store.claim_pin_digest(leaf, sha256(b"pin-2")).is_err()); // reuse attack
                                                                      // A fresh handle (new process lifetime) still sees the pin.
    let store2 = SingleUseStore::open(&path).unwrap();
    assert!(store2.claim_pin_digest(leaf, sha256(b"pin-2")).is_err());
    assert!(store2
        .claim_pin_digest(WotsLeafKey::new([0x42; 32], 4), d1)
        .is_ok());
    let _ = std::fs::remove_file(&path);
}

// --- Attack 3: corrupt / truncated WAL fails closed --------------------------

#[test]
fn bit_flipped_or_truncated_store_refuses_all_claims() {
    // Bit flip inside a record: tag mismatch must poison the next claim, not be skipped.
    let path = temp_store_path("flip");
    let store = SingleUseStore::create(&path).unwrap();
    assert!(store.claim_burn_once(nonce(0x21)).is_ok());
    drop(store);
    let mut bytes = std::fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    std::fs::write(&path, &bytes).unwrap();
    assert!(SingleUseStore::open(&path).is_err());
    let _ = std::fs::remove_file(&path);

    // Truncation mid-record (torn write): refuse rather than resurrect the nonce as free.
    let path = temp_store_path("trunc");
    let store = SingleUseStore::create(&path).unwrap();
    assert!(store.claim_burn_once(nonce(0x22)).is_ok());
    drop(store);
    let bytes = std::fs::read(&path).unwrap();
    std::fs::write(&path, &bytes[..bytes.len() - 5]).unwrap();
    let store = SingleUseStore::open(&path);
    assert!(store.is_err());
    let _ = std::fs::remove_file(&path);

    // Pre-existing empty file is not silently reinitialized over lost state.
    let path = temp_store_path("empty");
    std::fs::write(&path, b"").unwrap();
    assert!(SingleUseStore::open(&path).is_err());
    let _ = std::fs::remove_file(&path);
}

// --- Attack 4: WOTS+ leaf reuse through the signer (#623) --------------------

#[test]
fn signer_refuses_two_digests_at_one_leaf_and_skips_burned_leaves() {
    let seed = sha256(b"sr1-attack-seed");
    let d1 = sha256(b"msg-1");
    let d2 = sha256(b"msg-2");

    let mut kp = HashMerkleKeypair::from_seed(seed, 2).unwrap(); // 4 leaves
    let root = kp.root();
    let sig = kp.sign_at_leaf(0, &d1).unwrap();
    assert!(verify_hash_merkle_signature(&root, &d1, &sig));
    // The one-time-key reuse attack: same leaf, second digest.
    assert!(kp.sign_at_leaf(0, &d2).is_err());
    // Same digest re-signs idempotently and deterministically (crash-retry safe).
    assert_eq!(kp.sign_at_leaf(0, &d1).unwrap().to_bytes(), sig.to_bytes());
    // sign_next must skip leaf 0 (burned for d1), never sign d2 there.
    let next = kp.sign_next(&d2).unwrap();
    assert_eq!(next.leaf_index, 1);
    assert!(verify_hash_merkle_signature(&root, &d2, &next));
    assert_eq!(kp.next_leaf(), 2);
}

#[test]
fn resumed_cursor_floor_refuses_every_below_floor_leaf() {
    let seed = sha256(b"sr1-resume-seed");
    let d = sha256(b"resumed-msg");

    let mut kp = HashMerkleKeypair::from_seed_with_next_leaf(seed, 2, 2).unwrap();
    assert_eq!(kp.next_leaf(), 2);
    assert!(kp.sign_at_leaf(0, &d).is_err()); // consumed before the crash/resume
    assert!(kp.sign_at_leaf(1, &d).is_err());
    let sig = kp.sign_next(&d).unwrap();
    assert_eq!(sig.leaf_index, 2);
    assert_eq!(kp.next_leaf(), 3);

    // A cursor past the tree, or exactly at exhaustion, is handled fail-closed.
    assert!(HashMerkleKeypair::from_seed_with_next_leaf(seed, 2, 5).is_err());
    let mut done = HashMerkleKeypair::from_seed_with_next_leaf(seed, 2, 4).unwrap();
    assert!(done.sign_next(&d).is_err());
    assert!(done.sign_at_leaf(3, &d).is_err()); // below floor, not "last leaf free"
}

#[test]
fn racing_threads_cannot_split_one_leaf_between_two_digests() {
    let kp = Arc::new(HashMerkleKeypair::from_seed(sha256(b"sr1-race-seed"), 2).unwrap());
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for tag in [b"race-a".as_slice(), b"race-b".as_slice()] {
        let kp = Arc::clone(&kp);
        let b = Arc::clone(&barrier);
        let digest = sha256(tag);
        handles.push(std::thread::spawn(move || {
            b.wait();
            kp.sign_at_leaf(0, &digest).map(|s| s.leaf_index)
        }));
    }
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(
        results.iter().filter(|r| r.is_ok()).count(),
        1,
        "{:?}",
        results
    );
    assert_eq!(results.iter().filter(|r| r.is_err()).count(), 1);
}

// --- Alexis cases 1, 2, 3, 7 (PR #703 review) --------------------------------

fn issuer_pk(byte: u8) -> [u8; 33] {
    let mut pk = [byte; 33];
    pk[0] = 0x02;
    pk
}

#[test]
fn alexis1_registry_is_one_per_issuer_key_not_per_nonce_file() {
    // Registry identity/path derive from the issuer pubkey only, so the same issuer
    // signing with a copied nonce file at any path still lands on the one registry.
    let dir = std::env::temp_dir();
    let pk = issuer_pk(0x51);
    let p1 = SingleUseStore::issuer_registry_path(&dir, &pk);
    let p2 = SingleUseStore::issuer_registry_path(&dir, &pk);
    assert_eq!(p1, p2);
    assert_ne!(
        p1,
        SingleUseStore::issuer_registry_path(&dir, &issuer_pk(0x52))
    );

    // A registry bound to issuer A refuses issuer B, and an unbound registry refuses
    // issuer use entirely: a copied nonce cannot be burned into a fresh wrong registry.
    let path = temp_store_path("alexis1");
    let store = SingleUseStore::create_for_issuer(&path, pk).unwrap();
    assert!(store.claim_burn_once(nonce(0x61)).is_ok());
    assert!(SingleUseStore::open_for_issuer(&path, issuer_pk(0x52)).is_err());
    let same = SingleUseStore::open_for_issuer(&path, pk).unwrap();
    assert!(same.claim_burn_once(nonce(0x61)).is_err()); // copied-nonce replay refused
    let _ = std::fs::remove_file(&path);

    let unbound = temp_store_path("alexis1u");
    SingleUseStore::create(&unbound).unwrap();
    assert!(SingleUseStore::open_for_issuer(&unbound, pk).is_err());
    let _ = std::fs::remove_file(&unbound);
}

#[test]
fn alexis2_missing_registry_is_an_error_and_is_never_recreated_empty() {
    // Missing file: open refuses; only explicit create makes a registry.
    let path = temp_store_path("alexis2");
    assert!(SingleUseStore::open(&path).is_err());
    assert!(!path.exists(), "failed open must not create the registry");

    // Deleted after open: the already-open handle must not recreate it empty and
    // resurrect the burned nonce.
    let store = SingleUseStore::create(&path).unwrap();
    assert!(store.claim_burn_once(nonce(0x62)).is_ok());
    std::fs::remove_file(&path).unwrap();
    assert!(store.claim_burn_once(nonce(0x62)).is_err());
    assert!(!path.exists(), "claim must not recreate a missing registry");

    // Deleted and replaced with a fresh valid empty store: prefix check refuses.
    let path = temp_store_path("alexis2b");
    let store = SingleUseStore::create(&path).unwrap();
    assert!(store.claim_burn_once(nonce(0x63)).is_ok());
    let saved = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    SingleUseStore::create(&path).unwrap(); // attacker's empty replacement
    assert!(store.claim_burn_once(nonce(0x63)).is_err());
    std::fs::write(&path, &saved).unwrap();
    assert!(store.claim_burn_once(nonce(0x63)).is_err()); // still burned in the real file
    let _ = std::fs::remove_file(&path);
}

#[test]
fn alexis3_k_and_n_minus_k_are_one_burn_x_coordinate_only() {
    let mut r = [0u8; 33];
    r[0] = 0x02;
    r[1..].copy_from_slice(&[0x64; 32]);
    let mut neg_r = r;
    neg_r[0] = 0x03; // -R = (n-k)*G: same x, opposite sign
    let a = NoncePoint33::from_array(r).unwrap();
    let b = NoncePoint33::from_array(neg_r).unwrap();
    assert_eq!(a, b);
    assert_eq!(a.x_bytes(), b.x_bytes());

    let path = temp_store_path("alexis3");
    let store = SingleUseStore::create(&path).unwrap();
    assert!(store.claim_burn_once(a).is_ok());
    assert!(store.claim_burn_once(b).is_err()); // n-k replay refused, no second signature
    let _ = std::fs::remove_file(&path);
}

#[test]
fn alexis7_stale_lockfile_does_not_block_and_hardlinked_alias_shares_one_lock() {
    // Stale path-named lockfile (the old design's artifact) must be ignored.
    let path = temp_store_path("alexis7");
    let store = SingleUseStore::create(&path).unwrap();
    let mut lock = path.clone().into_os_string();
    lock.push(".lock");
    let lock = PathBuf::from(lock);
    std::fs::write(&lock, b"pid=999999 stale").unwrap();
    assert!(store.claim_burn_once(nonce(0x65)).is_ok());
    let _ = std::fs::remove_file(&lock);

    // Hard-link alias: a second name for the same file shares the OS lock and the
    // burn set, so racing claims through two names still admit exactly one burn.
    let alias = temp_store_path("alexis7alias");
    let _ = std::fs::remove_file(&alias);
    if std::fs::hard_link(&path, &alias).is_ok() {
        let via_alias = SingleUseStore::open(&alias).unwrap();
        assert!(via_alias.claim_burn_once(nonce(0x65)).is_err()); // same underlying file
        let target = nonce(0x66);
        let barrier = Arc::new(Barrier::new(2));
        let mut handles = Vec::new();
        for p in [path.clone(), alias.clone()] {
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let s = SingleUseStore::open(&p).unwrap();
                b.wait();
                s.claim_burn_once(target)
            }));
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1, "{:?}", results);
        assert_eq!(results.iter().filter(|r| r.is_err()).count(), 1);
        let _ = std::fs::remove_file(&alias);
    }
    let _ = std::fs::remove_file(&path);
}

// --- PR #714 bypass cases from the #703 review, on the OS file-lock design ---
// Ported onto the SR-1 design agreed on #702: the lock is `File::try_lock` on
// the store file itself, never a manual `<path>.lock` file. Cases that assumed
// a path-named lockfile are expressed here as their OS-lock equivalents: a
// stale `.lock` file is inert, a genuinely OS-locked store fails closed, and
// symlink/hard-link aliases share the one lock and claim set.

#[test]
fn bypass714_racing_pin_claims_two_digests_exactly_one_wins() {
    // The pin analogue of the burn race: two handles racing different digests
    // at one leaf under the OS lock admit exactly one pin.
    let path = temp_store_path("b714pinrace");
    SingleUseStore::create(&path).unwrap();
    let leaf = WotsLeafKey::new([0x42; 32], 0);
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for tag in [b"b714-a".as_slice(), b"b714-b".as_slice()] {
        let p = path.clone();
        let b = Arc::clone(&barrier);
        let digest = sha256(tag);
        handles.push(std::thread::spawn(move || {
            let store = SingleUseStore::open(&p).unwrap();
            b.wait();
            store.claim_pin_digest(leaf, digest)
        }));
    }
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(
        results.iter().filter(|r| r.is_ok()).count(),
        1,
        "{:?}",
        results
    );
    assert_eq!(results.iter().filter(|r| r.is_err()).count(), 1);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn bypass714_is_nonce_burned_is_read_only_x_only_and_fail_closed() {
    // SR-2's read-only probe must never itself burn (no check-then-burn side
    // effect), must see R and -R as the one burn, and must fail closed once
    // the registry is gone instead of reporting the nonce as free.
    let path = temp_store_path("b714probe");
    let store = SingleUseStore::create(&path).unwrap();
    let target = nonce(0x71);
    assert!(!store.is_nonce_burned(target).unwrap());
    assert!(!store.is_nonce_burned(target).unwrap());
    assert!(store.claim_burn_once(target).is_ok(), "probe must not burn");
    assert!(store.is_nonce_burned(target).unwrap());

    let mut neg = *target.as_bytes();
    neg[0] = 0x03;
    let neg = NoncePoint33::from_array(neg).unwrap();
    assert!(store.is_nonce_burned(neg).unwrap(), "-R is the same burn");

    std::fs::remove_file(&path).unwrap();
    assert!(store.is_nonce_burned(target).is_err(), "missing registry fails closed");
    assert!(!path.exists(), "probe must not recreate a missing registry");
}

#[test]
fn bypass714_symlink_alias_shares_the_one_os_lock_and_claim_set() {
    // Alexis-7 covered hard links; the store doc promises the same for
    // symlinks, because the OS lock is on the file, not on a path name.
    let path = temp_store_path("b714symlink");
    let store = SingleUseStore::create(&path).unwrap();
    assert!(store.claim_burn_once(nonce(0x72)).is_ok());
    drop(store);

    let alias = temp_store_path("b714symalias");
    let _ = std::fs::remove_file(&alias);
    #[cfg(unix)]
    let linked = std::os::unix::fs::symlink(&path, &alias).is_ok();
    #[cfg(windows)]
    let linked = std::os::windows::fs::symlink_file(&path, &alias).is_ok();
    #[cfg(not(any(unix, windows)))]
    let linked = false;
    if linked {
        let via_alias = SingleUseStore::open(&alias).unwrap();
        assert!(via_alias.claim_burn_once(nonce(0x72)).is_err());
        assert!(via_alias.claim_burn_once(nonce(0x73)).is_ok());
        let via_orig = SingleUseStore::open(&path).unwrap();
        assert!(via_orig.is_nonce_burned(nonce(0x73)).unwrap());
        let _ = std::fs::remove_file(&alias);
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn bypass714_os_locked_store_fails_closed_while_stale_dotlock_is_inert() {
    // Manual-lockfile expectations do not transfer: a `<path>.lock` file
    // neither grants nor blocks anything. What blocks is a real OS lock held
    // on the store file, and then claims fail closed rather than proceeding
    // unlocked.
    let path = temp_store_path("b714oslock");
    let store = SingleUseStore::create(&path).unwrap();
    let mut lock = path.clone().into_os_string();
    lock.push(".lock");
    let lock = PathBuf::from(lock);
    std::fs::write(&lock, b"pid=999999 stale").unwrap();
    let leaf = WotsLeafKey::new([0x42; 32], 1);
    assert!(store.claim_pin_digest(leaf, sha256(b"b714-pin")).is_ok());
    let _ = std::fs::remove_file(&lock);

    let held = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    held.try_lock().unwrap();
    assert!(
        store.claim_burn_once(nonce(0x74)).is_err(),
        "claim under a foreign OS lock must fail closed, not slip through"
    );
    drop(held);
    assert!(store.claim_burn_once(nonce(0x74)).is_ok());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn bypass714_replaced_store_refuses_pin_claims_from_a_stale_handle() {
    // Alexis-2 covered burns from a stale handle after delete-and-replace;
    // pin claims must fail the same verified-prefix check, or a replaced
    // empty registry would let a stale handle pin a second digest.
    let path = temp_store_path("b714replace");
    let store = SingleUseStore::create(&path).unwrap();
    let leaf = WotsLeafKey::new([0x42; 32], 2);
    let d1 = sha256(b"b714-d1");
    assert!(store.claim_pin_digest(leaf, d1).is_ok());
    let saved = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    SingleUseStore::create(&path).unwrap(); // attacker's empty replacement
    assert!(store.claim_pin_digest(leaf, sha256(b"b714-d2")).is_err());
    assert!(store.claim_pin_digest(leaf, d1).is_err(), "prefix check precedes idempotence");
    std::fs::write(&path, &saved).unwrap();
    assert!(store.claim_pin_digest(leaf, d1).is_ok());
    assert!(store.claim_pin_digest(leaf, sha256(b"b714-d2")).is_err());
    let _ = std::fs::remove_file(&path);
}
