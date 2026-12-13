//! Encrypted on-disk shielded wallet persistence & deterministic recovery (`wallet_store.rs`).
//!
//! File format (`MCW1`):
//!   `magic ("MCW1", 4 B) || version (1 B = 1) || kdf_rounds (u32 BE, 4 B) || salt (16 B) || mac (32 B) || ciphertext`
//!
//! - Key derivation: iterated domain-separated SHA3-256 (`kdf_rounds`, default 100,000)
//!   deriving independent 32-byte encryption and MAC keys.
//! - Authenticated encryption: SHAKE-256 keystream XOR + constant-time SHA3-256 MAC over
//!   `(magic || version || kdf_rounds || salt || ciphertext)`.
//! - Atomic persistence: writes to `<path>.tmp` with `0600` Unix permissions, calls
//!   `sync_all()`, and atomically renames over `<path>`.
//! - All derived keys and plaintext seed buffers are scrubbed with volatile `zeroize_bytes`.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use crate::keccak::{sha3_256, shake256};
use crate::zeroize::{ct_eq_bytes, zeroize_bytes, SecretBytes};

pub const WALLET_FILE_MAGIC: [u8; 4] = *b"MCW1";
pub const WALLET_FILE_VERSION: u8 = 1;
pub const DEFAULT_KDF_ROUNDS: u32 = 100_000;

/// Decrypted wallet seed + configuration loaded from an encrypted wallet file.
pub struct StoredWalletSeed {
    pub seed: SecretBytes<32>,
    pub pool_addr: String,
}

fn read_urandom_16() -> [u8; 16] {
    use std::fs::File;
    let mut f = File::open("/dev/urandom").expect("open /dev/urandom");
    let mut buf = [0u8; 16];
    f.read_exact(&mut buf).expect("read /dev/urandom");
    buf
}

fn derive_keys(passphrase: &[u8], salt: &[u8; 16], rounds: u32) -> ([u8; 32], [u8; 32]) {
    let mut state_in = Vec::with_capacity(32 + 16 + passphrase.len());
    state_in.extend_from_slice(b"Mastercoin:WalletKDF:v1");
    state_in.extend_from_slice(salt);
    state_in.extend_from_slice(passphrase);
    let mut cur = sha3_256(&state_in);
    zeroize_bytes(&mut state_in);

    let iters = rounds.max(1);
    let mut step = [0u8; 32 + 16 + 4];
    for i in 0..iters {
        step[0..32].copy_from_slice(&cur);
        step[32..48].copy_from_slice(salt);
        step[48..52].copy_from_slice(&i.to_be_bytes());
        cur = sha3_256(&step);
    }
    zeroize_bytes(&mut step);

    let mut enc_in = [0u8; 32 + 4];
    enc_in[0..32].copy_from_slice(&cur);
    enc_in[32..36].copy_from_slice(b"ENC1");
    let enc_key = sha3_256(&enc_in);

    let mut mac_in = [0u8; 32 + 4];
    mac_in[0..32].copy_from_slice(&cur);
    mac_in[32..36].copy_from_slice(b"MAC1");
    let mac_key = sha3_256(&mac_in);

    zeroize_bytes(&mut cur);
    zeroize_bytes(&mut enc_in);
    zeroize_bytes(&mut mac_in);
    (enc_key, mac_key)
}

fn compute_wallet_mac(
    mac_key: &[u8; 32],
    version: u8,
    rounds: u32,
    salt: &[u8; 16],
    ct: &[u8],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(32 + 4 + 1 + 4 + 16 + ct.len());
    buf.extend_from_slice(mac_key);
    buf.extend_from_slice(&WALLET_FILE_MAGIC);
    buf.push(version);
    buf.extend_from_slice(&rounds.to_be_bytes());
    buf.extend_from_slice(salt);
    buf.extend_from_slice(ct);
    sha3_256(&buf)
}

/// Encrypt `(seed, pool_addr)` with `passphrase` and write atomically to `path` (`0600` perms).
pub fn save_encrypted_wallet(
    path: &Path,
    seed: &[u8; 32],
    pool_addr: &str,
    passphrase: &str,
    kdf_rounds: u32,
) -> Result<(), String> {
    if passphrase.is_empty() {
        return Err("passphrase must be non-empty".to_string());
    }
    let addr_bytes = pool_addr.as_bytes();
    if addr_bytes.len() > 4096 {
        return Err("pool_addr too long".to_string());
    }

    let salt = read_urandom_16();
    let (mut enc_key, mut mac_key) = derive_keys(passphrase.as_bytes(), &salt, kdf_rounds);

    let mut pt = Vec::with_capacity(32 + 2 + addr_bytes.len());
    pt.extend_from_slice(seed);
    pt.extend_from_slice(&(addr_bytes.len() as u16).to_be_bytes());
    pt.extend_from_slice(addr_bytes);

    let mut ks_in = [0u8; 32 + 16];
    ks_in[0..32].copy_from_slice(&enc_key);
    ks_in[32..48].copy_from_slice(&salt);
    let mut keystream = shake256(&ks_in, pt.len());
    let mut ct = vec![0u8; pt.len()];
    for i in 0..pt.len() {
        ct[i] = pt[i] ^ keystream[i];
    }

    let mac = compute_wallet_mac(&mac_key, WALLET_FILE_VERSION, kdf_rounds, &salt, &ct);

    zeroize_bytes(&mut enc_key);
    zeroize_bytes(&mut mac_key);
    zeroize_bytes(&mut ks_in);
    zeroize_bytes(&mut keystream);
    zeroize_bytes(&mut pt);

    let mut file_bytes = Vec::with_capacity(4 + 1 + 4 + 16 + 32 + ct.len());
    file_bytes.extend_from_slice(&WALLET_FILE_MAGIC);
    file_bytes.push(WALLET_FILE_VERSION);
    file_bytes.extend_from_slice(&kdf_rounds.to_be_bytes());
    file_bytes.extend_from_slice(&salt);
    file_bytes.extend_from_slice(&mac);
    file_bytes.extend_from_slice(&ct);

    let tmp_path = path.with_extension("mcw.tmp");
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp_path)
        .map_err(|e| format!("open {}: {e}", tmp_path.display()))?;
    f.write_all(&file_bytes)
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("write {}: {e}", tmp_path.display()))?;
    drop(f);

    fs::rename(&tmp_path, path).map_err(|e| format!("rename wallet file: {e}"))?;
    Ok(())
}

/// Decrypt and load an encrypted wallet file (`MCW1`) using `passphrase`.
pub fn load_encrypted_wallet(path: &Path, passphrase: &str) -> Result<StoredWalletSeed, String> {
    let data = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    if data.len() < 4 + 1 + 4 + 16 + 32 + 34 {
        return Err("wallet file too short".to_string());
    }
    if data[0..4] != WALLET_FILE_MAGIC {
        return Err("invalid wallet file magic (expected MCW1)".to_string());
    }
    let version = data[4];
    if version != WALLET_FILE_VERSION {
        return Err(format!("unsupported wallet file version {version}"));
    }
    let rounds = u32::from_be_bytes(data[5..9].try_into().unwrap());
    let salt: [u8; 16] = data[9..25].try_into().unwrap();
    let mac_stored = &data[25..57];
    let ct = &data[57..];

    let (mut enc_key, mut mac_key) = derive_keys(passphrase.as_bytes(), &salt, rounds);
    let mac_expected = compute_wallet_mac(&mac_key, version, rounds, &salt, ct);
    let mac_ok = ct_eq_bytes(mac_stored, &mac_expected);
    zeroize_bytes(&mut mac_key);
    if !mac_ok {
        zeroize_bytes(&mut enc_key);
        return Err("wrong passphrase or corrupted wallet file (MAC mismatch)".to_string());
    }

    let mut ks_in = [0u8; 32 + 16];
    ks_in[0..32].copy_from_slice(&enc_key);
    ks_in[32..48].copy_from_slice(&salt);
    let mut keystream = shake256(&ks_in, ct.len());
    let mut pt = vec![0u8; ct.len()];
    for i in 0..ct.len() {
        pt[i] = ct[i] ^ keystream[i];
    }

    zeroize_bytes(&mut enc_key);
    zeroize_bytes(&mut ks_in);
    zeroize_bytes(&mut keystream);

    if pt.len() < 34 {
        zeroize_bytes(&mut pt);
        return Err("corrupted wallet plaintext".to_string());
    }
    let mut seed_arr = [0u8; 32];
    seed_arr.copy_from_slice(&pt[0..32]);
    let addr_len = u16::from_be_bytes(pt[32..34].try_into().unwrap()) as usize;
    if 34 + addr_len != pt.len() {
        zeroize_bytes(&mut seed_arr);
        zeroize_bytes(&mut pt);
        return Err("corrupted wallet pool_addr length".to_string());
    }
    let pool_addr = String::from_utf8(pt[34..34 + addr_len].to_vec())
        .map_err(|_| "invalid utf8 pool_addr")?;
    zeroize_bytes(&mut pt);

    Ok(StoredWalletSeed {
        seed: SecretBytes::new(seed_arr),
        pool_addr,
    })
}
