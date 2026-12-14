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
use std::io::Write;
use std::path::Path;

use crate::keccak::{sha3_256, shake256};
use crate::secp256k1::fill_os_random;
use crate::zeroize::{ct_eq_bytes, zeroize_bytes, SecretBytes};

pub const WALLET_FILE_MAGIC: [u8; 4] = *b"MCW1";
pub const WALLET_FILE_VERSION: u8 = 1;
pub const DEFAULT_KDF_ROUNDS: u32 = 100_000;
/// Upper bound on KDF iterations accepted when decrypting untrusted `.mcw` files (CPU DoS guard).
pub const MAX_KDF_ROUNDS: u32 = 5_000_000;
/// Upper bound on `.mcw` payload bytes accepted from disk or HTTP backup/restore requests.
pub const MAX_WALLET_FILE_BYTES: usize = 64 * 1024;
/// Minimum passphrase length enforced for new UI/API encrypted backups.
pub const MIN_BACKUP_PASSPHRASE_LEN: usize = 8;

const SEED_BECH32_ALPHABET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const RECOVERY_CODE_HRP: &str = "mscseed";
const RECOVERY_CODE_VERSION: u8 = 1;
const RECOVERY_CODE_DOMAIN: &[u8] = b"Mastercoin:ShieldedSeed:v1:";
const SEED_FP_DOMAIN: &[u8] = b"Mastercoin:ShieldedSeedFP:v1:";

/// Decrypted wallet seed + configuration loaded from an encrypted wallet file.
pub struct StoredWalletSeed {
    pub seed: SecretBytes<32>,
    pub pool_addr: String,
}

fn read_os_random_16() -> [u8; 16] {
    let mut buf = [0u8; 16];
    fill_os_random(&mut buf);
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
    let mac = sha3_256(&buf);
    zeroize_bytes(&mut buf);
    mac
}

/// Encrypt `(seed, pool_addr)` with `passphrase` into authenticated `MCW1` binary bytes.
pub fn encrypt_wallet_bytes(
    seed: &[u8; 32],
    pool_addr: &str,
    passphrase: &str,
    kdf_rounds: u32,
) -> Result<Vec<u8>, String> {
    if passphrase.is_empty() {
        return Err("passphrase must be non-empty".to_string());
    }
    if kdf_rounds == 0 || kdf_rounds > MAX_KDF_ROUNDS {
        return Err(format!(
            "kdf_rounds must be in 1..={MAX_KDF_ROUNDS}"
        ));
    }
    let addr_bytes = pool_addr.as_bytes();
    if addr_bytes.len() > 4096 {
        return Err("pool_addr too long".to_string());
    }

    let salt = read_os_random_16();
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
    Ok(file_bytes)
}

/// Decrypt authenticated `MCW1` binary bytes using `passphrase`.
pub fn decrypt_wallet_bytes(data: &[u8], passphrase: &str) -> Result<StoredWalletSeed, String> {
    if data.len() > MAX_WALLET_FILE_BYTES {
        return Err(format!(
            "wallet file exceeds maximum size ({MAX_WALLET_FILE_BYTES} bytes)"
        ));
    }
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
    if rounds == 0 || rounds > MAX_KDF_ROUNDS {
        return Err(format!(
            "unsupported wallet KDF rounds {rounds} (must be 1..={MAX_KDF_ROUNDS})"
        ));
    }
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
    let pool_addr = match String::from_utf8(pt[34..34 + addr_len].to_vec()) {
        Ok(s) => s,
        Err(_) => {
            zeroize_bytes(&mut seed_arr);
            zeroize_bytes(&mut pt);
            return Err("invalid utf8 pool_addr".to_string());
        }
    };
    zeroize_bytes(&mut pt);

    Ok(StoredWalletSeed {
        seed: SecretBytes::new(seed_arr),
        pool_addr,
    })
}

/// Flush the parent directory metadata after atomic file creation/rename on POSIX filesystems.
fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        if let Ok(dir_file) = fs::File::open(parent) {
            let _ = dir_file.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Encrypt `(seed, pool_addr)` with `passphrase` and write atomically to `path` (`0600` perms,
/// unique CSPRNG temp filename, file `sync_all`, atomic rename, and POSIX parent-dir `fsync`).
pub fn save_encrypted_wallet(
    path: &Path,
    seed: &[u8; 32],
    pool_addr: &str,
    passphrase: &str,
    kdf_rounds: u32,
) -> Result<(), String> {
    let file_bytes = encrypt_wallet_bytes(seed, pool_addr, passphrase, kdf_rounds)?;

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create wallet dir {}: {e}", parent.display()))?;
        }
    }

    let nonce = u64::from_le_bytes(read_os_random_16()[..8].try_into().unwrap());
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}.{:016x}", std::process::id(), nonce));
    let tmp_path = std::path::PathBuf::from(tmp_os);

    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp_path)
        .map_err(|e| format!("open {}: {e}", tmp_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = f.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(f);
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("chmod 0600 {}: {e}", tmp_path.display()));
        }
    }
    if let Err(e) = f.write_all(&file_bytes).and_then(|_| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("write {}: {e}", tmp_path.display()));
    }
    drop(f);

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("rename wallet file: {e}"));
    }
    sync_parent_dir(path);
    Ok(())
}

/// Decrypt and load an encrypted wallet file (`MCW1`) using `passphrase`.
pub fn load_encrypted_wallet(path: &Path, passphrase: &str) -> Result<StoredWalletSeed, String> {
    let meta = fs::metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.len() > MAX_WALLET_FILE_BYTES as u64 {
        return Err(format!(
            "wallet file exceeds maximum size ({MAX_WALLET_FILE_BYTES} bytes)"
        ));
    }
    let data = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    decrypt_wallet_bytes(&data, passphrase)
}

/// Compute a non-secret 16-hex-char fingerprint for a 32-byte shielded root seed so users can
/// verify a backup matches their active wallet without exposing key material.
pub fn seed_fingerprint_hex(seed: &[u8; 32]) -> String {
    let mut pre = [0u8; 29 + 32];
    pre[..29].copy_from_slice(SEED_FP_DOMAIN);
    pre[29..].copy_from_slice(seed);
    let h = crate::sha256::sha256(&pre);
    zeroize_bytes(&mut pre);
    let mut out = String::with_capacity(16);
    for b in &h[..8] {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn recovery_code_checksum(payload: &[u8]) -> [u8; 4] {
    let mut pre = Vec::with_capacity(RECOVERY_CODE_DOMAIN.len() + payload.len());
    pre.extend_from_slice(RECOVERY_CODE_DOMAIN);
    pre.extend_from_slice(payload);
    let h1 = crate::sha256::sha256(&pre);
    let h2 = crate::sha256::sha256(&h1);
    zeroize_bytes(&mut pre);
    [h2[0], h2[1], h2[2], h2[3]]
}

/// Encode a 32-byte deterministic shielded wallet seed as a single typo-resistant checksummed
/// `mscseed1...` recovery code (Bech32 alphabet + 4-byte double-SHA-256 checksum).
pub fn encode_recovery_code(seed: &[u8; 32]) -> String {
    let mut wire = [0u8; 1 + 32 + 4];
    wire[0] = RECOVERY_CODE_VERSION;
    wire[1..33].copy_from_slice(seed);
    let cksum = recovery_code_checksum(&wire[..33]);
    wire[33..37].copy_from_slice(&cksum);

    let mut out = String::with_capacity(RECOVERY_CODE_HRP.len() + 1 + 60);
    out.push_str(RECOVERY_CODE_HRP);
    out.push('1');
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in &wire {
        acc = (acc << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(SEED_BECH32_ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(SEED_BECH32_ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
    }
    zeroize_bytes(&mut wire);
    out
}

/// Decode and checksum-verify a `mscseed1...` shielded wallet recovery code.
pub fn decode_recovery_code(raw: &str) -> Result<SecretBytes<32>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("invalid recovery code length".to_string());
    }
    let has_lower = trimmed.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = trimmed.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err("recovery code must not mix uppercase and lowercase".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    let Some(data) = lower.strip_prefix("mscseed1") else {
        return Err("recovery code must start with 'mscseed1'".to_string());
    };
    if data.is_empty() {
        return Err("recovery code payload is empty".to_string());
    }

    let mut rev = [-1i8; 128];
    for (i, &c) in SEED_BECH32_ALPHABET.iter().enumerate() {
        rev[c as usize] = i as i8;
    }
    let mut wire = Vec::with_capacity((data.len() * 5) / 8);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for b in data.bytes() {
        if b >= 128 || rev[b as usize] < 0 {
            zeroize_bytes(&mut wire);
            return Err("invalid character in recovery code".to_string());
        }
        acc = (acc << 5) | (rev[b as usize] as u32);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            wire.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits >= 5 || (acc & ((1u32 << bits) - 1)) != 0 {
        zeroize_bytes(&mut wire);
        return Err("non-canonical trailing padding in recovery code".to_string());
    }
    if wire.len() != 37 {
        zeroize_bytes(&mut wire);
        return Err("recovery code has invalid payload length".to_string());
    }
    if wire[0] != RECOVERY_CODE_VERSION {
        zeroize_bytes(&mut wire);
        return Err("unsupported recovery code version".to_string());
    }
    let expected = recovery_code_checksum(&wire[..33]);
    if !ct_eq_bytes(&wire[33..37], &expected) {
        zeroize_bytes(&mut wire);
        return Err("recovery code checksum mismatch (check for typos)".to_string());
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&wire[1..33]);
    zeroize_bytes(&mut wire);
    Ok(SecretBytes::new(seed))
}

/// Standard RFC 4648 Base64 encoder (zero external deps).
pub fn encode_base64(raw: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((raw.len() + 2) / 3) * 4);
    let mut i = 0;
    while i < raw.len() {
        let b0 = raw[i] as u32;
        let b1 = if i + 1 < raw.len() { raw[i + 1] as u32 } else { 0 };
        let b2 = if i + 2 < raw.len() { raw[i + 2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if i + 1 < raw.len() {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < raw.len() {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

/// Strict RFC 4648 Base64 decoder with upper bound (zero external deps).
pub fn decode_base64(input: &str, max_decoded_bytes: usize) -> Result<Vec<u8>, String> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() || cleaned.len() % 4 != 0 {
        return Err("invalid base64 length".to_string());
    }
    let max_out = (cleaned.len() / 4) * 3;
    if max_out > max_decoded_bytes + 3 {
        return Err("base64 payload exceeds maximum allowed size".to_string());
    }
    fn val(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(max_out);
    for (chunk_idx, chunk) in cleaned.chunks_exact(4).enumerate() {
        let is_last = (chunk_idx + 1) * 4 == cleaned.len();
        let c0 = val(chunk[0]).ok_or_else(|| "invalid base64 character".to_string())?;
        let c1 = val(chunk[1]).ok_or_else(|| "invalid base64 character".to_string())?;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err("invalid base64 padding".to_string());
            }
            if (c1 & 0x0f) != 0 {
                return Err("non-canonical base64 padding bits".to_string());
            }
            out.push(((c0 << 2) | (c1 >> 4)) as u8);
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err("invalid base64 padding".to_string());
            }
            let c2 = val(chunk[2]).ok_or_else(|| "invalid base64 character".to_string())?;
            if (c2 & 0x03) != 0 {
                return Err("non-canonical base64 padding bits".to_string());
            }
            out.push(((c0 << 2) | (c1 >> 4)) as u8);
            out.push((((c1 & 0x0f) << 4) | (c2 >> 2)) as u8);
        } else {
            let c2 = val(chunk[2]).ok_or_else(|| "invalid base64 character".to_string())?;
            let c3 = val(chunk[3]).ok_or_else(|| "invalid base64 character".to_string())?;
            out.push(((c0 << 2) | (c1 >> 4)) as u8);
            out.push((((c1 & 0x0f) << 4) | (c2 >> 2)) as u8);
            out.push((((c2 & 0x03) << 6) | c3) as u8);
        }
    }
    if out.len() > max_decoded_bytes {
        return Err("decoded base64 payload exceeds maximum allowed size".to_string());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcw1_bytes_roundtrip_and_rejects_wrong_passphrase_tamper_and_dos_rounds() {
        let seed = [0x42u8; 32];
        let raw = encrypt_wallet_bytes(&seed, "127.0.0.1:18700", "correct-horse-battery", 1_000)
            .unwrap();
        assert_eq!(&raw[0..4], b"MCW1");

        let loaded = decrypt_wallet_bytes(&raw, "correct-horse-battery").unwrap();
        assert_eq!(loaded.seed.as_bytes(), &seed);
        assert_eq!(loaded.pool_addr, "127.0.0.1:18700");

        assert!(decrypt_wallet_bytes(&raw, "wrong-passphrase").is_err());

        let mut tampered = raw.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(decrypt_wallet_bytes(&tampered, "correct-horse-battery").is_err());

        // Hostile kdf_rounds = u32::MAX must fail immediately without hanging
        let mut dos = raw.clone();
        dos[5..9].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(decrypt_wallet_bytes(&dos, "correct-horse-battery").is_err());
    }

    #[test]
    fn recovery_code_roundtrip_checksum_and_fingerprint() {
        let mut seed = [0u8; 32];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        let code = encode_recovery_code(&seed);
        assert!(code.starts_with("mscseed1"));
        assert_eq!(code.len(), 68);

        let dec = decode_recovery_code(&code).unwrap();
        assert_eq!(dec.as_bytes(), &seed);
        let dec_upper = decode_recovery_code(&code.to_ascii_uppercase()).unwrap();
        assert_eq!(dec_upper.as_bytes(), &seed);

        // Single-char typo rejected
        let mut typo = code.clone().into_bytes();
        let idx = typo.len() - 1;
        typo[idx] = if typo[idx] == b'q' { b'p' } else { b'q' };
        assert!(decode_recovery_code(&String::from_utf8(typo).unwrap()).is_err());

        // Mixed-case & wrong prefix rejected
        assert!(decode_recovery_code(&code.replacen("mscseed1", "Mscseed1", 1)).is_err());
        assert!(decode_recovery_code(&code.replacen("mscseed1", "msc1", 1)).is_err());

        let fp1 = seed_fingerprint_hex(&seed);
        let fp2 = seed_fingerprint_hex(&seed);
        assert_eq!(fp1.len(), 16);
        assert_eq!(fp1, fp2);
        assert_ne!(fp1, seed_fingerprint_hex(&[0x99u8; 32]));
    }

    #[test]
    fn base64_roundtrip_and_rejects_malformed() {
        for payload in [
            b"M".as_slice(),
            b"MC".as_slice(),
            b"MCW".as_slice(),
            b"MCW1-test-payload-0123456789".as_slice(),
        ] {
            let enc = encode_base64(payload);
            let dec = decode_base64(&enc, 1024).unwrap();
            assert_eq!(dec, payload);
        }
        assert!(decode_base64("", 1024).is_err());
        assert!(decode_base64("abc", 1024).is_err());
        assert!(decode_base64("!!!!", 1024).is_err());
        assert!(decode_base64("QUFB", 2).is_err());
    }

    #[test]
    fn save_encrypted_wallet_atomic_overwrite_leaves_no_temp_files_and_sets_0600() {
        let dir = std::env::temp_dir().join(format!(
            "mcw_atomic_test_{}_{}",
            std::process::id(),
            u64::from_le_bytes(read_os_random_16()[..8].try_into().unwrap())
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let wpath = dir.join("wallet.mcw");

        let seed1 = [0x11u8; 32];
        let seed2 = [0x22u8; 32];
        save_encrypted_wallet(&wpath, &seed1, "127.0.0.1:18700", "correct-horse-1", 1_000).unwrap();
        save_encrypted_wallet(&wpath, &seed2, "127.0.0.1:18701", "correct-horse-2", 1_000).unwrap();

        let loaded = load_encrypted_wallet(&wpath, "correct-horse-2").unwrap();
        assert_eq!(loaded.seed.as_bytes(), &seed2);
        assert_eq!(loaded.pool_addr, "127.0.0.1:18701");

        // Zero leftover .tmp.* files in directory
        let entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(entries, vec!["wallet.mcw".to_string()]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&wpath).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "wallet file must have strict 0600 permissions");
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
