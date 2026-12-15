//! `mastercoin-mobile-ffi` — Zero-dependency `std`-only Rust C-ABI core for
//! Mastercoin Mobile (iOS XCFramework / Android JNI / Flutter `dart:ffi`).
//!
//! Wraps the audited Mastercoin Rust workspace crates (`mastercoin-wire`,
//! `mastercoin-tx`, `mastercoin-shielded`, `mastercoin-escrow`) behind a
//! panic-safe, UTF-8 JSON C-ABI (`include/mastercoin_mobile.h`) so iOS and
//! Android share 100% of Mastercoin's post-quantum cryptography, L1 Class C
//! rules, encrypted `MCW1` backups, and QSB zero-secret auditing without
//! rewriting a single cryptographic primitive in Dart, Swift, or Kotlin.

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Mutex, OnceLock};

use mastercoin_shielded::secp256k1::fill_os_random;
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::subaddress::{ShieldedSubaddress, SubaddressIndex, SubaddressWallet};
use mastercoin_shielded::wallet_daemon::{HybridShieldedAddress, ShieldedWallet};
use mastercoin_shielded::wallet_store::{
    decode_base64, decode_recovery_code, decrypt_wallet_bytes, encode_base64, encode_recovery_code,
    encrypt_wallet_bytes, seed_fingerprint_hex, DEFAULT_KDF_ROUNDS, MAX_WALLET_FILE_BYTES,
    MIN_BACKUP_PASSPHRASE_LEN,
};
use mastercoin_shielded::zeroize::{zeroize_bytes, SecretBytes};
use mastercoin_tx::{
    build_simple_send, BuildSimpleSendRequest, SecretKey, SpendingKind, UtxoInput,
};
use mastercoin_wire::hex;
use mastercoin_wire::{decode_qsb_address, Address, AddressKind, Network, OutPoint};

const ABI_VERSION: u32 = 1;
const MAX_FFI_INPUT_BYTES: usize = 256 * 1024;
const MAX_OPEN_SESSIONS: usize = 16;

struct MobileWalletSession {
    root_seed: SecretBytes<32>,
    wallet: ShieldedWallet,
}

static SESSIONS: OnceLock<Mutex<BTreeMap<u64, MobileWalletSession>>> = OnceLock::new();

fn sessions() -> &'static Mutex<BTreeMap<u64, MobileWalletSession>> {
    SESSIONS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn generate_session_handle() -> u64 {
    let mut buf = [0u8; 8];
    fill_os_random(&mut buf);
    // Keep handle within 52 bits (<= 2^52 - 1) so JSON parsers in Dart, JS,
    // Swift, and Kotlin never lose precision or overflow signed 64-bit ints.
    let mut id = u64::from_le_bytes(buf) & ((1u64 << 52) - 1);
    if id == 0 {
        id = 1;
    }
    id
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn err_json(msg: &str) -> String {
    format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(msg))
}

fn to_c_string(s: String) -> *mut c_char {
    let sanitized = if s.as_bytes().contains(&0) {
        s.replace('\0', "")
    } else {
        s
    };
    match CString::new(sanitized) {
        Ok(cs) => cs.into_raw(),
        Err(_) => CString::new(r#"{"ok":false,"error":"internal CString error"}"#)
            .unwrap()
            .into_raw(),
    }
}

fn read_c_str<'a>(ptr: *const c_char, label: &str) -> Result<&'a str, String> {
    if ptr.is_null() {
        return Err(format!("{label} pointer must not be null"));
    }
    // SAFETY: Caller passes a valid NUL-terminated C string per C-ABI contract.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    let bytes = cstr.to_bytes();
    if bytes.len() > MAX_FFI_INPUT_BYTES {
        return Err(format!(
            "{label} exceeds maximum size ({MAX_FFI_INPUT_BYTES} bytes)"
        ));
    }
    std::str::from_utf8(bytes).map_err(|_| format!("{label} must be valid UTF-8"))
}

fn ffi_guard<F>(f: F) -> *mut c_char
where
    F: FnOnce() -> Result<String, String>,
{
    let out = match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(json)) => json,
        Ok(Err(e)) => err_json(&e),
        Err(_) => err_json("internal panic prevented across FFI boundary"),
    };
    to_c_string(out)
}

// ---------------------------------------------------------------------------
// Minimal strict JSON object helpers (zero external deps, escape-aware)
// ---------------------------------------------------------------------------

fn find_json_key_value<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let bytes = json.as_bytes();
    let needle = format!(r#""{key}""#);
    let mut i = 0usize;
    let mut depth = 0i32;
    let mut in_str = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth -= 1;
                i += 1;
            }
            b'"' => {
                if depth == 1 && json[i..].starts_with(&needle) {
                    let after_key = &json[i + needle.len()..];
                    if let Some(after_colon) = after_key.trim_start().strip_prefix(':') {
                        return Some(after_colon.trim_start());
                    }
                }
                in_str = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

fn json_str(json: &str, key: &str) -> Option<String> {
    let val = find_json_key_value(json, key)?;
    if !val.starts_with('"') {
        return None;
    }
    let mut out = String::new();
    let mut chars = val[1..].chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'b' => out.push('\u{0008}'),
                'f' => out.push('\u{000C}'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let mut hex4 = String::with_capacity(4);
                    for _ in 0..4 {
                        hex4.push(chars.next()?);
                    }
                    let cp = u32::from_str_radix(&hex4, 16).ok()?;
                    out.push(char::from_u32(cp)?);
                }
                _ => return None,
            },
            c => out.push(c),
        }
    }
    None
}

fn json_u64(json: &str, key: &str) -> Option<u64> {
    let val = find_json_key_value(json, key)?;
    let digits: String = val.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    if let Some(next) = val[digits.len()..].chars().next() {
        if !matches!(next, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n') {
            return None;
        }
    }
    digits.parse::<u64>().ok()
}

fn json_bool(json: &str, key: &str) -> Option<bool> {
    let val = find_json_key_value(json, key)?;
    if val.starts_with("true") {
        let next = val[4..].chars().next();
        if next.map_or(true, |c| matches!(c, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n')) {
            return Some(true);
        }
    } else if val.starts_with("false") {
        let next = val[5..].chars().next();
        if next.map_or(true, |c| matches!(c, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n')) {
            return Some(false);
        }
    }
    None
}

fn validate_host_port(addr: &str, label: &str) -> Result<String, String> {
    let trimmed = addr.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.bytes().any(|b| b <= b' ' || b == 0x7f)
    {
        return Err(format!("invalid {label} (expected host:port)"));
    }
    let Some((host, port_str)) = trimmed.rsplit_once(':') else {
        return Err(format!("invalid {label} '{trimmed}' (expected host:port)"));
    };
    if host.is_empty() {
        return Err(format!("empty host in {label}"));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port in {label} '{trimmed}'"))?;
    if port == 0 {
        return Err(format!("port 0 is not allowed in {label}"));
    }
    Ok(trimmed.to_string())
}

fn is_onion_host_port(addr: &str) -> bool {
    let Some((host, _)) = addr.trim().rsplit_once(':') else {
        return false;
    };
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    clean.ends_with(".onion")
}

fn balances_json(w: &ShieldedWallet) -> String {
    let bals = w.balances();
    let entries: Vec<String> = bals
        .iter()
        .map(|(aid, amt)| format!(r#""{}":{}"#, aid, amt))
        .collect();
    format!("{{{}}}", entries.join(","))
}

// ---------------------------------------------------------------------------
// Core Rust implementations (also directly testable without unsafe CStr)
// ---------------------------------------------------------------------------

pub fn version_json() -> String {
    format!(
        r#"{{"ok":true,"abi_version":{},"crate_version":"{}","capabilities":["shielded_v1_msc1","subaddress_v2_msc1","mcw1_backup","mscseed1_recovery","l1_class_c_simple_send","gasless_sponsor_estimate","qsb_cloud_gpu_delegate","tor_socks5"]}}"#,
        ABI_VERSION,
        env!("CARGO_PKG_VERSION")
    )
}

pub fn wallet_create_impl(params_json: &str) -> Result<String, String> {
    let passphrase = json_str(params_json, "passphrase")
        .ok_or_else(|| "missing required 'passphrase' (min 8 characters)".to_string())?;
    if passphrase.len() < MIN_BACKUP_PASSPHRASE_LEN || passphrase.len() > 512 {
        return Err(format!(
            "passphrase must be {}..=512 characters",
            MIN_BACKUP_PASSPHRASE_LEN
        ));
    }
    let pool_raw = json_str(params_json, "pool_addr")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "127.0.0.1:18700".to_string());
    let pool_addr = validate_host_port(&pool_raw, "pool_addr")?;
    let socks5_opt = match json_str(params_json, "socks5_proxy").filter(|s| !s.trim().is_empty()) {
        Some(s) => Some(validate_host_port(&s, "socks5_proxy")?),
        None => None,
    };
    if is_onion_host_port(&pool_addr) && socks5_opt.is_none() {
        return Err("refusing .onion pool_addr without socks5_proxy (fail-closed RFC 7686)".into());
    }

    let mut seed = [0u8; 32];
    fill_os_random(&mut seed);
    let mcw_bytes = encrypt_wallet_bytes(&seed, &pool_addr, &passphrase, DEFAULT_KDF_ROUNDS)?;
    let mcw_b64 = encode_base64(&mcw_bytes);
    let mcw_sha = hex::encode(&sha256(&mcw_bytes));
    let recovery_code = encode_recovery_code(&seed);
    let fp = seed_fingerprint_hex(&seed);

    let mut wallet = ShieldedWallet::from_seed(&seed, pool_addr.clone());
    if let Some(ref s5) = socks5_opt {
        wallet = wallet.with_socks5_proxy(s5.clone());
    }
    let unified = wallet.address().encode_unified()?;
    let root_seed = SecretBytes::new(seed);
    zeroize_bytes(&mut seed);

    let mut guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= MAX_OPEN_SESSIONS {
        return Err(format!(
            "maximum open mobile wallet sessions ({MAX_OPEN_SESSIONS}) reached; lock an existing session first"
        ));
    }
    let mut handle = generate_session_handle();
    while guard.contains_key(&handle) {
        handle = handle.wrapping_add(1).max(1);
    }
    guard.insert(handle, MobileWalletSession { root_seed, wallet });

    Ok(format!(
        r#"{{"ok":true,"handle":{handle},"address":"{}","recovery_code":"{recovery_code}","seed_fingerprint":"{fp}","mcw_base64":"{mcw_b64}","mcw_sha256":"{mcw_sha}","mcw_bytes":{},"pool_addr":"{}"}}"#,
        json_escape(&unified),
        mcw_bytes.len(),
        json_escape(&pool_addr)
    ))
}

pub fn wallet_unlock_impl(params_json: &str) -> Result<String, String> {
    let mcw_b64 = json_str(params_json, "mcw_base64").filter(|s| !s.trim().is_empty());
    let rec_code = json_str(params_json, "recovery_code").filter(|s| !s.trim().is_empty());
    let seed_hex = json_str(params_json, "seed_hex").filter(|s| !s.trim().is_empty());
    let supplied = [mcw_b64.is_some(), rec_code.is_some(), seed_hex.is_some()]
        .iter()
        .filter(|&&b| b)
        .count();
    if supplied != 1 {
        return Err("provide exactly one of 'mcw_base64', 'recovery_code', or 'seed_hex'".into());
    }

    let (root_seed, stored_pool) = if let Some(b64) = mcw_b64 {
        let pass = json_str(params_json, "passphrase")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "unlocking mcw_base64 requires 'passphrase'".to_string())?;
        let raw = decode_base64(&b64, MAX_WALLET_FILE_BYTES)?;
        let stored = decrypt_wallet_bytes(&raw, &pass)?;
        (stored.seed, Some(stored.pool_addr))
    } else if let Some(code) = rec_code {
        (decode_recovery_code(&code)?, None)
    } else {
        let sh = seed_hex.unwrap();
        let trimmed = sh.trim();
        if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("seed_hex must be exactly 64 hex characters".into());
        }
        let mut raw = hex::decode(trimmed).map_err(|_| "invalid seed_hex".to_string())?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        zeroize_bytes(&mut raw);
        let secret = SecretBytes::new(arr);
        zeroize_bytes(&mut arr);
        (secret, None)
    };

    let pool_raw = json_str(params_json, "pool_addr")
        .filter(|s| !s.trim().is_empty())
        .or(stored_pool)
        .unwrap_or_else(|| "127.0.0.1:18700".to_string());
    let pool_addr = validate_host_port(&pool_raw, "pool_addr")?;
    let socks5_opt = match json_str(params_json, "socks5_proxy").filter(|s| !s.trim().is_empty()) {
        Some(s) => Some(validate_host_port(&s, "socks5_proxy")?),
        None => None,
    };
    if is_onion_host_port(&pool_addr) && socks5_opt.is_none() {
        return Err("refusing .onion pool_addr without socks5_proxy (fail-closed RFC 7686)".into());
    }

    let mut wallet = ShieldedWallet::from_seed(root_seed.as_bytes(), pool_addr.clone());
    if let Some(ref s5) = socks5_opt {
        wallet = wallet.with_socks5_proxy(s5.clone());
    }
    let unified = wallet.address().encode_unified()?;
    let fp = seed_fingerprint_hex(root_seed.as_bytes());

    let mut guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= MAX_OPEN_SESSIONS {
        return Err(format!(
            "maximum open mobile wallet sessions ({MAX_OPEN_SESSIONS}) reached"
        ));
    }
    let mut handle = generate_session_handle();
    while guard.contains_key(&handle) {
        handle = handle.wrapping_add(1).max(1);
    }
    guard.insert(handle, MobileWalletSession { root_seed, wallet });

    Ok(format!(
        r#"{{"ok":true,"handle":{handle},"address":"{}","seed_fingerprint":"{fp}","pool_addr":"{}"}}"#,
        json_escape(&unified),
        json_escape(&pool_addr)
    ))
}

pub fn wallet_lock_impl(handle: u64) -> Result<String, String> {
    let mut guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
    let removed = guard.remove(&handle).is_some();
    Ok(format!(r#"{{"ok":true,"locked":{removed}}}"#))
}

pub fn wallet_status_impl(handle: u64) -> Result<String, String> {
    let guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
    let sess = guard
        .get(&handle)
        .ok_or_else(|| "invalid or locked wallet handle".to_string())?;
    let unified = sess.wallet.address().encode_unified()?;
    let fp = sess.wallet.seed_fingerprint();
    let s5 = sess.wallet.socks5_proxy.as_deref().unwrap_or("");
    Ok(format!(
        r#"{{"ok":true,"handle":{handle},"address":"{}","seed_fingerprint":"{fp}","pool_addr":"{}","socks5_proxy":"{}","balances":{},"owned_note_count":{},"synced_note_count":{}}}"#,
        json_escape(&unified),
        json_escape(&sess.wallet.pool_addr),
        json_escape(s5),
        balances_json(&sess.wallet),
        sess.wallet.owned_notes.len(),
        sess.wallet.synced_note_count
    ))
}

pub fn wallet_subaddress_impl(handle: u64, account: u32, index: u32) -> Result<String, String> {
    let guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
    let sess = guard
        .get(&handle)
        .ok_or_else(|| "invalid or locked wallet handle".to_string())?;
    let idx = SubaddressIndex::new(account, index);
    let sub = SubaddressWallet::derive_subaddress_from_seed(sess.root_seed.as_bytes(), idx)?;
    let encoded = sub.encode_unified()?;
    Ok(format!(
        r#"{{"ok":true,"version":2,"account":{account},"index":{index},"address":"{}","spend_pk":"{}","view_pk":"{}"}}"#,
        json_escape(&encoded),
        hex::encode(&sub.spend_pk),
        hex::encode(&sub.view_pk)
    ))
}

pub fn wallet_backup_mcw_impl(handle: u64, params_json: &str) -> Result<String, String> {
    if json_bool(params_json, "confirm") != Some(true) {
        return Err("backup requires explicit confirm=true".into());
    }
    let passphrase = json_str(params_json, "passphrase")
        .ok_or_else(|| "missing required 'passphrase'".to_string())?;
    if passphrase.len() < MIN_BACKUP_PASSPHRASE_LEN || passphrase.len() > 512 {
        return Err(format!(
            "passphrase must be {}..=512 characters",
            MIN_BACKUP_PASSPHRASE_LEN
        ));
    }
    let guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
    let sess = guard
        .get(&handle)
        .ok_or_else(|| "invalid or locked wallet handle".to_string())?;
    let raw = sess.wallet.export_encrypted_backup_bytes(&passphrase)?;
    let b64 = encode_base64(&raw);
    let sha = hex::encode(&sha256(&raw));
    let fp = sess.wallet.seed_fingerprint();
    Ok(format!(
        r#"{{"ok":true,"format":"MCW1","filename":"mastercoin-shielded-{fp}.mcw","mcw_base64":"{b64}","bytes":{},"sha256":"{sha}","seed_fingerprint":"{fp}"}}"#,
        raw.len()
    ))
}

pub fn wallet_export_recovery_impl(handle: u64, params_json: &str) -> Result<String, String> {
    if json_bool(params_json, "confirm_reveal_secret") != Some(true) {
        return Err("export recovery code requires explicit confirm_reveal_secret=true".into());
    }
    let guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
    let sess = guard
        .get(&handle)
        .ok_or_else(|| "invalid or locked wallet handle".to_string())?;
    let code = sess.wallet.recovery_code();
    let fp = sess.wallet.seed_fingerprint();
    Ok(format!(
        r#"{{"ok":true,"recovery_code":"{code}","seed_fingerprint":"{fp}","warning":"KEEP OFFLINE — anyone with this recovery code can spend all your shielded funds."}}"#
    ))
}

pub fn wallet_sync_impl(handle: u64) -> Result<String, String> {
    let mut guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
    let sess = guard
        .get_mut(&handle)
        .ok_or_else(|| "invalid or locked wallet handle".to_string())?;
    let new_notes = sess.wallet.sync_from_pool()?;
    Ok(format!(
        r#"{{"ok":true,"new_notes":{new_notes},"balances":{},"owned_note_count":{},"synced_note_count":{}}}"#,
        balances_json(&sess.wallet),
        sess.wallet.owned_notes.len(),
        sess.wallet.synced_note_count
    ))
}

pub fn wallet_send_shielded_impl(handle: u64, params_json: &str) -> Result<String, String> {
    let addr_str = json_str(params_json, "address")
        .ok_or_else(|| "missing required recipient 'address' (msc1...)".to_string())?;
    let aid_u64 = json_u64(params_json, "asset_id").unwrap_or(1);
    let aid = u32::try_from(aid_u64).map_err(|_| "asset_id exceeds u32::MAX".to_string())?;
    let amount = json_u64(params_json, "amount")
        .ok_or_else(|| "missing required 'amount'".to_string())?;
    if amount == 0 {
        return Err("amount must be > 0".into());
    }
    let memo = json_str(params_json, "memo").unwrap_or_default();
    let batched = json_bool(params_json, "batched").unwrap_or(true);
    let recipient = HybridShieldedAddress::decode_unified(&addr_str)?;

    let mut guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
    let sess = guard
        .get_mut(&handle)
        .ok_or_else(|| "invalid or locked wallet handle".to_string())?;
    let digest = if batched {
        sess.wallet
            .send_private_batched(&recipient, aid, amount, memo.as_bytes())?
    } else {
        sess.wallet
            .send_private(&recipient, aid, amount, memo.as_bytes())?
    };
    Ok(format!(
        r#"{{"ok":true,"tx_digest":"{}","batched":{batched}}}"#,
        json_escape(&digest)
    ))
}

pub fn wallet_send_cover_impl(handle: u64, asset_id: u32) -> Result<String, String> {
    let mut guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
    let sess = guard
        .get_mut(&handle)
        .ok_or_else(|| "invalid or locked wallet handle".to_string())?;
    let digest = sess.wallet.send_cover_traffic(asset_id)?;
    Ok(format!(
        r#"{{"ok":true,"tx_digest":"{}","cover":true,"batched":true}}"#,
        json_escape(&digest)
    ))
}

pub fn wallet_export_audit_key_impl(handle: u64, params_json: &str) -> Result<String, String> {
    if json_bool(params_json, "confirm") != Some(true) {
        return Err("export audit key requires explicit confirm=true".into());
    }
    let guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
    let sess = guard
        .get(&handle)
        .ok_or_else(|| "invalid or locked wallet handle".to_string())?;
    let ak = sess.wallet.export_auditor_view_key();
    Ok(format!(
        r#"{{"ok":true,"spend_pk":"{}","x25519_sk":"{}","mlkem768_dk":"{}"}}"#,
        hex::encode(&ak.spend_pk),
        hex::encode(ak.x25519_sk_bytes()),
        hex::encode(ak.mlkem768_dk_bytes())
    ))
}

pub fn validate_address_impl(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2400 {
        return Ok(
            r#"{"ok":true,"valid":false,"kind":"invalid","error":"empty or oversized address"}"#
                .to_string(),
        );
    }

    // 1. Universal Shielded Hybrid-PQ unified address (msc1... / tmsc1... / rmsc1... v1)
    if let Ok((net, _)) = HybridShieldedAddress::decode_unified_any(trimmed) {
        return Ok(format!(
            r#"{{"ok":true,"valid":true,"kind":"shielded_msc1_v1","network":"{}","recommended_rail":"shielded_pq","private":true,"quantum_safe":true,"label":"Shielded Hybrid-PQ Unified Address ({}...)"}}"#,
            net.as_str(),
            net.prefix()
        ));
    }

    // 2. PQ-safe Monero-style Shielded Subaddress (msc1... / tmsc1... / rmsc1... v2)
    if let Ok((net, _)) = ShieldedSubaddress::decode_unified_any(trimmed) {
        return Ok(format!(
            r#"{{"ok":true,"valid":true,"kind":"shielded_subaddress_v2","network":"{}","recommended_rail":"shielded_pq","private":true,"quantum_safe":true,"label":"Shielded PQ Subaddress ({}... v2)"}}"#,
            net.as_str(),
            net.prefix()
        ));
    }

    // 3. QSB Config A short address (qs1... / qst1...)
    if let Ok((net, _)) = decode_qsb_address(trimmed) {
        let net_name = match net {
            Network::Mainnet => "mainnet",
            Network::Testnet => "testnet",
            Network::Regtest => "regtest",
        };
        return Ok(format!(
            r#"{{"ok":true,"valid":true,"kind":"qsb_address","network":"{net_name}","recommended_rail":"qsb_l1","private":false,"quantum_safe":true,"label":"Quantum-Safe Bitcoin QSB Address ({net_name})"}}"#
        ));
    }

    // 4. QSB Shareable Payment Code (qsb1... / qsbt1...)
    let lower = trimmed.to_ascii_lowercase();
    let has_mixed = trimmed.bytes().any(|b| b.is_ascii_lowercase())
        && trimmed.bytes().any(|b| b.is_ascii_uppercase());
    if !has_mixed
        && (lower.starts_with("qsb1") || lower.starts_with("qsbt1"))
        && lower.len() >= 32
        && lower.len() <= 2400
    {
        let net = if lower.starts_with("qsbt1") {
            "testnet_or_signet"
        } else {
            "mainnet"
        };
        const BECH32_CHARS: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        let data = lower
            .strip_prefix("qsbt1")
            .or_else(|| lower.strip_prefix("qsb1"))
            .unwrap_or("");
        if !data.is_empty() && data.bytes().all(|b| BECH32_CHARS.contains(&b)) {
            return Ok(format!(
                r#"{{"ok":true,"valid":true,"kind":"qsb_payment_code","network":"{net}","recommended_rail":"qsb_l1","private":false,"quantum_safe":true,"label":"Quantum-Safe QSB Payment Code ({net})"}}"#
            ));
        }
    }

    // 5. Public Bitcoin / Mastercoin L1 address
    if let Ok(addr) = Address::parse(trimmed) {
        let net_name = match addr.network {
            Network::Mainnet => "mainnet",
            Network::Testnet => "testnet_or_signet",
            Network::Regtest => "regtest",
        };
        let script_kind = match addr.kind {
            AddressKind::P2pkh(_) => "p2pkh",
            AddressKind::P2sh(_) => "p2sh",
            AddressKind::P2wpkh(_) => "p2wpkh",
            AddressKind::P2wsh(_) => "p2wsh",
            AddressKind::P2tr(_) => "p2tr",
        };
        return Ok(format!(
            r#"{{"ok":true,"valid":true,"kind":"l1_bitcoin","script_kind":"{script_kind}","network":"{net_name}","recommended_rail":"public_l1","private":false,"quantum_safe":false,"label":"Public Bitcoin / Mastercoin L1 ({script_kind}, {net_name})"}}"#
        ));
    }

    Ok(r#"{"ok":true,"valid":false,"kind":"invalid","error":"unrecognized or invalid checksummed Mastercoin/Bitcoin address"}"#.to_string())
}

pub fn estimate_send_impl(params_json: &str) -> Result<String, String> {
    let rail = json_str(params_json, "rail")
        .unwrap_or_else(|| "shielded_pq".to_string())
        .to_ascii_lowercase();
    let fee_rate = json_u64(params_json, "fee_rate_sat_vb").unwrap_or(5).clamp(1, 5_000);
    let require_qs = json_bool(params_json, "require_quantum_safe").unwrap_or(false);
    let from_shielded = json_bool(params_json, "source_is_shielded").unwrap_or(true);

    let (privacy_level, quantum_safe, vsize_vb, dust_sats, fee_sats, gpu_note, summary) =
        match rail.as_str() {
            "shielded_pq" => (
                "MAXIMUM (Hidden sender, receiver, amount, asset, memo & timing)",
                true,
                0u64,
                0u64,
                0u64,
                "0 GPU needed — instant ML-KEM-768 + X25519 + 64-bit Bulletproof + Triptych on-device",
                "Private Hybrid-PQ transfer inside Shuffled Epoch Batch (0 vB on Bitcoin L1).",
            ),
            "qsb_l1" => (
                "PUBLIC ON BITCOIN L1 (Amount & addresses visible on-chain)",
                true,
                2_650u64,
                0u64,
                2_650u64.saturating_mul(fee_rate),
                "Delegates public-only nonce search (~6.1e13 hashes) to Cloud/Local GPU (~$0.15-$5); private HORS keys stay on-device",
                "Quantum-Safe Bitcoin L1 (QSB Config A HORS) authorization.",
            ),
            "gasless_sponsor" => (
                "PUBLIC ON BITCOIN L1 (Sponsor pays BTC fee)",
                false,
                197u64,
                0u64,
                0u64,
                "0 GPU — classical ECDSA (0 sat user BTC; sponsor covers L1 fee + dust)",
                "Gasless Mastercoin L1 transfer via mastercoin-sponsor relay.",
            ),
            "public_l1" => (
                "PUBLIC ON BITCOIN L1 (Amount, asset & addresses visible on-chain)",
                false,
                197u64,
                546u64,
                197u64.saturating_mul(fee_rate),
                "0 GPU — classical ECDSA Mastercoin Class C Simple Send",
                "Standard Bitcoin L1 Mastercoin Class C transaction.",
            ),
            other => {
                return Err(format!(
                    "unsupported rail '{other}' (use shielded_pq, qsb_l1, gasless_sponsor, or public_l1)"
                ));
            }
        };

    let blocked_by_quantum_guard = require_qs && !quantum_safe;
    let privacy_downgrade_warning = from_shielded && rail != "shielded_pq";

    Ok(format!(
        r#"{{"ok":true,"rail":"{}","privacy_level":"{}","quantum_safe":{quantum_safe},"vsize_vb":{vsize_vb},"estimated_fee_sats":{fee_sats},"dust_sats":{dust_sats},"blocked_by_quantum_guard":{blocked_by_quantum_guard},"privacy_downgrade_warning":{privacy_downgrade_warning},"gpu_note":"{}","summary":"{}"}}"#,
        json_escape(&rail),
        json_escape(privacy_level),
        json_escape(gpu_note),
        json_escape(summary)
    ))
}

pub fn build_l1_simple_send_impl(params_json: &str) -> Result<String, String> {
    let net_str = json_str(params_json, "network").unwrap_or_else(|| "signet".to_string());
    let network = match net_str.to_ascii_lowercase().as_str() {
        "mainnet" | "main" => Network::Mainnet,
        "testnet" | "signet" | "test" => Network::Testnet,
        "regtest" => Network::Regtest,
        other => return Err(format!("invalid network '{other}'")),
    };

    let property_id_u64 = json_u64(params_json, "property_id")
        .ok_or_else(|| "missing required 'property_id'".to_string())?;
    let property_id =
        u32::try_from(property_id_u64).map_err(|_| "property_id exceeds u32::MAX".to_string())?;
    let amount = json_u64(params_json, "amount")
        .ok_or_else(|| "missing required 'amount'".to_string())?;
    let recipient_str = json_str(params_json, "recipient")
        .ok_or_else(|| "missing required 'recipient'".to_string())?;
    let change_str = json_str(params_json, "change_address")
        .ok_or_else(|| "missing required 'change_address'".to_string())?;
    let txid_hex = json_str(params_json, "utxo_txid")
        .ok_or_else(|| "missing required 'utxo_txid'".to_string())?;
    let vout_u64 = json_u64(params_json, "utxo_vout")
        .ok_or_else(|| "missing required 'utxo_vout'".to_string())?;
    let vout = u32::try_from(vout_u64).map_err(|_| "utxo_vout exceeds u32::MAX".to_string())?;
    let value_sats = json_u64(params_json, "utxo_value_sats")
        .ok_or_else(|| "missing required 'utxo_value_sats'".to_string())?;
    let kind_str =
        json_str(params_json, "utxo_kind").unwrap_or_else(|| "p2wpkh".to_string());
    let fee_rate = json_u64(params_json, "fee_rate_sat_vb").unwrap_or(5).clamp(1, 5_000);

    let recipient = Address::parse(&recipient_str).map_err(|e| format!("recipient: {e}"))?;
    let change_address =
        Address::parse(&change_str).map_err(|e| format!("change_address: {e}"))?;
    let outpoint =
        OutPoint::from_display_hex(&txid_hex, vout).map_err(|e| format!("utxo_txid: {e}"))?;
    let kind = SpendingKind::from_str_name(&kind_str)?;

    let secret_key = match json_str(params_json, "privkey_hex").filter(|s| !s.trim().is_empty()) {
        Some(pk_hex) => {
            let trimmed = pk_hex.trim();
            if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("privkey_hex must be 64 hex characters".into());
            }
            let mut raw = hex::decode(trimmed).map_err(|_| "invalid privkey_hex".to_string())?;
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&raw);
            zeroize_bytes(&mut raw);
            let sk = SecretKey::from_bytes(arr, network)?;
            zeroize_bytes(&mut arr);
            Some(sk)
        }
        None => None,
    };

    let req = BuildSimpleSendRequest {
        property_id,
        amount,
        recipient,
        sender_inputs: vec![UtxoInput {
            outpoint,
            value_sats,
            kind,
            secret_key,
        }],
        fee_inputs: Vec::new(),
        change_address,
        fee_rate_sat_vb: fee_rate,
        min_relay_fee_sat_kvb: BuildSimpleSendRequest::default_min_relay_fee(),
        reference_amount_sats: None,
    };

    let built = build_simple_send(&req)?;
    let raw_hex = hex::encode(&built.tx.serialize());
    let txid = built.tx.txid_hex();
    Ok(format!(
        r#"{{"ok":true,"txid":"{txid}","raw_tx_hex":"{raw_hex}","payload_hex":"{}","signed":{},"vsize_vb":{},"fee_sats":{},"reference_sats":{},"change_sats":{}}}"#,
        built.payload_hex,
        built.signed,
        built.actual_vsize,
        built.fee_sats,
        built.reference_sats,
        built.change_sats
    ))
}

pub fn audit_qsb_bundle_impl(params_json: &str) -> Result<String, String> {
    let bundle = json_str(params_json, "bundle_json")
        .ok_or_else(|| "missing required 'bundle_json'".to_string())?;
    let provider = json_str(params_json, "provider")
        .unwrap_or_else(|| "morpheus".to_string())
        .to_ascii_lowercase();

    let trimmed = bundle.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err("bundle_json must be a JSON object from exportqsbgrind".into());
    }

    let lower = trimmed.to_ascii_lowercase();
    let compact: String = lower.chars().filter(|c| !c.is_whitespace()).collect();
    if json_bool(&lower, "contains_preimages") == Some(true)
        || compact.contains("\"contains_preimages\":true")
    {
        return Err("SECURITY BLOCK: bundle declares contains_preimages=true! Never send secrets to a GPU.".into());
    }
    // Strip benign public exportqsbgrind field names before scanning for secret keywords.
    let scrubbed = lower
        .replace("txin0_preimage_hex", "")
        .replace("contains_preimages", "");
    const FORBIDDEN: &[&str] = &[
        "preimage",
        "privkey",
        "private_key",
        "secret",
        "mnemonic",
        "seed",
        "mscseed1",
        "xprv",
        "wif",
        "passphrase",
    ];
    for kw in FORBIDDEN {
        if scrubbed.contains(kw) {
            return Err(format!(
                "SECURITY BLOCK: bundle contains forbidden secret indicator '{kw}' — refusing GPU delegation"
            ));
        }
    }

    for required in ["funding_txid", "dest_address", "pin_sig", "sig_r1", "sig_r2"] {
        if !trimmed.contains(&format!("\"{required}\"")) {
            return Err(format!(
                "incomplete QSB grind bundle: missing public field '{required}'"
            ));
        }
    }

    let (provider_label, gpu_command, est_cost) = match provider.as_str() {
        "morpheus" => (
            "Morpheus / Lumerin (Decentralized GPU — High Privacy)",
            "python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py export-paste --bundle grind_bundle.json --provider morpheus",
            "~$0.15-$2 · ~45m-2h",
        ),
        "runpod" => (
            "RunPod / Vast.ai (Ephemeral Cloud GPU)",
            "python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py export-paste --bundle grind_bundle.json --provider runpod",
            "~$2-$5 · ~45m-2h",
        ),
        "colab" => (
            "Google Colab (1-Click Notebook)",
            "python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py export-paste --bundle grind_bundle.json --provider colab",
            "A100 ~7-17h · L4 ~14-34h",
        ),
        "local_gpu" => (
            "Local Desktop NVIDIA GPU ($0 Offline)",
            "python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py run-local --bundle grind_bundle.json",
            "$0 · RTX 4090 ~6-12h / 4060 ~1-3d",
        ),
        other => {
            return Err(format!(
                "unsupported provider '{other}' (use morpheus, runpod, colab, or local_gpu)"
            ));
        }
    };

    Ok(format!(
        r#"{{"ok":true,"safe_public_only":true,"provider":"{}","provider_label":"{}","estimated_cost":"{}","gpu_command":"{}","note":"Zero private keys or HORS preimages detected. Safe to delegate to GPU; keep wallet offline until GPU returns locktime + HORS indices."}}"#,
        json_escape(&provider),
        json_escape(provider_label),
        json_escape(est_cost),
        json_escape(gpu_command)
    ))
}

// ---------------------------------------------------------------------------
// Exported C-ABI Entrypoints (include/mastercoin_mobile.h)
// ---------------------------------------------------------------------------

#[no_mangle]
pub extern "C" fn mastercoin_mobile_alloc_bytes(len: usize) -> *mut u8 {
    if len == 0 || len > MAX_FFI_INPUT_BYTES + 1 {
        return std::ptr::null_mut();
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let mut buf = vec![0u8; len].into_boxed_slice();
        let ptr = buf.as_mut_ptr();
        std::mem::forget(buf);
        ptr
    })) {
        Ok(ptr) => ptr,
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_free_bytes(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 || len > MAX_FFI_INPUT_BYTES + 1 {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `ptr` and `len` were returned by `mastercoin_mobile_alloc_bytes`.
        let mut slice = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) };
        zeroize_bytes(&mut slice);
    }));
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_free_string(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `ptr` was created by `CString::into_raw()` in this library.
        let mut bytes = unsafe { CString::from_raw(ptr) }.into_bytes_with_nul();
        zeroize_bytes(&mut bytes);
    }));
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_version() -> *mut c_char {
    ffi_guard(|| Ok(version_json()))
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_wallet_create(params_json: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        wallet_create_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_wallet_unlock(params_json: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        wallet_unlock_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_wallet_lock(handle: u64) -> *mut c_char {
    ffi_guard(|| wallet_lock_impl(handle))
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_wallet_status(handle: u64) -> *mut c_char {
    ffi_guard(|| wallet_status_impl(handle))
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_wallet_subaddress(
    handle: u64,
    account: u32,
    index: u32,
) -> *mut c_char {
    ffi_guard(|| wallet_subaddress_impl(handle, account, index))
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_wallet_backup_mcw(
    handle: u64,
    params_json: *const c_char,
) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        wallet_backup_mcw_impl(handle, s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_wallet_export_recovery(
    handle: u64,
    params_json: *const c_char,
) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        wallet_export_recovery_impl(handle, s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_wallet_sync(handle: u64) -> *mut c_char {
    ffi_guard(|| wallet_sync_impl(handle))
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_wallet_send_shielded(
    handle: u64,
    params_json: *const c_char,
) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        wallet_send_shielded_impl(handle, s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_wallet_send_cover(handle: u64, asset_id: u32) -> *mut c_char {
    ffi_guard(|| wallet_send_cover_impl(handle, asset_id))
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_wallet_export_audit_key(
    handle: u64,
    params_json: *const c_char,
) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        wallet_export_audit_key_impl(handle, s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_validate_address(address: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(address, "address")?;
        validate_address_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_estimate_send(params_json: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        estimate_send_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_build_l1_simple_send(
    params_json: *const c_char,
) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        build_l1_simple_send_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_audit_qsb_bundle(params_json: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        audit_qsb_bundle_impl(s)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn take_c_str(ptr: *mut c_char) -> String {
        assert!(!ptr.is_null());
        let s = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        mastercoin_mobile_free_string(ptr);
        s
    }

    #[test]
    fn c_abi_version_and_null_pointer_safety() {
        let ver = take_c_str(mastercoin_mobile_version());
        assert!(ver.contains("\"ok\":true"), "ver: {ver}");
        assert!(ver.contains("\"abi_version\":1"));
        assert!(ver.contains("shielded_v1_msc1"));
        assert!(ver.contains("subaddress_v2_msc1"));

        // Null pointer inputs must return clean JSON errors, never crash
        let err = take_c_str(mastercoin_mobile_wallet_create(std::ptr::null()));
        assert!(err.contains("\"ok\":false"), "err: {err}");
        let err2 = take_c_str(mastercoin_mobile_validate_address(std::ptr::null()));
        assert!(err2.contains("\"ok\":false"), "err2: {err2}");
        // Freeing null must be a safe no-op
        mastercoin_mobile_free_string(std::ptr::null_mut());
    }

    #[test]
    fn c_abi_wallet_lifecycle_create_subaddress_backup_unlock_and_lock() {
        // Short passphrase rejected fail-closed
        let bad = CString::new(r#"{"passphrase":"short"}"#).unwrap();
        let bad_resp = take_c_str(mastercoin_mobile_wallet_create(bad.as_ptr()));
        assert!(bad_resp.contains("\"ok\":false"), "bad: {bad_resp}");

        // .onion pool without socks5 rejected fail-closed
        let bad_tor = CString::new(
            r#"{"passphrase":"strong-mobile-pass","pool_addr":"mastercointest123456.onion:18700"}"#,
        )
        .unwrap();
        let tor_resp = take_c_str(mastercoin_mobile_wallet_create(bad_tor.as_ptr()));
        assert!(tor_resp.contains("\"ok\":false"), "tor: {tor_resp}");

        // Create real wallet
        let req = CString::new(
            r#"{"passphrase":"strong-mobile-pass","pool_addr":"127.0.0.1:18700"}"#,
        )
        .unwrap();
        let created = take_c_str(mastercoin_mobile_wallet_create(req.as_ptr()));
        assert!(created.contains("\"ok\":true"), "created: {created}");
        let handle = json_u64(&created, "handle").unwrap();
        assert!(handle > 0 && handle < (1u64 << 52), "handle must be 52-bit JSON-safe: {handle}");
        let addr = json_str(&created, "address").unwrap();
        let rec_code = json_str(&created, "recovery_code").unwrap();
        let fp = json_str(&created, "seed_fingerprint").unwrap();
        let mcw_b64 = json_str(&created, "mcw_base64").unwrap();
        assert!(addr.starts_with("msc1"), "addr: {addr}");
        assert!(rec_code.starts_with("mscseed1"), "rec_code: {rec_code}");

        // Derive PQ subaddress (0, 1) and verify it classifies as shielded_subaddress_v2
        let sub = take_c_str(mastercoin_mobile_wallet_subaddress(handle, 0, 1));
        assert!(sub.contains("\"ok\":true"), "sub: {sub}");
        let sub_addr = json_str(&sub, "address").unwrap();
        assert!(sub_addr.starts_with("msc1"));
        assert_ne!(sub_addr, addr);

        let sub_c = CString::new(sub_addr).unwrap();
        let val_sub = take_c_str(mastercoin_mobile_validate_address(sub_c.as_ptr()));
        assert!(val_sub.contains("\"kind\":\"shielded_subaddress_v2\""), "val_sub: {val_sub}");

        // Primary address classifies as shielded_msc1_v1
        let prim_c = CString::new(addr.clone()).unwrap();
        let val_prim = take_c_str(mastercoin_mobile_validate_address(prim_c.as_ptr()));
        assert!(val_prim.contains("\"kind\":\"shielded_msc1_v1\""), "val_prim: {val_prim}");

        // Backup requires confirm=true
        let bak_no = CString::new(r#"{"passphrase":"backup-pass-2026"}"#).unwrap();
        assert!(take_c_str(mastercoin_mobile_wallet_backup_mcw(handle, bak_no.as_ptr()))
            .contains("\"ok\":false"));
        let bak_ok =
            CString::new(r#"{"passphrase":"backup-pass-2026","confirm":true}"#).unwrap();
        let bak_resp = take_c_str(mastercoin_mobile_wallet_backup_mcw(handle, bak_ok.as_ptr()));
        assert!(bak_resp.contains("\"format\":\"MCW1\""), "bak: {bak_resp}");

        // Recovery export requires confirm_reveal_secret=true
        let exp_no = CString::new("{}").unwrap();
        assert!(
            take_c_str(mastercoin_mobile_wallet_export_recovery(handle, exp_no.as_ptr()))
                .contains("\"ok\":false")
        );
        let exp_ok = CString::new(r#"{"confirm_reveal_secret":true}"#).unwrap();
        let exp_resp =
            take_c_str(mastercoin_mobile_wallet_export_recovery(handle, exp_ok.as_ptr()));
        assert!(exp_resp.contains(&rec_code), "exp: {exp_resp}");

        // Auditor view key export requires confirm=true and never exposes spend_sk
        let ak_ok = CString::new(r#"{"confirm":true}"#).unwrap();
        let ak_resp =
            take_c_str(mastercoin_mobile_wallet_export_audit_key(handle, ak_ok.as_ptr()));
        assert!(ak_resp.contains("\"ok\":true") && ak_resp.contains("mlkem768_dk"));
        assert!(!ak_resp.contains("spend_sk"));

        // Lock handle -> status fails
        let locked = take_c_str(mastercoin_mobile_wallet_lock(handle));
        assert!(locked.contains("\"locked\":true"));
        let after_lock = take_c_str(mastercoin_mobile_wallet_status(handle));
        assert!(after_lock.contains("\"ok\":false"));

        // Unlock from encrypted MCW1 blob with wrong passphrase fails, correct succeeds
        let wrong_u = CString::new(format!(
            r#"{{"mcw_base64":"{mcw_b64}","passphrase":"wrong-password"}}"#
        ))
        .unwrap();
        assert!(take_c_str(mastercoin_mobile_wallet_unlock(wrong_u.as_ptr()))
            .contains("\"ok\":false"));

        let ok_u = CString::new(format!(
            r#"{{"mcw_base64":"{mcw_b64}","passphrase":"strong-mobile-pass"}}"#
        ))
        .unwrap();
        let u_resp = take_c_str(mastercoin_mobile_wallet_unlock(ok_u.as_ptr()));
        assert!(u_resp.contains("\"ok\":true"), "u_resp: {u_resp}");
        assert_eq!(json_str(&u_resp, "address").unwrap(), addr);
        assert_eq!(json_str(&u_resp, "seed_fingerprint").unwrap(), fp);
        let h2 = json_u64(&u_resp, "handle").unwrap();
        let _ = take_c_str(mastercoin_mobile_wallet_lock(h2));

        // Unlock from mscseed1... recovery code restores identical wallet
        let rc_u = CString::new(format!(r#"{{"recovery_code":"{rec_code}"}}"#)).unwrap();
        let rc_resp = take_c_str(mastercoin_mobile_wallet_unlock(rc_u.as_ptr()));
        assert!(rc_resp.contains("\"ok\":true"), "rc_resp: {rc_resp}");
        assert_eq!(json_str(&rc_resp, "address").unwrap(), addr);
        let h3 = json_u64(&rc_resp, "handle").unwrap();
        let _ = take_c_str(mastercoin_mobile_wallet_lock(h3));
    }

    #[test]
    fn address_classifier_estimator_l1_builder_and_qsb_audit() {
        // Estimate Send Studio guardrails
        let est = estimate_send_impl(
            r#"{"rail":"public_l1","fee_rate_sat_vb":10,"require_quantum_safe":true,"source_is_shielded":true}"#,
        )
        .unwrap();
        assert!(est.contains("\"blocked_by_quantum_guard\":true"));
        assert!(est.contains("\"privacy_downgrade_warning\":true"));
        assert!(est.contains("\"estimated_fee_sats\":1970"));

        let est_pq = estimate_send_impl(
            r#"{"rail":"shielded_pq","fee_rate_sat_vb":10,"require_quantum_safe":true,"source_is_shielded":true}"#,
        )
        .unwrap();
        assert!(est_pq.contains("\"blocked_by_quantum_guard\":false"));
        assert!(est_pq.contains("\"privacy_downgrade_warning\":false"));
        assert!(est_pq.contains("\"estimated_fee_sats\":0"));

        // L1 Bitcoin & QSB address classification
        let l1 = validate_address_impl("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P").unwrap();
        assert!(l1.contains("\"kind\":\"l1_bitcoin\""), "l1: {l1}");
        let qsb_pc = validate_address_impl("qsbt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq").unwrap();
        assert!(qsb_pc.contains("\"kind\":\"qsb_payment_code\""), "qsb: {qsb_pc}");
        let bad = validate_address_impl("msc1:legacy_desktop_junk").unwrap();
        assert!(bad.contains("\"valid\":false"), "bad: {bad}");

        // Non-custodial L1 Class C Simple Send builds & signs offline and rejects Exodus recipient
        let sk_hex = "01".repeat(32);
        let sk = SecretKey::from_bytes([1u8; 32], Network::Testnet).unwrap();
        let pkh = mastercoin_wire::hash::hash160(&sk.compressed_pubkey());
        let sender_addr = Address {
            network: Network::Testnet,
            kind: AddressKind::P2wpkh(pkh),
        }
        .encode();
        let recip_addr = Address {
            network: Network::Testnet,
            kind: AddressKind::P2wpkh([0x22u8; 20]),
        }
        .encode();
        let l1_req = format!(
            r#"{{"network":"signet","property_id":1,"amount":100000000,"recipient":"{recip_addr}","change_address":"{sender_addr}","utxo_txid":"{}","utxo_vout":0,"utxo_value_sats":50000,"utxo_kind":"p2wpkh","privkey_hex":"{sk_hex}","fee_rate_sat_vb":5}}"#,
            "ab".repeat(32)
        );
        let built = build_l1_simple_send_impl(&l1_req).unwrap();
        assert!(built.contains("\"signed\":true"), "built: {built}");
        assert!(built.contains("\"raw_tx_hex\":\""), "built: {built}");

        // Exodus recipient must be rejected by mastercoin-tx Class C safety rule
        let exodus_req = format!(
            r#"{{"network":"testnet","property_id":1,"amount":100000000,"recipient":"mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv","change_address":"{sender_addr}","utxo_txid":"{}","utxo_vout":0,"utxo_value_sats":50000,"utxo_kind":"p2wpkh","privkey_hex":"{sk_hex}"}}"#,
            "ab".repeat(32)
        );
        assert!(build_l1_simple_send_impl(&exodus_req).is_err());

        // QSB zero-secret bundle audit: accepts public bundle, blocks secrets
        let safe_bundle = r#"{"bundle_json":"{\"funding_txid\":\"aa\",\"dest_address\":\"tb1q\",\"pin_sig\":\"30\",\"sig_r1\":\"30\",\"sig_r2\":\"30\",\"txin0_preimage_hex\":\"0102\",\"contains_preimages\":false}","provider":"morpheus"}"#;
        let audited = audit_qsb_bundle_impl(safe_bundle).unwrap();
        assert!(audited.contains("\"safe_public_only\":true"), "audited: {audited}");

        let leaky_bundle = r#"{"bundle_json":"{\"funding_txid\":\"aa\",\"dest_address\":\"tb1q\",\"pin_sig\":\"30\",\"sig_r1\":\"30\",\"sig_r2\":\"30\",\"hors_preimages\":[\"deadbeef\"]}","provider":"colab"}"#;
        assert!(audit_qsb_bundle_impl(leaky_bundle).is_err());

        // Whitespace-padded contains_preimages : true must still be blocked
        let spaced_preimages = r#"{"bundle_json":"{\"funding_txid\":\"aa\",\"dest_address\":\"tb1q\",\"pin_sig\":\"30\",\"sig_r1\":\"30\",\"sig_r2\":\"30\",\"contains_preimages\" : true}","provider":"morpheus"}"#;
        assert!(audit_qsb_bundle_impl(spaced_preimages).is_err());

        // Trailing-dot .onion. host without socks5_proxy must fail closed
        assert!(wallet_create_impl(
            r#"{"passphrase":"strong-mobile-pass","pool_addr":"mastercointest123456.onion.:18700"}"#,
        )
        .is_err());
    }
}
