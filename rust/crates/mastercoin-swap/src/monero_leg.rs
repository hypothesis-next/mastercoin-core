//! Stage C Monero `monero-wallet-rpc` adapter (`MoneroAdapterLeg`), zero-dependency
//! HTTP/1.1 JSON-RPC 2.0 client, original Keccak-256 (`0x01` pad), and Monero Base58
//! standard address encoder.
//!
//! Plugs into the pair-agnostic [`crate::swap_leg::SwapLeg`] trait alongside
//! [`crate::taproot_leg::BitcoinTaprootLeg`].

use std::fmt;
use std::io::{Read, Write};
use std::sync::atomic::{compiler_fence, Ordering};

use mastercoin_wire::hex;

use crate::dleq::{ed_add_mod_l, ed_mul_g_ct, ed_point_to_bytes, ed_reduce_mod_l, U256};
use crate::swap_leg::{ClaimArtifact, LockReceipt, RefundArtifact, SwapError, SwapLeg};

// ---------------------------------------------------------------------------
// Original Keccak-256 (domain separator 0x01 — used by Monero, NOT SHA3-256 0x06)
// ---------------------------------------------------------------------------
const RC: [u64; 24] = [
    0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808a, 0x8000_0000_8000_8000,
    0x0000_0000_0000_808b, 0x0000_0000_8000_0001, 0x8000_0000_8000_8081, 0x8000_0000_0000_8009,
    0x0000_0000_0000_008a, 0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000a,
    0x0000_0000_8000_808b, 0x8000_0000_0000_008b, 0x8000_0000_0000_8089, 0x8000_0000_0000_8003,
    0x8000_0000_0000_8002, 0x8000_0000_0000_0080, 0x0000_0000_0000_800a, 0x8000_0000_8000_000a,
    0x8000_0000_8000_8081, 0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
];

const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= d;
            }
        }
        let mut cur = state[1];
        for i in 0..24 {
            let j = PI[i];
            let tmp = state[j];
            state[j] = cur.rotate_left(RHO[i]);
            cur = tmp;
        }
        for y in 0..5 {
            let base = 5 * y;
            let t = [
                state[base],
                state[base + 1],
                state[base + 2],
                state[base + 3],
                state[base + 4],
            ];
            for x in 0..5 {
                state[base + x] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
            }
        }
        state[0] ^= rc;
    }
}

/// Original Keccak-256 (rate = 136 bytes, domain pad = `0x01`) as used by Monero.
pub fn keccak256(input: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut state = [0u64; 25];
    let mut block = [0u8; RATE];

    let mut pos = 0;
    while pos + RATE <= input.len() {
        for i in 0..(RATE / 8) {
            let off = pos + i * 8;
            let lane = u64::from_le_bytes(input[off..off + 8].try_into().unwrap());
            state[i] ^= lane;
        }
        keccak_f1600(&mut state);
        pos += RATE;
    }

    let rem = &input[pos..];
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] ^= 0x01; // Monero uses original Keccak-256 (0x01), not NIST SHA3-256 (0x06)
    block[RATE - 1] ^= 0x80;

    for i in 0..(RATE / 8) {
        let off = i * 8;
        let lane = u64::from_le_bytes(block[off..off + 8].try_into().unwrap());
        state[i] ^= lane;
    }
    keccak_f1600(&mut state);

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

// ---------------------------------------------------------------------------
// Monero Block-Based Base58 Standard Address Encoding
// ---------------------------------------------------------------------------
const MONERO_B58_ALPHABET: &[u8; 58] =
    b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const ENCODED_BLOCK_SIZES: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];

/// Monero network prefix byte for standard addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoneroNetwork {
    Mainnet,  // 0x12 (18) -> starts with '4'
    Stagenet, // 0x18 (24) -> starts with '5'
    Testnet,  // 0x35 (53) -> starts with '9'
}

impl MoneroNetwork {
    pub fn standard_prefix(&self) -> u8 {
        match self {
            MoneroNetwork::Mainnet => 0x12,
            MoneroNetwork::Stagenet => 0x18,
            MoneroNetwork::Testnet => 0x35,
        }
    }
}

fn encode_monero_b58_block(block: &[u8]) -> String {
    let out_len = ENCODED_BLOCK_SIZES[block.len()];
    let mut num = 0u64;
    for &b in block {
        num = (num << 8) | (b as u64);
    }
    let mut chars = vec![b'1'; out_len];
    let mut i = out_len;
    while num > 0 {
        i -= 1;
        chars[i] = MONERO_B58_ALPHABET[(num % 58) as usize];
        num /= 58;
    }
    String::from_utf8(chars).unwrap()
}

/// Encode raw bytes using Monero's block-based Base58 encoding (8-byte blocks -> 11 chars).
pub fn monero_base58_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(8) {
        out.push_str(&encode_monero_b58_block(chunk));
    }
    out
}

/// Derive a 95-character Monero standard address from `(network, public_spend_key, public_view_key)`.
pub fn encode_monero_standard_address(
    network: MoneroNetwork,
    spend_pk: &[u8; 32],
    view_pk: &[u8; 32],
) -> String {
    let mut payload = [0u8; 69];
    payload[0] = network.standard_prefix();
    payload[1..33].copy_from_slice(spend_pk);
    payload[33..65].copy_from_slice(view_pk);
    let checksum = keccak256(&payload[0..65]);
    payload[65..69].copy_from_slice(&checksum[0..4]);
    monero_base58_encode(&payload)
}

// ---------------------------------------------------------------------------
// Zero-Dependency HTTP/1.1 JSON-RPC 2.0 Client for `monero-wallet-rpc`
// ---------------------------------------------------------------------------

/// Minimal Basic-Auth base64 encoder (RFC 4648).
fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Incoming transfer summary returned by `monero-wallet-rpc` `get_transfers`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MoneroIncomingTransfer {
    pub txid: String,
    pub amount_piconero: u64,
    pub confirmations: u64,
    pub address: String,
}

/// Zero-dependency HTTP/1.1 JSON-RPC 2.0 client targeting `monero-wallet-rpc` (`/json_rpc`).
#[derive(Clone, Debug)]
pub struct MoneroWalletRpcClient {
    /// Host and port, e.g. `"127.0.0.1:38083"` or an `.onion:38083` address via SOCKS5.
    pub endpoint: String,
    /// Optional HTTP Basic credentials `(username, password)`.
    pub basic_auth: Option<(String, String)>,
    /// Optional RFC 1928 SOCKS5 proxy (e.g. `"127.0.0.1:9050"` for Tor).
    pub socks5_proxy: Option<String>,
    pub timeout_ms: u64,
}

impl MoneroWalletRpcClient {
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            basic_auth: None,
            socks5_proxy: None,
            timeout_ms: 60_000,
        }
    }

    pub fn with_basic_auth(mut self, user: impl Into<String>, pass: impl Into<String>) -> Self {
        self.basic_auth = Some((user.into(), pass.into()));
        self
    }

    pub fn with_socks5_proxy(mut self, proxy: impl Into<String>) -> Self {
        self.socks5_proxy = Some(proxy.into());
        self
    }

    /// Execute a raw JSON-RPC 2.0 call against `/json_rpc` and return the raw response body.
    pub fn call_raw(&self, method: &str, params_json: &str) -> Result<String, SwapError> {
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":"0","method":"{}","params":{}}}"#,
            method, params_json
        );
        let mut req = format!(
            "POST /json_rpc HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.endpoint,
            body.len()
        );
        if let Some((u, p)) = &self.basic_auth {
            let creds = base64_encode(format!("{u}:{p}").as_bytes());
            req.push_str(&format!("Authorization: Basic {creds}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(&body);

        let mut stream = crate::btc_rpc::connect_tcp_or_socks5(
            &self.endpoint,
            self.socks5_proxy.as_deref(),
            self.timeout_ms,
        )?;
        stream
            .write_all(req.as_bytes())
            .map_err(|e| SwapError::Rpc(format!("write {}: {e}", self.endpoint)))?;

        const MAX_MONERO_RPC_RESP_BYTES: u64 = 32 * 1024 * 1024;
        let mut resp = Vec::new();
        stream
            .take(MAX_MONERO_RPC_RESP_BYTES + 1)
            .read_to_end(&mut resp)
            .map_err(|e| SwapError::Rpc(format!("read {}: {e}", self.endpoint)))?;
        if (resp.len() as u64) > MAX_MONERO_RPC_RESP_BYTES {
            return Err(SwapError::Rpc(format!(
                "monero-wallet-rpc response from {} exceeded 32 MiB limit",
                self.endpoint
            )));
        }
        let resp_str = String::from_utf8(resp)
            .map_err(|e| SwapError::Rpc(format!("non-utf8 rpc response: {e}")))?;

        let (headers, resp_body) = resp_str
            .split_once("\r\n\r\n")
            .ok_or_else(|| SwapError::Rpc("malformed HTTP response".to_string()))?;
        let status_line = headers.lines().next().unwrap_or("");
        if !status_line.contains(" 200 ") {
            return Err(SwapError::Rpc(format!("HTTP error: {status_line}")));
        }
        if resp_body.contains(r#""error""#) && !resp_body.contains(r#""error":null"#) {
            return Err(SwapError::Rpc(format!("JSON-RPC error: {resp_body}")));
        }
        Ok(resp_body.to_string())
    }

    /// `get_height` -> current wallet height.
    pub fn get_height(&self) -> Result<u64, SwapError> {
        let resp = self.call_raw("get_height", "{}")?;
        extract_json_u64(&resp, "height")
            .ok_or_else(|| SwapError::Rpc(format!("missing height in response: {resp}")))
    }

    /// `get_address` -> primary wallet address.
    pub fn get_address(&self) -> Result<String, SwapError> {
        let resp = self.call_raw("get_address", r#"{"account_index":0}"#)?;
        extract_json_string(&resp, "address")
            .ok_or_else(|| SwapError::Rpc(format!("missing address in response: {resp}")))
    }

    /// `get_transfers` (incoming) -> list of incoming transfers.
    pub fn get_incoming_transfers(&self) -> Result<Vec<MoneroIncomingTransfer>, SwapError> {
        let resp = self.call_raw("get_transfers", r#"{"in":true,"pool":true}"#)?;
        Ok(parse_incoming_transfers(&resp))
    }

    /// `transfer` -> send `amount_piconero` to `dest_address`, returning `tx_hash`.
    pub fn transfer(&self, dest_address: &str, amount_piconero: u64) -> Result<String, SwapError> {
        let params = format!(
            r#"{{"destinations":[{{"amount":{},"address":"{}"}}],"priority":1,"get_tx_key":true}}"#,
            amount_piconero,
            json_escape(dest_address)
        );
        let resp = self.call_raw("transfer", &params)?;
        extract_json_string(&resp, "tx_hash")
            .ok_or_else(|| SwapError::Rpc(format!("missing tx_hash in response: {resp}")))
    }

    /// `sweep_all` -> sweep unlocked balance to `dest_address`, returning first `tx_hash`.
    pub fn sweep_all(&self, dest_address: &str) -> Result<String, SwapError> {
        let params = format!(
            r#"{{"address":"{}","account_index":0}}"#,
            json_escape(dest_address)
        );
        let resp = self.call_raw("sweep_all", &params)?;
        extract_json_string(&resp, "tx_hash")
            .or_else(|| extract_first_array_string(&resp, "tx_hash_list"))
            .ok_or_else(|| SwapError::Rpc(format!("missing tx_hash in sweep_all: {resp}")))
    }

    /// `generate_from_keys` -> provision a spendable lock wallet from derived `(spendkey, viewkey)`
    /// once the adaptor secret `t` has been revealed on the Bitcoin/Omni Taproot leg.
    pub fn generate_from_keys(
        &self,
        filename: &str,
        address: &str,
        spendkey_hex: &str,
        viewkey_hex: &str,
        password: &str,
        restore_height: u64,
    ) -> Result<(), SwapError> {
        let params = format!(
            r#"{{"restore_height":{},"filename":"{}","address":"{}","spendkey":"{}","viewkey":"{}","password":"{}","autosave_current":true}}"#,
            restore_height,
            json_escape(filename),
            json_escape(address),
            json_escape(spendkey_hex),
            json_escape(viewkey_hex),
            json_escape(password),
        );
        let _ = self.call_raw("generate_from_keys", &params)?;
        Ok(())
    }

    /// `refresh` -> synchronize the currently open wallet with the Monero daemon.
    pub fn refresh(&self) -> Result<(), SwapError> {
        let _ = self.call_raw("refresh", "{}")?;
        Ok(())
    }

    /// `get_balance` -> `(balance_piconero, unlocked_balance_piconero)` for account 0.
    pub fn get_balance(&self) -> Result<(u64, u64), SwapError> {
        let resp = self.call_raw("get_balance", r#"{"account_index":0}"#)?;
        let balance = extract_json_u64(&resp, "balance")
            .ok_or_else(|| SwapError::Rpc(format!("missing balance in get_balance: {resp}")))?;
        let unlocked = extract_json_u64(&resp, "unlocked_balance").ok_or_else(|| {
            SwapError::Rpc(format!("missing unlocked_balance in get_balance: {resp}"))
        })?;
        Ok((balance, unlocked))
    }

    /// `open_wallet` -> open an existing wallet file in `monero-wallet-rpc`.
    pub fn open_wallet(&self, filename: &str, password: &str) -> Result<(), SwapError> {
        let params = format!(
            r#"{{"filename":"{}","password":"{}"}}"#,
            json_escape(filename),
            json_escape(password)
        );
        let _ = self.call_raw("open_wallet", &params)?;
        Ok(())
    }

    /// `close_wallet` -> close and save the currently open wallet.
    pub fn close_wallet(&self) -> Result<(), SwapError> {
        let _ = self.call_raw("close_wallet", "{}")?;
        Ok(())
    }

    /// `get_transfer_by_txid` -> `(amount_piconero, confirmations, unlocked)`.
    pub fn get_transfer_by_txid(&self, txid: &str) -> Result<(u64, u64, bool), SwapError> {
        let params = format!(r#"{{"txid":"{}"}}"#, json_escape(txid));
        let resp = self.call_raw("get_transfer_by_txid", &params)?;
        let amount = extract_json_u64(&resp, "amount").unwrap_or(0);
        let confs = extract_json_u64(&resp, "confirmations").unwrap_or(0);
        let unlocked = resp.contains(r#""unlocked": true"#) || resp.contains(r#""unlocked":true"#);
        Ok((amount, confs, unlocked))
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str(r#"\""#),
            '\\' => out.push_str(r#"\\"#),
            '\n' => out.push_str(r#"\n"#),
            '\r' => out.push_str(r#"\r"#),
            '\t' => out.push_str(r#"\t"#),
            c if (c as u32) < 0x20 => out.push_str(&format!(r#"\u{:04x}"#, c as u32)),
            c => out.push(c),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency JSON field extractors for `monero-wallet-rpc`
// ---------------------------------------------------------------------------
fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!(r#""{}""#, key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}

fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let needle = format!(r#""{}""#, key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let inner = &after[1..];
    let end = inner.find('"')?;
    Some(inner[..end].to_string())
}

fn extract_first_array_string(json: &str, key: &str) -> Option<String> {
    let needle = format!(r#""{}""#, key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let lb = rest.find('[')?;
    let after = rest[lb + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let inner = &after[1..];
    let end = inner.find('"')?;
    Some(inner[..end].to_string())
}

fn extract_json_array_objects<'a>(json: &'a str, array_key: &str) -> Vec<&'a str> {
    let mut objects = Vec::new();
    let needle = format!(r#""{}""#, array_key);
    let Some(key_pos) = json.find(&needle) else {
        return objects;
    };
    let after_key = &json[key_pos + needle.len()..];
    let Some(colon_pos) = after_key.find(':') else {
        return objects;
    };
    let after_colon = after_key[colon_pos + 1..].trim_start();
    if !after_colon.starts_with('[') {
        return objects;
    }

    let bytes = after_colon.as_bytes();
    let mut in_str = false;
    let mut esc = false;
    let mut arr_depth = 0usize;
    let mut obj_depth = 0usize;
    let mut obj_start: Option<usize> = None;

    for (i, &b) in bytes.iter().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'[' if obj_depth == 0 => {
                arr_depth += 1;
            }
            b']' if obj_depth == 0 => {
                arr_depth = arr_depth.saturating_sub(1);
                if arr_depth == 0 {
                    break;
                }
            }
            b'{' if arr_depth == 1 => {
                if obj_depth == 0 {
                    obj_start = Some(i);
                }
                obj_depth += 1;
            }
            b'}' if arr_depth == 1 && obj_depth > 0 => {
                obj_depth -= 1;
                if obj_depth == 0 {
                    if let Some(start) = obj_start.take() {
                        objects.push(&after_colon[start..=i]);
                    }
                }
            }
            _ => {}
        }
    }
    objects
}

fn parse_incoming_transfers(json: &str) -> Vec<MoneroIncomingTransfer> {
    let mut out = Vec::new();
    for (arr_key, default_zero_confs) in [("in", false), ("pool", true)] {
        for obj in extract_json_array_objects(json, arr_key) {
            let confs_opt = extract_json_u64(obj, "confirmations")
                .or_else(|| if default_zero_confs { Some(0) } else { None });
            if let (Some(txid), Some(amount), Some(confs)) = (
                extract_json_string(obj, "txid"),
                extract_json_u64(obj, "amount"),
                confs_opt,
            ) {
                let address = extract_json_string(obj, "address").unwrap_or_default();
                out.push(MoneroIncomingTransfer {
                    txid,
                    amount_piconero: amount,
                    confirmations: confs,
                    address,
                });
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Monero Ed25519 Spend-Key Derivation (`x_a + t mod L`) & Zeroization
// ---------------------------------------------------------------------------

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to a byte inside `buf`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Derive the compressed 32-byte Ed25519 public key for a Monero little-endian private key scalar.
pub fn monero_public_from_secret_le(secret_le: &[u8; 32]) -> [u8; 32] {
    let sk = ed_reduce_mod_l(U256::from_le_bytes(secret_le));
    ed_point_to_bytes(ed_mul_g_ct(sk))
}

/// Combine an optional local Monero Ed25519 private spend-key share `x_a` (32-byte little-endian)
/// with the revealed Taproot adaptor secret `t` (32-byte big-endian) modulo the Ed25519 subgroup
/// order `ED_L`, returning the combined Monero spend key `(x_a + t) mod ED_L` in canonical
/// 32-byte little-endian encoding.
pub fn combine_monero_spend_keys(
    local_spend_share_le: Option<&[u8; 32]>,
    adaptor_secret_be: &[u8; 32],
) -> Result<[u8; 32], SwapError> {
    let t_ed = crate::dleq::map_secp_adaptor_secret_to_ed_scalar(adaptor_secret_be).ok_or_else(
        || {
            SwapError::Crypto(
                "adaptor secret is non-canonical or reduces to zero mod Ed25519 L".to_string(),
            )
        },
    )?;
    let combined = match local_spend_share_le {
        Some(share_le) => {
            let x_a = ed_reduce_mod_l(U256::from_le_bytes(share_le));
            ed_add_mod_l(x_a, t_ed)
        }
        None => t_ed,
    };
    if combined.is_zero() {
        return Err(SwapError::Crypto(
            "combined Monero spend key is zero mod Ed25519 L".to_string(),
        ));
    }
    Ok(combined.to_le_bytes())
}

/// Combine two cross-curve share scalars — each a 32-byte big-endian secret valid on both
/// secp256k1 and Ed25519 (e.g. the taker adaptor secret `t` and the maker's spend share
/// `s_maker` extracted from a dual-key Bitcoin refund) — into the 2-of-2 Monero lock
/// spend key `(share_a + share_b) mod ED_L` in canonical 32-byte little-endian encoding.
///
/// This is the taker-side mirror of the maker's claim derivation
/// ([`combine_monero_spend_keys`] with the maker's local share): for the same pair of
/// shares both produce the identical spend key, which is exactly the refund property —
/// when settlement completes the maker claims with `s_maker + t`, and when the maker
/// instead refunds on Bitcoin the revealed `s_maker` lets the taker recover with
/// `t + s_maker`.
pub fn combine_monero_spend_keys_from_shares_be(
    share_a_be: &[u8; 32],
    share_b_be: &[u8; 32],
) -> Result<[u8; 32], SwapError> {
    let a_ed = crate::dleq::map_secp_adaptor_secret_to_ed_scalar(share_a_be).ok_or_else(|| {
        SwapError::Crypto(
            "first Monero spend share is non-canonical or reduces to zero mod Ed25519 L"
                .to_string(),
        )
    })?;
    let b_ed = crate::dleq::map_secp_adaptor_secret_to_ed_scalar(share_b_be).ok_or_else(|| {
        SwapError::Crypto(
            "second Monero spend share is non-canonical or reduces to zero mod Ed25519 L"
                .to_string(),
        )
    })?;
    let combined = ed_add_mod_l(a_ed, b_ed);
    if combined.is_zero() {
        return Err(SwapError::Crypto(
            "combined Monero spend key is zero mod Ed25519 L".to_string(),
        ));
    }
    Ok(combined.to_le_bytes())
}

// ---------------------------------------------------------------------------
// Pair-Agnostic `SwapLeg` Implementation for Monero (`MoneroAdapterLeg`)
// ---------------------------------------------------------------------------

/// Optional `monero-wallet-rpc` provisioning parameters for importing the derived
/// combined spend key `(x_a + t) mod L` via `generate_from_keys` + `refresh`
/// immediately before sweeping locked XMR.
#[derive(Clone)]
pub struct MoneroWalletProvision {
    /// Shared Ed25519 private view key `v_lock` (32-byte little-endian scalar).
    pub view_sk_le: [u8; 32],
    /// Monero blockchain height to restore from when importing keys.
    pub restore_height: u64,
    /// Wallet filename passed to `monero-wallet-rpc` `generate_from_keys`.
    pub wallet_filename: String,
    /// Wallet password passed to `monero-wallet-rpc` `generate_from_keys`.
    pub password: String,
}

impl fmt::Debug for MoneroWalletProvision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MoneroWalletProvision")
            .field("view_sk_le", &"[redacted]")
            .field("restore_height", &self.restore_height)
            .field("wallet_filename", &self.wallet_filename)
            .field("password", &"[redacted]")
            .finish()
    }
}

/// Taker-side refund material for the 2-of-2 Monero lock, populated only once the
/// deadline mechanism has released the maker's spend share: the maker reclaiming its
/// BTC through the dual-key CSV refund leaf (Taproot script path) publishes a completed
/// adaptor signature from which `s_maker` is extracted on-chain
/// (`extract_maker_share_from_refund_sig`). Before that reveal no unilateral XMR
/// refund exists, and [`MoneroAdapterLeg::build_refund`] fails closed.
#[derive(Clone)]
pub struct MoneroRefundProvision {
    /// Wallet provisioning (shared view key + restore data) for importing the
    /// reconstructed lock spend key via `generate_from_keys` before the refund sweep.
    pub wallet: MoneroWalletProvision,
    /// Taker's own adaptor secret `t` (32-byte big-endian cross-curve scalar).
    pub taker_secret_be: [u8; 32],
    /// Maker spend share `s_maker` (32-byte big-endian cross-curve scalar) extracted
    /// from the confirmed Bitcoin dual-key refund witness.
    pub extracted_maker_share_be: [u8; 32],
}

impl fmt::Debug for MoneroRefundProvision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MoneroRefundProvision")
            .field("wallet", &self.wallet)
            .field("taker_secret_be", &"[redacted]")
            .field("extracted_maker_share_be", &"[redacted]")
            .finish()
    }
}

/// Stage C Monero `monero-wallet-rpc` adapter implementing [`SwapLeg`].
#[derive(Clone, Debug)]
pub struct MoneroAdapterLeg {
    pub network: MoneroNetwork,
    /// Shared Ed25519 spend public key `S_lock = S_a + T_ed` (32 bytes).
    pub lock_spend_pk: [u8; 32],
    /// Shared Ed25519 view public key `V_lock = V_a + V_b` (32 bytes).
    pub lock_view_pk: [u8; 32],
    /// Optional local Ed25519 private spend-key share `x_a` (32-byte little-endian scalar).
    /// When `Some(x_a)`, claiming derives `(x_a + t) mod L` and verifies it matches `lock_spend_pk`.
    /// When `None`, claiming derives `t mod L` directly and verifies `t * G_ed == lock_spend_pk`.
    pub local_spend_share: Option<[u8; 32]>,
    /// Optional wallet provisioning config for live `generate_from_keys` + `refresh` before sweep.
    pub claim_wallet_provision: Option<MoneroWalletProvision>,
    /// Destination address for claiming / sweeping the locked XMR once secret `t` is known.
    pub claim_dest_address: String,
    /// Destination address for refund sweep if the swap aborts.
    pub refund_dest_address: String,
    /// Optional taker refund material; `build_refund` refuses while this is `None`
    /// (i.e. until the maker's spend share has been revealed by its Bitcoin refund).
    pub refund_provision: Option<MoneroRefundProvision>,
    pub min_confs: u64,
    pub rpc: MoneroWalletRpcClient,
}

impl MoneroAdapterLeg {
    pub fn lock_standard_address(&self) -> String {
        encode_monero_standard_address(self.network, &self.lock_spend_pk, &self.lock_view_pk)
    }

    /// Derive the full Monero Ed25519 private spend key (`(x_a + t) mod L` or `t mod L`)
    /// from the revealed 32-byte big-endian Taproot adaptor secret `t`, and cryptographically
    /// verify that its public key matches `self.lock_spend_pk`.
    pub fn derive_claim_spend_key(
        &self,
        adaptor_secret_be: &[u8; 32],
    ) -> Result<[u8; 32], SwapError> {
        let mut combined_sk_le =
            combine_monero_spend_keys(self.local_spend_share.as_ref(), adaptor_secret_be)?;
        let derived_pk = monero_public_from_secret_le(&combined_sk_le);
        if derived_pk != self.lock_spend_pk {
            zeroize_bytes(&mut combined_sk_le);
            return Err(SwapError::InvalidProof(
                "derived Monero spend key does not match lock_spend_pk".to_string(),
            ));
        }
        Ok(combined_sk_le)
    }

    /// Derive the full Monero lock spend key on the refund path from the taker's own
    /// adaptor secret `t` and the maker share `s_maker` extracted from the confirmed
    /// Bitcoin dual-key refund witness, verifying it matches `lock_spend_pk`. A wrong
    /// share is rejected here, before any wallet RPC is touched.
    pub fn derive_refund_spend_key(
        &self,
        taker_secret_be: &[u8; 32],
        extracted_maker_share_be: &[u8; 32],
    ) -> Result<[u8; 32], SwapError> {
        let mut combined_sk_le =
            combine_monero_spend_keys_from_shares_be(taker_secret_be, extracted_maker_share_be)?;
        let derived_pk = monero_public_from_secret_le(&combined_sk_le);
        if derived_pk != self.lock_spend_pk {
            zeroize_bytes(&mut combined_sk_le);
            return Err(SwapError::InvalidProof(
                "extracted maker share does not reconstruct lock_spend_pk".to_string(),
            ));
        }
        Ok(combined_sk_le)
    }

    /// Import the lock wallet (`generate_from_keys`, falling back to `open_wallet`)
    /// and refresh it, given a verified combined spend key. Shared by claim & refund.
    fn provision_lock_wallet(
        &self,
        combined_sk_le: &[u8; 32],
        prov: &MoneroWalletProvision,
    ) -> Result<(), SwapError> {
        if monero_public_from_secret_le(&prov.view_sk_le) != self.lock_view_pk {
            return Err(SwapError::InvalidProof(
                "Monero view_sk_le does not match lock_view_pk".to_string(),
            ));
        }
        let lock_addr = self.lock_standard_address();
        let mut spend_hex = hex::encode(combined_sk_le);
        let mut view_hex = hex::encode(&prov.view_sk_le);
        let gen_res = self.rpc.generate_from_keys(
            &prov.wallet_filename,
            &lock_addr,
            &spend_hex,
            &view_hex,
            &prov.password,
            prov.restore_height,
        );
        // SAFETY: zeroizing valid UTF-8 ASCII hex bytes with NULs before dropping String.
        unsafe {
            zeroize_bytes(spend_hex.as_bytes_mut());
            zeroize_bytes(view_hex.as_bytes_mut());
        }
        match gen_res {
            Ok(()) => {}
            Err(gen_err) => self
                .rpc
                .open_wallet(&prov.wallet_filename, &prov.password)
                .map_err(|open_err| {
                    SwapError::Rpc(format!(
                        "generate_from_keys failed ({gen_err}) and open_wallet fallback failed ({open_err})"
                    ))
                })?,
        }
        self.rpc.refresh()
    }
}

impl SwapLeg for MoneroAdapterLeg {
    fn leg_id(&self) -> &'static str {
        match self.network {
            MoneroNetwork::Mainnet => "xmr-mainnet-rpc",
            MoneroNetwork::Stagenet => "xmr-stagenet-rpc",
            MoneroNetwork::Testnet => "xmr-testnet-rpc",
        }
    }

    fn asset_symbol(&self) -> &'static str {
        "XMR"
    }

    fn min_confirmations(&self) -> u64 {
        self.min_confs
    }

    fn lock_address(&self) -> Result<String, SwapError> {
        Ok(self.lock_standard_address())
    }

    fn verify_lock(&self, expected_amount: u64) -> Result<LockReceipt, SwapError> {
        let lock_addr = self.lock_standard_address();
        let transfers = self.rpc.get_incoming_transfers()?;
        // Find an incoming transfer matching lock_addr (or any transfer if wallet is dedicated)
        // with at least `expected_amount` piconero.
        let matching = transfers
            .into_iter()
            .filter(|t| {
                t.amount_piconero >= expected_amount
                    && (t.address.is_empty() || t.address == lock_addr)
            })
            .max_by_key(|t| t.confirmations)
            .ok_or_else(|| {
                SwapError::InvalidProof(format!(
                    "no Monero incoming transfer >= {expected_amount} piconero found for {lock_addr}"
                ))
            })?;

        Ok(LockReceipt {
            txid: matching.txid,
            amount_atomic: matching.amount_piconero,
            confirmations: matching.confirmations,
            lock_address: lock_addr,
        })
    }

    fn claim_with_secret(&self, secret: &[u8; 32]) -> Result<ClaimArtifact, SwapError> {
        // Derive and verify the combined Monero spend key `(x_a + t) mod L` from the
        // adaptor secret `t` revealed on the Bitcoin/Omni Taproot leg.
        let mut combined_sk_le = self.derive_claim_spend_key(secret)?;
        let provision_res = if let Some(prov) = &self.claim_wallet_provision {
            self.provision_lock_wallet(&combined_sk_le, prov)
        } else {
            Ok(())
        };
        zeroize_bytes(&mut combined_sk_le);
        provision_res?;

        let tx_hash = self.rpc.sweep_all(&self.claim_dest_address)?;
        Ok(ClaimArtifact {
            txid_or_hex: tx_hash,
            revealed_secret: None,
        })
    }

    fn extract_secret_from_claim(&self, _claim: &ClaimArtifact) -> Result<[u8; 32], SwapError> {
        Err(SwapError::InvalidState(
            "Monero RingCT claims do not reveal adaptor secrets on-chain; extract the secret from the Taproot adaptor leg first".to_string(),
        ))
    }

    /// Refund the 2-of-2 Monero lock to `refund_dest_address` (swap audit F1).
    ///
    /// Monero has no script or timelock opcode, so the deadline lives on the Bitcoin
    /// leg: the lock spend key is `s_maker + t`, and the taker can reconstruct it only
    /// after the maker's dual-key CSV refund reveals `s_maker` on-chain (the maker
    /// cannot reclaim its BTC without that reveal, and forfeits the BTC if it never
    /// refunds — the key path remains spendable only via the taker's claim). Until
    /// `refund_provision` carries that extracted share this fails closed with
    /// [`SwapError::InvalidState`] and never touches the wallet RPC; a share that
    /// does not reconstruct `lock_spend_pk` fails with [`SwapError::InvalidProof`],
    /// also before any RPC. There is deliberately no unconditional sweep of whatever
    /// wallet happens to be open: that was the pre-audit dead path, usable only by a
    /// party that already held the full spend key (i.e. could claim, not refund).
    fn build_refund(&self) -> Result<RefundArtifact, SwapError> {
        let Some(refund) = &self.refund_provision else {
            return Err(SwapError::InvalidState(
                "Monero refund unavailable: maker spend share not yet revealed by a confirmed Bitcoin dual-key CSV refund".to_string(),
            ));
        };
        let mut combined_sk_le = self.derive_refund_spend_key(
            &refund.taker_secret_be,
            &refund.extracted_maker_share_be,
        )?;
        let provision_res = self.provision_lock_wallet(&combined_sk_le, &refund.wallet);
        zeroize_bytes(&mut combined_sk_le);
        provision_res?;

        let tx_hash = self.rpc.sweep_all(&self.refund_dest_address)?;
        Ok(RefundArtifact {
            txid_or_hex: tx_hash,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dleq::{ed_add, ed_bytes_to_point, ED_L};
    use mastercoin_wire::hash::sha256;

    #[test]
    fn test_combine_monero_spend_keys_matches_ed25519_point_sum_and_wraps_mod_l() {
        // Test both normal addition and modular wraparound across ED_L.
        let (x_a_near_l, _) = ED_L.sub(U256::from_u64(7));
        let x_a_le = x_a_near_l.to_le_bytes();
        let t_be = U256::from_u64(19).to_be_bytes();

        let combined_le = combine_monero_spend_keys(Some(&x_a_le), &t_be).expect("combine");
        // (L - 7) + 19 mod L == 12
        assert_eq!(U256::from_le_bytes(&combined_le), U256::from_u64(12));

        let x_a_pk = monero_public_from_secret_le(&x_a_le);
        let t_pk = ed_point_to_bytes(ed_mul_g_ct(U256::from_be_bytes(&t_be)));
        let sum_pk = ed_point_to_bytes(ed_add(
            ed_bytes_to_point(&x_a_pk).unwrap(),
            ed_bytes_to_point(&t_pk).unwrap(),
        ));
        assert_eq!(monero_public_from_secret_le(&combined_le), sum_pk);

        // Zero adaptor secret must be rejected
        assert!(matches!(
            combine_monero_spend_keys(Some(&x_a_le), &[0u8; 32]),
            Err(SwapError::Crypto(_))
        ));
        // Cancellation (x_a + t == 0 mod L) must be rejected
        assert!(matches!(
            combine_monero_spend_keys(Some(&x_a_le), &U256::from_u64(7).to_be_bytes()),
            Err(SwapError::Crypto(_))
        ));
    }

    #[test]
    fn test_monero_leg_derives_spend_key_and_rejects_secret_extraction() {
        let x_a = ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"maker-xmr-share")));
        let x_a_le = x_a.to_le_bytes();
        let mut t_be = [0u8; 32];
        t_be[8..32].copy_from_slice(&sha256(b"adaptor-secret-192")[0..24]);
        let combined_le = combine_monero_spend_keys(Some(&x_a_le), &t_be).unwrap();
        let lock_spend_pk = monero_public_from_secret_le(&combined_le);
        let lock_view_pk = monero_public_from_secret_le(&sha256(b"shared-view-key"));

        let leg = MoneroAdapterLeg {
            network: MoneroNetwork::Stagenet,
            lock_spend_pk,
            lock_view_pk,
            local_spend_share: Some(x_a_le),
            claim_wallet_provision: None,
            claim_dest_address: "5dest".to_string(),
            refund_dest_address: "5refund".to_string(),
            refund_provision: None,
            min_confs: 10,
            rpc: MoneroWalletRpcClient::new("127.0.0.1:1"),
        };

        assert_eq!(leg.derive_claim_spend_key(&t_be).unwrap(), combined_le);

        // Wrong secret must fail before touching RPC
        let mut wrong_t = t_be;
        wrong_t[31] ^= 1;
        assert!(matches!(
            leg.claim_with_secret(&wrong_t),
            Err(SwapError::InvalidProof(_))
        ));

        // Monero RingCT claims never reveal adaptor secrets on-chain
        let fake_claim = ClaimArtifact {
            txid_or_hex: "deadbeef".to_string(),
            revealed_secret: Some(t_be),
        };
        assert!(matches!(
            leg.extract_secret_from_claim(&fake_claim),
            Err(SwapError::InvalidState(_))
        ));
    }

    #[test]
    fn test_parse_incoming_transfers_real_monero_wallet_rpc_nested_subaddr_index() {
        let real_rpc_json = r#"{
            "id": "0",
            "jsonrpc": "2.0",
            "result": {
                "in": [{
                    "address": "55LTR8KniP4LQGJSPtbYDacR7dz8RBFnsfAKMaMuwUNYX6aQbBcovzDPyrQF9KXF9tVU6Xk3K8no1BywnJX6GvZX8yJsXvt",
                    "amount": 750000000000,
                    "confirmations": 12,
                    "double_spend_seen": false,
                    "fee": 35120000,
                    "height": 1524100,
                    "locked": false,
                    "note": "swap {note} [test]",
                    "payment_id": "0000000000000000",
                    "subaddr_index": {"major": 0, "minor": 0},
                    "subaddr_indices": [{"major": 0, "minor": 0}],
                    "suggested_confirmations_threshold": 1,
                    "timestamp": 1730000000,
                    "txid": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                    "type": "in",
                    "unlock_time": 0
                }],
                "pool": [{
                    "address": "55LTR8KniP4LQGJSPtbYDacR7dz8RBFnsfAKMaMuwUNYX6aQbBcovzDPyrQF9KXF9tVU6Xk3K8no1BywnJX6GvZX8yJsXvt",
                    "amount": 1000000000,
                    "double_spend_seen": false,
                    "note": "",
                    "subaddr_index": {"major": 0, "minor": 0},
                    "txid": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
                    "type": "pool"
                }]
            }
        }"#;
        let parsed = parse_incoming_transfers(real_rpc_json);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].txid, "c".repeat(64));
        assert_eq!(parsed[0].amount_piconero, 750_000_000_000);
        assert_eq!(parsed[0].confirmations, 12);
        assert!(parsed[0].address.starts_with("55LTR8"));
        assert_eq!(parsed[1].txid, "d".repeat(64));
        assert_eq!(parsed[1].amount_piconero, 1_000_000_000);
        assert_eq!(parsed[1].confirmations, 0);
    }
}
