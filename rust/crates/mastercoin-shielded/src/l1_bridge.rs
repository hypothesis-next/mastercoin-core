//! Rust L1 Bridge Watcher, Reorg-Safe `MSC1` Anchor Verifier, and Automated
//! Peg-In / Freeze-Safe Peg-Out Coordinator (`l1_bridge.rs`).
//!
//! Zero external dependencies. Bridges unmodified `omnicored` L1 (standard Type-0
//! SimpleSend + 48-byte `MSC1` `OP_RETURN` anchors) with `ShieldedPoolServer`:
//! - Watches confirmed L1 Omni SimpleSend deposits to `peg_address` (with `min_confirmations`
//!   finality and automatic Bitcoin L1 reorg rollback).
//! - Mints Hybrid PQ (`ML-KEM-768 + X25519`) shielded notes into `ShieldedPoolServer` via
//!   `POST /v2/pegin` (idempotent per L1 `txid`).
//! - Dispatches batched L1 peg-out sends while enforcing issuer freeze lists (blocking frozen
//!   exit addresses without freezing the 2-of-3 bridge reserve).
//! - Verifies 48-byte `MSC1` L1 `OP_RETURN` checkpoints with reorg rollback and equivocation detection.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use mastercoin_wire::hex;

use crate::sha256::sha256;
use crate::timing::{BridgeTimingPolicy, ResponsePacer};
use crate::wal::decode_checkpoint_opreturn;
use crate::wallet_daemon::{
    build_hybrid_pegin_note, connect_tcp_or_socks5, http_request, HybridShieldedAddress,
};
use crate::zeroize::ct_eq_bytes;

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

/// Canonical shielded asset ID for native Bitcoin / Signet sBTC (matches `OMNI_PROPERTY_BTC = 0`).
pub const BTC_ASSET_ID: u32 = 0;

/// Maximum valid Bitcoin supply in satoshis (21,000,000 BTC).
const MAX_BTC_SATS: u64 = 2_100_000_000_000_000;

/// Parsed native Bitcoin / Signet sBTC deposit output (including QSB Config A spends)
/// discovered in a confirmed block via `getblock <hash> 2` (works on pruned nodes without `-txindex`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeBtcDeposit {
    pub txid: String,
    pub vout: u32,
    pub deposit_address: String,
    pub amount_sat: u64,
    pub block_height: u64,
}

/// Parsed Omni Type-0 SimpleSend transaction returned by `omni_gettransaction`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmniSimpleSendTx {
    pub txid: String,
    pub sending_address: String,
    pub reference_address: String,
    pub property_id: u32,
    pub amount_atomic: u64,
    pub valid: bool,
    pub confirmations: u64,
    pub block_height: u64,
}

/// Zero-dependency HTTP/1.1 JSON-RPC client for `omnicored` (with optional SOCKS5/Tor).
#[derive(Clone, Debug)]
pub struct OmniRpcClient {
    pub endpoint: String,
    pub basic_auth: Option<(String, String)>,
    pub socks5_proxy: Option<String>,
    pub timeout_secs: u64,
}

impl OmniRpcClient {
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            basic_auth: None,
            socks5_proxy: None,
            timeout_secs: 15,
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

    pub fn call_raw(&self, method: &str, params_json: &str) -> Result<String, String> {
        let body = format!(
            r#"{{"jsonrpc":"1.0","id":"mc-bridge","method":"{method}","params":{params_json}}}"#
        );
        let mut req = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.endpoint,
            body.len()
        );
        if let Some((u, p)) = &self.basic_auth {
            let creds = base64_encode(format!("{u}:{p}").as_bytes());
            req.push_str(&format!("Authorization: Basic {creds}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(&body);

        let mut stream = connect_tcp_or_socks5(
            &self.endpoint,
            self.socks5_proxy.as_deref(),
            self.timeout_secs,
        )?;
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("omni rpc write: {e}"))?;
        let mut resp = Vec::new();
        stream
            .read_to_end(&mut resp)
            .map_err(|e| format!("omni rpc read: {e}"))?;
        let resp_str = String::from_utf8(resp).map_err(|e| format!("omni rpc utf8: {e}"))?;
        let (headers, resp_body) = resp_str
            .split_once("\r\n\r\n")
            .ok_or_else(|| "malformed omni rpc http response".to_string())?;
        let status = headers.lines().next().unwrap_or("");
        if !status.contains(" 200 ") {
            return Err(format!("omni rpc HTTP {status}: {resp_body}"));
        }
        if resp_body.contains(r#""error""#) && !resp_body.contains(r#""error":null"#) {
            return Err(format!("omni rpc error: {resp_body}"));
        }
        Ok(resp_body.to_string())
    }

    pub fn get_block_count(&self) -> Result<u64, String> {
        let resp = self.call_raw("getblockcount", "[]")?;
        extract_json_u64(&resp, "result").ok_or_else(|| format!("missing getblockcount: {resp}"))
    }

    pub fn get_block_hash(&self, height: u64) -> Result<String, String> {
        let resp = self.call_raw("getblockhash", &format!("[{height}]"))?;
        extract_json_str(&resp, "result").ok_or_else(|| format!("missing getblockhash: {resp}"))
    }

    /// Fetch a confirmed block with full decoded transactions (`getblock <hash> 2`).
    /// Works on pruned nodes (`-prune=550`) without requiring `-txindex=1`.
    pub fn get_block_verbose_tx(&self, block_hash: &str) -> Result<String, String> {
        if block_hash.len() != 64 || !block_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid 64-hex block hash".to_string());
        }
        self.call_raw("getblock", &format!(r#"["{block_hash}",2]"#))
    }

    pub fn omni_list_block_transactions(&self, height: u64) -> Result<Vec<String>, String> {
        let resp = self.call_raw("omni_listblocktransactions", &format!("[{height}]"))?;
        Ok(extract_json_string_array(&resp, "result"))
    }

    pub fn omni_get_transaction(&self, txid: &str) -> Result<OmniSimpleSendTx, String> {
        let resp = self.call_raw("omni_gettransaction", &format!(r#"["{txid}"]"#))?;
        let sending_address = extract_json_str(&resp, "sendingaddress").unwrap_or_default();
        let reference_address = extract_json_str(&resp, "referenceaddress").unwrap_or_default();
        let property_id = extract_json_u64(&resp, "propertyid").unwrap_or(0) as u32;
        let amount_atomic = extract_decimal_8_atomic(&resp, "amount").unwrap_or(0);
        let valid = resp.contains(r#""valid":true"#) || resp.contains(r#""valid": true"#);
        let confirmations = extract_json_u64(&resp, "confirmations").unwrap_or(0);
        let block_height = extract_json_u64(&resp, "block").unwrap_or(0);
        Ok(OmniSimpleSendTx {
            txid: txid.to_string(),
            sending_address,
            reference_address,
            property_id,
            amount_atomic,
            valid,
            confirmations,
            block_height,
        })
    }

    /// Broadcast an L1 Omni Type-0 SimpleSend peg-out from `from_address` to `to_address`.
    pub fn omni_send(
        &self,
        from_address: &str,
        to_address: &str,
        property_id: u32,
        amount_atomic: u64,
    ) -> Result<String, String> {
        validate_safe_rpc_str(from_address, "from_address")?;
        validate_safe_rpc_str(to_address, "to_address")?;
        let whole = amount_atomic / 100_000_000;
        let frac = amount_atomic % 100_000_000;
        let amt_str = format!("{whole}.{frac:08}");
        let params = format!(r#"["{from_address}","{to_address}",{property_id},"{amt_str}"]"#);
        let resp = self.call_raw("omni_send", &params)?;
        extract_json_str(&resp, "result").ok_or_else(|| format!("missing omni_send txid: {resp}"))
    }

    /// Broadcast a native Bitcoin / Signet sBTC (`BTC_ASSET_ID = 0`) peg-out via `sendtoaddress`.
    pub fn send_to_address_btc(&self, to_address: &str, amount_sat: u64) -> Result<String, String> {
        validate_safe_rpc_str(to_address, "to_address")?;
        if amount_sat == 0 || amount_sat > MAX_BTC_SATS {
            return Err(format!("invalid BTC peg-out amount_sat: {amount_sat}"));
        }
        let whole = amount_sat / 100_000_000;
        let frac = amount_sat % 100_000_000;
        let amt_str = format!("{whole}.{frac:08}");
        let params = format!(r#"["{to_address}","{amt_str}"]"#);
        let resp = self.call_raw("sendtoaddress", &params)?;
        extract_json_str(&resp, "result")
            .ok_or_else(|| format!("missing sendtoaddress txid: {resp}"))
    }
}

fn validate_safe_rpc_str(val: &str, name: &str) -> Result<(), String> {
    if val.is_empty()
        || val.len() > 256
        || val
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || b == b'"' || b == b'\\')
    {
        return Err(format!("invalid characters in {name}"));
    }
    Ok(())
}

/// Split an arbitrary atomic amount into canonical power-of-10 denominations (up to `max_chunks`
/// outputs, folding any remainder into the final chunk) to reduce L1 exact-amount fingerprinting.
pub fn split_canonical_denominations(amount_atomic: u64, max_chunks: usize) -> Vec<u64> {
    if amount_atomic == 0 {
        return Vec::new();
    }
    let cap = max_chunks.max(1);
    // Power-of-10 canonical denominations from 10,000.0 down to 0.01 (in 10^-8 atomic units)
    const DENOMS: &[u64] = &[
        1_000_000_000_000, // 10,000
        100_000_000_000,   // 1,000
        10_000_000_000,    // 100
        1_000_000_000,     // 10
        100_000_000,       // 1
        10_000_000,        // 0.1
        1_000_000,         // 0.01
    ];
    let mut rem = amount_atomic;
    let mut out = Vec::new();
    for &d in DENOMS {
        while rem >= d && out.len() + 1 < cap {
            out.push(d);
            rem -= d;
        }
    }
    if rem > 0 {
        out.push(rem);
    }
    out
}

/// Bech32 data character set (BIP-173 / BIP-350).
const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for &v in values {
        let b = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ v as u32;
        for (i, g) in GEN.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
    let mut out: Vec<u8> = hrp.bytes().map(|b| b >> 5).collect();
    out.push(0);
    out.extend(hrp.bytes().map(|b| b & 31));
    out
}

/// Convert `from`-bit groups to `to`-bit groups (BIP-173 convertbits). With
/// `pad = false` any excess or non-zero padding is an error, as required for
/// witness programs.
fn convertbits_no_pad(data: &[u8], from: u32, to: u32) -> Result<Vec<u8>, String> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::new();
    let maxv: u32 = (1 << to) - 1;
    for &v in data {
        acc = (acc << from) | v as u32;
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(((acc >> bits) & maxv) as u8);
        }
    }
    if bits >= from {
        return Err("excess padding in bech32 data".to_string());
    }
    if bits > 0 && ((acc << (to - bits)) & maxv) != 0 {
        return Err("non-zero padding in bech32 data".to_string());
    }
    Ok(out)
}

/// Validate a segwit (bech32 / bech32m) exit address: checksum, HRP, witness
/// version and witness-program length, per BIP-173 / BIP-350.
fn validate_segwit_address(address: &str, hrp: &str, data_part: &str) -> Result<(), String> {
    let bad = |why: &str| format!("invalid exit address {address:?}: {why}");
    if address.len() > 90 {
        return Err(bad("exceeds the 90-character bech32 limit"));
    }
    let has_lower = address.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = address.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err(bad("mixed-case bech32 string"));
    }
    let lower = address.to_ascii_lowercase();
    let data_str = &lower[hrp.len() + 1..];
    let _ = data_part;
    if data_str.len() < 7 {
        return Err(bad("bech32 data part too short"));
    }
    let mut data: Vec<u8> = Vec::with_capacity(data_str.len());
    for c in data_str.bytes() {
        match BECH32_CHARSET.iter().position(|&x| x == c) {
            Some(p) => data.push(p as u8),
            None => return Err(bad("character outside the bech32 charset")),
        }
    }
    let mut pm_input = bech32_hrp_expand(hrp);
    pm_input.extend_from_slice(&data);
    let polymod = bech32_polymod(&pm_input);
    let encoding = match polymod {
        1 => "bech32",
        0x2bc8_30a3 => "bech32m",
        _ => return Err(bad("bech32 checksum mismatch")),
    };
    let payload = &data[..data.len() - 6];
    let version = payload[0];
    if version > 16 {
        return Err(bad("witness version above 16"));
    }
    let program = convertbits_no_pad(&payload[1..], 5, 8).map_err(|e| bad(&e))?;
    if program.len() < 2 || program.len() > 40 {
        return Err(bad("witness program length outside 2..=40 bytes"));
    }
    if version == 0 {
        if encoding != "bech32" {
            return Err(bad("witness version 0 must use bech32, not bech32m"));
        }
        if program.len() != 20 && program.len() != 32 {
            return Err(bad("witness version 0 program must be 20 or 32 bytes"));
        }
    } else {
        if encoding != "bech32m" {
            return Err(bad("witness version 1+ must use bech32m, not bech32"));
        }
        if version == 1 && program.len() != 32 {
            return Err(bad("taproot (version 1) program must be 32 bytes"));
        }
    }
    Ok(())
}

/// Validate a legacy base58check exit address (P2PKH / P2SH, mainnet or
/// testnet): alphabet, 25-byte length, version byte and the double-SHA256
/// checksum. Omni property exits have historically used base58 addresses, so
/// the queue accepts them only with a fully valid checksum.
fn validate_base58check_address(address: &str) -> Result<(), String> {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let bad = |why: &str| format!("invalid exit address {address:?}: {why}");
    // Little-endian base-256 accumulator.
    let mut le: Vec<u8> = Vec::new();
    for c in address.bytes() {
        let mut carry = match ALPHABET.iter().position(|&x| x == c) {
            Some(p) => p as u32,
            None => return Err(bad("character outside the base58 alphabet")),
        };
        for b in le.iter_mut() {
            let cur = (*b as u32) * 58 + carry;
            *b = (cur & 0xff) as u8;
            carry = cur >> 8;
        }
        while carry > 0 {
            le.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let leading_zeros = address.bytes().take_while(|&b| b == b'1').count();
    let mut payload = vec![0u8; leading_zeros];
    payload.extend(le.iter().rev());
    if payload.len() != 25 {
        return Err(bad("base58check payload must be 25 bytes"));
    }
    match payload[0] {
        0x00 | 0x05 | 0x6f | 0xc4 => {}
        v => return Err(bad(&format!("unknown base58 version byte 0x{v:02x}"))),
    }
    let checksum = sha256(&sha256(&payload[..21]));
    if checksum[..4] != payload[21..] {
        return Err(bad("base58check checksum mismatch"));
    }
    Ok(())
}

/// Fully validate an L1 peg-out destination address at queue time
/// (PR #398 finding 2). Before this check, `queue_pegout` accepted any string
/// (e.g. `bc1qnotarealaddress`): the node only refused it at broadcast time,
/// after the exit had already been counted against the reserve, permanently
/// burning reserve headroom until an operator intervened. A rejected address
/// must never be persisted as a pending exit, so this runs first in every
/// queue/admission path (before any reserve/turnstile accounting, once the
/// turnstile ledger from the #271/#345 stack lands on this branch).
///
/// Accepted forms — exactly what the node will accept for the actual send:
/// segwit bech32 (witness v0) / bech32m (v1+) with HRP `bc` or `tb`, and
/// legacy base58check P2PKH/P2SH (mainnet or testnet version bytes).
pub fn validate_exit_address(address: &str) -> Result<(), String> {
    if address.is_empty() || address.trim() != address {
        return Err(format!(
            "invalid exit address {address:?}: empty or whitespace-padded"
        ));
    }
    if let Some(pos) = address.rfind('1') {
        let (hrp_raw, _) = address.split_at(pos);
        let hrp = hrp_raw.to_ascii_lowercase();
        let data_part = &address[pos + 1..];
        let looks_bech32 = !hrp.is_empty()
            && hrp.bytes().all(|b| b.is_ascii_alphabetic())
            && data_part.len() >= 7
            && data_part
                .bytes()
                .all(|b| BECH32_CHARSET.contains(&b.to_ascii_lowercase()));
        if looks_bech32 {
            if hrp != "bc" && hrp != "tb" {
                return Err(format!(
                    "invalid exit address {address:?}: unsupported bech32 HRP {hrp:?} (expected bc or tb)"
                ));
            }
            return validate_segwit_address(address, &hrp, data_part);
        }
    }
    validate_base58check_address(address)
}

/// Pending L1 peg-out exit queued from a verified `ShieldedTransferM2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingPegout {
    pub asset_id: u32,
    pub amount_atomic: u64,
    pub exit_address: String,
    /// Earliest pool epoch at which this peg-out may be broadcast on L1 (timing decorrelation).
    pub release_after_epoch: u32,
}

/// Automated Rust L1 Bridge Watcher connecting `omnicored` <-> `ShieldedPoolServer`.
pub struct L1BridgeWatcher {
    pub rpc: OmniRpcClient,
    pub pool_addr: String,
    pub pool_admin_token_hex: String,
    pub peg_address: String,
    pub allowed_assets: BTreeSet<u32>,
    pub min_confirmations: u64,
    /// Minimum epoch delay before a queued peg-out is broadcast on L1 (0 = immediate).
    pub pegout_delay_epochs: u32,
    /// When true, splits mature peg-outs into canonical power-of-10 denominations before broadcast.
    pub canonical_split_enabled: bool,
    /// Map of L1 sender address -> recipient `HybridShieldedAddress` registered for Omni peg-in.
    pub pegin_intents: BTreeMap<String, HybridShieldedAddress>,
    /// Map of L1 native BTC/sBTC deposit address -> recipient `HybridShieldedAddress` for
    /// `BTC_ASSET_ID = 0` peg-ins (works for both classical and QSB Config A L1 spends!).
    pub btc_deposit_intents: BTreeMap<String, HybridShieldedAddress>,
    /// Issuer-frozen L1 exit addresses (blocked at peg-out without freezing the bridge reserve).
    pub frozen_exit_addresses: BTreeSet<String>,
    /// Active-chain block hashes tracked for reorg detection.
    pub block_hashes: BTreeMap<u64, String>,
    pub last_scanned_height: Option<u64>,
    /// Already-minted L1 deposit keys (Omni txids and `btc:<txid>:<vout>`, idempotent).
    pub minted_txids: BTreeSet<String>,
    pub pending_pegouts: Vec<PendingPegout>,
    /// Optional durable state file path (`mastercoin-bridge-state-v1` with SHA-256 integrity envelope).
    pub state_path: Option<PathBuf>,
    /// Optional outbound pacing / timing-equalization policy for scans and L1 peg-out broadcasts.
    pub timing: BridgeTimingPolicy,
    timing_origin: Instant,
}

const BRIDGE_STATE_SCHEMA: &str = "mastercoin-bridge-state-v1";
const MAX_BRIDGE_STATE_BYTES: usize = 64 * 1024 * 1024;
const MAX_TRACKED_BLOCK_HASHES: usize = 2048;

impl L1BridgeWatcher {
    pub fn new(
        rpc: OmniRpcClient,
        pool_addr: impl Into<String>,
        pool_admin_token_hex: impl Into<String>,
        peg_address: impl Into<String>,
        allowed_assets: &[u32],
        min_confirmations: u64,
    ) -> Self {
        Self {
            rpc,
            pool_addr: pool_addr.into(),
            pool_admin_token_hex: pool_admin_token_hex.into(),
            peg_address: peg_address.into(),
            allowed_assets: allowed_assets.iter().copied().collect(),
            min_confirmations,
            pegout_delay_epochs: 0,
            canonical_split_enabled: false,
            pegin_intents: BTreeMap::new(),
            btc_deposit_intents: BTreeMap::new(),
            frozen_exit_addresses: BTreeSet::new(),
            block_hashes: BTreeMap::new(),
            last_scanned_height: None,
            minted_txids: BTreeSet::new(),
            pending_pegouts: Vec::new(),
            state_path: None,
            timing: BridgeTimingPolicy::disabled(),
            timing_origin: Instant::now(),
        }
    }

    /// Configure outbound scan / peg-out timing equalization on this bridge watcher.
    pub fn with_timing_policy(mut self, timing: BridgeTimingPolicy) -> Self {
        self.timing = timing;
        self
    }

    /// Attach a durable crash-proof state file (`mastercoin-bridge-state-v1`).
    /// - If `path` already exists on disk, verifies its SHA-256 integrity envelope and restores
    ///   `last_scanned_height`, `block_hashes`, `minted_txids`, and `pending_pegouts` (fail-closed
    ///   on any corruption/tampering so a broken file can never silently cause double-minting).
    /// - If `path` does not exist yet, writes an initial empty checkpoint atomically on disk.
    pub fn with_state_file(mut self, path: impl Into<PathBuf>) -> Result<Self, String> {
        let p = path.into();
        if p.exists() {
            self.load_state_from_path(&p)?;
        }
        self.state_path = Some(p);
        self.save_state()?;
        Ok(self)
    }

    /// Atomically persist watcher state (`fsync` temp file + rename, `0600` on Unix) wrapped
    /// in a SHA-256 integrity envelope so crashes or partial writes can never cause double-mints.
    pub fn save_state(&self) -> Result<(), String> {
        let Some(ref path) = self.state_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("create bridge state dir: {e}"))?;
            }
        }
        let payload = self.serialize_state_payload();
        let digest = hex::encode(&sha256(payload.as_bytes()));
        let envelope = format!(
            "{{\"integrity_sha256\":\"{digest}\",\"state\":{payload}}}\n"
        );

        let mut rand_bytes = [0u8; 8];
        crate::secp256k1::fill_os_random(&mut rand_bytes);
        let nonce = u64::from_le_bytes(rand_bytes);
        let mut tmp_os = path.as_os_str().to_os_string();
        tmp_os.push(format!(".tmp.{}.{:016x}", std::process::id(), nonce));
        let tmp_path = PathBuf::from(tmp_os);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("open bridge state temp file: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
        if let Err(e) = f.write_all(envelope.as_bytes()).and_then(|_| f.sync_all()) {
            drop(f);
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("write/fsync bridge state temp file: {e}"));
        }
        drop(f);

        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("atomic rename bridge state file: {e}"));
        }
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
        Ok(())
    }

    /// Fail-closed load of a persisted bridge state file, verifying SHA-256 integrity before
    /// modifying any in-memory state.
    pub fn load_state_from_path(&mut self, path: &Path) -> Result<(), String> {
        let meta = fs::metadata(path).map_err(|e| format!("stat bridge state file: {e}"))?;
        if meta.len() as usize > MAX_BRIDGE_STATE_BYTES {
            return Err("bridge state file exceeds maximum allowed size".to_string());
        }
        let raw = fs::read_to_string(path).map_err(|e| format!("read bridge state file: {e}"))?;
        let (last_h, hashes, minted, pegouts) = parse_and_verify_bridge_state(&raw)?;
        self.last_scanned_height = last_h;
        self.block_hashes = hashes;
        self.minted_txids = minted;
        self.pending_pegouts = pegouts;
        Ok(())
    }

    fn serialize_state_payload(&self) -> String {
        let mut out = String::from("{\"schema\":\"");
        out.push_str(BRIDGE_STATE_SCHEMA);
        out.push_str("\",\"last_scanned_height\":");
        match self.last_scanned_height {
            Some(h) => out.push_str(&h.to_string()),
            None => out.push_str("null"),
        }
        out.push_str(",\"block_hashes\":{");
        for (i, (h, hash)) in self.block_hashes.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push('"');
            out.push_str(&h.to_string());
            out.push_str("\":\"");
            out.push_str(&escape_json_str(hash));
            out.push('"');
        }
        out.push_str("},\"minted_txids\":[");
        for (i, k) in self.minted_txids.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push('"');
            out.push_str(&escape_json_str(k));
            out.push('"');
        }
        out.push_str("],\"pending_pegouts\":[");
        for (i, p) in self.pending_pegouts.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"asset_id\":{},\"amount_atomic\":{},\"exit_address\":\"{}\",\"release_after_epoch\":{}}}",
                p.asset_id,
                p.amount_atomic,
                escape_json_str(&p.exit_address),
                p.release_after_epoch
            ));
        }
        out.push_str("]}");
        out
    }

    fn prune_old_block_hashes(&mut self) {
        while self.block_hashes.len() > MAX_TRACKED_BLOCK_HASHES {
            if let Some(&oldest) = self.block_hashes.keys().next() {
                self.block_hashes.remove(&oldest);
            } else {
                break;
            }
        }
    }

    /// Register a user's `HybridShieldedAddress` for incoming L1 Omni deposits from `l1_sender_address`.
    pub fn register_pegin_intent(
        &mut self,
        l1_sender_address: impl Into<String>,
        shielded_dest: HybridShieldedAddress,
    ) {
        self.pegin_intents
            .insert(l1_sender_address.into(), shielded_dest);
    }

    /// Register a dedicated L1 Bitcoin / Signet sBTC deposit address (e.g. `tb1q...` or `qsbt1...`)
    /// mapped to a recipient's `HybridShieldedAddress` (`msc1...`) for native `BTC_ASSET_ID = 0` peg-ins.
    /// Any confirmed non-coinbase L1 transaction (including QSB Config A spends!) paying
    /// `l1_deposit_address` automatically mints a Hybrid PQ shielded sBTC note for `shielded_dest`.
    pub fn register_btc_deposit_address(
        &mut self,
        l1_deposit_address: impl Into<String>,
        shielded_dest: HybridShieldedAddress,
    ) {
        self.btc_deposit_intents
            .insert(l1_deposit_address.into(), shielded_dest);
    }

    /// Roll back tracked block hashes strictly above `height` on L1 chain reorganization.
    pub fn rollback_to_height(&mut self, height: Option<u64>) {
        match height {
            Some(h) => {
                self.block_hashes.retain(|&k, _| k <= h);
                self.last_scanned_height = Some(h);
            }
            None => {
                self.block_hashes.clear();
                self.last_scanned_height = None;
            }
        }
    }

    /// Reorg-safe incremental scan of `mastercoind`/`omnicored` blocks, minting confirmed
    /// Omni SimpleSend AND native Bitcoin/sBTC (`BTC_ASSET_ID = 0`) peg-in deposits into
    /// `ShieldedPoolServer` via `POST /v2/pegin`. Returns `(newly_minted_count, reorg_detected)`.
    pub fn scan_and_mint_pegins(&mut self, start_if_empty: u64) -> Result<(usize, bool), String> {
        let started_at = Instant::now();
        let res = self.scan_and_mint_pegins_inner(start_if_empty);
        let pacer = ResponsePacer::new(
            self.timing_origin,
            self.timing.scan_pad_ms,
            self.timing.tick_ms,
        );
        pacer.wait_from(started_at);
        res
    }

    fn scan_and_mint_pegins_inner(&mut self, start_if_empty: u64) -> Result<(usize, bool), String> {
        let tip = self.rpc.get_block_count()?;
        let mut reorg_detected = false;

        if let Some(mut check_h) = self.last_scanned_height {
            if check_h > tip {
                reorg_detected = true;
                check_h = tip;
                self.rollback_to_height(Some(check_h));
            }
            while let Some(stored) = self.block_hashes.get(&check_h).cloned() {
                let active = self.rpc.get_block_hash(check_h)?;
                if active == stored {
                    break;
                }
                reorg_detected = true;
                if check_h == 0 {
                    self.rollback_to_height(None);
                    break;
                }
                check_h -= 1;
                self.rollback_to_height(Some(check_h));
            }
            if reorg_detected {
                self.save_state()?;
            }
        }

        let scan_from = match self.last_scanned_height {
            Some(h) => h + 1,
            None => start_if_empty,
        };
        let mut minted = 0usize;
        let scan_omni = self.allowed_assets.iter().any(|&a| a != BTC_ASSET_ID);
        let scan_btc = self.allowed_assets.contains(&BTC_ASSET_ID)
            && !self.btc_deposit_intents.is_empty();
        let btc_deposit_addrs: BTreeSet<String> = if scan_btc {
            self.btc_deposit_intents.keys().cloned().collect()
        } else {
            BTreeSet::new()
        };

        // Only scan blocks that already have `min_confirmations`. The scan cursor
        // (`last_scanned_height`) must never pass a block whose deposits were skipped for
        // lacking confirmations, or they are never looked at again (#375).
        // `min_confirmations` 0 means the same as 1: the tip itself has one confirmation.
        let required_confs = self.min_confirmations.max(1);
        let Some(scan_to) = tip.saturating_add(1).checked_sub(required_confs) else {
            return Ok((minted, reorg_detected));
        };

        for height in scan_from..=scan_to {
            let bhash = self.rpc.get_block_hash(height)?;
            let confs = tip.saturating_sub(height).saturating_add(1);

            if scan_omni {
                let txids = self.rpc.omni_list_block_transactions(height)?;
                for txid in txids {
                    if self.minted_txids.contains(&txid) {
                        continue;
                    }
                    let tx = self.rpc.omni_get_transaction(&txid)?;
                    if !tx.valid
                        || tx.reference_address != self.peg_address
                        || tx.property_id == BTC_ASSET_ID
                        || !self.allowed_assets.contains(&tx.property_id)
                        || tx.amount_atomic == 0
                    {
                        continue;
                    }
                    let tx_confs = if tip >= height { confs } else { tx.confirmations };
                    if tx_confs < self.min_confirmations {
                        continue;
                    }
                    let Some(dest) = self.pegin_intents.get(&tx.sending_address) else {
                        continue;
                    };
                    let (c, p, env) = build_hybrid_pegin_note(
                        dest,
                        tx.property_id,
                        tx.amount_atomic,
                        format!("l1-pegin:{}", &tx.txid[..tx.txid.len().min(16)]).as_bytes(),
                    )?;
                    let body = format!(
                        r#"{{"commitment":"{}","note_pk":"{}","envelope_hex":"{}"}}"#,
                        hex::encode(&c),
                        hex::encode(&p),
                        hex::encode(&env)
                    );
                    let _ = http_request(
                        &self.pool_addr,
                        "POST",
                        "/v2/pegin",
                        Some(&self.pool_admin_token_hex),
                        Some(&body),
                    )?;
                    self.minted_txids.insert(txid);
                    // Persist immediately after each mint so a crash mid-block can never double-mint.
                    self.save_state()?;
                    minted += 1;
                }
            }

            if scan_btc && confs >= self.min_confirmations {
                let block_json = self.rpc.get_block_verbose_tx(&bhash)?;
                let deposits = parse_native_btc_deposits(&block_json, &btc_deposit_addrs, height)?;
                for dep in deposits {
                    let mint_key = format!("btc:{}:{}", dep.txid, dep.vout);
                    if self.minted_txids.contains(&mint_key) {
                        continue;
                    }
                    let Some(dest) = self.btc_deposit_intents.get(&dep.deposit_address) else {
                        continue;
                    };
                    let (c, p, env) = build_hybrid_pegin_note(
                        dest,
                        BTC_ASSET_ID,
                        dep.amount_sat,
                        format!(
                            "btc-pegin:{}:{}",
                            &dep.txid[..dep.txid.len().min(16)],
                            dep.vout
                        )
                        .as_bytes(),
                    )?;
                    let body = format!(
                        r#"{{"commitment":"{}","note_pk":"{}","envelope_hex":"{}"}}"#,
                        hex::encode(&c),
                        hex::encode(&p),
                        hex::encode(&env)
                    );
                    let _ = http_request(
                        &self.pool_addr,
                        "POST",
                        "/v2/pegin",
                        Some(&self.pool_admin_token_hex),
                        Some(&body),
                    )?;
                    self.minted_txids.insert(mint_key);
                    // Persist immediately after each mint so a crash mid-block can never double-mint.
                    self.save_state()?;
                    minted += 1;
                }
            }

            self.block_hashes.insert(height, bhash);
            self.prune_old_block_hashes();
            self.last_scanned_height = Some(height);
            self.save_state()?;
        }

        Ok((minted, reorg_detected))
    }

    /// Queue a verified peg-out exit for batched L1 dispatch (persisted if `state_path` is
    /// set). FAIL-CLOSED: rejected with `Err` if the exit address is not a fully valid
    /// bech32/bech32m or base58check L1 address (see `validate_exit_address`).
    pub fn queue_pegout(&mut self, exit: PendingPegout) -> Result<(), String> {
        // PR #398 finding 2 (PR #410): validate the destination at queue time,
        // so a malformed address is never persisted as a pending exit and the
        // rejection is logged.
        if let Err(e) = validate_exit_address(&exit.exit_address) {
            eprintln!("l1_bridge: peg-out rejected at queue time: {e}");
            return Err(e);
        }
        self.pending_pegouts.push(exit);
        let _ = self.save_state();
        Ok(())
    }

    /// Queue a peg-out exit at `current_epoch`, applying `self.pegout_delay_epochs`.
    /// FAIL-CLOSED: rejected with `Err` on an invalid exit address (see `queue_pegout`).
    pub fn queue_pegout_at_epoch(
        &mut self,
        asset_id: u32,
        amount_atomic: u64,
        exit_address: impl Into<String>,
        current_epoch: u32,
    ) -> Result<(), String> {
        let exit_address = exit_address.into();
        if let Err(e) = validate_exit_address(&exit_address) {
            eprintln!("l1_bridge: peg-out rejected at queue time: {e}");
            return Err(e);
        }
        self.pending_pegouts.push(PendingPegout {
            asset_id,
            amount_atomic,
            exit_address,
            release_after_epoch: current_epoch.saturating_add(self.pegout_delay_epochs),
        });
        let _ = self.save_state();
        Ok(())
    }

    /// Dispatch all mature (`release_after_epoch <= current_epoch`), non-frozen peg-outs on L1
    /// via `sendtoaddress` (for `BTC_ASSET_ID = 0`) or `omni_send` (for Mastercoin properties),
    /// applying optional canonical denomination splitting and Fisher-Yates shuffling to
    /// decorrelate L1 broadcast order and amounts from L2 epochs.
    pub fn flush_pegouts_for_epoch(
        &mut self,
        current_epoch: u32,
    ) -> Result<(Vec<String>, Vec<PendingPegout>), String> {
        let queued = std::mem::take(&mut self.pending_pegouts);
        let mut mature = Vec::new();
        let mut blocked = Vec::new();

        for exit in queued {
            if exit.release_after_epoch > current_epoch {
                self.pending_pegouts.push(exit);
            } else if self.frozen_exit_addresses.contains(&exit.exit_address) {
                blocked.push(exit);
            } else if self.canonical_split_enabled {
                for chunk in split_canonical_denominations(exit.amount_atomic, 6) {
                    mature.push(PendingPegout {
                        asset_id: exit.asset_id,
                        amount_atomic: chunk,
                        exit_address: exit.exit_address.clone(),
                        release_after_epoch: exit.release_after_epoch,
                    });
                }
            } else {
                mature.push(exit);
            }
        }

        // Persist dequeued state BEFORE broadcasting on L1 so a crash mid-flush cannot double-pay.
        self.save_state()?;

        // Fisher-Yates shuffle mature peg-outs using the OS CSPRNG
        // (`BCryptGenRandom` on Windows, `/dev/urandom` on Unix).
        if mature.len() > 1 {
            let mut rbuf = [0u8; 8];
            for i in (1..mature.len()).rev() {
                crate::secp256k1::fill_os_random(&mut rbuf);
                let j = (u64::from_le_bytes(rbuf) as usize) % (i + 1);
                mature.swap(i, j);
            }
        }

        let pegout_pacer = ResponsePacer::new(
            self.timing_origin,
            self.timing.pegout_pace_ms,
            self.timing.tick_ms,
        );
        let mut sent = Vec::with_capacity(mature.len());
        for exit in mature {
            let broadcast_start = Instant::now();
            let txid = if exit.asset_id == BTC_ASSET_ID {
                self.rpc
                    .send_to_address_btc(&exit.exit_address, exit.amount_atomic)?
            } else {
                self.rpc.omni_send(
                    &self.peg_address,
                    &exit.exit_address,
                    exit.asset_id,
                    exit.amount_atomic,
                )?
            };
            sent.push(txid);
            pegout_pacer.wait_from(broadcast_start);
        }
        Ok((sent, blocked))
    }

    /// Convenience wrapper flushing all peg-outs immediately (`current_epoch = u32::MAX`).
    pub fn flush_pegouts(&mut self) -> Result<(Vec<String>, Vec<PendingPegout>), String> {
        self.flush_pegouts_for_epoch(u32::MAX)
    }
}

fn escape_json_str(s: &str) -> String {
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

#[allow(clippy::type_complexity)]
fn parse_and_verify_bridge_state(
    raw: &str,
) -> Result<(Option<u64>, BTreeMap<u64, String>, BTreeSet<String>, Vec<PendingPegout>), String> {
    let mut cur = JsonScan::new(raw);
    cur.skip_ws();
    if !cur.consume(b'{') {
        return Err("bridge state file must be a JSON object".to_string());
    }
    let mut integrity_hex: Option<String> = None;
    let mut state_slice: Option<&str> = None;
    loop {
        cur.skip_ws();
        if cur.consume(b'}') {
            break;
        }
        let key = cur.parse_string()?;
        cur.skip_ws();
        if !cur.consume(b':') {
            return Err("expected ':' in bridge state envelope".to_string());
        }
        cur.skip_ws();
        match key.as_str() {
            "integrity_sha256" if cur.peek() == Some(b'"') => {
                integrity_hex = Some(cur.parse_string()?);
            }
            "state" if cur.peek() == Some(b'{') => {
                state_slice = Some(cur.capture_value(0)?);
            }
            _ => {
                cur.skip_value(0)?;
            }
        }
        cur.skip_ws();
        if cur.consume(b',') {
            continue;
        }
        if cur.consume(b'}') {
            break;
        }
        return Err("expected ',' or '}' in bridge state envelope".to_string());
    }
    cur.skip_ws();
    if cur.pos != raw.len() {
        return Err("trailing garbage in bridge state file".to_string());
    }

    let Some(expected_hex) = integrity_hex else {
        return Err("bridge state file missing integrity_sha256".to_string());
    };
    let Some(payload) = state_slice else {
        return Err("bridge state file missing state object".to_string());
    };
    let expected_bytes = hex::decode(&expected_hex)
        .map_err(|_| "bridge state integrity_sha256 is not valid hex".to_string())?;
    if expected_bytes.len() != 32 {
        return Err("bridge state integrity_sha256 must be 32 bytes".to_string());
    }
    let actual = sha256(payload.as_bytes());
    if !ct_eq_bytes(&expected_bytes, &actual) {
        return Err(
            "bridge state integrity_sha256 mismatch (file corrupted or tampered; refusing to start)"
                .to_string(),
        );
    }

    let mut scur = JsonScan::new(payload);
    scur.skip_ws();
    if !scur.consume(b'{') {
        return Err("bridge state payload must be a JSON object".to_string());
    }
    let mut schema = String::new();
    let mut last_scanned_height: Option<u64> = None;
    let mut block_hashes = BTreeMap::new();
    let mut minted_txids = BTreeSet::new();
    let mut pending_pegouts = Vec::new();
    loop {
        scur.skip_ws();
        if scur.consume(b'}') {
            break;
        }
        let key = scur.parse_string()?;
        scur.skip_ws();
        if !scur.consume(b':') {
            return Err("expected ':' in bridge state payload".to_string());
        }
        scur.skip_ws();
        match key.as_str() {
            "schema" if scur.peek() == Some(b'"') => {
                schema = scur.parse_string()?;
            }
            "last_scanned_height" => {
                let v = scur.capture_value(0)?.trim();
                if v == "null" {
                    last_scanned_height = None;
                } else {
                    last_scanned_height = Some(
                        v.parse::<u64>()
                            .map_err(|_| "invalid last_scanned_height in bridge state".to_string())?,
                    );
                }
            }
            "block_hashes" if scur.peek() == Some(b'{') => {
                let obj = scur.capture_value(0)?;
                let mut hcur = JsonScan::new(obj);
                hcur.skip_ws();
                hcur.consume(b'{');
                loop {
                    hcur.skip_ws();
                    if hcur.consume(b'}') {
                        break;
                    }
                    let hk = hcur.parse_string()?;
                    let h: u64 = hk
                        .parse()
                        .map_err(|_| "invalid block height key in bridge state".to_string())?;
                    hcur.skip_ws();
                    if !hcur.consume(b':') {
                        return Err("expected ':' in block_hashes".to_string());
                    }
                    hcur.skip_ws();
                    let hv = hcur.parse_string()?;
                    block_hashes.insert(h, hv);
                    hcur.skip_ws();
                    if hcur.consume(b',') {
                        continue;
                    }
                    if hcur.consume(b'}') {
                        break;
                    }
                    return Err("expected ',' or '}' in block_hashes".to_string());
                }
            }
            "minted_txids" if scur.peek() == Some(b'[') => {
                let arr = scur.capture_value(0)?;
                let mut mcur = JsonScan::new(arr);
                mcur.skip_ws();
                mcur.consume(b'[');
                loop {
                    mcur.skip_ws();
                    if mcur.consume(b']') {
                        break;
                    }
                    let id = mcur.parse_string()?;
                    minted_txids.insert(id);
                    mcur.skip_ws();
                    if mcur.consume(b',') {
                        continue;
                    }
                    if mcur.consume(b']') {
                        break;
                    }
                    return Err("expected ',' or ']' in minted_txids".to_string());
                }
            }
            "pending_pegouts" if scur.peek() == Some(b'[') => {
                let arr = scur.capture_value(0)?;
                let mut pcur = JsonScan::new(arr);
                pcur.skip_ws();
                pcur.consume(b'[');
                loop {
                    pcur.skip_ws();
                    if pcur.consume(b']') {
                        break;
                    }
                    let item = pcur.capture_value(0)?;
                    pending_pegouts.push(parse_pending_pegout(item)?);
                    pcur.skip_ws();
                    if pcur.consume(b',') {
                        continue;
                    }
                    if pcur.consume(b']') {
                        break;
                    }
                    return Err("expected ',' or ']' in pending_pegouts".to_string());
                }
            }
            _ => {
                scur.skip_value(0)?;
            }
        }
        scur.skip_ws();
        if scur.consume(b',') {
            continue;
        }
        if scur.consume(b'}') {
            break;
        }
        return Err("expected ',' or '}' in bridge state payload".to_string());
    }

    if schema != BRIDGE_STATE_SCHEMA {
        return Err(format!("unsupported bridge state schema '{schema}'"));
    }
    Ok((
        last_scanned_height,
        block_hashes,
        minted_txids,
        pending_pegouts,
    ))
}

fn parse_pending_pegout(item_json: &str) -> Result<PendingPegout, String> {
    let mut cur = JsonScan::new(item_json);
    cur.skip_ws();
    if !cur.consume(b'{') {
        return Err("pending_pegout entry must be an object".to_string());
    }
    let mut asset_id: Option<u32> = None;
    let mut amount_atomic: Option<u64> = None;
    let mut exit_address: Option<String> = None;
    let mut release_after_epoch: Option<u32> = None;
    loop {
        cur.skip_ws();
        if cur.consume(b'}') {
            break;
        }
        let k = cur.parse_string()?;
        cur.skip_ws();
        if !cur.consume(b':') {
            return Err("expected ':' in pending_pegout".to_string());
        }
        cur.skip_ws();
        match k.as_str() {
            "asset_id" => {
                asset_id = Some(
                    cur.capture_value(0)?
                        .trim()
                        .parse::<u32>()
                        .map_err(|_| "invalid asset_id in pending_pegout".to_string())?,
                );
            }
            "amount_atomic" => {
                amount_atomic = Some(
                    cur.capture_value(0)?
                        .trim()
                        .parse::<u64>()
                        .map_err(|_| "invalid amount_atomic in pending_pegout".to_string())?,
                );
            }
            "exit_address" if cur.peek() == Some(b'"') => {
                exit_address = Some(cur.parse_string()?);
            }
            "release_after_epoch" => {
                release_after_epoch = Some(
                    cur.capture_value(0)?
                        .trim()
                        .parse::<u32>()
                        .map_err(|_| "invalid release_after_epoch in pending_pegout".to_string())?,
                );
            }
            _ => {
                cur.skip_value(0)?;
            }
        }
        cur.skip_ws();
        if cur.consume(b',') {
            continue;
        }
        if cur.consume(b'}') {
            break;
        }
        return Err("expected ',' or '}' in pending_pegout".to_string());
    }
    Ok(PendingPegout {
        asset_id: asset_id.ok_or_else(|| "missing asset_id in pending_pegout".to_string())?,
        amount_atomic: amount_atomic
            .ok_or_else(|| "missing amount_atomic in pending_pegout".to_string())?,
        exit_address: exit_address
            .ok_or_else(|| "missing exit_address in pending_pegout".to_string())?,
        release_after_epoch: release_after_epoch.unwrap_or(0),
    })
}

/// Exact decimal/scientific BTC amount string parser -> satoshis (`10^-8` BTC).
/// Zero floating-point arithmetic; rejects negatives, NaN, overflow, > 21M BTC, and sub-satoshi fractions.
pub fn parse_btc_decimal_to_sats(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') || s.starts_with('+') {
        return None;
    }
    let (mantissa, exp10): (&str, i32) = match s.find(['e', 'E']) {
        Some(idx) => {
            let e_str = &s[idx + 1..];
            let e_val: i32 = e_str.parse().ok()?;
            if !(-18..=18).contains(&e_val) {
                return None;
            }
            (&s[..idx], e_val)
        }
        None => (s, 0),
    };
    let (whole_s, frac_s) = match mantissa.split_once('.') {
        Some((w, f)) => {
            if f.contains('.') {
                return None;
            }
            (w, f)
        }
        None => (mantissa, ""),
    };
    if whole_s.is_empty() && frac_s.is_empty() {
        return None;
    }
    if !whole_s.bytes().all(|b| b.is_ascii_digit()) || !frac_s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Strip leading zeros from digits, track decimal point shift: value = digits * 10^(exp10 - frac_s.len())
    let mut digits = String::with_capacity(whole_s.len() + frac_s.len());
    digits.push_str(whole_s);
    digits.push_str(frac_s);
    // Target is satoshis = value * 10^8 => shift = 8 + exp10 - frac_s.len()
    let shift: i32 = 8i32.checked_add(exp10)?.checked_sub(frac_s.len() as i32)?;
    let trimmed = digits.trim_start_matches('0');
    if trimmed.is_empty() {
        return Some(0);
    }
    if shift >= 0 {
        let mut val: u128 = trimmed.parse().ok()?;
        for _ in 0..shift {
            val = val.checked_mul(10)?;
            if val > MAX_BTC_SATS as u128 {
                return None;
            }
        }
        let sat = u64::try_from(val).ok()?;
        if sat > MAX_BTC_SATS {
            return None;
        }
        Some(sat)
    } else {
        let drop = (-shift) as usize;
        if drop > trimmed.len() {
            // Non-zero sub-satoshi remainder (cannot represent fractional satoshis safely)
            return None;
        }
        let (hi, lo) = trimmed.split_at(trimmed.len() - drop);
        if lo.bytes().any(|b| b != b'0') {
            return None;
        }
        if hi.is_empty() {
            return Some(0);
        }
        let sat: u64 = hi.parse().ok()?;
        if sat > MAX_BTC_SATS {
            return None;
        }
        Some(sat)
    }
}

/// Parse native Bitcoin / Signet sBTC deposit outputs matching `deposit_addresses` from a
/// Bitcoin Core `getblock <hash> 2` JSON response.
/// - Skips coinbase transactions (unmatured block subsidy).
/// - Uses a depth-bounded pure-Rust JSON scanner (no external crates, safe against nested keys).
pub fn parse_native_btc_deposits(
    block_json: &str,
    deposit_addresses: &BTreeSet<String>,
    height: u64,
) -> Result<Vec<NativeBtcDeposit>, String> {
    if deposit_addresses.is_empty() {
        return Ok(Vec::new());
    }
    let mut cur = JsonScan::new(block_json);
    cur.skip_ws();
    if !cur.consume(b'{') {
        return Err("getblock JSON must be an object".to_string());
    }
    let mut tx_array_slice: Option<&str> = None;
    loop {
        cur.skip_ws();
        if cur.consume(b'}') {
            break;
        }
        let key = cur.parse_string()?;
        cur.skip_ws();
        if !cur.consume(b':') {
            return Err("expected ':' in getblock JSON".to_string());
        }
        cur.skip_ws();
        if key == "result" && cur.peek() == Some(b'{') {
            let res_slice = cur.capture_value(0)?;
            tx_array_slice = extract_tx_array_from_block_obj(res_slice)?;
        } else if key == "tx" && cur.peek() == Some(b'[') {
            tx_array_slice = Some(cur.capture_value(0)?);
        } else {
            cur.skip_value(0)?;
        }
        cur.skip_ws();
        if cur.consume(b',') {
            continue;
        }
        if cur.consume(b'}') {
            break;
        }
        return Err("expected ',' or '}' in getblock JSON".to_string());
    }

    let Some(tx_arr) = tx_array_slice else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    let mut tcur = JsonScan::new(tx_arr);
    tcur.skip_ws();
    if !tcur.consume(b'[') {
        return Err("tx field must be a JSON array".to_string());
    }
    loop {
        tcur.skip_ws();
        if tcur.consume(b']') {
            break;
        }
        let tx_slice = tcur.capture_value(0)?;
        parse_single_tx_deposits(tx_slice, deposit_addresses, height, &mut out)?;
        tcur.skip_ws();
        if tcur.consume(b',') {
            continue;
        }
        if tcur.consume(b']') {
            break;
        }
        return Err("expected ',' or ']' in block tx array".to_string());
    }
    Ok(out)
}

fn extract_tx_array_from_block_obj(obj_json: &str) -> Result<Option<&str>, String> {
    let mut cur = JsonScan::new(obj_json);
    cur.skip_ws();
    if !cur.consume(b'{') {
        return Err("block result must be a JSON object".to_string());
    }
    let mut found = None;
    loop {
        cur.skip_ws();
        if cur.consume(b'}') {
            break;
        }
        let key = cur.parse_string()?;
        cur.skip_ws();
        if !cur.consume(b':') {
            return Err("expected ':' in block result".to_string());
        }
        cur.skip_ws();
        if key == "tx" && cur.peek() == Some(b'[') {
            found = Some(cur.capture_value(0)?);
        } else {
            cur.skip_value(0)?;
        }
        cur.skip_ws();
        if cur.consume(b',') {
            continue;
        }
        if cur.consume(b'}') {
            break;
        }
        return Err("expected ',' or '}' in block result".to_string());
    }
    Ok(found)
}

fn parse_single_tx_deposits(
    tx_json: &str,
    deposit_addresses: &BTreeSet<String>,
    height: u64,
    out: &mut Vec<NativeBtcDeposit>,
) -> Result<(), String> {
    let mut cur = JsonScan::new(tx_json);
    cur.skip_ws();
    if !cur.consume(b'{') {
        return Ok(());
    }
    let mut txid = String::new();
    let mut is_coinbase = false;
    let mut vout_slice: Option<&str> = None;
    loop {
        cur.skip_ws();
        if cur.consume(b'}') {
            break;
        }
        let key = cur.parse_string()?;
        cur.skip_ws();
        if !cur.consume(b':') {
            return Err("expected ':' in tx object".to_string());
        }
        cur.skip_ws();
        match key.as_str() {
            "txid" if cur.peek() == Some(b'"') => {
                txid = cur.parse_string()?;
            }
            "vin" if cur.peek() == Some(b'[') => {
                let vin_raw = cur.capture_value(0)?;
                if vin_contains_coinbase(vin_raw)? {
                    is_coinbase = true;
                }
            }
            "vout" if cur.peek() == Some(b'[') => {
                vout_slice = Some(cur.capture_value(0)?);
            }
            _ => {
                cur.skip_value(0)?;
            }
        }
        cur.skip_ws();
        if cur.consume(b',') {
            continue;
        }
        if cur.consume(b'}') {
            break;
        }
        return Err("expected ',' or '}' in tx object".to_string());
    }

    if is_coinbase
        || txid.len() != 64
        || !txid.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Ok(());
    }
    let Some(vouts_raw) = vout_slice else {
        return Ok(());
    };
    let mut vcur = JsonScan::new(vouts_raw);
    vcur.skip_ws();
    if !vcur.consume(b'[') {
        return Err("vout must be an array".to_string());
    }
    loop {
        vcur.skip_ws();
        if vcur.consume(b']') {
            break;
        }
        let vout_obj = vcur.capture_value(0)?;
        if let Some((n, amount_sat, addr)) = parse_single_vout(vout_obj)? {
            if amount_sat > 0 && deposit_addresses.contains(&addr) {
                out.push(NativeBtcDeposit {
                    txid: txid.clone(),
                    vout: n,
                    deposit_address: addr,
                    amount_sat,
                    block_height: height,
                });
            }
        }
        vcur.skip_ws();
        if vcur.consume(b',') {
            continue;
        }
        if vcur.consume(b']') {
            break;
        }
        return Err("expected ',' or ']' in vout array".to_string());
    }
    Ok(())
}

fn vin_contains_coinbase(vin_json: &str) -> Result<bool, String> {
    let mut cur = JsonScan::new(vin_json);
    cur.skip_ws();
    if !cur.consume(b'[') {
        return Ok(false);
    }
    loop {
        cur.skip_ws();
        if cur.consume(b']') {
            break;
        }
        if cur.peek() == Some(b'{') {
            let item = cur.capture_value(0)?;
            let mut icur = JsonScan::new(item);
            icur.skip_ws();
            icur.consume(b'{');
            loop {
                icur.skip_ws();
                if icur.consume(b'}') {
                    break;
                }
                let k = icur.parse_string()?;
                icur.skip_ws();
                if !icur.consume(b':') {
                    return Err("expected ':' in vin object".to_string());
                }
                icur.skip_ws();
                icur.skip_value(0)?;
                if k == "coinbase" {
                    return Ok(true);
                }
                icur.skip_ws();
                if icur.consume(b',') {
                    continue;
                }
                if icur.consume(b'}') {
                    break;
                }
                return Err("expected ',' or '}' in vin object".to_string());
            }
        } else {
            cur.skip_value(0)?;
        }
        cur.skip_ws();
        if cur.consume(b',') {
            continue;
        }
        if cur.consume(b']') {
            break;
        }
        return Err("expected ',' or ']' in vin array".to_string());
    }
    Ok(false)
}

fn parse_single_vout(vout_json: &str) -> Result<Option<(u32, u64, String)>, String> {
    let mut cur = JsonScan::new(vout_json);
    cur.skip_ws();
    if !cur.consume(b'{') {
        return Ok(None);
    }
    let mut n: Option<u32> = None;
    let mut amount_sat: Option<u64> = None;
    let mut addr: Option<String> = None;
    loop {
        cur.skip_ws();
        if cur.consume(b'}') {
            break;
        }
        let key = cur.parse_string()?;
        cur.skip_ws();
        if !cur.consume(b':') {
            return Err("expected ':' in vout object".to_string());
        }
        cur.skip_ws();
        match key.as_str() {
            "n" => {
                let raw = cur.capture_value(0)?;
                n = raw.trim().parse::<u32>().ok();
            }
            "value" => {
                let raw = cur.capture_value(0)?;
                let trimmed = raw.trim().trim_matches('"');
                amount_sat = parse_btc_decimal_to_sats(trimmed);
            }
            "scriptPubKey" if cur.peek() == Some(b'{') => {
                let spk = cur.capture_value(0)?;
                addr = extract_spk_address(spk)?;
            }
            _ => {
                cur.skip_value(0)?;
            }
        }
        cur.skip_ws();
        if cur.consume(b',') {
            continue;
        }
        if cur.consume(b'}') {
            break;
        }
        return Err("expected ',' or '}' in vout object".to_string());
    }
    match (n, amount_sat, addr) {
        (Some(idx), Some(sats), Some(a)) => Ok(Some((idx, sats, a))),
        _ => Ok(None),
    }
}

fn extract_spk_address(spk_json: &str) -> Result<Option<String>, String> {
    let mut cur = JsonScan::new(spk_json);
    cur.skip_ws();
    if !cur.consume(b'{') {
        return Ok(None);
    }
    let mut addr: Option<String> = None;
    loop {
        cur.skip_ws();
        if cur.consume(b'}') {
            break;
        }
        let key = cur.parse_string()?;
        cur.skip_ws();
        if !cur.consume(b':') {
            return Err("expected ':' in scriptPubKey".to_string());
        }
        cur.skip_ws();
        match key.as_str() {
            "address" if cur.peek() == Some(b'"') => {
                addr = Some(cur.parse_string()?);
            }
            "addresses" if cur.peek() == Some(b'[') => {
                let arr = cur.capture_value(0)?;
                if addr.is_none() {
                    let mut acur = JsonScan::new(arr);
                    acur.skip_ws();
                    acur.consume(b'[');
                    acur.skip_ws();
                    if acur.peek() == Some(b'"') {
                        let first = acur.parse_string()?;
                        acur.skip_ws();
                        if acur.consume(b']') {
                            addr = Some(first);
                        }
                    }
                }
            }
            _ => {
                cur.skip_value(0)?;
            }
        }
        cur.skip_ws();
        if cur.consume(b',') {
            continue;
        }
        if cur.consume(b'}') {
            break;
        }
        return Err("expected ',' or '}' in scriptPubKey".to_string());
    }
    Ok(addr)
}

const MAX_JSON_SCAN_DEPTH: usize = 32;

struct JsonScan<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonScan<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn consume(&mut self, expected: u8) -> bool {
        if self.peek() == Some(expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if !self.consume(b'"') {
            return Err("expected JSON string".to_string());
        }
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err("unterminated JSON escape".to_string());
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err("truncated \\u escape".to_string());
                            }
                            let hex_str = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| "invalid \\u escape".to_string())?;
                            let cp = u16::from_str_radix(hex_str, 16)
                                .map_err(|_| "invalid hex in \\u escape".to_string())?;
                            self.pos += 4;
                            if let Some(ch) = char::from_u32(cp as u32) {
                                out.push(ch);
                            }
                        }
                        _ => return Err("invalid JSON escape sequence".to_string()),
                    }
                }
                c if c < 0x20 => return Err("control character in JSON string".to_string()),
                _ => {
                    let start = self.pos - 1;
                    while self.pos < self.bytes.len() {
                        let nb = self.bytes[self.pos];
                        if nb == b'"' || nb == b'\\' || nb < 0x20 {
                            break;
                        }
                        self.pos += 1;
                    }
                    let s = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| "invalid utf8 in JSON string".to_string())?;
                    out.push_str(s);
                }
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn capture_value(&mut self, depth: usize) -> Result<&'a str, String> {
        self.skip_ws();
        let start = self.pos;
        self.skip_value(depth)?;
        Ok(&self.src[start..self.pos])
    }

    fn skip_value(&mut self, depth: usize) -> Result<(), String> {
        if depth > MAX_JSON_SCAN_DEPTH {
            return Err("JSON nesting depth exceeded".to_string());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'"') => {
                let _ = self.parse_string()?;
                Ok(())
            }
            Some(b'{') => {
                self.pos += 1;
                loop {
                    self.skip_ws();
                    if self.consume(b'}') {
                        return Ok(());
                    }
                    let _ = self.parse_string()?;
                    self.skip_ws();
                    if !self.consume(b':') {
                        return Err("expected ':' in JSON object".to_string());
                    }
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    if self.consume(b',') {
                        continue;
                    }
                    if self.consume(b'}') {
                        return Ok(());
                    }
                    return Err("expected ',' or '}' in JSON object".to_string());
                }
            }
            Some(b'[') => {
                self.pos += 1;
                loop {
                    self.skip_ws();
                    if self.consume(b']') {
                        return Ok(());
                    }
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    if self.consume(b',') {
                        continue;
                    }
                    if self.consume(b']') {
                        return Ok(());
                    }
                    return Err("expected ',' or ']' in JSON array".to_string());
                }
            }
            Some(b't') if self.bytes[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(())
            }
            Some(b'f') if self.bytes[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(())
            }
            Some(b'n') if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(())
            }
            Some(b'-' | b'0'..=b'9') => {
                while let Some(&b) = self.bytes.get(self.pos) {
                    if b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.' | b'e' | b'E') {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                Ok(())
            }
            _ => Err("unexpected token in JSON".to_string()),
        }
    }
}

/// Reorg-safe Rust `MSC1` L1 Checkpoint Anchor Verifier (mirrors `P4-F9` in pure Rust).
///
/// Two ingest paths. [`Self::ingest_quorum_checkpoint`] is the
/// authenticated path: the checkpoint's operator signatures are
/// verified first and an unsigned or invalidly signed checkpoint
/// is refused without touching recorded state, so an attacker
/// cannot poison an epoch slot or trigger equivocation handling
/// with a forged payload. [`Self::ingest_opreturn_payload`] only
/// observes raw confirmed L1 bytes, which carry no signatures;
/// the pool tag is publicly derivable, so anything it records is
/// unauthenticated L1 observation and must not be treated as a
/// quorum checkpoint (P41) — callers that accept or compare
/// checkpoints must use the authenticated path.
#[derive(Default)]
pub struct RustL1AnchorVerifier {
    /// `(pool_tag, epoch) -> (block_height, state_root)`
    pub anchored: BTreeMap<(Option<[u8; 8]>, u32), (u64, [u8; 32])>,
}

impl RustL1AnchorVerifier {
    fn record(
        &mut self,
        block_height: u64,
        tag: Option<[u8; 8]>,
        epoch: u32,
        root: [u8; 32],
    ) -> Result<(), String> {
        if let Some((_prev_h, prev_root)) = self.anchored.get(&(tag, epoch)) {
            if *prev_root != root {
                return Err(format!("L1 equivocation detected at epoch {epoch}"));
            }
        }
        self.anchored.insert((tag, epoch), (block_height, root));
        Ok(())
    }

    /// Observe a raw confirmed L1 `MSC1` payload. Unauthenticated:
    /// see the struct docs.
    pub fn ingest_opreturn_payload(
        &mut self,
        block_height: u64,
        payload: &[u8],
    ) -> Result<(), String> {
        let (tag, epoch, root) = decode_checkpoint_opreturn(payload)?;
        self.record(block_height, tag, epoch, root)
    }

    /// Record a quorum checkpoint only after its operator
    /// signatures verify (`operator::QuorumCheckpoint::verify_quorum`).
    /// An unsigned, below-quorum, or invalidly signed checkpoint is
    /// refused and records nothing; a valid checkpoint conflicting
    /// with a recorded root for the same pool and epoch is reported
    /// as equivocation.
    pub fn ingest_quorum_checkpoint(
        &mut self,
        block_height: u64,
        checkpoint: &crate::operator::QuorumCheckpoint,
        operator_pubkeys: &BTreeMap<String, [u8; 33]>,
        quorum: usize,
    ) -> Result<(), String> {
        if !checkpoint.verify_quorum(operator_pubkeys, quorum) {
            return Err("checkpoint not authenticated: quorum signature verification failed"
                .to_string());
        }
        let tag = crate::wal::checkpoint_pool_tag(&checkpoint.pool_id);
        self.record(block_height, Some(tag), checkpoint.epoch, checkpoint.state_root)
    }

    pub fn rollback_above(&mut self, height: u64) -> usize {
        let before = self.anchored.len();
        self.anchored.retain(|_, (h, _)| *h <= height);
        before - self.anchored.len()
    }
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let needle = format!(r#""{key}""#);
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

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}

fn extract_json_string_array(json: &str, key: &str) -> Vec<String> {
    let needle = format!(r#""{key}""#);
    let Some(idx) = json.find(&needle) else {
        return Vec::new();
    };
    let rest = &json[idx + needle.len()..];
    let Some(lb) = rest.find('[') else {
        return Vec::new();
    };
    let after = &rest[lb + 1..];
    let Some(rb) = after.find(']') else {
        return Vec::new();
    };
    after[..rb]
        .split(',')
        .map(|s| s.trim().trim_matches('"').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn extract_decimal_8_atomic(json: &str, key: &str) -> Option<u64> {
    let s = extract_json_str(json, key)?;
    let (whole_s, frac_s) = match s.split_once('.') {
        Some((w, f)) => (w, f),
        None => (s.as_str(), ""),
    };
    let whole: u64 = if whole_s.is_empty() { 0 } else { whole_s.parse().ok()? };
    let mut frac_pad = String::with_capacity(8);
    for ch in frac_s.chars().take(8) {
        frac_pad.push(ch);
    }
    while frac_pad.len() < 8 {
        frac_pad.push('0');
    }
    let frac: u64 = frac_pad.parse().ok()?;
    whole.checked_mul(100_000_000)?.checked_add(frac)
}

#[cfg(test)]
mod exit_address_tests {
    use super::*;

    fn watcher() -> L1BridgeWatcher {
        L1BridgeWatcher::new(
            OmniRpcClient::new("127.0.0.1:1"),
            "127.0.0.1:1",
            "00",
            "tb1qpeg",
            &[0, 1, 31],
            1,
        )
    }

    fn exit(asset: u32, amount: u64) -> PendingPegout {
        PendingPegout {
            asset_id: asset,
            amount_atomic: amount,
            exit_address: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(),
            release_after_epoch: 0,
        }
    }

    #[test]
    fn exit_address_validation_accepts_valid_and_rejects_malformed() {
        // Valid segwit addresses (BIP-173 / BIP-350 reference vectors).
        for ok in [
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
        ] {
            assert!(validate_exit_address(ok).is_ok(), "must accept {ok}");
        }
        // The PR #398 finding-2 examples and other malformed forms.
        for bad in [
            "bc1qnotarealaddress",
            "tb1qnotarealaddress",
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty",
            "bc1Qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4P",
            "ltc1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "tb1qqqqqqqqqqqqqqxcr0ye",
            "tb1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq4fa825",
            "tb1pqqqqqqqqqqqqqnw7mz6",
            "tb1qexit",
            "",
            "not-an-address",
        ] {
            assert!(validate_exit_address(bad).is_err(), "must reject {bad}");
        }
        // Valid legacy base58check (Satoshi-era P2PKH, checksum-verified).
        assert!(validate_exit_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").is_ok());
        assert!(validate_exit_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb").is_err());
    }

    #[test]
    fn malformed_exit_address_is_refused_and_never_queued() {
        // Adversarial: an invalid/non-bech32 exit address in a queue path is
        // refused and must never be persisted as a pending exit (PR #410).
        let mut w = watcher();
        let mut bad_exit = exit(1, 500);
        bad_exit.exit_address = "bc1qnotarealaddress".to_string();
        assert!(w.queue_pegout(bad_exit).is_err());
        assert!(w.pending_pegouts.is_empty(), "rejected exit must not persist");
        assert!(w.queue_pegout_at_epoch(1, 500, "tb1qnotarealaddress", 0).is_err());
        assert!(w.pending_pegouts.is_empty());
        assert!(w.queue_pegout_at_epoch(1, 500, "not-an-address", 0).is_err());
        assert!(w.pending_pegouts.is_empty());
        // A well-formed exit still queues normally.
        assert!(w.queue_pegout(exit(1, 500)).is_ok());
        assert_eq!(w.pending_pegouts.len(), 1);
    }
}
