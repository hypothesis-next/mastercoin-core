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

use mastercoin_wire::address::{Address, AddressKind};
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

/// Mainnet / testnet Exodus addresses (never valid peg-out destinations: an
/// Omni send whose reference is Exodus is not a user payout).
const EXODUS_ADDRESSES: &[&str] = &[
    "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P",
    "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv",
];

/// Validate a peg-out destination address before it enters the queue, so an
/// undeliverable exit cannot kill a whole dispatch batch at broadcast time.
/// Mainnet Omni ignores witness outputs, so for Omni properties a mainnet
/// destination must be base58check P2PKH or P2SH and mainnet bech32/witness
/// (`bc1...`) is rejected. Exodus, the bridge lock (`peg_address`) address,
/// empty/unsafe strings, unrecognized address forms, bad base58check
/// checksums, and all-zero (empty-script) hashes are rejected for every
/// asset. Native BTC (`BTC_ASSET_ID`, paid via `sendtoaddress`) may use
/// bech32. Testnet/regtest forms are checked by the node at broadcast.
pub fn validate_pegout_address(
    asset_id: u32,
    exit_address: &str,
    peg_address: &str,
) -> Result<(), String> {
    validate_safe_rpc_str(exit_address, "exit_address")?;
    if exit_address.len() > 100 {
        return Err("exit_address too long".to_string());
    }
    if EXODUS_ADDRESSES.contains(&exit_address) {
        return Err("exit_address must not be the Exodus address".to_string());
    }
    if exit_address == peg_address {
        return Err("exit_address must not be the bridge lock (peg) address".to_string());
    }
    let lower_head: String = exit_address
        .chars()
        .take(5)
        .collect::<String>()
        .to_ascii_lowercase();
    if lower_head.starts_with("bc1") || lower_head.starts_with("tb1") || lower_head.starts_with("bcrt1")
    {
        if asset_id != BTC_ASSET_ID && lower_head.starts_with("bc1") {
            return Err(
                "mainnet Omni peg-out to a bech32/witness address is not supported \
                 (use P2PKH or P2SH)"
                    .to_string(),
            );
        }
        return Ok(());
    }
    const BASE58: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let first = exit_address.chars().next().unwrap_or(' ');
    if (26..=35).contains(&exit_address.len())
        && "13mn2".contains(first)
        && exit_address.chars().all(|c| BASE58.contains(c))
    {
        let parsed = Address::parse(exit_address)
            .map_err(|e| format!("invalid exit_address: {e}"))?;
        let hash: &[u8; 20] = match &parsed.kind {
            AddressKind::P2pkh(h) | AddressKind::P2sh(h) => h,
            _ => {
                return Err(
                    "exit_address must be P2PKH or P2SH for an Omni peg-out".to_string()
                )
            }
        };
        if hash.iter().all(|b| *b == 0) {
            return Err("exit_address has an empty (all-zero) script hash".to_string());
        }
        return Ok(());
    }
    Err(format!("unrecognized exit_address form: {exit_address}"))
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

/// One itemized L1 reserve credit: a verified peg-in deposit backing future peg-outs.
///
/// The `txid` is the same mint key stored in `minted_txids` (an Omni L1 txid, or
/// `btc:<txid>:<vout>` for native BTC/sBTC deposits) and `height` is the L1 block
/// height whose scan verified the deposit. Both are persisted so a reorg can remove
/// exactly the credits from orphaned blocks (`rollback_to_height`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReserveCredit {
    pub asset_id: u32,
    pub txid: String,
    pub height: u64,
    pub amount_atomic: u64,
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
    /// Per-property L1 reserve turnstile ledger (issue #271, shielded-soundness row).
    /// `reserve_credited` is the per-property total of `reserve_credits` below: it counts
    /// L1 value the bridge has actually received and minted against, and NOTHING else.
    /// New reserve appears ONLY at the two verified peg-in mint sites in
    /// `scan_and_mint_pegins` (Omni `property_id`/`amount_atomic`, BTC `amount_sat`).
    /// A state file written before this ledger existed refuses to load once it already
    /// records minted deposits (fail-closed: the opening reserve is unknown, so peg-outs
    /// cannot be proven backed); a state file must carry the full ledger
    /// (`reserve_credited`, `exits_dispatched`, `reserve_credits`) or none of it.
    pub reserve_credited: BTreeMap<u32, u128>,
    /// Per-property cumulative peg-out amount dispatched on L1 by this watcher. Every
    /// kept exit is counted here BEFORE the pre-broadcast save in
    /// `flush_pegouts_for_epoch`. An exit that was handed to the node stays counted on
    /// any error (lost reply, broadcast error, or failed save): an uncertain send
    /// consumes reserve until an operator reconciles it on-chain. Exits that were
    /// never handed to the node are un-counted and returned to `pending_pegouts`.
    pub exits_dispatched: BTreeMap<u32, u128>,
    /// Exits in the batch currently being broadcast (counted in `exits_dispatched`
    /// and persisted in the state file before the first broadcast). A crash or a
    /// failed send leaves the handed-to-node exits here so an operator can see
    /// exactly who was owed; they are never automatically re-queued (that could
    /// double-pay), and they are not counted again in `pending_for`.
    pub inflight_pegouts: Vec<PendingPegout>,
    /// Properties whose peg-outs are halted after a reserve shortfall
    /// (`exits_dispatched` above `reserve_credited`, e.g. a reorg orphaned a deposit
    /// that was already paid out). Persisted; a fresh deposit does NOT lift the
    /// halt. An operator clears it explicitly (`clear_shortfall_halt`, CLI
    /// `mastercoin-shielded-bridge clear-shortfall`) after reconciling on-chain.
    pub pegouts_halted: BTreeSet<u32>,
    /// Itemized reserve credits backing `reserve_credited` (one per verified peg-in
    /// deposit, persisted). `rollback_to_height` drops credits strictly above the
    /// rollback height and recomputes `reserve_credited` from the survivors, so a reorg
    /// that orphans deposits removes their reserve instead of double-counting it. When a
    /// rollback leaves `exits_dispatched` above `reserve_credited`, the property is
    /// added to `pegouts_halted`: peg-outs stay stopped (fresh deposits do not lift
    /// the halt) until an operator clears it with `clear_shortfall_halt`.
    pub reserve_credits: Vec<ReserveCredit>,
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
            reserve_credited: BTreeMap::new(),
            exits_dispatched: BTreeMap::new(),
            inflight_pegouts: Vec::new(),
            pegouts_halted: BTreeSet::new(),
            reserve_credits: Vec::new(),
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
    ///   `last_scanned_height`, `block_hashes`, `minted_txids`, `pending_pegouts`, and the
    ///   turnstile ledger (`reserve_credited`, `exits_dispatched`, `reserve_credits`,
    ///   with the per-property totals recomputed from the itemized credits). Fail-closed
    ///   on any corruption/tampering so a broken file can never silently cause
    ///   double-minting, and fail-closed on a pre-ledger file that already records minted
    ///   deposits (its opening reserve is unknown, so the bridge refuses to start until
    ///   the reserve is established).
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
        let (
            last_h,
            hashes,
            minted,
            pegouts,
            _reserve_map,
            dispatched,
            credits,
            inflight,
            halted,
        ) = parse_and_verify_bridge_state(&raw)?;
        self.last_scanned_height = last_h;
        self.block_hashes = hashes;
        self.minted_txids = minted;
        self.pending_pegouts = pegouts;
        self.inflight_pegouts = inflight;
        self.reserve_credits = credits;
        // The itemized credits are authoritative: recompute the cached per-property
        // totals from the surviving credits (same invariant `rollback_to_height` keeps).
        // The parser already rejected the file if `_reserve_map` disagreed with the
        // itemized totals, so this recompute reproduces exactly the stored map.
        self.recompute_reserve_totals();
        debug_assert_eq!(self.reserve_credited, _reserve_map);
        self.exits_dispatched = dispatched;
        // A state file written before `pegouts_halted` existed derives the halt
        // from any shortfall already in the ledger; a stored set (even empty,
        // after an operator clear) is authoritative and is never re-derived.
        self.pegouts_halted = halted.unwrap_or_else(|| {
            self.exits_dispatched
                .iter()
                .filter(|(asset, dispatched)| {
                    **dispatched > self.reserve_credited.get(asset).copied().unwrap_or(0)
                })
                .map(|(asset, _)| *asset)
                .collect()
        });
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
        out.push_str(&serialize_pegout_list(&self.pending_pegouts));
        out.push_str("],\"inflight_pegouts\":[");
        out.push_str(&serialize_pegout_list(&self.inflight_pegouts));
        out.push_str("],\"reserve_credited\":{");
        for (i, (asset, amt)) in self.reserve_credited.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!("\"{asset}\":{amt}"));
        }
        out.push_str("},\"exits_dispatched\":{");
        for (i, (asset, amt)) in self.exits_dispatched.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!("\"{asset}\":{amt}"));
        }
        out.push_str("},\"reserve_credits\":[");
        for (i, c) in self.reserve_credits.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"asset_id\":{},\"txid\":\"{}\",\"height\":{},\"amount_atomic\":{}}}",
                c.asset_id,
                escape_json_str(&c.txid),
                c.height,
                c.amount_atomic
            ));
        }
        out.push_str("],\"pegouts_halted\":[");
        for (i, asset) in self.pegouts_halted.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&asset.to_string());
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
    ///
    /// Reserve credits from orphaned blocks are removed together with their block hashes
    /// and `reserve_credited` is recomputed from the surviving credits, so a reorg can
    /// never double-count a replaced deposit. `minted_txids` is deliberately NOT rolled
    /// back (re-included deposits must not re-mint pool notes; they are re-credited
    /// when the replacement blocks are scanned); if the rollback leaves
    /// `exits_dispatched` above `reserve_credited`, the property joins
    /// `pegouts_halted` and peg-outs stay stopped until an operator clears the halt.
    pub fn rollback_to_height(&mut self, height: Option<u64>) {
        match height {
            Some(h) => {
                self.block_hashes.retain(|&k, _| k <= h);
                self.reserve_credits.retain(|c| c.height <= h);
                self.last_scanned_height = Some(h);
            }
            None => {
                self.block_hashes.clear();
                self.reserve_credits.clear();
                self.last_scanned_height = None;
            }
        }
        self.recompute_reserve_totals();
        self.update_shortfall_halts();
    }

    /// Halt peg-outs for every property whose dispatched total now exceeds its
    /// credited reserve (a shortfall). The halt is sticky: fresh deposits do
    /// not lift it (see `clear_shortfall_halt`).
    fn update_shortfall_halts(&mut self) {
        for (asset, dispatched) in &self.exits_dispatched {
            if *dispatched > self.reserve_credited.get(asset).copied().unwrap_or(0) {
                self.pegouts_halted.insert(*asset);
            }
        }
    }

    /// Operator action: clear the shortfall halt for `asset_id` after the
    /// reserve has been reconciled on-chain, and persist the cleared state
    /// (valid checksum, no JSON editing). Returns whether a halt was present.
    /// Clearing never bypasses the turnstile arithmetic itself.
    pub fn clear_shortfall_halt(&mut self, asset_id: u32) -> Result<bool, String> {
        let was_halted = self.pegouts_halted.remove(&asset_id);
        self.save_state()?;
        Ok(was_halted)
    }

    /// Whether the itemized ledger already carries a reserve credit for the
    /// mint key `txid` (an Omni txid or `btc:<txid>:<vout>`).
    fn has_reserve_credit(&self, txid: &str) -> bool {
        self.reserve_credits.iter().any(|c| c.txid == txid)
    }

    /// Recompute the cached per-property `reserve_credited` totals from the itemized
    /// `reserve_credits` (the single source of truth for the credit side of the ledger).
    fn recompute_reserve_totals(&mut self) {
        let mut totals: BTreeMap<u32, u128> = BTreeMap::new();
        for c in &self.reserve_credits {
            let entry = totals.entry(c.asset_id).or_insert(0);
            *entry = entry.saturating_add(c.amount_atomic as u128);
        }
        self.reserve_credited = totals;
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
        // Drop credits at or above the first height this scan will visit: a
        // credit persisted from a block whose scan never finished (its block
        // hash was never recorded) must not survive if that block was replaced.
        // Legitimate deposits still present in the rescanned blocks are
        // re-credited below (they are in `minted_txids` but have no credit).
        {
            let before = self.reserve_credits.len();
            self.reserve_credits.retain(|c| c.height < scan_from);
            if self.reserve_credits.len() != before {
                self.recompute_reserve_totals();
                self.update_shortfall_halts();
            }
        }
        let mut minted = 0usize;
        let scan_omni = self.allowed_assets.iter().any(|&a| a != BTC_ASSET_ID);
        let scan_btc = self.allowed_assets.contains(&BTC_ASSET_ID)
            && !self.btc_deposit_intents.is_empty();
        let btc_deposit_addrs: BTreeSet<String> = if scan_btc {
            self.btc_deposit_intents.keys().cloned().collect()
        } else {
            BTreeSet::new()
        };

        for height in scan_from..=tip {
            let bhash = self.rpc.get_block_hash(height)?;
            let confs = tip.saturating_sub(height).saturating_add(1);

            if scan_omni {
                let txids = self.rpc.omni_list_block_transactions(height)?;
                for txid in txids {
                    // A deposit already minted AND already credited is done. A
                    // deposit in `minted_txids` with NO credit was re-mined
                    // after a reorg (or a transient lower tip) rolled its
                    // credit back: fall through, re-verify it, and re-credit
                    // it at this height WITHOUT minting again.
                    let already_minted = self.minted_txids.contains(&txid);
                    if already_minted && self.has_reserve_credit(&txid) {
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
                    if !self.pegin_intents.contains_key(&tx.sending_address) {
                        continue;
                    }
                    if already_minted {
                        // Re-mined deposit, re-verified above with the same
                        // rules as a first mint: restore its reserve credit at
                        // the new height WITHOUT minting a second note.
                        self.credit_reserve(tx.property_id, txid, height, tx.amount_atomic);
                        self.save_state()?;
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
                    self.minted_txids.insert(txid.clone());
                    // Turnstile: a verified L1 peg-in is the ONLY event that credits
                    // reserve. The credit carries the L1 txid and the scanned block
                    // height so a reorg can remove exactly this deposit's reserve.
                    self.credit_reserve(tx.property_id, txid, height, tx.amount_atomic);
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
                    // Same re-mined handling as the Omni path: minted but no
                    // credit -> re-credit at the new height without minting.
                    let already_minted = self.minted_txids.contains(&mint_key);
                    if already_minted && self.has_reserve_credit(&mint_key) {
                        continue;
                    }
                    if !self.btc_deposit_intents.contains_key(&dep.deposit_address) {
                        continue;
                    }
                    if already_minted {
                        self.credit_reserve(
                            BTC_ASSET_ID,
                            mint_key,
                            dep.block_height,
                            dep.amount_sat,
                        );
                        self.save_state()?;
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
                    self.minted_txids.insert(mint_key.clone());
                    // Turnstile: a verified L1 peg-in is the ONLY event that credits
                    // reserve. The credit carries the `btc:<txid>:<vout>` mint key and
                    // the deposit's block height so a reorg can remove exactly this
                    // deposit's reserve.
                    self.credit_reserve(BTC_ASSET_ID, mint_key, dep.block_height, dep.amount_sat);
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

    /// Credit verified L1 reserve for `asset_id` (atomic units) from the deposit `txid`
    /// verified at L1 `height`. Called ONLY from the two peg-in mint sites in
    /// `scan_and_mint_pegins` (with the mint key and scan height); also used by tests to
    /// model a verified reserve. There is deliberately no other way for reserve to appear.
    /// The itemized credit is what lets `rollback_to_height` remove exactly the reserve
    /// from orphaned blocks.
    pub fn credit_reserve(
        &mut self,
        asset_id: u32,
        txid: impl Into<String>,
        height: u64,
        amount_atomic: u64,
    ) {
        self.reserve_credits.push(ReserveCredit {
            asset_id,
            txid: txid.into(),
            height,
            amount_atomic,
        });
        let entry = self.reserve_credited.entry(asset_id).or_insert(0);
        *entry = entry.saturating_add(amount_atomic as u128);
    }

    /// Sum of queued (not yet dispatched) peg-outs for one property.
    /// In-flight exits are NOT included: they are already counted in
    /// `exits_dispatched`, so counting them here would double-count.
    fn pending_for(&self, asset_id: u32) -> u128 {
        self.pending_pegouts
            .iter()
            .filter(|p| p.asset_id == asset_id)
            .fold(0u128, |acc, p| acc.saturating_add(p.amount_atomic as u128))
    }

    /// THE TURNSTILE INVARIANT (per property, fail-closed): cumulative exits already
    /// dispatched + all exits still pending + the proposed new exit must never exceed the
    /// verified L1 reserve credited by actual peg-ins. A forged in-pool balance (e.g. a
    /// Tier-2 binding break) therefore cannot exit more than the reserve backing it; the
    /// worst case is bounded to in-pool accounting, never L1 supply inflation.
    ///
    /// Concurrency: every queue/flush path takes `&mut self`, so checks and the mutations
    /// they guard are serialized through the single watcher — no interleaving of
    /// concurrent requests can race the check, and batching/ordering cannot help because
    /// pending amounts are summed, not counted. The flush path re-checks immediately
    /// before broadcast as defense in depth (e.g. against a tampered or pre-ledger state
    /// file whose pending peg-outs have no reserve behind them).
    pub fn check_turnstile(&self, asset_id: u32, amount_atomic: u64) -> Result<(), String> {
        if self.pegouts_halted.contains(&asset_id) {
            return Err(format!(
                "turnstile: peg-outs for property {asset_id} are halted after a \
                 reserve shortfall; an operator must reconcile on-chain and clear \
                 the halt (mastercoin-shielded-bridge clear-shortfall)"
            ));
        }
        let reserve = self.reserve_credited.get(&asset_id).copied().unwrap_or(0);
        let dispatched = self.exits_dispatched.get(&asset_id).copied().unwrap_or(0);
        let pending = self.pending_for(asset_id);
        let new = amount_atomic as u128;
        // Checked arithmetic: a huge counter in an edited state file must fail
        // closed, never wrap (release builds wrap plain `+` on overflow).
        let total = dispatched
            .checked_add(pending)
            .and_then(|t| t.checked_add(new));
        if total.map_or(true, |t| t > reserve) {
            return Err(format!(
                "turnstile: peg-out of {amount_atomic} for property {asset_id} rejected: \
                 dispatched {dispatched} + pending {pending} + new {new} exceeds verified \
                 L1 reserve {reserve}"
            ));
        }
        Ok(())
    }

    /// Queue a verified peg-out exit for batched L1 dispatch (persisted if `state_path` is
    /// set). FAIL-CLOSED: rejected with `Err` if it would breach the turnstile invariant.
    pub fn queue_pegout(&mut self, exit: PendingPegout) -> Result<(), String> {
        validate_pegout_address(exit.asset_id, &exit.exit_address, &self.peg_address)?;
        self.check_turnstile(exit.asset_id, exit.amount_atomic)?;
        self.pending_pegouts.push(exit);
        let _ = self.save_state();
        Ok(())
    }

    /// Queue a peg-out exit at `current_epoch`, applying `self.pegout_delay_epochs`.
    /// FAIL-CLOSED: rejected with `Err` if it would breach the turnstile invariant.
    pub fn queue_pegout_at_epoch(
        &mut self,
        asset_id: u32,
        amount_atomic: u64,
        exit_address: impl Into<String>,
        current_epoch: u32,
    ) -> Result<(), String> {
        let release_after_epoch = current_epoch.saturating_add(self.pegout_delay_epochs);
        self.queue_pegout(PendingPegout {
            asset_id,
            amount_atomic,
            exit_address: exit_address.into(),
            release_after_epoch,
        })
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
        let mut candidates = Vec::new();
        let mut blocked = Vec::new();

        for exit in queued {
            if exit.release_after_epoch > current_epoch {
                self.pending_pegouts.push(exit);
            } else if self.frozen_exit_addresses.contains(&exit.exit_address) {
                // Frozen exits leave the queue and are returned to the caller.
                blocked.push(exit);
            } else if self.pegouts_halted.contains(&exit.asset_id) {
                // Halted after a shortfall: kept in the queue (not returned).
                self.pending_pegouts.push(exit);
            } else {
                candidates.push(exit);
            }
        }

        // Turnstile re-check immediately before broadcast (defense in depth): even if a
        // peg-out reached the queue without reserve behind it (tampered state file,
        // direct field manipulation), it stays queued here and is never broadcast.
        // Per property: dispatched + still-pending (immature/halted) + the cumulative
        // kept amount in this flush must not exceed the verified reserve. The check
        // runs on the WHOLE exit BEFORE any canonical split, so an unbacked exit is
        // never partly paid and cannot starve a later backed exit: only KEPT exits
        // advance the per-asset cumulative counter.
        //
        // Blocked-exit contract (never both): turnstile-blocked exits are KEPT in
        // the saved queue and are NOT returned in `blocked` (a caller re-queueing a
        // returned exit would pay it twice). `blocked` contains only frozen exits,
        // which leave the queue and become the caller's responsibility.
        let mut mature = Vec::new();
        {
            let mut cumulative: BTreeMap<u32, u128> = BTreeMap::new();
            let mut kept = Vec::with_capacity(candidates.len());
            let mut turnstile_blocked = Vec::new();
            for exit in candidates {
                let asset = exit.asset_id;
                let add = exit.amount_atomic as u128;
                let cum_before = cumulative.get(&asset).copied().unwrap_or(0);
                let reserve = self.reserve_credited.get(&asset).copied().unwrap_or(0);
                let dispatched = self.exits_dispatched.get(&asset).copied().unwrap_or(0);
                let still_pending = self.pending_for(asset);
                let fits = dispatched
                    .checked_add(still_pending)
                    .and_then(|t| t.checked_add(cum_before))
                    .and_then(|t| t.checked_add(add))
                    .map_or(false, |t| t <= reserve);
                if fits {
                    cumulative.insert(asset, cum_before.saturating_add(add));
                    kept.push(exit);
                } else {
                    turnstile_blocked.push(exit);
                }
            }
            self.pending_pegouts.extend(turnstile_blocked);
            // Split only after the whole exit passed the turnstile check.
            for exit in kept {
                if self.canonical_split_enabled {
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
        }

        // Turnstile accounting: count EVERY kept exit as dispatched BEFORE the
        // pre-broadcast save, and persist the in-flight batch in the same save.
        // A payout that was handed to the node but not recorded must never free
        // its reserve: a handed-to-node exit stays counted (and in-flight) on any
        // error until an operator reconciles it against the L1 chain. Exits that
        // were never handed to the node are un-counted and re-queued below.
        self.inflight_pegouts.extend(mature.iter().cloned());
        for exit in &mature {
            let entry = self.exits_dispatched.entry(exit.asset_id).or_insert(0);
            *entry = entry
                .checked_add(exit.amount_atomic as u128)
                .unwrap_or(u128::MAX);
        }

        // Persist dequeued + in-flight state BEFORE broadcasting on L1 so a crash
        // mid-flush cannot double-pay. If this save fails, nothing was handed to
        // the node: un-count and re-queue the whole batch (the on-disk state
        // still holds it as pending).
        if let Err(e) = self.save_state() {
            let batch = std::mem::take(&mut mature);
            self.requeue_never_sent(batch);
            return Err(e);
        }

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
        let mut remaining = mature;
        while !remaining.is_empty() {
            let exit = remaining.remove(0);
            let broadcast_start = Instant::now();
            let result = if exit.asset_id == BTC_ASSET_ID {
                self.rpc
                    .send_to_address_btc(&exit.exit_address, exit.amount_atomic)
            } else {
                self.rpc.omni_send(
                    &self.peg_address,
                    &exit.exit_address,
                    exit.asset_id,
                    exit.amount_atomic,
                )
            };
            match result {
                Ok(txid) => {
                    sent.push(txid);
                    self.remove_one_inflight(&exit);
                    // The exit was already counted as dispatched in the
                    // pre-broadcast save above; a failed save here still
                    // leaves it counted (fail-closed). The exits behind it
                    // were never handed to the node: un-count and re-queue.
                    if let Err(e) = self.save_state() {
                        self.requeue_never_sent(remaining);
                        return Err(e);
                    }
                    pegout_pacer.wait_from(broadcast_start);
                }
                Err(e) => {
                    // This exit WAS handed to the node: it stays counted and
                    // in-flight (the node may have broadcast it). The exits
                    // behind it were never handed over: un-count + re-queue.
                    self.requeue_never_sent(remaining);
                    let _ = self.save_state();
                    return Err(e);
                }
            }
        }
        Ok((sent, blocked))
    }

    /// Remove one matching entry from the in-flight batch (after a confirmed send,
    /// or for an exit that was never handed to the node).
    fn remove_one_inflight(&mut self, exit: &PendingPegout) {
        if let Some(pos) = self.inflight_pegouts.iter().position(|p| p == exit) {
            self.inflight_pegouts.remove(pos);
        }
    }

    /// Put exits that were counted/in-flight but NEVER handed to the node back
    /// into the pending queue and un-count them, so one failed send cannot lose
    /// or freeze the rest of its batch.
    fn requeue_never_sent(&mut self, exits: Vec<PendingPegout>) {
        for exit in exits {
            if let Some(dispatched) = self.exits_dispatched.get_mut(&exit.asset_id) {
                *dispatched = dispatched.saturating_sub(exit.amount_atomic as u128);
            }
            self.remove_one_inflight(&exit);
            self.pending_pegouts.push(exit);
        }
    }

    /// Convenience wrapper flushing all peg-outs immediately (`current_epoch = u32::MAX`).
    pub fn flush_pegouts(&mut self) -> Result<(Vec<String>, Vec<PendingPegout>), String> {
        self.flush_pegouts_for_epoch(u32::MAX)
    }
}

/// Serialize a list of peg-outs as a JSON array body (without the brackets).
fn serialize_pegout_list(pegouts: &[PendingPegout]) -> String {
    let mut out = String::new();
    for (i, p) in pegouts.iter().enumerate() {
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
    out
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
) -> Result<
    (
        Option<u64>,
        BTreeMap<u64, String>,
        BTreeSet<String>,
        Vec<PendingPegout>,
        BTreeMap<u32, u128>,
        BTreeMap<u32, u128>,
        Vec<ReserveCredit>,
        Vec<PendingPegout>,
        Option<BTreeSet<u32>>,
    ),
    String,
> {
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
    let mut inflight_pegouts: Vec<PendingPegout> = Vec::new();
    let mut pegouts_halted: Option<BTreeSet<u32>> = None;
    // Turnstile ledger fields. `None` = absent (or null/wrong-typed, which the
    // match guards below skip): the ledger must be all present or all absent.
    let mut reserve_credited: Option<BTreeMap<u32, u128>> = None;
    let mut exits_dispatched: Option<BTreeMap<u32, u128>> = None;
    let mut reserve_credits: Option<Vec<ReserveCredit>> = None;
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
            "inflight_pegouts" if scur.peek() == Some(b'[') => {
                inflight_pegouts = parse_pegout_array(&scur.capture_value(0)?)?;
            }
            "pegouts_halted" if scur.peek() == Some(b'[') => {
                let arr = scur.capture_value(0)?;
                let mut set = BTreeSet::new();
                for part in arr.trim().trim_start_matches('[').trim_end_matches(']').split(',') {
                    let part = part.trim();
                    if part.is_empty() {
                        continue;
                    }
                    set.insert(
                        part.parse::<u32>()
                            .map_err(|_| "invalid asset id in pegouts_halted".to_string())?,
                    );
                }
                pegouts_halted = Some(set);
            }
            "reserve_credited" if scur.peek() == Some(b'{') => {
                reserve_credited = Some(parse_asset_amount_map(&scur.capture_value(0)?)?);
            }
            "exits_dispatched" if scur.peek() == Some(b'{') => {
                exits_dispatched = Some(parse_asset_amount_map(&scur.capture_value(0)?)?);
            }
            "reserve_credits" if scur.peek() == Some(b'[') => {
                let arr = scur.capture_value(0)?;
                let mut ccur = JsonScan::new(arr);
                ccur.skip_ws();
                ccur.consume(b'[');
                let mut credits = Vec::new();
                loop {
                    ccur.skip_ws();
                    if ccur.consume(b']') {
                        break;
                    }
                    let item = ccur.capture_value(0)?;
                    credits.push(parse_reserve_credit(item)?);
                    ccur.skip_ws();
                    if ccur.consume(b',') {
                        continue;
                    }
                    if ccur.consume(b']') {
                        break;
                    }
                    return Err("expected ',' or ']' in reserve_credits".to_string());
                }
                reserve_credits = Some(credits);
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

    // Strict turnstile ledger rules (fail-closed):
    // - Finding 6: the three ledger fields (reserve_credited, exits_dispatched,
    //   reserve_credits) must be ALL present or ALL absent. A missing or null
    //   exits_dispatched alongside other ledger fields is a load error, not 0.
    // - Finding 3: a pre-ledger file (no ledger at all) that already records
    //   minted deposits refuses to load: its opening reserve is unknown, so
    //   peg-outs cannot be proven backed. Only a pre-ledger file with NO mints
    //   may start with an empty ledger.
    // - The stored reserve_credited totals must equal the per-property sums of
    //   the itemized reserve_credits; any disagreement is a load error (this is
    //   a hard check, not a debug assertion, so release builds enforce it too).
    let ledger_present = [
        reserve_credited.is_some(),
        exits_dispatched.is_some(),
        reserve_credits.is_some(),
    ];
    let ledger_fields_present = ledger_present.iter().filter(|p| **p).count();
    if ledger_fields_present == 0 {
        if !minted_txids.is_empty() {
            return Err(format!(
                "bridge state file predates the turnstile ledger and already records {} \
                 minted deposit(s); refusing to start until the reserve is set \
                 (fail-closed: opening reserve unknown, peg-outs cannot be proven backed)",
                minted_txids.len()
            ));
        }
        return Ok((
            last_scanned_height,
            block_hashes,
            minted_txids,
            pending_pegouts,
            BTreeMap::new(),
            BTreeMap::new(),
            Vec::new(),
            inflight_pegouts,
            pegouts_halted,
        ));
    }
    if ledger_fields_present < 3 {
        return Err(
            "bridge state file has a partial turnstile ledger (reserve_credited, \
             exits_dispatched, and reserve_credits must be all present or all absent); \
             refusing to start"
                .to_string(),
        );
    }
    let reserve_map = reserve_credited.unwrap_or_default();
    let credits = reserve_credits.unwrap_or_default();
    let mut totals: BTreeMap<u32, u128> = BTreeMap::new();
    for c in &credits {
        let entry = totals.entry(c.asset_id).or_insert(0);
        *entry = entry
            .checked_add(c.amount_atomic as u128)
            .ok_or_else(|| "reserve credit total overflow in bridge state".to_string())?;
    }
    if totals != reserve_map {
        return Err(
            "bridge state turnstile ledger is inconsistent: stored reserve_credited \
             totals disagree with the itemized reserve_credits; refusing to start"
                .to_string(),
        );
    }
    Ok((
        last_scanned_height,
        block_hashes,
        minted_txids,
        pending_pegouts,
        reserve_map,
        exits_dispatched.unwrap_or_default(),
        credits,
        inflight_pegouts,
        pegouts_halted,
    ))
}

/// Parse a `{"<asset_id>":<amount>,...}` map (turnstile ledger fields in bridge state).
fn parse_asset_amount_map(obj: &str) -> Result<BTreeMap<u32, u128>, String> {
    let mut out = BTreeMap::new();
    let mut cur = JsonScan::new(obj);
    cur.skip_ws();
    cur.consume(b'{');
    loop {
        cur.skip_ws();
        if cur.consume(b'}') {
            break;
        }
        let k = cur.parse_string()?;
        let asset: u32 = k
            .parse()
            .map_err(|_| "invalid asset id key in turnstile ledger".to_string())?;
        cur.skip_ws();
        if !cur.consume(b':') {
            return Err("expected ':' in turnstile ledger".to_string());
        }
        cur.skip_ws();
        let v = cur.capture_value(0)?.trim().to_string();
        let amt: u128 = v
            .parse()
            .map_err(|_| "invalid amount in turnstile ledger".to_string())?;
        out.insert(asset, amt);
        cur.skip_ws();
        if cur.consume(b',') {
            continue;
        }
        if cur.consume(b'}') {
            break;
        }
        return Err("expected ',' or '}' in turnstile ledger".to_string());
    }
    Ok(out)
}

/// Parse a JSON array of peg-out objects (`inflight_pegouts` in bridge state).
fn parse_pegout_array(arr: &str) -> Result<Vec<PendingPegout>, String> {
    let mut out = Vec::new();
    let mut cur = JsonScan::new(arr);
    cur.skip_ws();
    cur.consume(b'[');
    loop {
        cur.skip_ws();
        if cur.consume(b']') {
            break;
        }
        let item = cur.capture_value(0)?;
        out.push(parse_pending_pegout(item)?);
        cur.skip_ws();
        if cur.consume(b',') {
            continue;
        }
        if cur.consume(b']') {
            break;
        }
        return Err("expected ',' or ']' in pegout array".to_string());
    }
    Ok(out)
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

fn parse_reserve_credit(item_json: &str) -> Result<ReserveCredit, String> {
    let mut cur = JsonScan::new(item_json);
    cur.skip_ws();
    if !cur.consume(b'{') {
        return Err("reserve_credit entry must be an object".to_string());
    }
    let mut asset_id: Option<u32> = None;
    let mut txid: Option<String> = None;
    let mut height: Option<u64> = None;
    let mut amount_atomic: Option<u64> = None;
    loop {
        cur.skip_ws();
        if cur.consume(b'}') {
            break;
        }
        let k = cur.parse_string()?;
        cur.skip_ws();
        if !cur.consume(b':') {
            return Err("expected ':' in reserve_credit".to_string());
        }
        cur.skip_ws();
        match k.as_str() {
            "asset_id" => {
                asset_id = Some(
                    cur.capture_value(0)?
                        .trim()
                        .parse::<u32>()
                        .map_err(|_| "invalid asset_id in reserve_credit".to_string())?,
                );
            }
            "txid" if cur.peek() == Some(b'"') => {
                txid = Some(cur.parse_string()?);
            }
            "height" => {
                height = Some(
                    cur.capture_value(0)?
                        .trim()
                        .parse::<u64>()
                        .map_err(|_| "invalid height in reserve_credit".to_string())?,
                );
            }
            "amount_atomic" => {
                amount_atomic = Some(
                    cur.capture_value(0)?
                        .trim()
                        .parse::<u64>()
                        .map_err(|_| "invalid amount_atomic in reserve_credit".to_string())?,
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
        return Err("expected ',' or '}' in reserve_credit".to_string());
    }
    Ok(ReserveCredit {
        asset_id: asset_id.ok_or_else(|| "missing asset_id in reserve_credit".to_string())?,
        txid: txid.ok_or_else(|| "missing txid in reserve_credit".to_string())?,
        height: height.ok_or_else(|| "missing height in reserve_credit".to_string())?,
        amount_atomic: amount_atomic
            .ok_or_else(|| "missing amount_atomic in reserve_credit".to_string())?,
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
#[derive(Default)]
pub struct RustL1AnchorVerifier {
    /// `(pool_tag, epoch) -> (block_height, state_root)`
    pub anchored: BTreeMap<(Option<[u8; 8]>, u32), (u64, [u8; 32])>,
}

impl RustL1AnchorVerifier {
    pub fn ingest_opreturn_payload(
        &mut self,
        block_height: u64,
        payload: &[u8],
    ) -> Result<(), String> {
        let (tag, epoch, root) = decode_checkpoint_opreturn(payload)?;
        if let Some((_prev_h, prev_root)) = self.anchored.get(&(tag, epoch)) {
            if *prev_root != root {
                return Err(format!("L1 equivocation detected at epoch {epoch}"));
            }
        }
        self.anchored.insert((tag, epoch), (block_height, root));
        Ok(())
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
mod turnstile_tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;

    fn watcher() -> L1BridgeWatcher {
        watcher_on("127.0.0.1:1")
    }

    fn watcher_on(rpc_endpoint: &str) -> L1BridgeWatcher {
        L1BridgeWatcher::new(
            OmniRpcClient::new(rpc_endpoint),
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
            exit_address: "tb1qexit".to_string(),
            release_after_epoch: 0,
        }
    }

    /// Mock `omnicored` JSON-RPC server (stopped when dropped).
    struct MockOmni {
        endpoint: String,
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl Drop for MockOmni {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    /// Spawn a mock server. `handler` maps each raw request to an optional JSON
    /// response body (`None` = accept the connection and close it without a
    /// reply, i.e. a lost reply).
    fn start_mock_omni(handler: impl Fn(&str) -> Option<String> + Send + 'static) -> MockOmni {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let mut buf = [0u8; 8192];
                        let n = s.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        if let Some(body) = handler(&req) {
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = s.write_all(resp.as_bytes());
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        MockOmni {
            endpoint,
            stop,
            handle: Some(handle),
        }
    }

    /// Mock server that reports every broadcast as `txid`.
    fn success_mock(txid: &str) -> MockOmni {
        let txid = txid.to_string();
        start_mock_omni(move |_req| {
            Some(format!(
                r#"{{"result":"{txid}","error":null,"id":"mc-bridge"}}"#
            ))
        })
    }

    /// Fresh unique temp dir for a state-file test.
    fn state_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mc-turnstile-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_file(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Write a hand-crafted bridge state payload wrapped in a valid SHA-256
    /// integrity envelope, so the test exercises the payload rules (not the
    /// integrity check).
    fn write_state_payload(path: &Path, payload: &str) {
        let digest = hex::encode(&sha256(payload.as_bytes()));
        let envelope = format!("{{\"integrity_sha256\":\"{digest}\",\"state\":{payload}}}\n");
        fs::write(path, envelope).unwrap();
    }

    /// Minimal state payload: `minted`/`pending` are array bodies, `ledger` is
    /// the trailing ledger object fields (with leading comma) or "".
    fn payload_with(minted: &str, pending: &str, ledger: &str) -> String {
        format!(
            "{{\"schema\":\"{BRIDGE_STATE_SCHEMA}\",\"last_scanned_height\":400,\
             \"block_hashes\":{{\"400\":\"{}\"}},\"minted_txids\":[{minted}],\
             \"pending_pegouts\":[{pending}]{ledger}}}",
            "4".repeat(64)
        )
    }

    #[test]
    fn forged_balance_without_reserve_cannot_queue_exit() {
        // Tier-2 binding break scenario: an in-pool balance exists with NO L1
        // reserve behind it (reserve_credited is zero). Any exit must be rejected.
        let mut w = watcher();
        assert!(w.queue_pegout(exit(1, 1)).is_err());
        assert!(w.queue_pegout_at_epoch(0, 100_000, "tb1qx", 0).is_err());
        assert!(w.pending_pegouts.is_empty());
    }

    #[test]
    fn exit_exactly_at_reserve_passes_and_reserve_plus_one_fails() {
        let mut w = watcher();
        w.credit_reserve(1, "mint-txid-boundary", 100, 1_000);
        assert!(w.queue_pegout(exit(1, 1_001)).is_err(), "reserve+1 must fail");
        assert!(w.queue_pegout(exit(1, 1_000)).is_ok(), "exit == reserve must pass");
        // Reserve is now fully committed by the pending exit.
        assert!(w.queue_pegout(exit(1, 1)).is_err());
    }

    #[test]
    fn pending_double_count_attempts_fail() {
        let mut w = watcher();
        w.credit_reserve(31, "mint-txid-doublecount", 100, 500);
        assert!(w.queue_pegout(exit(31, 300)).is_ok());
        // Same total split differently must still be counted against the reserve.
        assert!(w.queue_pegout(exit(31, 201)).is_err());
        assert!(w.queue_pegout(exit(31, 200)).is_ok());
        assert!(w.queue_pegout(exit(31, 1)).is_err());
        // A different property has its own (empty) reserve.
        assert!(w.queue_pegout(exit(1, 1)).is_err());
    }

    #[test]
    fn flush_recheck_blocks_unbacked_pending_without_broadcast() {
        // Bypass the queue check by writing the pub field directly (models a
        // tampered or pre-ledger state file): flush must block, not broadcast.
        let mut w = watcher();
        w.pending_pegouts.push(exit(1, 777));
        let (sent, blocked) = w.flush_pegouts().unwrap();
        assert!(sent.is_empty());
        // Blocked-exit contract (re-review smaller point): a turnstile-blocked
        // exit is KEPT in the queue XOR returned, never both. This code keeps
        // it queued, so `blocked` (frozen exits only) stays empty.
        assert!(blocked.is_empty());
        assert_eq!(w.exits_dispatched.get(&1).copied().unwrap_or(0), 0);
        // The blocked exit is re-queued (and would be persisted by the
        // pre-broadcast save), not dropped.
        assert_eq!(w.pending_pegouts.len(), 1);
        assert_eq!(w.pending_pegouts[0].amount_atomic, 777);
    }

    #[test]
    fn ledger_persists_through_state_file_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "mc-turnstile-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bridge-state.json");
        {
            let mut w = watcher()
                .with_state_file(path.clone())
                .unwrap();
            w.credit_reserve(1, "mint-txid-roundtrip", 101, 2_500);
            w.credit_reserve(31, "mint-txid-roundtrip-31", 102, 700);
            w.queue_pegout(exit(1, 2_500)).unwrap();
            w.save_state().unwrap();
        }
        let w2 = watcher().with_state_file(path.clone()).unwrap();
        assert_eq!(w2.reserve_credited.get(&1).copied(), Some(2_500));
        assert_eq!(w2.reserve_credited.get(&31).copied(), Some(700));
        // The itemized credits (txid, height, amount) survive save -> reload.
        assert_eq!(
            w2.reserve_credits,
            vec![
                ReserveCredit {
                    asset_id: 1,
                    txid: "mint-txid-roundtrip".to_string(),
                    height: 101,
                    amount_atomic: 2_500,
                },
                ReserveCredit {
                    asset_id: 31,
                    txid: "mint-txid-roundtrip-31".to_string(),
                    height: 102,
                    amount_atomic: 700,
                },
            ]
        );
        assert_eq!(w2.pending_pegouts.len(), 1);
        // Fully committed reserve: one more atomic unit must fail after reload.
        let mut w2 = w2;
        assert!(w2.queue_pegout(exit(1, 1)).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    // Finding 1: a broadcast error never releases the dispatched count — the
    // exit was counted in the save before broadcast and stays counted, so the
    // same reserve cannot back a second exit.
    #[test]
    fn broadcast_error_keeps_exit_counted() {
        let mut w = watcher(); // RPC 127.0.0.1:1 refuses connections.
        w.credit_reserve(1, "mint-bcasterr", 100, 1_000);
        w.queue_pegout(exit(1, 1_000)).unwrap();
        assert!(w.flush_pegouts().is_err(), "broadcast to a dead RPC must fail");
        assert_eq!(
            w.exits_dispatched.get(&1).copied(),
            Some(1_000),
            "failed broadcast stays counted"
        );
        assert!(
            w.queue_pegout(exit(1, 1)).is_err(),
            "consumed reserve must refuse further exits"
        );
    }

    // Finding 1: a lost reply (connection closed with no response) may still
    // have broadcast the payout, so the exit stays counted (fail-closed).
    #[test]
    fn lost_reply_keeps_exit_counted() {
        let mock = start_mock_omni(|_req| None);
        let mut w = watcher_on(&mock.endpoint);
        w.credit_reserve(1, "mint-lostreply", 100, 1_000);
        w.queue_pegout(exit(1, 1_000)).unwrap();
        assert!(
            w.flush_pegouts().is_err(),
            "lost reply must surface as an error"
        );
        assert_eq!(
            w.exits_dispatched.get(&1).copied(),
            Some(1_000),
            "lost reply stays counted"
        );
    }

    // Findings 1 + 5: the pre-broadcast save succeeds but the save after a
    // successful broadcast fails (here the state dir is deterministically
    // replaced by a regular file while the broadcast is in flight). The exit
    // stays counted and any further exit beyond the reserve is refused.
    #[test]
    fn save_failure_after_broadcast_keeps_exit_counted() {
        let dir = state_dir("savefail");
        let path = dir.join("bridge-state.json");
        let flip_dir = dir.clone();
        let mock = start_mock_omni(move |_req| {
            let _ = fs::remove_dir_all(&flip_dir);
            let _ = fs::File::create(&flip_dir);
            Some(r#"{"result":"mock-txid-savefail","error":null,"id":"mc-bridge"}"#.to_string())
        });
        let mut w = watcher_on(&mock.endpoint)
            .with_state_file(path.clone())
            .unwrap();
        w.credit_reserve(1, "mint-savefail", 100, 1_000);
        w.queue_pegout(exit(1, 1_000)).unwrap();
        let err = w
            .flush_pegouts()
            .err()
            .expect("post-broadcast save must fail");
        assert!(err.contains("create bridge state dir"), "got: {err}");
        assert_eq!(
            w.exits_dispatched.get(&1).copied(),
            Some(1_000),
            "exit stays counted after failed save"
        );
        assert!(
            w.queue_pegout(exit(1, 1)).is_err(),
            "further exit beyond the reserve must be refused"
        );
        let _ = fs::remove_file(&dir);
    }

    // Finding 5: exit -> flush -> restart -> second exit refused. The
    // dispatched count persists, so the restarted watcher cannot re-spend it.
    #[test]
    fn exit_flush_restart_second_exit_refused() {
        let mock = success_mock("mock-txid-exit1");
        let dir = state_dir("exit-restart");
        let path = dir.join("bridge-state.json");
        {
            let mut w = watcher_on(&mock.endpoint)
                .with_state_file(path.clone())
                .unwrap();
            w.credit_reserve(1, "mint-exit1", 100, 1_000);
            w.queue_pegout(exit(1, 1_000)).unwrap();
            let (sent, blocked) = w.flush_pegouts().unwrap();
            assert_eq!(sent.len(), 1);
            assert!(blocked.is_empty());
            assert_eq!(w.exits_dispatched.get(&1).copied(), Some(1_000));
        }
        let mut w2 = watcher_on(&mock.endpoint)
            .with_state_file(path.clone())
            .unwrap();
        assert_eq!(w2.exits_dispatched.get(&1).copied(), Some(1_000));
        assert_eq!(w2.reserve_credited.get(&1).copied(), Some(1_000));
        assert!(
            w2.queue_pegout(exit(1, 1)).is_err(),
            "second exit beyond the reserve must be refused after restart"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    // Finding 2: rollback drops exactly the credits strictly above the
    // rollback height and recomputes the per-property totals from survivors.
    #[test]
    fn rollback_removes_credits_above_height_and_recomputes_totals() {
        let mut w = watcher();
        w.credit_reserve(1, "mint-a", 100, 600);
        w.credit_reserve(1, "mint-b", 200, 400);
        w.credit_reserve(31, "mint-c", 300, 50);
        w.minted_txids.insert("mint-a".to_string());
        assert_eq!(w.reserve_credited.get(&1).copied(), Some(1_000));

        w.rollback_to_height(Some(200));
        assert_eq!(w.reserve_credits.len(), 2);
        assert!(w.reserve_credits.iter().all(|c| c.height <= 200));
        assert_eq!(w.reserve_credited.get(&1).copied(), Some(1_000));
        assert_eq!(w.reserve_credited.get(&31).copied(), None);
        // minted_txids deliberately survives rollback: re-included deposits
        // must not re-mint pool notes.
        assert!(w.minted_txids.contains("mint-a"));

        w.rollback_to_height(None);
        assert!(w.reserve_credits.is_empty());
        assert!(w.reserve_credited.is_empty());
        assert_eq!(w.last_scanned_height, None);
    }

    // Finding 2: when a rollback leaves dispatched above credited, both the
    // queue check and the flush re-check fail closed and peg-outs stop.
    #[test]
    fn rollback_leaving_dispatched_above_credited_stops_pegouts() {
        let mut w = watcher();
        w.credit_reserve(1, "mint-reorg", 100, 1_000);
        // Model an exit broadcast before the reorg orphaned its backing deposit.
        w.exits_dispatched.insert(1, 1_000);
        w.rollback_to_height(Some(50));
        assert_eq!(w.reserve_credited.get(&1).copied().unwrap_or(0), 0);
        assert!(w.queue_pegout(exit(1, 1)).is_err());
        // The flush re-check also blocks (never broadcasts: the unreachable
        // RPC endpoint would error if flush tried to send).
        w.pending_pegouts.push(exit(1, 500));
        let (sent, blocked) = w.flush_pegouts().unwrap();
        assert!(sent.is_empty());
        assert!(blocked.is_empty(), "kept-in-queue exits are not also returned");
        assert_eq!(w.pending_pegouts.len(), 1, "blocked exit stays queued");
    }

    // Finding 3: exits blocked by the turnstile limit stay in the saved
    // pending queue across a restart instead of being dropped.
    #[test]
    fn turnstile_blocked_exits_stay_queued_across_restart() {
        let dir = state_dir("blocked-queue");
        let path = dir.join("bridge-state.json");
        {
            let mut w = watcher().with_state_file(path.clone()).unwrap();
            // Bypass the queue check (models a tampered/pre-ledger file).
            w.pending_pegouts.push(exit(1, 777));
            let (sent, blocked) = w.flush_pegouts().unwrap();
            assert!(sent.is_empty());
            assert!(blocked.is_empty(), "kept-in-queue exits are not also returned");
            assert_eq!(
                w.pending_pegouts.len(),
                1,
                "blocked exit must be re-queued, not dropped"
            );
        }
        let w2 = watcher().with_state_file(path.clone()).unwrap();
        assert_eq!(w2.pending_pegouts.len(), 1);
        assert_eq!(w2.pending_pegouts[0].amount_atomic, 777);
        let _ = fs::remove_dir_all(&dir);
    }

    // Finding 4: only KEPT exits advance the per-asset cumulative counter, so
    // one unbacked exit cannot starve the exits behind it.
    #[test]
    fn blocked_exit_does_not_consume_cumulative_budget() {
        let mock = success_mock("mock-txid-cum");
        let mut w = watcher_on(&mock.endpoint);
        w.credit_reserve(1, "mint-cum", 100, 1_000);
        // Bypass the queue check so the over-reserve exit reaches the flush
        // re-check ahead of a backed exit.
        w.pending_pegouts.push(exit(1, 1_500));
        w.pending_pegouts.push(exit(1, 500));
        let (sent, blocked) = w.flush_pegouts().unwrap();
        assert_eq!(sent, vec!["mock-txid-cum".to_string()]);
        assert!(blocked.is_empty(), "kept-in-queue exits are not also returned");
        assert_eq!(w.pending_pegouts[0].amount_atomic, 1_500);
        assert_eq!(w.exits_dispatched.get(&1).copied(), Some(500));
        assert_eq!(w.pending_pegouts.len(), 1, "blocked exit stays queued");
    }

    // Finding 3: a pre-ledger file (no ledger fields at all) that already
    // records minted deposits refuses to start: its opening reserve is
    // unknown, so peg-outs cannot be proven backed.
    #[test]
    fn pre_ledger_file_with_mints_refuses_to_start() {
        let dir = state_dir("preledger");
        let path = dir.join("bridge-state.json");
        write_state_payload(&path, &payload_with(r#""old-mint-txid""#, "", ""));
        let err = watcher()
            .with_state_file(&path)
            .err()
            .expect("pre-ledger file with mints must refuse to start");
        assert!(err.contains("predates the turnstile ledger"), "got: {err}");
        assert!(err.contains("until the reserve is set"), "got: {err}");
        let _ = fs::remove_dir_all(&dir);
    }

    // Finding 3: a pre-ledger file with NO minted deposits may still start,
    // with an empty (fail-closed) ledger.
    #[test]
    fn pre_ledger_file_without_mints_loads_empty_ledger() {
        let dir = state_dir("preledger-empty");
        let path = dir.join("bridge-state.json");
        write_state_payload(&path, &payload_with("", "", ""));
        let mut w = watcher().with_state_file(&path).unwrap();
        assert_eq!(w.last_scanned_height, Some(400));
        assert!(w.reserve_credited.is_empty());
        assert!(w.exits_dispatched.is_empty());
        assert!(w.reserve_credits.is_empty());
        // Fail-closed: with no reserve behind it, no exit can queue.
        assert!(w.queue_pegout(exit(1, 1)).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    // Finding 6: a missing or null exits_dispatched (or any other partial
    // ledger) is a load error, not a silent 0.
    #[test]
    fn partial_ledger_is_load_error() {
        let dir = state_dir("partial-ledger");
        let credits = r#"[{"asset_id":1,"txid":"mint-p","height":100,"amount_atomic":1000}]"#;
        let cases = [
            (
                "missing exits_dispatched",
                format!(r#","reserve_credited":{{"1":1000}},"reserve_credits":{credits}"#),
            ),
            (
                "null exits_dispatched",
                format!(
                    r#","reserve_credited":{{"1":1000}},"exits_dispatched":null,"reserve_credits":{credits}"#
                ),
            ),
            (
                "only reserve_credits",
                format!(r#","reserve_credits":{credits}"#),
            ),
            (
                "only reserve_credited",
                r#","reserve_credited":{"1":1000}"#.to_string(),
            ),
        ];
        for (name, ledger) in cases {
            let path = dir.join("bridge-state.json");
            write_state_payload(&path, &payload_with("", "", &ledger));
            let err = watcher()
                .with_state_file(&path)
                .err()
                .unwrap_or_else(|| panic!("{name} must be a load error"));
            assert!(err.contains("partial turnstile ledger"), "{name}: got: {err}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    // The stored reserve_credited totals must equal the per-property sums of
    // the itemized reserve_credits; any disagreement is a load error.
    #[test]
    fn reserve_totals_disagreeing_with_credits_is_load_error() {
        let dir = state_dir("totals-mismatch");
        let path = dir.join("bridge-state.json");
        let ledger = r#","reserve_credited":{"1":999},"exits_dispatched":{},"reserve_credits":[{"asset_id":1,"txid":"mint-m","height":100,"amount_atomic":1000}]"#;
        write_state_payload(&path, &payload_with("", "", ledger));
        let err = watcher()
            .with_state_file(&path)
            .err()
            .expect("totals mismatch must be a load error");
        assert!(err.contains("disagree"), "got: {err}");
        let _ = fs::remove_dir_all(&dir);
    }

    // ---- Re-review (#345, Alexis) regression + attack tests ----

    fn scan_wallet() -> crate::wallet_daemon::ShieldedWallet {
        crate::wallet_daemon::ShieldedWallet::from_seed(
            &sha256(b"rereview-scan-wallet"),
            "127.0.0.1:1",
        )
    }

    /// Mock Omni node for scan tests: tip `tip`, block hash "a"*64 at every
    /// height, one Omni deposit `txid` listed at `list_at` paying `reference`.
    fn omni_scan_mock(tip: u64, txid: String, list_at: u64, reference: String) -> MockOmni {
        start_mock_omni(move |req| {
            if req.contains(r#""method":"getblockcount""#) {
                Some(format!(r#"{{"result":{tip},"error":null,"id":"mc-bridge"}}"#))
            } else if req.contains(r#""method":"getblockhash""#) {
                Some(format!(
                    r#"{{"result":"{}","error":null,"id":"mc-bridge"}}"#,
                    "a".repeat(64)
                ))
            } else if req.contains(r#""method":"omni_listblocktransactions""#) {
                if req.contains(&format!("[{list_at}]")) {
                    Some(format!(
                        r#"{{"result":["{txid}"],"error":null,"id":"mc-bridge"}}"#
                    ))
                } else {
                    Some(r#"{"result":[],"error":null,"id":"mc-bridge"}"#.to_string())
                }
            } else if req.contains(r#""method":"omni_gettransaction""#) {
                Some(format!(
                    r#"{{"result":{{"sendingaddress":"tb1qsender","referenceaddress":"{reference}","propertyid":1,"amount":"0.00001000","valid":true,"confirmations":10,"block":{list_at}}},"error":null,"id":"mc-bridge"}}"#
                ))
            } else {
                Some(r#"{"result":[],"error":null,"id":"mc-bridge"}"#.to_string())
            }
        })
    }

    fn omni_remined_watcher(mock: &MockOmni, txid: &str) -> L1BridgeWatcher {
        let wallet = scan_wallet();
        let mut w = watcher_on(&mock.endpoint);
        w.register_pegin_intent("tb1qsender", wallet.address());
        // Deposit was minted before the reorg; its credit was rolled back.
        w.minted_txids.insert(txid.to_string());
        w.block_hashes.insert(99, "a".repeat(64));
        w.last_scanned_height = Some(99);
        w
    }

    // Point 1 (Omni, re-mined at a LATER height): minted but uncredited
    // deposit is re-verified and re-credited at its new height, no re-mint.
    #[test]
    fn rereview_omni_remined_at_later_height_recredited_without_mint() {
        let txid = "d".repeat(64);
        let mock = omni_scan_mock(101, txid.clone(), 101, "tb1qpeg".to_string());
        let mut w = omni_remined_watcher(&mock, &txid);
        let (minted, _) = w.scan_and_mint_pegins(100).unwrap();
        assert_eq!(minted, 0, "re-mined deposit must not mint again");
        assert_eq!(
            w.reserve_credits,
            vec![ReserveCredit {
                asset_id: 1,
                txid: txid.clone(),
                height: 101,
                amount_atomic: 1_000,
            }]
        );
        assert_eq!(w.reserve_credited.get(&1).copied(), Some(1_000));
        assert!(w.queue_pegout(exit(1, 1_000)).is_ok());
    }

    // Point 1 (Omni, re-mined at the SAME height after a one-block reorg).
    #[test]
    fn rereview_omni_remined_at_same_height_recredited_without_mint() {
        let txid = "e".repeat(64);
        let mock = omni_scan_mock(100, txid.clone(), 100, "tb1qpeg".to_string());
        let mut w = omni_remined_watcher(&mock, &txid);
        let (minted, _) = w.scan_and_mint_pegins(100).unwrap();
        assert_eq!(minted, 0);
        assert_eq!(w.reserve_credits.len(), 1);
        assert_eq!(w.reserve_credits[0].height, 100);
        assert_eq!(w.reserve_credited.get(&1).copied(), Some(1_000));
    }

    // Attack (point 1): a re-mined "deposit" that no longer verifies (here it
    // pays an attacker, not the peg address) must NOT be re-credited.
    #[test]
    fn rereview_attack_remined_deposit_to_wrong_reference_not_credited() {
        let txid = "f".repeat(64);
        let mock = omni_scan_mock(100, txid.clone(), 100, "tb1qattacker".to_string());
        let mut w = omni_remined_watcher(&mock, &txid);
        let (minted, _) = w.scan_and_mint_pegins(100).unwrap();
        assert_eq!(minted, 0);
        assert!(w.reserve_credits.is_empty(), "unverified re-mined tx must not credit reserve");
        assert!(w.queue_pegout(exit(1, 1)).is_err());
    }

    fn btc_block_json(height: u64, with_deposit: bool, txid: &str) -> String {
        let txs = if with_deposit {
            format!(
                r#"[{{"txid":"{txid}","vin":[{{"txid":"{p}","vout":0}}],"vout":[{{"value":0.00200000,"n":0,"scriptPubKey":{{"address":"tb1qdep"}}}}]}}]"#,
                p = "8".repeat(64)
            )
        } else {
            "[]".to_string()
        };
        format!(
            r#"{{"result":{{"hash":"{h}","height":{height},"tx":{txs}}},"error":null,"id":"mc-bridge"}}"#,
            h = "b".repeat(64)
        )
    }

    fn btc_scan_mock(
        tip: Arc<std::sync::atomic::AtomicU64>,
        block_json: String,
        hash99: String,
    ) -> MockOmni {
        start_mock_omni(move |req| {
            if req.contains(r#""method":"getblockcount""#) {
                Some(format!(
                    r#"{{"result":{},"error":null,"id":"mc-bridge"}}"#,
                    tip.load(Ordering::Relaxed)
                ))
            } else if req.contains(r#""method":"getblockhash""#) {
                let hash = if req.contains("[99]") {
                    hash99.clone()
                } else {
                    "b".repeat(64)
                };
                Some(format!(r#"{{"result":"{hash}","error":null,"id":"mc-bridge"}}"#))
            } else if req.contains(r#""method":"getblock""#) {
                Some(block_json.clone())
            } else {
                Some(r#"{"result":[],"error":null,"id":"mc-bridge"}"#.to_string())
            }
        })
    }

    fn btc_watcher(mock: &MockOmni, txid: &str) -> L1BridgeWatcher {
        let wallet = scan_wallet();
        let mut w = watcher_on(&mock.endpoint);
        w.register_btc_deposit_address("tb1qdep", wallet.address());
        w.minted_txids.insert(format!("btc:{txid}:0"));
        w
    }

    // Point 1 (BTC, transient lower tip, no reorg): node reports 99 for a
    // moment, then 100 again with the same block. The credit rolled back by
    // the dip is restored by the rescan, without re-minting.
    #[test]
    fn rereview_btc_transient_lower_tip_restores_credit_on_rescan() {
        let txid = "c".repeat(64);
        let tip = Arc::new(std::sync::atomic::AtomicU64::new(99));
        let mock = btc_scan_mock(
            tip.clone(),
            btc_block_json(100, true, &txid),
            "9".repeat(64),
        );
        let mut w = btc_watcher(&mock, &txid);
        w.block_hashes.insert(100, "b".repeat(64));
        w.last_scanned_height = Some(100);
        w.credit_reserve(BTC_ASSET_ID, format!("btc:{txid}:0"), 100, 200_000);

        // Transient dip to 99: rollback drops the height-100 credit.
        let (minted, _) = w.scan_and_mint_pegins(100).unwrap();
        assert_eq!(minted, 0);
        assert!(w.reserve_credits.is_empty());

        // Tip back at 100 with the same block: credit restored, no re-mint.
        tip.store(100, Ordering::Relaxed);
        let (minted, _) = w.scan_and_mint_pegins(100).unwrap();
        assert_eq!(minted, 0);
        assert_eq!(
            w.reserve_credits,
            vec![ReserveCredit {
                asset_id: BTC_ASSET_ID,
                txid: format!("btc:{txid}:0"),
                height: 100,
                amount_atomic: 200_000,
            }]
        );
        assert_eq!(w.reserve_credited.get(&BTC_ASSET_ID).copied(), Some(200_000));
    }

    // Point 2 (half-scanned block): a credit persisted at height 100 whose
    // block hash was never recorded (scan died mid-block) is dropped when the
    // replacement block 100 contains no deposit, so no unbacked exit can pay.
    #[test]
    fn rereview_half_scanned_block_credit_dropped_when_block_replaced() {
        let txid = "1".repeat(64);
        let tip = Arc::new(std::sync::atomic::AtomicU64::new(100));
        let mock = btc_scan_mock(
            tip,
            btc_block_json(100, false, &txid),
            "9".repeat(64),
        );
        let mut w = btc_watcher(&mock, &txid);
        // Half-scanned state: credit at 100 saved, but last scan stopped at 99
        // and no block hash for 100 was recorded.
        w.block_hashes.insert(99, "9".repeat(64));
        w.last_scanned_height = Some(99);
        w.credit_reserve(BTC_ASSET_ID, format!("btc:{txid}:0"), 100, 200_000);
        assert_eq!(w.reserve_credited.get(&BTC_ASSET_ID).copied(), Some(200_000));

        let (minted, _) = w.scan_and_mint_pegins(100).unwrap();
        assert_eq!(minted, 0);
        assert!(
            w.reserve_credits.is_empty(),
            "credit from a half-scanned, replaced block must be dropped"
        );
        assert!(w.queue_pegout(exit(BTC_ASSET_ID, 1)).is_err());
    }

    // Point 3: first send fails ("Insufficient funds"); the exits behind it
    // were never handed to the node, so they return to the queue un-counted,
    // while the failed exit stays counted and in-flight (persisted).
    #[test]
    fn rereview_failed_first_send_returns_rest_of_batch_uncounted() {
        let mock = start_mock_omni(|_req| {
            Some(
                r#"{"result":null,"error":{"code":-6,"message":"Insufficient funds"},"id":"mc-bridge"}"#
                    .to_string(),
            )
        });
        let dir = state_dir("batch-fail");
        let path = dir.join("bridge-state.json");
        let mut w = watcher_on(&mock.endpoint)
            .with_state_file(path.clone())
            .unwrap();
        w.credit_reserve(1, "mint-batch", 100, 600);
        w.queue_pegout(exit(1, 100)).unwrap();
        w.queue_pegout(exit(1, 200)).unwrap();
        w.queue_pegout(exit(1, 300)).unwrap();
        assert!(w.flush_pegouts().is_err());
        assert_eq!(w.inflight_pegouts.len(), 1, "only the handed-to-node exit stays in-flight");
        assert_eq!(w.pending_pegouts.len(), 2, "never-sent exits return to the queue");
        let dispatched = w.exits_dispatched.get(&1).copied().unwrap_or(0);
        assert_eq!(
            dispatched,
            w.inflight_pegouts[0].amount_atomic as u128,
            "only the failed exit stays counted"
        );
        let pending_sum: u128 = w.pending_pegouts.iter().map(|p| p.amount_atomic as u128).sum();
        assert_eq!(dispatched + pending_sum, 600);
        // Persisted: a restarted watcher sees who was owed (in-flight) and the
        // re-queued remainder.
        let w2 = watcher_on(&mock.endpoint)
            .with_state_file(path.clone())
            .unwrap();
        assert_eq!(w2.inflight_pegouts.len(), 1);
        assert_eq!(w2.pending_pegouts.len(), 2);
        assert_eq!(w2.exits_dispatched.get(&1).copied(), Some(dispatched));
        let _ = fs::remove_dir_all(&dir);
    }

    // Point 3 (attack): invalid / undeliverable destinations are refused at
    // queue time and never enter a dispatch batch.
    #[test]
    fn rereview_attack_invalid_exit_addresses_rejected_at_queue() {
        let mut w = watcher();
        w.credit_reserve(1, "mint-addr", 100, 1_000_000);
        w.credit_reserve(BTC_ASSET_ID, "mint-addr-btc", 100, 1_000_000);
        let bad_for_omni = [
            "",
            "not-an-address",
            // Mainnet witness: mainnet Omni ignores witness outputs.
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            // Exodus (mainnet + testnet).
            "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P",
            "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv",
            // Bridge lock address (this watcher's peg address).
            "tb1qpeg",
            // Base58 form with a bad checksum.
            "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMX",
        ];
        for addr in bad_for_omni {
            let mut e = exit(1, 100);
            e.exit_address = addr.to_string();
            assert!(w.queue_pegout(e).is_err(), "address {addr:?} must be refused");
        }
        assert!(w.pending_pegouts.is_empty());
        // Valid mainnet P2PKH / P2SH are accepted for Omni; bech32 is fine
        // for native BTC (paid via sendtoaddress).
        let mut ok1 = exit(1, 100);
        ok1.exit_address = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa".to_string();
        assert!(w.queue_pegout(ok1).is_ok());
        let mut ok2 = exit(1, 100);
        ok2.exit_address = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy".to_string();
        assert!(w.queue_pegout(ok2).is_ok());
        let mut ok3 = exit(BTC_ASSET_ID, 100);
        ok3.exit_address = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string();
        assert!(w.queue_pegout(ok3).is_ok());
    }

    // Point 4: after a shortfall the halt is sticky — a fresh deposit does
    // NOT lift it; only the operator clear does. The halt persists on disk.
    #[test]
    fn rereview_shortfall_halt_stays_until_operator_clears() {
        let dir = state_dir("shortfall");
        let path = dir.join("bridge-state.json");
        let mut w = watcher().with_state_file(path.clone()).unwrap();
        w.credit_reserve(1, "mint-shortfall", 100, 1_000);
        // Paid out in full, then the backing deposit is orphaned by a reorg.
        w.exits_dispatched.insert(1, 1_000);
        w.rollback_to_height(Some(50));
        assert!(w.pegouts_halted.contains(&1), "shortfall must halt the property");
        w.save_state().unwrap();
        drop(w);

        let mut w2 = watcher().with_state_file(path.clone()).unwrap();
        assert!(w2.pegouts_halted.contains(&1), "halt must persist across restart");
        // A new deposit by another user covers the arithmetic but NOT the halt.
        w2.credit_reserve(1, "mint-newdeposit", 60, 1_500);
        assert!(
            w2.queue_pegout(exit(1, 500)).is_err(),
            "new deposit must not lift the shortfall halt"
        );
        // Operator clears after reconciling; the turnstile math still applies.
        assert!(w2.clear_shortfall_halt(1).unwrap());
        assert!(w2.queue_pegout(exit(1, 500)).is_ok());
        let w3 = watcher().with_state_file(path.clone()).unwrap();
        assert!(!w3.pegouts_halted.contains(&1), "cleared halt must stay cleared");
        let _ = fs::remove_dir_all(&dir);
    }

    // Point 5 (attack): with canonical split on, an unbacked 15-whole exit
    // ahead of a backed 5-whole exit (reserve 10 whole) is checked WHOLE:
    // it is not partly paid, and the backed exit behind it is sent.
    #[test]
    fn rereview_attack_unbacked_split_exit_not_partly_paid() {
        let mock = success_mock("mock-txid-split");
        let mut w = watcher_on(&mock.endpoint);
        w.canonical_split_enabled = true;
        w.credit_reserve(1, "mint-split", 100, 1_000_000_000); // 10.0 whole
        w.pending_pegouts.push(exit(1, 1_500_000_000)); // 15.0, unbacked whole
        w.pending_pegouts.push(exit(1, 500_000_000)); // 5.0, backed
        let (sent, blocked) = w.flush_pegouts().unwrap();
        assert!(!sent.is_empty(), "backed exit behind the unbacked one must be sent");
        assert_eq!(w.exits_dispatched.get(&1).copied(), Some(500_000_000));
        assert!(blocked.is_empty());
        // The unbacked exit stays queued WHOLE (never split, never partly paid).
        assert_eq!(w.pending_pegouts.len(), 1);
        assert_eq!(w.pending_pegouts[0].amount_atomic, 1_500_000_000);
    }

    // Smaller point: a turnstile-blocked exit is kept XOR returned, never
    // both (chosen contract: KEPT in the queue, not returned).
    #[test]
    fn rereview_blocked_exit_kept_in_queue_not_also_returned() {
        let mut w = watcher();
        w.pending_pegouts.push(exit(1, 777));
        let (sent, blocked) = w.flush_pegouts().unwrap();
        assert!(sent.is_empty());
        assert!(blocked.is_empty() != w.pending_pegouts.is_empty());
        assert_eq!(w.pending_pegouts.len(), 1);
    }

    // Smaller point (attack): a huge `exits_dispatched` in an edited state
    // file must fail closed via checked arithmetic, never wrap and send.
    #[test]
    fn rereview_attack_huge_exits_dispatched_overflow_refused() {
        let dir = state_dir("overflow");
        let path = dir.join("bridge-state.json");
        let ledger = format!(
            r#","reserve_credited":{{"1":1000}},"exits_dispatched":{{"1":{}}},"reserve_credits":[{{"asset_id":1,"txid":"mint-of","height":100,"amount_atomic":1000}}]"#,
            u128::MAX
        );
        write_state_payload(&path, &payload_with("", "", &ledger));
        // Dead RPC endpoint: any broadcast attempt would error the flush.
        let mut w = watcher().with_state_file(&path).unwrap();
        // Isolate the checked-arithmetic path from the derived shortfall halt.
        w.pegouts_halted.clear();
        assert!(w.queue_pegout(exit(1, 1)).is_err(), "overflow must fail closed at queue");
        w.pending_pegouts.push(exit(1, 500));
        let (sent, _blocked) = w.flush_pegouts().unwrap();
        assert!(sent.is_empty(), "overflow must fail closed at flush (no broadcast)");
        assert_eq!(w.exits_dispatched.get(&1).copied(), Some(u128::MAX));
        let _ = fs::remove_dir_all(&dir);
    }

    // Smaller point: the dispatched count (and the in-flight batch) must be
    // in the state file BEFORE the broadcast is handed to the node. The mock
    // node snapshots the state file while the broadcast is in flight; moving
    // the count to after the save makes this fail.
    #[test]
    fn rereview_count_and_inflight_saved_before_broadcast() {
        use std::sync::Mutex;
        let dir = state_dir("count-before-save");
        let path = dir.join("bridge-state.json");
        let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_c = seen.clone();
        let path_c = path.clone();
        let mock = start_mock_omni(move |_req| {
            seen_c
                .lock()
                .unwrap()
                .push(fs::read_to_string(&path_c).unwrap_or_default());
            Some(r#"{"result":"mock-txid-counted","error":null,"id":"mc-bridge"}"#.to_string())
        });
        let mut w = watcher_on(&mock.endpoint)
            .with_state_file(path.clone())
            .unwrap();
        w.credit_reserve(1, "mint-counted", 100, 1_000);
        w.queue_pegout(exit(1, 1_000)).unwrap();
        let (sent, _) = w.flush_pegouts().unwrap();
        assert_eq!(sent.len(), 1);
        let snapshots = seen.lock().unwrap();
        assert!(!snapshots.is_empty());
        assert!(
            snapshots.iter().any(|s| s.contains("\"exits_dispatched\":{\"1\":1000}")),
            "state file during broadcast must already count the exit: {snapshots:?}"
        );
        assert!(
            snapshots.iter().any(|s| s.contains("\"inflight_pegouts\":[{\"asset_id\":1")),
            "state file during broadcast must already list the in-flight batch"
        );
        assert!(w.inflight_pegouts.is_empty(), "in-flight clears after a confirmed send");
        let _ = fs::remove_dir_all(&dir);
    }
}
