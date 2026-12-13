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
use std::io::{Read, Write};

use mastercoin_wire::hex;

use crate::wal::decode_checkpoint_opreturn;
use crate::wallet_daemon::{
    build_hybrid_pegin_note, connect_tcp_or_socks5, http_request, HybridShieldedAddress,
};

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
        let whole = amount_atomic / 100_000_000;
        let frac = amount_atomic % 100_000_000;
        let amt_str = format!("{whole}.{frac:08}");
        let params = format!(r#"["{from_address}","{to_address}",{property_id},"{amt_str}"]"#);
        let resp = self.call_raw("omni_send", &params)?;
        extract_json_str(&resp, "result").ok_or_else(|| format!("missing omni_send txid: {resp}"))
    }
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
    /// Map of L1 sender address -> recipient `HybridShieldedAddress` registered for peg-in.
    pub pegin_intents: BTreeMap<String, HybridShieldedAddress>,
    /// Issuer-frozen L1 exit addresses (blocked at peg-out without freezing the bridge reserve).
    pub frozen_exit_addresses: BTreeSet<String>,
    /// Active-chain block hashes tracked for reorg detection.
    pub block_hashes: BTreeMap<u64, String>,
    pub last_scanned_height: Option<u64>,
    /// Already-minted L1 deposit txids (idempotent).
    pub minted_txids: BTreeSet<String>,
    pub pending_pegouts: Vec<PendingPegout>,
}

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
            frozen_exit_addresses: BTreeSet::new(),
            block_hashes: BTreeMap::new(),
            last_scanned_height: None,
            minted_txids: BTreeSet::new(),
            pending_pegouts: Vec::new(),
        }
    }

    /// Register a user's `HybridShieldedAddress` for incoming L1 deposits from `l1_sender_address`.
    pub fn register_pegin_intent(
        &mut self,
        l1_sender_address: impl Into<String>,
        shielded_dest: HybridShieldedAddress,
    ) {
        self.pegin_intents
            .insert(l1_sender_address.into(), shielded_dest);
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

    /// Reorg-safe incremental scan of `omnicored` blocks, minting confirmed peg-in deposits
    /// into `ShieldedPoolServer` via `POST /v2/pegin`. Returns `(newly_minted_count, reorg_detected)`.
    pub fn scan_and_mint_pegins(&mut self, start_if_empty: u64) -> Result<(usize, bool), String> {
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
        }

        let scan_from = match self.last_scanned_height {
            Some(h) => h + 1,
            None => start_if_empty,
        };
        let mut minted = 0usize;

        for height in scan_from..=tip {
            let bhash = self.rpc.get_block_hash(height)?;
            let txids = self.rpc.omni_list_block_transactions(height)?;
            for txid in txids {
                if self.minted_txids.contains(&txid) {
                    continue;
                }
                let tx = self.rpc.omni_get_transaction(&txid)?;
                if !tx.valid
                    || tx.reference_address != self.peg_address
                    || !self.allowed_assets.contains(&tx.property_id)
                    || tx.amount_atomic == 0
                {
                    continue;
                }
                let confs = if tip >= height { tip - height + 1 } else { tx.confirmations };
                if confs < self.min_confirmations {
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
                minted += 1;
            }
            self.block_hashes.insert(height, bhash);
            self.last_scanned_height = Some(height);
        }

        Ok((minted, reorg_detected))
    }

    /// Queue a verified peg-out exit for batched L1 dispatch.
    pub fn queue_pegout(&mut self, exit: PendingPegout) {
        self.pending_pegouts.push(exit);
    }

    /// Queue a peg-out exit at `current_epoch`, applying `self.pegout_delay_epochs`.
    pub fn queue_pegout_at_epoch(
        &mut self,
        asset_id: u32,
        amount_atomic: u64,
        exit_address: impl Into<String>,
        current_epoch: u32,
    ) {
        self.pending_pegouts.push(PendingPegout {
            asset_id,
            amount_atomic,
            exit_address: exit_address.into(),
            release_after_epoch: current_epoch.saturating_add(self.pegout_delay_epochs),
        });
    }

    /// Dispatch all mature (`release_after_epoch <= current_epoch`), non-frozen peg-outs on L1
    /// via `omni_send`, applying optional canonical denomination splitting and Fisher-Yates
    /// shuffling to decorrelate L1 broadcast order and amounts from L2 epochs.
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

        // Fisher-Yates shuffle mature peg-outs using `/dev/urandom`
        if mature.len() > 1 {
            if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
                let mut rbuf = [0u8; 8];
                for i in (1..mature.len()).rev() {
                    if f.read_exact(&mut rbuf).is_ok() {
                        let j = (u64::from_le_bytes(rbuf) as usize) % (i + 1);
                        mature.swap(i, j);
                    }
                }
            }
        }

        let mut sent = Vec::with_capacity(mature.len());
        for exit in mature {
            let txid = self.rpc.omni_send(
                &self.peg_address,
                &exit.exit_address,
                exit.asset_id,
                exit.amount_atomic,
            )?;
            sent.push(txid);
        }
        Ok((sent, blocked))
    }

    /// Convenience wrapper flushing all peg-outs immediately (`current_epoch = u32::MAX`).
    pub fn flush_pegouts(&mut self) -> Result<(Vec<String>, Vec<PendingPegout>), String> {
        self.flush_pegouts_for_epoch(u32::MAX)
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
