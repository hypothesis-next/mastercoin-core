//! Non-custodial 2-phase gasless fee-sponsorship engine (`prepare` -> `finalize`).
//!
//! Security model:
//! - User's key NEVER leaves their device.
//! - `prepare` normalizes canonical prepare-intent digests for idempotent retries, resolves fee
//!   quotes fail-closed, validates property whitelists, spender-adverse ceiling fee caps,
//!   per-sender sliding-window quotas, and global WAL-backed epoch pool budgets **before**
//!   locking any sponsor UTXO — emitting a signed `SponsorCancellationReceipt` on any policy refusal.
//! - `finalize` checks that the transaction skeleton and outputs are byte-for-byte unchanged,
//!   cryptographically verifies the user's signature on `vin[0]` against `sender_address`,
//!   co-signs `vin[1]` with the sponsor key, and commits actual satoshi spend to the epoch budget.
//!
//! Adopted from Ductor (github.com/ductor-io/ductor, PRs #174, #187, #204) by Alex Gibson (realtydev), Apache-2.0, re-implemented for mastercoin-core.

use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use mastercoin_issuer::rpc_client::jsonrpc_has_error;
use mastercoin_issuer::ProxyRpcClient;
use mastercoin_tx::quantum_hygiene::{audit_tx_quantum_exposure, QuantumHygienePolicy};
use mastercoin_tx::sighash::{
    bip143_p2wpkh_sighash, bip341_keypath_sighash, legacy_p2pkh_sighash, sign_p2pkh_input,
    sign_p2sh_p2wpkh_input, sign_p2tr_keypath_input, sign_p2wpkh_input, PrevOut, SIGHASH_ALL,
};
use mastercoin_tx::{
    build_class_c_tx, build_send_to_many, verify_bip340_schnorr, verify_ecdsa_der,
    BuildClassCRequest, BuildSendToManyRequest, BuiltTransaction, SecretKey, SendToManyRecipient,
    SpendingKind, UtxoInput,
};
use mastercoin_wire::dust::{omni_dust_threshold, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB};
use mastercoin_wire::hash::{hash160, sha256};
use mastercoin_wire::script::p2sh_p2wpkh_script_sig;
use mastercoin_wire::tx::MAX_MONEY_SATS;
use mastercoin_wire::{hex, Address, AddressKind, Network, OmniPayload, OutPoint, Transaction};

use crate::dex::{is_test_ecosystem, parse_omni_amount_str, MAX_OMNI_AMOUNT};
use crate::policy::{
    checked_fee_sats_ceil, fee_rate_sat_vb_from_sat_kvb_ceil, EpochBudgetSnapshot,
    EpochBudgetTracker, SenderQuotaTracker, SponsorPolicy,
};
use crate::pool::{SponsorPool, SponsorUtxo};
use crate::ratchet::{
    all_spks_for_secret_key, derive_sponsor_ratchet_address, derive_sponsor_ratchet_key,
    derive_sponsor_receipt_key, validate_prepare_quantum_hygiene,
};
use crate::receipt::{
    canonicalize_sender_str, compute_prepare_intent_id, SponsorCancelReason,
    SponsorCancellationReceipt,
};

/// Maximum satoshis above the 3x Omni dust threshold allowed on a gasless user's `vin[0]` anchor.
/// Prevents accidental sweep of large user BTC UTXOs into `sponsor_change_address`.
pub const MAX_USER_ANCHOR_EXCESS_SATS: u64 = 1_000;

/// Maximum hex-encoded length accepted for `user_signed_tx_hex` (100 KiB raw transaction cap).
pub const MAX_USER_SIGNED_TX_HEX_LEN: usize = 200_000;

/// Maximum cached prepare intents (active leases + signed cancellation receipts) kept in memory.
pub const MAX_CACHED_INTENTS: usize = 16_384;

/// Synthetic high-value UTXO amount used strictly for pre-lock ceiling cost modeling.
const DRY_RUN_SPONSOR_INPUT_SATS: u64 = 100_000_000;

/// Dynamic or static fee quote input for fail-closed sponsor fee resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeeQuote {
    /// Fee rate in satoshis per virtual byte (`>= 1`; `0` fails closed).
    SatPerVb(u64),
    /// Fractional fee rate in satoshis per 1,000 virtual bytes (`>= 1`; `0` fails closed;
    /// always rounds UP via spender-adverse ceiling arithmetic).
    SatPerKvb(u64),
}

impl FeeQuote {
    /// Convert to a positive integer `sat/vB` rate using spender-adverse ceiling rounding,
    /// failing closed on `0`.
    pub fn to_effective_sat_vb_ceil(self) -> Result<u64, String> {
        match self {
            FeeQuote::SatPerVb(0) => {
                Err("fee quote unavailable: resolved 0 sat/vB (fail-closed)".to_string())
            }
            FeeQuote::SatPerVb(rate) => Ok(rate),
            FeeQuote::SatPerKvb(rate_kvb) => fee_rate_sat_vb_from_sat_kvb_ceil(rate_kvb),
        }
    }
}

/// Validate a resolved fee quote fail-closed.
///
/// Rejects `Err(...)`, `Ok(None)`, `Ok(Some(FeeQuote::SatPerVb(0)))`, and
/// `Ok(Some(FeeQuote::SatPerKvb(0)))`.
pub fn resolve_fee_quote_fail_closed(
    quote_result: Result<Option<FeeQuote>, String>,
) -> Result<FeeQuote, String> {
    let quote = quote_result
        .map_err(|e| format!("fee quote unavailable: {}", e))?
        .ok_or_else(|| "fee quote unavailable: oracle returned None".to_string())?;
    let _ = quote.to_effective_sat_vb_ceil()?;
    Ok(quote)
}

/// Parse a Bitcoin Core / `mastercoin-proxy` `estimatesmartfee` JSON-RPC response fail-closed
/// into `FeeQuote::SatPerKvb(sat_per_kvb)`.
pub fn parse_estimatesmartfee_quote_fail_closed(
    status_code: u16,
    body: &str,
) -> Result<FeeQuote, String> {
    if status_code != 200 {
        return Err(format!(
            "estimatesmartfee failed with HTTP status {}",
            status_code
        ));
    }
    if jsonrpc_has_error(body) {
        return Err("estimatesmartfee returned JSON-RPC error".to_string());
    }
    let res_idx = body
        .find("\"result\"")
        .ok_or_else(|| "estimatesmartfee missing result field".to_string())?;
    let after_key = &body[res_idx + "\"result\"".len()..];
    let colon = after_key
        .find(':')
        .ok_or_else(|| "estimatesmartfee malformed result field".to_string())?;
    let result_part = after_key[colon + 1..].trim_start();
    if !result_part.starts_with('{') {
        return Err("estimatesmartfee result is not a JSON object".to_string());
    }
    if let Some(err_idx) = result_part.find("\"errors\"") {
        let after_err = &result_part[err_idx + "\"errors\"".len()..];
        if let Some(c) = after_err.find(':') {
            let arr = after_err[c + 1..].trim_start();
            if arr.starts_with('[') && !arr[1..].trim_start().starts_with(']') {
                return Err("estimatesmartfee reported estimation errors".to_string());
            }
        }
    }
    let fr_idx = result_part
        .find("\"feerate\"")
        .ok_or_else(|| "estimatesmartfee missing feerate".to_string())?;
    let after_fr = &result_part[fr_idx + "\"feerate\"".len()..];
    let fr_colon = after_fr
        .find(':')
        .ok_or_else(|| "estimatesmartfee malformed feerate".to_string())?;
    let val = after_fr[fr_colon + 1..].trim_start();
    let token_len = val
        .bytes()
        .take_while(|b| b.is_ascii_digit() || *b == b'.')
        .count();
    if token_len == 0 {
        return Err("estimatesmartfee feerate is not a positive decimal".to_string());
    }
    if let Some(next_b) = val.as_bytes().get(token_len).copied() {
        if !matches!(next_b, b',' | b'}' | b' ' | b'\t' | b'\r' | b'\n') {
            return Err("estimatesmartfee feerate contains unsupported trailing token".to_string());
        }
    }
    let sat_per_kvb = parse_omni_amount_str(&val[..token_len], true)
        .ok_or_else(|| "estimatesmartfee feerate invalid BTC/kvB decimal".to_string())?;
    if sat_per_kvb == 0 || sat_per_kvb > MAX_MONEY_SATS {
        return Err("estimatesmartfee feerate out of valid range (must be >= 1 sat/kvB)".to_string());
    }
    Ok(FeeQuote::SatPerKvb(sat_per_kvb))
}

/// Structured failure returned by receipt-aware `prepare` methods.
#[derive(Debug, Clone)]
pub enum PrepareError {
    /// Policy or fee-quote refusal accompanied by a signed, offline-verifiable cancellation receipt.
    /// Invariant: zero sponsor UTXOs were locked and nothing was broadcast.
    Cancelled {
        message: String,
        receipt: SponsorCancellationReceipt,
    },
    /// Structural validation, pool exhaustion, or transport failure outside the 5 policy reasons.
    Rejected(String),
}

impl PrepareError {
    pub fn receipt(&self) -> Option<&SponsorCancellationReceipt> {
        match self {
            PrepareError::Cancelled { receipt, .. } => Some(receipt),
            PrepareError::Rejected(_) => None,
        }
    }

    pub fn into_receipt(self) -> Option<SponsorCancellationReceipt> {
        match self {
            PrepareError::Cancelled { receipt, .. } => Some(receipt),
            PrepareError::Rejected(_) => None,
        }
    }
}

impl fmt::Display for PrepareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PrepareError::Cancelled { message, .. } => f.write_str(message),
            PrepareError::Rejected(msg) => f.write_str(msg),
        }
    }
}

fn spending_kind_tag(kind: SpendingKind) -> u8 {
    match kind {
        SpendingKind::P2pkh => 1,
        SpendingKind::P2shP2wpkh => 2,
        SpendingKind::P2wpkh => 3,
        SpendingKind::P2tr => 4,
    }
}

fn spending_kind_weight_wu(kind: SpendingKind) -> usize {
    let (base, wit) = kind.to_vsize_input_type().byte_sizes();
    base * 4 + wit
}

fn normalize_outpoint_for_intent(txid_str: &str, vout: u32) -> OutPoint {
    let trimmed = txid_str.trim();
    if let Ok(op) = parse_strict_txid_outpoint(trimmed, vout) {
        op
    } else {
        OutPoint {
            txid: sha256(trimmed.to_ascii_lowercase().as_bytes()),
            vout,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PrepareRequest {
    pub sender_address: String,
    pub sender_txid: String,
    pub sender_vout: u32,
    pub sender_value_sats: u64,
    pub sender_kind: SpendingKind,
    pub property_id: u32,
    pub amount: u64,
    pub recipient_address: String,
}

impl PrepareRequest {
    /// Compute the normalized 64-char hex canonical prepare-intent digest for this request.
    pub fn intent_id(&self) -> String {
        let outpoint = normalize_outpoint_for_intent(&self.sender_txid, self.sender_vout);
        let canonical_recip = canonicalize_sender_str(&self.recipient_address);
        let mut payload = Vec::with_capacity(32 + canonical_recip.len());
        payload.extend_from_slice(b"simple_send\0");
        payload.push(spending_kind_tag(self.sender_kind));
        payload.extend_from_slice(&self.sender_value_sats.to_be_bytes());
        payload.extend_from_slice(&self.amount.to_be_bytes());
        payload.extend_from_slice(&(canonical_recip.len() as u32).to_le_bytes());
        payload.extend_from_slice(canonical_recip.as_bytes());
        compute_prepare_intent_id(&self.sender_address, &outpoint, self.property_id, &payload)
    }
}

#[derive(Debug, Clone)]
pub struct BatchRecipientSpec {
    pub address: String,
    pub amount: u64,
}

#[derive(Debug, Clone)]
pub struct PrepareBatchRequest {
    pub sender_address: String,
    pub sender_txid: String,
    pub sender_vout: u32,
    pub sender_value_sats: u64,
    pub sender_kind: SpendingKind,
    pub property_id: u32,
    pub recipients: Vec<BatchRecipientSpec>,
}

impl PrepareBatchRequest {
    /// Compute the normalized 64-char hex canonical prepare-intent digest for this batch request.
    pub fn intent_id(&self) -> String {
        let outpoint = normalize_outpoint_for_intent(&self.sender_txid, self.sender_vout);
        let mut payload = Vec::with_capacity(32 + self.recipients.len() * 48);
        payload.extend_from_slice(b"send_to_many\0");
        payload.push(spending_kind_tag(self.sender_kind));
        payload.extend_from_slice(&self.sender_value_sats.to_be_bytes());
        payload.extend_from_slice(&(self.recipients.len() as u32).to_le_bytes());
        for r in &self.recipients {
            let canon_addr = canonicalize_sender_str(&r.address);
            payload.extend_from_slice(&(canon_addr.len() as u32).to_le_bytes());
            payload.extend_from_slice(canon_addr.as_bytes());
            payload.extend_from_slice(&r.amount.to_be_bytes());
        }
        compute_prepare_intent_id(&self.sender_address, &outpoint, self.property_id, &payload)
    }
}

#[derive(Debug, Clone)]
pub struct PrepareSwapRequest {
    pub sender_address: String,
    pub sender_txid: String,
    pub sender_vout: u32,
    pub sender_value_sats: u64,
    pub sender_kind: SpendingKind,
    pub property_for_sale: u32,
    /// When `cancel_pair` is false, base-units (willets) of `property_for_sale` to offer.
    pub amount_for_sale: u64,
    pub property_desired: u32,
    /// When `cancel_pair` is false, minimum base-units (willets) of `property_desired` desired.
    pub amount_desired: u64,
    /// If true, builds Type 27 `MetaDexCancelPair` instead of Type 25 `MetaDexTrade`.
    pub cancel_pair: bool,
}

impl PrepareSwapRequest {
    /// Compute the normalized 64-char hex canonical prepare-intent digest for this swap request.
    pub fn intent_id(&self) -> String {
        let outpoint = normalize_outpoint_for_intent(&self.sender_txid, self.sender_vout);
        let mut payload = Vec::with_capacity(48);
        payload.extend_from_slice(b"metadex\0");
        payload.push(spending_kind_tag(self.sender_kind));
        payload.extend_from_slice(&self.sender_value_sats.to_be_bytes());
        payload.push(u8::from(self.cancel_pair));
        payload.extend_from_slice(&self.property_for_sale.to_be_bytes());
        payload.extend_from_slice(&self.amount_for_sale.to_be_bytes());
        payload.extend_from_slice(&self.property_desired.to_be_bytes());
        payload.extend_from_slice(&self.amount_desired.to_be_bytes());
        compute_prepare_intent_id(
            &self.sender_address,
            &outpoint,
            self.property_for_sale,
            &payload,
        )
    }
}

#[derive(Debug, Clone)]
pub struct PrepareResponse {
    pub lease_id: String,
    pub unsigned_tx_hex: String,
    pub payload_hex: String,
    pub fee_sats: u64,
    pub sponsor_cost_sats: u64,
    pub expires_at_unix: u64,
}

#[derive(Debug, Clone)]
pub struct FinalizeRequest {
    pub lease_id: String,
    pub user_signed_tx_hex: String,
    pub broadcast: bool,
}

#[derive(Debug, Clone)]
pub struct FinalizeResponse {
    pub txid: String,
    pub raw_tx_hex: String,
    pub fee_sats: u64,
    pub sponsor_cost_sats: u64,
    pub chained_change_vout: Option<u32>,
    pub broadcasted: bool,
}

#[derive(Debug, Clone)]
enum CachedPrepareOutcome {
    ActiveLease(PrepareResponse),
    Cancelled(SponsorCancellationReceipt),
}

#[derive(Debug, Clone)]
struct ActiveLeaseTrack {
    intent_id: String,
    expires_at_unix: u64,
}

struct RelayInner {
    pool: SponsorPool,
    quotas: SenderQuotaTracker,
    epoch_budget: EpochBudgetTracker,
    intent_cache: HashMap<String, CachedPrepareOutcome>,
    active_lease_tracks: HashMap<String, ActiveLeaseTrack>,
    observed_utxo_kinds: Vec<SpendingKind>,
    fee_quote_override: Option<Result<Option<FeeQuote>, String>>,
    live_fee_quote_conf_target: Option<u32>,
    quantum_hygiene: QuantumHygienePolicy,
    next_ratchet_step: u64,
    utxo_ratchet_steps: HashMap<([u8; 32], u32), u64>,
    lease_change_steps: HashMap<String, u64>,
}

impl RelayInner {
    fn observe_kind(&mut self, kind: SpendingKind) {
        if !self.observed_utxo_kinds.contains(&kind) {
            self.observed_utxo_kinds.push(kind);
        }
    }

    fn worst_case_sponsor_kind(&self, fallback: SpendingKind) -> SpendingKind {
        self.observed_utxo_kinds
            .iter()
            .copied()
            .max_by_key(|&k| spending_kind_weight_wu(k))
            .unwrap_or(fallback)
    }

    /// Reconcile unsigned `prepare` leases whose TTL has elapsed: `SponsorPool::evict_expired`
    /// reclaims the untouched UTXOs back into `available`, and their unsigned budget reservations
    /// are explicitly released as returned-unspent. (Any reservation NOT in `active_lease_tracks`,
    /// such as an indeterminate broadcast or a crash-recovered WAL reservation, is left to
    /// `EpochBudgetTracker::sync_clock` to pin in `pinned_expired_sats`.)
    fn reconcile_expired_unsigned_leases(&mut self, now_unix: u64, epoch_secs: u64) {
        self.pool.evict_expired(now_unix);
        let expired_leases: Vec<(String, String)> = self
            .active_lease_tracks
            .iter()
            .filter_map(|(lease_id, track)| {
                if now_unix >= track.expires_at_unix {
                    Some((lease_id.clone(), track.intent_id.clone()))
                } else {
                    None
                }
            })
            .collect();

        for (lease_id, intent_id) in expired_leases {
            self.active_lease_tracks.remove(&lease_id);
            self.lease_change_steps.remove(&lease_id);
            if matches!(
                self.intent_cache.get(&intent_id),
                Some(CachedPrepareOutcome::ActiveLease(r)) if r.lease_id == lease_id
            ) {
                self.intent_cache.remove(&intent_id);
            }
            let _ = self
                .epoch_budget
                .release_returned(&lease_id, now_unix, epoch_secs);
        }
        let _ = self.epoch_budget.sync_clock(now_unix, epoch_secs);
    }

    fn check_cached_intent(
        &mut self,
        intent_id: &str,
        now_unix: u64,
        lease_ttl_secs: u64,
        epoch_secs: u64,
    ) -> Option<Result<PrepareResponse, SponsorCancellationReceipt>> {
        self.reconcile_expired_unsigned_leases(now_unix, epoch_secs);
        let outcome = self.intent_cache.get(intent_id).cloned()?;
        match outcome {
            CachedPrepareOutcome::ActiveLease(resp) => {
                if now_unix < resp.expires_at_unix
                    && self.active_lease_tracks.contains_key(&resp.lease_id)
                {
                    Some(Ok(resp))
                } else {
                    self.intent_cache.remove(intent_id);
                    None
                }
            }
            CachedPrepareOutcome::Cancelled(receipt) => {
                if now_unix < receipt.timestamp_unix.saturating_add(lease_ttl_secs) {
                    Some(Err(receipt))
                } else {
                    self.intent_cache.remove(intent_id);
                    None
                }
            }
        }
    }

    fn insert_intent_cache(
        &mut self,
        intent_id: String,
        outcome: CachedPrepareOutcome,
        now_unix: u64,
        lease_ttl_secs: u64,
    ) {
        if !self.intent_cache.contains_key(&intent_id)
            && self.intent_cache.len() >= MAX_CACHED_INTENTS
        {
            let active_tracks = &self.active_lease_tracks;
            self.intent_cache.retain(|_, v| match v {
                CachedPrepareOutcome::ActiveLease(r) => {
                    now_unix < r.expires_at_unix && active_tracks.contains_key(&r.lease_id)
                }
                CachedPrepareOutcome::Cancelled(rec) => {
                    now_unix < rec.timestamp_unix.saturating_add(lease_ttl_secs)
                }
            });
            if self.intent_cache.len() >= MAX_CACHED_INTENTS {
                if let Some(evict_key) = self.intent_cache.keys().next().cloned() {
                    self.intent_cache.remove(&evict_key);
                }
            }
        }
        self.intent_cache.insert(intent_id, outcome);
    }
}

pub struct GaslessRelay {
    pub network: Network,
    pub sponsor_key: SecretKey,
    pub sponsor_kind: SpendingKind,
    pub sponsor_change_address: Address,
    pub policy: SponsorPolicy,
    pub proxy_client: Option<ProxyRpcClient>,
    inner: Mutex<RelayInner>,
}

impl GaslessRelay {
    pub fn new(
        network: Network,
        sponsor_key: SecretKey,
        sponsor_kind: SpendingKind,
        initial_utxos: Vec<SponsorUtxo>,
        policy: SponsorPolicy,
        proxy_client: Option<ProxyRpcClient>,
    ) -> Result<Self, String> {
        Self::with_budget_wal(
            network,
            sponsor_key,
            sponsor_kind,
            initial_utxos,
            policy,
            proxy_client,
            None,
        )
    }

    pub fn with_budget_wal(
        network: Network,
        sponsor_key: SecretKey,
        sponsor_kind: SpendingKind,
        initial_utxos: Vec<SponsorUtxo>,
        policy: SponsorPolicy,
        proxy_client: Option<ProxyRpcClient>,
        budget_wal_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        policy.validate()?;
        let epoch_budget = EpochBudgetTracker::open(budget_wal_path)?;
        let mut observed_utxo_kinds = Vec::new();
        for u in &initial_utxos {
            if !observed_utxo_kinds.contains(&u.kind) {
                observed_utxo_kinds.push(u.kind);
            }
        }
        if observed_utxo_kinds.is_empty() {
            observed_utxo_kinds.push(sponsor_kind);
        }
        let sponsor_change_address =
            sponsor_address_for_kind(&sponsor_key, sponsor_kind, network);
        Ok(Self {
            network,
            sponsor_key,
            sponsor_kind,
            sponsor_change_address,
            policy,
            proxy_client,
            inner: Mutex::new(RelayInner {
                pool: SponsorPool::new(initial_utxos),
                quotas: SenderQuotaTracker::default(),
                epoch_budget,
                intent_cache: HashMap::new(),
                active_lease_tracks: HashMap::new(),
                observed_utxo_kinds,
                fee_quote_override: None,
                live_fee_quote_conf_target: None,
                quantum_hygiene: QuantumHygienePolicy::Permissive,
                next_ratchet_step: 0,
                utxo_ratchet_steps: HashMap::new(),
                lease_change_steps: HashMap::new(),
            }),
        })
    }

    /// Enable strict Tier-1 at-rest quantum hygiene (`--quantum-safe-hygiene`) and hardened
    /// `HMAC-SHA256` one-time sponsor change-key ratcheting starting after `start_step`.
    ///
    /// Rejects `SpendingKind::P2tr` and rejects any unratcheted (`step 0`) sponsor UTXO already
    /// in the pool so the `step 0` root bond key is never revealed on-chain.
    pub fn enable_quantum_hygiene(&self, start_step: u64) -> Result<(), String> {
        if self.sponsor_kind == SpendingKind::P2tr {
            return Err(
                "quantum-safe-hygiene: sponsor_kind cannot be P2TR (Taproot exposes raw secp256k1 key on-chain at rest; use p2pkh, p2sh-p2wpkh, or p2wpkh)"
                    .to_string(),
            );
        }
        let mut guard = self.lock_inner()?;
        if guard.pool.has_spending_kind(SpendingKind::P2tr)
            || guard.observed_utxo_kinds.contains(&SpendingKind::P2tr)
        {
            return Err(
                "quantum-safe-hygiene: sponsor UTXO pool contains a P2TR input (Taproot exposes raw secp256k1 key on-chain at rest)"
                    .to_string(),
            );
        }
        for out_key in guard.pool.all_outpoint_keys() {
            if !guard.utxo_ratchet_steps.contains_key(&out_key) {
                return Err(
                    "quantum-safe-hygiene: StrictAtRest forbids unratcheted step-0 sponsor UTXOs (insert UTXOs via add_ratcheted_sponsor_utxo with step >= 1 so root_bond_address is never exposed on-chain)"
                        .to_string(),
                );
            }
        }
        guard.quantum_hygiene = QuantumHygienePolicy::StrictAtRest;
        if start_step > guard.next_ratchet_step {
            guard.next_ratchet_step = start_step;
        }
        Ok(())
    }

    pub fn quantum_hygiene_policy(&self) -> QuantumHygienePolicy {
        self.inner
            .lock()
            .map(|g| g.quantum_hygiene)
            .unwrap_or(QuantumHygienePolicy::Permissive)
    }

    pub fn current_ratchet_step(&self) -> u64 {
        self.inner.lock().map(|g| g.next_ratchet_step).unwrap_or(0)
    }

    /// Return the 33-byte compressed `secp256k1` public key currently used to sign off-chain
    /// [`SponsorCancellationReceipt`] responses (`derive_sponsor_receipt_key` under `StrictAtRest`,
    /// or `sponsor_key` under `Permissive`).
    pub fn cancellation_signer_pubkey(&self) -> Result<[u8; 33], String> {
        if self.quantum_hygiene_policy() == QuantumHygienePolicy::StrictAtRest {
            Ok(derive_sponsor_receipt_key(&self.sponsor_key, self.network)?.compressed_pubkey())
        } else {
            Ok(self.sponsor_key.compressed_pubkey())
        }
    }

    pub fn now_unix() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn lock_inner(&self) -> Result<std::sync::MutexGuard<'_, RelayInner>, String> {
        self.inner
            .lock()
            .map_err(|_| "sponsor relay internal state lock poisoned".to_string())
    }

    /// Configure an explicit dynamic fee-quote override (used for testing fail-closed quote outages
    /// or injecting externally polled `FeeQuote::SatPerKvb` / `FeeQuote::SatPerVb` quotes).
    pub fn set_fee_quote_override(&self, quote: Option<Result<Option<FeeQuote>, String>>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.fee_quote_override = quote;
        }
    }

    /// Enable or disable live `estimatesmartfee(conf_target)` fee quoting through `proxy_client`.
    /// When enabled (`Some(blocks)`), any missing `proxy_client`, RPC error, or `0` feerate
    /// fails closed with `SponsorCancelReason::FeeQuoteUnavailable`.
    pub fn set_live_fee_quote_conf_target(&self, conf_target: Option<u32>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.live_fee_quote_conf_target = conf_target;
        }
    }

    /// Return the current global pool epoch budget accounting snapshot.
    pub fn epoch_budget_snapshot(&self, now_unix: u64) -> EpochBudgetSnapshot {
        let Ok(mut guard) = self.inner.lock() else {
            return EpochBudgetSnapshot {
                epoch_index: 0,
                committed_sats: 0,
                reserved_sats: 0,
                pinned_expired_sats: 0,
                active_reservations: 0,
            };
        };
        guard.reconcile_expired_unsigned_leases(now_unix, self.policy.epoch_secs);
        guard
            .epoch_budget
            .snapshot(now_unix, self.policy.epoch_secs)
            .unwrap_or(EpochBudgetSnapshot {
                epoch_index: 0,
                committed_sats: 0,
                reserved_sats: 0,
                pinned_expired_sats: 0,
                active_reservations: 0,
            })
    }

    /// Retrieve a cached signed cancellation receipt by canonical `intent_id` if still within TTL.
    pub fn get_cancellation_receipt(
        &self,
        intent_id: &str,
        now_unix: u64,
    ) -> Option<SponsorCancellationReceipt> {
        let mut guard = self.inner.lock().ok()?;
        match guard.check_cached_intent(
            intent_id,
            now_unix,
            self.policy.lease_ttl_secs,
            self.policy.epoch_secs,
        )? {
            Ok(_) => None,
            Err(receipt) => Some(receipt),
        }
    }

    fn release_failed_finalize(&self, lease_id: &str, utxo: SponsorUtxo, now_unix: u64, pin_spend: bool) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.pool.return_utxo(utxo);
            guard.lease_change_steps.remove(lease_id);
            if let Some(track) = guard.active_lease_tracks.remove(lease_id) {
                if matches!(
                    guard.intent_cache.get(&track.intent_id),
                    Some(CachedPrepareOutcome::ActiveLease(r)) if r.lease_id == lease_id
                ) {
                    guard.intent_cache.remove(&track.intent_id);
                }
            }
            if pin_spend {
                let _ = guard
                    .epoch_budget
                    .pin_unreturned(lease_id, now_unix, self.policy.epoch_secs);
            } else {
                let _ = guard
                    .epoch_budget
                    .release_returned(lease_id, now_unix, self.policy.epoch_secs);
            }
        }
    }

    fn addr_matches_network(&self, addr: &Address) -> bool {
        if addr.is_witness() {
            addr.network == self.network
        } else {
            (addr.network == Network::Mainnet) == (self.network == Network::Mainnet)
        }
    }

    pub fn pool_snapshot_at(&self, now_unix: u64) -> (usize, usize, u64, u64, u64) {
        let Ok(mut guard) = self.inner.lock() else {
            return (0, 0, 0, 0, 0);
        };
        guard.reconcile_expired_unsigned_leases(now_unix, self.policy.epoch_secs);
        (
            guard.pool.available_count(),
            guard.pool.active_lease_count(),
            guard.pool.available_sats(),
            guard.pool.total_sponsored_txs,
            guard.pool.total_sponsored_sats,
        )
    }

    pub fn pool_snapshot(&self) -> (usize, usize, u64, u64, u64) {
        self.pool_snapshot_at(Self::now_unix())
    }

    pub fn add_sponsor_utxo(&self, utxo: SponsorUtxo) {
        let _ = self.add_ratcheted_sponsor_utxo(utxo, None);
    }

    /// Insert a sponsor UTXO optionally controlled by hardened ratchet `step >= 1` (`None` = root key,
    /// permitted only in `Permissive` mode).
    ///
    /// Automatically advances `next_ratchet_step` to at least `step` so subsequent change outputs
    /// never collide with an imported ratcheted UTXO.
    pub fn add_ratcheted_sponsor_utxo(
        &self,
        utxo: SponsorUtxo,
        ratchet_step: Option<u64>,
    ) -> Result<(), String> {
        let mut guard = self.lock_inner()?;
        if guard.quantum_hygiene == QuantumHygienePolicy::StrictAtRest {
            if utxo.kind == SpendingKind::P2tr {
                return Err(
                    "quantum-safe-hygiene: cannot add P2TR sponsor UTXO under StrictAtRest"
                        .to_string(),
                );
            }
            if ratchet_step.is_none() {
                return Err(
                    "quantum-safe-hygiene: StrictAtRest requires ratchet_step >= 1 on sponsor UTXOs so the step-0 root key is never exposed on-chain; derive step >= 1 via `mastercoin-sponsor derive-ratchet`"
                        .to_string(),
                );
            }
        }
        if let Some(step) = ratchet_step {
            let _ = derive_sponsor_ratchet_key(&self.sponsor_key, self.network, step)?;
            guard
                .utxo_ratchet_steps
                .insert((utxo.outpoint.txid, utxo.outpoint.vout), step);
            if step > guard.next_ratchet_step {
                guard.next_ratchet_step = step;
            }
        }
        guard.observe_kind(utxo.kind);
        guard.pool.add_utxo(utxo);
        Ok(())
    }

    fn current_fee_quote_input(&self) -> Result<Result<Option<FeeQuote>, String>, String> {
        let (override_q, live_target) = {
            let guard = self.lock_inner()?;
            (
                guard.fee_quote_override.clone(),
                guard.live_fee_quote_conf_target,
            )
        };
        if let Some(ov) = override_q {
            return Ok(ov);
        }
        if let Some(conf_target) = live_target {
            if conf_target == 0 {
                return Ok(Err("invalid estimatesmartfee conf_target 0".to_string()));
            }
            let Some(ref client) = self.proxy_client else {
                return Ok(Err(
                    "live fee quote requested without upstream proxy_client".to_string(),
                ));
            };
            let quote_res = client
                .estimate_smart_fee(conf_target)
                .and_then(|resp| parse_estimatesmartfee_quote_fail_closed(resp.status_code, &resp.body))
                .map(Some);
            return Ok(quote_res);
        }
        Ok(Ok(Some(FeeQuote::SatPerVb(self.policy.fee_rate_sat_vb))))
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_and_cache_cancellation(
        &self,
        guard: &mut RelayInner,
        intent_id: &str,
        sender: &str,
        property_id: u32,
        requested_cost_sats: Option<u64>,
        policy_cap_sats: u64,
        reason: SponsorCancelReason,
        now_unix: u64,
        message: String,
    ) -> PrepareError {
        let derived_receipt_sk = if guard.quantum_hygiene == QuantumHygienePolicy::StrictAtRest {
            match derive_sponsor_receipt_key(&self.sponsor_key, self.network) {
                Ok(sk) => Some(sk),
                Err(e) => {
                    return PrepareError::Rejected(format!(
                        "{} (failed deriving hardened cancellation receipt key: {})",
                        message, e
                    ))
                }
            }
        } else {
            None
        };
        let signer_sk = derived_receipt_sk.as_ref().unwrap_or(&self.sponsor_key);
        match SponsorCancellationReceipt::sign(
            signer_sk,
            intent_id.to_string(),
            sender.to_string(),
            property_id,
            requested_cost_sats,
            policy_cap_sats,
            reason,
            now_unix,
        ) {
            Ok(receipt) => {
                guard.insert_intent_cache(
                    intent_id.to_string(),
                    CachedPrepareOutcome::Cancelled(receipt.clone()),
                    now_unix,
                    self.policy.lease_ttl_secs,
                );
                PrepareError::Cancelled { message, receipt }
            }
            Err(sign_err) => PrepareError::Rejected(format!(
                "{} (failed signing cancellation receipt: {})",
                message, sign_err
            )),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_guarded_prepare<F>(
        &self,
        intent_id: String,
        sender_addr: Address,
        sender_kind: SpendingKind,
        sender_value_sats: u64,
        property_id: u32,
        lease_token_amount: u64,
        effective_fee_rate_sat_vb: u64,
        now_unix: u64,
        build_fn: F,
    ) -> Result<PrepareResponse, PrepareError>
    where
        F: Fn(&SponsorUtxo, u64, &Address) -> Result<BuiltTransaction, String>,
    {
        let mut guard = self.lock_inner().map_err(PrepareError::Rejected)?;

        if let Some(cached) = guard.check_cached_intent(
            &intent_id,
            now_unix,
            self.policy.lease_ttl_secs,
            self.policy.epoch_secs,
        ) {
            return cached.map_err(|receipt| PrepareError::Cancelled {
                message: format!(
                    "cached sponsor cancellation ({})",
                    receipt.reason_code.as_str()
                ),
                receipt,
            });
        }

        let canonical_sender = sender_addr.encode();

        // 1. Pre-lock dry-run ceiling cost estimation using worst-case configured sponsor input kind.
        //    Validates transaction builder rules and computes spender-adverse ceiling satoshi cost
        //    BEFORE touching SenderQuotaTracker, EpochBudgetTracker, SponsorPool, or ratchet counter!
        let worst_kind = guard.worst_case_sponsor_kind(self.sponsor_kind);
        let dry_utxo = SponsorUtxo {
            outpoint: OutPoint {
                txid: [0u8; 32],
                vout: 0,
            },
            value_sats: DRY_RUN_SPONSOR_INPUT_SATS,
            kind: worst_kind,
        };
        let dry_built = build_fn(
            &dry_utxo,
            effective_fee_rate_sat_vb,
            &self.sponsor_change_address,
        )
        .map_err(PrepareError::Rejected)?;
        let _ = checked_fee_sats_ceil(
            dry_built.modeled_vsize as u64,
            effective_fee_rate_sat_vb,
        )
        .map_err(PrepareError::Rejected)?;
        let ceiling_cost_sats = DRY_RUN_SPONSOR_INPUT_SATS.saturating_sub(dry_built.change_sats);

        if ceiling_cost_sats > self.policy.max_sponsor_cost_sats {
            let msg = format!(
                "net sponsor cost {} sat exceeds policy max_sponsor_cost_sats {} sat (sender UTXO must hold at least dust)",
                ceiling_cost_sats, self.policy.max_sponsor_cost_sats
            );
            return Err(self.sign_and_cache_cancellation(
                &mut guard,
                &intent_id,
                &canonical_sender,
                property_id,
                Some(ceiling_cost_sats),
                self.policy.max_sponsor_cost_sats,
                SponsorCancelReason::CapExceeded,
                now_unix,
                msg,
            ));
        }

        // 2. Per-sender sliding-window quota check (before UTXO lock).
        if let Err(quota_err) = guard.quotas.check_and_record(
            &canonical_sender,
            now_unix,
            self.policy.max_txs_per_sender,
            self.policy.window_secs,
        ) {
            return Err(self.sign_and_cache_cancellation(
                &mut guard,
                &intent_id,
                &canonical_sender,
                property_id,
                Some(ceiling_cost_sats),
                self.policy.max_sponsor_cost_sats,
                SponsorCancelReason::SenderQuotaExceeded,
                now_unix,
                quota_err,
            ));
        }

        // 3. Global pool epoch budget pre-check (before UTXO lock).
        if let Err(budget_err) = guard.epoch_budget.check_available(
            ceiling_cost_sats,
            now_unix,
            self.policy.max_epoch_budget_sats,
            self.policy.epoch_secs,
        ) {
            guard.quotas.rollback_last(&canonical_sender, now_unix);
            return Err(self.sign_and_cache_cancellation(
                &mut guard,
                &intent_id,
                &canonical_sender,
                property_id,
                Some(ceiling_cost_sats),
                self.policy.max_epoch_budget_sats,
                SponsorCancelReason::EpochBudgetExceeded,
                now_unix,
                budget_err,
            ));
        }

        // 4. Acquire a real sponsor UTXO from SponsorPool.
        let sponsor_utxo = match guard.pool.acquire_utxo(now_unix, ceiling_cost_sats) {
            Ok(u) => u,
            Err(e) => {
                guard.quotas.rollback_last(&canonical_sender, now_unix);
                return Err(PrepareError::Rejected(e));
            }
        };

        let (lease_change_addr, candidate_change_step) =
            if guard.quantum_hygiene == QuantumHygienePolicy::StrictAtRest {
                if sponsor_utxo.kind == SpendingKind::P2tr {
                    guard.pool.return_utxo(sponsor_utxo);
                    guard.quotas.rollback_last(&canonical_sender, now_unix);
                    return Err(PrepareError::Rejected(
                        "quantum-safe-hygiene: acquired P2TR sponsor UTXO is forbidden under StrictAtRest"
                            .to_string(),
                    ));
                }
                let next_step = match guard.next_ratchet_step.checked_add(1) {
                    Some(s) => s,
                    None => {
                        guard.pool.return_utxo(sponsor_utxo);
                        guard.quotas.rollback_last(&canonical_sender, now_unix);
                        return Err(PrepareError::Rejected(
                            "quantum-safe-hygiene: sponsor change ratchet step counter exhausted"
                                .to_string(),
                        ));
                    }
                };
                match derive_sponsor_ratchet_address(
                    &self.sponsor_key,
                    self.network,
                    self.sponsor_kind,
                    next_step,
                ) {
                    Ok(addr) => (addr, Some(next_step)),
                    Err(e) => {
                        guard.pool.return_utxo(sponsor_utxo);
                        guard.quotas.rollback_last(&canonical_sender, now_unix);
                        return Err(PrepareError::Rejected(e));
                    }
                }
            } else {
                (self.sponsor_change_address.clone(), None)
            };

        let built = match build_fn(&sponsor_utxo, effective_fee_rate_sat_vb, &lease_change_addr) {
            Ok(b) => b,
            Err(e) => {
                guard.pool.return_utxo(sponsor_utxo);
                guard.quotas.rollback_last(&canonical_sender, now_unix);
                return Err(PrepareError::Rejected(e));
            }
        };

        // Under StrictAtRest, verify that NO output reuses the spent sponsor input key across any
        // single-key encoding, and no recipient output collides with the newly ratcheted change key.
        if let Some(change_step) = candidate_change_step {
            let input_step = guard
                .utxo_ratchet_steps
                .get(&(sponsor_utxo.outpoint.txid, sponsor_utxo.outpoint.vout))
                .copied();
            let input_spks = match input_step {
                Some(s) => match derive_sponsor_ratchet_key(&self.sponsor_key, self.network, s) {
                    Ok(sk) => all_spks_for_secret_key(&sk),
                    Err(e) => {
                        guard.pool.return_utxo(sponsor_utxo);
                        guard.quotas.rollback_last(&canonical_sender, now_unix);
                        return Err(PrepareError::Rejected(e));
                    }
                },
                None => {
                    guard.pool.return_utxo(sponsor_utxo);
                    guard.quotas.rollback_last(&canonical_sender, now_unix);
                    return Err(PrepareError::Rejected(
                        "quantum-safe-hygiene: StrictAtRest forbids spending unratcheted step-0 sponsor UTXOs"
                            .to_string(),
                    ));
                }
            };
            let change_spks =
                match derive_sponsor_ratchet_key(&self.sponsor_key, self.network, change_step) {
                    Ok(sk) => all_spks_for_secret_key(&sk),
                    Err(e) => {
                        guard.pool.return_utxo(sponsor_utxo);
                        guard.quotas.rollback_last(&canonical_sender, now_unix);
                        return Err(PrepareError::Rejected(e));
                    }
                };
            let expected_change_matches: usize = if built.change_sats > 0 { 1 } else { 0 };
            let mut actual_change_matches = 0usize;
            for out in &built.tx.outputs {
                if input_spks.contains(&out.script_pubkey) {
                    guard.pool.return_utxo(sponsor_utxo);
                    guard.quotas.rollback_last(&canonical_sender, now_unix);
                    return Err(PrepareError::Rejected(
                        "quantum-safe-hygiene: transaction output reuses spent sponsor input key"
                            .to_string(),
                    ));
                }
                if change_spks.contains(&out.script_pubkey) {
                    actual_change_matches += 1;
                }
            }
            if actual_change_matches > expected_change_matches {
                guard.pool.return_utxo(sponsor_utxo);
                guard.quotas.rollback_last(&canonical_sender, now_unix);
                return Err(PrepareError::Rejected(
                    "quantum-safe-hygiene: recipient address collides with ratcheted sponsor change key"
                        .to_string(),
                ));
            }
        }

        // Re-verify actual cost (e.g. if sub-dust change was absorbed into miner fee on a small UTXO).
        let sponsor_cost_sats = sponsor_utxo.value_sats.saturating_sub(built.change_sats);
        if sponsor_cost_sats > self.policy.max_sponsor_cost_sats {
            guard.pool.return_utxo(sponsor_utxo);
            guard.quotas.rollback_last(&canonical_sender, now_unix);
            let msg = format!(
                "net sponsor cost {} sat exceeds policy max_sponsor_cost_sats {} sat",
                sponsor_cost_sats, self.policy.max_sponsor_cost_sats
            );
            return Err(self.sign_and_cache_cancellation(
                &mut guard,
                &intent_id,
                &canonical_sender,
                property_id,
                Some(sponsor_cost_sats),
                self.policy.max_sponsor_cost_sats,
                SponsorCancelReason::CapExceeded,
                now_unix,
                msg,
            ));
        }

        let reserve_sats = ceiling_cost_sats.max(sponsor_cost_sats);
        if reserve_sats > ceiling_cost_sats {
            if let Err(budget_err) = guard.epoch_budget.check_available(
                reserve_sats,
                now_unix,
                self.policy.max_epoch_budget_sats,
                self.policy.epoch_secs,
            ) {
                guard.pool.return_utxo(sponsor_utxo);
                guard.quotas.rollback_last(&canonical_sender, now_unix);
                return Err(self.sign_and_cache_cancellation(
                    &mut guard,
                    &intent_id,
                    &canonical_sender,
                    property_id,
                    Some(reserve_sats),
                    self.policy.max_epoch_budget_sats,
                    SponsorCancelReason::EpochBudgetExceeded,
                    now_unix,
                    budget_err,
                ));
            }
        }

        let expires_at_unix = now_unix.saturating_add(self.policy.lease_ttl_secs);
        let unsigned_tx_hex = hex::encode(&built.tx.serialize());
        let payload_hex = built.payload_hex.clone();
        let fee_sats = built.fee_sats;

        let lease = guard.pool.insert_lease(
            sender_addr,
            sender_kind,
            sender_value_sats,
            property_id,
            lease_token_amount,
            sponsor_utxo,
            built.tx,
            fee_sats,
            built.change_sats,
            sponsor_cost_sats,
            expires_at_unix,
        );

        if let Err(wal_err) = guard.epoch_budget.reserve(
            &lease.lease_id,
            reserve_sats,
            expires_at_unix,
            now_unix,
            self.policy.max_epoch_budget_sats,
            self.policy.epoch_secs,
        ) {
            if let Ok(rolled) = guard.pool.take_lease(&lease.lease_id, now_unix) {
                guard.pool.return_utxo(rolled.sponsor_utxo);
            }
            guard.quotas.rollback_last(&canonical_sender, now_unix);
            return Err(PrepareError::Rejected(wal_err));
        }

        if let Some(step) = candidate_change_step {
            guard.next_ratchet_step = step;
            guard.lease_change_steps.insert(lease.lease_id.clone(), step);
        }

        let resp = PrepareResponse {
            lease_id: lease.lease_id.clone(),
            unsigned_tx_hex,
            payload_hex,
            fee_sats,
            sponsor_cost_sats,
            expires_at_unix,
        };

        guard.active_lease_tracks.insert(
            lease.lease_id,
            ActiveLeaseTrack {
                intent_id: intent_id.clone(),
                expires_at_unix,
            },
        );
        guard.insert_intent_cache(
            intent_id,
            CachedPrepareOutcome::ActiveLease(resp.clone()),
            now_unix,
            self.policy.lease_ttl_secs,
        );

        Ok(resp)
    }

    /// Phase 1: Validate policy, lease a sponsor UTXO, and return an unsigned Class C draft.
    pub fn prepare(&self, req: &PrepareRequest, now_unix: u64) -> Result<PrepareResponse, String> {
        self.prepare_with_cancellation_receipt(req, now_unix)
            .map_err(|e| e.to_string())
    }

    /// Phase 1 (receipt-aware): Identical to [`Self::prepare`], returning a signed
    /// [`SponsorCancellationReceipt`] inside [`PrepareError::Cancelled`] on any policy or
    /// fail-closed fee-quote refusal with zero sponsor UTXOs locked.
    pub fn prepare_with_cancellation_receipt(
        &self,
        req: &PrepareRequest,
        now_unix: u64,
    ) -> Result<PrepareResponse, PrepareError> {
        let quote_input = self
            .current_fee_quote_input()
            .map_err(PrepareError::Rejected)?;
        self.prepare_with_quote(req, quote_input, now_unix)
    }

    /// Phase 1 with explicit resolved fee quote (supports `None` / `Err` / `0` fail-closed testing
    /// and fractional `FeeQuote::SatPerKvb` upward rounding).
    pub fn prepare_with_quote(
        &self,
        req: &PrepareRequest,
        fee_quote: Result<Option<FeeQuote>, String>,
        now_unix: u64,
    ) -> Result<PrepareResponse, PrepareError> {
        let intent_id = req.intent_id();
        {
            let mut guard = self.lock_inner().map_err(PrepareError::Rejected)?;
            if let Some(cached) = guard.check_cached_intent(
                &intent_id,
                now_unix,
                self.policy.lease_ttl_secs,
                self.policy.epoch_secs,
            ) {
                return cached.map_err(|receipt| PrepareError::Cancelled {
                    message: format!(
                        "cached sponsor cancellation ({})",
                        receipt.reason_code.as_str()
                    ),
                    receipt,
                });
            }
        }

        let effective_fee_rate_sat_vb = match resolve_fee_quote_fail_closed(fee_quote)
            .and_then(|q| q.to_effective_sat_vb_ceil())
        {
            Ok(rate) => rate,
            Err(quote_err) => {
                let mut guard = self.lock_inner().map_err(PrepareError::Rejected)?;
                return Err(self.sign_and_cache_cancellation(
                    &mut guard,
                    &intent_id,
                    &req.sender_address,
                    req.property_id,
                    None,
                    self.policy.max_sponsor_cost_sats,
                    SponsorCancelReason::FeeQuoteUnavailable,
                    now_unix,
                    quote_err,
                ));
            }
        };

        if !self.policy.is_property_allowed(req.property_id) {
            let mut guard = self.lock_inner().map_err(PrepareError::Rejected)?;
            let msg = format!(
                "property {} is not whitelisted for gasless fee sponsorship",
                req.property_id
            );
            return Err(self.sign_and_cache_cancellation(
                &mut guard,
                &intent_id,
                &req.sender_address,
                req.property_id,
                None,
                self.policy.max_sponsor_cost_sats,
                SponsorCancelReason::PropertyUnconfigured,
                now_unix,
                msg,
            ));
        }

        if req.amount == 0 || req.amount > MAX_OMNI_AMOUNT {
            return Err(PrepareError::Rejected(
                "amount must be in 1..=MAX_INT_8_BYTES (i64::MAX)".to_string(),
            ));
        }

        let sender_addr = Address::parse(req.sender_address.trim())
            .map_err(|e| PrepareError::Rejected(format!("invalid sender_address: {}", e)))?;
        let recipient_addr = Address::parse(req.recipient_address.trim())
            .map_err(|e| PrepareError::Rejected(format!("invalid recipient_address: {}", e)))?;
        if !self.addr_matches_network(&sender_addr) || !self.addr_matches_network(&recipient_addr) {
            return Err(PrepareError::Rejected(
                "sender and recipient addresses must match relay network".to_string(),
            ));
        }
        if self.quantum_hygiene_policy() == QuantumHygienePolicy::StrictAtRest {
            validate_prepare_quantum_hygiene(&sender_addr, req.sender_kind, &[&recipient_addr])
                .map_err(PrepareError::Rejected)?;
        }

        // Enforce strict Omni dust anchor bounds on vin[0]:
        // 1. Blocks sub-Omni-dust inputs (e.g. 546 sat) from siphoning BTC top-ups out of sponsor pool.
        // 2. Blocks large non-dust inputs (e.g. 50,000 sat) from being swept into sponsor_change_address.
        let sender_min_dust = omni_dust_threshold(
            &sender_addr.script_pubkey(),
            DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        );
        let recip_min_dust = omni_dust_threshold(
            &recipient_addr.script_pubkey(),
            DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        );
        if req.sender_value_sats < sender_min_dust {
            return Err(PrepareError::Rejected(format!(
                "sender_value_sats {} is below sender's 3x Omni dust anchor threshold {} sat",
                req.sender_value_sats, sender_min_dust
            )));
        }
        let max_anchor = sender_min_dust
            .max(recip_min_dust)
            .saturating_add(MAX_USER_ANCHOR_EXCESS_SATS);
        if req.sender_value_sats > max_anchor {
            return Err(PrepareError::Rejected(format!(
                "sender_value_sats {} exceeds gasless dust anchor ceiling {} sat; pass an Omni dust anchor UTXO so user BTC is never swept",
                req.sender_value_sats, max_anchor
            )));
        }

        let sender_outpoint = parse_strict_txid_outpoint(req.sender_txid.trim(), req.sender_vout)
            .map_err(PrepareError::Rejected)?;

        // When upstream proxy is configured, verify vin[0] exists on-chain with exact value & scriptPubKey
        if let Some(client) = &self.proxy_client {
            verify_sender_utxo_onchain(
                client,
                req.sender_txid.trim(),
                req.sender_vout,
                req.sender_value_sats,
                &sender_addr,
            )
            .map_err(PrepareError::Rejected)?;
        }

        let property_id = req.property_id;
        let amount = req.amount;
        let sender_value_sats = req.sender_value_sats;
        let sender_kind = req.sender_kind;

        self.execute_guarded_prepare(
            intent_id,
            sender_addr,
            sender_kind,
            sender_value_sats,
            property_id,
            amount,
            effective_fee_rate_sat_vb,
            now_unix,
            |utxo, fee_rate_vb, change_addr| {
                build_class_c_tx(&BuildClassCRequest {
                    payload: OmniPayload::SimpleSend {
                        property_id,
                        amount,
                    },
                    recipient: Some(recipient_addr.clone()),
                    sender_inputs: vec![UtxoInput {
                        outpoint: sender_outpoint.clone(),
                        value_sats: sender_value_sats,
                        kind: sender_kind,
                        secret_key: None,
                    }],
                    fee_inputs: vec![UtxoInput {
                        outpoint: utxo.outpoint.clone(),
                        value_sats: utxo.value_sats,
                        kind: utxo.kind,
                        secret_key: None,
                    }],
                    change_address: change_addr.clone(),
                    fee_rate_sat_vb: fee_rate_vb,
                    min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
                    reference_amount_sats: None,
                })
            },
        )
    }

    /// Phase 1 (Send-to-Many Type 7): Validate property whitelist, recipient count (1..=7,
    /// matching Bitcoin Core's 83-byte `MAX_OP_RETURN_RELAY`), `FEATURE_AMOUNTBOUNDS`
    /// (`1..=i64::MAX` per leg and total), dust anchor ceiling, sender quota, and epoch budget;
    /// lease a sponsor UTXO; and return an unsigned Class C Type 7 `SendToMany` draft.
    pub fn prepare_batch(
        &self,
        req: &PrepareBatchRequest,
        now_unix: u64,
    ) -> Result<PrepareResponse, String> {
        self.prepare_batch_with_cancellation_receipt(req, now_unix)
            .map_err(|e| e.to_string())
    }

    pub fn prepare_batch_with_cancellation_receipt(
        &self,
        req: &PrepareBatchRequest,
        now_unix: u64,
    ) -> Result<PrepareResponse, PrepareError> {
        let quote_input = self
            .current_fee_quote_input()
            .map_err(PrepareError::Rejected)?;
        self.prepare_batch_with_quote(req, quote_input, now_unix)
    }

    pub fn prepare_batch_with_quote(
        &self,
        req: &PrepareBatchRequest,
        fee_quote: Result<Option<FeeQuote>, String>,
        now_unix: u64,
    ) -> Result<PrepareResponse, PrepareError> {
        let intent_id = req.intent_id();
        {
            let mut guard = self.lock_inner().map_err(PrepareError::Rejected)?;
            if let Some(cached) = guard.check_cached_intent(
                &intent_id,
                now_unix,
                self.policy.lease_ttl_secs,
                self.policy.epoch_secs,
            ) {
                return cached.map_err(|receipt| PrepareError::Cancelled {
                    message: format!(
                        "cached sponsor cancellation ({})",
                        receipt.reason_code.as_str()
                    ),
                    receipt,
                });
            }
        }

        let effective_fee_rate_sat_vb = match resolve_fee_quote_fail_closed(fee_quote)
            .and_then(|q| q.to_effective_sat_vb_ceil())
        {
            Ok(rate) => rate,
            Err(quote_err) => {
                let mut guard = self.lock_inner().map_err(PrepareError::Rejected)?;
                return Err(self.sign_and_cache_cancellation(
                    &mut guard,
                    &intent_id,
                    &req.sender_address,
                    req.property_id,
                    None,
                    self.policy.max_sponsor_cost_sats,
                    SponsorCancelReason::FeeQuoteUnavailable,
                    now_unix,
                    quote_err,
                ));
            }
        };

        if !self.policy.is_property_allowed(req.property_id) {
            let mut guard = self.lock_inner().map_err(PrepareError::Rejected)?;
            let msg = format!(
                "property {} is not whitelisted for gasless fee sponsorship",
                req.property_id
            );
            return Err(self.sign_and_cache_cancellation(
                &mut guard,
                &intent_id,
                &req.sender_address,
                req.property_id,
                None,
                self.policy.max_sponsor_cost_sats,
                SponsorCancelReason::PropertyUnconfigured,
                now_unix,
                msg,
            ));
        }

        if req.recipients.is_empty() || req.recipients.len() > 7 {
            return Err(PrepareError::Rejected(format!(
                "gasless batch payout requires 1..=7 recipients (standard 83B OP_RETURN relay limit, got {})",
                req.recipients.len()
            )));
        }

        let sender_addr = Address::parse(req.sender_address.trim())
            .map_err(|e| PrepareError::Rejected(format!("invalid sender_address: {}", e)))?;
        if !self.addr_matches_network(&sender_addr) {
            return Err(PrepareError::Rejected(
                "sender_address must match relay network".to_string(),
            ));
        }

        let mut parsed_recipients: Vec<SendToManyRecipient> =
            Vec::with_capacity(req.recipients.len());
        let mut total_amount: u64 = 0;
        let mut max_recip_dust: u64 = 0;
        for (idx, r) in req.recipients.iter().enumerate() {
            let addr = Address::parse(r.address.trim()).map_err(|e| {
                PrepareError::Rejected(format!("invalid recipients[{}].address: {}", idx, e))
            })?;
            if !self.addr_matches_network(&addr) {
                return Err(PrepareError::Rejected(format!(
                    "recipients[{}].address must match relay network",
                    idx
                )));
            }
            if r.amount == 0 || r.amount > MAX_OMNI_AMOUNT {
                return Err(PrepareError::Rejected(format!(
                    "recipients[{}].amount must be in 1..=MAX_INT_8_BYTES (i64::MAX)",
                    idx
                )));
            }
            total_amount = total_amount
                .checked_add(r.amount)
                .filter(|&sum| sum <= MAX_OMNI_AMOUNT)
                .ok_or_else(|| {
                    PrepareError::Rejected(
                        "batch total amount exceeds MAX_INT_8_BYTES (i64::MAX)".to_string(),
                    )
                })?;
            let r_dust =
                omni_dust_threshold(&addr.script_pubkey(), DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB);
            if r_dust > max_recip_dust {
                max_recip_dust = r_dust;
            }
            parsed_recipients.push(SendToManyRecipient {
                address: addr,
                amount: r.amount,
                reference_amount_sats: None,
            });
        }

        if self.quantum_hygiene_policy() == QuantumHygienePolicy::StrictAtRest {
            let rcpt_refs: Vec<&Address> = parsed_recipients.iter().map(|r| &r.address).collect();
            validate_prepare_quantum_hygiene(&sender_addr, req.sender_kind, &rcpt_refs)
                .map_err(PrepareError::Rejected)?;
        }

        let sender_min_dust = omni_dust_threshold(
            &sender_addr.script_pubkey(),
            DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        );
        if req.sender_value_sats < sender_min_dust {
            return Err(PrepareError::Rejected(format!(
                "sender_value_sats {} is below sender's 3x Omni dust anchor threshold {} sat",
                req.sender_value_sats, sender_min_dust
            )));
        }
        let max_anchor = sender_min_dust
            .max(max_recip_dust)
            .saturating_add(MAX_USER_ANCHOR_EXCESS_SATS);
        if req.sender_value_sats > max_anchor {
            return Err(PrepareError::Rejected(format!(
                "sender_value_sats {} exceeds gasless dust anchor ceiling {} sat; pass an Omni dust anchor UTXO so user BTC is never swept",
                req.sender_value_sats, max_anchor
            )));
        }

        let sender_outpoint = parse_strict_txid_outpoint(req.sender_txid.trim(), req.sender_vout)
            .map_err(PrepareError::Rejected)?;

        if let Some(client) = &self.proxy_client {
            verify_sender_utxo_onchain(
                client,
                req.sender_txid.trim(),
                req.sender_vout,
                req.sender_value_sats,
                &sender_addr,
            )
            .map_err(PrepareError::Rejected)?;
        }

        let property_id = req.property_id;
        let sender_value_sats = req.sender_value_sats;
        let sender_kind = req.sender_kind;

        self.execute_guarded_prepare(
            intent_id,
            sender_addr,
            sender_kind,
            sender_value_sats,
            property_id,
            total_amount,
            effective_fee_rate_sat_vb,
            now_unix,
            |utxo, fee_rate_vb, change_addr| {
                build_send_to_many(&BuildSendToManyRequest {
                    property_id,
                    recipients: parsed_recipients.clone(),
                    sender_inputs: vec![UtxoInput {
                        outpoint: sender_outpoint.clone(),
                        value_sats: sender_value_sats,
                        kind: sender_kind,
                        secret_key: None,
                    }],
                    fee_inputs: vec![UtxoInput {
                        outpoint: utxo.outpoint.clone(),
                        value_sats: utxo.value_sats,
                        kind: utxo.kind,
                        secret_key: None,
                    }],
                    change_address: change_addr.clone(),
                    fee_rate_sat_vb: fee_rate_vb,
                    min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
                    allow_large_op_return: false,
                })
            },
        )
    }

    /// Phase 1 (MetaDEx): Validate pair whitelist, lease a sponsor UTXO, and return an unsigned
    /// Class C Type 25 (`MetaDexTrade`) or Type 27 (`MetaDexCancelPair`) draft.
    ///
    /// Returns a 1-for-1 dust-preservation output back to `sender_address` (`vout[2]`) equal to
    /// `req.sender_value_sats` so the zero-BTC user retains their exact `vin[0]` dust anchor for
    /// subsequent gasless actions while the sponsor pays strictly `built.fee_sats` (0 sat siphon,
    /// 0 sat sweep).
    pub fn prepare_swap(
        &self,
        req: &PrepareSwapRequest,
        now_unix: u64,
    ) -> Result<PrepareResponse, String> {
        self.prepare_swap_with_cancellation_receipt(req, now_unix)
            .map_err(|e| e.to_string())
    }

    pub fn prepare_swap_with_cancellation_receipt(
        &self,
        req: &PrepareSwapRequest,
        now_unix: u64,
    ) -> Result<PrepareResponse, PrepareError> {
        let quote_input = self
            .current_fee_quote_input()
            .map_err(PrepareError::Rejected)?;
        self.prepare_swap_with_quote(req, quote_input, now_unix)
    }

    pub fn prepare_swap_with_quote(
        &self,
        req: &PrepareSwapRequest,
        fee_quote: Result<Option<FeeQuote>, String>,
        now_unix: u64,
    ) -> Result<PrepareResponse, PrepareError> {
        if self.quantum_hygiene_policy() == QuantumHygienePolicy::StrictAtRest {
            return Err(PrepareError::Rejected(
                "quantum-safe-hygiene: gasless MetaDEx Type 25/27 swaps reuse the exposed vin[0] sender address for L1 fills and dust return; use one-shot SimpleSend or SendToMany to a fresh hashed-at-rest address"
                    .to_string(),
            ));
        }
        let intent_id = req.intent_id();
        {
            let mut guard = self.lock_inner().map_err(PrepareError::Rejected)?;
            if let Some(cached) = guard.check_cached_intent(
                &intent_id,
                now_unix,
                self.policy.lease_ttl_secs,
                self.policy.epoch_secs,
            ) {
                return cached.map_err(|receipt| PrepareError::Cancelled {
                    message: format!(
                        "cached sponsor cancellation ({})",
                        receipt.reason_code.as_str()
                    ),
                    receipt,
                });
            }
        }

        let effective_fee_rate_sat_vb = match resolve_fee_quote_fail_closed(fee_quote)
            .and_then(|q| q.to_effective_sat_vb_ceil())
        {
            Ok(rate) => rate,
            Err(quote_err) => {
                let mut guard = self.lock_inner().map_err(PrepareError::Rejected)?;
                return Err(self.sign_and_cache_cancellation(
                    &mut guard,
                    &intent_id,
                    &req.sender_address,
                    req.property_for_sale,
                    None,
                    self.policy.max_sponsor_cost_sats,
                    SponsorCancelReason::FeeQuoteUnavailable,
                    now_unix,
                    quote_err,
                ));
            }
        };

        if req.property_for_sale == 0
            || req.property_desired == 0
            || req.property_for_sale == req.property_desired
        {
            return Err(PrepareError::Rejected(
                "property_for_sale and property_desired must be distinct non-zero IDs".to_string(),
            ));
        }
        if is_test_ecosystem(req.property_for_sale) != is_test_ecosystem(req.property_desired) {
            return Err(PrepareError::Rejected(
                "cross-ecosystem MetaDEx trades between main and test ecosystems are invalid"
                    .to_string(),
            ));
        }
        if !self.policy.is_property_allowed(req.property_for_sale) {
            let mut guard = self.lock_inner().map_err(PrepareError::Rejected)?;
            let msg = format!(
                "property_for_sale {} is not whitelisted for gasless sponsorship",
                req.property_for_sale
            );
            return Err(self.sign_and_cache_cancellation(
                &mut guard,
                &intent_id,
                &req.sender_address,
                req.property_for_sale,
                None,
                self.policy.max_sponsor_cost_sats,
                SponsorCancelReason::PropertyUnconfigured,
                now_unix,
                msg,
            ));
        }
        if !self.policy.is_property_allowed(req.property_desired) {
            let mut guard = self.lock_inner().map_err(PrepareError::Rejected)?;
            let msg = format!(
                "property_desired {} is not whitelisted for gasless sponsorship",
                req.property_desired
            );
            return Err(self.sign_and_cache_cancellation(
                &mut guard,
                &intent_id,
                &req.sender_address,
                req.property_desired,
                None,
                self.policy.max_sponsor_cost_sats,
                SponsorCancelReason::PropertyUnconfigured,
                now_unix,
                msg,
            ));
        }

        let payload = if req.cancel_pair {
            OmniPayload::MetaDexCancelPair {
                property_for_sale: req.property_for_sale,
                property_desired: req.property_desired,
            }
        } else {
            if req.amount_for_sale == 0 || req.amount_desired == 0 {
                return Err(PrepareError::Rejected(
                    "amount_for_sale and amount_desired must be > 0".to_string(),
                ));
            }
            if req.amount_for_sale > MAX_OMNI_AMOUNT || req.amount_desired > MAX_OMNI_AMOUNT {
                return Err(PrepareError::Rejected(
                    "amount_for_sale and amount_desired must not exceed MAX_INT_8_BYTES (i64::MAX)"
                        .to_string(),
                ));
            }
            OmniPayload::MetaDexTrade {
                property_for_sale: req.property_for_sale,
                amount_for_sale: req.amount_for_sale,
                property_desired: req.property_desired,
                amount_desired: req.amount_desired,
            }
        };

        let sender_addr = Address::parse(req.sender_address.trim())
            .map_err(|e| PrepareError::Rejected(format!("invalid sender_address: {}", e)))?;
        if !self.addr_matches_network(&sender_addr) {
            return Err(PrepareError::Rejected(
                "sender_address must match relay network".to_string(),
            ));
        }

        let sender_min_dust = omni_dust_threshold(
            &sender_addr.script_pubkey(),
            DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        );
        if req.sender_value_sats < sender_min_dust {
            return Err(PrepareError::Rejected(format!(
                "sender_value_sats {} is below sender's 3x Omni dust anchor threshold {} sat",
                req.sender_value_sats, sender_min_dust
            )));
        }
        let max_anchor = sender_min_dust.saturating_add(MAX_USER_ANCHOR_EXCESS_SATS);
        if req.sender_value_sats > max_anchor {
            return Err(PrepareError::Rejected(format!(
                "sender_value_sats {} exceeds gasless dust anchor ceiling {} sat; pass an Omni dust anchor UTXO so user BTC is never swept",
                req.sender_value_sats, max_anchor
            )));
        }

        let sender_outpoint = parse_strict_txid_outpoint(req.sender_txid.trim(), req.sender_vout)
            .map_err(PrepareError::Rejected)?;

        if let Some(client) = &self.proxy_client {
            verify_sender_utxo_onchain(
                client,
                req.sender_txid.trim(),
                req.sender_vout,
                req.sender_value_sats,
                &sender_addr,
            )
            .map_err(PrepareError::Rejected)?;
        }

        let sender_addr_ref = sender_addr.clone();
        let sender_value_sats = req.sender_value_sats;
        let sender_kind = req.sender_kind;

        self.execute_guarded_prepare(
            intent_id,
            sender_addr,
            sender_kind,
            sender_value_sats,
            req.property_for_sale,
            req.amount_for_sale,
            effective_fee_rate_sat_vb,
            now_unix,
            |utxo, fee_rate_vb, change_addr| {
                // Return exact sender_value_sats dust anchor back to sender_addr at vout[2]
                build_class_c_tx(&BuildClassCRequest {
                    payload: payload.clone(),
                    recipient: Some(sender_addr_ref.clone()),
                    sender_inputs: vec![UtxoInput {
                        outpoint: sender_outpoint.clone(),
                        value_sats: sender_value_sats,
                        kind: sender_kind,
                        secret_key: None,
                    }],
                    fee_inputs: vec![UtxoInput {
                        outpoint: utxo.outpoint.clone(),
                        value_sats: utxo.value_sats,
                        kind: utxo.kind,
                        secret_key: None,
                    }],
                    change_address: change_addr.clone(),
                    fee_rate_sat_vb: fee_rate_vb,
                    min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
                    reference_amount_sats: Some(sender_value_sats),
                })
            },
        )
    }

    /// Phase 2: Verify untouched skeleton + user's signature on `vin[0]`, co-sign `vin[1]`,
    /// commit actual satoshi spend to `EpochBudgetTracker`, chain sponsor change output,
    /// and broadcast through `mastercoin-proxy`.
    pub fn finalize(
        &self,
        req: &FinalizeRequest,
        now_unix: u64,
    ) -> Result<FinalizeResponse, String> {
        let tx_hex = req.user_signed_tx_hex.trim();
        if tx_hex.is_empty()
            || tx_hex.len() > MAX_USER_SIGNED_TX_HEX_LEN
            || tx_hex.len() % 2 != 0
            || !tx_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(format!(
                "invalid user_signed_tx_hex (must be even ASCII hex, 2..={} chars)",
                MAX_USER_SIGNED_TX_HEX_LEN
            ));
        }
        let raw_bytes = hex::decode(tx_hex)
            .map_err(|e| format!("invalid user_signed_tx_hex: {}", e))?;
        let mut tx = Transaction::deserialize(&raw_bytes)
            .map_err(|e| format!("failed to deserialize user_signed_tx: {}", e))?;

        let (lease, hygiene_policy, input_ratchet_step, lease_change_step) = {
            let mut guard = self.lock_inner()?;
            guard.reconcile_expired_unsigned_leases(now_unix, self.policy.epoch_secs);
            let lease = guard.pool.take_lease(&req.lease_id, now_unix)?;
            let hygiene = guard.quantum_hygiene;
            let in_step = guard
                .utxo_ratchet_steps
                .get(&(lease.sponsor_utxo.outpoint.txid, lease.sponsor_utxo.outpoint.vout))
                .copied();
            let chg_step = guard.lease_change_steps.remove(&lease.lease_id);
            (lease, hygiene, in_step, chg_step)
        };

        // Prevent unauthenticated SponsorPool poisoning DoS: when an upstream proxy is configured,
        // callers cannot skip broadcast and commit an unbroadcast phantom change outpoint.
        if self.proxy_client.is_some() && !req.broadcast {
            self.release_failed_finalize(&lease.lease_id, lease.sponsor_utxo, now_unix, false);
            return Err(
                "broadcast must be true when upstream proxy_client is configured".to_string(),
            );
        }

        // 1. Strict skeleton & output equality check (anti-tamper)
        if let Err(e) = verify_unchanged_skeleton(&lease.draft_tx, &tx) {
            self.release_failed_finalize(&lease.lease_id, lease.sponsor_utxo, now_unix, false);
            return Err(e);
        }

        if hygiene_policy == QuantumHygienePolicy::StrictAtRest && input_ratchet_step.is_none() {
            self.release_failed_finalize(&lease.lease_id, lease.sponsor_utxo, now_unix, false);
            return Err(
                "quantum-safe-hygiene: StrictAtRest forbids signing vin[1] with unratcheted step-0 root sponsor key"
                    .to_string(),
            );
        }
        let derived_input_sk = match input_ratchet_step {
            Some(step) => match derive_sponsor_ratchet_key(&self.sponsor_key, self.network, step) {
                Ok(sk) => Some(sk),
                Err(e) => {
                    self.release_failed_finalize(
                        &lease.lease_id,
                        lease.sponsor_utxo,
                        now_unix,
                        false,
                    );
                    return Err(e);
                }
            },
            None => None,
        };
        let active_sponsor_sk = derived_input_sk.as_ref().unwrap_or(&self.sponsor_key);

        // 2. Cryptographic verification of user's signature on vin[0]
        // Derive vin[1]'s scriptPubKey from `active_sponsor_sk` and `lease.sponsor_utxo.kind`
        // (not `self.sponsor_kind`), since mixed-kind and ratcheted sponsor UTXOs are supported.
        let sponsor_input_spk =
            sponsor_address_for_kind(active_sponsor_sk, lease.sponsor_utxo.kind, self.network)
                .script_pubkey();
        let prevouts = [
            PrevOut {
                value_sats: lease.sender_value_sats,
                script_pubkey: lease.sender_address.script_pubkey(),
            },
            PrevOut {
                value_sats: lease.sponsor_utxo.value_sats,
                script_pubkey: sponsor_input_spk,
            },
        ];
        if let Err(e) = verify_user_vin0_signature_with_prevouts(
            &tx,
            &lease.sender_address,
            lease.sender_kind,
            lease.sender_value_sats,
            Some(&prevouts),
        ) {
            self.release_failed_finalize(&lease.lease_id, lease.sponsor_utxo, now_unix, false);
            return Err(e);
        }

        // 3. Co-sign vin[1] with active sponsor key (root or hardened ratchet step)
        let sign_res = match lease.sponsor_utxo.kind {
            SpendingKind::P2pkh => sign_p2pkh_input(&mut tx, 1, active_sponsor_sk),
            SpendingKind::P2shP2wpkh => sign_p2sh_p2wpkh_input(
                &mut tx,
                1,
                lease.sponsor_utxo.value_sats,
                active_sponsor_sk,
            ),
            SpendingKind::P2wpkh => sign_p2wpkh_input(
                &mut tx,
                1,
                lease.sponsor_utxo.value_sats,
                active_sponsor_sk,
            ),
            SpendingKind::P2tr => sign_p2tr_keypath_input(&mut tx, 1, &prevouts, active_sponsor_sk),
        };
        if let Err(e) = sign_res {
            self.release_failed_finalize(&lease.lease_id, lease.sponsor_utxo, now_unix, false);
            return Err(e);
        }

        // 3b. Under StrictAtRest, run full post-signature quantum-exposure audit across all
        //     revealed SEC1 input keys (catching P2SH-P2WPKH -> P2PKH / uncompressed -> compressed
        //     cross-format sender-to-recipient key reuse BEFORE broadcasting!).
        if hygiene_policy == QuantumHygienePolicy::StrictAtRest {
            let report = audit_tx_quantum_exposure(&tx);
            if !report.tier1_at_rest_clean {
                self.release_failed_finalize(&lease.lease_id, lease.sponsor_utxo, now_unix, false);
                return Err(format!(
                    "quantum-safe-hygiene: finalized transaction failed Tier-1 at-rest audit (exposed_vouts={:?}, reused_input_key_vouts={:?}, taproot_vins={:?})",
                    report.exposed_key_at_rest_vouts,
                    report.reused_input_key_vouts,
                    report.taproot_keypath_vins
                ));
            }
        }

        let change_spk = match lease_change_step {
            Some(step) => {
                match derive_sponsor_ratchet_address(
                    &self.sponsor_key,
                    self.network,
                    self.sponsor_kind,
                    step,
                ) {
                    Ok(addr) => addr.script_pubkey(),
                    Err(e) => {
                        self.release_failed_finalize(
                            &lease.lease_id,
                            lease.sponsor_utxo,
                            now_unix,
                            false,
                        );
                        return Err(e);
                    }
                }
            }
            None => self.sponsor_change_address.script_pubkey(),
        };

        let raw_tx_hex = hex::encode(&tx.serialize());
        let txid = tx.txid_hex();

        // 4. Broadcast via mastercoin-proxy when requested (rolls back sponsor UTXO on rejection)
        let mut broadcasted = false;
        if req.broadcast {
            let client = match self.proxy_client.as_ref() {
                Some(c) => c,
                None => {
                    self.release_failed_finalize(
                        &lease.lease_id,
                        lease.sponsor_utxo,
                        now_unix,
                        false,
                    );
                    return Err(
                        "broadcast requested but no upstream proxy_client configured".to_string(),
                    );
                }
            };
            match client.send_raw_transaction(&raw_tx_hex) {
                Ok(resp) if resp.status_code == 200 && !jsonrpc_has_error(&resp.body) => {
                    broadcasted = true;
                }
                Ok(resp) => {
                    self.release_failed_finalize(
                        &lease.lease_id,
                        lease.sponsor_utxo,
                        now_unix,
                        false,
                    );
                    return Err(format!(
                        "proxy rejected sponsored broadcast (HTTP {}): {}",
                        resp.status_code,
                        resp.body.trim()
                    ));
                }
                Err(e) => {
                    // Indeterminate transport failure after signing vin[1]: keep budget spend pinned!
                    self.release_failed_finalize(
                        &lease.lease_id,
                        lease.sponsor_utxo,
                        now_unix,
                        true,
                    );
                    return Err(format!("proxy broadcast transport error: {}", e));
                }
            }
        }

        // 5. Commit lease, record actual satoshi spend in EpochBudgetTracker, & chain sponsor change UTXO
        //    ONLY after successful broadcast (or in explicit offline unit-test mode when self.proxy_client.is_none()).
        let spent_key = (lease.sponsor_utxo.outpoint.txid, lease.sponsor_utxo.outpoint.vout);
        let chained = {
            let mut guard = self.lock_inner()?;
            if let Some(track) = guard.active_lease_tracks.remove(&lease.lease_id) {
                if matches!(
                    guard.intent_cache.get(&track.intent_id),
                    Some(CachedPrepareOutcome::ActiveLease(r)) if r.lease_id == lease.lease_id
                ) {
                    guard.intent_cache.remove(&track.intent_id);
                }
            }
            let _ = guard.epoch_budget.commit(
                &lease.lease_id,
                lease.sponsor_cost_sats,
                now_unix,
                self.policy.epoch_secs,
            );
            let out =
                guard
                    .pool
                    .commit_finalized(&lease, &tx, &change_spk, self.sponsor_kind);
            if input_ratchet_step.is_some() {
                guard.utxo_ratchet_steps.remove(&spent_key);
            }
            if let Some(ref chained_utxo) = out {
                guard.observe_kind(self.sponsor_kind);
                if let Some(change_step) = lease_change_step {
                    guard.utxo_ratchet_steps.insert(
                        (chained_utxo.outpoint.txid, chained_utxo.outpoint.vout),
                        change_step,
                    );
                }
            }
            out
        };

        Ok(FinalizeResponse {
            txid,
            raw_tx_hex,
            fee_sats: lease.fee_sats,
            sponsor_cost_sats: lease.sponsor_cost_sats,
            chained_change_vout: chained.map(|u| u.outpoint.vout),
            broadcasted,
        })
    }
}

fn sponsor_address_for_kind(
    sponsor_key: &SecretKey,
    kind: SpendingKind,
    network: Network,
) -> Address {
    let pubkey = sponsor_key.compressed_pubkey();
    match kind {
        SpendingKind::P2pkh => Address::p2pkh_from_pubkey(&pubkey, network),
        SpendingKind::P2shP2wpkh => Address::p2sh_p2wpkh_from_pubkey(&pubkey, network),
        SpendingKind::P2wpkh => Address::p2wpkh_from_pubkey(&pubkey, network),
        SpendingKind::P2tr => Address::p2tr_from_xonly(&sponsor_key.taproot_output_xonly(), network),
    }
}

fn parse_strict_txid_outpoint(txid: &str, vout: u32) -> Result<OutPoint, String> {
    if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid sender outpoint: sender_txid must be 64 ASCII hex chars".to_string());
    }
    OutPoint::from_display_hex(txid, vout).map_err(|e| format!("invalid sender outpoint: {}", e))
}

fn verify_sender_utxo_onchain(
    client: &ProxyRpcClient,
    txid: &str,
    vout: u32,
    expected_sats: u64,
    expected_addr: &Address,
) -> Result<(), String> {
    let resp = client
        .get_raw_transaction_verbose(txid)
        .map_err(|e| format!("failed to verify sender UTXO via proxy: {}", e))?;
    if resp.status_code != 200 || resp.body.contains("\"error\":{") {
        return Err(format!(
            "sender_txid {} not found on-chain via getrawtransaction",
            txid
        ));
    }

    // Note: `"vin":[{ "txid": "...", "vout": 0 }]` also contains the key `"vout"` with an integer
    // value! Scan `"vout"` occurrences until the non-whitespace value after `:` starts with `'['`.
    let mut search_from = 0usize;
    let mut found_arr: Option<&str> = None;
    while let Some(rel) = resp.body[search_from..].find("\"vout\"") {
        let after_key = &resp.body[search_from + rel + "\"vout\"".len()..];
        if let Some(colon) = after_key.find(':') {
            let trimmed = after_key[colon + 1..].trim_start();
            if trimmed.starts_with('[') {
                found_arr = Some(trimmed);
                break;
            }
        }
        search_from += rel + "\"vout\"".len();
    }
    let arr = found_arr
        .ok_or_else(|| "malformed getrawtransaction response: missing vout array".to_string())?;

    let expected_spk_hex = hex::encode(&expected_addr.script_pubkey());
    let mut depth = 0i32;
    let mut obj_start: Option<usize> = None;
    let mut in_str = false;
    let mut escape = false;

    for (i, ch) in arr.char_indices() {
        if in_str {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => {
                if depth == 0 {
                    obj_start = Some(i);
                }
                depth += 1;
            }
            '}' => {
                depth -= 1;
                if depth == 0 {
                    if let Some(st) = obj_start.take() {
                        let entry = &arr[st..=i];
                        if extract_raw_u32_field(entry, "n") == Some(vout) {
                            let actual_sats = extract_raw_btc_sats_field(entry, "value")
                                .ok_or_else(|| "missing value in getrawtransaction vout".to_string())?;
                            if actual_sats != expected_sats {
                                return Err(format!(
                                    "on-chain sender UTXO value {} sat does not match claimed {} sat",
                                    actual_sats, expected_sats
                                ));
                            }
                            if !entry.contains(&format!("\"hex\":\"{}\"", expected_spk_hex))
                                && !entry.contains(&format!("\"hex\": \"{}\"", expected_spk_hex))
                            {
                                return Err(
                                    "on-chain sender UTXO scriptPubKey does not match sender_address"
                                        .to_string(),
                                );
                            }
                            return Ok(());
                        }
                    }
                }
            }
            ']' if depth == 0 => break,
            _ => {}
        }
    }

    Err(format!(
        "sender_vout {} not found in on-chain transaction {}",
        vout, txid
    ))
}

fn extract_raw_u32_field(json: &str, key: &str) -> Option<u32> {
    let needle = format!("\"{}\"", key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let val = rest[colon + 1..].trim_start();
    let digits: String = val.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().ok()
}

fn extract_raw_btc_sats_field(json: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{}\"", key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let val = rest[colon + 1..].trim_start();
    let num_str: String = val
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    parse_omni_amount_str(&num_str, true)
}

/// Ensure the user did not alter version, locktime, outpoints, sequences, outputs, or vin[1].
pub fn verify_unchanged_skeleton(draft: &Transaction, submitted: &Transaction) -> Result<(), String> {
    if draft.version != submitted.version || draft.lock_time != submitted.lock_time {
        return Err("transaction version or lock_time was modified".to_string());
    }
    if submitted.inputs.len() != 2 || draft.inputs.len() != 2 {
        return Err("sponsored transaction must have exactly 2 inputs".to_string());
    }
    for idx in 0..2 {
        if draft.inputs[idx].previous_output != submitted.inputs[idx].previous_output {
            return Err(format!("input[{}] outpoint was modified", idx));
        }
        if draft.inputs[idx].sequence != submitted.inputs[idx].sequence {
            return Err(format!("input[{}] sequence was modified", idx));
        }
    }
    if !submitted.inputs[1].script_sig.is_empty() || !submitted.inputs[1].witness.is_empty() {
        return Err("sponsor input[1] must remain unsigned before finalize".to_string());
    }
    if draft.outputs != submitted.outputs {
        return Err("transaction outputs were modified after prepare".to_string());
    }
    Ok(())
}

/// Cryptographically verify the user's signature on `vin[0]` against `sender_addr`.
pub fn verify_user_vin0_signature(
    tx: &Transaction,
    sender_addr: &Address,
    sender_kind: SpendingKind,
    sender_value_sats: u64,
) -> Result<(), String> {
    verify_user_vin0_signature_with_prevouts(tx, sender_addr, sender_kind, sender_value_sats, None)
}

/// Cryptographically verify the user's signature on `vin[0]` against `sender_addr`,
/// accepting all input `prevouts` (required for BIP-341 Taproot `SpendingKind::P2tr`).
pub fn verify_user_vin0_signature_with_prevouts(
    tx: &Transaction,
    sender_addr: &Address,
    sender_kind: SpendingKind,
    sender_value_sats: u64,
    prevouts: Option<&[PrevOut]>,
) -> Result<(), String> {
    let inp = tx
        .inputs
        .first()
        .ok_or_else(|| "transaction has no inputs".to_string())?;
    match sender_kind {
        SpendingKind::P2pkh => {
            if !inp.witness.is_empty() {
                return Err("unexpected witness on P2PKH sender input".to_string());
            }
            let ss = &inp.script_sig;
            if ss.len() < 2 {
                return Err("P2PKH sender input[0] is unsigned".to_string());
            }
            let sig_len = ss[0] as usize;
            if sig_len == 0 || sig_len > 75 || 1 + sig_len + 1 > ss.len() {
                return Err("malformed signature push in P2PKH scriptSig".to_string());
            }
            let sig_with_ht = &ss[1..1 + sig_len];
            let pk_pos = 1 + sig_len;
            if ss[pk_pos] != 33 || pk_pos + 1 + 33 != ss.len() {
                return Err("expected 33-byte compressed pubkey in P2PKH scriptSig".to_string());
            }
            let mut pubkey = [0u8; 33];
            pubkey.copy_from_slice(&ss[pk_pos + 1..pk_pos + 34]);

            let derived = Address::p2pkh_from_pubkey(&pubkey, sender_addr.network);
            if &derived != sender_addr {
                return Err("vin[0] pubkey does not match sender_address".to_string());
            }
            if sig_with_ht.last().copied() != Some(SIGHASH_ALL as u8) {
                return Err("vin[0] signature must use SIGHASH_ALL".to_string());
            }
            let der = &sig_with_ht[..sig_with_ht.len() - 1];
            let pkh = hash160(&pubkey);
            let sighash = legacy_p2pkh_sighash(tx, 0, &pkh);
            if !verify_ecdsa_der(&pubkey, &sighash, der)? {
                return Err("vin[0] P2PKH ECDSA signature verification failed".to_string());
            }
            Ok(())
        }
        SpendingKind::P2shP2wpkh => {
            if inp.witness.len() != 2 || inp.witness[1].len() != 33 {
                return Err("P2SH-P2WPKH vin[0] must have 2-item witness [sig, 33B pubkey]".to_string());
            }
            let sig_with_ht = &inp.witness[0];
            if sig_with_ht.last().copied() != Some(SIGHASH_ALL as u8) {
                return Err("vin[0] witness signature must use SIGHASH_ALL".to_string());
            }
            let mut pubkey = [0u8; 33];
            pubkey.copy_from_slice(&inp.witness[1]);

            let derived = Address::p2sh_p2wpkh_from_pubkey(&pubkey, sender_addr.network);
            if &derived != sender_addr {
                return Err("vin[0] witness pubkey does not match sender_address".to_string());
            }
            let pkh = hash160(&pubkey);
            if inp.script_sig != p2sh_p2wpkh_script_sig(&pkh) {
                return Err("vin[0] scriptSig does not match P2SH-P2WPKH redeemScript".to_string());
            }
            let der = &sig_with_ht[..sig_with_ht.len() - 1];
            let sighash = bip143_p2wpkh_sighash(tx, 0, &pkh, sender_value_sats);
            if !verify_ecdsa_der(&pubkey, &sighash, der)? {
                return Err("vin[0] BIP143 ECDSA signature verification failed".to_string());
            }
            Ok(())
        }
        SpendingKind::P2wpkh => {
            if !inp.script_sig.is_empty() {
                return Err("P2WPKH vin[0] must have empty scriptSig".to_string());
            }
            if inp.witness.len() != 2 || inp.witness[1].len() != 33 {
                return Err("P2WPKH vin[0] must have 2-item witness [sig, 33B pubkey]".to_string());
            }
            let sig_with_ht = &inp.witness[0];
            if sig_with_ht.last().copied() != Some(SIGHASH_ALL as u8) {
                return Err("vin[0] witness signature must use SIGHASH_ALL".to_string());
            }
            let mut pubkey = [0u8; 33];
            pubkey.copy_from_slice(&inp.witness[1]);

            let derived = Address::p2wpkh_from_pubkey(&pubkey, sender_addr.network);
            if &derived != sender_addr {
                return Err("vin[0] witness pubkey does not match sender_address".to_string());
            }
            let pkh = hash160(&pubkey);
            let der = &sig_with_ht[..sig_with_ht.len() - 1];
            let sighash = bip143_p2wpkh_sighash(tx, 0, &pkh, sender_value_sats);
            if !verify_ecdsa_der(&pubkey, &sighash, der)? {
                return Err("vin[0] BIP143 ECDSA signature verification failed".to_string());
            }
            Ok(())
        }
        SpendingKind::P2tr => {
            if !inp.script_sig.is_empty() {
                return Err("P2TR vin[0] must have empty scriptSig".to_string());
            }
            if inp.witness.len() != 1 || inp.witness[0].len() != 64 {
                return Err(
                    "P2TR vin[0] must have 1-item 64-byte BIP-340 SIGHASH_DEFAULT witness"
                        .to_string(),
                );
            }
            let xonly = match sender_addr.kind {
                AddressKind::P2tr(x) => x,
                _ => return Err("sender_address must be a Taproot (P2TR) address".to_string()),
            };
            let prevouts = prevouts.ok_or_else(|| {
                "BIP-341 Taproot verification requires all input prevouts".to_string()
            })?;
            let sighash = bip341_keypath_sighash(tx, 0, prevouts)?;
            let mut sig64 = [0u8; 64];
            sig64.copy_from_slice(&inp.witness[0]);
            if !verify_bip340_schnorr(&xonly, &sighash, &sig64)? {
                return Err(
                    "vin[0] BIP-341 Taproot Schnorr signature verification failed".to_string(),
                );
            }
            Ok(())
        }
    }
}
