//! Non-custodial 2-phase gasless fee-sponsorship engine (`prepare` -> `finalize`).
//!
//! Security model:
//! - User's key NEVER leaves their device.
//! - `prepare` constructs an unsigned Class C transaction with `vin[0]` = user UTXO and
//!   `vin[1]` = leased sponsor UTXO, enforcing property whitelist, sender quota, and
//!   `sponsor_cost_sats <= policy.max_sponsor_cost_sats`.
//! - `finalize` checks that the transaction skeleton and outputs are byte-for-byte unchanged,
//!   cryptographically verifies the user's ECDSA signature on `vin[0]` against `sender_address`,
//!   and only then co-signs `vin[1]` with the sponsor key.

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use mastercoin_issuer::ProxyRpcClient;
use mastercoin_tx::sighash::{
    bip143_p2wpkh_sighash, bip341_keypath_sighash, legacy_p2pkh_sighash, sign_p2pkh_input,
    sign_p2sh_p2wpkh_input, sign_p2tr_keypath_input, sign_p2wpkh_input, PrevOut, SIGHASH_ALL,
};
use mastercoin_tx::{
    build_class_c_tx, build_send_to_many, verify_bip340_schnorr, verify_ecdsa_der,
    BuildClassCRequest, BuildSendToManyRequest, SecretKey, SendToManyRecipient, SpendingKind,
    UtxoInput,
};
use mastercoin_wire::dust::{omni_dust_threshold, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB};
use mastercoin_wire::hash::hash160;
use mastercoin_wire::script::p2sh_p2wpkh_script_sig;
use mastercoin_wire::{hex, Address, AddressKind, Network, OmniPayload, OutPoint, Transaction};

use crate::dex::{is_test_ecosystem, parse_omni_amount_str, MAX_OMNI_AMOUNT};
use crate::policy::{SenderQuotaTracker, SponsorPolicy};
use crate::pool::{SponsorPool, SponsorUtxo};

/// Maximum satoshis above the 3x Omni dust threshold allowed on a gasless user's `vin[0]` anchor.
/// Prevents accidental sweep of large user BTC UTXOs into `sponsor_change_address`.
pub const MAX_USER_ANCHOR_EXCESS_SATS: u64 = 1_000;

/// Maximum hex-encoded length accepted for `user_signed_tx_hex` (100 KiB raw transaction cap).
pub const MAX_USER_SIGNED_TX_HEX_LEN: usize = 200_000;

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

struct RelayInner {
    pool: SponsorPool,
    quotas: SenderQuotaTracker,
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
        policy.validate()?;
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
            }),
        })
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

    fn return_utxo_best_effort(&self, utxo: SponsorUtxo) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.pool.return_utxo(utxo);
        }
    }

    fn addr_matches_network(&self, addr: &Address) -> bool {
        if addr.is_witness() {
            addr.network == self.network
        } else {
            (addr.network == Network::Mainnet) == (self.network == Network::Mainnet)
        }
    }

    pub fn pool_snapshot(&self) -> (usize, usize, u64, u64, u64) {
        let Ok(mut guard) = self.inner.lock() else {
            return (0, 0, 0, 0, 0);
        };
        let now = Self::now_unix();
        guard.pool.evict_expired(now);
        (
            guard.pool.available_count(),
            guard.pool.active_lease_count(),
            guard.pool.available_sats(),
            guard.pool.total_sponsored_txs,
            guard.pool.total_sponsored_sats,
        )
    }

    pub fn add_sponsor_utxo(&self, utxo: SponsorUtxo) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.pool.add_utxo(utxo);
        }
    }

    /// Phase 1: Validate policy, lease a sponsor UTXO, and return an unsigned Class C draft.
    pub fn prepare(&self, req: &PrepareRequest, now_unix: u64) -> Result<PrepareResponse, String> {
        if !self.policy.is_property_allowed(req.property_id) {
            return Err(format!(
                "property {} is not whitelisted for gasless fee sponsorship",
                req.property_id
            ));
        }
        if req.amount == 0 || req.amount > MAX_OMNI_AMOUNT {
            return Err("amount must be in 1..=MAX_INT_8_BYTES (i64::MAX)".to_string());
        }

        let sender_addr = Address::parse(&req.sender_address)
            .map_err(|e| format!("invalid sender_address: {}", e))?;
        let recipient_addr = Address::parse(&req.recipient_address)
            .map_err(|e| format!("invalid recipient_address: {}", e))?;
        if !self.addr_matches_network(&sender_addr) || !self.addr_matches_network(&recipient_addr) {
            return Err("sender and recipient addresses must match relay network".to_string());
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
            return Err(format!(
                "sender_value_sats {} is below sender's 3x Omni dust anchor threshold {} sat",
                req.sender_value_sats, sender_min_dust
            ));
        }
        let max_anchor = sender_min_dust
            .max(recip_min_dust)
            .saturating_add(MAX_USER_ANCHOR_EXCESS_SATS);
        if req.sender_value_sats > max_anchor {
            return Err(format!(
                "sender_value_sats {} exceeds gasless dust anchor ceiling {} sat; pass an Omni dust anchor UTXO so user BTC is never swept",
                req.sender_value_sats, max_anchor
            ));
        }

        let sender_outpoint = parse_strict_txid_outpoint(&req.sender_txid, req.sender_vout)?;

        // When upstream proxy is configured, verify vin[0] exists on-chain with exact value & scriptPubKey
        if let Some(client) = &self.proxy_client {
            verify_sender_utxo_onchain(
                client,
                &req.sender_txid,
                req.sender_vout,
                req.sender_value_sats,
                &sender_addr,
            )?;
        }

        let mut guard = self.lock_inner()?;
        let canonical_sender = sender_addr.encode();
        guard.quotas.check_and_record(
            &canonical_sender,
            now_unix,
            self.policy.max_txs_per_sender,
            self.policy.window_secs,
        )?;

        let sponsor_utxo = guard
            .pool
            .acquire_utxo(now_unix, self.policy.max_sponsor_cost_sats)?;

        // Build UNSIGNED Class C transaction (secret_key: None on both inputs)
        let build_res = build_class_c_tx(&BuildClassCRequest {
            payload: OmniPayload::SimpleSend {
                property_id: req.property_id,
                amount: req.amount,
            },
            recipient: Some(recipient_addr),
            sender_inputs: vec![UtxoInput {
                outpoint: sender_outpoint,
                value_sats: req.sender_value_sats,
                kind: req.sender_kind,
                secret_key: None,
            }],
            fee_inputs: vec![UtxoInput {
                outpoint: sponsor_utxo.outpoint.clone(),
                value_sats: sponsor_utxo.value_sats,
                kind: sponsor_utxo.kind,
                secret_key: None,
            }],
            change_address: self.sponsor_change_address.clone(),
            fee_rate_sat_vb: self.policy.fee_rate_sat_vb,
            min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
            reference_amount_sats: None,
        });

        let built = match build_res {
            Ok(b) => b,
            Err(e) => {
                guard.pool.return_utxo(sponsor_utxo);
                return Err(e);
            }
        };

        // Net cost borne by the sponsor = sponsor_input - sponsor_change
        let sponsor_cost_sats = sponsor_utxo.value_sats.saturating_sub(built.change_sats);
        if sponsor_cost_sats > self.policy.max_sponsor_cost_sats {
            guard.pool.return_utxo(sponsor_utxo);
            return Err(format!(
                "net sponsor cost {} sat exceeds policy max_sponsor_cost_sats {} sat (sender UTXO must hold at least dust)",
                sponsor_cost_sats, self.policy.max_sponsor_cost_sats
            ));
        }

        let expires_at_unix = now_unix.saturating_add(self.policy.lease_ttl_secs);
        let unsigned_tx_hex = hex::encode(&built.tx.serialize());
        let payload_hex = built.payload_hex.clone();
        let fee_sats = built.fee_sats;

        let lease = guard.pool.insert_lease(
            sender_addr,
            req.sender_kind,
            req.sender_value_sats,
            req.property_id,
            req.amount,
            sponsor_utxo,
            built.tx,
            fee_sats,
            built.change_sats,
            sponsor_cost_sats,
            expires_at_unix,
        );

        Ok(PrepareResponse {
            lease_id: lease.lease_id,
            unsigned_tx_hex,
            payload_hex,
            fee_sats,
            sponsor_cost_sats,
            expires_at_unix,
        })
    }

    /// Phase 1 (Send-to-Many Type 7): Validate property whitelist, recipient count (1..=7,
    /// matching Bitcoin Core's 83-byte `MAX_OP_RETURN_RELAY`), `FEATURE_AMOUNTBOUNDS`
    /// (`1..=i64::MAX` per leg and total), dust anchor ceiling, and sender quota; lease a
    /// sponsor UTXO; and return an unsigned Class C Type 7 `SendToMany` draft.
    pub fn prepare_batch(
        &self,
        req: &PrepareBatchRequest,
        now_unix: u64,
    ) -> Result<PrepareResponse, String> {
        if !self.policy.is_property_allowed(req.property_id) {
            return Err(format!(
                "property {} is not whitelisted for gasless fee sponsorship",
                req.property_id
            ));
        }
        if req.recipients.is_empty() || req.recipients.len() > 7 {
            return Err(format!(
                "gasless batch payout requires 1..=7 recipients (standard 83B OP_RETURN relay limit, got {})",
                req.recipients.len()
            ));
        }

        let sender_addr = Address::parse(&req.sender_address)
            .map_err(|e| format!("invalid sender_address: {}", e))?;
        if !self.addr_matches_network(&sender_addr) {
            return Err("sender_address must match relay network".to_string());
        }

        let mut parsed_recipients: Vec<SendToManyRecipient> = Vec::with_capacity(req.recipients.len());
        let mut total_amount: u64 = 0;
        let mut max_recip_dust: u64 = 0;
        for (idx, r) in req.recipients.iter().enumerate() {
            let addr = Address::parse(&r.address)
                .map_err(|e| format!("invalid recipients[{}].address: {}", idx, e))?;
            if !self.addr_matches_network(&addr) {
                return Err(format!("recipients[{}].address must match relay network", idx));
            }
            if r.amount == 0 || r.amount > MAX_OMNI_AMOUNT {
                return Err(format!(
                    "recipients[{}].amount must be in 1..=MAX_INT_8_BYTES (i64::MAX)",
                    idx
                ));
            }
            total_amount = total_amount
                .checked_add(r.amount)
                .filter(|&sum| sum <= MAX_OMNI_AMOUNT)
                .ok_or_else(|| "batch total amount exceeds MAX_INT_8_BYTES (i64::MAX)".to_string())?;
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

        let sender_min_dust = omni_dust_threshold(
            &sender_addr.script_pubkey(),
            DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        );
        if req.sender_value_sats < sender_min_dust {
            return Err(format!(
                "sender_value_sats {} is below sender's 3x Omni dust anchor threshold {} sat",
                req.sender_value_sats, sender_min_dust
            ));
        }
        let max_anchor = sender_min_dust
            .max(max_recip_dust)
            .saturating_add(MAX_USER_ANCHOR_EXCESS_SATS);
        if req.sender_value_sats > max_anchor {
            return Err(format!(
                "sender_value_sats {} exceeds gasless dust anchor ceiling {} sat; pass an Omni dust anchor UTXO so user BTC is never swept",
                req.sender_value_sats, max_anchor
            ));
        }

        let sender_outpoint = parse_strict_txid_outpoint(&req.sender_txid, req.sender_vout)?;

        if let Some(client) = &self.proxy_client {
            verify_sender_utxo_onchain(
                client,
                &req.sender_txid,
                req.sender_vout,
                req.sender_value_sats,
                &sender_addr,
            )?;
        }

        let mut guard = self.lock_inner()?;
        let canonical_sender = sender_addr.encode();
        guard.quotas.check_and_record(
            &canonical_sender,
            now_unix,
            self.policy.max_txs_per_sender,
            self.policy.window_secs,
        )?;

        let sponsor_utxo = guard
            .pool
            .acquire_utxo(now_unix, self.policy.max_sponsor_cost_sats)?;

        let build_res = build_send_to_many(&BuildSendToManyRequest {
            property_id: req.property_id,
            recipients: parsed_recipients,
            sender_inputs: vec![UtxoInput {
                outpoint: sender_outpoint,
                value_sats: req.sender_value_sats,
                kind: req.sender_kind,
                secret_key: None,
            }],
            fee_inputs: vec![UtxoInput {
                outpoint: sponsor_utxo.outpoint.clone(),
                value_sats: sponsor_utxo.value_sats,
                kind: sponsor_utxo.kind,
                secret_key: None,
            }],
            change_address: self.sponsor_change_address.clone(),
            fee_rate_sat_vb: self.policy.fee_rate_sat_vb,
            min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
            allow_large_op_return: false,
        });

        let built = match build_res {
            Ok(b) => b,
            Err(e) => {
                guard.pool.return_utxo(sponsor_utxo);
                return Err(e);
            }
        };

        let sponsor_cost_sats = sponsor_utxo.value_sats.saturating_sub(built.change_sats);
        if sponsor_cost_sats > self.policy.max_sponsor_cost_sats {
            guard.pool.return_utxo(sponsor_utxo);
            return Err(format!(
                "net sponsor cost {} sat exceeds policy max_sponsor_cost_sats {} sat",
                sponsor_cost_sats, self.policy.max_sponsor_cost_sats
            ));
        }

        let expires_at_unix = now_unix.saturating_add(self.policy.lease_ttl_secs);
        let unsigned_tx_hex = hex::encode(&built.tx.serialize());
        let payload_hex = built.payload_hex.clone();
        let fee_sats = built.fee_sats;

        let lease = guard.pool.insert_lease(
            sender_addr,
            req.sender_kind,
            req.sender_value_sats,
            req.property_id,
            total_amount,
            sponsor_utxo,
            built.tx,
            fee_sats,
            built.change_sats,
            sponsor_cost_sats,
            expires_at_unix,
        );

        Ok(PrepareResponse {
            lease_id: lease.lease_id,
            unsigned_tx_hex,
            payload_hex,
            fee_sats,
            sponsor_cost_sats,
            expires_at_unix,
        })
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
        if req.property_for_sale == 0
            || req.property_desired == 0
            || req.property_for_sale == req.property_desired
        {
            return Err(
                "property_for_sale and property_desired must be distinct non-zero IDs".to_string(),
            );
        }
        if is_test_ecosystem(req.property_for_sale) != is_test_ecosystem(req.property_desired) {
            return Err(
                "cross-ecosystem MetaDEx trades between main and test ecosystems are invalid"
                    .to_string(),
            );
        }
        if !self.policy.is_property_allowed(req.property_for_sale) {
            return Err(format!(
                "property_for_sale {} is not whitelisted for gasless sponsorship",
                req.property_for_sale
            ));
        }
        if !self.policy.is_property_allowed(req.property_desired) {
            return Err(format!(
                "property_desired {} is not whitelisted for gasless sponsorship",
                req.property_desired
            ));
        }

        let payload = if req.cancel_pair {
            OmniPayload::MetaDexCancelPair {
                property_for_sale: req.property_for_sale,
                property_desired: req.property_desired,
            }
        } else {
            if req.amount_for_sale == 0 || req.amount_desired == 0 {
                return Err("amount_for_sale and amount_desired must be > 0".to_string());
            }
            if req.amount_for_sale > MAX_OMNI_AMOUNT || req.amount_desired > MAX_OMNI_AMOUNT {
                return Err(
                    "amount_for_sale and amount_desired must not exceed MAX_INT_8_BYTES (i64::MAX)"
                        .to_string(),
                );
            }
            OmniPayload::MetaDexTrade {
                property_for_sale: req.property_for_sale,
                amount_for_sale: req.amount_for_sale,
                property_desired: req.property_desired,
                amount_desired: req.amount_desired,
            }
        };

        let sender_addr = Address::parse(&req.sender_address)
            .map_err(|e| format!("invalid sender_address: {}", e))?;
        if !self.addr_matches_network(&sender_addr) {
            return Err("sender_address must match relay network".to_string());
        }

        let sender_min_dust = omni_dust_threshold(
            &sender_addr.script_pubkey(),
            DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        );
        if req.sender_value_sats < sender_min_dust {
            return Err(format!(
                "sender_value_sats {} is below sender's 3x Omni dust anchor threshold {} sat",
                req.sender_value_sats, sender_min_dust
            ));
        }
        let max_anchor = sender_min_dust.saturating_add(MAX_USER_ANCHOR_EXCESS_SATS);
        if req.sender_value_sats > max_anchor {
            return Err(format!(
                "sender_value_sats {} exceeds gasless dust anchor ceiling {} sat; pass an Omni dust anchor UTXO so user BTC is never swept",
                req.sender_value_sats, max_anchor
            ));
        }

        let sender_outpoint = parse_strict_txid_outpoint(&req.sender_txid, req.sender_vout)?;

        if let Some(client) = &self.proxy_client {
            verify_sender_utxo_onchain(
                client,
                &req.sender_txid,
                req.sender_vout,
                req.sender_value_sats,
                &sender_addr,
            )?;
        }

        let mut guard = self.lock_inner()?;
        let canonical_sender = sender_addr.encode();
        guard.quotas.check_and_record(
            &canonical_sender,
            now_unix,
            self.policy.max_txs_per_sender,
            self.policy.window_secs,
        )?;

        let sponsor_utxo = guard
            .pool
            .acquire_utxo(now_unix, self.policy.max_sponsor_cost_sats)?;

        // Return exact sender_value_sats dust anchor back to sender_addr at vout[2]
        let build_res = build_class_c_tx(&BuildClassCRequest {
            payload,
            recipient: Some(sender_addr.clone()),
            sender_inputs: vec![UtxoInput {
                outpoint: sender_outpoint,
                value_sats: req.sender_value_sats,
                kind: req.sender_kind,
                secret_key: None,
            }],
            fee_inputs: vec![UtxoInput {
                outpoint: sponsor_utxo.outpoint.clone(),
                value_sats: sponsor_utxo.value_sats,
                kind: sponsor_utxo.kind,
                secret_key: None,
            }],
            change_address: self.sponsor_change_address.clone(),
            fee_rate_sat_vb: self.policy.fee_rate_sat_vb,
            min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
            reference_amount_sats: Some(req.sender_value_sats),
        });

        let built = match build_res {
            Ok(b) => b,
            Err(e) => {
                guard.pool.return_utxo(sponsor_utxo);
                return Err(e);
            }
        };

        let sponsor_cost_sats = sponsor_utxo.value_sats.saturating_sub(built.change_sats);
        if sponsor_cost_sats > self.policy.max_sponsor_cost_sats {
            guard.pool.return_utxo(sponsor_utxo);
            return Err(format!(
                "net sponsor cost {} sat exceeds policy max_sponsor_cost_sats {} sat",
                sponsor_cost_sats, self.policy.max_sponsor_cost_sats
            ));
        }

        let expires_at_unix = now_unix.saturating_add(self.policy.lease_ttl_secs);
        let unsigned_tx_hex = hex::encode(&built.tx.serialize());
        let payload_hex = built.payload_hex.clone();
        let fee_sats = built.fee_sats;

        let lease = guard.pool.insert_lease(
            sender_addr,
            req.sender_kind,
            req.sender_value_sats,
            req.property_for_sale,
            req.amount_for_sale,
            sponsor_utxo,
            built.tx,
            fee_sats,
            built.change_sats,
            sponsor_cost_sats,
            expires_at_unix,
        );

        Ok(PrepareResponse {
            lease_id: lease.lease_id,
            unsigned_tx_hex,
            payload_hex,
            fee_sats,
            sponsor_cost_sats,
            expires_at_unix,
        })
    }

    /// Phase 2: Verify untouched skeleton + user's ECDSA signature on `vin[0]`, co-sign `vin[1]`,
    /// chain sponsor change output, and broadcast through `mastercoin-proxy`.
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

        let lease = {
            let mut guard = self.lock_inner()?;
            guard.pool.take_lease(&req.lease_id, now_unix)?
        };

        // Prevent unauthenticated SponsorPool poisoning DoS: when an upstream proxy is configured,
        // callers cannot skip broadcast and commit an unbroadcast phantom change outpoint.
        if self.proxy_client.is_some() && !req.broadcast {
            self.return_utxo_best_effort(lease.sponsor_utxo);
            return Err(
                "broadcast must be true when upstream proxy_client is configured".to_string(),
            );
        }

        // 1. Strict skeleton & output equality check (anti-tamper)
        if let Err(e) = verify_unchanged_skeleton(&lease.draft_tx, &tx) {
            self.return_utxo_best_effort(lease.sponsor_utxo);
            return Err(e);
        }

        // 2. Cryptographic verification of user's signature on vin[0]
        // Derive vin[1]'s scriptPubKey from `lease.sponsor_utxo.kind` (not `self.sponsor_kind`),
        // since mixed-kind sponsor UTXOs are supported via `--utxo txid:vout:sats:kind`.
        let sponsor_input_spk =
            sponsor_address_for_kind(&self.sponsor_key, lease.sponsor_utxo.kind, self.network)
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
            self.return_utxo_best_effort(lease.sponsor_utxo);
            return Err(e);
        }

        // 3. Co-sign vin[1] with sponsor key
        let sign_res = match lease.sponsor_utxo.kind {
            SpendingKind::P2pkh => sign_p2pkh_input(&mut tx, 1, &self.sponsor_key),
            SpendingKind::P2shP2wpkh => {
                sign_p2sh_p2wpkh_input(&mut tx, 1, lease.sponsor_utxo.value_sats, &self.sponsor_key)
            }
            SpendingKind::P2wpkh => {
                sign_p2wpkh_input(&mut tx, 1, lease.sponsor_utxo.value_sats, &self.sponsor_key)
            }
            SpendingKind::P2tr => {
                sign_p2tr_keypath_input(&mut tx, 1, &prevouts, &self.sponsor_key)
            }
        };
        if let Err(e) = sign_res {
            self.return_utxo_best_effort(lease.sponsor_utxo);
            return Err(e);
        }

        let raw_tx_hex = hex::encode(&tx.serialize());
        let txid = tx.txid_hex();

        // 4. Broadcast via mastercoin-proxy when requested (rolls back sponsor UTXO on rejection)
        let mut broadcasted = false;
        if req.broadcast {
            let client = match self.proxy_client.as_ref() {
                Some(c) => c,
                None => {
                    self.return_utxo_best_effort(lease.sponsor_utxo);
                    return Err(
                        "broadcast requested but no upstream proxy_client configured".to_string(),
                    );
                }
            };
            match client.send_raw_transaction(&raw_tx_hex) {
                Ok(resp) if resp.status_code == 200 && !resp.body.contains("\"error\":{") => {
                    broadcasted = true;
                }
                Ok(resp) => {
                    self.return_utxo_best_effort(lease.sponsor_utxo);
                    return Err(format!(
                        "proxy rejected sponsored broadcast (HTTP {}): {}",
                        resp.status_code,
                        resp.body.trim()
                    ));
                }
                Err(e) => {
                    self.return_utxo_best_effort(lease.sponsor_utxo);
                    return Err(format!("proxy broadcast transport error: {}", e));
                }
            }
        }

        // 5. Commit lease & chain sponsor change UTXO ONLY after successful broadcast
        //    (or in explicit offline unit-test mode when self.proxy_client.is_none()).
        let change_spk = self.sponsor_change_address.script_pubkey();
        let chained = {
            let mut guard = self.lock_inner()?;
            guard
                .pool
                .commit_finalized(&lease, &tx, &change_spk, self.sponsor_kind)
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
