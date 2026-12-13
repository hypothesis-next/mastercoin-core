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
    bip143_p2wpkh_sighash, legacy_p2pkh_sighash, sign_p2pkh_input, sign_p2sh_p2wpkh_input,
    SIGHASH_ALL,
};
use mastercoin_tx::{
    build_class_c_tx, verify_ecdsa_der, BuildClassCRequest, SecretKey, SpendingKind, UtxoInput,
};
use mastercoin_wire::dust::DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB;
use mastercoin_wire::hash::hash160;
use mastercoin_wire::script::p2sh_p2wpkh_script_sig;
use mastercoin_wire::{hex, Address, Network, OmniPayload, OutPoint, Transaction};

use crate::policy::{SenderQuotaTracker, SponsorPolicy};
use crate::pool::{SponsorPool, SponsorUtxo};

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
        let pubkey = sponsor_key.compressed_pubkey();
        let sponsor_change_address = match sponsor_kind {
            SpendingKind::P2pkh => Address::p2pkh_from_pubkey(&pubkey, network),
            SpendingKind::P2shP2wpkh => Address::p2sh_p2wpkh_from_pubkey(&pubkey, network),
        };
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

    pub fn pool_snapshot(&self) -> (usize, usize, u64, u64, u64) {
        let mut guard = self.inner.lock().unwrap();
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
        let mut guard = self.inner.lock().unwrap();
        guard.pool.add_utxo(utxo);
    }

    /// Phase 1: Validate policy, lease a sponsor UTXO, and return an unsigned Class C draft.
    pub fn prepare(&self, req: &PrepareRequest, now_unix: u64) -> Result<PrepareResponse, String> {
        if !self.policy.is_property_allowed(req.property_id) {
            return Err(format!(
                "property {} is not whitelisted for gasless fee sponsorship",
                req.property_id
            ));
        }
        if req.amount == 0 {
            return Err("amount must be > 0".to_string());
        }

        let sender_addr = Address::parse(&req.sender_address)
            .map_err(|e| format!("invalid sender_address: {}", e))?;
        let recipient_addr = Address::parse(&req.recipient_address)
            .map_err(|e| format!("invalid recipient_address: {}", e))?;
        let relay_is_main = self.network == Network::Mainnet;
        if (sender_addr.network == Network::Mainnet) != relay_is_main
            || (recipient_addr.network == Network::Mainnet) != relay_is_main
        {
            return Err("sender and recipient addresses must match relay network".to_string());
        }

        let sender_outpoint = OutPoint::from_display_hex(&req.sender_txid, req.sender_vout)
            .map_err(|e| format!("invalid sender outpoint: {}", e))?;

        let mut guard = self.inner.lock().unwrap();
        guard.quotas.check_and_record(
            &req.sender_address,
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

        let expires_at_unix = now_unix + self.policy.lease_ttl_secs;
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

    /// Phase 2: Verify untouched skeleton + user's ECDSA signature on `vin[0]`, co-sign `vin[1]`,
    /// chain sponsor change output, and optionally broadcast through `mastercoin-proxy`.
    pub fn finalize(
        &self,
        req: &FinalizeRequest,
        now_unix: u64,
    ) -> Result<FinalizeResponse, String> {
        let raw_bytes = hex::decode(&req.user_signed_tx_hex)
            .map_err(|e| format!("invalid user_signed_tx_hex: {}", e))?;
        let mut tx = Transaction::deserialize(&raw_bytes)
            .map_err(|e| format!("failed to deserialize user_signed_tx: {}", e))?;

        let lease = {
            let mut guard = self.inner.lock().unwrap();
            guard.pool.take_lease(&req.lease_id, now_unix)?
        };

        // 1. Strict skeleton & output equality check (anti-tamper)
        if let Err(e) = verify_unchanged_skeleton(&lease.draft_tx, &tx) {
            let mut guard = self.inner.lock().unwrap();
            guard.pool.return_utxo(lease.sponsor_utxo);
            return Err(e);
        }

        // 2. Cryptographic verification of user's signature on vin[0]
        if let Err(e) = verify_user_vin0_signature(
            &tx,
            &lease.sender_address,
            lease.sender_kind,
            lease.sender_value_sats,
        ) {
            let mut guard = self.inner.lock().unwrap();
            guard.pool.return_utxo(lease.sponsor_utxo);
            return Err(e);
        }

        // 3. Co-sign vin[1] with sponsor key
        let sign_res = match lease.sponsor_utxo.kind {
            SpendingKind::P2pkh => sign_p2pkh_input(&mut tx, 1, &self.sponsor_key),
            SpendingKind::P2shP2wpkh => {
                sign_p2sh_p2wpkh_input(&mut tx, 1, lease.sponsor_utxo.value_sats, &self.sponsor_key)
            }
        };
        if let Err(e) = sign_res {
            let mut guard = self.inner.lock().unwrap();
            guard.pool.return_utxo(lease.sponsor_utxo);
            return Err(e);
        }

        let raw_tx_hex = hex::encode(&tx.serialize());
        let txid = tx.txid_hex();

        // 4. Optional broadcast via mastercoin-proxy (rolls back sponsor UTXO on rejection)
        let mut broadcasted = false;
        if req.broadcast {
            let client = self
                .proxy_client
                .as_ref()
                .ok_or_else(|| "broadcast requested but no upstream proxy_client configured".to_string())?;
            match client.send_raw_transaction(&raw_tx_hex) {
                Ok(resp) if resp.status_code == 200 && !resp.body.contains("\"error\":{") => {
                    broadcasted = true;
                }
                Ok(resp) => {
                    let mut guard = self.inner.lock().unwrap();
                    guard.pool.return_utxo(lease.sponsor_utxo);
                    return Err(format!(
                        "proxy rejected sponsored broadcast (HTTP {}): {}",
                        resp.status_code,
                        resp.body.trim()
                    ));
                }
                Err(e) => {
                    let mut guard = self.inner.lock().unwrap();
                    guard.pool.return_utxo(lease.sponsor_utxo);
                    return Err(format!("proxy broadcast transport error: {}", e));
                }
            }
        }

        // 5. Commit lease & chain sponsor change UTXO immediately for next gasless user
        let change_spk = self.sponsor_change_address.script_pubkey();
        let chained = {
            let mut guard = self.inner.lock().unwrap();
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
    let inp = &tx.inputs[0];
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
            if *sig_with_ht.last().unwrap() != SIGHASH_ALL as u8 {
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
            if sig_with_ht.is_empty() || *sig_with_ht.last().unwrap() != SIGHASH_ALL as u8 {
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
    }
}
