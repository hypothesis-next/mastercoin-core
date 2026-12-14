//! Lease-based sponsor UTXO pool with TTL eviction, rollback, and instant mempool change chaining.

use std::collections::{HashMap, VecDeque};

use mastercoin_tx::SpendingKind;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::{hex, Address, OutPoint, Transaction};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SponsorUtxo {
    pub outpoint: OutPoint,
    pub value_sats: u64,
    pub kind: SpendingKind,
}

#[derive(Debug, Clone)]
pub struct SponsorLease {
    pub lease_id: String,
    pub sender_address: Address,
    pub sender_kind: SpendingKind,
    pub sender_value_sats: u64,
    pub property_id: u32,
    pub amount: u64,
    pub sponsor_utxo: SponsorUtxo,
    pub draft_tx: Transaction,
    pub fee_sats: u64,
    pub change_sats: u64,
    pub sponsor_cost_sats: u64,
    pub expires_at_unix: u64,
}

#[derive(Debug)]
pub struct SponsorPool {
    available: VecDeque<SponsorUtxo>,
    leases: HashMap<String, SponsorLease>,
    nonce_counter: u64,
    pub total_sponsored_txs: u64,
    pub total_sponsored_sats: u64,
}

impl SponsorPool {
    pub fn new(initial_utxos: Vec<SponsorUtxo>) -> Self {
        Self {
            available: VecDeque::from(initial_utxos),
            leases: HashMap::new(),
            nonce_counter: 0,
            total_sponsored_txs: 0,
            total_sponsored_sats: 0,
        }
    }

    pub fn add_utxo(&mut self, utxo: SponsorUtxo) {
        self.available.push_back(utxo);
    }

    pub fn available_count(&self) -> usize {
        self.available.len()
    }

    pub fn active_lease_count(&self) -> usize {
        self.leases.len()
    }

    pub fn available_sats(&self) -> u64 {
        self.available
            .iter()
            .fold(0u64, |acc, u| acc.saturating_add(u.value_sats))
    }

    /// Return `true` if any available or currently leased sponsor UTXO uses `kind`.
    pub fn has_spending_kind(&self, kind: SpendingKind) -> bool {
        self.available.iter().any(|u| u.kind == kind)
            || self.leases.values().any(|l| l.sponsor_utxo.kind == kind)
    }

    /// Return `(txid, vout)` keys for all available and currently leased sponsor UTXOs.
    pub fn all_outpoint_keys(&self) -> Vec<([u8; 32], u32)> {
        let mut out = Vec::with_capacity(self.available.len() + self.leases.len());
        for u in &self.available {
            out.push((u.outpoint.txid, u.outpoint.vout));
        }
        for l in self.leases.values() {
            out.push((l.sponsor_utxo.outpoint.txid, l.sponsor_utxo.outpoint.vout));
        }
        out
    }

    /// Return expired leases back to the available UTXO queue.
    pub fn evict_expired(&mut self, now_unix: u64) {
        let expired_ids: Vec<String> = self
            .leases
            .iter()
            .filter_map(|(id, lease)| {
                if now_unix >= lease.expires_at_unix {
                    Some(id.clone())
                } else {
                    None
                }
            })
            .collect();

        for id in expired_ids {
            if let Some(lease) = self.leases.remove(&id) {
                self.available.push_front(lease.sponsor_utxo);
            }
        }
    }

    /// Pop the next available UTXO with at least `min_sats`.
    pub fn acquire_utxo(&mut self, now_unix: u64, min_sats: u64) -> Result<SponsorUtxo, String> {
        self.evict_expired(now_unix);
        let pos = self
            .available
            .iter()
            .position(|u| u.value_sats >= min_sats)
            .ok_or_else(|| {
                format!(
                    "no available sponsor UTXO >= {} sat (available_count={}, active_leases={})",
                    min_sats,
                    self.available.len(),
                    self.leases.len()
                )
            })?;
        self.available
            .remove(pos)
            .ok_or_else(|| "sponsor UTXO pool index out of bounds".to_string())
    }

    /// Return an unused UTXO back to the pool (e.g. if draft building or policy check fails).
    pub fn return_utxo(&mut self, utxo: SponsorUtxo) {
        self.available.push_front(utxo);
    }

    /// Register a draft transaction lease and generate a deterministic collision-free lease ID.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_lease(
        &mut self,
        sender_address: Address,
        sender_kind: SpendingKind,
        sender_value_sats: u64,
        property_id: u32,
        amount: u64,
        sponsor_utxo: SponsorUtxo,
        draft_tx: Transaction,
        fee_sats: u64,
        change_sats: u64,
        sponsor_cost_sats: u64,
        expires_at_unix: u64,
    ) -> SponsorLease {
        self.nonce_counter = self.nonce_counter.wrapping_add(1);
        let mut seed = Vec::with_capacity(64);
        seed.extend_from_slice(&draft_tx.txid_bytes());
        seed.extend_from_slice(&self.nonce_counter.to_le_bytes());
        seed.extend_from_slice(&expires_at_unix.to_le_bytes());
        let digest = sha256(&seed);
        let lease_id = hex::encode(&digest[..16]);

        let lease = SponsorLease {
            lease_id: lease_id.clone(),
            sender_address,
            sender_kind,
            sender_value_sats,
            property_id,
            amount,
            sponsor_utxo,
            draft_tx,
            fee_sats,
            change_sats,
            sponsor_cost_sats,
            expires_at_unix,
        };
        self.leases.insert(lease_id, lease.clone());
        lease
    }

    /// Consume an active lease for finalization (rejecting unknown or expired leases).
    pub fn take_lease(&mut self, lease_id: &str, now_unix: u64) -> Result<SponsorLease, String> {
        self.evict_expired(now_unix);
        self.leases
            .remove(lease_id)
            .ok_or_else(|| format!("unknown or expired lease_id '{}'", lease_id))
    }

    /// Commit a finalized sponsored transaction, chaining the sponsor change output back into the pool.
    pub fn commit_finalized(
        &mut self,
        lease: &SponsorLease,
        final_tx: &Transaction,
        sponsor_change_spk: &[u8],
        change_kind: SpendingKind,
    ) -> Option<SponsorUtxo> {
        self.total_sponsored_txs = self.total_sponsored_txs.saturating_add(1);
        self.total_sponsored_sats = self.total_sponsored_sats.saturating_add(lease.sponsor_cost_sats);

        if lease.change_sats > 0 {
            let change_vout = final_tx
                .outputs
                .iter()
                .position(|o| o.value == lease.change_sats && o.script_pubkey == sponsor_change_spk)?
                as u32;
            let chained = SponsorUtxo {
                outpoint: OutPoint {
                    txid: final_tx.txid_bytes(),
                    vout: change_vout,
                },
                value_sats: lease.change_sats,
                kind: change_kind,
            };
            self.available.push_back(chained.clone());
            Some(chained)
        } else {
            None
        }
    }
}
