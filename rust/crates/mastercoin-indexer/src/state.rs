//! Deterministic Omni/Mastercoin L1 state machine (`REVIVAL-ROADMAP.md` Step 15).
//!
//! Tracks properties, balances, frozen flags, delegated issuers, and MetaDEx resting
//! orders with 128-bit integer cross-multiplication, canonical SHA-256 `state_hash()`,
//! and per-block rollback snapshots for Bitcoin reorg safety.

use std::collections::{BTreeMap, BTreeSet};

use mastercoin_wire::hash::sha256;
use mastercoin_wire::{hex, Network, OmniPayload};

use crate::parse::{decode_omni_address_bytes, ParsedOmniTx};

const MAX_INT_8_BYTES: u64 = i64::MAX as u64;
const TEST_ECOSYSTEM_BASE: u32 = 2_147_483_648; // 0x8000_0000

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertyInfo {
    pub property_id: u32,
    pub ecosystem: u8,
    pub property_type: u16,
    pub managed: bool,
    pub name: String,
    pub category: String,
    pub subcategory: String,
    pub url: String,
    pub data: String,
    pub issuer: String,
    pub delegate: Option<String>,
    pub freezing_enabled: bool,
    pub total_tokens: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetaDexOrder {
    pub txid: String,
    pub block_height: u32,
    pub seller: String,
    pub property_for_sale: u32,
    pub amount_for_sale: u64,
    pub property_desired: u32,
    pub amount_desired: u64,
    pub remaining_for_sale: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedTxResult {
    pub txid: String,
    pub block_height: u32,
    pub valid: bool,
    pub reason: Option<String>,
}

/// Full deterministic Omni L1 state snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OmniState {
    pub network: Network,
    pub tip_height: u32,
    pub tip_hash: String,
    pub next_main_property_id: u32,
    pub next_test_property_id: u32,
    pub properties: BTreeMap<u32, PropertyInfo>,
    /// Canonical sorted `(address, property_id) -> available balance (willets)`.
    pub balances: BTreeMap<(String, u32), u64>,
    /// Reserved MetaDEx escrow `(address, property_id) -> reserved willets`.
    pub reserved: BTreeMap<(String, u32), u64>,
    /// Frozen `(address, property_id)` flags.
    pub frozen: BTreeSet<(String, u32)>,
    /// Resting MetaDEx orders keyed by insertion sequence for deterministic FIFO matching.
    pub metadex_orders: BTreeMap<u64, MetaDexOrder>,
    pub next_order_seq: u64,
    pub tx_count: u64,
    pub valid_tx_count: u64,
}

impl OmniState {
    pub fn new(network: Network) -> Self {
        let mut properties = BTreeMap::new();
        properties.insert(
            1,
            PropertyInfo {
                property_id: 1,
                ecosystem: 1,
                property_type: 2,
                managed: false,
                name: "Omni".to_string(),
                category: String::new(),
                subcategory: String::new(),
                url: "https://www.omnilayer.org".to_string(),
                data: "Omni serve as the binding between Bitcoin, smart properties and contracts created on the Omni Layer.".to_string(),
                issuer: String::new(),
                delegate: None,
                freezing_enabled: false,
                total_tokens: 0,
            },
        );
        properties.insert(
            2,
            PropertyInfo {
                property_id: 2,
                ecosystem: 2,
                property_type: 2,
                managed: false,
                name: "Test Omni".to_string(),
                category: String::new(),
                subcategory: String::new(),
                url: "https://www.omnilayer.org".to_string(),
                data: "Test Omni serve as the binding between Bitcoin, smart properties and contracts created on the Omni Layer.".to_string(),
                issuer: String::new(),
                delegate: None,
                freezing_enabled: false,
                total_tokens: 0,
            },
        );

        Self {
            network,
            tip_height: 0,
            tip_hash: String::new(),
            next_main_property_id: 3,
            next_test_property_id: TEST_ECOSYSTEM_BASE + 3,
            properties,
            balances: BTreeMap::new(),
            reserved: BTreeMap::new(),
            frozen: BTreeSet::new(),
            metadex_orders: BTreeMap::new(),
            next_order_seq: 1,
            tx_count: 0,
            valid_tx_count: 0,
        }
    }

    pub fn balance_of(&self, address: &str, property_id: u32) -> u64 {
        self.balances
            .get(&(address.to_string(), property_id))
            .copied()
            .unwrap_or(0)
    }

    pub fn reserved_of(&self, address: &str, property_id: u32) -> u64 {
        self.reserved
            .get(&(address.to_string(), property_id))
            .copied()
            .unwrap_or(0)
    }

    pub fn is_frozen(&self, address: &str, property_id: u32) -> bool {
        self.frozen.contains(&(address.to_string(), property_id))
    }

    fn credit(&mut self, address: &str, property_id: u32, amount: u64) -> Result<(), String> {
        if amount == 0 {
            return Ok(());
        }
        let key = (address.to_string(), property_id);
        let cur = self.balances.get(&key).copied().unwrap_or(0);
        let next = cur
            .checked_add(amount)
            .filter(|&v| v <= MAX_INT_8_BYTES)
            .ok_or("balance overflow above MAX_INT_8_BYTES")?;
        self.balances.insert(key, next);
        Ok(())
    }

    fn debit(&mut self, address: &str, property_id: u32, amount: u64) -> Result<(), String> {
        if amount == 0 {
            return Ok(());
        }
        let key = (address.to_string(), property_id);
        let cur = self.balances.get(&key).copied().unwrap_or(0);
        if cur < amount {
            return Err(format!(
                "insufficient balance for {} on #{}: have {}, need {}",
                address, property_id, cur, amount
            ));
        }
        let next = cur - amount;
        if next == 0 {
            self.balances.remove(&key);
        } else {
            self.balances.insert(key, next);
        }
        Ok(())
    }

    fn reserve_add(&mut self, address: &str, property_id: u32, amount: u64) -> Result<(), String> {
        if amount == 0 {
            return Ok(());
        }
        let key = (address.to_string(), property_id);
        let cur = self.reserved.get(&key).copied().unwrap_or(0);
        let next = cur
            .checked_add(amount)
            .filter(|&v| v <= MAX_INT_8_BYTES)
            .ok_or("reserved overflow")?;
        self.reserved.insert(key, next);
        Ok(())
    }

    fn reserve_sub(&mut self, address: &str, property_id: u32, amount: u64) -> Result<(), String> {
        if amount == 0 {
            return Ok(());
        }
        let key = (address.to_string(), property_id);
        let cur = self.reserved.get(&key).copied().unwrap_or(0);
        if cur < amount {
            return Err("reserved underflow".to_string());
        }
        let next = cur - amount;
        if next == 0 {
            self.reserved.remove(&key);
        } else {
            self.reserved.insert(key, next);
        }
        Ok(())
    }

    fn allocate_property_id(&mut self, ecosystem: u8) -> Result<u32, String> {
        match ecosystem {
            1 => {
                let id = self.next_main_property_id;
                self.next_main_property_id = self
                    .next_main_property_id
                    .checked_add(1)
                    .ok_or("main property id overflow")?;
                Ok(id)
            }
            2 => {
                let id = self.next_test_property_id;
                self.next_test_property_id = self
                    .next_test_property_id
                    .checked_add(1)
                    .ok_or("test property id overflow")?;
                Ok(id)
            }
            other => Err(format!("invalid ecosystem {}", other)),
        }
    }

    /// Format a property balance as Omni RPC string (`"1.25000000"` if divisible, `"125"` if indivisible).
    pub fn format_balance(&self, property_id: u32, willets: u64) -> String {
        let divisible = self
            .properties
            .get(&property_id)
            .map(|p| p.property_type == 2)
            .unwrap_or(true);
        if divisible {
            format!("{}.{:08}", willets / 100_000_000, willets % 100_000_000)
        } else {
            willets.to_string()
        }
    }

    /// Deterministic SHA-256 digest over all canonical sorted balances, reserved balances,
    /// frozen flags, and property metadata.
    pub fn state_hash(&self) -> [u8; 32] {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"MSC_STATE_V1");
        buf.extend_from_slice(&self.tip_height.to_be_bytes());
        for (pid, p) in &self.properties {
            buf.extend_from_slice(&pid.to_be_bytes());
            buf.push(p.ecosystem);
            buf.extend_from_slice(&p.property_type.to_be_bytes());
            buf.push(u8::from(p.managed));
            buf.push(u8::from(p.freezing_enabled));
            buf.extend_from_slice(&p.total_tokens.to_be_bytes());
            buf.extend_from_slice(p.issuer.as_bytes());
            buf.push(0);
            if let Some(ref del) = p.delegate {
                buf.extend_from_slice(del.as_bytes());
            }
            buf.push(0);
        }
        for ((addr, pid), &bal) in &self.balances {
            buf.extend_from_slice(addr.as_bytes());
            buf.push(0);
            buf.extend_from_slice(&pid.to_be_bytes());
            buf.extend_from_slice(&bal.to_be_bytes());
        }
        for ((addr, pid), &res) in &self.reserved {
            buf.push(b'R');
            buf.extend_from_slice(addr.as_bytes());
            buf.push(0);
            buf.extend_from_slice(&pid.to_be_bytes());
            buf.extend_from_slice(&res.to_be_bytes());
        }
        for (addr, pid) in &self.frozen {
            buf.push(b'F');
            buf.extend_from_slice(addr.as_bytes());
            buf.push(0);
            buf.extend_from_slice(&pid.to_be_bytes());
        }
        sha256(&buf)
    }

    pub fn state_hash_hex(&self) -> String {
        hex::encode(&self.state_hash())
    }

    /// Apply a single parsed Omni Class C transaction at `block_height`.
    /// Invalid transactions are recorded as invalid without mutating balances/properties.
    pub fn apply_tx(&mut self, tx: &ParsedOmniTx, block_height: u32) -> IndexedTxResult {
        self.tx_count += 1;
        let snapshot = self.clone();
        match self.apply_tx_inner(tx, block_height) {
            Ok(()) => {
                self.valid_tx_count += 1;
                IndexedTxResult {
                    txid: tx.txid.clone(),
                    block_height,
                    valid: true,
                    reason: None,
                }
            }
            Err(reason) => {
                *self = snapshot;
                IndexedTxResult {
                    txid: tx.txid.clone(),
                    block_height,
                    valid: false,
                    reason: Some(reason),
                }
            }
        }
    }

    fn apply_tx_inner(&mut self, tx: &ParsedOmniTx, block_height: u32) -> Result<(), String> {
        match &tx.payload {
            OmniPayload::SimpleSend {
                property_id,
                amount,
            } => {
                if !self.properties.contains_key(property_id) {
                    return Err(format!("property #{} does not exist", property_id));
                }
                if *amount == 0 || *amount > MAX_INT_8_BYTES {
                    return Err("SimpleSend amount out of range".to_string());
                }
                if self.is_frozen(&tx.sender, *property_id) {
                    return Err("sender is frozen".to_string());
                }
                let recip = tx
                    .reference
                    .as_deref()
                    .ok_or("SimpleSend missing reference output")?;
                self.debit(&tx.sender, *property_id, *amount)?;
                self.credit(recip, *property_id, *amount)?;
                Ok(())
            }
            OmniPayload::SendAll { ecosystem } => {
                if *ecosystem != 1 && *ecosystem != 2 {
                    return Err("SendAll invalid ecosystem".to_string());
                }
                let recip = tx
                    .reference
                    .as_deref()
                    .ok_or("SendAll missing reference output")?;
                let to_move: Vec<(u32, u64)> = self
                    .balances
                    .iter()
                    .filter(|((addr, pid), &bal)| {
                        addr == &tx.sender
                            && bal > 0
                            && !self.is_frozen(addr, *pid)
                            && self
                                .properties
                                .get(pid)
                                .map(|p| p.ecosystem == *ecosystem)
                                .unwrap_or(false)
                    })
                    .map(|((_, pid), &bal)| (*pid, bal))
                    .collect();
                if to_move.is_empty() {
                    return Err("SendAll sender has no transferable balances".to_string());
                }
                for (pid, bal) in to_move {
                    self.debit(&tx.sender, pid, bal)?;
                    self.credit(recip, pid, bal)?;
                }
                Ok(())
            }
            OmniPayload::SendToMany {
                property_id,
                outputs,
            } => {
                if !self.properties.contains_key(property_id) {
                    return Err(format!("property #{} does not exist", property_id));
                }
                if outputs.is_empty() {
                    return Err("SendToMany has empty outputs".to_string());
                }
                if self.is_frozen(&tx.sender, *property_id) {
                    return Err("sender is frozen".to_string());
                }
                let mut total: u64 = 0;
                let mut resolved: Vec<(String, u64)> = Vec::with_capacity(outputs.len());
                for &(vout_idx, amt) in outputs {
                    if amt == 0 || amt > MAX_INT_8_BYTES {
                        return Err("SendToMany leg amount out of FEATURE_AMOUNTBOUNDS".to_string());
                    }
                    total = total
                        .checked_add(amt)
                        .filter(|&s| s <= MAX_INT_8_BYTES)
                        .ok_or("SendToMany total exceeds MAX_INT_8_BYTES")?;
                    let addr = tx.stm_outputs.get(&vout_idx).ok_or_else(|| {
                        format!("SendToMany vout {} is not a valid recipient output", vout_idx)
                    })?;
                    resolved.push((addr.clone(), amt));
                }
                self.debit(&tx.sender, *property_id, total)?;
                for (addr, amt) in resolved {
                    self.credit(&addr, *property_id, amt)?;
                }
                Ok(())
            }
            OmniPayload::IssuanceFixed {
                ecosystem,
                property_type,
                name,
                category,
                subcategory,
                url,
                data,
                amount,
                ..
            } => {
                if *amount == 0 || *amount > MAX_INT_8_BYTES {
                    return Err("IssuanceFixed amount out of range".to_string());
                }
                if *property_type != 1 && *property_type != 2 {
                    return Err("IssuanceFixed invalid property_type".to_string());
                }
                let pid = self.allocate_property_id(*ecosystem)?;
                self.properties.insert(
                    pid,
                    PropertyInfo {
                        property_id: pid,
                        ecosystem: *ecosystem,
                        property_type: *property_type,
                        managed: false,
                        name: name.clone(),
                        category: category.clone(),
                        subcategory: subcategory.clone(),
                        url: url.clone(),
                        data: data.clone(),
                        issuer: tx.sender.clone(),
                        delegate: None,
                        freezing_enabled: false,
                        total_tokens: *amount,
                    },
                );
                self.credit(&tx.sender, pid, *amount)?;
                Ok(())
            }
            OmniPayload::IssuanceManaged {
                ecosystem,
                property_type,
                name,
                category,
                subcategory,
                url,
                data,
                ..
            } => {
                if *property_type != 1 && *property_type != 2 {
                    return Err("IssuanceManaged invalid property_type".to_string());
                }
                let pid = self.allocate_property_id(*ecosystem)?;
                self.properties.insert(
                    pid,
                    PropertyInfo {
                        property_id: pid,
                        ecosystem: *ecosystem,
                        property_type: *property_type,
                        managed: true,
                        name: name.clone(),
                        category: category.clone(),
                        subcategory: subcategory.clone(),
                        url: url.clone(),
                        data: data.clone(),
                        issuer: tx.sender.clone(),
                        delegate: None,
                        freezing_enabled: false,
                        total_tokens: 0,
                    },
                );
                Ok(())
            }
            OmniPayload::Grant {
                property_id,
                amount,
                ..
            } => {
                if *amount == 0 || *amount > MAX_INT_8_BYTES {
                    return Err("Grant amount out of range".to_string());
                }
                let prop = self
                    .properties
                    .get_mut(property_id)
                    .ok_or_else(|| format!("property #{} does not exist", property_id))?;
                if !prop.managed {
                    return Err("Grant only valid for managed properties".to_string());
                }
                let authorized =
                    prop.issuer == tx.sender || prop.delegate.as_deref() == Some(tx.sender.as_str());
                if !authorized {
                    return Err("Grant sender is neither issuer nor delegate".to_string());
                }
                let next_total = prop
                    .total_tokens
                    .checked_add(*amount)
                    .filter(|&v| v <= MAX_INT_8_BYTES)
                    .ok_or("Grant total supply overflow")?;
                prop.total_tokens = next_total;
                let recip = tx.reference.as_deref().unwrap_or(tx.sender.as_str());
                self.credit(recip, *property_id, *amount)?;
                Ok(())
            }
            OmniPayload::Revoke {
                property_id,
                amount,
                ..
            } => {
                if *amount == 0 || *amount > MAX_INT_8_BYTES {
                    return Err("Revoke amount out of range".to_string());
                }
                let prop = self
                    .properties
                    .get(property_id)
                    .ok_or_else(|| format!("property #{} does not exist", property_id))?;
                if !prop.managed || prop.issuer != tx.sender {
                    return Err("Revoke requires managed property and issuer sender".to_string());
                }
                self.debit(&tx.sender, *property_id, *amount)?;
                let prop = self.properties.get_mut(property_id).unwrap();
                prop.total_tokens = prop.total_tokens.saturating_sub(*amount);
                Ok(())
            }
            OmniPayload::ChangeIssuer { property_id } => {
                let new_issuer = tx
                    .reference
                    .clone()
                    .ok_or("ChangeIssuer missing reference output")?;
                let prop = self
                    .properties
                    .get_mut(property_id)
                    .ok_or_else(|| format!("property #{} does not exist", property_id))?;
                if prop.issuer != tx.sender {
                    return Err("ChangeIssuer sender is not current issuer".to_string());
                }
                prop.issuer = new_issuer;
                Ok(())
            }
            OmniPayload::EnableFreezing { property_id } => {
                let prop = self
                    .properties
                    .get_mut(property_id)
                    .ok_or_else(|| format!("property #{} does not exist", property_id))?;
                if !prop.managed || prop.issuer != tx.sender {
                    return Err("EnableFreezing requires managed property issuer".to_string());
                }
                prop.freezing_enabled = true;
                Ok(())
            }
            OmniPayload::DisableFreezing { property_id } => {
                let prop = self
                    .properties
                    .get_mut(property_id)
                    .ok_or_else(|| format!("property #{} does not exist", property_id))?;
                if !prop.managed || prop.issuer != tx.sender {
                    return Err("DisableFreezing requires managed property issuer".to_string());
                }
                prop.freezing_enabled = false;
                self.frozen.retain(|(_, pid)| pid != property_id);
                Ok(())
            }
            OmniPayload::AddDelegate { property_id } => {
                let del = tx
                    .reference
                    .clone()
                    .ok_or("AddDelegate missing delegate reference output")?;
                let prop = self
                    .properties
                    .get_mut(property_id)
                    .ok_or_else(|| format!("property #{} does not exist", property_id))?;
                if !prop.managed || prop.issuer != tx.sender {
                    return Err("AddDelegate requires managed property issuer".to_string());
                }
                prop.delegate = Some(del);
                Ok(())
            }
            OmniPayload::RemoveDelegate { property_id } => {
                let del = tx
                    .reference
                    .as_deref()
                    .ok_or("RemoveDelegate missing delegate reference output")?;
                let prop = self
                    .properties
                    .get_mut(property_id)
                    .ok_or_else(|| format!("property #{} does not exist", property_id))?;
                if !prop.managed || prop.issuer != tx.sender {
                    return Err("RemoveDelegate requires managed property issuer".to_string());
                }
                if prop.delegate.as_deref() != Some(del) {
                    return Err("RemoveDelegate target is not current delegate".to_string());
                }
                prop.delegate = None;
                Ok(())
            }
            OmniPayload::FreezeTokens {
                property_id,
                address_bytes,
                ..
            } => {
                let prop = self
                    .properties
                    .get(property_id)
                    .ok_or_else(|| format!("property #{} does not exist", property_id))?;
                if !prop.managed || prop.issuer != tx.sender || !prop.freezing_enabled {
                    return Err("FreezeTokens requires managed issuer with freezing enabled".to_string());
                }
                let target = decode_omni_address_bytes(address_bytes, self.network)
                    .ok_or("FreezeTokens invalid address bytes")?
                    .encode();
                self.frozen.insert((target, *property_id));
                Ok(())
            }
            OmniPayload::UnfreezeTokens {
                property_id,
                address_bytes,
                ..
            } => {
                let prop = self
                    .properties
                    .get(property_id)
                    .ok_or_else(|| format!("property #{} does not exist", property_id))?;
                if !prop.managed || prop.issuer != tx.sender || !prop.freezing_enabled {
                    return Err("UnfreezeTokens requires managed issuer with freezing enabled".to_string());
                }
                let target = decode_omni_address_bytes(address_bytes, self.network)
                    .ok_or("UnfreezeTokens invalid address bytes")?
                    .encode();
                self.frozen.remove(&(target, *property_id));
                Ok(())
            }
            OmniPayload::MetaDexTrade {
                property_for_sale,
                amount_for_sale,
                property_desired,
                amount_desired,
            } => self.apply_metadex_trade(
                tx,
                block_height,
                *property_for_sale,
                *amount_for_sale,
                *property_desired,
                *amount_desired,
            ),
            OmniPayload::MetaDexCancelPair {
                property_for_sale,
                property_desired,
            } => {
                let to_cancel: Vec<u64> = self
                    .metadex_orders
                    .iter()
                    .filter(|(_, o)| {
                        o.seller == tx.sender
                            && o.property_for_sale == *property_for_sale
                            && o.property_desired == *property_desired
                    })
                    .map(|(&seq, _)| seq)
                    .collect();
                if to_cancel.is_empty() {
                    return Err("no matching MetaDEx orders to cancel".to_string());
                }
                for seq in to_cancel {
                    if let Some(o) = self.metadex_orders.remove(&seq) {
                        self.reserve_sub(&o.seller, o.property_for_sale, o.remaining_for_sale)?;
                        self.credit(&o.seller, o.property_for_sale, o.remaining_for_sale)?;
                    }
                }
                Ok(())
            }
            // Feature activations / alerts / AnyData do not directly mutate token balances
            OmniPayload::ActivateFeature { .. }
            | OmniPayload::DeactivateFeature { .. }
            | OmniPayload::OmniCoreAlert { .. }
            | OmniPayload::AnyData { .. } => Ok(()),
            other => Err(format!("tx type {:?} not yet indexed", other)),
        }
    }

    fn apply_metadex_trade(
        &mut self,
        tx: &ParsedOmniTx,
        block_height: u32,
        prop_sale: u32,
        amt_sale: u64,
        prop_desired: u32,
        amt_desired: u64,
    ) -> Result<(), String> {
        if prop_sale == 0 || prop_desired == 0 || prop_sale == prop_desired {
            return Err("MetaDexTrade requires distinct non-zero properties".to_string());
        }
        let p_sale = self
            .properties
            .get(&prop_sale)
            .ok_or("property_for_sale does not exist")?;
        let p_des = self
            .properties
            .get(&prop_desired)
            .ok_or("property_desired does not exist")?;
        if p_sale.ecosystem != p_des.ecosystem {
            return Err("cross-ecosystem MetaDexTrade is invalid".to_string());
        }
        if amt_sale == 0 || amt_desired == 0 || amt_sale > MAX_INT_8_BYTES || amt_desired > MAX_INT_8_BYTES {
            return Err("MetaDexTrade amounts out of range".to_string());
        }
        if self.is_frozen(&tx.sender, prop_sale) {
            return Err("MetaDexTrade seller is frozen".to_string());
        }

        // Move taker's offered tokens into MetaDEx reserve
        self.debit(&tx.sender, prop_sale, amt_sale)?;
        self.reserve_add(&tx.sender, prop_sale, amt_sale)?;

        let mut taker_remaining = amt_sale;

        // Collect counter-orders (selling prop_desired, wanting prop_sale) ordered by best price then FIFO
        let mut candidate_seqs: Vec<u64> = self
            .metadex_orders
            .iter()
            .filter(|(_, o)| {
                o.property_for_sale == prop_desired
                    && o.property_desired == prop_sale
                    && o.remaining_for_sale > 0
                    && !self.is_frozen(&o.seller, o.property_for_sale)
            })
            .map(|(&seq, _)| seq)
            .collect();

        // Sort by ascending maker price (maker.desired / maker.for_sale) using exact 128-bit cross-mult
        candidate_seqs.sort_by(|a, b| {
            let oa = &self.metadex_orders[a];
            let ob = &self.metadex_orders[b];
            let lhs = (oa.amount_desired as u128) * (ob.amount_for_sale as u128);
            let rhs = (ob.amount_desired as u128) * (oa.amount_for_sale as u128);
            lhs.cmp(&rhs).then_with(|| a.cmp(b))
        });

        for seq in candidate_seqs {
            if taker_remaining == 0 {
                break;
            }
            let maker = match self.metadex_orders.get(&seq) {
                Some(o) => o.clone(),
                None => continue,
            };
            // Price compatibility: maker_desired / maker_for_sale <= taker_for_sale / taker_desired
            let maker_ask = (maker.amount_desired as u128) * (amt_desired as u128);
            let taker_bid = (amt_sale as u128) * (maker.amount_for_sale as u128);
            if maker_ask > taker_bid {
                break;
            }

            // Fill at maker's resting price
            // max_maker_receive = floor(maker.remaining_for_sale * maker.amount_desired / maker.amount_for_sale)
            let maker_wants_for_rem =
                ((maker.remaining_for_sale as u128) * (maker.amount_desired as u128))
                    / (maker.amount_for_sale as u128);
            let (taker_gives, maker_gives) = if (taker_remaining as u128) >= maker_wants_for_rem {
                (maker_wants_for_rem as u64, maker.remaining_for_sale)
            } else {
                let m_gives = ((taker_remaining as u128) * (maker.amount_for_sale as u128))
                    / (maker.amount_desired as u128);
                (taker_remaining, m_gives as u64)
            };
            if taker_gives == 0 || maker_gives == 0 {
                continue;
            }

            // Settle atomic cross-fill
            self.reserve_sub(&tx.sender, prop_sale, taker_gives)?;
            self.credit(&maker.seller, prop_sale, taker_gives)?;
            self.reserve_sub(&maker.seller, prop_desired, maker_gives)?;
            self.credit(&tx.sender, prop_desired, maker_gives)?;

            taker_remaining -= taker_gives;
            let new_rem = maker.remaining_for_sale - maker_gives;
            if new_rem == 0 {
                self.metadex_orders.remove(&seq);
            } else if let Some(entry) = self.metadex_orders.get_mut(&seq) {
                entry.remaining_for_sale = new_rem;
            }
        }

        if taker_remaining > 0 {
            let seq = self.next_order_seq;
            self.next_order_seq += 1;
            self.metadex_orders.insert(
                seq,
                MetaDexOrder {
                    txid: tx.txid.clone(),
                    block_height,
                    seller: tx.sender.clone(),
                    property_for_sale: prop_sale,
                    amount_for_sale: amt_sale,
                    property_desired: prop_desired,
                    amount_desired: amt_desired,
                    remaining_for_sale: taker_remaining,
                },
            );
        }

        Ok(())
    }
}

/// Reorg-safe indexer wrapper maintaining a sliding window of recent block snapshots.
#[derive(Debug, Clone)]
pub struct ReorgSafeIndexer {
    pub state: OmniState,
    snapshots: BTreeMap<u32, OmniState>,
    max_reorg_depth: usize,
}

impl ReorgSafeIndexer {
    pub fn new(network: Network, max_reorg_depth: usize) -> Self {
        Self {
            state: OmniState::new(network),
            snapshots: BTreeMap::new(),
            max_reorg_depth: max_reorg_depth.max(1),
        }
    }

    /// Connect a block of parsed Omni transactions at `height` (`block_hash`).
    pub fn connect_block(
        &mut self,
        height: u32,
        block_hash: String,
        txs: &[ParsedOmniTx],
    ) -> Vec<IndexedTxResult> {
        self.snapshots.insert(height, self.state.clone());
        while self.snapshots.len() > self.max_reorg_depth {
            if let Some(&oldest) = self.snapshots.keys().next() {
                self.snapshots.remove(&oldest);
            }
        }

        let mut results = Vec::with_capacity(txs.len());
        for tx in txs {
            results.push(self.state.apply_tx(tx, height));
        }
        self.state.tip_height = height;
        self.state.tip_hash = block_hash;
        results
    }

    /// Roll back state to immediately before `height` (handling a Bitcoin chain reorg).
    pub fn rollback_to_before(&mut self, height: u32) -> Result<(), String> {
        let snap = self.snapshots.get(&height).cloned().ok_or_else(|| {
            format!(
                "no rollback snapshot available for height {} (max_reorg_depth={})",
                height, self.max_reorg_depth
            )
        })?;
        self.state = snap;
        self.snapshots.retain(|&h, _| h < height);
        Ok(())
    }
}
