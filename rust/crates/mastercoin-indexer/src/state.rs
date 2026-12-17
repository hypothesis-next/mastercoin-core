//! Deterministic Omni/Mastercoin L1 state machine (`REVIVAL-ROADMAP.md` Step 15).
//!
//! Tracks properties, balances, frozen flags, delegated issuers, and MetaDEx resting
//! orders with 128-bit integer cross-multiplication, canonical SHA-256 `state_hash()`,
//! and per-block rollback snapshots for Bitcoin reorg safety.

use std::collections::{BTreeMap, BTreeSet};

use mastercoin_wire::hash::sha256;
use mastercoin_wire::{hex, BondWithdrawAction, Network, OmniPayload, PegConfig, PegMode};

use crate::parse::{decode_omni_address_bytes, ParsedOmniTx};
use crate::pq_recovery::PqRecoveryState;
use crate::voting::VotingState;

const MAX_INT_8_BYTES: u64 = i64::MAX as u64;
const TEST_ECOSYSTEM_BASE: u32 = 2_147_483_648; // 0x8000_0000
pub const PROPERTY_TYPE_NONFUNGIBLE: u16 = 5;

/// Maximum inclusive block span (`lastblock - firstblock + 1`) served by a single
/// `omni_listblockstransactions` call. Cheap first guard while staying far above
/// legitimate UI/poller windows; `omnicored` has no equivalent guard (unbounded
/// LevelDB scan), so oversized ranges fail closed with `-8`. A block count alone
/// cannot bound response bytes (per-block tx density varies), so
/// [`MAX_LIST_BLOCK_TXS_RESPONSE_BYTES`] is the hard guarantee.
pub const MAX_LIST_BLOCK_TXS_RANGE: u32 = 10_000;

/// Maximum serialized JSON-RPC response body, envelope (`{"result":...,"id":...}`)
/// included, served by a single `omni_listblockstransactions` call: 7 MiB.
/// Stays 1 MiB below the public proxy's default `--max-response-bytes 8388608`
/// (`mastercoin-proxy` `LimitsConfig::default`), leaving room for proxy/HTTP
/// framing. Ranges whose txid array would exceed this budget fail closed with
/// `-8` telling the caller to use a smaller range; replies are never truncated.
pub const MAX_LIST_BLOCK_TXS_RESPONSE_BYTES: usize = 7 * 1024 * 1024;

/// Same body budget for one `omni_getallbalancesforid` reply. A holder list that
/// does not fit fails closed with `-8` telling the caller to page.
pub const MAX_HOLDER_LIST_RESPONSE_BYTES: usize = MAX_LIST_BLOCK_TXS_RESPONSE_BYTES;

/// Maximum `count` for one page of `omni_getallbalancesforid`. The byte budget
/// still applies to every page.
pub const MAX_HOLDER_LIST_COUNT: u32 = 10_000;

/// `mastercoin-proxy` default response cap that indexer replies must stay under.
pub const PROXY_DEFAULT_MAX_RESPONSE_BYTES: usize = 8_388_608;

const _: () = assert!(MAX_LIST_BLOCK_TXS_RESPONSE_BYTES < PROXY_DEFAULT_MAX_RESPONSE_BYTES);

/// Maximum `count` served by a single `omni_getaddresstxhistory` call. Bounds the
/// worst-case response (one full transaction object per entry) well under the 1 MiB
/// HTTP body cap; `omnicored` has no equivalent guard (unbounded address-index scan),
/// so oversized counts fail closed with `-8`.
pub const MAX_ADDRESS_TX_HISTORY_COUNT: u32 = 1_000;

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
pub struct CrowdsaleInfo {
    pub property_id: u32,
    pub ecosystem: u8,
    pub issuer: String,
    pub property_id_desired: u32,
    pub amount_per_unit: u64,
    pub deadline: u64,
    pub early_bonus: u8,
    pub issuer_percentage: u8,
    pub active: bool,
    /// Cumulative tokens credited to investors (for `GetMissedIssuerBonus`, `sp.cpp:200-235`).
    pub user_created: u64,
    /// Cumulative tokens already credited to the issuer across purchases.
    pub issuer_created: u64,
}

/// Contiguous inclusive range `[start..=end]` of non-fungible tokens (property_type == 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonFungibleRange {
    pub start: u64,
    pub end: u64,
    pub owner: String,
    pub issuer_data: String,
    pub holder_data: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingBondWithdraw {
    pub amount: u64,
    pub request_height: u32,
    pub execute_after_height: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleAttestation {
    pub price: u64,
    pub backed_supply: u64,
    pub height: u32,
}

/// Indexed pegged-currency state for Type 54-pegged and Types 57–62 (`PEG-DESIGN.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PegState {
    pub config: PegConfig,
    pub bond_reserve: u64,
    pub pending_withdraw: Option<PendingBondWithdraw>,
    pub pending_redemptions: BTreeMap<String, u64>,
    pub oracle_attestations: BTreeMap<String, OracleAttestation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedTxResult {
    pub txid: String,
    pub block_height: u32,
    pub valid: bool,
    pub reason: Option<String>,
}

/// Recorded per-transaction metadata for `omni_gettransaction`, `omni_getpayload`,
/// `omni_listblocktransactions`, and `omni_getaddresstxhistory`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedTxRecord {
    pub txid: String,
    pub sending_address: String,
    pub reference_address: Option<String>,
    pub version: u16,
    pub type_int: u16,
    pub type_name: String,
    pub property_id: Option<u32>,
    pub divisible: Option<bool>,
    pub amount_willets: Option<u64>,
    pub valid: bool,
    pub invalid_reason: Option<String>,
    pub block_height: u32,
    pub position_in_block: usize,
    /// Raw on-chain Omni payload bytes as lowercase hex for `omni_getpayload`
    /// (without the 4-byte `"omni"` Class C marker), matching `omnicored`.
    pub payload_hex: String,
}

impl IndexedTxRecord {
    /// Payload size in bytes, matching `omnicored` `CMPTransaction::getPayloadSize`.
    pub fn payload_size(&self) -> usize {
        self.payload_hex.len() / 2
    }
}

/// Full deterministic Omni L1 state snapshot.
#[derive(Debug, Clone)]
pub struct OmniState {
    pub network: Network,
    pub tip_height: u32,
    pub tip_hash: String,
    pub next_main_property_id: u32,
    pub next_test_property_id: u32,
    pub properties: BTreeMap<u32, PropertyInfo>,
    /// Active & closed variable-issuance crowdsales keyed by property_id.
    pub crowdsales: BTreeMap<u32, CrowdsaleInfo>,
    /// Canonical sorted `(address, property_id) -> available balance (willets)`.
    pub balances: BTreeMap<(String, u32), u64>,
    /// Reserved MetaDEx / redemption escrow `(address, property_id) -> reserved willets`.
    pub reserved: BTreeMap<(String, u32), u64>,
    /// Frozen `(address, property_id)` flags.
    pub frozen: BTreeSet<(String, u32)>,
    /// Resting MetaDEx orders keyed by insertion sequence for deterministic FIFO matching.
    pub metadex_orders: BTreeMap<u64, MetaDexOrder>,
    /// Non-fungible token ownership & metadata ranges keyed by property_id (sorted, non-overlapping).
    pub nft_ranges: BTreeMap<u32, Vec<NonFungibleRange>>,
    /// Pegged-currency state keyed by property_id (Types 54-pegged, 57–62).
    pub pegs: BTreeMap<u32, PegState>,
    pub next_order_seq: u64,
    pub tx_count: u64,
    pub valid_tx_count: u64,
    /// Query-index transaction history keyed by txid (excluded from consensus `state_hash`).
    pub tx_history: BTreeMap<String, IndexedTxRecord>,
    /// Query-index list of indexed Omni txids per block height (excluded from consensus `state_hash`).
    pub block_txs: BTreeMap<u32, Vec<String>>,
    /// Query-index list of indexed Omni txids per address, where the address is the
    /// sender, the reference recipient, or a SendToMany leg recipient named by the
    /// payload's outputs, in ascending `(block_height, position_in_block)` order
    /// (excluded from consensus `state_hash`). A transaction touching one address in
    /// several roles appears once. Unwound automatically on reorg via the
    /// `ReorgSafeIndexer` whole-state snapshots; reset to empty by snapshot restore
    /// (like `tx_history` / `block_txs`) since snapshots persist consensus state only.
    pub address_txs: BTreeMap<String, Vec<String>>,
    /// Lowest block height from which the query indexes (`tx_history`, `block_txs`,
    /// `address_txs`) are complete: every Omni transaction in blocks
    /// `query_indexed_from_height..=tip_height` is indexed, and none below it is
    /// guaranteed to be (excluded from consensus `state_hash` and `PartialEq`, like
    /// the indexes it describes). `0` for a genesis sync; the configured start
    /// height for a partial `--from-height > 1` sync; `tip_height + 1` after a
    /// snapshot restore (snapshots persist consensus state only, so the indexes
    /// restart empty and first cover the next block indexed). Not persisted in
    /// snapshot files: `from_snapshot_bytes` re-derives it from `tip_height`, so
    /// re-saving and re-loading a snapshot correctly advances it without a
    /// snapshot-format change. History RPCs fail closed (`-8`) for ranges that
    /// reach below it instead of silently returning a partial result.
    pub query_indexed_from_height: u32,
    /// Tier 1 zero-consensus DAC voting query index (excluded from consensus `state_hash`).
    pub voting: VotingState,
    /// L1 `MCQR` v1 quantum-emergency recovery query index (excluded from consensus `state_hash`).
    pub pq_recovery: PqRecoveryState,
}

impl PartialEq for OmniState {
    fn eq(&self, other: &Self) -> bool {
        self.network == other.network
            && self.tip_height == other.tip_height
            && self.tip_hash == other.tip_hash
            && self.next_main_property_id == other.next_main_property_id
            && self.next_test_property_id == other.next_test_property_id
            && self.properties == other.properties
            && self.crowdsales == other.crowdsales
            && self.balances == other.balances
            && self.reserved == other.reserved
            && self.frozen == other.frozen
            && self.metadex_orders == other.metadex_orders
            && self.nft_ranges == other.nft_ranges
            && self.pegs == other.pegs
            && self.next_order_seq == other.next_order_seq
            && self.tx_count == other.tx_count
            && self.valid_tx_count == other.valid_tx_count
    }
}

impl Eq for OmniState {}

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
            crowdsales: BTreeMap::new(),
            balances: BTreeMap::new(),
            reserved: BTreeMap::new(),
            frozen: BTreeSet::new(),
            metadex_orders: BTreeMap::new(),
            nft_ranges: BTreeMap::new(),
            pegs: BTreeMap::new(),
            next_order_seq: 1,
            tx_count: 0,
            valid_tx_count: 0,
            tx_history: BTreeMap::new(),
            block_txs: BTreeMap::new(),
            address_txs: BTreeMap::new(),
            query_indexed_from_height: 0,
            voting: VotingState::new(),
            pq_recovery: PqRecoveryState::new(),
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

    /// Whether the query indexes are complete for every height `>= first_height`
    /// (i.e. a history query starting at `first_height` cannot silently miss
    /// transactions). Always `true` for a genesis sync (`query_indexed_from_height == 0`).
    pub fn query_index_covers(&self, first_height: u32) -> bool {
        first_height >= self.query_indexed_from_height
    }

    /// Collect indexed Omni txids over the inclusive height range `[first..=last]` in
    /// ascending `(block_height, position_in_block)` order for `omni_listblockstransactions`.
    /// Heights with no indexed Omni transactions contribute nothing. Callers must validate
    /// `first <= last` and the `MAX_LIST_BLOCK_TXS_RANGE` span beforehand.
    /// Note: `omnicored` returns this set hash-sorted (`std::set<uint256>` in `rpc.cpp`);
    /// the indexer returns deterministic block order instead, matching the singular
    /// `omni_listblocktransactions` per-block order.
    pub fn list_block_range_txs(&self, first: u32, last: u32) -> Vec<String> {
        self.list_block_range_txids(first, last).cloned().collect()
    }

    /// Lazy form of [`Self::list_block_range_txs`]: yields txids in the same
    /// ascending order without cloning the whole range, so callers enforcing
    /// [`MAX_LIST_BLOCK_TXS_RESPONSE_BYTES`] can stop at the byte budget
    /// instead of materializing an over-budget reply first.
    pub fn list_block_range_txids(
        &self,
        first: u32,
        last: u32,
    ) -> impl Iterator<Item = &String> + '_ {
        self.block_txs
            .range(first..=last)
            .flat_map(|(_, txs)| txs.iter())
    }

    /// Yield indexed Omni transaction records involving `address` (as sender,
    /// reference recipient, or SendToMany leg recipient) over the inclusive height
    /// range `[start..=end]`, most recent first, for `omni_getaddresstxhistory`.
    /// Both valid and invalid indexed transactions are included (matching
    /// `omni_gettransaction`). Callers must validate `start <= end` beforehand.
    /// The iterator is lazy so callers can `skip`/`take` without walking the whole
    /// history. Note: `omnicored` builds this RPC on the full Bitcoin address
    /// index, so it also returns e.g. send-to-owners receipts where the address is
    /// neither sender, reference, nor SendToMany recipient; the indexer covers only
    /// the roles recorded in `address_txs`.
    pub fn address_tx_history(
        &self,
        address: &str,
        start: u32,
        end: u32,
    ) -> impl Iterator<Item = &IndexedTxRecord> + '_ {
        self.address_txs
            .get(address)
            .into_iter()
            .flat_map(|txids| txids.iter().rev())
            .filter_map(|txid| self.tx_history.get(txid))
            .filter(move |rec| rec.block_height >= start && rec.block_height <= end)
    }

    /// Yield, in ascending address order, every address with a non-zero balance or
    /// reserved amount of `property_id`. With `after`, only addresses sorting
    /// strictly after it; `after` need not be a holder itself. Lazy, so callers can
    /// stop at a page or at [`MAX_HOLDER_LIST_RESPONSE_BYTES`].
    pub fn property_holders<'a>(
        &'a self,
        property_id: u32,
        after: Option<&str>,
    ) -> impl Iterator<Item = &'a str> + 'a {
        use std::ops::Bound;
        // `u32::MAX` sorts after every other entry of `after` itself.
        let start = match after {
            Some(a) => Bound::Excluded((a.to_string(), u32::MAX)),
            None => Bound::Unbounded,
        };
        let holders = |map: &'a BTreeMap<(String, u32), u64>| {
            map.range((start.clone(), Bound::Unbounded))
                .filter(move |((_, pid), v)| *pid == property_id && **v > 0)
                .map(|((addr, _), _)| addr.as_str())
                .peekable()
        };
        let mut balances = holders(&self.balances);
        let mut reserved = holders(&self.reserved);
        // Merge the two sorted streams, yielding an address in both only once.
        std::iter::from_fn(move || match (balances.peek(), reserved.peek()) {
            (Some(b), Some(r)) if b == r => {
                reserved.next();
                balances.next()
            }
            (Some(b), Some(r)) if b > r => reserved.next(),
            (Some(_), _) => balances.next(),
            (None, _) => reserved.next(),
        })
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
        for (pid, cs) in &self.crowdsales {
            buf.push(b'C');
            buf.extend_from_slice(&pid.to_be_bytes());
            buf.push(cs.ecosystem);
            buf.extend_from_slice(&cs.property_id_desired.to_be_bytes());
            buf.extend_from_slice(&cs.amount_per_unit.to_be_bytes());
            buf.extend_from_slice(&cs.deadline.to_be_bytes());
            buf.push(cs.early_bonus);
            buf.push(cs.issuer_percentage);
            buf.push(u8::from(cs.active));
            buf.extend_from_slice(&cs.user_created.to_be_bytes());
            buf.extend_from_slice(&cs.issuer_created.to_be_bytes());
            buf.extend_from_slice(cs.issuer.as_bytes());
            buf.push(0);
        }
        for (pid, ranges) in &self.nft_ranges {
            for r in ranges {
                buf.push(b'N');
                buf.extend_from_slice(&pid.to_be_bytes());
                buf.extend_from_slice(&r.start.to_be_bytes());
                buf.extend_from_slice(&r.end.to_be_bytes());
                buf.extend_from_slice(r.owner.as_bytes());
                buf.push(0);
                buf.extend_from_slice(r.issuer_data.as_bytes());
                buf.push(0);
                buf.extend_from_slice(r.holder_data.as_bytes());
                buf.push(0);
            }
        }
        for (pid, peg) in &self.pegs {
            buf.push(b'P');
            buf.extend_from_slice(&pid.to_be_bytes());
            peg.config.encode_into(&mut buf);
            buf.extend_from_slice(&peg.bond_reserve.to_be_bytes());
            if let Some(ref pw) = peg.pending_withdraw {
                buf.push(1);
                buf.extend_from_slice(&pw.amount.to_be_bytes());
                buf.extend_from_slice(&pw.request_height.to_be_bytes());
                buf.extend_from_slice(&pw.execute_after_height.to_be_bytes());
            } else {
                buf.push(0);
            }
            for (addr, &amt) in &peg.pending_redemptions {
                buf.push(b'D');
                buf.extend_from_slice(addr.as_bytes());
                buf.push(0);
                buf.extend_from_slice(&amt.to_be_bytes());
            }
            for (oracle, att) in &peg.oracle_attestations {
                buf.push(b'O');
                buf.extend_from_slice(oracle.as_bytes());
                buf.push(0);
                buf.extend_from_slice(&att.price.to_be_bytes());
                buf.extend_from_slice(&att.backed_supply.to_be_bytes());
                buf.extend_from_slice(&att.height.to_be_bytes());
            }
        }
        sha256(&buf)
    }

    pub fn state_hash_hex(&self) -> String {
        hex::encode(&self.state_hash())
    }

    /// Apply a single parsed Omni Class C transaction at `block_height`.
    /// Invalid transactions are recorded as invalid without mutating balances/properties.
    pub fn apply_tx(&mut self, tx: &ParsedOmniTx, block_height: u32) -> IndexedTxResult {
        self.apply_tx_at(tx, block_height, 0)
    }

    /// Apply a single parsed Omni transaction at `(block_height, block_time)`.
    /// Passing the real Bitcoin block timestamp enables exact crowdsale early-bird bonus
    /// and deadline parity with `omnicored`'s `calculateFundraiser`.
    pub fn apply_tx_at(
        &mut self,
        tx: &ParsedOmniTx,
        block_height: u32,
        block_time: u64,
    ) -> IndexedTxResult {
        self.tx_count += 1;
        // Move ephemeral query-index maps out before cloning consensus state so apply_tx stays O(1).
        let mut tx_history = std::mem::take(&mut self.tx_history);
        let mut block_txs = std::mem::take(&mut self.block_txs);
        let mut address_txs = std::mem::take(&mut self.address_txs);
        let mut voting = std::mem::take(&mut self.voting);
        let mut pq_recovery = std::mem::take(&mut self.pq_recovery);
        let prev_main_id = self.next_main_property_id;
        let prev_test_id = self.next_test_property_id;

        let snapshot = self.clone();
        let (valid, reason, prev_snapshot) =
            match self.apply_tx_inner(tx, block_height, block_time) {
            Ok(()) => {
                self.valid_tx_count += 1;
                (true, None, Some(snapshot))
            }
            Err(r) => {
                *self = snapshot;
                (false, Some(r), None)
            }
        };

        let (version, type_int, type_name, mut property_id, amount_willets) =
            describe_payload(&tx.payload);
        if valid && property_id.is_none() {
            if self.next_main_property_id > prev_main_id {
                property_id = Some(prev_main_id);
            } else if self.next_test_property_id > prev_test_id {
                property_id = Some(prev_test_id);
            }
        }
        let divisible = property_id
            .and_then(|pid| self.properties.get(&pid))
            .map(|p| p.property_type == 2);

        let block_list = block_txs.entry(block_height).or_default();
        let position_in_block = block_list.len();
        block_list.push(tx.txid.clone());
        if let Some(prev) = prev_snapshot.as_ref() {
            voting.record_tx_deltas(
                block_height,
                &prev.properties,
                &self.properties,
                &prev.balances,
                &self.balances,
                &prev.reserved,
                &self.reserved,
                &prev.frozen,
                &self.frozen,
            );
            if matches!(tx.payload, OmniPayload::AnyData { .. }) {
                voting.process_anydata(
                    &tx.txid,
                    &tx.sender,
                    &tx.payload,
                    block_height,
                    position_in_block,
                );
                pq_recovery.process_anydata(
                    &tx.txid,
                    &tx.sender,
                    &tx.payload,
                    block_height,
                    position_in_block,
                );
            }
        }
        // Raw on-chain payload bytes for `omni_getpayload`, matching `omnicored`
        // (`rpc.cpp` returns the Class C bytes verbatim; decode+re-encode would e.g.
        // append `sub_action` to version 0 DEx sells and drop trailing bytes).
        let payload_hex = hex::encode(&tx.raw_payload);
        tx_history.insert(
            tx.txid.clone(),
            IndexedTxRecord {
                txid: tx.txid.clone(),
                sending_address: tx.sender.clone(),
                reference_address: tx.reference.clone(),
                version,
                type_int,
                type_name: type_name.to_string(),
                property_id,
                divisible,
                amount_willets,
                valid,
                invalid_reason: reason.clone(),
                block_height,
                position_in_block,
                payload_hex,
            },
        );
        // Secondary address index for `omni_getaddresstxhistory`: sender plus
        // reference recipient (deduplicated when identical), valid or invalid.
        address_txs
            .entry(tx.sender.clone())
            .or_default()
            .push(tx.txid.clone());
        if let Some(ref reference) = tx.reference {
            if reference != &tx.sender {
                address_txs
                    .entry(reference.clone())
                    .or_default()
                    .push(tx.txid.clone());
            }
        }
        // For Type 7 SendToMany, also index each leg recipient named by the
        // payload's outputs, deduplicated so one address never holds the same txid
        // twice (a leg may equal the sender or reference, or share an address with
        // another leg). Index lists are append-only in block order, so the txid can
        // only repeat at the tail.
        if let OmniPayload::SendToMany { outputs, .. } = &tx.payload {
            for (vout_idx, _) in outputs {
                let Some(addr) = tx.stm_outputs.get(vout_idx) else {
                    continue;
                };
                if addr == &tx.sender || Some(addr) == tx.reference.as_ref() {
                    continue;
                }
                let list: &mut Vec<String> = address_txs.entry(addr.clone()).or_default();
                if list.last() != Some(&tx.txid) {
                    list.push(tx.txid.clone());
                }
            }
        }
        self.tx_history = tx_history;
        self.block_txs = block_txs;
        self.address_txs = address_txs;
        self.voting = voting;
        self.pq_recovery = pq_recovery;

        IndexedTxResult {
            txid: tx.txid.clone(),
            block_height,
            valid,
            reason,
        }
    }

    fn apply_tx_inner(
        &mut self,
        tx: &ParsedOmniTx,
        block_height: u32,
        block_time: u64,
    ) -> Result<(), String> {
        match &tx.payload {
            OmniPayload::SimpleSend {
                property_id,
                amount,
            } => {
                let prop = self
                    .properties
                    .get(property_id)
                    .ok_or_else(|| format!("property #{} does not exist", property_id))?;
                if prop.property_type == PROPERTY_TYPE_NONFUNGIBLE {
                    return Err("SimpleSend is invalid for non-fungible properties".to_string());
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
                // Passive crowdsale participation (`logicHelper_CrowdsaleParticipation` in tx.cpp):
                // if recipient runs an active crowdsale accepting `property_id`, mint investor + issuer tokens.
                self.apply_crowdsale_participation(
                    &tx.sender,
                    recip,
                    *property_id,
                    *amount,
                    block_time,
                );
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
                                .map(|p| {
                                    p.ecosystem == *ecosystem
                                        && p.property_type != PROPERTY_TYPE_NONFUNGIBLE
                                })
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
                let prop = self
                    .properties
                    .get(property_id)
                    .ok_or_else(|| format!("property #{} does not exist", property_id))?;
                if prop.property_type == PROPERTY_TYPE_NONFUNGIBLE {
                    return Err("SendToMany is invalid for non-fungible properties".to_string());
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
                if *property_type != 1
                    && *property_type != 2
                    && *property_type != PROPERTY_TYPE_NONFUNGIBLE
                {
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
                info,
            } => {
                if *amount == 0 || *amount > MAX_INT_8_BYTES {
                    return Err("Grant amount out of range".to_string());
                }
                if self.pegs.contains_key(property_id) {
                    return Err("pegged properties must mint via IssueAgainstBond (Type 58)".to_string());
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
                let prev_total = prop.total_tokens;
                let next_total = prev_total
                    .checked_add(*amount)
                    .filter(|&v| v <= MAX_INT_8_BYTES)
                    .ok_or("Grant total supply overflow")?;
                let is_nft = prop.property_type == PROPERTY_TYPE_NONFUNGIBLE;
                prop.total_tokens = next_total;
                let recip = tx.reference.as_deref().unwrap_or(tx.sender.as_str());
                if is_nft {
                    let ranges = self.nft_ranges.entry(*property_id).or_default();
                    let new_start = prev_total + 1;
                    if let Some(last) = ranges.last_mut() {
                        if last.end.checked_add(1) == Some(new_start)
                            && last.owner == recip
                            && last.issuer_data == *info
                            && last.holder_data.is_empty()
                        {
                            last.end = next_total;
                        } else {
                            ranges.push(NonFungibleRange {
                                start: new_start,
                                end: next_total,
                                owner: recip.to_string(),
                                issuer_data: info.clone(),
                                holder_data: String::new(),
                            });
                        }
                    } else {
                        ranges.push(NonFungibleRange {
                            start: new_start,
                            end: next_total,
                            owner: recip.to_string(),
                            issuer_data: info.clone(),
                            holder_data: String::new(),
                        });
                    }
                }
                self.credit(recip, *property_id, *amount)?;
                // `src/omnicore/tx.cpp:2533-2536` + `rules.cpp:266,322,433`:
                // While `FEATURE_GRANTEFFECTS` is not activated, Grant triggers passive crowdsale
                // participation (`GRANTEFFECTS_FEATURE_BLOCK`: mainnet 394500, testnet 0, regtest never).
                let grant_effects_disabled = match self.network {
                    Network::Mainnet => block_height >= 394_500,
                    Network::Testnet => true,
                    Network::Regtest => false,
                };
                if !grant_effects_disabled && !is_nft {
                    self.apply_crowdsale_participation(
                        &tx.sender,
                        recip,
                        *property_id,
                        *amount,
                        block_time,
                    );
                }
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
                if prop.property_type == PROPERTY_TYPE_NONFUNGIBLE {
                    return Err("Revoke is invalid for non-fungible properties".to_string());
                }
                if !prop.managed || prop.issuer != tx.sender {
                    return Err("Revoke requires managed property and issuer sender".to_string());
                }
                self.debit(&tx.sender, *property_id, *amount)?;
                let prop = self.properties.get_mut(property_id).unwrap();
                prop.total_tokens = prop.total_tokens.saturating_sub(*amount);
                Ok(())
            }
            OmniPayload::ChangeIssuer { property_id } => {
                if self.pegs.contains_key(property_id) {
                    return Err("ChangeIssuer is prohibited on pegged properties".to_string());
                }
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
                if self.pegs.contains_key(property_id) {
                    return Err("EnableFreezing is prohibited on pegged properties".to_string());
                }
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
                if self.pegs.contains_key(property_id) {
                    return Err("DisableFreezing is prohibited on pegged properties".to_string());
                }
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
                if self.pegs.contains_key(property_id) {
                    return Err("AddDelegate is prohibited on pegged properties".to_string());
                }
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
                if self.pegs.contains_key(property_id) {
                    return Err("RemoveDelegate is prohibited on pegged properties".to_string());
                }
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
            OmniPayload::SendToOwners {
                property_id,
                amount,
                distribution_property,
            } => {
                if *amount == 0 || *amount > MAX_INT_8_BYTES {
                    return Err("SendToOwners amount out of range".to_string());
                }
                let p_send = self
                    .properties
                    .get(property_id)
                    .ok_or_else(|| format!("property #{} does not exist", property_id))?;
                let p_dist = self
                    .properties
                    .get(distribution_property)
                    .ok_or_else(|| {
                        format!("distribution property #{} does not exist", distribution_property)
                    })?;
                if p_send.property_type == PROPERTY_TYPE_NONFUNGIBLE
                    || p_dist.property_type == PROPERTY_TYPE_NONFUNGIBLE
                {
                    return Err("SendToOwners is invalid for non-fungible properties".to_string());
                }
                if p_send.ecosystem != p_dist.ecosystem {
                    return Err("SendToOwners cross-ecosystem distribution is invalid".to_string());
                }
                let fee_property: u32 = if p_send.ecosystem == 2 { 2 } else { 1 };
                if self.is_frozen(&tx.sender, *property_id) {
                    return Err("SendToOwners sender is frozen".to_string());
                }
                // Aggregate eligible holdings (available + MetaDEx reserved, excluding sender;
                // matches src/omnicore/sto.cpp:50-66).
                let mut eligible_map: BTreeMap<String, u64> = BTreeMap::new();
                for ((addr, pid), &bal) in &self.balances {
                    if pid == distribution_property && bal > 0 && addr != &tx.sender {
                        let e = eligible_map.entry(addr.clone()).or_insert(0);
                        *e = e.checked_add(bal).ok_or("SendToOwners holder balance overflow")?;
                    }
                }
                for ((addr, pid), &res) in &self.reserved {
                    if pid == distribution_property && res > 0 && addr != &tx.sender {
                        let e = eligible_map.entry(addr.clone()).or_insert(0);
                        *e = e.checked_add(res).ok_or("SendToOwners holder reserve overflow")?;
                    }
                }
                let mut holders: Vec<(String, u64)> = eligible_map
                    .into_iter()
                    .filter(|(_, b)| *b > 0)
                    .collect();
                if holders.is_empty() {
                    return Err("SendToOwners has no eligible holders".to_string());
                }
                // Deterministic ordering: highest balance first, then lexicographical address tie-break
                // (matches OwnerAddrType::reverse_iterator in src/omnicore/sto.cpp:74).
                holders.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

                let total_eligible: u128 = holders.iter().map(|(_, b)| *b as u128).sum();
                let mut receivers: Vec<(String, u64)> = Vec::new();
                let mut sent_so_far: u64 = 0;
                for (addr, bal) in &holders {
                    if sent_so_far >= *amount {
                        break;
                    }
                    // DivideAndRoundUp(amount * bal, total_eligible), matching src/omnicore/sto.cpp:79
                    let num = (*amount as u128) * (*bal as u128);
                    let should_receive = ((num + total_eligible - 1) / total_eligible) as u64;
                    let remaining = *amount - sent_so_far;
                    let will_receive = should_receive.min(remaining);
                    if will_receive == 0 {
                        break;
                    }
                    sent_so_far += will_receive;
                    receivers.push((addr.clone(), will_receive));
                }
                if receivers.is_empty() {
                    return Err("SendToOwners produced zero receivers".to_string());
                }

                // STO transfer fee parity (src/omnicore/tx.cpp:1449-1484):
                // v0 (same property): 1 willet/owner; v1 (cross-property): 1000 willets/owner.
                let fee_per_owner: u64 = if distribution_property == property_id {
                    1
                } else {
                    1_000
                };
                let transfer_fee = fee_per_owner
                    .checked_mul(receivers.len() as u64)
                    .ok_or("SendToOwners fee overflow")?;

                self.debit(&tx.sender, fee_property, transfer_fee)?;
                self.debit(&tx.sender, *property_id, sent_so_far)?;
                for (addr, share) in receivers {
                    self.credit(&addr, *property_id, share)?;
                }
                Ok(())
            }
            OmniPayload::MetaDexCancelPrice {
                property_for_sale,
                amount_for_sale,
                property_desired,
                amount_desired,
            } => {
                if *property_for_sale == 0
                    || *property_desired == 0
                    || *amount_for_sale == 0
                    || *amount_desired == 0
                    || *amount_for_sale > MAX_INT_8_BYTES
                    || *amount_desired > MAX_INT_8_BYTES
                {
                    return Err("MetaDexCancelPrice invalid parameters".to_string());
                }
                let to_cancel: Vec<u64> = self
                    .metadex_orders
                    .iter()
                    .filter(|(_, o)| {
                        o.seller == tx.sender
                            && o.property_for_sale == *property_for_sale
                            && o.property_desired == *property_desired
                            && (o.amount_desired as u128) * (*amount_for_sale as u128)
                                == (*amount_desired as u128) * (o.amount_for_sale as u128)
                    })
                    .map(|(&seq, _)| seq)
                    .collect();
                if to_cancel.is_empty() {
                    return Err("no matching MetaDEx orders at price to cancel".to_string());
                }
                for seq in to_cancel {
                    if let Some(o) = self.metadex_orders.remove(&seq) {
                        self.reserve_sub(&o.seller, o.property_for_sale, o.remaining_for_sale)?;
                        self.credit(&o.seller, o.property_for_sale, o.remaining_for_sale)?;
                    }
                }
                Ok(())
            }
            OmniPayload::MetaDexCancelEcosystem { ecosystem } => {
                if *ecosystem != 1 && *ecosystem != 2 {
                    return Err("MetaDexCancelEcosystem invalid ecosystem".to_string());
                }
                let to_cancel: Vec<u64> = self
                    .metadex_orders
                    .iter()
                    .filter(|(_, o)| {
                        o.seller == tx.sender
                            && self
                                .properties
                                .get(&o.property_for_sale)
                                .map(|p| p.ecosystem == *ecosystem)
                                .unwrap_or(false)
                    })
                    .map(|(&seq, _)| seq)
                    .collect();
                if to_cancel.is_empty() {
                    return Err("no matching MetaDEx orders in ecosystem to cancel".to_string());
                }
                for seq in to_cancel {
                    if let Some(o) = self.metadex_orders.remove(&seq) {
                        self.reserve_sub(&o.seller, o.property_for_sale, o.remaining_for_sale)?;
                        self.credit(&o.seller, o.property_for_sale, o.remaining_for_sale)?;
                    }
                }
                Ok(())
            }
            OmniPayload::IssuanceVariable {
                ecosystem,
                property_type,
                category,
                subcategory,
                name,
                url,
                data,
                property_id_desired,
                amount_per_unit,
                deadline,
                early_bonus,
                issuer_percentage,
                ..
            } => {
                if *ecosystem != 1 && *ecosystem != 2 {
                    return Err("IssuanceVariable invalid ecosystem".to_string());
                }
                if *property_type != 1 && *property_type != 2 {
                    return Err("IssuanceVariable invalid property_type".to_string());
                }
                if name.is_empty() {
                    return Err("IssuanceVariable requires non-empty name".to_string());
                }
                if *amount_per_unit == 0 || *amount_per_unit > MAX_INT_8_BYTES {
                    return Err("IssuanceVariable amount_per_unit out of range".to_string());
                }
                // `src/omnicore/tx.cpp:2262`: reject zero, > i64::MAX, or already-past deadlines;
                // `issuer_percentage` is any `uint8_t` (0..=255) per `tx.cpp:2206-2300`.
                if *deadline == 0
                    || *deadline > MAX_INT_8_BYTES
                    || (block_time > 0 && *deadline < block_time)
                {
                    return Err("IssuanceVariable invalid or past deadline".to_string());
                }
                let desired_prop = self
                    .properties
                    .get(property_id_desired)
                    .ok_or("IssuanceVariable property_id_desired does not exist")?;
                if desired_prop.ecosystem != *ecosystem {
                    return Err("IssuanceVariable property_id_desired wrong ecosystem".to_string());
                }
                // Omni Core allows at most one active crowdsale per issuer (src/omnicore/tx.cpp:2267)
                if self
                    .crowdsales
                    .values()
                    .any(|cs| cs.active && cs.issuer == tx.sender)
                {
                    return Err("issuer already has an active crowdsale".to_string());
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
                        total_tokens: 0,
                    },
                );
                self.crowdsales.insert(
                    pid,
                    CrowdsaleInfo {
                        property_id: pid,
                        ecosystem: *ecosystem,
                        issuer: tx.sender.clone(),
                        property_id_desired: *property_id_desired,
                        amount_per_unit: *amount_per_unit,
                        deadline: *deadline,
                        early_bonus: *early_bonus,
                        issuer_percentage: *issuer_percentage,
                        active: true,
                        user_created: 0,
                        issuer_created: 0,
                    },
                );
                Ok(())
            }
            OmniPayload::CloseCrowdsale { property_id } => {
                let (issuer, user_created, issuer_created, issuer_percentage) = {
                    let cs = self
                        .crowdsales
                        .get(property_id)
                        .ok_or_else(|| format!("crowdsale #{} does not exist", property_id))?;
                    if !cs.active {
                        return Err(format!("crowdsale #{} is already closed", property_id));
                    }
                    if cs.issuer != tx.sender {
                        return Err("CloseCrowdsale sender is not crowdsale issuer".to_string());
                    }
                    (
                        cs.issuer.clone(),
                        cs.user_created,
                        cs.issuer_created,
                        cs.issuer_percentage,
                    )
                };
                self.close_crowdsale_with_missed_bonus(
                    *property_id,
                    &issuer,
                    user_created,
                    issuer_created,
                    issuer_percentage,
                );
                Ok(())
            }
            OmniPayload::SendNonFungible {
                property_id,
                token_start,
                token_end,
            } => {
                if *token_start == 0 || *token_start > *token_end || *token_end > MAX_INT_8_BYTES {
                    return Err("SendNonFungible invalid token range".to_string());
                }
                let prop = self
                    .properties
                    .get(property_id)
                    .ok_or_else(|| format!("property #{} does not exist", property_id))?;
                if prop.property_type != PROPERTY_TYPE_NONFUNGIBLE {
                    return Err("SendNonFungible requires non-fungible property (type 5)".to_string());
                }
                if self.is_frozen(&tx.sender, *property_id) {
                    return Err("SendNonFungible sender is frozen".to_string());
                }
                let recip = tx
                    .reference
                    .as_deref()
                    .unwrap_or(tx.sender.as_str())
                    .to_string();
                let count = (*token_end - *token_start)
                    .checked_add(1)
                    .filter(|&c| c <= MAX_INT_8_BYTES)
                    .ok_or("SendNonFungible range count overflow")?;
                let ranges = self
                    .nft_ranges
                    .get_mut(property_id)
                    .ok_or("SendNonFungible property has no minted tokens")?;
                rewrite_nft_range(
                    ranges,
                    *token_start,
                    *token_end,
                    Some(tx.sender.as_str()),
                    |r| r.owner = recip.clone(),
                )?;
                self.debit(&tx.sender, *property_id, count)?;
                self.credit(&recip, *property_id, count)?;
                Ok(())
            }
            OmniPayload::SetNonFungibleData {
                property_id,
                token_start,
                token_end,
                issuer,
                data,
            } => {
                if *token_start == 0 || *token_start > *token_end || *token_end > MAX_INT_8_BYTES {
                    return Err("SetNonFungibleData invalid token range".to_string());
                }
                if *issuer != 0 && *issuer != 1 {
                    return Err("SetNonFungibleData issuer flag must be 0 or 1".to_string());
                }
                let prop = self
                    .properties
                    .get(property_id)
                    .ok_or_else(|| format!("property #{} does not exist", property_id))?;
                if prop.property_type != PROPERTY_TYPE_NONFUNGIBLE {
                    return Err(
                        "SetNonFungibleData requires non-fungible property (type 5)".to_string(),
                    );
                }
                let required_owner = if *issuer == 1 {
                    if prop.issuer != tx.sender {
                        return Err("SetNonFungibleData(issuer=1) requires property issuer".to_string());
                    }
                    None
                } else {
                    Some(tx.sender.as_str())
                };
                let ranges = self
                    .nft_ranges
                    .get_mut(property_id)
                    .ok_or("SetNonFungibleData property has no minted tokens")?;
                rewrite_nft_range(ranges, *token_start, *token_end, required_owner, |r| {
                    if *issuer == 1 {
                        r.issuer_data = data.clone();
                    } else {
                        r.holder_data = data.clone();
                    }
                })?;
                Ok(())
            }
            OmniPayload::IssuanceManagedPegged {
                ecosystem,
                property_type,
                category,
                subcategory,
                name,
                url,
                data,
                peg,
                ..
            } => {
                if *ecosystem != 1 && *ecosystem != 2 {
                    return Err("IssuanceManagedPegged invalid ecosystem".to_string());
                }
                if *property_type != 1 && *property_type != 2 {
                    return Err("IssuanceManagedPegged invalid property_type".to_string());
                }
                peg.validate().map_err(|e| e.to_string())?;
                if self.pegs.contains_key(&peg.bond_property) {
                    return Err(
                        "IssuanceManagedPegged bond_property cannot be another pegged property"
                            .to_string(),
                    );
                }
                let bond_prop = self
                    .properties
                    .get(&peg.bond_property)
                    .ok_or_else(|| {
                        format!("IssuanceManagedPegged bond_property #{} does not exist", peg.bond_property)
                    })?;
                if bond_prop.ecosystem != *ecosystem {
                    return Err("IssuanceManagedPegged bond_property wrong ecosystem".to_string());
                }
                if bond_prop.property_type == PROPERTY_TYPE_NONFUNGIBLE {
                    return Err("IssuanceManagedPegged bond_property cannot be non-fungible".to_string());
                }
                if bond_prop.managed && bond_prop.issuer == tx.sender {
                    return Err(
                        "IssuanceManagedPegged bond_property cannot be self-issued managed property"
                            .to_string(),
                    );
                }
                if bond_prop.freezing_enabled {
                    return Err(
                        "IssuanceManagedPegged bond_property cannot have freezing enabled"
                            .to_string(),
                    );
                }
                if peg.mode == PegMode::PhaseA && bond_prop.property_type != *property_type {
                    return Err(
                        "IssuanceManagedPegged Phase A requires bond_property divisibility parity"
                            .to_string(),
                    );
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
                self.pegs.insert(
                    pid,
                    PegState {
                        config: peg.clone(),
                        bond_reserve: 0,
                        pending_withdraw: None,
                        pending_redemptions: BTreeMap::new(),
                        oracle_attestations: BTreeMap::new(),
                    },
                );
                Ok(())
            }
            OmniPayload::BondDeposit {
                property_id,
                amount,
            } => {
                if *amount == 0 || *amount > MAX_INT_8_BYTES {
                    return Err("BondDeposit amount out of range".to_string());
                }
                let prop = self
                    .properties
                    .get(property_id)
                    .ok_or_else(|| format!("property #{} does not exist", property_id))?;
                if prop.issuer != tx.sender {
                    return Err("BondDeposit sender is not pegged property issuer".to_string());
                }
                let bond_prop = self
                    .pegs
                    .get(property_id)
                    .ok_or("BondDeposit property is not pegged")?
                    .config
                    .bond_property;
                if self.is_frozen(&tx.sender, bond_prop) {
                    return Err("BondDeposit sender is frozen on bond_property".to_string());
                }
                self.debit(&tx.sender, bond_prop, *amount)?;
                let peg = self.pegs.get_mut(property_id).unwrap();
                peg.bond_reserve = peg
                    .bond_reserve
                    .checked_add(*amount)
                    .filter(|&v| v <= MAX_INT_8_BYTES)
                    .ok_or("BondDeposit reserve overflow")?;
                Ok(())
            }
            OmniPayload::IssueAgainstBond {
                property_id,
                amount,
            } => {
                if *amount == 0 || *amount > MAX_INT_8_BYTES {
                    return Err("IssueAgainstBond amount out of range".to_string());
                }
                let prop = self
                    .properties
                    .get(property_id)
                    .ok_or_else(|| format!("property #{} does not exist", property_id))?;
                let authorized =
                    prop.issuer == tx.sender || prop.delegate.as_deref() == Some(tx.sender.as_str());
                if !authorized {
                    return Err("IssueAgainstBond sender is neither issuer nor delegate".to_string());
                }
                let next_total = prop
                    .total_tokens
                    .checked_add(*amount)
                    .filter(|&v| v <= MAX_INT_8_BYTES)
                    .ok_or("IssueAgainstBond total supply overflow")?;
                let peg = self
                    .pegs
                    .get(property_id)
                    .ok_or("IssueAgainstBond property is not pegged")?;
                check_peg_coverage(peg, next_total, peg.bond_reserve)?;
                self.properties.get_mut(property_id).unwrap().total_tokens = next_total;
                let recip = tx.reference.as_deref().unwrap_or(tx.sender.as_str());
                self.credit(recip, *property_id, *amount)?;
                Ok(())
            }
            OmniPayload::RedeemRequest {
                property_id,
                amount,
            } => {
                if *amount > MAX_INT_8_BYTES {
                    return Err("RedeemRequest amount out of range".to_string());
                }
                if !self.pegs.contains_key(property_id) {
                    return Err("RedeemRequest property is not pegged".to_string());
                }
                if self.is_frozen(&tx.sender, *property_id) {
                    return Err("RedeemRequest sender is frozen".to_string());
                }
                if *amount == 0 {
                    // Cancel existing pending redemption and refund reserved tokens
                    let prev = self
                        .pegs
                        .get_mut(property_id)
                        .unwrap()
                        .pending_redemptions
                        .remove(&tx.sender)
                        .ok_or("RedeemRequest cancel: no pending redemption for sender")?;
                    self.reserve_sub(&tx.sender, *property_id, prev)?;
                    self.credit(&tx.sender, *property_id, prev)?;
                    return Ok(());
                }
                let min_redeem = self.pegs[property_id].config.min_redeem;
                if *amount < min_redeem {
                    return Err(format!(
                        "RedeemRequest amount {} below min_redeem {}",
                        amount, min_redeem
                    ));
                }
                self.debit(&tx.sender, *property_id, *amount)?;
                self.reserve_add(&tx.sender, *property_id, *amount)?;
                let entry = self
                    .pegs
                    .get_mut(property_id)
                    .unwrap()
                    .pending_redemptions
                    .entry(tx.sender.clone())
                    .or_insert(0);
                *entry = entry
                    .checked_add(*amount)
                    .filter(|&v| v <= MAX_INT_8_BYTES)
                    .ok_or("RedeemRequest pending sum overflow")?;
                Ok(())
            }
            OmniPayload::BondWithdraw {
                property_id,
                amount,
                action,
            } => {
                let (total_tokens, issuer_matches) = {
                    let prop = self
                        .properties
                        .get(property_id)
                        .ok_or_else(|| format!("property #{} does not exist", property_id))?;
                    (prop.total_tokens, prop.issuer == tx.sender)
                };
                if !issuer_matches {
                    return Err("BondWithdraw sender is not pegged property issuer".to_string());
                }
                let (bond_prop, delay) = {
                    let peg = self
                        .pegs
                        .get(property_id)
                        .ok_or("BondWithdraw property is not pegged")?;
                    (peg.config.bond_property, peg.config.withdraw_delay_blocks)
                };
                match action {
                    BondWithdrawAction::Request => {
                        let peg = self.pegs.get_mut(property_id).unwrap();
                        if *amount == 0 || *amount > peg.bond_reserve {
                            return Err("BondWithdraw Request amount out of reserve bounds".to_string());
                        }
                        if peg.pending_withdraw.is_some() {
                            return Err("BondWithdraw already has a pending request".to_string());
                        }
                        peg.pending_withdraw = Some(PendingBondWithdraw {
                            amount: *amount,
                            request_height: block_height,
                            execute_after_height: block_height.saturating_add(delay as u32),
                        });
                        Ok(())
                    }
                    BondWithdrawAction::Cancel => {
                        let peg = self.pegs.get_mut(property_id).unwrap();
                        if peg.pending_withdraw.take().is_none() {
                            return Err("BondWithdraw Cancel: no pending withdrawal".to_string());
                        }
                        Ok(())
                    }
                    BondWithdrawAction::Execute => {
                        let pw = {
                            let peg = self.pegs.get(property_id).unwrap();
                            if !peg.pending_redemptions.is_empty() {
                                return Err(
                                    "BondWithdraw Execute blocked while redemptions are pending"
                                        .to_string(),
                                );
                            }
                            peg.pending_withdraw
                                .clone()
                                .ok_or("BondWithdraw Execute: no pending withdrawal")?
                        };
                        if block_height < pw.execute_after_height {
                            return Err(format!(
                                "BondWithdraw timelock active until block {}",
                                pw.execute_after_height
                            ));
                        }
                        {
                            let peg = self.pegs.get(property_id).unwrap();
                            if pw.amount > peg.bond_reserve {
                                return Err(
                                    "BondWithdraw Execute exceeds current bond_reserve".to_string(),
                                );
                            }
                            let post_reserve = peg.bond_reserve - pw.amount;
                            if total_tokens > 0 {
                                check_peg_coverage(peg, total_tokens, post_reserve)?;
                            }
                        }
                        let peg = self.pegs.get_mut(property_id).unwrap();
                        peg.bond_reserve -= pw.amount;
                        peg.pending_withdraw = None;
                        self.credit(&tx.sender, bond_prop, pw.amount)?;
                        Ok(())
                    }
                }
            }
            OmniPayload::PriceAttestation {
                property_id,
                price,
                backed_supply,
            } => {
                if *price == 0 || *price > MAX_INT_8_BYTES || *backed_supply > MAX_INT_8_BYTES {
                    return Err("PriceAttestation values out of range".to_string());
                }
                let peg = self
                    .pegs
                    .get_mut(property_id)
                    .ok_or("PriceAttestation property is not pegged")?;
                if peg.config.mode != PegMode::PhaseB {
                    return Err("PriceAttestation only valid for Phase B pegged properties".to_string());
                }
                if !peg.config.oracles.contains(&tx.sender) {
                    return Err("PriceAttestation sender is not an authorized oracle".to_string());
                }
                peg.oracle_attestations.insert(
                    tx.sender.clone(),
                    OracleAttestation {
                        price: *price,
                        backed_supply: *backed_supply,
                        height: block_height,
                    },
                );
                Ok(())
            }
            OmniPayload::OracleSetUpdate {
                property_id,
                oracle_threshold,
                oracles,
            } => {
                let prop = self
                    .properties
                    .get(property_id)
                    .ok_or_else(|| format!("property #{} does not exist", property_id))?;
                if prop.issuer != tx.sender {
                    return Err("OracleSetUpdate sender is not pegged property issuer".to_string());
                }
                let peg = self
                    .pegs
                    .get_mut(property_id)
                    .ok_or("OracleSetUpdate property is not pegged")?;
                if peg.config.mode != PegMode::PhaseB {
                    return Err("OracleSetUpdate only valid for Phase B pegged properties".to_string());
                }
                let mut candidate = peg.config.clone();
                candidate.oracle_threshold = *oracle_threshold;
                candidate.oracles = oracles.clone();
                candidate.validate().map_err(|e| e.to_string())?;
                peg.config.oracle_threshold = *oracle_threshold;
                peg.config.oracles = oracles.clone();
                peg.oracle_attestations
                    .retain(|o, _| peg.config.oracles.contains(o));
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
        if p_sale.property_type == PROPERTY_TYPE_NONFUNGIBLE
            || p_des.property_type == PROPERTY_TYPE_NONFUNGIBLE
        {
            return Err("MetaDexTrade is invalid for non-fungible properties".to_string());
        }
        if p_sale.ecosystem != p_des.ecosystem {
            return Err("cross-ecosystem MetaDexTrade is invalid".to_string());
        }
        if amt_sale == 0 || amt_desired == 0 || amt_sale > MAX_INT_8_BYTES || amt_desired > MAX_INT_8_BYTES {
            return Err("MetaDexTrade amounts out of range".to_string());
        }
        if self.is_frozen(&tx.sender, prop_sale) {
            return Err("MetaDexTrade seller is frozen".to_string());
        }
        // Mainnet consensus parity (`src/omnicore/rules.cpp:269`, `tx.cpp` `logicMath_MetaDExTrade`):
        // trading non-OMNI/TOMNI pairs on mainnet requires `TRADEALLPAIRS_FEATURE_BLOCK = 438500`.
        if self.network == Network::Mainnet
            && block_height < 438_500
            && prop_sale != 1
            && prop_desired != 1
            && prop_sale != 2
            && prop_desired != 2
        {
            return Err(
                "non-OMNI MetaDexTrade pair rejected on mainnet before TRADEALLPAIRS (438500)"
                    .to_string(),
            );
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

    /// Serialize the full deterministic `OmniState` into a portable binary snapshot
    /// (`MSCSNAP4` header + little-endian canonical fields + trailing 32-byte SHA-256 checksum).
    pub fn to_snapshot_bytes(&self) -> Vec<u8> {
        fn write_str(out: &mut Vec<u8>, s: &str) {
            let bytes = s.as_bytes();
            out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(bytes);
        }

        let mut buf = Vec::new();
        buf.extend_from_slice(b"MSCSNAP4");
        buf.push(match self.network {
            Network::Mainnet => 0,
            Network::Testnet => 1,
            Network::Regtest => 2,
        });
        buf.extend_from_slice(&self.tip_height.to_le_bytes());
        write_str(&mut buf, &self.tip_hash);
        buf.extend_from_slice(&self.next_main_property_id.to_le_bytes());
        buf.extend_from_slice(&self.next_test_property_id.to_le_bytes());
        buf.extend_from_slice(&self.next_order_seq.to_le_bytes());
        buf.extend_from_slice(&self.tx_count.to_le_bytes());
        buf.extend_from_slice(&self.valid_tx_count.to_le_bytes());

        buf.extend_from_slice(&(self.properties.len() as u32).to_le_bytes());
        for (&pid, p) in &self.properties {
            buf.extend_from_slice(&pid.to_le_bytes());
            buf.push(p.ecosystem);
            buf.extend_from_slice(&p.property_type.to_le_bytes());
            buf.push(u8::from(p.managed));
            write_str(&mut buf, &p.name);
            write_str(&mut buf, &p.category);
            write_str(&mut buf, &p.subcategory);
            write_str(&mut buf, &p.url);
            write_str(&mut buf, &p.data);
            write_str(&mut buf, &p.issuer);
            match &p.delegate {
                Some(del) => {
                    buf.push(1);
                    write_str(&mut buf, del);
                }
                None => buf.push(0),
            }
            buf.push(u8::from(p.freezing_enabled));
            buf.extend_from_slice(&p.total_tokens.to_le_bytes());
        }

        buf.extend_from_slice(&(self.crowdsales.len() as u32).to_le_bytes());
        for (&pid, cs) in &self.crowdsales {
            buf.extend_from_slice(&pid.to_le_bytes());
            buf.push(cs.ecosystem);
            write_str(&mut buf, &cs.issuer);
            buf.extend_from_slice(&cs.property_id_desired.to_le_bytes());
            buf.extend_from_slice(&cs.amount_per_unit.to_le_bytes());
            buf.extend_from_slice(&cs.deadline.to_le_bytes());
            buf.push(cs.early_bonus);
            buf.push(cs.issuer_percentage);
            buf.push(u8::from(cs.active));
            buf.extend_from_slice(&cs.user_created.to_le_bytes());
            buf.extend_from_slice(&cs.issuer_created.to_le_bytes());
        }

        buf.extend_from_slice(&(self.balances.len() as u32).to_le_bytes());
        for ((addr, pid), &bal) in &self.balances {
            write_str(&mut buf, addr);
            buf.extend_from_slice(&pid.to_le_bytes());
            buf.extend_from_slice(&bal.to_le_bytes());
        }

        buf.extend_from_slice(&(self.reserved.len() as u32).to_le_bytes());
        for ((addr, pid), &res) in &self.reserved {
            write_str(&mut buf, addr);
            buf.extend_from_slice(&pid.to_le_bytes());
            buf.extend_from_slice(&res.to_le_bytes());
        }

        buf.extend_from_slice(&(self.frozen.len() as u32).to_le_bytes());
        for (addr, pid) in &self.frozen {
            write_str(&mut buf, addr);
            buf.extend_from_slice(&pid.to_le_bytes());
        }

        buf.extend_from_slice(&(self.metadex_orders.len() as u32).to_le_bytes());
        for (&seq, o) in &self.metadex_orders {
            buf.extend_from_slice(&seq.to_le_bytes());
            write_str(&mut buf, &o.txid);
            buf.extend_from_slice(&o.block_height.to_le_bytes());
            write_str(&mut buf, &o.seller);
            buf.extend_from_slice(&o.property_for_sale.to_le_bytes());
            buf.extend_from_slice(&o.amount_for_sale.to_le_bytes());
            buf.extend_from_slice(&o.property_desired.to_le_bytes());
            buf.extend_from_slice(&o.amount_desired.to_le_bytes());
            buf.extend_from_slice(&o.remaining_for_sale.to_le_bytes());
        }

        // MSCSNAP2 extensions: NFT ranges & Pegged-Currency state
        buf.extend_from_slice(&(self.nft_ranges.len() as u32).to_le_bytes());
        for (&pid, ranges) in &self.nft_ranges {
            buf.extend_from_slice(&pid.to_le_bytes());
            buf.extend_from_slice(&(ranges.len() as u32).to_le_bytes());
            for r in ranges {
                buf.extend_from_slice(&r.start.to_le_bytes());
                buf.extend_from_slice(&r.end.to_le_bytes());
                write_str(&mut buf, &r.owner);
                write_str(&mut buf, &r.issuer_data);
                write_str(&mut buf, &r.holder_data);
            }
        }

        buf.extend_from_slice(&(self.pegs.len() as u32).to_le_bytes());
        for (&pid, peg) in &self.pegs {
            buf.extend_from_slice(&pid.to_le_bytes());
            let mut cfg_bytes = Vec::new();
            peg.config.encode_into(&mut cfg_bytes);
            buf.extend_from_slice(&(cfg_bytes.len() as u32).to_le_bytes());
            buf.extend_from_slice(&cfg_bytes);
            buf.extend_from_slice(&peg.bond_reserve.to_le_bytes());
            match &peg.pending_withdraw {
                Some(pw) => {
                    buf.push(1);
                    buf.extend_from_slice(&pw.amount.to_le_bytes());
                    buf.extend_from_slice(&pw.request_height.to_le_bytes());
                    buf.extend_from_slice(&pw.execute_after_height.to_le_bytes());
                }
                None => buf.push(0),
            }
            buf.extend_from_slice(&(peg.pending_redemptions.len() as u32).to_le_bytes());
            for (addr, &amt) in &peg.pending_redemptions {
                write_str(&mut buf, addr);
                buf.extend_from_slice(&amt.to_le_bytes());
            }
            buf.extend_from_slice(&(peg.oracle_attestations.len() as u32).to_le_bytes());
            for (oracle, att) in &peg.oracle_attestations {
                write_str(&mut buf, oracle);
                buf.extend_from_slice(&att.price.to_le_bytes());
                buf.extend_from_slice(&att.backed_supply.to_le_bytes());
                buf.extend_from_slice(&att.height.to_le_bytes());
            }
        }

        // MSCSNAP4 extension: L1 MCQR quantum-emergency recovery registry
        buf.extend_from_slice(&self.pq_recovery.min_indexed_height.to_le_bytes());
        let non_empty_pq_addrs: Vec<(&String, &Vec<crate::pq_recovery::IndexedMcqrBinding>)> = self
            .pq_recovery
            .bindings_by_address
            .iter()
            .filter(|(_, list)| !list.is_empty())
            .collect();
        buf.extend_from_slice(&(non_empty_pq_addrs.len() as u32).to_le_bytes());
        for (addr, list) in non_empty_pq_addrs {
            write_str(&mut buf, addr);
            buf.extend_from_slice(&(list.len() as u32).to_le_bytes());
            for b in list {
                buf.push(b.scheme as u8);
                buf.extend_from_slice(&b.pq_root);
                buf.extend_from_slice(&b.block_height.to_le_bytes());
                let pos_u32 = u32::try_from(b.position_in_block).unwrap_or(u32::MAX);
                buf.extend_from_slice(&pos_u32.to_le_bytes());
                write_str(&mut buf, &b.txid);
            }
        }

        let digest = sha256(&buf);
        buf.extend_from_slice(&digest);
        buf
    }

    /// Deserialize and SHA-256-verify a binary `MSCSNAP1`, `MSCSNAP2`, `MSCSNAP3`, or `MSCSNAP4` snapshot.
    pub fn from_snapshot_bytes(raw: &[u8]) -> Result<Self, String> {
        const MAGIC_V1: &[u8; 8] = b"MSCSNAP1";
        const MAGIC_V2: &[u8; 8] = b"MSCSNAP2";
        const MAGIC_V3: &[u8; 8] = b"MSCSNAP3";
        const MAGIC_V4: &[u8; 8] = b"MSCSNAP4";
        const MAX_STR_LEN: usize = 65_536;

        if raw.len() < 8 + 32 {
            return Err("snapshot truncated (shorter than header + checksum)".to_string());
        }
        let version: u8 = if &raw[..8] == MAGIC_V1 {
            1
        } else if &raw[..8] == MAGIC_V2 {
            2
        } else if &raw[..8] == MAGIC_V3 {
            3
        } else if &raw[..8] == MAGIC_V4 {
            4
        } else {
            return Err(
                "invalid snapshot magic (expected MSCSNAP1, MSCSNAP2, MSCSNAP3, or MSCSNAP4)"
                    .to_string(),
            );
        };
        let body = &raw[..raw.len() - 32];
        let expected_hash = &raw[raw.len() - 32..];
        let actual_hash = sha256(body);
        if actual_hash.as_slice() != expected_hash {
            return Err("snapshot SHA-256 checksum mismatch (corrupted or tampered)".to_string());
        }

        struct SnapReader<'a> {
            data: &'a [u8],
            pos: usize,
        }
        impl<'a> SnapReader<'a> {
            fn remaining(&self) -> usize {
                self.data.len().saturating_sub(self.pos)
            }
            fn read_exact(&mut self, n: usize) -> Result<&'a [u8], String> {
                let end = self
                    .pos
                    .checked_add(n)
                    .ok_or("snapshot offset overflow")?;
                if end > self.data.len() {
                    return Err("unexpected EOF in snapshot".to_string());
                }
                let slice = &self.data[self.pos..end];
                self.pos = end;
                Ok(slice)
            }
            fn read_u8(&mut self) -> Result<u8, String> {
                Ok(self.read_exact(1)?[0])
            }
            fn read_bool(&mut self) -> Result<bool, String> {
                match self.read_u8()? {
                    0 => Ok(false),
                    1 => Ok(true),
                    other => Err(format!("invalid bool byte {} in snapshot", other)),
                }
            }
            fn read_u16(&mut self) -> Result<u16, String> {
                let b = self.read_exact(2)?;
                Ok(u16::from_le_bytes([b[0], b[1]]))
            }
            fn read_u32(&mut self) -> Result<u32, String> {
                let b = self.read_exact(4)?;
                Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            }
            fn read_u64(&mut self) -> Result<u64, String> {
                let b = self.read_exact(8)?;
                Ok(u64::from_le_bytes([
                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                ]))
            }
            fn read_str(&mut self) -> Result<String, String> {
                let len = self.read_u32()? as usize;
                if len > MAX_STR_LEN || len > self.remaining() {
                    return Err(format!("snapshot string length {} out of bounds", len));
                }
                let bytes = self.read_exact(len)?;
                String::from_utf8(bytes.to_vec())
                    .map_err(|_| "invalid UTF-8 string in snapshot".to_string())
            }
            fn read_count(&mut self, min_entry_bytes: usize) -> Result<usize, String> {
                let count = self.read_u32()? as usize;
                let max_possible = self.remaining() / min_entry_bytes.max(1);
                if count > max_possible {
                    return Err(format!(
                        "snapshot collection count {} exceeds remaining bytes",
                        count
                    ));
                }
                Ok(count)
            }
        }

        let mut r = SnapReader {
            data: body,
            pos: 8,
        };

        let network = match r.read_u8()? {
            0 => Network::Mainnet,
            1 => Network::Testnet,
            2 => Network::Regtest,
            other => return Err(format!("invalid network byte {} in snapshot", other)),
        };
        let tip_height = r.read_u32()?;
        let tip_hash = r.read_str()?;
        let next_main_property_id = r.read_u32()?;
        let next_test_property_id = r.read_u32()?;
        let next_order_seq = r.read_u64()?;
        let tx_count = r.read_u64()?;
        let valid_tx_count = r.read_u64()?;

        let prop_count = r.read_count(42)?;
        let mut properties = BTreeMap::new();
        for _ in 0..prop_count {
            let pid = r.read_u32()?;
            let ecosystem = r.read_u8()?;
            let property_type = r.read_u16()?;
            let managed = r.read_bool()?;
            let name = r.read_str()?;
            let category = r.read_str()?;
            let subcategory = r.read_str()?;
            let url = r.read_str()?;
            let data = r.read_str()?;
            let issuer = r.read_str()?;
            let delegate = match r.read_u8()? {
                0 => None,
                1 => Some(r.read_str()?),
                other => return Err(format!("invalid delegate tag {} in snapshot", other)),
            };
            let freezing_enabled = r.read_bool()?;
            let total_tokens = r.read_u64()?;
            if (ecosystem != 1 && ecosystem != 2)
                || (property_type != 1
                    && property_type != 2
                    && property_type != PROPERTY_TYPE_NONFUNGIBLE)
                || total_tokens > MAX_INT_8_BYTES
            {
                return Err(format!("invalid property #{} invariants in snapshot", pid));
            }
            if properties
                .insert(
                    pid,
                    PropertyInfo {
                        property_id: pid,
                        ecosystem,
                        property_type,
                        managed,
                        name,
                        category,
                        subcategory,
                        url,
                        data,
                        issuer,
                        delegate,
                        freezing_enabled,
                        total_tokens,
                    },
                )
                .is_some()
            {
                return Err(format!("duplicate property #{} in snapshot", pid));
            }
        }

        let cs_count = r.read_count(32)?;
        let mut crowdsales = BTreeMap::new();
        for _ in 0..cs_count {
            let pid = r.read_u32()?;
            let ecosystem = r.read_u8()?;
            let issuer = r.read_str()?;
            let property_id_desired = r.read_u32()?;
            let amount_per_unit = r.read_u64()?;
            let deadline = r.read_u64()?;
            let early_bonus = r.read_u8()?;
            let issuer_percentage = r.read_u8()?;
            let active = r.read_bool()?;
            let (user_created, issuer_created) = if version >= 3 {
                (r.read_u64()?, r.read_u64()?)
            } else {
                (0, 0)
            };
            if (ecosystem != 1 && ecosystem != 2)
                || amount_per_unit == 0
                || amount_per_unit > MAX_INT_8_BYTES
            {
                return Err(format!("invalid crowdsale #{} invariants in snapshot", pid));
            }
            if crowdsales
                .insert(
                    pid,
                    CrowdsaleInfo {
                        property_id: pid,
                        ecosystem,
                        issuer,
                        property_id_desired,
                        amount_per_unit,
                        deadline,
                        early_bonus,
                        issuer_percentage,
                        active,
                        user_created,
                        issuer_created,
                    },
                )
                .is_some()
            {
                return Err(format!("duplicate crowdsale #{} in snapshot", pid));
            }
        }

        let bal_count = r.read_count(16)?;
        let mut balances = BTreeMap::new();
        for _ in 0..bal_count {
            let addr = r.read_str()?;
            let pid = r.read_u32()?;
            let bal = r.read_u64()?;
            if bal == 0 || bal > MAX_INT_8_BYTES {
                return Err("balance out of range in snapshot".to_string());
            }
            if balances.insert((addr, pid), bal).is_some() {
                return Err("duplicate balance entry in snapshot".to_string());
            }
        }

        let res_count = r.read_count(16)?;
        let mut reserved = BTreeMap::new();
        for _ in 0..res_count {
            let addr = r.read_str()?;
            let pid = r.read_u32()?;
            let res = r.read_u64()?;
            if res == 0 || res > MAX_INT_8_BYTES {
                return Err("reserved balance out of range in snapshot".to_string());
            }
            if reserved.insert((addr, pid), res).is_some() {
                return Err("duplicate reserved entry in snapshot".to_string());
            }
        }

        let frz_count = r.read_count(8)?;
        let mut frozen = BTreeSet::new();
        for _ in 0..frz_count {
            let addr = r.read_str()?;
            let pid = r.read_u32()?;
            if !frozen.insert((addr, pid)) {
                return Err("duplicate frozen entry in snapshot".to_string());
            }
        }

        let ord_count = r.read_count(52)?;
        let mut metadex_orders = BTreeMap::new();
        for _ in 0..ord_count {
            let seq = r.read_u64()?;
            let txid = r.read_str()?;
            let block_height = r.read_u32()?;
            let seller = r.read_str()?;
            let property_for_sale = r.read_u32()?;
            let amount_for_sale = r.read_u64()?;
            let property_desired = r.read_u32()?;
            let amount_desired = r.read_u64()?;
            let remaining_for_sale = r.read_u64()?;
            if property_for_sale == 0
                || property_desired == 0
                || property_for_sale == property_desired
                || amount_for_sale == 0
                || amount_for_sale > MAX_INT_8_BYTES
                || amount_desired == 0
                || amount_desired > MAX_INT_8_BYTES
                || remaining_for_sale == 0
                || remaining_for_sale > amount_for_sale
            {
                return Err(format!(
                    "invalid MetaDEx order seq {} invariants in snapshot",
                    seq
                ));
            }
            if metadex_orders
                .insert(
                    seq,
                    MetaDexOrder {
                        txid,
                        block_height,
                        seller,
                        property_for_sale,
                        amount_for_sale,
                        property_desired,
                        amount_desired,
                        remaining_for_sale,
                    },
                )
                .is_some()
            {
                return Err(format!("duplicate MetaDEx order seq {} in snapshot", seq));
            }
        }

        let mut nft_ranges: BTreeMap<u32, Vec<NonFungibleRange>> = BTreeMap::new();
        let mut pegs: BTreeMap<u32, PegState> = BTreeMap::new();
        if version >= 2 {
            let nft_prop_count = r.read_count(8)?;
            for _ in 0..nft_prop_count {
                let pid = r.read_u32()?;
                let range_count = r.read_count(28)?;
                let mut ranges = Vec::with_capacity(range_count.min(4096));
                let mut prev_end: u64 = 0;
                for _ in 0..range_count {
                    let start = r.read_u64()?;
                    let end = r.read_u64()?;
                    let owner = r.read_str()?;
                    let issuer_data = r.read_str()?;
                    let holder_data = r.read_str()?;
                    if start == 0 || start > end || end > MAX_INT_8_BYTES || start <= prev_end {
                        return Err(format!(
                            "invalid or overlapping NFT range [{}..={}] for #{} in snapshot",
                            start, end, pid
                        ));
                    }
                    prev_end = end;
                    ranges.push(NonFungibleRange {
                        start,
                        end,
                        owner,
                        issuer_data,
                        holder_data,
                    });
                }
                if nft_ranges.insert(pid, ranges).is_some() {
                    return Err(format!("duplicate NFT property #{} in snapshot", pid));
                }
            }

            let peg_count = r.read_count(25)?;
            for _ in 0..peg_count {
                let pid = r.read_u32()?;
                let cfg_len = r.read_u32()? as usize;
                if cfg_len == 0 || cfg_len > MAX_STR_LEN || cfg_len > r.remaining() {
                    return Err(format!("invalid PegConfig length {} in snapshot", cfg_len));
                }
                let cfg_bytes = r.read_exact(cfg_len)?;
                let mut cfg_pos = 0usize;
                let config = PegConfig::decode_exact(cfg_bytes, &mut cfg_pos)
                    .map_err(|e| format!("invalid PegConfig for #{} in snapshot: {}", pid, e))?;
                if cfg_pos != cfg_bytes.len() {
                    return Err(format!("trailing bytes in PegConfig for #{}", pid));
                }
                let bond_reserve = r.read_u64()?;
                if bond_reserve > MAX_INT_8_BYTES {
                    return Err(format!("bond_reserve overflow for #{} in snapshot", pid));
                }
                let pending_withdraw = match r.read_u8()? {
                    0 => None,
                    1 => {
                        let amount = r.read_u64()?;
                        let request_height = r.read_u32()?;
                        let execute_after_height = r.read_u32()?;
                        if amount == 0 || amount > MAX_INT_8_BYTES {
                            return Err(format!(
                                "invalid pending_withdraw amount for #{} in snapshot",
                                pid
                            ));
                        }
                        Some(PendingBondWithdraw {
                            amount,
                            request_height,
                            execute_after_height,
                        })
                    }
                    other => {
                        return Err(format!(
                            "invalid pending_withdraw tag {} in snapshot",
                            other
                        ))
                    }
                };
                let red_count = r.read_count(12)?;
                let mut pending_redemptions = BTreeMap::new();
                for _ in 0..red_count {
                    let addr = r.read_str()?;
                    let amt = r.read_u64()?;
                    if amt == 0 || amt > MAX_INT_8_BYTES {
                        return Err("invalid pending redemption amount in snapshot".to_string());
                    }
                    if pending_redemptions.insert(addr, amt).is_some() {
                        return Err("duplicate pending redemption in snapshot".to_string());
                    }
                }
                let att_count = r.read_count(24)?;
                let mut oracle_attestations = BTreeMap::new();
                for _ in 0..att_count {
                    let oracle = r.read_str()?;
                    let price = r.read_u64()?;
                    let backed_supply = r.read_u64()?;
                    let height = r.read_u32()?;
                    if price == 0 || price > MAX_INT_8_BYTES || backed_supply > MAX_INT_8_BYTES {
                        return Err("invalid oracle attestation in snapshot".to_string());
                    }
                    if oracle_attestations
                        .insert(
                            oracle,
                            OracleAttestation {
                                price,
                                backed_supply,
                                height,
                            },
                        )
                        .is_some()
                    {
                        return Err("duplicate oracle attestation in snapshot".to_string());
                    }
                }
                if pegs
                    .insert(
                        pid,
                        PegState {
                            config,
                            bond_reserve,
                            pending_withdraw,
                            pending_redemptions,
                            oracle_attestations,
                        },
                    )
                    .is_some()
                {
                    return Err(format!("duplicate peg #{} in snapshot", pid));
                }
            }
        }

        let pq_recovery = if version >= 4 {
            let pq_min_indexed_height = r.read_u32()?;
            if pq_min_indexed_height > tip_height {
                return Err(format!(
                    "pq_recovery min_indexed_height {} > snapshot tip_height {}",
                    pq_min_indexed_height, tip_height
                ));
            }
            // Minimum bytes per address entry: 4B addr_len + 1B addr + 4B bind_count + 109B single binding = 118B
            let addr_count = r.read_count(118)?;
            let mut bindings_by_address = BTreeMap::new();
            for _ in 0..addr_count {
                let addr = r.read_str()?;
                if addr.is_empty()
                    || addr.len() > 128
                    || !addr.bytes().all(|b| (0x21..=0x7e).contains(&b))
                    || crate::pq_recovery::is_exodus_str(&addr)
                {
                    return Err("invalid MCQR sender address in snapshot".to_string());
                }
                // Minimum bytes per binding: 1B scheme + 32B root + 4B height + 4B pos + 4B txid_len + 64B txid = 109B
                let bind_count = r.read_count(109)?;
                if bind_count == 0 {
                    return Err("empty MCQR binding list for address in snapshot".to_string());
                }
                let mut list = Vec::with_capacity(bind_count.min(1024));
                let mut prev_order: Option<(u32, usize)> = None;
                for _ in 0..bind_count {
                    let scheme_u8 = r.read_u8()?;
                    let scheme = mastercoin_wire::pq_hash::McqrScheme::from_u8(scheme_u8)
                        .map_err(|e| format!("invalid MCQR scheme in snapshot: {}", e))?;
                    let root_slice = r.read_exact(32)?;
                    let mut pq_root = [0u8; 32];
                    pq_root.copy_from_slice(root_slice);
                    if pq_root == [0u8; 32] {
                        return Err("all-zero MCQR pq_root in snapshot".to_string());
                    }
                    let block_height = r.read_u32()?;
                    if block_height < pq_min_indexed_height || block_height > tip_height {
                        return Err(format!(
                            "MCQR binding block_height {} outside {}..={} in snapshot",
                            block_height, pq_min_indexed_height, tip_height
                        ));
                    }
                    let position_in_block = r.read_u32()? as usize;
                    if let Some(prev) = prev_order {
                        if (block_height, position_in_block) <= prev {
                            return Err(
                                "non-monotonic MCQR (block_height, position_in_block) in snapshot"
                                    .to_string(),
                            );
                        }
                    }
                    prev_order = Some((block_height, position_in_block));
                    let txid = r.read_str()?;
                    if txid.len() != 64
                        || !txid
                            .bytes()
                            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
                    {
                        return Err("non-canonical 64-hex MCQR txid in snapshot".to_string());
                    }
                    list.push(crate::pq_recovery::IndexedMcqrBinding {
                        sender: addr.clone(),
                        scheme,
                        pq_root,
                        block_height,
                        position_in_block,
                        txid,
                    });
                }
                if bindings_by_address.insert(addr, list).is_some() {
                    return Err("duplicate MCQR sender address in snapshot".to_string());
                }
            }
            PqRecoveryState {
                min_indexed_height: pq_min_indexed_height,
                bindings_by_address,
            }
        } else {
            PqRecoveryState::seed_from_snapshot(tip_height)
        };

        if r.remaining() != 0 {
            return Err(format!(
                "snapshot has {} unexpected trailing bytes",
                r.remaining()
            ));
        }

        let voting =
            VotingState::seed_from_snapshot(tip_height, &properties, &balances, &reserved, &frozen);

        Ok(OmniState {
            network,
            tip_height,
            tip_hash,
            next_main_property_id,
            next_test_property_id,
            properties,
            crowdsales,
            balances,
            reserved,
            frozen,
            metadex_orders,
            nft_ranges,
            pegs,
            next_order_seq,
            tx_count,
            valid_tx_count,
            tx_history: BTreeMap::new(),
            block_txs: BTreeMap::new(),
            address_txs: BTreeMap::new(),
            // Snapshots carry no query indexes, so history below the next block
            // to be indexed is unknown. A genesis snapshot (`tip_height == 0`)
            // missed nothing and stays complete from `0`.
            query_indexed_from_height: if tip_height == 0 {
                0
            } else {
                tip_height.saturating_add(1)
            },
            voting,
            pq_recovery,
        })
    }
}

/// Extract `(version, type_int, type_name, property_id, amount_willets)` from an `OmniPayload`.
fn describe_payload(payload: &OmniPayload) -> (u16, u16, &'static str, Option<u32>, Option<u64>) {
    match payload {
        OmniPayload::SimpleSend { property_id, amount } => (0, 0, "Simple Send", Some(*property_id), Some(*amount)),
        OmniPayload::SendToOwners { property_id, amount, distribution_property } => {
            let ver = if *distribution_property != *property_id { 1 } else { 0 };
            (ver, 3, "Send To Owners", Some(*property_id), Some(*amount))
        }
        OmniPayload::SendAll { .. } => (0, 4, "Send All", None, None),
        OmniPayload::SendNonFungible { property_id, token_start, token_end } => {
            let count = token_end.checked_sub(*token_start).and_then(|d| d.checked_add(1));
            (0, 5, "Send Non-Fungible Tokens", Some(*property_id), count)
        }
        OmniPayload::SendToMany { property_id, outputs } => {
            let total = outputs.iter().fold(0u64, |acc, (_, amt)| acc.saturating_add(*amt));
            (0, 7, "Send To Many", Some(*property_id), Some(total))
        }
        OmniPayload::DexSell { property_id, amount_for_sale, .. } => (1, 20, "DEx Sell Offer", Some(*property_id), Some(*amount_for_sale)),
        OmniPayload::DexAccept { property_id, amount } => (0, 22, "DEx Accept Offer", Some(*property_id), Some(*amount)),
        OmniPayload::MetaDexTrade { property_for_sale, amount_for_sale, .. } => (0, 25, "MetaDEx trade", Some(*property_for_sale), Some(*amount_for_sale)),
        OmniPayload::MetaDexCancelPrice { property_for_sale, amount_for_sale, .. } => (0, 26, "MetaDEx cancel-price", Some(*property_for_sale), Some(*amount_for_sale)),
        OmniPayload::MetaDexCancelPair { property_for_sale, .. } => (0, 27, "MetaDEx cancel-pair", Some(*property_for_sale), None),
        OmniPayload::MetaDexCancelEcosystem { .. } => (0, 28, "MetaDEx cancel-ecosystem", None, None),
        OmniPayload::IssuanceFixed { amount, .. } => (0, 50, "Create Property - Fixed", None, Some(*amount)),
        OmniPayload::IssuanceVariable { .. } => (0, 51, "Create Property - Variable", None, None),
        OmniPayload::CloseCrowdsale { property_id } => (0, 53, "Close Crowdsale", Some(*property_id), None),
        OmniPayload::IssuanceManaged { .. } => (0, 54, "Create Property - Manual", None, None),
        OmniPayload::Grant { property_id, amount, .. } => (0, 55, "Grant Property Tokens", Some(*property_id), Some(*amount)),
        OmniPayload::Revoke { property_id, amount, .. } => (0, 56, "Revoke Property Tokens", Some(*property_id), Some(*amount)),
        OmniPayload::IssuanceManagedPegged { .. } => (0, 54, "Create Property - Pegged", None, None),
        OmniPayload::BondDeposit { property_id, amount } => (0, 57, "Peg Bond Deposit", Some(*property_id), Some(*amount)),
        OmniPayload::IssueAgainstBond { property_id, amount } => (0, 58, "Peg Issue Against Bond", Some(*property_id), Some(*amount)),
        OmniPayload::RedeemRequest { property_id, amount } => (0, 59, "Peg Redeem Request", Some(*property_id), Some(*amount)),
        OmniPayload::BondWithdraw { property_id, amount, .. } => (0, 60, "Peg Bond Withdraw", Some(*property_id), Some(*amount)),
        OmniPayload::PriceAttestation { property_id, .. } => (0, 61, "Peg Price Attestation", Some(*property_id), None),
        OmniPayload::OracleSetUpdate { property_id, .. } => (0, 62, "Peg Oracle Set Update", Some(*property_id), None),
        OmniPayload::ChangeIssuer { property_id } => (0, 70, "Change Issuer Address", Some(*property_id), None),
        OmniPayload::EnableFreezing { property_id } => (0, 71, "Enable Freezing", Some(*property_id), None),
        OmniPayload::DisableFreezing { property_id } => (0, 72, "Disable Freezing", Some(*property_id), None),
        OmniPayload::AddDelegate { property_id } => (0, 73, "Add Delegate", Some(*property_id), None),
        OmniPayload::RemoveDelegate { property_id } => (0, 74, "Remove Delegate", Some(*property_id), None),
        OmniPayload::FreezeTokens { property_id, amount, .. } => (0, 185, "Freeze Property Tokens", Some(*property_id), Some(*amount)),
        OmniPayload::UnfreezeTokens { property_id, amount, .. } => (0, 186, "Unfreeze Property Tokens", Some(*property_id), Some(*amount)),
        OmniPayload::AnyData { .. } => (0, 200, "AnyData", None, None),
        OmniPayload::SetNonFungibleData { property_id, .. } => (0, 201, "Set Non-Fungible Token Data", Some(*property_id), None),
        OmniPayload::DeactivateFeature { .. } => (0, 65533, "Feature Deactivation", None, None),
        OmniPayload::ActivateFeature { .. } => (0, 65534, "Feature Activation", None, None),
        OmniPayload::OmniCoreAlert { .. } => (0, 65535, "Omni Core Alert", None, None),
        // Savings / rate-limit types (#241): decoded for display only; `apply_tx_inner`
        // still rejects them ("not yet indexed") until the features are implemented.
        // Names follow `src/omnicore/tx.cpp` `strTransactionType`; Type 14 has no C++
        // name yet, so it uses the one in `design/RATE-LIMITED-ADDRESSES.md` §3.
        OmniPayload::SimpleSendReversible { property_id, amount, .. } => (1, 0, "Simple Send", Some(*property_id), Some(*amount)),
        OmniPayload::SavingsMark { .. } => (0, 10, "Savings", None, None),
        OmniPayload::SavingsClawbackSend { .. }
        | OmniPayload::SavingsCompromisedSweep { .. }
        | OmniPayload::SavingsEarlyFinalize { .. } => (0, 11, "Savings COMPROMISED", None, None),
        OmniPayload::RateLimitMark { property_id, .. } => (0, 12, "Rate-Limiting", Some(*property_id), None),
        OmniPayload::RateLimitRemove { property_id } => (0, 14, "Remove Rate-Limiting", Some(*property_id), None),
        OmniPayload::Unknown { version, tx_type, .. } => (*version, *tx_type, "Unknown", None, None),
    }
}

/// Verify that `reserve` satisfies pegged-currency coverage for `total_tokens`
/// (Phase A fixed ratio, or Phase B conservative lower-median oracle quorum with buffer bps).
fn check_peg_coverage(peg: &PegState, total_tokens: u64, reserve: u64) -> Result<(), String> {
    match peg.config.mode {
        PegMode::PhaseA => {
            let req = (total_tokens as u128) * (peg.config.ratio_num as u128);
            let cap = (reserve as u128) * (peg.config.ratio_den as u128);
            if req > cap {
                return Err("peg coverage insufficient for Phase A bond ratio".to_string());
            }
            Ok(())
        }
        PegMode::PhaseB => {
            let mut prices: Vec<u64> = peg.oracle_attestations.values().map(|a| a.price).collect();
            if prices.len() < peg.config.oracle_threshold as usize {
                return Err("Phase B missing oracle quorum".to_string());
            }
            prices.sort_unstable();
            // Conservative lower median prevents a single high outlier in an even quorum from inflating capacity
            let median_price = prices[(prices.len() - 1) / 2] as u128;
            let bond_usd = ((reserve as u128) * median_price) / 100_000_000u128;
            let req = (total_tokens as u128) * (peg.config.coverage_buffer_bps as u128);
            let cap = bond_usd * 10_000u128;
            if req > cap {
                return Err("peg coverage insufficient for Phase B buffered bond ratio".to_string());
            }
            Ok(())
        }
    }
}

/// Split and update all NFT token ranges covering `[req_start..=req_end]`, verifying
/// complete contiguous coverage (and optional `required_owner`), then canonically
/// coalesce adjacent ranges with identical `(owner, issuer_data, holder_data)`.
fn rewrite_nft_range<F>(
    ranges: &mut Vec<NonFungibleRange>,
    req_start: u64,
    req_end: u64,
    required_owner: Option<&str>,
    mut mutate: F,
) -> Result<(), String>
where
    F: FnMut(&mut NonFungibleRange),
{
    let mut cursor = req_start;
    let mut covered = false;
    for r in ranges.iter() {
        if r.end < cursor {
            continue;
        }
        if r.start > cursor {
            return Err(format!("NFT token {} does not exist", cursor));
        }
        if let Some(req_owner) = required_owner {
            if r.owner != req_owner {
                return Err(format!(
                    "sender does not own NFT token {} (owner={})",
                    cursor, r.owner
                ));
            }
        }
        if r.end >= req_end {
            covered = true;
            break;
        }
        cursor = r.end + 1;
    }
    if !covered {
        return Err(format!(
            "NFT range [{}..={}] is not fully covered (missing token {})",
            req_start, req_end, cursor
        ));
    }

    let mut next: Vec<NonFungibleRange> = Vec::with_capacity(ranges.len() + 2);
    for r in ranges.drain(..) {
        if r.end < req_start || r.start > req_end {
            next.push(r);
            continue;
        }
        // Left un-touched prefix
        if r.start < req_start {
            next.push(NonFungibleRange {
                start: r.start,
                end: req_start - 1,
                owner: r.owner.clone(),
                issuer_data: r.issuer_data.clone(),
                holder_data: r.holder_data.clone(),
            });
        }
        // Middle overlapped slice
        let mut mid = NonFungibleRange {
            start: r.start.max(req_start),
            end: r.end.min(req_end),
            owner: r.owner.clone(),
            issuer_data: r.issuer_data.clone(),
            holder_data: r.holder_data.clone(),
        };
        mutate(&mut mid);
        next.push(mid);
        // Right un-touched suffix
        if r.end > req_end {
            next.push(NonFungibleRange {
                start: req_end + 1,
                end: r.end,
                owner: r.owner,
                issuer_data: r.issuer_data,
                holder_data: r.holder_data,
            });
        }
    }

    // Coalesce adjacent ranges with identical owner + issuer_data + holder_data
    let mut merged: Vec<NonFungibleRange> = Vec::with_capacity(next.len());
    for r in next {
        if let Some(last) = merged.last_mut() {
            if last.end.checked_add(1) == Some(r.start)
                && last.owner == r.owner
                && last.issuer_data == r.issuer_data
                && last.holder_data == r.holder_data
            {
                last.end = r.end;
                continue;
            }
        }
        merged.push(r);
    }
    *ranges = merged;
    Ok(())
}

/// Minimal unsigned 256-bit big-integer mirroring Bitcoin Core's `arith_uint256`
/// for bit-exact `calculateFundraiser` crowdsale math (`src/omnicore/sp.cpp:253-341`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct U256([u64; 4]); // big-endian limbs: [hi, mid_hi, mid_lo, lo]

impl U256 {
    const ZERO: Self = Self([0, 0, 0, 0]);

    fn from_u64(v: u64) -> Self {
        Self([0, 0, 0, v])
    }

    fn is_zero(self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    fn to_u64_saturating(self) -> u64 {
        if self.0[0] != 0 || self.0[1] != 0 || self.0[2] != 0 {
            u64::MAX
        } else {
            self.0[3]
        }
    }

    fn add(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in (0..4).rev() {
            let sum = (self.0[i] as u128) + (rhs.0[i] as u128) + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        Self(out)
    }

    fn sub(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        for i in (0..4).rev() {
            let a = self.0[i] as u128;
            let b = (rhs.0[i] as u128) + borrow;
            if a >= b {
                out[i] = (a - b) as u64;
                borrow = 0;
            } else {
                out[i] = ((1u128 << 64) + a - b) as u64;
                borrow = 1;
            }
        }
        Self(out)
    }

    fn mul_u64(self, rhs: u64) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in (0..4).rev() {
            let prod = (self.0[i] as u128) * (rhs as u128) + carry;
            out[i] = prod as u64;
            carry = prod >> 64;
        }
        Self(out)
    }

    fn mul(self, rhs: Self) -> Self {
        let mut acc = [0u128; 4];
        for i in (0..4).rev() {
            for j in (0..4).rev() {
                // Big-endian indices: limb i has weight 2^(64*(3-i)), limb j has 2^(64*(3-j)).
                // Sum index k satisfies (3-k) = (3-i)+(3-j) => k = i + j - 3.
                if i + j >= 3 {
                    let k = i + j - 3;
                    let prod = (self.0[i] as u128) * (rhs.0[j] as u128);
                    let mut cur = k;
                    let mut add_lo = prod & 0xFFFF_FFFF_FFFF_FFFF;
                    let mut add_hi = prod >> 64;
                    loop {
                        let s = acc[cur] + add_lo;
                        acc[cur] = s & 0xFFFF_FFFF_FFFF_FFFF;
                        let carry = (s >> 64) + add_hi;
                        if carry == 0 || cur == 0 {
                            break;
                        }
                        cur -= 1;
                        add_lo = carry & 0xFFFF_FFFF_FFFF_FFFF;
                        add_hi = carry >> 64;
                    }
                }
            }
        }
        Self([acc[0] as u64, acc[1] as u64, acc[2] as u64, acc[3] as u64])
    }

    fn bit(&self, bit_idx: usize) -> u64 {
        let limb = 3 - (bit_idx / 64);
        (self.0[limb] >> (bit_idx % 64)) & 1
    }

    fn set_bit(&mut self, bit_idx: usize) {
        let limb = 3 - (bit_idx / 64);
        self.0[limb] |= 1u64 << (bit_idx % 64);
    }

    fn shl1(self) -> Self {
        Self([
            (self.0[0] << 1) | (self.0[1] >> 63),
            (self.0[1] << 1) | (self.0[2] >> 63),
            (self.0[2] << 1) | (self.0[3] >> 63),
            self.0[3] << 1,
        ])
    }

    fn div_rem(self, divisor: Self) -> (Self, Self) {
        assert!(!divisor.is_zero(), "U256 division by zero");
        let mut q = Self::ZERO;
        let mut r = Self::ZERO;
        for bit_idx in (0..256).rev() {
            r = r.shl1();
            r.0[3] |= self.bit(bit_idx);
            if r >= divisor {
                r = r.sub(divisor);
                q.set_bit(bit_idx);
            }
        }
        (q, r)
    }

    fn div(self, divisor: Self) -> Self {
        self.div_rem(divisor).0
    }

    fn rem(self, divisor: Self) -> Self {
        self.div_rem(divisor).1
    }
}

/// Bit-exact Rust port of `mastercore::calculateFundraiser` (`src/omnicore/sp.cpp:253-341`).
#[allow(clippy::too_many_arguments)]
pub fn calculate_fundraiser(
    inflate_amount: bool,
    amt_transfer: u64,
    bonus_perc: u8,
    fundraiser_secs: u64,
    current_secs: u64,
    num_props: u64,
    issuer_perc: u8,
    total_tokens: u64,
) -> (u64, u64, bool) {
    let weeks_sec = U256::from_u64(604_800);
    let precision = U256::from_u64(1_000_000_000_000);
    let percentage_precision = U256::from_u64(100);
    let satoshi_precision = U256::from_u64(100_000_000);
    let max_int64 = U256::from_u64(MAX_INT_8_BYTES);

    let bonus_seconds = if current_secs < fundraiser_secs {
        U256::from_u64(fundraiser_secs - current_secs)
    } else {
        U256::ZERO
    };

    let weeks = bonus_seconds
        .div(weeks_sec)
        .mul(precision)
        .add(bonus_seconds.rem(weeks_sec).mul(precision).div(weeks_sec));

    let eb_percentage = weeks.mul_u64(bonus_perc as u64);
    let bonus_percentage = precision
        .mul(percentage_precision)
        .add(eb_percentage)
        .div(percentage_precision);

    let issuer_percentage = U256::from_u64(issuer_perc as u64)
        .mul(precision)
        .div(percentage_precision);

    let mut created_tokens = U256::from_u64(amt_transfer);
    if inflate_amount {
        created_tokens = created_tokens.mul(satoshi_precision);
    }
    created_tokens = created_tokens.mul_u64(num_props).mul(bonus_percentage);

    let issuer_tokens = created_tokens
        .div(satoshi_precision)
        .div(precision)
        .mul(issuer_percentage.div(percentage_precision))
        .mul(precision);

    let mut created_tokens_int = created_tokens.div(precision).div(satoshi_precision);
    let mut issuer_tokens_int = issuer_tokens
        .div(precision)
        .div(satoshi_precision)
        .div(percentage_precision);

    let new_total_created = U256::from_u64(total_tokens)
        .add(created_tokens_int)
        .add(issuer_tokens_int);

    let mut close_crowdsale = false;
    if new_total_created > max_int64 {
        if total_tokens >= MAX_INT_8_BYTES {
            return (0, 0, true);
        }
        let max_creatable = max_int64.sub(U256::from_u64(total_tokens));
        let created = created_tokens_int.add(issuer_tokens_int);
        let ratio = created
            .mul(precision)
            .mul(satoshi_precision)
            .div(max_creatable);
        issuer_tokens_int = issuer_tokens_int
            .mul(precision)
            .mul(satoshi_precision)
            .div(ratio);
        created_tokens_int = max_creatable.sub(issuer_tokens_int);
        close_crowdsale = true;
    }

    (
        created_tokens_int.to_u64_saturating(),
        issuer_tokens_int.to_u64_saturating(),
        close_crowdsale,
    )
}

/// Bit-exact Rust port of `mastercore::GetMissedIssuerBonus` (`src/omnicore/sp.cpp:200-235`).
pub fn calculate_missed_issuer_bonus(
    user_created: u64,
    issuer_created: u64,
    issuer_percentage: u8,
) -> u64 {
    let amount_credited_users = U256::from_u64(user_created);
    let amount_already_issuer = U256::from_u64(issuer_created);
    let amount_total = amount_credited_users.add(amount_already_issuer);
    let max_int64 = U256::from_u64(MAX_INT_8_BYTES);
    if amount_total >= max_int64 {
        return 0;
    }
    let exact_bonus = amount_credited_users
        .mul_u64(issuer_percentage as u64)
        .div(U256::from_u64(100));
    if exact_bonus <= amount_already_issuer {
        return 0;
    }
    let mut amount_missing = exact_bonus.sub(amount_already_issuer);
    let new_total = amount_total.add(amount_missing);
    if new_total > max_int64 {
        amount_missing = max_int64.sub(amount_total);
    }
    amount_missing.to_u64_saturating()
}

impl OmniState {
    fn close_crowdsale_with_missed_bonus(
        &mut self,
        cs_pid: u32,
        issuer: &str,
        user_created: u64,
        issuer_created: u64,
        issuer_percentage: u8,
    ) {
        let missed = calculate_missed_issuer_bonus(user_created, issuer_created, issuer_percentage);
        if missed > 0 && self.credit(issuer, cs_pid, missed).is_ok() {
            if let Some(prop) = self.properties.get_mut(&cs_pid) {
                prop.total_tokens = prop.total_tokens.saturating_add(missed);
            }
            if let Some(cs) = self.crowdsales.get_mut(&cs_pid) {
                cs.issuer_created = cs.issuer_created.saturating_add(missed);
            }
        }
        if let Some(cs) = self.crowdsales.get_mut(&cs_pid) {
            cs.active = false;
        }
    }

    /// Expire any active crowdsales whose deadline has strictly elapsed
    /// (`eraseExpiredCrowdsale` in `src/omnicore/sp.cpp:430-457`: `blockTime > deadline`),
    /// crediting `GetMissedIssuerBonus` to the issuer.
    pub fn expire_crowdsales(&mut self, block_time: u64) {
        if block_time == 0 {
            return;
        }
        let expired: Vec<(u32, String, u64, u64, u8)> = self
            .crowdsales
            .values()
            .filter(|cs| cs.active && block_time > cs.deadline)
            .map(|cs| {
                (
                    cs.property_id,
                    cs.issuer.clone(),
                    cs.user_created,
                    cs.issuer_created,
                    cs.issuer_percentage,
                )
            })
            .collect();
        for (pid, issuer, u_created, i_created, i_perc) in expired {
            self.close_crowdsale_with_missed_bonus(pid, &issuer, u_created, i_created, i_perc);
        }
    }

    /// Passive crowdsale participation triggered by a valid `SimpleSend` (or pre-`FEATURE_GRANTEFFECTS`
    /// `Grant`) to an active crowdsale issuer (`logicHelper_CrowdsaleParticipation` in `tx.cpp` +
    /// `calculateFundraiser` in `sp.cpp`).
    fn apply_crowdsale_participation(
        &mut self,
        sender: &str,
        receiver: &str,
        property_sent: u32,
        amount_sent: u64,
        block_time: u64,
    ) {
        let Some((cs_pid, amount_per_unit, deadline, early_bonus, issuer_percentage)) = self
            .crowdsales
            .values()
            .find(|cs| {
                cs.active
                    && cs.issuer == receiver
                    && cs.property_id_desired == property_sent
                    && (block_time == 0 || block_time <= cs.deadline)
            })
            .map(|cs| {
                (
                    cs.property_id,
                    cs.amount_per_unit,
                    cs.deadline,
                    cs.early_bonus,
                    cs.issuer_percentage,
                )
            })
        else {
            return;
        };

        let inflate_amount = self
            .properties
            .get(&property_sent)
            .map(|p| p.property_type != 2)
            .unwrap_or(false);
        let current_total = self
            .properties
            .get(&cs_pid)
            .map(|p| p.total_tokens)
            .unwrap_or(0);
        let (user_tokens, issuer_tokens, close_crowdsale) = calculate_fundraiser(
            inflate_amount,
            amount_sent,
            early_bonus,
            deadline,
            block_time,
            amount_per_unit,
            issuer_percentage,
            current_total,
        );
        let mut minted_user = 0u64;
        let mut minted_issuer = 0u64;
        if user_tokens > 0 && self.credit(sender, cs_pid, user_tokens).is_ok() {
            minted_user = user_tokens;
        }
        if issuer_tokens > 0 && self.credit(receiver, cs_pid, issuer_tokens).is_ok() {
            minted_issuer = issuer_tokens;
        }
        if let Some(prop) = self.properties.get_mut(&cs_pid) {
            prop.total_tokens = prop
                .total_tokens
                .saturating_add(minted_user)
                .saturating_add(minted_issuer);
        }
        if let Some(cs) = self.crowdsales.get_mut(&cs_pid) {
            cs.user_created = cs.user_created.saturating_add(minted_user);
            cs.issuer_created = cs.issuer_created.saturating_add(minted_issuer);
            if close_crowdsale {
                // `eraseMaxedCrowdsale` closes without `GetMissedIssuerBonus` (sp.cpp:407-419)
                cs.active = false;
            }
        }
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
        Self::from_state(OmniState::new(network), max_reorg_depth)
    }

    pub fn from_state(state: OmniState, max_reorg_depth: usize) -> Self {
        Self {
            state,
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
        self.connect_block_with_time(height, block_hash, 0, txs)
    }

    /// Connect a block of parsed Omni transactions at `(height, block_hash, block_time)`.
    pub fn connect_block_with_time(
        &mut self,
        height: u32,
        block_hash: String,
        block_time: u64,
        txs: &[ParsedOmniTx],
    ) -> Vec<IndexedTxResult> {
        self.snapshots.insert(height, self.state.clone());
        while self.snapshots.len() > self.max_reorg_depth {
            if let Some(&oldest) = self.snapshots.keys().next() {
                self.snapshots.remove(&oldest);
            }
        }

        // Expire any crowdsales whose deadline has elapsed prior to processing block transactions
        self.state.expire_crowdsales(block_time);

        let mut results = Vec::with_capacity(txs.len());
        for tx in txs {
            results.push(self.state.apply_tx_at(tx, height, block_time));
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

#[cfg(test)]
mod describe_payload_tests {
    use super::*;
    use mastercoin_wire::payload::SavingsMarkSubaction;

    #[test]
    fn savings_and_ratelimit_payloads_have_expected_name_and_type() {
        let cases = [
            (
                OmniPayload::SimpleSendReversible { property_id: 3, amount: 50, window_blocks: 6 },
                (1, 0, "Simple Send", Some(3), Some(50)),
            ),
            (
                OmniPayload::SavingsMark {
                    subaction: SavingsMarkSubaction::SetOrTighten,
                    window_blocks: 144,
                },
                (0, 10, "Savings", None, None),
            ),
            (
                OmniPayload::SavingsClawbackSend { target_txid: [0x11; 32] },
                (0, 11, "Savings COMPROMISED", None, None),
            ),
            (
                OmniPayload::SavingsCompromisedSweep { address_bytes: vec![0x00; 21] },
                (0, 11, "Savings COMPROMISED", None, None),
            ),
            (
                OmniPayload::SavingsEarlyFinalize { target_txid: [0x22; 32] },
                (0, 11, "Savings COMPROMISED", None, None),
            ),
            (
                OmniPayload::RateLimitMark {
                    property_id: 3,
                    cap: 100,
                    window_blocks: 144,
                    removal_delay: 1008,
                },
                (0, 12, "Rate-Limiting", Some(3), None),
            ),
            (
                OmniPayload::RateLimitRemove { property_id: 3 },
                (0, 14, "Remove Rate-Limiting", Some(3), None),
            ),
        ];
        for (payload, expected) in cases {
            let described = describe_payload(&payload);
            assert_eq!(described, expected, "{:?}", payload);
            // The displayed version and type must also match the packet header.
            let pkt = payload.encode();
            assert_eq!(pkt[..2], described.0.to_be_bytes(), "{:?}", payload);
            assert_eq!(pkt[2..4], described.1.to_be_bytes(), "{:?}", payload);
        }
    }
}
