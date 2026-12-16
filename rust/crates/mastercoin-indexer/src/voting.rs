//! Tier 1 Zero-Consensus DAC / Token-Holder Snapshot Voting index & deterministic tallying.
//!
//! Normative specification: `doc/mastercoin/DAC-VOTING-DESIGN.md` (§3).
//!
//! Design invariants:
//! - Strictly L1-deterministic from Bitcoin blocks (`OPEN-4` default A); zero consensus changes.
//! - Query-index state only: excluded from consensus `OmniState::state_hash()` and `PartialEq`,
//!   and moved out via `std::mem::take` inside `apply_tx` so per-tx consensus rollback stays O(1).
//! - Automatically rolled back on Bitcoin chain reorgs via `ReorgSafeIndexer`.
//! - 128-bit exact integer arithmetic for quorum and threshold checks (zero floating point).

use std::collections::{BTreeMap, BTreeSet};

use mastercoin_wire::vote::{
    proposal_id_from_hex, proposal_id_to_hex, McvtMessage, FLAG_ALLOW_OFFCHAIN_BALLOTS,
    FLAG_INCLUDE_RESERVES, MAX_VOTE_WINDOW,
};
use mastercoin_wire::OmniPayload;

use crate::state::PropertyInfo;

/// Mainnet Exodus burn/crowdsale address (excluded from voting `eligible_supply`).
const EXODUS_MAINNET_STR: &str = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
/// Testnet/regtest Exodus address (excluded from voting `eligible_supply`).
const EXODUS_TESTNET_STR: &str = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv";

fn is_exodus_str(addr: &str) -> bool {
    addr == EXODUS_MAINNET_STR || addr == EXODUS_TESTNET_STR
}

/// Lifecycle / tally verdict of an indexed Tier 1 proposal (`DAC-VOTING-DESIGN.md` §3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposalStatus {
    Active,
    Passed,
    RejectedQuorum,
    RejectedThreshold,
}

impl ProposalStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ProposalStatus::Active => "ACTIVE",
            ProposalStatus::Passed => "PASSED",
            ProposalStatus::RejectedQuorum => "REJECTED_QUORUM",
            ProposalStatus::RejectedThreshold => "REJECTED_THRESHOLD",
        }
    }
}

/// Latest confirmed on-chain ballot recorded for a single voter address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedVote {
    pub voter: String,
    pub choice: u8,
    pub block_height: u32,
    pub position_in_block: usize,
    pub txid: String,
}

/// Indexed Tier 1 `MCVT` v1 proposal created via `AnyData` (Type 200, opcode `0x01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedProposal {
    /// Canonical 64-char lowercase hex txid of the `PROPOSAL_CREATE` transaction.
    pub proposal_id: String,
    /// Canonical Omni sender address of the `PROPOSAL_CREATE` transaction.
    pub proposer: String,
    /// Bitcoin block height in which `PROPOSAL_CREATE` confirmed.
    pub proposal_block: u32,
    pub property_id: u32,
    pub snapshot_height: u32,
    pub close_height: u32,
    pub options_count: u8,
    pub quorum_bps: u16,
    pub threshold_bps: u16,
    pub flags: u8,
    pub proposal_hash: [u8; 32],
    pub min_proposer_bps: u16,
    /// Latest valid on-chain vote per canonical voter address.
    pub votes: BTreeMap<String, IndexedVote>,
}

impl IndexedProposal {
    pub fn allow_offchain_ballots(&self) -> bool {
        (self.flags & FLAG_ALLOW_OFFCHAIN_BALLOTS) != 0
    }

    pub fn include_reserves(&self) -> bool {
        (self.flags & FLAG_INCLUDE_RESERVES) != 0
    }
}

/// Deterministic tally result computed strictly from `snapshot_height` balances and recorded ballots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalTally {
    pub status: ProposalStatus,
    /// Total eligible voting supply at `snapshot_height` (excludes frozen & Exodus addresses).
    pub eligible_supply: u128,
    /// Sum of snapshot weights across all valid voters (including Abstain `choice == 0`).
    pub participating_weight: u128,
    /// Snapshot weight cast for Abstain (`choice == 0`).
    pub abstain_weight: u128,
    /// Sum of snapshot weights cast for non-abstain options (`1..=options_count`).
    pub non_abstain_weight: u128,
    /// True iff `eligible_supply > 0` and `participating_weight * 10_000 >= eligible_supply * quorum_bps`.
    pub quorum_met: bool,
    /// Winning choice (`1..=options_count`) if a unique non-abstain choice meets `threshold_bps`.
    pub winning_choice: Option<u8>,
    /// Number of unique voters with strictly positive snapshot weight (`> 0`).
    pub voter_count: usize,
    /// Total unique addresses that submitted a syntactically valid in-window ballot.
    pub total_ballots: usize,
    /// Snapshot weight per choice index (`0 = Abstain`, `1..=options_count = options`).
    pub option_weights: Vec<u128>,
}

/// Compact height-versioned query index for Tier 1 DAC snapshot voting.
#[derive(Debug, Clone, Default)]
pub struct VotingState {
    /// Earliest block height covered by this voting history (`0` for genesis sync,
    /// `tip_height` when seeded from an `MSCSNAP2` consensus snapshot).
    pub min_indexed_height: u32,
    /// Block height at which each property was created (`1` and `2` exist at height `0`).
    pub property_created_height: BTreeMap<u32, u32>,
    /// Property-scoped height-versioned available balance checkpoints `pid -> addr -> [(height, willets)]`.
    pub balance_history: BTreeMap<u32, BTreeMap<String, Vec<(u32, u64)>>>,
    /// Property-scoped height-versioned reserved balance checkpoints `pid -> addr -> [(height, willets)]`.
    pub reserved_history: BTreeMap<u32, BTreeMap<String, Vec<(u32, u64)>>>,
    /// Property-scoped height-versioned frozen flag checkpoints `pid -> addr -> [(height, is_frozen)]`.
    pub frozen_history: BTreeMap<u32, BTreeMap<String, Vec<(u32, bool)>>>,
    /// Indexed valid Tier 1 proposals keyed by lowercase 64-hex `proposal_id`.
    pub proposals: BTreeMap<String, IndexedProposal>,
}

impl VotingState {
    pub fn new() -> Self {
        let mut property_created_height = BTreeMap::new();
        property_created_height.insert(1, 0);
        property_created_height.insert(2, 0);
        Self {
            min_indexed_height: 0,
            property_created_height,
            balance_history: BTreeMap::new(),
            reserved_history: BTreeMap::new(),
            frozen_history: BTreeMap::new(),
            proposals: BTreeMap::new(),
        }
    }

    /// Seed baseline checkpoints when loading a legacy `MSCSNAP2` consensus snapshot.
    pub fn seed_from_snapshot(
        tip_height: u32,
        properties: &BTreeMap<u32, PropertyInfo>,
        balances: &BTreeMap<(String, u32), u64>,
        reserved: &BTreeMap<(String, u32), u64>,
        frozen: &BTreeSet<(String, u32)>,
    ) -> Self {
        let mut s = Self::new();
        s.min_indexed_height = tip_height;
        for &pid in properties.keys() {
            s.property_created_height.entry(pid).or_insert(tip_height);
        }
        for ((addr, pid), &v) in balances {
            if v > 0 {
                s.balance_history
                    .entry(*pid)
                    .or_default()
                    .insert(addr.clone(), vec![(tip_height, v)]);
            }
        }
        for ((addr, pid), &v) in reserved {
            if v > 0 {
                s.reserved_history
                    .entry(*pid)
                    .or_default()
                    .insert(addr.clone(), vec![(tip_height, v)]);
            }
        }
        for (addr, pid) in frozen {
            s.frozen_history
                .entry(*pid)
                .or_default()
                .insert(addr.clone(), vec![(tip_height, true)]);
        }
        s
    }

    fn push_u64_checkpoint(
        map: &mut BTreeMap<u32, BTreeMap<String, Vec<(u32, u64)>>>,
        key: &(String, u32),
        height: u32,
        value: u64,
    ) {
        let hist = map
            .entry(key.1)
            .or_default()
            .entry(key.0.clone())
            .or_default();
        if let Some(last) = hist.last_mut() {
            if last.0 == height {
                last.1 = value;
                return;
            }
            if last.1 == value {
                return;
            }
        }
        hist.push((height, value));
    }

    fn push_bool_checkpoint(
        map: &mut BTreeMap<u32, BTreeMap<String, Vec<(u32, bool)>>>,
        key: &(String, u32),
        height: u32,
        value: bool,
    ) {
        let hist = map
            .entry(key.1)
            .or_default()
            .entry(key.0.clone())
            .or_default();
        if let Some(last) = hist.last_mut() {
            if last.0 == height {
                last.1 = value;
                return;
            }
            if last.1 == value {
                return;
            }
        }
        hist.push((height, value));
    }

    /// Record only the keys whose property existence, balance, reserve, or frozen flag
    /// changed during a valid L1 transaction at `block_height`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_tx_deltas(
        &mut self,
        block_height: u32,
        prev_properties: &BTreeMap<u32, PropertyInfo>,
        new_properties: &BTreeMap<u32, PropertyInfo>,
        prev_balances: &BTreeMap<(String, u32), u64>,
        new_balances: &BTreeMap<(String, u32), u64>,
        prev_reserved: &BTreeMap<(String, u32), u64>,
        new_reserved: &BTreeMap<(String, u32), u64>,
        prev_frozen: &BTreeSet<(String, u32)>,
        new_frozen: &BTreeSet<(String, u32)>,
    ) {
        for &pid in new_properties.keys() {
            if !prev_properties.contains_key(&pid) {
                self.property_created_height.insert(pid, block_height);
            }
        }

        for (k, &new_v) in new_balances {
            let old_v = prev_balances.get(k).copied().unwrap_or(0);
            if old_v != new_v {
                Self::push_u64_checkpoint(&mut self.balance_history, k, block_height, new_v);
            }
        }
        for (k, &old_v) in prev_balances {
            if old_v != 0 && !new_balances.contains_key(k) {
                Self::push_u64_checkpoint(&mut self.balance_history, k, block_height, 0);
            }
        }

        for (k, &new_v) in new_reserved {
            let old_v = prev_reserved.get(k).copied().unwrap_or(0);
            if old_v != new_v {
                Self::push_u64_checkpoint(&mut self.reserved_history, k, block_height, new_v);
            }
        }
        for (k, &old_v) in prev_reserved {
            if old_v != 0 && !new_reserved.contains_key(k) {
                Self::push_u64_checkpoint(&mut self.reserved_history, k, block_height, 0);
            }
        }

        for k in new_frozen {
            if !prev_frozen.contains(k) {
                Self::push_bool_checkpoint(&mut self.frozen_history, k, block_height, true);
            }
        }
        for k in prev_frozen {
            if !new_frozen.contains(k) {
                Self::push_bool_checkpoint(&mut self.frozen_history, k, block_height, false);
            }
        }
    }

    /// Inspect a valid L1 `AnyData` transaction and index any conforming `MCVT` v1
    /// `PROPOSAL_CREATE` or `PROPOSAL_VOTE` message (`DAC-VOTING-DESIGN.md` §3.1).
    ///
    /// Non-MCVT or malformed/out-of-window MCVT messages are silently ignored here without
    /// affecting L1 `AnyData` transaction validity.
    pub fn process_anydata(
        &mut self,
        txid: &str,
        sender: &str,
        payload: &OmniPayload,
        block_height: u32,
        position_in_block: usize,
    ) {
        let Some(Ok(msg)) = McvtMessage::from_anydata_payload(payload) else {
            return;
        };

        match msg {
            McvtMessage::ProposalCreate(create) => {
                // Proposal ID is the canonical 32-byte txid (lowercase 64 hex chars).
                let Ok(txid_bytes) = proposal_id_from_hex(txid) else {
                    return;
                };
                let proposal_id = proposal_id_to_hex(&txid_bytes);
                if self.proposals.contains_key(&proposal_id) {
                    return;
                }
                // Snapshot height must be within indexed history and never in the future.
                if create.snapshot_height < self.min_indexed_height
                    || create.snapshot_height > block_height
                {
                    return;
                }
                // Close height must be strictly after proposal_block and within MAX_VOTE_WINDOW.
                if create.close_height <= block_height
                    || create.close_height > block_height.saturating_add(MAX_VOTE_WINDOW)
                {
                    return;
                }
                // Target property must exist at snapshot_height.
                let Some(&created_h) = self.property_created_height.get(&create.property_id) else {
                    return;
                };
                if created_h > create.snapshot_height {
                    return;
                }

                self.proposals.insert(
                    proposal_id.clone(),
                    IndexedProposal {
                        proposal_id,
                        proposer: sender.to_string(),
                        proposal_block: block_height,
                        property_id: create.property_id,
                        snapshot_height: create.snapshot_height,
                        close_height: create.close_height,
                        options_count: create.options_count,
                        quorum_bps: create.quorum_bps,
                        threshold_bps: create.threshold_bps,
                        flags: create.flags,
                        proposal_hash: create.proposal_hash,
                        min_proposer_bps: create.min_proposer_bps,
                        votes: BTreeMap::new(),
                    },
                );
            }
            McvtMessage::ProposalVote(vote) => {
                let target_id = proposal_id_to_hex(&vote.proposal_id);
                let Some(proposal) = self.proposals.get_mut(&target_id) else {
                    return;
                };
                // Vote must confirm within [proposal_block, close_height].
                if block_height < proposal.proposal_block || block_height > proposal.close_height {
                    return;
                }
                // Choice must be 0 (Abstain) or 1..=options_count.
                if vote.choice > proposal.options_count {
                    return;
                }

                let replace = match proposal.votes.get(sender) {
                    None => true,
                    Some(prev) => {
                        (block_height, position_in_block)
                            >= (prev.block_height, prev.position_in_block)
                    }
                };
                if replace {
                    proposal.votes.insert(
                        sender.to_string(),
                        IndexedVote {
                            voter: sender.to_string(),
                            choice: vote.choice,
                            block_height,
                            position_in_block,
                            txid: txid.to_ascii_lowercase(),
                        },
                    );
                }
            }
        }
    }

    /// Look up `(address, property_id)` available balance at `height` (end-of-block).
    pub fn balance_at(&self, address: &str, property_id: u32, height: u32) -> u64 {
        let Some(hist) = self
            .balance_history
            .get(&property_id)
            .and_then(|m| m.get(address))
        else {
            return 0;
        };
        let idx = hist.partition_point(|&(h, _)| h <= height);
        if idx == 0 {
            0
        } else {
            hist[idx - 1].1
        }
    }

    /// Look up `(address, property_id)` reserved balance at `height` (end-of-block).
    pub fn reserved_at(&self, address: &str, property_id: u32, height: u32) -> u64 {
        let Some(hist) = self
            .reserved_history
            .get(&property_id)
            .and_then(|m| m.get(address))
        else {
            return 0;
        };
        let idx = hist.partition_point(|&(h, _)| h <= height);
        if idx == 0 {
            0
        } else {
            hist[idx - 1].1
        }
    }

    /// Look up whether `(address, property_id)` was frozen at `height` (end-of-block).
    pub fn is_frozen_at(&self, address: &str, property_id: u32, height: u32) -> bool {
        let Some(hist) = self
            .frozen_history
            .get(&property_id)
            .and_then(|m| m.get(address))
        else {
            return false;
        };
        let idx = hist.partition_point(|&(h, _)| h <= height);
        if idx == 0 {
            false
        } else {
            hist[idx - 1].1
        }
    }

    /// Compute voting weight of `address` for `proposal` at `proposal.snapshot_height`.
    pub fn voter_weight(&self, proposal: &IndexedProposal, address: &str) -> u128 {
        if is_exodus_str(address)
            || self.is_frozen_at(address, proposal.property_id, proposal.snapshot_height)
        {
            return 0;
        }
        let avail = self.balance_at(address, proposal.property_id, proposal.snapshot_height) as u128;
        if proposal.include_reserves() {
            let res =
                self.reserved_at(address, proposal.property_id, proposal.snapshot_height) as u128;
            avail.saturating_add(res)
        } else {
            avail
        }
    }

    /// Deterministically compute the full tally for `proposal_id` as of `current_height`.
    pub fn compute_tally(
        &self,
        proposal_id: &str,
        current_height: u32,
    ) -> Option<(&IndexedProposal, ProposalTally)> {
        let key = proposal_id.to_ascii_lowercase();
        let proposal = self.proposals.get(&key)?;

        // Collect only candidate addresses that ever held available (or reserved) balance of this property.
        let mut candidates: BTreeSet<&str> = BTreeSet::new();
        if let Some(holders) = self.balance_history.get(&proposal.property_id) {
            for addr in holders.keys() {
                candidates.insert(addr.as_str());
            }
        }
        if proposal.include_reserves() {
            if let Some(holders) = self.reserved_history.get(&proposal.property_id) {
                for addr in holders.keys() {
                    candidates.insert(addr.as_str());
                }
            }
        }

        let mut eligible_supply: u128 = 0;
        for addr in candidates {
            eligible_supply = eligible_supply.saturating_add(self.voter_weight(proposal, addr));
        }

        let mut option_weights = vec![0u128; proposal.options_count as usize + 1];
        let mut participating_weight: u128 = 0;
        let mut non_abstain_weight: u128 = 0;
        let mut voter_count: usize = 0;

        for vote in proposal.votes.values() {
            let w = self.voter_weight(proposal, &vote.voter);
            if w > 0 {
                voter_count += 1;
            }
            if let Some(slot) = option_weights.get_mut(vote.choice as usize) {
                *slot = slot.saturating_add(w);
            }
            participating_weight = participating_weight.saturating_add(w);
            if vote.choice != 0 {
                non_abstain_weight = non_abstain_weight.saturating_add(w);
            }
        }
        let abstain_weight = option_weights[0];

        // 128-bit exact integer quorum check (`DAC-VOTING-DESIGN.md` §3.3).
        let quorum_met = eligible_supply > 0
            && participating_weight.saturating_mul(10_000)
                >= eligible_supply.saturating_mul(proposal.quorum_bps as u128);

        // 128-bit exact integer winning choice check (threshold_bps >= 5001 guarantees uniqueness).
        let mut winners = Vec::new();
        if non_abstain_weight > 0 {
            let rhs = non_abstain_weight.saturating_mul(proposal.threshold_bps as u128);
            for (idx, &w) in option_weights.iter().enumerate().skip(1) {
                if w.saturating_mul(10_000) >= rhs {
                    winners.push(idx as u8);
                }
            }
        }
        let winning_choice = if winners.len() == 1 {
            Some(winners[0])
        } else {
            None
        };

        // Once tip_height reaches close_height, block `close_height` is finalized and no
        // further in-window transactions can confirm (`DAC-VOTING-DESIGN.md` §3.3 "At close_height").
        let status = if current_height < proposal.close_height {
            ProposalStatus::Active
        } else if !quorum_met {
            ProposalStatus::RejectedQuorum
        } else if winning_choice.is_some() {
            ProposalStatus::Passed
        } else {
            ProposalStatus::RejectedThreshold
        };

        Some((
            proposal,
            ProposalTally {
                status,
                eligible_supply,
                participating_weight,
                abstain_weight,
                non_abstain_weight,
                quorum_met,
                winning_choice,
                voter_count,
                total_ballots: proposal.votes.len(),
                option_weights,
            },
        ))
    }

    /// List all indexed proposals (optionally filtered by `property_id`), deterministically sorted
    /// by `(proposal_block, proposal_id)`.
    pub fn list_proposals(
        &self,
        property_id: Option<u32>,
        current_height: u32,
    ) -> Vec<(&IndexedProposal, ProposalTally)> {
        let mut rows: Vec<(&IndexedProposal, ProposalTally)> = self
            .proposals
            .values()
            .filter(|p| property_id.map_or(true, |pid| p.property_id == pid))
            .filter_map(|p| self.compute_tally(&p.proposal_id, current_height))
            .collect();
        rows.sort_by(|(a, _), (b, _)| {
            a.proposal_block
                .cmp(&b.proposal_block)
                .then_with(|| a.proposal_id.cmp(&b.proposal_id))
        });
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use mastercoin_wire::vote::{
        McvtMessage, ProposalCreate, ProposalVote, FLAG_ALLOW_OFFCHAIN_BALLOTS,
        FLAG_INCLUDE_RESERVES, MAX_VOTE_WINDOW,
    };
    use mastercoin_wire::{Address, Network, OmniPayload};

    use crate::parse::ParsedOmniTx;
    use crate::state::ReorgSafeIndexer;

    fn mk_tx(
        txid_byte: u8,
        sender: &str,
        reference: Option<&str>,
        payload: OmniPayload,
    ) -> ParsedOmniTx {
        let raw_payload = payload.encode();
        ParsedOmniTx {
            txid: format!("{:02x}", txid_byte).repeat(32),
            sender: sender.to_string(),
            reference: reference.map(str::to_string),
            stm_outputs: BTreeMap::new(),
            raw_payload,
            payload,
        }
    }

    fn pkh_addr(tag: u8) -> String {
        Address::p2pkh_from_pubkey(&[tag; 33], Network::Regtest).encode()
    }

    fn p2pkh_omni_bytes(tag: u8) -> Vec<u8> {
        let a = Address::p2pkh_from_pubkey(&[tag; 33], Network::Regtest);
        match a.kind {
            mastercoin_wire::AddressKind::P2pkh(h) => {
                let mut v = Vec::with_capacity(21);
                v.push(0x6f);
                v.extend_from_slice(&h);
                v
            }
            _ => unreachable!(),
        }
    }

    #[test]
    fn test_voting_lifecycle_flash_borrow_immunity_replacement_and_reorg() {
        let mut idx = ReorgSafeIndexer::new(Network::Regtest, 16);
        let issuer = pkh_addr(0x02);
        let alice = pkh_addr(0x03);
        let bob = pkh_addr(0x04);
        let charlie = pkh_addr(0x05);

        // Block 101: Create managed property #3 and grant 700 to Alice, 300 to Bob (total = 1000).
        let r101 = idx.connect_block(
            101,
            "h101".into(),
            &[
                mk_tx(
                    0x01,
                    &issuer,
                    None,
                    OmniPayload::IssuanceManaged {
                        ecosystem: 1,
                        property_type: 2,
                        previous_property_id: 0,
                        category: "DAC".into(),
                        subcategory: "Gov".into(),
                        name: "TestDAC".into(),
                        url: String::new(),
                        data: String::new(),
                    },
                ),
                mk_tx(
                    0x02,
                    &issuer,
                    Some(&alice),
                    OmniPayload::Grant {
                        property_id: 3,
                        amount: 700_0000_0000,
                        info: String::new(),
                    },
                ),
                mk_tx(
                    0x03,
                    &issuer,
                    Some(&bob),
                    OmniPayload::Grant {
                        property_id: 3,
                        amount: 300_0000_0000,
                        info: String::new(),
                    },
                ),
            ],
        );
        assert!(r101.iter().all(|r| r.valid));

        // Block 102: Snapshot block (Alice=700, Bob=300, Charlie=0).
        idx.connect_block(102, "h102".into(), &[]);

        // Block 103: Alice transfers ALL 700 tokens to Charlie AFTER snapshot block 102.
        let r103 = idx.connect_block(
            103,
            "h103".into(),
            &[mk_tx(
                0x04,
                &alice,
                Some(&charlie),
                OmniPayload::SimpleSend {
                    property_id: 3,
                    amount: 700_0000_0000,
                },
            )],
        );
        assert!(r103[0].valid);
        assert_eq!(idx.state.balance_of(&alice, 3), 0);
        assert_eq!(idx.state.balance_of(&charlie, 3), 700_0000_0000);

        // Block 104: Create proposal referencing snapshot_height=102, close_height=106.
        let prop_txid_bytes = [0xaa; 32];
        let prop_id_hex = proposal_id_to_hex(&prop_txid_bytes);
        let create_payload = McvtMessage::ProposalCreate(ProposalCreate {
            property_id: 3,
            snapshot_height: 102,
            close_height: 106,
            options_count: 2,
            quorum_bps: 5_000,
            threshold_bps: 6_667,
            flags: FLAG_ALLOW_OFFCHAIN_BALLOTS,
            proposal_hash: [0x99; 32],
            min_proposer_bps: 100,
        })
        .to_anydata_payload()
        .unwrap();

        let r104 = idx.connect_block(
            104,
            "h104".into(),
            &[mk_tx(0xaa, &bob, None, create_payload)],
        );
        assert!(r104[0].valid);

        // Block 105:
        // - Charlie (flash-borrower, 0 at height 102) votes choice=2 -> must contribute 0 weight!
        // - Alice (700 at height 102, 0 now) votes choice=2 then replaces with choice=1 in same block!
        // - Bob (300 at height 102) votes choice=2.
        let vote_c2 = McvtMessage::ProposalVote(ProposalVote {
            proposal_id: prop_txid_bytes,
            choice: 2,
        })
        .to_anydata_payload()
        .unwrap();
        let vote_c1 = McvtMessage::ProposalVote(ProposalVote {
            proposal_id: prop_txid_bytes,
            choice: 1,
        })
        .to_anydata_payload()
        .unwrap();

        idx.connect_block(
            105,
            "h105".into(),
            &[
                mk_tx(0xb1, &charlie, None, vote_c2.clone()),
                mk_tx(0xb2, &alice, None, vote_c2.clone()),
                mk_tx(0xb3, &alice, None, vote_c1.clone()),
                mk_tx(0xb4, &bob, None, vote_c2.clone()),
            ],
        );

        // Still ACTIVE at height 105 (<= close_height 106).
        let (_, tally105) = idx.state.voting.compute_tally(&prop_id_hex, 105).unwrap();
        assert_eq!(tally105.status, ProposalStatus::Active);
        assert_eq!(tally105.eligible_supply, 1000_0000_0000);
        assert_eq!(tally105.participating_weight, 1000_0000_0000);
        assert_eq!(tally105.option_weights, vec![0, 700_0000_0000, 300_0000_0000]);
        assert_eq!(tally105.voter_count, 2); // Alice + Bob (Charlie had 0 snapshot weight)
        assert_eq!(tally105.total_ballots, 3);
        assert!(tally105.quorum_met);
        assert_eq!(tally105.winning_choice, Some(1)); // 700/1000 = 70% >= 66.67%

        // Block 106 (close_height): Bob switches to choice=1; accepted inside block close_height,
        // and once block 106 is finalized (tip_height == close_height), the proposal resolves to PASSED!
        idx.connect_block(106, "h106".into(), &[mk_tx(0xb5, &bob, None, vote_c1)]);
        let (_, tally106) = idx.state.voting.compute_tally(&prop_id_hex, 106).unwrap();
        assert_eq!(tally106.status, ProposalStatus::Passed);
        assert_eq!(tally106.winning_choice, Some(1));
        assert_eq!(tally106.option_weights, vec![0, 1000_0000_0000, 0]);

        // Block 107 (after close_height): Alice attempts late vote choice=2 -> MUST be ignored!
        idx.connect_block(107, "h107".into(), &[mk_tx(0xb6, &alice, None, vote_c2)]);
        let (_, tally107) = idx.state.voting.compute_tally(&prop_id_hex, 107).unwrap();
        assert_eq!(tally107.status, ProposalStatus::Passed);
        assert_eq!(tally107.winning_choice, Some(1));
        assert_eq!(tally107.option_weights, vec![0, 1000_0000_0000, 0]);

        // Reorg rollback to before block 106: Bob's block-106 switch and block-107 close roll back cleanly.
        idx.rollback_to_before(106).unwrap();
        let (_, tally_reorg) = idx.state.voting.compute_tally(&prop_id_hex, idx.state.tip_height).unwrap();
        assert_eq!(tally_reorg.status, ProposalStatus::Active);
        assert_eq!(tally_reorg.option_weights, vec![0, 700_0000_0000, 300_0000_0000]);
    }

    #[test]
    fn test_frozen_exclusion_reserve_flag_quorum_abstain_and_tie() {
        let mut idx = ReorgSafeIndexer::new(Network::Regtest, 16);
        let issuer = pkh_addr(0x02);
        let alice = pkh_addr(0x03);
        let bob = pkh_addr(0x04);
        let frozen_user = pkh_addr(0x05);
        let frozen_addr_bytes = p2pkh_omni_bytes(0x05);

        // Block 10: Managed property #3 with freezing enabled.
        // Alice=400, Bob=400, FrozenUser=200, Exodus=100 (unspendable burn).
        idx.connect_block(
            10,
            "h10".into(),
            &[
                mk_tx(
                    0x10,
                    &issuer,
                    None,
                    OmniPayload::IssuanceManaged {
                        ecosystem: 1,
                        property_type: 2,
                        previous_property_id: 0,
                        category: "DAC".into(),
                        subcategory: "Gov".into(),
                        name: "FreezeDAC".into(),
                        url: String::new(),
                        data: String::new(),
                    },
                ),
                mk_tx(
                    0x11,
                    &issuer,
                    None,
                    OmniPayload::EnableFreezing { property_id: 3 },
                ),
                mk_tx(
                    0x12,
                    &issuer,
                    Some(&alice),
                    OmniPayload::Grant {
                        property_id: 3,
                        amount: 400_0000_0000,
                        info: String::new(),
                    },
                ),
                mk_tx(
                    0x13,
                    &issuer,
                    Some(&bob),
                    OmniPayload::Grant {
                        property_id: 3,
                        amount: 400_0000_0000,
                        info: String::new(),
                    },
                ),
                mk_tx(
                    0x14,
                    &issuer,
                    Some(&frozen_user),
                    OmniPayload::Grant {
                        property_id: 3,
                        amount: 200_0000_0000,
                        info: String::new(),
                    },
                ),
                mk_tx(
                    0x15,
                    &issuer,
                    Some(EXODUS_TESTNET_STR),
                    OmniPayload::Grant {
                        property_id: 3,
                        amount: 100_0000_0000,
                        info: String::new(),
                    },
                ),
                mk_tx(
                    0x16,
                    &issuer,
                    None,
                    OmniPayload::FreezeTokens {
                        property_id: 3,
                        amount: 0,
                        address_bytes: frozen_addr_bytes.clone(),
                    },
                ),
            ],
        );

        // Block 11: Alice puts 200 tokens into a resting MetaDEx order (leaving 200 avail, 200 reserved).
        idx.connect_block(
            11,
            "h11".into(),
            &[mk_tx(
                0x17,
                &alice,
                None,
                OmniPayload::MetaDexTrade {
                    property_for_sale: 3,
                    amount_for_sale: 200_0000_0000,
                    property_desired: 1,
                    amount_desired: 100_0000_0000,
                },
            )],
        );

        // Block 12: Unfreeze frozen_user AFTER snapshot height 11, and create two proposals referencing snapshot 11:
        // - Prop A (flags=0): excludes reserves -> eligible_supply = Alice(200) + Bob(400) = 600 (Frozen & Exodus excluded).
        // - Prop B (flags=FLAG_INCLUDE_RESERVES): includes reserves -> eligible_supply = Alice(400) + Bob(400) = 800.
        let prop_a_id = [0xc1; 32];
        let prop_b_id = [0xc2; 32];
        let prop_a_create = McvtMessage::ProposalCreate(ProposalCreate {
            property_id: 3,
            snapshot_height: 11,
            close_height: 13,
            options_count: 2,
            quorum_bps: 7_500, // 75% quorum
            threshold_bps: 5_001,
            flags: 0,
            proposal_hash: [0x11; 32],
            min_proposer_bps: 0,
        })
        .to_anydata_payload()
        .unwrap();
        let prop_b_create = McvtMessage::ProposalCreate(ProposalCreate {
            property_id: 3,
            snapshot_height: 11,
            close_height: 13,
            options_count: 2,
            quorum_bps: 5_000,
            threshold_bps: 5_001,
            flags: FLAG_INCLUDE_RESERVES,
            proposal_hash: [0x22; 32],
            min_proposer_bps: 0,
        })
        .to_anydata_payload()
        .unwrap();

        idx.connect_block(
            12,
            "h12".into(),
            &[
                mk_tx(
                    0x18,
                    &issuer,
                    None,
                    OmniPayload::UnfreezeTokens {
                        property_id: 3,
                        amount: 0,
                        address_bytes: frozen_addr_bytes,
                    },
                ),
                mk_tx(0xc1, &alice, None, prop_a_create),
                mk_tx(0xc2, &alice, None, prop_b_create),
            ],
        );

        // Block 13 (close_height):
        // Prop A: Alice(200) votes YES(1), Bob(400) votes ABSTAIN(0), frozen_user(0 at h11) votes NO(2).
        //   -> participating = 600/600 (100% >= 75% quorum), non_abstain = 200, YES = 200/200 (100% >= 50.01%) -> PASSED!
        // Prop B: Alice(400 incl reserve) votes YES(1), Bob(400) votes NO(2) -> 50/50 tie -> REJECTED_THRESHOLD!
        idx.connect_block(
            13,
            "h13".into(),
            &[
                mk_tx(
                    0xd1,
                    &alice,
                    None,
                    McvtMessage::ProposalVote(ProposalVote {
                        proposal_id: prop_a_id,
                        choice: 1,
                    })
                    .to_anydata_payload()
                    .unwrap(),
                ),
                mk_tx(
                    0xd2,
                    &bob,
                    None,
                    McvtMessage::ProposalVote(ProposalVote {
                        proposal_id: prop_a_id,
                        choice: 0, // Abstain counts for quorum only!
                    })
                    .to_anydata_payload()
                    .unwrap(),
                ),
                mk_tx(
                    0xd3,
                    &frozen_user,
                    None,
                    McvtMessage::ProposalVote(ProposalVote {
                        proposal_id: prop_a_id,
                        choice: 2,
                    })
                    .to_anydata_payload()
                    .unwrap(),
                ),
                mk_tx(
                    0xd4,
                    &alice,
                    None,
                    McvtMessage::ProposalVote(ProposalVote {
                        proposal_id: prop_b_id,
                        choice: 1,
                    })
                    .to_anydata_payload()
                    .unwrap(),
                ),
                mk_tx(
                    0xd5,
                    &bob,
                    None,
                    McvtMessage::ProposalVote(ProposalVote {
                        proposal_id: prop_b_id,
                        choice: 2,
                    })
                    .to_anydata_payload()
                    .unwrap(),
                ),
            ],
        );

        // Block 14: Both proposals closed.
        idx.connect_block(14, "h14".into(), &[]);

        let (_, ta) = idx
            .state
            .voting
            .compute_tally(&proposal_id_to_hex(&prop_a_id), 14)
            .unwrap();
        assert_eq!(ta.eligible_supply, 600_0000_0000);
        assert_eq!(ta.participating_weight, 600_0000_0000);
        assert_eq!(ta.abstain_weight, 400_0000_0000);
        assert_eq!(ta.non_abstain_weight, 200_0000_0000);
        assert_eq!(ta.voter_count, 2); // frozen_user had 0 weight at snapshot 11
        assert!(ta.quorum_met);
        assert_eq!(ta.winning_choice, Some(1));
        assert_eq!(ta.status, ProposalStatus::Passed);

        let (_, tb) = idx
            .state
            .voting
            .compute_tally(&proposal_id_to_hex(&prop_b_id), 14)
            .unwrap();
        assert_eq!(tb.eligible_supply, 800_0000_0000);
        assert_eq!(tb.option_weights, vec![0, 400_0000_0000, 400_0000_0000]);
        assert!(tb.quorum_met);
        assert_eq!(tb.winning_choice, None);
        assert_eq!(tb.status, ProposalStatus::RejectedThreshold);
    }

    #[test]
    fn test_invalid_proposals_rejected_quorum_and_consensus_state_hash_invariance() {
        let mut idx_mcvt = ReorgSafeIndexer::new(Network::Regtest, 8);
        let mut idx_plain = ReorgSafeIndexer::new(Network::Regtest, 8);
        let alice = pkh_addr(0x03);

        // Create property #3 at block 50 on both indexers.
        let issue = mk_tx(
            0x01,
            &alice,
            None,
            OmniPayload::IssuanceFixed {
                ecosystem: 1,
                property_type: 1, // indivisible
                previous_property_id: 0,
                category: "DAC".into(),
                subcategory: "Shares".into(),
                name: "Shares".into(),
                url: String::new(),
                data: String::new(),
                amount: 1000,
            },
        );
        idx_mcvt.connect_block(50, "h50".into(), &[issue.clone()]);
        idx_plain.connect_block(50, "h50".into(), &[issue]);

        // Block 51: Test invalid proposals + valid proposal (quorum=60%, no votes -> REJECTED_QUORUM):
        // 1. Future snapshot_height (52 > 51) -> ignored
        let future_snap = McvtMessage::ProposalCreate(ProposalCreate {
            property_id: 3,
            snapshot_height: 52,
            close_height: 60,
            options_count: 2,
            quorum_bps: 1000,
            threshold_bps: 5001,
            flags: 0,
            proposal_hash: [0x01; 32],
            min_proposer_bps: 0,
        })
        .to_anydata_payload()
        .unwrap();
        // 2. Snapshot before property existed (49 < 50) -> ignored
        let pre_prop = McvtMessage::ProposalCreate(ProposalCreate {
            property_id: 3,
            snapshot_height: 49,
            close_height: 60,
            options_count: 2,
            quorum_bps: 1000,
            threshold_bps: 5001,
            flags: 0,
            proposal_hash: [0x02; 32],
            min_proposer_bps: 0,
        })
        .to_anydata_payload()
        .unwrap();
        // 3. Window exceeds MAX_VOTE_WINDOW -> ignored
        let too_long = McvtMessage::ProposalCreate(ProposalCreate {
            property_id: 3,
            snapshot_height: 51,
            close_height: 51 + MAX_VOTE_WINDOW + 1,
            options_count: 2,
            quorum_bps: 1000,
            threshold_bps: 5001,
            flags: 0,
            proposal_hash: [0x03; 32],
            min_proposer_bps: 0,
        })
        .to_anydata_payload()
        .unwrap();
        // 4. Malformed MCVT payload -> L1 tx STILL valid, voting index ignores it
        let malformed = OmniPayload::AnyData {
            data: b"MCVT\x01\x01short".to_vec(),
        };
        // 5. Valid proposal that fails quorum (60% required, 0 votes cast)
        let valid_low_quorum = McvtMessage::ProposalCreate(ProposalCreate {
            property_id: 3,
            snapshot_height: 51,
            close_height: 52,
            options_count: 2,
            quorum_bps: 6000,
            threshold_bps: 5001,
            flags: 0,
            proposal_hash: [0x05; 32],
            min_proposer_bps: 0,
        })
        .to_anydata_payload()
        .unwrap();

        let res = idx_mcvt.connect_block(
            51,
            "h51".into(),
            &[
                mk_tx(0xe1, &alice, None, future_snap),
                mk_tx(0xe2, &alice, None, pre_prop),
                mk_tx(0xe3, &alice, None, too_long),
                mk_tx(0xe4, &alice, None, malformed),
                mk_tx(0xe5, &alice, None, valid_low_quorum),
            ],
        );
        // Zero consensus changes: every L1 AnyData tx remains valid!
        assert!(res.iter().all(|r| r.valid));
        assert_eq!(idx_mcvt.state.voting.proposals.len(), 1);

        // Equivalent 5 ordinary AnyData txs produce the EXACT same consensus state_hash!
        let plain_any = OmniPayload::AnyData {
            data: b"plain".to_vec(),
        };
        idx_plain.connect_block(
            51,
            "h51".into(),
            &[
                mk_tx(0xe1, &alice, None, plain_any.clone()),
                mk_tx(0xe2, &alice, None, plain_any.clone()),
                mk_tx(0xe3, &alice, None, plain_any.clone()),
                mk_tx(0xe4, &alice, None, plain_any.clone()),
                mk_tx(0xe5, &alice, None, plain_any),
            ],
        );
        assert_eq!(idx_mcvt.state.state_hash(), idx_plain.state.state_hash());
        assert_eq!(idx_mcvt.state, idx_plain.state);

        // After close_height=52 -> REJECTED_QUORUM.
        idx_mcvt.connect_block(53, "h53".into(), &[]);
        let pid_hex = proposal_id_to_hex(&[0xe5; 32]);
        let (_, t) = idx_mcvt.state.voting.compute_tally(&pid_hex, 53).unwrap();
        assert_eq!(t.status, ProposalStatus::RejectedQuorum);
        assert!(!t.quorum_met);

        // Snapshot restore sets min_indexed_height=53, so a proposal targeting pre-snapshot height 51
        // (even on built-in property #1) is safely ignored rather than tallying 0 supply.
        let snap_bytes = idx_mcvt.state.to_snapshot_bytes();
        let mut restored = crate::state::OmniState::from_snapshot_bytes(&snap_bytes).unwrap();
        assert_eq!(restored.voting.min_indexed_height, 53);
        let pre_snap_omni = McvtMessage::ProposalCreate(ProposalCreate {
            property_id: 1,
            snapshot_height: 51,
            close_height: 60,
            options_count: 2,
            quorum_bps: 1000,
            threshold_bps: 5001,
            flags: 0,
            proposal_hash: [0x09; 32],
            min_proposer_bps: 0,
        })
        .to_anydata_payload()
        .unwrap();
        let r_restored = restored.apply_tx(&mk_tx(0xf1, &alice, None, pre_snap_omni), 54);
        assert!(r_restored.valid);
        assert!(restored.voting.proposals.is_empty());
    }

    #[test]
    fn test_abstain_only_out_of_range_choice_and_u128_high_supply_math() {
        let mut vs = VotingState::new();
        vs.property_created_height.insert(9, 1);
        let a = pkh_addr(0x11);
        let b = pkh_addr(0x12);
        let c = pkh_addr(0x13);
        // Combined eligible_supply = 1.5 * u64::MAX (> u64::MAX) to exercise exact u128 math!
        let big: u64 = u64::MAX / 2;
        let holders = vs.balance_history.entry(9).or_default();
        holders.insert(a.clone(), vec![(1, big)]);
        holders.insert(b.clone(), vec![(1, big)]);
        holders.insert(c.clone(), vec![(1, big)]);

        let pid_abstain = [0x51; 32];
        let pid_big = [0x52; 32];
        vs.process_anydata(
            &proposal_id_to_hex(&pid_abstain),
            &a,
            &McvtMessage::ProposalCreate(ProposalCreate {
                property_id: 9,
                snapshot_height: 1,
                close_height: 3,
                options_count: 2,
                quorum_bps: 3_000,
                threshold_bps: 5_001,
                flags: 0,
                proposal_hash: [0xaa; 32],
                min_proposer_bps: 0,
            })
            .to_anydata_payload()
            .unwrap(),
            2,
            0,
        );
        vs.process_anydata(
            &proposal_id_to_hex(&pid_big),
            &a,
            &McvtMessage::ProposalCreate(ProposalCreate {
                property_id: 9,
                snapshot_height: 1,
                close_height: 3,
                options_count: 2,
                quorum_bps: 6_666,
                threshold_bps: 6_667,
                flags: 0,
                proposal_hash: [0xbb; 32],
                min_proposer_bps: 0,
            })
            .to_anydata_payload()
            .unwrap(),
            2,
            1,
        );

        // Abstain-only proposal meets quorum (33.33% >= 30%) but has non_abstain=0 -> REJECTED_THRESHOLD.
        vs.process_anydata(
            &"61".repeat(32),
            &a,
            &McvtMessage::ProposalVote(ProposalVote {
                proposal_id: pid_abstain,
                choice: 0,
            })
            .to_anydata_payload()
            .unwrap(),
            3,
            0,
        );

        // Big supply proposal: A and B vote YES(1), C votes NO(2); then A sends out-of-range choice=5
        // which MUST be ignored and preserve A's YES(1) vote!
        // Note: 2/3 = 66.6666...% < 66.67% (6667 bps) -> exact integer math MUST reject (REJECTED_THRESHOLD)!
        for (idx, (voter, choice)) in [(a.as_str(), 1u8), (b.as_str(), 1), (c.as_str(), 2), (a.as_str(), 5)]
            .iter()
            .enumerate()
        {
            vs.process_anydata(
                &format!("{:02x}", 0x70 + idx).repeat(32),
                voter,
                &McvtMessage::ProposalVote(ProposalVote {
                    proposal_id: pid_big,
                    choice: *choice,
                })
                .to_anydata_payload()
                .unwrap(),
                3,
                idx + 1,
            );
        }

        let (_, t_abs) = vs.compute_tally(&proposal_id_to_hex(&pid_abstain), 4).unwrap();
        assert!(t_abs.quorum_met);
        assert_eq!(t_abs.non_abstain_weight, 0);
        assert_eq!(t_abs.winning_choice, None);
        assert_eq!(t_abs.status, ProposalStatus::RejectedThreshold);

        let (_, t_big) = vs.compute_tally(&proposal_id_to_hex(&pid_big), 4).unwrap();
        assert_eq!(t_big.eligible_supply, (big as u128) * 3);
        assert!(t_big.eligible_supply > u64::MAX as u128);
        assert_eq!(t_big.option_weights[1], (big as u128) * 2); // A's choice=5 did NOT clobber choice=1
        assert_eq!(t_big.option_weights[2], big as u128);
        assert!(t_big.quorum_met);
        assert_eq!(t_big.winning_choice, None); // 2/3 = 6666.66 bps < 6667 bps!
        assert_eq!(t_big.status, ProposalStatus::RejectedThreshold);
    }
}
