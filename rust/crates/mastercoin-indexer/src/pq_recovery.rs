//! L1 `MCQR` v1 Quantum-Emergency Recovery Registry & Pure-Hash Snapshot Balance Claim Verifier.
//!
//! Normative specification: `doc/mastercoin/HASH-ONLY-CRYPTO-RESILIENCE.md` (§3.3).
//!
//! Design invariants:
//! - **Zero L1 consensus change:** Indexes mainnet-live Type 200 (`MSC_TYPE_ANYDATA`) payloads
//!   carrying `"MCQR"` v1 magic (`38` inner bytes; `42` encoded bytes). Malformed or non-`MCQR`
//!   `AnyData` payloads are ignored here without affecting L1 `AnyData` transaction validity.
//! - **Excluded from consensus `OmniState::state_hash()` and `PartialEq`:** Moved out via
//!   `std::mem::take` inside `OmniState::apply_tx` so per-tx consensus rollback stays O(1), and
//!   automatically rolled back across Bitcoin chain reorgs via `ReorgSafeIndexer`.
//! - **100% pure-hash claim verification:** Emergency balance ownership claims at a pinned
//!   pre-break Bitcoin block height `cutoff_height` are verified using only `SHA-256`
//!   (`verify_hash_merkle_signature` over `mcqr_claim_digest_with_network_tag`) against the
//!   holder's latest confirmed `MCQR` root at `block_height <= cutoff_height`, ignoring any
//!   post-cutoff rotations that could have been hijacked after a fast ECC break.

use std::collections::BTreeMap;

use mastercoin_wire::hex;
use mastercoin_wire::pq_hash::{
    mcqr_claim_digest_with_network_tag, verify_hash_merkle_signature, HashMerkleSignature,
    McqrBinding, McqrScheme,
};
use mastercoin_wire::vote::network_tag;
use mastercoin_wire::{Network, OmniPayload};

use crate::state::PropertyInfo;
use crate::voting::VotingState;

/// Maximum accepted hex string length for a serialized pure-hash claim signature (`8,192` chars;
/// height-10 `HashMerkleSignature` is `2,501` bytes = `5,002` hex chars).
pub const MAX_PQ_CLAIM_SIG_HEX_LEN: usize = 8_192;

/// Mainnet Exodus burn/crowdsale address (never eligible for `MCQR` holder recovery).
const EXODUS_MAINNET_STR: &str = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
/// Testnet/regtest Exodus address (never eligible for `MCQR` holder recovery).
const EXODUS_TESTNET_STR: &str = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv";

pub(crate) fn is_exodus_str(addr: &str) -> bool {
    addr == EXODUS_MAINNET_STR || addr == EXODUS_TESTNET_STR
}

/// Canonical string label for an [`McqrScheme`].
pub fn mcqr_scheme_name(scheme: McqrScheme) -> &'static str {
    match scheme {
        McqrScheme::HashMerkleWotsSha256 => "wots-merkle-sha256",
        McqrScheme::SlhDsaSha2_128s => "slh-dsa-sha2-128s",
        McqrScheme::QsbScriptSha256 => "qsb-script-sha256",
    }
}

/// Single confirmed L1 `MCQR` v1 recovery commitment bound by an authenticated `vin[0]` sender.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedMcqrBinding {
    pub sender: String,
    pub scheme: McqrScheme,
    pub pq_root: [u8; 32],
    pub block_height: u32,
    pub position_in_block: usize,
    pub txid: String,
}

/// Per-property historical balance entry reconstructed at `cutoff_height` for a verified claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedClaimPropertyBalance {
    pub property_id: u32,
    pub name: String,
    pub divisible: bool,
    pub balance_willets: u64,
    pub reserved_willets: u64,
    pub frozen: bool,
}

/// Result of verifying a pure-hash emergency balance claim against the L1 `MCQR` registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPqClaimReport {
    pub valid: bool,
    pub reason: Option<String>,
    pub network: String,
    pub sender: String,
    pub cutoff_height: u32,
    pub new_pq_destination: String,
    pub claim_digest: [u8; 32],
    pub binding: Option<IndexedMcqrBinding>,
    pub tree_height: Option<u8>,
    pub leaf_index: Option<u32>,
    pub snapshot_balances: Vec<VerifiedClaimPropertyBalance>,
}

/// Reorg-safe L1 `MCQR` v1 query index attached to `OmniState`.
#[derive(Debug, Clone, Default)]
pub struct PqRecoveryState {
    /// Earliest block height covered by `AnyData` `MCQR` indexing (`0` for genesis sync and
    /// `MSCSNAP4` snapshots saved from a genesis sync; `> 0` for legacy `MSCSNAP1..3` snapshots
    /// at `tip_height > 0` or partial `--from-height > 1` syncs, which fail closed on queries).
    pub min_indexed_height: u32,
    /// Per-address chronological `MCQR` v1 bindings ordered by `(block_height, position_in_block)`.
    pub bindings_by_address: BTreeMap<String, Vec<IndexedMcqrBinding>>,
}

impl PqRecoveryState {
    pub fn new() -> Self {
        Self {
            min_indexed_height: 0,
            bindings_by_address: BTreeMap::new(),
        }
    }

    pub fn seed_from_snapshot(tip_height: u32) -> Self {
        Self {
            min_indexed_height: tip_height,
            bindings_by_address: BTreeMap::new(),
        }
    }

    /// Inspect a valid L1 `AnyData` transaction and index any conforming `MCQR` v1 binding.
    pub fn process_anydata(
        &mut self,
        txid: &str,
        sender: &str,
        payload: &OmniPayload,
        block_height: u32,
        position_in_block: usize,
    ) {
        let sender_trimmed = sender.trim();
        if sender_trimmed.is_empty() || is_exodus_str(sender_trimmed) {
            return;
        }
        let OmniPayload::AnyData { data } = payload else {
            return;
        };
        let Ok(Some(binding)) = McqrBinding::try_decode_anydata(data) else {
            return;
        };
        let hist = self
            .bindings_by_address
            .entry(sender_trimmed.to_string())
            .or_default();
        hist.push(IndexedMcqrBinding {
            sender: sender_trimmed.to_string(),
            scheme: binding.scheme,
            pq_root: binding.pq_root,
            block_height,
            position_in_block,
            txid: txid.to_ascii_lowercase(),
        });
    }

    /// Return all recorded `MCQR` v1 bindings for `address` in chronological order.
    pub fn history_for_address(&self, address: &str) -> &[IndexedMcqrBinding] {
        self.bindings_by_address
            .get(address.trim())
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    /// Return the latest confirmed `MCQR` v1 binding for `address` at or before `cutoff_height`
    /// (`block_height <= cutoff_height`), ignoring any post-cutoff rotations.
    pub fn active_binding_at(
        &self,
        address: &str,
        cutoff_height: u32,
    ) -> Option<&IndexedMcqrBinding> {
        let hist = self.bindings_by_address.get(address.trim())?;
        let idx = hist.partition_point(|b| b.block_height <= cutoff_height);
        if idx == 0 {
            None
        } else {
            Some(&hist[idx - 1])
        }
    }

    /// Verify a pure-hash emergency claim signature against the holder's active `MCQR` v1 binding
    /// at `cutoff_height` and reconstruct their historical L1 balances as of `cutoff_height`.
    ///
    /// Returns `Err(String)` when the `MCQR` registry lacks genesis history (`min_indexed_height > 0`)
    /// or input parameters (`network_tag_override`, `sender_address`, `new_pq_destination`,
    /// `cutoff_height`, or non-hex/oversized `signature_hex`) are syntactically invalid or outside
    /// indexed balance history; cryptographic/binding mismatches return
    /// `Ok(VerifiedPqClaimReport { valid: false, reason: Some(...), .. })`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_emergency_claim(
        &self,
        state_network: Network,
        tip_height: u32,
        properties: &BTreeMap<u32, PropertyInfo>,
        voting: &VotingState,
        sender_address: &str,
        cutoff_height: u32,
        new_pq_destination: &str,
        signature_hex: &str,
        network_tag_override: Option<&str>,
    ) -> Result<VerifiedPqClaimReport, String> {
        if self.min_indexed_height > 0 {
            return Err(format!(
                "MCQR registry incomplete: AnyData history prior to height {} was not indexed; resync from genesis",
                self.min_indexed_height
            ));
        }

        let sender = sender_address.trim();
        let dest = new_pq_destination.trim();
        let sig_trimmed = signature_hex.trim();

        if sender.is_empty()
            || sender.len() > 128
            || !sender.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            return Err("sender_address must be 1..=128 printable ASCII characters".to_string());
        }
        if is_exodus_str(sender) {
            return Err("Exodus burn address cannot submit MCQR recovery claims".to_string());
        }
        if dest.is_empty()
            || dest.len() > 256
            || !dest.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            return Err(
                "new_pq_destination must be 1..=256 printable ASCII characters".to_string(),
            );
        }

        if cutoff_height < voting.min_indexed_height || cutoff_height > tip_height {
            return Err(format!(
                "cutoff_height {} out of indexed balance range {}..={}",
                cutoff_height, voting.min_indexed_height, tip_height
            ));
        }

        if sig_trimmed.is_empty() || sig_trimmed.len() > MAX_PQ_CLAIM_SIG_HEX_LEN {
            return Err(format!(
                "signature_hex length must be 1..={} hex chars",
                MAX_PQ_CLAIM_SIG_HEX_LEN
            ));
        }
        let sig_bytes = hex::decode(sig_trimmed)
            .map_err(|_| "signature_hex is not valid hexadecimal".to_string())?;

        let net_raw = network_tag_override.unwrap_or_else(|| network_tag(state_network));
        let canonical_net = match net_raw.trim().to_ascii_lowercase().as_str() {
            "mainnet" | "main" => "mainnet",
            "testnet" | "test" => "testnet",
            "signet" => "signet",
            "regtest" => "regtest",
            other => {
                return Err(format!(
                    "unknown network tag '{}' (expected mainnet, testnet, signet, or regtest)",
                    other
                ))
            }
        };

        let claim_digest =
            mcqr_claim_digest_with_network_tag(canonical_net, sender, cutoff_height, dest)
                .map_err(|e| e.to_string())?;

        let Some(binding) = self.active_binding_at(sender, cutoff_height).cloned() else {
            return Ok(VerifiedPqClaimReport {
                valid: false,
                reason: Some("no_mcqr_binding_at_or_before_cutoff".to_string()),
                network: canonical_net.to_string(),
                sender: sender.to_string(),
                cutoff_height,
                new_pq_destination: dest.to_string(),
                claim_digest,
                binding: None,
                tree_height: None,
                leaf_index: None,
                snapshot_balances: Vec::new(),
            });
        };

        if binding.scheme != McqrScheme::HashMerkleWotsSha256 {
            return Ok(VerifiedPqClaimReport {
                valid: false,
                reason: Some(format!(
                    "unsupported_claim_signature_scheme:{}",
                    mcqr_scheme_name(binding.scheme)
                )),
                network: canonical_net.to_string(),
                sender: sender.to_string(),
                cutoff_height,
                new_pq_destination: dest.to_string(),
                claim_digest,
                binding: Some(binding),
                tree_height: None,
                leaf_index: None,
                snapshot_balances: Vec::new(),
            });
        }

        let sig = match HashMerkleSignature::from_bytes(&sig_bytes) {
            Ok(s) => s,
            Err(e) => {
                return Ok(VerifiedPqClaimReport {
                    valid: false,
                    reason: Some(format!("malformed_hash_merkle_signature:{}", e)),
                    network: canonical_net.to_string(),
                    sender: sender.to_string(),
                    cutoff_height,
                    new_pq_destination: dest.to_string(),
                    claim_digest,
                    binding: Some(binding),
                    tree_height: None,
                    leaf_index: None,
                    snapshot_balances: Vec::new(),
                });
            }
        };

        if !verify_hash_merkle_signature(&binding.pq_root, &claim_digest, &sig) {
            return Ok(VerifiedPqClaimReport {
                valid: false,
                reason: Some("hash_merkle_signature_verification_failed".to_string()),
                network: canonical_net.to_string(),
                sender: sender.to_string(),
                cutoff_height,
                new_pq_destination: dest.to_string(),
                claim_digest,
                binding: Some(binding),
                tree_height: Some(sig.height),
                leaf_index: Some(sig.leaf_index),
                snapshot_balances: Vec::new(),
            });
        }

        // Reconstruct deterministic L1 historical balances for `sender` at `cutoff_height`.
        let mut snapshot_balances = Vec::new();
        for (&pid, prop) in properties {
            let created_h = voting
                .property_created_height
                .get(&pid)
                .copied()
                .unwrap_or(0);
            if created_h > cutoff_height {
                continue;
            }
            let avail = voting.balance_at(sender, pid, cutoff_height);
            let res = voting.reserved_at(sender, pid, cutoff_height);
            let frozen = voting.is_frozen_at(sender, pid, cutoff_height);
            if avail > 0 || res > 0 || frozen {
                snapshot_balances.push(VerifiedClaimPropertyBalance {
                    property_id: pid,
                    name: prop.name.clone(),
                    divisible: prop.property_type == 2,
                    balance_willets: avail,
                    reserved_willets: res,
                    frozen,
                });
            }
        }

        Ok(VerifiedPqClaimReport {
            valid: true,
            reason: None,
            network: canonical_net.to_string(),
            sender: sender.to_string(),
            cutoff_height,
            new_pq_destination: dest.to_string(),
            claim_digest,
            binding: Some(binding),
            tree_height: Some(sig.height),
            leaf_index: Some(sig.leaf_index),
            snapshot_balances,
        })
    }
}
