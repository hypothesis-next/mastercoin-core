//! Wallet-level held-escrow dispute-freeze coordinator, deterministic `u128` floor-prorated
//! partial-refund split planner, warranty-reversal cap enforcement, and arbiter-signed dispute
//! receipts.
//!
//! Adopted from Ductor (github.com/ductor-io/ductor, PRs #173, #199, #205, #209, #211) by Alex Gibson (realtydev), Apache-2.0, re-implemented in std-only Rust for mastercoin-core.
//!
//! Key security invariants:
//! - **Dispute freeze (`#173`):** While an escrow hold is in [`HeldEscrowState::DisputeFrozen`],
//!   any attempt to authorize happy-path release or normal seller capture is strictly blocked
//!   with [`DisputeError::HoldFrozenByDispute`].
//! - **Exact `u128` floor proration with zero dust residual (`#209`):** For
//!   [`DisputeOutcome::RefundPartial`], `0 < buyer_refund < terms.amount` is required, the
//!   prorated captured fee is computed via checked `u128` intermediate multiplication/division:
//!   `captured_fee = (((amount - buyer_refund) as u128 * agent_fee_amount as u128) / (amount as u128)) as u64`,
//!   and `seller_payout = (amount - buyer_refund) - captured_fee`, guaranteeing
//!   `buyer_refund + seller_payout + captured_fee == amount` to the exact base unit (`1e-8` willet)
//!   with zero `u64` overflow even at `i64::MAX` (`MAX_INT_8_BYTES`).
//! - **Warranty-reversal cap (`#209`):** Post-resolution reversible captured volume is strictly
//!   bounded to `terms.amount - buyer_refund` (`0` after `RefundFull`), preventing cumulative
//!   post-settlement reversals from exceeding what was actually captured.

use std::fmt;

use mastercoin_tx::crypto::{validate_compressed_pubkey, verify_ecdsa_der, SecretKey};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::tx::OutPoint;

use crate::flow::{plan_split_legs, EscrowTerms, SettlementLeg};

/// Domain separator for [`SignedDisputeReceipt`] ECDSA signatures.
pub const DISPUTE_RECEIPT_DOMAIN: &[u8] = b"mastercoin-dispute-receipt-v1\0";

/// Maximum number of distinct evidence digests accepted on a single frozen hold.
pub const MAX_DISPUTE_EVIDENCE_HASHES: usize = 256;

const MAX_INT_8_BYTES: u64 = i64::MAX as u64;

/// Errors returned by [`HeldEscrowCoordinator`] and dispute split/receipt verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisputeError {
    /// Underlying [`EscrowTerms`] failed structural validation.
    InvalidEscrowTerms(String),
    /// Dispute ID is all-zero (`[0u8; 32]`).
    InvalidDisputeId,
    /// Evidence digest is all-zero (`[0u8; 32]`).
    InvalidEvidenceHash,
    /// Evidence list reached [`MAX_DISPUTE_EVIDENCE_HASHES`].
    TooManyEvidenceItems,
    /// Caller public key is invalid or not a participant in the escrow topology.
    UnauthorizedParticipant,
    /// Ruling signer is not an authorized arbiter/agent in the escrow topology.
    UnauthorizedArbiter,
    /// `#173` invariant: active dispute freezes normal capture and happy-path release.
    HoldFrozenByDispute,
    /// `open_dispute` replayed with a different `(dispute_id, opened_by)` than the active freeze.
    ConflictingDisputeReplay,
    /// `resolve_dispute` replayed with conflicting outcome, checkpoint root, or arbiter key.
    ConflictingResolutionReplay,
    /// Operation requires an active [`HeldEscrowState::DisputeFrozen`] state.
    DisputeNotActive,
    /// Escrow hold has already been resolved and finalized.
    HoldAlreadyResolved,
    /// `#209` invariant: `RefundPartial` requires `0 < buyer_refund < terms.amount`.
    InvalidPartialRefundBounds,
    /// Post-resolution warranty reversal exceeds remaining captured amount (`amount - buyer_refund`).
    ReversalExceedsCapturedAmount {
        requested: u64,
        max_reversible: u64,
    },
    /// Settlement leg construction failed.
    SettlementPlanError(String),
    /// Dispute receipt failed structural or ECDSA signature verification.
    InvalidReceipt(String),
}

impl fmt::Display for DisputeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DisputeError::InvalidEscrowTerms(msg) => write!(f, "invalid escrow terms: {}", msg),
            DisputeError::InvalidDisputeId => write!(f, "dispute_id must be non-zero"),
            DisputeError::InvalidEvidenceHash => write!(f, "evidence_hash must be non-zero"),
            DisputeError::TooManyEvidenceItems => write!(
                f,
                "dispute evidence exceeds cap of {} items",
                MAX_DISPUTE_EVIDENCE_HASHES
            ),
            DisputeError::UnauthorizedParticipant => {
                write!(f, "public key is not a participant in this escrow topology")
            }
            DisputeError::UnauthorizedArbiter => {
                write!(f, "signing key is not an arbiter/agent in this escrow topology")
            }
            DisputeError::HoldFrozenByDispute => {
                write!(f, "escrow hold is frozen by an active dispute")
            }
            DisputeError::ConflictingDisputeReplay => {
                write!(f, "conflicting open_dispute replay parameters on frozen hold")
            }
            DisputeError::ConflictingResolutionReplay => {
                write!(f, "conflicting dispute resolution replay on resolved hold")
            }
            DisputeError::DisputeNotActive => write!(f, "no active dispute on this escrow hold"),
            DisputeError::HoldAlreadyResolved => write!(f, "escrow hold is already resolved"),
            DisputeError::InvalidPartialRefundBounds => {
                write!(f, "partial refund requires 0 < buyer_refund < terms.amount")
            }
            DisputeError::ReversalExceedsCapturedAmount {
                requested,
                max_reversible,
            } => write!(
                f,
                "warranty reversal {} exceeds max reversible captured amount {}",
                requested, max_reversible
            ),
            DisputeError::SettlementPlanError(msg) => {
                write!(f, "settlement leg planning failed: {}", msg)
            }
            DisputeError::InvalidReceipt(msg) => write!(f, "invalid dispute receipt: {}", msg),
        }
    }
}

impl std::error::Error for DisputeError {}

/// Event returned when a hold enters (or idempotently confirms) [`HeldEscrowState::DisputeFrozen`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisputeFreezeEvent {
    pub funding_outpoint: OutPoint,
    pub dispute_id: [u8; 32],
    pub opened_by: [u8; 33],
    pub opened_at_unix: u64,
}

/// Arbiter ruling outcome for a disputed escrow hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisputeOutcome {
    /// Unfreezes / authorizes full seller payout (`amount - agent_fee_amount` to seller,
    /// `agent_fee_amount` to agent if `> 0`).
    Uphold,
    /// Returns full `amount` to `buyer_address` (`0` captured fee) as a single [`SettlementLeg`].
    RefundFull,
    /// Partial buyer refund (`0 < buyer_refund < terms.amount`) with deterministic `u128`
    /// floor-prorated fee and zero dust residual (`#209` invariant).
    RefundPartial { buyer_refund: u64 },
}

impl DisputeOutcome {
    fn tag_and_arg(self) -> (u8, u64) {
        match self {
            DisputeOutcome::Uphold => (0, 0),
            DisputeOutcome::RefundFull => (1, 0),
            DisputeOutcome::RefundPartial { buyer_refund } => (2, buyer_refund),
        }
    }
}

/// Exact base-unit payout split and ordered settlement legs for a [`DisputeOutcome`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisputePayoutSplit {
    pub total_amount: u64,
    pub buyer_refund: u64,
    pub seller_payout: u64,
    pub captured_fee: u64,
    pub settlement_legs: Vec<SettlementLeg>,
}

impl DisputePayoutSplit {
    /// Maximum post-resolution warranty-reversible captured amount (`total_amount - buyer_refund`).
    pub fn max_reversible_captured_amount(&self) -> u64 {
        self.total_amount.saturating_sub(self.buyer_refund)
    }
}

/// Compute the deterministic integer payout split and [`SettlementLeg`] sequence for `outcome`.
///
/// For [`DisputeOutcome::RefundPartial`], uses checked `u128` intermediate arithmetic:
/// `captured_fee = (((terms.amount - buyer_refund) as u128 * terms.agent_fee_amount as u128) / (terms.amount as u128)) as u64`
/// and `seller_payout = (terms.amount - buyer_refund) - captured_fee`, guaranteeing
/// `buyer_refund + seller_payout + captured_fee == terms.amount` with zero dust residual.
pub fn compute_dispute_payout_split(
    terms: &EscrowTerms,
    outcome: DisputeOutcome,
) -> Result<DisputePayoutSplit, DisputeError> {
    terms
        .validate_and_script()
        .map_err(DisputeError::InvalidEscrowTerms)?;

    let (buyer_refund, seller_payout, captured_fee) = match outcome {
        DisputeOutcome::Uphold => {
            let fee = terms.agent_fee_amount;
            let seller = terms
                .amount
                .checked_sub(fee)
                .ok_or_else(|| DisputeError::InvalidEscrowTerms("fee exceeds amount".to_string()))?;
            (0, seller, fee)
        }
        DisputeOutcome::RefundFull => (terms.amount, 0, 0),
        DisputeOutcome::RefundPartial { buyer_refund } => {
            if buyer_refund == 0 || buyer_refund >= terms.amount {
                return Err(DisputeError::InvalidPartialRefundBounds);
            }
            let captured_gross = terms
                .amount
                .checked_sub(buyer_refund)
                .ok_or(DisputeError::InvalidPartialRefundBounds)?;
            let fee_u128 = (captured_gross as u128)
                .checked_mul(terms.agent_fee_amount as u128)
                .and_then(|num| num.checked_div(terms.amount as u128))
                .ok_or_else(|| {
                    DisputeError::SettlementPlanError("u128 proration overflow".to_string())
                })?;
            let captured_fee = u64::try_from(fee_u128).map_err(|_| {
                DisputeError::SettlementPlanError("prorated fee exceeds u64".to_string())
            })?;
            let seller_payout = captured_gross.checked_sub(captured_fee).ok_or_else(|| {
                DisputeError::SettlementPlanError("prorated fee exceeds captured gross".to_string())
            })?;
            (buyer_refund, seller_payout, captured_fee)
        }
    };

    let sum = buyer_refund
        .checked_add(seller_payout)
        .and_then(|s| s.checked_add(captured_fee))
        .ok_or_else(|| DisputeError::SettlementPlanError("split sum overflow".to_string()))?;
    debug_assert_eq!(sum, terms.amount);
    if sum != terms.amount {
        return Err(DisputeError::SettlementPlanError(
            "split sum does not equal escrow amount".to_string(),
        ));
    }

    let settlement_legs = plan_split_legs(terms, buyer_refund, seller_payout, captured_fee)
        .map_err(DisputeError::SettlementPlanError)?;

    Ok(DisputePayoutSplit {
        total_amount: terms.amount,
        buyer_refund,
        seller_payout,
        captured_fee,
        settlement_legs,
    })
}

/// Arbiter-signed dispute resolution receipt binding the funding outpoint, asset, ruling split,
/// and journal checkpoint Merkle root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedDisputeReceipt {
    pub version: u8,
    pub dispute_id: [u8; 32],
    pub funding_outpoint: OutPoint,
    pub property_id: u32,
    pub total_amount: u64,
    pub outcome: DisputeOutcome,
    pub buyer_refund: u64,
    pub seller_payout: u64,
    pub captured_fee: u64,
    pub journal_checkpoint_root: [u8; 32],
    pub arbiter_pubkey: [u8; 33],
    pub signature: Vec<u8>,
}

impl SignedDisputeReceipt {
    /// Canonical domain-separated signing digest over all receipt fields except `signature`.
    pub fn signing_digest(&self) -> [u8; 32] {
        let (outcome_tag, outcome_arg) = self.outcome.tag_and_arg();
        let mut buf = Vec::with_capacity(208);
        buf.extend_from_slice(DISPUTE_RECEIPT_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.dispute_id);
        buf.extend_from_slice(&self.funding_outpoint.txid);
        buf.extend_from_slice(&self.funding_outpoint.vout.to_be_bytes());
        buf.extend_from_slice(&self.property_id.to_be_bytes());
        buf.extend_from_slice(&self.total_amount.to_be_bytes());
        buf.push(outcome_tag);
        buf.extend_from_slice(&outcome_arg.to_be_bytes());
        buf.extend_from_slice(&self.buyer_refund.to_be_bytes());
        buf.extend_from_slice(&self.seller_payout.to_be_bytes());
        buf.extend_from_slice(&self.captured_fee.to_be_bytes());
        buf.extend_from_slice(&self.journal_checkpoint_root);
        buf.extend_from_slice(&self.arbiter_pubkey);
        sha256(&buf)
    }

    /// Verify structural invariants and the arbiter's DER ECDSA signature (fails closed with `Err`).
    pub fn verify(&self) -> Result<(), DisputeError> {
        if self.version != 1 {
            return Err(DisputeError::InvalidReceipt(format!(
                "unsupported dispute receipt version {}",
                self.version
            )));
        }
        if self.dispute_id == [0u8; 32] {
            return Err(DisputeError::InvalidDisputeId);
        }
        if self.property_id == 0 {
            return Err(DisputeError::InvalidReceipt(
                "property_id must be non-zero".to_string(),
            ));
        }
        if self.total_amount == 0 || self.total_amount > MAX_INT_8_BYTES {
            return Err(DisputeError::InvalidReceipt(
                "total_amount must be in 1..=MAX_INT_8_BYTES".to_string(),
            ));
        }
        let sum = self
            .buyer_refund
            .checked_add(self.seller_payout)
            .and_then(|s| s.checked_add(self.captured_fee))
            .ok_or_else(|| DisputeError::InvalidReceipt("split sum overflow".to_string()))?;
        if sum != self.total_amount {
            return Err(DisputeError::InvalidReceipt(
                "buyer_refund + seller_payout + captured_fee != total_amount".to_string(),
            ));
        }
        match self.outcome {
            DisputeOutcome::Uphold => {
                if self.buyer_refund != 0 {
                    return Err(DisputeError::InvalidReceipt(
                        "Uphold outcome must have buyer_refund == 0".to_string(),
                    ));
                }
            }
            DisputeOutcome::RefundFull => {
                if self.buyer_refund != self.total_amount
                    || self.seller_payout != 0
                    || self.captured_fee != 0
                {
                    return Err(DisputeError::InvalidReceipt(
                        "RefundFull outcome must refund 100% to buyer with 0 fee".to_string(),
                    ));
                }
            }
            DisputeOutcome::RefundPartial { buyer_refund } => {
                if buyer_refund == 0 || buyer_refund >= self.total_amount {
                    return Err(DisputeError::InvalidPartialRefundBounds);
                }
                if self.buyer_refund != buyer_refund {
                    return Err(DisputeError::InvalidReceipt(
                        "RefundPartial buyer_refund mismatch".to_string(),
                    ));
                }
            }
        }
        validate_compressed_pubkey(&self.arbiter_pubkey)
            .map_err(DisputeError::InvalidReceipt)?;
        let sig_ok = verify_ecdsa_der(&self.arbiter_pubkey, &self.signing_digest(), &self.signature)
            .map_err(DisputeError::InvalidReceipt)?;
        if !sig_ok {
            return Err(DisputeError::InvalidReceipt(
                "ECDSA signature verification failed".to_string(),
            ));
        }
        Ok(())
    }

    /// Verify receipt signature, outpoint binding, arbiter authorization, and exact `u128`
    /// floor-proration parity against `terms`.
    pub fn verify_against_terms(
        &self,
        terms: &EscrowTerms,
        expected_outpoint: &OutPoint,
    ) -> Result<(), DisputeError> {
        if &self.funding_outpoint != expected_outpoint {
            return Err(DisputeError::InvalidReceipt(
                "funding_outpoint mismatch".to_string(),
            ));
        }
        if self.property_id != terms.property_id || self.total_amount != terms.amount {
            return Err(DisputeError::InvalidReceipt(
                "property_id or total_amount does not match EscrowTerms".to_string(),
            ));
        }
        if !terms.topology.agents().contains(&self.arbiter_pubkey) {
            return Err(DisputeError::UnauthorizedArbiter);
        }
        let expected_split = compute_dispute_payout_split(terms, self.outcome)?;
        if self.buyer_refund != expected_split.buyer_refund
            || self.seller_payout != expected_split.seller_payout
            || self.captured_fee != expected_split.captured_fee
        {
            return Err(DisputeError::InvalidReceipt(
                "receipt split amounts do not match deterministic u128 floor proration".to_string(),
            ));
        }
        self.verify()
    }
}

/// Completed dispute ruling state stored when a hold transitions to [`HeldEscrowState::Resolved`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisputeResolution {
    pub dispute_id: [u8; 32],
    pub opened_by: [u8; 33],
    pub opened_at_unix: u64,
    pub evidence_hashes: Vec<[u8; 32]>,
    pub outcome: DisputeOutcome,
    pub total_amount: u64,
    pub buyer_refund: u64,
    pub seller_payout: u64,
    pub captured_fee: u64,
    pub settlement_legs: Vec<SettlementLeg>,
    pub receipt: SignedDisputeReceipt,
}

impl DisputeResolution {
    /// Total captured volume eligible for post-settlement warranty reversal
    /// (`total_amount - buyer_refund == seller_payout + captured_fee`).
    pub fn max_reversible_captured_amount(&self) -> u64 {
        self.total_amount.saturating_sub(self.buyer_refund)
    }
}

/// Lifecycle state of a funded escrow hold tracked by [`HeldEscrowCoordinator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeldEscrowState {
    /// Active hold with no open dispute; normal capture and happy-path release are permitted.
    ActiveHold,
    /// Frozen by an active dispute (`#173`); normal capture and happy-path release are blocked.
    DisputeFrozen {
        dispute_id: [u8; 32],
        opened_by: [u8; 33],
        opened_at_unix: u64,
        evidence_hashes: Vec<[u8; 32]>,
    },
    /// Resolved by an arbiter ruling (`Uphold`, `RefundFull`, or `RefundPartial`).
    Resolved(DisputeResolution),
}

/// State machine coordinating dispute freeze (`#173`), append-only evidence collection,
/// deterministic `u128` floor-prorated partial refunds (`#209`), and post-capture warranty
/// reversal bounds for a single funded escrow [`OutPoint`].
#[derive(Debug, Clone)]
pub struct HeldEscrowCoordinator {
    funding_outpoint: OutPoint,
    terms: EscrowTerms,
    state: HeldEscrowState,
    reversed_captured_amount: u64,
}

impl HeldEscrowCoordinator {
    /// Construct a new coordinator in [`HeldEscrowState::ActiveHold`] after validating `terms`.
    pub fn new(funding_outpoint: OutPoint, terms: EscrowTerms) -> Result<Self, DisputeError> {
        terms
            .validate_and_script()
            .map_err(DisputeError::InvalidEscrowTerms)?;
        Ok(Self {
            funding_outpoint,
            terms,
            state: HeldEscrowState::ActiveHold,
            reversed_captured_amount: 0,
        })
    }

    pub fn funding_outpoint(&self) -> &OutPoint {
        &self.funding_outpoint
    }

    pub fn terms(&self) -> &EscrowTerms {
        &self.terms
    }

    pub fn state(&self) -> &HeldEscrowState {
        &self.state
    }

    /// Cumulative amount already reversed via [`Self::record_warranty_reversal`].
    pub fn reversed_captured_amount(&self) -> u64 {
        self.reversed_captured_amount
    }

    /// Remaining captured amount eligible for post-resolution warranty reversal (`#209` invariant).
    ///
    /// Strictly bounded to `(terms.amount - buyer_refund) - reversed_captured_amount` once
    /// resolved, and `0` prior to resolution or after [`DisputeOutcome::RefundFull`].
    pub fn max_reversible_captured_amount(&self) -> u64 {
        match &self.state {
            HeldEscrowState::Resolved(res) => res
                .max_reversible_captured_amount()
                .saturating_sub(self.reversed_captured_amount),
            HeldEscrowState::ActiveHold | HeldEscrowState::DisputeFrozen { .. } => 0,
        }
    }

    fn is_participant(&self, pubkey: &[u8; 33]) -> bool {
        if validate_compressed_pubkey(pubkey).is_err() {
            return false;
        }
        *pubkey == self.terms.topology.buyer()
            || *pubkey == self.terms.topology.seller()
            || self.terms.topology.agents().contains(pubkey)
    }

    /// Authorize happy-path release (seller payout + optional voluntary agent fee).
    ///
    /// Fails with [`DisputeError::HoldFrozenByDispute`] whenever a dispute is active (`#173`).
    pub fn authorize_happy_path_release(&self) -> Result<Vec<SettlementLeg>, DisputeError> {
        match &self.state {
            HeldEscrowState::ActiveHold => {
                let split = compute_dispute_payout_split(&self.terms, DisputeOutcome::Uphold)?;
                Ok(split.settlement_legs)
            }
            HeldEscrowState::DisputeFrozen { .. } => Err(DisputeError::HoldFrozenByDispute),
            HeldEscrowState::Resolved(_) => Err(DisputeError::HoldAlreadyResolved),
        }
    }

    /// Authorize normal seller capture on an undisputed hold.
    ///
    /// Fails with [`DisputeError::HoldFrozenByDispute`] whenever a dispute is active (`#173`).
    pub fn authorize_capture(&self) -> Result<Vec<SettlementLeg>, DisputeError> {
        self.authorize_happy_path_release()
    }

    /// Freeze the escrow hold under `dispute_id`.
    ///
    /// Idempotent retry with identical `(dispute_id, opened_by)` returns the existing
    /// [`DisputeFreezeEvent`] without mutating state; conflicting parameters return
    /// [`DisputeError::ConflictingDisputeReplay`].
    pub fn open_dispute(
        &mut self,
        dispute_id: [u8; 32],
        opened_by: [u8; 33],
        opened_at_unix: u64,
    ) -> Result<DisputeFreezeEvent, DisputeError> {
        if dispute_id == [0u8; 32] {
            return Err(DisputeError::InvalidDisputeId);
        }
        if !self.is_participant(&opened_by) {
            return Err(DisputeError::UnauthorizedParticipant);
        }

        match &self.state {
            HeldEscrowState::ActiveHold => {
                self.state = HeldEscrowState::DisputeFrozen {
                    dispute_id,
                    opened_by,
                    opened_at_unix,
                    evidence_hashes: Vec::new(),
                };
                Ok(DisputeFreezeEvent {
                    funding_outpoint: self.funding_outpoint.clone(),
                    dispute_id,
                    opened_by,
                    opened_at_unix,
                })
            }
            HeldEscrowState::DisputeFrozen {
                dispute_id: existing_id,
                opened_by: existing_by,
                opened_at_unix: existing_at,
                ..
            } => {
                if *existing_id == dispute_id && *existing_by == opened_by {
                    Ok(DisputeFreezeEvent {
                        funding_outpoint: self.funding_outpoint.clone(),
                        dispute_id: *existing_id,
                        opened_by: *existing_by,
                        opened_at_unix: *existing_at,
                    })
                } else {
                    Err(DisputeError::ConflictingDisputeReplay)
                }
            }
            HeldEscrowState::Resolved(_) => Err(DisputeError::HoldAlreadyResolved),
        }
    }

    /// Append a non-zero 32-byte evidence digest to an active frozen dispute.
    ///
    /// Strictly append-only: prior evidence hashes are never removed or reordered. Exact duplicate
    /// submissions of an already-recorded `evidence_hash` are treated idempotently.
    pub fn append_dispute_evidence(
        &mut self,
        submitted_by: [u8; 33],
        evidence_hash: [u8; 32],
    ) -> Result<usize, DisputeError> {
        if evidence_hash == [0u8; 32] {
            return Err(DisputeError::InvalidEvidenceHash);
        }
        if !self.is_participant(&submitted_by) {
            return Err(DisputeError::UnauthorizedParticipant);
        }

        match &mut self.state {
            HeldEscrowState::DisputeFrozen {
                evidence_hashes, ..
            } => {
                if evidence_hashes.contains(&evidence_hash) {
                    return Ok(evidence_hashes.len());
                }
                if evidence_hashes.len() >= MAX_DISPUTE_EVIDENCE_HASHES {
                    return Err(DisputeError::TooManyEvidenceItems);
                }
                evidence_hashes.push(evidence_hash);
                Ok(evidence_hashes.len())
            }
            HeldEscrowState::ActiveHold => Err(DisputeError::DisputeNotActive),
            HeldEscrowState::Resolved(_) => Err(DisputeError::HoldAlreadyResolved),
        }
    }

    /// Resolve an active frozen dispute with `outcome`, computing the exact `u128` floor-prorated
    /// payout split, planning deterministic [`SettlementLeg`]s, and signing a
    /// [`SignedDisputeReceipt`] binding `journal_checkpoint_root`.
    ///
    /// Exact replay with identical `(outcome, arbiter_sk, journal_checkpoint_root)` returns the
    /// existing [`DisputeResolution`] idempotently; conflicting replays return
    /// [`DisputeError::ConflictingResolutionReplay`].
    pub fn resolve_dispute(
        &mut self,
        outcome: DisputeOutcome,
        arbiter_sk: &SecretKey,
        journal_checkpoint_root: [u8; 32],
    ) -> Result<DisputeResolution, DisputeError> {
        let arbiter_pubkey = arbiter_sk.compressed_pubkey();
        if !self.terms.topology.agents().contains(&arbiter_pubkey) {
            return Err(DisputeError::UnauthorizedArbiter);
        }

        let split = compute_dispute_payout_split(&self.terms, outcome)?;

        match &self.state {
            HeldEscrowState::ActiveHold => Err(DisputeError::DisputeNotActive),
            HeldEscrowState::Resolved(existing) => {
                if existing.outcome == outcome
                    && existing.receipt.journal_checkpoint_root == journal_checkpoint_root
                    && existing.receipt.arbiter_pubkey == arbiter_pubkey
                {
                    Ok(existing.clone())
                } else {
                    Err(DisputeError::ConflictingResolutionReplay)
                }
            }
            HeldEscrowState::DisputeFrozen {
                dispute_id,
                opened_by,
                opened_at_unix,
                evidence_hashes,
            } => {
                let mut receipt = SignedDisputeReceipt {
                    version: 1,
                    dispute_id: *dispute_id,
                    funding_outpoint: self.funding_outpoint.clone(),
                    property_id: self.terms.property_id,
                    total_amount: self.terms.amount,
                    outcome,
                    buyer_refund: split.buyer_refund,
                    seller_payout: split.seller_payout,
                    captured_fee: split.captured_fee,
                    journal_checkpoint_root,
                    arbiter_pubkey,
                    signature: Vec::new(),
                };
                let digest = receipt.signing_digest();
                receipt.signature = arbiter_sk.sign_ecdsa_der(&digest);

                let resolution = DisputeResolution {
                    dispute_id: *dispute_id,
                    opened_by: *opened_by,
                    opened_at_unix: *opened_at_unix,
                    evidence_hashes: evidence_hashes.clone(),
                    outcome,
                    total_amount: split.total_amount,
                    buyer_refund: split.buyer_refund,
                    seller_payout: split.seller_payout,
                    captured_fee: split.captured_fee,
                    settlement_legs: split.settlement_legs,
                    receipt,
                };
                self.state = HeldEscrowState::Resolved(resolution.clone());
                Ok(resolution)
            }
        }
    }

    /// Record a post-resolution warranty reversal against captured funds, strictly capped by
    /// [`Self::max_reversible_captured_amount`] (`terms.amount - buyer_refund - reversed`).
    pub fn record_warranty_reversal(&mut self, reversal_amount: u64) -> Result<u64, DisputeError> {
        let max_reversible = match &self.state {
            HeldEscrowState::Resolved(res) => res
                .max_reversible_captured_amount()
                .saturating_sub(self.reversed_captured_amount),
            HeldEscrowState::ActiveHold | HeldEscrowState::DisputeFrozen { .. } => {
                return Err(DisputeError::DisputeNotActive);
            }
        };
        if reversal_amount == 0 || reversal_amount > max_reversible {
            return Err(DisputeError::ReversalExceedsCapturedAmount {
                requested: reversal_amount,
                max_reversible,
            });
        }
        self.reversed_captured_amount = self
            .reversed_captured_amount
            .checked_add(reversal_amount)
            .ok_or(DisputeError::ReversalExceedsCapturedAmount {
                requested: reversal_amount,
                max_reversible,
            })?;
        Ok(self.max_reversible_captured_amount())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::{build_settlement_leg, finalize_escrow_spend, next_continuation_outpoint, sign_escrow_input};
    use crate::multisig::{verify_p2sh_multisig_script_sig, EscrowTopology};
    use mastercoin_wire::address::{Address, Network};

    fn test_sk(seed: u8) -> SecretKey {
        let mut bytes = [0u8; 32];
        bytes[31] = seed;
        SecretKey::from_bytes(bytes, Network::Regtest).expect("valid key")
    }

    fn p2pkh_addr(sk: &SecretKey) -> Address {
        Address::p2pkh_from_pubkey(&sk.compressed_pubkey(), Network::Regtest)
    }

    fn sample_terms(amount: u64, agent_fee_amount: u64) -> (EscrowTerms, SecretKey, SecretKey, SecretKey) {
        let buyer_sk = test_sk(11);
        let seller_sk = test_sk(22);
        let agent_sk = test_sk(33);
        let terms = EscrowTerms {
            network: Network::Regtest,
            property_id: 1,
            amount,
            topology: EscrowTopology::Standard2Of3 {
                buyer: buyer_sk.compressed_pubkey(),
                seller: seller_sk.compressed_pubkey(),
                agent: agent_sk.compressed_pubkey(),
            },
            buyer_address: p2pkh_addr(&buyer_sk),
            seller_address: p2pkh_addr(&seller_sk),
            agent_fee_amount,
            agent_fee_address: if agent_fee_amount > 0 {
                Some(p2pkh_addr(&agent_sk))
            } else {
                None
            },
            refund_locktime: 500_000,
        };
        (terms, buyer_sk, seller_sk, agent_sk)
    }

    #[test]
    fn dispute_freeze_blocks_happy_path_release_and_normal_capture() {
        let (terms, buyer_sk, _seller_sk, agent_sk) = sample_terms(100_000_000, 1_000_000);
        let funding_op = OutPoint {
            txid: [0x41; 32],
            vout: 1,
        };
        let mut coord = HeldEscrowCoordinator::new(funding_op.clone(), terms).unwrap();

        // While in ActiveHold, happy-path release and capture are permitted.
        let happy_legs = coord.authorize_happy_path_release().unwrap();
        assert_eq!(happy_legs.len(), 2);
        assert_eq!(happy_legs[0].amount, 99_000_000);
        assert_eq!(happy_legs[1].amount, 1_000_000);
        assert_eq!(coord.authorize_capture().unwrap(), happy_legs);

        // Opening a dispute transitions to DisputeFrozen and blocks release/capture (#173).
        let dispute_id = [0x99; 32];
        let freeze_ev = coord
            .open_dispute(dispute_id, buyer_sk.compressed_pubkey(), 1_700_000_000)
            .unwrap();
        assert_eq!(freeze_ev.dispute_id, dispute_id);
        assert_eq!(freeze_ev.funding_outpoint, funding_op);

        assert_eq!(
            coord.authorize_happy_path_release(),
            Err(DisputeError::HoldFrozenByDispute)
        );
        assert_eq!(
            coord.authorize_capture(),
            Err(DisputeError::HoldFrozenByDispute)
        );

        // Exact idempotent retry of open_dispute returns the existing freeze event without error.
        let retry_ev = coord
            .open_dispute(dispute_id, buyer_sk.compressed_pubkey(), 1_700_000_099)
            .unwrap();
        assert_eq!(retry_ev, freeze_ev);

        // Conflicting dispute_id or opened_by is rejected with ConflictingDisputeReplay.
        assert_eq!(
            coord.open_dispute([0x88; 32], buyer_sk.compressed_pubkey(), 1_700_000_001),
            Err(DisputeError::ConflictingDisputeReplay)
        );
        assert_eq!(
            coord.open_dispute(dispute_id, agent_sk.compressed_pubkey(), 1_700_000_001),
            Err(DisputeError::ConflictingDisputeReplay)
        );

        // Non-participant outsider is rejected.
        let outsider = test_sk(77);
        assert_eq!(
            coord.append_dispute_evidence(outsider.compressed_pubkey(), [0x11; 32]),
            Err(DisputeError::UnauthorizedParticipant)
        );

        // Append-only evidence tracking.
        assert_eq!(
            coord
                .append_dispute_evidence(buyer_sk.compressed_pubkey(), [0x11; 32])
                .unwrap(),
            1
        );
        assert_eq!(
            coord
                .append_dispute_evidence(agent_sk.compressed_pubkey(), [0x22; 32])
                .unwrap(),
            2
        );
        // Exact duplicate evidence hash is idempotent.
        assert_eq!(
            coord
                .append_dispute_evidence(buyer_sk.compressed_pubkey(), [0x11; 32])
                .unwrap(),
            2
        );
    }

    #[test]
    fn u128_floor_proration_near_i64_max_has_zero_dust_residual_and_zero_overflow() {
        // Near i64::MAX (MAX_INT_8_BYTES = 9_223_372_036_854_775_807), naive u64 multiplication
        // `(amount - buyer_refund) * agent_fee_amount` overflows u64::MAX by > 10^18x!
        let max_amt = i64::MAX as u64;
        let fee_amt = max_amt - 1; // maximal valid fee (< amount)
        let (terms, buyer_sk, _seller_sk, agent_sk) = sample_terms(max_amt, fee_amt);

        // Sweep adversarial odd/prime refund fractions across the entire u64 range.
        let test_refunds = [
            1u64,
            2,
            3,
            7,
            999_999_999,
            max_amt / 3,
            (max_amt / 3) * 2 + 17,
            max_amt - 2,
            max_amt - 1,
        ];

        for &buyer_refund in &test_refunds {
            let split = compute_dispute_payout_split(
                &terms,
                DisputeOutcome::RefundPartial { buyer_refund },
            )
            .expect("u128 floor proration must not overflow");

            assert_eq!(split.buyer_refund, buyer_refund);
            // Exact conservation to the single base unit (zero dust residual!).
            assert_eq!(
                split
                    .buyer_refund
                    .checked_add(split.seller_payout)
                    .and_then(|s| s.checked_add(split.captured_fee)),
                Some(max_amt)
            );
            // Floor proration reference check.
            let expected_fee = (((max_amt - buyer_refund) as u128 * (fee_amt as u128))
                / (max_amt as u128)) as u64;
            assert_eq!(split.captured_fee, expected_fee);
            assert_eq!(split.seller_payout, (max_amt - buyer_refund) - expected_fee);
            assert!(split.seller_payout >= 1);
        }

        // End-to-end coordinator resolution near i64::MAX + chained flow.rs transaction build.
        let op = OutPoint {
            txid: [0x55; 32],
            vout: 1,
        };
        let mut coord = HeldEscrowCoordinator::new(op.clone(), terms.clone()).unwrap();
        coord
            .open_dispute([0xaa; 32], buyer_sk.compressed_pubkey(), 1_700_000_100)
            .unwrap();

        let partial_refund = max_amt / 3;
        let ckpt_root = [0xcd; 32];
        let res = coord
            .resolve_dispute(
                DisputeOutcome::RefundPartial {
                    buyer_refund: partial_refund,
                },
                &agent_sk,
                ckpt_root,
            )
            .unwrap();

        assert_eq!(
            res.buyer_refund + res.seller_payout + res.captured_fee,
            max_amt
        );
        assert_eq!(res.settlement_legs.len(), 3);
        res.receipt.verify_against_terms(&terms, &op).unwrap();

        // Verify all 3 emitted SettlementLegs build and co-sign cleanly via flow.rs!
        let escrow_script = terms.validate_and_script().unwrap();
        let mut cur_op = op;
        let mut cur_sats = 30_000u64;
        for (idx, leg) in res.settlement_legs.iter().enumerate() {
            let is_final = idx + 1 == res.settlement_legs.len();
            let draft = build_settlement_leg(
                &terms,
                leg,
                is_final,
                cur_op.clone(),
                cur_sats,
                None,
                &terms.buyer_address,
                5,
            )
            .unwrap();
            let s_agent = sign_escrow_input(&draft, &agent_sk).unwrap();
            let s_buyer = sign_escrow_input(&draft, &buyer_sk).unwrap();
            let tx = finalize_escrow_spend(&draft, &[s_agent, s_buyer], None).unwrap();
            verify_p2sh_multisig_script_sig(&tx, 0, &escrow_script.script_pubkey).unwrap();
            if !is_final {
                let (next_op, next_sats) = next_continuation_outpoint(&tx, &draft).unwrap();
                cur_op = next_op;
                cur_sats = next_sats;
            }
        }
    }

    #[test]
    fn partial_refund_bounds_idempotency_replay_and_warranty_reversal_cap() {
        // $4.20 = 420_000_000 units, 10% fee = 42_000_000 units.
        let (terms, buyer_sk, seller_sk, agent_sk) = sample_terms(420_000_000, 42_000_000);
        let op = OutPoint {
            txid: [0x77; 32],
            vout: 2,
        };

        // Bounds: 0 and >= amount must fail with InvalidPartialRefundBounds.
        assert_eq!(
            compute_dispute_payout_split(&terms, DisputeOutcome::RefundPartial { buyer_refund: 0 }),
            Err(DisputeError::InvalidPartialRefundBounds)
        );
        assert_eq!(
            compute_dispute_payout_split(
                &terms,
                DisputeOutcome::RefundPartial {
                    buyer_refund: 420_000_000
                }
            ),
            Err(DisputeError::InvalidPartialRefundBounds)
        );
        assert_eq!(
            compute_dispute_payout_split(
                &terms,
                DisputeOutcome::RefundPartial {
                    buyer_refund: 420_000_001
                }
            ),
            Err(DisputeError::InvalidPartialRefundBounds)
        );

        let mut coord = HeldEscrowCoordinator::new(op.clone(), terms.clone()).unwrap();
        assert_eq!(coord.max_reversible_captured_amount(), 0);

        // Resolving before opening dispute fails.
        assert_eq!(
            coord.resolve_dispute(DisputeOutcome::Uphold, &agent_sk, [0x01; 32]),
            Err(DisputeError::DisputeNotActive)
        );

        coord
            .open_dispute([0x12; 32], buyer_sk.compressed_pubkey(), 1_700_000_500)
            .unwrap();
        assert_eq!(coord.max_reversible_captured_amount(), 0);

        // Buyer or seller cannot sign as arbiter.
        assert_eq!(
            coord.resolve_dispute(DisputeOutcome::Uphold, &seller_sk, [0x01; 32]),
            Err(DisputeError::UnauthorizedArbiter)
        );

        // Resolve with RefundPartial { buyer_refund: 100_000_000 }:
        // captured_gross = 320_000_000
        // captured_fee = floor(320_000_000 * 42_000_000 / 420_000_000) = 32_000_000
        // seller_payout = 320_000_000 - 32_000_000 = 288_000_000
        let ckpt = [0xef; 32];
        let res = coord
            .resolve_dispute(
                DisputeOutcome::RefundPartial {
                    buyer_refund: 100_000_000,
                },
                &agent_sk,
                ckpt,
            )
            .unwrap();
        assert_eq!(res.buyer_refund, 100_000_000);
        assert_eq!(res.captured_fee, 32_000_000);
        assert_eq!(res.seller_payout, 288_000_000);
        assert_eq!(res.max_reversible_captured_amount(), 320_000_000);
        assert_eq!(coord.max_reversible_captured_amount(), 320_000_000);

        // Exact replay is idempotent.
        let replay = coord
            .resolve_dispute(
                DisputeOutcome::RefundPartial {
                    buyer_refund: 100_000_000,
                },
                &agent_sk,
                ckpt,
            )
            .unwrap();
        assert_eq!(replay, res);

        // Conflicting partial-refund replay amount is rejected!
        assert_eq!(
            coord.resolve_dispute(
                DisputeOutcome::RefundPartial {
                    buyer_refund: 100_000_001,
                },
                &agent_sk,
                ckpt,
            ),
            Err(DisputeError::ConflictingResolutionReplay)
        );
        assert_eq!(
            coord.resolve_dispute(DisputeOutcome::RefundFull, &agent_sk, ckpt),
            Err(DisputeError::ConflictingResolutionReplay)
        );

        // Warranty-reversal bound (#209): max reversible is strictly 320_000_000 (NOT 420_000_000!).
        assert_eq!(
            coord.record_warranty_reversal(320_000_001),
            Err(DisputeError::ReversalExceedsCapturedAmount {
                requested: 320_000_001,
                max_reversible: 320_000_000,
            })
        );
        assert_eq!(coord.record_warranty_reversal(200_000_000).unwrap(), 120_000_000);
        // Cumulative second reversal exceeding remaining 120_000_000 is also blocked!
        assert_eq!(
            coord.record_warranty_reversal(120_000_001),
            Err(DisputeError::ReversalExceedsCapturedAmount {
                requested: 120_000_001,
                max_reversible: 120_000_000,
            })
        );
        assert_eq!(coord.record_warranty_reversal(120_000_000).unwrap(), 0);

        // Tampering with SignedDisputeReceipt invalidates verification (fails closed with Err).
        let mut tampered = res.receipt.clone();
        tampered.journal_checkpoint_root[0] ^= 0x01;
        assert!(tampered.verify().is_err());
        assert!(tampered.verify_against_terms(&terms, &op).is_err());
    }

    #[test]
    fn uphold_and_refund_full_outcomes_and_tiny_proration_omits_zero_fee_leg() {
        // When prorated fee floors to 0 (e.g. 1 unit captured out of 1000 with fee = 10),
        // optional agent fee leg is omitted so no zero-amount Omni SimpleSend leg is produced.
        let (terms, buyer_sk, _seller_sk, agent_sk) = sample_terms(1_000, 10);
        let split_zero_fee = compute_dispute_payout_split(
            &terms,
            DisputeOutcome::RefundPartial { buyer_refund: 999 },
        )
        .unwrap();
        assert_eq!(split_zero_fee.captured_fee, 0);
        assert_eq!(split_zero_fee.seller_payout, 1);
        assert_eq!(split_zero_fee.settlement_legs.len(), 2); // buyer + seller only

        // RefundFull emits single leg to buyer with 0 reversible captured amount.
        let mut coord_full = HeldEscrowCoordinator::new(
            OutPoint {
                txid: [0x31; 32],
                vout: 0,
            },
            terms.clone(),
        )
        .unwrap();
        coord_full
            .open_dispute([0x32; 32], buyer_sk.compressed_pubkey(), 1_700_001_000)
            .unwrap();
        let full_res = coord_full
            .resolve_dispute(DisputeOutcome::RefundFull, &agent_sk, [0x33; 32])
            .unwrap();
        assert_eq!(full_res.settlement_legs.len(), 1);
        assert_eq!(full_res.settlement_legs[0].recipient, terms.buyer_address);
        assert_eq!(full_res.settlement_legs[0].amount, 1_000);
        assert_eq!(coord_full.max_reversible_captured_amount(), 0);

        // Uphold emits seller (990) + agent (10).
        let mut coord_up = HeldEscrowCoordinator::new(
            OutPoint {
                txid: [0x34; 32],
                vout: 0,
            },
            terms,
        )
        .unwrap();
        coord_up
            .open_dispute([0x35; 32], buyer_sk.compressed_pubkey(), 1_700_001_000)
            .unwrap();
        let up_res = coord_up
            .resolve_dispute(DisputeOutcome::Uphold, &agent_sk, [0x36; 32])
            .unwrap();
        assert_eq!(up_res.settlement_legs.len(), 2);
        assert_eq!(up_res.seller_payout, 990);
        assert_eq!(up_res.captured_fee, 10);
        assert_eq!(coord_up.max_reversible_captured_amount(), 1_000);
    }
}
