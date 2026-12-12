//! Pair-agnostic atomic swap leg interface and coordination state machine.
//!
//! Per Issue #30 (pair-generality design note, 12 Dec 2026):
//! What is pair-specific in an atomic swap is the atomicity trick on each leg;
//! the coordination protocol, lock lifecycle, and maker model stay pair-agnostic.
//! New pairs (BTC<->XMR, BTC<->LTC, OMNI<->XMR, BTC<->ZEC) plug in by implementing
//! [`SwapLeg`] without redesigning coordination or maker logic.

use std::fmt;

/// Role of a participant in a two-party atomic swap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapRole {
    /// Publishes quotes and holds the asset being bought by the taker.
    Maker,
    /// Accepts a quote and initiates the swap against the maker.
    Taker,
}

/// Pair-agnostic lifecycle state of an atomic swap session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapState {
    Negotiating,
    LegALocked,
    BothLocked,
    Claimed,
    Refunded,
}

/// Proof that a leg's funding lock is confirmed on-chain with sufficient depth.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockReceipt {
    pub txid: String,
    pub amount_atomic: u64,
    pub confirmations: u64,
    pub lock_address: String,
}

/// Claim artifact produced by a leg once the adaptor secret is available.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimArtifact {
    pub txid_or_hex: String,
    pub revealed_secret: Option<[u8; 32]>,
}

/// Refund artifact produced by a leg after its timelock expires.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefundArtifact {
    pub txid_or_hex: String,
}

/// Quote exchanged between a Maker and Taker before locking funds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwapQuote {
    pub swap_id: [u8; 32],
    pub leg_a_asset: String,
    pub leg_a_amount: u64,
    pub leg_b_asset: String,
    pub leg_b_amount: u64,
    pub leg_a_refund_blocks: u32,
    pub leg_b_refund_blocks: u32,
}

/// Error type returned by [`SwapLeg`] implementations and [`SwapSession`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SwapError {
    InvalidState(String),
    InvalidProof(String),
    InsufficientConfirmations { have: u64, need: u64 },
    Rpc(String),
    Crypto(String),
}

impl fmt::Display for SwapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SwapError::InvalidState(s) => write!(f, "invalid swap state: {s}"),
            SwapError::InvalidProof(s) => write!(f, "invalid proof: {s}"),
            SwapError::InsufficientConfirmations { have, need } => {
                write!(f, "insufficient confirmations: have {have}, need {need}")
            }
            SwapError::Rpc(s) => write!(f, "rpc error: {s}"),
            SwapError::Crypto(s) => write!(f, "crypto error: {s}"),
        }
    }
}

impl std::error::Error for SwapError {}

/// Pair-agnostic interface implemented by every chain/asset leg adapter
/// (e.g. [`crate::taproot_leg::BitcoinTaprootLeg`], [`crate::monero_leg::MoneroAdapterLeg`],
/// or future Omni property / LTC / ZEC adapters).
pub trait SwapLeg {
    /// Human-readable adapter identifier (e.g. `"btc-taproot-adaptor"`, `"xmr-stagenet-rpc"`).
    fn leg_id(&self) -> &'static str;

    /// Asset ticker symbol handled by this leg (e.g. `"BTC"`, `"XMR"`, `"OMNI"`).
    fn asset_symbol(&self) -> &'static str;

    /// Minimum confirmations required before advancing past this leg's lock.
    fn min_confirmations(&self) -> u64;

    /// Return the deterministic lock address / destination for this swap leg.
    fn lock_address(&self) -> Result<String, SwapError>;

    /// Verify that the funding lock transaction is present and confirmed.
    fn verify_lock(&self, expected_amount: u64) -> Result<LockReceipt, SwapError>;

    /// Complete and broadcast/produce the claim transaction using the 32-byte adaptor secret.
    fn claim_with_secret(&self, secret: &[u8; 32]) -> Result<ClaimArtifact, SwapError>;

    /// Extract the 32-byte adaptor secret from a counterparty's claim artifact.
    fn extract_secret_from_claim(&self, claim: &ClaimArtifact) -> Result<[u8; 32], SwapError>;

    /// Build/broadcast the timelocked refund transaction if the swap aborts.
    fn build_refund(&self) -> Result<RefundArtifact, SwapError>;
}

/// Pair-agnostic coordinator orchestrating any two [`SwapLeg`] adapters.
pub struct SwapSession<A: SwapLeg, B: SwapLeg> {
    pub quote: SwapQuote,
    pub leg_a: A,
    pub leg_b: B,
    pub state: SwapState,
    pub receipt_a: Option<LockReceipt>,
    pub receipt_b: Option<LockReceipt>,
}

impl<A: SwapLeg, B: SwapLeg> SwapSession<A, B> {
    pub fn new(quote: SwapQuote, leg_a: A, leg_b: B) -> Self {
        Self {
            quote,
            leg_a,
            leg_b,
            state: SwapState::Negotiating,
            receipt_a: None,
            receipt_b: None,
        }
    }

    /// Verify Leg A lock (e.g. Bitcoin Taproot adaptor lock) and transition to `LegALocked`.
    pub fn confirm_leg_a_lock(&mut self) -> Result<LockReceipt, SwapError> {
        if self.state != SwapState::Negotiating {
            return Err(SwapError::InvalidState(format!(
                "expected Negotiating, got {:?}",
                self.state
            )));
        }
        let r = self.leg_a.verify_lock(self.quote.leg_a_amount)?;
        if r.confirmations < self.leg_a.min_confirmations() {
            return Err(SwapError::InsufficientConfirmations {
                have: r.confirmations,
                need: self.leg_a.min_confirmations(),
            });
        }
        self.receipt_a = Some(r.clone());
        self.state = SwapState::LegALocked;
        Ok(r)
    }

    /// Verify Leg B lock (e.g. Monero Stagenet lock) and transition to `BothLocked`.
    pub fn confirm_leg_b_lock(&mut self) -> Result<LockReceipt, SwapError> {
        if self.state != SwapState::LegALocked {
            return Err(SwapError::InvalidState(format!(
                "expected LegALocked, got {:?}",
                self.state
            )));
        }
        let r = self.leg_b.verify_lock(self.quote.leg_b_amount)?;
        if r.confirmations < self.leg_b.min_confirmations() {
            return Err(SwapError::InsufficientConfirmations {
                have: r.confirmations,
                need: self.leg_b.min_confirmations(),
            });
        }
        self.receipt_b = Some(r.clone());
        self.state = SwapState::BothLocked;
        Ok(r)
    }

    /// Execute atomic settlement:
    /// 1. Leg B is claimed with `secret` (revealing `secret` on Leg B),
    /// 2. `secret` is extracted from Leg B's claim artifact,
    /// 3. Leg A is claimed atomically using the extracted secret!
    pub fn settle_atomic(
        &mut self,
        secret: &[u8; 32],
    ) -> Result<(ClaimArtifact, ClaimArtifact), SwapError> {
        if self.state != SwapState::BothLocked {
            return Err(SwapError::InvalidState(format!(
                "expected BothLocked, got {:?}",
                self.state
            )));
        }
        let claim_b = self.leg_b.claim_with_secret(secret)?;
        let extracted = self.leg_b.extract_secret_from_claim(&claim_b)?;
        let claim_a = self.leg_a.claim_with_secret(&extracted)?;
        self.state = SwapState::Claimed;
        Ok((claim_a, claim_b))
    }

    /// Execute timeout refund on Leg A when Leg B never locks or aborts.
    pub fn refund_leg_a(&mut self) -> Result<RefundArtifact, SwapError> {
        if !matches!(self.state, SwapState::LegALocked | SwapState::BothLocked) {
            return Err(SwapError::InvalidState(format!(
                "cannot refund from state {:?}",
                self.state
            )));
        }
        let ref_a = self.leg_a.build_refund()?;
        self.state = SwapState::Refunded;
        Ok(ref_a)
    }
}
