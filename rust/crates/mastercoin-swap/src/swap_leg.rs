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

    /// Execute atomic settlement in live adaptor-swap order:
    /// 1. Leg A (the adaptor-signature leg, e.g. Bitcoin or Omni Taproot) is claimed **first**
    ///    with `secret`, completing the BIP-340 Schnorr signature and revealing `secret` on-chain,
    /// 2. `secret` is cryptographically extracted from Leg A's claim artifact via
    ///    [`SwapLeg::extract_secret_from_claim`],
    /// 3. Leg B (e.g. Monero) derives/combines its spend key from the extracted secret and
    ///    claims atomically.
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
        let claim_a = self.leg_a.claim_with_secret(secret)?;
        let extracted = self.leg_a.extract_secret_from_claim(&claim_a)?;
        let claim_b = self.leg_b.claim_with_secret(&extracted)?;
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

    /// Execute timeout refund on Leg B after both legs locked but settlement aborted
    /// (symmetric counterpart of [`Self::refund_leg_a`]; swap audit F1).
    ///
    /// Only callable from `BothLocked`: before Leg B is funded there is nothing on
    /// Leg B to recover, so calls from any earlier state return
    /// [`SwapError::InvalidState`] and move nothing. Whether the refund itself is
    /// yet executable is leg-specific: the Monero leg additionally fails closed
    /// until its refund deadline mechanism has released the counterparty's spend
    /// share (see `MoneroAdapterLeg::build_refund`).
    pub fn refund_leg_b(&mut self) -> Result<RefundArtifact, SwapError> {
        if self.state != SwapState::BothLocked {
            return Err(SwapError::InvalidState(format!(
                "cannot refund leg B from state {:?}: only BothLocked is refundable",
                self.state
            )));
        }
        let ref_b = self.leg_b.build_refund()?;
        self.state = SwapState::Refunded;
        Ok(ref_b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    struct RecordingLeg {
        name: &'static str,
        can_extract: bool,
        log: Arc<Mutex<Vec<String>>>,
        expected_secret: [u8; 32],
    }

    impl SwapLeg for RecordingLeg {
        fn leg_id(&self) -> &'static str {
            self.name
        }

        fn asset_symbol(&self) -> &'static str {
            self.name
        }

        fn min_confirmations(&self) -> u64 {
            1
        }

        fn lock_address(&self) -> Result<String, SwapError> {
            Ok(format!("addr-{}", self.name))
        }

        fn verify_lock(&self, expected_amount: u64) -> Result<LockReceipt, SwapError> {
            Ok(LockReceipt {
                txid: format!("tx-{}", self.name),
                amount_atomic: expected_amount,
                confirmations: 2,
                lock_address: format!("addr-{}", self.name),
            })
        }

        fn claim_with_secret(&self, secret: &[u8; 32]) -> Result<ClaimArtifact, SwapError> {
            self.log.lock().unwrap().push(format!("{}:claim", self.name));
            if secret != &self.expected_secret {
                return Err(SwapError::InvalidProof("secret mismatch".to_string()));
            }
            Ok(ClaimArtifact {
                txid_or_hex: format!("claim-{}", self.name),
                revealed_secret: None,
            })
        }

        fn extract_secret_from_claim(&self, _claim: &ClaimArtifact) -> Result<[u8; 32], SwapError> {
            self.log
                .lock()
                .unwrap()
                .push(format!("{}:extract", self.name));
            if self.can_extract {
                Ok(self.expected_secret)
            } else {
                Err(SwapError::InvalidState(
                    "leg does not reveal adaptor secret on-chain".to_string(),
                ))
            }
        }

        fn build_refund(&self) -> Result<RefundArtifact, SwapError> {
            self.log
                .lock()
                .unwrap()
                .push(format!("{}:refund", self.name));
            Ok(RefundArtifact {
                txid_or_hex: format!("refund-{}", self.name),
            })
        }
    }

    #[test]
    fn test_settle_atomic_claims_leg_a_before_leg_b_and_extracts_from_leg_a() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let secret = [0x42u8; 32];
        let leg_a = RecordingLeg {
            name: "btc-taproot",
            can_extract: true,
            log: log.clone(),
            expected_secret: secret,
        };
        let leg_b = RecordingLeg {
            name: "xmr-monero",
            can_extract: false,
            log: log.clone(),
            expected_secret: secret,
        };
        let quote = SwapQuote {
            swap_id: [0x11u8; 32],
            leg_a_asset: "BTC".to_string(),
            leg_a_amount: 100_000,
            leg_b_asset: "XMR".to_string(),
            leg_b_amount: 500_000_000_000,
            leg_a_refund_blocks: 144,
            leg_b_refund_blocks: 72,
        };

        let mut session = SwapSession::new(quote, leg_a, leg_b);
        session.confirm_leg_a_lock().unwrap();
        session.confirm_leg_b_lock().unwrap();

        let (claim_a, claim_b) = session
            .settle_atomic(&secret)
            .expect("Leg A claim -> Leg A extract -> Leg B claim");
        assert_eq!(session.state, SwapState::Claimed);
        assert_eq!(claim_a.txid_or_hex, "claim-btc-taproot");
        assert_eq!(claim_b.txid_or_hex, "claim-xmr-monero");
        assert_eq!(
            *log.lock().unwrap(),
            vec![
                "btc-taproot:claim".to_string(),
                "btc-taproot:extract".to_string(),
                "xmr-monero:claim".to_string(),
            ]
        );
    }

    #[test]
    fn test_settle_atomic_does_not_claim_leg_b_if_leg_a_fails() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let leg_a = RecordingLeg {
            name: "btc-taproot",
            can_extract: true,
            log: log.clone(),
            expected_secret: [0x42u8; 32],
        };
        let leg_b = RecordingLeg {
            name: "xmr-monero",
            can_extract: false,
            log: log.clone(),
            expected_secret: [0x42u8; 32],
        };
        let quote = SwapQuote {
            swap_id: [0x22u8; 32],
            leg_a_asset: "BTC".to_string(),
            leg_a_amount: 100_000,
            leg_b_asset: "XMR".to_string(),
            leg_b_amount: 500_000_000_000,
            leg_a_refund_blocks: 144,
            leg_b_refund_blocks: 72,
        };

        let mut session = SwapSession::new(quote, leg_a, leg_b);
        session.confirm_leg_a_lock().unwrap();
        session.confirm_leg_b_lock().unwrap();

        let err = session.settle_atomic(&[0x99u8; 32]).unwrap_err();
        assert!(matches!(err, SwapError::InvalidProof(_)));
        assert_eq!(session.state, SwapState::BothLocked);
        assert_eq!(*log.lock().unwrap(), vec!["btc-taproot:claim".to_string()]);
    }

    fn recording_session(
        log: Arc<Mutex<Vec<String>>>,
    ) -> SwapSession<RecordingLeg, RecordingLeg> {
        let secret = [0x42u8; 32];
        let leg_a = RecordingLeg {
            name: "btc-taproot",
            can_extract: true,
            log: log.clone(),
            expected_secret: secret,
        };
        let leg_b = RecordingLeg {
            name: "xmr-monero",
            can_extract: false,
            log,
            expected_secret: secret,
        };
        let quote = SwapQuote {
            swap_id: [0x33u8; 32],
            leg_a_asset: "BTC".to_string(),
            leg_a_amount: 100_000,
            leg_b_asset: "XMR".to_string(),
            leg_b_amount: 500_000_000_000,
            leg_a_refund_blocks: 144,
            leg_b_refund_blocks: 72,
        };
        SwapSession::new(quote, leg_a, leg_b)
    }

    #[test]
    fn test_refund_leg_b_recovers_after_both_locked() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut session = recording_session(log.clone());
        session.confirm_leg_a_lock().unwrap();
        session.confirm_leg_b_lock().unwrap();
        let refund = session.refund_leg_b().expect("refund leg B");
        assert_eq!(refund.txid_or_hex, "refund-xmr-monero");
        assert_eq!(session.state, SwapState::Refunded);
        assert_eq!(*log.lock().unwrap(), vec!["xmr-monero:refund".to_string()]);
    }

    #[test]
    fn test_refund_leg_b_before_leg_b_funded_moves_nothing() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut session = recording_session(log.clone());
        assert!(matches!(
            session.refund_leg_b(),
            Err(SwapError::InvalidState(_))
        ));
        session.confirm_leg_a_lock().unwrap();
        assert!(matches!(
            session.refund_leg_b(),
            Err(SwapError::InvalidState(_))
        ));
        assert_eq!(session.state, SwapState::LegALocked);
        assert!(log.lock().unwrap().is_empty(), "no leg may be touched");
    }
}
