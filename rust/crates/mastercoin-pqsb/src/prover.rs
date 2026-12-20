//! Prover (signer) interface — sub-job 2 fills this in.
//!
//! The prover owns the secret scalar pool. Its job, per design doc §1.1:
//! given a challenge set (from the grinder's winning nonce), find one
//! catching scalar per position via sorted lookup over the pool's
//! disjoint acceptance intervals, audit all 8! orderings for the
//! profile's mu bound, then do the one-time EC arithmetic that assembles
//! the witness keys. The search loop itself is pure integer comparison
//! against the published predicate — it will be written from that
//! definition, not from any existing solver (clean-room rule).

use crate::distance::{Catch, ChallengeSet};
use crate::error::PqsbError;
use crate::lock::OneTimeLock;
use crate::params::POSITIONS_H;

/// A complete selection: one catch per position, in position order, with
/// the mu the permutation audit measured. Release requires
/// `mu <= profile.mu()` — that inequality is load-bearing in the forgery
/// bound and will be asserted in sub-job 2's implementation, not left to
/// callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selection {
    pub catches: [Catch; POSITIONS_H],
    pub mu: u32,
}

/// Witness material for one spend (sub-job 2 defines the byte layout):
/// the 44 stack items that precede the witness script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendWitness {
    pub items: Vec<Vec<u8>>,
}

/// Prover interface. Implementations must consume the one-time lock via
/// `begin_spend` before touching secret material, so a failed prove
/// still burns the pool (checklist items 4 and 9).
pub trait Prover {
    /// Finds a valid selection for a challenge set, or reports that this
    /// candidate nonce does not catch on all positions (the common case;
    /// the grinder simply tries the next nonce).
    fn select(&self, lock: &OneTimeLock, challenges: &ChallengeSet)
        -> Result<Option<Selection>, PqsbError>;

    /// Assembles witness items from an audited selection.
    fn assemble(&self, selection: &Selection) -> Result<SpendWitness, PqsbError>;
}

/// The only prover in sub-job 1: refuses everything. It exists so API
/// consumers can be written against the trait today while being
/// physically unable to produce a spend.
#[derive(Debug, Default)]
pub struct SkeletonProver;

impl Prover for SkeletonProver {
    fn select(
        &self,
        _lock: &OneTimeLock,
        _challenges: &ChallengeSet,
    ) -> Result<Option<Selection>, PqsbError> {
        Err(PqsbError::NotImplemented("prover"))
    }

    fn assemble(&self, _selection: &Selection) -> Result<SpendWitness, PqsbError> {
        Err(PqsbError::NotImplemented("prover"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::distance::DigestPair;
    use crate::params::{PqsbParams, SecurityProfile};
    use mastercoin_wire::Network;

    #[test]
    fn skeleton_prover_refuses_every_spend() {
        // Fail-closed: an attempted spend against the skeleton errs out,
        // it never yields witness material.
        let lock = OneTimeLock::new(
            PqsbParams::new(SecurityProfile::Bits80, Network::Regtest).unwrap(),
        );
        let challenges = ChallengeSet {
            pairs: [DigestPair { z0: [0u8; 32], z1: [1u8; 32] }; POSITIONS_H],
        };
        let prover = SkeletonProver;
        assert!(matches!(
            prover.select(&lock, &challenges),
            Err(PqsbError::NotImplemented(_))
        ));
    }
}
