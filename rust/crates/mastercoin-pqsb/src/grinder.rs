//! Grinder interface — sub-job 2 fills this in.
//!
//! The grinder iterates `GrindNonce` values (policy in `nonce.rs`),
//! recomputes the template transaction's 9 chained BIP 143 sighashes per
//! candidate, and asks the prover's predicate whether all 8 distance
//! positions catch. Published rates put this at ~4 x 10^9 candidates/s
//! on an RTX-5090-class GPU and ~5 x 10^7 on an M3-class laptop GPU; the
//! CPU reference implementation sub-job 2 ships first only needs to be
//! correct, because the 80-bit profile needs just 2^28.7 trials.
//!
//! The candidate search operates on sighashes and the *public* predicate
//! geometry only — it never needs secret scalars beyond the prover's
//! sorted interval table, which is exactly the table the clean-room rule
//! requires us to derive from the published predicate rather than from
//! any existing solver implementation.

use crate::error::PqsbError;
use crate::nonce::GrindNonce;
use crate::params::PqsbParams;

/// The grind outcome sub-job 2 will produce: the winning nonce plus the
/// sighash chain it induces, ready for the prover's selection audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrindHit {
    pub nonce: GrindNonce,
    /// h+1 = 9 chained digests z_0..z_8 for the winning candidate.
    pub digests: [[u8; 32]; 9],
    /// Candidates tried before the hit (telemetry; also the empirical
    /// check against `SecurityProfile::log2_expected_owner_trials`).
    pub trials: u64,
}

/// Grinder interface. `template` is the serialized unsigned Class C
/// transaction with locktime/sequence left to the grinder; the exact
/// template type is pinned when sub-job 2 wires this to `mastercoin-tx`.
pub trait Grinder {
    fn grind(
        &self,
        params: &PqsbParams,
        template: &[u8],
        median_time_past: u32,
    ) -> Result<GrindHit, PqsbError>;
}

/// The only grinder in sub-job 1: refuses, so no code path in the
/// skeleton can produce a candidate spend.
#[derive(Debug, Default)]
pub struct SkeletonGrinder;

impl Grinder for SkeletonGrinder {
    fn grind(
        &self,
        _params: &PqsbParams,
        _template: &[u8],
        _median_time_past: u32,
    ) -> Result<GrindHit, PqsbError> {
        Err(PqsbError::NotImplemented("grinder"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::SecurityProfile;
    use mastercoin_wire::Network;

    #[test]
    fn skeleton_grinder_refuses() {
        let params = PqsbParams::new(SecurityProfile::Bits80, Network::Regtest).unwrap();
        let g = SkeletonGrinder;
        assert!(matches!(
            g.grind(&params, &[], 1_796_000_000),
            Err(PqsbError::NotImplemented(_))
        ));
    }
}
