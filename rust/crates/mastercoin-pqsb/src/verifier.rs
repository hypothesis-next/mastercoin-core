//! Verifier interface — sub-job 2 fills this in.
//!
//! On-chain verification is stock Bitcoin Script (that is the point of
//! the construction); this Rust verifier is the *off-chain mirror* used
//! to check a prover's output before broadcast and to give the regtest
//! harness (sub-job 3) an independent implementation to diff against
//! `omnicored`'s Script execution. A mirror that silently accepts
//! everything would be worse than none, so the skeleton's verifier
//! rejects everything, loudly.

use crate::error::PqsbError;
use crate::params::PqsbParams;
use crate::prover::SpendWitness;
use crate::script::CommitmentPool;

/// Off-chain verification mirror interface.
pub trait Verifier {
    /// Verifies witness material against a commitment pool and the
    /// sighash digests of the exact transaction being authorized.
    /// `digests` are the h+1 = 9 chained BIP 143 sighashes.
    fn verify(
        &self,
        params: &PqsbParams,
        pool: &CommitmentPool,
        digests: &[[u8; 32]],
        witness: &SpendWitness,
    ) -> Result<bool, PqsbError>;
}

/// The only verifier in sub-job 1: refuses to affirm anything.
#[derive(Debug, Default)]
pub struct SkeletonVerifier;

impl Verifier for SkeletonVerifier {
    fn verify(
        &self,
        _params: &PqsbParams,
        _pool: &CommitmentPool,
        _digests: &[[u8; 32]],
        _witness: &SpendWitness,
    ) -> Result<bool, PqsbError> {
        Err(PqsbError::NotImplemented("verifier"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{SecurityProfile, POOL_SIZE_N};
    use mastercoin_wire::Network;

    #[test]
    fn skeleton_verifier_affirms_nothing() {
        // The forgery-shaped test available at skeleton level: hand the
        // verifier plausible-looking material and confirm it does not
        // wave it through. Sub-job 2 owes the real adversarial suite
        // (permuted openings, tampered amounts, wrong-network digests).
        let params = PqsbParams::new(SecurityProfile::Bits96, Network::Regtest).unwrap();
        let pool = CommitmentPool::new(vec![[3u8; 20]; POOL_SIZE_N]).unwrap();
        let digests = [[9u8; 32]; 9];
        let witness = SpendWitness { items: vec![vec![1u8; 71]; 44] };
        let v = SkeletonVerifier;
        assert!(matches!(
            v.verify(&params, &pool, &digests, &witness),
            Err(PqsbError::NotImplemented(_))
        ));
    }
}
