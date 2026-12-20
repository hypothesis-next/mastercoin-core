//! Witness-script and wrapper layout — constants and interfaces only.
//!
//! OPEN SPEC GAP (design doc §1.2, owned by sub-job 2): the published
//! sources fix the script's size, op count, structure (105-commitment
//! pool, 8 chained distance blocks, 3 multi-position pins) and security
//! effect, but the exact pin-index arithmetic and stack schedule live in
//! the paper's §6.4 tables. Sub-job 2 transcribes them from the paper
//! text and verifies against stock Script execution on regtest. This
//! skeleton deliberately emits **no script bytes**: inventing the stack
//! schedule from summaries would be fabrication, and reading it from
//! Espresso source violates the clean-room rule. Checksum-style errors
//! here are loud (`NotImplemented`), never a plausible-looking script.

use crate::error::PqsbError;
use crate::params::PqsbParams;

/// One pool commitment: HASH160 of the encoded signature value Sigma_j.
pub type Commitment = [u8; 20];
/// SHA256(Sigma_j): the tag a multi-position pin checks via RIPEMD160.
pub type Tag = [u8; 32];

/// The commitment pool that will be pushed by the witness script, in
/// pool order (pool depths in the witness refer to this order).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitmentPool {
    pub commitments: Vec<Commitment>,
}

impl CommitmentPool {
    /// Bound-checked construction (checklist item 8): the pool size is a
    /// construction constant, not a count trusted from input bytes.
    pub fn new(commitments: Vec<Commitment>) -> Result<Self, PqsbError> {
        if commitments.len() != crate::params::POOL_SIZE_N {
            return Err(PqsbError::InvalidParams(format!(
                "commitment pool must hold exactly {} entries, got {}",
                crate::params::POOL_SIZE_N,
                commitments.len()
            )));
        }
        if commitments.iter().any(|c| c.iter().all(|&b| b == 0)) {
            return Err(PqsbError::InvalidParams(
                "all-zero commitment in pool (empty-script class); refusing".into(),
            ));
        }
        Ok(Self { commitments })
    }
}

/// Builds the 2,526-byte PQSB-segwit witness script for a pool.
///
/// NOT IMPLEMENTED in sub-job 1 (see module docs). Signature is final so
/// sub-job 2 fills the body without API churn; the body returns
/// `NotImplemented` rather than `todo!()` so no caller can mistake a
/// refusal for a script in release builds either.
pub fn build_witness_script(
    _params: &PqsbParams,
    _pool: &CommitmentPool,
) -> Result<Vec<u8>, PqsbError> {
    Err(PqsbError::NotImplemented("witness-script builder"))
}

/// BIP 141 nested-SegWit wrapper material for a witness script:
/// redeemScript = OP_0 <SHA256(script)> (34 B), funded as P2SH so Omni's
/// classical solver attributes the prevout (design doc §2; the
/// attribution itself is Gate 1's regtest burden, sub-job 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2shP2wshWrapper {
    /// The 32-byte witness program (SHA256 of the witness script).
    pub witness_program: [u8; 32],
    /// The 34-byte redeemScript pushed in the spend's scriptSig.
    pub redeem_script: Vec<u8>,
}

/// Derives wrapper material from a built witness script.
/// NOT IMPLEMENTED until `build_witness_script` exists (its input cannot
/// be produced yet); kept as a typed stub for the same reason.
pub fn wrap_p2sh_p2wsh(_witness_script: &[u8]) -> Result<P2shP2wshWrapper, PqsbError> {
    Err(PqsbError::NotImplemented("P2SH-P2WSH wrapper"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{PqsbParams, SecurityProfile, POOL_SIZE_N};
    use mastercoin_wire::Network;

    #[test]
    fn wrong_sized_pool_is_refused() {
        // Count comes from the caller, never from untrusted bytes -- and
        // even so it is checked against the construction constant.
        assert!(CommitmentPool::new(vec![]).is_err());
        assert!(CommitmentPool::new(vec![[1u8; 20]; POOL_SIZE_N - 1]).is_err());
        assert!(CommitmentPool::new(vec![[1u8; 20]; POOL_SIZE_N + 1]).is_err());
        assert!(CommitmentPool::new(vec![[1u8; 20]; POOL_SIZE_N]).is_ok());
    }

    #[test]
    fn zero_commitment_is_refused() {
        assert!(CommitmentPool::new(vec![[0u8; 20]; POOL_SIZE_N]).is_err());
    }

    #[test]
    fn script_builder_refuses_in_skeleton() {
        // Fail-closed honesty check: the skeleton must not emit script
        // bytes it cannot stand behind. Sub-job 2 replaces this test
        // with exact-encoding vectors (checklist item 11).
        let params = PqsbParams::new(SecurityProfile::Bits88, Network::Regtest).unwrap();
        let pool = CommitmentPool::new(vec![[7u8; 20]; POOL_SIZE_N]).unwrap();
        assert!(matches!(
            build_witness_script(&params, &pool),
            Err(PqsbError::NotImplemented(_))
        ));
        assert!(matches!(
            wrap_p2sh_p2wsh(&[0u8; 10]),
            Err(PqsbError::NotImplemented(_))
        ));
    }
}
