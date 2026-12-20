//! Error type for the PQSB-SegWit skeleton. Failures are always errors,
//! never silent fallbacks: a refused spend must look refused.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqsbError {
    /// A prover/verifier/grinder function that sub-job 2 has not built yet.
    /// The skeleton refuses rather than pretending.
    NotImplemented(&'static str),
    /// Parameter set outside the published construction's bounds.
    InvalidParams(String),
    /// The lock has already been used (or burned) — one-time means one.
    LockAlreadyUsed,
    /// Lock parameters and spend context disagree on the network
    /// (security checklist item 7).
    NetworkMismatch,
    /// Grind nonce outside the safe locktime/sequence space (§2.1).
    InvalidNonce(String),
    /// Recipient is not a classical P2PKH/P2SH destination, or is Exodus
    /// or an empty script (security checklist item 2).
    InvalidRecipient(String),
}

impl fmt::Display for PqsbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PqsbError::NotImplemented(what) => {
                write!(f, "PQSB {what} is not implemented in the sub-job 1 skeleton; refusing")
            }
            PqsbError::InvalidParams(m) => write!(f, "invalid PQSB parameters: {m}"),
            PqsbError::LockAlreadyUsed => {
                write!(f, "one-time PQSB lock already used or burned; refusing reuse")
            }
            PqsbError::NetworkMismatch => {
                write!(f, "PQSB lock network does not match spend network; refusing")
            }
            PqsbError::InvalidNonce(m) => write!(f, "grind nonce out of bounds: {m}"),
            PqsbError::InvalidRecipient(m) => write!(f, "invalid Omni recipient: {m}"),
        }
    }
}

impl std::error::Error for PqsbError {}
