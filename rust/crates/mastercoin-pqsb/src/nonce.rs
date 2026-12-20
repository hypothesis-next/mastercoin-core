//! Grind-nonce placement (design doc §2.1): the search varies
//! `nLockTime` and `vin[0].nSequence` — both committed by the BIP 143
//! sighash — so the single OP_RETURN stays free for the Omni Class C
//! payload. This module is the *policy* over that space; the search loop
//! itself is the grinder (sub-job 2).
//!
//! Safety rules enforced here, whatever the grinder wants:
//! - locktime is Unix-timestamp form only and already satisfied at
//!   broadcast, so a grind result can never timelock its own spend;
//! - sequence always carries the BIP 68 disable flag, so no
//!   relative-locktime semantics can engage by accident.
//!
//! Honest note (also in the design doc): any sequence below 0xFFFFFFFE
//! signals BIP 125 opt-in RBF. A replacement needs a fresh grind at the
//! new fee, so replaceability is never free; narrowing the range further
//! is a documented sub-job 2 decision.

use crate::error::PqsbError;

/// BIP 113 timestamp-form floor for nLockTime.
pub const LOCKTIME_TIMESTAMP_MIN: u32 = 500_000_000;
/// BIP 68 disable flag: sequences at or above this never engage
/// relative locktime.
pub const SEQUENCE_BIP68_DISABLED_MIN: u32 = 0x8000_0000;

/// One candidate grind nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrindNonce {
    pub locktime: u32,
    pub sequence_vin0: u32,
}

impl GrindNonce {
    /// Validates a nonce against the safe space, given the
    /// median-time-past ceiling at broadcast. Mutation anchor (checklist
    /// item 12): deleting the BIP 68 or timestamp-form check must redden
    /// `unsafe_nonces_are_refused`.
    pub fn validate(&self, median_time_past: u32) -> Result<(), PqsbError> {
        if self.locktime < LOCKTIME_TIMESTAMP_MIN {
            return Err(PqsbError::InvalidNonce(format!(
                "locktime {} is block-height form; timestamp form only",
                self.locktime
            )));
        }
        if self.locktime > median_time_past {
            return Err(PqsbError::InvalidNonce(format!(
                "locktime {} is in the future (MTP {median_time_past}); spend would be locked",
                self.locktime
            )));
        }
        if self.sequence_vin0 < SEQUENCE_BIP68_DISABLED_MIN {
            return Err(PqsbError::InvalidNonce(format!(
                "sequence {:#010x} has BIP 68 enabled; disable flag required",
                self.sequence_vin0
            )));
        }
        Ok(())
    }

    /// log2 of the joint search space under these rules, for capacity
    /// checks against a profile's expected trials. `headroom_times` is
    /// how much larger the space is than the expected search.
    pub fn space_log2(median_time_past: u32) -> f64 {
        let locktimes = (median_time_past - LOCKTIME_TIMESTAMP_MIN + 1) as f64;
        let sequences = (u32::MAX - SEQUENCE_BIP68_DISABLED_MIN + 1) as f64;
        locktimes.log2() + sequences.log2()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::SecurityProfile;

    // Fixed "now" for tests: 2026-12-20 in unix time (approx).
    const MTP: u32 = 1_796_000_000;

    #[test]
    fn safe_nonce_is_accepted() {
        let n = GrindNonce {
            locktime: MTP - 3600,
            sequence_vin0: 0xFFFF_FFFD,
        };
        assert!(n.validate(MTP).is_ok());
    }

    #[test]
    fn unsafe_nonces_are_refused() {
        // Block-height-form locktime (literal boundary, checklist #10).
        let n = GrindNonce { locktime: 499_999_999, sequence_vin0: 0xFFFF_FFFF };
        assert!(matches!(n.validate(MTP), Err(PqsbError::InvalidNonce(_))));
        // Locktime zero: also height-form.
        let n = GrindNonce { locktime: 0, sequence_vin0: 0xFFFF_FFFF };
        assert!(n.validate(MTP).is_err());
        // Future locktime would actually lock the spend.
        let n = GrindNonce { locktime: MTP + 1, sequence_vin0: 0xFFFF_FFFF };
        assert!(n.validate(MTP).is_err());
        // BIP 68 enabled: anything below the disable flag, incl. 0.
        let n = GrindNonce { locktime: MTP, sequence_vin0: 0x7FFF_FFFF };
        assert!(n.validate(MTP).is_err());
        let n = GrindNonce { locktime: MTP, sequence_vin0: 0 };
        assert!(n.validate(MTP).is_err());
        // Exact boundaries pass.
        let n = GrindNonce { locktime: 500_000_000, sequence_vin0: 0x8000_0000 };
        assert!(n.validate(MTP).is_ok());
    }

    #[test]
    fn nonce_space_dwarfs_hardest_profile() {
        // Even the 96-bit profile (2^44.73 expected trials) must leave
        // orders of magnitude of headroom, or grinding could exhaust
        // the space.
        let space = GrindNonce::space_log2(MTP);
        assert!(space > SecurityProfile::Bits96.log2_expected_owner_trials() + 10.0);
    }
}
