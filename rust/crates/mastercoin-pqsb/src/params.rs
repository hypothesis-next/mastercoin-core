//! Published PQSB-segwit (multi-position pin) parameters and the Gate 2
//! security accounting over them. Every number here is recomputed from
//! first principles in `contrib/mastercoin/tools/pqsb_gate2_math.py`;
//! the Rust functions below mirror that script so library callers get the
//! same figures without shelling out.

use mastercoin_wire::Network;

use crate::error::PqsbError;

/// Committed scalars in the pool (published construction constant).
pub const POOL_SIZE_N: usize = 105;
/// Chained distance positions; h+1 = 9 digests share one nonce search.
pub const POSITIONS_H: usize = 8;
/// Multi-position pins fired during selection.
pub const PINS_C: usize = 3;
/// HASH160 output width; the at-rest commitment layer.
pub const COMMITMENT_BITS: u32 = 160;
/// Published witness-script length (identical for all four profiles).
pub const WITNESS_SCRIPT_LEN: usize = 2_526;
/// Counted Script operations; exactly the standard P2WSH policy cap.
pub const WITNESS_SCRIPT_OPS: usize = 201;
/// Witness items before the script (policy cap is 100, each <= 80 B).
pub const WITNESS_ITEMS: usize = 44;

/// In-flight forgery target. THE number of §0 of the design doc: what a
/// mempool attacker must grind to redirect one broadcast spend. At-rest
/// security (~150 bits) does not depend on this choice; grind *time for
/// the owner* and in-flight security move together along this axis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityProfile {
    Bits80,
    Bits88,
    Bits95,
    Bits96,
}

impl SecurityProfile {
    /// Classical in-flight forgery resistance, in bits.
    pub fn in_flight_bits(self) -> u32 {
        match self {
            SecurityProfile::Bits80 => 80,
            SecurityProfile::Bits88 => 88,
            SecurityProfile::Bits95 => 95,
            SecurityProfile::Bits96 => 96,
        }
    }

    /// Permutation multiplicity the release audit allows: the 95-bit
    /// profile is the published mu <= 2 fast option; all others are mu = 1.
    /// The mu factor is part of the forgery bound (alpha = mu * p^h) and
    /// must never be dropped from the accounting.
    pub fn mu(self) -> u32 {
        match self {
            SecurityProfile::Bits95 => 2,
            _ => 1,
        }
    }

    /// log2 of the per-position forger success probability p = 4L/q,
    /// solved from alpha = mu * p^h = 2^-bits.
    pub fn log2_p_per_position(self) -> f64 {
        (-(self.in_flight_bits() as f64) - (self.mu() as f64).log2()) / POSITIONS_H as f64
    }

    /// Published pin-filter pass fraction p_tot for this profile's mu.
    pub fn p_tot(self) -> f64 {
        match self.mu() {
            2 => 0.3719,
            _ => 0.2490,
        }
    }

    /// log2 of the owner's expected grind trials,
    /// 1 / ((N)_h * p^h * p_tot). Reproduces the published exponents
    /// (28.73 / 36.73 / 44.15 / 44.73) to within the paper's Delta term;
    /// the Gate 2 script asserts the agreement.
    pub fn log2_expected_owner_trials(self) -> f64 {
        let log_falling = falling_log2(POOL_SIZE_N, POSITIONS_H);
        -(log_falling + POSITIONS_H as f64 * self.log2_p_per_position() + self.p_tot().log2())
    }
}

/// log2 of the falling factorial (n)_h, computed in f64 to avoid overflow.
fn falling_log2(n: usize, h: usize) -> f64 {
    (0..h).map(|i| ((n - i) as f64).log2()).sum()
}

/// At-rest classical margin in bits: multi-target preimage search against
/// `n` independent 160-bit commitments costs 2^160 / n.
pub fn at_rest_bits(n: usize) -> f64 {
    COMMITMENT_BITS as f64 - (n as f64).log2()
}

/// A validated parameter set for one lock. Construction is the only way
/// in; there is no `..Default::default()` path around the bounds, and the
/// network is bound here so a lock minted for one network cannot be spent
/// as another (checklist item 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqsbParams {
    pub profile: SecurityProfile,
    pub network: Network,
}

impl PqsbParams {
    pub fn new(profile: SecurityProfile, network: Network) -> Result<Self, PqsbError> {
        // The published script is built for exactly these constants; any
        // future parameterization must re-derive script size/op budget
        // rather than loosening them here.
        if POOL_SIZE_N == 0 || POSITIONS_H == 0 || POSITIONS_H >= POOL_SIZE_N {
            return Err(PqsbError::InvalidParams(
                "pool/position constants out of range".into(),
            ));
        }
        if WITNESS_SCRIPT_LEN > 3_600 || WITNESS_SCRIPT_OPS > 201 || WITNESS_ITEMS > 100 {
            return Err(PqsbError::InvalidParams(
                "witness exceeds standard P2WSH relay policy".into(),
            ));
        }
        Ok(Self { profile, network })
    }

    /// Refuse to operate across networks (checklist item 7). Mutation
    /// anchor: deleting this comparison must redden
    /// `network_mismatch_is_refused` (checklist item 12).
    pub fn require_network(&self, spend_network: Network) -> Result<(), PqsbError> {
        if self.network != spend_network {
            return Err(PqsbError::NetworkMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn at_rest_margin_matches_gate2_script() {
        // 160 - log2(105) = 153.29; the design doc quotes ~150 with margin.
        let bits = at_rest_bits(POOL_SIZE_N);
        assert!((bits - 153.29).abs() < 0.01, "at-rest bits drifted: {bits}");
        assert!(bits > 150.0);
    }

    #[test]
    fn owner_trials_reproduce_published_exponents() {
        // Published table (Delving Bitcoin 3228), used as assertion
        // targets only -- same check the Gate 2 Python script performs.
        let published = [
            (SecurityProfile::Bits80, 28.73),
            (SecurityProfile::Bits88, 36.73),
            (SecurityProfile::Bits95, 44.15),
            (SecurityProfile::Bits96, 44.73),
        ];
        for (profile, want) in published {
            let got = profile.log2_expected_owner_trials();
            assert!(
                (got - want).abs() < 0.25,
                "{profile:?}: derived 2^{got:.2} trials, published 2^{want}"
            );
        }
    }

    #[test]
    fn mu_factor_is_in_the_forgery_bound() {
        // Bits95 (mu=2) and Bits96 (mu=1) share p = 2^-12/position; the
        // 1-bit difference is exactly the mu factor. Dropping mu from
        // log2_p_per_position merges these and fails this test.
        let p95 = SecurityProfile::Bits95.log2_p_per_position();
        let p96 = SecurityProfile::Bits96.log2_p_per_position();
        assert!((p95 - p96).abs() < 1e-9);
        assert_eq!(SecurityProfile::Bits95.mu(), 2);
    }

    #[test]
    fn network_mismatch_is_refused() {
        let p = PqsbParams::new(SecurityProfile::Bits88, Network::Mainnet).unwrap();
        assert_eq!(
            p.require_network(Network::Regtest),
            Err(PqsbError::NetworkMismatch)
        );
        assert!(p.require_network(Network::Mainnet).is_ok());
    }
}
