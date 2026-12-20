//! The Distance Puzzle predicate, stated as mathematics (design doc §1.1).
//!
//! Sub-job 1 ships the exact interface and the interval geometry over the
//! secp256k1 scalar ring as *specification types*. The efficient
//! sorted-table lookup over the secret scalars is sub-job 2's solver and
//! is intentionally absent: it will be implemented from this predicate
//! definition, never from Espresso's solver code (clean-room rule).
//!
//! Predicate: for digests (z0, z1), d = 2*(z0 - z1) mod q. Scalar s
//! "catches" d at half-width L iff d is within distance L of +s or of -s
//! on the cyclic group of order q (equivalently |d - e*s| <= L for some
//! sign e, distances measured on the cycle).

/// secp256k1 group order q, big-endian. Public constant of the curve.
pub const GROUP_ORDER_Q: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// A 256-bit scalar/digest value, big-endian, as carried through the
/// predicate. Arithmetic on these is sub-job 2 (the workspace's existing
/// pure-Rust big-int paths in mastercoin-shielded are the in-repo model;
/// no external crate is introduced here).
pub type Scalar = [u8; 32];

/// One distance position's challenge: the pair of sighash digests the
/// script's paired CHECKSIGs see across an OP_CODESEPARATOR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DigestPair {
    pub z0: Scalar,
    pub z1: Scalar,
}

/// The h = 8 challenges of one candidate spend, chained from h+1 digests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChallengeSet {
    pub pairs: [DigestPair; crate::params::POSITIONS_H],
}

/// What a successful catch at one position yields: which pool entry, the
/// sign, and the short value t (1 <= t <= L) the script forces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Catch {
    /// 0-based pool index of the catching scalar.
    pub pool_index: usize,
    /// True if d was caught near +s, false if near -s.
    pub positive: bool,
    /// The short difference, as a scalar; must satisfy 1 <= t <= L.
    pub t: Scalar,
}

/// Checks whether the 2N acceptance intervals W_L +/- s_j are pairwise
/// disjoint in terms of total measure (necessary condition only):
/// 2 * N * 2L must not exceed q. Over a 256-bit ring with L ~ 2^242 this
/// is a real constraint key generation must respect via bucketed
/// sampling; sub-job 2's keygen asserts the full disjointness on the
/// sampled set itself. Exposed now because parameter choice depends on it.
pub fn intervals_fit(log2_l: f64, n: usize) -> bool {
    // total covered measure = 2 signs * N intervals * 2L points each
    let log2_covered = 1.0 + (n as f64).log2() + 1.0 + log2_l;
    log2_covered < 256.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::SecurityProfile;

    #[test]
    fn published_profiles_intervals_fit() {
        // L ~ 2^(254 + log2 p); covered measure must leave the forger
        // almost the whole ring to miss in. If a future profile pushed L
        // so high that intervals must overlap, keygen bucketing would be
        // impossible and the security accounting would be wrong.
        for profile in [
            SecurityProfile::Bits80,
            SecurityProfile::Bits88,
            SecurityProfile::Bits95,
            SecurityProfile::Bits96,
        ] {
            let log2_l = 254.0 + profile.log2_p_per_position();
            assert!(intervals_fit(log2_l, crate::params::POOL_SIZE_N));
        }
        assert!(!intervals_fit(255.0, crate::params::POOL_SIZE_N));
    }

    #[test]
    fn group_order_is_the_secp256k1_constant() {
        assert_eq!(GROUP_ORDER_Q[31], 0x41);
        assert_eq!(GROUP_ORDER_Q[15], 0xfe);
    }
}
