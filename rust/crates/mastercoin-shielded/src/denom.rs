//! Denomination splitting / anti-fingerprint note planner (`denom.rs`).
//!
//! Plans a shielded amount as a set of standard denominations from the
//! 1-2-5 series (`{1, 2, 5} * 10^k`) so exits, transfers and submarine-swap
//! legs do not carry amount-correlation fingerprints: many wallets paying
//! standard denominations are indistinguishable from one another, while a
//! single note of an exact odd amount is a unique fingerprint.
//!
//! Std-only. Planning is exact: the outputs always sum to the input amount.

/// All 1-2-5-series denominations `<= max`, descending.
pub fn denomination_values_desc(max: u64) -> Vec<u64> {
    let mut values = Vec::new();
    let mut pow10: u64 = 1;
    loop {
        for mult in [5u64, 2, 1] {
            if let Some(v) = pow10.checked_mul(mult) {
                if v <= max && v > 0 {
                    values.push(v);
                }
            }
        }
        match pow10.checked_mul(10) {
            Some(next) if next <= max => pow10 = next,
            _ => break,
        }
    }
    values.sort_unstable_by(|a, b| b.cmp(a));
    values.dedup();
    values
}

/// xorshift64* PRNG step (deterministic; used for output-order shuffling).
pub fn xorshift64star(state: &mut u64) -> u64 {
    let mut x = *state;
    if x == 0 {
        x = 0x9E37_79B9_7F4A_7C15;
    }
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    x.wrapping_mul(0x2545_F491_4F6C_DD1D)
}

/// Plan `amount` as standard denominations with a seeded shuffle.
///
/// * Exact conservation: the plan always sums to `amount`.
/// * `max_outputs` caps the number of outputs; surplus smallest outputs are
///   merged pairwise (sum-preserving) until the cap holds. A cap of 0 is
///   treated as 1. When merging was needed the merged outputs are no longer
///   pure denominations — that is the documented cost of a tight cap.
/// * Output order is shuffled with `seed` so the largest-first greedy order
///   does not leak through position.
pub fn plan_denomination_split_seeded(amount: u64, max_outputs: usize, seed: u64) -> Vec<u64> {
    if amount == 0 {
        return Vec::new();
    }
    let cap = max_outputs.max(1);
    let mut plan = Vec::new();
    let mut rest = amount;
    for denom in denomination_values_desc(amount) {
        while rest >= denom {
            plan.push(denom);
            rest -= denom;
        }
        if rest == 0 {
            break;
        }
    }
    debug_assert_eq!(plan.iter().sum::<u64>(), amount);
    // Enforce the output cap by merging the two smallest outputs.
    while plan.len() > cap {
        plan.sort_unstable();
        let a = plan.remove(0);
        let b = plan.remove(0);
        plan.push(a + b);
    }
    // Fisher-Yates shuffle with the seeded PRNG.
    let mut state = seed ^ amount.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    if state == 0 {
        state = 0x2545_F491_4F6C_DD1D;
    }
    for i in (1..plan.len()).rev() {
        let j = (xorshift64star(&mut state) % ((i + 1) as u64)) as usize;
        plan.swap(i, j);
    }
    plan
}

/// Plan `amount` with a time-derived seed (see
/// [`plan_denomination_split_seeded`] for the deterministic variant).
pub fn plan_denomination_split(amount: u64, max_outputs: usize) -> Vec<u64> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    plan_denomination_split_seeded(amount, max_outputs, nanos)
}

/// True when `value` is a single 1-2-5-series denomination.
pub fn is_standard_denomination(value: u64) -> bool {
    if value == 0 {
        return false;
    }
    let mut v = value;
    while v % 10 == 0 {
        v /= 10;
    }
    matches!(v, 1 | 2 | 5)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sum_is_conserved_for_many_amounts() {
        for amount in [1u64, 2, 3, 7, 10, 37, 99, 100, 255, 1_000, 12_345, 999_999, 21_000_000] {
            for cap in [1usize, 2, 3, 8, 64] {
                let plan = plan_denomination_split_seeded(amount, cap, 42);
                assert_eq!(plan.iter().sum::<u64>(), amount, "amount {amount} cap {cap}");
                assert!(plan.len() <= cap.max(1), "cap violated for {amount}");
                assert!(plan.iter().all(|&v| v > 0));
            }
        }
    }

    #[test]
    fn uncapped_plan_uses_only_standard_denominations() {
        for amount in [37u64, 100, 12_345, 999_999] {
            let plan = plan_denomination_split_seeded(amount, usize::MAX, 7);
            assert!(
                plan.iter().all(|&v| is_standard_denomination(v)),
                "non-standard output in plan for {amount}: {plan:?}"
            );
        }
    }

    #[test]
    fn seeded_plan_is_deterministic_and_shuffled() {
        let a = plan_denomination_split_seeded(12_345, 64, 1234);
        let b = plan_denomination_split_seeded(12_345, 64, 1234);
        assert_eq!(a, b);
        let mut sorted = a.clone();
        sorted.sort_unstable_by(|x, y| y.cmp(x));
        // Greedy descending order must not survive the shuffle verbatim for
        // this fixed seed (checked once, deterministic).
        assert_ne!(a, sorted, "shuffle should reorder outputs");
    }

    #[test]
    fn zero_amount_plans_empty() {
        assert!(plan_denomination_split_seeded(0, 8, 1).is_empty());
        assert!(plan_denomination_split(0, 8).is_empty());
    }

    #[test]
    fn denomination_series_shape() {
        assert_eq!(denomination_values_desc(99), vec![50, 20, 10, 5, 2, 1]);
        assert!(is_standard_denomination(500));
        assert!(!is_standard_denomination(300));
        assert!(!is_standard_denomination(0));
    }
}
