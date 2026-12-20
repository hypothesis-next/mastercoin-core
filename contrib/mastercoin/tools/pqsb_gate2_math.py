#!/usr/bin/env python3
"""Gate 2 security-profile derivation for PQSB-SegWit (issue #65, sub-job 1).

Reproducible, stdlib-only. Recomputes every number quoted in
doc/mastercoin/PQSB-SEGWIT-DESIGN.md section 4 from first principles:

  * at-rest multi-target preimage margin over N HASH160 commitments
  * in-flight forgery bound  alpha = mu * p^h,  p = 4L/q
  * signer expected trials   1 / ((N)_h * p^h * p_tot)
  * selection factor, mining-equivalent forgery cost, Grover query bounds
  * P2SH-P2WSH spend weight/vB accounting from the witness-item budget

Inputs are the published construction parameters (N, h, c, p_val, f) from
"Practical Quantum Safe Bitcoin", Delving Bitcoin topic 3228 (2026-12-05).
Expected-trial exponents from that publication's Table are used ONLY as
assertion targets: the derivation must reproduce them, not copy them.

Clean-room note: no Espresso source code was read for this script; the
formulas are the published predicate definitions. MIT licence.
"""

import math

# secp256k1 group order q
Q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

# Published PQSB-segwit (multi-position pin) construction parameters.
N = 105          # committed scalars in the pool
H = 8            # chained distance positions (h+1 = 9 digests)
C = 3            # multi-position pins
HASH160_BITS = 160
P_VAL = 0.4351       # fraction of random 8-tuples satisfying pin bounds
F_MU1 = 0.5722       # fraction of pin-valid tuples with mu = 1
P_TOT_MU1 = 0.2490   # published p_val * f (asserted against product below)
P_TOT_MU2 = 0.3719   # published, mu <= 2 profile

# Published expected owner-trial exponents (assertion targets ONLY).
PUBLISHED_TRIALS = {80: 28.73, 88: 36.73, 95: 44.15, 96: 44.73}


def falling(n: int, h: int) -> int:
    out = 1
    for i in range(h):
        out *= n - i
    return out


def log2(x: float) -> float:
    return math.log2(x)


def main() -> None:
    print("=== PQSB-SegWit Gate 2 derivation (issue #65, sub-job 1) ===")
    print(f"N={N} commitments, h={H} distance positions, c={C} pins")
    print(f"q = 2^{log2(Q):.4f} (secp256k1 group order)")

    # --- sanity on published fractions -------------------------------------
    assert abs(P_VAL * F_MU1 - P_TOT_MU1) < 5e-4, "p_tot(mu=1) != p_val*f"

    # --- 1. At-rest margin --------------------------------------------------
    at_rest = HASH160_BITS - log2(N)
    print("\n--- At rest (nothing revealed) ---")
    print(f"multi-target preimage: 160 - log2({N}) = {at_rest:.2f} bits "
          f"(quoted conservatively as ~150)")
    print(f"Grover query bound (at most quadratic): ~{at_rest / 2:.1f} bits "
          "of sequential quantum queries")

    # --- 2/3. In-flight bound + signer trials per target --------------------
    log_falling = log2(falling(N, H))
    print("\n--- In flight (one spend broadcast, h openings public) ---")
    print(f"log2((N)_h) = {log_falling:.2f}   "
          f"log2 C(N,h) = {log_falling - log2(math.factorial(H)):.2f}")
    for target, mu, p_tot in [(80, 1, P_TOT_MU1), (88, 1, P_TOT_MU1),
                              (95, 2, P_TOT_MU2), (96, 1, P_TOT_MU1)]:
        # forger: alpha = mu * p^h = 2^-target  =>  p = (2^-target / mu)^(1/h)
        log_p = (-target - log2(mu)) / H
        log_L = log2(Q) + log_p - 2.0          # L = q*p/4
        # signer: theta = (N)_h * p^h * p_tot ; expected trials = 1/theta
        log_trials = -(log_falling + H * log_p + log2(p_tot))
        # effective selection factor theta/alpha, pin filter included
        # (published mu=1 value: 2^51.27; residual is their Delta term)
        selection = log_falling + log2(p_tot) - log2(mu)
        print(f"target {target:3d} bits (mu={mu}): p=2^{log_p:.3f}/pos, "
              f"L~2^{log_L:.1f}, owner trials 2^{log_trials:.2f}, "
              f"selection factor 2^{selection:.2f}, "
              f"Grover ~{target / 2:.0f} query-bits")
        published = PUBLISHED_TRIALS[target]
        assert abs(log_trials - published) < 0.25, (
            f"{target}-bit profile: derived 2^{log_trials:.2f} trials vs "
            f"published 2^{published} -- DERIVATION DISAGREES")
    print("all four expected-trial exponents reproduce the published table")

    # Unpinned comparison: mu = h! throws away log2(h!) bits.
    print(f"unpinned pool would lose log2({H}!) = "
          f"{log2(math.factorial(H)):.2f} bits to permutations "
          "(this is what the c=3 pins + mu=1 audit buy back)")

    # --- 4.3 mining-equivalent forgery cost --------------------------------
    hashes_per_block_log2 = 79.04   # double-SHA256 header hashes, network-wide
    print("\n--- Mining-equivalent in-flight forgery cost ---")
    for target in (80, 88, 96):
        # one forgery trial counted, conservatively, as two header hashes
        blocks = 2 ** (target + 1 - hashes_per_block_log2)
        print(f"{target} bits: ~{blocks:,.0f} full-network blocks "
              f"(~{blocks * 3.125:,.0f} BTC subsidy) inside ONE "
              "confirmation window")

    # --- 3. vB accounting (native numbers published; wrapper delta ours) ----
    print("\n--- Size / vB accounting ---")
    script_len, witness_items, max_item = 2526, 44, 72
    print(f"witness script {script_len} B <= 3600 policy; "
          f"{witness_items} witness items <= 100; "
          f"largest item {max_item} B <= 80 policy; 201 counted ops = cap")
    published_native_vb = 1139          # 88/95/96-bit, 1-in 1-out, no OP_RETURN
    wrapper_delta = 1 + 34              # scriptSig: 1-byte push + 34-byte redeemScript
    omni_opreturn_typical = 8 + 1 + 1 + 1 + 32   # value+len+OP_RETURN+push+payload(32)
    print(f"native P2WSH spend (published): {published_native_vb} vB")
    print(f"+ P2SH wrapper scriptSig: +{wrapper_delta} vB")
    print(f"+ Omni OP_RETURN output (32 B payload): +{omni_opreturn_typical} vB")
    print(f"= prototype spend ~{published_native_vb + wrapper_delta + omni_opreturn_typical} vB "
          f"(design doc quotes 1,180-1,220 across payload sizes)")
    fee = (published_native_vb + wrapper_delta + omni_opreturn_typical) * 2.3
    print(f"spend fee at 2.3 sat/vB: ~{fee:,.0f} sat; funding output 32 B "
          "(~100 sat scale incl. tx share)")

    print("\nGATE 2 DERIVATION OK")


if __name__ == "__main__":
    main()
