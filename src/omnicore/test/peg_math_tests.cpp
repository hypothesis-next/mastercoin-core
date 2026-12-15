#include <omnicore/peg.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <limits>
#include <vector>

using namespace mastercore;

BOOST_FIXTURE_TEST_SUITE(omnicore_peg_math_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(checked_128bit_mul_div_floor_no_overflow)
{
    int64_t out = 0;
    const int64_t big = 1000000000000000LL; // 10^15 (product 10^30 overflows int64, fits uint128)
    BOOST_CHECK(PegMulDivFloor(big, big, big, out));
    BOOST_CHECK_EQUAL(out, big);

    // Floor truncation
    BOOST_CHECK(PegMulDivFloor(10, 1, 3, out));
    BOOST_CHECK_EQUAL(out, 3);

    // Reject negative / zero denom / quotient > INT64_MAX
    BOOST_CHECK(!PegMulDivFloor(-1, 5, 2, out));
    BOOST_CHECK(!PegMulDivFloor(5, 5, 0, out));
    BOOST_CHECK(!PegMulDivFloor(std::numeric_limits<int64_t>::max(), 2, 1, out));
}

BOOST_AUTO_TEST_CASE(phase_a_par_and_full_backing)
{
    int64_t par = 0;
    // Ratio 1:1
    BOOST_CHECK(PegPhaseAPar(100000000, 1, 1, par));
    BOOST_CHECK_EQUAL(par, 100000000);

    // Ratio 3:2 -> floor(100 * 3 / 2) = 150, floor(1 * 3 / 2) = 1 (dust accrues to fund)
    BOOST_CHECK(PegPhaseAPar(100, 3, 2, par));
    BOOST_CHECK_EQUAL(par, 150);
    BOOST_CHECK(PegPhaseAPar(1, 3, 2, par));
    BOOST_CHECK_EQUAL(par, 1);

    // Full backing check: bond_total * ratio_den >= ratio_num * (S + delta)
    BOOST_CHECK(PegCheckPhaseAFullBacking(150, 50, 50, 3, 2));  // 150*2 == 3*100
    BOOST_CHECK(!PegCheckPhaseAFullBacking(149, 50, 50, 3, 2)); // 149*2 < 3*100
}

BOOST_AUTO_TEST_CASE(phase_b_par_and_divisibility_normalization)
{
    int64_t par = 0;
    // Bond price = $100.00 (100 * 10^8). Redeem 50.00 USD (divisible) -> 0.50 divisible bond units
    const uint64_t price_100 = 100ULL * PEG_PRICE_SCALE;
    BOOST_CHECK(PegPhaseBPar(50LL * 100000000LL, true, price_100, true, par));
    BOOST_CHECK_EQUAL(par, 50000000LL); // 0.50000000

    // Indivisible peg (50 units = $50) -> divisible bond at $100 -> 0.50000000 bond units
    BOOST_CHECK(PegPhaseBPar(50, false, price_100, true, par));
    BOOST_CHECK_EQUAL(par, 50000000LL);

    // Divisible peg ($250.00) -> indivisible bond at $100 -> floor(2.5) = 2 whole bond units
    BOOST_CHECK(PegPhaseBPar(250LL * 100000000LL, true, price_100, false, par));
    BOOST_CHECK_EQUAL(par, 2);
}

BOOST_AUTO_TEST_CASE(pro_rata_coverage_neutrality_and_no_cliff_at_par)
{
    // PEG-DESIGN.md §7.5:
    // 1. No cliff at par: at exact 100% coverage (B = 100, S = 10000, price = $100),
    //    par(a) == B * a / S identically.
    const uint64_t price_100 = 100ULL * PEG_PRICE_SCALE;
    const int64_t B_exact = 100LL * 100000000LL;   // 100 bond units ($10,000)
    const int64_t S_exact = 10000LL * 100000000LL; // 10,000 USD units
    const int64_t a = 1000LL * 100000000LL;        // redeem $1,000

    uint64_t cov_bps = 0;
    BOOST_CHECK(PegCoverageBps(B_exact, true, price_100, S_exact, true, cov_bps));
    BOOST_CHECK_EQUAL(cov_bps, 10000ULL);

    int64_t par = 0;
    int64_t pay = 0;
    BOOST_CHECK(PegPhaseBPar(a, true, price_100, true, par));
    BOOST_CHECK_EQUAL(par, 10LL * 100000000LL); // 10 bond units
    BOOST_CHECK(PegProRataPayout(B_exact, a, S_exact, par, pay));
    BOOST_CHECK_EQUAL(pay, par); // Continuous through 100%

    // 2. Coverage-neutrality under RECOVERY (80% coverage):
    //    B = 80 bond units ($8,000), S = 10,000 USD -> cov = 8000 bps.
    //    Redeeming a = 2,500 USD pays 20 bond units -> B' = 60, S' = 7,500 -> cov' = 8000 bps unchanged!
    const int64_t B_rec = 80LL * 100000000LL;
    const int64_t a_rec = 2500LL * 100000000LL;
    BOOST_CHECK(PegCoverageBps(B_rec, true, price_100, S_exact, true, cov_bps));
    BOOST_CHECK_EQUAL(cov_bps, 8000ULL);

    BOOST_CHECK(PegPhaseBPar(a_rec, true, price_100, true, par));
    BOOST_CHECK(PegProRataPayout(B_rec, a_rec, S_exact, par, pay));
    BOOST_CHECK_EQUAL(pay, 20LL * 100000000LL); // 20 < par (25)

    uint64_t post_cov_bps = 0;
    BOOST_CHECK(PegCoverageBps(B_rec - pay, true, price_100, S_exact - a_rec, true, post_cov_bps));
    BOOST_CHECK_EQUAL(post_cov_bps, 8000ULL);

    // Zero bond pays 0 without error (claim extinguished per §7.2)
    BOOST_CHECK(PegProRataPayout(0, a_rec, S_exact, par, pay));
    BOOST_CHECK_EQUAL(pay, 0);
}

BOOST_AUTO_TEST_CASE(graduated_issuance_and_named_regimes)
{
    const uint64_t price_100 = 100ULL * PEG_PRICE_SCALE;
    const uint16_t buf = PEG_DEFAULT_COVERAGE_BUFFER_BPS; // 12000 bps (120%)

    // In CUSHION at 110% coverage (B = 110 -> $11,000, S = 10,000):
    // Small issuance delta = 100 -> floor = 10000 + 2000 * 100 / 10100 = 10019 bps;
    // post_cov = 11000 / 10100 = 10891 bps >= 10019 -> ALLOWED!
    const int64_t B = 110LL * 100000000LL;
    const int64_t S = 10000LL * 100000000LL;
    BOOST_CHECK(PegCheckPhaseBGraduatedIssuance(B, true, price_100, S, 100LL * 100000000LL, true, buf));

    // Large issuance delta = 1000 -> post_cov = 11000 / 11000 = 10000 bps,
    // floor = 10000 + 2000 * 1000 / 11000 = 10181 bps -> REJECTED!
    BOOST_CHECK(!PegCheckPhaseBGraduatedIssuance(B, true, price_100, S, 1000LL * 100000000LL, true, buf));

    // Named regimes + STALE_EXIT escalation (10 * 144 = 1440 blocks) + pending-round precedence
    BOOST_CHECK(ComputePegRegime(12500, buf, 200, 150, 0) == PegRegime::OPEN);
    BOOST_CHECK(ComputePegRegime(11000, buf, 200, 150, 0) == PegRegime::CUSHION);
    BOOST_CHECK(ComputePegRegime(9500, buf, 200, 150, 0) == PegRegime::RECOVERY);

    // At 150 + 1440 = 1590 -> not yet > 1440; at 1591 with pending_block == 0 -> STALE_EXIT
    BOOST_CHECK(ComputePegRegime(12500, buf, 1590, 150, 0) == PegRegime::OPEN);
    BOOST_CHECK(ComputePegRegime(12500, buf, 1591, 150, 0) == PegRegime::STALE_EXIT);
    // Pending-round precedence (§8.3): if a round is pending (pending_block > 0), do NOT escalate
    BOOST_CHECK(ComputePegRegime(12500, buf, 1591, 150, 1588) == PegRegime::OPEN);
}

BOOST_AUTO_TEST_CASE(oracle_median_breaker_and_backed_supply_tripwire)
{
    BOOST_CHECK_EQUAL(PegComputeMedian({300, 100, 200}), 200ULL);
    BOOST_CHECK_EQUAL(PegComputeMedian({400, 100, 200, 300}), 200ULL);

    // >50% circuit breaker (§8.2)
    BOOST_CHECK(!PegExceedsBreaker50Pct(1000, 1500)); // exactly +50%
    BOOST_CHECK(PegExceedsBreaker50Pct(1000, 1501));  // > +50%
    BOOST_CHECK(PegExceedsBreaker50Pct(1000, 499));   // > -50%

    // <=10% confirmation check
    BOOST_CHECK(PegWithinConfirmation10Pct(1000, 1100));
    BOOST_CHECK(!PegWithinConfirmation10Pct(1000, 1101));

    // Bridge-bond backed_supply tripwire (§8.5)
    BOOST_CHECK(PegCheckBackedSupplyTripwire(5000, 0, false));      // non-bridge bond: inert
    BOOST_CHECK(PegCheckBackedSupplyTripwire(5000, 5000, true));    // fully backed
    BOOST_CHECK(!PegCheckBackedSupplyTripwire(5001, 5000, true));   // unbacked grant trips freeze
    BOOST_CHECK(!PegCheckBackedSupplyTripwire(5000, 0, true));      // bridge halt (backed_supply=0) trips freeze
}

BOOST_AUTO_TEST_CASE(redteam_256bit_no_overflow_at_int64_max)
{
    const int64_t kMax = std::numeric_limits<int64_t>::max();
    uint64_t cov = 0;

    // Previously overflowed unsigned __int128 (price * bond_total * 10000 > 2^128)
    BOOST_REQUIRE(PegCoverageBps(kMax, true, static_cast<uint64_t>(kMax), kMax, true, cov));
    // Expected: floor(kMax * 10000 / 10^8) = floor(kMax / 10000) = 922337203685477
    BOOST_CHECK_EQUAL(cov, static_cast<uint64_t>(kMax) / 10000ULL);

    // Extreme case: bond_total = kMax, price = kMax, supply = 1 -> saturates to UINT64_MAX (never wraps to 0)
    BOOST_REQUIRE(PegCoverageBps(kMax, true, static_cast<uint64_t>(kMax), 1, true, cov));
    BOOST_CHECK_EQUAL(cov, std::numeric_limits<uint64_t>::max());

    // Previously overflowed unsigned __int128 in Type 60 Phase B requiredBond
    // (!peg_divisible && bond_divisible: buffer * supply * 10^16 > 2^128)
    int64_t req = 0;
    BOOST_REQUIRE(PegComputePhaseBRequiredBond(
        1000000000000LL, /*peg_divisible=*/false, 12000,
        1000000000000ULL, /*bond_divisible=*/true, req));
    // Need: 12000 * 10^12 * 10^16 / (10^12 * 10000) = 1.2 * 10^16
    BOOST_CHECK_EQUAL(req, 12000000000000000LL);

    // If required bond exceeds INT64_MAX, must cleanly return false (never wrap to tiny requiredBond)
    BOOST_CHECK(!PegComputePhaseBRequiredBond(
        kMax, /*peg_divisible=*/false, 12000,
        100000000ULL, /*bond_divisible=*/true, req));
}

BOOST_AUTO_TEST_SUITE_END()
