// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <omnicore/createpayload.h>
#include <omnicore/omnicore.h>
#include <omnicore/peg.h>
#include <omnicore/rules.h>
#include <omnicore/tx.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <uint256.h>

#include <cassert>
#include <cstdint>
#include <limits>
#include <string>
#include <vector>

using namespace mastercore;

namespace {
void initialize_omni_peg_parse()
{
    SelectParams(CBaseChainParams::REGTEST);
    MutableConsensusParams().PEGGED_FEATURE_BLOCK = 100;
}

void ExercisePegPacket(std::vector<unsigned char>& payload, int block_height, int encoding_class)
{
    if (payload.empty()) return;

    CMPTransaction mptx;
    uint256 dummy_txid;
    dummy_txid.SetNull();

    mptx.Set(
        "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P",
        "1Po1oWkD2LmodfkBYiAktwh76vkF93LKnh",
        0,
        dummy_txid,
        block_height,
        1,
        payload.data(),
        static_cast<unsigned int>(payload.size()),
        encoding_class,
        1000);

    if (mptx.interpret_Transaction()) {
        (void)mptx.getType();
        (void)mptx.getVersion();
        (void)mptx.getProperty();
        (void)mptx.getAmount();
        (void)mptx.getSPName();
        (void)mptx.isPegFlagged();
        (void)mptx.getPegMode();
        (void)mptx.getPegBondProperty();
        (void)mptx.getPegRatioNum();
        (void)mptx.getPegRatioDen();
        (void)mptx.getPegCoverageBufferBps();
        (void)mptx.getPegEpochBlocks();
        (void)mptx.getPegMinRedeem();
        (void)mptx.getPegWithdrawDelayBlocks();
        (void)mptx.getPegWithdrawAction();
        (void)mptx.getPegPrice();
        (void)mptx.getPegBackedSupply();
        (void)mptx.getPegOracleThreshold();
        for (const auto& addr : mptx.getPegOracles()) {
            assert(!addr.empty());
        }
        if (mptx.isPegFlagged()) {
            assert(IsFeatureActivated(FEATURE_PEGGED, block_height));
            assert(mptx.getPegMode() == PEG_MODE_PHASE_A || mptx.getPegMode() == PEG_MODE_PHASE_B);
            assert(mptx.getPegEpochBlocks() > 0);
            assert(mptx.getPegMinRedeem() > 0);
            assert(mptx.getPegWithdrawDelayBlocks() > 0);
        }
    }
}
} // namespace

FUZZ_TARGET_INIT(omni_peg_parse, initialize_omni_peg_parse)
{
    FuzzedDataProvider fdp{buffer.data(), buffer.size()};

    // 1. Fuzz 128-bit settlement & coverage invariants (PEG-DESIGN.md §6.1, §7.2, §7.3, §7.5)
    const int64_t bond_total = fdp.ConsumeIntegralInRange<int64_t>(0, std::numeric_limits<int64_t>::max());
    const int64_t supply = fdp.ConsumeIntegralInRange<int64_t>(1, std::numeric_limits<int64_t>::max());
    const int64_t redeem_amt = fdp.ConsumeIntegralInRange<int64_t>(1, supply);
    const uint64_t price_1e8 = fdp.ConsumeIntegralInRange<uint64_t>(1, std::numeric_limits<uint64_t>::max());
    const bool bond_div = fdp.ConsumeBool();
    const bool peg_div = fdp.ConsumeBool();
    const uint16_t cov_buf = fdp.ConsumeIntegralInRange<uint16_t>(PEG_MIN_COVERAGE_BUFFER_BPS, 60000);

    int64_t par_b = 0;
    if (PegPhaseBPar(redeem_amt, peg_div, price_1e8, bond_div, par_b)) {
        int64_t pay = 0;
        if (PegProRataPayout(bond_total, redeem_amt, supply, par_b, pay)) {
            assert(pay >= 0);
            assert(pay <= par_b);
            assert(pay <= bond_total);

            // Coverage-neutrality (§7.5): settling a partial redemption cannot dilute remaining coverage
            // (floor truncation of `pay` only ever leaves >= 0 rounding dust in the fund).
            if (redeem_amt < supply && bond_total >= pay) {
                uint64_t cov_before = 0;
                uint64_t cov_after = 0;
                if (PegCoverageBps(bond_total, bond_div, price_1e8, supply, peg_div, cov_before) &&
                    PegCoverageBps(bond_total - pay, bond_div, price_1e8, supply - redeem_amt, peg_div, cov_after)) {
                    // When in pro-rata recovery (cov_before < 10000) or paying <= pro-rata share,
                    // remaining holders' coverage never decreases.
                    int64_t prorata_only = 0;
                    if (PegMulDivFloor(bond_total, redeem_amt, supply, prorata_only) && pay == prorata_only) {
                        assert(cov_after >= cov_before);
                    }
                }
            }
        }
    }

    const int64_t delta_s = fdp.ConsumeIntegralInRange<int64_t>(1, 1000000000000LL);
    const uint64_t floor_bps = PegGraduatedFloorBps(cov_buf, supply, delta_s);
    assert(floor_bps >= PEG_MIN_COVERAGE_BUFFER_BPS);
    assert(floor_bps <= cov_buf);
    (void)PegCheckPhaseBGraduatedIssuance(bond_total, bond_div, price_1e8, supply, delta_s, peg_div, cov_buf);

    // 2. Fuzz raw packet parsing across pre-activation (< 100) and post-activation (>= 100) heights
    const int block_height = fdp.ConsumeIntegralInRange<int>(0, 500);
    const int encoding_class = fdp.ConsumeIntegralInRange<int>(1, 3);
    const uint8_t selector = fdp.ConsumeIntegralInRange<uint8_t>(0, 7);

    std::vector<unsigned char> raw_tail = fdp.ConsumeRemainingBytes<unsigned char>();
    ExercisePegPacket(raw_tail, block_height, encoding_class);

    // 3. Fuzz targeted Type 54 trailing peg block and Types 57-62 wire headers with fuzzed body bytes
    static const uint16_t kPegTypes[7] = {54, 57, 58, 59, 60, 61, 62};
    std::vector<unsigned char> targeted(4, 0);
    const uint16_t chosen_type = kPegTypes[selector % 7];
    targeted[2] = static_cast<unsigned char>((chosen_type >> 8) & 0xFF);
    targeted[3] = static_cast<unsigned char>(chosen_type & 0xFF);
    targeted.insert(targeted.end(), raw_tail.begin(), raw_tail.end());
    ExercisePegPacket(targeted, block_height, OMNI_CLASS_C);
}
