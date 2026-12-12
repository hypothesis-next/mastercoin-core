// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <omnicore/parsing.h>
#include <omnicore/tx.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <uint256.h>

#include <cstdint>
#include <string>
#include <vector>

namespace {
void initialize_omni_payload_parse()
{
    SelectParams(CBaseChainParams::REGTEST);
}
} // namespace

FUZZ_TARGET_INIT(omni_payload_parse, initialize_omni_payload_parse)
{
    FuzzedDataProvider fdp{buffer.data(), buffer.size()};

    const int encoding_class = fdp.ConsumeIntegralInRange<int>(0, 3);
    const int block_height = fdp.ConsumeIntegralInRange<int>(0, 1000000);
    const unsigned int tx_idx = fdp.ConsumeIntegralInRange<unsigned int>(0, 10000);
    const uint64_t tx_fee = fdp.ConsumeIntegral<uint64_t>();
    const uint64_t ref_amount = fdp.ConsumeIntegral<uint64_t>();

    std::vector<unsigned char> payload = fdp.ConsumeRemainingBytes<unsigned char>();
    if (payload.empty()) {
        return;
    }

    CMPTransaction mptx;
    uint256 dummy_txid;
    dummy_txid.SetNull();

    mptx.Set(
        "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P",
        "1Po1oWkD2LmodfkBYiAktwh76vkF93LKnh",
        ref_amount,
        dummy_txid,
        block_height,
        tx_idx,
        payload.data(),
        static_cast<unsigned int>(payload.size()),
        encoding_class,
        tx_fee);

    if (mptx.interpret_Transaction()) {
        // Exercise read-only getters to surface any uninitialized reads or non-null-terminated strings
        (void)mptx.getType();
        (void)mptx.getVersion();
        (void)mptx.getProperty();
        (void)mptx.getAmount();
        (void)mptx.getPayload();
        (void)mptx.getSPCategory();
        (void)mptx.getSPSubCategory();
        (void)mptx.getSPName();
        (void)mptx.getSPUrl();
        (void)mptx.getSPData();
        (void)mptx.getAlertMessage();
        (void)mptx.getNonFungibleData();
        (void)mptx.getStmNumberOfReceivers();
        (void)mptx.getStmOutputValues();
    }
}
