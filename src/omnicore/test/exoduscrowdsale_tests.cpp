#include <omnicore/exoduscrowdsale.h>
#include <omnicore/omnicore.h>
#include <omnicore/rules.h>
#include <omnicore/validationinterface.h>

#include <chain.h>
#include <consensus/amount.h>
#include <key_io.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/standard.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <vector>

using namespace mastercore;

namespace
{
const std::string OTHER_ADDRESS = "1rDQWR9yZLJY7ciyghAaF7XKD9tGzQuP6";

//! The range of the crowdsale used in the tests
const int FIRST_BLOCK = 3;
const int LAST_BLOCK = 8;

struct ExodusCrowdsaleSetup : public BasicTestingSetup
{
    struct Node
    {
        uint256 hash;
        CBlock block;
        CBlockIndex index;
    };

    CMainConsensusParams params;
    CChainIndex chain{}; // no tip
    std::vector<std::unique_ptr<Node>> nodes;
    std::map<int, int> blockReads;
    int failAtHeight{-1};
    std::function<void(int)> onRead;
    uint32_t nonce{0};
    uint32_t blockTime{params.exodusDeadline}; // no early bird bonus

    ExodusCrowdsaleCache cache;

    ExodusCrowdsaleSetup() : cache(
        [this](CBlock& block, const CBlockIndex* pBlockIndex) {
            ++blockReads[pBlockIndex->nHeight];
            if (pBlockIndex->nHeight == failAtHeight) return false;
            for (const auto& node : nodes) {
                if (&node->index == pBlockIndex) block = node->block;
            }
            if (onRead) onRead(pBlockIndex->nHeight);
            return true;
        })
    {
        params.GENESIS_BLOCK = FIRST_BLOCK;
        params.LAST_EXODUS_BLOCK = LAST_BLOCK;
    }

    static CTxOut Pay(const CTxDestination& dest, CAmount amount) { return CTxOut(amount, GetScriptForDestination(dest)); }

    CTransactionRef Spend(std::vector<CTxOut> outputs)
    {
        CMutableTransaction tx;
        tx.vin.emplace_back(COutPoint(uint256S("01"), ++nonce));
        tx.vin.emplace_back(COutPoint(uint256S("02"), ++nonce));
        tx.vout = std::move(outputs);
        return MakeTransactionRef(tx);
    }

    CTransactionRef Purchase(CAmount amount)
    {
        return Spend({Pay(ExodusAddress(), amount)});
    }

    //! Adds a block without changing the chain
    const CBlockIndex* Build(const CBlockIndex* prev, std::vector<CTransactionRef> vtx = {})
    {
        auto node = std::make_unique<Node>();
        node->block.nTime = blockTime;
        node->block.nNonce = ++nonce;
        if (prev) node->block.hashPrevBlock = prev->GetBlockHash();
        node->block.vtx = std::move(vtx);
        node->hash = node->block.GetHash();
        node->index.phashBlock = &node->hash;
        node->index.pprev = const_cast<CBlockIndex*>(prev);
        node->index.nHeight = prev ? prev->nHeight + 1 : 0;
        node->index.nTime = node->block.nTime;
        nodes.push_back(std::move(node));
        return &nodes.back()->index;
    }

    const CBlockIndex* Connect(std::vector<CTransactionRef> vtx = {})
    {
        const CBlockIndex* pBlockIndex = Build(chain.Tip(), std::move(vtx));
        chain.SetTip(pBlockIndex);
        return pBlockIndex;
    }

    void ConnectUntil(int height)
    {
        while (!chain.Tip() || chain.Height() < height) Connect();
    }

    int TotalReads() const
    {
        int total = 0;
        for (const auto& entry : blockReads) total += entry.second;
        return total;
    }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(omnicore_exoduscrowdsale_tests, ExodusCrowdsaleSetup)

BOOST_AUTO_TEST_CASE(reads_each_block_once)
{
    ConnectUntil(FIRST_BLOCK - 2);
    Connect({Purchase(64 * COIN)}); // before the first block
    auto first = Purchase(1 * COIN);
    auto second = Purchase(2 * COIN);
    auto third = Purchase(4 * COIN);
    Connect({first, second});
    ConnectUntil(LAST_BLOCK - 1);
    Connect({third});
    Connect({Purchase(128 * COIN)}); // after the last block
    ConnectUntil(LAST_BLOCK + 5);

    for (int i = 0; i < 3; ++i) {
        auto totals = cache.Get(chain, params, false).value();
        BOOST_CHECK_EQUAL(totals.amountRaised, 7 * COIN);
        BOOST_CHECK_EQUAL(totals.tokensIssued, 700 * COIN);
        BOOST_CHECK(totals.participations.empty());
    }
    for (int i = 0; i < 3; ++i) {
        auto data = cache.Get(chain, params, true).value();
        BOOST_CHECK_EQUAL(data.amountRaised, 7 * COIN);
        BOOST_CHECK_EQUAL(data.tokensIssued, 700 * COIN);
        BOOST_REQUIRE_EQUAL(data.participations.size(), 3U);
        BOOST_CHECK(data.participations[0].txid == first->GetHash());
        BOOST_CHECK(data.participations[1].txid == second->GetHash());
        BOOST_CHECK(data.participations[2].txid == third->GetHash());
        BOOST_CHECK(data.participations[0].firstInput == first->vin[0].prevout);
        BOOST_CHECK(data.participations[1].firstInput == second->vin[0].prevout);
        BOOST_CHECK_EQUAL(data.participations[1].amountInvested, 2 * COIN);
        BOOST_CHECK_EQUAL(data.participations[1].amountGenerated, 200 * COIN);
        BOOST_CHECK_EQUAL(data.participations[1].block, FIRST_BLOCK);
        BOOST_CHECK_EQUAL(data.participations[2].block, LAST_BLOCK);
        BOOST_CHECK_EQUAL(data.participations[2].blockTime, params.exodusDeadline);
    }

    BOOST_CHECK_EQUAL(blockReads.size(), static_cast<size_t>(LAST_BLOCK - FIRST_BLOCK + 1));
    for (int height = FIRST_BLOCK; height <= LAST_BLOCK; ++height) {
        BOOST_CHECK_EQUAL(blockReads[height], 1);
    }
}

BOOST_AUTO_TEST_CASE(open_range_reads_only_new_blocks)
{
    params.LAST_EXODUS_BLOCK = std::numeric_limits<int>::max();
    ConnectUntil(FIRST_BLOCK - 1);
    Connect({Purchase(COIN)});
    ConnectUntil(20);
    BOOST_CHECK_EQUAL(cache.Get(chain, params, false)->amountRaised, COIN);
    BOOST_CHECK_EQUAL(TotalReads(), 20 - FIRST_BLOCK + 1);

    Connect({Purchase(COIN)});
    BOOST_CHECK_EQUAL(cache.Get(chain, params, false)->amountRaised, 2 * COIN);
    BOOST_CHECK_EQUAL(TotalReads(), 21 - FIRST_BLOCK + 1);
}

BOOST_AUTO_TEST_CASE(chain_shorter_than_range)
{
    Connect();
    auto data = cache.Get(chain, params, true).value();
    BOOST_CHECK_EQUAL(data.amountRaised, 0);
    BOOST_CHECK(data.participations.empty());
    BOOST_CHECK_EQUAL(TotalReads(), 0);

    ConnectUntil(FIRST_BLOCK - 1);
    Connect({Purchase(COIN)});
    BOOST_CHECK_EQUAL(cache.Get(chain, params, true)->amountRaised, COIN);
}

BOOST_AUTO_TEST_CASE(reorg_only_drops_replaced_blocks)
{
    ConnectUntil(FIRST_BLOCK - 1);
    const CBlockIndex* below = chain.Tip();
    auto kept = Purchase(2 * COIN);
    Connect({kept});
    const CBlockIndex* fork = chain.Tip();
    Connect({Purchase(COIN), Purchase(16 * COIN)});
    Connect();
    BOOST_CHECK_EQUAL(cache.Get(chain, params, true)->amountRaised, 19 * COIN);
    BOOST_CHECK_EQUAL(TotalReads(), 3);

    // same height, other purchase
    auto replacement = Purchase(5 * COIN);
    chain.SetTip(Build(Build(fork, {replacement})));
    auto data = cache.Get(chain, params, true).value();
    BOOST_CHECK_EQUAL(data.amountRaised, 7 * COIN);
    BOOST_CHECK_EQUAL(data.tokensIssued, 700 * COIN);
    BOOST_REQUIRE_EQUAL(data.participations.size(), 2U);
    BOOST_CHECK(data.participations[0].txid == kept->GetHash());
    BOOST_CHECK(data.participations[1].txid == replacement->GetHash());
    BOOST_CHECK_EQUAL(TotalReads(), 5);
    BOOST_CHECK_EQUAL(blockReads[FIRST_BLOCK], 1);

    // shorter chain
    chain.SetTip(fork);
    data = cache.Get(chain, params, true).value();
    BOOST_CHECK_EQUAL(data.amountRaised, 2 * COIN);
    BOOST_CHECK_EQUAL(data.tokensIssued, 200 * COIN);
    BOOST_CHECK_EQUAL(data.participations.size(), 1U);
    BOOST_CHECK_EQUAL(TotalReads(), 5);

    // the first block is replaced, too
    chain.SetTip(Build(below, {Purchase(3 * COIN)}));
    BOOST_CHECK_EQUAL(cache.Get(chain, params, false)->amountRaised, 3 * COIN);

    // ends before the first block
    chain.SetTip(below->pprev);
    data = cache.Get(chain, params, true).value();
    BOOST_CHECK_EQUAL(data.amountRaised, 0);
    BOOST_CHECK_EQUAL(data.tokensIssued, 0);
    BOOST_CHECK(data.participations.empty());

    // purchases before the first block still don't count
    Connect({Purchase(64 * COIN)});
    Connect({Purchase(4 * COIN)});
    BOOST_CHECK_EQUAL(chain.Height(), FIRST_BLOCK);
    BOOST_CHECK_EQUAL(cache.Get(chain, params, false)->amountRaised, 4 * COIN);
}

BOOST_AUTO_TEST_CASE(reorg_while_reading_never_mixes_branches)
{
    ConnectUntil(FIRST_BLOCK - 1);
    const CBlockIndex* fork = chain.Tip();
    Connect({Purchase(COIN)});
    Connect({Purchase(2 * COIN)});
    ConnectUntil(LAST_BLOCK);

    const CBlockIndex* other = Build(fork, {Purchase(32 * COIN)});
    while (other->nHeight < LAST_BLOCK) other = Build(other);

    onRead = [&](int height) {
        if (height == FIRST_BLOCK + 1) chain.SetTip(other);
    };
    BOOST_CHECK_EQUAL(cache.Get(chain, params, false)->amountRaised, 32 * COIN);
    onRead = nullptr;

    auto data = cache.Get(chain, params, true).value();
    BOOST_CHECK_EQUAL(data.amountRaised, 32 * COIN);
    BOOST_CHECK_EQUAL(data.participations.size(), 1U);
}

BOOST_AUTO_TEST_CASE(failed_read_keeps_progress)
{
    ConnectUntil(FIRST_BLOCK - 1);
    Connect({Purchase(COIN)});
    Connect({Purchase(2 * COIN)});
    ConnectUntil(LAST_BLOCK);

    failAtHeight = FIRST_BLOCK + 1;
    BOOST_CHECK(!cache.Get(chain, params, false));
    BOOST_CHECK(!cache.Get(chain, params, false));
    BOOST_CHECK_EQUAL(blockReads[FIRST_BLOCK], 1);

    failAtHeight = -1;
    BOOST_CHECK_EQUAL(cache.Get(chain, params, false)->amountRaised, 3 * COIN);
    BOOST_CHECK_EQUAL(blockReads[FIRST_BLOCK], 1);
}

BOOST_AUTO_TEST_CASE(early_bird_bonus_depends_on_block_time)
{
    const uint32_t secondsPerWeek = 60 * 60 * 24 * 7;
    ConnectUntil(FIRST_BLOCK - 1);
    blockTime = params.exodusDeadline - 2 * secondsPerWeek;
    Connect({Purchase(COIN)});
    blockTime = params.exodusDeadline - secondsPerWeek;
    Connect({Purchase(COIN)});

    auto data = cache.Get(chain, params, true).value();
    BOOST_CHECK_EQUAL(data.amountRaised, 2 * COIN);
    BOOST_CHECK_EQUAL(data.tokensIssued, 230 * COIN);
    BOOST_REQUIRE_EQUAL(data.participations.size(), 2U);
    BOOST_CHECK_EQUAL(data.participations[0].amountGenerated, 120 * COIN);
    BOOST_CHECK_EQUAL(data.participations[0].blockTime, params.exodusDeadline - 2 * secondsPerWeek);
    BOOST_CHECK_EQUAL(data.participations[1].amountGenerated, 110 * COIN);
}

BOOST_AUTO_TEST_CASE(only_first_matching_output_counts)
{
    const CTxDestination other = DecodeDestination(OTHER_ADDRESS);

    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vout.push_back(Pay(ExodusAddress(), 8 * COIN));

    ConnectUntil(FIRST_BLOCK - 1);
    Connect({
        MakeTransactionRef(coinbase),
        Spend({Pay(other, 16 * COIN), Pay(ExodusAddress(), COIN), Pay(ExodusAddress(), 32 * COIN)}),
        Spend({Pay(ExodusAddress(), 0), Pay(ExodusAddress(), 64 * COIN)}),
        Spend({Pay(other, 128 * COIN)}),
    });

    // a first output of zero isn't a purchase, even if a second one isn't zero
    auto data = cache.Get(chain, params, true).value();
    BOOST_CHECK_EQUAL(data.amountRaised, 9 * COIN);
    BOOST_REQUIRE_EQUAL(data.participations.size(), 2U);
    BOOST_CHECK_EQUAL(data.participations[0].amountInvested, 8 * COIN);
    BOOST_CHECK(data.participations[0].firstInput.IsNull());
    BOOST_CHECK_EQUAL(data.participations[1].amountInvested, COIN);
}

BOOST_AUTO_TEST_CASE(concurrent_callers_share_one_scan)
{
    ConnectUntil(FIRST_BLOCK - 1);
    Connect({Purchase(COIN)});
    ConnectUntil(LAST_BLOCK);

    std::vector<int64_t> results(8);
    std::vector<std::thread> threads;
    for (size_t i = 0; i < results.size(); ++i) {
        threads.emplace_back([&, i] { results[i] = cache.Get(chain, params, true)->amountRaised; });
    }
    for (auto& thread : threads) thread.join();

    for (int64_t result : results) BOOST_CHECK_EQUAL(result, COIN);
    BOOST_CHECK_EQUAL(TotalReads(), LAST_BLOCK - FIRST_BLOCK + 1);
}

BOOST_AUTO_TEST_SUITE_END()
