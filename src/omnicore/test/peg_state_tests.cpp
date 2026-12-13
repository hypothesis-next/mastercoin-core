// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <omnicore/createpayload.h>
#include <omnicore/dbspinfo.h>
#include <omnicore/omnicore.h>
#include <omnicore/peg.h>
#include <omnicore/persistence.h>
#include <omnicore/rules.h>
#include <omnicore/sp.h>
#include <omnicore/tally.h>
#include <omnicore/tx.h>
#include <omnicore/utilsbitcoin.h>

#include <chain.h>
#include <fs.h>
#include <hash.h>
#include <rpc/client.h>
#include <rpc/server.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <validation.h>
#include <validationinterface.h>

#include <boost/test/unit_test.hpp>

#include <chrono>
#include <fstream>
#include <random>
#include <stdint.h>
#include <string>
#include <thread>
#include <utility>
#include <vector>

extern fs::path pathStateFiles;

using namespace mastercore;

namespace {

class PegStateTestingSetup : public TestChain100Setup
{
public:
    PegStateTestingSetup()
        : oldPegBlock(ConsensusParams().PEGGED_FEATURE_BLOCK)
    {
        SyncWithValidationInterfaceQueue();
        const int targetHeight = m_node.chainman->ActiveChain().Height();
        for (int i = 0; i < 10000 && GetActiveChain().Height() != targetHeight; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        BOOST_REQUIRE_EQUAL(GetActiveChain().Height(), targetHeight);
        mp_tally_map.clear();
        ClearPegRuntimeState();
    }

    ~PegStateTestingSetup()
    {
        MutableConsensusParams().PEGGED_FEATURE_BLOCK = oldPegBlock;
        mp_tally_map.clear();
        ClearPegRuntimeState();
    }

    int ExecTx(const std::string& sender, std::vector<unsigned char> payload, int block, uint32_t txIdx = 0)
    {
        uint256 txid;
        txid.SetNull();
        CMPTransaction mptx;
        mptx.Set(sender, "", 0, txid, block, txIdx,
            payload.data(), static_cast<unsigned int>(payload.size()), OMNI_CLASS_C, 0);
        mptx.unlockLogic();
        return mptx.interpretPacket();
    }

private:
    const int oldPegBlock;
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(omnicore_peg_state_tests, PegStateTestingSetup)

BOOST_AUTO_TEST_CASE(peg_persistence_roundtrip_and_legacy_four_column_balances)
{
    const std::string addrAlice = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
    const std::string addrBob = "1Po1oWkD2LmodfkBYiAktwh76vkF93LKnh";
    const std::string addrCarol = "1BitcoinEaterAddressDontSendf59kuE";
    const std::string addrOracle1 = "1OracleOneAddress11111111111111111";
    const std::string addrOracle2 = "1OracleTwoAddress22222222222222222";

    // Populate tallies including BOND_RESERVE and REDEEM_RESERVE, plus addresses
    // that hold ONLY BOND_RESERVE or ONLY REDEEM_RESERVE (verifying zero-skip logic).
    BOOST_REQUIRE(update_tally_map(addrAlice, 3, 1000, BALANCE));
    BOOST_REQUIRE(update_tally_map(addrAlice, 3, 250, SELLOFFER_RESERVE));
    BOOST_REQUIRE(update_tally_map(addrAlice, 3, 100, ACCEPT_RESERVE));
    BOOST_REQUIRE(update_tally_map(addrAlice, 3, 50, METADEX_RESERVE));
    BOOST_REQUIRE(update_tally_map(addrAlice, 3, 1200, BOND_RESERVE));
    BOOST_REQUIRE(update_tally_map(addrBob, 3, 600, BOND_RESERVE));
    BOOST_REQUIRE(update_tally_map(addrCarol, 4, 375, REDEEM_RESERVE));

    // Populate all four peg runtime maps
    g_peg_bond_tranches[std::make_pair(4u, addrAlice)] = 500;
    g_peg_bond_tranches[std::make_pair(5u, addrAlice)] = 700;
    g_peg_bond_tranches[std::make_pair(5u, addrBob)] = 600;

    g_peg_redeem_queue[PegRedeemKey{4u, 2ULL, addrCarol}] = 375;
    g_peg_withdraw_queue[std::make_pair(4u, addrAlice)] = PegWithdrawRequest{300, 244};

    PegOracleRound round;
    round.first_block = 50;
    round.attestations[addrOracle1] = std::make_pair(6500000000000ULL, 210000000000ULL);
    round.attestations[addrOracle2] = std::make_pair(6550000000000ULL, 210000000000ULL);
    g_peg_oracle_rounds[5u] = round;

    const CBlockIndex* tip = GetActiveChain().Tip();
    BOOST_REQUIRE(tip != nullptr);
    BOOST_CHECK_EQUAL(PersistInMemoryState(tip), 0);

    // Wipe all in-memory state and restore from disk
    mp_tally_map.clear();
    ClearPegRuntimeState();
    BOOST_CHECK_EQUAL(GetTokenBalance(addrAlice, 3, BOND_RESERVE), 0);
    BOOST_CHECK_EQUAL(GetTokenBalance(addrCarol, 4, REDEEM_RESERVE), 0);
    BOOST_CHECK(g_peg_bond_tranches.empty());
    BOOST_CHECK(g_peg_redeem_queue.empty());
    BOOST_CHECK(g_peg_withdraw_queue.empty());
    BOOST_CHECK(g_peg_oracle_rounds.empty());

    BOOST_CHECK_EQUAL(LoadMostRelevantInMemoryState(), tip->nHeight);

    // Verify all 6 tally columns restored identically
    BOOST_CHECK_EQUAL(GetTokenBalance(addrAlice, 3, BALANCE), 1000);
    BOOST_CHECK_EQUAL(GetTokenBalance(addrAlice, 3, SELLOFFER_RESERVE), 250);
    BOOST_CHECK_EQUAL(GetTokenBalance(addrAlice, 3, ACCEPT_RESERVE), 100);
    BOOST_CHECK_EQUAL(GetTokenBalance(addrAlice, 3, METADEX_RESERVE), 50);
    BOOST_CHECK_EQUAL(GetTokenBalance(addrAlice, 3, BOND_RESERVE), 1200);
    BOOST_CHECK_EQUAL(GetTokenBalance(addrAlice, 3, REDEEM_RESERVE), 0);
    BOOST_CHECK_EQUAL(GetTokenBalance(addrBob, 3, BOND_RESERVE), 600);
    BOOST_CHECK_EQUAL(GetTokenBalance(addrCarol, 4, REDEEM_RESERVE), 375);

    // Verify all peg runtime maps restored identically
    BOOST_CHECK_EQUAL(GetPegBondTranche(4u, addrAlice), 500);
    BOOST_CHECK_EQUAL(GetPegBondTranche(5u, addrAlice), 700);
    BOOST_CHECK_EQUAL(GetPegBondTranche(5u, addrBob), 600);

    auto redeemIt = g_peg_redeem_queue.find(PegRedeemKey{4u, 2ULL, addrCarol});
    BOOST_REQUIRE(redeemIt != g_peg_redeem_queue.end());
    BOOST_CHECK_EQUAL(redeemIt->second, 375);

    auto withdrawIt = g_peg_withdraw_queue.find(std::make_pair(4u, addrAlice));
    BOOST_REQUIRE(withdrawIt != g_peg_withdraw_queue.end());
    BOOST_CHECK_EQUAL(withdrawIt->second.amount, 300);
    BOOST_CHECK_EQUAL(withdrawIt->second.executable_block, 244);

    auto oracleIt = g_peg_oracle_rounds.find(5u);
    BOOST_REQUIRE(oracleIt != g_peg_oracle_rounds.end());
    BOOST_CHECK_EQUAL(oracleIt->second.first_block, 50);
    BOOST_REQUIRE_EQUAL(oracleIt->second.attestations.size(), 2u);
    BOOST_CHECK_EQUAL(oracleIt->second.attestations.at(addrOracle1).first, 6500000000000ULL);
    BOOST_CHECK_EQUAL(oracleIt->second.attestations.at(addrOracle1).second, 210000000000ULL);
    BOOST_CHECK_EQUAL(oracleIt->second.attestations.at(addrOracle2).first, 6550000000000ULL);
    BOOST_CHECK_EQUAL(oracleIt->second.attestations.at(addrOracle2).second, 210000000000ULL);

    // Verify backwards-compatible loading of a legacy 4-column balances file
    const fs::path legacyPath = pathStateFiles / "legacy-balances-test.dat";
    const std::string legacyLine = addrAlice + "=3:900,10,20,30;";
    CHash256 hasher;
    hasher.Write(reinterpret_cast<const unsigned char*>(legacyLine.c_str()), legacyLine.length());
    uint256 hash;
    hasher.Finalize(hash);
    {
        std::ofstream out(legacyPath.string());
        out << legacyLine << "\n!" << hash.ToString() << "\n";
    }

    BOOST_CHECK_EQUAL(RestoreInMemoryState(legacyPath.string(), FILETYPE_BALANCES, true), 0);
    BOOST_CHECK_EQUAL(GetTokenBalance(addrAlice, 3, BALANCE), 900);
    BOOST_CHECK_EQUAL(GetTokenBalance(addrAlice, 3, SELLOFFER_RESERVE), 10);
    BOOST_CHECK_EQUAL(GetTokenBalance(addrAlice, 3, ACCEPT_RESERVE), 20);
    BOOST_CHECK_EQUAL(GetTokenBalance(addrAlice, 3, METADEX_RESERVE), 30);
    BOOST_CHECK_EQUAL(GetTokenBalance(addrAlice, 3, BOND_RESERVE), 0);
    BOOST_CHECK_EQUAL(GetTokenBalance(addrAlice, 3, REDEEM_RESERVE), 0);
    fs::remove(legacyPath);
}

BOOST_AUTO_TEST_CASE(peg_shared_collateral_bond_reserve_isolation)
{
    MutableConsensusParams().PEGGED_FEATURE_BLOCK = 0;

    const std::string addrAlice = "1AliceDepositor1111111111111111111";
    const std::string addrBob = "1BobDepositor222222222222222222222";
    const std::string addrIssuerA = "1IssuerPegA33333333333333333333333";
    const std::string addrIssuerB = "1IssuerPegB44444444444444444444444";
    const std::string addrTreasury = "1BondTreasury555555555555555555555";

    const uint256 blk10Hash = GetActiveChain()[10]->GetBlockHash();

    // Create shared fixed collateral property
    CMPSPInfo::Entry bondSP;
    bondSP.issuer = addrTreasury;
    bondSP.updateIssuer(10, 0, addrTreasury);
    bondSP.txid = uint256S("0000000000000000000000000000000000000000000000000000000000000001");
    bondSP.creation_block = blk10Hash;
    bondSP.update_block = blk10Hash;
    bondSP.prop_type = MSC_PROPERTY_TYPE_DIVISIBLE;
    bondSP.name = "SharedBond";
    bondSP.fixed = true;
    bondSP.manual = false;
    bondSP.num_tokens = 10000;
    const uint32_t bondProp = pDbSpInfo->putSP(OMNI_PROPERTY_MSC, bondSP, 10);
    BOOST_REQUIRE_GT(bondProp, 0u);

    BOOST_REQUIRE(update_tally_map(addrAlice, bondProp, 2000, BALANCE));
    BOOST_REQUIRE(update_tally_map(addrBob, bondProp, 2000, BALANCE));
    BOOST_REQUIRE(update_tally_map(addrTreasury, bondProp, 6000, BALANCE));

    // Create TWO Phase A pegged properties sharing the SAME bond_property
    auto makePegEntry = [&](const std::string& issuer, const std::string& name, const std::string& txHex) {
        CMPSPInfo::Entry sp;
        sp.issuer = issuer;
        sp.updateIssuer(10, 0, issuer);
        sp.txid = uint256S(txHex);
        sp.creation_block = blk10Hash;
        sp.update_block = blk10Hash;
        sp.prop_type = MSC_PROPERTY_TYPE_DIVISIBLE;
        sp.name = name;
        sp.fixed = false;
        sp.manual = true;
        sp.peg_flag = true;
        sp.peg_creation_block = 10;
        sp.peg_mode = PEG_MODE_PHASE_A;
        sp.bond_property = bondProp;
        sp.ratio_num = 1;
        sp.ratio_den = 1;
        sp.epoch_blocks = 6;
        sp.min_redeem = 1;
        sp.withdraw_delay_blocks = 10;
        return sp;
    };

    const uint32_t pegA = pDbSpInfo->putSP(
        OMNI_PROPERTY_MSC,
        makePegEntry(addrIssuerA, "PegA", "0000000000000000000000000000000000000000000000000000000000000002"),
        10);
    const uint32_t pegB = pDbSpInfo->putSP(
        OMNI_PROPERTY_MSC,
        makePegEntry(addrIssuerB, "PegB", "0000000000000000000000000000000000000000000000000000000000000003"),
        10);
    BOOST_REQUIRE_GT(pegA, 0u);
    BOOST_REQUIRE_GT(pegB, 0u);

    // Block 11: Alice bonds 500 to PegA and 700 to PegB; Bob bonds 600 to PegB.
    BOOST_CHECK_EQUAL(ExecTx(addrAlice, CreatePayload_BondDeposit(pegA, 500), 11, 0), 0);
    BOOST_CHECK_EQUAL(ExecTx(addrAlice, CreatePayload_BondDeposit(pegB, 700), 11, 1), 0);
    BOOST_CHECK_EQUAL(ExecTx(addrBob, CreatePayload_BondDeposit(pegB, 600), 11, 2), 0);

    // Accounting invariants: bond_property supply unchanged, peg supplies unaffected, tranches isolated
    BOOST_CHECK_EQUAL(getTotalTokens(bondProp), 10000);
    BOOST_CHECK_EQUAL(getTotalTokens(pegA), 0);
    BOOST_CHECK_EQUAL(getTotalTokens(pegB), 0);
    BOOST_CHECK_EQUAL(GetPegBondTranche(pegA, addrAlice), 500);
    BOOST_CHECK_EQUAL(GetPegBondTranche(pegB, addrAlice), 700);
    BOOST_CHECK_EQUAL(GetPegBondTranche(pegB, addrBob), 600);
    BOOST_CHECK_EQUAL(GetPegBondTranche(pegA, addrBob), 0);
    BOOST_CHECK_EQUAL(GetTokenBalance(addrAlice, bondProp, BOND_RESERVE), 1200);
    BOOST_CHECK_EQUAL(GetTokenBalance(addrBob, bondProp, BOND_RESERVE), 600);

    // Block 12: Issue 500 PegA and 1000 PegB
    BOOST_CHECK_EQUAL(ExecTx(addrIssuerA, CreatePayload_IssueAgainstBond(pegA, 500), 12, 0), 0);
    BOOST_CHECK_EQUAL(ExecTx(addrIssuerB, CreatePayload_IssueAgainstBond(pegB, 1000), 12, 1), 0);

    // Bob holds 600 BOND_RESERVE on bondProp via PegB, NOT PegA:
    // attempting to request a BondWithdraw on PegA MUST be rejected.
    BOOST_CHECK_LT(ExecTx(addrBob, CreatePayload_BondWithdraw(pegA, 100, 0), 12, 2), 0);

    // Block 13: IssuerA queues full redemption of 500 PegA (epoch 0)
    BOOST_CHECK_EQUAL(ExecTx(addrIssuerA, CreatePayload_RedeemRequest(pegA, 500), 13, 0), 0);

    // Block 16: First epoch boundary for PegA & PegB -> settles PegA epoch 0
    ProcessPegEpochSettlement(16);

    CMPSPInfo::Entry spAOut, spBOut;
    BOOST_REQUIRE(pDbSpInfo->getSP(pegA, spAOut));
    BOOST_REQUIRE(pDbSpInfo->getSP(pegB, spBOut));

    // PegA is fully redeemed and its 500 bond paid to IssuerA
    BOOST_CHECK_EQUAL(spAOut.bond_total, 0);
    BOOST_CHECK_EQUAL(spAOut.num_tokens, 0);
    BOOST_CHECK_EQUAL(getTotalTokens(pegA), 0);
    BOOST_CHECK_EQUAL(GetPegBondTranche(pegA, addrAlice), 0);
    BOOST_CHECK_EQUAL(GetTokenBalance(addrIssuerA, bondProp, BALANCE), 500);

    // PegB's bond reserve (both Alice's 700 and Bob's 600) is COMPLETELY UNTOUCHED!
    BOOST_CHECK_EQUAL(spBOut.bond_total, 1300);
    BOOST_CHECK_EQUAL(GetPegBondTranche(pegB, addrAlice), 700);
    BOOST_CHECK_EQUAL(GetPegBondTranche(pegB, addrBob), 600);
    BOOST_CHECK_EQUAL(GetTokenBalance(addrAlice, bondProp, BOND_RESERVE), 700);
    BOOST_CHECK_EQUAL(GetTokenBalance(addrBob, bondProp, BOND_RESERVE), 600);
    BOOST_CHECK_EQUAL(getTotalTokens(bondProp), 10000);

    // Bob can still withdraw PegB's 300 excess bond (1300 bonded - 1000 supply) after delay
    BOOST_CHECK_EQUAL(ExecTx(addrBob, CreatePayload_BondWithdraw(pegB, 300, 0), 16, 0), 0);
    BOOST_CHECK_EQUAL(ExecTx(addrBob, CreatePayload_BondWithdraw(pegB, 300, 1), 26, 0), 0);
    BOOST_CHECK_EQUAL(GetPegBondTranche(pegB, addrBob), 300);
    BOOST_CHECK_EQUAL(GetTokenBalance(addrBob, bondProp, BOND_RESERVE), 300);
    BOOST_CHECK_EQUAL(GetTokenBalance(addrBob, bondProp, BALANCE), 1700);
    BOOST_CHECK_EQUAL(getTotalTokens(bondProp), 10000);
}

BOOST_AUTO_TEST_CASE(peg_inspection_and_createpayload_rpcs)
{
    MutableConsensusParams().PEGGED_FEATURE_BLOCK = 10;

    auto callRpc = [&](const std::string& method, const std::vector<std::string>& args) -> UniValue {
        JSONRPCRequest req;
        req.context = &m_node;
        req.strMethod = method;
        req.params = RPCConvertValues(method, args);
        if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
        return tableRPC.execute(req);
    };

    const std::string regIssuer = "mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r";
    const std::string regOracle2 = "mg8Jz5776UdyiYcBb9Z873NTozEiADRW5H";

    // 1. Verify all 7 omni_createpayload_* RPCs + vRPCConvertParams string conversions
    UniValue p54Hex = callRpc("omni_createpayload_issuancepegged", {
        "1", "2", "0", "Finance", "USD", "MasterUSD", "https://msc.org", "PhaseB",
        "2", "1", "0", "0", "12000", "6", "1.0", "144", "2",
        "[\"" + regIssuer + "\",\"" + regOracle2 + "\"]"
    });
    std::vector<unsigned char> p54 = ParseHex(p54Hex.get_str());
    BOOST_CHECK_GT(p54.size(), 38u);

    UniValue p57Hex = callRpc("omni_createpayload_bonddeposit", {"1", "10.0"});
    BOOST_CHECK_EQUAL(ParseHex(p57Hex.get_str()).size(), 16u);

    UniValue p58Hex = callRpc("omni_createpayload_issueagainstbond", {"1", "25.0"});
    BOOST_CHECK_EQUAL(ParseHex(p58Hex.get_str()).size(), 16u);

    UniValue p59Hex = callRpc("omni_createpayload_redeemrequest", {"1", "5.0"});
    BOOST_CHECK_EQUAL(ParseHex(p59Hex.get_str()).size(), 16u);

    UniValue p60ReqHex = callRpc("omni_createpayload_bondwithdraw", {"1", "2.0", "0"});
    BOOST_CHECK_EQUAL(ParseHex(p60ReqHex.get_str()).size(), 17u);
    // Execute/cancel (actions 1 and 2) MUST accept "0"
    UniValue p60ExecHex = callRpc("omni_createpayload_bondwithdraw", {"1", "0", "1"});
    BOOST_CHECK_EQUAL(ParseHex(p60ExecHex.get_str()).size(), 17u);

    UniValue p61Hex = callRpc("omni_createpayload_priceattestation", {"1", "65000.0", "0"});
    BOOST_CHECK_EQUAL(ParseHex(p61Hex.get_str()).size(), 24u);

    UniValue p62Hex = callRpc("omni_createpayload_oraclesetupdate", {
        "1", "1", "[\"" + regIssuer + "\"]"
    });
    BOOST_CHECK_GT(ParseHex(p62Hex.get_str()).size(), 10u);

    // 2. Verify omni_getpeginfo across Phase A ("in-kind") and Phase B ("usd-parity") regimes
    const int tipHeight = GetActiveChain().Height(); // 100 in TestChain100Setup
    const uint256 blkHash = GetActiveChain()[tipHeight]->GetBlockHash();

    CMPSPInfo::Entry bondSp;
    bondSp.issuer = regIssuer;
    bondSp.updateIssuer(50, 0, regIssuer);
    bondSp.creation_block = blkHash;
    bondSp.update_block = blkHash;
    bondSp.prop_type = MSC_PROPERTY_TYPE_DIVISIBLE;
    bondSp.name = "CollateralAsset";
    bondSp.fixed = true;
    bondSp.manual = false;
    bondSp.num_tokens = 1000 * COIN;
    const uint32_t bondId = pDbSpInfo->putSP(OMNI_PROPERTY_MSC, bondSp, 50);
    BOOST_REQUIRE(update_tally_map(regIssuer, bondId, 1000 * COIN, BALANCE));

    // Phase A pegged property (must NEVER be labeled USD peg per PEG-DESIGN.md §7.1)
    CMPSPInfo::Entry pegASp;
    pegASp.issuer = regIssuer;
    pegASp.updateIssuer(80, 0, regIssuer);
    pegASp.creation_block = blkHash;
    pegASp.update_block = blkHash;
    pegASp.prop_type = MSC_PROPERTY_TYPE_DIVISIBLE;
    pegASp.name = "InKindAsset";
    pegASp.manual = true;
    pegASp.peg_flag = true;
    pegASp.peg_creation_block = 80;
    pegASp.peg_mode = PEG_MODE_PHASE_A;
    pegASp.bond_property = bondId;
    pegASp.ratio_num = 1;
    pegASp.ratio_den = 1;
    pegASp.epoch_blocks = 6;
    pegASp.min_redeem = 1 * COIN;
    pegASp.withdraw_delay_blocks = 144;
    pegASp.bond_total = 100 * COIN;
    const uint32_t pegAId = pDbSpInfo->putSP(OMNI_PROPERTY_MSC, pegASp, 80);

    UniValue infoA = callRpc("omni_getpeginfo", {std::to_string(pegAId)});
    BOOST_CHECK_EQUAL(infoA["pegged"].get_bool(), true);
    BOOST_CHECK_EQUAL(infoA["pegmodelabel"].get_str(), "in-kind");
    BOOST_CHECK_EQUAL(infoA["regime"].get_str(), "IN_KIND_BACKED");
    BOOST_CHECK(infoA["coveragebps"].isNull());

    // Phase B pegged property: check OPEN -> CUSHION -> RECOVERY + pending price activation epoch
    CMPSPInfo::Entry pegBSp;
    pegBSp.issuer = regIssuer;
    pegBSp.updateIssuer(88, 0, regIssuer);
    pegBSp.creation_block = blkHash;
    pegBSp.update_block = blkHash;
    pegBSp.prop_type = MSC_PROPERTY_TYPE_DIVISIBLE;
    pegBSp.name = "ParityUSD";
    pegBSp.manual = true;
    pegBSp.peg_flag = true;
    pegBSp.peg_creation_block = 88;
    pegBSp.peg_mode = PEG_MODE_PHASE_B;
    pegBSp.bond_property = bondId;
    pegBSp.coverage_buffer_bps = 12000;
    pegBSp.epoch_blocks = 6;
    pegBSp.min_redeem = 1 * COIN;
    pegBSp.withdraw_delay_blocks = 144;
    pegBSp.bond_total = 130 * COIN;      // 130 collateral units at $1.00 = $130
    pegBSp.last_price = 1 * COIN;        // $1.00
    pegBSp.last_attestation_block = 95;
    pegBSp.pending_price = 2 * COIN;     // $2.00 pending completed at block 97
    pegBSp.pending_block = 97;           // minTarget = 103 -> epoch ceil((103-88)/6)=3 -> block 88+18=106
    pegBSp.is_bridge_bond = true;
    pegBSp.active_backed_supply = 1000 * COIN;
    pegBSp.oracle_threshold = 2;
    pegBSp.oracles = {regIssuer, regOracle2};
    const uint32_t pegBId = pDbSpInfo->putSP(OMNI_PROPERTY_MSC, pegBSp, 88);

    // Supply = 100 USD (80 BALANCE + 20 REDEEM_RESERVE queued) => coverage = 13000 bps (OPEN)
    BOOST_REQUIRE(update_tally_map(regIssuer, pegBId, 80 * COIN, BALANCE));
    BOOST_REQUIRE(update_tally_map(regIssuer, pegBId, 20 * COIN, REDEEM_RESERVE));
    g_peg_redeem_queue[{pegBId, 2, regIssuer}] = 20 * COIN;

    UniValue infoOpen = callRpc("omni_getpeginfo", {std::to_string(pegBId)});
    BOOST_CHECK_EQUAL(infoOpen["pegmodelabel"].get_str(), "usd-parity");
    BOOST_CHECK_EQUAL(infoOpen["regime"].get_str(), "OPEN");
    BOOST_CHECK_EQUAL(infoOpen["coveragebps"].getInt<uint64_t>(), 13000u);
    BOOST_CHECK_EQUAL(infoOpen["queuedredemptions"].get_str(), "20.00000000");
    BOOST_CHECK_EQUAL(infoOpen["queuedentries"].getInt<uint64_t>(), 1u);
    BOOST_CHECK_EQUAL(infoOpen["pendingactivationepoch"].getInt<uint64_t>(), 3u);
    BOOST_CHECK_EQUAL(infoOpen["pendingactivationblock"].getInt<int64_t>(), 106);
    BOOST_CHECK_EQUAL(infoOpen["isbridgebond"].get_bool(), true);
    BOOST_CHECK_EQUAL(infoOpen["activebackedsupply"].get_str(), "1000.00000000");

    // Lower bond_total to 110 ($110 / $100 = 11000 bps -> CUSHION)
    pegBSp.bond_total = 110 * COIN;
    BOOST_REQUIRE(pDbSpInfo->updateSP(pegBId, pegBSp, tipHeight));
    UniValue infoCushion = callRpc("omni_getpeginfo", {std::to_string(pegBId)});
    BOOST_CHECK_EQUAL(infoCushion["regime"].get_str(), "CUSHION");
    BOOST_CHECK_EQUAL(infoCushion["coveragebps"].getInt<uint64_t>(), 11000u);

    // Lower bond_total to 85 ($85 / $100 = 8500 bps -> RECOVERY)
    pegBSp.bond_total = 85 * COIN;
    BOOST_REQUIRE(pDbSpInfo->updateSP(pegBId, pegBSp, tipHeight));
    UniValue infoRecovery = callRpc("omni_getpeginfo", {std::to_string(pegBId)});
    BOOST_CHECK_EQUAL(infoRecovery["regime"].get_str(), "RECOVERY");
    BOOST_CHECK_EQUAL(infoRecovery["coveragebps"].getInt<uint64_t>(), 8500u);
}

BOOST_AUTO_TEST_CASE(redteam_rule6_bridge_cancel_withdraw_and_breaker_fixes)
{
    MutableConsensusParams().PEGGED_FEATURE_BLOCK = 10;
    const std::string bondIssuer = "1BondIssuerRedTeam0000000000000001";
    const std::string pegIssuer  = "1PegIssuerRedTeam00000000000000002";
    const std::string oracle1    = "1OracleRedTeam00000000000000000003";
    const std::string oracle2    = "1OracleRedTeam00000000000000000004";
    const std::string holder     = "1HolderRedTeam00000000000000000005";

    // Create managed bond property
    CMPSPInfo::Entry bondSp;
    bondSp.issuer = bondIssuer;
    bondSp.updateIssuer(10, 0, bondIssuer);
    bondSp.prop_type = MSC_PROPERTY_TYPE_DIVISIBLE;
    bondSp.name = "ManagedBond";
    bondSp.manual = true;
    const uint32_t bondId = pDbSpInfo->putSP(OMNI_PROPERTY_MSC, bondSp, 10);
    BOOST_REQUIRE(update_tally_map(pegIssuer, bondId, 1000 * COIN, BALANCE));

    // Create Phase B pegged property (epoch=6, buffer=12000, delay=5, 2-of-2 oracles)
    CMPSPInfo::Entry pegSp;
    pegSp.issuer = pegIssuer;
    pegSp.updateIssuer(10, 0, pegIssuer);
    pegSp.prop_type = MSC_PROPERTY_TYPE_DIVISIBLE;
    pegSp.name = "RedTeamUSD";
    pegSp.manual = true;
    pegSp.peg_flag = true;
    pegSp.peg_creation_block = 10;
    pegSp.peg_mode = PEG_MODE_PHASE_B;
    pegSp.bond_property = bondId;
    pegSp.coverage_buffer_bps = 12000;
    pegSp.epoch_blocks = 6;
    pegSp.min_redeem = 1 * COIN;
    pegSp.withdraw_delay_blocks = 5;
    pegSp.oracle_threshold = 2;
    pegSp.oracles = {oracle1, oracle2};
    const uint32_t pegId = pDbSpInfo->putSP(OMNI_PROPERTY_MSC, pegSp, 10);

    auto runTx = [&](const std::string& from, const std::string& to, int blk, std::vector<unsigned char> payload) -> int {
        CMPTransaction tx;
        uint256 h;
        h.SetNull();
        tx.Set(from, to, 0, h, blk, 1, payload.data(), static_cast<unsigned int>(payload.size()), OMNI_CLASS_C, 0);
        tx.unlockLogic();
        return tx.interpretPacket();
    };

    // 1. Initial deposit at block 10 (records bond_supply_at_deposit = 1000 COIN)
    BOOST_CHECK_EQUAL(runTx(pegIssuer, "", 10, CreatePayload_BondDeposit(pegId, 500 * COIN)), 0);

    // 2. Initial oracle round at block 10 ($1.00, non-bridge backed_supply=0), promotes at epoch 1 (block 16)
    BOOST_CHECK_EQUAL(runTx(oracle1, "", 10, CreatePayload_PriceAttestation(pegId, 1 * COIN, 0)), 0);
    BOOST_CHECK_EQUAL(runTx(oracle2, "", 10, CreatePayload_PriceAttestation(pegId, 1 * COIN, 0)), 0);
    ProcessPegEpochSettlement(16);

    // 3. RT-2: Bond issuer dilutes supply via Type 55 grant at block 17!
    BOOST_CHECK_EQUAL(runTx(bondIssuer, bondIssuer, 17, CreatePayload_Grant(bondId, 500 * COIN, "")), 0);
    // Attacker tries a minimal valid Type 57 deposit (1 COIN = par(min_redeem)) at block 17 BEFORE any Type 58 attempt!
    BOOST_CHECK_EQUAL(runTx(pegIssuer, "", 17, CreatePayload_BondDeposit(pegId, 1 * COIN)), 0);
    // Rule 6 re-baseline guard MUST NOT have re-baselined (last_attestation_block=10 < last_grant_block=17)
    BOOST_CHECK_NE(runTx(pegIssuer, "", 17, CreatePayload_IssueAgainstBond(pegId, 10 * COIN)), 0);

    // 4. RT-3: Bridge bond exemption — after oracle attests backed_supply = 1500 COIN (current supply),
    //    is_bridge_bond becomes true and Type 58 succeeds without needing a manual Type 57 re-baseline!
    BOOST_CHECK_EQUAL(runTx(oracle1, "", 18, CreatePayload_PriceAttestation(pegId, 1 * COIN, 1500 * COIN)), 0);
    BOOST_CHECK_EQUAL(runTx(oracle2, "", 18, CreatePayload_PriceAttestation(pegId, 1 * COIN, 1500 * COIN)), 0);
    BOOST_CHECK_EQUAL(runTx(pegIssuer, "", 19, CreatePayload_IssueAgainstBond(pegId, 100 * COIN)), 0);

    // 5. RT-9: Same-epoch circuit-breaker bypass — >50% crash at block 20 ($0.40) + same-epoch
    //    confirming round at block 21 ($0.41) MUST NOT clear issuance_breaker_active while last_price is still $1.00!
    BOOST_CHECK_EQUAL(runTx(oracle1, "", 20, CreatePayload_PriceAttestation(pegId, 40000000ULL, 1500 * COIN)), 0);
    BOOST_CHECK_EQUAL(runTx(oracle2, "", 20, CreatePayload_PriceAttestation(pegId, 40000000ULL, 1500 * COIN)), 0);
    BOOST_CHECK_EQUAL(runTx(oracle1, "", 21, CreatePayload_PriceAttestation(pegId, 41000000ULL, 1500 * COIN)), 0);
    BOOST_CHECK_EQUAL(runTx(oracle2, "", 21, CreatePayload_PriceAttestation(pegId, 41000000ULL, 1500 * COIN)), 0);
    CMPSPInfo::Entry spAfter;
    BOOST_REQUIRE(pDbSpInfo->getSP(pegId, spAfter));
    BOOST_CHECK(spAfter.issuance_breaker_active);
    BOOST_CHECK_NE(runTx(pegIssuer, "", 21, CreatePayload_IssueAgainstBond(pegId, 10 * COIN)), 0);

    // 6. RT-5: Deferred redemption cancellation across epochs (§8.3)
    BOOST_REQUIRE(update_tally_map(holder, pegId, 10 * COIN, BALANCE));
    // Queue redemption in epoch 2 (block 22), then cancel from epoch 4 (block 34, posInEpoch = 0 < 5)
    BOOST_CHECK_EQUAL(runTx(holder, "", 22, CreatePayload_RedeemRequest(pegId, 10 * COIN)), 0);
    BOOST_CHECK_EQUAL(runTx(holder, "", 34, CreatePayload_RedeemRequest(pegId, 0)), 0);
    BOOST_CHECK_EQUAL(GetTokenBalance(holder, pegId, BALANCE), 10 * COIN);
    BOOST_CHECK_EQUAL(GetTokenBalance(holder, pegId, REDEEM_RESERVE), 0);

    // 7. RT-7: Failed Type 60 execute must NOT erase pending withdrawal request
    BOOST_CHECK_EQUAL(runTx(pegIssuer, "", 35, CreatePayload_BondWithdraw(pegId, 10 * COIN, 0)), 0);
    BOOST_CHECK(g_peg_withdraw_queue.count(std::make_pair(pegId, pegIssuer)) == 1);
    // Execute at block 40 fails (breaker active) -> request MUST stay in queue
    BOOST_CHECK_NE(runTx(pegIssuer, "", 40, CreatePayload_BondWithdraw(pegId, 0, 1)), 0);
    BOOST_CHECK(g_peg_withdraw_queue.count(std::make_pair(pegId, pegIssuer)) == 1);

    // 8. RT-8: Type 70 issuer change on wound-down property clears pending withdrawal requests
    // Wind down supply & bond to 0
    BOOST_REQUIRE(update_tally_map(pegIssuer, pegId, -100 * COIN, BALANCE));
    BOOST_REQUIRE(update_tally_map(holder, pegId, -10 * COIN, BALANCE));
    BOOST_REQUIRE(pDbSpInfo->getSP(pegId, spAfter));
    spAfter.bond_total = 0;
    BOOST_REQUIRE(pDbSpInfo->updateSP(pegId, spAfter, 41));
    BOOST_CHECK_EQUAL(runTx(pegIssuer, holder, 41, CreatePayload_ChangeIssuer(pegId)), 0);
    BOOST_CHECK(g_peg_withdraw_queue.count(std::make_pair(pegId, pegIssuer)) == 0);
}

BOOST_AUTO_TEST_CASE(redteam_conservative_osm_price_and_stale_exit_windfall_sink)
{
    MutableConsensusParams().PEGGED_FEATURE_BLOCK = 10;
    const std::string bondIssuer  = "1BondIssuerSink0000000000000000001";
    const std::string pegIssuer   = "1PegIssuerSink00000000000000000002";
    const std::string confederate = "1ConfederateSink000000000000000003";
    const std::string oracle1     = "1OracleSink00000000000000000000004";
    const std::string oracle2     = "1OracleSink00000000000000000000005";
    const std::string holder      = "1HolderSink00000000000000000000006";

    // Create fixed-supply bond property
    CMPSPInfo::Entry bondSp;
    bondSp.issuer = bondIssuer;
    bondSp.updateIssuer(10, 0, bondIssuer);
    bondSp.prop_type = MSC_PROPERTY_TYPE_DIVISIBLE;
    bondSp.name = "FixedBond";
    bondSp.fixed = true;
    const uint32_t bondId = pDbSpInfo->putSP(OMNI_PROPERTY_MSC, bondSp, 10);
    BOOST_REQUIRE(update_tally_map(pegIssuer, bondId, 200 * COIN, BALANCE));
    BOOST_REQUIRE(update_tally_map(confederate, bondId, 200 * COIN, BALANCE));

    // Create Phase B pegged property (epoch=6, buffer=12000, delay=5, 2-of-2 oracles)
    CMPSPInfo::Entry pegSp;
    pegSp.issuer = pegIssuer;
    pegSp.updateIssuer(10, 0, pegIssuer);
    pegSp.prop_type = MSC_PROPERTY_TYPE_DIVISIBLE;
    pegSp.name = "SinkUSD";
    pegSp.manual = true;
    pegSp.peg_flag = true;
    pegSp.peg_creation_block = 10;
    pegSp.peg_mode = PEG_MODE_PHASE_B;
    pegSp.bond_property = bondId;
    pegSp.coverage_buffer_bps = 12000;
    pegSp.epoch_blocks = 6;
    pegSp.min_redeem = 1 * COIN;
    pegSp.withdraw_delay_blocks = 5;
    pegSp.oracle_threshold = 2;
    pegSp.oracles = {oracle1, oracle2};
    const uint32_t pegId = pDbSpInfo->putSP(OMNI_PROPERTY_MSC, pegSp, 10);

    auto runTx = [&](const std::string& from, const std::string& to, int blk, std::vector<unsigned char> payload) -> int {
        CMPTransaction tx;
        uint256 h;
        h.SetNull();
        tx.Set(from, to, 0, h, blk, 1, payload.data(), static_cast<unsigned int>(payload.size()), OMNI_CLASS_C, 0);
        tx.unlockLogic();
        return tx.interpretPacket();
    };

    // 1. Both issuer and confederate deposit 60 COIN each (120 COIN total)
    BOOST_CHECK_EQUAL(runTx(pegIssuer, "", 10, CreatePayload_BondDeposit(pegId, 60 * COIN)), 0);
    BOOST_CHECK_EQUAL(runTx(confederate, "", 10, CreatePayload_BondDeposit(pegId, 60 * COIN)), 0);

    // 2. Initial oracle round at block 10 ($1.00), promotes at block 16
    BOOST_CHECK_EQUAL(runTx(oracle1, "", 10, CreatePayload_PriceAttestation(pegId, 1 * COIN, 0)), 0);
    BOOST_CHECK_EQUAL(runTx(oracle2, "", 10, CreatePayload_PriceAttestation(pegId, 1 * COIN, 0)), 0);
    ProcessPegEpochSettlement(16);

    // Issue 90 COIN (at $1.00: 120/90 = 13333 bps OPEN)
    BOOST_CHECK_EQUAL(runTx(pegIssuer, "", 17, CreatePayload_IssueAgainstBond(pegId, 90 * COIN)), 0);

    // 3. Conservative OSM price (§8.2): pending drop to $0.60 (-40%, below 50% breaker) at block 18
    //    Immediately tightens Type 58 & Type 60 before promotion!
    BOOST_CHECK_EQUAL(runTx(oracle1, "", 18, CreatePayload_PriceAttestation(pegId, 60000000ULL, 0)), 0);
    BOOST_CHECK_EQUAL(runTx(oracle2, "", 18, CreatePayload_PriceAttestation(pegId, 60000000ULL, 0)), 0);
    // At stale $1.00, 120/100 = 12000 bps would pass; at conservative $0.60, 72/100 = 7200 bps MUST FAIL!
    BOOST_CHECK_NE(runTx(pegIssuer, "", 19, CreatePayload_IssueAgainstBond(pegId, 10 * COIN)), 0);
    // Request + execute withdrawal at block 19 -> 24: at $1.00 excess=12 COIN, at $0.60 excess=0 -> MUST FAIL!
    BOOST_CHECK_EQUAL(runTx(pegIssuer, "", 19, CreatePayload_BondWithdraw(pegId, 5 * COIN, 0)), 0);
    BOOST_CHECK_NE(runTx(pegIssuer, "", 24, CreatePayload_BondWithdraw(pegId, 0, 1)), 0);
    BOOST_CHECK_EQUAL(runTx(pegIssuer, "", 24, CreatePayload_BondWithdraw(pegId, 0, 2)), 0); // cancel

    // 4. H7: Rogue backed_supply > 0 on fixed-supply bond is rejected outright
    BOOST_CHECK_NE(runTx(oracle1, "", 25, CreatePayload_PriceAttestation(pegId, 1 * COIN, 1)), 0);

    // 5. H4 + H5: Two-slot OSM promotion & circuit-breaker recovery (no deadlock!)
    //    Restore $1.00 active price at block 25, then crash to $0.40 at block 26 (Slot 1),
    //    followed by confirming round $0.41 at block 32 (Slot 2).
    //    At block 34 (epoch boundary >= 26 + 6): Slot 1 ($0.40, block 26) promotes; Slot 2 shifts to Slot 1.
    //    Next round $0.41 at block 38 confirms within 10% of active $0.40 with last_attestation_block >= breaker_trigger_block -> CLEARS!
    CMPSPInfo::Entry sp;
    BOOST_REQUIRE(pDbSpInfo->getSP(pegId, sp));
    sp.last_price = 1 * COIN;
    sp.last_attestation_block = 25;
    sp.pending_price = 0;
    sp.pending_block = 0;
    sp.next_pending_price = 0;
    sp.next_pending_block = 0;
    BOOST_REQUIRE(pDbSpInfo->updateSP(pegId, sp, 25));

    uint256 settleHash;
    settleHash.SetHex("0000000000000000000000000000000000000000000000000000000000001486");

    BOOST_CHECK_EQUAL(runTx(oracle1, "", 26, CreatePayload_PriceAttestation(pegId, 40000000ULL, 0)), 0);
    BOOST_CHECK_EQUAL(runTx(oracle2, "", 26, CreatePayload_PriceAttestation(pegId, 40000000ULL, 0)), 0);
    BOOST_CHECK_EQUAL(runTx(oracle1, "", 32, CreatePayload_PriceAttestation(pegId, 41000000ULL, 0)), 0);
    BOOST_CHECK_EQUAL(runTx(oracle2, "", 32, CreatePayload_PriceAttestation(pegId, 41000000ULL, 0)), 0);
    BOOST_REQUIRE(pDbSpInfo->getSP(pegId, sp));
    BOOST_CHECK(sp.issuance_breaker_active);
    BOOST_CHECK_EQUAL(sp.pending_price, 40000000ULL);
    BOOST_CHECK_EQUAL(sp.next_pending_price, 41000000ULL);
    ProcessPegEpochSettlement(34, settleHash);
    BOOST_REQUIRE(pDbSpInfo->getSP(pegId, sp));
    BOOST_CHECK_EQUAL(sp.last_price, 40000000ULL);
    BOOST_CHECK_EQUAL(sp.pending_price, 41000000ULL);
    BOOST_CHECK(sp.update_block == settleHash); // H6: update_block updated on settlement
    BOOST_CHECK_EQUAL(runTx(oracle1, "", 38, CreatePayload_PriceAttestation(pegId, 41000000ULL, 0)), 0);
    BOOST_CHECK_EQUAL(runTx(oracle2, "", 38, CreatePayload_PriceAttestation(pegId, 41000000ULL, 0)), 0);
    BOOST_REQUIRE(pDbSpInfo->getSP(pegId, sp));
    BOOST_CHECK(!sp.issuance_breaker_active);

    // 6. C2: Property-level sunk_windfall_bond blocks BOTH Type 60 withdrawal AND Type 58 mint-and-redeem,
    //    while fresh post-episode Type 57 deposits remain withdrawable!
    sp.last_price = 1 * COIN;
    sp.last_attestation_block = 40;
    sp.pending_price = 0;
    sp.pending_block = 0;
    sp.next_pending_price = 0;
    sp.next_pending_block = 0;
    sp.sunk_windfall_bond = 12 * COIN; // bond=120, supply=90, req=108 => effectiveBond=108 => 0 withdrawable, 0 mintable
    BOOST_REQUIRE(pDbSpInfo->updateSP(pegId, sp, 40));
    BOOST_CHECK_EQUAL(runTx(pegIssuer, "", 40, CreatePayload_BondWithdraw(pegId, 5 * COIN, 0)), 0);
    BOOST_CHECK_EQUAL(runTx(confederate, "", 40, CreatePayload_BondWithdraw(pegId, 5 * COIN, 0)), 0);
    BOOST_CHECK_NE(runTx(pegIssuer, "", 45, CreatePayload_BondWithdraw(pegId, 0, 1)), 0);
    BOOST_CHECK_NE(runTx(confederate, "", 45, CreatePayload_BondWithdraw(pegId, 0, 1)), 0);
    // Type 58 against effectiveBond = 120 - 12 = 108 at supply=90: minting 20 COIN would pass
    // graduated issuance at full bond=120 (120/110=10909 >= floor 10363), but MUST FAIL at effectiveBond=108 (9818 < 10000)!
    BOOST_CHECK_NE(runTx(pegIssuer, "", 45, CreatePayload_IssueAgainstBond(pegId, 20 * COIN)), 0);
    // Fresh post-episode deposit of 5 COIN raises effectiveBond to 113 -> 5 COIN withdrawable!
    BOOST_CHECK_EQUAL(runTx(pegIssuer, "", 46, CreatePayload_BondDeposit(pegId, 5 * COIN)), 0);
    BOOST_CHECK_EQUAL(runTx(pegIssuer, "", 46, CreatePayload_BondWithdraw(pegId, 0, 1)), 0);

    // 7. C1: PegPhaseBPar INT64_MAX overflow saturation — deep crash (price = 1 sat) still pays pro-rata share, never burns for 0!
    BOOST_REQUIRE(pDbSpInfo->getSP(pegId, sp));
    sp.sunk_windfall_bond = 0;
    sp.last_price = 1; // reqAmt = 1000 COIN -> 1000*10^8 * 10^8 / 1 = 10^19 > INT64_MAX!
    sp.last_attestation_block = 50;
    BOOST_REQUIRE(pDbSpInfo->updateSP(pegId, sp, 50));
    BOOST_REQUIRE(update_tally_map(holder, pegId, 1000 * COIN, BALANCE));
    BOOST_CHECK_EQUAL(runTx(holder, "", 50, CreatePayload_RedeemRequest(pegId, 1000 * COIN)), 0);
    const int64_t holderBondBefore = GetTokenBalance(holder, bondId, BALANCE);
    ProcessPegEpochSettlement(58, settleHash);
    BOOST_CHECK_GT(GetTokenBalance(holder, bondId, BALANCE), holderBondBefore);

    // 8. Type 57 bond deposit dust floor (§5): min_redeem=1 COIN at $1.00 -> par=1 COIN.
    //    Deposit < 1 COIN must fail; deposit >= 1 COIN must succeed.
    BOOST_REQUIRE(pDbSpInfo->getSP(pegId, sp));
    sp.sunk_windfall_bond = 0;
    sp.last_price = 1 * COIN;
    sp.last_attestation_block = 60;
    sp.pending_price = 0;
    sp.pending_block = 0;
    sp.next_pending_price = 0;
    sp.next_pending_block = 0;
    sp.issuance_breaker_active = false;
    BOOST_REQUIRE(pDbSpInfo->updateSP(pegId, sp, 60));
    BOOST_REQUIRE(update_tally_map(confederate, bondId, 2 * COIN, BALANCE));
    BOOST_CHECK_NE(runTx(confederate, "", 60, CreatePayload_BondDeposit(pegId, COIN / 2)), 0);
    BOOST_CHECK_EQUAL(runTx(confederate, "", 60, CreatePayload_BondDeposit(pegId, 1 * COIN)), 0);

    // 9. Two-slot OSM Slot 2 min-clamp (§8.2): a 3rd+ distinct round in the same epoch
    //    cannot overwrite an adverse mid-epoch price in Slot 2 upward, but a lower price does tighten it.
    BOOST_REQUIRE(pDbSpInfo->getSP(pegId, sp));
    sp.pending_price = 1 * COIN;
    sp.pending_block = 60;
    sp.next_pending_price = 0;
    sp.next_pending_block = 0;
    sp.issuance_breaker_active = false;
    BOOST_REQUIRE(pDbSpInfo->updateSP(pegId, sp, 60));
    g_peg_oracle_rounds.clear();
    // Round 2 at block 62 -> writes Slot 2 = $0.80
    BOOST_CHECK_EQUAL(runTx(oracle1, "", 62, CreatePayload_PriceAttestation(pegId, static_cast<uint64_t>(8 * COIN / 10), 0)), 0);
    BOOST_CHECK_EQUAL(runTx(oracle2, "", 62, CreatePayload_PriceAttestation(pegId, static_cast<uint64_t>(8 * COIN / 10), 0)), 0);
    BOOST_REQUIRE(pDbSpInfo->getSP(pegId, sp));
    BOOST_CHECK_EQUAL(sp.next_pending_price, static_cast<uint64_t>(8 * COIN / 10));
    BOOST_CHECK_EQUAL(sp.next_pending_block, 62);
    // Round 3 at block 70 (> attest_window_blocks=6 after 62) with higher price $1.00 -> Slot 2 stays $0.80
    BOOST_CHECK_EQUAL(runTx(oracle1, "", 70, CreatePayload_PriceAttestation(pegId, static_cast<uint64_t>(1 * COIN), 0)), 0);
    BOOST_CHECK_EQUAL(runTx(oracle2, "", 70, CreatePayload_PriceAttestation(pegId, static_cast<uint64_t>(1 * COIN), 0)), 0);
    BOOST_REQUIRE(pDbSpInfo->getSP(pegId, sp));
    BOOST_CHECK_EQUAL(sp.next_pending_price, static_cast<uint64_t>(8 * COIN / 10));
    BOOST_CHECK_EQUAL(sp.next_pending_block, 62);
    // Round 4 at block 78 with lower price $0.70 -> Slot 2 tightens to $0.70
    BOOST_CHECK_EQUAL(runTx(oracle1, "", 78, CreatePayload_PriceAttestation(pegId, static_cast<uint64_t>(7 * COIN / 10), 0)), 0);
    BOOST_CHECK_EQUAL(runTx(oracle2, "", 78, CreatePayload_PriceAttestation(pegId, static_cast<uint64_t>(7 * COIN / 10), 0)), 0);
    BOOST_REQUIRE(pDbSpInfo->getSP(pegId, sp));
    BOOST_CHECK_EQUAL(sp.next_pending_price, static_cast<uint64_t>(7 * COIN / 10));
    BOOST_CHECK_EQUAL(sp.next_pending_block, 62);

    // 10. End-to-end STALE_EXIT settlement increments sp.sunk_windfall_bond and debits tranches pro-rata!
    //     Reset pegId at block 80: bond=120 (60 issuer + 60 confederate), supply=100, price=$1.00, buffer=12000.
    BOOST_REQUIRE(pDbSpInfo->getSP(pegId, sp));
    sp.sunk_windfall_bond = 0;
    sp.last_price = 1 * COIN;
    sp.last_attestation_block = 80;
    sp.pending_price = 0;
    sp.pending_block = 0;
    sp.next_pending_price = 0;
    sp.next_pending_block = 0;
    // Top up both tranches to 60 COIN each and set supply to 100 COIN (50 issuer + 50 holder)
    const int64_t curIssTranche = GetPegBondTranche(pegId, pegIssuer);
    const int64_t curConfTranche = GetPegBondTranche(pegId, confederate);
    const int64_t addIss = 60 * COIN - curIssTranche;
    const int64_t addConf = 60 * COIN - curConfTranche;
    if (addIss != 0) {
        BOOST_REQUIRE(update_tally_map(pegIssuer, bondId, addIss, BOND_RESERVE));
        g_peg_bond_tranches[std::make_pair(pegId, pegIssuer)] = 60 * COIN;
    }
    if (addConf != 0) {
        BOOST_REQUIRE(update_tally_map(confederate, bondId, addConf, BOND_RESERVE));
        g_peg_bond_tranches[std::make_pair(pegId, confederate)] = 60 * COIN;
    }
    sp.bond_total = 120 * COIN;
    BOOST_REQUIRE(pDbSpInfo->updateSP(pegId, sp, 80));
    // Ensure total supply is 100 COIN (currently 90 COIN at pegIssuer): move 40 to holder + grant 10 to holder
    BOOST_REQUIRE(update_tally_map(pegIssuer, pegId, -40 * COIN, BALANCE));
    BOOST_REQUIRE(update_tally_map(holder, pegId, 50 * COIN, BALANCE));
    BOOST_CHECK_EQUAL(runTx(holder, "", 80, CreatePayload_RedeemRequest(pegId, 50 * COIN)), 0);

    // Jump past 10*144 = 1440 blocks (epoch boundary 10 + 254*6 = 1534, age = 1454 > 1440)
    const int64_t holderBondPreStale = GetTokenBalance(holder, bondId, BALANCE);
    ProcessPegEpochSettlement(1534, settleHash);
    BOOST_CHECK_EQUAL(GetTokenBalance(holder, bondId, BALANCE) - holderBondPreStale, 50 * COIN);
    // Pro-rata tranche debit: each depositor went from 60 -> 35 COIN
    BOOST_CHECK_EQUAL(GetPegBondTranche(pegId, pegIssuer), 35 * COIN);
    BOOST_CHECK_EQUAL(GetPegBondTranche(pegId, confederate), 35 * COIN);
    BOOST_REQUIRE(pDbSpInfo->getSP(pegId, sp));
    BOOST_CHECK_EQUAL(sp.sunk_windfall_bond, 10 * COIN);
}

BOOST_AUTO_TEST_CASE(peg_parser_fuzz_and_multi_epoch_invariants)
{
    MutableConsensusParams().PEGGED_FEATURE_BLOCK = 1;
    std::mt19937_64 rng(0x50454746555A5A31ULL); // deterministic seed

    // 1. Parser fuzzing (§11.8): 2,100 random/truncated/oversized payloads across Types 54 and 57-62
    const std::string fuzzSender = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
    const uint16_t pegTypes[] = {
        MSC_TYPE_CREATE_PROPERTY_MANUAL,
        MSC_TYPE_BOND_DEPOSIT,
        MSC_TYPE_ISSUE_AGAINST_BOND,
        MSC_TYPE_REDEEM_REQUEST,
        MSC_TYPE_BOND_WITHDRAW,
        MSC_TYPE_PRICE_ATTESTATION,
        MSC_TYPE_ORACLE_SET_UPDATE,
    };
    int fuzzExecutions = 0;
    for (uint16_t txType : pegTypes) {
        for (int i = 0; i < 300; ++i) {
            const size_t bodyLen = static_cast<size_t>(rng() % 160);
            std::vector<unsigned char> payload(4 + bodyLen);
            const uint16_t ver = (txType == MSC_TYPE_CREATE_PROPERTY_MANUAL) ? static_cast<uint16_t>(rng() % 3) : static_cast<uint16_t>(rng() % 2);
            payload[0] = static_cast<unsigned char>((ver >> 8) & 0xFF);
            payload[1] = static_cast<unsigned char>(ver & 0xFF);
            payload[2] = static_cast<unsigned char>((txType >> 8) & 0xFF);
            payload[3] = static_cast<unsigned char>(txType & 0xFF);
            for (size_t j = 0; j < bodyLen; ++j) {
                payload[4 + j] = static_cast<unsigned char>(rng() & 0xFF);
            }
            (void)ExecTx(fuzzSender, payload, 10, static_cast<uint32_t>(i));
            ++fuzzExecutions;
        }
    }
    BOOST_CHECK_EQUAL(fuzzExecutions, 2100);

    // 2. Randomized 30-epoch Phase B state-machine invariant simulation
    mp_tally_map.clear();
    ClearPegRuntimeState();

    const std::string bondIssuer = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
    const std::string pegIssuer = "1Po1oWkD2LmodfkBYiAktwh76vkF93LKnh";
    const std::string dep2 = "1BitcoinEaterAddressDontSendf59kuE";
    const std::string holder1 = "17dQktcAmU4urXz7tGk2sbuiCPlWh3rPWd";
    const std::string holder2 = "12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX";
    const std::string oracle1 = "1HLoD9E4SDFFPDiYfNYnkBLQ85Y51J3Zb1";
    const std::string oracle2 = "1FvzCLoTPGANNjWoUo6jUGuAG3wg1w4YjR";
    const std::string oracle3 = "15ubicBBWFnvoZLT7GiU2qxjRaKJPdkDMG";
    const std::vector<std::string> allActors{bondIssuer, pegIssuer, dep2, holder1, holder2};
    const std::vector<std::string> oracles{oracle1, oracle2, oracle3};

    auto runTx = [&](const std::string& sender, const std::string& receiver, int block, std::vector<unsigned char> payload) -> int {
        uint256 txid = Hash(payload);
        CMPTransaction mptx;
        mptx.Set(sender, receiver, 0, txid, block, 0,
            payload.data(), static_cast<unsigned int>(payload.size()), OMNI_CLASS_C, 0);
        mptx.unlockLogic();
        return mptx.interpretPacket();
    };

    // Create fixed-supply bond property (10,000 BOND) and Phase B peg (epoch=3, buffer=12000, min_redeem=1 COIN, delay=3)
    BOOST_REQUIRE_EQUAL(runTx(bondIssuer, "", 5, CreatePayload_IssuanceFixed(1, 2, 0, "F", "B", "FUZZBOND", "", "", 10000 * COIN)), 0);
    const uint32_t bondId = pDbSpInfo->peekNextSPID(1) - 1;
    BOOST_REQUIRE_EQUAL(runTx(bondIssuer, pegIssuer, 6, CreatePayload_SimpleSend(bondId, 4000 * COIN)), 0);
    BOOST_REQUIRE_EQUAL(runTx(bondIssuer, dep2, 6, CreatePayload_SimpleSend(bondId, 4000 * COIN)), 0);

    BOOST_REQUIRE_EQUAL(runTx(pegIssuer, "", 8, CreatePayload_IssuancePegged(
        1, 2, 0, "F", "USD", "FUZZUSD", "", "",
        PEG_MODE_PHASE_B, bondId, 0, 0, 12000, 3, 1 * COIN, 3, 2, oracles)), 0);
    const uint32_t pegId = pDbSpInfo->peekNextSPID(1) - 1;

    // Seed initial bond & oracle price
    BOOST_REQUIRE_EQUAL(runTx(pegIssuer, "", 9, CreatePayload_BondDeposit(pegId, 500 * COIN)), 0);
    BOOST_REQUIRE_EQUAL(runTx(dep2, "", 9, CreatePayload_BondDeposit(pegId, 500 * COIN)), 0);
    BOOST_REQUIRE_EQUAL(runTx(oracle1, "", 9, CreatePayload_PriceAttestation(pegId, 1 * COIN, 0)), 0);
    BOOST_REQUIRE_EQUAL(runTx(oracle2, "", 9, CreatePayload_PriceAttestation(pegId, 1 * COIN, 0)), 0);

    auto checkInvariants = [&](int b) {
        CMPSPInfo::Entry sp;
        BOOST_REQUIRE(pDbSpInfo->getSP(pegId, sp));
        BOOST_CHECK_GE(sp.bond_total, 0);
        BOOST_CHECK_GE(sp.sunk_windfall_bond, 0);
        BOOST_CHECK_LE(sp.sunk_windfall_bond, sp.bond_total);
        BOOST_CHECK_GE(sp.rounding_dust_bound, 0);

        int64_t trancheSum = 0;
        for (const auto& kv : g_peg_bond_tranches) {
            if (kv.first.first == pegId) {
                BOOST_CHECK_GT(kv.second, 0);
                trancheSum += kv.second;
            }
        }
        BOOST_CHECK_EQUAL(trancheSum, sp.bond_total);

        int64_t bondReserveSum = 0;
        int64_t redeemReserveSum = 0;
        for (const auto& actor : allActors) {
            const int64_t bBal = GetTokenBalance(actor, bondId, BALANCE);
            const int64_t bRes = GetTokenBalance(actor, bondId, BOND_RESERVE);
            const int64_t pBal = GetTokenBalance(actor, pegId, BALANCE);
            const int64_t pRes = GetTokenBalance(actor, pegId, REDEEM_RESERVE);
            BOOST_CHECK_GE(bBal, 0);
            BOOST_CHECK_GE(bRes, 0);
            BOOST_CHECK_GE(pBal, 0);
            BOOST_CHECK_GE(pRes, 0);
            bondReserveSum += bRes;
            redeemReserveSum += pRes;
        }
        BOOST_CHECK_EQUAL(bondReserveSum, sp.bond_total);

        int64_t queueSum = 0;
        for (const auto& kv : g_peg_redeem_queue) {
            if (kv.first.property_id == pegId) {
                BOOST_CHECK_GT(kv.second, 0);
                queueSum += kv.second;
            }
        }
        BOOST_CHECK_EQUAL(queueSum, redeemReserveSum);
        (void)b;
    };

    const uint256 dummyHash = uint256S("000000000000000000000000000000000000000000000000000000000000f00d");
    uint64_t curPrice = 1 * COIN;

    for (int b = 10; b <= 99; ++b) {
        ProcessPegEpochSettlement(b, dummyHash);
        checkInvariants(b);

        // Execute 3 randomized actions per block
        for (int step = 0; step < 3; ++step) {
            const uint64_t op = rng() % 6;
            if (op == 0) {
                // Bond deposit
                const std::string& who = (rng() % 2 == 0) ? pegIssuer : dep2;
                const int64_t amt = static_cast<int64_t>((1 + (rng() % 50)) * COIN);
                (void)runTx(who, "", b, CreatePayload_BondDeposit(pegId, amt));
            } else if (op == 1) {
                // Issue against bond and distribute half to holders
                const int64_t amt = static_cast<int64_t>((1 + (rng() % 80)) * COIN);
                if (runTx(pegIssuer, "", b, CreatePayload_IssueAgainstBond(pegId, amt)) == 0) {
                    const std::string& dst = (rng() % 2 == 0) ? holder1 : holder2;
                    (void)runTx(pegIssuer, dst, b, CreatePayload_SimpleSend(pegId, amt / 2));
                }
            } else if (op == 2) {
                // Redeem request or cancel
                const std::string& who = (rng() % 2 == 0) ? holder1 : holder2;
                if (rng() % 4 == 0) {
                    (void)runTx(who, "", b, CreatePayload_RedeemRequest(pegId, 0));
                } else {
                    const int64_t bal = GetTokenBalance(who, pegId, BALANCE);
                    if (bal >= COIN) {
                        const int64_t req = std::min(bal, static_cast<int64_t>((1 + (rng() % 30)) * COIN));
                        (void)runTx(who, "", b, CreatePayload_RedeemRequest(pegId, req));
                    }
                }
            } else if (op == 3) {
                // Bond withdraw request / execute / cancel
                const std::string& who = (rng() % 2 == 0) ? pegIssuer : dep2;
                const uint8_t action = static_cast<uint8_t>(rng() % 3);
                const int64_t amt = (action == 0) ? static_cast<int64_t>((1 + (rng() % 40)) * COIN) : 0;
                (void)runTx(who, "", b, CreatePayload_BondWithdraw(pegId, amt, action));
            } else if (op == 4) {
                // Oracle attestation (volatile +/- 35% price walk)
                const int64_t pct = static_cast<int64_t>(65 + (rng() % 71)); // 65%..135%
                curPrice = std::max<uint64_t>(COIN / 10, (curPrice * static_cast<uint64_t>(pct)) / 100);
                curPrice = std::min<uint64_t>(10 * COIN, curPrice);
                (void)runTx(oracle1, "", b, CreatePayload_PriceAttestation(pegId, curPrice, 0));
                if (rng() % 3 != 0) {
                    (void)runTx(oracle2, "", b, CreatePayload_PriceAttestation(pegId, curPrice, 0));
                }
            } else {
                // Secondary holder transfer
                const int64_t bal = GetTokenBalance(holder1, pegId, BALANCE);
                if (bal >= COIN) {
                    (void)runTx(holder1, holder2, b, CreatePayload_SimpleSend(pegId, bal / 2));
                }
            }
            checkInvariants(b);
        }
    }
}

BOOST_AUTO_TEST_CASE(redteam_native_omni_bond_type70_self_bond_same_block_rule6_epoch_bound_and_runtime_hash)
{
    MutableConsensusParams().PEGGED_FEATURE_BLOCK = 10;
    const std::string bondIssuer = "1BondIssuerRT200000000000000000001";
    const std::string pegIssuer  = "1PegIssuerRT2000000000000000000002";
    const std::string oracle1    = "1OracleRT2000000000000000000000003";
    const std::string oracle2    = "1OracleRT2000000000000000000000004";

    auto runTxOnChain = [](const std::string& from, const std::string& to, int blk, int txIdx, std::vector<unsigned char> pkt) {
        const CBlockIndex* blkIdx = GetActiveChain()[blk];
        BOOST_REQUIRE(blkIdx != nullptr);
        uint256 h;
        h.SetNull();
        CMPTransaction tx;
        tx.Set(from, to, 0, h, blk, txIdx, pkt.data(), static_cast<unsigned int>(pkt.size()), OMNI_CLASS_C, 0);
        tx.SetBlockIndex(blkIdx);
        tx.unlockLogic();
        return tx.interpretPacket();
    };

    // 1. Native protocol OMNI (#1) MUST be accepted as an eligible bond property (implied_omni has fixed=false, manual=false)
    const uint256 omniPegTxid = uint256S("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    auto pOmniBond = CreatePayload_IssuancePegged(
        OMNI_PROPERTY_MSC, MSC_PROPERTY_TYPE_DIVISIBLE, 0, "Finance", "InKind", "BondedOMNI", "", "",
        PEG_MODE_PHASE_A, OMNI_PROPERTY_MSC, 1, 1, 0, 6, 1 * COIN, 5, 0, {});
    {
        CMPTransaction tx54;
        tx54.Set(pegIssuer, "", 0, omniPegTxid, 10, 1, pOmniBond.data(), static_cast<unsigned int>(pOmniBond.size()), OMNI_CLASS_C, 0);
        tx54.SetBlockIndex(GetActiveChain()[10]);
        tx54.unlockLogic();
        BOOST_CHECK_EQUAL(tx54.interpretPacket(), 0);
    }
    const uint32_t omniPegId = pDbSpInfo->findSPByTX(omniPegTxid);
    BOOST_REQUIRE_GT(omniPegId, 0u);
    BOOST_REQUIRE(update_tally_map(pegIssuer, OMNI_PROPERTY_MSC, 50 * COIN, BALANCE));
    BOOST_CHECK_EQUAL(runTxOnChain(pegIssuer, "", 10, 2, CreatePayload_BondDeposit(omniPegId, 20 * COIN)), 0);
    BOOST_CHECK_EQUAL(runTxOnChain(pegIssuer, "", 10, 3, CreatePayload_IssueAgainstBond(omniPegId, 20 * COIN)), 0);

    // 2. Phase B DOA parameter trap: epoch_blocks > PEG_DEFAULT_STALENESS_BLOCKS (144) MUST be rejected at parse time
    auto pEpoch200 = CreatePayload_IssuancePegged(
        OMNI_PROPERTY_MSC, MSC_PROPERTY_TYPE_DIVISIBLE, 0, "Cat", "Sub", "DoaStalePeg", "", "",
        PEG_MODE_PHASE_B, OMNI_PROPERTY_MSC, 0, 0, 12000, /*epochBlocks=*/200, 1 * COIN, 5, 2, {oracle1, oracle2});
    BOOST_CHECK_NE(runTxOnChain(pegIssuer, "", 11, 1, pEpoch200), 0);

    // 3. Same-block post-attestation dilution (Rule 6) & post-deposit Type 70 ChangeIssuer self-bonding (Rule 3)
    CMPSPInfo::Entry bondSp;
    bondSp.issuer = bondIssuer;
    bondSp.updateIssuer(12, 0, bondIssuer);
    bondSp.prop_type = MSC_PROPERTY_TYPE_DIVISIBLE;
    bondSp.name = "ManagedBondRT2";
    bondSp.manual = true;
    const uint32_t bondId = pDbSpInfo->putSP(OMNI_PROPERTY_MSC, bondSp, 12);
    BOOST_REQUIRE(update_tally_map(pegIssuer, bondId, 500 * COIN, BALANCE));

    CMPSPInfo::Entry pegSp;
    pegSp.issuer = pegIssuer;
    pegSp.updateIssuer(12, 0, pegIssuer);
    pegSp.prop_type = MSC_PROPERTY_TYPE_DIVISIBLE;
    pegSp.name = "Rule3And6PegUSD";
    pegSp.manual = true;
    pegSp.peg_flag = true;
    pegSp.peg_creation_block = 12;
    pegSp.peg_mode = PEG_MODE_PHASE_B;
    pegSp.bond_property = bondId;
    pegSp.coverage_buffer_bps = 12000;
    pegSp.epoch_blocks = 6;
    pegSp.min_redeem = 1 * COIN;
    pegSp.withdraw_delay_blocks = 5;
    pegSp.oracle_threshold = 2;
    pegSp.oracles = {oracle1, oracle2};
    const uint32_t pegId = pDbSpInfo->putSP(OMNI_PROPERTY_MSC, pegSp, 12);

    BOOST_REQUIRE_EQUAL(runTxOnChain(pegIssuer, "", 12, 1, CreatePayload_BondDeposit(pegId, 200 * COIN)), 0);
    // Block 18: oracle round completes FIRST (txIdx 1..2), then bondIssuer grants 500,000 COIN dilution in SAME block (txIdx 3)
    BOOST_REQUIRE_EQUAL(runTxOnChain(oracle1, "", 18, 1, CreatePayload_PriceAttestation(pegId, 1 * COIN, 0)), 0);
    BOOST_REQUIRE_EQUAL(runTxOnChain(oracle2, "", 18, 2, CreatePayload_PriceAttestation(pegId, 1 * COIN, 0)), 0);
    BOOST_REQUIRE_EQUAL(runTxOnChain(bondIssuer, bondIssuer, 18, 3, CreatePayload_Grant(bondId, 500000 * COIN, "")), 0);
    ProcessPegEpochSettlement(24);
    // Deposit at block 24 MUST NOT re-baseline against the same-block pre-grant attestation!
    BOOST_REQUIRE_EQUAL(runTxOnChain(pegIssuer, "", 24, 1, CreatePayload_BondDeposit(pegId, 1 * COIN)), 0);
    BOOST_CHECK_NE(runTxOnChain(pegIssuer, "", 24, 2, CreatePayload_IssueAgainstBond(pegId, 10 * COIN)), 0);

    // Fresh post-grant attestation in block 25 (> 18) promotes at block 36 -> re-baseline succeeds
    BOOST_REQUIRE_EQUAL(runTxOnChain(oracle1, "", 25, 1, CreatePayload_PriceAttestation(pegId, 1 * COIN, 0)), 0);
    BOOST_REQUIRE_EQUAL(runTxOnChain(oracle2, "", 25, 2, CreatePayload_PriceAttestation(pegId, 1 * COIN, 0)), 0);
    ProcessPegEpochSettlement(36);
    BOOST_REQUIRE_EQUAL(runTxOnChain(pegIssuer, "", 36, 1, CreatePayload_BondDeposit(pegId, 1 * COIN)), 0);
    BOOST_CHECK_EQUAL(runTxOnChain(pegIssuer, "", 36, 2, CreatePayload_IssueAgainstBond(pegId, 10 * COIN)), 0);

    // Now bondIssuer transfers bondId ownership to pegIssuer via Type 70 ChangeIssuer -> Type 58 MUST reject self-bonding!
    BOOST_REQUIRE_EQUAL(runTxOnChain(bondIssuer, pegIssuer, 37, 1, CreatePayload_ChangeIssuer(bondId)), 0);
    BOOST_CHECK_NE(runTxOnChain(pegIssuer, "", 37, 2, CreatePayload_IssueAgainstBond(pegId, 10 * COIN)), 0);

    // 4. GetConsensusHash Stage 7 MUST commit to runtime maps (g_peg_withdraw_queue) when FEATURE_PEGGED is active
    const uint256 chBefore = GetConsensusHash();
    g_peg_withdraw_queue[std::make_pair(pegId, pegIssuer)] = PegWithdrawRequest{25 * COIN, 90};
    const uint256 chAfter = GetConsensusHash();
    BOOST_CHECK(chBefore != chAfter);
}

BOOST_AUTO_TEST_SUITE_END()
