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
#include <test/util/setup_common.h>
#include <uint256.h>
#include <validation.h>
#include <validationinterface.h>

#include <boost/test/unit_test.hpp>

#include <chrono>
#include <fstream>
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
        GetMainSignals().FlushBackgroundCallbacks();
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

BOOST_AUTO_TEST_SUITE_END()
