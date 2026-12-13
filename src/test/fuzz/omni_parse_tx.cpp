// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <coins.h>
#include <consensus/tx_check.h>
#include <consensus/validation.h>
#include <dbwrapper.h>
#include <omnicore/coinscache.h>
#include <omnicore/dbtransaction.h>
#include <omnicore/omnicore.h>
#include <omnicore/parsing.h>
#include <omnicore/tx.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <streams.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <txdb.h>
#include <util/system.h>
#include <version.h>

#include <cstdint>
#include <ios>
#include <memory>
#include <string>
#include <vector>
#ifdef WIN32
#include <process.h>
#else
#include <unistd.h>
#endif

namespace {
std::unique_ptr<CCoinsViewDB> g_fuzz_coins_db;

void initialize_omni_parse_tx()
{
    SelectParams(CBaseChainParams::REGTEST);

    // Initialize Omni's fallback coin/tx caches once in a per-PID temp directory
    // so parallel libFuzzer workers (-jobs=N) never collide on LevelDB LOCK files.
#ifdef WIN32
    const auto pid = static_cast<long>(_getpid());
#else
    const auto pid = static_cast<long>(getpid());
#endif
    static const fs::path fuzz_dir =
        fs::PathFromString("/tmp/mastercoin_fuzz_omni_parse_tx_" + std::to_string(pid));
    fs::create_directories(fuzz_dir);

    g_fuzz_coins_db = std::make_unique<CCoinsViewDB>(
        fuzz_dir / "chainstate", /*nCacheSize=*/1 << 20, /*fMemory=*/true, /*fWipe=*/true);

    if (!mastercore::pDbTransaction) {
        mastercore::pDbTransaction = new COmniTransactionDB(fuzz_dir / "Omni_TXDB", /*fWipe=*/true);
    }
    if (!mastercore::pCoinsCache) {
        mastercore::pCoinsCache =
            new COmniCoinsCache(*g_fuzz_coins_db, fuzz_dir / "OMNI_coinscache", /*fWipe=*/true);
    }
}
} // namespace

FUZZ_TARGET_INIT(omni_parse_tx, initialize_omni_parse_tx)
{
    FuzzedDataProvider fdp{buffer.data(), buffer.size()};

    const int block_height = fdp.ConsumeIntegralInRange<int>(0, 1000000);
    const unsigned int tx_idx = fdp.ConsumeIntegralInRange<unsigned int>(0, 10000);
    const unsigned int block_time = fdp.ConsumeIntegral<unsigned int>();
    const bool populate_coins = fdp.ConsumeBool();

    const std::vector<unsigned char> tx_bytes = fdp.ConsumeRemainingBytes<unsigned char>();
    CDataStream ds(tx_bytes, SER_NETWORK, INIT_PROTO_VERSION);
    CMutableTransaction mtx;
    try {
        ds >> mtx;
    } catch (const std::ios_base::failure&) {
        return;
    }

    const CTransaction tx(mtx);
    TxValidationState tx_state;
    if (!CheckTransaction(tx, tx_state)) {
        return;
    }

    CCoinsView dummy_base;
    CCoinsViewCache view(&dummy_base);
    if (populate_coins && tx.vin.size() <= 64) {
        static const unsigned char kDefaultP2PKH[25] = {
            0x76, 0xa9, 0x14,
            0x94, 0x6c, 0xb2, 0xe0, 0x80, 0x75, 0xbc, 0xba, 0xf1, 0x57,
            0xe4, 0x7b, 0xcb, 0x67, 0xeb, 0x2b, 0x23, 0x39, 0xd2, 0x42,
            0x88, 0xac
        };
        const CScript prev_spk(kDefaultP2PKH, kDefaultP2PKH + sizeof(kDefaultP2PKH));
        for (const auto& txin : tx.vin) {
            if (!view.HaveCoin(txin.prevout)) {
                Coin coin(CTxOut(100000, prev_spk), 1, false);
                view.AddCoin(txin.prevout, std::move(coin), false);
            }
        }
    }

    CMPTransaction mptx;
    const int rc = ParseTransaction(view, tx, block_height, tx_idx, mptx, block_time);
    if (rc == 0) {
        (void)mptx.interpret_Transaction();
        (void)mptx.getSender();
        (void)mptx.getReceiver();
        (void)mptx.getEncodingClass();
    }
}
