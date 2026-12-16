#ifndef BITCOIN_OMNICORE_EXODUSCROWDSALE_H
#define BITCOIN_OMNICORE_EXODUSCROWDSALE_H

#include <primitives/transaction.h>
#include <sync.h>
#include <uint256.h>

#include <cstdint>
#include <functional>
#include <optional>
#include <vector>

class CBlock;
class CBlockIndex;
class CChainIndex;

namespace mastercore
{
class CConsensusParams;

/** A single purchase of the initial Exodus crowdsale. */
struct ExodusParticipation
{
    uint256 txid;
    //! Output spent by the first input, whose owner is the sender
    COutPoint firstInput;
    int64_t amountInvested{0};
    int64_t amountGenerated{0};
    int block{0};
    int64_t blockTime{0};
};

/** The purchases of the initial Exodus crowdsale, and their totals. */
struct ExodusCrowdsaleData
{
    int64_t amountRaised{0};
    int64_t tokensIssued{0};
    //! In the order of the chain; only filled on request
    std::vector<ExodusParticipation> participations;
};

/**
 * Remembers the purchases of the initial Exodus crowdsale.
 *
 * The purchases are not stored anywhere, and are reconstructed by reading the
 * Exodus block range from disk. Each block is only read once: later calls
 * continue after the last block that was read. On mainnet the range ends with
 * LAST_EXODUS_BLOCK, so nothing is left to read after the first call. On other
 * networks the range has no end, and only new blocks are read.
 *
 * After a reorganization, only the purchases of the blocks, which are no longer
 * part of the chain, are dropped.
 *
 * This is only used to serve RPCs, and has no effect on consensus.
 */
class ExodusCrowdsaleCache
{
public:
    using BlockReader = std::function<bool(CBlock&, const CBlockIndex*)>;

    explicit ExodusCrowdsaleCache(BlockReader readBlock);

    /**
     * Returns the purchases up to the tip of the given chain.
     *
     * Concurrent callers wait for each other, instead of reading the same blocks.
     *
     * @param chain                 The chain to read the blocks from; its entries must outlive the cache
     * @param params                The parameters of the crowdsale
     * @param fWithParticipations   Whether to include the individual purchases
     * @return The purchases, or nothing, if a block can't be read
     */
    std::optional<ExodusCrowdsaleData> Get(const CChainIndex& chain, const CConsensusParams& params, bool fWithParticipations) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

private:
    const BlockReader m_readBlock;

    Mutex m_mutex;
    ExodusCrowdsaleData m_data GUARDED_BY(m_mutex);
    //! The last block that was read, or nullptr, if there is none
    const CBlockIndex* m_lastBlock GUARDED_BY(m_mutex){nullptr};

    void AddBlock(const CBlock& block, const CBlockIndex* pBlockIndex, const CConsensusParams& params) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void RewindToChain(const CChainIndex& chain, int firstBlock) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
};
}

#endif // BITCOIN_OMNICORE_EXODUSCROWDSALE_H
