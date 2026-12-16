/**
 * @file exoduscrowdsale.cpp
 *
 * This file contains the reconstruction of the initial Exodus crowdsale.
 */

#include <omnicore/exoduscrowdsale.h>

#include <omnicore/omnicore.h>
#include <omnicore/rules.h>
#include <omnicore/sp.h>
#include <omnicore/validationinterface.h>

#include <chain.h>
#include <primitives/block.h>
#include <script/standard.h>

#include <algorithm>
#include <utility>

namespace mastercore
{
ExodusCrowdsaleCache::ExodusCrowdsaleCache(BlockReader readBlock) : m_readBlock(std::move(readBlock))
{
}

void ExodusCrowdsaleCache::AddBlock(const CBlock& block, const CBlockIndex* pBlockIndex, const CConsensusParams& params)
{
    const int height = pBlockIndex->nHeight;
    const unsigned int blockTime = pBlockIndex->GetBlockTime();
    const CTxDestination crowdsaleDest = ExodusCrowdsaleAddress(height);

    for (const CTransactionRef& tx : block.vtx) {
        // mirror HandleExodusPurchase(): the first output paying the
        // Exodus crowdsale address determines the invested amount
        int64_t amountInvested = 0;
        for (const CTxOut& output : tx->vout) {
            CTxDestination dest;
            if (ExtractDestination(output.scriptPubKey, dest) && dest == crowdsaleDest) {
                amountInvested = output.nValue;
                break;
            }
        }
        if (amountInvested <= 0) {
            continue;
        }
        const int64_t amountGenerated = calculateExodusPurchase(amountInvested, blockTime, params);
        if (amountGenerated <= 0) {
            continue;
        }

        ExodusParticipation participation;
        participation.txid = tx->GetHash();
        if (!tx->vin.empty()) {
            participation.firstInput = tx->vin[0].prevout;
        }
        participation.amountInvested = amountInvested;
        participation.amountGenerated = amountGenerated;
        participation.block = height;
        participation.blockTime = blockTime;

        m_data.amountRaised += amountInvested;
        m_data.tokensIssued += amountGenerated;
        m_data.participations.push_back(std::move(participation));
    }

    m_lastBlock = pBlockIndex;
}

void ExodusCrowdsaleCache::RewindToChain(const CChainIndex& chain, int firstBlock)
{
    while (m_lastBlock && !chain.Contains(m_lastBlock)) {
        m_lastBlock = m_lastBlock->nHeight > firstBlock ? m_lastBlock->pprev : nullptr;
    }

    auto& participations = m_data.participations;
    while (!participations.empty() && (!m_lastBlock || participations.back().block > m_lastBlock->nHeight)) {
        m_data.amountRaised -= participations.back().amountInvested;
        m_data.tokensIssued -= participations.back().amountGenerated;
        participations.pop_back();
    }
}

std::optional<ExodusCrowdsaleData> ExodusCrowdsaleCache::Get(const CChainIndex& chain, const CConsensusParams& params, bool fWithParticipations)
{
    LOCK(m_mutex);

    const int firstBlock = std::max(params.GENESIS_BLOCK, 0);
    const int lastBlock = std::min(params.LAST_EXODUS_BLOCK, chain.Height());

    while (true) {
        // the chain may also change while blocks are read
        RewindToChain(chain, firstBlock);

        const int height = m_lastBlock ? m_lastBlock->nHeight + 1 : firstBlock;
        if (height > lastBlock) {
            break;
        }
        const CBlockIndex* pBlockIndex = chain[height];
        if (!pBlockIndex) {
            break;
        }
        if (m_lastBlock && pBlockIndex->pprev != m_lastBlock) {
            continue; // the chain just changed, so rewind first
        }
        CBlock block;
        if (!m_readBlock(block, pBlockIndex)) {
            return std::nullopt;
        }
        AddBlock(block, pBlockIndex, params);
    }

    if (fWithParticipations) {
        return m_data;
    }

    ExodusCrowdsaleData totals;
    totals.amountRaised = m_data.amountRaised;
    totals.tokensIssued = m_data.tokensIssued;
    return totals;
}
}
