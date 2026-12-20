#ifndef BITCOIN_OMNICORE_CONSENSUSHASH_H
#define BITCOIN_OMNICORE_CONSENSUSHASH_H

#include <uint256.h>

namespace mastercore
{
/** Checks if a given block should be consensus hashed. */
bool ShouldConsensusHashBlock(int block);

/** Obtains a hash of all balances to use for consensus verification and checkpointing. */
uint256 GetConsensusHash();

/**
 * Obtains the snapshot state hash: like GetConsensusHash(), but every
 * stage commits to the complete persisted record it samples (full
 * smart-property entries, complete offer/accept/MetaDEx/crowdsale
 * records, peg reserves and state regardless of FEATURE_PEGGED, and
 * the globals record), so state restored from a snapshot cannot
 * diverge from replayed state in a way this hash cannot detect
 * (FAST-SYNC-STATE-SNAPSHOT.md section 3). This hash anchors snapshot
 * imports only; GetConsensusHash() keeps its legacy definition for
 * checkpoint verification and RPC compatibility.
 */
uint256 GetSnapshotStateHash();

/** Obtains a hash of the overall MetaDEx state (default) or a specific orderbook (supply a property ID). */
uint256 GetMetaDExHash(const uint32_t propertyId = 0);

/** Obtains a hash of the balances for a specific property. */
uint256 GetBalancesHash(const uint32_t hashPropertyId);

}

#endif // BITCOIN_OMNICORE_CONSENSUSHASH_H
