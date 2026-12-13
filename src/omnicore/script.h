#ifndef BITCOIN_OMNICORE_SCRIPT_H
#define BITCOIN_OMNICORE_SCRIPT_H

#include <string>
#include <vector>

class CScript;

#include <script/standard.h>

/** Determines the minimum output amount to be spent by an output. */
int64_t OmniGetDustThreshold(const CScript& scriptPubKey);

/** Identifies standard output types based on a scriptPubKey. */
bool GetOutputType(const CScript& scriptPubKey, TxoutType& whichTypeRet);

/** Extracts the pushed data as hex-encoded string from a script. */
bool GetScriptPushes(const CScript& script, std::vector<std::string>& vstrRet, bool fSkipFirst = false);

/**
 * Checks if a script matches the QSB bare script template.
 *
 * QSB scripts contain:
 * - A pinning section with the OP_OVER/OP_CHECKSIGVERIFY/hash-op/OP_SWAP/
 *   OP_CHECKSIGVERIFY opcode fingerprint (hash op: OP_RIPEMD160 or OP_SHA256)
 * - HORS hash commitments (20-byte pushes) following the pinning section
 * - Total size 5,000-10,000 bytes (Levy, "Quantum-Safe Bitcoin Transactions
 *   Without Softforks", Config A)
 *
 * @param scriptPubKey[in]    The script to check
 * @param commitmentsRet[out] Extracted HORS commitments (20-byte hashes)
 * @return True if the script matches the QSB template
 */
bool SolverQSB(const CScript& scriptPubKey, std::vector<std::vector<unsigned char>>& commitmentsRet);

/** Serializes HORS commitments for address derivation (Hash160). */
std::vector<unsigned char> SerializeHORSCommitments(const std::vector<std::vector<unsigned char>>& commitments);

/** Returns public keys or hashes from scriptPubKey, for standard transaction types. */
bool SafeSolver(const CScript& scriptPubKey, TxoutType& typeRet, std::vector<std::vector<unsigned char> >& vSolutionsRet);

/** Extracts an Omni consensus destination at height nBlock, gating full-script QSBHash on QSB_ID_V2_BLOCK. */
bool ExtractOmniDestination(const CScript& scriptPubKey, int nBlock, CTxDestination& addressRet);

/** Returns valid destination from Omni address. */
CTxDestination DecodeOmniDestination(const std::string& address);

/** Returns Omni address from valid destination. */
std::string EncodeOmniDestination(const CTxDestination& dest);

/** Returns Omni address if it's applicable. */
std::string TryEncodeOmniAddress(const std::string& address);

/** Returns original Bitcoin address. */
std::string TryDecodeOmniAddress(const std::string& address);

#endif // BITCOIN_OMNICORE_SCRIPT_H
