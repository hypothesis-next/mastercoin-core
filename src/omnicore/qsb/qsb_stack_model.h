// Copyright (c) 2026 The Omni Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef OMNICORE_QSB_STACK_MODEL_H
#define OMNICORE_QSB_STACK_MODEL_H

#include <cstddef>
#include <cstdint>
#include <vector>

/**
 * QSBStackModel — C++ port of upstream `_StackModel` (pipeline/bitcoin_tx.py).
 *
 * The stack model is what makes every OP_ROLL position correct by
 * construction. The previous hand-derived formulas carried the off-by-one
 * class fixed upstream in PR#4 and, after PR#7, the cross-round drift
 * class as well: round 1 now ends in OP_CHECKMULTISIGVERIFY and leaves
 * no result on the stack, so round 2's depths depend on exactly what
 * round 1 leaves behind. Threading one shared model through the whole
 * script handles both.
 *
 * Tokens are opaque labels identified by (kind, round, index), matching
 * the upstream tuple tokens ('C',R,p) / ('D',R,p) / ('iv',R,i) etc.
 */
enum class TokenKind : uint8_t {
    COMMITMENT,     //!< ('C', R, p)  HORS commitment push
    DUMMY,          //!< ('D', R, p)  dummy signature push
    ZERO,           //!< ('zero', R)  CHECKMULTISIG off-by-one dummy
    SIGNONCE,       //!< ('signonce', R) round nonce signature
    WITNESS_KP,     //!< ('kp', R)    round key_puzzle witness token
    WITNESS_KN,     //!< ('kn', R)    round key_nonce witness token
    WITNESS_PUB,    //!< ('pub', R, j) round dummy pubkey witness token
    WITNESS_PRE,    //!< ('pre', R, j) round preimage witness token
    WITNESS_IDX,    //!< ('idx', R, j) round selection index witness token
    IV,             //!< ('iv', R, i) selected index value in flight
    SP,             //!< ('sp', R)    round sig_puzzle mid-state token
    CMS_M,          //!< ('M', R)     CHECKMULTISIG M-value push
    CMS_N,          //!< ('N', R)     CHECKMULTISIG N-value push
    CMS_RESULT,     //!< ('cms', R)   plain CHECKMULTISIG result
    PIN_KP,         //!< ('pin_kp',)  pinning key_puzzle witness token
    PIN_KN,         //!< ('pin_kn',)  pinning key_nonce witness token
};

struct StackToken {
    TokenKind kind;
    int round = -1;   //!< round index; unused tokens use -1
    int index = -1;   //!< slot index; unused tokens use -1

    StackToken(TokenKind kind_, int round_, int index_)
        : kind(kind_), round(round_), index(index_) {}

    bool operator==(const StackToken& other) const;
    bool operator!=(const StackToken& other) const { return !(*this == other); }
};

class QSBStackModel
{
public:
    //! Push a token onto the top of the modeled stack.
    void Push(const StackToken& token);

    //! Depth of a token currently on the stack; 0 = top.
    //! Aborts (assert) if the token is not on the stack — mirrors upstream
    //! KeyError, which is a programmer error, not a runtime condition.
    int Depth(const StackToken& token) const;

    //! Depth of the deepest remaining dummy of `round` (for OP_MIN sanitize).
    int DeepestDummy(int round) const;

    //! OP_ROLL semantics (count already popped): move the item at `depth`
    //! to the top.
    void Roll(int depth);

    //! Pop k items.
    void Pop(int k = 1);

    //! Number of modeled items.
    size_t Size() const;

private:
    std::vector<StackToken> m_stack; //!< bottom .. top
};

#endif // OMNICORE_QSB_STACK_MODEL_H
