// Copyright (c) 2026 The Omni Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <omnicore/qsb/qsb_stack_model.h>

#include <stdexcept>

// ---------------------------------------------------------------------------
// QSBStackModel — mirrors upstream pipeline/bitcoin_tx.py _StackModel
// ---------------------------------------------------------------------------

void QSBStackModel::Push(const StackToken& token)
{
    m_stack.push_back(token);
}

int QSBStackModel::Depth(const StackToken& token) const
{
    // 0 = top; identical to upstream semantics.
    for (size_t k = m_stack.size(); k-- > 0;) {
        if (m_stack[k] == token) {
            return static_cast<int>(m_stack.size() - 1 - k);
        }
    }
    throw std::out_of_range("QSBStackModel::Depth: token not on stack");
}

int QSBStackModel::DeepestDummy(int round) const
{
    // Depth of the deepest remaining dummy of `round` (for OP_MIN sanitize).
    int best = -1;
    for (size_t k = m_stack.size(); k-- > 0;) {
        const StackToken& t = m_stack[k];
        if (t.kind == TokenKind::DUMMY && t.round == round) {
            int d = static_cast<int>(m_stack.size() - 1 - k);
            if (d > best) best = d;
        }
    }
    if (best < 0) {
        throw std::out_of_range("QSBStackModel::DeepestDummy: no dummy remaining");
    }
    return best;
}

void QSBStackModel::Roll(int depth)
{
    // OP_ROLL semantics (count already popped): move the item at `depth`
    // to the top.
    if (depth < 0 || depth >= static_cast<int>(m_stack.size())) {
        throw std::out_of_range("QSBStackModel::Roll: depth out of range");
    }
    size_t i = m_stack.size() - 1 - static_cast<size_t>(depth);
    StackToken token = m_stack[i];
    m_stack.erase(m_stack.begin() + static_cast<long>(i));
    m_stack.push_back(std::move(token));
}

void QSBStackModel::Pop(int k)
{
    if (k < 0 || static_cast<int>(m_stack.size()) < k) {
        throw std::out_of_range("QSBStackModel::Pop: stack underflow");
    }
    while (k-- > 0) {
        m_stack.pop_back();
    }
}

size_t QSBStackModel::Size() const
{
    return m_stack.size();
}

// ---------------------------------------------------------------------------
// Token equality
// ---------------------------------------------------------------------------

bool StackToken::operator==(const StackToken& other) const
{
    return kind == other.kind
        && round == other.round
        && index == other.index;
}
