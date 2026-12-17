# Security review checklist for contributors

Use this checklist when you open or review a pull request that touches funds, consensus, bridges, the shielded pool, HTLC/swap scripts, the reserve or indexer state.

The lessons below come from outside reviews by hypothesis-next (Alexis) on 16 Dec 2026 of four draft pull requests: #340 (shielded v3 settlement), #345 (reserve turnstile), and #353 and #368 (P2SH HTLC swap legs). Those reviews found bugs while the PRs were still drafts. Thank you, Alexis.

## 1. Attack tests

A PR in the areas above needs adversarial attack tests before it counts as reviewed. Each attack test tries a concrete attack and shows the code refusing it. Tests that only show the happy path are not enough.

## 2. Omni pitfalls

Reviewers and QA go through every item and record pass, fail or not applicable, with a short reason.

1. **Balances belong to addresses, not coins.** A per-coin timelock such as `OP_CSV` does not protect an address balance, because an older coin at the same address can satisfy the delay. Refund paths use an absolute deadline (`OP_CHECKLOCKTIMEVERIFY`).
2. **Destination address types.** On mainnet, Omni ignores witness outputs (SegWit and Taproot). Token destinations must be P2PKH or P2SH, checked by address type and network. Reject the Exodus address, the lock address and empty scripts.
3. **Reorgs and rollbacks.** Every credit, accepted anchor root or other state record rolls back together with the journal. If state is inconsistent after a rollback, fail closed.
4. **Replay and single use.** Deposits, bundles and signature leaves cannot be used twice.
5. **Nullifiers and seeds.** Nullifiers and PRF seeds are bound to the note, so choosing a new seed cannot spend the same note again.
6. **Anchors.** Anchors are checked against the real note tree or the roots the registry has accepted.
7. **Network binding.** The network (mainnet, testnet, signet, regtest) is bound into the data and compared.
8. **Untrusted counts.** Counts read from untrusted bytes are capped before any allocation.
9. **Crash consistency.** Reserve or record state before broadcast, and never release it on an error or a lost reply. Treat uncertain outcomes as spent.
10. **Bounds.** Check for overflow or wrap at boundary values such as `0xffff`, `i64::MAX`, zero amounts, property 0 and out-of-range amounts. Boundary tests use literal values, not the constant under test.
11. **Exact script encodings.** Script pushes use the exact encoding (`OP_FALSE` is the empty push, one `0x00` byte), and preimage sizes are pinned.
12. **Mutation check.** Remove or revert a critical increment or check and confirm that a test fails. If none fails, the tests do not cover it.

## 3. PR descriptions

Do not claim audit or red-team results in a PR description, for example "found Low findings only". You may say which tests exist and what they check.

## Status

This checklist describes a review process. It is not an audit, and following it does not mean the code is free of bugs.
