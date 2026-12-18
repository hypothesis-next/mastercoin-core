# Mastercoin Core Roadmap

A short, contributor-facing view of what is merged on `main` and what is
still planned. The detailed, sequenced plan — phases, gates, and rationale —
is [`doc/mastercoin/REVIVAL-ROADMAP.md`](doc/mastercoin/REVIVAL-ROADMAP.md);
the protocol specification is
[`doc/mastercoin/MASTERCOIN-SPEC.md`](doc/mastercoin/MASTERCOIN-SPEC.md).

Status as of 15 Dec 2026. "Shipped" below means **merged to `main`**. It does
not mean released or activated: **no GitHub release has been published yet**,
and new L1 consensus features stay parked at `NEVER_ACTIVATED_BLOCK` on
mainnet until a separate, explicit activation decision.

## Shipped (merged to `main`)

- **24.1 base and consensus compatibility work.** The block-999999
  activation placeholders were replaced with `NEVER_ACTIVATED_BLOCK`
  (#13), and `FEATURE_BETTING` and `FEATURE_FEES` are retired on mainnet
  (#125).
- **Phase 1 feature-gate disposition registry** (#124), checked by
  `contrib/mastercoin/tools/feature_gate_inventory.py`.
- **`std`-only Rust layers** under `rust/crates/`: wire codecs and offline
  transaction builder, RPC/ZMQ proxy, escrow, sponsor, issuer, indexer,
  desktop shell, MCP server, and mobile FFI core (#21, #81, #94, #157,
  #234, and follow-ups), verified against live `omnicored -regtest`.
- **Shielded layer (`mastercoin-shielded`)** pool and wallet servers,
  encrypted store, Tor transport, and PQ-safe subaddresses (#104, #112,
  #115, #201, and follow-ups).
- **Shielded constant-time hardening and network timing** (#263, closes
  #262), merged 14 Dec 2026.
- **Quantum-Safe Bitcoin (QSB) code and tooling** (#52, #108, #110, #126,
  #143, #150), gated at `NEVER_ACTIVATED_BLOCK` on mainnet.
- **Atomic swap engine (`mastercoin-swap`)** (#74, #76, #232), extended to
  shielded, L1 Omni, submarine, 2-party DEX, and LTC swap use cases
  (#285, merged 14 Dec 2026).
- **Protocol-level pegged currencies (`FEATURE_PEGGED`, issue #38)** C++
  implementation (#79, merged 15 Dec 2026), gated at
  `NEVER_ACTIVATED_BLOCK` on mainnet.
- **Design specifications** for reversible sends and rate-limited
  addresses (#95, merged 13 Dec 2026) — specifications only; not
  implemented.
- **Mastercoin v2 Protocol Specification**
  (`doc/mastercoin/MASTERCOIN-SPEC.md`, #218) and the RFC thread in
  GitHub Discussions.
- **Governance and maintainer records** (`GOVERNANCE.md`,
  `MAINTAINERS.md`, #296).
- **Guix reproducible-build hashes** recorded for the 24.1 line, with
  independent second-builder matches (#222, #254, #258, #264, #269).

## Planned / in progress

- **Stage 0 mainnet replay proof:** replay of `main` against `v0.12.0.1`
  to chain tip, publishing `omni_getcurrentconsensushash` checkpoints.
- **First public release:** not yet published.
- **Shielded layer audit and pilot:** external/adversarial cryptography
  and operator security audit, then a live testnet/signet multi-operator
  pilot, before any real-funds use.
- **QSB:** complete the pre-mainnet security and consensus audit
  remediation (issue #118) and the first on-chain QSB milestone (#65).
- **Authority rotation and `FEATURE_AMOUNTBOUNDS`**, prerequisites for
  later L1 activations.
- **Reversible sends and rate-limited addresses:** implementation of the
  #95 specifications.
- **L1 fee friction:** native SegWit, Taproot, and the 3× dust multiplier
  review; approved feature activations behind dated heights.
- **Atomic swaps acceptance run** (issue #30).
- **First private stablecoin issuer pilot.**
- **Standalone Rust L1 indexer** as the exit from the Bitcoin Core fork
  tax, once the Stage 0 oracle is published.
- **Starter issues** labeled
  [`good first issue`](https://github.com/mastercoin-MSC/mastercoin-core/labels/good%20first%20issue);
  see [`doc/mastercoin/FIRST-PR.md`](doc/mastercoin/FIRST-PR.md).

This project does not give financial advice or promote any token.
