# Cost model: what a Mastercoin transfer costs, and why

An asset transfer on Mastercoin costs the Bitcoin fee for one
compact transaction — in a quiet fee market a few hundred
satoshis, well under a cent to a few cents. The same transfer as
an ERC-20 token transfer on Ethereum L1 typically costs dollars:
a plain ERC-20 transfer is roughly 50–65k gas of metered
execution. Dollar figures in this note are illustrative at
typical fee conditions, not guarantees.

## The structural difference

Mastercoin consumes only Bitcoin block space. A transfer is a
Bitcoin transaction carrying a compact payload (a Class C simple
send is 172–257 vB in this repository's own fee model,
[FEES.md](FEES.md), generated from `contrib/mastercoin/size.py`).
Validation is local re-computation by every node from Bitcoin
transaction data: there is no gas-metered execution and no
on-chain state rent. The only scarce resource a transfer pays
for is block space, paid once, at Bitcoin's fee rate.

Ethereum L1 charges for block space *plus* execution *plus*
persistent state, per operation, in gas. That is the whole
difference: one fee for space, versus a meter running on
computation and storage.

## Caveats — part of the claim, not footnotes to it

- **Congestion narrows or erases the advantage.** Mastercoin
  inherits Bitcoin's fee market. In the 2023–24
  inscription-driven fee spikes, a single Bitcoin transaction
  could cost $10–30; at those levels a Mastercoin transfer is
  no cheaper than an Ethereum L1 transfer, and can be dearer.
  The advantage is structural, not guaranteed at every moment.
- **Ethereum L2s are cheaper still in quiet times** — but they
  settle on separate chains under bridges and sequencers.
  Mastercoin settles on Bitcoin itself, with no bridge
  custodian and no separate validator set. The comparison is
  price *and* trust bargain, not price alone.
- **The saving exists because the layer does less.**
  Mastercoin offers no general-purpose computation. Transfers,
  trades, distributions and pegs are deterministic parsing
  rules, not contracts executing on-chain. Anything that
  genuinely needs general computation cannot move here to save
  money; it was never the offer.
- **Chain fees are not the large part of the cost of moving
  value today.** The World Bank's measured average cost of
  sending $200 across borders is 6.36% (Q3 2025) — almost all
  of it intermediary rent, not chain fees. Mastercoin's chain
  cost is nearly negligible in calm markets; the expensive part
  it removes is the custodian in the middle.

## Relation to the rest of the design record

- [FEES.md](FEES.md) — measured vB sizes and satoshi fees per
  transaction type from `contrib/mastercoin/size.py`; the
  source of the sizes quoted above.
- Issue #70 — the value-proposition discussion this note
  supports.
- The same claim, with its evidence status tracked, is claim 13
  in `mastercoin-MSC/why-mastercoin-matters` (CLAIMS.md).
