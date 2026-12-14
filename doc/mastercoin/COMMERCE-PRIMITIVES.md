# Commerce primitives: protocol escrow and reversible sends

**Status:** design spec sketch only — no implementation, no activation
decision, no code in this document's change. Decisions marked **OPEN**
are Antony's.
**Job:** 20261211-2230-muse-mastercoin-commerce-primitives-spec
**Date:** 2026-12-11
**Base:** branch `maintained` @ `19d903c0f`
**Companion:** [WHITEPAPER-AUDIT.md](WHITEPAPER-AUDIT.md) — this sketch
fills two of its MISSING rows: §9 distributed e-commerce (spec types
60–63, no enum entries, no interpreters, no consensus rows, no RPC) and
§2 savings / reversible sends (types 10/11 exist only as enum names
`MSC_TYPE_SAVINGS_MARK = 10` and `MSC_TYPE_SAVINGS_COMPROMISED = 11` in
`src/omnicore/omnicore.h:60-61`, display strings in
`src/omnicore/tx.cpp:51-52`, and nothing else).

## Grounding in the actual tree

Every mechanism below is stated against what the maintained tree
already does, not against a generic layered protocol:

1. **Omni balances are per-address.** Token balance is keyed by address
   (`GetTokenBalance(address, propertyId, ...)` in
   `src/omnicore/dex.cpp`, used for seller/reserve balances; the
   consensus hash in `src/omnicore/consensushash.cpp` is over
   per-address balance records). A Bitcoin multisig address is an
   address like any other for this purpose: property tokens sent to it
   are held by it, and a spend *from* it is an ordinary Omni send whose
   sender is that address. This is the fact the whole escrow design
   rests on — escrow does not need a new balance model.
2. **Multisig spends of Omni tokens already work at the Bitcoin
   layer.** P2SH has been standard in this tree since
   `SCRIPTHASH_BLOCK` (`src/omnicore/rules.cpp`, cited in DESIGN.md),
   the RPC payload help in `src/omnicore/rpctx.cpp` explicitly handles
   a "multisig redeem key" for Class B encoding, and
   PRIVACY-FOUNDATION.md records a measured 2-of-3 P2SH multisig
   Omni Class C Type-0 SimpleSend at ~400–401 vB on regtest. Escrow's
   happy path is therefore buildable from *existing* transaction types
   (Simple Send, type 0) plus Bitcoin multisig — no new interpreter is
   required for the convention variant in §1.6.
3. **There is no covenant or freeze-by-script in current Omni.**
   DESIGN.md states it plainly: "There is no covenant in current Omni
   that freezes a balance without a key that can spend." Any timeout,
   clawback, or expiry that must be *enforced against a key holder*
   therefore needs either a pre-signed Bitcoin transaction (the
   `nLockTime` refund pattern DESIGN.md already uses for bridge
   deposits) or a new consensus transaction type. The spec keeps those
   two enforcement levels separate throughout and never implies a
   wallet convention gives consensus guarantees.
4. **Feature activation is the established gate for new consensus
   behaviour.** New types enter through the consensus table in
   `src/omnicore/rules.cpp` (type, version, allow-0 flag, activation
   block; `rules.cpp:39-43,80`), with activation heights per network
   and the sentinel
   `NEVER_ACTIVATED_BLOCK = std::numeric_limits<int>::max()`
   (`rules.cpp:221-222`). Notice bounds are
   `MIN_ACTIVATION_BLOCKS = 2048` (~2 weeks) to
   `MAX_ACTIVATION_BLOCKS = 12288` (~12 weeks) (`rules.cpp:235-237`).
   The discipline this tree already follows — e.g. bets (type 40) sit
   at `MSC_BET_BLOCK = NEVER_ACTIVATED_BLOCK` on mainnet, testnet
   *and* regtest (`rules.cpp:257,307,358`) until there is something to
   activate — applies to any new type proposed here: reserve the slot,
   ship at `NEVER_ACTIVATED_BLOCK`, activate only by a separate,
   explicit decision. Nothing in this sketch proposes an activation
   height.
5. **The registry slots named by the old spec are partly free, partly
   taken.** Savings types 10/11 already have enum entries (above).
   E-commerce types 60–63 have *no* enum entries in `omnicore.h`
   (WHITEPAPER-AUDIT §9) — a protocol variant would add them there
   first. Neither fact is a decision to use those numbers; it is the
   starting state a decision would act on.

---

## 1. Protocol escrow

> *"Routine escrow mechanisms could easily be implemented to protect buyers."*
> — Satoshi Nakamoto, *Bitcoin: A Peer-to-Peer Electronic Cash System* (§1, Introduction)

### 1.1 Roles and shape

Three key holders: **buyer**, **seller**, and **escrow agent** (a third
party both counterparties chose *for this trade*). Funds sit at a
**2-of-3 multisig address** created for the trade. The Omni asset
(MSC itself, or any property token) is sent to that address by an
ordinary Simple Send; from that moment the asset is held by the
address, spendable only by two of the three keys (grounding §1–2).

The defining property, in Antony's formulation: in the happy path the
agent never acts and may never even know the trade existed beyond
being named as a key holder at setup.

### 1.2 Happy path (2-of-3)

1. Buyer and seller agree terms off-protocol (price, property, amount,
   delivery, the agent's identity and fee — §1.5).
2. The three public keys form a 2-of-3 multisig address for this trade.
3. Buyer sends the asset to the escrow address (ordinary Omni send).
   Seller can verify the funded escrow on-chain before shipping /
   delivering: the balance at that address is public Omni state.
4. On delivery, buyer + seller co-sign a spend from the escrow address
   to the seller (minus any agreed agent fee, §1.5). **The agent's key
   is not used, the agent does not sign, and no protocol message names
   the agent.** Settlement is indistinguishable from any other
   two-party multisig spend.

### 1.3 Dispute path

If buyer and seller disagree (non-delivery, wrong goods, non-payment
of an agreed remainder), either party presents evidence to the agent
off-chain. The agent's key becomes the second signature:

- agent + seller sign → funds release to the seller;
- agent + buyer sign → funds refund to the buyer;
- a split is expressible as two spends (or one spend with two
  reference outputs) in the proportions the agent rules.

The agent decides; the agent cannot steal: one key of three is never
sufficient to move the funds, and the agent alone cannot redirect
them to itself except for a fee output the counterparties' co-signed
release includes (§1.5).

### 1.4 Panel variant (3-of-5) for high-value trades

For trades where a single agent is too much trust or too single a
point of failure: buyer, seller, and **three agents**, 3-of-5.

- Happy path unchanged in spirit: buyer + seller + any one agent, or
  buyer + seller plus a pre-agreed standing instruction — note the
  honest difference from 2-of-3: buyer+seller alone are *not* a quorum
  in 3-of-5, so the pure "agent never acts" property weakens unless
  the panel pre-signs or one agent is a passive co-signer. **This
  tradeoff is stated, not hidden:** 3-of-5 buys dispute robustness
  (any two agents can form the deciding quorum with one counterparty)
  at the cost of needing a third signature to settle.
- Dispute: the deciding quorum is one counterparty + two agents, so a
  single captured or bribed agent cannot decide alone.
- Cost: larger redeem script / witness, more coordination, more keys
  to lose. Recommended only above a value threshold the *parties*
  choose; the protocol sketch sets no threshold.

### 1.5 Agent compensation and bonding

- **Fee at release:** the release spend includes a small output of the
  escrowed asset (or a separate agreed payment) to the agent. In the
  happy path this is the price of the agent's availability, paid only
  because buyer+seller include it when they co-sign; a design
  sub-question is whether the fee should be *pre-committed* at funding
  time (amount and agent address fixed in the trade record, so the
  release cannot silently omit it) or left to the release spend.
  Pre-commitment is enforceable only in the protocol variant (§1.6);
  in the convention variant it is a term of the parties' agreement.
- **Optional bonding:** an agent may post a bond — itself an Omni
  asset held at a separate multisig or a publicly visible address —
  as a reputational/economic signal. Current Omni has no slashing
  (grounding §3: no covenant, and DESIGN.md notes of a bridge bond
  that "current consensus will not slash it"), so a bond in the
  convention variant is a *signal and a hostage to reputation*, not a
  protocol-guaranteed penalty. Claiming otherwise in wallet UI would
  be dishonest and this sketch forbids it.
- **OG-underwritten bonding & WoT separation:** when the bond is
  posted in fixed-supply `MSC` (`#1`), early-stage supply scarcity
  creates a natural anti-Sybil bootstrap — new agents either acquire
  `MSC` OTC from existing holders or are **co-bonded / underwritten**
  by a holder who locks `MSC` alongside a signed `WotAttestation`
  (`AttestationKind::Vouch`) endorsing the agent's `AgentCard` /
  `IdentityCard` (§1.7), putting their own non-freezable stake behind
  the agent. To prevent 0-`MSC` whale-address spoofing and 1-to-`N`
  underwriter double-counting, wallets MUST NOT credit a self-asserted
  `bond_address` balance toward `max_trade ≤ α · bond` unless backed
  by a cryptographic bond-ownership / delegation signature from the
  key(s) controlling `bond_address` committing to the agent's
  `subject_pubkey`, with either a dedicated 1-to-1 `bond_address` per
  agent or explicit allocation shares (`∑ share_i ≤ 100%`). Because
  `MSC` is a fungible bearer asset once transferred, holding `MSC`
  alone does **not** constitute an ongoing Web of Trust; wallets must
  pair verified bond checks with explicit cryptographic WoT
  attestations, trade-receipt history, and conservative bond caps
  (§1.7), and must never treat OG provenance as protocol-enforced
  slashing or a permissioned gate on becoming an agent.
- An agent who is never called on earns the release fee for standing
  ready; an agent who is called on earns it for deciding. Fee sizing
  is a market matter, not specified here.

### 1.6 Timeout and dead-agent recovery

A vanished agent must not brick funds. In 2-of-3, a vanished agent
alone does **not** brick anything: buyer+seller still form a quorum.
Bricking requires agent-vanished *plus* a counterparty who also
vanishes or refuses — then no quorum exists and, without a timeout
mechanism, the funds are stuck permanently. Mechanisms, in increasing
strength:

1. **Pre-signed `nLockTime` refund (convention variant, available
   today).** At funding time, before the buyer's send is broadcast,
   buyer+seller (or buyer+agent) pre-sign a spend of the escrow
   output back to the buyer with a Bitcoin `nLockTime` at the agreed
   deadline — the same pattern DESIGN.md specifies for bridge
   deposits. If the trade has not settled by the deadline, the buyer
   broadcasts the refund. Limits, stated honestly: it returns funds
   to the *buyer* only (it is a failure refund, not a settlement), it
   must be negotiated before funding, and replacing it mid-trade
   requires the same quorum it protects against losing.
2. **Long-stop panel fallback:** in the 3-of-5 variant, loss of any
   one (or two) agents still leaves a quorum — redundancy instead of
   timeout.
3. **Protocol-enforced timeout (protocol variant only):** a consensus
   escrow type could make an un-settled escrow refundable by the
   funder after block `N` as a *consensus rule*, needing no pre-signed
   transaction and no cooperation. This is the strongest recovery and
   the one only a new transaction type can give (grounding §3).

### 1.7 Agent discovery and reputation — POSITION ADOPTED (12 Dec 2026)

The earlier draft of this section proposed no answer. The position
below is adopted, from a design review by Gemini (gemini-4-carbon,
12 Dec 2026, posted on issue #70) accepted by the maintainer, with one
maintainer caveat folded in.

**Why on-chain history cannot carry reputation.** Three independent
reasons, any one of which is sufficient:

1. **Dispute counting is inverted.** Only dispute releases are visible
   as agent actions, and happy-path settlements are deliberately
   indistinguishable (§1.2), so an on-chain score built on agent
   signatures rewards agents who attract disputes and penalizes quiet,
   well-chosen ones.
2. **Happy-path counting is wash-tradable.** Nothing stops a user from
   self-funding a 2-of-3 in which they are buyer, seller *and* agent
   and co-signing happy-path releases to themselves — roughly 1,620 sat
   of dust plus fees per fake escrow — farming an arbitrary "500 clean
   settlements" record.
3. **Ruling quality is invisible on-chain.** A dispute spend shows who
   was paid, never whether the ruling was fair. A bribed agent and a
   dishonest counterparty stealing from an honest one is byte-for-byte
   indistinguishable from a legitimate refund.

**The adopted position.**

- **Reputation and scoring live in marketplaces** (and communities —
  §1.8): they hold the listing context, counterparty identity, and
  appeal history needed to judge fairness, which the chain structurally
  cannot. This fits the community-first shape of the revival: a
  stablecoin issuer or trade guild curates its own arbiter set.
- **Nothing in consensus.** No reputation state, no scoring rule, no
  agent registry in the protocol.
- **A light convention, for portability only:** a minimal agent-card
  format (pubkey, fee schedule, optional bond address per §1.5) and
  counterparty-signed receipts referencing a settled escrow `txid`, so
  wallets can consume multiple competing marketplace directories
  instead of being locked to one. The convention is an off-chain data
  format, not a chain feature: **zero on-chain AnyData (type 200)
  directory ads or rating transactions** — no agent advertises, and no
  counterparty rates, on L1. The convention defines the format, not
  the trust.

**Maintainer caveat — receipts prove participation, not satisfaction.**
A signed receipt shows a trade settled with that agent involved; it
does not show the counterparty left satisfied, and receipts are
wash-farmable by exactly the attack in point 2 above. The mitigation is
therefore load-bearing and must be specified as such in any directory
implementation: rank by *sunk-cost, max-flow graph weighting* — weight
each counterparty relationship by its non-refunded net economic cost
(venue fees actually paid or burned, not value recycled), take the
max-flow from trusted seed accounts through distinct counterparties,
and collapse repeated A↔B loops to a single unit of weight — together
with key age and the §1.5 bond as a reputational hostage. Never rank
by raw trade counts or volume: wash-farming a raw count costs ~$0.80
a trade, while sunk-cost weighting raises the cost of farming toward
parity with the theft it is meant to enable.

**Bounding the marketplace failure modes.** The known attacks on this
design are reputation-harvesting exit scams (farm standing cheaply,
steal one trade worth more than the farming cost) and marketplace
capture (a directory listing only agents it secretly controls). The
bounds: a **bond-cap rule** — wallets and marketplaces warn or block
when a single trade (or an agent's concurrent open escrows) exceeds
`max_trade ≤ α · bond`, where `bond` is the agent's unencumbered,
publicly verifiable L1 bond (§1.5) and `α ≤ 0.25–0.5`, so a rug can
never pay more than a fraction of the capital the agent must put at
risk to attempt it; value-tiered 3-of-5 panels (§1.4) above that cap —
or whenever buyer and seller come from different marketplaces —
chosen by **split-pick**: the buyer picks one agent, the seller picks
one, and the third is picked jointly by the two or by directory
intersection, so a Sybil counterparty and its colluding agent hold
only 2 of 5 keys and cannot execute an exit scam alone; and
wallet-overridable agent selection via the agent-card convention, so
a captured directory can be routed around. These bounds
reduce the risk; they do not eliminate it, and wallet UI must not claim
otherwise (the §1.5 honesty rule applies here too).

### 1.8 Composition with listings: the decentralized marketplace

The old spec's types 60–63 were List / Initiate Purchase / Respond /
Release-and-Feedback (WHITEPAPER-AUDIT §9). Composed with escrow:

1. **Listing:** seller publishes a listing (in the convention variant:
   an off-chain or AnyData-carried advertisement naming property,
   amount, price, and the seller's proposed agent or agent panel).
2. **Purchase:** buyer accepts; the parties instantiate §1.2 — the
   listing's terms become the escrow's terms. Funding the escrow
   address *is* the purchase commitment; no separate purchase
   transaction is strictly needed in the convention variant.
3. **Settlement / dispute:** §1.2 / §1.3.
4. **Feedback:** after release, either party may publish feedback bound
   to the trade (in the convention variant, again a data publication,
   with the same unverifiability caveats as §1.7).

The marketplace is thus, in the convention variant, listings +
escrowed settlement with no new consensus at all; in the protocol
variant, types 60–63 (or a smaller set) would make listings and the
purchase handshake first-class, indexable protocol state instead of
payload conventions.

### 1.9 THE FORK — presented, not decided — **OPEN (Antony)**

| | A. New protocol transaction type(s) | B. Wallet-level multisig convention |
|---|---|---|
| Mechanism | New escrow type(s) in `omnicore.h` / `tx.cpp` with a consensus row in `rules.cpp`, held at `NEVER_ACTIVATED_BLOCK` until a separate activation decision (grounding §4) | Existing Simple Send to a 2-of-3 / 3-of-5 address; wallets construct, track and present the escrow; pre-signed `nLockTime` refund for timeout |
| Timeouts | Consensus-enforceable (§1.6.3) | Only the pre-signed refund (§1.6.1); buyer-refund only |
| Wallet support | Standard: every conforming wallet/node interprets escrow state identically | Each wallet implements the convention; interoperability is by agreement and testing, not consensus |
| Fee pre-commitment | Can be a consensus term of the escrow (§1.5) | Agreement only |
| Cost | Consensus change: interpreter, consensus-hash impact, functional tests, the 2048–12288-block activation notice discipline, and the risk that a reserved type sits never-activated indefinitely (the bets precedent, type 40) | No consensus change; ships as wallet software immediately; no activation campaign |
| Guarantees | Strongest available on this ledger | Exactly Bitcoin multisig's guarantees — which cover the happy and dispute paths fully, and the dead-agent-plus-dead-counterparty case only via the pre-signed refund |
| Failure mode | Activation/consensus risk | Fragmentation: two wallets disagreeing about what "an escrow" is |

A hybrid sequencing (convention now, protocol type later if usage
justifies it) is possible and is also **not** decided here.

---

## 2. Reversible sends

### 2.1 State machine

A reversible send of property `P`, amount `A`, sender `S`, recipient
`R`, created at block `h`, with window `W` blocks:

```
PENDING_REVERSIBLE  (blocks h .. h+W-1)
   ├─ sender clawback (§2.2) ──────────────► REVERSED (funds back to S)
   ├─ recipient explicit acceptance (§2.3) ► FINAL
   └─ block h+W reached ───────────────────► FINAL
```

While `PENDING_REVERSIBLE`, the amount is **not** part of `R`'s
spendable balance and **not** part of `S`'s spendable balance; it is a
distinct, visible pending balance. Any design that lets either side
spend it early, or that hides the state, is out of spec (§2.4).

This fills WHITEPAPER-AUDIT §2: the whitepaper's savings/guardian idea
(types 10/11) was a *marked address* whose sends a guardian could
reverse after a compromise notice; the primitive here is the more
general per-send version Antony specified — a send that is reversible
for a window — and §2.6's fork includes who holds reversal rights,
which is where the guardian variant re-enters.

### 2.2 Clawback inside the window

The sender may reverse the send at any block in `[h, h+W)`:

- Effect: the pending amount returns to `S`; `R` was never credited
  spendably, so no spend by `R` needs unwinding — this is why the
  pending state, not a post-hoc debit, is the only sound shape.
- Reasons are the sender's (non-delivery, wrong address, wrong amount,
  compromised key — the type-11 "savings compromised" case is exactly
  a clawback justified by compromise). The protocol cannot adjudicate
  reasons; wallets must not pretend it can.
- Abuse is symmetric and must be said plainly: a sender can claw back
  a *legitimate* payment inside the window. A reversible send is
  therefore **not payment** until it is FINAL. Any seller who ships
  against a `PENDING_REVERSIBLE` send is extending unsecured credit
  for the remainder of the window. §1 escrow, not §2, is the tool for
  counterparties who do not trust each other; §2 is the tool for
  mistakes and compromise between parties who do.

### 2.3 Finalization

Whichever comes first:

- **Expiry:** at block `h+W` the pending amount becomes `R`'s ordinary
  balance, automatically, with no transaction by either party (in the
  protocol variant this is a consensus state transition at the block
  boundary, in the same way activation heights take effect at a block).
- **Explicit acceptance:** `R` publishes acceptance, finalizing
  immediately — the recipient who has verified delivery (or who knows
  and trusts the sender) need not wait out the window. Acceptance must
  be `R`'s act alone, must be irrevocable, and must be impossible for
  `S` to forge or coerce at the protocol level (coercion off-protocol
  is out of scope and unstated guarantees about it are forbidden).

### 2.4 Honest wallet display — a hard requirement, not a nicety

- An incoming reversible send is displayed as
  **"reversible until block N"** (and an estimated wall-clock time
  derived from `N`, labelled as an estimate), never as a received
  balance.
- It is excluded from the spendable balance everywhere the wallet
  shows one, and shown in a separate pending line.
- An outgoing reversible send is displayed as reversible, with the
  clawback action available, until it is FINAL or REVERSED.
- A wallet that displays a pending send as final is misrepresenting
  the protocol state; conformance language for this belongs in any
  implementation spec that follows this sketch.

### 2.5 Composition with escrow release

An escrow release (§1.2/§1.3) is itself a send, and for high-value
trades it can be a **reversible** send:

1. Quorum signs the release from the escrow address to the seller,
   structured as a reversible send with window `W`.
2. During `W`, the *escrow quorum* (not the buyer alone — the buyer
   already spent their authority in the release) holds the reversal
   right defined in §2.6's fork; practically, reversal requires the
   same 2-of-3 quorum that released.
3. At expiry or the seller's acceptance, the release is FINAL.

Why: it gives a short correction window for a release made on a
mistaken or coerced instruction, without re-opening the trade. Why
not always: it delays the seller's finality by `W` blocks, so it is
an opt-in term of the trade, stated at funding time — never a
surprise applied at release time.

### 2.6 THE FORKS — presented, not decided — **OPEN (Antony)**

**Fork 2a — mechanism.** As in §1.9, with a sharper edge: a
*wallet-convention* reversible send cannot be built from existing
types at all in the general case, because current Omni has no
pending-balance state and no covenant (grounding §3) — the only
convention-shaped approximation is "send to a 2-of-3 multisig of
sender, recipient, and a third key, releasable after a pre-signed
`nLockTime` path", which is §1 escrow wearing §2's clothes, with the
third key holder able to act during the window. The honest statement
of the fork is therefore: **protocol type with true pending state, or
escrow-shaped approximation, or nothing.** A new type would most
naturally be a new send variant (a new type number, or a version of
Simple Send) with its own `rules.cpp` row at
`NEVER_ACTIVATED_BLOCK`, plus — if the savings-mark model is preferred
— finally giving types 10/11 interpreters. Window length then lives
in the transaction (sender-chosen within consensus bounds) or is a
consensus constant; see Fork 2b.

**Fork 2b — window length.** Candidates, none chosen: a short window
(~6 blocks, ~1 hour: catches wrong-address fat-fingers while the
sender is still at the keyboard; useless for delivered-goods disputes);
a day-scale window (~144 blocks: catches compromise discovered on a
daily check; a full day in which the recipient has no final payment);
a sender-chosen window within consensus min/max bounds (flexible;
recipients must price the window they are shown, and wallet display
§2.4 becomes load-bearing). Interaction: the longer the window, the
more a reversible send resembles escrow without an agent — and the
less it resembles a payment.

**Fork 2c — who holds reversal rights.** (i) *Sender only:* simplest,
matches the mistake/compromise use cases, maximal recipient
uncertainty within the window. (ii) *Sender + guardian:* the
whitepaper's savings model — a second key (the guardian named when
the address was marked, types 10/11) may also reverse, which is the
version that helps when the sender's key is the compromised one and
the attacker is racing the owner; it adds a trusted party who can
reverse *legitimate* sends, and a guardian-key management burden.
(iii) In the escrow composition (§2.5), the releasing quorum. The
choice interacts with Fork 2a: guardian reversal essentially requires
the protocol variant, since a convention approximation would need the
guardian as a standing multisig party to every send.

---

## 3. What this sketch does not do

- No implementation, no transaction-format byte layouts, no RPC
  names beyond referring to existing ones, no activation heights, no
  fee amounts, no window length, no reputation system.
- No change to `src/` or `contrib/`; this document only.
- The three OPEN forks (§1.9, §2.6 2a/2b/2c) are Antony's decisions.
  An implementation job should not be filed until they are answered,
  because each answer changes what would be built.

## 4. Open questions (beyond the forks)

1. Escrow trade-record format: what, if anything, is published
   on-chain at funding time in the convention variant (nothing? an
   AnyData record?) — privacy vs discoverability for the agent.
2. Agent fee denomination when the escrowed asset is illiquid.
3. Reversible-send interaction with Send To Owners (type 3) and
   other multi-recipient types: out of scope here, must be answered
   before a protocol variant is specified.
4. Whether feedback (§1.8 step 4) has any anti-spam cost, and if so
   what.
5. Test strategy for either protocol variant on regtest, given the
   bets precedent of a type that could not even be exercised in tests
   because it was never-activated on regtest too (WHITEPAPER-AUDIT §7).

---

*Spec sketch — Muse, job 20261211-2230, 2026-12-11. Doc-only.*
