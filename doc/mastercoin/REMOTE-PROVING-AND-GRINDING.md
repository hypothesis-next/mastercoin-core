# Remote Proving and Shield-Then-Grind — Design Notes

Status: design notes, recorded 14 December 2026 (issue #287). Nothing in this
document is built, and nothing here is a commitment to build. It exists for
two reasons: to record two safety guardrails where a future builder will find
them before writing code, and to preserve the reasoning behind the Grind
Credits structure while it is fresh.

Terminology follows the asset taxonomy in
[PQB-USE-CASE.md](PQB-USE-CASE.md): a Mastercoin-layer asset is any property
issued on the Mastercoin layer; quantum BTC (a QSB vault) is a Bitcoin-layer
UTXO the layer recognizes but does not issue.

## 1. The two guardrails

These are requirements, not options. Any implementation that violates either
one is out of scope for this project regardless of who writes it.

**Guardrail 1 — no outsourced grind against seed-derived material.**
The current grind tooling derives its search material from the wallet's raw
seed. In that form, handing a grind job to another machine means the seed —
and therefore spending power over every vault derived from it — is exposed to
whoever runs the search. Before any grind is outsourced, in any phase, the
derivation must change so that a grind job is bound to a commitment (a note
commitment or a vault identifier) and carries no secret from which spending
material can be derived. This is the same class of defect as the seed-derived
preimage generation found and fixed in the QSB audit (issue #118, CRIT-1);
the lesson generalizes: secret material is derived locally, commitments are
what travel.

**Guardrail 2 — a hosted prover is blinded or it does not ship.**
A hosted proving service that receives a customer's unblinded witness can
link that customer to their notes and transactions. Operated for a fee, that
is a privacy relay with a paying customer list — a business this project has
ruled out (open-source, non-custodial protocol code and specifications only;
no custody, no fee-charging privacy relay). A hosted prover is therefore in
scope only with blinded proving, where the server computes over blinded
inputs and learns neither the witness nor which note a proof concerns.
Bring-your-own-endpoint proving (§2, phase 1) does not have this problem:
the endpoint is the user's own machine, and no third party is involved.

## 2. Remote proving

Shielded proof generation is the heaviest computation a light client
performs. A phone, and many desktops, will generate proofs slowly enough to
hurt usability. The design space, in the order it may be built:

- **Phase 1 — bring your own prover.** The client accepts a user-configured
  prover endpoint (the user's own server or desktop). The client sends the
  proving job and receives the proof; keys never leave the client. This
  serves exactly the users who can run a server, and it involves no third
  party, so Guardrail 2 does not bind it. Proving inputs do leave the
  client device — acceptable only because the endpoint is the user's own;
  the client must make the destination explicit in its UI, never silent.
- **Phase 2 — hosted prover (gated).** A service anyone can use, gated on
  blinded proving existing and being audited. Until then, phase 2 does not
  start. Sponsored (gasless) transfers and similar conveniences belong to
  this phase and inherit the same gate.

## 3. Shield-then-grind

Outsourced grinding — renting GPU search capacity for a quantum-safe vault
spend — already has an existence proof: the PQB M2 demonstration (see
[PQB-USE-CASE.md](PQB-USE-CASE.md)) ran a three-stage grind on rented
machines, owner-verified every hit, and confirmed the spend on regtest for a
total cost of $1.69. In that design the grinder receives a public problem
derived from the buyer's transaction and learns nothing spendable.

Shield-then-grind is the generalization of that pattern to shielded assets:
the spend is first prepared inside the shielded layer, so the grind job
binds to a note commitment rather than to a layer-1 address, and the
grinder's view contains no identity and no secret. Guardrail 1 is the
precondition that makes this safe to build; PQB's packet structure is the
working reference for what a secret-free grind job looks like.

## 4. Grind Credits — the decision record

Grind Credits are the payment and scheduling asset for outsourced grind
work: a Mastercoin-layer asset whose redemption is a claim on grind capacity
at stated terms. The structure below was settled on 14 December 2026 from a
stage-by-stage analysis of the PQB grind, and is recorded here because the
reasoning is the valuable part.

**Credits hold no work product.** The natural first design — providers
grinding in advance and selling finished or nearly-finished work — is
impossible for this problem, for two independent reasons. First, every
stage's search hash is a function of the buyer's own transaction (outpoint,
destination, fee, and the vault-specific commitments in the script), so the
searches are buyer-bound and cannot begin before the buyer exists. Second,
the round stages are pinned to the previous stage's solution, so later
stages cannot even be attempted early. The only genuinely precomputable
items are small and shared: menu first-term tables, the grinder binary, and
DER encoding tables. A finished grind is also unsellable in principle: it is
bound to one vault's material, the grinder necessarily knows the result, and
knowledge cannot be transferred exclusively — a "ready-to-spend" package
from a third party can never be trusted. What can honestly be sold is
capacity, software, and services — not solutions.

**Credits are therefore capacity claims, and also time claims.** Because
the stages run serially, redeeming a credit means occupying a provider's
queue in sequence, not drawing from a pool of finished work. Pricing and
terms must reflect queue position as well as hash rate.

**Denomination is open.** Credits may be priced in MSC, in a Mastercoin-layer
stablecoin, in shielded BTC, or in quantum BTC; no starting denomination is
assumed. Conversion of MSC into the credit asset is an available design
option (David Johnston's step-asset conclusion of April 2026: an asset that
carries each step, with MSC converting into it to pull utility into the
protocol), not a requirement. A step-asset structure — one asset carrying
each stage of a multi-stage job — is a candidate design for redemption, to
be settled when a first implementation is specified.

**What the credit does carry:** payment, and the claim itself — the
provider's terms (stages covered, difficulty band, queue terms, expiry).
It never carries secret material or grind results; results move through the
grind protocol itself (packet out, verified hits back), not through the
asset.

## 5. Open questions

Recorded as open; a future implementation specification must answer them,
and nothing here pre-decides them.

- Credit expiry and refund semantics when a provider's queue stalls.
- Who may issue credits: any provider under its own property, a shared
  property, or both — and what keeps a defaulting provider's credits from
  trading as if sound.
- Blinded proving: which construction, and what audit standard gates
  phase 2.
- Whether phase-1 prover endpoints need an attestation or capability
  handshake beyond transport security.

## Attribution

PQB was designed by David Johnston and implemented and executed by Bernardo
Johnston; the Grind Credits market framing is by Antony Vo with Muse
(analysis), building on David Johnston's step-asset conclusion of April
2026. The remote-proving phasing and the guardrails are recorded here at the
maintainer's direction.
