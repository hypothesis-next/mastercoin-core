# PQB as a Business Use-Case of the Mastercoin Quantum-Safe Layer

**Author:** David Johnston (PQB)
**Credits:** PQB designed by David Johnston; implemented and executed by Bernardo Johnston. Grind Credits framed by Antony Vo with Muse (analysis), building on David Johnston’s step-asset conclusion of April 2026.
**Status of this document:** use-case publication accompanying two operating guides (provider, vault-owner). Status of the thing itself: a working regtest-stage demo: two separate vaults funded, ground on rented GPUs across a real network boundary, with the spends broadcast and confirmed on-chain. The Grind Credits structure described here is being designed; nothing in this repository implements it yet.

**Layering, stated once and kept explicit:** the quantum-safe spend authorization this document builds on is **QSB**, the protocol feature merged into this repository (TX_QSB_BARE recognition, `QSB_BLOCK`, HORS commitments as first-class outputs). **PQB is an independent implementation on top of that layer** — a different configuration of the same ideas (hybrid hash-based one-time signature plus ECDSA co-signature, legacy script, FindAndDelete), built outside this repository. This document describes what a business built on the QSB layer looks like.

---

## 1. The business in one paragraph

Two parties, one asset.

- **Vault owners** hold bitcoin they want protected against a future quantum computer. With only the consensus rules already live, they can lock it so that spending requires hash secrets a quantum computer cannot break. But creating a spend requires a large search — roughly 2⁴⁶ hash evaluations per stage, three stages per spend.
- **Independent providers** own GPUs. They sell that search as a service.

The owner never shares a secret. The provider never learns anything that could spend a satoshi. The payment between them rides the Mastercoin layer itself: **Grind Credits, a Mastercoin-layer asset** (what they are priced in is an open question; see the note on asset types below), sold by providers and redeemed by owners against grind work performed and verified.

This is, to our knowledge, the **first commercial use-case** of the protocol's quantum-safe layer: the protocol makes the spend type consensus-valid; PQB-style clients make it operable; a marketplace makes it affordable.

## 2. Why the search/verify asymmetry makes strangers trustworthy

The expensive part of a spending transaction is a search that contains **no secret**. What leaves the owner:

- the script (which contains only commitments — HORS commitment hashes and puzzle hashes),
- the transaction template (outpoint, destination, fee),
- the nonce range to search,
- the menu as **curve points** — no scalars.

Finding a solution is 2⁴⁶ tries. Checking one is **one ECDSA key recovery and one hash**, about a millisecond. The owner re-derives every hit locally before it counts; a provider has no path to a forged acceptance, because a hit that does not reproduce the digest exactly is discarded, and one that does is by definition a valid solution to the puzzle the owner itself posed. A provider that withholds work simply fails to be paid; a provider that lies fails a millisecond check. Trust between strangers is not required — verification is cheaper than honesty, which is the cheaper position to be in.

The exported packet says so itself: every packet carries a `contains_no_secret` flag, and the packet's contents — script, transaction template, nonce range, menu as points — contain no HORS preimage, no Lamport preimage, no menu scalar. Nothing in a packet can spend the owner's bitcoin. Give these to anybody with a GPU.

## 3. The payment rail: Grind Credits

**Grind Credits are a Mastercoin-layer asset.** Providers buy or earn Credits; owners redeem Credits against verified grind work. The flow:

1. An owner funds a vault and exports a packet.
2. A provider accepts the job, staking or spending Credits per unit of search.
3. The provider returns hits; the owner verifies each locally (about 1 ms per hit).
4. Verified work releases Credits to the provider; unverified work releases nothing.

The design intent: Credits store **payment and a claim on capacity**, never secret material. There is no secret in the work being paid for, so there is no secret to escrow. Honest status: the asset structure — issuance, pricing, redemption mechanics — is still being designed, and section 5 explains the design question that decides its shape. A working regtest-stage demo exists; the credit rail does not yet. The arrangement is non-custodial throughout: no party takes custody of user funds, and nothing in it is a fee-charging privacy relay.

**A note on asset types.** The Mastercoin layer holds more than one kind of asset, and the words are not interchangeable. **MSC** is the base token of the Mastercoin layer (property #1) — the layer’s own money. A **Mastercoin-layer asset** is any property issued on the layer, under its own rules — MSC is one, the first and the layer's native asset; Grind Credits are another, a pegged stablecoin would be another. **Shielded BTC** is a Mastercoin-layer asset: bitcoin deposited into the shielded pool, held as a private note on the layer, with ordinary authorization. **Quantum BTC** is the exception: a QSB vault is a Bitcoin-layer UTXO under hash-based, quantum-safe authorization — the Mastercoin layer recognizes and parses it, but the bitcoin never becomes a layer property. **Quantum shielded BTC** is a Mastercoin-layer asset again: a shielded pool note whose spend authorization is hash-based — shielded and quantum-safe at once, the end state the conversion work produces. Grind Credits are a Mastercoin-layer asset: a credit stores payment and a claim on grind capacity, never secret material and never a claim on precomputed work. What credits are priced in is a separate question, open from day one — MSC, a layer stablecoin, shielded BTC, or any asset the market settles on. Allowing MSC to convert into the asset is an available design option that would pull utility into MSC; it is not a requirement and not the assumed starting point.

## 4. The two roles, as the guides document them

Two companion documents in this pull request describe the roles end to end:

- **The provider guide:** how to receive a packet, run the grinder binary (pinned by source digest), return hits, and get paid — without ever holding anything that could spend anyone's bitcoin.
- **The vault-owner guide:** how to create a vault, fund it, export packets, verify returned hits locally, assemble the witness from the verified hits plus the owner's secret preimages, and broadcast — with one-shot vault discipline throughout (a HORS one-time signature must never sign twice; a used vault is a spent vault).

The safety reasoning is the same in both: no secrets in exported problems, owner verifies every hit, one-shot vault discipline. Those three rules are what make strangers safe to trade with.

## 5. The design question: what can honestly be precomputed?

Grind Credits have to say what a Credit buys. If most grind work could be done before a buyer exists, Credits could front-load work and sell it as a finished product. If nearly all of it is buyer-bound, Credits can only be claims on future capacity. The staged structure of the grind answers this, from the code:

The grind is three stages. Stage 0 (pinning) searches a nonce range against the **sighash of the actual spending transaction**. Stages 1 and 2 (rounds) search ranges whose sighashes depend on **which dummy signatures the prior stage's solution deleted** (FindAndDelete changes `z` per stage), and therefore on the prior stage's answer.

**(a) Bound to the buyer and impossible to precompute: effectively all of the search.**
Every stage's sighash is a function of the spending transaction, and the spending transaction is a function of the vault: its outpoint, its destination, its fee, its commitments. The script — where the puzzle hashes and the HORS commitments live — is vault-specific. Change the buyer and every `z` changes; change every `z` and every recovered key changes; change every key and the DER check changes. Round stages add a second binding: their sighashes incorporate the prior stage's solution, so they cannot even be attempted before the buyer's stage 0 lands. The 2⁴⁶-scale searches themselves are not transferable between buyers at all.

**(b) Generic and precomputable before any buyer exists: real but small.**
The one explicitly precomputable item in the code is the menu's first term: the candidate keys share one `r`, and `P_j = (r⁻¹s_j)R + (n − r⁻¹z)G`, so the `(r⁻¹s_j)R` table depends only on protocol constants fixed in the script structure, not on the buyer. The grinder binary itself, the DER-encoding tables, and the benchmarking profiles are likewise generic. These are minutes of work against hours of search — they reduce per-attempt cost, they are not stored work.

**(c) Pre-stageable capacity/scaffolding: the honest middle.**
Idle GPU capacity, the pinned grinder binary distributed by source digest, per-GPU benchmark profiles, and the packet-validation scaffolding are all pre-stageable. A provider can be *ready* to grind for any buyer in seconds. What a provider cannot do is grind *for* any buyer in advance.

**The straight answer: essentially none of the grind cost can honestly be done in advance.** The searches are bound to the buyer's vault, its destination, and its fee — and the round stages are additionally bound to solutions that do not exist until the buyer's own stage 0 completes. What can be sold in advance is **capacity and readiness**, not work products. That decides the Grind Credits structure: **a Credit is a claim on grind capacity at fixed terms, redeemable when the buyer presents a packet — it is not a claim on precomputed solutions, because precomputed solutions do not exist.** The precomputable menu tables and binaries are shared freely as open infrastructure; they are not what a Credit buys.

A secondary consequence worth stating: because round stages are serially dependent (each pinned to the previous solution), a single spend's grind cannot be parallelized across time — the three stages must run in sequence, hours in total at market GPU rates. Capacity claims are therefore also time commitments, and Credit pricing will need to reflect queue position, not just hash rate.

## 6. Status

- **Working demo (regtest):** two separate vaults funded, packets ground on rented GPUs across a real network boundary (no shared filesystem; SSH-only transport), hits verified owner-side, spends broadcast and confirmed on-chain. Total grind cost in the measured runs: single-digit dollars at spot GPU rental rates.
- **Provider-blindness:** verified on real packets — the exported packet regenerates every secret from the owner's lock file and searches the packet bytes for them; zero appear.
- **Grind Credits:** designed-in-principle (section 3 and 5); no implementation. The asset issuance and redemption mechanics are future work on the Mastercoin layer.
- **This repository's role:** the QSB protocol feature (merged) is what makes the spend type consensus-valid on the Omni layer. PQB-style clients are one implementation. The business use-case exists because both halves exist.

## 7. Companion documents in this pull request

- `doc/mastercoin/PQB-PROVIDER-GUIDE.md` — the provider's side, cleaned of demo-specific values.
- `doc/mastercoin/PQB-VAULT-OWNER-GUIDE.md` — the owner's side, likewise cleaned.

Docs only. No code changes; no consensus changes. The QSB feature this use-case builds on is already merged.
