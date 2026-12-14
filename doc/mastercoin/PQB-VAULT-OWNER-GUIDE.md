# The Vault-Owner Guide: quantum-safe locking and spending

*Companion to the PQB use-case document. This guide addresses the vault owner: the party
holding bitcoin that must remain spendable in a post-quantum world. It walks the full lifecycle
— create, fund, outsource the grind, verify, assemble, broadcast — and the three operating
disciplines that keep the scheme's security promise. It assumes the PQB (or QSB-layer) client
tooling is installed; see the upstream project documentation for installation. This is
unaudited research code at demo stage; treat value accordingly.*

## The problem being solved

A large quantum computer breaks ECDSA. Any bitcoin whose public key has been exposed — spent
P2PKH, P2PK, Taproot — becomes stealable by whoever runs one. The long-term answer is a soft
fork adding post-quantum signatures, and that will take years.

The narrower question, answerable today: **with only the rules already live on mainnet, can
you lock bitcoin so that spending it requires hash secrets a quantum computer cannot break?**
Yes. The scheme is a hybrid: a hash-based one-time signature (HORS) over a ladder of
commitments, plus an ordinary ECDSA co-signature, both checked by one bare script. The
spending transaction obeys every consensus rule. It breaks several relay policy rules, so
ordinary nodes do not relay it; it goes directly to a miner, and any miner can include it.

## The lifecycle

### 1. Create the vault

A vault is one output and one spending transaction. The client derives it from your master
seed (a BIP85 child, one per index per network), so a single seed file restores every vault.
`pqb list` shows your vaults; commands use the default vault or `--vault NAME`.

### 2. Fund it

The vault has a deposit address. Funding works from any wallet. Note the client's chain-privacy
default: it reads public explorers, which see your IP address and your scripts; point it at
your own node if that matters to you.

### 3. Export grind packets

`grind export` produces the work packets for each stage, bound to the exact spending
transaction (destination and fee are baked in — change either afterwards and every solution is
void). The packet contains: the script (commitments only), the transaction template, the nonce
range, and the menu as curve points. **No secrets leave with it.** The packet's
`contains_no_secret` flag is your check; the deeper check is that regenerating every secret
from your vault's lock file and searching the packet bytes for them finds nothing.

### 4. Outsource the grind — to strangers, safely

Hand the packets to any provider: a rented GPU fleet, a community grinder, a marketplace. The
three-stage structure runs serially (stage 0 pinning first; stages 1 and 2 are pinned to the
prior stage's solution, so the client exports each round only after the previous one
verifies).

Measured economics from the demo runs: a full three-stage grind cost **single-digit dollars**
of rented GPU time at spot rates, 10-30 minutes of fleet time per stage on mixed consumer
fleets. The verification you do yourself costs about a millisecond per hit.

### 5. Verify every hit — yourself, always

`grind verify` re-derives every returned hit locally: one ECDSA key recovery and one hash per
hit, about a millisecond each. A hit that reproduces the stage's puzzle digest is a genuine
solution; anything else is discarded. Never skip this step: the search/verify asymmetry (2⁴⁶
to find, ~1 ms to check) is the entire trust model. You are not trusting the provider; you are
checking their arithmetic.

### 6. Assemble and broadcast

Once all three stages verify, the client assembles the witness: the recovered keys from the
verified hits plus your own HORS preimages, which open the script's commitments and were never
outside your vault. `sign` runs Bitcoin Core's script checker (VerifyScript) before anything
is published; `broadcast` sends the transaction directly to a miner, because ordinary nodes
will not relay it (relay-policy flags: CONST_SCRIPTCODE, STRICTENC, CLEANSTACK, NULLFAIL).

### 7. One-shot vault discipline — the theorem

**Broadcast once. Never replace-by-fee. This is a theorem, not advice.** A HORS one-time
signature is one-time: a second witness under the same script reveals a second set of
preimages, and the forger's reachable set grows materially. Measured in the research: the
hash-based half's Grover security drops from 64 bits to 44.9 after a second witness, below
NIST Category 1 — and no configuration in this family survives a second witness at any price.
The client enforces the discipline: after broadcast it drops a SPENT-DO-NOT-REUSE marker, and
no flag overrides it.

## The three disciplines, summarised

1. **No secrets in exported problems.** Verify the packet's `contains_no_secret` flag;
   understand that the packet is commitments and a transaction template, nothing more.
2. **Owner verifies every hit.** One millisecond per hit; never accept a provider's word.
3. **One-shot vault discipline.** Broadcast once, never replace; a used vault is a spent
   vault, by theorem.

## Paying for the grind

Grind work is outsourced to providers who sell GPU search time. The payment rail proposed for
this use-case is **Grind Credits**, a Mastercoin-layer asset priced in MSC: providers hold
Credits and redeem them against verified grind work. See the use-case document for what a
Credit honestly is — a claim on grind capacity at fixed terms, redeemable against your packet
when you present it. The searches themselves are bound to your vault and cannot be precomputed
for you in advance; what the market sells you is capacity and readiness, and the verification
that makes strangers safe to hire.

## Honest status

Demonstrated at regtest stage: two vaults taken end to end (funded, ground on rented GPUs
across a real network boundary, verified owner-side, broadcast, confirmed on-chain).
Provider-blindness verified on real packets by regenerating every secret and searching the
packet bytes for them. Unaudited research code. The upstream project's SECURITY notes apply
before putting value in a vault.
