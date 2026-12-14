# The Provider Guide: selling GPU grind time

*Companion to the PQB use-case document. This guide addresses the provider: the party that
owns GPUs and sells search work to vault owners. It assumes the PQB (or QSB-layer) client
tooling is installed; see the upstream project documentation for installation. Everything here
concerns data that is public by design: if you ever hold a secret, you have left the provider
role.*

## What a provider actually does

The expensive part of a vault owner's spending transaction is a 2⁴⁶ search, and it contains no
secret. The protocol between the two parties is four lines:

```
  owner (secure device)                 provider (hardware you do not trust)
  ---------------------                 ------------------------------------
  grind export       --------->         stageN.packet.json
                                        (script, tx template, nonce range, menu POINTS)

                                        search: sighash -> recover -> serialise -> hash -> DER?

  grind verify       <---------         stageN.result.json
  one key recovery                      (a nonce and four small integers)
  one hash
```

Finding a solution is 2⁴⁶ tries. Checking one is a key recovery and a hash. The HORS preimages
that authorise the spending transaction never enter the search; they exist only on the owner's
side, to open commitments after the witness is assembled.

**You cannot spend the owner's bitcoin.** The packet contains the script (commitments only —
hashes, not preimages), the transaction template, the nonce range, and the menu as curve points.
No HORS preimage, no Lamport preimage, no menu scalar appears anywhere in it. Every packet
carries a `contains_no_secret` marker; verify it on arrival if you want certainty. What you hold
when the job ends is a nonce and four small integers.

## The job lifecycle

1. **Receive the packet.** The owner exports `stageN.packet.json`, bound to the exact spending
   transaction they intend to broadcast (its destination and fee are baked into every puzzle).
   The packet is small — kilobytes.
2. **Grind.** Run the grinder binary against the packet. The binary is distributed pinned by
   source digest; verify the digest before running anything. The search is embarrassingly
   parallel: the nonce range splits across as many GPUs as you have.
3. **Return the result.** The output is `stageN.result.json`: a nonce and four small integers,
   kilobytes again. That is the entire return payload.
4. **Get paid on verification.** The owner re-derives every hit locally — one key recovery and
   one hash per hit, about a millisecond each — and releases payment only for hits that
   reproduce the puzzle digest. A forged hit is rejected in a millisecond; there is no dispute
   to arbitrate.

Payment rides the Mastercoin layer as Grind Credits (see the use-case document): a
Mastercoin-layer asset priced in MSC, redeemable against verified grind work. Credits are a
claim on grind capacity at fixed terms; they are not claims on precomputed solutions, because
the searches are bound to each buyer's vault and cannot be done in advance for a buyer who does
not yet exist.

## Stages are serial, not parallel

A spend has three stages. Stage 0 (pinning) searches transaction nonces against the sighash of
the owner's actual transaction. Stages 1 and 2 search against sighashes that depend on the
previous stage's solution (the script's FindAndDelete changes the sighash per stage). You
cannot start stage 1 until stage 0 lands, and the owner cannot hand you stage 1 before then.
Plan capacity accordingly: a single job is a sequence of GPU bursts with owner round-trips in
between, typically hours end to end at market rates.

## Renting your capacity out, or selling it in bulk

The client tooling integrates with GPU rental markets directly: it lists offers, rents
instances, ships the packet and grinder binary, self-tests each GPU against known-answer
vectors, grinds, pulls hits, and destroys the instances — all owner-controlled. A provider
running their own fleet works the same way with any job-transport the two parties agree on
(the current demo uses plain SSH; the transport is not the protocol).

Per-GPU throughput on current-generation cards is in the low-gigahash range per second for the
pinning track; the owner's verification cost is unaffected by your throughput. The economics in
the measured demo runs: a full three-stage grind for one vault cost **single-digit dollars** of
rented GPU time at spot rates, across a mixed fleet from RTX 3060s to a 4090.

## Safety properties you rely on

- **Nothing you receive can spend anything.** The packet is commitments and a transaction
  template. Verified by the `contains_no_secret` marker and by construction (the preimages
  exist only in the owner's vault).
- **Nothing you return is trusted.** Every hit is re-derived owner-side before it counts. The
  search/verify asymmetry (2⁴⁶ to find, ~1 ms to check) is what lets the owner trust strangers
  without a third party.
- **You never hold keys.** If you ever find yourself holding anything that looks like a
  preimage, the job was assembled wrong — stop and return it.

## What a faster grinder is worth

The search is a lottery with a fixed ticket count; what varies is the cost per attempt. The
expensive step is one elliptic-curve multiplication per candidate, amortised by the menu
structure (K candidate keys per multiplication). The grind's per-stage difficulty is fixed by
the owner's script; a provider's competitive edge is throughput per dollar — better GPUs,
better utilisation, better scheduling of the serial stages. The owner's verification bill does
not move.

## Honest status

This use-case is demonstrated at regtest stage: two vaults taken end to end (funded, ground on
rented GPUs across a network boundary, verified, broadcast, confirmed on-chain), with
provider-blindness verified on real packets. The Grind Credits asset is designed in principle
and not yet implemented. The guides describe flows that work today at demo scale.
