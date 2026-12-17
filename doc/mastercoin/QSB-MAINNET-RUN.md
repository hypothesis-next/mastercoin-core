# QSB Mainnet Run Plan (#65) — Preparation Only, No Spend

Status: **preparation only**. This document creates, signs, and broadcasts
nothing. No mainnet transaction exists because of this file, and none may be
created from it until every gate in §5 is passed and the maintainer gives
the final go named there. Tracking issue:
`mastercoin-MSC/mastercoin-core#65`.

> QSB designed and led by David Johnston (OmniLayer/Omni-QSB), implemented
> by Bernardo, based on Config A from the QSB paper by Avihu Levy, MIT
> licence, adopted into mastercoin-core with attribution.

## What this plan is, and what it rests on

Maintainer direction of 16 Dec 2026 (per the job text that commissioned
this plan): issue #65 passes on a **mainnet** transaction. The public-signet
run is the rehearsal — its funding confirmed in signet block 335509 and its
public-only grind bundle was posted to Bernardo — and this plan prepares
the mainnet run so it can execute on the maintainer's final go once the
signet run completes end-to-end.

Sources used, all on `main` in this tree:

- [QSB-SIGNET-MILESTONE-65.md](QSB-SIGNET-MILESTONE-65.md) — the signet
  execution and independent-verification runbook this plan mirrors.
- [QSB-ADOPTION.md](QSB-ADOPTION.md) — what QSB is, `QSB_BLOCK` gating,
  and the prior mainnet precedent (first QSB mainnet spend, block 964,199,
  August 2026, via MARA Slipstream).
- [QSB-V2-GRIND-REDUCTION.md](QSB-V2-GRIND-REDUCTION.md) — current grind
  cost figures (8-way recovery) and why Config A spends cannot carry a
  CPFP anchor output.
- [SIGNET-QSB-PRIVACY-PLAYBOOK.md](SIGNET-QSB-PRIVACY-PLAYBOOK.md) and
  `contrib/mastercoin/qsb/` (`qsb_signet_grind.py`, `qsb_gpu_runner.py`,
  `qsb_cloud_gpu.py`, `qsb_grinder.cu`) — bundle, grind, verify, assemble
  tooling.
- `src/omnicore/rules.cpp`, `src/omnicore/qsb/qsb_rpc.cpp`,
  `src/policy/policy.cpp` — mainnet gating cited in §1.3.

What could **not** be read while writing this plan, stated plainly:

- The full text of issue #65, including the direction comment of
  16 Dec 2026. The sandbox that produced this document cannot reach
  github.com. Direction facts above come from the commissioning job text;
  before execution, someone with GitHub access must diff this plan against
  the issue thread and correct anything the thread settles differently.
- Signet-run actuals beyond the verified parameters now mirrored in
  §1: funding tx
  `a8cf538d7aa08ffe12e7b2db5abc92f7d87b7bd4148b90380b3c44a310fbaba5`
  confirmed in signet block 335509, QSB output 300,000 sat, helper input
  50,000 sat, spend fee 100,000 sat, spend destination output
  250,000 sat to signet destination
  `qst1qt62ekz5lhzgsxe83qwkeezygv0xqd2m0cktxj0`, and Stage 1 pinning
  solved at sequence 2147488397 / locktime 807047881 (recid 0,
  uncompressed). The signet spend txid, spend size in vbytes, wall
  time, GPU model/count, and observed cost are not known yet. Every
  place this plan still needs them is marked
  **SIGNET-ACTUAL (fill in at Gate G1, §5)**. Estimates are labelled
  **ESTIMATE** with their basis, per the commissioning rules.

## 1. Parameters

### 1.1 Transaction structure (mirrors the signet run)

The mainnet run uses the same two-transaction Config A structure as the
signet rehearsal:

1. **Funding transaction** — classical input(s) pay one bare Config A QSB
   output (full ~9,783-byte scriptPubKey) plus change. The QSB output is
   **300,000 sat (0.003 BTC)**, mirroring the signet run's output: the
   verified signet funding transaction is
   `a8cf538d7aa08ffe12e7b2db5abc92f7d87b7bd4148b90380b3c44a310fbaba5`,
   confirmed in signet block 335509. (The worked example in
   QSB-SIGNET-MILESTONE-65.md funds 100,000 sat; that example predates the
   live signet run and is not the structure mirrored here.)
2. **Spend transaction** — two inputs, one output:
   - `vin[0]`: a small classical **helper UTXO**, signed with a normal
     ECDSA signature by the wallet.
   - `vin[1]`: the funded QSB UTXO, spent with the ground Config A
     scriptSig. With exactly one output, `qsb_idx = 1 >= vout.size() = 1`,
     which is the `SIGHASH_SINGLE` `z = 1` precondition Config A's dummy
     signatures rely on (`src/omnicore/qsb/qsb_spend_builder.cpp`).
   - `vout[0]`: the single destination output, value =
     `300,000 + helper_value − fee_sat`. Signet actual: 250,000 sat
     (300,000 + 50,000 helper − 100,000 fee), paid to the signet
     destination `qst1qt62ekz5lhzgsxe83qwkeezygv0xqd2m0cktxj0`.

Config A parameters are unchanged from signet: `n = 150`, `R1 = 8 + 1b`,
`R2 = 7 + 2b`, SHA-256 32-byte BIP 66 low-S DER puzzle, 201/201-op bare
script of ~9,783 bytes (`createqsbaddress` in `qsb_rpc.cpp`).

### 1.2 Amounts and fees

| Item | Value | Basis |
| --- | --- | --- |
| QSB funding output | 300,000 sat | Signet run structure (job text) |
| Bare-QSB dust floor | ~29,826 sat | `GetDustThreshold` at `DUST_RELAY_TX_FEE`; `(9,794 + 148) × 3` sat. Runtime value from the node governs |
| Helper UTXO | Signet actual: 50,000 sat. Mainnet: 20,000–50,000 sat (**ESTIMATE** range) | Must exceed its own type's dust and keep `vout[0]` above the destination's dust floor after `fee_sat`; exact mainnet value is fixed when the bundle is exported (§3) |
| Funding tx size | ~9,905 vB (**ESTIMATE**) | 1 P2WPKH input (~68 vB) + QSB output 9,794 B (8 B value + 3 B varint + 9,783 B script) + P2WPKH change 31 B + overhead. Recompute from the built unsigned tx at execution |
| Funding fee | `funding_vsize × funding_feerate` | Feerate chosen at funding-build time (§1.4). At the estimate above: ~9,905 sat at 1 sat/vB; ~49,525 sat at 5 sat/vB; ~99,050 sat at 10 sat/vB |
| Spend tx size | ~1,400–3,500 vB (**ESTIMATE**) | Range in QSB-V2-GRIND-REDUCTION.md §4.1 for Config A spends. Replace with **SIGNET-ACTUAL** spend vsize at Gate G1 |
| Spend fee (`fee_sat`) | Signet actual: 100,000 sat. Mainnet: set at bundle export | The 31,000-sat figure elsewhere in the tooling docs is only the `createqsbspend` / `qsb_signet_grind.py --fee-sat` default — it is NOT the signet run's fee. Mainnet value derives from §1.4, not from copying the default or the signet actual |
| Destination output | `300,000 + helper_value − fee_sat`; signet actual 250,000 sat (helper 50,000 / fee 100,000) | Arithmetic on the rows above |

Two fee facts drive everything else in this plan:

- **The spend fee is locked in before the grind starts.** `fee_sat` (and
  therefore `vout[0]`'s value) is part of the exported grind bundle; the
  grind searches sighashes of that exact template. Changing the fee after
  grinding voids the grind. There is no RBF path for a pre-ground spend
  (any replacement changes the sighashes), and Config A must not grow a
  CPFP anchor output (QSB-V2-GRIND-REDUCTION.md §3: a second output forces
  another classical helper input and, for Class C, misroutes the Omni
  recipient to the highest-`vout` spendable output). So the spend feerate
  must be chosen with headroom for the hours the grind takes plus the
  miner-handoff delay in §4.
- **The funding fee is not grind-locked**, because grinding starts only
  after the funding output confirms. It is chosen at funding-build time
  from the then-current fee market and the miner's terms (§4).

### 1.3 The mainnet gating problem (read before anything else)

On `main` today, the signet runbook's commands **refuse to run on
mainnet**, by design:

- `QSB_BLOCK = NEVER_ACTIVATED_BLOCK` on mainnet
  (`src/omnicore/rules.cpp`); signet, testnet, and regtest set `0`. Per
  AGENTS.md ground rule 1, that value changes only in a separate, explicit
  maintainer change. **This plan proposes no consensus change.**
- Every QSB wallet RPC (`createqsbaddress`, `createqsbspend`,
  `fundqsbaddress`, `registerqsbfunding`, `exportqsbgrind`) calls
  `EnsureQSBNetworkAllowed()`, which throws on mainnet:
  "QSB wallet RPCs are disabled on mainnet while QSB_BLOCK is
  NEVER_ACTIVATED_BLOCK" (`src/omnicore/qsb/qsb_rpc.cpp`).
- Mempool policy marks bare QSB outputs and inputs non-standard while
  `QSB_BLOCK` is unactivated (`src/policy/policy.cpp`), so neither mainnet
  transaction relays on the public network (§4).

Consequences the run must plan around, not discover mid-run:

1. **The milestone this plan executes is a Bitcoin-consensus milestone.**
   A bare Config A script is consensus-valid Bitcoin today (script
   9,783 B < `MAX_SCRIPT_SIZE` 10,000; op count at the
   `MAX_OPS_PER_SCRIPT` 201 assembler's design point), which is how the
   August 2026 mainnet QSB spend confirmed without any Omni activation.
   The mainnet run proves the same thing with Mastercoin's tooling and
   people: fund, grind, independently verify, spend, confirm.
2. **No Omni Class C payload rides on either transaction.** While
   `QSB_BLOCK` is inactive, the spend builder rejects `OP_RETURN "omni"`
   payloads fail-closed, because unmodified v0.12.0.1 sender attribution
   (`FIRST_VIN_IS_SENDER`) would credit the classical helper at `vin[0]`,
   not the QSB input (issue #162, QSB-ADOPTION.md §4). Carrying tokens is
   out of scope for this run; value moved is BTC only.
3. **Execution tooling needs a maintainer decision (Decision D1, Gate G0
   in §5).** The Config A script bytes and HORS material are
   network-independent (only address encodings differ: mainnet `qs1...` /
   payment code `qsb1...` vs signet `qst1...` / `qsbt1...`), but the
   in-tree builders that produce and spend them are mainnet-gated above.
   The realistic options, neither pre-approved by this document:
   - **D1-a:** Build and spend with the external Omni-QSB-side tooling
     Bernardo's side used for the prior mainnet spend, with in-tree code
     used for independent verification (`VerifyScript` against the
     confirmed mainnet prevout, `qsb_signet_grind.py verify-hit` on the
     bundle — neither needs mainnet mempool acceptance, §4.3).
   - **D1-b:** A local, operator-only build with the wallet-RPC network
     guard lifted for raw construction. This is not a consensus change,
     but it is a deliberate bypass of a safety guard: it needs its own
     review, must never be merged to `main` as the run's side effect, and
     the resulting binary's diff must be recorded in the run record
     (Appendix B).
   Picking D1, and reviewing the chosen path, is maintainer work before
   funding. If neither path is approved on review, the run stops (§6).

### 1.4 Every difference from the signet run, justified

| # | Difference | Justification |
| --- | --- | --- |
| 1 | Real BTC at risk; no faucet | Signet coins are free; §2 sizes the maintainer's real outlay and its recovery |
| 2 | Feerates from the live mainnet fee market and the miner's floor (§4), not signet's nominal rates | Funding is ~9.9 kvB, so each 1 sat/vB of feerate is ~9,905 sat of real cost; the spend feerate is grind-locked (§1.2) and needs headroom signet never required |
| 3 | Inclusion by direct miner submission for **both** transactions, agreed **before** funding | Signet relied on a cooperating signer accepting non-standard txs; on mainnet, funds locked in a non-standard output with no inclusion path for the spend are stranded in practice (§4) |
| 4 | Destination is a fresh mainnet address under the maintainer's control, of the same type as the signet run's destination (signet actual: bech32 address `qst1qt62ekz5lhzgsxe83qwkeezygv0xqd2m0cktxj0`) | Mirrors the signet destination type while keeping the recovered value in maintainer custody; a fresh address avoids reuse linkage |
| 5 | Helper UTXO from a fresh, single-use classical key, created for this run | The helper's public key is exposed when `vin[0]` is signed at spend time; a dedicated key holding only the helper UTXO bounds that exposure (QSB-V2-GRIND-REDUCTION.md §3 names the helper double-spend race against a Shor-capable mempool adversary; direct miner submission in §4 also keeps the spend out of the public mempool) |
| 6 | Confirmation targets: funding ≥ 6 confirmations before bundle export; spend watched to ≥ 6 confirmations before the run is declared done | Signet reorgs cost nothing; on mainnet the bundle binds to the funding outpoint, so export waits for deep confirmation, and the milestone claim waits for the spend to be equally settled (**ESTIMATE** targets — maintainer may set deeper ones at Gate G0) |
| 7 | Wallet backup taken and verified **before** funding broadcast, wallet encrypted | HORS material is one-time and lives in `wallet.dat` (AES-256-CBC when encrypted); losing it after mainnet funding loses the 300,000 sat. Signet could regenerate; mainnet cannot |
| 8 | No public broadcast of the spend at any point; miner handoff is the only submission | A public broadcast would fail relay anyway and, worse, would expose HORS preimages in a transaction that may never confirm. Revealed preimages must be treated as burned material (§6) |
| 9 | Maintainer final-go gate before the funding broadcast, and a second explicit confirmation before spend handoff | Funding is the first irreversible mainnet act; the second gate exists because grind time separates the two broadcasts by hours (§5) |

## 2. Funding — what the maintainer must supply

Preparation only: this section sizes the outlay. It moves no funds, and
nothing in this document authorizes building a mainnet transaction.

### 2.1 Amounts

The maintainer supplies, in a mainnet wallet dedicated to this run:

| Component | Amount | Notes |
| --- | --- | --- |
| QSB output | 300,000 sat | Locked in the bare script until the spend confirms; recovered to the destination minus `fee_sat` |
| Helper UTXO | 20,000–50,000 sat (**ESTIMATE** range, §1.2; signet actual was 50,000 sat) | A separate, confirmed UTXO on a fresh key (§1.4 #5). It is consumed by the spend and its value lands in the destination output |
| Funding fee | ~9905 × funding feerate (**ESTIMATE** size, §1.2) | Paid once, not recovered. ~9,905 sat at 1 sat/vB to ~99,050 sat at 10 sat/vB |
| Spend fee headroom | Already inside the 300,000 + helper (deducted from the destination output) | `fee_sat` chosen at export (§1.4 #2); no separate supply, but it reduces what comes back |
| Grind compute | §3 | GPU time, not BTC; budgeted separately |

Worked **ESTIMATE** of total wallet balance needed before funding, at a
5 sat/vB funding feerate and the mid-range helper: 300,000 + 50,000 +
49,525 ≈ **399,525 sat (≈0.004 BTC)**, of which all but the two miner fees
returns to the maintainer's destination when the spend confirms. At
10 sat/vB funding and a 50,000-sat spend fee, irrecoverable fees total
~149,050 sat. Re-derive both numbers at Gate G0 from the measured
funding vsize and the feerates actually chosen; do not execute from the
estimates in this paragraph.

### 2.2 Source-wallet considerations

- **Dedicated wallet, dedicated keys.** Fund a fresh mainnet wallet for
  this run rather than mixing run UTXOs with other funds. Coin selection
  for the funding transaction must not accidentally consume the helper
  UTXO, and the helper UTXO must be locked (`lockunspent`) from creation
  until the spend is assembled — the grind bundle binds to its exact
  outpoint, so any accidental spend of it voids the bundle and the grind.
- **Two UTXOs, confirmed before anything else.** The funding inputs and
  the helper UTXO must each be confirmed before the funding transaction is
  built. An unconfirmed helper whose parent is replaced or evicted
  silently invalidates everything downstream.
- **Encryption and backup precede funding** (§1.4 #7): `encryptwallet`,
  then back up `wallet.dat` after the QSB material for this run exists,
  and verify the backup opens. QSB key material persists in `wallet.dat`;
  there is no seed phrase that regenerates HORS preimages.
- **Provenance is public.** Both transactions will be permanently visible
  and obviously QSB (a ~9.8 KB bare script is unmistakable). Anyone who
  needs the funding UTXOs to be unlinkable to other activity must arrange
  that before Gate G0; this plan assumes public attribution is acceptable,
  since the milestone's purpose is a publicly verifiable spend.
- **No third party funds the run.** The grinder (§3) and the miner (§4)
  never need custody, keys, or prepayment in BTC from the run wallet
  beyond the miner fees embedded in the two transactions themselves. Any
  arrangement asking for more than that is a stop condition (§6).

## 3. Grind plan

### 3.1 Who grinds, and why that is safe to outsource

The signet rehearsal set the pattern: the wallet side exports a
**public-only** `grind_bundle.json` and posts it to the grinder (Bernardo,
for signet). The bundle contains only public transaction fragments, the
public ~9.78 KB scriptPubKey, `pin_sig`/`sig_r1`/`sig_r2`, 300 public
9-byte dummy signatures, and precomputed secp256k1 constants. It must pass
the audit (`qsb_cloud_gpu.py audit`, `contains_preimages: false`) before
it leaves the wallet machine. No HORS preimage or private key ever reaches
a GPU, a cloud box, or the grinder, and a malicious or lazy grinder can
only waste time — every returned hit is verified offline before signing
(§5, step 6).

For mainnet, the default is the same split: wallet operator exports,
Bernardo (or the fleet in §3.3) grinds, wallet operator verifies and
signs. The grinder's identity matters less than the audit and the
verify-hit step; that is the point of the bundle design.

### 3.2 Parameters and expected work

Same Config A search as signet, three stages:

1. **Pinning** over `(qsb_sequence, locktime)` — spendable-only ranges
   (`nSequence` `0x80000000..0xFFFFFFFE`, `nLockTime` always-final band).
   Signet rehearsal actual: Stage 1 pinning solved at sequence
   2147488397 / locktime 807047881 (recid 0, uncompressed).
2. **Round 1** over 9-of-150 `round1_dummy_sigs` subsets.
3. **Round 2** over 9-of-150 `round2_dummy_sigs` subsets. Rounds 1 and 2
   are independent once Pinning lands and can run in parallel.

Expected work per stage is ~2^44.2 SHA-256 + point-recovery evaluations at
the baseline parameters in QSB-SIGNET-MILESTONE-65.md §4, or ~2^42.7 EC
operations per stage with the shipped 8-way recovery (dual-on-curve
`r ∈ {2, 4, 6}`, compressed + uncompressed `key_nonce`; up to 8 puzzle
tries per scalar multiplication, QSB-V2-GRIND-REDUCTION.md §2). Which
solver build the signet run used is a **SIGNET-ACTUAL**; the mainnet grind
must use a solver whose 8-way behaviour matches what `verify-hit` checks,
or hits will fail verification.

### 3.3 Cost and time — basis stated, signet actuals pending

| Figure | Value | Basis |
| --- | --- | --- |
| Baseline Config A (pre-8-way) | ~2–4 GPU-hours on 8× RTX 4090; ~\$50–\$100 cloud | QSB-SIGNET-MILESTONE-65.md §4 (earlier estimate, labelled as such there) |
| Config A with 8-way recovery | ~45–90 min on 8× RTX 4090; ~\$17–\$22 cloud | QSB-V2-GRIND-REDUCTION.md §4.1 (regtest/paper-derived figures, **ESTIMATE** for this run) |
| Fireblocks PQB comparison point | ~\$3 cloud | QSB-V2-GRIND-REDUCTION.md §4.1 — different construction, **not** this run; listed only to size how much more Config A costs |
| Signet run actuals | **SIGNET-ACTUAL** — wall time, GPU model/count, observed cost | Recorded at Gate G1 (Appendix B). These replace every estimate above before mainnet budgeting |

**Does the mainnet grind cost differ materially from the signet
rehearsal's? No — not in expectation.** The puzzle searches sighash space
of a transaction template; nothing in it depends on the network, the
300,000-sat amount, or mainnet fees. Given the same solver build and
comparable GPUs, expected evaluations, wall time, and cloud cost are the
signet figures. Three qualifications, each budgeted for rather than
hoped away:

- **Variance.** Each stage is a geometric search; any single stage can
  take several times its expectation. Budget **ESTIMATE** 3× the expected
  GPU time/cost from the table (so ~\$50–\$66 at 8-way figures) before
  calling the grind over-budget (§6 sets the abort line).
- **Regrinds are the real cost multiplier.** Any change to the template
  after export — `fee_sat`, destination, helper outpoint, funding
  outpoint — discards all grind progress. The checklist (§5) therefore
  freezes every template input before export and treats post-export
  changes as a restart, not an edit.
- **Fee-market drift during the grind** does not change grind cost, but
  it can force a regrind if `fee_sat` headroom (§1.2) proves too thin by
  handoff time. Sizing that headroom generously at export is cheaper
  than a second grind.

Tooling is the in-tree solver and fleet: `qsb_gpu_runner.py run` for a
single rig, `qsb_cloud_gpu.py fleet serve` + `qsb_gpu_runner.py worker`
(or offline `fleet plan` / `checkpoint merge`) for a mixed fleet, with
atomic `grind_checkpoint.json` resume (`contrib/mastercoin/qsb/README.md`).
Checkpoint files bind to the bundle SHA-256; a checkpoint from any other
bundle must be rejected, not merged.

### 3.4 What the grinder returns

Exactly four values — `SOLVED_SEQUENCE`, `SOLVED_LOCKTIME`,
`SOLVED_R1_INDICES`, `SOLVED_R2_INDICES` (9 distinct ints in `[0, 149]`
each) — plus the run record data in Appendix B. Anything else arriving
from the grind side (a pre-built transaction, a request for wallet
material) is out of contract and stops the run (§6).

## 4. Miner inclusion

### 4.1 Why nothing here relays

Both transactions are consensus-valid Bitcoin and non-standard under
default mempool policy, so public relay will drop them:

- The **funding** output is a ~9,783-byte bare scriptPubKey. Default
  policy rejects unrecognized / oversized bare scriptPubKeys, and this
  tree additionally gates `TxoutType::QSB_BARE` standardness on QSB
  activation, which mainnet does not have (`src/policy/policy.cpp`).
- The **spend** input's scriptSig is non-cleanstack by construction, and
  its prevout type is the same unactivated `QSB_BARE`; `AreInputsStandard`
  rejects it on the same gate.
- Neither transaction is anywhere near block limits: funding ~9.9 kvB
  (**ESTIMATE**) and spend ~1.4–3.5 kvB (**ESTIMATE**) against the
  4,000,000-weight block cap. Size is a fee question (§1.2), not a
  validity question.

On signet, the analogue that just worked was a cooperating block signer
running `-acceptnonstdtxn=1` and accepting direct submission
(QSB-SIGNET-MILESTONE-65.md, "Important Note on Non-Standard Relay").
Mainnet needs the commercial equivalent: **direct submission to a miner
or pool that accepts non-standard transactions into its block template**,
for the funding transaction and again, separately, for the spend.

### 4.2 Strategy

1. **Primary route: MARA Slipstream.** This is the documented precedent
   for exactly this construction — the first QSB mainnet spend
   (block 964,199, August 2026) confirmed via Slipstream
   (QSB-ADOPTION.md §1), and QSB-V2-GRIND-REDUCTION.md §4.1 records
   Slipstream / `-acceptnonstdtxn=1` as Config A's relay column. Outreach
   goes to Slipstream first because the evidence conversation (§4.3) has
   already been had there once for this script family.
2. **Fallback routes, in order:** another pool's direct-submission or
   accelerator API that explicitly accepts non-standard transactions;
   then direct outreach to an individual miner/pool contact through
   David/Bernardo's existing QSB relationships. Public "accelerators"
   that only rebroadcast standard transactions do not qualify — the test
   is whether the counterparty puts non-standard transactions in its own
   template.
3. **Terms agreed in writing before funding (Gate G2, §5):** for each of
   the two transactions — accepted weight/vsize, minimum feerate or flat
   fee, submission format (raw hex API vs manual), expected inclusion
   latency, and what happens on non-inclusion (resubmission terms). This
   document asserts no current Slipstream price, limit, or contact:
   those are execution-time facts to obtain from the service's published
   terms and record in Appendix B. Inventing them here would violate the
   commissioning rule against unlabeled claims.
4. **Sequencing:** the spend's inclusion arrangement must be agreed at
   the same time as the funding's, before any broadcast. Funding first
   and negotiating the spend later leaves 300,000 sat locked in an output
   whose only exit is a transaction nobody has yet agreed to mine.

### 4.3 The evidence pack (what convinces a miner this is safe to mine)

Miners reject non-standard submissions they cannot validate quickly. The
handoff for each transaction includes:

- Raw transaction hex and txid, exact weight/vsize, and feerate.
- A one-paragraph plain-language note: quantum-safe authorization
  demonstration (HORS hash-based signatures), no new opcodes, no consensus
  change, prior mainnet precedent txid in block 964,199.
- Machine-checked validity. Note the mechanics: `-acceptnonstdtxn` is
  testnet/regtest-only and mainnet sets `fRequireStandard = true`
  (`src/init.cpp`, `src/chainparams.cpp`), so no mainnet node — ours or
  the miner's — will mempool-accept either transaction, and there is no
  mainnet `allowed: true` to show. The evidence is therefore
  consensus-level, and the expected mainnet `testmempoolaccept` result
  (`allowed: false` with a policy-only rejection reason such as
  `scriptpubkey`, never a consensus/script failure) is itself part of
  the pack:
  - Funding: classical inputs verify against their real mainnet prevouts
    (any mainnet node performs this check before the policy rejection);
    `decoderawtransaction` output; the runtime dust check; and the
    Gate G0 dress rehearsal, where the identical construction reached
    `allowed: true` under `-acceptnonstdtxn=1` on regtest/signet.
  - Spend: `VerifyScript` success against the confirmed mainnet funding
    prevout (the in-tree spend builder verifies before returning; the D1
    path must surface that result), independent
    `qsb_signet_grind.py verify-hit` output over all three puzzles, and
    the expected policy-only mainnet `testmempoolaccept` rejection.
  - Script facts: funding scriptPubKey 9,783 B < `MAX_SCRIPT_SIZE`
    (10,000); op count at the assembler's 201/201 design point
    (`MAX_OPS_PER_SCRIPT`); both transactions' sigops and weight printed
    from `decoderawtransaction` / `getrawtransaction` verbose output.
- For the spend: the confirmed funding outpoint reference (txid, vout,
  block height/hash, confirmations at handoff), so the miner can fetch
  and check the prevout without help.
- A named human contact on the run side, reachable during the inclusion
  window, for the inevitable "your template rejected X" message (§6).

Nothing in the pack contains keys, preimages beyond what the spend's
scriptSig itself reveals on-chain, or wallet material. The spend hex
handed over is final and complete — that is precisely why handoff happens
only after Gate G4 (§5): once submitted, its revealed HORS preimages must
be treated as public.

## 5. Execution checklist

Roles: **Maintainer** (funds, final go, miner terms), **Operator** (wallet
machine; may be the maintainer), **Grinder** (Bernardo / GPU fleet, §3),
**QA** (independent verify-hit — Muse QA per the commissioning job text),
**Miner contact** (§4). Steps run in order; a step does not start until
the previous step's evidence is recorded in Appendix B.

### Gate G0 — Decisions and dry-run readiness (no funds touched)

- [ ] This plan diffed against the full issue #65 thread (including the
  16 Dec 2026 direction comment) by someone with GitHub access;
  discrepancies resolved on the issue, not silently in this file.
- [ ] Decision D1 (§1.3) taken by the maintainer and the chosen tooling
  path reviewed; if D1-b, the local build's diff is archived.
- [ ] Destination type fixed to mirror signet (signet actual: bech32
  destination `qst1qt62ekz5lhzgsxe83qwkeezygv0xqd2m0cktxj0`) and the
  exact fresh mainnet destination address recorded.
- [ ] Confirmation targets (§1.4 #6) and the grind budget abort line (§6)
  set explicitly.
- [ ] Full dress rehearsal of the chosen D1 path on regtest or signet
  with mainnet-shaped amounts (300,000-sat output, chosen helper and
  `fee_sat` values), including bundle audit, grind (or recorded-hit
  replay), verify-hit, assembly, and `-acceptnonstdtxn=1`
  `testmempoolaccept` for both transactions.

### Gate G1 — Signet actuals locked (still no mainnet funds)

- [ ] Signet run complete end-to-end: spend confirmed on public signet
  and independently verified per QSB-SIGNET-MILESTONE-65.md
  ("Independent Third-Party Verification").
- [ ] Signet actuals verified as carried over from §1 into Appendix B:
  funding txid
  `a8cf538d7aa08ffe12e7b2db5abc92f7d87b7bd4148b90380b3c44a310fbaba5`
  (signet block 335509), helper 50,000 sat, `fee_sat` 100,000 sat,
  destination output 250,000 sat to
  `qst1qt62ekz5lhzgsxe83qwkeezygv0xqd2m0cktxj0`, Stage 1 pin at
  sequence 2147488397 / locktime 807047881; remaining actuals filled
  in: spend txid, vsizes and fees paid, solver build, grind wall time
  per stage, GPU model/count, observed cost.
- [ ] §1.2 and §2.1 numbers re-derived from actuals; any estimate that
  moved materially (spend vsize above the 3,500-vB estimate top, grind
  cost above the 3× budget) is re-budgeted here, before funding.

### Gate G2 — Miner terms agreed (still no mainnet funds)

- [ ] §4.2 terms for **both** transactions agreed in writing with the
  miner/pool; submission mechanics tested with a dummy payload if the
  service supports it.
- [ ] Funding feerate and spend `fee_sat` finalized against the miner's
  floor and the live fee market, with spend headroom per §1.2.

### Step 1 — Wallet preparation

- [ ] Dedicated mainnet wallet created, encrypted; fresh funding and
  helper keys generated (§2.2).
- [ ] Wallet funded to the Gate-G1-derived total; funding inputs and the
  helper UTXO confirmed as separate UTXOs; helper locked with
  `lockunspent`.
- [ ] QSB material for the funding output generated via the D1 path;
  `wallet.dat` backed up **and backup verified to open** (§1.4 #7).

### Step 2 — Funding build and sign (offline until Gate G3)

- [ ] Funding transaction built: QSB output exactly 300,000 sat, script
  size and dust check pass (`GetDustThreshold` runtime value), change to
  the run wallet, fee matches Gate G2 terms.
- [ ] Signed; mainnet `testmempoolaccept` rejects with the expected
  policy-only reason (and no other defect — §4.3 explains why no mainnet
  node can return `allowed: true` here); hex, txid, vsize, weight,
  feerate recorded.
- [ ] Evidence pack (§4.3) assembled for the funding transaction.

### Gate G3 — MAINTAINER FINAL GO (before any mainnet broadcast)

- [ ] **The maintainer reviews Gates G0–G2 evidence, the signed funding
  hex, amounts, destination, and miner terms, and gives an explicit,
  recorded go.** Nothing before this line has touched mainnet; everything
  after it is irreversible. No go, no submission — the run parks here
  indefinitely at zero cost.

### Step 3 — Funding submission and confirmation watch

- [ ] Funding hex submitted **only** via the §4 channel (never
  `sendrawtransaction` to public peers as the inclusion mechanism).
- [ ] Watch for inclusion; record block height/hash at 1 confirmation.
- [ ] Wait for the Gate-G0 confirmation target (§1.4 #6) with no reorg
  past the funding block before proceeding.

### Step 4 — Bundle export and publication

- [ ] Template frozen: funding outpoint, helper outpoint and value,
  destination, `fee_sat` — read back and confirmed against Appendix B.
- [ ] `grind_bundle.json` exported via the D1 path; audit passes
  (`contains_preimages: false`); bundle SHA-256 recorded.
- [ ] Bundle published to the grinder (the signet pattern: posted to
  Bernardo). Publication is safe by design (§3.1) and is not a broadcast.

### Step 5 — Grind

- [ ] Grind runs per §3 with checkpointing; stage hits recorded as they
  land; wall time, hardware, and cost logged against the §3.3 budget.
- [ ] Returned tuple matches the §3.4 contract exactly.

### Step 6 — Verify-hit (independent QA)

- [ ] QA runs `qsb_signet_grind.py verify-hit` (or the D1 equivalent)
  against the recorded bundle — all three puzzles, zero trust in the
  grind side. QA verdict recorded with the bundle SHA-256 and the four
  solution values it covers. (This plan does not self-certify: the QA
  verdict is QA's to give, on the execution head, per repo rules.)
- [ ] Fee-market re-check: `fee_sat` still clears the miner's floor. If
  not, §6 applies (regrind decision, not a quiet fee edit).

### Step 7 — Spend assembly

- [ ] Spend assembled via the D1 path: QSB scriptSig from the verified
  hit, helper `vin[0]` signed, `VerifyScript` passes, one output to the
  recorded destination with the exact §1.2 value.
- [ ] Mainnet `testmempoolaccept` rejects with the expected policy-only
  reason and no script/consensus failure (§4.3); hex, txid, vsize,
  weight, feerate recorded; spend evidence pack (§4.3) assembled.
  **Assembled ≠ submitted.**

### Gate G4 — Maintainer confirmation for spend handoff

- [ ] Maintainer confirms the assembled spend (destination, output
  value, fee) and authorizes handoff. This is the last point at which
  the run can stop with funds merely locked, not moved: after handoff,
  revealed HORS preimages are public and the material is burned (§6).

### Step 8 — Miner handoff and confirmation watch

- [ ] Spend hex + evidence pack handed to the miner contact via the §4
  channel; submission receipt recorded.
- [ ] Watch to 1 confirmation, then to the Gate-G0 target; record block
  height/hash; monitor for reorg past either transaction's block.
- [ ] Independent verification from a stock node, mirroring the signet
  runbook: funding output is the bare QSB script at the recorded vout;
  spend consumes it at `vin[1]` with the helper at `vin[0]`; destination
  received the recorded value. Publish txids to issue #65 for third-party
  verification. The milestone claim waits for the confirmation target,
  not for 1 confirmation.

## 6. Abort conditions

"Abort" means stop at the current step, record why in Appendix B, and
return to the named gate. Before Gate G3 every abort costs nothing but
time; after Step 3, funds are locked in the QSB output and an abort means
parking until the blocker clears — which is why Gates G0–G2 exist.

| When | Abort if | Then |
| --- | --- | --- |
| G0 | Issue #65 thread contradicts this plan on amounts, structure, or pass criteria | Correct the plan on the issue first; do not improvise |
| G0 | Neither D1 tooling path passes review | Run stops. No mainnet QSB run happens on unreviewed construction tooling |
| G0/G1 | Dress rehearsal fails at any step (audit, verify-hit, `testmempoolaccept`) | Fix on regtest/signet; mainnet schedule slips, never shortcuts |
| G1 | Signet run has not completed end-to-end, or its spend fails independent verification | Mainnet does not start. The rehearsal gates the run by the maintainer's own direction |
| G1 | Signet actuals blow the budget (grind > 3× estimate, spend vsize > estimate range top) | Re-budget with maintainer approval or stop; do not absorb silently |
| G2 | No miner/pool agrees in writing to mine **both** transactions, or terms demand custody/keys/prepayment beyond embedded fees | Stop before funding. A funded output with no agreed spend path strands 300,000 sat |
| Step 1 | Backup cannot be verified, wallet unencrypted, or helper/funding UTXOs cannot be isolated and locked | Do not generate funding material until fixed |
| Step 2 | Dust check fails at the runtime threshold, or mainnet `testmempoolaccept` reports anything beyond the expected policy-only rejection (bad input signature, malformed tx) | Rebuild; any surprise here invalidates §4.3's evidence and returns to G0 |
| G3 | Maintainer go not given, or given for different amounts/destination/terms than recorded | No submission. Re-record and re-approve; never submit on a stale go |
| Step 3 | Funding not included within the miner's stated latency | Escalate with the miner contact using the evidence pack; do not public-broadcast as a fallback and do not rebuild with a higher fee without maintainer approval (a second funding attempt risks two live outputs on one-time material confusion — the original must be definitively dead first) |
| Step 3 | Reorg removes the funding block before the confirmation target | Return to Step 3 watch if the tx re-enters a block identically; if the funding txid changes in any rebuild, the bundle (not yet exported) must bind to the new outpoint |
| Step 4 | Bundle audit finds secrets (`contains_preimages` not `false`), or any template input differs from Appendix B | Do not publish. Re-export; if the audit tool itself is suspect, stop at G0 for tooling review |
| Step 5 | Grind exceeds the Gate-G0 budget line (default **ESTIMATE**: 3× §3.3 expectation), or a checkpoint's bundle hash mismatches | Pause and re-budget with the maintainer; discard foreign checkpoints. Funds stay safely locked — time pressure is not a reason to proceed |
| Step 5/6 | Grind side returns anything outside the §3.4 contract, or verify-hit fails any puzzle | Treat the hit as void; regrind or change grinder. Never sign against an unverified hit |
| Step 6 | Fee market has moved so `fee_sat` no longer clears the miner's floor | Maintainer decision: renegotiate terms, wait for the market, or re-export + regrind at a higher `fee_sat`. Editing the fee without regrinding is impossible (§1.2) — do not attempt it |
| Step 7 | `VerifyScript` fails on the assembled spend, or mainnet `testmempoolaccept` reports a script/consensus failure beyond the expected policy-only rejection | Do not hand off. Diagnose against the verified hit and bundle; a mismatch here means the D1 assembly path is broken (return to G0) |
| G4 | Maintainer does not confirm handoff | Park with funds locked. The assembled hex is discarded or sealed; its preimages become public only on submission, so an unsubmitted assembly does not burn the material — but the same hit must never be assembled into two different spends |
| Step 8 | Miner reports template rejection, or inclusion stalls past agreed latency | Work the evidence pack with the named contact; try the §4.2 fallback route with maintainer approval. The submitted spend's preimages are now public: the material is burned for any other spend, so the only paths are inclusion of **this** transaction or, after it is definitively unmineable, a maintainer-approved recovery plan written as a new document — never an improvised second spend reusing revealed preimages |
| Any step | HORS material, `wallet.dat`, or any private key is exposed, requested by a counterparty, or found in a bundle/checkpoint/log | Halt the run. If exposure precedes funding, discard the material and regenerate; if it follows funding, treat the output as compromised, inform the maintainer immediately, and write the salvage plan before any further broadcast |
| Any step | Helper UTXO is spent by anything other than the assembled spend | Bundle and grind are void (the template binds to that outpoint). Return to Step 1 with a fresh helper; if funding already confirmed, only the bundle/export/grind restart — the QSB output itself is unaffected |

## Appendix A — What "done" means for #65

The run is complete when all of the following are public and checkable by
anyone with a stock Bitcoin node: the funding txid and its bare-script
vout; the spend txid, its block, and its confirmation count at or past
the Gate-G0 target; the bundle SHA-256; the four grind solution values;
and the filled Appendix B. Per the signet runbook's keeping-issues-open
rule, #65 (and #41) stay open until the spend is confirmed **and**
independently verified — the operator's own node saying so is necessary,
not sufficient.

## Appendix B — Run record (fill in during execution; empty by design)

| Field | Value |
| --- | --- |
| Plan-vs-issue diff done by / date (G0) | |
| D1 tooling path chosen; review ref; local-build diff hash if D1-b | |
| Destination type and address | |
| Confirmation targets (funding / spend) | |
| Grind budget abort line | |
| Signet actuals: funding txid:vout, spend txid, vsizes, fees, helper value, `fee_sat`, destination type | |
| Signet actuals: solver build, per-stage wall time, GPU model/count, observed cost | |
| Miner/pool, contact, written terms ref (funding + spend) | |
| Mainnet funding: txid, vout, vsize, weight, feerate, fee paid | |
| Mainnet funding: block height/hash, confirmations at export | |
| Helper outpoint and value; locked date | |
| `fee_sat` for mainnet spend and derivation | |
| Bundle SHA-256; audit output ref | |
| Grind: who/hardware, per-stage wall time, observed cost | |
| Solution: sequence, locktime, R1 indices, R2 indices | |
| Verify-hit QA verdict (who, date, bundle hash covered) | |
| Maintainer final go (G3): who, when, scope recorded | |
| Spend handoff confirmation (G4): who, when | |
| Mainnet spend: txid, vsize, weight, feerate, output value | |
| Mainnet spend: block height/hash, confirmations at milestone claim | |
| Aborts/pauses encountered and resolutions | |

## References

- [QSB-SIGNET-MILESTONE-65.md](QSB-SIGNET-MILESTONE-65.md) — signet
  runbook mirrored throughout.
- [QSB-ADOPTION.md](QSB-ADOPTION.md) — `QSB_BLOCK` gating, issue #162
  sender rule, mainnet precedent (block 964,199).
- [QSB-V2-GRIND-REDUCTION.md](QSB-V2-GRIND-REDUCTION.md) — 8-way recovery,
  cost table, CPFP rejection.
- [SIGNET-QSB-PRIVACY-PLAYBOOK.md](SIGNET-QSB-PRIVACY-PLAYBOOK.md) —
  operator playbook, bundle hygiene, one-time material rules.
- `contrib/mastercoin/qsb/README.md` — solver, fleet, checkpoint tooling.
- `src/omnicore/rules.cpp` (`QSB_BLOCK`), `src/omnicore/qsb/qsb_rpc.cpp`
  (`EnsureQSBNetworkAllowed`, dust check, RPC surface),
  `src/policy/policy.cpp` (`QSB_BARE` standardness gate),
  `src/script/script.h` (`MAX_SCRIPT_SIZE`, `MAX_OPS_PER_SCRIPT`).


