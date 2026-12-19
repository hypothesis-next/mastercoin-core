# QSB Signet Milestone (#65) — Execution & Independent Verification Runbook

Tracking issue: `mastercoin-MSC/mastercoin-core#65` (Keep `#65` and `#41` open until a live Signet spend is confirmed and independently verified).

## Attribution

> QSB designed and led by David Johnston (OmniLayer/Omni-QSB), implemented
> by Bernardo, based on Config A from the QSB paper by Avihu Levy, MIT
> licence, adopted into mastercoin-core with attribution.

## Prerequisites (All Merged / Ready on `maintained`)

1. **Signet ConsensusParams & Checkpoints (#89)** — `CSigNetConsensusParams` with `QSB_BLOCK = 0`, `GENESIS_BLOCK = 1`, empty checkpoints, `qst1...` QSB Bech32 HRP.
2. **PR-1 Consensus Recognition & Policy Hardening (#52 + #97)** — `TX_QSB_BARE` recognition, full-script `QSBHash`, symmetric `IsStandard`/`AreInputsStandard` non-standardness on mainnet.
3. **PR-2 Addressing & Non-Payable Guards (#108 + #126)** — `qs1`/`qst1`/`qsrt1` validation; descriptors, `bitcoin-tx`, and Omni builders reject bare `QSBHash` outputs without their full script.
4. **PR-3 Wallet, Spend Builder, Audit Hardening & Grind Exporter (#110 + #126)** — CSPRNG HORS key generation, 201/201 Config A script assembler, strict BIP 66 low-S DER + all-4-`recid` recovery, helper `vin[0]` signing + `VerifyScript`, **QSB → pending QSB** spend destinations, and public-only `exportqsbgrind`.

---

## Important Note on Non-Standard Relay on Signet

Bare Config A QSB scripts (~9,783 bytes, non-cleanstack) are **consensus-valid** on Bitcoin, but **non-standard** under default mempool policy (`-acceptnonstdtxn=0`).

- Start your local Signet node with `-acceptnonstdtxn=1` so local `fundqsbaddress` and `testmempoolaccept` accept bare QSB outputs/inputs.
- **Public Signet miners:** Standard public Signet peers will not relay bare ~9.78 KB scripts unless a Signet block producer accepts non-standard transactions (or submits directly to a Signet miner). If public Signet peers reject non-standard relay, either submit directly to a cooperating public Signet miner or run a publicly verifiable custom Signet (whose `-signetchallenge` and block explorer / seed peer are published on #65 per the issue fallback plan).
- **Post-quantum hygiene:** QSB pending and funded key material is now durably persisted in `wallet.dat` (AES-256-CBC encrypted when your wallet is encrypted — run `encryptwallet` and back up `wallet.dat` after funding; `exportqsbgrind` works even while the wallet stays locked). Never reuse HORS material across multiple public mempool broadcasts.

---

## Step-by-Step Execution (Local Node + GPU Box)

### 1. Build and Sync Signet Node

```sh
./autogen.sh && ./configure && make -j"$(nproc)"
src/mastercoind -signet -acceptnonstdtxn=1 -daemon
src/mastercoin-cli -signet createwallet qsb_signet
src/mastercoin-cli -signet -rpcwallet=qsb_signet getnewaddress
```
*(The autotools primary targets are `src/omnicored` and `src/omnicore-cli`; `src/mastercoind` and `src/mastercoin-cli` are aliases installed alongside them (symlinks on Unix, copies on Windows). `-txindex=1` is optional because `registerqsbfunding` reads confirmed outputs directly from the UTXO set.)*

Fund that address from a Signet faucet with at least **0.002 sBTC** (enough for: a QSB funding output >= 35,000 sats, a small classical helper UTXO for `vin[0]`, and fees). Confirm at least 2 UTXOs in `listunspent` (one to fund QSB, one small UTXO to act as helper `vin[0]`).

### 2. Create & Fund the QSB Address (and Optional QSB-to-QSB Destination)

```sh
# Wait for the pregen pool to populate
src/mastercoin-cli -signet -rpcwallet=qsb_signet qsbpoolstatus

# Create the source QSB address (qst1... + shareable qsbt1... payment code)
src/mastercoin-cli -signet -rpcwallet=qsb_signet createqsbaddress

# Fund the QSB address (0.001 sBTC = 100,000 sats, well above the ~29,826 sat dust threshold)
src/mastercoin-cli -signet -rpcwallet=qsb_signet fundqsbaddress <QSB_ADDR_1> 0.001

# Optional (recommended for pure QSB -> QSB rotation without classical output pubkey exposure):
src/mastercoin-cli -signet -rpcwallet=qsb_signet createqsbaddress
# -> yields <QSB_ADDR_2> (or use another party's single-string qsbt1... payment code)
```

Wait for `<FUND_TXID>` to confirm on Signet (`getrawtransaction <FUND_TXID> true`).

### 3. Export the Public-Only Grind Bundle (Zero Preimages Leave the Wallet)

```sh
python3 contrib/mastercoin/qsb/qsb_signet_grind.py prepare \
  --cli "src/mastercoin-cli -signet" \
  --rpcwallet qsb_signet \
  --txid <FUND_TXID> \
  --vout <FUND_VOUT> \
  --destination <DEST_ADDR_OR_QSBT1_PAYMENT_CODE> \
  --fee-sat 31000 \
  --out grind_bundle.json
```

Verify `contains_preimages` is `false` — `grind_bundle.json` contains **only** public transaction fragments, the public ~9.78 KB scriptPubKey, `pin_sig`/`sig_r1`/`sig_r2`, the 300 public 9-byte `dummy_sigs`, and precomputed secp256k1 scalar constants (`gpu_ec_constants`). It is safe to copy `grind_bundle.json` to an untrusted GPU box or cloud GPU fleet.

### 4. Run the Config A GPU Grind

Expected search work for Config A (`n=150`, `R1 = 8 + 1b`, `R2 = 7 + 2b`, SHA-256 32-byte BIP 66 low-S DER puzzle):
- **Pinning:** ~2^44.2 SHA-256 + secp256k1 point-recovery evaluations over `(qsb_sequence, locktime)` using `pin_prefix_hex` + `serialized_output_hex`.
- **Round 1:** ~2^44.2 evaluations over 9-of-150 `round1_dummy_sigs` subsets (with `qsb_sequence` and `locktime` fixed from Pinning).
- **Round 2:** ~2^44.2 evaluations over 9-of-150 `round2_dummy_sigs` subsets.
- **Total:** ~3 × 2^44.2 evaluations (~2–4 GPU-hours on an 8× RTX 4090 rig / ~\$50–\$100 cloud GPU fleet via `avihu28/Quantum-Safe-Bitcoin-Transactions/config_a/gpu`).

**Built-in midstate-cached CUDA auto-runner & live multi-GPU fleet:** Mastercoin Core ships a self-contained dual-target CUDA / C++17 solver (`contrib/mastercoin/qsb/qsb_grinder.cu`) + auto-runner (`qsb_gpu_runner.py`) with SHA-256 midstate caching (even for ~9.8 KB QSB→QSB outputs), an 8-bit precomputed $G$ table, dual-`recid` recovery, Montgomery batch inversion, and spendable-only `nSequence`/`nLockTime` ranges:

```sh
# Single-machine 1-command auto-build & grind (writes Mastercoin-Qt gpu_solution.json):
python3 contrib/mastercoin/qsb/qsb_gpu_runner.py run \
  --bundle grind_bundle.json --checkpoint grind_checkpoint.json --solution-out gpu_solution.json

# Or zero-babysitting multi-GPU / multi-provider / collaborative fleet (auto-switches Pinning -> R1 & R2):
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py fleet serve --bundle grind_bundle.json
python3 contrib/mastercoin/qsb/qsb_gpu_runner.py worker --coordinator http://127.0.0.1:8765 --token <TOKEN>
```
*(Offline air-gapped coordination via `qsb_cloud_gpu.py fleet plan`, `checkpoint merge`, and `checkpoint export-solution` is also supported; see `contrib/mastercoin/qsb/README.md`.)*

Record:
- `SOLVED_SEQUENCE` (`uint32`)
- `SOLVED_LOCKTIME` (`uint32`)
- `SOLVED_R1_INDICES` (JSON array of 9 distinct ints in `[0, 149]`)
- `SOLVED_R2_INDICES` (JSON array of 9 distinct ints in `[0, 149]`)
- Wall time, GPU model/count, and observed cost (for Issue #65 Done-state item 3).

### 5. Independently Verify the GPU Hit, Assemble Signed Spend, and Broadcast

```sh
# 1) Offline cryptographic verification of all 3 puzzles (zero trust in GPU box)
python3 contrib/mastercoin/qsb/qsb_signet_grind.py verify-hit \
  --bundle grind_bundle.json \
  --sequence <SOLVED_SEQUENCE> \
  --locktime <SOLVED_LOCKTIME> \
  --round1-indices '<SOLVED_R1_INDICES>' \
  --round2-indices '<SOLVED_R2_INDICES>'

# 2) Assemble QSB scriptSig + sign helper vin[0] (verified with VerifyScript) + testmempoolaccept
python3 contrib/mastercoin/qsb/qsb_signet_grind.py assemble \
  --cli "src/mastercoin-cli -signet" \
  --rpcwallet qsb_signet \
  --bundle grind_bundle.json \
  --sequence <SOLVED_SEQUENCE> \
  --locktime <SOLVED_LOCKTIME> \
  --round1-indices '<SOLVED_R1_INDICES>' \
  --round2-indices '<SOLVED_R2_INDICES>' \
  --test-accept \
  --broadcast
```

If `<DEST_ADDR>` was a pending QSB address (`dest_is_qsb: true`), register the newly created QSB output immediately after broadcast (or share `<SPEND_TXID>:0` with the recipient if you paid an external `qsbt1...` payment code):

```sh
src/mastercoin-cli -signet -rpcwallet=qsb_signet registerqsbfunding <QSB_ADDR_2> <SPEND_TXID> 0
```

---

## Independent Third-Party Verification (#65 Done-State Item 2)

Anyone running `maintained` synced on the same Signet can independently verify the milestone transaction with zero trust:

```sh
# 1. Verify the funding output is recognized as consensus TX_QSB_BARE with its qst1... address
src/mastercoin-cli -signet getrawtransaction <FUND_TXID> true
# Confirm vout[<FUND_VOUT>].scriptPubKey.type == "qsb_bare" and address starts with "qst1"

# 2. Verify the spending transaction is confirmed in a block and spends <FUND_TXID>:<FUND_VOUT> at vin[1]
src/mastercoin-cli -signet getrawtransaction <SPEND_TXID> true
# Confirm confirmations >= 1, vin[1].txid == <FUND_TXID>, vin[1].vout == <FUND_VOUT>,
# and (for QSB->QSB) vout[0].scriptPubKey.type == "qsb_bare"

# 3. Verify block consensus validity directly
src/mastercoin-cli -signet getblock <SPEND_BLOCKHASH> 2
```
