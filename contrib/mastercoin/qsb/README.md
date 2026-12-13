# Quantum-Safe Bitcoin (QSB) — Cloud & Local GPU Grind Toolkit

Spend a Quantum-Safe Bitcoin (QSB Config A HORS) UTXO using whichever GPU option fits your privacy preference — **zero private keys or HORS preimages ever leave your computer**.

[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/mastercoin-MSC/mastercoin-core/blob/maintained/contrib/mastercoin/qsb/qsb_colab_grinder.ipynb)

## Choose Your Privacy Tier

| Option | Privacy | Account Needed? | Setup |
| --- | --- | --- | --- |
| **1. Local NVIDIA GPU** | **Maximum** (100% offline, \$0) | None | Run `qsb_signet_grind.py` + local CUDA solver |
| **2. Decentralized GPU (Morpheus / Lumerin)** | **High** (no Google/cloud KYC) | Wallet / API key | Built into `mastercoind` / `omnicored` (`qsb_morpheus_client` + `qsb_lumerin_transport`) |
| **3. Ephemeral Cloud GPU (RunPod / Vast.ai / SSH)** | **Medium-High** (no Google login) | Provider only | 1-line copy-paste from `qsb_cloud_gpu.py export-paste --provider runpod` |
| **4. One-Click Google Colab** | **Standard** (public nonce only; zero keys) | Google login | Click **Open In Colab** above & paste your `QSB1:...` token |
| **5. Mixed GPU Fleet (Combine Any of 1–4 + Friends)** | **Your choice** (zero keys ever leave local wallet) | Whichever providers you include | 1 command: `qsb_cloud_gpu.py fleet plan --bundle grind_bundle.json --workers ...` |

> **Why cloud GPUs cannot steal your funds:** `exportqsbgrind` exports only the public unsigned transaction template and hash target. `qsb_cloud_gpu.py` audits every bundle and refuses to emit anything containing secret-like fields. When the GPU(s) return `(sequence, locktime, round1_indices, round2_indices)`, your local wallet cryptographically verifies the hit (`verify_solution`) before signing with your private HORS preimages inside `mastercoind` (`omnicored`).

## 3-Step Copy-Paste Flow (Single Provider)

### Step 1 — Export a public-only grind bundle locally
```sh
python3 contrib/mastercoin/qsb/qsb_signet_grind.py prepare \
  --txid <FUNDING_TXID> --vout <VOUT> --destination <DEST_ADDR> \
  --out grind_bundle.json
```

### Step 2 — Generate your 1-click Colab token or RunPod/Vast.ai 1-liner
```sh
# For 1-click Google Colab:
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py export-paste --bundle grind_bundle.json --provider colab

# For RunPod / Vast.ai / any SSH GPU box (more private, no Google login):
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py export-paste --bundle grind_bundle.json --provider runpod

# For Morpheus / Lumerin decentralized GPU:
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py export-paste --bundle grind_bundle.json --provider morpheus
```

### Step 3 — Verify & sign locally (or load into Mastercoin-Qt → Quantum tab `Alt+0`)
```sh
python3 contrib/mastercoin/qsb/qsb_signet_grind.py assemble \
  --bundle grind_bundle.json \
  --sequence <SEQUENCE> \
  --locktime <LOCKTIME> \
  --round1-indices '[...]' \
  --round2-indices '[...]' \
  --test-accept
```

## Combine Multiple GPUs, Cloud Providers & People (1-Command Fleet Mode)

Yes — **you can freely mix any combination of GPUs, cloud providers, and collaborators on a single QSB transaction**! Because Config A grinding is stateless across non-overlapping search ranges (and **Round 1** and **Round 2** are completely independent once **Stage 1 Pinning** hits), you can run your local RTX GPU, a RunPod/Vast.ai pod, Google Colab, Morpheus, and a friend's PC (`peer:...`) at the same time — with **zero private keys ever leaving the sender's wallet**.

Supported `--workers` format: `<provider>:<label>[:<weight>]` where `<provider>` is one of `local`, `runpod`, `vast`, `colab`, `morpheus`, `ssh`, or `peer`, and `<weight>` (default `1`) scales that worker's non-overlapping range size to match its GPU speed:

```sh
# 1. Stage 1 (Pinning): split non-overlapping ranges across your entire mixed fleet in ONE command
#    (creates/updates grind_checkpoint.json and prints ready-to-paste cards for each worker)
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py fleet plan \
  --bundle grind_bundle.json \
  --workers "local:rtx4090:2,runpod:8x4090:8,colab:a100:2,peer:david-4060:1"

# 2. As soon as ANY worker finds Pinning (sequence, locktime), stop the others and record it:
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint record-hit \
  --checkpoint grind_checkpoint.json --stage pinning \
  --sequence <SEQ> --locktime <LT> --worker runpod:8x4090

# 3. Re-run the EXACT SAME `fleet plan` command — it now detects Pinning is solved and
#    automatically weight-balances your fleet across Round 1 and Round 2 IN PARALLEL
#    (embedding the fixed sequence & locktime into every worker's paste card!):
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py fleet plan \
  --bundle grind_bundle.json \
  --workers "local:rtx4090:2,runpod:8x4090:8,colab:a100:2,peer:david-4060:1"

# 4. (Optional) If workers saved separate checkpoint files (e.g. Colab Google Drive + RunPod + PC),
#    merge them safely into one checkpoint (verifies identical bundle_sha256, zero secrets,
#    and guarantees Round 1/2 hits match the exact same Stage 1 Pinning sequence & locktime):
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint merge \
  --out grind_checkpoint.json pc_ckpt.json colab_ckpt.json runpod_ckpt.json

# 5. Export a Mastercoin-Qt compatible gpu_solution.json (1-click load in Quantum tab Alt+0 ->
#    "Load GPU Solution JSON...") OR emit the local CLI `assemble` command:
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint export-solution \
  --checkpoint grind_checkpoint.json --out gpu_solution.json

python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint assemble-cmd \
  --checkpoint grind_checkpoint.json --bundle grind_bundle.json
```

*(Pass `--json` to `fleet plan` for machine-readable output that AI assistants or automation scripts can parse directly.)*

## Crash-Proof Checkpoint & Resume (Single-Worker / Manual Commands)

QSB Config A grinding splits cleanly into 3 stages:

1. **Stage 1 (`pinning`)**: solves `(sequence, locktime)` (~2^44.2 evals).
2. **Stage 2 (`round1`)** & **Stage 3 (`round2`)**: independent once Stage 1 is solved — they can run **in parallel** on separate GPUs or resume on a fresh Colab/RunPod/local box without losing any solved stage.

`grind_checkpoint.json` is atomically written via `.tmp` + `os.replace`, bound to your `grind_bundle.json` SHA-256, and guarded against secret keys. For manual single-worker control:

```sh
# 1. Initialize (or verify existing) checkpoint
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint init \
  --bundle grind_bundle.json --checkpoint grind_checkpoint.json

# 2. Claim the next non-overlapping search range when starting or resuming a GPU
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint claim-range \
  --checkpoint grind_checkpoint.json --stage pinning --size 100000000 --worker rtx4060

# 3. Atomically save each stage hit as soon as it finishes
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint record-hit \
  --checkpoint grind_checkpoint.json --stage pinning --sequence <SEQ> --locktime <LT> --worker rtx4060

# After Stage 1 is solved, Round 1 and Round 2 can run in parallel:
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint record-hit \
  --checkpoint grind_checkpoint.json --stage round1 --indices '[0,1,2,3,4,5,6,7,8]' --worker colab-1
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint record-hit \
  --checkpoint grind_checkpoint.json --stage round2 --indices '[10,20,30,40,50,60,70,80,90]' --worker runpod-1

# 4. Check progress, export Mastercoin-Qt gpu_solution.json, or print the CLI assemble command
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint status --checkpoint grind_checkpoint.json
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint export-solution \
  --checkpoint grind_checkpoint.json --out gpu_solution.json
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint assemble-cmd \
  --checkpoint grind_checkpoint.json --bundle grind_bundle.json
```

In Google Colab, `qsb_colab_grinder.ipynb` has `ENABLE_DRIVE_CHECKPOINT = True` enabled by default so your checkpoint auto-saves to Google Drive (`MyDrive/mastercoin-qsb/grind_checkpoint_<hash>.json`) and auto-resumes if Colab recycles your session. AI clients connected via `mastercoin-mcp` can also inspect and resume any checkpoint with the `qsb_resume_checkpoint` tool.
