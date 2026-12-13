# Quantum-Safe Bitcoin (QSB) — Cloud & Local GPU Grind Toolkit

Spend a Quantum-Safe Bitcoin (QSB Config A HORS) UTXO using whichever GPU option fits your privacy preference — **zero private keys or HORS preimages ever leave your computer**.

[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/mastercoin-MSC/mastercoin-core/blob/maintained/contrib/mastercoin/qsb/qsb_colab_grinder.ipynb)

## Choose Your Privacy Tier

| Option | Privacy | Account Needed? | Setup |
| --- | --- | --- | --- |
| **1. Local NVIDIA GPU** | **Maximum** (100% offline, \$0) | None | Run `qsb_signet_grind.py` + local CUDA solver |
| **2. Decentralized GPU (Morpheus / Lumerin)** | **High** (no Google/cloud KYC) | Wallet / API key | Built into `omnicored` (`qsb_morpheus_client` + `qsb_lumerin_transport`) |
| **3. Ephemeral Cloud GPU (RunPod / Vast.ai / SSH)** | **Medium-High** (no Google login) | Provider only | 1-line copy-paste from `qsb_cloud_gpu.py export-paste --provider runpod` |
| **4. One-Click Google Colab** | **Standard** (public nonce only; zero keys) | Google login | Click **Open In Colab** above & paste your `QSB1:...` token |

> **Why cloud GPUs cannot steal your funds:** `exportqsbgrind` exports only the public unsigned transaction template and hash target. `qsb_cloud_gpu.py` audits every bundle and refuses to emit anything containing secret-like fields. When the GPU returns `(sequence, locktime, round1_indices, round2_indices)`, your local wallet cryptographically verifies the hit (`verify_solution`) before signing with your private HORS preimages inside `omnicored`.

## 3-Step Copy-Paste Flow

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

### Step 3 — Verify & sign locally (or paste into Mastercoin-Qt → Quantum tab `Alt+0`)
```sh
python3 contrib/mastercoin/qsb/qsb_signet_grind.py assemble \
  --bundle grind_bundle.json \
  --sequence <SEQUENCE> \
  --locktime <LOCKTIME> \
  --round1-indices '[...]' \
  --round2-indices '[...]' \
  --test-accept
```

## Crash-Proof Checkpoint & Resume (Colab Disconnects, Reboots, Multi-GPU)

QSB Config A grinding is **stateless** across random nonce ranges and splits cleanly into 3 independent stages:

1. **Stage 1 (`pinning`)**: solves `(sequence, locktime)` (~2^44.2 evals).
2. **Stage 2 (`round1`)** & **Stage 3 (`round2`)**: independent once Stage 1 is solved — they can run **in parallel** on separate GPUs or resume on a fresh Colab/RunPod/local box without losing any solved stage.

Use `grind_checkpoint.json` (atomically written via `.tmp` + `os.replace`, bound to your `grind_bundle.json` SHA-256, and guarded against secret keys):

```sh
# 1. Initialize (or verify existing) checkpoint
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint init \
  --bundle grind_bundle.json --checkpoint grind_checkpoint.json

# 2. Claim the next non-overlapping search range when starting or resuming a GPU
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint claim-range \
  --checkpoint grind_checkpoint.json --stage pinning --size 1000000000 --worker rtx4060

# 3. Atomically save each stage hit as soon as it finishes
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint record-hit \
  --checkpoint grind_checkpoint.json --stage pinning --sequence <SEQ> --locktime <LT> --worker rtx4060

# After Stage 1 is solved, Round 1 and Round 2 can run in parallel:
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint record-hit \
  --checkpoint grind_checkpoint.json --stage round1 --indices '[0,1,2,3,4,5,6,7,8]' --worker colab-1
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint record-hit \
  --checkpoint grind_checkpoint.json --stage round2 --indices '[10,20,30,40,50,60,70,80,90]' --worker runpod-1

# 4. Check progress or print the exact local assemble command once all 3 stages are solved
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint status --checkpoint grind_checkpoint.json
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint assemble-cmd \
  --checkpoint grind_checkpoint.json --bundle grind_bundle.json
```

In Google Colab, `qsb_colab_grinder.ipynb` has `ENABLE_DRIVE_CHECKPOINT = True` enabled by default so your checkpoint auto-saves to Google Drive (`MyDrive/mastercoin-qsb/grind_checkpoint_<hash>.json`) and auto-resumes if Colab recycles your session. AI clients connected via `mastercoin-mcp` can also inspect and resume any checkpoint with the `qsb_resume_checkpoint` tool.
