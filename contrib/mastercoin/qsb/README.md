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
