# Quantum-Safe Bitcoin (QSB) — Cloud & Local GPU Grind Toolkit

Spend a Quantum-Safe Bitcoin (QSB Config A HORS) UTXO using whichever GPU option fits your privacy preference — **zero private keys or HORS preimages ever leave your computer**.

[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/mastercoin-MSC/mastercoin-core/blob/main/contrib/mastercoin/qsb/qsb_colab_grinder.ipynb)

## Choose Your Privacy Tier

| Option | Privacy | Account Needed? | Setup |
| --- | --- | --- | --- |
| **1. Local NVIDIA GPU (Built-In Auto-Runner)** | **Maximum** (100% offline, \$0) | None | 1 command: `qsb_gpu_runner.py run --bundle grind_bundle.json` |
| **2. Decentralized GPU (Morpheus / Lumerin)** | **High** (no Google/cloud KYC) | Wallet / API key | Built into `mastercoind` / `omnicored` (`qsb_morpheus_client` + `qsb_lumerin_transport`) |
| **3. Ephemeral Cloud GPU (RunPod / Vast.ai / SSH)** | **Medium-High** (no Google login) | Provider only | `qsb_cloud_gpu.py export-paste --provider runpod` + `qsb_gpu_runner.py run` |
| **4. One-Click Google Colab** | **Standard** (public nonce only; zero keys) | Google login | Click **Open In Colab** above & paste your `QSB1:...` token (or `COORDINATOR_URL`) |
| **5. Live Auto-Coordinating Mixed Fleet (Best Multi-GPU)** | **Your choice** (zero keys ever leave local wallet) | Whichever providers you include | Start `qsb_cloud_gpu.py fleet serve`, run `qsb_gpu_runner.py worker` on every GPU! |

> **Why cloud GPUs cannot steal your funds:** `exportqsbgrind` exports only the public unsigned transaction template and hash target. `qsb_cloud_gpu.py` and `qsb_gpu_runner.py` audit every bundle and refuse to emit or run anything containing secret-like fields. When the GPU(s) return `(sequence, locktime, round1_indices, round2_indices)`, your local wallet cryptographically verifies the hit (`verify_solution`) before signing with your private HORS preimages inside `mastercoind` (`omnicored`).

## Built-In Midstate-Cached CUDA / C++17 Solver (`qsb_grinder.cu`)

Mastercoin Core now ships a self-contained dual-target CUDA / C++17 Config A solver (`qsb_grinder.cu`) with `qsb_gpu_runner.py` — **no manual wiring or editing of external solver code required**:

- **SHA-256 midstate caching:** Stage 1 (Pinning) caches the SHA-256 midstate right up to `nLockTime` (reducing GPU hashing to **1–2 blocks per candidate**, even for ~9.8 KB QSB→QSB outputs!). Stages 2 & 3 (Round 1 / Round 2) iterate 7-subset prefixes in high-tail colex order so ~70–95% of `scriptCode` stays pre-hashed in the midstate.
- **8-bit precomputed affine table for $k \cdot G$:** At most 31 mixed additions and **0 point doublings** per candidate.
- **8-way EC recovery + Montgomery batch inversion:** Computes $Z = (-z \cdot r^{-1}) G$ once and evaluates `recid = 0..3` ($Z \pm P_0$ at $x = r$, plus $Z \pm P_2$ at $x = r + N$ for dual-on-curve $r \in \{2, 4, 6\}$) across both 33-byte compressed and 65-byte uncompressed `key_nonce` encodings — **up to 8 puzzle tries per $k \cdot G$ (~4× throughput)**, with 1 modular inversion per 128 points (256 hashes).
- **3-byte early-exit DER filter** (`0x30 0x1d 0x02`) before strict BIP 66 low-S DER validation.
- **Spendable-only Pinning search:** Restricts `qsb_sequence` to `0x80000000..0xFFFFFFFE` (BIP 68 disabled) and `nLockTime` to `[500_000_000, 1_500_000_000)` (always final) so GPUs never waste time on timelocked hits.

## 1-Command Local / Cloud Standalone Run

```sh
# 1. Export public-only grind bundle from Mastercoin-Qt (Alt+0) or CLI:
python3 contrib/mastercoin/qsb/qsb_signet_grind.py prepare \
  --txid <FUNDING_TXID> --vout <VOUT> --destination <DEST_ADDR> \
  --out grind_bundle.json

# 2. Auto-compile CUDA (auto-detects sm_XX) and run all 3 stages with atomic checkpoints:
python3 contrib/mastercoin/qsb/qsb_gpu_runner.py run \
  --bundle grind_bundle.json \
  --checkpoint grind_checkpoint.json \
  --solution-out gpu_solution.json

# 3. Load gpu_solution.json in Mastercoin-Qt (Quantum Alt+0 -> "Load GPU Solution JSON...")
#    OR assemble & broadcast via CLI:
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint assemble-cmd \
  --checkpoint grind_checkpoint.json --bundle grind_bundle.json
```

## Combine Multiple GPUs, Cloud Providers & People (Live Auto-Switching Fleet Mode)

Throw **any mix of hardware** at a single QSB spend — local RTX PCs + RunPod/Vast.ai + Google Colab + a friend's PC — with **zero babysitting**:

```sh
# 1. On your local machine, start the zero-secret HTTP coordinator (prints a 256-bit Bearer token):
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py fleet serve \
  --bundle grind_bundle.json \
  --checkpoint grind_checkpoint.json \
  --solution-out gpu_solution.json \
  --bind 127.0.0.1 --port 8765

# 2. Run this ONE command on EVERY GPU box (tunnel over SSH for remote pods, or paste
#    COORDINATOR_URL + COORDINATOR_TOKEN into Step 1 of Google Colab):
python3 contrib/mastercoin/qsb/qsb_gpu_runner.py worker \
  --coordinator http://127.0.0.1:8765 \
  --token <BEARER_TOKEN> \
  --worker rtx4090-1
```

What happens automatically:
- Fast GPUs lease more chunks dynamically; if a Colab session disconnects, its expired chunk is **automatically reclaimed** and given to another GPU.
- The millisecond **any** GPU solves Stage 1 (`pinning`), the coordinator verifies the hit, signals every other worker via `/v1/heartbeat` to **stop Pinning immediately**, and splits them across **Round 1 & Round 2 in parallel**.
- The millisecond all 3 stages are solved, the coordinator writes a Mastercoin-Qt compatible `gpu_solution.json` and shuts all workers down cleanly!

### Offline / Static Multi-GPU Fleet Plan (No Live Server Needed)

Prefer zero network ports (air-gapped or manual copy-paste across providers/friends)? Use `fleet plan` + `checkpoint merge`:

```sh
# 1. Stage 1 (Pinning): split non-overlapping ranges across your entire mixed fleet in ONE command
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py fleet plan \
  --bundle grind_bundle.json \
  --workers "local:rtx4090:2,runpod:8x4090:8,colab:a100:2,peer:david-4060:1"

# 2. Record Pinning hit, then re-run `fleet plan` to split Round 1 & Round 2 in parallel:
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint record-hit \
  --checkpoint grind_checkpoint.json --stage pinning \
  --sequence <SEQ> --locktime <LT> --worker runpod:8x4090

# 3. Merge separate checkpoint files (verifies bundle_sha256, zero secrets & matching Pinning values):
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint merge \
  --out grind_checkpoint.json pc_ckpt.json colab_ckpt.json runpod_ckpt.json

# 4. Export Mastercoin-Qt gpu_solution.json or CLI assemble command:
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint export-solution \
  --checkpoint grind_checkpoint.json --out gpu_solution.json
```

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
