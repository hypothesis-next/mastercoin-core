# Mastercoin Desktop, Privacy & Quantum-Safe Bitcoin (QSB) User Guide

Mastercoin Core gives you full control over **privacy**, **fees**, and **quantum safety** on every transaction — without forcing you to download 600+ GB of blockchain data unless you want to run a full node.

---

## 1. Choose Your Setup (Full Node vs. Zero-Sync Light Mode)

| Setup | Full Blockchain Required? | Best For |
| --- | --- | --- |
| **Mastercoin-Qt (`mastercoin-qt`)** | Yes (`-prune=2000` caps disk to ~2 GB) | Sovereign verification, token issuers, auditors, and local QSB wallet RPCs |
| **Mastercoin Desktop (`mastercoin-desktop --managed --open`)** | **No (0 GB sync, instant start)** | Everyday users who want a modern dark-mode UI, 1-click Shielded daemon startup, and non-custodial light mode via `mastercoin-proxy` |

### One-Click Start (Zero Terminal Config)
- **Mastercoin Desktop:** Run `mastercoin-desktop --managed --open` (auto-generates a 256-bit loopback Bearer token, launches `mastercoin-shielded-wallet` locally, and opens the UI at `http://127.0.0.1:8080`).
- **Mastercoin-Qt:** Run `./mastercoin-qt` (backward-compatible alias: `omnicore-qt`), open the **Shielded** tab (`Alt+8`), and click **Start Local Daemon** — it locates the sibling `mastercoin-shielded-wallet` binary, auto-generates a 256-bit loopback token, and connects automatically.

---

## 2. Unified Contact Book (No More Address Juggling)

Every person in Mastercoin can have up to three single-string address rails (no JSON needed):
1. **Public L1 (`1...` / `3...` / `bc1...`)** — standard Bitcoin/Mastercoin address.
2. **Shielded Hybrid-PQ (`msc1...`)** — universal single-string checksummed unified address encoding `(spend_pk, x25519_pk, mlkem768_ek)` for private, post-quantum encrypted transfers across Mastercoin Desktop, Mastercoin-Qt, and CLI.
3. **Quantum-Safe L1 (`qs1...` / `qst1...` + shareable `qsb1...` / `qsbt1...` payment code)** — QSB Config A bare-script address & checksummed payment code.

In **Mastercoin Desktop → Contacts**, save all three rails under one name (e.g. *Alice* or *David*). When you pick that contact in **Send Studio**, the app automatically fills the right address for whichever rail you choose — and you can copy/share a `.msc-contact.json` card in one click.

---

## 3. Public vs. Private & Programmable Sends

Open **Mastercoin Desktop → Send Studio** to choose your rail and inspect the **Live Pre-Send Security & Cost Receipt** before signing:

| Rail | Visibility | Quantum Protection | Typical User Cost |
| --- | --- | --- | --- |
| **Private & Post-Quantum** *(Default)* | Hidden (sender, receiver, amount, asset & memo) | **ML-KEM-768 + X25519** (harvest-now-decrypt-later safe, **no GPU needed**) | **0 sat on L1** (`0 vB`) |
| **Quantum-Safe L1 (QSB)** *(Signet/Testnet)* | Public on Bitcoin L1 | **QSB Config A HORS** (quantum-safe L1 spend authorization) | L1 fee + ~\$0.15–\$5 GPU grind |
| **Gasless Community Dollar** | Public on Bitcoin L1 | Classical ECDSA | **0 sat user BTC** (paid by `mastercoin-sponsor`) |
| **Public L1 Mastercoin** | Public on Bitcoin L1 | Classical ECDSA | ~197 vB × fee rate + 1,638 sat dust |

### Built-In Safety Guardrails
- **Require Quantum-Safe toggle:** Locks out classical ECDSA rails automatically so you can't accidentally send an unprotected transfer.
- **Privacy Downgrade Warning:** Warns you automatically whenever you move funds from a Shielded note onto a Public L1 rail.
- **Selective Disclosure:** Keep Shielded transfers **Fully Private**, or export a **Read-Only Incoming Auditor View Key** (lets an auditor verify incoming amounts/memos without any spend authority).

---

## 4. Step-by-Step: How to Make a Quantum-Safe Bitcoin (QSB) Spend

> **Receiving** to a `qs1...` / `qst1...` QSB address is **instant (0 GPU)**. You only need a GPU when **spending** a QSB UTXO, and **no cloud GPU ever sees your private keys** — it only searches for a public `nLockTime` nonce over the unsigned transaction template.

Open **Mastercoin Desktop → Quantum Wizard** and follow the 4 guided steps:

### Step 1 — Pick Your GPU Option
| GPU Option | Estimated Time (Config A, ~6.1×10¹³ hashes) | Est. Cost | Privacy |
| --- | --- | --- | --- |
| **Local RTX 4060** | ~1 – 3 days | \$0.00 | **Maximum** (100% offline) |
| **Local RTX 4090** | ~6 – 12 hours | \$0.00 | **Maximum** (100% offline) |
| **Morpheus / Lumerin** | ~45 min – 2 hours | ~\$0.15 – \$2.00 | **High** (decentralized, no Google login) |
| **RunPod / Vast.ai (8× 4090 / 4× H100)** | ~45 min – 2 hours | ~\$2.00 – \$5.00 | **Medium-High** (ephemeral pod, no Google login) |
| **Google Colab** | Free T4: test-only (disconnects) · Pro L4: ~14–34h · Pro+ A100: ~7–17h | Free – Colab Pro+ | **Standard** (zero private keys ever touch Google) |

### Step 2 — Export & Audit Your Public-Only Grind Bundle
Export the public-only job from your local node:
```sh
python3 contrib/mastercoin/qsb/qsb_signet_grind.py prepare \
  --txid <FUNDING_TXID> --vout <VOUT> --destination <DEST_ADDR> \
  --out grind_bundle.json
```
Paste `grind_bundle.json` into **Quantum Wizard → Step 2** and click **Audit Bundle**. Mastercoin Desktop scans every key and displays a green **SAFE: ZERO PRIVATE KEYS DETECTED** badge (or triggers a hard **SECURITY STOP** if any secret key is present).

### Step 3 — Run the GPU Grind (1-Click Colab or Private Cloud 1-Liner)
Generate your compact `QSB1:...` token or 1-liner:
```sh
# 1-Click Google Colab:
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py export-paste --bundle grind_bundle.json --provider colab

# Private Cloud GPU (RunPod / Vast.ai / SSH — no Google login):
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py export-paste --bundle grind_bundle.json --provider runpod

# Decentralized GPU (Morpheus / Lumerin):
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py export-paste --bundle grind_bundle.json --provider morpheus
```
For Google Colab, click **Open in Colab** inside the Quantum Wizard (or in `contrib/mastercoin/qsb/README.md`) and paste your `QSB1:...` token.

### Step 4 — Verify & Sign Locally
Paste the GPU's `(sequence, locktime, round1_indices, round2_indices)` back into **Quantum Wizard → Step 3** (or **Mastercoin-Qt → Quantum tab `Alt+0`**). Your local wallet cryptographically verifies the solution (`verify_solution`) before signing with your private HORS preimages and broadcasting:
```sh
python3 contrib/mastercoin/qsb/qsb_signet_grind.py assemble \
  --bundle grind_bundle.json \
  --sequence <SEQUENCE> --locktime <LOCKTIME> \
  --round1-indices '[...]' --round2-indices '[...]' \
  --test-accept
```

> **Network Note:** QSB is active for public testing on **Signet/Testnet** (`QSB_BLOCK = 0`). On Bitcoin mainnet, `QSB_BLOCK` remains `NEVER_ACTIVATED_BLOCK` until a separate maintainer activation decision.
