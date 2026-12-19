# Signet QSB & Privacy Playbook — Two-Person Light-Mode Test Guide (Antony & David)

A dead-simple, end-to-end guide for testing **Quantum-Safe Bitcoin (QSB)** and **Post-Quantum Shielded Privacy** on Bitcoin Signet between two people — **without downloading the ~650 GB Bitcoin mainnet blockchain** — using **0-GB Light Mode** (`mastercoin-desktop` or `mastercoin-qt -light`), **Pruned Signet (`~550 MB`)**, **CLI**, or by **pointing your AI assistant at `mastercoin-mcp`**.

> **Safety & Network Reminder**
> - Everything in this guide runs on **Signet** (free test coins, zero real BTC at risk).
> - **Zero private keys or HORS preimages ever touch any GPU or AI.** Cloud GPUs only grind a public `nLockTime` nonce, `exportqsbgrind` works even while an encrypted wallet stays **locked**, and `mastercoin-mcp` keeps RPC/wallet secrets locally in memory and defaults to **dry-run previews** before spending.
> - **Crash-proof durable `wallet.dat` persistence:** QSB pending/funded key material and one-time HORS spend latches persist across restarts in `wallet.dat` (AES-256-CBC encrypted when your wallet is encrypted). Run `encryptwallet` and back up `wallet.dat` after creating/funding QSB addresses.
> - **Binary names & UI:** Run **`mastercoin-qt`** (`Mastercoin-Qt.app` on macOS, `mastercoin-qt.exe` on Windows — with the Mastercoin Blue sidebar UI and live **Settings → Theme** switcher), **`mastercoin-desktop`**, **`mastercoind`**, and **`mastercoin-cli`**. These are installed aliases (symlinks on Unix, copies on Windows) of the primary `omnicore-qt`, `omnicored`, and `omnicore-cli` targets; Guix/CI artifacts ship the `omnicore-*` names.

---

## Pick Your No-Full-Blockchain Mode

You **never** need to download the ~650 GB Bitcoin mainnet blockchain to run this test:

| Mode | Disk Used on Your Laptop | Best For |
| --- | --- | --- |
| **A. Mastercoin Desktop Light Shell (`0 GB`)** | **0 MB** | **Fastest 0-GB GUI** for **Instant Private PQ** (`msc1...` universal checksummed addresses, zero JSON) + **Unified Send Studio** + **1-Click QSB Wizard** (when pointed at a local or SSH-tunneled pruned Signet wallet via `--qsb-rpc-addr`). |
| **B. Mastercoin-Qt Light Mode (`-light`, `0 GB`)** | **0 MB** | Native **Mastercoin-Qt** desktop GUI with **0 GB blockchain download** — connects to a trusted `mastercoin-proxy` (`-light -lightproxy=http://127.0.0.1:8338` or **Welcome Wizard → Light Mode (0 GB)** / **Settings → Light Mode…**), skips IBD, and runs the **Shielded** (`Alt+8`) and **Commerce** (`Alt+9`) tabs immediately. |
| **C. Pruned Signet (`-signet -prune=550`)** | **~550 MB – 1 GB** *(syncs in minutes)* | Self-contained local Signet node + QSB wallet (`createqsbaddress` / `fundqsbaddress` / `createqsbspend`) directly on your laptop with zero external servers. Recommended for David (sender) or for hosting the single shared Signet backend. |

**Both GUIs support Shielding (Private PQ) and Quantumizing (QSB):**

| Capability | **Mastercoin Desktop (`mastercoin-desktop`)** | **Mastercoin-Qt (`mastercoin-qt`)** |
| --- | --- | --- |
| **Shielding (Private Hybrid-PQ)** | **Yes (`0 GB` chain)** — universal single-string `msc1...` address (zero JSON), 1-click **Copy `msc1...` Address**, Send Studio & Private Commerce | **Yes (`0 GB` in `-light` or `~550 MB` pruned)** — **Shielded** tab (`Alt+8`), identical universal single-string `msc1...` address (zero JSON) |
| **Quantumizing (QSB Config A)** | **Yes (`0 GB` on laptop)** — 1-click Pool Status, Create, Fund, Export & Audit GPU Bundle, and Sign Spend via `--qsb-rpc-addr` (local or SSH-tunneled pruned wallet) | **Yes (`~550 MB` pruned Signet)** — **Quantum** tab (`Alt+0`), full local Create `qsbt1...`, Fund, Register Funding, Export GPU Bundle, Sign & Broadcast *(in `-light` mode L1 wallet is off)* |

> **Important:** Do **not** pass `-txindex=1` when using `-prune=550` — Bitcoin/Mastercoin Core forbids `-prune` + `-txindex` together (`src/init.cpp:911`), and `registerqsbfunding` / `fundqsbaddress` / `exportqsbgrind` / `createqsbspend` do **not** need `-txindex` because they read confirmed outputs directly from the UTXO set.

---

## Optional: One-Host Shared Light-Mode Backend (So Laptops Download `0 GB`)

If you want **0 GB** of blockchain on *both* laptops (or on Antony's GUI laptop while one box/VPS hosts the tiny pruned Signet node):

1. **On the single Signet host** (1× pruned Signet node, ~550 MB total):
   ```sh
   # Start pruned Signet daemon (no full blockchain, no -txindex)
   mastercoind -signet -prune=550 -acceptnonstdtxn=1 -server=1 -daemon

   # Generate an API key hash and start the hardened read+broadcast proxy on loopback
   API_KEY="$(openssl rand -hex 24)"
   KEY_HASH="$(mastercoin-proxy hash-key "$API_KEY")"
   OMNIPROXY_BACKEND_AUTH="your_rpc_user:your_rpc_pass" \
     mastercoin-proxy serve \
       --listen 127.0.0.1:8332 \
       --backend 127.0.0.1:38332 \
       --key "light:$KEY_HASH:read,broadcast"
   ```
   *(For shared private Shielded transfers between Antony and David, also run `mastercoin-shielded-pool --bind 127.0.0.1:18700` on that host; see Part 3.)*

2. **On any light laptop (`0 GB` blockchain downloaded):**
   Open an encrypted SSH tunnel so the remote proxy/pool (and optional Signet wallet RPC) appear on local loopback (`mastercoin-desktop`, `mastercoin-qt -light`, and `mastercoin-mcp` enforce safe connections):
   ```sh
   ssh -N -L 8338:127.0.0.1:8332 -L 18700:127.0.0.1:18700 user@<SIGNET_HOST>
   ```
   *(If you also want 1-click QSB wallet actions from `mastercoin-desktop` over the tunnel, add `-L 38332:127.0.0.1:38332` and pass `--qsb-rpc-addr 127.0.0.1:38332 --qsb-rpc-wallet qsb_signet`.)*

   Then launch either **0-GB GUI**:
   - **Mastercoin Desktop (`0 GB`):**
     ```sh
     mastercoin-desktop --managed --open \
       --proxy-addr 127.0.0.1:8338 \
       --proxy-key "$API_KEY" \
       --pool-addr 127.0.0.1:18700
     ```
   - **Or Mastercoin-Qt Light Mode (`0 GB`):**
     ```sh
     ./mastercoin-qt -signet -light -lightproxy=http://127.0.0.1:8338
     ```
     *(Or launch `./mastercoin-qt -signet` and pick **Light Mode (0 GB)** in the first-run wizard or **Settings → Light Mode…** — paste your proxy URL + optional API key, click **Test Connection**, and save!)*

---

## Part 1 — For Antony (Receiver · GUI · `0 GB` Light Mode or Pruned Signet)

### Step 1: Launch Your Preferred GUI (No Full Blockchain)

- **Option 1 — Mastercoin Desktop (`0 GB`, fastest for Private PQ `msc1...` + Contacts + 1-Click QSB):**
  ```sh
  mastercoin-desktop --managed --open \
    --proxy-addr 127.0.0.1:8338 \
    --proxy-key "<API_KEY>" \
    --pool-addr 127.0.0.1:18700
  ```
  *(No `mastercoind` needed on your laptop at all! Switch between Private PQ and QSB L1 in the Mastercoin Blue sidebar; for receiving David's first QSB → classical Signet spend, any lightweight Signet `tb1q...` address works.)*

- **Option 2 — Mastercoin-Qt in True `0 GB` Light Mode:**
  - **macOS / Linux:**
    ```sh
    ./mastercoin-qt -signet -light -lightproxy=http://127.0.0.1:8338
    ```
  - **Windows:** Create a shortcut to `mastercoin-qt.exe` and add `-signet -light -lightproxy=http://127.0.0.1:8338` to the Target field (or pick **Light Mode (0 GB)** on first launch / **Settings → Light Mode…**).
  - You get the modern **Mastercoin Blue** sidebar UI (switch Dark/Light/System anytime under **Settings → Theme**), `0 GB` chain sync, and instant access to the **Shielded** (`Alt+8`) and **Commerce** (`Alt+9`) tabs.

- **Option 3 — Self-Contained Mastercoin-Qt GUI in Pruned Signet Mode (`~550 MB`, needed only if you want your own local `qst1...` / `qsbt1...` QSB wallet with zero proxy host):**
  - **macOS / Linux:**
    ```sh
    ./mastercoin-qt -signet -prune=550 -acceptnonstdtxn=1
    ```
  - **Windows:** Create a shortcut to `mastercoin-qt.exe` and add `-signet -prune=550 -acceptnonstdtxn=1` to the Target field.
  - Create or open a Signet wallet (e.g. `qsb_signet`) when prompted, and encrypt it (**Settings → Encrypt Wallet**) so your QSB keys are AES-256-CBC encrypted on disk.
  - *(Optional Tor privacy: **Settings → Options → Network** → check **Connect through SOCKS5 proxy** → `127.0.0.1` port `9050` for Tor daemon or `9150` for Tor Browser → restart.)*

### Step 2: Get Free Signet sBTC (Optional for Receiving, Needed to Send Back)
1. Copy your standard `tb1q...` Signet address (from your light wallet or Mastercoin-Qt **Receive → Create new receiving address**).
2. Paste it into a public Signet faucet:
   - https://signetfaucet.com/
   - https://alt.signetfaucet.com/
   - https://signet.bc-2.jp/
3. Wait 1 Signet block (~10 min) and confirm your sBTC arrived.

### Step 3: Generate Your Single-String Addresses & Share With David (Zero JSON!)
1. **Your Standard Signet Address (for receiving David's first QSB → classical spend):**
   - Copy your `tb1q...` Signet address (`0 GB` chain required to receive!).
2. **Your Universal Shielded Hybrid-PQ Address (`msc1...`, for instant private sends, `0 GB` chain & `0 GPU`):**
   - In **`mastercoin-desktop`** (`0 GB` chain): open **Shielded Layer** → click **Copy `msc1...` Address** (universal checksummed single string, zero JSON!).
   - Or in **Mastercoin-Qt** (works in `0 GB` Light Mode without syncing L1): open the **Shielded** tab (`Alt+8`) → click **Start Local Daemon** (zero-config, auto-generates a 256-bit loopback token) → click **Copy Shielded Address (`msc1...`)** (exact same universal `msc1...` format!).
3. **Your Quantum-Safe Payment Code (`qsbt1...`, optional for receiving direct QSB → QSB or external QSB funding):**
   - In Pruned Signet Mastercoin-Qt (or `mastercoin-desktop --qsb-rpc-addr 127.0.0.1:38332`): open the **Quantum** tab (`Alt+0`) → click **Refresh Pool Status** until `ready >= 1` → click **Create QSB Address** → click **Copy QSB Payment Code (`qsb1...`)** (checksummed single string, zero JSON!).

Send David whichever single-string address matches your test:
- Your `tb1q...` Signet address (for QSB → classical spend), **or** your `qsbt1...` QSB Payment Code (for QSB → external QSB spend)
- Your `msc1...` universal single-string Shielded Address (for the instant private post-quantum transfer test)

---

## Part 2 — For David (Sender · Choice of GUI or CLI · No Full Blockchain)

Everything from getting free Signet sBTC to wiring up your GPUs and sending Antony a verified **Quantum-Safe Bitcoin (QSB Config A)** transaction — using only **~550 MB Pruned Signet** (and `0 GB` on your GPU rig or cloud GPU box).

### Step 1: Launch Mastercoin Core in Pruned Signet Mode (`~550 MB`)

| Mastercoin-Qt (GUI) | CLI (`mastercoind`) + Optional `mastercoin-desktop` |
| --- | --- |
| Run `./mastercoin-qt -signet -prune=550 -acceptnonstdtxn=1` (Windows: `mastercoin-qt.exe -signet -prune=550 -acceptnonstdtxn=1`) and create wallet `qsb_signet`. | `mastercoind -signet -prune=550 -acceptnonstdtxn=1 -daemon`<br>`mastercoin-cli -signet createwallet qsb_signet`<br>*(Optional 1-click web wizard: `mastercoin-desktop --managed --open --qsb-rpc-addr 127.0.0.1:38332 --qsb-rpc-wallet qsb_signet`)* |

Wait a few minutes for the tiny Signet chain to sync (never downloads the ~650 GB mainnet chain).
*(Using a separate GPU rig or RunPod/Colab? Your GPU machine downloads **0 MB** of blockchain — only the tiny public `grind_bundle.json` / `QSB1:...` token ever touches the GPU box!)*

### Step 2: Get Free Signet sBTC Into Your Wallet (Need ≥ 0.002 sBTC & ≥ 2 UTXOs)

Why 2 UTXOs? Config A spends use **2 inputs**: `vin[0]` is a small classical helper UTXO and `vin[1]` is your funded QSB UTXO. Requesting from a faucet twice (or sending yourself a small split) gives you both cleanly.

| Mastercoin-Qt (GUI) | CLI (`mastercoin-cli`) |
| --- | --- |
| 1. Open **Receive** → click **Create new receiving address** (`tb1q...`).<br>2. Paste into https://signetfaucet.com/ or https://alt.signetfaucet.com/ (request **≥ 0.002 sBTC** total across 2 requests, or send `0.0005` sBTC to a second Receive address in your own wallet).<br>3. Wait 1 block (~10 min) and check **Overview**. | `mastercoin-cli -signet -rpcwallet=qsb_signet getnewaddress`<br>*(Fund ≥ 0.002 sBTC from https://signetfaucet.com/ or https://alt.signetfaucet.com/)*<br>`mastercoin-cli -signet -rpcwallet=qsb_signet getbalance`<br>`mastercoin-cli -signet -rpcwallet=qsb_signet listunspent` |

### Step 3: Create & Fund Your QSB Address (`qst1...`)

| Mastercoin-Qt / Mastercoin Desktop (GUI) | CLI (`mastercoin-cli`) |
| --- | --- |
| 1. Open **Quantum** (`Alt+0` in Mastercoin-Qt, or **Quantum Spend Wizard → Live 1-Click QSB Wallet** in `mastercoin-desktop`).<br>2. Click **Refresh Pool Status** until `ready >= 1`.<br>3. Click **Create QSB Address** (auto-fills your `qst1...` address into the Fund box).<br>4. Set **Amount (BTC)** to `0.001` (100,000 sats — safely above the ~29,826 sat QSB dust threshold) and click **Fund QSB Address**.<br>5. Save the returned `txid` and `vout` (auto-filled into the Export step). | `mastercoin-cli -signet -rpcwallet=qsb_signet qsbpoolstatus`<br>`mastercoin-cli -signet -rpcwallet=qsb_signet createqsbaddress`<br>`mastercoin-cli -signet -rpcwallet=qsb_signet fundqsbaddress <YOUR_QST1_ADDR> 0.001` |

*(You can also paste another person's `qsbt1...` payment code directly into Step 3 to fund their QSB address.)*

Wait for `<FUND_TXID>` to confirm on Signet (note: because bare ~9.78 KB QSB scripts are non-standard under default mempool policy, public Signet peers may require submitting to a cooperating Signet miner or a custom Signet; see `doc/mastercoin/QSB-SIGNET-MILESTONE-65.md`).

### Step 4: Export the Public-Only GPU Grind Bundle (Zero Private Keys Leave Your Machine)

Click **Export & Audit GPU Bundle** directly in `mastercoin-desktop` (or **Export Public-Only GPU Grind Bundle → Save `grind_bundle.json`...** in Mastercoin-Qt `Alt+0` — works even while your encrypted wallet stays locked), or run locally via CLI against your pruned Signet node (accepts either Antony's `tb1q...` address OR Antony's `qsbt1...` QSB Payment Code):

```sh
python3 contrib/mastercoin/qsb/qsb_signet_grind.py prepare \
  --cli "mastercoin-cli -signet" \
  --rpcwallet qsb_signet \
  --txid <FUND_TXID> \
  --vout <FUND_VOUT> \
  --destination <ANTONY_TB1Q_OR_QSBT1_PAYMENT_CODE> \
  --fee-sat 31000 \
  --out grind_bundle.json
```

Double-check zero private keys are inside:
```sh
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py audit --bundle grind_bundle.json
# Expected: AUDIT PASS: bundle is public-only (zero secret fields detected).
```

### Step 5: Set Up & Run Your GPUs (Pick Any Option — Or Combine Them!)

Config A requires ~3 × 2^44.2 (~6.1 × 10¹³) hash+EC evaluations to find `(SOLVED_SEQUENCE, SOLVED_LOCKTIME, SOLVED_R1_INDICES, SOLVED_R2_INDICES)`. Pick any single GPU option below — **or combine multiple GPUs, cloud providers, and even a second person's machine on the same `grind_bundle.json` using Option E**:

#### Option A — Your Own NVIDIA GPU(s) (Maximum Privacy · \$0 · Offline · 1 Command)
*Time estimate: ~6–12 hrs on 1× RTX 4090 · ~2–4 hrs on 8× RTX 4090 · ~1–3 days on 1× RTX 4060.*

Mastercoin Core now ships a built-in **midstate-cached CUDA Config A solver** (`contrib/mastercoin/qsb/qsb_grinder.cu` + `qsb_gpu_runner.py` — SHA-256 midstate caching even for ~9.8 KB QSB→QSB outputs, 8-bit precomputed $G$ table, dual-`recid` recovery, Montgomery batch inversion, spendable-only `nSequence`/`nLockTime` ranges). Auto-compile and run all 3 stages in one command:

```sh
python3 contrib/mastercoin/qsb/qsb_gpu_runner.py run \
  --bundle grind_bundle.json \
  --checkpoint grind_checkpoint.json \
  --solution-out gpu_solution.json
```
*(Auto-detects your GPU's `sm_XX` compute capability, verifies every hit locally, saves crash-proof checkpoints, and outputs a ready-to-load `gpu_solution.json` for Mastercoin-Qt!)*

#### Option B — RunPod / Vast.ai / Any Cloud GPU Cluster (Fastest: ~2–4 hrs on 8× 4090 · No Google Login)
```sh
# Locally, generate a 1-line copy-paste command carrying ONLY the audited public bundle:
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py export-paste \
  --bundle grind_bundle.json --provider runpod
```
Paste that 1-liner into your RunPod / Vast.ai SSH terminal to recreate `grind_bundle.json`, then run `qsb_gpu_runner.py run --bundle grind_bundle.json` (or connect it to your live coordinator with Option E below!).

#### Option C — Morpheus / Lumerin Decentralized GPU (High Privacy · No Cloud KYC)
```sh
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py export-paste \
  --bundle grind_bundle.json --provider morpheus
```
Or configure your Morpheus/Lumerin provider endpoint in `mastercoind` (`qsb_morpheus_client` + `qsb_lumerin_transport`).

#### Option D — 1-Click Google Colab (Browser GPU · Zero Local CUDA Setup)
*Best with Colab Pro+ (A100: ~7–17h); Free T4 is great for testing the workflow.*
1. Locally run:
   ```sh
   python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py export-paste \
     --bundle grind_bundle.json --provider colab
   ```
2. Open the [1-Click Colab QSB Notebook](https://colab.research.google.com/github/mastercoin-MSC/mastercoin-core/blob/main/contrib/mastercoin/qsb/qsb_colab_grinder.ipynb), paste your `QSB1:...` token (or `COORDINATOR_URL` + `COORDINATOR_TOKEN` from Option E) into Step 1, and click **Run all** — it auto-compiles `qsb_grinder.cu` and grinds immediately.

#### Option E — Combine Multiple GPUs, Cloud Providers, or People on One TX (Zero-Babysitting Live Fleet Mode)
You can throw **any mix of hardware** at a single `grind_bundle.json` (your local RTX PC + a RunPod/Vast.ai pod + Google Colab + Antony's GPU) with **zero duplicate work**, **automatic Pinning → Round 1 & Round 2 stage switching**, and **zero private keys ever leaving David's wallet**:

```sh
# 1. On your local machine, start the live zero-secret coordinator:
python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py fleet serve \
  --bundle grind_bundle.json \
  --checkpoint grind_checkpoint.json \
  --solution-out gpu_solution.json \
  --bind 127.0.0.1 --port 8765

# 2. On EVERY GPU machine (local PC, SSH-tunneled RunPod/Vast.ai, or Colab Step 1), run ONE worker command:
python3 contrib/mastercoin/qsb/qsb_gpu_runner.py worker \
  --coordinator http://127.0.0.1:8765 \
  --token <BEARER_TOKEN> \
  --worker rtx4090-1
```
- The millisecond **any** GPU solves Pinning, the coordinator signals every other GPU to stop Pinning immediately and splits them across **Round 1 & Round 2 in parallel**.
- If Colab disconnects, its unfinished chunk automatically expires and gets re-leased to another GPU.
- Once all 3 stages finish, `gpu_solution.json` is written automatically — load it directly in **Mastercoin-Qt → Quantum (`Alt+0`) → Load GPU Solution JSON...**
- *(Prefer offline/no-server coordination? `qsb_cloud_gpu.py fleet plan`, `checkpoint merge`, and `checkpoint export-solution` still work completely offline — see `contrib/mastercoin/qsb/README.md`.)*

#### Crash Recovery — Resuming After a Colab Disconnect or PC Reboot
QSB Config A grinding is **resumable by design**:
- **Colab sessions:** `qsb_colab_grinder.ipynb` sets `ENABLE_DRIVE_CHECKPOINT = True`, saving `grind_checkpoint_<hash>.json` atomically to Google Drive. If Colab disconnects, just re-run Step 1 with the same `QSB1:...` token — it reloads your completed stages automatically (and can be merged with local/RunPod checkpoints via `checkpoint merge`).
- **Local PC / RunPod / Multi-GPU:** Use `fleet plan` (above) or individual `qsb_cloud_gpu.py checkpoint` commands (`init`, `status`, `claim-range`, `record-hit`, `merge`, `export-solution`, `assemble-cmd`) to track completed stages and non-overlapping GPU ranges across reboots.
- **AI-assisted resume:** Paste your `grind_checkpoint.json` to your AI connected to `mastercoin-mcp` and ask it to call `qsb_resume_checkpoint` — it tells you which stages are done, whether Round 1 & Round 2 can run in parallel, the next non-overlapping range, and the final `assemble` command.

### Step 6: Verify Locally, Sign & Broadcast to Antony

Never trust any remote GPU blindly — verify all 3 puzzles locally first, then assemble and sign using your local HORS preimages:

| Mastercoin-Qt / Mastercoin Desktop (GUI) | CLI (`qsb_signet_grind.py`) |
| --- | --- |
| **In Mastercoin-Qt:**<br>1. Open **Quantum** (`Alt+0`) → **4. Export GPU Grind Bundle, Build & Broadcast Quantum-Safe Spend**.<br>2. Click **Load GPU Solution JSON...** (or enter `nLockTime`, `nSequence`, `Round 1 Indices`, and `Round 2 Indices` manually).<br>3. Click **Build Quantum-Safe Spend** → **Test Mempool Accept** → **Broadcast Spend TX**.<br>**Or in Mastercoin Desktop (`--qsb-rpc-addr`):**<br>1. Paste solved `nSequence`, `nLockTime`, and Round 1/2 HORS indices into **Quantum Spend Wizard → Step 3**.<br>2. Click **1-Click Sign QSB Spend (Local Wallet)**.<br>*(If you paid Antony's `qsbt1...` payment code, share `txid:vout` with Antony so he can click **Register Funding Outpoint** in Step 3.)* | `python3 contrib/mastercoin/qsb/qsb_signet_grind.py assemble \`<br>`  --cli "mastercoin-cli -signet" --rpcwallet qsb_signet \`<br>`  --bundle grind_bundle.json \`<br>`  --sequence <SOLVED_SEQUENCE> --locktime <SOLVED_LOCKTIME> \`<br>`  --round1-indices '[...]' --round2-indices '[...]' \`<br>`  --test-accept --broadcast` |

Send Antony the confirmed Signet `txid` — and post it on **Issue #65** with your GPU model, wall time, and cost!

---

## Part 3 — Instant Private Post-Quantum & Private QSB Transfers (`0 GB` Blockchain · `0 GPU` · < 1 Second)

Want to send **privately** (hiding sender, recipient, amount, asset, and memo with **ML-KEM-768 + X25519 + 64-bit Bulletproofs + Triptych**, `0 vB` on L1)? **Zero blockchain download and zero GPU required for shielded transfers!**

### 1. Shared Pool & Native sBTC Bridge Setup (Required for Two-Person Transfers Across Separate Machines)
For David's private **sBTC (`asset_id = 0`)** or **Mastercoin (`asset_id = 1`)** transfer to show up in Antony's wallet, both local `mastercoin-shielded-wallet` daemons connect to the **same** `mastercoin-shielded-pool` (with `--assets 0,1,31`) and `mastercoin-shielded-bridge` watching Signet:

```sh
# 1. On the host running the shared Signet pool (supports native sBTC=0, MSC=1, USDT=31):
mastercoin-shielded-pool --bind 127.0.0.1:18700 --admin-token-hex <64HEX> \
  --assets 0,1,31 --ring-size 16 --min-batch-size 2 --flush-interval-secs 30 --batch-only \
  --operator http://op1.onion:18721 --operator http://op2.onion:18722 --operator http://op3.onion:18723 \
  --socks5 127.0.0.1:9050

# 2. On the Signet host, watch for confirmed native sBTC (QSB or classical) deposits & Omni peg-ins
#    (works on pruned -prune=550 nodes with zero -txindex!):
MASTERCOIN_RPC_AUTH="your_rpc_user:your_rpc_pass" \
  mastercoin-shielded-bridge watch \
    --omni-rpc 127.0.0.1:38332 \
    --pool 127.0.0.1:18700 \
    --pool-admin-token <64HEX> \
    --peg-address <BRIDGE_SIGNET_ADDR> \
    --state-file bridge_state.json \
    --assets 0,1,31 --min-conf 1 \
    --btc-deposit <DAVID_DEPOSIT_TB1Q>=<DAVID_MSC1_ADDR> \
    --btc-deposit <ANTONY_DEPOSIT_TB1Q>=<ANTONY_MSC1_ADDR>

# 3. On BOTH Antony's and David's machines (0 GB blockchain needed!), point the local wallet daemon at that same pool:
mastercoin-shielded-wallet --bind 127.0.0.1:18710 \
  --pool <SHARED_POOL_HOST:PORT_OR_ONION> --socks5 127.0.0.1:9050 \
  --token-hex <LOCAL_64HEX_TOKEN> --wallet-file shielded.mcw --passphrase "<PASSPHRASE>"
```

### 2. Sending Shielded Quantum-Safe sBTC (`asset_id = 0`) — "Private QSB"
- **Direct QSB sBTC → Private `msc1...`:**
  1. David spends his **QSB sBTC UTXO** (via Mastercoin Desktop's **Auto-Shield Bridge** panel or Mastercoin-Qt `Alt+0`) paying `<DAVID_DEPOSIT_TB1Q>` (Hop 1).
  2. After 1 Signet block, `mastercoin-shielded-bridge` automatically mints a **Hybrid-PQ Shielded sBTC (`asset_id = 0`)** note into David's shielded wallet.
  3. David clicks **Sync Pool** and sends privately (`asset_id = 0`, `amount` in satoshis) to Antony's universal single-string **`msc1...`** address (Hop 2 — `< 1 second`, `0 GPU`, hides sender, recipient, amount, asset, and breaks the link to David's L1 QSB UTXO).
- **Want Test Mastercoin (`MSC #1` / `TMSC #2`) on Signet too?**
  - Send any tiny amount of free Signet faucet sBTC (e.g. `0.001 sBTC`) to the Testnet/Signet Exodus address **`mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`** — Mastercoin Core automatically credits your sending address with **Test MSC (`#1`)** and **Test TMSC (`#2`)** at 100 per BTC (`0.001 sBTC` → `0.1 MSC` + `0.1 TMSC`), **or** create your own custom test property in 1 RPC call with `mastercoin-cli -signet omni_sendissuancefixed`.
- **QSB-Anchored Shielded Checkpoint (`MSC1`):** To anchor a 48-byte shielded pool state root (`MSC1 || pool_tag_8B || epoch_4B || state_root_32B`) on-chain with quantum-safe authorization, open **Mastercoin-Qt → Quantum (`Alt+0`) → Step 4 → Shielded Anchor**, click **Encode Shielded MSC1 Anchor**, and export/grind the resulting 3-input / 2-output QSB spend.
- **In Mastercoin Desktop (Mastercoin Blue Light Shell — recommended, `0 GB` chain):**
  ```sh
  mastercoin-desktop --managed --open --pool-addr 127.0.0.1:18700
  ```
  - Save each other in **Contacts** (storing L1 + Shielded PQ `msc1...` + QSB `qsbt1...` under one name).
  - Open **Send Studio**, select **Private & Post-Quantum**, set **Asset ID = `0`** (for sBTC) or **`1`** (for MSC), check the live **Security & Cost Receipt** (`0 sat`, `POST-QUANTUM ENCRYPTED`), and click **Prove & Send Privately**.
- **Or in Mastercoin-Qt (works in `0 GB` `-light` mode without syncing L1):**
  - Open the **Shielded** tab (`Alt+8`) → connect to your local `mastercoin-shielded-wallet` (or click **Start Local Daemon** for local testing).
  - Paste the other person's universal single-string **`msc1...` Shielded Unified Address** (zero JSON), pick Asset ID (`0` = sBTC, `1` = MSC) + Amount + optional Encrypted Memo, and click **Prove & Send Privately**.

---

## Part 4 — "Just Point Your AI at It" (MCP Server Setup — Light Mode or Pruned Signet)

Mastercoin Core ships a zero-dependency **Model Context Protocol (`mastercoin-mcp`)** server so you can connect **Claude Desktop**, **Cursor**, **Antigravity**, or **Codex** directly to your Signet node (or SSH-tunneled `mastercoin-proxy` with `0 GB` local chain) and Shielded wallet.

### 1. Build `mastercoin-mcp` (takes ~2 seconds)
```sh
cargo build --release -p mastercoin-mcp --manifest-path rust/Cargo.toml
# Binary: rust/target/release/mastercoin-mcp (or .exe on Windows)
```

### 2. Add to Your AI Client (`claude_desktop_config.json`, Cursor MCP, or Antigravity MCP)

For **Pruned Signet (`~550 MB`)**, point `--rpc-addr` at `127.0.0.1:38332`.
For **Zero-Download Light Mode (`0 GB`)**, point `--rpc-addr` at your SSH-tunneled `mastercoin-proxy` (`127.0.0.1:8338`) and set `MASTERCOIN_PROXY_KEY` instead of RPC user/pass:

```json
{
  "mcpServers": {
    "mastercoin": {
      "command": "/ABSOLUTE/PATH/TO/mastercoin-core/rust/target/release/mastercoin-mcp",
      "args": [
        "--network", "signet",
        "--rpc-addr", "127.0.0.1:38332",
        "--rpc-wallet", "qsb_signet",
        "--shielded-addr", "127.0.0.1:18710"
      ],
      "env": {
        "MASTERCOIN_RPC_USER": "your_local_rpc_user",
        "MASTERCOIN_RPC_PASS": "your_local_rpc_password",
        "MASTERCOIN_PROXY_KEY": "optional_key_if_using_mastercoin_proxy_on_8338",
        "MASTERCOIN_SHIELDED_TOKEN": "optional_64hex_shielded_token"
      }
    }
  }
}
```

> **Built-in AI Safety Guardrails**
> - Loopback-only (`127.0.0.1` / `[::1]`): refuses remote RPC/wallet addresses.
> - Credentials stay in process memory — the AI never sees your RPC password or shielded Bearer token.
> - **Dry-Run by Default:** `qsb_fund_address` and `shielded_send_private` refuse to broadcast until you confirm and the AI re-calls with `confirm: true`.
> - **Mainnet Lock:** `qsb_fund_address` is hard-blocked on `mainnet` unless you explicitly pass `--allow-mainnet`.

### 3. Ready-to-Paste Prompts for Your AI

- **Prompt for Antony (Receiver):**
  > "Use the `mastercoin` MCP tools to check my Signet status and balance, give me a Signet faucet address if my balance is under 0.002 sBTC, create a QSB address and return its single-string `qsbt1...` payment code, and fetch my universal single-string `msc1...` Shielded Address so I can share them with David (no JSON)."

- **Prompt for David (Sender):**
  > "Use the `mastercoin` MCP tools to check my Signet balance and UTXO count. If I have at least 0.002 sBTC, create a QSB address, show me a dry-run to fund it with 0.001 sBTC (wait for my confirmation before broadcasting), and once confirmed export an audited zero-secret GPU grind bundle (works even while my wallet stays locked) targeting Antony's `tb1q...` address or `qsbt1...` payment code for my RunPod/local GPU."

- **Prompt for Private Send:**
  > "Compare the security and cost of `shielded_pq` vs `qsb_l1` using `estimate_security_and_cost`, sync my shielded wallet against our shared Signet pool, and prepare a dry-run private post-quantum send of 1.0 MSC (`asset_id=1`, `amount=100000000`) to David's universal `msc1...` shielded address."

- **Prompt for Resuming a Dropped GPU Grind:**
  > "Call `qsb_resume_checkpoint` with my `grind_checkpoint.json` contents, tell me which stages are solved, whether I can split Round 1 and Round 2 across two GPUs, and give me the next non-overlapping range (or the final `assemble` command if all 3 stages are solved)."

---

## Part 5 — Full Zero-to-Running AI Setup Prompts (Copy & Paste)

Give one of these complete prompts to your local AI coding assistant (Claude Code, Codex, Cursor, Antigravity, etc.) on a fresh machine to build everything from scratch and get ready for the Signet test.

### 1. Full Setup Prompt for Antony's AI (Receiver · `0 GB` Light Mode or Pruned Signet GUI)

```text
Set up Mastercoin Core (Mastercoin-Qt + Mastercoin Desktop + QSB + Post-Quantum Shielded Layer) on my local machine for a live Signet test with David — WITHOUT downloading the full Bitcoin blockchain. Follow doc/mastercoin/SIGNET-QSB-PRIVACY-PLAYBOOK.md and these exact rules:

SAFETY RULES:
- Use Bitcoin SIGNET ONLY (never mainnet).
- NEVER print, log, upload, or send my wallet passphrase, wallet.dat, shielded seed/token, or QSB HORS preimages anywhere.
- Always ask for my explicit confirmation before broadcasting any transaction or running encryptwallet.

STEP 1 — Clone or update the repo & ask my preferred mode:
- Clone https://github.com/mastercoin-MSC/mastercoin-core (or git pull if already cloned) and checkout the `maintained` branch.
- Ask me which mode I want:
  (A) 0-GB Light Mode via `mastercoin-desktop --managed --open` (fastest, zero C++ build needed if connecting to a shared Signet proxy/pool, supports universal `msc1...` private transfers + 1-click QSB via `--qsb-rpc-addr`),
  (B) 0-GB Light Mode via `mastercoin-qt -signet -light -lightproxy=<URL>` (native Qt GUI with Mastercoin Blue sidebar, 0 GB chain, Shielded & Commerce tabs), OR
  (C) Self-contained Pruned Signet (`~550 MB`, `./src/qt/mastercoin-qt -signet -prune=550 -acceptnonstdtxn=1 -server=1`) so I can also mint local `qsbt1...` QSB addresses with zero external host.

STEP 2 — Build what I chose:
- Build the std-only Rust binaries (zero crates.io deps, ~20s):
    cargo build --release --manifest-path rust/Cargo.toml \
      -p mastercoin-desktop -p mastercoin-proxy -p mastercoin-shielded -p mastercoin-mcp
- If I chose (B) or (C), verify C++/Qt5 dependencies (install with my approval) and build Mastercoin-Qt:
    ./autogen.sh
    ./configure --with-gui=qt5
    make -j"$(nproc 2>/dev/null || sysctl -n hw.ncpu)"

STEP 3 — Launch in my chosen mode (NEVER full mainnet sync, NEVER `-txindex=1` with `-prune=550`):
- For (A): launch `mastercoin-desktop --managed --open` pointed at my proxy/pool (and optional `--qsb-rpc-addr 127.0.0.1:38332 --qsb-rpc-wallet qsb_signet`).
- For (B): launch `./src/qt/mastercoin-qt -signet -light -lightproxy=http://127.0.0.1:8338` (or configure in Settings -> Light Mode...).
- For (C): launch `./src/qt/mastercoin-qt -signet -prune=550 -acceptnonstdtxn=1 -server=1`, create/load wallet `qsb_signet`, and remind me to run `encryptwallet` and back up `wallet.dat` once ready.

STEP 4 — Set up Shielded Wallet (and optional shared Signet Pool for Private QSB):
- Ask me whether I want to (A) just run my local `mastercoin-shielded-wallet` via `mastercoin-desktop --managed` or Mastercoin-Qt -> Shielded tab (Alt+8) -> "Start Local Daemon", OR (B) host a shared Signet `mastercoin-shielded-pool` + 2-of-3 `mastercoin-shielded-operator` + `mastercoin-shielded-bridge` so David and I can send each other private `msc1...` transfers across separate machines.
- If I choose (B), help me start `mastercoin-shielded-pool` (with `--batch-only` and `--socks5` if using Tor `.onion`) and point my local `mastercoin-shielded-wallet --pool <ENDPOINT>` at it.

STEP 5 — Generate my single-string addresses (ZERO JSON!) to share with David:
1. Standard Signet `tb1q...` address (Receive tab / `getnewaddress`) — also show me the Signet faucet links (https://signetfaucet.com/ or https://alt.signetfaucet.com/) if my balance is under 0.002 sBTC.
2. Universal Shielded Hybrid-PQ Address (`msc1...` — identical in both `mastercoin-desktop` -> Shielded Layer -> "Copy msc1... Address" AND Mastercoin-Qt -> Shielded tab Alt+8 -> "Copy Shielded Address").
3. Quantum-Safe QSB Payment Code (`qsbt1...`, if running local Pruned Signet or tunneled QSB RPC) — wait until `qsbpoolstatus` shows `ready >= 1`, then run `createqsbaddress` (or Quantum tab Alt+0 -> "Create QSB Address" -> "Copy QSB Payment Code"). Give me BOTH the short `qst1...` address and the single-string `qsbt1...` payment code.

STEP 6 — Receiving David's TX:
- Once David sends me his broadcast `txid:vout` paying my `qsbt1...` payment code, help me run `registerqsbfunding <MY_QST1_ADDR> <TXID> <VOUT>` (or click "Inspect TXID" -> "Register Funding Outpoint" in Mastercoin-Qt Quantum tab Alt+0 Step 3) and confirm it's registered and ready to spend.
- Optionally configure `mastercoin-mcp` in my AI client config pointing at 127.0.0.1:38332 (or proxy 127.0.0.1:8338) and 127.0.0.1:18710 (Shielded).
```

### 2. Full Setup Prompt for David's AI (Sender · Choice of GUI or CLI + GPU Grind · No Full Blockchain)

```text
Set up Mastercoin Core on my local machine to fund a Quantum-Safe Bitcoin (QSB Config A) UTXO on Bitcoin Signet (~550 MB pruned, zero full blockchain download), grind the public-only GPU spend bundle, and send the quantum-safe Signet Bitcoin to an address Antony gives me (plus optional private post-quantum transfer via universal `msc1...`). Follow doc/mastercoin/SIGNET-QSB-PRIVACY-PLAYBOOK.md and these exact rules:

SAFETY RULES:
- Use Bitcoin SIGNET ONLY (never mainnet).
- NEVER send private keys, wallet.dat, passphrases, or HORS preimages to any GPU, cloud box, or chat. Always audit `grind_bundle.json` with `contrib/mastercoin/qsb/qsb_cloud_gpu.py audit` (`contains_preimages: false`) before touching any GPU.
- Always ask for my explicit confirmation before broadcasting any transaction.

STEP 1 — Ask me first: GUI (Mastercoin-Qt / Mastercoin Desktop) or CLI (`mastercoind`)?
- Give me the choice between (all use `-prune=550` ~550 MB Signet — no full blockchain download):
  (A) Mastercoin-Qt GUI (`./src/qt/mastercoin-qt -signet -prune=550 -acceptnonstdtxn=1 -server=1` — Mastercoin Blue sidebar UI with Quantum `Alt+0`, Shielded `Alt+8`, and Commerce `Alt+9` tabs), OR
  (B) Headless CLI (`./src/mastercoind -signet -prune=550 -acceptnonstdtxn=1 -daemon` + `./src/mastercoin-cli -signet`, optionally paired with `mastercoin-desktop --managed --open --qsb-rpc-addr 127.0.0.1:38332 --qsb-rpc-wallet qsb_signet` for the 1-click web wizard).

STEP 2 — Clone & build `mastercoin-MSC/mastercoin-core` (`maintained` branch):
- Clone https://github.com/mastercoin-MSC/mastercoin-core (or git pull) on branch `maintained`.
- Install any missing build dependencies for my OS (with my approval) and build:
    ./autogen.sh
    ./configure --with-gui=qt5   # or --without-gui if I picked CLI-only
    make -j"$(nproc 2>/dev/null || sysctl -n hw.ncpu)"
    cargo build --release --manifest-path rust/Cargo.toml -p mastercoin-desktop -p mastercoin-shielded -p mastercoin-mcp

STEP 3 — Sync Signet & get >= 0.002 sBTC across >= 2 UTXOs:
- Create/load wallet `qsb_signet` and wait for Signet sync.
- Generate a Signet receiving address (`tb1q...`) and guide me to claim >= 0.002 sBTC from https://signetfaucet.com/ or https://alt.signetfaucet.com/ (2 faucet claims or 1 self-split so we have a dedicated small helper UTXO plus the QSB funding UTXO).
- Remind me I can run `encryptwallet` and back up `wallet.dat` — QSB keys are persisted encrypted in `wallet.dat` (PR-4), and `exportqsbgrind` works even while the wallet stays locked.

STEP 4 — Create & fund my QSB UTXO:
- Wait until `qsbpoolstatus` shows `ready >= 1`.
- Create a QSB address (`createqsbaddress`, or Quantum tab Alt+0 -> "Create QSB Address").
- Show me the exact dry-run details and, after my confirmation, fund it with `0.001` sBTC (`fundqsbaddress <MY_QST1_ADDR> 0.001`, or GUI Step 3). Note that bare ~9.78 KB QSB outputs require a cooperating Signet miner or custom Signet for block inclusion.

STEP 5 — Ask me for Antony's destination & export the public-only GPU grind bundle:
- Ask me for Antony's destination: either his standard `tb1q...` Signet address OR his single-string `qsbt1...` QSB Payment Code (no JSON needed!).
- Export `grind_bundle.json` via Mastercoin-Qt Step 4 ("Export Public-Only GPU Grind Bundle") or `contrib/mastercoin/qsb/qsb_signet_grind.py prepare`, then run `qsb_cloud_gpu.py audit --bundle grind_bundle.json` to confirm zero secrets.

STEP 6 — Run the built-in midstate-cached Config A GPU grinder (single GPU or zero-babysitting live fleet):
- Single GPU (auto-compiles `contrib/mastercoin/qsb/qsb_grinder.cu`, auto-verifies hits, writes `gpu_solution.json`): run `python3 contrib/mastercoin/qsb/qsb_gpu_runner.py run --bundle grind_bundle.json --checkpoint grind_checkpoint.json --solution-out gpu_solution.json`.
- Multi-GPU / multi-provider / collaborative fleet (zero babysitting): start `python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py fleet serve --bundle grind_bundle.json` locally and run `python3 contrib/mastercoin/qsb/qsb_gpu_runner.py worker --coordinator <URL> --token <TOKEN>` on every GPU box (or paste `COORDINATOR_URL` + `COORDINATOR_TOKEN` into Step 1 of Google Colab). Once Stage 1 Pinning hits, all workers automatically stop Pinning and switch to Round 1 & Round 2 in parallel!

STEP 7 — Locally verify, sign, test-accept & broadcast to Antony:
- Once all 3 stages are solved, export a Mastercoin-Qt compatible `gpu_solution.json` (`qsb_cloud_gpu.py checkpoint export-solution --checkpoint grind_checkpoint.json --out gpu_solution.json`) and load it in Mastercoin-Qt Step 4 ("Load GPU Solution JSON..." -> "Build Quantum-Safe Spend" -> "Test Mempool Accept" -> "Broadcast Spend TX") OR run `qsb_signet_grind.py assemble ... --test-accept --broadcast` after my confirmation.
- If we sent to Antony's `qsbt1...` payment code, print the exact `txid:vout` for me to send Antony so he can register it.
- (Optional Private Transfer): If Antony also gave me his universal `msc1...` Shielded Unified Address and shared Signet pool URL, help me connect `mastercoin-shielded-wallet --pool <URL>` and send him a private post-quantum transfer.
```

