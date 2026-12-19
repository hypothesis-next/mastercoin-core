# #306 supersession death drill — evidence report

**Status: NOT RUN LIVE in the session that wrote this report.** No
step below was executed against a live regtest node in that session,
and no txid, height, or refusal string in this file is presented as
observed live-node output. The session had no `omnicored`/`bitcoind`
binary and no `test/config.ini` (the tree was never configured), it
had no `cargo`, and the sandbox refused the task's suggested route to
a binary (`ssh -p 2223 ci@127.0.0.1` → `ssh: connect to host
127.0.0.1 port 2223: Permission denied`; unsandboxed retry requires
human approval, which is disabled in this session). Running the
drill directly fails before any node starts with
`FileNotFoundError: ... test/config.ini`. What this branch delivers
is the runnable drill itself, re-based onto the force-exit module as
merged on `main`, plus an offline (no-node) parity check whose
results are labelled "offline" wherever they appear. The live run
must be executed by CI / the host runner / a reviewer with a built
node, using the commands in "How to run it live" below, and the
`NOT OBSERVED` fields in the step table filled in from that run's
log before this drill is claimed as proven. Anything else would be
a synthetic stand-in, and this report does not offer one as live
evidence.

## What the drill is

`test/functional/omni_forceexit_drill.py` (registered in
`test/functional/test_runner.py`), built on the PR #439 harness
branch `muse/20261218-0821-306-regtest-harness` (base death drill
`782fb2ea5d`, live-run fixes `c0e48fd54e`, supersession extension
`a5c4be65ab`) and re-based onto this branch's `main`, which contains
PR #416 merged as `2a709dd0b9` (`rust/crates/mastercoin-shielded/src/force_exit.rs`).
The 18 Dec drill proved the plain exit live (job `20261218-1547` ran
it on a node; see `c0e48fd54e`). The supersession half — rotate,
kill the operators, stale exit worthless, current exit pays — had
only been written, not run live end-to-end. This branch adds the one
missing scripted step (step 6, second-exit refusal for the rotated
position) and re-verifies parity against the merged Rust (below).

Changes made on this branch to the harness, and why:

- Second-exit refusal for the rotated position: after the
  current-state exit confirms, the drill replays that exit and also
  builds a fresh, distinct holder-B exit over the same outpoint
  (payout/anchor destinations swapped, because signing is
  RFC6979-deterministic and an identical rebuild would only
  reproduce the same txid), and requires the node to refuse both
  (`testmempoolaccept` not-allowed, and `sendrawtransaction` raising
  `missingorspent` / "Missing inputs" / "already in block chain").
  It then re-asserts the confirmed payout and anchor UTXOs are
  intact. Logged as `SECOND EXIT REFUSED ...`.
- Header/constant comments updated to name the merged base (PR #416,
  `2a709dd0b9`) and `EXIT_SEQUENCE` (`0xFFFFFFFE`), which the merged
  module now carries explicitly on `ExitTx`.

No `src/`, Rust, or consensus code was changed. The drill exercises
only L1 script/UTXO mechanics through a stock node; note/nullifier
derivation, the binding registry, and quorum checkpoints remain
Rust-layer behaviour covered by the crate's own tests, exactly as
the harness header states.

## The six steps, as scripted

Expected amounts are exact by construction in the test
(`EXIT_FEE_SATS = 2_000`, `CPFP_ANCHOR_SATS = 1_000`, rotation fee
`2_000` paid from a separate 10_000-sat holder fee pot, never from
the denomination). Heights follow from the clean-chain setup (110
blocks mined, funding in the next block) but are asserted in-test
rather than assumed. Txids are not predictable (wallet-funded
funding transaction) and must come from the live log.

| Step | What the test does | Exact assertion / log marker | Live result |
|---|---|---|---|
| 1. Peg in | One wallet-funded tx creates four P2WSH vaults (10_000 / 100_000 / 1_000_000 sats, plus the 100_000-sat rotation vault) and a 10_000-sat fee pot; each vault's exit package (preimage, nullifier) is minted with it. `CLTV = funding_height + 26_208`. | `gettxout` value + scriptPubKey per vault; `funding txid=... height=... cltv_height=...` | NOT OBSERVED (no node) |
| 2. Rotate (supersede) | Cooperative IF-branch spend (holder-A + 2-of-3 operators) of the 100_000-sat vault into a re-bound vault for holder-B: same denomination/operators/funding height, new preimage hash, CLTV − 1_008 (`VaultDescriptor::rebind`), checked in-test against the merged `verify_rotation_outputs` contract including refusal when the old holder/preimage is named. Mined to 6 confirmations (`ROTATION_CONFIRMATIONS`). | Old UTXO spent; new 100_000-sat UTXO exact; fee-pot change 8_000 sats; `ROTATION txid=... old_outpoint=... new_outpoint=... old_cltv=... new_cltv=...` | NOT OBSERVED (no node) |
| 3. Kill operators | `stop_node(1)`; `del operator_keys`. Operator keys were external test keys never imported into any wallet. | Cooperative branch unspendable by construction; `operators killed: node1 stopped, operator keys deleted`. Then ~26_208 regtest blocks are mined past CLTV and node0 is restarted, so refusals come from a restarted node over RPC. | NOT OBSERVED (no node) |
| 4. Old-vault exit refused | (a) Holder-A exit package against the superseded outpoint; (b) old witness script against the rotated outpoint (P2WSH hash mismatch); (c) holder-A key + old preimage against the rotated script (hashlock). | All three `testmempoolaccept` not-allowed; (a) also refused by `sendrawtransaction`; exact code/message/reason logged as `SUPERSEDED EXIT REFUSED sendrawtransaction code=... message=... testmempoolaccept_reason=... stale_txid=...`; rotated UTXO re-asserted unspent. | NOT OBSERVED (no node) |
| 5. Current-vault exit pays | Holder-B alone spends the rotated vault's ELSE branch (holder sig + new preimage, `nLockTime` at the rotated CLTV, `nSequence = 0xFFFFFFFE`): payout + `MCEX‖nullifier` OP_RETURN + anchor. | Payout exactly 97_000 sats (= 100_000 − 2_000 fee − 1_000 anchor), anchor exactly 1_000 sats, OP_RETURN hex exactly `6a24` + `MCEX` + new nullifier, rotated UTXO spent; `CURRENT-STATE EXIT denom=100000 txid=... height=... payout_sats=97000 ...` | NOT OBSERVED (no node) |
| 6. Second exit refused | Replay of the confirmed current-state exit, plus a fresh distinct holder-B exit over the same rotated outpoint. | Both `testmempoolaccept` not-allowed; fresh one refused by `sendrawtransaction`; `SECOND EXIT REFUSED sendrawtransaction code=... message=... replay_reason=... fresh_reason=... second_txid=...`; payout/anchor re-asserted. | NOT OBSERVED (no node) |

After step 6 the base drill still runs unchanged: holder-only exits
for the untouched 100_000-sat vault (payout 97_000 sats) and
1_000_000-sat vault (payout 997_000 sats), each with replay refusal,
plus the while-alive negatives (exit before CLTV, cooperative with
1-of-3 operators, operator-only sweep, wrong preimage) and the
10_000-sat cooperative positive control (pays 8_000 sats, no
anchor/OP_RETURN on that path). Final log line:
`DEATH DRILL COMPLETE funding_txid=... | ... | rotation_txid=... current_exit_txid=...`.

To complete this report after a live run, paste from
`test_framework.log` at minimum the lines starting `funding txid=`,
`ROTATION`, `SUPERSEDED EXIT REFUSED`, `CURRENT-STATE EXIT`, `SECOND
EXIT REFUSED`, `FORCE-EXIT` (×2), and `DEATH DRILL COMPLETE`, and
replace every `NOT OBSERVED` above with the observed txid/height.

## Offline parity check (no node — not live evidence)

Run in the writing session with Python 3.12.10 against the merged
`force_exit.rs` on this branch. It transcribes the Rust
`push_bytes` / `push_script_num` / `witness_script` independently
and compares bytes, parses the Rust constants, and builds the
rotation/exit/cooperative transactions offline over a fake funding
outpoint (`1111…` — the offline txids therefore prove construction
and ECDSA self-checks only, nothing about consensus acceptance).
Result: `PARITY RESULT: PASS`. Decisive lines:

```text
cltv=26319 witness_script byte-identical=True len=218 sha256=8dfd6e08f77d9ad1f207eedfd58e3ea67de701d87545b13e7f8d567cc187360d
cltv=25311 witness_script byte-identical=True len=218 sha256=1a2a5919891a72a816b87426951eef5476065cc312c1ab30567607602be27ae0
const CLTV_INITIAL_DELAY: rust=26_208 drill=26208 match=True
const CLTV_DECREMENT_STEP: rust=1_008 drill=1008 match=True
const ROTATION_CONFIRMATIONS: rust=6 drill=6 match=True
const CPFP_ANCHOR_SATS: rust=1_000 drill=1000 match=True
const EXIT_SEQUENCE: rust=0xFFFF_FFFE drill=0xfffffffe match=True
denominations rust=[10000, 100000, 1000000, 10000000] drill-subset=[10000, 100000, 1000000]+[100000] match=True
EXIT_MARKER MCEX match=True
rotation mirror accepts named recipient: old_cltv=26319 new_cltv=25311 delta=1008
offline current-exit builds+ECDSA-self-checks: ... locktime=25311 seq=0xfffffffe payout=97000 anchor=1000 opreturn=6a244d434558...
offline rotation builds: ... rotated_out=100000 change=8000
PARITY RESULT: PASS
```

Byte identity also held at script-number edges (CLTV 32767/32768,
65535, 8388607/8388608), so the drill's `bn2vch` encoding matches
the Rust `push_script_num` including the sign-pad byte. Both test
files pass `python -m py_compile`. The Rust crate tests were not
run in the writing session (no `cargo` on the host); run them with
the live drill (below).

## How to run it live

On a Linux host or the `linux-ci` guest, from the repo root:

```sh
./autogen.sh
./configure
make -j"$(nproc)"          # provides src/omnicored + test/config.ini
python3 test/functional/omni_forceexit_drill.py
# or: test/functional/test_runner.py omni_forceexit_drill
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded
```

Expect the drill to mine ~26k regtest blocks; it mines in
200-block chunks to stay inside the RPC timeout (fix `c0e48fd54e`).
A passing run exits 0 and prints `Tests successful`; the evidence
lines listed above are in the run's `test_framework.log`.
