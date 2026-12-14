#!/usr/bin/env python3
"""Live `omnicored -regtest` end-to-end verification harness for Mode A1 L2
Conditional Contracts (DLCs) and t-of-n Schnorr Oracle Quorums:

  1. Spins up a live `omnicored -regtest` node (zero wallet RPCs used on the
     DLC participants; uses `generatetoaddress` + `mastercoin-issuer` +
     `mastercoin-tx` offline signing + `mastercoin-dlc` CLI).
  2. Issues a managed divisible Omni property (`DLCUSD`) and funds Alice & Bob
     with tokens and regtest BTC.
  3. Scenario A — Winner-Take-All Mode A1 DLC settled via 2-of-3 Schnorr
     oracle quorum + ECDSA adaptor completion -> broadcast & confirmed on-chain
     -> `omni_getbalance` proves full pot credited to winner (Bob).
  4. Scenario B — Chained Split-Payout Mode A1 DLC (`leg1` + `leg2`) settled
     via 2-of-3 Schnorr oracle quorum -> verifies P2SH-P2WSH `leg1` txid
     invariance -> broadcasts both legs & confirms on-chain -> `omni_getbalance`
     proves exact split credited to both Alice (60%) and Bob (40%).
  5. Scenario C — Abort-Proof `nLockTime` Timeout Refund -> verifies
     `testmempoolaccept` rejects pre-maturity (`non-final`) -> mines past
     `locktime` -> broadcasts & confirms -> `omni_getbalance` proves full
     collateral returned to Alice.
  6. Scenario D — Oracle Equivocation Slashing -> dishonest oracle signs two
     conflicting outcomes under the same event nonce -> `mastercoin-dlc
     oracle-extract-equivocation` extracts its exact 32-byte private key.

Zero external Python dependencies (stdlib only).

Usage:
  python3 contrib/mastercoin/tools/regtest_dlc_e2e.py \\
      [--omnicored ./src/omnicored] \\
      [--rust-bin-dir ./rust/target/release]
"""

from __future__ import annotations

import argparse
import base64
from decimal import Decimal
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path


def check(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(f"verification failed: {message}")


def pick_free_port(exclude: int | None = None) -> int:
    for _ in range(32):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        if port != exclude:
            return port
    raise RuntimeError("failed to allocate distinct free localhost port")


def rpc_call(url: str, auth_header: str, method: str, params: list | None = None):
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": "dlc-e2e", "method": method, "params": params or []}
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={"Content-Type": "application/json", "Authorization": auth_header},
    )
    try:
        with urllib.request.urlopen(req, timeout=30.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        try:
            data = json.loads(body)
        except json.JSONDecodeError:
            raise RuntimeError(f"RPC {method} HTTP {e.code}: {body}") from e
        raise RuntimeError(f"RPC {method} error: {data.get('error')}") from e
    if data.get("error"):
        raise RuntimeError(f"RPC {method} error: {data['error']}")
    return data["result"]


def wait_for_omnicored(
    url: str, auth_header: str, proc: subprocess.Popen, timeout_s: float = 30.0
) -> None:
    deadline = time.time() + timeout_s
    last_err = ""
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"omnicored exited early with code {proc.returncode}")
        try:
            rpc_call(url, auth_header, "getblockchaininfo")
            return
        except Exception as e:
            last_err = str(e)
            time.sleep(0.2)
    raise RuntimeError(f"timed out waiting for omnicored: {last_err}")


def run_json_cli(cmd: list[str], timeout: float = 30.0) -> dict:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(
            f"CLI failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"stdout: {proc.stdout}\nstderr: {proc.stderr}"
        )
    return json.loads(proc.stdout.strip())


def btc_to_sats(val: object) -> int:
    return int((Decimal(str(val)) * Decimal("100000000")).to_integral_exact())


def omni_balance_willets(url: str, auth: str, addr: str, prop_id: int) -> int:
    res = rpc_call(url, auth, "omni_getbalance", [addr, prop_id])
    return int((Decimal(res["balance"]) * Decimal("100000000")).to_integral_exact())


def find_vout_for_addr(raw_decoded: dict, target_addr: str) -> tuple[int, int]:
    for vout in raw_decoded["vout"]:
        spk = vout.get("scriptPubKey", {})
        if spk.get("address") == target_addr:
            return int(vout["n"]), btc_to_sats(vout["value"])
    raise RuntimeError(f"no output paying {target_addr} in tx {raw_decoded['txid']}")


def broadcast_and_mine(url: str, auth: str, tx_hex: str, miner_addr: str) -> tuple[str, dict]:
    txid = rpc_call(url, auth, "sendrawtransaction", [tx_hex])
    rpc_call(url, auth, "generatetoaddress", [1, miner_addr])
    height = int(rpc_call(url, auth, "getblockcount"))
    decoded = rpc_call(url, auth, "decoderawtransaction", [tx_hex])
    block_omni_txs = rpc_call(url, auth, "omni_listblocktransactions", [height])
    if txid not in block_omni_txs:
        raise RuntimeError(f"Omni tx {txid} not recognized at height {height}: {block_omni_txs}")
    return txid, decoded


def send_omni_offline(
    tx_bin: Path,
    url: str,
    auth: str,
    sender_utxo: tuple[str, int, int],
    sender_wif: str,
    sender_addr: str,
    recipient_addr: str,
    prop_id: int,
    amount_willets: int,
    ref_sats: int,
    miner_addr: str,
) -> tuple[str, tuple[str, int, int], tuple[str, int, int] | None]:
    """Build, sign, broadcast, and mine an offline Class C SimpleSend via `mastercoin-tx`.
    Returns `(txid, recipient_utxo, sender_change_utxo_or_none)`."""
    txid_in, vout_in, sats_in = sender_utxo
    built = run_json_cli([
        str(tx_bin),
        "build-send",
        "--property", str(prop_id),
        "--amount", str(amount_willets),
        "--to", recipient_addr,
        "--change", sender_addr,
        "--rate", "2",
        "--ref-sats", str(ref_sats),
        "--utxo", f"{txid_in}:{vout_in}:{sats_in}:p2pkh:{sender_wif}",
    ])
    txid, decoded = broadcast_and_mine(url, auth, built["raw_tx_hex"], miner_addr)
    rec_vout, rec_sats = find_vout_for_addr(decoded, recipient_addr)
    chg_utxo = None
    for vout in decoded["vout"]:
        spk = vout.get("scriptPubKey", {})
        if spk.get("address") == sender_addr and int(vout["n"]) != rec_vout:
            chg_utxo = (txid, int(vout["n"]), btc_to_sats(vout["value"]))
            break
    return txid, (txid, rec_vout, rec_sats), chg_utxo


def main() -> int:
    parser = argparse.ArgumentParser(description="Live omnicored -regtest Mode A1 DLC E2E harness")
    parser.add_argument("--omnicored", default="./src/omnicored", help="Path to omnicored binary")
    parser.add_argument(
        "--rust-bin-dir",
        default="./rust/target/release",
        help="Directory containing mastercoin-dlc, mastercoin-tx, and mastercoin-issuer binaries",
    )
    args = parser.parse_args()

    omnicored = Path(args.omnicored).resolve()
    bin_dir = Path(args.rust_bin_dir).resolve()
    dlc_bin = bin_dir / "mastercoin-dlc"
    tx_bin = bin_dir / "mastercoin-tx"
    issuer_bin = bin_dir / "mastercoin-issuer"
    for p in (omnicored, dlc_bin, tx_bin, issuer_bin):
        if not p.is_file():
            print(f"ERROR: missing binary: {p}", file=sys.stderr)
            return 2

    tmpdir = Path(tempfile.mkdtemp(prefix="mastercoin-dlc-e2e-"))
    node: subprocess.Popen | None = None
    stderr_log_path = tmpdir / "omnicored.stderr.log"
    stderr_fh = None

    try:
        datadir = tmpdir / "regtest-data"
        datadir.mkdir()
        rpc_port = pick_free_port()
        p2p_port = pick_free_port(exclude=rpc_port)
        rpc_user = "dlce2e"
        rpc_pass = "dlce2epass"
        rpc_url = f"http://127.0.0.1:{rpc_port}/"
        auth = "Basic " + base64.b64encode(f"{rpc_user}:{rpc_pass}".encode()).decode()

        stderr_fh = open(stderr_log_path, "wb")
        node = subprocess.Popen(
            [
                str(omnicored),
                "-regtest",
                f"-datadir={datadir}",
                f"-rpcport={rpc_port}",
                f"-port={p2p_port}",
                f"-rpcuser={rpc_user}",
                f"-rpcpassword={rpc_pass}",
                "-server=1",
                "-txindex=1",
                "-disablewallet",
                "-listen=0",
                "-fallbackfee=0.0001",
                "-printtoconsole=0",
            ],
            stdout=subprocess.DEVNULL,
            stderr=stderr_fh,
        )

        print("[1/6] Starting omnicored -regtest...")
        wait_for_omnicored(rpc_url, auth, node)

        issuer = run_json_cli([str(dlc_bin), "keygen", "--network", "regtest"])
        alice = run_json_cli([str(dlc_bin), "keygen", "--network", "regtest"])
        bob = run_json_cli([str(dlc_bin), "keygen", "--network", "regtest"])
        miner = run_json_cli([str(dlc_bin), "keygen", "--network", "regtest"])
        oracles = [run_json_cli([str(dlc_bin), "keygen", "--network", "regtest"]) for _ in range(3)]

        b_issuer = rpc_call(rpc_url, auth, "generatetoaddress", [1, issuer["p2pkh_address"]])[0]
        b_alice = rpc_call(rpc_url, auth, "generatetoaddress", [1, alice["p2pkh_address"]])[0]
        b_bob = rpc_call(rpc_url, auth, "generatetoaddress", [1, bob["p2pkh_address"]])[0]
        rpc_call(rpc_url, auth, "generatetoaddress", [101, miner["p2pkh_address"]])

        def coinbase_utxo(block_hash: str, addr: str) -> tuple[str, int, int]:
            blk = rpc_call(rpc_url, auth, "getblock", [block_hash, 2])
            cb = blk["tx"][0]
            vout, sats = find_vout_for_addr(cb, addr)
            return cb["txid"], vout, sats

        issuer_utxo = coinbase_utxo(b_issuer, issuer["p2pkh_address"])
        alice_utxo = coinbase_utxo(b_alice, alice["p2pkh_address"])
        bob_utxo = coinbase_utxo(b_bob, bob["p2pkh_address"])

        print("[2/6] Issuing test Omni property and funding Alice & Bob...")
        iss_built = run_json_cli([
            str(issuer_bin),
            "issue-managed",
            "--name", "DLCUSD",
            "--category", "Fin",
            "--subcategory", "DLC",
            "--url", "https://msc.dev",
            "--data", "dlc-e2e",
            "--ecosystem", "1",
            "--divisible",
            "--change", issuer["p2pkh_address"],
            "--rate", "2",
            "--utxo", f"{issuer_utxo[0]}:{issuer_utxo[1]}:{issuer_utxo[2]}:p2pkh:{issuer['wif']}",
        ])
        iss_txid, iss_dec = broadcast_and_mine(rpc_url, auth, iss_built["raw_tx_hex"], miner["p2pkh_address"])
        props = rpc_call(rpc_url, auth, "omni_listproperties")
        prop_id = next(int(p["propertyid"]) for p in props if p["name"] == "DLCUSD")
        iss_vout, iss_sats = find_vout_for_addr(iss_dec, issuer["p2pkh_address"])
        issuer_utxo = (iss_txid, iss_vout, iss_sats)

        mint_a = run_json_cli([
            str(issuer_bin),
            "mint",
            "--property", str(prop_id),
            "--amount", "30000000000",
            "--to", alice["p2pkh_address"],
            "--change", issuer["p2pkh_address"],
            "--rate", "2",
            "--utxo", f"{issuer_utxo[0]}:{issuer_utxo[1]}:{issuer_utxo[2]}:p2pkh:{issuer['wif']}",
        ])
        ma_txid, ma_dec = broadcast_and_mine(rpc_url, auth, mint_a["raw_tx_hex"], miner["p2pkh_address"])
        iss_vout, iss_sats = find_vout_for_addr(ma_dec, issuer["p2pkh_address"])
        issuer_utxo = (ma_txid, iss_vout, iss_sats)

        mint_b = run_json_cli([
            str(issuer_bin),
            "mint",
            "--property", str(prop_id),
            "--amount", "20000000000",
            "--to", bob["p2pkh_address"],
            "--change", issuer["p2pkh_address"],
            "--rate", "2",
            "--utxo", f"{issuer_utxo[0]}:{issuer_utxo[1]}:{issuer_utxo[2]}:p2pkh:{issuer['wif']}",
        ])
        broadcast_and_mine(rpc_url, auth, mint_b["raw_tx_hex"], miner["p2pkh_address"])
        check(
            omni_balance_willets(rpc_url, auth, alice["p2pkh_address"], prop_id) == 30_000_000_000,
            "initial Alice balance mismatch",
        )
        check(
            omni_balance_willets(rpc_url, auth, bob["p2pkh_address"], prop_id) == 20_000_000_000,
            "initial Bob balance mismatch",
        )

        funding = run_json_cli([
            str(dlc_bin), "funding-script",
            "--pk-a", alice["pubkey"],
            "--pk-b", bob["pubkey"],
            "--network", "regtest",
        ])
        dlc_addr = funding["address"]

        ann_paths = []
        nonce_paths = []
        for idx, orc in enumerate(oracles):
            n_path = tmpdir / f"oracle_{idx}.nonce"
            a_path = tmpdir / f"oracle_{idx}_ann.json"
            ann = run_json_cli([
                str(dlc_bin), "oracle-announce",
                "--wif", orc["wif"],
                "--nonce-out", str(n_path),
                "--event-id", "DLC-REGTEST-2026",
                "--outcomes", "ALICE_WINS,BOB_WINS,SPLIT_60_40",
                "--maturity-height", "200",
            ])
            a_path.write_text(json.dumps(ann), encoding="utf-8")
            ann_paths.append(str(a_path))
            nonce_paths.append(str(n_path))
        anns_csv = ",".join(ann_paths)

        # Scenario A: Winner-Take-All CET (Bob wins 200 DLCUSD via 2-of-3)
        print("[3/6] Scenario A: Winner-Take-All Mode A1 CET (2-of-3 quorum)...")
        _, fund_a1, alice_utxo = send_omni_offline(
            tx_bin, rpc_url, auth, alice_utxo, alice["wif"], alice["p2pkh_address"],
            dlc_addr, prop_id, 10_000_000_000, 25_000, miner["p2pkh_address"],
        )
        _, fund_b1, bob_utxo = send_omni_offline(
            tx_bin, rpc_url, auth, bob_utxo, bob["wif"], bob["p2pkh_address"],
            dlc_addr, prop_id, 10_000_000_000, 25_000, miner["p2pkh_address"],
        )
        check(alice_utxo is not None and bob_utxo is not None, "missing funding change UTXOs (Scenario A)")

        qpt_bob = run_json_cli([
            str(dlc_bin), "oracle-quorum-point",
            "--threshold", "2", "--announcements", anns_csv,
            "--indices", "0,1", "--outcome", "BOB_WINS",
        ])["anticipated_point"]

        wta = run_json_cli([
            str(dlc_bin), "cet-wta-build",
            "--pk-a", alice["pubkey"], "--pk-b", bob["pubkey"], "--network", "regtest",
            "--property-id", str(prop_id), "--amount", "20000000000",
            "--utxo-a", f"{fund_a1[0]}:{fund_a1[1]}", "--sats-a", str(fund_a1[2]),
            "--utxo-b", f"{fund_b1[0]}:{fund_b1[1]}", "--sats-b", str(fund_b1[2]),
            "--winner-address", bob["p2pkh_address"], "--fee-sats", "2000",
        ])
        a_sig0 = run_json_cli([
            str(dlc_bin), "sign-adaptor",
            "--tx-hex", wta["tx_hex"], "--input-index", "0", "--amount-sats", str(fund_a1[2]),
            "--pk-a", alice["pubkey"], "--pk-b", bob["pubkey"], "--network", "regtest",
            "--wif", alice["wif"], "--adaptor-point", qpt_bob,
        ])["adaptor_sig_hex"]
        a_sig1 = run_json_cli([
            str(dlc_bin), "sign-adaptor",
            "--tx-hex", wta["tx_hex"], "--input-index", "1", "--amount-sats", str(fund_b1[2]),
            "--pk-a", alice["pubkey"], "--pk-b", bob["pubkey"], "--network", "regtest",
            "--wif", alice["wif"], "--adaptor-point", qpt_bob,
        ])["adaptor_sig_hex"]
        for i_idx, sats, sig in ((0, fund_a1[2], a_sig0), (1, fund_b1[2], a_sig1)):
            v = run_json_cli([
                str(dlc_bin), "verify-adaptor",
                "--tx-hex", wta["tx_hex"], "--input-index", str(i_idx), "--amount-sats", str(sats),
                "--pk-a", alice["pubkey"], "--pk-b", bob["pubkey"], "--network", "regtest",
                "--peer-pubkey", alice["pubkey"], "--adaptor-point", qpt_bob, "--adaptor-sig", sig,
            ])
            check(v["valid"] is True, f"adaptor verification failed on input {i_idx}")

        att0_bob = tmpdir / "att0_bob.json"
        att1_bob = tmpdir / "att1_bob.json"
        for o_idx, out_path in ((0, att0_bob), (1, att1_bob)):
            att = run_json_cli([
                str(dlc_bin), "oracle-attest",
                "--wif", oracles[o_idx]["wif"], "--nonce-file", nonce_paths[o_idx],
                "--announcement-file", ann_paths[o_idx], "--outcome", "BOB_WINS",
            ])
            out_path.write_text(json.dumps(att), encoding="utf-8")
        s_bob = run_json_cli([
            str(dlc_bin), "oracle-quorum-combine",
            "--threshold", "2", "--announcements", anns_csv,
            "--attestations", f"{att0_bob},{att1_bob}",
        ])["combined_scalar_s"]

        wta_step1 = run_json_cli([
            str(dlc_bin), "finalize-adaptor",
            "--tx-hex", wta["tx_hex"], "--input-index", "0", "--amount-sats", str(fund_a1[2]),
            "--pk-a", alice["pubkey"], "--pk-b", bob["pubkey"], "--network", "regtest",
            "--wif", bob["wif"], "--peer-pubkey", alice["pubkey"],
            "--peer-adaptor-sig", a_sig0, "--adaptor-point", qpt_bob, "--oracle-scalar", s_bob,
        ])
        wta_final = run_json_cli([
            str(dlc_bin), "finalize-adaptor",
            "--tx-hex", wta_step1["tx_hex"], "--input-index", "1", "--amount-sats", str(fund_b1[2]),
            "--pk-a", alice["pubkey"], "--pk-b", bob["pubkey"], "--network", "regtest",
            "--wif", bob["wif"], "--peer-pubkey", alice["pubkey"],
            "--peer-adaptor-sig", a_sig1, "--adaptor-point", qpt_bob, "--oracle-scalar", s_bob,
        ])
        check(wta_final["txid"] == wta["txid"], "WTA CET txid must be witness-invariant")
        broadcast_and_mine(rpc_url, auth, wta_final["tx_hex"], miner["p2pkh_address"])
        check(
            omni_balance_willets(rpc_url, auth, bob["p2pkh_address"], prop_id) == 30_000_000_000,
            "Scenario A Bob balance mismatch",
        )
        check(
            omni_balance_willets(rpc_url, auth, alice["p2pkh_address"], prop_id) == 20_000_000_000,
            "Scenario A Alice balance mismatch",
        )
        check(
            omni_balance_willets(rpc_url, auth, dlc_addr, prop_id) == 0,
            "Scenario A DLC funding address not drained",
        )
        print(f"      WTA CET settled on-chain: txid={wta_final['txid']} (Bob=300 DLCUSD, Alice=200 DLCUSD)")

        # Scenario B: Chained Split-Payout CET (60/40 split via 2-of-3)
        print("[4/6] Scenario B: Chained Split-Payout Mode A1 CET (leg1 + leg2)...")
        ann_paths_2 = []
        nonce_paths_2 = []
        for idx, orc in enumerate(oracles):
            n_path = tmpdir / f"oracle2_{idx}.nonce"
            a_path = tmpdir / f"oracle2_{idx}_ann.json"
            ann = run_json_cli([
                str(dlc_bin), "oracle-announce",
                "--wif", orc["wif"], "--nonce-out", str(n_path),
                "--event-id", "DLC-REGTEST-SPLIT-2026",
                "--outcomes", "ALICE_WINS,BOB_WINS,SPLIT_60_40",
                "--maturity-height", "210",
            ])
            a_path.write_text(json.dumps(ann), encoding="utf-8")
            ann_paths_2.append(str(a_path))
            nonce_paths_2.append(str(n_path))
        anns_csv_2 = ",".join(ann_paths_2)

        _, fund_a2, alice_utxo = send_omni_offline(
            tx_bin, rpc_url, auth, alice_utxo, alice["wif"], alice["p2pkh_address"],
            dlc_addr, prop_id, 10_000_000_000, 25_000, miner["p2pkh_address"],
        )
        _, fund_b2, bob_utxo = send_omni_offline(
            tx_bin, rpc_url, auth, bob_utxo, bob["wif"], bob["p2pkh_address"],
            dlc_addr, prop_id, 10_000_000_000, 25_000, miner["p2pkh_address"],
        )
        check(alice_utxo is not None and bob_utxo is not None, "missing funding change UTXOs (Scenario B)")

        qpt_split = run_json_cli([
            str(dlc_bin), "oracle-quorum-point",
            "--threshold", "2", "--announcements", anns_csv_2,
            "--indices", "1,2", "--outcome", "SPLIT_60_40",
        ])["anticipated_point"]

        split = run_json_cli([
            str(dlc_bin), "cet-split-build",
            "--pk-a", alice["pubkey"], "--pk-b", bob["pubkey"], "--network", "regtest",
            "--property-id", str(prop_id),
            "--payout-a", "12000000000", "--payout-b", "8000000000",
            "--utxo-a", f"{fund_a2[0]}:{fund_a2[1]}", "--sats-a", str(fund_a2[2]),
            "--utxo-b", f"{fund_b2[0]}:{fund_b2[1]}", "--sats-b", str(fund_b2[2]),
            "--addr-a", alice["p2pkh_address"], "--addr-b", bob["p2pkh_address"],
            "--leg1-fee-sats", "2000", "--leg2-fee-sats", "2000",
        ])
        cont_sats = int(split["leg1_continuation_sats"])

        b_s0 = run_json_cli([
            str(dlc_bin), "sign-adaptor",
            "--tx-hex", split["leg1_tx_hex"], "--input-index", "0", "--amount-sats", str(fund_a2[2]),
            "--pk-a", alice["pubkey"], "--pk-b", bob["pubkey"], "--network", "regtest",
            "--wif", bob["wif"], "--adaptor-point", qpt_split,
        ])["adaptor_sig_hex"]
        b_s1 = run_json_cli([
            str(dlc_bin), "sign-adaptor",
            "--tx-hex", split["leg1_tx_hex"], "--input-index", "1", "--amount-sats", str(fund_b2[2]),
            "--pk-a", alice["pubkey"], "--pk-b", bob["pubkey"], "--network", "regtest",
            "--wif", bob["wif"], "--adaptor-point", qpt_split,
        ])["adaptor_sig_hex"]
        b_l2 = run_json_cli([
            str(dlc_bin), "sign-adaptor",
            "--tx-hex", split["leg2_tx_hex"], "--input-index", "0", "--amount-sats", str(cont_sats),
            "--pk-a", alice["pubkey"], "--pk-b", bob["pubkey"], "--network", "regtest",
            "--wif", bob["wif"], "--adaptor-point", qpt_split,
        ])["adaptor_sig_hex"]

        att1_sp = tmpdir / "att1_sp.json"
        att2_sp = tmpdir / "att2_sp.json"
        for o_idx, out_path in ((1, att1_sp), (2, att2_sp)):
            att = run_json_cli([
                str(dlc_bin), "oracle-attest",
                "--wif", oracles[o_idx]["wif"], "--nonce-file", nonce_paths_2[o_idx],
                "--announcement-file", ann_paths_2[o_idx], "--outcome", "SPLIT_60_40",
            ])
            out_path.write_text(json.dumps(att), encoding="utf-8")
        s_split = run_json_cli([
            str(dlc_bin), "oracle-quorum-combine",
            "--threshold", "2", "--announcements", anns_csv_2,
            "--attestations", f"{att1_sp},{att2_sp}",
        ])["combined_scalar_s"]

        leg1_p1 = run_json_cli([
            str(dlc_bin), "finalize-adaptor",
            "--tx-hex", split["leg1_tx_hex"], "--input-index", "0", "--amount-sats", str(fund_a2[2]),
            "--pk-a", alice["pubkey"], "--pk-b", bob["pubkey"], "--network", "regtest",
            "--wif", alice["wif"], "--peer-pubkey", bob["pubkey"],
            "--peer-adaptor-sig", b_s0, "--adaptor-point", qpt_split, "--oracle-scalar", s_split,
        ])
        leg1_fin = run_json_cli([
            str(dlc_bin), "finalize-adaptor",
            "--tx-hex", leg1_p1["tx_hex"], "--input-index", "1", "--amount-sats", str(fund_b2[2]),
            "--pk-a", alice["pubkey"], "--pk-b", bob["pubkey"], "--network", "regtest",
            "--wif", alice["wif"], "--peer-pubkey", bob["pubkey"],
            "--peer-adaptor-sig", b_s1, "--adaptor-point", qpt_split, "--oracle-scalar", s_split,
        ])
        leg2_fin = run_json_cli([
            str(dlc_bin), "finalize-adaptor",
            "--tx-hex", split["leg2_tx_hex"], "--input-index", "0", "--amount-sats", str(cont_sats),
            "--pk-a", alice["pubkey"], "--pk-b", bob["pubkey"], "--network", "regtest",
            "--wif", alice["wif"], "--peer-pubkey", bob["pubkey"],
            "--peer-adaptor-sig", b_l2, "--adaptor-point", qpt_split, "--oracle-scalar", s_split,
        ])
        check(leg1_fin["txid"] == split["leg1_txid"], "leg1 txid MUST remain invariant for chained leg2")
        broadcast_and_mine(rpc_url, auth, leg1_fin["tx_hex"], miner["p2pkh_address"])
        broadcast_and_mine(rpc_url, auth, leg2_fin["tx_hex"], miner["p2pkh_address"])
        check(
            omni_balance_willets(rpc_url, auth, alice["p2pkh_address"], prop_id) == 22_000_000_000,
            "Scenario B Alice balance mismatch",
        )
        check(
            omni_balance_willets(rpc_url, auth, bob["p2pkh_address"], prop_id) == 28_000_000_000,
            "Scenario B Bob balance mismatch",
        )
        check(
            omni_balance_willets(rpc_url, auth, dlc_addr, prop_id) == 0,
            "Scenario B DLC funding address not drained",
        )
        print(f"      Split CETs settled on-chain: leg1={leg1_fin['txid']} leg2={leg2_fin['txid']} (Alice=220, Bob=280)")

        # Scenario C: Abort-Proof nLockTime Refund
        print("[5/6] Scenario C: Abort-Proof nLockTime Refund...")
        _, fund_ref, alice_utxo = send_omni_offline(
            tx_bin, rpc_url, auth, alice_utxo, alice["wif"], alice["p2pkh_address"],
            dlc_addr, prop_id, 5_000_000_000, 25_000, miner["p2pkh_address"],
        )
        cur_height = int(rpc_call(rpc_url, auth, "getblockcount"))
        refund_locktime = cur_height + 5
        ref_draft = run_json_cli([
            str(dlc_bin), "refund-build",
            "--pk-a", alice["pubkey"], "--pk-b", bob["pubkey"], "--network", "regtest",
            "--property-id", str(prop_id), "--amount", "5000000000",
            "--utxo", f"{fund_ref[0]}:{fund_ref[1]}", "--utxo-sats", str(fund_ref[2]),
            "--refund-address", alice["p2pkh_address"],
            "--locktime", str(refund_locktime), "--fee-sats", "2000",
        ])
        ref_sa = run_json_cli([
            str(dlc_bin), "sign-regular",
            "--tx-hex", ref_draft["tx_hex"], "--input-index", "0", "--amount-sats", str(fund_ref[2]),
            "--pk-a", alice["pubkey"], "--pk-b", bob["pubkey"], "--network", "regtest",
            "--wif", alice["wif"],
        ])["der_sig_hex"]
        ref_sb = run_json_cli([
            str(dlc_bin), "sign-regular",
            "--tx-hex", ref_draft["tx_hex"], "--input-index", "0", "--amount-sats", str(fund_ref[2]),
            "--pk-a", alice["pubkey"], "--pk-b", bob["pubkey"], "--network", "regtest",
            "--wif", bob["wif"],
        ])["der_sig_hex"]
        ref_fin = run_json_cli([
            str(dlc_bin), "finalize-regular",
            "--tx-hex", ref_draft["tx_hex"], "--input-index", "0", "--amount-sats", str(fund_ref[2]),
            "--pk-a", alice["pubkey"], "--pk-b", bob["pubkey"], "--network", "regtest",
            "--sig-pk-1", alice["pubkey"], "--sig-1", ref_sa,
            "--sig-pk-2", bob["pubkey"], "--sig-2", ref_sb,
        ])
        pre_check = rpc_call(rpc_url, auth, "testmempoolaccept", [[ref_fin["tx_hex"]]])[0]
        check(
            not pre_check.get("allowed"),
            f"nLockTime refund unexpectedly accepted before locktime {refund_locktime}",
        )
        reject_reason = str(pre_check.get("reject-reason", ""))
        check(
            "non-final" in reject_reason,
            f"expected non-final pre-maturity rejection, got '{reject_reason}'",
        )
        rpc_call(rpc_url, auth, "generatetoaddress", [5, miner["p2pkh_address"]])
        broadcast_and_mine(rpc_url, auth, ref_fin["tx_hex"], miner["p2pkh_address"])
        check(
            omni_balance_willets(rpc_url, auth, alice["p2pkh_address"], prop_id) == 22_000_000_000,
            "Scenario C Alice refunded balance mismatch",
        )
        check(
            omni_balance_willets(rpc_url, auth, dlc_addr, prop_id) == 0,
            "Scenario C DLC funding address not drained",
        )
        print(f"      nLockTime refund rejected pre-maturity ({reject_reason}), confirmed post-maturity: txid={ref_fin['txid']}")

        # Scenario D: Oracle Equivocation Slashing
        print("[6/6] Scenario D: Oracle Equivocation Slashing...")
        att0_cheat = tmpdir / "att0_cheat.json"
        cheat = run_json_cli([
            str(dlc_bin), "oracle-attest",
            "--wif", oracles[0]["wif"], "--nonce-file", nonce_paths[0],
            "--announcement-file", ann_paths[0], "--outcome", "ALICE_WINS",
        ])
        att0_cheat.write_text(json.dumps(cheat), encoding="utf-8")
        extracted = run_json_cli([
            str(dlc_bin), "oracle-extract-equivocation",
            "--announcement-file", ann_paths[0],
            "--att1-file", str(att0_bob),
            "--att2-file", str(att0_cheat),
        ])
        check(
            extracted["extracted_secret_hex"] == oracles[0]["secret_hex"],
            "extracted equivocation secret key did not match dishonest oracle's secret key",
        )
        print(f"      Dishonest oracle 0 private key extracted cleanly: {extracted['extracted_secret_hex'][:16]}...")

        print("\nALL 4 LIVE REGTEST MODE A1 DLC SCENARIOS PASSED!")
        return 0
    except Exception:
        if stderr_log_path.is_file():
            tail = stderr_log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-30:]
            if tail:
                print("--- omnicored stderr tail ---", file=sys.stderr)
                print("\n".join(tail), file=sys.stderr)
        raise
    finally:
        if node is not None:
            node.terminate()
            try:
                node.wait(timeout=10)
            except subprocess.TimeoutExpired:
                node.kill()
                node.wait(timeout=5)
        if stderr_fh is not None:
            stderr_fh.close()
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
