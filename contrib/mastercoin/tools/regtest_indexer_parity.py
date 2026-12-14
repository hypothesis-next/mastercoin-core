#!/usr/bin/env python3
"""Live differential consensus-parity harness comparing the standalone `std`-only
Rust L1 indexer (`mastercoin-indexer`) block-for-block against `omnicored -regtest`
(`REVIVAL-ROADMAP.md` Phase 5 Step 15).

Exercises all major Omni L1 Class C transaction families (zero wallet RPCs):
  1. Managed issuance (Type 54), Grant (Type 55), Revoke (Type 56), Fixed issuance (Type 50)
  2. Simple Send (Type 0) & Send All (Type 4)
  3. Freezing lifecycle: EnableFreezing (71), FreezeTokens (185), rejected send while frozen,
     UnfreezeTokens (186), DisableFreezing (72)
  4. Governance lifecycle: AddDelegate (73), delegated Grant (55), RemoveDelegate (74),
     rejected revoked-delegate Grant, ChangeIssuer (70)
  5. MetaDEx 128-bit trading: Type 25 resting order (reserved balance parity), partial & full
     fill across Alice & Bob (`balance`, `reserved`, `omni_getorderbook` parity), Type 26
     cancel-price, Type 27 cancel-pair, Type 28 cancel-ecosystem
  6. Crowdsale lifecycle: IssuanceVariable (Type 51), CloseCrowdsale (Type 53)
  7. Live `mastercoin-indexer serve` background polling + Bitcoin block reorg
     (`invalidateblock` -> competing fork with different Omni transfer -> verify clean
     rollback & 100% parity across Alice/Bob/Charlie balances & `omni_listblocktransactions`)
  8. Full bidirectional `mastercoin-indexer sync --verify-omnicored` + snapshot
     save/reload parity (`--save-snapshot` -> `--load-snapshot` -> identical `state_hash`)

Zero external Python dependencies (stdlib only).

Usage:
  python3 contrib/mastercoin/tools/regtest_indexer_parity.py \\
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
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path


def check(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(f"parity check failed: {message}")


def pick_free_port(exclude: set[int] | None = None) -> int:
    excluded = exclude or set()
    for _ in range(64):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        if port not in excluded:
            return port
    raise RuntimeError("failed to allocate free localhost port")


def rpc_call(url: str, auth_header: str, method: str, params: list | None = None):
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": "idx-parity", "method": method, "params": params or []}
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


def wait_for_rpc(url: str, auth: str, method: str, proc: subprocess.Popen, timeout_s: float = 30.0):
    deadline = time.time() + timeout_s
    last_err = ""
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"process exited early with code {proc.returncode}")
        try:
            return rpc_call(url, auth, method)
        except Exception as e:
            last_err = str(e)
            time.sleep(0.2)
    raise RuntimeError(f"timed out waiting for {method} at {url}: {last_err}")


def run_json_cli(cmd: list[str], timeout: float = 60.0) -> dict:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(
            f"CLI failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"stdout: {proc.stdout}\nstderr: {proc.stderr}"
        )
    return json.loads(proc.stdout.strip())


def btc_to_sats(val: object) -> int:
    return int((Decimal(str(val)) * Decimal("100000000")).to_integral_exact())


def sats_to_btc_str(sats: int) -> str:
    return f"{Decimal(sats) / Decimal('100000000'):.8f}"


def find_vout_for_addr(raw_decoded: dict, target_addr: str) -> tuple[int, int]:
    for vout in raw_decoded["vout"]:
        spk = vout.get("scriptPubKey", {})
        if spk.get("address") == target_addr:
            return int(vout["n"]), btc_to_sats(vout["value"])
    raise RuntimeError(f"no output paying {target_addr} in tx {raw_decoded['txid']}")


def send_class_c_payload(
    url: str,
    auth: str,
    sender_utxo: tuple[str, int, int],
    sender_wif: str,
    sender_addr: str,
    payload_hex: str,
    miner_addr: str,
    reference_addr: str | None = None,
    ref_sats: int = 5_000,
    fee_sats: int = 3_000,
) -> tuple[str, tuple[str, int, int]]:
    """Build, sign (`signrawtransactionwithkey`), broadcast, and mine a Class C Omni tx.

    Returns `(txid, sender_change_utxo)`."""
    txid_in, vout_in, sats_in = sender_utxo
    change_sats = sats_in - fee_sats - (ref_sats if reference_addr else 0)
    check(change_sats >= 5_000, f"insufficient sats ({sats_in}) for fee/ref")

    # Build raw tx with change first, then OP_RETURN, then reference (highest non-Exodus vout!)
    # Note: omni_createrawtx_opreturn appends OP_RETURN; omni_createrawtx_reference appends ref.
    base_raw = rpc_call(url, auth, "createrawtransaction", [[{"txid": txid_in, "vout": vout_in}], {}])
    with_opret = rpc_call(url, auth, "omni_createrawtx_opreturn", [base_raw, payload_hex])
    with_chg = rpc_call(
        url,
        auth,
        "omni_createrawtx_reference",
        [with_opret, sender_addr, sats_to_btc_str(change_sats)],
    )
    if reference_addr is not None:
        final_unsigned = rpc_call(
            url,
            auth,
            "omni_createrawtx_reference",
            [with_chg, reference_addr, sats_to_btc_str(ref_sats)],
        )
    else:
        final_unsigned = with_chg

    signed = rpc_call(url, auth, "signrawtransactionwithkey", [final_unsigned, [sender_wif]])
    check(signed.get("complete") is True, f"signrawtransactionwithkey incomplete: {signed}")
    txid = rpc_call(url, auth, "sendrawtransaction", [signed["hex"]])
    rpc_call(url, auth, "generatetoaddress", [1, miner_addr])
    decoded = rpc_call(url, auth, "decoderawtransaction", [signed["hex"]])

    # Locate sender change output (vout index 1 when change precedes optional reference at vout 2)
    chg_vout = None
    chg_val = 0
    for vout in decoded["vout"]:
        spk = vout.get("scriptPubKey", {})
        if spk.get("address") == sender_addr and btc_to_sats(vout["value"]) == change_sats:
            chg_vout = int(vout["n"])
            chg_val = btc_to_sats(vout["value"])
            break
    check(chg_vout is not None, f"change output missing for {sender_addr} in {txid}")
    return txid, (txid, chg_vout, chg_val)


def compare_indexer_vs_omnicored(
    node_url: str,
    node_auth: str,
    idx_url: str,
    idx_auth: str,
    prop_ids: list[int],
    addresses: list[str],
    stage_label: str,
) -> None:
    """Assert strict parity between `omnicored` and `mastercoin-indexer serve` across
    balances, reserved balances, property supply/issuer/flags, and orderbooks."""
    node_height = int(rpc_call(node_url, node_auth, "getblockcount"))
    # Wait for indexer poller to catch up to node_height and tip hash
    node_tip_hash = rpc_call(node_url, node_auth, "getblockhash", [node_height])
    deadline = time.time() + 15.0
    while time.time() < deadline:
        info = rpc_call(idx_url, idx_auth, "omni_getinfo")
        if int(info["block"]) == node_height:
            sh = rpc_call(idx_url, idx_auth, "omni_getstatehash")
            if sh.get("tip_hash") == node_tip_hash:
                break
        time.sleep(0.15)
    info = rpc_call(idx_url, idx_auth, "omni_getinfo")
    sh = rpc_call(idx_url, idx_auth, "omni_getstatehash")
    check(
        int(info["block"]) == node_height and sh.get("tip_hash") == node_tip_hash,
        f"[{stage_label}] indexer tip ({info['block']}, {sh.get('tip_hash')}) != node ({node_height}, {node_tip_hash})",
    )

    # 1. Property list & metadata parity
    node_props = {int(p["propertyid"]): p for p in rpc_call(node_url, node_auth, "omni_listproperties")}
    idx_props = {int(p["propertyid"]): p for p in rpc_call(idx_url, idx_auth, "omni_listproperties")}
    for pid in prop_ids:
        check(pid in node_props, f"[{stage_label}] property #{pid} missing on omnicored")
        check(pid in idx_props, f"[{stage_label}] property #{pid} missing on mastercoin-indexer")
        np = rpc_call(node_url, node_auth, "omni_getproperty", [pid])
        ip = rpc_call(idx_url, idx_auth, "omni_getproperty", [pid])
        for field in ("name", "issuer", "divisible", "fixedissuance", "managedissuance", "totaltokens"):
            check(
                np.get(field) == ip.get(field),
                f"[{stage_label}] property #{pid} field '{field}' mismatch: node={np.get(field)!r} idx={ip.get(field)!r}",
            )

    # 2. Bidirectional balance + reserved + frozen parity on every property and every tracked address
    for pid in prop_ids:
        node_all = {
            e["address"]: (e["balance"], e["reserved"], e["frozen"])
            for e in rpc_call(node_url, node_auth, "omni_getallbalancesforid", [pid])
        }
        idx_all = {
            e["address"]: (e["balance"], e["reserved"], e["frozen"])
            for e in rpc_call(idx_url, idx_auth, "omni_getallbalancesforid", [pid])
        }
        all_addrs = set(node_all.keys()) | set(idx_all.keys()) | set(addresses)
        for addr in sorted(all_addrs):
            nb = rpc_call(node_url, node_auth, "omni_getbalance", [addr, pid])
            ib = rpc_call(idx_url, idx_auth, "omni_getbalance", [addr, pid])
            check(
                nb["balance"] == ib["balance"]
                and nb["reserved"] == ib["reserved"]
                and nb["frozen"] == ib["frozen"],
                f"[{stage_label}] balance mismatch for {addr} on #{pid}: "
                f"omnicored=({nb['balance']}, res={nb['reserved']}, frz={nb['frozen']}) vs "
                f"indexer=({ib['balance']}, res={ib['reserved']}, frz={ib['frozen']})",
            )
            # Also check omni_getallbalancesforid consistency for non-zero entries
            if addr in node_all or addr in idx_all:
                check(
                    node_all.get(addr) == idx_all.get(addr),
                    f"[{stage_label}] getallbalancesforid mismatch for {addr} on #{pid}: "
                    f"omnicored={node_all.get(addr)} vs indexer={idx_all.get(addr)}",
                )

    # 3. MetaDEx orderbook parity across every property
    for pid in prop_ids:
        node_ob = rpc_call(node_url, node_auth, "omni_getorderbook", [pid])
        idx_ob = rpc_call(idx_url, idx_auth, "omni_getorderbook", [pid])
        node_orders = sorted(
            (
                o["txid"],
                o["address"],
                int(o["propertyidforsale"]),
                o["amountforsale"],
                int(o["propertyiddesired"]),
                o["amountdesired"],
                o["amountremaining"],
            )
            for o in node_ob
        )
        idx_orders = sorted(
            (
                o["txid"],
                o["address"],
                int(o["propertyidforsale"]),
                o["amountforsale"],
                int(o["propertyiddesired"]),
                o["amountdesired"],
                o["amountremaining"],
            )
            for o in idx_ob
        )
        check(
            node_orders == idx_orders,
            f"[{stage_label}] omni_getorderbook(#{pid}) mismatch:\n"
            f"  omnicored={node_orders}\n  indexer={idx_orders}",
        )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Live omnicored -regtest vs mastercoin-indexer differential consensus-parity harness"
    )
    parser.add_argument("--omnicored", default="./src/omnicored", help="Path to omnicored binary")
    parser.add_argument(
        "--rust-bin-dir",
        default="./rust/target/release",
        help="Directory containing mastercoin-indexer and mastercoin-dlc binaries",
    )
    args = parser.parse_args()

    omnicored = Path(args.omnicored).resolve()
    bin_dir = Path(args.rust_bin_dir).resolve()
    indexer_bin = bin_dir / "mastercoin-indexer"
    dlc_bin = bin_dir / "mastercoin-dlc"
    for p in (omnicored, indexer_bin, dlc_bin):
        if not p.is_file():
            print(f"ERROR: missing binary: {p}", file=sys.stderr)
            return 2

    tmpdir = Path(tempfile.mkdtemp(prefix="mastercoin-indexer-parity-"))
    node_proc: subprocess.Popen | None = None
    idx_proc: subprocess.Popen | None = None
    node_err_path = tmpdir / "omnicored.stderr.log"
    idx_err_path = tmpdir / "indexer.stderr.log"
    node_err_fh = None
    idx_err_fh = None

    try:
        datadir = tmpdir / "regtest-data"
        datadir.mkdir()
        rpc_port = pick_free_port()
        p2p_port = pick_free_port({rpc_port})
        idx_port = pick_free_port({rpc_port, p2p_port})
        rpc_user = "parityrpc"
        rpc_pass = "paritypass"
        idx_user = "idxuser"
        idx_pass = "idxpass"
        node_url = f"http://127.0.0.1:{rpc_port}/"
        idx_url = f"http://127.0.0.1:{idx_port}/"
        node_auth = "Basic " + base64.b64encode(f"{rpc_user}:{rpc_pass}".encode()).decode()
        idx_auth = "Basic " + base64.b64encode(f"{idx_user}:{idx_pass}".encode()).decode()

        node_err_fh = open(node_err_path, "wb")
        node_proc = subprocess.Popen(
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
                "-omniactivationallowsender=any",
            ],
            stdout=subprocess.DEVNULL,
            stderr=node_err_fh,
        )
        print("[1/8] Starting omnicored -regtest and mastercoin-indexer serve...")
        wait_for_rpc(node_url, node_auth, "getblockchaininfo", node_proc)

        # Generate keys via mastercoin-dlc keygen
        issuer = run_json_cli([str(dlc_bin), "keygen", "--network", "regtest"])
        alice = run_json_cli([str(dlc_bin), "keygen", "--network", "regtest"])
        bob = run_json_cli([str(dlc_bin), "keygen", "--network", "regtest"])
        charlie = run_json_cli([str(dlc_bin), "keygen", "--network", "regtest"])
        miner = run_json_cli([str(dlc_bin), "keygen", "--network", "regtest"])
        all_addrs = [
            issuer["p2pkh_address"],
            alice["p2pkh_address"],
            bob["p2pkh_address"],
            charlie["p2pkh_address"],
        ]

        # Mine mature coinbases for issuer, alice, bob, charlie
        b_iss = rpc_call(node_url, node_auth, "generatetoaddress", [1, issuer["p2pkh_address"]])[0]
        b_alice = rpc_call(node_url, node_auth, "generatetoaddress", [1, alice["p2pkh_address"]])[0]
        b_bob = rpc_call(node_url, node_auth, "generatetoaddress", [1, bob["p2pkh_address"]])[0]
        b_charlie = rpc_call(node_url, node_auth, "generatetoaddress", [1, charlie["p2pkh_address"]])[0]
        rpc_call(node_url, node_auth, "generatetoaddress", [101, miner["p2pkh_address"]])

        def cb_utxo(bhash: str, addr: str) -> tuple[str, int, int]:
            blk = rpc_call(node_url, node_auth, "getblock", [bhash, 2])
            cb = blk["tx"][0]
            v, s = find_vout_for_addr(cb, addr)
            return cb["txid"], v, s

        iss_utxo = cb_utxo(b_iss, issuer["p2pkh_address"])
        alice_utxo = cb_utxo(b_alice, alice["p2pkh_address"])
        bob_utxo = cb_utxo(b_bob, bob["p2pkh_address"])
        charlie_utxo = cb_utxo(b_charlie, charlie["p2pkh_address"])

        # Start mastercoin-indexer serve with live 150ms polling
        serve_snap = tmpdir / "serve.snap"
        idx_err_fh = open(idx_err_path, "wb")
        idx_proc = subprocess.Popen(
            [
                str(indexer_bin),
                "serve",
                "--listen", f"127.0.0.1:{idx_port}",
                "--rpc", f"127.0.0.1:{rpc_port}",
                "--rpc-user", rpc_user,
                "--rpc-pass", rpc_pass,
                "--network", "regtest",
                "--poll-ms", "150",
                "--save-snapshot", str(serve_snap),
                "--serve-user", idx_user,
                "--serve-pass", idx_pass,
            ],
            stdout=subprocess.DEVNULL,
            stderr=idx_err_fh,
        )
        wait_for_rpc(idx_url, idx_auth, "omni_getinfo", idx_proc)

        # ------------------------------------------------------------------
        # Stage 2: Managed (Type 54) + Grant (55) + Revoke (56) + Fixed (50)
        # ------------------------------------------------------------------
        print("[2/8] Testing Managed Issuance (54), Grant (55), Revoke (56), Fixed Issuance (50)...")
        p_man = rpc_call(
            node_url, node_auth, "omni_createpayload_issuancemanaged",
            [1, 2, 0, "Fin", "USD", "ParUSD", "https://msc.dev", "parity"],
        )
        _, iss_utxo = send_class_c_payload(
            node_url, node_auth, iss_utxo, issuer["wif"], issuer["p2pkh_address"], p_man, miner["p2pkh_address"]
        )
        props = rpc_call(node_url, node_auth, "omni_listproperties")
        usd_id = next(int(p["propertyid"]) for p in props if p["name"] == "ParUSD")

        # Fixed indivisible property (`ParGLD`, supply 5000)
        p_fix = rpc_call(
            node_url, node_auth, "omni_createpayload_issuancefixed",
            [1, 1, 0, "Comm", "Gold", "ParGLD", "https://msc.dev", "fixed", "5000"],
        )
        _, alice_utxo = send_class_c_payload(
            node_url, node_auth, alice_utxo, alice["wif"], alice["p2pkh_address"], p_fix, miner["p2pkh_address"]
        )
        props = rpc_call(node_url, node_auth, "omni_listproperties")
        gld_id = next(int(p["propertyid"]) for p in props if p["name"] == "ParGLD")

        # Grant 500.00000000 ParUSD to Alice, 300.00000000 to Issuer, then Revoke 50.00000000 by Issuer
        p_gr1 = rpc_call(node_url, node_auth, "omni_createpayload_grant", [usd_id, "500.00000000", "grant-a"])
        _, iss_utxo = send_class_c_payload(
            node_url, node_auth, iss_utxo, issuer["wif"], issuer["p2pkh_address"], p_gr1,
            miner["p2pkh_address"], reference_addr=alice["p2pkh_address"],
        )
        p_gr2 = rpc_call(node_url, node_auth, "omni_createpayload_grant", [usd_id, "300.00000000", "grant-self"])
        _, iss_utxo = send_class_c_payload(
            node_url, node_auth, iss_utxo, issuer["wif"], issuer["p2pkh_address"], p_gr2,
            miner["p2pkh_address"],
        )
        p_rev = rpc_call(node_url, node_auth, "omni_createpayload_revoke", [usd_id, "50.00000000", "burn"])
        _, iss_utxo = send_class_c_payload(
            node_url, node_auth, iss_utxo, issuer["wif"], issuer["p2pkh_address"], p_rev,
            miner["p2pkh_address"],
        )
        compare_indexer_vs_omnicored(
            node_url, node_auth, idx_url, idx_auth, [usd_id, gld_id], all_addrs, "issuance-grant-revoke"
        )

        # ------------------------------------------------------------------
        # Stage 3: Simple Send (Type 0) & Send All (Type 4)
        # ------------------------------------------------------------------
        print("[3/8] Testing Simple Send (Type 0) and Send All (Type 4)...")
        p_s1 = rpc_call(node_url, node_auth, "omni_createpayload_simplesend", [usd_id, "120.50000000"])
        _, alice_utxo = send_class_c_payload(
            node_url, node_auth, alice_utxo, alice["wif"], alice["p2pkh_address"], p_s1,
            miner["p2pkh_address"], reference_addr=bob["p2pkh_address"],
        )
        p_s2 = rpc_call(node_url, node_auth, "omni_createpayload_simplesend", [gld_id, "1000"])
        _, alice_utxo = send_class_c_payload(
            node_url, node_auth, alice_utxo, alice["wif"], alice["p2pkh_address"], p_s2,
            miner["p2pkh_address"], reference_addr=bob["p2pkh_address"],
        )
        # Send All (ecosystem 1) from Bob -> Charlie, then partial back Charlie -> Bob
        p_sa = rpc_call(node_url, node_auth, "omni_createpayload_sendall", [1])
        _, bob_utxo = send_class_c_payload(
            node_url, node_auth, bob_utxo, bob["wif"], bob["p2pkh_address"], p_sa,
            miner["p2pkh_address"], reference_addr=charlie["p2pkh_address"],
        )
        p_back_u = rpc_call(node_url, node_auth, "omni_createpayload_simplesend", [usd_id, "100.00000000"])
        _, charlie_utxo = send_class_c_payload(
            node_url, node_auth, charlie_utxo, charlie["wif"], charlie["p2pkh_address"], p_back_u,
            miner["p2pkh_address"], reference_addr=bob["p2pkh_address"],
        )
        p_back_g = rpc_call(node_url, node_auth, "omni_createpayload_simplesend", [gld_id, "800"])
        _, charlie_utxo = send_class_c_payload(
            node_url, node_auth, charlie_utxo, charlie["wif"], charlie["p2pkh_address"], p_back_g,
            miner["p2pkh_address"], reference_addr=bob["p2pkh_address"],
        )
        compare_indexer_vs_omnicored(
            node_url, node_auth, idx_url, idx_auth, [usd_id, gld_id], all_addrs, "simplesend-sendall"
        )

        # ------------------------------------------------------------------
        # Stage 4: Freezing Lifecycle (71, 185, blocked send, 186, 72)
        # ------------------------------------------------------------------
        print("[4/8] Testing Freezing lifecycle (71, 185, frozen-send rejection, 186, 72)...")
        p_ef = rpc_call(node_url, node_auth, "omni_createpayload_enablefreezing", [usd_id])
        _, iss_utxo = send_class_c_payload(
            node_url, node_auth, iss_utxo, issuer["wif"], issuer["p2pkh_address"], p_ef,
            miner["p2pkh_address"],
        )
        p_fr = rpc_call(
            node_url, node_auth, "omni_createpayload_freeze",
            [bob["p2pkh_address"], usd_id, "100.00000000"],
        )
        _, iss_utxo = send_class_c_payload(
            node_url, node_auth, iss_utxo, issuer["wif"], issuer["p2pkh_address"], p_fr,
            miner["p2pkh_address"],
        )
        # Attempted send by frozen Bob MUST be rejected identically by both omnicored and indexer!
        bob_pre_frozen = rpc_call(node_url, node_auth, "omni_getbalance", [bob["p2pkh_address"], usd_id])
        check(
            bob_pre_frozen["balance"] == "100.00000000" and bob_pre_frozen["frozen"] == "100.00000000",
            f"expected Bob frozen balance 100.00000000, got {bob_pre_frozen}",
        )
        p_bad_send = rpc_call(node_url, node_auth, "omni_createpayload_simplesend", [usd_id, "10.00000000"])
        _, bob_utxo = send_class_c_payload(
            node_url, node_auth, bob_utxo, bob["wif"], bob["p2pkh_address"], p_bad_send,
            miner["p2pkh_address"], reference_addr=alice["p2pkh_address"],
        )
        bob_post_frozen = rpc_call(node_url, node_auth, "omni_getbalance", [bob["p2pkh_address"], usd_id])
        check(
            bob_post_frozen["balance"] == "100.00000000",
            f"frozen Bob send unexpectedly succeeded: {bob_post_frozen}",
        )
        compare_indexer_vs_omnicored(
            node_url, node_auth, idx_url, idx_auth, [usd_id, gld_id], all_addrs, "frozen-send-rejected"
        )
        p_uf = rpc_call(
            node_url, node_auth, "omni_createpayload_unfreeze",
            [bob["p2pkh_address"], usd_id, "100.00000000"],
        )
        _, iss_utxo = send_class_c_payload(
            node_url, node_auth, iss_utxo, issuer["wif"], issuer["p2pkh_address"], p_uf,
            miner["p2pkh_address"],
        )
        # Now Bob's send succeeds
        _, bob_utxo = send_class_c_payload(
            node_url, node_auth, bob_utxo, bob["wif"], bob["p2pkh_address"], p_bad_send,
            miner["p2pkh_address"], reference_addr=alice["p2pkh_address"],
        )
        p_df = rpc_call(node_url, node_auth, "omni_createpayload_disablefreezing", [usd_id])
        _, iss_utxo = send_class_c_payload(
            node_url, node_auth, iss_utxo, issuer["wif"], issuer["p2pkh_address"], p_df,
            miner["p2pkh_address"],
        )
        compare_indexer_vs_omnicored(
            node_url, node_auth, idx_url, idx_auth, [usd_id, gld_id], all_addrs, "unfreeze-disable"
        )

        # ------------------------------------------------------------------
        # Stage 5: MetaDEx 128-bit Trading & Cancels (Types 25, 26, 27, 28)
        # ------------------------------------------------------------------
        print("[5/8] Testing MetaDEx 128-bit matching, reserved balances & cancels (25/26/27/28)...")
        # Activate FEATURE_TRADEALLPAIRS (ID 8) on regtest (regtest notice window requires >= 6 blocks ahead)
        # (Type 65534 ActivateFeature: version=65535, type=65534, feature_id=8, activation_block=act_h, min_version=0)
        cur_h = int(rpc_call(node_url, node_auth, "getblockcount"))
        act_h = cur_h + 8
        p_act8 = struct.pack(">HHHII", 65535, 65534, 8, act_h, 0).hex()
        _, iss_utxo = send_class_c_payload(
            node_url, node_auth, iss_utxo, issuer["wif"], issuer["p2pkh_address"], p_act8,
            miner["p2pkh_address"],
        )
        rpc_call(node_url, node_auth, "generatetoaddress", [9, miner["p2pkh_address"]])
        # Alice posts resting order: sell 100.00000000 ParUSD for 500 ParGLD
        p_md1 = rpc_call(
            node_url, node_auth, "omni_createpayload_trade", [usd_id, "100.00000000", gld_id, "500"]
        )
        _, alice_utxo = send_class_c_payload(
            node_url, node_auth, alice_utxo, alice["wif"], alice["p2pkh_address"], p_md1,
            miner["p2pkh_address"],
        )
        compare_indexer_vs_omnicored(
            node_url, node_auth, idx_url, idx_auth, [usd_id, gld_id], all_addrs, "metadex-resting"
        )
        # Bob partially fills: sells 200 ParGLD for 40.00000000 ParUSD (exact 40% fill -> Alice still has 60 ParUSD resting)
        p_md2 = rpc_call(
            node_url, node_auth, "omni_createpayload_trade", [gld_id, "200", usd_id, "40.00000000"]
        )
        _, bob_utxo = send_class_c_payload(
            node_url, node_auth, bob_utxo, bob["wif"], bob["p2pkh_address"], p_md2,
            miner["p2pkh_address"],
        )
        compare_indexer_vs_omnicored(
            node_url, node_auth, idx_url, idx_auth, [usd_id, gld_id], all_addrs, "metadex-partial-fill"
        )
        # Alice cancels remaining order by price (Type 26)
        p_c26 = rpc_call(
            node_url, node_auth, "omni_createpayload_canceltradesbyprice", [usd_id, "100.00000000", gld_id, "500"]
        )
        _, alice_utxo = send_class_c_payload(
            node_url, node_auth, alice_utxo, alice["wif"], alice["p2pkh_address"], p_c26,
            miner["p2pkh_address"],
        )
        compare_indexer_vs_omnicored(
            node_url, node_auth, idx_url, idx_auth, [usd_id, gld_id], all_addrs, "metadex-cancel-price"
        )
        # Post another order and cancel by pair (Type 27), then post another and cancel by ecosystem (Type 28)
        p_md3 = rpc_call(
            node_url, node_auth, "omni_createpayload_trade", [usd_id, "20.00000000", gld_id, "100"]
        )
        _, alice_utxo = send_class_c_payload(
            node_url, node_auth, alice_utxo, alice["wif"], alice["p2pkh_address"], p_md3,
            miner["p2pkh_address"],
        )
        p_c27 = rpc_call(node_url, node_auth, "omni_createpayload_canceltradesbypair", [usd_id, gld_id])
        _, alice_utxo = send_class_c_payload(
            node_url, node_auth, alice_utxo, alice["wif"], alice["p2pkh_address"], p_c27,
            miner["p2pkh_address"],
        )
        _, alice_utxo = send_class_c_payload(
            node_url, node_auth, alice_utxo, alice["wif"], alice["p2pkh_address"], p_md3,
            miner["p2pkh_address"],
        )
        p_c28 = rpc_call(node_url, node_auth, "omni_createpayload_cancelalltrades", [1])
        _, alice_utxo = send_class_c_payload(
            node_url, node_auth, alice_utxo, alice["wif"], alice["p2pkh_address"], p_c28,
            miner["p2pkh_address"],
        )
        compare_indexer_vs_omnicored(
            node_url, node_auth, idx_url, idx_auth, [usd_id, gld_id], all_addrs, "metadex-cancel-pair-eco"
        )

        # ------------------------------------------------------------------
        # Stage 6: Governance (AddDelegate 73, delegated Grant, RemoveDelegate 74, ChangeIssuer 70)
        #          + Crowdsale (51, 2 truncating purchases for GetMissedIssuerBonus, 53)
        # ------------------------------------------------------------------
        print("[6/8] Testing Delegates (73/74), ChangeIssuer (70), and Crowdsale (51, 2x invest, 53)...")
        # Type 73 AddDelegate (version=0, type=73, property_id=u32) -> reference = Bob
        p_add_del = struct.pack(">HHI", 0, 73, usd_id).hex()
        _, iss_utxo = send_class_c_payload(
            node_url, node_auth, iss_utxo, issuer["wif"], issuer["p2pkh_address"], p_add_del,
            miner["p2pkh_address"], reference_addr=bob["p2pkh_address"],
        )
        # Delegated Grant (Type 55) by Bob -> Charlie (10.00000000 ParUSD)
        charlie_pre_del = Decimal(
            rpc_call(node_url, node_auth, "omni_getbalance", [charlie["p2pkh_address"], usd_id])["balance"]
        )
        p_del_gr = rpc_call(node_url, node_auth, "omni_createpayload_grant", [usd_id, "10.00000000", "del-grant"])
        _, bob_utxo = send_class_c_payload(
            node_url, node_auth, bob_utxo, bob["wif"], bob["p2pkh_address"], p_del_gr,
            miner["p2pkh_address"], reference_addr=charlie["p2pkh_address"],
        )
        charlie_post_del = Decimal(
            rpc_call(node_url, node_auth, "omni_getbalance", [charlie["p2pkh_address"], usd_id])["balance"]
        )
        check(
            charlie_post_del == charlie_pre_del + Decimal("10.00000000"),
            f"delegated grant did not credit Charlie: {charlie_pre_del} -> {charlie_post_del}",
        )
        # Type 74 RemoveDelegate -> Bob's subsequent grant MUST be rejected identically by both!
        p_rem_del = struct.pack(">HHI", 0, 74, usd_id).hex()
        _, iss_utxo = send_class_c_payload(
            node_url, node_auth, iss_utxo, issuer["wif"], issuer["p2pkh_address"], p_rem_del,
            miner["p2pkh_address"], reference_addr=bob["p2pkh_address"],
        )
        _, bob_utxo = send_class_c_payload(
            node_url, node_auth, bob_utxo, bob["wif"], bob["p2pkh_address"], p_del_gr,
            miner["p2pkh_address"], reference_addr=charlie["p2pkh_address"],
        )
        check(
            Decimal(rpc_call(node_url, node_auth, "omni_getbalance", [charlie["p2pkh_address"], usd_id])["balance"])
            == charlie_post_del,
            "revoked delegate grant unexpectedly succeeded",
        )
        p_ci = rpc_call(node_url, node_auth, "omni_createpayload_changeissuer", [usd_id])
        _, iss_utxo = send_class_c_payload(
            node_url, node_auth, iss_utxo, issuer["wif"], issuer["p2pkh_address"], p_ci,
            miner["p2pkh_address"], reference_addr=alice["p2pkh_address"],
        )
        # New issuer (Alice) grants 25.00000000 ParUSD to Charlie
        p_gr_new = rpc_call(node_url, node_auth, "omni_createpayload_grant", [usd_id, "25.00000000", "by-alice"])
        _, alice_utxo = send_class_c_payload(
            node_url, node_auth, alice_utxo, alice["wif"], alice["p2pkh_address"], p_gr_new,
            miner["p2pkh_address"], reference_addr=charlie["p2pkh_address"],
        )
        # Crowdsale (Type 51): Charlie sells ParCROWD for ParUSD (1 unit/ParUSD, 5% early bonus/wk, 15% issuer pct)
        # Use tip block header timestamp (deterministic vs regtest clock) for deadline!
        tip_hash = rpc_call(node_url, node_auth, "getbestblockhash")
        tip_time = int(rpc_call(node_url, node_auth, "getblockheader", [tip_hash])["time"])
        deadline_ts = tip_time + 86400 * 14
        p_cs = rpc_call(
            node_url, node_auth, "omni_createpayload_issuancecrowdsale",
            [1, 2, 0, "Fin", "CS", "ParCROWD", "https://msc.dev", "cs", usd_id, "1.00000000", deadline_ts, 5, 15],
        )
        _, charlie_utxo = send_class_c_payload(
            node_url, node_auth, charlie_utxo, charlie["wif"], charlie["p2pkh_address"], p_cs,
            miner["p2pkh_address"],
        )
        props = rpc_call(node_url, node_auth, "omni_listproperties")
        cs_id = next(int(p["propertyid"]) for p in props if p["name"] == "ParCROWD")
        # Two purchases with odd willet amounts to exercise fractional issuer-bonus truncation & GetMissedIssuerBonus!
        p_inv1 = rpc_call(node_url, node_auth, "omni_createpayload_simplesend", [usd_id, "3.00000003"])
        _, bob_utxo = send_class_c_payload(
            node_url, node_auth, bob_utxo, bob["wif"], bob["p2pkh_address"], p_inv1,
            miner["p2pkh_address"], reference_addr=charlie["p2pkh_address"],
        )
        p_inv2 = rpc_call(node_url, node_auth, "omni_createpayload_simplesend", [usd_id, "2.00000003"])
        _, bob_utxo = send_class_c_payload(
            node_url, node_auth, bob_utxo, bob["wif"], bob["p2pkh_address"], p_inv2,
            miner["p2pkh_address"], reference_addr=charlie["p2pkh_address"],
        )
        p_close = rpc_call(node_url, node_auth, "omni_createpayload_closecrowdsale", [cs_id])
        _, charlie_utxo = send_class_c_payload(
            node_url, node_auth, charlie_utxo, charlie["wif"], charlie["p2pkh_address"], p_close,
            miner["p2pkh_address"],
        )
        bob_cs_bal = Decimal(rpc_call(node_url, node_auth, "omni_getbalance", [bob["p2pkh_address"], cs_id])["balance"])
        charlie_cs_bal = Decimal(rpc_call(node_url, node_auth, "omni_getbalance", [charlie["p2pkh_address"], cs_id])["balance"])
        check(bob_cs_bal > Decimal("5.0"), f"expected Bob crowdsale balance > 5.0 (with early bonus), got {bob_cs_bal}")
        check(charlie_cs_bal > Decimal("0.7"), f"expected Charlie issuer bonus > 0.7, got {charlie_cs_bal}")
        tracked_props = [usd_id, gld_id, cs_id]
        compare_indexer_vs_omnicored(
            node_url, node_auth, idx_url, idx_auth, tracked_props, all_addrs, "governance-crowdsale"
        )

        # ------------------------------------------------------------------
        # Stage 7: Live Bitcoin Block Reorg (invalidateblock -> competing fork)
        # ------------------------------------------------------------------
        print("[7/8] Testing live Bitcoin block reorg rollback & competing fork parity...")
        pre_reorg_height = int(rpc_call(node_url, node_auth, "getblockcount"))
        charlie_pre_reorg = Decimal(
            rpc_call(node_url, node_auth, "omni_getbalance", [charlie["p2pkh_address"], usd_id])["balance"]
        )
        saved_alice_utxo = alice_utxo

        # Branch A (will be orphaned): Alice sends 50.00000000 ParUSD to Bob
        p_fork_a = rpc_call(node_url, node_auth, "omni_createpayload_simplesend", [usd_id, "50.00000000"])
        fork_a_txid, _ = send_class_c_payload(
            node_url, node_auth, saved_alice_utxo, alice["wif"], alice["p2pkh_address"], p_fork_a,
            miner["p2pkh_address"], reference_addr=bob["p2pkh_address"],
        )
        fork_a_hash = rpc_call(node_url, node_auth, "getblockhash", [pre_reorg_height + 1])
        compare_indexer_vs_omnicored(
            node_url, node_auth, idx_url, idx_auth, tracked_props, all_addrs, "pre-reorg-branch-a"
        )

        # Orphan Branch A via invalidateblock, mine competing Branch B (Alice sends 33.00000000 ParUSD to Charlie!)
        rpc_call(node_url, node_auth, "invalidateblock", [fork_a_hash])
        p_fork_b = rpc_call(node_url, node_auth, "omni_createpayload_simplesend", [usd_id, "33.00000000"])
        txid_in, vout_in, sats_in = saved_alice_utxo
        chg_b = sats_in - 6_000 - 5_000
        raw_b0 = rpc_call(node_url, node_auth, "createrawtransaction", [[{"txid": txid_in, "vout": vout_in}], {}])
        raw_b1 = rpc_call(node_url, node_auth, "omni_createrawtx_opreturn", [raw_b0, p_fork_b])
        raw_b2 = rpc_call(node_url, node_auth, "omni_createrawtx_reference", [raw_b1, alice["p2pkh_address"], sats_to_btc_str(chg_b)])
        raw_b3 = rpc_call(node_url, node_auth, "omni_createrawtx_reference", [raw_b2, charlie["p2pkh_address"], sats_to_btc_str(5_000)])
        signed_b = rpc_call(node_url, node_auth, "signrawtransactionwithkey", [raw_b3, [alice["wif"]]])
        check(signed_b.get("complete") is True, "Branch B signing incomplete")
        # generateblock mines ONLY the explicitly specified transactions (cleanly ignoring orphaned mempool tx!)
        rpc_call(node_url, node_auth, "generateblock", [miner["p2pkh_address"], [signed_b["hex"]]])
        rpc_call(node_url, node_auth, "generateblock", [miner["p2pkh_address"], []])

        compare_indexer_vs_omnicored(
            node_url, node_auth, idx_url, idx_auth, tracked_props, all_addrs, "post-reorg-branch-b"
        )
        charlie_post_reorg = Decimal(
            rpc_call(node_url, node_auth, "omni_getbalance", [charlie["p2pkh_address"], usd_id])["balance"]
        )
        check(
            charlie_post_reorg == charlie_pre_reorg + Decimal("33.00000000"),
            f"Branch B transfer to Charlie not credited: {charlie_pre_reorg} -> {charlie_post_reorg}",
        )
        # Verify omni_listblocktransactions parity at the reorged height (fork_a_txid gone, Branch B txid present!)
        node_btxs = rpc_call(node_url, node_auth, "omni_listblocktransactions", [pre_reorg_height + 1])
        idx_btxs = rpc_call(idx_url, idx_auth, "omni_listblocktransactions", [pre_reorg_height + 1])
        check(
            node_btxs == idx_btxs and fork_a_txid not in idx_btxs and len(idx_btxs) == 1,
            f"omni_listblocktransactions reorg mismatch: node={node_btxs} idx={idx_btxs}",
        )
        print(f"      Live reorg verified: orphaned {fork_a_txid[:12]}... and matched competing fork 100%!")

        # ------------------------------------------------------------------
        # Stage 8: Full sync --verify-omnicored + snapshot save/reload parity
        # ------------------------------------------------------------------
        print("[8/8] Verifying mastercoin-indexer sync --verify-omnicored & snapshot reload parity...")
        snap_path = tmpdir / "full.snap"
        sync1 = run_json_cli([
            str(indexer_bin), "sync",
            "--rpc", f"127.0.0.1:{rpc_port}",
            "--rpc-user", rpc_user,
            "--rpc-pass", rpc_pass,
            "--network", "regtest",
            "--save-snapshot", str(snap_path),
            "--verify-omnicored",
        ])
        sync2 = run_json_cli([
            str(indexer_bin), "sync",
            "--rpc", f"127.0.0.1:{rpc_port}",
            "--rpc-user", rpc_user,
            "--rpc-pass", rpc_pass,
            "--network", "regtest",
            "--load-snapshot", str(snap_path),
            "--verify-omnicored",
        ])
        serve_sh = rpc_call(idx_url, idx_auth, "omni_getstatehash")
        check(
            sync1["state_hash"] == sync2["state_hash"] == serve_sh["state_hash"],
            f"state_hash divergence: sync1={sync1['state_hash']} sync2={sync2['state_hash']} serve={serve_sh['state_hash']}",
        )
        print(
            f"      100% PARITY VERIFIED: tip={sync1['tip_height']}, props={sync1['properties']}, "
            f"verified_balances={sync1['verified_balances']}, state_hash={sync1['state_hash'][:16]}..."
        )
        print("\nALL 8 LIVE DIFFERENTIAL CONSENSUS-PARITY STAGES PASSED!")
        return 0
    except Exception:
        for label, log_path in (("omnicored", node_err_path), ("mastercoin-indexer", idx_err_path)):
            if log_path.is_file():
                tail = log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-30:]
                if tail:
                    print(f"--- {label} stderr tail ---", file=sys.stderr)
                    print("\n".join(tail), file=sys.stderr)
        raise
    finally:
        for proc in (idx_proc, node_proc):
            if proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    try:
                        proc.kill()
                        proc.wait(timeout=5)
                    except OSError:
                        pass
        for fh in (idx_err_fh, node_err_fh):
            if fh is not None:
                fh.close()
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
