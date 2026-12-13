#!/usr/bin/env python3
"""End-to-end regtest verification harness for the Mastercoin Rust layers:
  - omnicored -regtest (non-custodial: zero wallet RPCs used)
  - mastercoin-proxy (auth, allowlist, /healthz, /readyz, broadcast validation)
  - mastercoin-issuer (Type 54 managed issuance, Type 55 grant, compliance report)
  - mastercoin-tx (offline Class C Type 0 SimpleSend with --fee-utxo sponsor rule)

Zero external Python dependencies (stdlib only).

Usage:
  python3 contrib/mastercoin/tools/regtest_rust_e2e.py \
      [--omnicored ./src/omnicored] \
      [--rust-bin-dir ./rust/target/release]
"""

import argparse
import base64
from decimal import Decimal
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

# Deterministic regtest/testnet secp256k1 test keys (k=1 and k=2, compressed).
# Verified against mastercoin-tx / Bitcoin Core regtest P2PKH derivation.
ISSUER_WIF = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA"
ISSUER_ADDR = "mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r"

USER_WIF = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87K7XCyj5v"
USER_ADDR = "mg8Jz5776UdyiYcBb9Z873NTozEiADRW5H"


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_request(
    url: str,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> tuple[int, str]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")


def rpc_call(
    url: str,
    method: str,
    params: list | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": "e2e", "method": method, "params": params or []}
    ).encode("utf-8")
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    status, text = http_request(url, method="POST", body=payload, headers=hdrs)
    try:
        parsed = json.loads(text) if text.strip() else {}
    except json.JSONDecodeError:
        parsed = {"raw": text}
    return status, parsed


def run_cli(cmd: list[str], timeout: float = 30.0) -> dict:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"stdout: {proc.stdout}\nstderr: {proc.stderr}"
        )
    return json.loads(proc.stdout.strip())


def btc_value_to_sats(value: object) -> int:
    return int(Decimal(str(value)) * 100_000_000)


def find_output_by_value_or_index(
    raw_tx_decoded: dict, expected_addr: str
) -> tuple[int, int]:
    """Return (vout_index, value_sats) for the first output paying expected_addr."""
    for vout in raw_tx_decoded["vout"]:
        spk = vout.get("scriptPubKey", {})
        addr = spk.get("address")
        if addr == expected_addr:
            sats = btc_value_to_sats(vout["value"])
            return vout["n"], sats
    raise RuntimeError(f"no output found for {expected_addr} in tx {raw_tx_decoded.get('txid')}")


def read_log_tail(log_path: Path | None, max_bytes: int = 4096) -> str:
    if log_path is None or not log_path.is_file():
        return ""
    data = log_path.read_bytes()
    return data[-max_bytes:].decode("utf-8", errors="replace")


def wait_for_rpc(
    url: str,
    headers: dict[str, str],
    proc: subprocess.Popen | None = None,
    log_path: Path | None = None,
    deadline_s: float = 30.0,
) -> None:
    end = time.time() + deadline_s
    last_err = None
    while time.time() < end:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(
                f"RPC daemon exited early with code {proc.returncode} while waiting for {url}:\n"
                f"{read_log_tail(log_path)}"
            )
        try:
            status, body = rpc_call(url, "getblockchaininfo", [], headers=headers)
            if status == 200 and "result" in body and body["result"] is not None:
                return
            last_err = f"status={status} body={body}"
        except Exception as e:
            last_err = str(e)
        time.sleep(0.25)
    raise RuntimeError(
        f"RPC at {url} did not become ready: {last_err}\n{read_log_tail(log_path)}"
    )


def wait_for_http_200(
    url: str,
    proc: subprocess.Popen | None = None,
    log_path: Path | None = None,
    deadline_s: float = 15.0,
) -> None:
    end = time.time() + deadline_s
    last_err = None
    while time.time() < end:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(
                f"HTTP service exited early with code {proc.returncode} while waiting for {url}:\n"
                f"{read_log_tail(log_path)}"
            )
        try:
            status, body = http_request(url)
            if status == 200:
                return
            last_err = f"status={status} body={body}"
        except Exception as e:
            last_err = str(e)
        time.sleep(0.2)
    raise RuntimeError(
        f"HTTP endpoint {url} did not return 200: {last_err}\n{read_log_tail(log_path)}"
    )


def mine_blocks(
    backend_url: str,
    backend_headers: dict[str, str],
    count: int,
    address: str,
) -> list[str]:
    st, gen = rpc_call(
        backend_url, "generatetoaddress", [count, address], headers=backend_headers
    )
    hashes = gen.get("result") or []
    assert st == 200 and len(hashes) == count, f"generatetoaddress({count}) failed: {st} {gen}"
    st_sync, res_sync = rpc_call(
        backend_url, "syncwithvalidationinterfacequeue", [], headers=backend_headers
    )
    assert st_sync == 200 and res_sync.get("error") is None, (
        f"syncwithvalidationinterfacequeue failed: {st_sync} {res_sync}"
    )
    return hashes


def main() -> int:
    parser = argparse.ArgumentParser(description="Regtest E2E harness for Mastercoin Rust layers")
    repo_root = Path(__file__).resolve().parents[3]
    parser.add_argument(
        "--omnicored",
        default=str(repo_root / "src" / "omnicored"),
        help="Path to omnicored binary",
    )
    parser.add_argument(
        "--rust-bin-dir",
        default=str(repo_root / "rust" / "target" / "release"),
        help="Directory containing mastercoin-proxy, mastercoin-tx, mastercoin-issuer",
    )
    parser.add_argument("--keep-datadir", action="store_true", help="Keep temp datadir on exit")
    args = parser.parse_args()

    omnicored = Path(args.omnicored)
    bin_dir = Path(args.rust_bin_dir)
    proxy_bin = bin_dir / "mastercoin-proxy"
    tx_bin = bin_dir / "mastercoin-tx"
    issuer_bin = bin_dir / "mastercoin-issuer"
    sponsor_bin = bin_dir / "mastercoin-sponsor"
    indexer_bin = bin_dir / "mastercoin-indexer"

    for p in (omnicored, proxy_bin, tx_bin, issuer_bin, sponsor_bin, indexer_bin):
        if not p.is_file():
            print(f"ERROR: required binary not found: {p}", file=sys.stderr)
            return 2

    tmpdir = Path(tempfile.mkdtemp(prefix="mastercoin-regtest-e2e-"))
    rpc_port = pick_free_port()
    p2p_port = pick_free_port()
    proxy_port = pick_free_port()
    sponsor_port = pick_free_port()

    rpc_user = "e2erpc"
    rpc_pass = "e2epass_regtest_only"
    basic_auth = "Basic " + base64.b64encode(f"{rpc_user}:{rpc_pass}".encode()).decode()
    backend_headers = {"Authorization": basic_auth}
    backend_url = f"http://127.0.0.1:{rpc_port}/"
    proxy_url = f"http://127.0.0.1:{proxy_port}/"

    rw_api_key = "e2e-read-broadcast-secret-key"
    ro_api_key = "e2e-readonly-secret-key"
    rw_headers = {"Authorization": f"Bearer {rw_api_key}"}
    ro_headers = {"Authorization": f"Bearer {ro_api_key}"}

    node_proc = None
    proxy_proc = None
    sponsor_proc = None
    indexer_proc = None
    idx_proxy_proc = None
    idx_sponsor_proc = None
    log_handles = []
    prev_sigterm = signal.getsignal(signal.SIGTERM)
    signal.signal(
        signal.SIGTERM,
        lambda *_: (_ for _ in ()).throw(KeyboardInterrupt("SIGTERM received")),
    )
    try:
        # 1. Start non-custodial omnicored -regtest
        print(f"[1/12] Starting omnicored -regtest on 127.0.0.1:{rpc_port} (datadir={tmpdir})")
        node_log_path = tmpdir / "omnicored.stderr.log"
        node_log_fh = open(node_log_path, "wb")
        log_handles.append(node_log_fh)
        node_proc = subprocess.Popen(
            [
                str(omnicored),
                "-regtest",
                f"-datadir={tmpdir}",
                f"-rpcport={rpc_port}",
                f"-port={p2p_port}",
                "-rpcbind=127.0.0.1",
                "-rpcallowip=127.0.0.1",
                f"-rpcuser={rpc_user}",
                f"-rpcpassword={rpc_pass}",
                "-txindex=1",
                "-server=1",
                "-listen=0",
                "-printtoconsole=0",
                "-omniactivationallowsender=any",
            ],
            stdout=subprocess.DEVNULL,
            stderr=node_log_fh,
        )
        wait_for_rpc(backend_url, backend_headers, proc=node_proc, log_path=node_log_path)
        # Support both --disable-wallet (returns -32601) and default wallet-enabled omnicored builds
        cw_st, cw_res = rpc_call(backend_url, "createwallet", ["regtest"], headers=backend_headers)
        if cw_res.get("error") and cw_res["error"].get("code") != -32601:
            raise RuntimeError(f"unexpected createwallet error: {cw_st} {cw_res}")

        # 2. Hash API keys & start mastercoin-proxy
        rw_hash = subprocess.check_output(
            [str(proxy_bin), "hash-key", rw_api_key], text=True, timeout=15.0
        ).strip()
        ro_hash = subprocess.check_output(
            [str(proxy_bin), "hash-key", ro_api_key], text=True, timeout=15.0
        ).strip()

        rpc_auth_file = tmpdir / "backend.rpcauth"
        rpc_auth_file.write_text(f"{rpc_user}:{rpc_pass}\n", encoding="utf-8")

        print(f"[2/12] Starting mastercoin-proxy on 127.0.0.1:{proxy_port}")
        proxy_log_path = tmpdir / "proxy.stderr.log"
        proxy_log_fh = open(proxy_log_path, "wb")
        log_handles.append(proxy_log_fh)
        proxy_proc = subprocess.Popen(
            [
                str(proxy_bin),
                "serve",
                "--listen",
                f"127.0.0.1:{proxy_port}",
                "--backend",
                f"127.0.0.1:{rpc_port}",
                "--rpc-auth-file",
                str(rpc_auth_file),
                "--key",
                f"issuer:{rw_hash}:read,broadcast:600:60",
                "--key",
                f"auditor:{ro_hash}:read:600:0",
            ],
            stdout=subprocess.DEVNULL,
            stderr=proxy_log_fh,
        )
        wait_for_http_200(
            f"http://127.0.0.1:{proxy_port}/healthz",
            proc=proxy_proc,
            log_path=proxy_log_path,
        )
        wait_for_http_200(
            f"http://127.0.0.1:{proxy_port}/readyz",
            proc=proxy_proc,
            log_path=proxy_log_path,
        )

        # 3. Verify proxy security live against omnicored
        print("[3/12] Verifying mastercoin-proxy auth & allowlist against live omnicored")
        st, _ = rpc_call(proxy_url, "omni_getinfo", [])
        assert st == 401, f"expected 401 without key, got {st}"

        st, blocked = rpc_call(proxy_url, "getwalletinfo", [], headers=rw_headers)
        assert blocked.get("error", {}).get("code") == -32601, (
            f"expected JSON-RPC -32601 for wallet RPC, got status={st} body={blocked}"
        )

        st, _ = rpc_call(proxy_url, "sendrawtransaction", ["00"], headers=ro_headers)
        assert st == 403, f"expected 403 for read-only key broadcasting, got {st}"

        st, info = rpc_call(proxy_url, "omni_getinfo", [], headers=ro_headers)
        assert st == 200 and "result" in info, f"omni_getinfo failed: {st} {info}"

        # 4. Mine 101 regtest blocks to ISSUER_ADDR (zero wallet needed)
        print(f"[4/12] Mining 101 regtest blocks to {ISSUER_ADDR}")
        mine_blocks(backend_url, backend_headers, 101, ISSUER_ADDR)

        st, blk1_hash = rpc_call(proxy_url, "getblockhash", [1], headers=ro_headers)
        assert st == 200, blk1_hash
        st, blk1 = rpc_call(proxy_url, "getblock", [blk1_hash["result"], 2], headers=ro_headers)
        assert st == 200, blk1
        coinbase_tx = blk1["result"]["tx"][0]
        coinbase_txid = coinbase_tx["txid"]
        coinbase_vout, coinbase_sats = find_output_by_value_or_index(coinbase_tx, ISSUER_ADDR)
        assert coinbase_sats == 5_000_000_000, f"unexpected coinbase sats: {coinbase_sats}"

        # 5. mastercoin-issuer issue-managed (Type 54) -> broadcast via proxy -> mine 1 block
        print("[5/12] Issuing managed divisible property via mastercoin-issuer -> mastercoin-proxy")
        issue_res = run_cli(
            [
                str(issuer_bin),
                "issue-managed",
                "--name",
                "RegtestUSD",
                "--category",
                "Fin",
                "--subcategory",
                "USD",
                "--url",
                "https://msc.dev",
                "--data",
                "e2e",
                "--ecosystem",
                "1",
                "--divisible",
                "--utxo",
                f"{coinbase_txid}:{coinbase_vout}:{coinbase_sats}:p2pkh:{ISSUER_WIF}",
                "--change",
                ISSUER_ADDR,
                "--rate",
                "5",
                "--proxy",
                f"127.0.0.1:{proxy_port}",
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        assert issue_res["signed"] is True
        assert issue_res["broadcast"]["http_status"] == 200, issue_res
        issue_txid = issue_res["broadcast"]["body"]["result"]
        assert issue_txid == issue_res["txid"], f"txid mismatch: {issue_txid} vs {issue_res['txid']}"

        mine_blocks(backend_url, backend_headers, 1, ISSUER_ADDR)

        st, props = rpc_call(proxy_url, "omni_listproperties", [], headers=ro_headers)
        assert st == 200, props
        musd = next((p for p in props["result"] if p.get("name") == "RegtestUSD"), None)
        assert musd is not None, f"RegtestUSD not found in omni_listproperties: {props}"
        prop_id = musd["propertyid"]
        print(f"      Created property #{prop_id} (RegtestUSD) in tx {issue_txid[:16]}...")

        # Fetch issuer's change UTXO from issue_txid
        st, issue_raw = rpc_call(proxy_url, "getrawtransaction", [issue_txid, True], headers=ro_headers)
        assert st == 200, issue_raw
        issuer_vout, issuer_sats = find_output_by_value_or_index(issue_raw["result"], ISSUER_ADDR)

        # 6. mastercoin-issuer mint (Type 55 Grant) -> USER_ADDR -> broadcast via proxy -> mine 1 block
        print(f"[6/12] Minting 5.00000000 RegtestUSD (#{prop_id}) to {USER_ADDR}")
        mint_res = run_cli(
            [
                str(issuer_bin),
                "mint",
                "--property",
                str(prop_id),
                "--amount",
                "500000000",
                "--to",
                USER_ADDR,
                "--utxo",
                f"{issue_txid}:{issuer_vout}:{issuer_sats}:p2pkh:{ISSUER_WIF}",
                "--change",
                ISSUER_ADDR,
                "--rate",
                "5",
                "--proxy",
                f"127.0.0.1:{proxy_port}",
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        assert mint_res["broadcast"]["http_status"] == 200, mint_res
        mint_txid = mint_res["broadcast"]["body"]["result"]
        mine_blocks(backend_url, backend_headers, 1, ISSUER_ADDR)

        st, user_bal = rpc_call(
            proxy_url, "omni_getbalance", [USER_ADDR, prop_id], headers=ro_headers
        )
        assert st == 200 and user_bal["result"]["balance"] == "5.00000000", user_bal

        # Fetch USER_ADDR's dust reference UTXO + ISSUER_ADDR's change UTXO from mint_txid
        st, mint_raw = rpc_call(proxy_url, "getrawtransaction", [mint_txid, True], headers=ro_headers)
        assert st == 200, mint_raw
        user_vout, user_sats = find_output_by_value_or_index(mint_raw["result"], USER_ADDR)
        issuer_vout2, issuer_sats2 = find_output_by_value_or_index(mint_raw["result"], ISSUER_ADDR)

        # 7. mastercoin-tx build-send (Type 0 SimpleSend) with --fee-utxo sponsor rule!
        print(
            f"[7/12] Sending 1.25000000 RegtestUSD from {USER_ADDR} -> {ISSUER_ADDR} "
            "using mastercoin-tx --fee-utxo sponsor + verifying mastercoin-issuer report"
        )
        send_res = run_cli(
            [
                str(tx_bin),
                "build-send",
                "--property",
                str(prop_id),
                "--amount",
                "125000000",
                "--to",
                ISSUER_ADDR,
                "--utxo",
                f"{mint_txid}:{user_vout}:{user_sats}:p2pkh:{USER_WIF}",
                "--fee-utxo",
                f"{mint_txid}:{issuer_vout2}:{issuer_sats2}:p2pkh:{ISSUER_WIF}",
                "--change",
                ISSUER_ADDR,
                "--rate",
                "5",
            ]
        )
        assert send_res["signed"] is True, send_res
        st, bcast = rpc_call(
            proxy_url, "sendrawtransaction", [send_res["raw_tx_hex"]], headers=rw_headers
        )
        assert st == 200 and bcast.get("result") == send_res["txid"], f"sendrawtransaction failed: {st} {bcast}"

        mine_blocks(backend_url, backend_headers, 1, ISSUER_ADDR)

        st, u_bal = rpc_call(proxy_url, "omni_getbalance", [USER_ADDR, prop_id], headers=ro_headers)
        st2, i_bal = rpc_call(proxy_url, "omni_getbalance", [ISSUER_ADDR, prop_id], headers=ro_headers)
        assert st == 200 and u_bal["result"]["balance"] == "3.75000000", u_bal
        assert st2 == 200 and i_bal["result"]["balance"] == "1.25000000", i_bal

        # Run mastercoin-issuer report against live proxy
        report_res = run_cli(
            [
                str(issuer_bin),
                "report",
                "--proxy",
                f"127.0.0.1:{proxy_port}",
                "--api-key",
                ro_api_key,
                "--property",
                str(prop_id),
            ]
        )
        assert report_res["property_id"] == prop_id, report_res

        # 8. Live 2-phase non-custodial mastercoin-sponsor gasless relay + Web UI check!
        print(
            f"[8/12] Verifying mastercoin-sponsor non-custodial gasless relay & Web UI on 127.0.0.1:{sponsor_port}"
        )
        # Mint 1.00000000 more RegtestUSD to USER_ADDR so USER_ADDR gets a fresh 1,638-sat dust anchor
        st, send_raw = rpc_call(
            proxy_url, "getrawtransaction", [send_res["txid"], True], headers=ro_headers
        )
        assert st == 200, send_raw
        # Output 2 of send_res is ISSUER_ADDR's BTC change (output 1 was ISSUER_ADDR's dust ref)
        issuer_change_outputs = [
            (v["n"], btc_value_to_sats(v["value"]))
            for v in send_raw["result"]["vout"]
            if v.get("scriptPubKey", {}).get("address") == ISSUER_ADDR
        ]
        ic_vout, ic_sats = max(issuer_change_outputs, key=lambda pair: pair[1])

        mint2_res = run_cli(
            [
                str(issuer_bin),
                "mint",
                "--property",
                str(prop_id),
                "--amount",
                "100000000",
                "--to",
                USER_ADDR,
                "--utxo",
                f"{send_res['txid']}:{ic_vout}:{ic_sats}:p2pkh:{ISSUER_WIF}",
                "--change",
                ISSUER_ADDR,
                "--rate",
                "5",
                "--proxy",
                f"127.0.0.1:{proxy_port}",
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        mint2_txid = mint2_res["txid"]
        mine_blocks(backend_url, backend_headers, 1, ISSUER_ADDR)

        st, mint2_raw = rpc_call(
            proxy_url, "getrawtransaction", [mint2_txid, True], headers=ro_headers
        )
        assert st == 200, mint2_raw
        u2_vout, u2_sats = find_output_by_value_or_index(mint2_raw["result"], USER_ADDR)
        sp_vout, sp_sats = find_output_by_value_or_index(mint2_raw["result"], ISSUER_ADDR)

        sponsor1_log_path = tmpdir / "sponsor1.stderr.log"
        sponsor1_log_fh = open(sponsor1_log_path, "wb")
        log_handles.append(sponsor1_log_fh)
        sponsor_proc = subprocess.Popen(
            [
                str(sponsor_bin),
                "serve",
                "--listen",
                f"127.0.0.1:{sponsor_port}",
                "--network",
                "regtest",
                "--sponsor-wif",
                ISSUER_WIF,
                "--utxo",
                f"{mint2_txid}:{sp_vout}:{sp_sats}:p2pkh",
                "--allow-property",
                str(prop_id),
                "--rate",
                "5",
                "--proxy",
                f"127.0.0.1:{proxy_port}",
                "--api-key",
                rw_api_key,
            ],
            stdout=subprocess.DEVNULL,
            stderr=sponsor1_log_fh,
        )
        wait_for_http_200(
            f"http://127.0.0.1:{sponsor_port}/healthz",
            proc=sponsor_proc,
            log_path=sponsor1_log_path,
        )

        # Verify Web UI HTML & live /api/v1/status telemetry
        ui_st, ui_html = http_request(f"http://127.0.0.1:{sponsor_port}/")
        assert ui_st == 200 and "Mastercoin Commerce" in ui_html
        st_code, st_text = http_request(f"http://127.0.0.1:{sponsor_port}/api/v1/status")
        st_json = json.loads(st_text)
        assert st_code == 200 and st_json["live_property_name"] == "RegtestUSD", st_json

        # Phase 1: Prepare gasless transfer of 0.75 RegtestUSD (USER_WIF never sent to relay!)
        prep_st, prep_text = http_request(
            f"http://127.0.0.1:{sponsor_port}/api/v1/sponsor/prepare",
            method="POST",
            body=json.dumps(
                {
                    "sender_address": USER_ADDR,
                    "sender_txid": mint2_txid,
                    "sender_vout": u2_vout,
                    "sender_value_sats": u2_sats,
                    "sender_kind": "p2pkh",
                    "property_id": prop_id,
                    "amount": 75000000,
                    "recipient_address": ISSUER_ADDR,
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        assert prep_st == 200, f"prepare failed: {prep_st} {prep_text}"
        prep_json = json.loads(prep_text)

        # User signs vin[0] locally offline via mastercoin-tx sign-input
        user_sig = run_cli(
            [
                str(tx_bin),
                "sign-input",
                "--tx",
                prep_json["unsigned_tx_hex"],
                "--index",
                "0",
                "--kind",
                "p2pkh",
                "--wif",
                USER_WIF,
            ]
        )

        # Phase 2: Finalize & broadcast via mastercoin-sponsor -> mastercoin-proxy -> omnicored
        fin_st, fin_text = http_request(
            f"http://127.0.0.1:{sponsor_port}/api/v1/sponsor/finalize",
            method="POST",
            body=json.dumps(
                {
                    "lease_id": prep_json["lease_id"],
                    "user_signed_tx_hex": user_sig["raw_tx_hex"],
                    "broadcast": True,
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        assert fin_st == 200, f"finalize failed: {fin_st} {fin_text}"
        fin_json = json.loads(fin_text)
        assert fin_json["broadcasted"] is True and fin_json["chained_change_vout"] == 1, fin_json

        mine_blocks(backend_url, backend_headers, 1, ISSUER_ADDR)
        st, u_final = rpc_call(proxy_url, "omni_getbalance", [USER_ADDR, prop_id], headers=ro_headers)
        st2, i_final = rpc_call(proxy_url, "omni_getbalance", [ISSUER_ADDR, prop_id], headers=ro_headers)
        # 3.75 + 1.00 - 0.75 = 4.00000000 user; 1.25 + 0.75 = 2.00000000 issuer
        assert st == 200 and u_final["result"]["balance"] == "4.00000000", u_final
        assert st2 == 200 and i_final["result"]["balance"] == "2.00000000", i_final

        # 9. Live Gasless MetaDEx Orderbook Quote + Swap Match + Dust-Anchor Preservation!
        print(
            "[9/12] Verifying live MetaDEx orderbook quote (/api/v1/dex/quote) "
            "& zero-BTC gasless Type 25 MetaDEx swap"
        )
        sponsor_proc.terminate()
        try:
            sponsor_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            sponsor_proc.kill()
            sponsor_proc.wait(timeout=5)
        sponsor_proc = None

        # Use mature block 2 coinbase (50 BTC) to issue RegtestEUR (#4), mint liquidity,
        # and give USER_ADDR a fresh 1,638-sat dust anchor for gasless swapping.
        st, blk2_hash = rpc_call(proxy_url, "getblockhash", [2], headers=ro_headers)
        assert st == 200, blk2_hash
        st, blk2 = rpc_call(proxy_url, "getblock", [blk2_hash["result"], 2], headers=ro_headers)
        assert st == 200, blk2
        cb2_tx = blk2["result"]["tx"][0]
        cb2_txid = cb2_tx["txid"]
        cb2_vout, cb2_sats = find_output_by_value_or_index(cb2_tx, ISSUER_ADDR)

        issue_eur = run_cli(
            [
                str(issuer_bin),
                "issue-managed",
                "--name",
                "RegtestEUR",
                "--category",
                "Fin",
                "--subcategory",
                "EUR",
                "--url",
                "https://msc.dev",
                "--data",
                "e2e",
                "--ecosystem",
                "1",
                "--divisible",
                "--utxo",
                f"{cb2_txid}:{cb2_vout}:{cb2_sats}:p2pkh:{ISSUER_WIF}",
                "--change",
                ISSUER_ADDR,
                "--rate",
                "5",
                "--proxy",
                f"127.0.0.1:{proxy_port}",
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        assert issue_eur["broadcast"]["http_status"] == 200, issue_eur
        eur_issue_txid = issue_eur["txid"]
        mine_blocks(backend_url, backend_headers, 1, ISSUER_ADDR)

        st, props2 = rpc_call(proxy_url, "omni_listproperties", [], headers=ro_headers)
        assert st == 200, props2
        meur = next((p for p in props2["result"] if p.get("name") == "RegtestEUR"), None)
        assert meur is not None, f"RegtestEUR not found: {props2}"
        eur_prop_id = meur["propertyid"]

        st, eur_issue_raw = rpc_call(
            proxy_url, "getrawtransaction", [eur_issue_txid, True], headers=ro_headers
        )
        assert st == 200, eur_issue_raw
        ie_vout, ie_sats = find_output_by_value_or_index(eur_issue_raw["result"], ISSUER_ADDR)

        # Mint 10.00000000 RegtestEUR to ISSUER_ADDR for orderbook maker liquidity
        mint_eur = run_cli(
            [
                str(issuer_bin),
                "mint",
                "--property",
                str(eur_prop_id),
                "--amount",
                "1000000000",
                "--to",
                ISSUER_ADDR,
                "--utxo",
                f"{eur_issue_txid}:{ie_vout}:{ie_sats}:p2pkh:{ISSUER_WIF}",
                "--change",
                ISSUER_ADDR,
                "--rate",
                "5",
                "--proxy",
                f"127.0.0.1:{proxy_port}",
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        assert mint_eur["broadcast"]["http_status"] == 200, mint_eur
        mine_blocks(backend_url, backend_headers, 1, ISSUER_ADDR)

        st, mint_eur_raw = rpc_call(
            proxy_url, "getrawtransaction", [mint_eur["txid"], True], headers=ro_headers
        )
        assert st == 200, mint_eur_raw
        me_outputs = [
            (v["n"], btc_value_to_sats(v["value"]))
            for v in mint_eur_raw["result"]["vout"]
            if v.get("scriptPubKey", {}).get("address") == ISSUER_ADDR
        ]
        me_vout, me_sats = max(me_outputs, key=lambda pair: pair[1])

        # Mint 1.00000000 RegtestUSD to USER_ADDR (user now holds 5.00 RegtestUSD + 1,638-sat dust anchor)
        mint3 = run_cli(
            [
                str(issuer_bin),
                "mint",
                "--property",
                str(prop_id),
                "--amount",
                "100000000",
                "--to",
                USER_ADDR,
                "--utxo",
                f"{mint_eur['txid']}:{me_vout}:{me_sats}:p2pkh:{ISSUER_WIF}",
                "--change",
                ISSUER_ADDR,
                "--rate",
                "5",
                "--proxy",
                f"127.0.0.1:{proxy_port}",
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        assert mint3["broadcast"]["http_status"] == 200, mint3
        mine_blocks(backend_url, backend_headers, 1, ISSUER_ADDR)

        st, mint3_raw = rpc_call(
            proxy_url, "getrawtransaction", [mint3["txid"], True], headers=ro_headers
        )
        assert st == 200, mint3_raw
        u3_vout, u3_sats = find_output_by_value_or_index(mint3_raw["result"], USER_ADDR)
        m3_vout, m3_sats = find_output_by_value_or_index(mint3_raw["result"], ISSUER_ADDR)

        # Activate FEATURE_TRADEALLPAIRS (feature 8, active on mainnet since block 438,500)
        # via offline Class C Type 65534 so non-OMNI pairs (#3 <-> #4) trade on regtest.
        st, tip_info = rpc_call(proxy_url, "omni_getinfo", [], headers=ro_headers)
        assert st == 200, tip_info
        act_height = int(tip_info["result"]["block"]) + 8
        act_tx = run_cli(
            [
                str(tx_bin),
                "build-activate-feature",
                "--feature",
                "8",
                "--activation-block",
                str(act_height),
                "--min-version",
                "999",
                "--utxo",
                f"{mint3['txid']}:{m3_vout}:{m3_sats}:p2pkh:{ISSUER_WIF}",
                "--change",
                ISSUER_ADDR,
                "--rate",
                "5",
            ]
        )
        st, act_bcast = rpc_call(
            proxy_url, "sendrawtransaction", [act_tx["raw_tx_hex"]], headers=rw_headers
        )
        assert st == 200 and act_bcast.get("result") == act_tx["txid"], act_bcast
        mine_blocks(backend_url, backend_headers, 10, ISSUER_ADDR)

        st, act_raw = rpc_call(
            proxy_url, "getrawtransaction", [act_tx["txid"], True], headers=ro_headers
        )
        assert st == 200, act_raw
        ac_vout, ac_sats = find_output_by_value_or_index(act_raw["result"], ISSUER_ADDR)

        # Maker (ISSUER_ADDR) posts resting Type 25 MetaDEx order: sell 2.00 RegtestEUR for 2.00 RegtestUSD
        maker_order = run_cli(
            [
                str(tx_bin),
                "build-swap",
                "--sell-property",
                str(eur_prop_id),
                "--sell-amount",
                "200000000",
                "--buy-property",
                str(prop_id),
                "--buy-amount",
                "200000000",
                "--utxo",
                f"{act_tx['txid']}:{ac_vout}:{ac_sats}:p2pkh:{ISSUER_WIF}",
                "--change",
                ISSUER_ADDR,
                "--rate",
                "5",
            ]
        )
        assert maker_order["signed"] is True, maker_order
        st, maker_bcast = rpc_call(
            proxy_url, "sendrawtransaction", [maker_order["raw_tx_hex"]], headers=rw_headers
        )
        assert st == 200 and maker_bcast.get("result") == maker_order["txid"], maker_bcast
        mine_blocks(backend_url, backend_headers, 1, ISSUER_ADDR)

        st, maker_raw = rpc_call(
            proxy_url, "getrawtransaction", [maker_order["txid"], True], headers=ro_headers
        )
        assert st == 200, maker_raw
        sp2_vout, sp2_sats = find_output_by_value_or_index(maker_raw["result"], ISSUER_ADDR)

        # Start mastercoin-sponsor allowing both #3 (RegtestUSD) and #4 (RegtestEUR)
        sponsor_port2 = pick_free_port()
        sponsor2_log_path = tmpdir / "sponsor2.stderr.log"
        sponsor2_log_fh = open(sponsor2_log_path, "wb")
        log_handles.append(sponsor2_log_fh)
        sponsor_proc = subprocess.Popen(
            [
                str(sponsor_bin),
                "serve",
                "--listen",
                f"127.0.0.1:{sponsor_port2}",
                "--network",
                "regtest",
                "--sponsor-wif",
                ISSUER_WIF,
                "--utxo",
                f"{maker_order['txid']}:{sp2_vout}:{sp2_sats}:p2pkh",
                "--allow-property",
                str(prop_id),
                "--allow-property",
                str(eur_prop_id),
                "--rate",
                "5",
                "--proxy",
                f"127.0.0.1:{proxy_port}",
                "--api-key",
                rw_api_key,
            ],
            stdout=subprocess.DEVNULL,
            stderr=sponsor2_log_fh,
        )
        wait_for_http_200(
            f"http://127.0.0.1:{sponsor_port2}/healthz",
            proc=sponsor_proc,
            log_path=sponsor2_log_path,
        )

        # Query live 128-bit MetaDEx quote simulator against live omnicored orderbook
        q_st, q_text = http_request(
            f"http://127.0.0.1:{sponsor_port2}/api/v1/dex/quote"
            f"?sell_property={prop_id}&buy_property={eur_prop_id}"
            f"&sell_amount=200000000&min_buy_amount=200000000"
        )
        assert q_st == 200, f"dex quote failed: {q_st} {q_text}"
        q_json = json.loads(q_text)
        assert q_json["live_orderbook"] is True, q_json
        assert q_json["matched_orders"] == 1, q_json
        assert q_json["estimated_fill_desired"] == 200000000, q_json
        assert q_json["resting_remainder_for_sale"] == 0, q_json

        # Phase 1: Prepare zero-BTC gasless Type 25 MetaDEx swap for USER_ADDR
        sw_prep_st, sw_prep_text = http_request(
            f"http://127.0.0.1:{sponsor_port2}/api/v1/sponsor/prepare-swap",
            method="POST",
            body=json.dumps(
                {
                    "sender_address": USER_ADDR,
                    "sender_txid": mint3["txid"],
                    "sender_vout": u3_vout,
                    "sender_value_sats": u3_sats,
                    "sender_kind": "p2pkh",
                    "property_for_sale": prop_id,
                    "amount_for_sale": 200000000,
                    "property_desired": eur_prop_id,
                    "amount_desired": 200000000,
                    "cancel_pair": False,
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        assert sw_prep_st == 200, f"prepare-swap failed: {sw_prep_st} {sw_prep_text}"
        sw_prep = json.loads(sw_prep_text)

        # Offline local user vin[0] signature
        sw_user_sig = run_cli(
            [
                str(tx_bin),
                "sign-input",
                "--tx",
                sw_prep["unsigned_tx_hex"],
                "--index",
                "0",
                "--kind",
                "p2pkh",
                "--wif",
                USER_WIF,
            ]
        )

        # Phase 2: Finalize & broadcast gasless MetaDEx swap
        sw_fin_st, sw_fin_text = http_request(
            f"http://127.0.0.1:{sponsor_port2}/api/v1/sponsor/finalize",
            method="POST",
            body=json.dumps(
                {
                    "lease_id": sw_prep["lease_id"],
                    "user_signed_tx_hex": sw_user_sig["raw_tx_hex"],
                    "broadcast": True,
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        assert sw_fin_st == 200, f"swap finalize failed: {sw_fin_st} {sw_fin_text}"
        sw_fin = json.loads(sw_fin_text)
        assert sw_fin["broadcasted"] is True and sw_fin["chained_change_vout"] == 1, sw_fin

        mine_blocks(backend_url, backend_headers, 1, ISSUER_ADDR)

        # Verify L1 MetaDEx atomic cross-fill & USER_ADDR dust anchor preservation at vout[2]
        st, u_usd = rpc_call(proxy_url, "omni_getbalance", [USER_ADDR, prop_id], headers=ro_headers)
        st2, u_eur = rpc_call(proxy_url, "omni_getbalance", [USER_ADDR, eur_prop_id], headers=ro_headers)
        st3, i_usd = rpc_call(proxy_url, "omni_getbalance", [ISSUER_ADDR, prop_id], headers=ro_headers)
        assert st == 200 and u_usd["result"]["balance"] == "3.00000000", u_usd
        assert st2 == 200 and u_eur["result"]["balance"] == "2.00000000", u_eur
        assert st3 == 200 and i_usd["result"]["balance"] == "4.00000000", i_usd

        st, sw_raw = rpc_call(
            proxy_url, "getrawtransaction", [sw_fin["txid"], True], headers=ro_headers
        )
        assert st == 200, sw_raw
        u_anchor_vout, u_anchor_sats = find_output_by_value_or_index(sw_raw["result"], USER_ADDR)
        assert u_anchor_vout == 2 and u_anchor_sats >= 1638, (
            f"expected preserved user dust anchor at vout[2], got vout={u_anchor_vout} sats={u_anchor_sats}"
        )

        # 10. Phase 3 live verification: Native SegWit (bcrt1q) + FEATURE_AMOUNTBOUNDS (21)
        #     + Send-to-Many (Type 7) 3-recipient batch + Delegated Issuance (Type 73 AddDelegate + delegate mint)
        print(
            "[10/12] Verifying Phase 3 live on regtest: Native SegWit (bcrt1q) + FEATURE_AMOUNTBOUNDS (21) "
            "+ Send-to-Many (Type 7) + Delegated Issuance (Type 73)"
        )
        issuer_addrs = run_cli([str(tx_bin), "derive-address", "--wif", ISSUER_WIF, "--network", "regtest"])
        user_addrs = run_cli([str(tx_bin), "derive-address", "--wif", USER_WIF, "--network", "regtest"])
        issuer_p2wpkh = issuer_addrs["p2wpkh"]
        user_p2wpkh = user_addrs["p2wpkh"]
        assert issuer_p2wpkh.startswith("bcrt1q") and user_p2wpkh.startswith("bcrt1q"), (
            issuer_addrs,
            user_addrs,
        )

        # 10a. Activate FEATURE_AMOUNTBOUNDS (feature 21) on regtest
        st, blk_info = rpc_call(proxy_url, "omni_getinfo", [], headers=ro_headers)
        assert st == 200, blk_info
        act21_height = int(blk_info["result"]["block"]) + 8
        sw_issuer_vout, sw_issuer_sats = find_output_by_value_or_index(sw_raw["result"], ISSUER_ADDR)
        act21_tx = run_cli(
            [
                str(tx_bin),
                "build-activate-feature",
                "--feature",
                "21",
                "--activation-block",
                str(act21_height),
                "--min-version",
                "999",
                "--utxo",
                f"{sw_fin['txid']}:{sw_issuer_vout}:{sw_issuer_sats}:p2pkh:{ISSUER_WIF}",
                "--change",
                ISSUER_ADDR,
                "--rate",
                "5",
            ]
        )
        st, act21_bcast = rpc_call(
            proxy_url, "sendrawtransaction", [act21_tx["raw_tx_hex"]], headers=rw_headers
        )
        assert st == 200 and act21_bcast.get("result") == act21_tx["txid"], act21_bcast
        mine_blocks(backend_url, backend_headers, 10, ISSUER_ADDR)

        st, act21_raw = rpc_call(
            proxy_url, "getrawtransaction", [act21_tx["txid"], True], headers=ro_headers
        )
        assert st == 200, act21_raw
        a21_vout, a21_sats = find_output_by_value_or_index(act21_raw["result"], ISSUER_ADDR)

        # 10b. Fund ISSUER_P2WPKH (bcrt1q...) with 1.00000000 RegtestUSD + 50,000 sats BTC
        fund_segwit = run_cli(
            [
                str(tx_bin),
                "build-send",
                "--property",
                str(prop_id),
                "--amount",
                "100000000",
                "--to",
                issuer_p2wpkh,
                "--ref-sats",
                "50000",
                "--utxo",
                f"{act21_tx['txid']}:{a21_vout}:{a21_sats}:p2pkh:{ISSUER_WIF}",
                "--change",
                ISSUER_ADDR,
                "--rate",
                "5",
            ]
        )
        assert fund_segwit["signed"] is True, fund_segwit
        st, fs_bcast = rpc_call(
            proxy_url, "sendrawtransaction", [fund_segwit["raw_tx_hex"]], headers=rw_headers
        )
        assert st == 200 and fs_bcast.get("result") == fund_segwit["txid"], fs_bcast
        mine_blocks(backend_url, backend_headers, 1, ISSUER_ADDR)

        st, ipw_bal = rpc_call(
            proxy_url, "omni_getbalance", [issuer_p2wpkh, prop_id], headers=ro_headers
        )
        assert st == 200 and ipw_bal["result"]["balance"] == "1.00000000", ipw_bal

        st, fs_raw = rpc_call(
            proxy_url, "getrawtransaction", [fund_segwit["txid"], True], headers=ro_headers
        )
        assert st == 200, fs_raw
        ipw_vout, ipw_sats = find_output_by_value_or_index(fs_raw["result"], issuer_p2wpkh)
        iss_after_fs_vout, iss_after_fs_sats = find_output_by_value_or_index(fs_raw["result"], ISSUER_ADDR)

        # 10c. Native SegWit (p2wpkh) + Send-to-Many (Type 7) 3-recipient batch transfer
        stm_tx = run_cli(
            [
                str(tx_bin),
                "build-send-to-many",
                "--property",
                str(prop_id),
                "--to",
                f"{user_p2wpkh}:25000000",
                "--to",
                f"{USER_ADDR}:15000000",
                "--to",
                f"{ISSUER_ADDR}:10000000",
                "--utxo",
                f"{fund_segwit['txid']}:{ipw_vout}:{ipw_sats}:p2wpkh:{ISSUER_WIF}",
                "--change",
                issuer_p2wpkh,
                "--rate",
                "5",
            ]
        )
        assert stm_tx["signed"] is True and stm_tx["recipients"] == 3, stm_tx
        st, stm_bcast = rpc_call(
            proxy_url, "sendrawtransaction", [stm_tx["raw_tx_hex"]], headers=rw_headers
        )
        assert st == 200 and stm_bcast.get("result") == stm_tx["txid"], f"STM broadcast failed: {st} {stm_bcast}"
        mine_blocks(backend_url, backend_headers, 1, ISSUER_ADDR)

        st, b_ipw = rpc_call(proxy_url, "omni_getbalance", [issuer_p2wpkh, prop_id], headers=ro_headers)
        st2, b_upw = rpc_call(proxy_url, "omni_getbalance", [user_p2wpkh, prop_id], headers=ro_headers)
        st3, b_u = rpc_call(proxy_url, "omni_getbalance", [USER_ADDR, prop_id], headers=ro_headers)
        st4, b_i = rpc_call(proxy_url, "omni_getbalance", [ISSUER_ADDR, prop_id], headers=ro_headers)
        assert st == 200 and b_ipw["result"]["balance"] == "0.50000000", b_ipw
        assert st2 == 200 and b_upw["result"]["balance"] == "0.25000000", b_upw
        assert st3 == 200 and b_u["result"]["balance"] == "3.15000000", b_u
        assert st4 == 200 and b_i["result"]["balance"] == "3.10000000", b_i

        # 10d. Delegated Issuance (Type 73 AddDelegate via mastercoin-issuer) + live delegate mint by USER_ADDR to USER_P2WPKH
        add_del = run_cli(
            [
                str(issuer_bin),
                "add-delegate",
                "--property",
                str(prop_id),
                "--delegate",
                USER_ADDR,
                "--utxo",
                f"{fund_segwit['txid']}:{iss_after_fs_vout}:{iss_after_fs_sats}:p2pkh:{ISSUER_WIF}",
                "--change",
                ISSUER_ADDR,
                "--rate",
                "5",
                "--proxy",
                f"127.0.0.1:{proxy_port}",
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        assert add_del["signed"] is True and add_del["broadcast"]["http_status"] == 200, add_del
        mine_blocks(backend_url, backend_headers, 1, ISSUER_ADDR)

        st, ad_raw = rpc_call(
            proxy_url, "getrawtransaction", [add_del["txid"], True], headers=ro_headers
        )
        assert st == 200, ad_raw
        u_del_vout, u_del_sats = find_output_by_value_or_index(ad_raw["result"], USER_ADDR)

        # Delegate USER_ADDR mints 0.50000000 RegtestUSD directly to USER_P2WPKH (bcrt1q...)
        del_mint = run_cli(
            [
                str(issuer_bin),
                "mint",
                "--property",
                str(prop_id),
                "--amount",
                "50000000",
                "--to",
                user_p2wpkh,
                "--utxo",
                f"{sw_fin['txid']}:{u_anchor_vout}:{u_anchor_sats}:p2pkh:{USER_WIF}",
                "--utxo",
                f"{add_del['txid']}:{u_del_vout}:{u_del_sats}:p2pkh:{USER_WIF}",
                "--change",
                USER_ADDR,
                "--rate",
                "2",
                "--proxy",
                f"127.0.0.1:{proxy_port}",
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        assert del_mint["broadcast"]["http_status"] == 200, del_mint
        mine_blocks(backend_url, backend_headers, 1, ISSUER_ADDR)

        st, b_upw_after = rpc_call(
            proxy_url, "omni_getbalance", [user_p2wpkh, prop_id], headers=ro_headers
        )
        assert st == 200 and b_upw_after["result"]["balance"] == "0.75000000", b_upw_after

        # 10e. Live mastercoin-issuer batch-pay (Type 7 SendToMany) from Native SegWit bcrt1q
        st, stm_raw = rpc_call(
            proxy_url, "getrawtransaction", [stm_tx["txid"], True], headers=ro_headers
        )
        assert st == 200, stm_raw
        ipw_chg_vout, ipw_chg_sats = find_output_by_value_or_index(stm_raw["result"], issuer_p2wpkh)

        issuer_batch = run_cli(
            [
                str(issuer_bin),
                "batch-pay",
                "--property",
                str(prop_id),
                "--pay",
                f"{user_p2wpkh}:10000000",
                "--pay",
                f"{USER_ADDR}:10000000",
                "--utxo",
                f"{stm_tx['txid']}:{ipw_chg_vout}:{ipw_chg_sats}:p2wpkh:{ISSUER_WIF}",
                "--change",
                issuer_p2wpkh,
                "--rate",
                "5",
                "--proxy",
                f"127.0.0.1:{proxy_port}",
                "--api-key",
                rw_api_key,
                "--broadcast",
            ]
        )
        assert issuer_batch["signed"] is True and issuer_batch["broadcast"]["http_status"] == 200, issuer_batch
        mine_blocks(backend_url, backend_headers, 1, ISSUER_ADDR)

        st, b_ipw_final = rpc_call(proxy_url, "omni_getbalance", [issuer_p2wpkh, prop_id], headers=ro_headers)
        st2, b_upw_final = rpc_call(proxy_url, "omni_getbalance", [user_p2wpkh, prop_id], headers=ro_headers)
        assert st == 200 and b_ipw_final["result"]["balance"] == "0.30000000", b_ipw_final
        assert st2 == 200 and b_upw_final["result"]["balance"] == "0.85000000", b_upw_final

        # 11. Live Taproot (WITNESS_V1_BLOCK: bcrt1p) key-path Schnorr SimpleSend + Send-to-Many (Type 7)
        print(
            "[11/12] Verifying Phase 3 Taproot (bcrt1p) live on regtest: BIP-350 Bech32m + BIP-341 key-path Schnorr Send-to-Many"
        )
        issuer_p2tr = issuer_addrs["p2tr"]
        user_p2tr = user_addrs["p2tr"]
        assert issuer_p2tr.startswith("bcrt1p") and user_p2tr.startswith("bcrt1p"), (
            issuer_addrs,
            user_addrs,
        )

        st, ib_raw = rpc_call(
            proxy_url, "getrawtransaction", [issuer_batch["txid"], True], headers=ro_headers
        )
        assert st == 200, ib_raw
        ipw_chg2_vout, ipw_chg2_sats = find_output_by_value_or_index(ib_raw["result"], issuer_p2wpkh)

        # Fund issuer_p2tr (bcrt1p...) with 0.20000000 RegtestUSD + 20,000 sats BTC
        fund_p2tr = run_cli(
            [
                str(tx_bin),
                "build-send",
                "--property",
                str(prop_id),
                "--amount",
                "20000000",
                "--to",
                issuer_p2tr,
                "--ref-sats",
                "20000",
                "--utxo",
                f"{issuer_batch['txid']}:{ipw_chg2_vout}:{ipw_chg2_sats}:p2wpkh:{ISSUER_WIF}",
                "--change",
                issuer_p2wpkh,
                "--rate",
                "5",
            ]
        )
        assert fund_p2tr["signed"] is True, fund_p2tr
        st, ftr_bcast = rpc_call(
            proxy_url, "sendrawtransaction", [fund_p2tr["raw_tx_hex"]], headers=rw_headers
        )
        assert st == 200 and ftr_bcast.get("result") == fund_p2tr["txid"], ftr_bcast
        mine_blocks(backend_url, backend_headers, 1, ISSUER_ADDR)

        st, b_itr = rpc_call(proxy_url, "omni_getbalance", [issuer_p2tr, prop_id], headers=ro_headers)
        assert st == 200 and b_itr["result"]["balance"] == "0.20000000", b_itr

        st, ftr_raw = rpc_call(
            proxy_url, "getrawtransaction", [fund_p2tr["txid"], True], headers=ro_headers
        )
        assert st == 200, ftr_raw
        itr_vout, itr_sats = find_output_by_value_or_index(ftr_raw["result"], issuer_p2tr)

        # Spend issuer_p2tr (BIP-341 key-path Schnorr) in a Type 7 Send-to-Many paying user_p2tr + user_p2wpkh
        tr_stm = run_cli(
            [
                str(tx_bin),
                "build-send-to-many",
                "--property",
                str(prop_id),
                "--to",
                f"{user_p2tr}:12000000",
                "--to",
                f"{user_p2wpkh}:3000000",
                "--utxo",
                f"{fund_p2tr['txid']}:{itr_vout}:{itr_sats}:p2tr:{ISSUER_WIF}",
                "--change",
                issuer_p2tr,
                "--rate",
                "5",
            ]
        )
        assert tr_stm["signed"] is True and tr_stm["recipients"] == 2, tr_stm
        st, tr_bcast = rpc_call(
            proxy_url, "sendrawtransaction", [tr_stm["raw_tx_hex"]], headers=rw_headers
        )
        assert st == 200 and tr_bcast.get("result") == tr_stm["txid"], f"Taproot STM broadcast failed: {st} {tr_bcast}"
        mine_blocks(backend_url, backend_headers, 1, ISSUER_ADDR)

        st, b_itr_after = rpc_call(proxy_url, "omni_getbalance", [issuer_p2tr, prop_id], headers=ro_headers)
        st2, b_utr_after = rpc_call(proxy_url, "omni_getbalance", [user_p2tr, prop_id], headers=ro_headers)
        st3, b_upw_after2 = rpc_call(proxy_url, "omni_getbalance", [user_p2wpkh, prop_id], headers=ro_headers)
        assert st == 200 and b_itr_after["result"]["balance"] == "0.05000000", b_itr_after
        assert st2 == 200 and b_utr_after["result"]["balance"] == "0.12000000", b_utr_after
        assert st3 == 200 and b_upw_after2["result"]["balance"] == "0.88000000", b_upw_after2

        # 12. Step 15 standalone Rust L1 indexer differential parity check against live omnicored
        print(
            "[12/12] Running mastercoin-indexer sync --verify-omnicored (100% willet-for-willet parity vs omnicored)"
        )
        idx_res = run_cli(
            [
                str(indexer_bin),
                "sync",
                "--rpc",
                f"127.0.0.1:{rpc_port}",
                "--rpc-user",
                rpc_user,
                "--rpc-pass",
                rpc_pass,
                "--network",
                "regtest",
                "--verify-omnicored",
            ]
        )
        assert idx_res["ok"] is True, idx_res
        assert idx_res["verified_balances"] >= 7, idx_res
        assert idx_res["txs_seen"] >= 15 and idx_res["txs_seen"] == idx_res["txs_valid"], idx_res

        # Verify binary snapshot checkpointing: sync to (tip - 2) with --save-snapshot,
        # then resume with --load-snapshot to live tip and assert identical state_hash & parity.
        snap_path = tmpdir / "indexer.snap"
        mid_height = idx_res["tip_height"] - 2
        snap_save_res = run_cli(
            [
                str(indexer_bin),
                "sync",
                "--rpc",
                f"127.0.0.1:{rpc_port}",
                "--rpc-user",
                rpc_user,
                "--rpc-pass",
                rpc_pass,
                "--network",
                "regtest",
                "--to-height",
                str(mid_height),
                "--save-snapshot",
                str(snap_path),
            ]
        )
        assert snap_save_res["ok"] is True and snap_save_res["tip_height"] == mid_height, snap_save_res
        assert snap_path.is_file() and snap_path.stat().st_size > 40

        snap_resume_res = run_cli(
            [
                str(indexer_bin),
                "sync",
                "--rpc",
                f"127.0.0.1:{rpc_port}",
                "--rpc-user",
                rpc_user,
                "--rpc-pass",
                rpc_pass,
                "--network",
                "regtest",
                "--load-snapshot",
                str(snap_path),
                "--verify-omnicored",
            ]
        )
        assert snap_resume_res["ok"] is True, snap_resume_res
        assert snap_resume_res["state_hash"] == idx_res["state_hash"], (snap_resume_res, idx_res)
        assert snap_resume_res["verified_balances"] == idx_res["verified_balances"], (
            snap_resume_res,
            idx_res,
        )
        assert snap_resume_res["txs_seen"] == idx_res["txs_seen"], (snap_resume_res, idx_res)
        assert snap_resume_res["txs_valid"] == idx_res["txs_valid"], (snap_resume_res, idx_res)

        # 13. Step 15 standalone Rust L1 indexer JSON-RPC server (`mastercoin-indexer serve`)
        indexer_port = pick_free_port()
        print(
            f"[13/13] Verifying mastercoin-indexer serve JSON-RPC & L1 passthrough on 127.0.0.1:{indexer_port}"
        )
        idx_log_path = tmpdir / "indexer.stderr.log"
        idx_log_fh = open(idx_log_path, "wb")
        log_handles.append(idx_log_fh)
        idx_user = "idxrpc"
        idx_pass = "idxpass_regtest_only"
        idx_headers = {
            "Authorization": "Basic "
            + base64.b64encode(f"{idx_user}:{idx_pass}".encode()).decode()
        }
        indexer_proc = subprocess.Popen(
            [
                str(indexer_bin),
                "serve",
                "--listen",
                f"127.0.0.1:{indexer_port}",
                "--rpc",
                f"127.0.0.1:{rpc_port}",
                "--rpc-user",
                rpc_user,
                "--rpc-pass",
                rpc_pass,
                "--network",
                "regtest",
                "--load-snapshot",
                str(snap_path),
                "--poll-ms",
                "200",
                "--serve-user",
                idx_user,
                "--serve-pass",
                idx_pass,
            ],
            stdout=subprocess.DEVNULL,
            stderr=idx_log_fh,
        )
        wait_for_http_200(
            f"http://127.0.0.1:{indexer_port}/healthz",
            proc=indexer_proc,
            log_path=idx_log_path,
        )
        idx_srv_url = f"http://127.0.0.1:{indexer_port}/"

        # Unauthenticated JSON-RPC POST must be rejected with 401
        st_unauth, _ = rpc_call(idx_srv_url, "omni_getinfo", [], headers={})
        assert st_unauth == 401, f"expected 401 for unauthenticated indexer RPC, got {st_unauth}"

        # Verify /healthz & omni_getinfo & omni_getstatehash match synced state_hash
        hz_st, hz_text = http_request(f"http://127.0.0.1:{indexer_port}/healthz")
        hz_json = json.loads(hz_text)
        assert hz_st == 200 and hz_json["state_hash"] == idx_res["state_hash"], hz_json

        st_i, info_res = rpc_call(idx_srv_url, "omni_getinfo", [], headers=idx_headers)
        assert st_i == 200 and info_res["result"]["mastercoin_indexer"] is True, info_res
        assert info_res["result"]["block"] == idx_res["tip_height"], info_res

        # Verify omni_getbalance on Taproot bcrt1p address matches omnicored
        st_b, bal_res = rpc_call(
            idx_srv_url, "omni_getbalance", [user_p2tr, prop_id], headers=idx_headers
        )
        assert st_b == 200 and bal_res["result"]["balance"] == "0.12000000", bal_res

        # Verify omni_getproperty & omni_listproperties & omni_getallbalancesforid & omni_getallbalancesforaddress
        st_p, prop_res = rpc_call(idx_srv_url, "omni_getproperty", [prop_id], headers=idx_headers)
        assert st_p == 200 and prop_res["result"]["name"] == "RegtestUSD", prop_res

        st_lp, list_res = rpc_call(idx_srv_url, "omni_listproperties", [], headers=idx_headers)
        assert st_lp == 200 and len(list_res["result"]) >= 3, list_res

        st_ab, all_id_res = rpc_call(
            idx_srv_url, "omni_getallbalancesforid", [prop_id], headers=idx_headers
        )
        assert st_ab == 200 and len(all_id_res["result"]) >= 6, all_id_res

        st_aa, all_addr_res = rpc_call(
            idx_srv_url, "omni_getallbalancesforaddress", [user_p2tr], headers=idx_headers
        )
        assert st_aa == 200 and all_addr_res["result"][0]["balance"] == "0.12000000", all_addr_res

        # Verify omni_getactivemarkets & omni_getactivations (available immediately from snapshot state)
        st_am, am_res = rpc_call(
            idx_srv_url, "omni_getactivemarkets", [], headers=idx_headers
        )
        assert st_am == 200 and isinstance(am_res["result"], list), am_res

        st_ac, ac_res = rpc_call(
            idx_srv_url, "omni_getactivations", [], headers=idx_headers
        )
        assert st_ac == 200 and len(ac_res["result"]["completedactivations"]) >= 7, ac_res

        # Verify allowlisted Bitcoin L1 RPC passthrough (getblockcount) works transparently
        st_bc, bc_res = rpc_call(idx_srv_url, "getblockcount", [], headers=idx_headers)
        assert st_bc == 200 and bc_res["result"] == idx_res["tip_height"], bc_res

        # 14. Full omnicored-free commerce stack backed strictly by mastercoin-indexer serve:
        #     mastercoin-proxy -> mastercoin-indexer serve, mastercoin-issuer report,
        #     mastercoin-sponsor (/api/v1/status, /api/v1/balance, gasless Taproot bcrt1p tx),
        #     and background poller auto-indexing the new block with 100% parity vs omnicored!
        idx_proxy_port = pick_free_port()
        idx_sponsor_port = pick_free_port()
        print(
            f"[14/14] Proving full commerce stack backed by mastercoin-indexer serve "
            f"(proxy=127.0.0.1:{idx_proxy_port}, sponsor=127.0.0.1:{idx_sponsor_port})"
        )
        idx_rpc_auth_file = tmpdir / "indexer.rpcauth"
        idx_rpc_auth_file.write_text(f"{idx_user}:{idx_pass}\n", encoding="utf-8")
        idx_proxy_log_path = tmpdir / "idx_proxy.stderr.log"
        idx_proxy_log_fh = open(idx_proxy_log_path, "wb")
        log_handles.append(idx_proxy_log_fh)
        idx_proxy_proc = subprocess.Popen(
            [
                str(proxy_bin),
                "serve",
                "--listen",
                f"127.0.0.1:{idx_proxy_port}",
                "--backend",
                f"127.0.0.1:{indexer_port}",
                "--rpc-auth-file",
                str(idx_rpc_auth_file),
                "--key",
                f"issuer:{rw_hash}:read,broadcast:600:60",
                "--key",
                f"auditor:{ro_hash}:read:600:0",
            ],
            stdout=subprocess.DEVNULL,
            stderr=idx_proxy_log_fh,
        )
        wait_for_http_200(
            f"http://127.0.0.1:{idx_proxy_port}/healthz",
            proc=idx_proxy_proc,
            log_path=idx_proxy_log_path,
        )
        idx_proxy_url = f"http://127.0.0.1:{idx_proxy_port}/"

        # 14a. mastercoin-issuer report against indexer-backed proxy
        idx_report = run_cli(
            [
                str(issuer_bin),
                "report",
                "--property",
                str(prop_id),
                "--proxy",
                f"127.0.0.1:{idx_proxy_port}",
                "--api-key",
                ro_api_key,
            ]
        )
        assert (
            idx_report["property_id"] == prop_id
            and idx_report["property"]["result"]["name"] == "RegtestUSD"
            and len(idx_report["balances"]["result"]) >= 6
        ), idx_report

        # 14b. Start mastercoin-sponsor backed by idx_proxy_proc using mature coinbase UTXO from block 4
        st_h4, h4_res = rpc_call(idx_proxy_url, "getblockhash", [4], headers=ro_headers)
        assert st_h4 == 200, h4_res
        st_b4, b4_res = rpc_call(idx_proxy_url, "getblock", [h4_res["result"], 2], headers=ro_headers)
        assert st_b4 == 200, b4_res
        cb4_tx = b4_res["result"]["tx"][0]
        cb4_txid = cb4_tx["txid"]
        cb4_sats = round(cb4_tx["vout"][0]["value"] * 100_000_000)

        idx_sp_log_path = tmpdir / "idx_sponsor.stderr.log"
        idx_sp_log_fh = open(idx_sp_log_path, "wb")
        log_handles.append(idx_sp_log_fh)
        idx_sponsor_proc = subprocess.Popen(
            [
                str(sponsor_bin),
                "serve",
                "--listen",
                f"127.0.0.1:{idx_sponsor_port}",
                "--network",
                "regtest",
                "--sponsor-wif",
                ISSUER_WIF,
                "--utxo",
                f"{cb4_txid}:0:{cb4_sats}:p2pkh",
                "--allow-property",
                str(prop_id),
                "--rate",
                "5",
                "--proxy",
                f"127.0.0.1:{idx_proxy_port}",
                "--api-key",
                rw_api_key,
            ],
            stdout=subprocess.DEVNULL,
            stderr=idx_sp_log_fh,
        )
        wait_for_http_200(
            f"http://127.0.0.1:{idx_sponsor_port}/healthz",
            proc=idx_sponsor_proc,
            log_path=idx_sp_log_path,
        )

        # 14c. Verify /api/v1/status reports live_backend_indexer=true + state_hash & /api/v1/balance works
        st_s, s_text = http_request(f"http://127.0.0.1:{idx_sponsor_port}/api/v1/status")
        s_json = json.loads(s_text)
        assert st_s == 200 and s_json["live_backend_indexer"] is True, s_json
        assert s_json["live_state_hash"] == idx_res["state_hash"], s_json
        assert s_json["live_property_name"] == "RegtestUSD", s_json

        st_bl, bl_text = http_request(
            f"http://127.0.0.1:{idx_sponsor_port}/api/v1/balance?address={user_p2tr}&property={prop_id}"
        )
        bl_json = json.loads(bl_text)
        assert st_bl == 200 and bl_json["balance"] == "0.12000000", bl_json

        st_ob, ob_text = http_request(
            f"http://127.0.0.1:{idx_sponsor_port}/api/v1/operator/bond?address={ISSUER_ADDR}"
        )
        ob_json = json.loads(ob_text)
        assert (
            st_ob == 200
            and ob_json["ok"] is True
            and ob_json["property_id"] == 1
            and ob_json["tier"] == "unbonded"
            and ob_json["bonded"] is False
            and "does not slash" in ob_json["disclosure"]
        ), ob_json

        # 14d. Live gasless Taproot (bcrt1p) transfer broadcast through mastercoin-indexer serve!
        st_tr, tr_raw = rpc_call(
            idx_proxy_url, "getrawtransaction", [tr_stm["txid"], True], headers=ro_headers
        )
        assert st_tr == 200, tr_raw
        utr_vout, utr_sats = find_output_by_value_or_index(tr_raw["result"], user_p2tr)

        prep_tr_st, prep_tr_text = http_request(
            f"http://127.0.0.1:{idx_sponsor_port}/api/v1/sponsor/prepare",
            method="POST",
            body=json.dumps(
                {
                    "sender_address": user_p2tr,
                    "sender_txid": tr_stm["txid"],
                    "sender_vout": utr_vout,
                    "sender_value_sats": utr_sats,
                    "sender_kind": "p2tr",
                    "property_id": prop_id,
                    "amount": 2000000,
                    "recipient_address": issuer_p2tr,
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        assert prep_tr_st == 200, f"indexer-backed Taproot prepare failed: {prep_tr_st} {prep_tr_text}"
        prep_tr = json.loads(prep_tr_text)

        signed_tr_in = run_cli(
            [
                str(tx_bin),
                "sign-input",
                "--tx",
                prep_tr["unsigned_tx_hex"],
                "--index",
                "0",
                "--kind",
                "p2tr",
                "--prevout",
                f"{utr_sats}:{user_p2tr}",
                "--prevout",
                f"{cb4_sats}:{ISSUER_ADDR}",
                "--wif",
                USER_WIF,
            ]
        )
        fin_tr_st, fin_tr_text = http_request(
            f"http://127.0.0.1:{idx_sponsor_port}/api/v1/sponsor/finalize",
            method="POST",
            body=json.dumps(
                {
                    "lease_id": prep_tr["lease_id"],
                    "user_signed_tx_hex": signed_tr_in["raw_tx_hex"],
                    "broadcast": True,
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        assert fin_tr_st == 200, f"indexer-backed Taproot finalize failed: {fin_tr_st} {fin_tr_text}"
        fin_tr = json.loads(fin_tr_text)
        assert fin_tr["broadcasted"] is True, fin_tr

        # Mine 1 block and wait for mastercoin-indexer serve's 200ms background poller to auto-index it
        mine_blocks(backend_url, backend_headers, 1, ISSUER_ADDR)
        deadline = time.time() + 10.0
        post_bal = None
        while time.time() < deadline:
            st_pbl, pbl_text = http_request(
                f"http://127.0.0.1:{idx_sponsor_port}/api/v1/balance?address={user_p2tr}&property={prop_id}"
            )
            if st_pbl == 200:
                pbl = json.loads(pbl_text)
                if pbl["balance"] == "0.10000000":
                    post_bal = pbl
                    break
            time.sleep(0.15)
        assert post_bal is not None, "mastercoin-indexer serve poller did not index new Taproot block"

        # Confirm 100% parity against live omnicored on both Taproot addresses
        st_o1, o1 = rpc_call(proxy_url, "omni_getbalance", [user_p2tr, prop_id], headers=ro_headers)
        st_o2, o2 = rpc_call(proxy_url, "omni_getbalance", [issuer_p2tr, prop_id], headers=ro_headers)
        assert st_o1 == 200 and o1["result"]["balance"] == "0.10000000", o1
        assert st_o2 == 200 and o2["result"]["balance"] == "0.07000000", o2

        # Verify omni_gettransaction & omni_listblocktransactions on the live-indexed Taproot tx
        live_tr_txid = fin_tr["txid"]
        st_ltx, ltx_res = rpc_call(
            idx_srv_url, "omni_gettransaction", [live_tr_txid], headers=idx_headers
        )
        assert st_ltx == 200 and ltx_res["result"]["valid"] is True, ltx_res
        assert ltx_res["result"]["propertyid"] == prop_id, ltx_res
        assert ltx_res["result"]["amount"] == "0.02000000", ltx_res
        assert ltx_res["result"]["sendingaddress"] == user_p2tr, ltx_res
        assert ltx_res["result"]["referenceaddress"] == issuer_p2tr, ltx_res
        st_lbt, lbt_res = rpc_call(
            idx_srv_url,
            "omni_listblocktransactions",
            [ltx_res["result"]["block"]],
            headers=idx_headers,
        )
        assert st_lbt == 200 and live_tr_txid in lbt_res["result"], lbt_res

        print(
            f"PASS: All 14 live regtest e2e stages passed "
            f"(mastercoin-indexer verified {idx_res['verified_balances']} balances + "
            f"snapshot resume + full omnicored-free commerce stack with gasless bcrt1p live indexing; "
            f"state_hash={idx_res['state_hash'][:16]}...)."
        )
        return 0
    finally:
        signal.signal(signal.SIGTERM, prev_sigterm)
        for proc in (idx_sponsor_proc, idx_proxy_proc, indexer_proc):
            if proc is not None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
        if sponsor_proc is not None:
            sponsor_proc.terminate()
            try:
                sponsor_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                sponsor_proc.kill()
                sponsor_proc.wait(timeout=5)
        if proxy_proc is not None:
            proxy_proc.terminate()
            try:
                proxy_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proxy_proc.kill()
                proxy_proc.wait(timeout=5)
        if node_proc is not None:
            try:
                rpc_call(backend_url, "stop", [], headers=backend_headers)
                node_proc.wait(timeout=10)
            except Exception:
                node_proc.terminate()
                try:
                    node_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    node_proc.kill()
                    node_proc.wait(timeout=5)
        for fh in log_handles:
            try:
                fh.close()
            except Exception:
                pass
        if not args.keep_datadir:
            shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
