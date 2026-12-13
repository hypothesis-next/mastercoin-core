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
import json
import os
import shutil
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


def run_cli(cmd: list[str]) -> dict:
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"stdout: {proc.stdout}\nstderr: {proc.stderr}"
        )
    return json.loads(proc.stdout.strip())


def find_output_by_value_or_index(
    raw_tx_decoded: dict, expected_addr: str
) -> tuple[int, int]:
    """Return (vout_index, value_sats) for the first output paying expected_addr."""
    for vout in raw_tx_decoded["vout"]:
        spk = vout.get("scriptPubKey", {})
        addr = spk.get("address")
        if addr == expected_addr:
            sats = int(round(vout["value"] * 100_000_000))
            return vout["n"], sats
    raise RuntimeError(f"no output found for {expected_addr} in tx {raw_tx_decoded.get('txid')}")


def wait_for_rpc(url: str, headers: dict[str, str], deadline_s: float = 30.0) -> None:
    end = time.time() + deadline_s
    last_err = None
    while time.time() < end:
        try:
            status, body = rpc_call(url, "getblockchaininfo", [], headers=headers)
            if status == 200 and "result" in body and body["result"] is not None:
                return
            last_err = f"status={status} body={body}"
        except Exception as e:
            last_err = str(e)
        time.sleep(0.25)
    raise RuntimeError(f"RPC at {url} did not become ready: {last_err}")


def wait_for_http_200(url: str, deadline_s: float = 15.0) -> None:
    end = time.time() + deadline_s
    last_err = None
    while time.time() < end:
        try:
            status, body = http_request(url)
            if status == 200:
                return
            last_err = f"status={status} body={body}"
        except Exception as e:
            last_err = str(e)
        time.sleep(0.2)
    raise RuntimeError(f"HTTP endpoint {url} did not return 200: {last_err}")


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

    for p in (omnicored, proxy_bin, tx_bin, issuer_bin, sponsor_bin):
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
    try:
        # 1. Start non-custodial omnicored -regtest
        print(f"[1/7] Starting omnicored -regtest on 127.0.0.1:{rpc_port} (datadir={tmpdir})")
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
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        wait_for_rpc(backend_url, backend_headers)

        # 2. Hash API keys & start mastercoin-proxy
        rw_hash = subprocess.check_output(
            [str(proxy_bin), "hash-key", rw_api_key], text=True
        ).strip()
        ro_hash = subprocess.check_output(
            [str(proxy_bin), "hash-key", ro_api_key], text=True
        ).strip()

        rpc_auth_file = tmpdir / "backend.rpcauth"
        rpc_auth_file.write_text(f"{rpc_user}:{rpc_pass}\n", encoding="utf-8")

        print(f"[2/7] Starting mastercoin-proxy on 127.0.0.1:{proxy_port}")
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
            stderr=subprocess.PIPE,
        )
        wait_for_http_200(f"http://127.0.0.1:{proxy_port}/healthz")
        wait_for_http_200(f"http://127.0.0.1:{proxy_port}/readyz")

        # 3. Verify proxy security live against omnicored
        print("[3/7] Verifying mastercoin-proxy auth & allowlist against live omnicored")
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
        print(f"[4/7] Mining 101 regtest blocks to {ISSUER_ADDR}")
        st, gen = rpc_call(
            backend_url, "generatetoaddress", [101, ISSUER_ADDR], headers=backend_headers
        )
        assert st == 200 and len(gen["result"]) == 101, f"generatetoaddress failed: {gen}"

        st, blk1_hash = rpc_call(proxy_url, "getblockhash", [1], headers=ro_headers)
        assert st == 200, blk1_hash
        st, blk1 = rpc_call(proxy_url, "getblock", [blk1_hash["result"], 2], headers=ro_headers)
        assert st == 200, blk1
        coinbase_tx = blk1["result"]["tx"][0]
        coinbase_txid = coinbase_tx["txid"]
        coinbase_vout, coinbase_sats = find_output_by_value_or_index(coinbase_tx, ISSUER_ADDR)
        assert coinbase_sats == 5_000_000_000, f"unexpected coinbase sats: {coinbase_sats}"

        # 5. mastercoin-issuer issue-managed (Type 54) -> broadcast via proxy -> mine 1 block
        print("[5/7] Issuing managed divisible property via mastercoin-issuer -> mastercoin-proxy")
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

        rpc_call(backend_url, "generatetoaddress", [1, ISSUER_ADDR], headers=backend_headers)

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
        print(f"[6/7] Minting 5.00000000 RegtestUSD (#{prop_id}) to {USER_ADDR}")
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
        rpc_call(backend_url, "generatetoaddress", [1, ISSUER_ADDR], headers=backend_headers)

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
            f"[7/7] Sending 1.25000000 RegtestUSD from {USER_ADDR} -> {ISSUER_ADDR} "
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

        rpc_call(backend_url, "generatetoaddress", [1, ISSUER_ADDR], headers=backend_headers)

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
            f"[8/8] Verifying mastercoin-sponsor non-custodial gasless relay & Web UI on 127.0.0.1:{sponsor_port}"
        )
        # Mint 1.00000000 more RegtestUSD to USER_ADDR so USER_ADDR gets a fresh 1,638-sat dust anchor
        st, send_raw = rpc_call(
            proxy_url, "getrawtransaction", [send_res["txid"], True], headers=ro_headers
        )
        assert st == 200, send_raw
        # Output 2 of send_res is ISSUER_ADDR's BTC change (output 1 was ISSUER_ADDR's dust ref)
        issuer_change_outputs = [
            (v["n"], int(round(v["value"] * 100_000_000)))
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
        rpc_call(backend_url, "generatetoaddress", [1, ISSUER_ADDR], headers=backend_headers)

        st, mint2_raw = rpc_call(
            proxy_url, "getrawtransaction", [mint2_txid, True], headers=ro_headers
        )
        assert st == 200, mint2_raw
        u2_vout, u2_sats = find_output_by_value_or_index(mint2_raw["result"], USER_ADDR)
        sp_vout, sp_sats = find_output_by_value_or_index(mint2_raw["result"], ISSUER_ADDR)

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
            stderr=subprocess.PIPE,
        )
        wait_for_http_200(f"http://127.0.0.1:{sponsor_port}/healthz")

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

        rpc_call(backend_url, "generatetoaddress", [1, ISSUER_ADDR], headers=backend_headers)
        st, u_final = rpc_call(proxy_url, "omni_getbalance", [USER_ADDR, prop_id], headers=ro_headers)
        st2, i_final = rpc_call(proxy_url, "omni_getbalance", [ISSUER_ADDR, prop_id], headers=ro_headers)
        # 3.75 + 1.00 - 0.75 = 4.00000000 user; 1.25 + 0.75 = 2.00000000 issuer
        assert st == 200 and u_final["result"]["balance"] == "4.00000000", u_final
        assert st2 == 200 and i_final["result"]["balance"] == "2.00000000", i_final

        print(
            f"PASS: All 8 live regtest e2e stages passed "
            f"(property #{prop_id}, user=4.00, issuer=2.00, 2-phase gasless relay & UI verified)."
        )
        return 0
    finally:
        if sponsor_proc is not None:
            sponsor_proc.terminate()
            try:
                sponsor_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                sponsor_proc.kill()
        if proxy_proc is not None:
            proxy_proc.terminate()
            try:
                proxy_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proxy_proc.kill()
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
        if not args.keep_datadir:
            shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
