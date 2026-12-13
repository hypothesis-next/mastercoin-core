#!/usr/bin/env python3
"""Full-stack live regtest E2E verification harness for the Mastercoin Shielded
Privacy Layer (`rust/crates/mastercoin-shielded`):

  1. `omnicored -regtest` (optional via --pool-only if C++ binary not built)
  2. `mastercoin-shielded-bridge status` L1 RPC connectivity check
  3. 3 x `mastercoin-shielded-operator` Rust federation signer daemons
  4. `mastercoin-shielded-pool` Rust M2 Triptych pool daemon (with WAL)
  5. 2 x `mastercoin-shielded-wallet` Rust localhost daemons (Alice & Bob,
     with encrypted `MCW1` wallet files + browser CORS preflight check)
  6. Peg-in -> Wallet sync -> Private M2 Triptych + Bulletproofs + Asset
     Surjection transfer via Shuffled Epoch Batching (`"batched": true`)
  7. Epoch flush -> 48-byte `MSC1` `OP_RETURN` checkpoint -> anchored &
     confirmed in a live `omnicored -regtest` block (when `omnicored` is active)

Zero external Python dependencies (stdlib only).

Usage:
  python3 contrib/mastercoin/tools/regtest_shielded_e2e.py \\
      [--omnicored ./src/omnicored] \\
      [--rust-bin-dir ./rust/target/release] \\
      [--pool-only]
"""

import argparse
import base64
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_request(
    url: str,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 60.0,
) -> tuple[int, str, dict[str, str]]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, resp.read().decode("utf-8", errors="replace"), hdrs
    except urllib.error.HTTPError as e:
        hdrs = {k.lower(): v for k, v in e.headers.items()}
        return e.code, e.read().decode("utf-8", errors="replace"), hdrs


def rpc_call(
    url: str,
    method: str,
    params: list | None = None,
    auth_header: str | None = None,
) -> dict:
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": "shielded-e2e", "method": method, "params": params or []}
    ).encode("utf-8")
    hdrs = {"Content-Type": "application/json"}
    if auth_header:
        hdrs["Authorization"] = auth_header
    status, text, _ = http_request(url, method="POST", body=payload, headers=hdrs, timeout=30.0)
    data = json.loads(text) if text.strip() else {}
    if status != 200 or data.get("error"):
        raise RuntimeError(f"RPC {method} failed (HTTP {status}): {data}")
    return data["result"]


def wait_for_http_ready(
    url: str,
    headers: dict[str, str] | None = None,
    proc: subprocess.Popen | None = None,
    deadline_s: float = 20.0,
) -> dict:
    end = time.time() + deadline_s
    last_err = ""
    while time.time() < end:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"process exited early with code {proc.returncode} waiting for {url}")
        try:
            status, text, _ = http_request(url, headers=headers, timeout=5.0)
            if status == 200:
                return json.loads(text) if text.strip() else {}
            last_err = f"HTTP {status}: {text}"
        except Exception as e:
            last_err = str(e)
        time.sleep(0.15)
    raise RuntimeError(f"timed out waiting for {url}: {last_err}")


def wait_for_omnicored(url: str, auth_header: str, proc: subprocess.Popen, deadline_s: float = 30.0) -> None:
    end = time.time() + deadline_s
    last_err = ""
    while time.time() < end:
        if proc.poll() is not None:
            raise RuntimeError(f"omnicored exited early with code {proc.returncode}")
        try:
            info = rpc_call(url, "getblockchaininfo", [], auth_header=auth_header)
            if info.get("chain") == "regtest":
                return
        except Exception as e:
            last_err = str(e)
        time.sleep(0.25)
    raise RuntimeError(f"omnicored did not become ready: {last_err}")


def resolve_bin(bin_dir: Path, name: str) -> Path:
    cand = bin_dir / name
    if cand.is_file():
        return cand
    found = shutil.which(name)
    if found:
        return Path(found)
    raise FileNotFoundError(
        f"could not find {name} in {bin_dir} or PATH. "
        f"Build with: cargo build --release --manifest-path rust/Cargo.toml -p mastercoin-shielded"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Mastercoin Shielded Privacy Full-Stack Regtest E2E")
    parser.add_argument(
        "--omnicored",
        default=None,
        help="Path to omnicored binary (auto-detects ./src/omnicored if omitted; fails if explicit path is missing)",
    )
    parser.add_argument(
        "--rust-bin-dir",
        default="./rust/target/release",
        help="Directory containing mastercoin-shielded-* binaries",
    )
    parser.add_argument(
        "--pool-only",
        action="store_true",
        help="Skip omnicored and verify the Rust shielded operator/pool/wallet stack standalone",
    )
    args = parser.parse_args()

    bin_dir = Path(args.rust_bin_dir)
    if not (bin_dir / "mastercoin-shielded-pool").is_file():
        debug_dir = Path("./rust/target/debug")
        if (debug_dir / "mastercoin-shielded-pool").is_file():
            bin_dir = debug_dir

    op_bin = resolve_bin(bin_dir, "mastercoin-shielded-operator")
    pool_bin = resolve_bin(bin_dir, "mastercoin-shielded-pool")
    wallet_bin = resolve_bin(bin_dir, "mastercoin-shielded-wallet")
    bridge_bin = resolve_bin(bin_dir, "mastercoin-shielded-bridge")

    if args.pool_only:
        omnicored_path = None
        use_omnicored = False
    elif args.omnicored is not None:
        omnicored_path = Path(args.omnicored)
        if not omnicored_path.is_file():
            raise FileNotFoundError(f"explicit --omnicored binary not found: {omnicored_path}")
        use_omnicored = True
    else:
        default_omni = Path("./src/omnicored")
        if default_omni.is_file():
            omnicored_path = default_omni
            use_omnicored = True
        else:
            omnicored_path = None
            use_omnicored = False
            print(
                "[info] omnicored not found at ./src/omnicored; running in --pool-only mode "
                "(pass --omnicored /path/to/omnicored for live L1 anchoring)."
            )

    tmpdir = Path(tempfile.mkdtemp(prefix="mc-shielded-e2e-"))
    procs: list[subprocess.Popen] = []
    log_files: list = []

    def open_log(name: str):
        f = open(tmpdir / name, "wb")
        log_files.append(f)
        return f

    try:
        rpc_url = None
        rpc_auth = None
        miner_addr = None

        # 1. Optional live omnicored -regtest
        if use_omnicored and omnicored_path is not None:
            rpc_port = pick_free_port()
            p2p_port = pick_free_port()
            rpc_user = "mc"
            rpc_pass = "mcpass"
            rpc_url = f"http://127.0.0.1:{rpc_port}/"
            rpc_auth = "Basic " + base64.b64encode(f"{rpc_user}:{rpc_pass}".encode()).decode()
            datadir = tmpdir / "omnicored"
            datadir.mkdir(parents=True, exist_ok=True)
            omni_log = open_log("omnicored.log")
            omni_proc = subprocess.Popen(
                [
                    str(omnicored_path),
                    "-regtest",
                    f"-datadir={datadir}",
                    f"-rpcport={rpc_port}",
                    f"-port={p2p_port}",
                    f"-rpcuser={rpc_user}",
                    f"-rpcpassword={rpc_pass}",
                    "-txindex=1",
                    "-fallbackfee=0.0001",
                    "-server=1",
                    "-listen=0",
                ],
                stdout=omni_log,
                stderr=omni_log,
            )
            procs.append(omni_proc)
            print(f"[1/7] Starting omnicored -regtest on RPC 127.0.0.1:{rpc_port} ...")
            wait_for_omnicored(rpc_url, rpc_auth, omni_proc)

            # Create wallet & mine 101 blocks for spendable coinbase UTXOs
            rpc_call(rpc_url, "createwallet", ["shielded_regtest"], auth_header=rpc_auth)
            miner_addr = rpc_call(rpc_url, "getnewaddress", [], auth_header=rpc_auth)
            rpc_call(rpc_url, "generatetoaddress", [101, miner_addr], auth_header=rpc_auth)

            # Verify mastercoin-shielded-bridge status CLI connects to omnicored
            bridge_out = subprocess.check_output(
                [
                    str(bridge_bin),
                    "status",
                    "--omni-rpc",
                    f"127.0.0.1:{rpc_port}",
                    "--auth",
                    f"{rpc_user}:{rpc_pass}",
                ],
                text=True,
                timeout=15.0,
            )
            bridge_json = json.loads(bridge_out.strip())
            assert bridge_json["omni_l1_height"] >= 101, f"unexpected height: {bridge_json}"
            print(f"      omnicored ready at height {bridge_json['omni_l1_height']} (verified via mastercoin-shielded-bridge)")
        else:
            print("[1/7] Skipping omnicored (--pool-only mode)")

        # 2. Launch 3 Rust federation operator signers and collect their pinned 33-byte pubkeys
        print("[2/7] Launching 3 x mastercoin-shielded-operator ...")
        op_procs: list[subprocess.Popen] = []
        op_specs: list[str] = []
        for i in range(1, 4):
            op_port = pick_free_port()
            op_tok = secrets.token_hex(32)
            op_log = open_log(f"op{i}.log")
            op_proc = subprocess.Popen(
                [
                    str(op_bin),
                    "--operator-id",
                    f"op{i}",
                    "--bind",
                    f"127.0.0.1:{op_port}",
                    "--token-hex",
                    op_tok,
                ],
                stdout=op_log,
                stderr=op_log,
            )
            procs.append(op_proc)
            op_procs.append(op_proc)
            op_info = wait_for_http_ready(
                f"http://127.0.0.1:{op_port}/health",
                proc=op_proc,
            )
            assert op_info["operator_id"] == f"op{i}"
            op_specs.append(f"op{i},127.0.0.1:{op_port},{op_info['pubkey']},{op_tok}")

        # 3. Launch Rust Shielded Pool daemon wired to all 3 operators with --quorum 2 & WAL
        pool_port = pick_free_port()
        pool_admin_tok = secrets.token_hex(32)
        wal_path = tmpdir / "pool.wal"
        print(f"[3/7] Launching mastercoin-shielded-pool on 127.0.0.1:{pool_port} (2-of-3 quorum) ...")
        pool_log = open_log("pool.log")
        pool_cmd = [
            str(pool_bin),
            "--bind",
            f"127.0.0.1:{pool_port}",
            "--admin-token-hex",
            pool_admin_tok,
            "--assets",
            "1,3,31",
            "--ring-size",
            "8",
            "--wal",
            str(wal_path),
            "--quorum",
            "2",
        ]
        for spec in op_specs:
            pool_cmd.extend(["--operator", spec])
        pool_proc = subprocess.Popen(
            pool_cmd,
            stdout=pool_log,
            stderr=pool_log,
        )
        procs.append(pool_proc)
        pool_status = wait_for_http_ready(f"http://127.0.0.1:{pool_port}/v2/status", proc=pool_proc)
        assert pool_status["decoy_ring_size"] == 8

        # 4. Launch 2 Rust Shielded Wallet daemons (Alice & Bob) with encrypted MCW1 stores
        alice_port = pick_free_port()
        bob_port = pick_free_port()
        alice_tok = secrets.token_hex(32)
        bob_tok = secrets.token_hex(32)
        print(f"[4/7] Launching Alice (:{alice_port}) & Bob (:{bob_port}) encrypted MCW1 wallet daemons ...")
        wallet_procs: dict[str, subprocess.Popen] = {}
        for name, port, tok in [("alice", alice_port, alice_tok), ("bob", bob_port, bob_tok)]:
            w_log = open_log(f"wallet_{name}.log")
            w_proc = subprocess.Popen(
                [
                    str(wallet_bin),
                    "--bind",
                    f"127.0.0.1:{port}",
                    "--pool",
                    f"127.0.0.1:{pool_port}",
                    "--token-hex",
                    tok,
                    "--wallet-file",
                    str(tmpdir / f"{name}.mcw"),
                    "--passphrase",
                    f"{name}-regtest-pass",
                ],
                stdout=w_log,
                stderr=w_log,
            )
            procs.append(w_proc)
            wallet_procs[name] = w_proc

        alice_hdrs = {"Authorization": f"Bearer {alice_tok}", "Content-Type": "application/json"}
        bob_hdrs = {"Authorization": f"Bearer {bob_tok}", "Content-Type": "application/json"}
        pool_hdrs = {"Authorization": f"Bearer {pool_admin_tok}", "Content-Type": "application/json"}

        alice_addr = wait_for_http_ready(
            f"http://127.0.0.1:{alice_port}/wallet/address",
            headers=alice_hdrs,
            proc=wallet_procs["alice"],
        )
        bob_addr = wait_for_http_ready(
            f"http://127.0.0.1:{bob_port}/wallet/address",
            headers=bob_hdrs,
            proc=wallet_procs["bob"],
        )
        assert len(alice_addr["mlkem768_ek"]) == 1184 * 2
        assert len(bob_addr["mlkem768_ek"]) == 1184 * 2

        # Verify browser CORS OPTIONS preflight works without Authorization header
        cors_status, _, cors_hdrs = http_request(
            f"http://127.0.0.1:{alice_port}/wallet/send",
            method="OPTIONS",
            headers={"Origin": "http://127.0.0.1:8787"},
        )
        assert cors_status == 204, f"expected 204 CORS preflight, got {cors_status}"
        assert cors_hdrs.get("access-control-allow-origin") == "*"

        # 5. Peg-in 7 decoy notes + Alice's 100.0 MSC note using real Hybrid PQ note envelopes
        print("[5/7] Minting 8 Hybrid PQ peg-in notes (7 decoys + Alice 100.0 MSC) ...")
        alice_amount = 100 * 100_000_000
        for idx in range(8):
            w_port, w_hdrs = (alice_port, alice_hdrs) if idx == 4 else (bob_port, bob_hdrs)
            amt = alice_amount if idx == 4 else (10 + idx) * 100_000_000
            req_body = json.dumps(
                {"asset_id": 1, "amount": amt, "memo": f"regtest-pegin-{idx}"}
            ).encode()
            st, txt, _ = http_request(
                f"http://127.0.0.1:{w_port}/wallet/pegin-payload",
                method="POST",
                body=req_body,
                headers=w_hdrs,
            )
            assert st == 200, f"pegin-payload {idx} failed ({st}): {txt}"
            st, txt, _ = http_request(
                f"http://127.0.0.1:{pool_port}/v2/pegin",
                method="POST",
                body=txt.encode(),
                headers=pool_hdrs,
            )
            assert st == 200, f"pegin {idx} failed ({st}): {txt}"

        # Sync Alice & Bob before transfer
        st, txt, _ = http_request(f"http://127.0.0.1:{alice_port}/wallet/sync", method="POST", body=b"{}", headers=alice_hdrs)
        assert st == 200 and f'"1":{alice_amount}' in txt, f"alice sync failed: {txt}"
        st, txt, _ = http_request(f"http://127.0.0.1:{bob_port}/wallet/sync", method="POST", body=b"{}", headers=bob_hdrs)
        assert st == 200, f"bob initial sync failed: {txt}"
        bob_before = json.loads(txt)["balances"]["1"]

        # 6. Alice sends 35.0 MSC privately to Bob via Shuffled Epoch Batching ("batched": true)
        pay_amount = 35 * 100_000_000
        print("[6/7] Alice proving & queueing private M2 Triptych transfer (35.0 MSC, batched=true) ...")
        send_body = json.dumps(
            {
                "spend_pk": bob_addr["spend_pk"],
                "x25519_pk": bob_addr["x25519_pk"],
                "mlkem768_ek": bob_addr["mlkem768_ek"],
                "asset_id": 1,
                "amount": pay_amount,
                "memo": "regtest-private-payment",
                "batched": True,
            }
        ).encode()
        st, txt, _ = http_request(
            f"http://127.0.0.1:{alice_port}/wallet/send",
            method="POST",
            body=send_body,
            headers=alice_hdrs,
        )
        assert st == 200, f"alice batched send failed ({st}): {txt}"
        send_json = json.loads(txt)
        assert send_json["ok"] is True and send_json["batched"] is True

        # Stop op3 before epoch flush -> verify live 2-of-3 quorum failover!
        op_procs[2].terminate()
        op_procs[2].wait(timeout=5)

        # Flush shuffled epoch & verify 2-of-3 quorum attestations + balances
        st, txt, _ = http_request(
            f"http://127.0.0.1:{pool_port}/v2/epoch/flush",
            method="POST",
            body=b"{}",
            headers=pool_hdrs,
        )
        assert st == 200, f"epoch flush failed ({st}): {txt}"
        flush_json = json.loads(txt)
        assert flush_json["epoch"] == 1 and flush_json["ok"] is True
        assert flush_json["attestation_count"] == 2, f"expected 2-of-3 quorum, got: {flush_json}"

        st, txt, _ = http_request(f"http://127.0.0.1:{bob_port}/wallet/sync", method="POST", body=b"{}", headers=bob_hdrs)
        assert st == 200
        bob_after = json.loads(txt)["balances"]["1"]
        assert bob_after == bob_before + pay_amount, f"expected {bob_before + pay_amount}, got {bob_after}"

        st, txt, _ = http_request(f"http://127.0.0.1:{alice_port}/wallet/sync", method="POST", body=b"{}", headers=alice_hdrs)
        assert st == 200
        alice_after = json.loads(txt)["balances"]["1"]
        assert alice_after == alice_amount - pay_amount, f"expected {alice_amount - pay_amount}, got {alice_after}"

        # 7. Fetch 48-byte MSC1 OP_RETURN checkpoint and anchor on omnicored -regtest
        st, txt, _ = http_request(f"http://127.0.0.1:{pool_port}/v2/checkpoint")
        assert st == 200, f"checkpoint fetch failed: {txt}"
        cp_json = json.loads(txt)
        opret_hex = cp_json["opreturn_hex"]
        assert len(opret_hex) == 96, f"expected 48-byte (96 hex) MSC1 checkpoint, got {len(opret_hex)}"
        assert opret_hex.startswith("4d534331"), f"missing MSC1 magic in {opret_hex}"

        if use_omnicored and rpc_url and rpc_auth and miner_addr:
            print(f"[7/7] Anchoring 48-byte MSC1 checkpoint ({opret_hex[:16]}...) on omnicored -regtest ...")
            raw_tx = rpc_call(rpc_url, "createrawtransaction", [[], [{"data": opret_hex}]], auth_header=rpc_auth)
            funded = rpc_call(rpc_url, "fundrawtransaction", [raw_tx], auth_header=rpc_auth)
            signed = rpc_call(rpc_url, "signrawtransactionwithwallet", [funded["hex"]], auth_header=rpc_auth)
            assert signed["complete"] is True
            anchor_txid = rpc_call(rpc_url, "sendrawtransaction", [signed["hex"]], auth_header=rpc_auth)
            rpc_call(rpc_url, "generatetoaddress", [1, miner_addr], auth_header=rpc_auth)
            decoded = rpc_call(rpc_url, "getrawtransaction", [anchor_txid, True], auth_header=rpc_auth)
            assert decoded["confirmations"] >= 1
            opret_found = any(
                v.get("scriptPubKey", {}).get("type") == "nulldata"
                and opret_hex in v.get("scriptPubKey", {}).get("hex", "")
                for v in decoded["vout"]
            )
            assert opret_found, f"48-byte MSC1 OP_RETURN not found in confirmed tx {anchor_txid}"
            print(f"      CONFIRMED on omnicored regtest! anchor_txid={anchor_txid}")
        else:
            print(f"[7/7] Verified 48-byte MSC1 checkpoint payload: {opret_hex}")

        print("PASS: Mastercoin Shielded Privacy full-stack E2E verified!")
        return 0
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait(timeout=5)
        for f in log_files:
            try:
                f.close()
            except OSError:
                pass
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
