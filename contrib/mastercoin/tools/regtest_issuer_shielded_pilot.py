#!/usr/bin/env python3
"""Live multi-operator Stablecoin Issuer + Shielded Federation Pilot &
Fault-Injection Harness (`REVIVAL-ROADMAP.md` Phase 4 Step 12 & Phase 5 Step 13).

Exercises the full L1 + L2 private-stablecoin stack end-to-end against real
`omnicored -regtest` (`-disablewallet`, zero wallet RPCs):

  1. `omnicored -regtest` + `mastercoin-proxy` (hardened read-only auditor vs
     read+broadcast issuer API-key separation; verifies read-only key blocked).
  2. `mastercoin-issuer` issues managed divisible `PilotUSD` (Type 54), mints
     500.00000000 to Alice (Type 55), and reconciles via read-only `report`.
  3. 3 x `mastercoin-shielded-operator` (pinned secp256k1 keys), 1 x
     `mastercoin-shielded-pool` (2-of-3 quorum, WAL persistence, `--batch-only`),
     and 2 x `mastercoin-shielded-wallet` (Alice & Bob encrypted `MCW1`).
     Verifies `--batch-only` rejects direct unbatched `POST /v2/transfer` (403).
  4. Peg-in 7 decoy + Alice's 100.0 PilotUSD Hybrid PQ notes; Bob derives an
     unlinkable subaddress; Alice sends 35.0 PilotUSD privately + cover traffic;
     Epoch 1 flushes with 3/3 operators; 48-byte `MSC1` checkpoint confirmed on
     live `omnicored -regtest`.
  5. Fault Drill 1 (1-of-3 operator outage): terminate `op3`; Alice sends 15.0
     PilotUSD; Epoch 2 flushes via 2-of-3 quorum failover (`attestation_count=2`).
  6. Fault Drill 2 (quorum loss fail-closed): terminate `op2` (1/3 left); verify
     `/v2/epoch/flush` FAILS CLOSED (non-200) and refuses to advance epoch.
  7. Fault Drill 3 (operator recovery + pool WAL crash-recovery): restart `op2`
     & `op3` with pinned keys, terminate & restart `mastercoin-shielded-pool`
     from `--wal`; verify note/nullifier/epoch survival, flush Epoch 3 with 3/3
     quorum restored, and anchor Epoch 3's `MSC1` checkpoint on-chain.
  8. Compliance & reconciliation: verify `/wallet/audit-key`, `/wallet/subaddresses`,
     and final `mastercoin-issuer report` L1 supply parity.

Zero external Python dependencies (stdlib only).

Usage:
  python3 contrib/mastercoin/tools/regtest_issuer_shielded_pilot.py \\
      [--omnicored ./src/omnicored] \\
      [--rust-bin-dir ./rust/target/release]
"""

from __future__ import annotations

import argparse
import base64
from decimal import Decimal
import hashlib
import json
import secrets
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


NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def check(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(f"pilot verification failed: {message}")


def pick_free_port(used: set[int]) -> int:
    for _ in range(64):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        if port not in used:
            used.add(port)
            return port
    raise RuntimeError("failed to allocate distinct free localhost port")


def http_request(
    url: str,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 60.0,
) -> tuple[int, str, dict[str, str]]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, resp.read().decode("utf-8", errors="replace"), hdrs
    except urllib.error.HTTPError as e:
        hdrs = {k.lower(): v for k, v in e.headers.items()}
        return e.code, e.read().decode("utf-8", errors="replace"), hdrs


def rpc_call(url: str, auth_header: str, method: str, params: list | None = None):
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": "pilot", "method": method, "params": params or []}
    ).encode("utf-8")
    status, text, _ = http_request(
        url,
        method="POST",
        body=payload,
        headers={"Content-Type": "application/json", "Authorization": auth_header},
        timeout=30.0,
    )
    data = json.loads(text) if text.strip() else {}
    if status != 200 or data.get("error"):
        raise RuntimeError(f"RPC {method} failed (HTTP {status}): {data}")
    return data["result"]


def wait_for_http_json(
    url: str,
    headers: dict[str, str] | None = None,
    proc: subprocess.Popen | None = None,
    timeout_s: float = 25.0,
) -> dict:
    deadline = time.time() + timeout_s
    last_err = ""
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"process exited early ({proc.returncode}) waiting for {url}")
        try:
            st, txt, _ = http_request(url, headers=headers, timeout=5.0)
            if st == 200:
                return json.loads(txt) if txt.strip() else {}
            last_err = f"HTTP {st}: {txt}"
        except Exception as e:
            last_err = str(e)
        time.sleep(0.15)
    raise RuntimeError(f"timed out waiting for {url}: {last_err}")


def wait_for_rpc(url: str, auth: str, proc: subprocess.Popen, timeout_s: float = 30.0) -> None:
    deadline = time.time() + timeout_s
    last_err = ""
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"omnicored exited early ({proc.returncode})")
        try:
            rpc_call(url, auth, "getblockchaininfo")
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


def sats_to_btc_str(sats: int) -> str:
    return f"{Decimal(sats) / Decimal('100000000'):.8f}"


def find_vout_for_addr(raw_decoded: dict, target_addr: str) -> tuple[int, int]:
    for vout in raw_decoded["vout"]:
        spk = vout.get("scriptPubKey", {})
        if spk.get("address") == target_addr:
            return int(vout["n"]), btc_to_sats(vout["value"])
    raise RuntimeError(f"no output paying {target_addr} in tx {raw_decoded['txid']}")


def stop_proc(proc: subprocess.Popen | None) -> None:
    if proc is not None and proc.poll() is None:
        try:
            proc.terminate()
        except OSError:
            return
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
                proc.wait(timeout=5)
            except OSError:
                pass


def anchor_opreturn_offline(
    node_url: str,
    node_auth: str,
    utxo: tuple[str, int, int],
    wif: str,
    addr: str,
    opret_hex: str,
    miner_addr: str,
) -> tuple[str, tuple[str, int, int]]:
    """Anchor a 48-byte `MSC1` OP_RETURN checkpoint on-chain without wallet RPCs."""
    txid_in, vout_in, sats_in = utxo
    chg_sats = sats_in - 3_000
    check(chg_sats >= 5_000, f"insufficient sats ({sats_in}) to anchor checkpoint")
    raw = rpc_call(
        node_url,
        node_auth,
        "createrawtransaction",
        [
            [{"txid": txid_in, "vout": vout_in}],
            [{"data": opret_hex}, {addr: sats_to_btc_str(chg_sats)}],
        ],
    )
    signed = rpc_call(node_url, node_auth, "signrawtransactionwithkey", [raw, [wif]])
    check(signed.get("complete") is True, f"checkpoint sign failed: {signed}")
    anchor_txid = rpc_call(node_url, node_auth, "sendrawtransaction", [signed["hex"]])
    rpc_call(node_url, node_auth, "generatetoaddress", [1, miner_addr])
    decoded = rpc_call(node_url, node_auth, "getrawtransaction", [anchor_txid, True])
    check(decoded.get("confirmations", 0) >= 1, f"anchor tx {anchor_txid} not confirmed")
    opret_found = any(
        v.get("scriptPubKey", {}).get("type") == "nulldata"
        and v.get("scriptPubKey", {}).get("hex", "").lower() == f"6a30{opret_hex.lower()}"
        for v in decoded["vout"]
    )
    check(opret_found, f"exact 48-byte MSC1 OP_RETURN (6a30...) not found in confirmed tx {anchor_txid}")
    chg_vout, chg_val = find_vout_for_addr(decoded, addr)
    return anchor_txid, (anchor_txid, chg_vout, chg_val)


def verify_msc1_checkpoint(
    cp: dict,
    pool_id_hex: str,
    expected_epoch: int,
    expected_state_root: str,
    expected_opreturn_hex: str,
    expected_operators: set[str],
) -> None:
    """Strictly verify MSC1 48-byte checkpoint fields and operator attestation set."""
    check(cp.get("epoch") == expected_epoch, f"checkpoint epoch mismatch: {cp}")
    check(cp.get("state_root") == expected_state_root, f"checkpoint state_root mismatch: {cp}")
    cp_hex = cp.get("opreturn_hex", "")
    check(
        cp_hex == expected_opreturn_hex and len(cp_hex) == 96,
        f"checkpoint opreturn_hex mismatch: got {cp_hex!r}, expected {expected_opreturn_hex!r}",
    )
    raw = bytes.fromhex(cp_hex)
    expected_tag = hashlib.sha256(
        b"Mastercoin:CheckpointPoolTag:v1" + bytes.fromhex(pool_id_hex)
    ).digest()[:8]
    check(raw[0:4] == b"MSC1", f"bad MSC1 magic: {raw[0:4]!r}")
    check(raw[4:12] == expected_tag, f"pool_tag mismatch: {raw[4:12].hex()} != {expected_tag.hex()}")
    check(
        struct.unpack(">I", raw[12:16])[0] == expected_epoch,
        f"MSC1 epoch field mismatch: {struct.unpack('>I', raw[12:16])[0]} != {expected_epoch}",
    )
    check(
        raw[16:48].hex() == expected_state_root,
        f"MSC1 state_root mismatch: {raw[16:48].hex()} != {expected_state_root}",
    )
    attestations = cp.get("attestations", {})
    check(
        isinstance(attestations, dict) and set(attestations.keys()) == expected_operators,
        f"operator signer set mismatch: got {sorted(attestations.keys()) if isinstance(attestations, dict) else attestations}, expected {sorted(expected_operators)}",
    )
    for op_id, sig_hex in attestations.items():
        check(
            isinstance(sig_hex, str) and len(sig_hex) == 130,
            f"invalid 65-byte Schnorr signature hex for {op_id}: len={len(sig_hex) if isinstance(sig_hex, str) else 'n/a'}",
        )
        bytes.fromhex(sig_hex)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Live multi-operator Stablecoin Issuer + Shielded Federation Pilot & Fault-Injection Harness"
    )
    parser.add_argument("--omnicored", default="./src/omnicored", help="Path to omnicored binary")
    parser.add_argument(
        "--rust-bin-dir",
        default="./rust/target/release",
        help="Directory containing compiled Mastercoin Rust binaries",
    )
    args = parser.parse_args()

    omnicored = Path(args.omnicored).resolve()
    bin_dir = Path(args.rust_bin_dir).resolve()
    bins = {
        "omnicored": omnicored,
        "proxy": bin_dir / "mastercoin-proxy",
        "issuer": bin_dir / "mastercoin-issuer",
        "dlc": bin_dir / "mastercoin-dlc",
        "operator": bin_dir / "mastercoin-shielded-operator",
        "pool": bin_dir / "mastercoin-shielded-pool",
        "wallet": bin_dir / "mastercoin-shielded-wallet",
    }
    for name, path in bins.items():
        if not path.is_file():
            print(f"ERROR: missing binary '{name}': {path}", file=sys.stderr)
            return 2

    tmpdir = Path(tempfile.mkdtemp(prefix="mastercoin-issuer-pilot-"))
    used_ports: set[int] = set()
    procs: list[subprocess.Popen] = []
    log_handles: list = []
    log_paths: dict[str, Path] = {}

    def open_log(name: str):
        p = tmpdir / f"{name}.log"
        log_paths[name] = p
        fh = open(p, "ab")
        log_handles.append(fh)
        return fh

    try:
        # ------------------------------------------------------------------
        # Stage 1: Start omnicored -regtest + mastercoin-proxy (RO/RW separation)
        # ------------------------------------------------------------------
        datadir = tmpdir / "regtest-data"
        datadir.mkdir()
        rpc_port = pick_free_port(used_ports)
        p2p_port = pick_free_port(used_ports)
        proxy_port = pick_free_port(used_ports)
        rpc_user = "pilotr"
        rpc_pass = "pilotp"
        node_url = f"http://127.0.0.1:{rpc_port}/"
        proxy_url = f"http://127.0.0.1:{proxy_port}/"
        node_auth = "Basic " + base64.b64encode(f"{rpc_user}:{rpc_pass}".encode()).decode()

        print("[1/8] Starting omnicored -regtest + hardened mastercoin-proxy...")
        node_proc = subprocess.Popen(
            [
                str(bins["omnicored"]),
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
            stderr=open_log("omnicored"),
        )
        procs.append(node_proc)
        wait_for_rpc(node_url, node_auth, node_proc)

        rw_key = "pilot-issuer-rw-" + secrets.token_hex(12)
        ro_key = "pilot-auditor-ro-" + secrets.token_hex(12)
        rw_hash = subprocess.check_output(
            [str(bins["proxy"]), "hash-key", rw_key], text=True, timeout=60
        ).strip()
        ro_hash = subprocess.check_output(
            [str(bins["proxy"]), "hash-key", ro_key], text=True, timeout=60
        ).strip()
        rpc_auth_file = tmpdir / "backend.rpcauth"
        rpc_auth_file.write_text(f"{rpc_user}:{rpc_pass}\n", encoding="utf-8")

        proxy_proc = subprocess.Popen(
            [
                str(bins["proxy"]),
                "serve",
                "--listen", f"127.0.0.1:{proxy_port}",
                "--backend", f"127.0.0.1:{rpc_port}",
                "--rpc-auth-file", str(rpc_auth_file),
                "--key", f"issuer:{rw_hash}:read,broadcast:600:60",
                "--key", f"auditor:{ro_hash}:read:600:0",
            ],
            stdout=subprocess.DEVNULL,
            stderr=open_log("proxy"),
        )
        procs.append(proxy_proc)
        wait_for_http_json(f"http://127.0.0.1:{proxy_port}/healthz", proc=proxy_proc)
        wait_for_http_json(f"http://127.0.0.1:{proxy_port}/readyz", proc=proxy_proc)

        # Verify read-only auditor key is blocked from sendrawtransaction
        st_ro, _, _ = http_request(
            proxy_url,
            method="POST",
            body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "sendrawtransaction", "params": ["00"]}).encode(),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {ro_key}"},
        )
        check(st_ro == 403, f"expected 403 for RO broadcast attempt, got HTTP {st_ro}")

        # ------------------------------------------------------------------
        # Stage 2: Issue PilotUSD (Type 54) + Mint 500 to Alice + Issuer Report
        # ------------------------------------------------------------------
        print("[2/8] Issuing PilotUSD (Type 54), minting 500.0 to Alice, verifying compliance report...")
        issuer = run_json_cli([str(bins["dlc"]), "keygen", "--network", "regtest"])
        alice_l1 = run_json_cli([str(bins["dlc"]), "keygen", "--network", "regtest"])
        miner = run_json_cli([str(bins["dlc"]), "keygen", "--network", "regtest"])

        b_iss = rpc_call(node_url, node_auth, "generatetoaddress", [1, issuer["p2pkh_address"]])[0]
        rpc_call(node_url, node_auth, "generatetoaddress", [101, miner["p2pkh_address"]])
        blk = rpc_call(node_url, node_auth, "getblock", [b_iss, 2])
        cb = blk["tx"][0]
        v_cb, s_cb = find_vout_for_addr(cb, issuer["p2pkh_address"])
        iss_utxo = (cb["txid"], v_cb, s_cb)

        iss_res = run_json_cli([
            str(bins["issuer"]), "issue-managed",
            "--name", "PilotUSD",
            "--category", "Fin",
            "--subcategory", "USD",
            "--url", "https://msc.dev",
            "--data", "pilot",
            "--ecosystem", "1",
            "--divisible",
            "--utxo", f"{iss_utxo[0]}:{iss_utxo[1]}:{iss_utxo[2]}:p2pkh:{issuer['wif']}",
            "--change", issuer["p2pkh_address"],
            "--rate", "2",
            "--proxy", f"127.0.0.1:{proxy_port}",
            "--api-key", rw_key,
            "--broadcast",
        ])
        check(iss_res["broadcast"]["http_status"] == 200, f"issue broadcast failed: {iss_res}")
        rpc_call(node_url, node_auth, "generatetoaddress", [1, miner["p2pkh_address"]])
        iss_dec = rpc_call(node_url, node_auth, "decoderawtransaction", [iss_res["raw_tx_hex"]])
        v_i, s_i = find_vout_for_addr(iss_dec, issuer["p2pkh_address"])
        iss_utxo = (iss_res["txid"], v_i, s_i)

        props = rpc_call(node_url, node_auth, "omni_listproperties")
        prop_id = next(int(p["propertyid"]) for p in props if p["name"] == "PilotUSD")

        mint_res = run_json_cli([
            str(bins["issuer"]), "mint",
            "--property", str(prop_id),
            "--amount", "50000000000",
            "--to", alice_l1["p2pkh_address"],
            "--utxo", f"{iss_utxo[0]}:{iss_utxo[1]}:{iss_utxo[2]}:p2pkh:{issuer['wif']}",
            "--change", issuer["p2pkh_address"],
            "--rate", "2",
            "--proxy", f"127.0.0.1:{proxy_port}",
            "--api-key", rw_key,
            "--broadcast",
        ])
        check(mint_res["broadcast"]["http_status"] == 200, f"mint broadcast failed: {mint_res}")
        rpc_call(node_url, node_auth, "generatetoaddress", [1, miner["p2pkh_address"]])
        mint_dec = rpc_call(node_url, node_auth, "decoderawtransaction", [mint_res["raw_tx_hex"]])
        v_m, s_m = find_vout_for_addr(mint_dec, issuer["p2pkh_address"])
        iss_utxo = (mint_res["txid"], v_m, s_m)

        report_init = run_json_cli([
            str(bins["issuer"]), "report",
            "--proxy", f"127.0.0.1:{proxy_port}",
            "--api-key", ro_key,
            "--property", str(prop_id),
        ])
        check(
            report_init["property_id"] == prop_id
            and report_init["property"]["result"]["totaltokens"] == "500.00000000"
            and len(report_init["balances"]["result"]) == 1
            and report_init["balances"]["result"][0]["balance"] == "500.00000000",
            f"unexpected initial issuer report: {report_init}",
        )

        # ------------------------------------------------------------------
        # Stage 3: Start 3 Operators (pinned keys), Pool (--batch-only, WAL), 2 Wallets
        # ------------------------------------------------------------------
        print(f"[3/8] Launching 3 pinned-key operators, 2-of-3 WAL pool (--batch-only, asset #{prop_id}), Alice & Bob wallets...")
        op_configs: list[dict] = []
        op_procs: list[subprocess.Popen | None] = []

        def start_operator(idx: int) -> subprocess.Popen:
            cfg = op_configs[idx]
            p = subprocess.Popen(
                [
                    str(bins["operator"]),
                    "--operator-id", cfg["id"],
                    "--bind", f"127.0.0.1:{cfg['port']}",
                    "--token-hex", cfg["token"],
                    "--sk-hex", cfg["sk"],
                ],
                stdout=open_log(f"op{idx + 1}"),
                stderr=open_log(f"op{idx + 1}_err"),
            )
            procs.append(p)
            health = wait_for_http_json(f"http://127.0.0.1:{cfg['port']}/health", proc=p)
            check(health["operator_id"] == cfg["id"], f"operator health mismatch: {health}")
            if cfg["pubkey"] is None:
                cfg["pubkey"] = health["pubkey"]
            else:
                check(health["pubkey"] == cfg["pubkey"], f"restarted {cfg['id']} pubkey changed!")
            return p

        for i in range(3):
            # Generate non-zero valid secp256k1 scalar (< n) for pinned operator restart
            op_sk = "00" + secrets.token_hex(31)
            op_configs.append({
                "id": f"op{i + 1}",
                "port": pick_free_port(used_ports),
                "token": secrets.token_hex(32),
                "sk": op_sk,
                "pubkey": None,
            })
            op_procs.append(start_operator(i))

        pool_port = pick_free_port(used_ports)
        pool_admin_tok = secrets.token_hex(32)
        pool_id_hex = secrets.token_hex(32)
        wal_path = tmpdir / "pilot_pool.wal"
        pool_hdrs = {"Authorization": f"Bearer {pool_admin_tok}", "Content-Type": "application/json"}

        def start_pool() -> subprocess.Popen:
            cmd = [
                str(bins["pool"]),
                "--bind", f"127.0.0.1:{pool_port}",
                "--admin-token-hex", pool_admin_tok,
                "--pool-id-hex", pool_id_hex,
                "--assets", f"1,{prop_id}",
                "--ring-size", "8",
                "--wal", str(wal_path),
                "--quorum", "2",
                "--batch-only",
            ]
            for cfg in op_configs:
                cmd.extend(["--operator", f"{cfg['id']},127.0.0.1:{cfg['port']},{cfg['pubkey']},{cfg['token']}"])
            p = subprocess.Popen(cmd, stdout=open_log("pool"), stderr=open_log("pool_err"))
            procs.append(p)
            status = wait_for_http_json(f"http://127.0.0.1:{pool_port}/v2/status", proc=p)
            check(status["decoy_ring_size"] == 8 and status["batch_only"] is True, f"unexpected pool status: {status}")
            return p

        pool_proc = start_pool()

        # Verify --batch-only rejects direct unbatched POST /v2/transfer with HTTP 403
        st_unbatched, txt_unbatched, _ = http_request(
            f"http://127.0.0.1:{pool_port}/v2/transfer",
            method="POST",
            body=b"{}",
            headers={"Content-Type": "application/json"},
        )
        check(st_unbatched == 403, f"expected 403 in --batch-only mode, got HTTP {st_unbatched}: {txt_unbatched}")

        alice_port = pick_free_port(used_ports)
        bob_port = pick_free_port(used_ports)
        alice_tok = secrets.token_hex(32)
        bob_tok = secrets.token_hex(32)
        alice_hdrs = {"Authorization": f"Bearer {alice_tok}", "Content-Type": "application/json"}
        bob_hdrs = {"Authorization": f"Bearer {bob_tok}", "Content-Type": "application/json"}

        def start_wallet(name: str, wport: int, wtok: str) -> subprocess.Popen:
            wp = subprocess.Popen(
                [
                    str(bins["wallet"]),
                    "--bind", f"127.0.0.1:{wport}",
                    "--pool", f"127.0.0.1:{pool_port}",
                    "--token-hex", wtok,
                    "--wallet-file", str(tmpdir / f"{name}.mcw"),
                    "--passphrase", f"{name}-pilot-pass",
                ],
                stdout=open_log(f"wallet_{name}"),
                stderr=open_log(f"wallet_{name}_err"),
            )
            procs.append(wp)
            return wp

        alice_proc = start_wallet("alice", alice_port, alice_tok)
        _bob_proc = start_wallet("bob", bob_port, bob_tok)

        alice_addr = wait_for_http_json(
            f"http://127.0.0.1:{alice_port}/wallet/address", headers=alice_hdrs, proc=alice_proc
        )
        bob_addr = wait_for_http_json(
            f"http://127.0.0.1:{bob_port}/wallet/address", headers=bob_hdrs, proc=_bob_proc
        )
        check(len(alice_addr["mlkem768_ek"]) == 1184 * 2 and len(bob_addr["mlkem768_ek"]) == 1184 * 2, "invalid ML-KEM-768 EK")

        # ------------------------------------------------------------------
        # Stage 4: Peg-in 8 notes, Bob subaddress, private transfer + cover, Epoch 1 (3/3) + L1 anchor
        # ------------------------------------------------------------------
        print(f"[4/8] Peg-in 8 PilotUSD notes, Bob subaddress, Epoch 1 transfer + cover (3/3 quorum) + L1 anchor...")
        alice_pegin = 100 * 100_000_000
        for idx in range(8):
            w_port, w_hdrs = (alice_port, alice_hdrs) if idx == 3 else (bob_port, bob_hdrs)
            amt = alice_pegin if idx == 3 else (12 + idx) * 100_000_000
            st, txt, _ = http_request(
                f"http://127.0.0.1:{w_port}/wallet/pegin-payload",
                method="POST",
                body=json.dumps({"asset_id": prop_id, "amount": amt, "memo": f"pilot-pegin-{idx}"}).encode(),
                headers=w_hdrs,
            )
            check(st == 200, f"pegin-payload {idx} failed ({st}): {txt}")
            st, txt, _ = http_request(
                f"http://127.0.0.1:{pool_port}/v2/pegin",
                method="POST",
                body=txt.encode(),
                headers=pool_hdrs,
            )
            check(st == 200, f"v2/pegin {idx} failed ({st}): {txt}")

        def wallet_sync(w_port: int, w_hdrs: dict[str, str]) -> dict:
            st, txt, _ = http_request(
                f"http://127.0.0.1:{w_port}/wallet/sync", method="POST", body=b"{}", headers=w_hdrs
            )
            check(st == 200, f"wallet/sync failed ({st}): {txt}")
            return json.loads(txt)

        a_sync0 = wallet_sync(alice_port, alice_hdrs)
        b_sync0 = wallet_sync(bob_port, bob_hdrs)
        check(a_sync0["balances"][str(prop_id)] == alice_pegin, f"alice initial sync mismatch: {a_sync0}")
        bob_initial = b_sync0["balances"][str(prop_id)]

        # Bob derives unlinkable subaddress (account=1, index=0)
        st, txt, _ = http_request(
            f"http://127.0.0.1:{bob_port}/wallet/subaddress",
            method="POST",
            body=json.dumps({"account": 1, "index": 0}).encode(),
            headers=bob_hdrs,
        )
        check(st == 200, f"wallet/subaddress failed ({st}): {txt}")
        bob_sub = json.loads(txt)
        check(bob_sub["spend_pk"] != bob_addr["spend_pk"], "subaddress must differ from primary address")

        # Alice sends 35.0 PilotUSD to Bob's unified subaddress + emits cover traffic
        pay1 = 35 * 100_000_000
        st, txt, _ = http_request(
            f"http://127.0.0.1:{alice_port}/wallet/send",
            method="POST",
            body=json.dumps({
                "address": bob_sub["address"],
                "asset_id": prop_id,
                "amount": pay1,
                "memo": "pilot-epoch1-subaddr",
                "batched": True,
            }).encode(),
            headers=alice_hdrs,
        )
        check(st == 200, f"epoch 1 send failed ({st}): {txt}")

        st, txt, _ = http_request(
            f"http://127.0.0.1:{bob_port}/wallet/cover",
            method="POST",
            body=json.dumps({"asset_id": prop_id}).encode(),
            headers=bob_hdrs,
        )
        check(st == 200, f"wallet/cover failed ({st}): {txt}")

        st, txt, _ = http_request(
            f"http://127.0.0.1:{pool_port}/v2/epoch/flush", method="POST", body=b"{}", headers=pool_hdrs
        )
        check(st == 200, f"epoch 1 flush failed ({st}): {txt}")
        ep1 = json.loads(txt)
        check(ep1["epoch"] == 1 and ep1["attestation_count"] == 3, f"expected epoch 1 with 3/3 attestations: {ep1}")

        st, txt, _ = http_request(f"http://127.0.0.1:{pool_port}/v2/checkpoint")
        check(st == 200, f"checkpoint 1 fetch failed: {txt}")
        cp1 = json.loads(txt)
        verify_msc1_checkpoint(
            cp1,
            pool_id_hex,
            expected_epoch=1,
            expected_state_root=ep1["state_root"],
            expected_opreturn_hex=ep1["opreturn_hex"],
            expected_operators={"op1", "op2", "op3"},
        )
        cp1_hex = cp1["opreturn_hex"]
        anchor1_txid, iss_utxo = anchor_opreturn_offline(
            node_url, node_auth, iss_utxo, issuer["wif"], issuer["p2pkh_address"], cp1_hex, miner["p2pkh_address"]
        )
        print(f"      Epoch 1 (3/3 quorum) anchored on-chain: txid={anchor1_txid}")

        a_sync1 = wallet_sync(alice_port, alice_hdrs)
        b_sync1 = wallet_sync(bob_port, bob_hdrs)
        check(a_sync1["balances"][str(prop_id)] == alice_pegin - pay1, f"epoch 1 alice balance: {a_sync1}")
        check(b_sync1["balances"][str(prop_id)] == bob_initial + pay1, f"epoch 1 bob balance: {b_sync1}")

        # ------------------------------------------------------------------
        # Stage 5: Fault Drill 1 — 1-of-3 operator outage (`op3` killed -> 2/3 quorum succeeds!)
        # ------------------------------------------------------------------
        print("[5/8] Fault Drill 1: killing op3 -> verifying 2-of-3 quorum failover on Epoch 2...")
        stop_proc(op_procs[2])
        op_procs[2] = None

        pay2 = 15 * 100_000_000
        st, txt, _ = http_request(
            f"http://127.0.0.1:{alice_port}/wallet/send",
            method="POST",
            body=json.dumps({
                "address": bob_sub["address"],
                "asset_id": prop_id,
                "amount": pay2,
                "memo": "pilot-epoch2-degraded-2of3",
                "batched": True,
            }).encode(),
            headers=alice_hdrs,
        )
        check(st == 200, f"epoch 2 send failed ({st}): {txt}")

        st, txt, _ = http_request(
            f"http://127.0.0.1:{pool_port}/v2/epoch/flush", method="POST", body=b"{}", headers=pool_hdrs
        )
        check(st == 200, f"epoch 2 degraded flush failed ({st}): {txt}")
        ep2 = json.loads(txt)
        check(ep2["epoch"] == 2 and ep2["attestation_count"] == 2, f"expected epoch 2 with 2/3 attestations: {ep2}")
        st_cp2_pre, txt_cp2_pre, _ = http_request(f"http://127.0.0.1:{pool_port}/v2/checkpoint")
        check(st_cp2_pre == 200, f"checkpoint 2 fetch failed: {txt_cp2_pre}")
        cp2_pre = json.loads(txt_cp2_pre)
        verify_msc1_checkpoint(
            cp2_pre,
            pool_id_hex,
            expected_epoch=2,
            expected_state_root=ep2["state_root"],
            expected_opreturn_hex=ep2["opreturn_hex"],
            expected_operators={"op1", "op2"},
        )
        a_sync2 = wallet_sync(alice_port, alice_hdrs)
        b_sync2 = wallet_sync(bob_port, bob_hdrs)
        check(a_sync2["balances"][str(prop_id)] == alice_pegin - pay1 - pay2, f"epoch 2 alice balance: {a_sync2}")
        check(b_sync2["balances"][str(prop_id)] == bob_initial + pay1 + pay2, f"epoch 2 bob balance: {b_sync2}")
        print("      Epoch 2 flushed cleanly under 1-of-3 operator outage (2/3 attestations)!")

        # ------------------------------------------------------------------
        # Stage 6: Fault Drill 2 — Quorum loss fail-closed (`op2` killed too -> 1/3 refuses!)
        # ------------------------------------------------------------------
        print("[6/8] Fault Drill 2: killing op2 (1/3 left) -> verifying pool FAILS CLOSED atomically...")
        stop_proc(op_procs[1])
        op_procs[1] = None

        pre_quorum_loss = wait_for_http_json(f"http://127.0.0.1:{pool_port}/v2/status")
        pay3 = 10 * 100_000_000
        st, txt, _ = http_request(
            f"http://127.0.0.1:{alice_port}/wallet/send",
            method="POST",
            body=json.dumps({
                "spend_pk": bob_addr["spend_pk"],
                "x25519_pk": bob_addr["x25519_pk"],
                "mlkem768_ek": bob_addr["mlkem768_ek"],
                "asset_id": prop_id,
                "amount": pay3,
                "memo": "pilot-epoch3-post-recovery",
                "batched": True,
            }).encode(),
            headers=alice_hdrs,
        )
        check(st == 200, f"epoch 3 pre-recovery send queue failed ({st}): {txt}")

        st_fail, txt_fail, _ = http_request(
            f"http://127.0.0.1:{pool_port}/v2/epoch/flush", method="POST", body=b"{}", headers=pool_hdrs
        )
        check(
            st_fail == 503 and "quorum" in txt_fail.lower(),
            f"pool MUST fail closed with HTTP 503 quorum error when 1/3 operators up, got HTTP {st_fail}: {txt_fail}",
        )
        st_status = wait_for_http_json(f"http://127.0.0.1:{pool_port}/v2/status")
        check(
            st_status["epoch"] == 2
            and st_status["note_count"] == pre_quorum_loss["note_count"]
            and st_status["nullifier_count"] == pre_quorum_loss["nullifier_count"]
            and st_status["state_root"] == pre_quorum_loss["state_root"]
            and st_status["pending_epoch_txs"] == 1,
            f"quorum failure mutated pool state instead of failing closed atomically: pre={pre_quorum_loss} post={st_status}",
        )
        print(f"      Pool failed closed atomically (HTTP {st_fail}, epoch=2, state_root unchanged, pending_tx=1)!")

        # ------------------------------------------------------------------
        # Stage 7: Fault Drill 3 — Operator recovery + Pool WAL crash-recovery
        # ------------------------------------------------------------------
        print("[7/8] Fault Drill 3: restarting op2 & op3 + crashing & restarting pool from WAL...")
        op_procs[1] = start_operator(1)
        op_procs[2] = start_operator(2)

        pre_crash_status = wait_for_http_json(f"http://127.0.0.1:{pool_port}/v2/status")
        stop_proc(pool_proc)
        pool_proc = start_pool()
        post_crash_status = wait_for_http_json(f"http://127.0.0.1:{pool_port}/v2/status")
        check(
            post_crash_status["note_count"] == pre_crash_status["note_count"]
            and post_crash_status["nullifier_count"] == pre_crash_status["nullifier_count"]
            and post_crash_status["epoch"] == pre_crash_status["epoch"] == 2
            and post_crash_status["state_root"] == pre_crash_status["state_root"],
            f"WAL recovery mismatch: pre={pre_crash_status} post={post_crash_status}",
        )
        st_cp2, txt_cp2, _ = http_request(f"http://127.0.0.1:{pool_port}/v2/checkpoint")
        check(st_cp2 == 200, f"checkpoint 2 missing after WAL restart ({st_cp2}): {txt_cp2}")
        cp2_recovered = json.loads(txt_cp2)
        check(
            cp2_recovered == cp2_pre,
            f"recovered Epoch 2 checkpoint diverged from pre-crash checkpoint: pre={cp2_pre} post={cp2_recovered}",
        )

        # Restart Alice's encrypted MCW1 wallet to clear optimistic pending-spend state from
        # the dropped pre-crash epoch queue, re-sync from the WAL-recovered pool, and submit Epoch 3!
        stop_proc(alice_proc)
        alice_proc = start_wallet("alice", alice_port, alice_tok)
        alice_addr_reloaded = wait_for_http_json(
            f"http://127.0.0.1:{alice_port}/wallet/address", headers=alice_hdrs, proc=alice_proc
        )
        check(
            alice_addr_reloaded["spend_pk"] == alice_addr["spend_pk"]
            and alice_addr_reloaded["mlkem768_ek"] == alice_addr["mlkem768_ek"],
            "MCW1 encrypted wallet reload changed Alice's keys",
        )
        a_sync_recovered = wallet_sync(alice_port, alice_hdrs)
        check(
            a_sync_recovered["balances"][str(prop_id)] == alice_pegin - pay1 - pay2,
            f"Alice balance after MCW1+WAL recovery mismatch: {a_sync_recovered}",
        )
        st, txt, _ = http_request(
            f"http://127.0.0.1:{alice_port}/wallet/send",
            method="POST",
            body=json.dumps({
                "spend_pk": bob_addr["spend_pk"],
                "x25519_pk": bob_addr["x25519_pk"],
                "mlkem768_ek": bob_addr["mlkem768_ek"],
                "asset_id": prop_id,
                "amount": pay3,
                "memo": "pilot-epoch3-recovered",
                "batched": True,
            }).encode(),
            headers=alice_hdrs,
        )
        check(st == 200, f"post-WAL send failed ({st}): {txt}")

        st, txt, _ = http_request(
            f"http://127.0.0.1:{pool_port}/v2/epoch/flush", method="POST", body=b"{}", headers=pool_hdrs
        )
        check(st == 200, f"epoch 3 recovered flush failed ({st}): {txt}")
        ep3 = json.loads(txt)
        check(ep3["epoch"] == 3 and ep3["attestation_count"] == 3, f"expected epoch 3 with 3/3 attestations: {ep3}")

        st, txt, _ = http_request(f"http://127.0.0.1:{pool_port}/v2/checkpoint")
        check(st == 200, f"checkpoint 3 fetch failed: {txt}")
        cp3 = json.loads(txt)
        verify_msc1_checkpoint(
            cp3,
            pool_id_hex,
            expected_epoch=3,
            expected_state_root=ep3["state_root"],
            expected_opreturn_hex=ep3["opreturn_hex"],
            expected_operators={"op1", "op2", "op3"},
        )
        cp3_hex = cp3["opreturn_hex"]
        check(cp3_hex != cp1_hex and cp3_hex != cp2_pre["opreturn_hex"], f"duplicate checkpoint 3: {cp3_hex}")
        anchor3_txid, iss_utxo = anchor_opreturn_offline(
            node_url, node_auth, iss_utxo, issuer["wif"], issuer["p2pkh_address"], cp3_hex, miner["p2pkh_address"]
        )

        a_sync3 = wallet_sync(alice_port, alice_hdrs)
        b_sync3 = wallet_sync(bob_port, bob_hdrs)
        check(a_sync3["balances"][str(prop_id)] == alice_pegin - pay1 - pay2 - pay3, f"epoch 3 alice balance: {a_sync3}")
        check(b_sync3["balances"][str(prop_id)] == bob_initial + pay1 + pay2 + pay3, f"epoch 3 bob balance: {b_sync3}")
        print(f"      WAL recovery + 3/3 operator restoration succeeded; Epoch 3 anchored: txid={anchor3_txid}")

        # ------------------------------------------------------------------
        # Stage 8: Compliance Audit Key + Subaddress Breakdown + L1 Supply Reconciliation
        # ------------------------------------------------------------------
        print("[8/8] Verifying selective-disclosure audit key, subaddress totals, and L1 issuer report...")
        audit_bob = wait_for_http_json(f"http://127.0.0.1:{bob_port}/wallet/audit-key", headers=bob_hdrs)
        check(
            audit_bob.get("spend_pk") == bob_addr["spend_pk"]
            and len(audit_bob.get("x25519_sk", "")) == 64
            and len(audit_bob.get("mlkem768_dk", "")) == 4800
            and len(audit_bob.get("subaddress_view_sk", "")) == 64
            and len(audit_bob.get("subaddress_view_prf_key", "")) == 64,
            f"unexpected audit-key shape: keys={sorted(audit_bob.keys())}",
        )
        subs_bob = wait_for_http_json(f"http://127.0.0.1:{bob_port}/wallet/subaddresses", headers=bob_hdrs)
        issued_addrs = [entry["address"] for entry in subs_bob.get("issued_subaddresses", [])]
        check(bob_sub["address"] in issued_addrs, f"missing Bob subaddress in issued list: {subs_bob}")
        check(
            subs_bob["account_balances"]["1"][str(prop_id)] == pay1 + pay2,
            f"subaddress account 1 balance mismatch (expected {pay1 + pay2}): {subs_bob}",
        )
        check(
            subs_bob["total_balances"][str(prop_id)] == bob_initial + pay1 + pay2 + pay3,
            f"total Bob balance mismatch: {subs_bob}",
        )

        report_final = run_json_cli([
            str(bins["issuer"]), "report",
            "--proxy", f"127.0.0.1:{proxy_port}",
            "--api-key", ro_key,
            "--property", str(prop_id),
            "--auditor-view-key", "pilot-auditor-bob-v1",
        ])
        check(
            report_final["property_id"] == prop_id
            and report_final["auditor_view_key_id"] == "pilot-auditor-bob-v1"
            and report_final["property"]["result"]["totaltokens"] == "500.00000000"
            and len(report_final["balances"]["result"]) == 1,
            f"unexpected final L1 issuer report: {report_final}",
        )

        print("\nALL 8 ISSUER + MULTI-OPERATOR SHIELDED PILOT & FAULT-INJECTION STAGES PASSED!")
        return 0
    except Exception:
        for name, p in log_paths.items():
            if p.is_file():
                tail = p.read_text(encoding="utf-8", errors="replace").splitlines()[-20:]
                if tail:
                    print(f"--- {name} log tail ---", file=sys.stderr)
                    print("\n".join(tail), file=sys.stderr)
        raise
    finally:
        for p in reversed(procs):
            stop_proc(p)
        for fh in log_handles:
            try:
                fh.close()
            except OSError:
                pass
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
