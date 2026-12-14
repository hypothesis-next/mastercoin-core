#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Parity, security, and live multi-worker E2E tests for qsb_grinder.cu, qsb_gpu_runner.py, and fleet serve."""

import hashlib
import json
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

QSB_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(QSB_DIR))

import qsb_cloud_gpu as qcg  # noqa: E402
import qsb_gpu_runner as qgr  # noqa: E402
import qsb_signet_grind as qsg  # noqa: E402


def _make_valid_der_sig(seed_int: int, hashtype: int = 1) -> str:
    """Builds a canonical minimal BIP 66 low-S DER sig whose r is an on-curve secp256k1 x-coord."""
    r = seed_int
    while True:
        y_sq = (pow(r, 3, qsg.SECP_P) + 7) % qsg.SECP_P
        y = pow(y_sq, (qsg.SECP_P + 1) // 4, qsg.SECP_P)
        if (y * y) % qsg.SECP_P == y_sq and 1 <= r < qsg.SECP_N:
            break
        r += 1
    s = (seed_int * 7 + 13) % (qsg.SECP_N // 2)
    if s == 0:
        s = 1

    def enc_int(v: int) -> bytes:
        raw = v.to_bytes((v.bit_length() + 7) // 8, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
        return bytes([0x02, len(raw)]) + raw

    rb = enc_int(r)
    sb = enc_int(s)
    der = bytes([0x30, len(rb) + len(sb)]) + rb + sb + bytes([hashtype])
    assert qsg.parse_minimal_der_with_hashtype(der) is not None
    return der.hex()


def make_synthetic_config_a_bundle(*, qsb_dest: bool = False, hash_mode: str = "sha256") -> dict:
    """Builds a realistic ~9.8 KB Config A public-only grind bundle with 300 distinct 9-byte dummies."""
    pin_sig = _make_valid_der_sig(0x11112222333344445555666677778888)
    sig_r1 = _make_valid_der_sig(0x22223333444455556666777788889999)
    sig_r2 = _make_valid_der_sig(0x3333444455556666777788889999AAAA)

    r1_dummies = [
        hashlib.sha256(f"r1-dummy-{i}".encode()).digest()[:9].hex()
        for i in range(150)
    ]
    r2_dummies = [
        hashlib.sha256(f"r2-dummy-{i}".encode()).digest()[:9].hex()
        for i in range(150)
    ]

    # Assemble realistic bare scriptPubKey containing pin_sig, sig_r1, sig_r2, and all 300 dummies
    # plus ~6 KB of padding pushes so the total script matches real ~9.78 KB Config A size!
    script = bytearray()
    script.extend(qsg.push_data_bytes(bytes.fromhex(pin_sig)))
    script.append(0x75)  # OP_DROP
    script.extend(qsg.push_data_bytes(bytes.fromhex(sig_r1)))
    script.append(0x75)
    for d in r1_dummies:
        script.extend(qsg.push_data_bytes(bytes.fromhex(d)))
        script.extend(b"\x14" + hashlib.sha256(bytes.fromhex(d)).digest()[:20])  # 20B pubkey hash filler
    script.extend(qsg.push_data_bytes(bytes.fromhex(sig_r2)))
    script.append(0x75)
    for d in r2_dummies:
        script.extend(qsg.push_data_bytes(bytes.fromhex(d)))
        script.extend(b"\x14" + hashlib.sha256(bytes.fromhex(d)).digest()[:20])
    script.append(0x51)  # OP_TRUE

    full_script = bytes(script)
    # Output: either standard P2WPKH (31 bytes) or ~9.8 KB QSB->QSB bare output!
    if qsb_dest:
        out_spk = full_script
    else:
        out_spk = b"\x00\x14" + bytes.fromhex("11" * 20)
    serialized_output = struct.pack("<q", 119000) + qsg.encode_varint(len(out_spk)) + out_spk

    # vin[0] helper (41 bytes: 32B txid + 4B vout + 1B scriptSigLen=0 + 4B seq)
    txin0_preimage = bytes.fromhex("bb" * 32) + struct.pack("<I", 1) + b"\x00" + struct.pack("<I", 0xFFFFFFFE)
    # vin[1] QSB outpoint prefix (36 bytes: 32B txid + 4B vout)
    txin1_prefix = bytes.fromhex("aa" * 32) + struct.pack("<I", 0)

    return {
        "tx_version": 2,
        "input_count": 2,
        "vout_count": 1,
        "qsb_input_index": 1,
        "funding_txid": "a" * 64,
        "funding_vout": 0,
        "funding_value_sat": 100000,
        "helper_txid": "b" * 64,
        "helper_vout": 1,
        "helper_value_sat": 50000,
        "dest_address": "qst1exampledestination" if qsb_dest else "tb1qexampledestination",
        "dest_is_qsb": qsb_dest,
        "output_value_sat": 119000,
        "fee_sat": 31000,
        "n": 150,
        "t1_signed": 8,
        "t1_bonus": 1,
        "t2_signed": 7,
        "t2_bonus": 2,
        "hash_mode": hash_mode,
        "pin_sig": pin_sig,
        "sig_r1": sig_r1,
        "sig_r2": sig_r2,
        "round1_dummy_sigs": r1_dummies,
        "round2_dummy_sigs": r2_dummies,
        "full_script_hex": full_script.hex(),
        "txin0_preimage_hex": txin0_preimage.hex(),
        "helpers_preimage_hex": txin0_preimage.hex(),
        "txin1_prefix_hex": txin1_prefix.hex(),
        "qsb_outpoint_prefix_hex": txin1_prefix.hex(),
        "serialized_output_hex": serialized_output.hex(),
        "serialized_outputs_hex": serialized_output.hex(),
        "contains_preimages": False,
    }


def _parse_kv_output(stdout: str) -> dict:
    out = {}
    for line in stdout.strip().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


class TestQsbGrinderAndFleet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmpdir = tempfile.TemporaryDirectory(prefix="qsb_grinder_test_")
        cls.td = Path(cls._tmpdir.name)
        compiler = shutil.which("g++") or shutil.which("clang++")
        if not compiler:
            raise RuntimeError("C++17 compiler required for qsb_grinder parity tests")
        cls.bin_path = cls.td / "qsb_grinder_cpu"
        # Build with strict -Wall -Wextra -Werror so warnings fail the test!
        subprocess.run(
            [
                compiler, "-O3", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                "-pthread", "-x", "c++", str(qgr.GRINDER_SRC), "-o", str(cls.bin_path),
            ],
            check=True,
        )

    @classmethod
    def tearDownClass(cls):
        cls._tmpdir.cleanup()

    def test_01_selftest_and_ensure_grinder_binary(self):
        out = subprocess.check_output([str(self.bin_path), "--selftest"], text=True).strip()
        self.assertIn("SELFTEST PASS", out)

        bin_p, backend, _ = qgr.ensure_grinder_binary(backend="cpu", cache_dir=self.td / "cache")
        self.assertEqual(backend, "cpu")
        self.assertTrue(bin_p.exists())
        out2 = subprocess.check_output([str(bin_p), "--selftest"], text=True).strip()
        self.assertIn("SELFTEST PASS", out2)

    def test_02_exact_parity_pinning_classical_qsb_and_ripemd160(self):
        for qsb_dest, hash_mode in [(False, "sha256"), (True, "sha256"), (False, "ripemd160")]:
            bundle = make_synthetic_config_a_bundle(qsb_dest=qsb_dest, hash_mode=hash_mode)
            job_path = self.td / f"pin_{qsb_dest}_{hash_mode}.job"
            qgr.write_solver_job(bundle, "pinning", job_path)

            full_script = bytes.fromhex(bundle["full_script_hex"])
            pin_sig = bytes.fromhex(bundle["pin_sig"])
            pin_sc = qsg.find_and_delete(full_script, pin_sig)

            for seq, lt in [(0x80000000, 500_000_000), (0x80001234, 1_499_999_999), (0xFFFFFFFE, 12345)]:
                out = subprocess.check_output(
                    [str(self.bin_path), "--job", str(job_path), "--eval-pinning", str(seq), str(lt)],
                    text=True,
                )
                kv = _parse_kv_output(out)
                py_sh = qsg.compute_legacy_sighash_all(bundle, pin_sc, seq, lt)
                self.assertEqual(kv["sighash"], py_sh.hex(), f"sighash mismatch ({qsb_dest}, {hash_mode})")

                py_recs = {recid: pk for recid, pk in qsg.recover_pubkeys(py_sh, pin_sig)}
                for recid in (0, 1):
                    self.assertEqual(kv[f"recid{recid}_pubkey"], py_recs[recid].hex())
                    py_ph = qsg.puzzle_hash(py_recs[recid], hash_mode)
                    self.assertEqual(kv[f"recid{recid}_hash"], py_ph.hex())
                    self.assertEqual(
                        int(kv[f"recid{recid}_der_valid"]),
                        int(qsg.is_valid_der_low_s_puzzle(py_ph)),
                    )

    def test_03_exact_parity_round1_and_round2_midstate_slicing(self):
        bundle = make_synthetic_config_a_bundle(qsb_dest=True, hash_mode="sha256")
        full_script = bytes.fromhex(bundle["full_script_hex"])
        seq, lt = 0x80000042, 654_321_000

        test_sets = [
            [0, 1, 2, 3, 4, 5, 6, 7, 8],
            [0, 15, 33, 60, 99, 120, 140, 148, 149],
            [141, 142, 143, 144, 145, 146, 147, 148, 149],
            [5, 22, 44, 77, 88, 101, 112, 130, 139],
        ]

        for stage, sig_key, dummy_key in [
            ("round1", "sig_r1", "round1_dummy_sigs"),
            ("round2", "sig_r2", "round2_dummy_sigs"),
        ]:
            job_path = self.td / f"{stage}.job"
            qgr.write_solver_job(bundle, stage, job_path, fixed_sequence=seq, fixed_locktime=lt)
            sig_r = bytes.fromhex(bundle[sig_key])
            dummies = bundle[dummy_key]

            for idxs in test_sets:
                csv_idxs = ",".join(str(x) for x in idxs)
                out = subprocess.check_output(
                    [str(self.bin_path), "--job", str(job_path), "--eval-round", csv_idxs],
                    text=True,
                )
                kv = _parse_kv_output(out)

                sc = qsg.find_and_delete(full_script, sig_r)
                for idx in idxs:
                    sc = qsg.find_and_delete(sc, bytes.fromhex(dummies[idx]))
                py_sh = qsg.compute_legacy_sighash_all(bundle, sc, seq, lt)
                self.assertEqual(kv["sighash"], py_sh.hex(), f"{stage} sighash mismatch for {idxs}")

                py_recs = {recid: pk for recid, pk in qsg.recover_pubkeys(py_sh, sig_r)}
                for recid in (0, 1):
                    self.assertEqual(kv[f"recid{recid}_pubkey"], py_recs[recid].hex())
                    py_ph = qsg.puzzle_hash(py_recs[recid], "sha256")
                    self.assertEqual(kv[f"recid{recid}_hash"], py_ph.hex())

    def test_04_standalone_runner_completes_all_3_stages_and_exports_qt_solution(self):
        bundle = make_synthetic_config_a_bundle(qsb_dest=False, hash_mode="sha256")
        ckpt_path = self.td / "standalone_ckpt.json"
        sol_path = self.td / "standalone_solution.json"

        # --test-prefix-bytes 1 (1/256 hit rate) finishes all 3 stages in < 0.2s on CPU
        # while exercising the exact real compiled solver, midstate, EC recovery, and verification!
        summary = qgr.run_standalone(
            bundle,
            ckpt_path,
            solution_out=sol_path,
            backend="cpu",
            worker_name="ci-cpu",
            threads=2,
            pinning_chunk=2048,
            round_chunk=64,
            test_prefix_bytes=1,
            max_chunks=20,
        )
        self.assertTrue(summary["ready_to_assemble"], summary)
        self.assertTrue(sol_path.exists())
        sol = json.loads(sol_path.read_text(encoding="utf-8"))
        self.assertEqual(sol["schema"], qcg.SOLUTION_SCHEMA)
        self.assertGreaterEqual(sol["sequence"], 0x80000000)
        self.assertLess(sol["sequence"], 0xFFFFFFFF)
        self.assertGreaterEqual(sol["locktime"], 500_000_000)
        self.assertLess(sol["locktime"], 1_500_000_000)
        self.assertEqual(len(set(sol["round1_indices"])), 9)
        self.assertEqual(len(set(sol["round2_indices"])), 9)

        # Secret-bearing bundle must be refused before running
        poisoned = dict(bundle)
        poisoned["hors_preimages"] = ["deadbeef"]
        with self.assertRaises(ValueError):
            qgr.write_solver_job(poisoned, "pinning", self.td / "bad.job")

    def test_05_fleet_coordinator_auth_reclaim_heartbeat_and_live_two_worker_e2e(self):
        bundle = make_synthetic_config_a_bundle(qsb_dest=False, hash_mode="sha256")
        token = secrets.token_hex(24)

        # Part A: Security, lease expiry reclamation, heartbeat stop, and fake-hit rejection
        coord_a = qcg.FleetCoordinator(
            bundle,
            self.td / "coord_a_ckpt.json",
            token=token,
            solution_out=self.td / "coord_a_sol.json",
            lease_secs=0.2,
            pinning_chunk=500,
            round_chunk=20,
            verify_hits=True,
            test_prefix_bytes=1,
        )
        srv_a = qcg.create_fleet_server(coord_a, bind="127.0.0.1", port=0, quiet=True)
        port_a = srv_a.server_address[1]
        base_a = f"http://127.0.0.1:{port_a}"
        t_a = threading.Thread(target=srv_a.serve_forever, daemon=True)
        t_a.start()
        try:
            # 1. Unauthorized -> 401
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"{base_a}/v1/status", timeout=5)
            self.assertEqual(ctx.exception.code, 401)

            # 2. Oversized body -> 413
            big_req = urllib.request.Request(
                f"{base_a}/v1/lease",
                data=b"{" + b" " * (qcg.MAX_COORDINATOR_BODY_BYTES + 100) + b"}",
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(big_req, timeout=5)
            self.assertEqual(ctx.exception.code, 413)

            # 3. Lease reclamation after worker-1 disconnects/expires
            l1 = qgr._http_json(f"{base_a}/v1/lease", token=token, method="POST", payload={"worker": "dead-colab"})
            self.assertEqual((l1["stage"], l1["start"], l1["end"]), ("pinning", 0, 500))
            time.sleep(0.25)
            l2 = qgr._http_json(f"{base_a}/v1/lease", token=token, method="POST", payload={"worker": "healthy-pc"})
            self.assertEqual((l2["stage"], l2["start"], l2["end"]), ("pinning", 0, 500))
            self.assertEqual(l2["reclaimed_from"], "dead-colab")

            # 4. Fake hit (strict verification mode with invalid payload) -> HTTP 400
            with self.assertRaises(RuntimeError) as rctx:
                qgr._http_json(
                    f"{base_a}/v1/hit",
                    token=token,
                    method="POST",
                    payload={"stage": "pinning", "sequence": 1, "locktime": 2, "worker": "bad", "privkey": "leak"},
                )
            self.assertIn("400", str(rctx.exception))
        finally:
            srv_a.shutdown()
            srv_a.server_close()
            t_a.join(timeout=2)

        # Part B: Full live E2E with TWO concurrent real worker threads racing through all 3 stages!
        ckpt_b = self.td / "coord_b_ckpt.json"
        sol_b = self.td / "coord_b_sol.json"
        coord_b = qcg.FleetCoordinator(
            bundle,
            ckpt_b,
            token=token,
            solution_out=sol_b,
            lease_secs=30.0,
            pinning_chunk=1024,
            round_chunk=32,
            verify_hits=True,
            test_prefix_bytes=1,
        )
        srv_b = qcg.create_fleet_server(coord_b, bind="127.0.0.1", port=0, quiet=True)
        port_b = srv_b.server_address[1]
        base_b = f"http://127.0.0.1:{port_b}"
        t_b = threading.Thread(target=srv_b.serve_forever, daemon=True)
        t_b.start()
        results = {}
        errors = []
        try:
            def _run_w(name: str):
                try:
                    results[name] = qgr.run_fleet_worker(
                        base_b,
                        token,
                        worker_name=name,
                        backend="cpu",
                        threads=1,
                        heartbeat_secs=0.2,
                        test_prefix_bytes=1,
                        max_leases=30,
                    )
                except Exception as exc:
                    errors.append((name, exc))

            w1 = threading.Thread(target=_run_w, args=("worker-rtx4090",))
            w2 = threading.Thread(target=_run_w, args=("worker-colab",))
            w1.start()
            w2.start()
            w1.join(timeout=30)
            w2.join(timeout=30)
            self.assertEqual(errors, [], f"worker errors: {errors}")
            self.assertTrue(results["worker-rtx4090"]["done"])
            self.assertTrue(results["worker-colab"]["done"])

            st = qgr._http_json(f"{base_b}/v1/status", token=token, method="GET")
            self.assertTrue(st["summary"]["ready_to_assemble"])
            self.assertTrue(st["solution_exported"])
            self.assertTrue(sol_b.exists())
            sol = json.loads(sol_b.read_text(encoding="utf-8"))
            self.assertEqual(sol["schema"], qcg.SOLUTION_SCHEMA)
            self.assertEqual(len(set(sol["round1_indices"])), 9)
            self.assertEqual(len(set(sol["round2_indices"])), 9)
        finally:
            srv_b.shutdown()
            srv_b.server_close()
            t_b.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
