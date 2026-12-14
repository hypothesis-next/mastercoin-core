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

    @staticmethod
    def _make_exact_r_der_sig(r: int, s: int = 1, hashtype: int = 1) -> str:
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

    @classmethod
    def _make_dual_r_bundle(cls, *, hash_mode: str = "sha256", r_values=(2, 4, 6)) -> dict:
        bundle = make_synthetic_config_a_bundle(qsb_dest=False, hash_mode=hash_mode)
        pin_sig = cls._make_exact_r_der_sig(r_values[0], s=1)
        sig_r1 = cls._make_exact_r_der_sig(r_values[1], s=1)
        sig_r2 = cls._make_exact_r_der_sig(r_values[2], s=1)

        script = bytearray()
        script.extend(qsg.push_data_bytes(bytes.fromhex(pin_sig)))
        script.append(0x75)
        script.extend(qsg.push_data_bytes(bytes.fromhex(sig_r1)))
        script.append(0x75)
        for d in bundle["round1_dummy_sigs"]:
            script.extend(qsg.push_data_bytes(bytes.fromhex(d)))
            script.extend(b"\x14" + hashlib.sha256(bytes.fromhex(d)).digest()[:20])
        script.extend(qsg.push_data_bytes(bytes.fromhex(sig_r2)))
        script.append(0x75)
        for d in bundle["round2_dummy_sigs"]:
            script.extend(qsg.push_data_bytes(bytes.fromhex(d)))
            script.extend(b"\x14" + hashlib.sha256(bytes.fromhex(d)).digest()[:20])
        script.append(0x51)

        bundle["pin_sig"] = pin_sig
        bundle["sig_r1"] = sig_r1
        bundle["sig_r2"] = sig_r2
        bundle["full_script_hex"] = bytes(script).hex()
        return bundle

    def test_06_8way_dual_r_and_uncompressed_sha256_and_ripemd160_parity(self):
        # Verify 100% bit-for-bit parity across all 8 candidates (recid 0..3 x 33B/65B)
        # for dual-on-curve r in {2, 4, 6} on both sha256 and ripemd160, pinning + rounds.
        seq, lt = 0x80000777, 777_000_123
        idxs = [0, 11, 27, 45, 78, 99, 121, 144, 149]
        csv_idxs = ",".join(str(x) for x in idxs)

        for hash_mode in ("sha256", "ripemd160"):
            bundle = self._make_dual_r_bundle(hash_mode=hash_mode, r_values=(2, 4, 6))
            full_script = bytes.fromhex(bundle["full_script_hex"])

            pin_job = self.td / f"pin_8way_{hash_mode}.job"
            qgr.write_solver_job(bundle, "pinning", pin_job, allow_uncompressed=True)
            out_pin = subprocess.check_output(
                [str(self.bin_path), "--job", str(pin_job), "--eval-pinning", str(seq), str(lt)],
                text=True,
            )
            kv_pin = _parse_kv_output(out_pin)
            self.assertEqual(kv_pin["has_p2"], "1")
            self.assertEqual(kv_pin["allow_uncompressed"], "1")

            pin_sig = bytes.fromhex(bundle["pin_sig"])
            pin_sc = qsg.find_and_delete(full_script, pin_sig)
            py_pin_sh = qsg.compute_legacy_sighash_all(bundle, pin_sc, seq, lt)
            self.assertEqual(kv_pin["sighash"], py_pin_sh.hex())

            py_pin_all = qgr._recover_stage_pubkeys(py_pin_sh, pin_sig, allow_uncompressed=True)
            self.assertEqual(len(py_pin_all), 8)
            for recid, pk in py_pin_all:
                key_prefix = f"recid{recid}_uncomp" if len(pk) == 65 else f"recid{recid}"
                self.assertEqual(kv_pin[f"{key_prefix}_pubkey"], pk.hex())
                py_ph = qsg.puzzle_hash(pk, hash_mode)
                self.assertEqual(kv_pin[f"{key_prefix}_hash"], py_ph.hex())
                self.assertEqual(
                    int(kv_pin[f"{key_prefix}_der_valid"]),
                    int(qsg.is_valid_der_low_s_puzzle(py_ph)),
                )

            for stage, sig_key, dummy_key in [
                ("round1", "sig_r1", "round1_dummy_sigs"),
                ("round2", "sig_r2", "round2_dummy_sigs"),
            ]:
                r_job = self.td / f"{stage}_8way_{hash_mode}.job"
                qgr.write_solver_job(
                    bundle, stage, r_job, fixed_sequence=seq, fixed_locktime=lt, allow_uncompressed=True
                )
                out_r = subprocess.check_output(
                    [str(self.bin_path), "--job", str(r_job), "--eval-round", csv_idxs],
                    text=True,
                )
                kv_r = _parse_kv_output(out_r)
                self.assertEqual(kv_r["has_p2"], "1")
                self.assertEqual(kv_r["allow_uncompressed"], "1")

                sig_r = bytes.fromhex(bundle[sig_key])
                sc = qsg.find_and_delete(full_script, sig_r)
                for idx in idxs:
                    sc = qsg.find_and_delete(sc, bytes.fromhex(bundle[dummy_key][idx]))
                py_r_sh = qsg.compute_legacy_sighash_all(bundle, sc, seq, lt)
                self.assertEqual(kv_r["sighash"], py_r_sh.hex())

                py_r_all = qgr._recover_stage_pubkeys(py_r_sh, sig_r, allow_uncompressed=True)
                self.assertEqual(len(py_r_all), 8)
                for recid, pk in py_r_all:
                    key_prefix = f"recid{recid}_uncomp" if len(pk) == 65 else f"recid{recid}"
                    self.assertEqual(kv_r[f"{key_prefix}_pubkey"], pk.hex())
                    py_ph = qsg.puzzle_hash(pk, hash_mode)
                    self.assertEqual(kv_r[f"{key_prefix}_hash"], py_ph.hex())

        # Legacy r = 1 (where 1 + N is off-curve) must automatically emit has_p2=0
        legacy_bundle = self._make_dual_r_bundle(hash_mode="sha256", r_values=(1, 3, 1))
        legacy_job = self.td / "legacy_r1.job"
        qgr.write_solver_job(legacy_bundle, "pinning", legacy_job, allow_uncompressed=False)
        out_leg = subprocess.check_output(
            [str(self.bin_path), "--job", str(legacy_job), "--eval-pinning", str(seq), str(lt)],
            text=True,
        )
        kv_leg = _parse_kv_output(out_leg)
        self.assertEqual(kv_leg["has_p2"], "0")
        self.assertEqual(kv_leg["allow_uncompressed"], "0")
        self.assertNotIn("recid2_pubkey", kv_leg)

    def test_07_8way_search_hits_recid23_and_uncompressed65_and_malformed_job_rejection(self):
        # 1. Verify live 8-way range searches discover and verify recid in {2, 3} AND 65B uncompressed hits
        for hash_mode in ("sha256", "ripemd160"):
            bundle = self._make_dual_r_bundle(hash_mode=hash_mode, r_values=(2, 4, 6))
            bundle["allow_uncompressed_key_nonce"] = True
            pin_job = self.td / f"search_8way_{hash_mode}.job"
            qgr.write_solver_job(bundle, "pinning", pin_job)

            saw_recid_23 = False
            saw_uncompressed_65 = False
            cursor = 0
            for _ in range(40):
                res, _ = qgr.run_solver_range(
                    self.bin_path,
                    pin_job,
                    cursor,
                    cursor + 256,
                    threads=2,
                    test_prefix_bytes=1,
                )
                self.assertIsNotNone(res)
                if res["status"] == "HIT":
                    pk_bytes = bytes.fromhex(res["pubkey"])
                    self.assertIn(len(pk_bytes), (33, 65))
                    self.assertIn(res["recid"], (0, 1, 2, 3))
                    if res["recid"] in (2, 3):
                        saw_recid_23 = True
                    if len(pk_bytes) == 65:
                        self.assertEqual(pk_bytes[0], 0x04)
                        saw_uncompressed_65 = True
                    ok_hit, msg = qgr.verify_stage_hit_local(
                        bundle,
                        "pinning",
                        sequence=res["sequence"],
                        locktime=res["locktime"],
                        test_prefix_bytes=1,
                    )
                    self.assertTrue(ok_hit, msg)
                    # Advance past the 32-element EC_BATCH containing this hit
                    hit_off = res["locktime"] - qgr.DEFAULT_LT_MIN
                    cursor = ((hit_off // 32) + 1) * 32
                else:
                    cursor += 256
                if saw_recid_23 and saw_uncompressed_65:
                    break

            self.assertTrue(saw_recid_23, f"expected recid 2/3 hit in 8-way {hash_mode} search")
            self.assertTrue(saw_uncompressed_65, f"expected 65B uncompressed hit in 8-way {hash_mode} search")

        # 2. Full 3-stage standalone E2E with 8-way bundle (allow_uncompressed_key_nonce=True)
        bundle_e2e = self._make_dual_r_bundle(hash_mode="sha256", r_values=(2, 4, 6))
        bundle_e2e["allow_uncompressed_key_nonce"] = True
        ckpt_8 = self.td / "standalone_8way_ckpt.json"
        sol_8 = self.td / "standalone_8way_sol.json"
        summary_8 = qgr.run_standalone(
            bundle_e2e,
            ckpt_8,
            solution_out=sol_8,
            backend="cpu",
            worker_name="ci-8way",
            threads=2,
            pinning_chunk=1024,
            round_chunk=32,
            test_prefix_bytes=1,
            max_chunks=20,
        )
        self.assertTrue(summary_8["ready_to_assemble"], summary_8)
        self.assertTrue(sol_8.exists())

        # 3. Adversarial / malformed job files must fail closed with exit code 2
        good_pin_text = (self.td / "search_8way_sha256.job").read_text(encoding="utf-8")
        good_r1_job = self.td / "good_r1_for_neg.job"
        qgr.write_solver_job(
            bundle_e2e, "round1", good_r1_job, fixed_sequence=0x80000001, fixed_locktime=500_000_001
        )
        good_r1_text = good_r1_job.read_text(encoding="utf-8")

        bad_cases = [
            # has_p2=1 without p2_x_hex / p2_y_hex
            "\n".join(
                ln for ln in good_pin_text.splitlines() if not ln.startswith(("p2_x_hex=", "p2_y_hex="))
            ),
            # off-curve p2_y_hex
            good_pin_text.replace("p2_y_hex=", "p2_y_hex=" + "00" * 31 + "01\n#"),
            # coordinate >= SECP_P ("ff" * 32)
            good_pin_text.replace("p2_x_hex=", "p2_x_hex=" + "ff" * 32 + "\n#"),
            # unknown stage
            good_pin_text.replace("stage=pinning", "stage=bogus"),
            # dummy= lines injected into stage=pinning job
            good_pin_text + "\ndummy=0,10,0\n",
            # out-of-bounds dummy offset in round1
            good_r1_text + "\ndummy=999999,10,150\n",
            # negative dummy offset
            good_r1_text.replace("dummy=", "dummy=-1,10,0\n#", 1),
            # overlapping / unsorted dummy offset
            good_r1_text + "\ndummy=0,10,150\n",
            # duplicate dummy orig_idx (valid ascending byte offset if sc_base padded, or replace last orig_idx)
            "\n".join(
                (ln.rsplit(",", 1)[0] + ",0") if ln.startswith("dummy=") else ln
                for ln in good_r1_text.splitlines()
            ),
        ]
        for idx, bad_txt in enumerate(bad_cases):
            bad_p = self.td / f"bad_case_{idx}.job"
            bad_p.write_text(bad_txt + "\n", encoding="utf-8")
            proc = subprocess.run(
                [str(self.bin_path), "--job", str(bad_p), "--start", "0", "--end", "32"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 2, f"bad_case_{idx} unexpectedly succeeded: {proc.stdout}")

        # Stage-confusion attack: stage=pinning job (with or without dummy= lines) passed to --eval-round
        stage_confusion_job = self.td / "stage_confusion.job"
        stage_confusion_job.write_text(
            good_pin_text + "\n" + "\n".join(f"dummy=999999,10,{i}" for i in range(9)) + "\n",
            encoding="utf-8",
        )
        for bad_eval_cmd in [
            [str(self.bin_path), "--job", str(stage_confusion_job), "--eval-round", "0,1,2,3,4,5,6,7,8"],
            [str(self.bin_path), "--job", str(self.td / "search_8way_sha256.job"), "--eval-round", "0,1,2,3,4,5,6,7,8"],
            [str(self.bin_path), "--job", str(good_r1_job), "--eval-pinning", "2147483648", "500000000"],
        ]:
            proc = subprocess.run(bad_eval_cmd, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 2, f"{bad_eval_cmd} unexpectedly succeeded: {proc.stdout}")

        # Pre-PR #257 prepare bundle (gpu_ec_constants present without allow_uncompressed_key_nonce)
        # must resolve allow_uncompressed to False even on post-PR #257 runners
        pre257_bundle = dict(bundle_e2e)
        pre257_bundle.pop("allow_uncompressed_key_nonce", None)
        pre257_bundle["gpu_ec_constants"] = {"pinning": {"neg_r_inv": "01" * 32}}
        self.assertFalse(qgr._resolve_allow_uncompressed(pre257_bundle, None))
        post257_bundle = dict(pre257_bundle)
        post257_bundle["gpu_ec_constants"] = {
            "pinning": {"neg_r_inv": "01" * 32, "allow_uncompressed_key_nonce": True}
        }
        self.assertTrue(qgr._resolve_allow_uncompressed(post257_bundle, None))


if __name__ == "__main__":
    unittest.main()

