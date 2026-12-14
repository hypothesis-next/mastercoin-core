#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""1-Command Auto-Build, Auto-Run & Auto-Verify GPU Grinder for QSB Config A.

Closes the last-mile glue gap between `grind_bundle.json` (or `QSB1:...`) and
the self-contained dual-target CUDA / C++17 solver (`qsb_grinder.cu`):

  - Standalone mode (`run`):
      Automatically compiles `qsb_grinder.cu` (CUDA if NVIDIA GPU + nvcc are
      available, or multi-threaded CPU fallback), runs Stage 1 (Pinning) ->
      Stage 2 (Round 1) -> Stage 3 (Round 2), cryptographically verifies every
      hit via `qsb_signet_grind.py`, saves atomically to `grind_checkpoint.json`,
      and writes a Mastercoin-Qt compatible `gpu_solution.json`.

  - Live Fleet Worker mode (`worker`):
      Connects to `qsb_cloud_gpu.py fleet serve` over HTTP with Bearer token auth,
      pulls the public-only bundle, dynamically leases non-overlapping chunks,
      heartbeats for instant stage-flip cancellation (the millisecond ANY GPU
      solves Pinning, every other GPU stops Pinning and switches to Round 1 &
      Round 2 in parallel!), and submits verified hits automatically.

Zero private keys or HORS preimages ever touch any GPU, job file, or coordinator.

Credit: QSB designed and led by David Johnston (OmniLayer/Omni-QSB),
implemented by Bernardo, based on Config A from the QSB paper by Avihu Levy,
MIT licence, adopted into mastercoin-core with attribution.
"""

import argparse
import hashlib
import json
import os
import platform
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

QSB_DIR = Path(__file__).resolve().parent
if str(QSB_DIR) not in sys.path:
    sys.path.insert(0, str(QSB_DIR))

import qsb_cloud_gpu as qcg  # noqa: E402
import qsb_signet_grind as qsg  # noqa: E402

GRINDER_SRC = QSB_DIR / "qsb_grinder.cu"
DEFAULT_SEQ_BASE = 0x80000000
DEFAULT_LT_MIN = 500_000_000
DEFAULT_LT_SPAN = 1_000_000_000


def detect_nvidia_gpus() -> List[Dict[str, Any]]:
    """Returns detected NVIDIA GPUs as [{'index': 0, 'name': ..., 'compute_cap': '8.9', 'arch': 'sm_89'}]."""
    smi = shutil.which("nvidia-smi")
    if not smi:
        return []
    try:
        out = subprocess.check_output(
            [smi, "--query-gpu=index,name,compute_cap", "--format=csv,noheader"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
    except Exception:
        return []
    gpus: List[Dict[str, Any]] = []
    for line in out.strip().splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 3:
            continue
        try:
            idx = int(parts[0])
            cap_parts = parts[2].split(".")
            sm = f"sm_{int(cap_parts[0])}{int(cap_parts[1])}"
        except Exception:
            continue
        gpus.append({"index": idx, "name": parts[1], "compute_cap": parts[2], "arch": sm})
    return gpus


def ensure_grinder_binary(
    backend: str = "auto",
    cache_dir: Optional[Path] = None,
    src_path: Path = GRINDER_SRC,
) -> Tuple[Path, str, List[Dict[str, Any]]]:
    """Compiles (or reuses cached) `qsb_grinder` binary.

    Returns `(binary_path, actual_backend, detected_gpus)` where `actual_backend` is
    `"cuda"` or `"cpu"`.
    """
    if not src_path.exists():
        raise FileNotFoundError(f"missing solver source: {src_path}")
    if backend not in ("auto", "cuda", "cpu"):
        raise ValueError(f"invalid backend '{backend}' (expected auto, cuda, or cpu)")

    gpus = detect_nvidia_gpus()
    nvcc = shutil.which("nvcc")
    use_cuda = False
    if backend == "cuda":
        if not nvcc:
            raise RuntimeError("CUDA backend requested, but 'nvcc' was not found on PATH")
        if not gpus:
            raise RuntimeError("CUDA backend requested, but no NVIDIA GPU was detected via nvidia-smi")
        use_cuda = True
    elif backend == "auto" and nvcc and gpus:
        use_cuda = True

    src_hash = hashlib.sha256(src_path.read_bytes()).hexdigest()[:16]
    if cache_dir is None:
        cache_dir = Path(tempfile.gettempdir()) / "mastercoin-qsb-cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    exe_suffix = ".exe" if platform.system() == "Windows" else ""

    if use_cuda:
        arch = gpus[0]["arch"]
        bin_path = cache_dir / f"qsb_grinder_cuda_{arch}_{src_hash}{exe_suffix}"
        if not bin_path.exists():
            tmp_bin = bin_path.with_suffix(".tmp" + exe_suffix)
            cmd = [nvcc, "-O3", "-std=c++17", f"-arch={arch}", str(src_path), "-o", str(tmp_bin)]
            proc = subprocess.run(cmd, capture_output=True, text=True)
            if proc.returncode != 0:
                raise RuntimeError(f"nvcc build failed:\n{proc.stderr.strip()}")
            os.replace(tmp_bin, bin_path)
        return bin_path, "cuda", gpus

    compiler = shutil.which("g++") or shutil.which("clang++")
    if not compiler:
        raise RuntimeError("No C++17 compiler (g++ or clang++) found on PATH to build qsb_grinder")
    bin_path = cache_dir / f"qsb_grinder_cpu_{src_hash}{exe_suffix}"
    if not bin_path.exists():
        tmp_bin = bin_path.with_suffix(".tmp" + exe_suffix)
        cmd = [
            compiler, "-O3", "-std=c++17", "-pthread", "-x", "c++",
            str(src_path), "-o", str(tmp_bin),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(f"{compiler} build failed:\n{proc.stderr.strip()}")
        os.replace(tmp_bin, bin_path)
    return bin_path, "cpu", gpus


def _decompress_pubkey_33(pk33: bytes) -> bytes:
    """Decompresses a valid 33-byte compressed secp256k1 pubkey into 65-byte 0x04 || X || Y."""
    if len(pk33) != 33 or pk33[0] not in (0x02, 0x03):
        raise ValueError("expected 33-byte compressed secp256k1 pubkey")
    x = int.from_bytes(pk33[1:], "big")
    y_sq = (pow(x, 3, qsg.SECP_P) + 7) % qsg.SECP_P
    y = pow(y_sq, (qsg.SECP_P + 1) // 4, qsg.SECP_P)
    if (y * y) % qsg.SECP_P != y_sq:
        raise ValueError("compressed pubkey x is not on secp256k1")
    if (y & 1) != (pk33[0] & 1):
        y = qsg.SECP_P - y
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


_QSG_SUPPORTS_UNCOMPRESSED = "include_uncompressed" in getattr(
    getattr(qsg.recover_pubkeys, "__code__", None), "co_varnames", ()
)


def _resolve_allow_uncompressed(
    bundle: Dict[str, Any], allow_uncompressed: Optional[bool] = None
) -> bool:
    """Resolves whether 65-byte uncompressed key_nonce candidates are active."""
    if allow_uncompressed is not None:
        return bool(allow_uncompressed)
    if "allow_uncompressed_key_nonce" in bundle:
        return bool(bundle["allow_uncompressed_key_nonce"])
    gpu_ec = bundle.get("gpu_ec_constants")
    if isinstance(gpu_ec, dict) and gpu_ec:
        saw_stage_dict = False
        for stage_info in gpu_ec.values():
            if isinstance(stage_info, dict):
                saw_stage_dict = True
                if "allow_uncompressed_key_nonce" in stage_info:
                    return bool(stage_info["allow_uncompressed_key_nonce"])
        if saw_stage_dict:
            return False
    return _QSG_SUPPORTS_UNCOMPRESSED


def _recover_stage_pubkeys(
    sighash_bytes: bytes, der_sig_bytes: bytes, *, allow_uncompressed: bool
) -> List[Tuple[int, bytes]]:
    """Recovers (recid, pubkey_bytes) for recid 0..3, optionally including 65B uncompressed."""
    if not allow_uncompressed:
        return list(qsg.recover_pubkeys(sighash_bytes, der_sig_bytes))
    if _QSG_SUPPORTS_UNCOMPRESSED:
        return list(qsg.recover_pubkeys(sighash_bytes, der_sig_bytes, include_uncompressed=True))
    out: List[Tuple[int, bytes]] = []
    for recid, pk33 in qsg.recover_pubkeys(sighash_bytes, der_sig_bytes):
        out.append((recid, pk33))
        out.append((recid, _decompress_pubkey_33(pk33)))
    return out


def _compute_stage_ec_params(
    der_sig_hex: str,
) -> Tuple[str, str, str, bool, Optional[str], Optional[str]]:
    """Computes (neg_r_inv_hex, p0_x_hex, p0_y_hex, has_p2, p2_x_hex, p2_y_hex) for a fixed stage DER signature."""
    parsed = qsg.parse_minimal_der_with_hashtype(bytes.fromhex(der_sig_hex))
    if parsed is None:
        raise ValueError("invalid DER signature in grind bundle")
    r, s, _ = parsed
    r_inv = pow(r, qsg.SECP_N - 2, qsg.SECP_N)
    neg_r_inv = (-r_inv) % qsg.SECP_N
    u2 = (s * r_inv) % qsg.SECP_N
    y_sq = (pow(r, 3, qsg.SECP_P) + 7) % qsg.SECP_P
    y = pow(y_sq, (qsg.SECP_P + 1) // 4, qsg.SECP_P)
    if (y * y) % qsg.SECP_P != y_sq:
        raise ValueError("DER signature r is not a valid secp256k1 x-coordinate")
    if y & 1:
        y = qsg.SECP_P - y  # recid=0 uses even y
    p0 = qsg._point_mul(u2, (r, y))
    if p0 is None:
        raise ValueError("degenerate EC point P0 = (s*r^-1)*R")

    has_p2 = False
    p2_x_hex: Optional[str] = None
    p2_y_hex: Optional[str] = None
    x_n = r + qsg.SECP_N
    if x_n < qsg.SECP_P:
        yn_sq = (pow(x_n, 3, qsg.SECP_P) + 7) % qsg.SECP_P
        yn = pow(yn_sq, (qsg.SECP_P + 1) // 4, qsg.SECP_P)
        if (yn * yn) % qsg.SECP_P == yn_sq:
            if yn & 1:
                yn = qsg.SECP_P - yn  # recid=2 uses even y at x = r + N
            p2 = qsg._point_mul(u2, (x_n, yn))
            if p2 is not None:
                has_p2 = True
                p2_x_hex = f"{p2[0]:064x}"
                p2_y_hex = f"{p2[1]:064x}"

    return (
        f"{neg_r_inv:064x}",
        f"{p0[0]:064x}",
        f"{p0[1]:064x}",
        has_p2,
        p2_x_hex,
        p2_y_hex,
    )


def _locate_dummy_pushes_opcode_aligned(script: bytes, dummy_hexes: List[str]) -> List[Tuple[int, int, int]]:
    """Finds exact opcode-aligned (offset, push_len, orig_idx) for every dummy sig in `script`."""
    target_map: Dict[bytes, int] = {}
    for idx, dhex in enumerate(dummy_hexes):
        push = qsg.push_data_bytes(bytes.fromhex(dhex))
        if push in target_map:
            raise ValueError(f"duplicate dummy_sig detected at index {idx}")
        target_map[push] = idx

    found: Dict[int, Tuple[int, int]] = {}
    i = 0
    n = len(script)
    while i < n:
        op = script[i]
        step = 1
        if 1 <= op <= 75:
            step = 1 + op
        elif op == 0x4C and i + 1 < n:
            step = 2 + script[i + 1]
        elif op == 0x4D and i + 2 < n:
            step = 3 + int.from_bytes(script[i + 1 : i + 3], "little")
        elif op == 0x4E and i + 4 < n:
            step = 5 + int.from_bytes(script[i + 1 : i + 5], "little")
        chunk = script[i : i + step]
        if chunk in target_map:
            orig_idx = target_map[chunk]
            if orig_idx in found:
                raise ValueError(f"dummy_sig[{orig_idx}] occurs multiple times in scriptCode")
            found[orig_idx] = (i, step)
        i += step

    if len(found) != len(dummy_hexes):
        missing = sorted(set(range(len(dummy_hexes))) - set(found.keys()))
        raise ValueError(f"missing {len(missing)} dummy_sigs in scriptCode (first: {missing[:5]})")

    entries = [(off, plen, idx) for idx, (off, plen) in found.items()]
    entries.sort(key=lambda t: t[0])
    return entries


def _bundle_tx_parts(bundle: Dict[str, Any]) -> Tuple[bytes, bytes, bytes, str]:
    """Returns (tx_ver_and_helpers_and_outpoint, vout_bytes, full_script, hash_mode)."""
    tx_ver = struct.pack("<i", int(bundle.get("tx_version", 2)))
    input_count = int(bundle.get("input_count", 2))
    vout_count = int(bundle.get("vout_count", 1))
    helpers_preimage = bytes.fromhex(bundle.get("helpers_preimage_hex", bundle["txin0_preimage_hex"]))
    qsb_outpoint = bytes.fromhex(bundle.get("qsb_outpoint_prefix_hex", bundle["txin1_prefix_hex"]))
    outputs_bytes = bytes.fromhex(bundle.get("serialized_outputs_hex", bundle["serialized_output_hex"]))
    full_script = bytes.fromhex(bundle["full_script_hex"])
    hash_mode = str(bundle.get("hash_mode", "sha256"))

    tx_prefix_before_sc = tx_ver + qsg.encode_varint(input_count) + helpers_preimage + qsb_outpoint
    vout_bytes = qsg.encode_varint(vout_count) + outputs_bytes
    return tx_prefix_before_sc, vout_bytes, full_script, hash_mode


def write_solver_job(
    bundle: Dict[str, Any],
    stage: str,
    job_path: Path,
    *,
    fixed_sequence: Optional[int] = None,
    fixed_locktime: Optional[int] = None,
    allow_uncompressed: Optional[bool] = None,
) -> Path:
    """Audits `bundle` and writes a compact key=value job file for `qsb_grinder`."""
    ok, errs = qcg.audit_public_bundle(bundle)
    if not ok:
        raise ValueError("; ".join(errs))

    tx_prefix_before_sc, vout_bytes, full_script, hash_mode = _bundle_tx_parts(bundle)
    if hash_mode not in ("sha256", "ripemd160"):
        raise ValueError(f"unsupported hash_mode '{hash_mode}'")

    use_uncomp = _resolve_allow_uncompressed(bundle, allow_uncompressed)
    lines: List[str] = [
        f"stage={stage}",
        f"hash_mode={hash_mode}",
        f"allow_uncompressed={1 if use_uncomp else 0}",
    ]

    if stage == "pinning":
        pin_sig_hex = bundle["pin_sig"]
        neg_r_inv, p0_x, p0_y, has_p2, p2_x, p2_y = _compute_stage_ec_params(pin_sig_hex)
        pin_sc = qsg.find_and_delete(full_script, bytes.fromhex(pin_sig_hex))
        pre_seq = tx_prefix_before_sc + qsg.encode_varint(len(pin_sc)) + pin_sc
        lines.extend([
            f"neg_r_inv_hex={neg_r_inv}",
            f"p0_x_hex={p0_x}",
            f"p0_y_hex={p0_y}",
            f"has_p2={1 if has_p2 else 0}",
        ])
        if has_p2 and p2_x is not None and p2_y is not None:
            lines.extend([
                f"p2_x_hex={p2_x}",
                f"p2_y_hex={p2_y}",
            ])
        lines.extend([
            f"pre_seq_hex={pre_seq.hex()}",
            f"post_seq_pre_lt_hex={vout_bytes.hex()}",
        ])
    elif stage in ("round1", "round2"):
        if fixed_sequence is None or fixed_locktime is None:
            raise ValueError(f"{stage} requires fixed_sequence and fixed_locktime from solved pinning")
        seq = qcg._validate_u32(fixed_sequence, "fixed_sequence")
        lt = qcg._validate_u32(fixed_locktime, "fixed_locktime")
        sig_key = "sig_r1" if stage == "round1" else "sig_r2"
        dummy_key = "round1_dummy_sigs" if stage == "round1" else "round2_dummy_sigs"
        sig_hex = bundle[sig_key]
        neg_r_inv, p0_x, p0_y, has_p2, p2_x, p2_y = _compute_stage_ec_params(sig_hex)

        sc_base = qsg.find_and_delete(full_script, bytes.fromhex(sig_hex))
        dummies = bundle[dummy_key]
        entries = _locate_dummy_pushes_opcode_aligned(sc_base, dummies)
        push_lens = {plen for _, plen, _ in entries}
        if len(push_lens) != 1:
            raise ValueError(f"{dummy_key} push lengths are not uniform: {push_lens}")
        push_len = next(iter(push_lens))
        k_req = int(bundle.get("t1_signed", 8)) + int(bundle.get("t1_bonus", 1))
        if stage == "round2":
            k_req = int(bundle.get("t2_signed", 7)) + int(bundle.get("t2_bonus", 2))
        if k_req != 9:
            raise ValueError(f"qsb_grinder supports Config A k=9 (got k={k_req})")

        len_after_9 = len(sc_base) - 9 * push_len
        round_header = tx_prefix_before_sc + qsg.encode_varint(len_after_9)
        round_suffix = struct.pack("<I", seq) + vout_bytes + struct.pack("<I", lt) + struct.pack("<I", 1)

        lines.extend([
            f"neg_r_inv_hex={neg_r_inv}",
            f"p0_x_hex={p0_x}",
            f"p0_y_hex={p0_y}",
            f"has_p2={1 if has_p2 else 0}",
        ])
        if has_p2 and p2_x is not None and p2_y is not None:
            lines.extend([
                f"p2_x_hex={p2_x}",
                f"p2_y_hex={p2_y}",
            ])
        lines.extend([
            f"round_header_hex={round_header.hex()}",
            f"round_sc_base_hex={sc_base.hex()}",
            f"round_suffix_hex={round_suffix.hex()}",
        ])
        for off, plen, orig_idx in entries:
            lines.append(f"dummy={off},{plen},{orig_idx}")
    else:
        raise ValueError(f"unknown stage '{stage}'")

    job_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = job_path.with_suffix(job_path.suffix + ".tmp")
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.replace(tmp, job_path)
    return job_path


def parse_grinder_output(stdout: str) -> Dict[str, Any]:
    """Parses the `STATUS=HIT ...` or `STATUS=NO_HIT ...` line emitted by `qsb_grinder`."""
    for raw_line in reversed(stdout.strip().splitlines()):
        line = raw_line.strip()
        if not line.startswith("STATUS="):
            continue
        kv: Dict[str, str] = {}
        for tok in line.split():
            if "=" in tok:
                k, v = tok.split("=", 1)
                kv[k] = v
        res: Dict[str, Any] = {
            "status": kv.get("STATUS", "NO_HIT"),
            "stage": kv.get("stage", ""),
            "checked": int(kv.get("checked", "0")),
        }
        if res["status"] == "HIT":
            if "sequence" in kv:
                res["sequence"] = int(kv["sequence"])
            if "locktime" in kv:
                res["locktime"] = int(kv["locktime"])
            if "indices" in kv:
                res["indices"] = json.loads(kv["indices"])
            if "recid" in kv:
                res["recid"] = int(kv["recid"])
            if "pubkey" in kv:
                res["pubkey"] = kv["pubkey"]
            if "hash" in kv:
                res["hash"] = kv["hash"]
        return res
    raise RuntimeError(f"unexpected qsb_grinder output (no STATUS= line): {stdout[:300]!r}")


def verify_stage_hit_local(
    bundle: Dict[str, Any],
    stage: str,
    *,
    sequence: Optional[int] = None,
    locktime: Optional[int] = None,
    indices: Optional[List[int]] = None,
    test_prefix_bytes: int = 0,
    allow_uncompressed: Optional[bool] = None,
) -> Tuple[bool, str]:
    """Cryptographically verifies a single stage hit locally before accepting or submitting."""
    use_uncomp = _resolve_allow_uncompressed(bundle, allow_uncompressed)
    if test_prefix_bytes > 0:
        # In fast CI test mode, verify the puzzle hash actually matches the requested test prefix
        full_script = bytes.fromhex(bundle["full_script_hex"])
        hash_mode = str(bundle.get("hash_mode", "sha256"))
        if stage == "pinning":
            assert sequence is not None and locktime is not None
            pin_sig = bytes.fromhex(bundle["pin_sig"])
            sc = qsg.find_and_delete(full_script, pin_sig)
            sh = qsg.compute_legacy_sighash_all(bundle, sc, sequence, locktime)
            sig = pin_sig
        else:
            assert sequence is not None and locktime is not None and indices is not None
            sig_key = "sig_r1" if stage == "round1" else "sig_r2"
            dummy_key = "round1_dummy_sigs" if stage == "round1" else "round2_dummy_sigs"
            sig = bytes.fromhex(bundle[sig_key])
            sc = qsg.find_and_delete(full_script, sig)
            dummies = bundle[dummy_key]
            for idx in indices:
                sc = qsg.find_and_delete(sc, bytes.fromhex(dummies[idx]))
            sh = qsg.compute_legacy_sighash_all(bundle, sc, sequence, locktime)
        exp_len = 20 if hash_mode == "ripemd160" else 32
        for recid, pk in _recover_stage_pubkeys(sh, sig, allow_uncompressed=use_uncomp):
            ph = qsg.puzzle_hash(pk, hash_mode)
            ok_pref = True
            if test_prefix_bytes >= 1 and ph[0] != 0x30:
                ok_pref = False
            if test_prefix_bytes >= 2 and ph[1] != (exp_len - 3):
                ok_pref = False
            if test_prefix_bytes >= 3 and ph[2] != 0x02:
                ok_pref = False
            if ok_pref:
                fmt = "uncomp65" if len(pk) == 65 else "comp33"
                return True, f"test-prefix({test_prefix_bytes}B) verified (recid={recid}, {fmt})"
        return False, f"test-prefix({test_prefix_bytes}B) verification failed"

    full_script = bytes.fromhex(bundle["full_script_hex"])
    hash_mode = str(bundle.get("hash_mode", "sha256"))
    if stage == "pinning":
        if sequence is None or locktime is None:
            return False, "missing sequence/locktime"
        pin_sig = bytes.fromhex(bundle["pin_sig"])
        pin_sc = qsg.find_and_delete(full_script, pin_sig)
        pin_sh = qsg.compute_legacy_sighash_all(bundle, pin_sc, sequence, locktime)
        for recid, pk in _recover_stage_pubkeys(pin_sh, pin_sig, allow_uncompressed=use_uncomp):
            ph = qsg.puzzle_hash(pk, hash_mode)
            if qsg._check_puzzle_recoverable(bundle, full_script, ph, sequence, locktime):
                fmt = "uncomp65" if len(pk) == 65 else "comp33"
                return True, f"pinning verified (recid={recid}, {fmt})"
        return False, "pinning candidate failed full BIP 66 + key_puzzle recovery"

    if sequence is None or locktime is None or indices is None:
        return False, "missing sequence/locktime/indices"
    sig_key = "sig_r1" if stage == "round1" else "sig_r2"
    dummy_key = "round1_dummy_sigs" if stage == "round1" else "round2_dummy_sigs"
    sig_r = bytes.fromhex(bundle[sig_key])
    dummies = bundle[dummy_key]
    sc = qsg.find_and_delete(full_script, sig_r)
    for idx in qcg._validate_hors_indices(indices):
        sc = qsg.find_and_delete(sc, bytes.fromhex(dummies[idx]))
    sh = qsg.compute_legacy_sighash_all(bundle, sc, sequence, locktime)
    for recid, pk in _recover_stage_pubkeys(sh, sig_r, allow_uncompressed=use_uncomp):
        ph = qsg.puzzle_hash(pk, hash_mode)
        if qsg._check_puzzle_recoverable(bundle, full_script, ph, sequence, locktime):
            fmt = "uncomp65" if len(pk) == 65 else "comp33"
            return True, f"{stage} verified (recid={recid}, {fmt})"
    return False, f"{stage} candidate failed full BIP 66 + key_puzzle recovery"



def run_solver_range(
    bin_path: Path,
    job_path: Path,
    start: int,
    end: int,
    *,
    seq_base: int = DEFAULT_SEQ_BASE,
    lt_min: int = DEFAULT_LT_MIN,
    lt_span: int = DEFAULT_LT_SPAN,
    threads: int = 1,
    device_id: int = 0,
    test_prefix_bytes: int = 0,
    stop_event: Optional[threading.Event] = None,
) -> Tuple[Optional[Dict[str, Any]], bool]:
    """Runs `qsb_grinder` on `[start, end)`. Returns `(result_dict, was_stopped)`."""
    cmd = [
        str(bin_path),
        "--job", str(job_path),
        "--start", str(start),
        "--end", str(end),
        "--seq-base", str(seq_base),
        "--lt-min", str(lt_min),
        "--lt-span", str(lt_span),
        "--threads", str(max(1, threads)),
        "--device", str(device_id),
    ]
    if test_prefix_bytes > 0:
        cmd += ["--test-prefix-bytes", str(test_prefix_bytes)]

    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    while proc.poll() is None:
        if stop_event is not None and stop_event.is_set():
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            return None, True
        time.sleep(0.1)

    stdout, stderr = proc.communicate()
    if proc.returncode != 0:
        raise RuntimeError(f"qsb_grinder exited {proc.returncode}: {stderr.strip()}")
    return parse_grinder_output(stdout), False


def _http_json(
    url: str,
    *,
    token: str,
    method: str = "GET",
    payload: Optional[Dict[str, Any]] = None,
    timeout: float = 15.0,
) -> Dict[str, Any]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} from {url}: {body}") from exc


def run_fleet_worker(
    coordinator_url: str,
    token: str,
    *,
    worker_name: str,
    backend: str = "auto",
    threads: int = 0,
    device_id: int = 0,
    chunk_size: Optional[int] = None,
    heartbeat_secs: float = 5.0,
    test_prefix_bytes: int = 0,
    max_leases: int = 0,
    allow_uncompressed: Optional[bool] = None,
) -> Dict[str, Any]:
    """Runs a zero-babysitting live worker connected to `qsb_cloud_gpu.py fleet serve`."""
    base_url = coordinator_url.rstrip("/")
    bundle_resp = _http_json(f"{base_url}/v1/bundle", token=token, method="GET")
    bundle = bundle_resp["bundle"]
    ok, errs = qcg.audit_public_bundle(bundle)
    if not ok:
        raise ValueError(f"REFUSED coordinator bundle: {'; '.join(errs)}")

    bin_path, actual_backend, gpus = ensure_grinder_binary(backend=backend)
    if threads <= 0:
        threads = max(1, (os.cpu_count() or 2))
    print(
        f"[{worker_name}] Ready (backend={actual_backend}, gpus={len(gpus)}, threads={threads}, "
        f"bundle={qcg.compute_bundle_sha256(bundle)[:12]})",
        flush=True,
    )

    leases_done = 0
    hits_submitted = 0
    with tempfile.TemporaryDirectory(prefix="qsb_worker_") as td:
        tdp = Path(td)
        cached_stage_key: Optional[Tuple[str, Optional[int], Optional[int]]] = None
        job_path = tdp / "job.txt"

        while True:
            if max_leases > 0 and leases_done >= max_leases:
                return {"done": False, "leases_done": leases_done, "hits_submitted": hits_submitted}

            lease_req: Dict[str, Any] = {"worker": worker_name, "backend": actual_backend}
            if chunk_size is not None and chunk_size > 0:
                lease_req["size"] = int(chunk_size)
            lease = _http_json(f"{base_url}/v1/lease", token=token, method="POST", payload=lease_req)
            action = lease.get("action")
            if action == "done":
                print(f"[{worker_name}] All 3 stages solved! Shutting down cleanly.", flush=True)
                return {"done": True, "leases_done": leases_done, "hits_submitted": hits_submitted}
            if action == "wait":
                time.sleep(float(lease.get("retry_secs", 2.0)))
                continue
            if action != "work":
                raise RuntimeError(f"unexpected lease action: {lease!r}")

            stage = lease["stage"]
            start = int(lease["start"])
            end = int(lease["end"])
            lease_id = lease["lease_id"]
            fixed_seq = lease.get("fixed_sequence")
            fixed_lt = lease.get("fixed_locktime")
            seq_base = int(lease.get("seq_base", DEFAULT_SEQ_BASE))
            lt_min = int(lease.get("lt_min", DEFAULT_LT_MIN))
            lt_span = int(lease.get("lt_span", DEFAULT_LT_SPAN))

            skey = (stage, fixed_seq, fixed_lt)
            if skey != cached_stage_key:
                write_solver_job(
                    bundle,
                    stage,
                    job_path,
                    fixed_sequence=fixed_seq,
                    fixed_locktime=fixed_lt,
                    allow_uncompressed=allow_uncompressed,
                )
                cached_stage_key = skey

            stop_event = threading.Event()
            hb_done = threading.Event()

            def _hb_loop() -> None:
                while not hb_done.wait(timeout=heartbeat_secs):
                    try:
                        hb = _http_json(
                            f"{base_url}/v1/heartbeat",
                            token=token,
                            method="POST",
                            payload={"lease_id": lease_id, "worker": worker_name},
                            timeout=10.0,
                        )
                        if hb.get("stop"):
                            stop_event.set()
                            return
                    except Exception:
                        pass

            hb_thread = threading.Thread(target=_hb_loop, daemon=True)
            hb_thread.start()
            t0 = time.monotonic()
            try:
                res, was_stopped = run_solver_range(
                    bin_path,
                    job_path,
                    start,
                    end,
                    seq_base=seq_base,
                    lt_min=lt_min,
                    lt_span=lt_span,
                    threads=threads,
                    device_id=device_id,
                    test_prefix_bytes=test_prefix_bytes,
                    stop_event=stop_event,
                )
            finally:
                hb_done.set()
                hb_thread.join(timeout=2.0)

            elapsed = time.monotonic() - t0
            leases_done += 1

            if was_stopped or res is None:
                print(
                    f"[{worker_name}] Stage '{stage}' solved by another worker — switching immediately!",
                    flush=True,
                )
                continue

            if res["status"] == "HIT":
                seq_val = res.get("sequence") if stage == "pinning" else fixed_seq
                lt_val = res.get("locktime") if stage == "pinning" else fixed_lt
                idxs_val = res.get("indices")
                ok_hit, msg = verify_stage_hit_local(
                    bundle,
                    stage,
                    sequence=seq_val,
                    locktime=lt_val,
                    indices=idxs_val,
                    test_prefix_bytes=test_prefix_bytes,
                    allow_uncompressed=allow_uncompressed,
                )
                if not ok_hit:
                    print(
                        f"[{worker_name}] Candidate hit on '{stage}' failed full verification ({msg}); continuing.",
                        flush=True,
                    )
                    continue
                hit_payload: Dict[str, Any] = {
                    "lease_id": lease_id,
                    "worker": worker_name,
                    "stage": stage,
                    "wall_secs": round(elapsed, 3),
                }
                if stage == "pinning":
                    hit_payload["sequence"] = seq_val
                    hit_payload["locktime"] = lt_val
                else:
                    hit_payload["indices"] = idxs_val
                ack = _http_json(f"{base_url}/v1/hit", token=token, method="POST", payload=hit_payload)
                hits_submitted += 1
                print(
                    f"[{worker_name}] HIT ACCEPTED for '{stage}' ({msg}) in {elapsed:.2f}s! "
                    f"Progress: {ack['summary']['completed_stages']}/3",
                    flush=True,
                )
                if ack["summary"].get("ready_to_assemble"):
                    return {"done": True, "leases_done": leases_done, "hits_submitted": hits_submitted}


def run_standalone(
    bundle: Dict[str, Any],
    ckpt_path: Path,
    *,
    solution_out: Optional[Path] = None,
    target_stage: str = "all",
    backend: str = "auto",
    worker_name: str = "local-gpu",
    threads: int = 0,
    device_id: int = 0,
    pinning_chunk: int = 50_000_000,
    round_chunk: int = 50_000,
    seq_base: int = DEFAULT_SEQ_BASE,
    lt_min: int = DEFAULT_LT_MIN,
    lt_span: int = DEFAULT_LT_SPAN,
    test_prefix_bytes: int = 0,
    max_chunks: int = 0,
    allow_uncompressed: Optional[bool] = None,
) -> Dict[str, Any]:
    """Runs standalone local/Colab/RunPod grinding with crash-proof atomic checkpoints."""
    ckpt = qcg.init_checkpoint(bundle, ckpt_path)
    bin_path, actual_backend, gpus = ensure_grinder_binary(backend=backend)
    if threads <= 0:
        threads = max(1, (os.cpu_count() or 2))
    print(
        f"[{worker_name}] Built/loaded qsb_grinder (backend={actual_backend}, gpus={len(gpus)}, threads={threads})",
        flush=True,
    )

    chunks_run = 0
    with tempfile.TemporaryDirectory(prefix="qsb_local_") as td:
        tdp = Path(td)
        job_path = tdp / "job.txt"
        while True:
            summary = qcg.summarize_checkpoint(ckpt)
            if summary["ready_to_assemble"]:
                if solution_out is not None:
                    qcg.export_qt_solution(ckpt, out_path=solution_out)
                    print(f"[{worker_name}] Exported Mastercoin-Qt solution to {solution_out}", flush=True)
                return summary

            if target_stage == "all":
                stage = summary["next_stages"][0]
            else:
                if target_stage not in summary["next_stages"]:
                    return summary
                stage = target_stage

            fixed_seq = ckpt["stage1_pinning"]["sequence"] if stage != "pinning" else None
            fixed_lt = ckpt["stage1_pinning"]["locktime"] if stage != "pinning" else None
            write_solver_job(
                bundle,
                stage,
                job_path,
                fixed_sequence=fixed_seq,
                fixed_locktime=fixed_lt,
                allow_uncompressed=allow_uncompressed,
            )

            csize = pinning_chunk if stage == "pinning" else round_chunk
            start, end = qcg.claim_non_overlapping_range(ckpt, stage, csize, worker=worker_name, ckpt_path=ckpt_path)

            t0 = time.monotonic()
            res, _ = run_solver_range(
                bin_path,
                job_path,
                start,
                end,
                seq_base=seq_base,
                lt_min=lt_min,
                lt_span=lt_span,
                threads=threads,
                device_id=device_id,
                test_prefix_bytes=test_prefix_bytes,
            )
            elapsed = time.monotonic() - t0
            chunks_run += 1

            if res and res["status"] == "HIT":
                seq_val = res.get("sequence") if stage == "pinning" else fixed_seq
                lt_val = res.get("locktime") if stage == "pinning" else fixed_lt
                idxs_val = res.get("indices")
                ok_hit, msg = verify_stage_hit_local(
                    bundle,
                    stage,
                    sequence=seq_val,
                    locktime=lt_val,
                    indices=idxs_val,
                    test_prefix_bytes=test_prefix_bytes,
                    allow_uncompressed=allow_uncompressed,
                )
                if ok_hit:
                    qcg.record_stage_hit(
                        ckpt,
                        stage,
                        sequence=seq_val if stage == "pinning" else None,
                        locktime=lt_val if stage == "pinning" else None,
                        indices=idxs_val if stage != "pinning" else None,
                        worker=worker_name,
                        wall_secs=round(elapsed, 3),
                        ckpt_path=ckpt_path,
                    )
                    print(f"[{worker_name}] SOLVED '{stage}' ({msg}) in {elapsed:.2f}s!", flush=True)
                    if target_stage != "all":
                        return qcg.summarize_checkpoint(ckpt)
                else:
                    print(f"[{worker_name}] Candidate hit rejected ({msg}); continuing.", flush=True)

            if max_chunks > 0 and chunks_run >= max_chunks:
                return qcg.summarize_checkpoint(ckpt)


def _load_bundle_arg(bundle_path: Optional[str], token: Optional[str]) -> Dict[str, Any]:
    if token:
        return qcg.decode_bundle_token(token)
    if bundle_path:
        bundle = json.loads(Path(bundle_path).read_text(encoding="utf-8"))
        ok, errs = qcg.audit_public_bundle(bundle)
        if not ok:
            raise ValueError("; ".join(errs))
        return bundle
    raise ValueError("pass either --bundle <grind_bundle.json> or --token <QSB1:...>")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="1-Command Auto-Build & Auto-Run GPU Grinder for QSB Config A"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Compile & run standalone QSB grind with crash-proof checkpoints")
    p_run.add_argument("--bundle", default=None, help="Path to public-only grind_bundle.json")
    p_run.add_argument("--token", default=None, help="Compact QSB1:... bundle token")
    p_run.add_argument("--checkpoint", default="grind_checkpoint.json")
    p_run.add_argument("--solution-out", default="gpu_solution.json")
    p_run.add_argument("--stage", choices=("all", "pinning", "round1", "round2"), default="all")
    p_run.add_argument("--backend", choices=("auto", "cuda", "cpu"), default="auto")
    p_run.add_argument("--worker", default=f"{socket.gethostname()}-gpu")
    p_run.add_argument("--threads", type=int, default=0)
    p_run.add_argument("--device", type=int, default=0)
    p_run.add_argument("--pinning-chunk", type=int, default=50_000_000)
    p_run.add_argument("--round-chunk", type=int, default=50_000)
    p_run.add_argument("--seq-base", type=lambda s: int(s, 0), default=DEFAULT_SEQ_BASE)
    p_run.add_argument("--lt-min", type=int, default=DEFAULT_LT_MIN)
    p_run.add_argument("--lt-span", type=int, default=DEFAULT_LT_SPAN)
    p_run.add_argument("--test-prefix-bytes", type=int, default=0)
    p_run.add_argument("--max-chunks", type=int, default=0)
    p_run.add_argument(
        "--allow-uncompressed",
        dest="allow_uncompressed",
        action="store_true",
        default=None,
        help="Enable 65-byte uncompressed key_nonce candidates (default: auto from verifier/bundle)",
    )
    p_run.add_argument(
        "--no-uncompressed",
        dest="allow_uncompressed",
        action="store_false",
        help="Disable 65-byte uncompressed key_nonce candidates",
    )

    p_wrk = sub.add_parser("worker", help="Connect this GPU to a live `qsb_cloud_gpu.py fleet serve` coordinator")
    p_wrk.add_argument("--coordinator", required=True, help="Coordinator URL (e.g. http://127.0.0.1:8765)")
    p_wrk.add_argument("--token", required=True, help="Coordinator Bearer token")
    p_wrk.add_argument("--worker", default=f"{socket.gethostname()}-gpu")
    p_wrk.add_argument("--backend", choices=("auto", "cuda", "cpu"), default="auto")
    p_wrk.add_argument("--threads", type=int, default=0)
    p_wrk.add_argument("--device", type=int, default=0)
    p_wrk.add_argument("--chunk-size", type=int, default=None)
    p_wrk.add_argument("--heartbeat-secs", type=float, default=5.0)
    p_wrk.add_argument("--test-prefix-bytes", type=int, default=0)
    p_wrk.add_argument("--max-leases", type=int, default=0)
    p_wrk.add_argument(
        "--allow-uncompressed",
        dest="allow_uncompressed",
        action="store_true",
        default=None,
        help="Enable 65-byte uncompressed key_nonce candidates (default: auto from verifier/bundle)",
    )
    p_wrk.add_argument(
        "--no-uncompressed",
        dest="allow_uncompressed",
        action="store_false",
        help="Disable 65-byte uncompressed key_nonce candidates",
    )

    p_bld = sub.add_parser("build", help="Compile qsb_grinder.cu and run arithmetic self-test")
    p_bld.add_argument("--backend", choices=("auto", "cuda", "cpu"), default="auto")

    args = parser.parse_args()
    try:
        if args.cmd == "build":
            bin_path, actual_backend, gpus = ensure_grinder_binary(backend=args.backend)
            out = subprocess.check_output([str(bin_path), "--selftest"], text=True).strip()
            print(json.dumps({"binary": str(bin_path), "backend": actual_backend, "gpus": gpus, "selftest": out}, indent=2))
        elif args.cmd == "run":
            bundle = _load_bundle_arg(args.bundle, args.token)
            sol_out = Path(args.solution_out) if args.solution_out else None
            summary = run_standalone(
                bundle,
                Path(args.checkpoint),
                solution_out=sol_out,
                target_stage=args.stage,
                backend=args.backend,
                worker_name=args.worker,
                threads=args.threads,
                device_id=args.device,
                pinning_chunk=args.pinning_chunk,
                round_chunk=args.round_chunk,
                seq_base=args.seq_base,
                lt_min=args.lt_min,
                lt_span=args.lt_span,
                test_prefix_bytes=args.test_prefix_bytes,
                max_chunks=args.max_chunks,
                allow_uncompressed=args.allow_uncompressed,
            )
            print(json.dumps(summary, indent=2))
        elif args.cmd == "worker":
            res = run_fleet_worker(
                args.coordinator,
                args.token,
                worker_name=args.worker,
                backend=args.backend,
                threads=args.threads,
                device_id=args.device,
                chunk_size=args.chunk_size,
                heartbeat_secs=args.heartbeat_secs,
                test_prefix_bytes=args.test_prefix_bytes,
                max_leases=args.max_leases,
                allow_uncompressed=args.allow_uncompressed,
            )
            print(json.dumps(res, indent=2))
    except (ValueError, FileNotFoundError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
