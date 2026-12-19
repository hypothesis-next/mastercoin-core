#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Bulletproof Cloud & Local GPU Launcher for Quantum-Safe Bitcoin (QSB) Grinds.

Makes running a QSB Config A hash-search ("grind") effortless across four
privacy tiers while enforcing a strict zero-secret boundary:

  1. Local GPU (maximum privacy, $0, fully offline)
  2. Decentralized GPU — Morpheus / Lumerin (no Google/cloud KYC, pay-per-job)
  3. Ephemeral Cloud GPU — RunPod / Vast.ai / SSH (1-line copy-paste command)
  4. One-Click Google Colab (1-click Google sign-in, free/Pro T4/L4/A100 GPU)

Security guarantee:
  `audit_public_bundle()` hard-rejects any JSON containing secret material
  (`preimage`, `privkey`, `secret`, `seed`, `wif`, `mnemonic`, `xprv`) before
  anything is printed, copied, or sent to any remote GPU. Any returned solution
  is cryptographically verified locally via `qsb_signet_grind.verify_solution()`
  before `createqsbspend` ever touches your private HORS preimages.
"""

import argparse
import base64
import copy
import datetime
import hashlib
import hmac
import http.server
import json
import os
import re
import secrets
import shlex
import shutil
import sys
import threading
import time
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

COLAB_NOTEBOOK_URL = (
    "https://colab.research.google.com/github/mastercoin-MSC/mastercoin-core/"
    "blob/main/contrib/mastercoin/qsb/qsb_colab_grinder.ipynb"
)

# Any key containing one of these substrings is unconditionally forbidden
# from leaving the local machine in a public grind bundle.
FORBIDDEN_SECRET_SUBSTRINGS = (
    "preimage",
    "privkey",
    "private_key",
    "secret",
    "mnemonic",
    "seed",
    "wif",
    "xprv",
    "passphrase",
    "password",
    "hors_sk",
    "spend_sk",
)

REQUIRED_PUBLIC_FIELDS = (
    "funding_txid",
    "funding_vout",
    "dest_address",
    "pin_sig",
    "sig_r1",
    "sig_r2",
)


def _walk_keys(obj: Any, prefix: str = "") -> List[str]:
    keys: List[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            full = f"{prefix}.{k}" if prefix else str(k)
            keys.append(full)
            keys.extend(_walk_keys(v, full))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            keys.extend(_walk_keys(item, f"{prefix}[{idx}]"))
    return keys


ALLOWED_PUBLIC_PREIMAGE_KEYS = frozenset({
    "txin0_preimage_hex",
    "helpers_preimage_hex",
    "contains_preimages",
})


def audit_public_bundle(bundle: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """Audits a QSB grind bundle to ensure it contains zero secret fields and all required public fields."""
    errors: List[str] = []
    if not isinstance(bundle, dict):
        return False, ["bundle must be a JSON object"]

    if "contains_preimages" in bundle and bundle["contains_preimages"] is not False:
        errors.append("REFUSED: bundle marks contains_preimages != false")

    for key_path in _walk_keys(bundle):
        lower = key_path.lower()
        if lower in ALLOWED_PUBLIC_PREIMAGE_KEYS:
            continue
        for bad in FORBIDDEN_SECRET_SUBSTRINGS:
            if bad in lower:
                errors.append(f"REFUSED: forbidden secret-like field '{key_path}' detected")

    for req in REQUIRED_PUBLIC_FIELDS:
        if req not in bundle or bundle[req] in (None, ""):
            errors.append(f"missing required public field '{req}'")

    txid = bundle.get("funding_txid", "")
    if not isinstance(txid, str) or len(txid) != 64:
        errors.append("funding_txid must be a 64-character hex string")
    else:
        try:
            bytes.fromhex(txid)
        except ValueError:
            errors.append("funding_txid is not valid hex")

    return len(errors) == 0, errors


def encode_bundle_token(bundle: Dict[str, Any]) -> str:
    """Encodes a verified public-only bundle into a compact, single-line copy-paste token."""
    ok, errs = audit_public_bundle(bundle)
    if not ok:
        raise ValueError("; ".join(errs))
    raw = json.dumps(bundle, separators=(",", ":"), sort_keys=True).encode("utf-8")
    compressed = zlib.compress(raw, level=9)
    return "QSB1:" + base64.urlsafe_b64encode(compressed).decode("ascii")


def decode_bundle_token(token: str) -> Dict[str, Any]:
    """Decodes a `QSB1:...` compact copy-paste token and audits it for safety."""
    t = token.strip()
    if not t.startswith("QSB1:"):
        raise ValueError("token must start with 'QSB1:'")
    data = base64.urlsafe_b64decode(t[5:].encode("ascii"))
    raw = zlib.decompress(data)
    bundle = json.loads(raw.decode("utf-8"))
    ok, errs = audit_public_bundle(bundle)
    if not ok:
        raise ValueError("; ".join(errs))
    return bundle


def build_copy_paste_command(bundle: Dict[str, Any], provider: str = "generic") -> str:
    """Generates a single copy-paste command for RunPod, Vast.ai, Lambda, or any SSH GPU box."""
    token = encode_bundle_token(bundle)
    if provider == "colab":
        return (
            f"# 1. Open Google Colab (1-click GPU):\n"
            f"#    {COLAB_NOTEBOOK_URL}\n"
            f"# 2. Paste this public-only bundle token into Step 1 (zero private keys inside):\n"
            f"QSB_BUNDLE_TOKEN = \"{token}\"\n"
        )
    return (
        f"python3 -c 'import base64,zlib,pathlib; "
        f"pathlib.Path(\"grind_bundle.json\").write_bytes("
        f"zlib.decompress(base64.urlsafe_b64decode(\"{token[5:]}\")))' "
        f"&& ls -lh grind_bundle.json"
    )


CHECKPOINT_SCHEMA = "qsb-grind-checkpoint-v1"
SOLUTION_SCHEMA = "qsb-gpu-solution-v1"
U32_MAX = 0xFFFFFFFF
# Stage 1 (pinning) searches a flat uint64 cursor over the sanctioned
# sequence x locktime plane (see qsb_grinder.cu): sequence in
# [PINNING_SEQ_BASE, PINNING_SEQ_MAX], locktime spanning lt_span values
# from lt_min. The cursor itself is NOT a u32; only the (sequence,
# locktime) pair it decodes to is. Capping the cursor at U32_MAX + 1
# covered only ~4.3 sequences at the default lt_span and made the
# pinning grind exhaust its lease space almost immediately.
PINNING_SEQ_BASE = 0x80000000
PINNING_SEQ_MAX = 0xFFFFFFFE
PINNING_LT_SPAN = 1_000_000_000


def pinning_cursor_domain(seq_base: int = PINNING_SEQ_BASE, lt_span: int = PINNING_LT_SPAN) -> int:
    """Total number of flat pinning cursor values in the sanctioned plane."""
    if isinstance(seq_base, bool) or not isinstance(seq_base, int) or not (0 <= seq_base <= PINNING_SEQ_MAX):
        raise ValueError("seq_base must be an integer in [0, 0xFFFFFFFE]")
    if isinstance(lt_span, bool) or not isinstance(lt_span, int) or lt_span <= 0:
        raise ValueError("lt_span must be a positive integer")
    return (PINNING_SEQ_MAX - seq_base + 1) * lt_span


MAX_WORKER_WEIGHT = 1024
SUPPORTED_FLEET_PROVIDERS = frozenset({
    "local",
    "runpod",
    "vast",
    "colab",
    "morpheus",
    "ssh",
    "peer",
})
_WORKER_LABEL_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def compute_bundle_sha256(bundle: Dict[str, Any]) -> str:
    canonical = json.dumps(bundle, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _now_utc_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _audit_no_secrets(obj: Any, context: str = "checkpoint") -> None:
    """Fail-closed check ensuring no secret-like keys or preimage flags appear in serialized state."""
    for key_path in _walk_keys(obj):
        leaf = key_path.rsplit(".", 1)[-1].lower()
        if leaf in ALLOWED_PUBLIC_PREIMAGE_KEYS:
            continue
        lower = key_path.lower()
        for bad in FORBIDDEN_SECRET_SUBSTRINGS:
            if bad in lower:
                raise ValueError(f"REFUSED: secret-like key '{key_path}' in {context}")
    if isinstance(obj, dict) and "contains_preimages" in obj and obj["contains_preimages"] is not False:
        raise ValueError(f"REFUSED: {context} contains_preimages is not false")


def _validate_u32(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= U32_MAX):
        raise ValueError(f"{name} must be a u32 integer in [0, 2^32-1]")
    return int(value)


def _atomic_write_json(path: Path, data: Dict[str, Any], *, context: str = "file") -> None:
    _audit_no_secrets(data, context=context)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def save_checkpoint_atomic(path: Path, ckpt: Dict[str, Any]) -> None:
    """Writes checkpoint atomically via `.tmp` + `os.replace` so crashes never corrupt state."""
    _audit_no_secrets(ckpt, context="checkpoint")
    ckpt["updated_utc"] = _now_utc_iso()
    _atomic_write_json(path, ckpt, context="checkpoint")


def load_checkpoint(path: Path) -> Dict[str, Any]:
    ckpt = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(ckpt, dict) or ckpt.get("schema") != CHECKPOINT_SCHEMA:
        raise ValueError(f"invalid checkpoint schema (expected '{CHECKPOINT_SCHEMA}')")
    _audit_no_secrets(ckpt, context="checkpoint")
    return ckpt


def init_checkpoint(bundle: Dict[str, Any], ckpt_path: Path) -> Dict[str, Any]:
    """Initializes (or validates existing) checkpoint bound to `bundle` by SHA-256."""
    ok, errs = audit_public_bundle(bundle)
    if not ok:
        raise ValueError("; ".join(errs))
    bhash = compute_bundle_sha256(bundle)
    if ckpt_path.exists():
        existing = load_checkpoint(ckpt_path)
        if existing.get("bundle_sha256") != bhash:
            raise ValueError(
                f"checkpoint {ckpt_path} belongs to a different grind_bundle.json "
                f"(expected {bhash[:12]}, found {str(existing.get('bundle_sha256', ''))[:12]})"
            )
        return existing
    now = _now_utc_iso()
    ckpt: Dict[str, Any] = {
        "schema": CHECKPOINT_SCHEMA,
        "bundle_sha256": bhash,
        "funding_txid": bundle["funding_txid"],
        "funding_vout": bundle["funding_vout"],
        "dest_address": bundle["dest_address"],
        "created_utc": now,
        "updated_utc": now,
        "stage1_pinning": {
            "status": "pending",
            "sequence": None,
            "locktime": None,
            "ranges_claimed": [],
        },
        "stage2_round1": {
            "status": "pending",
            "indices": None,
            "ranges_claimed": [],
        },
        "stage3_round2": {
            "status": "pending",
            "indices": None,
            "ranges_claimed": [],
        },
        "workers": [],
    }
    save_checkpoint_atomic(ckpt_path, ckpt)
    return ckpt


def _stage_key(stage: str) -> str:
    mapping = {
        "pinning": "stage1_pinning",
        "round1": "stage2_round1",
        "round2": "stage3_round2",
    }
    if stage not in mapping:
        raise ValueError(f"unknown stage '{stage}' (expected pinning, round1, or round2)")
    return mapping[stage]


def claim_non_overlapping_range(
    ckpt: Dict[str, Any],
    stage: str,
    size: int,
    worker: str = "gpu-worker",
    ckpt_path: Optional[Path] = None,
    seq_base: int = PINNING_SEQ_BASE,
    lt_span: int = PINNING_LT_SPAN,
) -> Tuple[int, int]:
    """Allocates the next non-overlapping `[start, end)` search range for a resumed or parallel GPU."""
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        raise ValueError("range size must be a positive integer")
    skey = _stage_key(stage)
    if stage in ("round1", "round2") and ckpt["stage1_pinning"]["status"] != "solved":
        raise ValueError("cannot claim round1/round2 range before stage1_pinning is solved")
    st = ckpt[skey]
    if st["status"] == "solved":
        raise ValueError(f"stage '{stage}' is already solved — no further GPU work needed")

    claimed = st.setdefault("ranges_claimed", [])
    start = 0
    for r in claimed:
        if int(r["end"]) > start:
            start = int(r["end"])
    if stage == "pinning":
        domain = pinning_cursor_domain(seq_base, lt_span)
        if start >= domain:
            raise ValueError(
                "pinning cursor exhausted: sanctioned sequence x locktime domain "
                f"({domain} cursor values) fully claimed"
            )
        end = min(start + size, domain)
    else:
        end = start + size
    claimed.append({"start": start, "end": end, "worker": worker, "claimed_utc": _now_utc_iso()})
    if ckpt_path is not None:
        save_checkpoint_atomic(ckpt_path, ckpt)
    return start, end


def _validate_hors_indices(indices: List[int]) -> List[int]:
    if not isinstance(indices, list) or len(indices) != 9:
        raise ValueError("Config A requires exactly 9 HORS indices")
    cleaned: List[int] = []
    for x in indices:
        if not isinstance(x, int) or isinstance(x, bool) or x < 0 or x >= 150:
            raise ValueError(f"invalid HORS index {x!r} (must be int in [0, 149])")
        cleaned.append(x)
    if len(set(cleaned)) != 9:
        raise ValueError("HORS indices must be 9 distinct integers")
    return cleaned


def record_stage_hit(
    ckpt: Dict[str, Any],
    stage: str,
    *,
    sequence: Optional[int] = None,
    locktime: Optional[int] = None,
    indices: Optional[List[int]] = None,
    worker: str = "gpu-worker",
    wall_secs: Optional[float] = None,
    cost_usd: Optional[float] = None,
    ckpt_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Records a solved stage hit into the checkpoint and persists atomically."""
    skey = _stage_key(stage)
    if stage == "pinning":
        if sequence is None or locktime is None:
            raise ValueError("pinning stage requires both sequence and locktime")
        if (
            isinstance(sequence, bool)
            or isinstance(locktime, bool)
            or not isinstance(sequence, int)
            or not isinstance(locktime, int)
            or not (0 <= sequence <= U32_MAX and 0 <= locktime <= U32_MAX)
        ):
            raise ValueError("sequence and locktime must be u32 integers in [0, 2^32-1]")
        ckpt[skey]["status"] = "solved"
        ckpt[skey]["sequence"] = int(sequence)
        ckpt[skey]["locktime"] = int(locktime)
    else:
        if ckpt["stage1_pinning"]["status"] != "solved":
            raise ValueError("record stage1_pinning before recording round1/round2")
        if indices is None:
            raise ValueError(f"{stage} requires 9 HORS indices")
        ckpt[skey]["status"] = "solved"
        ckpt[skey]["indices"] = _validate_hors_indices(indices)

    ckpt.setdefault("workers", []).append(
        {
            "stage": stage,
            "worker": worker,
            "wall_secs": wall_secs,
            "cost_usd": cost_usd,
            "recorded_utc": _now_utc_iso(),
        }
    )
    if ckpt_path is not None:
        save_checkpoint_atomic(ckpt_path, ckpt)
    return ckpt


def summarize_checkpoint(ckpt: Dict[str, Any]) -> Dict[str, Any]:
    """Summarizes completed vs remaining stages and whether Round 1 & Round 2 can run in parallel."""
    s1 = ckpt["stage1_pinning"]["status"] == "solved"
    s2 = ckpt["stage2_round1"]["status"] == "solved"
    s3 = ckpt["stage3_round2"]["status"] == "solved"

    next_stages: List[str] = []
    if not s1:
        next_stages.append("pinning")
    else:
        if not s2:
            next_stages.append("round1")
        if not s3:
            next_stages.append("round2")

    return {
        "bundle_sha256": ckpt["bundle_sha256"],
        "funding_outpoint": f"{ckpt['funding_txid']}:{ckpt['funding_vout']}",
        "dest_address": ckpt["dest_address"],
        "stage1_pinning": ckpt["stage1_pinning"]["status"],
        "stage2_round1": ckpt["stage2_round1"]["status"],
        "stage3_round2": ckpt["stage3_round2"]["status"],
        "completed_stages": int(s1) + int(s2) + int(s3),
        "total_stages": 3,
        "ready_to_assemble": (s1 and s2 and s3),
        "can_run_round1_round2_in_parallel": (s1 and (not s2) and (not s3)),
        "next_stages": next_stages,
    }


def build_assemble_command(ckpt: Dict[str, Any], bundle_path: str = "grind_bundle.json") -> str:
    """Emits the exact local `qsb_signet_grind.py assemble` command once all 3 stages are solved."""
    summary = summarize_checkpoint(ckpt)
    if not summary["ready_to_assemble"]:
        raise ValueError(f"checkpoint incomplete; remaining stages: {summary['next_stages']}")
    seq = ckpt["stage1_pinning"]["sequence"]
    lt = ckpt["stage1_pinning"]["locktime"]
    r1 = json.dumps(_validate_hors_indices(ckpt["stage2_round1"]["indices"]), separators=(",", ":"))
    r2 = json.dumps(_validate_hors_indices(ckpt["stage3_round2"]["indices"]), separators=(",", ":"))
    return (
        f"python3 contrib/mastercoin/qsb/qsb_signet_grind.py assemble \\\n"
        f"  --bundle {shlex.quote(str(bundle_path))} \\\n"
        f"  --sequence {seq} \\\n"
        f"  --locktime {lt} \\\n"
        f"  --round1-indices '{r1}' \\\n"
        f"  --round2-indices '{r2}' \\\n"
        f"  --test-accept"
    )


def export_qt_solution(
    ckpt: Dict[str, Any],
    out_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Exports a Mastercoin-Qt compatible `gpu_solution.json` once all 3 stages are solved."""
    if not isinstance(ckpt, dict) or ckpt.get("schema") != CHECKPOINT_SCHEMA:
        raise ValueError(f"invalid checkpoint schema (expected '{CHECKPOINT_SCHEMA}')")
    _audit_no_secrets(ckpt, context="checkpoint")
    summary = summarize_checkpoint(ckpt)
    if not summary["ready_to_assemble"]:
        raise ValueError(f"checkpoint incomplete; remaining stages: {summary['next_stages']}")

    seq = _validate_u32(ckpt["stage1_pinning"]["sequence"], "sequence")
    lt = _validate_u32(ckpt["stage1_pinning"]["locktime"], "locktime")
    r1 = _validate_hors_indices(ckpt["stage2_round1"]["indices"])
    r2 = _validate_hors_indices(ckpt["stage3_round2"]["indices"])

    solution: Dict[str, Any] = {
        "schema": SOLUTION_SCHEMA,
        "bundle_sha256": ckpt["bundle_sha256"],
        "funding_txid": ckpt["funding_txid"],
        "funding_vout": ckpt["funding_vout"],
        "dest_address": ckpt["dest_address"],
        "locktime": lt,
        "sequence": seq,
        "round1_indices": r1,
        "round2_indices": r2,
    }
    if out_path is not None:
        _atomic_write_json(out_path, solution, context="gpu_solution")
    return solution


def parse_worker_specs(workers_str: str) -> List[Dict[str, Any]]:
    """Parses comma-separated mixed-GPU worker specs: `<provider>:<label>[:<weight>]`.

    Supported providers: `local`, `runpod`, `vast`, `colab`, `morpheus`, `ssh`, `peer`.
    Shorthand: `<label>` defaults to `local:<label>:1`; a bare provider name like `colab`
    becomes `colab:colab-1:1`.
    """
    if not isinstance(workers_str, str) or not workers_str.strip():
        raise ValueError("workers list must not be empty")

    specs: List[Dict[str, Any]] = []
    seen_ids = set()
    for raw_item in workers_str.split(","):
        item = raw_item.strip()
        if not item:
            raise ValueError("empty worker entry in --workers list")
        parts = [p.strip() for p in item.split(":")]
        if len(parts) == 1:
            p0 = parts[0]
            if p0.lower() in SUPPORTED_FLEET_PROVIDERS:
                provider = p0.lower()
                label = f"{provider}-1"
            else:
                provider = "local"
                label = p0
            weight = 1
        elif len(parts) == 2:
            provider = parts[0].lower()
            label = parts[1]
            weight = 1
        elif len(parts) == 3:
            provider = parts[0].lower()
            label = parts[1]
            try:
                weight = int(parts[2])
            except ValueError as exc:
                raise ValueError(f"invalid worker weight '{parts[2]}' in '{item}' (must be positive integer)") from exc
        else:
            raise ValueError(
                f"invalid worker spec '{item}' (expected '<provider>:<label>[:<weight>]' or '<label>')"
            )

        if provider not in SUPPORTED_FLEET_PROVIDERS:
            allowed = ", ".join(sorted(SUPPORTED_FLEET_PROVIDERS))
            raise ValueError(f"unknown provider '{provider}' in '{item}' (supported: {allowed})")
        if not _WORKER_LABEL_RE.match(label):
            raise ValueError(
                f"invalid worker label '{label}' in '{item}' (use 1-64 chars of A-Za-z0-9._-)"
            )
        lower_label = label.lower()
        for bad in FORBIDDEN_SECRET_SUBSTRINGS:
            if bad in lower_label:
                raise ValueError(f"REFUSED: secret-like worker label '{label}'")
        if weight <= 0 or weight > MAX_WORKER_WEIGHT:
            raise ValueError(f"worker weight for '{item}' must be between 1 and {MAX_WORKER_WEIGHT}")

        worker_id = f"{provider}:{label}"
        if worker_id in seen_ids:
            raise ValueError(f"duplicate worker '{worker_id}' in --workers list")
        seen_ids.add(worker_id)
        specs.append({
            "id": worker_id,
            "provider": provider,
            "label": label,
            "weight": weight,
        })

    if not specs:
        raise ValueError("workers list must contain at least one worker")
    return specs


def _build_worker_record_hit_cmd(
    worker_id: str,
    stage: str,
    checkpoint_arg: str = "grind_checkpoint.json",
) -> str:
    ckpt_q = shlex.quote(str(checkpoint_arg))
    worker_q = shlex.quote(worker_id)
    if stage == "pinning":
        return (
            f"python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint record-hit "
            f"--checkpoint {ckpt_q} --stage pinning "
            f"--sequence <SEQ> --locktime <LT> --worker {worker_q}"
        )
    return (
        f"python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint record-hit "
        f"--checkpoint {ckpt_q} --stage {stage} "
        f"--indices '[i0,i1,i2,i3,i4,i5,i6,i7,i8]' --worker {worker_q}"
    )


def _build_worker_launch_instructions(
    bundle: Dict[str, Any],
    token: str,
    *,
    provider: str,
    worker_id: str,
    stage: str,
    start: int,
    end: int,
    fixed_sequence: Optional[int],
    fixed_locktime: Optional[int],
    bundle_path: str,
) -> str:
    range_line = f"# Stage: {stage} | Non-overlapping range: [{start}, {end}) ({end - start:,} units)"
    if fixed_sequence is not None and fixed_locktime is not None:
        range_line += f" | Fixed Pinning: sequence={fixed_sequence}, locktime={fixed_locktime}"

    if provider == "colab":
        fixed_lines = ""
        if fixed_sequence is not None and fixed_locktime is not None:
            fixed_lines = (
                f"QSB_FIXED_SEQUENCE = {fixed_sequence}\n"
                f"QSB_FIXED_LOCKTIME = {fixed_locktime}\n"
            )
        return (
            f"{range_line}\n"
            f"# 1. Open Google Colab: {COLAB_NOTEBOOK_URL}\n"
            f"# 2. Paste into Step 1 (zero private keys inside):\n"
            f"QSB_BUNDLE_TOKEN = \"{token}\"\n"
            f"QSB_WORKER = \"{worker_id}\"\n"
            f"QSB_STAGE = \"{stage}\"\n"
            f"QSB_RANGE_START = {start}\n"
            f"QSB_RANGE_END = {end}\n"
            f"{fixed_lines}"
        )
    if provider in ("runpod", "vast", "ssh"):
        recreate = build_copy_paste_command(bundle, provider="generic")
        return (
            f"{range_line}\n"
            f"# Paste into {provider.upper()} / SSH GPU terminal:\n"
            f"{recreate}\n"
            f"# Then auto-build & run the bundled midstate-cached CUDA solver:\n"
            f"python3 contrib/mastercoin/qsb/qsb_gpu_runner.py run "
            f"--bundle grind_bundle.json --stage {stage} --worker {shlex.quote(worker_id)}\n"
        )
    if provider == "morpheus":
        return (
            f"{range_line}\n"
            f"# Morpheus / Lumerin decentralized GPU job (zero private keys):\n"
            f"# Funding outpoint: {bundle['funding_txid']}:{bundle['funding_vout']}\n"
            f"# Public token:     {token}\n"
        )
    if provider == "peer":
        return (
            f"{range_line}\n"
            f"# Share this ZERO-SECRET bundle token + range with your collaborator ({worker_id}):\n"
            f"# Public token: {token}\n"
            f"# Collaborator runs `qsb_gpu_runner.py run --token \"QSB1:...\" --stage {stage}` (or Colab),\n"
            f"# and sends back either the hit values or their grind_checkpoint.json for `checkpoint merge`.\n"
        )
    return (
        f"{range_line}\n"
        f"# Local NVIDIA GPU (auto-compiles CUDA with midstate caching + 8-bit G table):\n"
        f"python3 contrib/mastercoin/qsb/qsb_gpu_runner.py run "
        f"--bundle {shlex.quote(str(bundle_path))} --stage {stage} --worker {shlex.quote(worker_id)}\n"
    )


def plan_multi_gpu_fleet(
    bundle: Dict[str, Any],
    ckpt: Dict[str, Any],
    workers: List[Dict[str, Any]],
    *,
    base_size: int = 100_000_000,
    ckpt_path: Optional[Path] = None,
    bundle_path: str = "grind_bundle.json",
    checkpoint_arg: str = "grind_checkpoint.json",
) -> Dict[str, Any]:
    """Allocates non-overlapping ranges & copy-paste payloads for a mixed GPU fleet in one call.

    - While Stage 1 (`pinning`) is pending, all workers receive weighted non-overlapping
      `pinning` ranges so local GPUs, RunPod/Vast.ai, Colab, Morpheus, and collaborators
      never duplicate work.
    - Once Stage 1 (`pinning`) is solved and both `round1` and `round2` are pending,
      workers are weight-balanced across `round1` and `round2` in parallel with the
      solved `(sequence, locktime)` attached.
    - When only one round remains, all workers split non-overlapping ranges on that round.
    - When all 3 stages are solved, returns the `export-solution` and `assemble` commands.
    """
    ok, errs = audit_public_bundle(bundle)
    if not ok:
        raise ValueError("; ".join(errs))
    if not isinstance(ckpt, dict) or ckpt.get("schema") != CHECKPOINT_SCHEMA:
        raise ValueError(f"invalid checkpoint schema (expected '{CHECKPOINT_SCHEMA}')")
    _audit_no_secrets(ckpt, context="checkpoint")

    bhash = compute_bundle_sha256(bundle)
    if ckpt.get("bundle_sha256") != bhash:
        raise ValueError(
            f"checkpoint belongs to a different grind_bundle.json "
            f"(expected {bhash[:12]}, found {str(ckpt.get('bundle_sha256', ''))[:12]})"
        )
    if not workers:
        raise ValueError("workers list must contain at least one worker")
    if isinstance(base_size, bool) or not isinstance(base_size, int) or base_size <= 0:
        raise ValueError("base_size must be a positive integer")

    summary = summarize_checkpoint(ckpt)
    if summary["ready_to_assemble"]:
        ckpt_q = shlex.quote(str(checkpoint_arg))
        return {
            "bundle_sha256": bhash,
            "phase": "complete",
            "summary": summary,
            "assignments": [],
            "export_solution_cmd": (
                f"python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py checkpoint export-solution "
                f"--checkpoint {ckpt_q} --out gpu_solution.json"
            ),
            "assemble_cmd": build_assemble_command(ckpt, bundle_path=bundle_path),
            "note": "All 3 stages are solved! Export gpu_solution.json for Mastercoin-Qt or run assemble_cmd locally.",
        }

    s1 = ckpt["stage1_pinning"]["status"] == "solved"
    s2 = ckpt["stage2_round1"]["status"] == "solved"
    s3 = ckpt["stage3_round2"]["status"] == "solved"

    stage_for_idx: Dict[int, str] = {}
    note = ""
    if not s1:
        phase = "pinning"
        for i in range(len(workers)):
            stage_for_idx[i] = "pinning"
        note = (
            "Stage 1 (Pinning) active: run all workers concurrently. As soon as ANY worker finds a Pinning hit, "
            "stop the others, record it with `checkpoint record-hit --stage pinning ...`, and re-run `fleet plan` "
            "to split Round 1 and Round 2 in parallel."
        )
    elif (not s2) and (not s3):
        phase = "round1_and_round2_parallel"
        if len(workers) == 1:
            stage_for_idx[0] = "round1"
            note = (
                "Stage 1 (Pinning) is solved! Round 1 & Round 2 are independent — add a 2nd GPU/provider "
                "to run Round 2 simultaneously."
            )
        else:
            # Weight-balanced greedy partition so both round1 and round2 always receive >= 1 worker.
            r1_weight = 0
            r2_weight = 0
            order = sorted(range(len(workers)), key=lambda idx: (-workers[idx]["weight"], idx))
            for idx in order:
                if r1_weight <= r2_weight:
                    stage_for_idx[idx] = "round1"
                    r1_weight += workers[idx]["weight"]
                else:
                    stage_for_idx[idx] = "round2"
                    r2_weight += workers[idx]["weight"]
            note = (
                "Stage 1 (Pinning) is solved! Workers are automatically split across Round 1 and Round 2 in parallel "
                "(using the same fixed sequence & locktime)."
            )
    else:
        remaining = "round1" if not s2 else "round2"
        phase = f"{remaining}_only"
        for i in range(len(workers)):
            stage_for_idx[i] = remaining
        note = f"Final stage ({remaining}) active: all workers are searching non-overlapping ranges on {remaining}."

    token = encode_bundle_token(bundle)
    fixed_seq = _validate_u32(ckpt["stage1_pinning"]["sequence"], "sequence") if s1 else None
    fixed_lt = _validate_u32(ckpt["stage1_pinning"]["locktime"], "locktime") if s1 else None

    # Allocate against a copy first so a mid-loop error never leaves ckpt partially mutated.
    working = copy.deepcopy(ckpt)
    assignments: List[Dict[str, Any]] = []
    for i, w in enumerate(workers):
        stage = stage_for_idx[i]
        chunk_size = base_size * int(w["weight"])
        start, end = claim_non_overlapping_range(
            working,
            stage,
            chunk_size,
            worker=w["id"],
            ckpt_path=None,
        )
        assignments.append({
            "worker": w["id"],
            "provider": w["provider"],
            "label": w["label"],
            "weight": w["weight"],
            "stage": stage,
            "range_start": start,
            "range_end": end,
            "fixed_sequence": fixed_seq,
            "fixed_locktime": fixed_lt,
            "record_hit_cmd": _build_worker_record_hit_cmd(w["id"], stage, checkpoint_arg=checkpoint_arg),
            "launch_instructions": _build_worker_launch_instructions(
                bundle,
                token,
                provider=w["provider"],
                worker_id=w["id"],
                stage=stage,
                start=start,
                end=end,
                fixed_sequence=fixed_seq,
                fixed_locktime=fixed_lt,
                bundle_path=bundle_path,
            ),
        })

    ckpt.clear()
    ckpt.update(working)
    if ckpt_path is not None:
        save_checkpoint_atomic(ckpt_path, ckpt)

    return {
        "bundle_sha256": bhash,
        "phase": phase,
        "summary": summarize_checkpoint(ckpt),
        "fixed_sequence": fixed_seq,
        "fixed_locktime": fixed_lt,
        "assignments": assignments,
        "note": note,
    }


def format_fleet_plan_text(plan: Dict[str, Any]) -> str:
    """Formats a `plan_multi_gpu_fleet` result into copy-paste worker cards."""
    lines: List[str] = [
        "=== QSB MULTI-GPU FLEET PLAN (ZERO PRIVATE KEYS — PUBLIC BUNDLE AUDIT: PASS) ===",
        f"Bundle SHA-256: {plan['bundle_sha256']}",
        f"Phase:          {plan['phase']}",
        f"Progress:       {plan['summary']['completed_stages']}/{plan['summary']['total_stages']} stages solved",
    ]
    if plan.get("fixed_sequence") is not None and plan.get("fixed_locktime") is not None:
        lines.append(
            f"Fixed Pinning:  sequence={plan['fixed_sequence']}, locktime={plan['fixed_locktime']}"
        )
    if plan.get("note"):
        lines.append(f"Next step:      {plan['note']}")

    if plan["phase"] == "complete":
        lines.extend([
            "",
            "# Export Mastercoin-Qt compatible gpu_solution.json (load via Quantum tab Alt+0 -> Load GPU Solution JSON...):",
            plan["export_solution_cmd"],
            "",
            "# Or assemble & verify directly via CLI:",
            plan["assemble_cmd"],
        ])
        return "\n".join(lines) + "\n"

    for idx, a in enumerate(plan["assignments"], start=1):
        lines.extend([
            "",
            f"--- Worker {idx}: {a['worker']} (weight={a['weight']}, stage={a['stage']}) ---",
            a["launch_instructions"].rstrip(),
            "# When this worker finds a hit, record it locally:",
            a["record_hit_cmd"],
        ])
    return "\n".join(lines) + "\n"


def merge_checkpoints(
    checkpoints: List[Dict[str, Any]],
    *,
    prefer_first: bool = False,
    out_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Merges multiple `grind_checkpoint.json` files from mixed GPUs/providers/collaborators.

    Safety invariants:
    - Refuses any checkpoint containing secret-like keys or mismatched `bundle_sha256` /
      `funding_txid` / `funding_vout` / `dest_address`.
    - Refuses conflicting solved Pinning `(sequence, locktime)` or Round 1/2 indices unless
      `prefer_first=True`.
    - Cryptographic binding: Round 1 and Round 2 hits depend on Stage 1's `(sequence, locktime)`,
      so Round 1/2 hits and ranges are ONLY imported from checkpoints whose `stage1_pinning`
      is solved with the exact same `(sequence, locktime)` as the merged checkpoint.
    """
    if not checkpoints:
        raise ValueError("merge_checkpoints requires at least one checkpoint")

    required_stages = ("stage1_pinning", "stage2_round1", "stage3_round2")
    validated: List[Dict[str, Any]] = []
    for idx, ck in enumerate(checkpoints):
        if not isinstance(ck, dict) or ck.get("schema") != CHECKPOINT_SCHEMA:
            raise ValueError(f"checkpoint[{idx}] has invalid schema (expected '{CHECKPOINT_SCHEMA}')")
        _audit_no_secrets(ck, context=f"checkpoint[{idx}]")
        for sk in required_stages:
            st = ck.get(sk)
            if not isinstance(st, dict) or st.get("status") not in ("pending", "solved"):
                raise ValueError(f"checkpoint[{idx}] has malformed stage '{sk}'")
        if ck["stage1_pinning"]["status"] != "solved" and (
            ck["stage2_round1"]["status"] == "solved" or ck["stage3_round2"]["status"] == "solved"
        ):
            raise ValueError(
                f"checkpoint[{idx}] marks round1/round2 solved without a solved stage1_pinning"
            )
        validated.append(ck)

    base = validated[0]
    bhash = base.get("bundle_sha256")
    txid = base.get("funding_txid")
    vout = base.get("funding_vout")
    dest = base.get("dest_address")
    if not bhash or not txid or vout is None or not dest:
        raise ValueError("checkpoint[0] is missing required bundle metadata")

    for idx, ck in enumerate(validated[1:], start=1):
        if (
            ck.get("bundle_sha256") != bhash
            or ck.get("funding_txid") != txid
            or ck.get("funding_vout") != vout
            or ck.get("dest_address") != dest
        ):
            raise ValueError(
                f"checkpoint[{idx}] belongs to a different grind_bundle.json "
                f"(expected {str(bhash)[:12]}, found {str(ck.get('bundle_sha256', ''))[:12]})"
            )

    # 1. Merge Stage 1 (Pinning) first.
    merged_seq: Optional[int] = None
    merged_lt: Optional[int] = None
    pinning_solved = False
    for idx, ck in enumerate(validated):
        st1 = ck["stage1_pinning"]
        if st1["status"] == "solved":
            seq = _validate_u32(st1.get("sequence"), f"checkpoint[{idx}].stage1_pinning.sequence")
            lt = _validate_u32(st1.get("locktime"), f"checkpoint[{idx}].stage1_pinning.locktime")
            if not pinning_solved:
                merged_seq = seq
                merged_lt = lt
                pinning_solved = True
            elif (seq, lt) != (merged_seq, merged_lt):
                if not prefer_first:
                    raise ValueError(
                        f"conflicting stage1_pinning solutions: ({merged_seq}, {merged_lt}) vs ({seq}, {lt}); "
                        "pass --prefer-first to keep the first checkpoint's pinning hit"
                    )

    # 2. Only checkpoints whose solved pinning matches (merged_seq, merged_lt) may contribute round1/round2.
    eligible_for_rounds: List[bool] = []
    for ck in validated:
        st1 = ck["stage1_pinning"]
        if pinning_solved and st1["status"] == "solved":
            ck_seq = _validate_u32(st1.get("sequence"), "sequence")
            ck_lt = _validate_u32(st1.get("locktime"), "locktime")
            eligible_for_rounds.append((ck_seq, ck_lt) == (merged_seq, merged_lt))
        else:
            eligible_for_rounds.append(False)

    merged_r1: Optional[List[int]] = None
    merged_r2: Optional[List[int]] = None
    for idx, ck in enumerate(validated):
        if not eligible_for_rounds[idx]:
            continue
        for sk, stage_name in (("stage2_round1", "round1"), ("stage3_round2", "round2")):
            st = ck[sk]
            if st["status"] == "solved":
                idxs = _validate_hors_indices(st.get("indices"))
                current = merged_r1 if stage_name == "round1" else merged_r2
                if current is None:
                    if stage_name == "round1":
                        merged_r1 = idxs
                    else:
                        merged_r2 = idxs
                elif idxs != current:
                    if not prefer_first:
                        raise ValueError(
                            f"conflicting {stage_name} indices across checkpoints: {current} vs {idxs}; "
                            "pass --prefer-first to keep the first checkpoint's hit"
                        )

    def _merge_ranges(stage_key: str, *, require_round_eligibility: bool) -> List[Dict[str, Any]]:
        dedup: Dict[Tuple[int, int, str], Dict[str, Any]] = {}
        for idx, ck in enumerate(validated):
            if require_round_eligibility and not eligible_for_rounds[idx]:
                continue
            for r in ck[stage_key].get("ranges_claimed", []) or []:
                if not isinstance(r, dict):
                    raise ValueError(f"checkpoint[{idx}].{stage_key}.ranges_claimed entry must be an object")
                start_val = r.get("start")
                end_val = r.get("end")
                if (
                    isinstance(start_val, bool)
                    or isinstance(end_val, bool)
                    or not isinstance(start_val, int)
                    or not isinstance(end_val, int)
                    or start_val < 0
                    or end_val <= start_val
                ):
                    raise ValueError(f"checkpoint[{idx}].{stage_key} has invalid range [{start_val}, {end_val})")
                worker_val = str(r.get("worker", "gpu-worker"))
                key = (start_val, end_val, worker_val)
                if key not in dedup:
                    dedup[key] = {
                        "start": start_val,
                        "end": end_val,
                        "worker": worker_val,
                        "claimed_utc": r.get("claimed_utc", _now_utc_iso()),
                    }
        return [dedup[k] for k in sorted(dedup.keys())]

    merged_workers: List[Dict[str, Any]] = []
    seen_workers = set()
    for idx, ck in enumerate(validated):
        for w in ck.get("workers", []) or []:
            if not isinstance(w, dict):
                continue
            st_name = w.get("stage")
            if st_name in ("round1", "round2") and not eligible_for_rounds[idx]:
                continue
            if st_name == "pinning" and pinning_solved and ck["stage1_pinning"]["status"] == "solved":
                ck_seq = _validate_u32(ck["stage1_pinning"].get("sequence"), "sequence")
                ck_lt = _validate_u32(ck["stage1_pinning"].get("locktime"), "locktime")
                if (ck_seq, ck_lt) != (merged_seq, merged_lt):
                    continue
            w_key = (
                st_name,
                w.get("worker"),
                w.get("recorded_utc"),
                w.get("wall_secs"),
                w.get("cost_usd"),
            )
            if w_key not in seen_workers:
                seen_workers.add(w_key)
                merged_workers.append(copy.deepcopy(w))

    created_candidates = [str(ck["created_utc"]) for ck in validated if ck.get("created_utc")]
    created_utc = min(created_candidates) if created_candidates else _now_utc_iso()
    now = _now_utc_iso()

    merged: Dict[str, Any] = {
        "schema": CHECKPOINT_SCHEMA,
        "bundle_sha256": bhash,
        "funding_txid": txid,
        "funding_vout": vout,
        "dest_address": dest,
        "created_utc": created_utc,
        "updated_utc": now,
        "stage1_pinning": {
            "status": "solved" if pinning_solved else "pending",
            "sequence": merged_seq,
            "locktime": merged_lt,
            "ranges_claimed": _merge_ranges("stage1_pinning", require_round_eligibility=False),
        },
        "stage2_round1": {
            "status": "solved" if merged_r1 is not None else "pending",
            "indices": merged_r1,
            "ranges_claimed": _merge_ranges("stage2_round1", require_round_eligibility=True),
        },
        "stage3_round2": {
            "status": "solved" if merged_r2 is not None else "pending",
            "indices": merged_r2,
            "ranges_claimed": _merge_ranges("stage3_round2", require_round_eligibility=True),
        },
        "workers": merged_workers,
    }
    if out_path is not None:
        save_checkpoint_atomic(out_path, merged)
    return merged


MAX_COORDINATOR_BODY_BYTES = 65_536
DEFAULT_PINNING_LEASE_SIZE = 50_000_000
DEFAULT_ROUND_LEASE_SIZE = 50_000
MAX_PINNING_LEASE_SIZE = 500_000_000
MAX_ROUND_LEASE_SIZE = 1_000_000


class FleetCoordinator:
    """Thread-safe zero-secret lease coordinator for live multi-GPU QSB grinding.

    - Dynamically leases non-overlapping chunks across local PCs, RunPod, Vast.ai,
      Colab, Morpheus, and collaborators.
    - Automatically reclaims expired leases if a remote GPU disconnects.
    - Immediately signals `stop: true` on `/v1/heartbeat` when another worker solves
      the active stage, flipping the fleet to Round 1 & Round 2 in parallel automatically.
    - Persists every stage hit atomically to `grind_checkpoint.json` and auto-exports
      a Mastercoin-Qt compatible `gpu_solution.json` once all 3 stages are solved.
    """

    def __init__(
        self,
        bundle: Dict[str, Any],
        ckpt_path: Path,
        *,
        token: str,
        solution_out: Optional[Path] = None,
        lease_secs: float = 900.0,
        pinning_chunk: int = DEFAULT_PINNING_LEASE_SIZE,
        round_chunk: int = DEFAULT_ROUND_LEASE_SIZE,
        seq_base: int = 0x80000000,
        lt_min: int = 500_000_000,
        lt_span: int = 1_000_000_000,
        verify_hits: bool = True,
        test_prefix_bytes: int = 0,
    ) -> None:
        ok, errs = audit_public_bundle(bundle)
        if not ok:
            raise ValueError("; ".join(errs))
        if not token or len(token) < 16:
            raise ValueError("coordinator token must be at least 16 characters")
        if lease_secs <= 0:
            raise ValueError("lease_secs must be positive")

        self.bundle = copy.deepcopy(bundle)
        self.bundle_sha256 = compute_bundle_sha256(self.bundle)
        self.ckpt_path = Path(ckpt_path)
        self.solution_out = Path(solution_out) if solution_out is not None else None
        self.token = token
        self.lease_secs = float(lease_secs)
        self.pinning_chunk = max(1, int(pinning_chunk))
        self.round_chunk = max(1, int(round_chunk))
        self.seq_base = int(seq_base)
        self.lt_min = int(lt_min)
        self.lt_span = int(lt_span)
        self.verify_hits = bool(verify_hits)
        self.test_prefix_bytes = int(test_prefix_bytes)

        self._lock = threading.Lock()
        self.ckpt = init_checkpoint(self.bundle, self.ckpt_path)
        self._active_leases: Dict[str, Dict[str, Any]] = {}
        self._round_toggle = 0
        self._solution_exported = False
        if summarize_checkpoint(self.ckpt)["ready_to_assemble"] and self.solution_out is not None:
            export_qt_solution(self.ckpt, out_path=self.solution_out)
            self._solution_exported = True

    def check_token(self, auth_header: Optional[str]) -> bool:
        if not auth_header or not auth_header.startswith("Bearer "):
            return False
        provided = auth_header[7:].strip()
        return hmac.compare_digest(provided.encode("utf-8"), self.token.encode("utf-8"))

    def _prune_solved_leases_locked(self) -> None:
        to_remove = []
        for lid, lease in self._active_leases.items():
            skey = _stage_key(lease["stage"])
            if self.ckpt[skey]["status"] == "solved":
                to_remove.append(lid)
        for lid in to_remove:
            self._active_leases.pop(lid, None)

    def _choose_stage_locked(self) -> Optional[str]:
        summary = summarize_checkpoint(self.ckpt)
        if summary["ready_to_assemble"]:
            return None
        nxt = summary["next_stages"]
        if len(nxt) == 1:
            return nxt[0]
        # Balance active workers between round1 and round2 in parallel
        now = time.monotonic()
        r1_active = sum(
            1 for l in self._active_leases.values()
            if l["stage"] == "round1" and l["expires_mono"] > now
        )
        r2_active = sum(
            1 for l in self._active_leases.values()
            if l["stage"] == "round2" and l["expires_mono"] > now
        )
        if r1_active < r2_active:
            return "round1"
        if r2_active < r1_active:
            return "round2"
        stage = "round1" if (self._round_toggle % 2 == 0) else "round2"
        self._round_toggle += 1
        return stage

    def status(self) -> Dict[str, Any]:
        with self._lock:
            self._prune_solved_leases_locked()
            now = time.monotonic()
            active = [
                {
                    "lease_id": lid,
                    "worker": l["worker"],
                    "stage": l["stage"],
                    "start": l["start"],
                    "end": l["end"],
                    "expired": l["expires_mono"] <= now,
                }
                for lid, l in self._active_leases.items()
            ]
            return {
                "summary": summarize_checkpoint(self.ckpt),
                "active_leases": active,
                "solution_exported": self._solution_exported,
                "solution_out": str(self.solution_out) if self.solution_out else None,
            }

    def lease_work(self, worker: str, requested_size: Optional[int] = None) -> Dict[str, Any]:
        wname = str(worker or "gpu-worker").strip()[:64] or "gpu-worker"
        _audit_no_secrets({"worker": wname}, context="lease_request")
        with self._lock:
            self._prune_solved_leases_locked()
            stage = self._choose_stage_locked()
            if stage is None:
                return {"action": "done", "summary": summarize_checkpoint(self.ckpt)}

            now = time.monotonic()
            # Reclaim any expired lease for this stage first so dead workers never leave holes
            for old_lid, old in list(self._active_leases.items()):
                if old["stage"] == stage and old["expires_mono"] <= now:
                    self._active_leases.pop(old_lid, None)
                    new_lid = secrets.token_hex(12)
                    lease = {
                        "lease_id": new_lid,
                        "worker": wname,
                        "stage": stage,
                        "start": old["start"],
                        "end": old["end"],
                        "reclaimed_from": old["worker"],
                        "expires_mono": now + self.lease_secs,
                    }
                    self._active_leases[new_lid] = lease
                    return self._format_lease_response_locked(lease)

            default_sz = self.pinning_chunk if stage == "pinning" else self.round_chunk
            max_sz = MAX_PINNING_LEASE_SIZE if stage == "pinning" else MAX_ROUND_LEASE_SIZE
            if requested_size is not None and not isinstance(requested_size, bool):
                size = max(1, min(int(requested_size), max_sz))
            else:
                size = default_sz

            start, end = claim_non_overlapping_range(
                self.ckpt, stage, size, worker=wname, ckpt_path=self.ckpt_path,
                seq_base=self.seq_base, lt_span=self.lt_span,
            )
            lid = secrets.token_hex(12)
            lease = {
                "lease_id": lid,
                "worker": wname,
                "stage": stage,
                "start": start,
                "end": end,
                "expires_mono": now + self.lease_secs,
            }
            self._active_leases[lid] = lease
            return self._format_lease_response_locked(lease)

    def _format_lease_response_locked(self, lease: Dict[str, Any]) -> Dict[str, Any]:
        stage = lease["stage"]
        fixed_seq = self.ckpt["stage1_pinning"]["sequence"] if stage != "pinning" else None
        fixed_lt = self.ckpt["stage1_pinning"]["locktime"] if stage != "pinning" else None
        return {
            "action": "work",
            "lease_id": lease["lease_id"],
            "stage": stage,
            "start": lease["start"],
            "end": lease["end"],
            "fixed_sequence": fixed_seq,
            "fixed_locktime": fixed_lt,
            "seq_base": self.seq_base,
            "lt_min": self.lt_min,
            "lt_span": self.lt_span,
            "lease_secs": self.lease_secs,
            "reclaimed_from": lease.get("reclaimed_from"),
        }

    def heartbeat(self, lease_id: str, worker: str) -> Dict[str, Any]:
        with self._lock:
            self._prune_solved_leases_locked()
            lease = self._active_leases.get(lease_id)
            if lease is None:
                # Stage was solved by another worker or lease expired
                return {"ok": True, "stop": True, "summary": summarize_checkpoint(self.ckpt)}
            skey = _stage_key(lease["stage"])
            if self.ckpt[skey]["status"] == "solved":
                self._active_leases.pop(lease_id, None)
                return {"ok": True, "stop": True, "summary": summarize_checkpoint(self.ckpt)}
            lease["expires_mono"] = time.monotonic() + self.lease_secs
            lease["last_worker"] = str(worker or lease["worker"])[:64]
            return {"ok": True, "stop": False, "summary": summarize_checkpoint(self.ckpt)}

    def submit_hit(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        _audit_no_secrets(payload, context="hit_payload")
        stage = payload.get("stage")
        if stage not in ("pinning", "round1", "round2"):
            raise ValueError(f"invalid stage '{stage}'")
        worker = str(payload.get("worker", "gpu-worker"))[:64]
        lease_id = payload.get("lease_id")
        wall_secs = payload.get("wall_secs")
        cost_usd = payload.get("cost_usd")

        with self._lock:
            skey = _stage_key(stage)
            if self.ckpt[skey]["status"] == "solved":
                # Already solved by another racing worker — idempotent acknowledge
                if lease_id:
                    self._active_leases.pop(lease_id, None)
                return {
                    "accepted": False,
                    "duplicate": True,
                    "summary": summarize_checkpoint(self.ckpt),
                }

            seq = payload.get("sequence") if stage == "pinning" else self.ckpt["stage1_pinning"]["sequence"]
            lt = payload.get("locktime") if stage == "pinning" else self.ckpt["stage1_pinning"]["locktime"]
            idxs = payload.get("indices") if stage != "pinning" else None

            if stage != "pinning" and self.ckpt["stage1_pinning"]["status"] != "solved":
                raise ValueError("cannot submit round1/round2 hit before stage1_pinning is solved")

            if self.verify_hits and "full_script_hex" in self.bundle:
                qsb_dir = str(Path(__file__).resolve().parent)
                if qsb_dir not in sys.path:
                    sys.path.insert(0, qsb_dir)
                import qsb_gpu_runner as qgr  # lazy import keeps qsb_cloud_gpu standalone

                ok_hit, msg = qgr.verify_stage_hit_local(
                    self.bundle,
                    stage,
                    sequence=seq,
                    locktime=lt,
                    indices=idxs,
                    test_prefix_bytes=self.test_prefix_bytes,
                )
                if not ok_hit:
                    raise ValueError(f"submitted hit failed cryptographic verification: {msg}")

            record_stage_hit(
                self.ckpt,
                stage,
                sequence=seq if stage == "pinning" else None,
                locktime=lt if stage == "pinning" else None,
                indices=idxs if stage != "pinning" else None,
                worker=worker,
                wall_secs=wall_secs,
                cost_usd=cost_usd,
                ckpt_path=self.ckpt_path,
            )
            self._prune_solved_leases_locked()
            summary = summarize_checkpoint(self.ckpt)
            if summary["ready_to_assemble"] and self.solution_out is not None:
                export_qt_solution(self.ckpt, out_path=self.solution_out)
                self._solution_exported = True
            return {
                "accepted": True,
                "duplicate": False,
                "summary": summary,
                "solution_exported": self._solution_exported,
            }


def create_fleet_server(
    coordinator: FleetCoordinator,
    bind: str = "127.0.0.1",
    port: int = 8765,
    *,
    quiet: bool = False,
) -> http.server.ThreadingHTTPServer:
    """Creates a hardened stdlib `ThreadingHTTPServer` bound to `coordinator`."""

    class FleetHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            if not quiet:
                super().log_message(fmt, *args)

        def _send_json(self, code: int, obj: Dict[str, Any]) -> None:
            raw = (json.dumps(obj) + "\n").encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _require_auth(self) -> bool:
            if not coordinator.check_token(self.headers.get("Authorization")):
                self._send_json(401, {"error": "unauthorized"})
                return False
            return True

        def _read_json_body(self) -> Optional[Dict[str, Any]]:
            cl_raw = self.headers.get("Content-Length", "0")
            try:
                cl = int(cl_raw)
            except ValueError:
                self._send_json(400, {"error": "invalid Content-Length"})
                return None
            if cl < 0 or cl > MAX_COORDINATOR_BODY_BYTES:
                self._send_json(413, {"error": f"request body exceeds {MAX_COORDINATOR_BODY_BYTES} bytes"})
                return None
            body = self.rfile.read(cl) if cl > 0 else b"{}"
            try:
                data = json.loads(body.decode("utf-8"))
            except Exception:
                self._send_json(400, {"error": "malformed JSON body"})
                return None
            if not isinstance(data, dict):
                self._send_json(400, {"error": "JSON body must be an object"})
                return None
            return data

        def do_GET(self) -> None:
            if not self._require_auth():
                return
            if self.path == "/v1/status":
                self._send_json(200, coordinator.status())
            elif self.path == "/v1/bundle":
                self._send_json(200, {"bundle_sha256": coordinator.bundle_sha256, "bundle": coordinator.bundle})
            else:
                self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            if not self._require_auth():
                return
            data = self._read_json_body()
            if data is None:
                return
            try:
                if self.path == "/v1/lease":
                    resp = coordinator.lease_work(data.get("worker", "gpu-worker"), data.get("size"))
                    self._send_json(200, resp)
                elif self.path == "/v1/heartbeat":
                    resp = coordinator.heartbeat(str(data.get("lease_id", "")), str(data.get("worker", "")))
                    self._send_json(200, resp)
                elif self.path == "/v1/hit":
                    resp = coordinator.submit_hit(data)
                    self._send_json(200, resp)
                else:
                    self._send_json(404, {"error": "not found"})
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})

    class _ReusableThreadingHTTPServer(http.server.ThreadingHTTPServer):
        allow_reuse_address = True

    return _ReusableThreadingHTTPServer((bind, port), FleetHandler)


def detect_local_gpu() -> Dict[str, Any]:
    """Detects whether a local NVIDIA CUDA GPU toolchain is present."""
    nvidia_smi = shutil.which("nvidia-smi")
    nvcc = shutil.which("nvcc")
    return {
        "has_nvidia_smi": nvidia_smi is not None,
        "has_nvcc": nvcc is not None,
        "local_gpu_ready": (nvidia_smi is not None and nvcc is not None),
    }


def cmd_export_paste(args: argparse.Namespace) -> None:
    bundle = json.loads(Path(args.bundle).read_text(encoding="utf-8"))
    ok, errs = audit_public_bundle(bundle)
    if not ok:
        for e in errs:
            print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)

    print("=== PUBLIC-ONLY BUNDLE AUDIT: PASS (zero private keys or HORS preimages) ===")
    if args.provider == "colab":
        print(build_copy_paste_command(bundle, provider="colab"))
    elif args.provider == "morpheus":
        print("# Private Decentralized GPU (Morpheus / Lumerin — no Google account required):")
        print("# Configure your Morpheus/Lumerin endpoint in mastercoin.conf or pass --provider morpheus")
        print(f"# Funding outpoint: {bundle['funding_txid']}:{bundle['funding_vout']}")
        print(f"# Destination:      {bundle['dest_address']}")
        print(f"# Public token:     {encode_bundle_token(bundle)}")
    else:
        print("# Copy-paste this 1-liner onto RunPod, Vast.ai, Lambda, or any rented CUDA GPU box:")
        print(build_copy_paste_command(bundle, provider="generic"))


def cmd_audit(args: argparse.Namespace) -> None:
    bundle = json.loads(Path(args.bundle).read_text(encoding="utf-8"))
    ok, errs = audit_public_bundle(bundle)
    if ok:
        print("AUDIT PASS: bundle is public-only (zero secret fields detected).")
        sys.exit(0)
    for e in errs:
        print(f"AUDIT FAIL: {e}", file=sys.stderr)
    sys.exit(1)


def cmd_status(_args: argparse.Namespace) -> None:
    info = detect_local_gpu()
    info["colab_one_click_url"] = COLAB_NOTEBOOK_URL
    print(json.dumps(info, indent=2))


def cmd_fleet(args: argparse.Namespace) -> None:
    if args.fleet_cmd == "plan":
        bundle = json.loads(Path(args.bundle).read_text(encoding="utf-8"))
        ckpt_path = Path(args.checkpoint)
        ckpt = init_checkpoint(bundle, ckpt_path)
        workers = parse_worker_specs(args.workers)
        plan = plan_multi_gpu_fleet(
            bundle,
            ckpt,
            workers,
            base_size=args.size,
            ckpt_path=ckpt_path,
            bundle_path=args.bundle,
            checkpoint_arg=args.checkpoint,
        )
        if args.json:
            print(json.dumps(plan, indent=2))
        else:
            print(format_fleet_plan_text(plan), end="")
    elif args.fleet_cmd == "serve":
        bundle = json.loads(Path(args.bundle).read_text(encoding="utf-8"))
        token = args.token or secrets.token_hex(24)
        coord = FleetCoordinator(
            bundle,
            Path(args.checkpoint),
            token=token,
            solution_out=Path(args.solution_out) if args.solution_out else None,
            lease_secs=args.lease_secs,
            pinning_chunk=args.pinning_chunk,
            round_chunk=args.round_chunk,
        )
        server = create_fleet_server(coord, bind=args.bind, port=args.port)
        host, actual_port = server.server_address[:2]
        url = f"http://{host}:{actual_port}"
        print("=== QSB LIVE FLEET COORDINATOR (ZERO PRIVATE KEYS — PUBLIC BUNDLE AUDIT: PASS) ===")
        print(f"Listening:     {url}")
        print(f"Bundle SHA256: {coord.bundle_sha256}")
        print(f"Checkpoint:    {args.checkpoint}")
        print(f"Solution Out:  {args.solution_out}")
        print(f"Bearer Token:  {token}")
        if host not in ("127.0.0.1", "::1", "localhost"):
            print("NOTE: Bound to a non-loopback address. Prefer an SSH tunnel or HTTPS reverse proxy for remote GPUs.")
        print("")
        print("# Paste this 1 command on EVERY GPU box (local PC, RunPod, Vast.ai, friend's PC):")
        print(
            f"python3 contrib/mastercoin/qsb/qsb_gpu_runner.py worker "
            f"--coordinator {shlex.quote(url)} --token {shlex.quote(token)} --worker <GPU_NAME>"
        )
        print("# (Or paste COORDINATOR_URL and COORDINATOR_TOKEN into Step 1 of Google Colab!)")
        print("# Press Ctrl-C to stop.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nShutting down QSB Fleet Coordinator cleanly.")
        finally:
            server.server_close()


def cmd_checkpoint(args: argparse.Namespace) -> None:
    if args.ckpt_cmd == "merge":
        ckpts = [load_checkpoint(Path(p)) for p in args.inputs]
        out_path = Path(args.out)
        merged = merge_checkpoints(ckpts, prefer_first=args.prefer_first, out_path=out_path)
        print(json.dumps(summarize_checkpoint(merged), indent=2))
        return

    ckpt_path = Path(args.checkpoint)
    if args.ckpt_cmd == "init":
        bundle = json.loads(Path(args.bundle).read_text(encoding="utf-8"))
        ckpt = init_checkpoint(bundle, ckpt_path)
        print(json.dumps(summarize_checkpoint(ckpt), indent=2))
    elif args.ckpt_cmd == "status":
        ckpt = load_checkpoint(ckpt_path)
        print(json.dumps(summarize_checkpoint(ckpt), indent=2))
    elif args.ckpt_cmd == "claim-range":
        ckpt = load_checkpoint(ckpt_path)
        start, end = claim_non_overlapping_range(
            ckpt, args.stage, args.size, worker=args.worker, ckpt_path=ckpt_path
        )
        print(json.dumps({"stage": args.stage, "start": start, "end": end, "worker": args.worker}, indent=2))
    elif args.ckpt_cmd == "record-hit":
        ckpt = load_checkpoint(ckpt_path)
        idxs = json.loads(args.indices) if args.indices else None
        record_stage_hit(
            ckpt,
            args.stage,
            sequence=args.sequence,
            locktime=args.locktime,
            indices=idxs,
            worker=args.worker,
            wall_secs=args.wall_secs,
            cost_usd=args.cost_usd,
            ckpt_path=ckpt_path,
        )
        print(json.dumps(summarize_checkpoint(ckpt), indent=2))
    elif args.ckpt_cmd == "assemble-cmd":
        ckpt = load_checkpoint(ckpt_path)
        print(build_assemble_command(ckpt, bundle_path=args.bundle))
    elif args.ckpt_cmd == "export-solution":
        ckpt = load_checkpoint(ckpt_path)
        out_path = Path(args.out) if args.out else None
        sol = export_qt_solution(ckpt, out_path=out_path)
        if out_path is not None:
            print(
                f"Wrote Mastercoin-Qt GPU solution to {out_path} "
                f"(locktime={sol['locktime']}, sequence={sol['sequence']})."
            )
            print("Load it in Mastercoin-Qt -> Quantum (Alt+0) -> Step 4 -> 'Load GPU Solution JSON...'.")
        else:
            print(json.dumps(sol, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Bulletproof Cloud & Local GPU Launcher for QSB (Quantum-Safe Bitcoin) Grinds"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_audit = sub.add_parser("audit", help="Verify a grind_bundle.json contains zero secret keys")
    p_audit.add_argument("--bundle", required=True, help="Path to grind_bundle.json")
    p_audit.set_defaults(func=cmd_audit)

    p_exp = sub.add_parser(
        "export-paste",
        help="Audit and emit a 1-line copy-paste token/command for Colab, RunPod/Vast.ai, or Morpheus",
    )
    p_exp.add_argument("--bundle", required=True, help="Path to grind_bundle.json")
    p_exp.add_argument(
        "--provider",
        choices=("colab", "runpod", "morpheus"),
        default="colab",
        help="Target GPU provider format (default: colab)",
    )
    p_exp.set_defaults(func=cmd_export_paste)

    p_st = sub.add_parser("status", help="Check local CUDA GPU readiness and print 1-click Colab URL")
    p_st.set_defaults(func=cmd_status)

    p_fl = sub.add_parser(
        "fleet",
        help="Combine multiple GPUs, cloud providers, or collaborators on one QSB grind",
    )
    fl_sub = p_fl.add_subparsers(dest="fleet_cmd", required=True)

    p_fl_plan = fl_sub.add_parser(
        "plan",
        help="Assign non-overlapping ranges & copy-paste payloads across a mixed GPU fleet",
    )
    p_fl_plan.add_argument("--bundle", required=True, help="Path to public-only grind_bundle.json")
    p_fl_plan.add_argument(
        "--workers",
        required=True,
        help=(
            "Comma-separated workers '<provider>:<label>[:<weight>]' "
            "(e.g. 'local:rtx4090:2,runpod:8x4090:8,colab:a100:2,peer:david-4060:1')"
        ),
    )
    p_fl_plan.add_argument("--checkpoint", default="grind_checkpoint.json")
    p_fl_plan.add_argument(
        "--size",
        type=int,
        default=100_000_000,
        help="Base search range per weight unit (default: 100000000)",
    )
    p_fl_plan.add_argument("--json", action="store_true", help="Emit machine-readable JSON plan")
    p_fl_plan.set_defaults(func=cmd_fleet)

    p_fl_srv = fl_sub.add_parser(
        "serve",
        help="Start live zero-secret HTTP coordinator for auto-switching multi-GPU workers",
    )
    p_fl_srv.add_argument("--bundle", required=True, help="Path to public-only grind_bundle.json")
    p_fl_srv.add_argument("--checkpoint", default="grind_checkpoint.json")
    p_fl_srv.add_argument("--solution-out", default="gpu_solution.json")
    p_fl_srv.add_argument("--bind", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_fl_srv.add_argument("--port", type=int, default=8765, help="Bind port (default: 8765)")
    p_fl_srv.add_argument("--token", default="", help="Bearer auth token (auto-generated if omitted)")
    p_fl_srv.add_argument("--lease-secs", type=float, default=900.0, help="Lease TTL before auto-reclaim")
    p_fl_srv.add_argument("--pinning-chunk", type=int, default=DEFAULT_PINNING_LEASE_SIZE)
    p_fl_srv.add_argument("--round-chunk", type=int, default=DEFAULT_ROUND_LEASE_SIZE)
    p_fl_srv.set_defaults(func=cmd_fleet)

    p_ck = sub.add_parser("checkpoint", help="Crash-proof checkpoint & resume across Colab/GPU restarts")
    ck_sub = p_ck.add_subparsers(dest="ckpt_cmd", required=True)

    p_ck_init = ck_sub.add_parser("init", help="Initialize or verify a grind_checkpoint.json for a bundle")
    p_ck_init.add_argument("--bundle", required=True)
    p_ck_init.add_argument("--checkpoint", default="grind_checkpoint.json")
    p_ck_init.set_defaults(func=cmd_checkpoint)

    p_ck_st = ck_sub.add_parser("status", help="Show completed stages and next stage(s) to resume")
    p_ck_st.add_argument("--checkpoint", default="grind_checkpoint.json")
    p_ck_st.set_defaults(func=cmd_checkpoint)

    p_ck_claim = ck_sub.add_parser("claim-range", help="Claim next non-overlapping range for a resumed/parallel GPU")
    p_ck_claim.add_argument("--checkpoint", default="grind_checkpoint.json")
    p_ck_claim.add_argument("--stage", choices=("pinning", "round1", "round2"), required=True)
    p_ck_claim.add_argument("--size", type=int, default=1_000_000_000)
    p_ck_claim.add_argument("--worker", default="gpu-worker")
    p_ck_claim.set_defaults(func=cmd_checkpoint)

    p_ck_hit = ck_sub.add_parser("record-hit", help="Atomically record a solved stage result")
    p_ck_hit.add_argument("--checkpoint", default="grind_checkpoint.json")
    p_ck_hit.add_argument("--stage", choices=("pinning", "round1", "round2"), required=True)
    p_ck_hit.add_argument("--sequence", type=int, default=None)
    p_ck_hit.add_argument("--locktime", type=int, default=None)
    p_ck_hit.add_argument("--indices", default=None, help="JSON list of 9 HORS indices (for round1/round2)")
    p_ck_hit.add_argument("--worker", default="gpu-worker")
    p_ck_hit.add_argument("--wall-secs", type=float, default=None)
    p_ck_hit.add_argument("--cost-usd", type=float, default=None)
    p_ck_hit.set_defaults(func=cmd_checkpoint)

    p_ck_merge = ck_sub.add_parser(
        "merge",
        help="Merge multiple checkpoints from separate GPUs/providers/collaborators into one",
    )
    p_ck_merge.add_argument("--out", required=True, help="Output merged checkpoint JSON path")
    p_ck_merge.add_argument(
        "--prefer-first",
        action="store_true",
        help="If two checkpoints solved the same stage differently, keep the first one (drops mismatched Round 1/2)",
    )
    p_ck_merge.add_argument("inputs", nargs="+", help="Checkpoint JSON files to merge")
    p_ck_merge.set_defaults(func=cmd_checkpoint)

    p_ck_sol = ck_sub.add_parser(
        "export-solution",
        help="Export Mastercoin-Qt compatible gpu_solution.json once all 3 stages are solved",
    )
    p_ck_sol.add_argument("--checkpoint", default="grind_checkpoint.json")
    p_ck_sol.add_argument("--out", default=None, help="Output path (default: print JSON to stdout)")
    p_ck_sol.set_defaults(func=cmd_checkpoint)

    p_ck_asm = ck_sub.add_parser("assemble-cmd", help="Print local assemble command once all 3 stages are solved")
    p_ck_asm.add_argument("--checkpoint", default="grind_checkpoint.json")
    p_ck_asm.add_argument("--bundle", default="grind_bundle.json")
    p_ck_asm.set_defaults(func=cmd_checkpoint)

    args = parser.parse_args()
    try:
        args.func(args)
    except (ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
