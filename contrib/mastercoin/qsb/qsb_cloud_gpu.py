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
import datetime
import hashlib
import json
import os
import shlex
import shutil
import sys
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

COLAB_NOTEBOOK_URL = (
    "https://colab.research.google.com/github/mastercoin-MSC/mastercoin-core/"
    "blob/maintained/contrib/mastercoin/qsb/qsb_colab_grinder.ipynb"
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


ALLOWED_PUBLIC_PREIMAGE_KEYS = frozenset({"txin0_preimage_hex", "contains_preimages"})


def audit_public_bundle(bundle: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """Audits a QSB grind bundle to ensure it contains zero secret fields and all required public fields."""
    errors: List[str] = []
    if not isinstance(bundle, dict):
        return False, ["bundle must be a JSON object"]

    if "contains_preimages" in bundle and bundle["contains_preimages"] is not False:
        errors.append("REFUSED: bundle marks contains_preimages != false")

    for key_path in _walk_keys(bundle):
        leaf = key_path.rsplit(".", 1)[-1].lower()
        if leaf in ALLOWED_PUBLIC_PREIMAGE_KEYS:
            continue
        lower = key_path.lower()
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
U32_MAX = 0xFFFFFFFF


def compute_bundle_sha256(bundle: Dict[str, Any]) -> str:
    canonical = json.dumps(bundle, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _now_utc_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def save_checkpoint_atomic(path: Path, ckpt: Dict[str, Any]) -> None:
    """Writes checkpoint atomically via `.tmp` + `os.replace` so crashes never corrupt state."""
    for key_path in _walk_keys(ckpt):
        leaf = key_path.rsplit(".", 1)[-1].lower()
        if leaf in ALLOWED_PUBLIC_PREIMAGE_KEYS:
            continue
        lower = key_path.lower()
        for bad in FORBIDDEN_SECRET_SUBSTRINGS:
            if bad in lower:
                raise ValueError(f"REFUSED: secret-like key '{key_path}' in checkpoint")
    if "contains_preimages" in ckpt and ckpt["contains_preimages"] is not False:
        raise ValueError("REFUSED: checkpoint contains_preimages is not false")
    ckpt["updated_utc"] = _now_utc_iso()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(ckpt, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def load_checkpoint(path: Path) -> Dict[str, Any]:
    ckpt = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(ckpt, dict) or ckpt.get("schema") != CHECKPOINT_SCHEMA:
        raise ValueError(f"invalid checkpoint schema (expected '{CHECKPOINT_SCHEMA}')")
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
    end = start + size
    if stage == "pinning" and start > U32_MAX:
        raise ValueError("u32 nSequence/nLockTime cursor exhausted")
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


def cmd_checkpoint(args: argparse.Namespace) -> None:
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

    p_ck_asm = ck_sub.add_parser("assemble-cmd", help="Print local assemble command once all 3 stages are solved")
    p_ck_asm.add_argument("--checkpoint", default="grind_checkpoint.json")
    p_ck_asm.add_argument("--bundle", default="grind_bundle.json")
    p_ck_asm.set_defaults(func=cmd_checkpoint)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
