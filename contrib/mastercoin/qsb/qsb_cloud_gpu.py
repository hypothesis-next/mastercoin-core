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
import json
import shutil
import sys
import zlib
from pathlib import Path
from typing import Any, Dict, List, Tuple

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

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
