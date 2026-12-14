#!/usr/bin/env python3
"""Steward consensus activation approval manifest & pre-key scope fence.

Adopted from Ductor (github.com/ductor-io/ductor, PRs #175, #186, #201) by Alex Gibson (realtydev), Apache-2.0, re-implemented for mastercoin-core.

Enforces two off-chain steward key-ceremony invariants before any multisig or
hardware signing callback is invoked for Omni Type 65534 feature activations
or height-gated parameter changes:

1. Scope-first fence (#186): verifies ``manifest["network"] == expected_network``,
   schema/type bounds, and live ``feature_gate_inventory`` consensus rules
   (blocking unknown gates, permanently ``RETIRED`` gates such as
   ``FEES_FEATURE_BLOCK`` and ``MSC_BET_BLOCK`` on every network, and any
   non-``PLANNED`` gate on ``mainnet``) with zero signing-key invocations on
   failure.
2. Role-snapshotted co-signer audit (#175, #201): validates each co-signer's
   authenticated ``actor_id``, bounded 1D ``actor_roles`` snapshot (``1..=16``
   unique non-empty role strings), ISO-8601 ``approved_at_utc`` timestamp,
   zero ``"reject"`` vetoes, and ``>= required_quorum`` distinct approving
   ``actor_id`` principals.

Usage:
    activation_approval_manifest.py --manifest <file> --network <net> [--quorum N] [--repo-root DIR]

Stdlib only.
"""
import argparse
import datetime
import json
import re
import sys
from pathlib import Path

_TOOLS_DIR = str(Path(__file__).resolve().parent)
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)
import feature_gate_inventory  # noqa: E402

MANIFEST_SCHEMA = "mastercoin.activation-approval-manifest/v1"
VALID_NETWORKS = ("mainnet", "testnet", "regtest")
VALID_DECISIONS = ("approve", "reject")
MAX_ACTOR_ROLES = 16
MAX_ROLE_LEN = 128
MAX_ACTOR_ID_LEN = 256
MAX_APPROVAL_RECORDS = 256
NEVER_ACTIVATED_INT_MAX = 2147483647
UINT16_MAX = 0xFFFF
UINT32_MAX = 0xFFFFFFFF
ZERO_SHA256 = "0" * 64

ALLOWED_MANIFEST_KEYS = frozenset({
    "schema",
    "network",
    "target_gate",
    "feature_id",
    "activation_block",
    "min_client_version",
    "stage0_replay_sha256",
    "approvals",
})

ALLOWED_APPROVAL_KEYS = frozenset({
    "actor_id",
    "actor_roles",
    "approved_at_utc",
    "decision",
})

_HEX64_LOWER_RE = re.compile(r"^[0-9a-f]{64}\Z")
_ISO8601_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})?\Z"
)


class ManifestValidationError(ValueError):
    """Raised when an ActivationApprovalManifest fails schema, gate, or quorum checks."""


class ApprovalScopeError(ManifestValidationError):
    """Raised when pre-key network or gate-disposition scope checks fail (#186)."""


def _is_strict_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _has_control_chars(text):
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def validate_iso8601_timestamp(raw, field_name="approved_at_utc"):
    """Validate an ISO-8601 date-time string across Python 3 stdlib versions."""
    if not isinstance(raw, str) or not raw or _has_control_chars(raw):
        raise ManifestValidationError(f"{field_name} must be a non-empty ISO-8601 string")
    m = _ISO8601_RE.match(raw)
    if not m:
        raise ManifestValidationError(
            f"{field_name} '{raw}' is not a valid ISO-8601 date-time string"
        )
    date_part, time_part, frac_part, tz_part = m.groups()
    norm_frac = f".{frac_part[:6].ljust(6, '0')}" if frac_part else ""
    if tz_part == "Z":
        norm_tz = "+00:00"
    elif tz_part:
        norm_tz = tz_part
    else:
        norm_tz = ""
    try:
        datetime.datetime.fromisoformat(f"{date_part}T{time_part}{norm_frac}{norm_tz}")
    except ValueError as exc:
        raise ManifestValidationError(
            f"{field_name} '{raw}' has out-of-range calendar/time fields: {exc}"
        ) from exc


def validate_actor_roles(roles, context="actor_roles"):
    """Enforce Ductor #201 1D role-snapshot bounds: 1..=16 unique non-empty trimmed strings."""
    if not isinstance(roles, list):
        raise ManifestValidationError(f"{context} must be a 1D JSON array (list)")
    for idx, item in enumerate(roles):
        if isinstance(item, (list, tuple, dict, set)):
            raise ManifestValidationError(
                f"{context}[{idx}] must be a string, got nested container (1D list required)"
            )
        if not isinstance(item, str):
            raise ManifestValidationError(
                f"{context}[{idx}] must be a string, got {type(item).__name__}"
            )
        if (
            not item.strip()
            or item != item.strip()
            or len(item) > MAX_ROLE_LEN
            or _has_control_chars(item)
        ):
            raise ManifestValidationError(
                f"{context}[{idx}] must be a non-empty trimmed string <= {MAX_ROLE_LEN} chars without control characters"
            )
    if len(roles) < 1 or len(roles) > MAX_ACTOR_ROLES:
        raise ManifestValidationError(
            f"{context} must contain 1..={MAX_ACTOR_ROLES} roles, got {len(roles)}"
        )
    if len(set(roles)) != len(roles):
        raise ManifestValidationError(f"{context} must not contain duplicate roles")
    return list(roles)


def validate_manifest_schema(manifest):
    """Validate structural, numeric, digest, and co-signer bounds of a manifest dict."""
    if not isinstance(manifest, dict):
        raise ManifestValidationError("manifest must be a JSON object")

    missing = ALLOWED_MANIFEST_KEYS - set(manifest.keys())
    if missing:
        raise ManifestValidationError(
            f"manifest missing required field(s): {', '.join(sorted(missing))}"
        )
    extra = set(manifest.keys()) - ALLOWED_MANIFEST_KEYS
    if extra:
        raise ManifestValidationError(
            f"manifest contains unknown field(s): {', '.join(sorted(extra))}"
        )

    if manifest["schema"] != MANIFEST_SCHEMA:
        raise ManifestValidationError(
            f"invalid schema {manifest['schema']!r} (expected {MANIFEST_SCHEMA!r})"
        )

    network = manifest["network"]
    if not isinstance(network, str) or network not in VALID_NETWORKS:
        raise ApprovalScopeError(
            f"invalid network {network!r} (expected one of {VALID_NETWORKS})"
        )

    target_gate = manifest["target_gate"]
    if (
        not isinstance(target_gate, str)
        or not target_gate.strip()
        or target_gate != target_gate.strip()
        or _has_control_chars(target_gate)
    ):
        raise ManifestValidationError("target_gate must be a non-empty trimmed gate identifier")

    feature_id = manifest["feature_id"]
    if feature_id is not None:
        if not _is_strict_int(feature_id) or feature_id < 0 or feature_id > UINT16_MAX:
            raise ManifestValidationError(
                f"feature_id must be null or an integer in 0..={UINT16_MAX}"
            )

    activation_block = manifest["activation_block"]
    if (
        not _is_strict_int(activation_block)
        or activation_block <= 0
        or activation_block >= NEVER_ACTIVATED_INT_MAX
    ):
        raise ManifestValidationError(
            f"activation_block must be an integer in 1..{NEVER_ACTIVATED_INT_MAX}"
        )

    min_client_version = manifest["min_client_version"]
    if (
        not _is_strict_int(min_client_version)
        or min_client_version < 0
        or min_client_version > UINT32_MAX
    ):
        raise ManifestValidationError(
            f"min_client_version must be an integer in 0..={UINT32_MAX}"
        )

    replay_sha = manifest["stage0_replay_sha256"]
    if not isinstance(replay_sha, str) or not _HEX64_LOWER_RE.match(replay_sha):
        raise ManifestValidationError(
            "stage0_replay_sha256 must be 64 lowercase hexadecimal characters"
        )
    if network == "mainnet" and replay_sha == ZERO_SHA256:
        raise ManifestValidationError(
            "stage0_replay_sha256 must be non-zero on mainnet"
        )

    approvals = manifest["approvals"]
    if (
        not isinstance(approvals, list)
        or len(approvals) < 1
        or len(approvals) > MAX_APPROVAL_RECORDS
    ):
        raise ManifestValidationError(
            f"approvals must be a non-empty list of 1..={MAX_APPROVAL_RECORDS} co-signer records"
        )

    for idx, rec in enumerate(approvals):
        ctx = f"approvals[{idx}]"
        if not isinstance(rec, dict):
            raise ManifestValidationError(f"{ctx} must be a JSON object")
        rec_missing = ALLOWED_APPROVAL_KEYS - set(rec.keys())
        if rec_missing:
            raise ManifestValidationError(
                f"{ctx} missing required field(s): {', '.join(sorted(rec_missing))}"
            )
        rec_extra = set(rec.keys()) - ALLOWED_APPROVAL_KEYS
        if rec_extra:
            raise ManifestValidationError(
                f"{ctx} contains unknown field(s): {', '.join(sorted(rec_extra))}"
            )

        actor_id = rec["actor_id"]
        if (
            not isinstance(actor_id, str)
            or not actor_id.strip()
            or actor_id != actor_id.strip()
            or len(actor_id) > MAX_ACTOR_ID_LEN
            or _has_control_chars(actor_id)
        ):
            raise ManifestValidationError(
                f"{ctx}.actor_id must be a non-empty trimmed string <= {MAX_ACTOR_ID_LEN} chars"
            )

        validate_actor_roles(rec["actor_roles"], context=f"{ctx}.actor_roles")
        validate_iso8601_timestamp(rec["approved_at_utc"], field_name=f"{ctx}.approved_at_utc")

        decision = rec["decision"]
        if not isinstance(decision, str) or decision not in VALID_DECISIONS:
            raise ManifestValidationError(
                f"{ctx}.decision must be one of {VALID_DECISIONS}, got {decision!r}"
            )


def authorize_and_execute_signing(
    manifest,
    expected_network,
    repo_root,
    sign_callback,
    required_quorum=1,
):
    """Enforce the #186 scope-first fence, rules.h/rules.cpp inventory parity, and
    role-snapshotted co-signer quorum BEFORE invoking ``sign_callback(manifest)``.

    Guarantees ``sign_callback`` is invoked 0 times on any scope, schema, gate,
    disposition, veto, or quorum failure.
    """
    if not callable(sign_callback):
        raise ManifestValidationError("sign_callback must be callable")

    # 1. Scope-first network fence (#186) — executes BEFORE schema/disk/key access.
    if not isinstance(expected_network, str) or expected_network not in VALID_NETWORKS:
        raise ApprovalScopeError(
            f"invalid expected_network {expected_network!r} (expected one of {VALID_NETWORKS})"
        )
    if not isinstance(manifest, dict):
        raise ManifestValidationError("manifest must be a JSON object")
    manifest_network = manifest.get("network")
    if not isinstance(manifest_network, str) or manifest_network not in VALID_NETWORKS:
        raise ApprovalScopeError(
            f"manifest network {manifest_network!r} is not a valid network ({VALID_NETWORKS})"
        )
    if manifest_network != expected_network:
        raise ApprovalScopeError(
            f"network scope mismatch: manifest targets '{manifest_network}' "
            f"but signing session expects '{expected_network}'"
        )

    # 2. Quorum parameter & full schema + 1D role-snapshot bounds (#175, #201).
    if not _is_strict_int(required_quorum) or required_quorum < 1:
        raise ManifestValidationError("required_quorum must be an integer >= 1")
    validate_manifest_schema(manifest)

    # 3. Cross-check target_gate & feature_id against live consensus inventory.
    inv = feature_gate_inventory.build_inventory(repo_root)
    by_param = {g["parameter"]: g for g in inv["gates"]}
    target_gate = manifest["target_gate"]
    if target_gate not in by_param:
        raise ManifestValidationError(
            f"unknown target_gate '{target_gate}' not present in src/omnicore/rules.h"
        )

    gate = by_param[target_gate]
    disp_status = (gate.get("disposition") or {}).get("status", "UNPARSED")

    if disp_status == "RETIRED":
        raise ApprovalScopeError(
            f"target_gate '{target_gate}' has disposition RETIRED and cannot be activated on any network"
        )
    if disp_status == "UNPARSED" or gate.get("heights", {}).get(expected_network) is None:
        raise ManifestValidationError(
            f"target_gate '{target_gate}' has unparsed consensus state on '{expected_network}'"
        )
    if expected_network == "mainnet" and disp_status != "PLANNED":
        raise ApprovalScopeError(
            f"mainnet activation requires PLANNED disposition, but '{target_gate}' is '{disp_status}'"
        )

    gate_feature = gate.get("feature")
    manifest_fid = manifest["feature_id"]
    if gate_feature is None:
        if manifest_fid is not None:
            raise ManifestValidationError(
                f"target_gate '{target_gate}' is a height-only gate without a FEATURE_* id "
                f"(expected feature_id=null, got {manifest_fid})"
            )
    else:
        expected_fid = gate_feature["id"]
        if manifest_fid != expected_fid:
            raise ManifestValidationError(
                f"feature_id mismatch for '{target_gate}': manifest has {manifest_fid!r}, "
                f"expected {expected_fid} ({gate_feature['constant']})"
            )

    # 4. Co-signer veto & distinct-actor quorum check.
    distinct_approvers = set()
    for rec in manifest["approvals"]:
        if rec["decision"] == "reject":
            raise ManifestValidationError(
                f"activation vetoed: co-signer '{rec['actor_id']}' recorded decision='reject'"
            )
        if rec["decision"] == "approve":
            distinct_approvers.add(rec["actor_id"])

    if len(distinct_approvers) < required_quorum:
        raise ManifestValidationError(
            f"insufficient approval quorum: {len(distinct_approvers)} distinct approving "
            f"co-signer(s), required {required_quorum}"
        )

    # 5. All pre-key gates passed — invoke signing callback exactly once.
    return sign_callback(manifest)


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Validate an ActivationApprovalManifest against consensus rules before steward signing."
    )
    ap.add_argument("--manifest", required=True, help="Path to ActivationApprovalManifest JSON file")
    ap.add_argument(
        "--network",
        required=True,
        choices=VALID_NETWORKS,
        help="Expected target network scope (mainnet | testnet | regtest)",
    )
    ap.add_argument(
        "--quorum",
        type=int,
        default=1,
        help="Minimum distinct approving co-signer actor_ids required (default: 1)",
    )
    ap.add_argument(
        "--repo-root",
        default=str(Path(__file__).resolve().parents[3]),
        help="Path to mastercoin-core repository root",
    )
    args = ap.parse_args(argv)

    try:
        raw_text = Path(args.manifest).read_text(encoding="utf-8")
    except OSError as exc:
        print(f"REFUSED: cannot read manifest '{args.manifest}': {exc}", file=sys.stderr)
        return 2

    try:
        manifest = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        print(f"REFUSED: invalid JSON in '{args.manifest}': {exc}", file=sys.stderr)
        return 2

    def _cli_sign_noop(approved_manifest):
        approvers = sorted({
            r["actor_id"]
            for r in approved_manifest["approvals"]
            if r["decision"] == "approve"
        })
        return {
            "ok": True,
            "authorized": True,
            "schema": approved_manifest["schema"],
            "network": approved_manifest["network"],
            "target_gate": approved_manifest["target_gate"],
            "feature_id": approved_manifest["feature_id"],
            "activation_block": approved_manifest["activation_block"],
            "distinct_approvers": approvers,
            "quorum_required": args.quorum,
        }

    try:
        summary = authorize_and_execute_signing(
            manifest=manifest,
            expected_network=args.network,
            repo_root=args.repo_root,
            sign_callback=_cli_sign_noop,
            required_quorum=args.quorum,
        )
    except ManifestValidationError as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 1

    json.dump(summary, sys.stdout, indent=2)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
