#!/usr/bin/env python3
"""Constant-time disassembly audit for compiled Mastercoin shielded binaries.

Runs `objdump -d -C` on compiled ELF binaries (e.g.
`contrib/mastercoin/poc-rs/target/release/mastercoin-shielded` or
`rust/target/release/mastercoin-shielded-wallet`) and enforces machine-code
invariants that guard against future Rust/LLVM optimizer regressions defeating
`core::hint::black_box` or re-introducing variable-time division (KyberSlash):

1. Zero hardware division instructions (`div`/`idiv` on x86_64, `udiv`/`sdiv`
   on aarch64) across all `pq_kem`, `secp256k1`, `keccak`, `bulletproofs`,
   `triptych`, `surjection`, `shielded`, `shielded_v2`, `shielded_m2`,
   `zeroize`, `prove_range`, and `prove_ring_spend` symbols (catching both
   standalone functions and inlined callees inside protocol provers/verifiers).
2. Zero conditional branches (`0` conditional jumps) inside straight-line
   branchless primitives (`Fe::mul`, `Scalar::add/sub/mul`, `JacPoint::add_ct`,
   `JacPoint::double_ct`, `JacPoint::to_affine_ct`, `point_add_ct`,
   `pedersen_commit_asset`), matching both legacy Rust demangling
   (`crate::mod::Type::method`) and v0 demangling (`<crate::mod::Type>::method`).
3. Fixed-loop-only branch structure in `scalar_mul_ct` (0 forward conditional
   jumps, <= 2 backward loop jumps) and `mul_g_ct` (<= 1 forward OnceLock init
   jump, <= 2 backward loop jumps).
4. Fail-closed check: requires core entrypoints (`scalar_mul_ct`, `mul_g_ct`,
   `Scalar::mul`, `pq_kem::ntt`) to exist standalone, and requires each core CT
   helper (`Fe::mul`, `JacPoint::add_ct`, `JacPoint::double_ct`) to either be
   audited standalone OR not called externally by its branch-bounded callers
   (`scalar_mul_ct`, `mul_g_ct`).

Zero external dependencies (Python 3 stdlib only).
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

CRYPTO_SYMBOL_SUBSTRINGS = (
    "::pq_kem::",
    "::secp256k1::",
    "::keccak::",
    "::bulletproofs::",
    "::triptych::",
    "::surjection::",
    "::shielded::",
    "::shielded_v2::",
    "::shielded_m2::",
    "::zeroize::",
    "::prove_range",
    "::prove_ring_spend",
)

# Straight-line branchless symbols that must contain ZERO conditional jumps
# (and zero hardware division instructions) whenever emitted as standalone symbols.
# Matched against normalized symbol names (accepting both legacy `::Type::method`
# and Rust v0 `<...::Type>::method` demangled forms).
STRICT_ZERO_BRANCH_SUFFIXES = (
    "::secp256k1::Fe::mul",
    "::secp256k1::Scalar::add",
    "::secp256k1::Scalar::sub",
    "::secp256k1::Scalar::mul",
    "::secp256k1::JacPoint::add_ct",
    "::secp256k1::JacPoint::double_ct",
    "::secp256k1::JacPoint::to_affine_ct",
    "::secp256k1::point_add_ct",
    "::secp256k1::pedersen_commit_asset",
    "::zeroize::ct_eq_u64s",
)

# Fixed-loop CT ladders: (symbol suffix, max_forward_cond_jmps, max_backward_cond_jmps).
FIXED_LOOP_BRANCH_BOUNDS: Tuple[Tuple[str, int, int], ...] = (
    ("::secp256k1::scalar_mul_ct", 0, 2),
    ("::secp256k1::mul_g_ct", 1, 2),  # <=1 forward OnceLock init + <=2 loop back-edges
)

# Volatile zeroization routines that must NEVER be dead-store-eliminated by LLVM
# into a trivial 1-3 instruction no-op stub (`ret`).
NON_ELIDED_ZEROIZE_SUFFIXES = (
    "::zeroize::zeroize_bytes",
    "::zeroize::zeroize_u64s",
    "::pq_kem::zeroize_bytes_local",
    "::pq_kem::zeroize_i32s_local",
)

# Non-inlined entrypoints that MUST always appear in an unstripped release binary.
# Note: `Scalar::mul` is marked `#[inline(never)]` so it is always audited
# standalone under `STRICT_ZERO_BRANCH_SUFFIXES` (0 conditional branches, 0 div)
# rather than relying on callers (`prove_bulletproof_64_with_base`, `prove_triptych`)
# that lack whole-function branch bounds.
REQUIRED_ENTRYPOINT_SUFFIXES = (
    "::secp256k1::scalar_mul_ct",
    "::secp256k1::mul_g_ct",
    "::secp256k1::Scalar::mul",
    "::pq_kem::ntt",
)

# Core `#[inline]` helpers whose callers themselves carry explicit branch bounds
# in `STRICT_ZERO_BRANCH_SUFFIXES` or `FIXED_LOOP_BRANCH_BOUNDS`. Each helper
# must either appear & pass standalone, OR callers must not call the helper
# externally (meaning it was folded into those branch-bounded callers).
REQUIRED_HELPER_COVERAGE: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("::secp256k1::Fe::mul", ("::secp256k1::scalar_mul_ct", "::secp256k1::mul_g_ct")),
    ("::secp256k1::JacPoint::add_ct", ("::secp256k1::scalar_mul_ct", "::secp256k1::mul_g_ct")),
    ("::secp256k1::JacPoint::double_ct", ("::secp256k1::scalar_mul_ct",)),
)

_FUNC_HEADER_RE = re.compile(r"^([0-9a-fA-F]+)\s+<(.+)>:$")
_INSN_LINE_RE = re.compile(r"^\s+([0-9a-fA-F]+):\s+(?:[0-9a-fA-F]{2}\s+)+(.+)$")
_INSN_LINE_ARM_RE = re.compile(r"^\s+([0-9a-fA-F]+):\s+[0-9a-fA-F]{8}\s+(.+)$")

# Normalize Rust v0 `<crate::mod::Type>::method` -> `crate::mod::Type::method`
# and strip trailing `::h[0-9a-f]{16}` hashes or `.cold` / `.constprop.*` suffixes.
_V0_INHERENT_RE = re.compile(r"^<([^<>]+)>::")
_RUST_HASH_SUFFIX_RE = re.compile(r"::h[0-9a-f]{16}$")
_CLONE_SUFFIX_RE = re.compile(r"\.(?:cold|constprop|isra|part)(?:\.[0-9]+)*$")

# x86_64 division mnemonics & aarch64 udiv/sdiv
_DIV_MNEMONIC_RE = re.compile(r"^(?:i?div[bwlq]?|[us]div)$")

# Conditional branch mnemonics (x86_64 j* excluding unconditional jmp*, plus aarch64)
_X86_COND_JMP_RE = re.compile(r"^j(?!mp)[a-z]+$")
_ARM_COND_JMP_RE = re.compile(r"^(?:b\.[a-z]+|cbn?z|tbn?z)$")
_CALL_MNEMONIC_RE = re.compile(r"^(?:callq?|bl)$")
_TARGET_ADDR_RE = re.compile(r"\b([0-9a-fA-F]+)\s+<")
_CALL_TARGET_NAME_RE = re.compile(r"<(.+?)(?:\+0x[0-9a-fA-F]+)?>$")


@dataclass
class SymbolAudit:
    name: str
    normalized_name: str
    insn_count: int
    div_insns: List[str]
    forward_cond_jmps: List[str]
    backward_cond_jmps: List[str]
    callees: List[str]


def normalize_symbol_name(name: str) -> str:
    """Normalize both legacy and Rust v0 demangled method names to `path::Type::method`."""
    s = _CLONE_SUFFIX_RE.sub("", name.strip())
    s = _RUST_HASH_SUFFIX_RE.sub("", s)
    # Only unwrap inherent `<path::Type>::method`, not trait `<Type as Trait>::method`
    m = _V0_INHERENT_RE.match(s)
    if m and " as " not in m.group(1):
        s = m.group(1) + "::" + s[m.end():]
    return s


def _extract_mnemonic_and_target(insn_text: str) -> Tuple[str, Optional[int], Optional[str]]:
    parts = insn_text.strip().split(None, 1)
    if not parts:
        return "", None, None
    mnemonic = parts[0].lower()
    target: Optional[int] = None
    callee: Optional[str] = None
    if len(parts) > 1:
        m = _TARGET_ADDR_RE.search(parts[1])
        if m:
            target = int(m.group(1), 16)
        else:
            tok = parts[1].strip().split(",")[-1].strip().lstrip("#")
            if re.fullmatch(r"(?:0x)?[0-9a-fA-F]+", tok):
                target = int(tok, 16)
        if _CALL_MNEMONIC_RE.match(mnemonic):
            cm = _CALL_TARGET_NAME_RE.search(parts[1])
            if cm:
                callee = normalize_symbol_name(cm.group(1))
    return mnemonic, target, callee


def parse_objdump(disasm_text: str) -> Dict[str, SymbolAudit]:
    """Parse `objdump -d -C` output into per-symbol instruction audits."""
    audits: Dict[str, SymbolAudit] = {}
    cur_name: Optional[str] = None
    cur_insns = 0
    cur_divs: List[str] = []
    cur_fwd: List[str] = []
    cur_bwd: List[str] = []
    cur_callees: List[str] = []

    def flush() -> None:
        nonlocal cur_name, cur_insns, cur_divs, cur_fwd, cur_bwd, cur_callees
        if cur_name is not None:
            audits[cur_name] = SymbolAudit(
                name=cur_name,
                normalized_name=normalize_symbol_name(cur_name),
                insn_count=cur_insns,
                div_insns=cur_divs,
                forward_cond_jmps=cur_fwd,
                backward_cond_jmps=cur_bwd,
                callees=cur_callees,
            )
        cur_name = None
        cur_insns = 0
        cur_divs = []
        cur_fwd = []
        cur_bwd = []
        cur_callees = []

    for line in disasm_text.splitlines():
        hm = _FUNC_HEADER_RE.match(line)
        if hm:
            flush()
            cur_name = hm.group(2)
            continue
        if cur_name is None:
            continue
        im = _INSN_LINE_RE.match(line) or _INSN_LINE_ARM_RE.match(line)
        if not im:
            continue
        addr = int(im.group(1), 16)
        insn_text = im.group(2).strip()
        cur_insns += 1
        mnemonic, target, callee = _extract_mnemonic_and_target(insn_text)
        if callee is not None:
            cur_callees.append(callee)
        if _DIV_MNEMONIC_RE.match(mnemonic):
            cur_divs.append(f"{addr:x}: {insn_text}")
        elif _X86_COND_JMP_RE.match(mnemonic) or _ARM_COND_JMP_RE.match(mnemonic):
            entry = f"{addr:x}: {insn_text}"
            if target is not None and target <= addr:
                cur_bwd.append(entry)
            else:
                cur_fwd.append(entry)

    flush()
    return audits


def _is_crypto_symbol(normalized_name: str) -> bool:
    return any(sub in normalized_name for sub in CRYPTO_SYMBOL_SUBSTRINGS)


def _matches_exact_suffix(normalized_name: str, suffix: str) -> bool:
    return normalized_name.endswith(suffix)


def audit_disassembly(
    disasm_text: str,
    require_core_symbols: bool = True,
) -> Tuple[List[str], List[SymbolAudit]]:
    """Run constant-time disassembly checks; return `(violations, crypto_audits)`."""
    all_audits = parse_objdump(disasm_text)
    crypto_audits = [
        audit for _, audit in sorted(all_audits.items()) if _is_crypto_symbol(audit.normalized_name)
    ]
    violations: List[str] = []

    if not crypto_audits:
        violations.append(
            "no Mastercoin crypto symbols found in disassembly (binary stripped or wrong target)"
        )
        return violations, crypto_audits

    if require_core_symbols:
        for req in REQUIRED_ENTRYPOINT_SUFFIXES:
            if not any(_matches_exact_suffix(a.normalized_name, req) for a in crypto_audits):
                violations.append(
                    f"required core CT entrypoint missing from disassembly: *{req}"
                )

        branch_bounded_suffixes = set(STRICT_ZERO_BRANCH_SUFFIXES) | {
            s for s, _, _ in FIXED_LOOP_BRANCH_BOUNDS
        }
        # Every core helper must either be emitted & audited standalone, OR its
        # branch-bounded callers must not call the helper externally.
        for helper_suffix, caller_suffixes in REQUIRED_HELPER_COVERAGE:
            for cs in caller_suffixes:
                if cs not in branch_bounded_suffixes:
                    violations.append(
                        f"internal gate config error: caller *{cs} for *{helper_suffix} "
                        "lacks an explicit branch bound"
                    )
            standalone = [
                a for a in crypto_audits if _matches_exact_suffix(a.normalized_name, helper_suffix)
            ]
            if standalone:
                continue
            callers = [
                a
                for a in crypto_audits
                if any(_matches_exact_suffix(a.normalized_name, cs) for cs in caller_suffixes)
            ]
            if not callers:
                violations.append(
                    f"required CT helper *{helper_suffix} is neither standalone nor covered by "
                    f"any checked caller ({', '.join(caller_suffixes)})"
                )
                continue
            external_calls = [
                c
                for caller in callers
                for c in caller.callees
                if _matches_exact_suffix(c, helper_suffix)
            ]
            if external_calls:
                violations.append(
                    f"required CT helper *{helper_suffix} is called externally ({external_calls[0]}) "
                    "but missing from audited standalone symbols"
                )

    for audit in crypto_audits:
        norm = audit.normalized_name

        # Rule 1: Zero hardware division instructions across all crypto symbols
        if audit.div_insns:
            violations.append(
                f"hardware division instruction(s) found in {audit.name}: "
                + "; ".join(audit.div_insns[:5])
            )

        # Rule 2: Zero conditional jumps in straight-line branchless primitives
        for suffix in STRICT_ZERO_BRANCH_SUFFIXES:
            if _matches_exact_suffix(norm, suffix):
                total_jmps = len(audit.forward_cond_jmps) + len(audit.backward_cond_jmps)
                if total_jmps > 0:
                    sample = (audit.forward_cond_jmps + audit.backward_cond_jmps)[:5]
                    violations.append(
                        f"unexpected conditional branch(es) in straight-line CT primitive "
                        f"{audit.name} ({total_jmps} total): " + "; ".join(sample)
                    )

        # Rule 3: Fixed-loop-only branch bounds on CT scalar multiplication ladders
        for suffix, max_fwd, max_bwd in FIXED_LOOP_BRANCH_BOUNDS:
            if _matches_exact_suffix(norm, suffix):
                if len(audit.forward_cond_jmps) > max_fwd:
                    violations.append(
                        f"{audit.name} has {len(audit.forward_cond_jmps)} forward conditional "
                        f"jump(s) (max {max_fwd}): " + "; ".join(audit.forward_cond_jmps[:5])
                    )
                if len(audit.backward_cond_jmps) > max_bwd:
                    violations.append(
                        f"{audit.name} has {len(audit.backward_cond_jmps)} backward conditional "
                        f"jump(s) (max {max_bwd}): " + "; ".join(audit.backward_cond_jmps[:5])
                    )

        # Rule 4: Volatile zeroization routines must not be elided into empty `ret` stubs
        for z_suffix in NON_ELIDED_ZEROIZE_SUFFIXES:
            if _matches_exact_suffix(norm, z_suffix) and audit.insn_count < 5:
                violations.append(
                    f"zeroization routine {audit.name} appears elided "
                    f"(only {audit.insn_count} instruction(s); expected >= 5)"
                )

    return violations, crypto_audits


def run_objdump(binary_path: Path, objdump_bin: str = "objdump") -> str:
    proc = subprocess.run(
        [objdump_bin, "-d", "-C", str(binary_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"{objdump_bin} -d -C {binary_path} failed (rc={proc.returncode}): {proc.stderr.strip()}"
        )
    return proc.stdout


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit compiled Mastercoin shielded ELF binaries with objdump for CT regressions."
    )
    parser.add_argument(
        "binary",
        nargs="?",
        default="contrib/mastercoin/poc-rs/target/release/mastercoin-shielded",
        help="Path to compiled ELF binary to audit.",
    )
    parser.add_argument(
        "--objdump",
        default="objdump",
        help="Path to GNU objdump or llvm-objdump binary.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON report.",
    )
    args = parser.parse_args(argv)

    if shutil.which(args.objdump) is None:
        print(f"error: objdump executable not found: {args.objdump}", file=sys.stderr)
        return 2

    binary_path = Path(args.binary)
    if not binary_path.is_file():
        print(f"error: binary not found: {binary_path}", file=sys.stderr)
        return 2

    disasm = run_objdump(binary_path, objdump_bin=args.objdump)
    violations, crypto_audits = audit_disassembly(disasm, require_core_symbols=True)

    if args.json:
        print(
            json.dumps(
                {
                    "binary": str(binary_path),
                    "crypto_symbols_audited": len(crypto_audits),
                    "violations": violations,
                    "symbols": [asdict(a) for a in crypto_audits],
                },
                indent=2,
            )
        )
    else:
        print(
            f"CT disassembly audit: {binary_path} "
            f"({len(crypto_audits)} crypto symbols inspected, {len(violations)} violations)"
        )
        for a in crypto_audits:
            norm = a.normalized_name
            if (
                any(_matches_exact_suffix(norm, s) for s in STRICT_ZERO_BRANCH_SUFFIXES)
                or any(_matches_exact_suffix(norm, s) for s, _, _ in FIXED_LOOP_BRANCH_BOUNDS)
                or "::pq_kem::" in norm
                or "::surjection::" in norm
            ):
                print(
                    f"  {a.name}: {a.insn_count} insns, "
                    f"{len(a.div_insns)} div, "
                    f"{len(a.forward_cond_jmps)} fwd-jmp, "
                    f"{len(a.backward_cond_jmps)} bwd-jmp"
                )
        for v in violations:
            print(f"FAIL: {v}", file=sys.stderr)

    return 0 if not violations else 1


if __name__ == "__main__":
    raise SystemExit(main())
