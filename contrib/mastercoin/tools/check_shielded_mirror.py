#!/usr/bin/env python3
"""Byte-for-byte parity check for the mirrored shielded Rust modules (#243).

The shielded crypto modules live twice: once in the proof-of-concept crate
(`contrib/mastercoin/poc-rs/src/`) and once in the workspace crate
(`rust/crates/mastercoin-shielded/src/`). `AGENTS.md` and `CONTRIBUTING.md`
require mirrored edits to stay identical; this script enforces it.

Two checks, both fail-closed:

1. Every module in `MIRRORED` exists in both directories and the two copies
   are byte-for-byte identical.
2. Every `.rs` file whose relative path appears in BOTH directories
   (subdirectories included, names compared case-insensitively) is either
   listed in `MIRRORED` or explicitly listed in `ALLOWED_DIVERGENT`. A new
   shared file that nobody registered is an error, so a future mirror cannot
   drift silently just because it was never added to the list.

Mirrored copies must be regular files: a symlink to the other copy would always
compare equal while Git stores no second copy. Unregistered files that exist in
only one tree (such as `main.rs`) are crate-specific and are not checked.

Exit status: 0 when in parity, 1 on any drift or registry problem, 2 on a
usage error. Zero external dependencies (Python 3 stdlib only).

Usage:
    python3 contrib/mastercoin/tools/check_shielded_mirror.py
    python3 contrib/mastercoin/tools/check_shielded_mirror.py --json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

POC_DIR = Path("contrib/mastercoin/poc-rs/src")
CRATE_DIR = Path("rust/crates/mastercoin-shielded/src")

# Modules that must be byte-for-byte identical in both trees. Keep this list
# and the "Mirrored shielded modules" note in AGENTS.md / CONTRIBUTING.md in
# step.
MIRRORED = (
    "bulletproofs.rs",
    "keccak.rs",
    "merkle.rs",
    "pq_kem.rs",
    "secp256k1.rs",
    "sha256.rs",
    "shielded.rs",
    "shielded_m2.rs",
    "shielded_v2.rs",
    "surjection.rs",
    "triptych.rs",
    "wal.rs",
)

# Files that share a name across both trees but are intentionally allowed to
# differ (for example crate-specific `lib.rs` / `main.rs`). Each entry should
# carry a comment saying why.
ALLOWED_DIVERGENT: tuple[str, ...] = ()


@dataclass
class Report:
    ok: bool = True
    checked: list[str] = field(default_factory=list)
    drifted: list[dict] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    symlinks: list[str] = field(default_factory=list)
    unregistered: list[str] = field(default_factory=list)
    registry_errors: list[str] = field(default_factory=list)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _rust_files(directory: Path) -> set[str]:
    """Exact on-disk relative paths of every `.rs` file below `directory`."""
    return {p.relative_to(directory).as_posix() for p in directory.rglob("*.rs")
            if p.is_file()}


def _first_diff_line(a: bytes, b: bytes) -> int:
    """1-based line number of the first differing line."""
    la, lb = a.splitlines(keepends=True), b.splitlines(keepends=True)
    for i, (x, y) in enumerate(zip(la, lb), start=1):
        if x != y:
            return i
    return min(len(la), len(lb)) + 1


def check(root: Path,
          mirrored: tuple[str, ...] = MIRRORED,
          allowed_divergent: tuple[str, ...] = ALLOWED_DIVERGENT) -> Report:
    rep = Report()
    poc, crate = root / POC_DIR, root / CRATE_DIR

    for d in (poc, crate):
        if not d.is_dir():
            rep.ok = False
            rep.registry_errors.append(f"directory not found: {d}")
    if not rep.ok:
        return rep

    dupes = sorted({n for n in mirrored if mirrored.count(n) > 1})
    overlap = sorted(set(mirrored) & set(allowed_divergent))
    if dupes:
        rep.registry_errors.append(f"listed more than once in MIRRORED: {dupes}")
    if overlap:
        rep.registry_errors.append(
            f"listed in both MIRRORED and ALLOWED_DIVERGENT: {overlap}")

    # Compare against directory listings, not `is_file()`: on a case-insensitive
    # filesystem `is_file()` would accept a copy renamed only by case.
    poc_files, crate_files = _rust_files(poc), _rust_files(crate)

    for name in mirrored:
        a, b = poc / name, crate / name
        absent = [(d / name).as_posix()
                  for d, files in ((POC_DIR, poc_files), (CRATE_DIR, crate_files))
                  if name not in files]
        if absent:
            rep.missing.extend(absent)
            continue
        links = [p.relative_to(root).as_posix() for p in (a, b) if p.is_symlink()]
        if links:
            rep.symlinks.extend(links)
            continue
        rep.checked.append(name)
        da, db = a.read_bytes(), b.read_bytes()
        if da != db:
            rep.drifted.append({
                "file": name,
                "poc_sha256": _sha256(a),
                "crate_sha256": _sha256(b),
                "first_diff_line": _first_diff_line(da, db),
            })

    known = {n.casefold() for n in (*mirrored, *allowed_divergent)}
    crate_folded = {n.casefold() for n in crate_files}
    rep.unregistered = sorted(n for n in poc_files
                              if n.casefold() in crate_folded
                              and n.casefold() not in known)

    rep.ok = not (rep.drifted or rep.missing or rep.symlinks or rep.unregistered
                  or rep.registry_errors)
    return rep


def _render(rep: Report) -> str:
    lines = []
    for e in rep.registry_errors:
        lines.append(f"ERROR registry: {e}")
    for m in rep.missing:
        lines.append(f"ERROR missing mirrored file: {m}; restore it from the "
                     f"other tree, or update MIRRORED if the mirror was "
                     f"retired on purpose")
    for l in rep.symlinks:
        lines.append(f"ERROR symlink: {l} must be a regular file, not a link")
    for d in rep.drifted:
        lines.append(
            f"ERROR drift: {POC_DIR / d['file']} and "
            f"{CRATE_DIR / d['file']} differ (first differing line "
            f"{d['first_diff_line']}; poc {d['poc_sha256'][:12]} vs crate "
            f"{d['crate_sha256'][:12]})")
    for u in rep.unregistered:
        lines.append(
            f"ERROR unregistered shared file: {u} exists in both {POC_DIR} "
            f"and {CRATE_DIR}; add it to MIRRORED or ALLOWED_DIVERGENT")
    if rep.ok:
        lines.append(f"OK: {len(rep.checked)} mirrored shielded modules in "
                     f"byte-for-byte parity")
    else:
        lines.append("FAIL: shielded mirror parity broken; keep mirrored "
                     "edits identical (see AGENTS.md)")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", type=Path,
                    default=Path(__file__).resolve().parents[3],
                    help="repository root (default: inferred from this file)")
    ap.add_argument("--json", action="store_true", help="emit a JSON report")
    args = ap.parse_args(argv)

    rep = check(args.root)
    print(json.dumps(asdict(rep), indent=2) if args.json else _render(rep))
    return 0 if rep.ok else 1


if __name__ == "__main__":
    sys.exit(main())
