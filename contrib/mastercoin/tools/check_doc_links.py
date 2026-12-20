#!/usr/bin/env python3
"""Check that relative Markdown links under a directory resolve.

Every relative link in the Markdown files below the given root (default
``doc/mastercoin``) must point at an existing file or directory, and a
``#fragment`` on a Markdown target must match a heading anchor in that
file (GitHub slug rules).  External links (any ``scheme:`` URL and
protocol-relative ``//`` URLs) are skipped.

Dependency-free (standard library only).  Exit status is 1 when any
broken link is found, so it can gate CI.

Usage:
    python3 contrib/mastercoin/tools/check_doc_links.py [ROOT]
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from urllib.parse import unquote

ROOT_DEFAULT = "doc/mastercoin"

INLINE_LINK_RE = re.compile(r"!?\[[^\]]*\]\(\s*(<[^>]+>|[^\s)]+)(?:\s+[^)]*)?\)")
REF_DEF_RE = re.compile(r"^\s*\[[^\]]+\]:\s*(<[^>]+>|\S+)", re.MULTILINE)
HEADING_RE = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$", re.MULTILINE)
SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")


def github_slug(text: str) -> str:
    """Return the GitHub anchor slug for a heading's raw Markdown text."""
    text = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"<[^>]+>", "", text)
    text = text.replace("`", "").strip().lower()
    text = re.sub(r"[^\w\s-]", "", text, flags=re.UNICODE)
    return re.sub(r"\s", "-", text)


def anchors_for(path: Path, cache: dict[Path, set[str]]) -> set[str]:
    if path in cache:
        return cache[path]
    anchors: set[str] = set()
    seen: dict[str, int] = {}
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        cache[path] = anchors
        return anchors
    plain = strip_fenced(text)
    headings = [m.group(2) for m in HEADING_RE.finditer(plain)]
    lines = plain.splitlines()
    for i, line in enumerate(lines[:-1]):
        if line.strip() and re.match(r"^(=+|-+)\s*$", lines[i + 1]):
            if not line.lstrip().startswith(("#", "-", "*", ">", "|")):
                headings.append(line.strip())
    for heading in headings:
        slug = github_slug(heading)
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        anchors.add(slug if count == 0 else f"{slug}-{count}")
    cache[path] = anchors
    return anchors


def strip_fenced(text: str) -> str:
    """Remove fenced code blocks so example links in them are ignored."""
    out, in_fence = [], False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            out.append(line)
    return "\n".join(out)


def iter_targets(text: str):
    text = strip_fenced(text)
    # Drop inline-code spans that quote a whole link (docs about links);
    # a real link's backticked label never contains the `](target)` part.
    text = re.sub(r"`[^`\n]*\]\([^)]*\)[^`\n]*`", "", text)
    for match in INLINE_LINK_RE.finditer(text):
        yield match.group(1)
    for match in REF_DEF_RE.finditer(text):
        yield match.group(1)


def check(root: Path) -> list[str]:
    errors: list[str] = []
    cache: dict[Path, set[str]] = {}
    md_files = sorted(root.rglob("*.md"))
    for md in md_files:
        text = md.read_text(encoding="utf-8", errors="replace")
        for raw in iter_targets(text):
            target = raw.strip().strip("<>")
            if not target or target.startswith("//") or SCHEME_RE.match(target):
                continue
            path_part, _, fragment = target.partition("#")
            path_part = unquote(path_part)
            fragment = unquote(fragment)
            dest = md if not path_part else (md.parent / path_part)
            dest = Path(os.path.normpath(dest))
            if not dest.exists():
                errors.append(f"{md}: broken relative link '{target}' (no such file)")
                continue
            if fragment and dest.is_file() and dest.suffix.lower() == ".md":
                if fragment.lower() not in anchors_for(dest, cache):
                    errors.append(
                        f"{md}: broken anchor '{target}' (no heading matching '#{fragment}' in {dest})"
                    )
    return errors


def main(argv: list[str]) -> int:
    root = Path(argv[1]) if len(argv) > 1 else Path(ROOT_DEFAULT)
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2
    errors = check(root)
    for error in errors:
        print(f"ERROR {error}")
    if errors:
        print(f"check_doc_links: {len(errors)} broken relative link(s) under {root}")
        return 1
    print(f"check_doc_links: all relative links under {root} resolve")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
