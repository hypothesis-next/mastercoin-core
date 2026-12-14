#!/usr/bin/env python3
"""Operator-config & secret-sensitivity inventory for mastercoin-core.

Adopted from Ductor (github.com/ductor-io/ductor, PR #189) by Alex Gibson (realtydev), Apache-2.0, re-implemented in stdlib Python for mastercoin-core.

Scans C++ Omni daemon `-omni*` flags (`src/init.cpp`, `src/omnicore/*.cpp`,
and `src/qt/*.cpp` when present) and `std`-only Rust service configuration
structs (`rust/crates/*/src/*.rs`), classifying every operator setting along
two mandatory Ductor #189 axes:
  1. Lifecycle scope: `static/startup/restart-required` vs `dynamic/policy`
  2. Sensitivity: `secret` vs `public` (redacting secret defaults)

Also parses `FORBIDDEN_SECRET_SUBSTRINGS` from `rust/crates/mastercoin-mcp/src/lib.rs`
to audit secret-redaction parity across all Rust configuration fields, and
lists anything that cannot be statically parsed under `UNPARSED` with its exact
`file:line` source location instead of guessing.

Usage:
    operator_config_inventory.py [--repo-root DIR]                 # JSON to stdout
    operator_config_inventory.py --markdown                        # OPERATOR-CONFIG.md
    operator_config_inventory.py --check doc/mastercoin/OPERATOR-CONFIG.md
    operator_config_inventory.py --require-mcp-redaction           # exit 1 if any secret field lacks MCP substring coverage

Stdlib only.
"""
import argparse
import difflib
import json
import re
import sys
from pathlib import Path

SCHEMA_VERSION = "mastercoin.operator-config-inventory/v1"
ATTRIBUTION = (
    "Adopted from Ductor (github.com/ductor-io/ductor, PR #189) by Alex Gibson "
    "(realtydev), Apache-2.0, re-implemented in stdlib Python for mastercoin-core."
)

SCOPE_STATIC_RESTART = "static/startup/restart-required"
SCOPE_DYNAMIC_POLICY = "dynamic/policy"
REDACTED_SENTINEL = "<REDACTED>"

# Consensus-authority override flags in omnicored (doc/mastercoin/authority-rotation.md).
AUTHORITY_OVERRIDE_FLAGS = frozenset({
    "-omniactivationallowsender",
    "-omniactivationignoresender",
    "-omnialertallowsender",
    "-omnialertignoresender",
})

# Explicit sensitivity overrides for domain-specific public identifiers whose
# concatenated names would otherwise collide with cryptographic terms.
EXPLICIT_SENSITIVITY_OVERRIDES = {
    # Historical Omni block-skipping bloom/height table (src/omnicore/seedblocks.cpp), not a wallet seed.
    "-omniseedblockfilter": "public",
    "omniseedblockfilter": "public",
    # SHA-256 digest of an API key stored hashed at rest in ProxyConfig::keys (not the raw key).
    "key_hash": "public",
    # Public QSB grind-bundle metadata explicitly allowlisted by mastercoin-mcp.
    "txin0_preimage_hex": "public",
    "contains_preimages": "public",
}

# Unambiguous multi-character substrings that always denote secret material
# (unless explicitly overridden as public above).
UNAMBIGUOUS_SECRET_SUBSTRINGS = (
    "password",
    "passphrase",
    "secret",
    "api_key",
    "apikey",
    "privkey",
    "private_key",
    "mnemonic",
    "xprv",
    "preimage",
    "hors_sk",
    "spend_sk",
    "rpc_auth",
    "basic_auth",
    "expected_auth",
    "auth_header",
    "bearer",
)

# Token-bounded secret keywords (matched against snake_case / kebab-case tokens
# or `-omni<stem>` stems so words like `bypass`, `omniskipstoringstate`, or
# `omniseedblockfilter` never suffer substring false positives).
SECRET_WORD_TOKENS = frozenset({
    "pass",
    "token",
    "tokens",
    "seed",
    "wif",
    "sk",
    "cred",
    "creds",
    "credential",
    "credentials",
})

PUBLIC_KEY_TOKENS = frozenset({
    "pubkey",
    "pubkeys",
    "xpub",
    "ypub",
    "zpub",
})

# Canonical Rust operator configuration targets across the workspace.
RUST_TARGET_MODULES = (
    ("mastercoin-mcp", "rust/crates/mastercoin-mcp/src/lib.rs", ("McpConfig",)),
    ("mastercoin-sponsor", "rust/crates/mastercoin-sponsor/src/policy.rs", ("SponsorPolicy",)),
    (
        "mastercoin-proxy",
        "rust/crates/mastercoin-proxy/src/config.rs",
        ("ProxyConfig", "LimitsConfig", "BroadcastConfig", "ZmqConfig", "KeyEntry"),
    ),
    (
        "mastercoin-shielded",
        "rust/crates/mastercoin-shielded/src/pool_server.rs",
        ("EpochFlushPolicy",),
    ),
    (
        "mastercoin-shielded",
        "rust/crates/mastercoin-shielded/src/operator.rs",
        ("OperatorEndpoint", "QuorumCoordinator"),
    ),
    (
        "mastercoin-shielded",
        "rust/crates/mastercoin-shielded/src/l1_bridge.rs",
        ("OmniRpcClient",),
    ),
    (
        "mastercoin-indexer",
        "rust/crates/mastercoin-indexer/src/server.rs",
        ("ServerConfig",),
    ),
)

CPP_ARG_METHODS = frozenset({
    "AddArg",
    "GetArg",
    "GetIntArg",
    "GetBoolArg",
    "GetArgs",
    "IsArgSet",
})


def is_authority_override_flag(flag):
    """Return True if a C++ `-omni*` flag overrides activation/deactivation/alert authority."""
    lower = flag.strip().lower()
    if lower in AUTHORITY_OVERRIDE_FLAGS:
        return True
    return bool(re.fullmatch(r"-omni(?:activation|deactivation|alert)(?:allow|ignore)sender", lower))


def classify_sensitivity(name, extra_public_keys=()):
    """Deterministically classify a flag or struct field name as 'secret' or 'public'."""
    lower = name.strip().lower()
    stripped = lower.lstrip("-")
    if lower in EXPLICIT_SENSITIVITY_OVERRIDES:
        return EXPLICIT_SENSITIVITY_OVERRIDES[lower]
    if stripped in EXPLICIT_SENSITIVITY_OVERRIDES:
        return EXPLICIT_SENSITIVITY_OVERRIDES[stripped]
    if stripped in {k.lower() for k in extra_public_keys}:
        return "public"

    tokens = [t for t in re.split(r"[^a-z0-9]+", stripped) if t]
    omni_stem = None
    if len(tokens) == 1 and tokens[0].startswith("omni") and len(tokens[0]) > 4:
        omni_stem = tokens[0][4:]

    for sub in UNAMBIGUOUS_SECRET_SUBSTRINGS:
        if sub in stripped:
            return "secret"

    if any(t in SECRET_WORD_TOKENS for t in tokens):
        return "secret"
    if omni_stem and omni_stem in SECRET_WORD_TOKENS:
        return "secret"

    # Explicit public-key indicators remain public when no secret indicator matched.
    if (
        "public_key" in stripped
        or any(t in PUBLIC_KEY_TOKENS for t in tokens)
        or stripped.endswith("_pk")
        or stripped.endswith("_xonly")
    ):
        return "public"

    return "public"


def classify_scope(doc_text=""):
    """Return (scope, restart_required) for a configuration item."""
    if doc_text and "@scope:" in doc_text:
        m = re.search(r"@scope:\s*([a-zA-Z0-9_/-]+)", doc_text)
        if m and m.group(1).strip().lower() == SCOPE_DYNAMIC_POLICY:
            return SCOPE_DYNAMIC_POLICY, False
    return SCOPE_STATIC_RESTART, True


def recommend_mcp_substring(field_name):
    """Recommend a concise canonical substring for FORBIDDEN_SECRET_SUBSTRINGS."""
    lower = field_name.strip().lower()
    for candidate in (
        "api_key",
        "apikey",
        "token_hex",
        "rpc_pass",
        "rpc_auth",
        "basic_auth",
        "expected_auth",
        "auth_header",
        "bearer",
        "passphrase",
        "password",
        "private_key",
        "privkey",
        "secret",
        "preimage",
        "mnemonic",
        "xprv",
        "wif",
        "seed",
    ):
        if candidate in lower:
            return candidate
    tokens = [t for t in re.split(r"[^a-z0-9]+", lower) if t]
    if "token" in tokens:
        return "token"
    if "pass" in tokens:
        return lower
    return lower


# ---------------------------------------------------------------------------
# C++ `-omni*` flag scanning (`src/init.cpp`, `src/omnicore/*.cpp`, `src/qt/*.cpp`)
# ---------------------------------------------------------------------------


def _scan_cpp_constants(repo_root):
    """Extract simple `const` / `constexpr` integer & string constants from `src/omnicore/`."""
    constants = {}
    omnicore_dir = Path(repo_root) / "src/omnicore"
    if not omnicore_dir.is_dir():
        return constants
    paths = sorted(omnicore_dir.glob("*.h")) + sorted(omnicore_dir.glob("*.cpp"))
    int_pat = re.compile(
        r"^\s*(?:static\s+)?(?:constexpr\s+|const\s+)?int(?:64_t|32_t)?\s+(?:const\s+)?"
        r"([A-Z][A-Z0-9_]*)\s*=\s*(-?\d+)[lLuU]*\s*;"
    )
    str_pat = re.compile(
        r'^\s*(?:static\s+)?const\s+std::string\s+([A-Z][A-Z0-9_]*)\s*=\s*"([^"\\]*)"\s*;'
    )
    for p in paths:
        try:
            text = p.read_text(encoding="utf-8")
        except OSError:
            continue
        for line in text.splitlines():
            mi = int_pat.match(line)
            if mi:
                constants[mi.group(1)] = mi.group(2)
                continue
            ms = str_pat.match(line)
            if ms:
                constants[ms.group(1)] = ms.group(2)
    return constants


def _unescape_cpp_string_literals(expr):
    """Parse one or more adjacent C++ string literals (`"a" "b"`) into a Python string,
    or return None if `expr` is not purely string literal(s)."""
    s = expr.strip()
    if not s or not s.startswith('"'):
        return None
    out = []
    i = 0
    n = len(s)
    while i < n:
        while i < n and s[i].isspace():
            i += 1
        if i >= n:
            break
        if s[i] != '"':
            return None
        i += 1
        closed = False
        while i < n:
            ch = s[i]
            if ch == "\\" and i + 1 < n:
                nxt = s[i + 1]
                escapes = {'"': '"', "\\": "\\", "n": "\n", "t": "\t", "r": "\r"}
                out.append(escapes.get(nxt, nxt))
                i += 2
                continue
            if ch == '"':
                i += 1
                closed = True
                break
            out.append(ch)
            i += 1
        if not closed:
            return None
    return "".join(out)


def _split_top_level_args(arg_str):
    """Split a balanced C++/Rust argument list on top-level commas."""
    args = []
    cur = []
    depth_paren = 0
    depth_brace = 0
    depth_bracket = 0
    in_str = False
    in_chr = False
    i = 0
    n = len(arg_str)
    while i < n:
        ch = arg_str[i]
        if in_str:
            cur.append(ch)
            if ch == "\\" and i + 1 < n:
                cur.append(arg_str[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if in_chr:
            cur.append(ch)
            if ch == "\\" and i + 1 < n:
                cur.append(arg_str[i + 1])
                i += 2
                continue
            if ch == "'":
                in_chr = False
            i += 1
            continue
        if ch == "/" and i + 1 < n and arg_str[i + 1] == "/":
            nl = arg_str.find("\n", i + 2)
            if nl < 0:
                break
            i = nl + 1
            continue
        if ch == "/" and i + 1 < n and arg_str[i + 1] == "*":
            end = arg_str.find("*/", i + 2)
            if end < 0:
                break
            i = end + 2
            continue
        if ch == '"':
            in_str = True
            cur.append(ch)
        elif ch == "'":
            in_chr = True
            cur.append(ch)
        elif ch == "(":
            depth_paren += 1
            cur.append(ch)
        elif ch == ")":
            depth_paren -= 1
            cur.append(ch)
        elif ch == "{":
            depth_brace += 1
            cur.append(ch)
        elif ch == "}":
            depth_brace -= 1
            cur.append(ch)
        elif ch == "[":
            depth_bracket += 1
            cur.append(ch)
        elif ch == "]":
            depth_bracket -= 1
            cur.append(ch)
        elif ch == "," and depth_paren == 0 and depth_brace == 0 and depth_bracket == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail or args:
        args.append(tail)
    return args


def _iter_cpp_arg_calls(text, rel_path):
    """Yield `(method, args, line_no)` and collect malformed `-omni` calls in `unparsed`."""
    calls = []
    unparsed = []
    i = 0
    n = len(text)
    line = 1
    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        # Line comment
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            if nl < 0:
                break
            line += 1
            i = nl + 1
            continue
        # Block comment
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end < 0:
                break
            line += text[i : end + 2].count("\n")
            i = end + 2
            continue
        # String literal
        if ch == '"':
            i += 1
            while i < n:
                if text[i] == "\n":
                    line += 1
                if text[i] == "\\" and i + 1 < n:
                    if text[i + 1] == "\n":
                        line += 1
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        # Char literal
        if ch == "'":
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if text[i] == "'":
                    i += 1
                    break
                i += 1
            continue
        # Identifier
        if ch.isalpha() or ch == "_":
            start = i
            while i < n and (text[i].isalnum() or text[i] == "_"):
                i += 1
            ident = text[start:i]
            if ident not in CPP_ARG_METHODS:
                continue
            call_line = line
            j = i
            while j < n and text[j].isspace():
                if text[j] == "\n":
                    line += 1
                j += 1
            if j >= n or text[j] != "(":
                i = j
                continue
            # Scan balanced parentheses
            depth = 1
            k = j + 1
            in_s = False
            in_c = False
            while k < n and depth > 0:
                ck = text[k]
                if ck == "\n":
                    line += 1
                if in_s:
                    if ck == "\\" and k + 1 < n:
                        if text[k + 1] == "\n":
                            line += 1
                        k += 2
                        continue
                    if ck == '"':
                        in_s = False
                    k += 1
                    continue
                if in_c:
                    if ck == "\\" and k + 1 < n:
                        k += 2
                        continue
                    if ck == "'":
                        in_c = False
                    k += 1
                    continue
                if ck == "/" and k + 1 < n and text[k + 1] == "/":
                    nl = text.find("\n", k + 2)
                    if nl < 0:
                        k = n
                        break
                    line += 1
                    k = nl + 1
                    continue
                if ck == "/" and k + 1 < n and text[k + 1] == "*":
                    end = text.find("*/", k + 2)
                    if end < 0:
                        k = n
                        break
                    line += text[k : end + 2].count("\n")
                    k = end + 2
                    continue
                if ck == '"':
                    in_s = True
                elif ck == "'":
                    in_c = True
                elif ck == "(":
                    depth += 1
                elif ck == ")":
                    depth -= 1
                k += 1
            snippet = text[j + 1 : k - 1] if depth == 0 else text[j + 1 :]
            if depth != 0 or in_s:
                if "-omni" in snippet:
                    unparsed.append({
                        "item": f"{ident}(...)",
                        "reason": "unclosed C++ argument call or unterminated string literal",
                        "location": f"{rel_path}:{call_line}",
                    })
                break
            args = _split_top_level_args(snippet)
            calls.append((ident, args, call_line))
            i = k
            continue
        i += 1
    return calls, unparsed


def _resolve_cpp_atom(expr, cpp_constants):
    """Resolve a single C++ default value atom (literal or known constant).
    Returns `(value_str, ok)`."""
    s = expr.strip()
    if s in ("true", "false"):
        return s, True
    m_int = re.fullmatch(r"(-?\d+)[lLuU]*", s)
    if m_int:
        return m_int.group(1), True
    lit = _unescape_cpp_string_literals(s)
    if lit is not None:
        return lit, True
    if s == "MainNet()":
        return "1 (mainnet), 0 (other)", True
    if s in cpp_constants:
        return str(cpp_constants[s]), True
    return None, False


def _resolve_cpp_default_expr(expr, cpp_constants):
    """Statically resolve a C++ `Get*Arg` default expression without guessing."""
    s = " ".join(expr.strip().split())
    val, ok = _resolve_cpp_atom(s, cpp_constants)
    if ok:
        return val, True
    m_tern = re.fullmatch(r"MainNet\(\)\s*\?\s*(.+?)\s*:\s*(.+)", s)
    if m_tern:
        a_val, a_ok = _resolve_cpp_atom(m_tern.group(1), cpp_constants)
        b_val, b_ok = _resolve_cpp_atom(m_tern.group(2), cpp_constants)
        if a_ok and b_ok:
            return f"{a_val} (mainnet), {b_val} (other)", True
    return None, False


def _parse_addarg_help(help_expr, cpp_constants):
    """Extract `(description, documented_default, ok)` from an `AddArg` help argument."""
    lit = _unescape_cpp_string_literals(help_expr)
    if lit is not None:
        m_def = re.search(r"\(default:\s*([^)]+)\)", lit)
        doc_def = m_def.group(1).strip() if m_def else None
        return lit, doc_def, True
    m_printf = re.match(r"^strprintf\s*\((.+)\)$", help_expr.strip(), flags=re.DOTALL)
    if m_printf:
        inner_args = _split_top_level_args(m_printf.group(1))
        if len(inner_args) >= 2:
            fmt = _unescape_cpp_string_literals(inner_args[0])
            if fmt is not None:
                resolved_vals = []
                for extra in inner_args[1:]:
                    v, ok = _resolve_cpp_atom(extra, cpp_constants)
                    if not ok:
                        return None, None, False
                    resolved_vals.append(v)
                desc = fmt
                for v in resolved_vals:
                    desc = re.sub(r"%[dsiu]", str(v), desc, count=1)
                m_def = re.search(r"\(default:\s*([^)]+)\)", desc)
                doc_def = m_def.group(1).strip() if m_def else None
                return desc, doc_def, True
    return None, None, False


def scan_cpp_omni_flags(repo_root):
    """Scan `src/init.cpp`, `src/omnicore/*.cpp`, and `src/qt/*.cpp` for `-omni*` flags."""
    root = Path(repo_root)
    cpp_constants = _scan_cpp_constants(root)
    candidate_files = []
    init_cpp = root / "src/init.cpp"
    if init_cpp.is_file():
        candidate_files.append(init_cpp)
    omnicore_dir = root / "src/omnicore"
    if omnicore_dir.is_dir():
        candidate_files.extend(sorted(omnicore_dir.glob("*.cpp")))
    qt_dir = root / "src/qt"
    if qt_dir.is_dir():
        candidate_files.extend(sorted(qt_dir.glob("*.cpp")))

    by_flag = {}
    unparsed = []

    for path in candidate_files:
        rel_path = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8")
        calls, file_unparsed = _iter_cpp_arg_calls(text, rel_path)
        unparsed.extend(file_unparsed)

        for method, args, line_no in calls:
            if not args or not args[0]:
                continue
            raw_arg0 = _unescape_cpp_string_literals(args[0])
            if raw_arg0 is None:
                continue
            if not raw_arg0.startswith("-omni"):
                continue

            loc = f"{rel_path}:{line_no}"
            m_flag = re.fullmatch(r"(-omni[a-zA-Z0-9_-]+)(?:=(.+))?", raw_arg0)
            if not m_flag:
                unparsed.append({
                    "item": raw_arg0,
                    "reason": f"malformed -omni flag specification in {method}()",
                    "location": loc,
                })
                continue

            flag = m_flag.group(1)
            value_hint = m_flag.group(2)
            rec = by_flag.setdefault(flag, {
                "flag": flag,
                "syntax": flag,
                "value_hint": None,
                "description": "",
                "documented_default": None,
                "runtime_defaults": [],
                "methods": set(),
                "registration_location": None,
                "locations": [],
                "has_unparsed_default": False,
            })
            if value_hint and not rec["value_hint"]:
                rec["value_hint"] = value_hint
                rec["syntax"] = f"{flag}={value_hint}"
            rec["methods"].add(method)
            if (rel_path, line_no, loc) not in rec["locations"]:
                rec["locations"].append((rel_path, line_no, loc))

            if method == "AddArg":
                if len(args) < 2:
                    unparsed.append({
                        "item": flag,
                        "reason": "AddArg() missing help description argument",
                        "location": loc,
                    })
                    continue
                rec["registration_location"] = rec["registration_location"] or loc
                desc, doc_def, ok = _parse_addarg_help(args[1], cpp_constants)
                if not ok:
                    unparsed.append({
                        "item": flag,
                        "reason": f"unrecognized AddArg help expression: {args[1]}",
                        "location": loc,
                    })
                else:
                    if desc and not rec["description"]:
                        rec["description"] = desc
                    if doc_def is not None and rec["documented_default"] is None:
                        rec["documented_default"] = doc_def

            elif method in ("GetArg", "GetIntArg", "GetBoolArg"):
                if len(args) != 2:
                    unparsed.append({
                        "item": flag,
                        "reason": f"{method}() expected 2 arguments, got {len(args)}",
                        "location": loc,
                    })
                    rec["has_unparsed_default"] = True
                    continue
                val, ok = _resolve_cpp_default_expr(args[1], cpp_constants)
                if not ok:
                    unparsed.append({
                        "item": flag,
                        "reason": f"unrecognized C++ default expression: {args[1]}",
                        "location": loc,
                    })
                    rec["has_unparsed_default"] = True
                else:
                    if val not in rec["runtime_defaults"]:
                        rec["runtime_defaults"].append(val)

    flags_out = []
    for flag in sorted(by_flag):
        rec = by_flag[flag]
        methods = rec["methods"]
        if "GetBoolArg" in methods:
            kind = "boolean"
        elif "GetIntArg" in methods:
            kind = "integer"
        elif "GetArgs" in methods and not ({"GetArg", "GetIntArg", "GetBoolArg"} & methods):
            kind = "multi_string"
        elif "GetArg" in methods:
            kind = "string"
        elif rec["documented_default"] in ("0", "1"):
            kind = "boolean"
        elif rec["documented_default"] and re.fullmatch(r"-?\d+", rec["documented_default"]):
            kind = "integer"
        elif "IsArgSet" in methods:
            kind = "multi_string"
        else:
            kind = "string"

        if rec["has_unparsed_default"]:
            default_val = None
        elif rec["runtime_defaults"]:
            rt = rec["runtime_defaults"][0]
            # When GetArg uses "" as an empty-sentinel fallback to a documented filename (e.g. omnicore.log),
            # surface the documented effective default.
            if rt == "" and rec["documented_default"]:
                default_val = rec["documented_default"]
            else:
                default_val = rt
        elif rec["documented_default"] is not None:
            default_val = rec["documented_default"]
        elif kind == "multi_string":
            default_val = "[]"
        else:
            default_val = None

        sensitivity = classify_sensitivity(flag)
        default_redacted = False
        desc_out = rec["description"]
        if sensitivity == "secret":
            if default_val is not None:
                default_val = REDACTED_SENTINEL
                default_redacted = True
            if desc_out:
                desc_out = re.sub(
                    r"\(default:\s*[^)]+\)",
                    f"(default: {REDACTED_SENTINEL})",
                    desc_out,
                    flags=re.IGNORECASE,
                )

        scope, restart_required = classify_scope(rec["description"])
        sorted_locs = [loc for _, _, loc in sorted(rec["locations"], key=lambda x: (x[0], x[1]))]

        flags_out.append({
            "flag": flag,
            "syntax": rec["syntax"],
            "kind": kind,
            "default": default_val,
            "default_redacted": default_redacted,
            "scope": scope,
            "restart_required": restart_required,
            "sensitivity": sensitivity,
            "authority_override": is_authority_override_flag(flag),
            "description": desc_out,
            "registration_location": rec["registration_location"],
            "locations": sorted_locs,
        })

    return flags_out, unparsed


# ---------------------------------------------------------------------------
# Rust operator configuration struct & MCP secret-guard scanning
# ---------------------------------------------------------------------------


def _find_matching_brace(text, open_pos):
    """Return index just past the matching `}` for `text[open_pos] == '{'`,
    respecting Rust line comments, nested block comments, strings, raw strings,
    and char/lifetime tokens. Returns None if unclosed."""
    assert text[open_pos] == "{"
    depth = 1
    i = open_pos + 1
    n = len(text)
    while i < n and depth > 0:
        ch = text[i]
        # Line comment
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            if nl < 0:
                return None
            i = nl + 1
            continue
        # Nested Rust block comment
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            bdepth = 1
            i += 2
            while i < n and bdepth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    bdepth += 1
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    bdepth -= 1
                    i += 2
                else:
                    i += 1
            if bdepth != 0:
                return None
            continue
        # Raw string r#"..."# or br#"..."#
        if ch in ("r", "b"):
            m_raw = re.match(r"b?r(#*)\"", text[i:])
            if m_raw:
                hashes = m_raw.group(1)
                closing = '"' + hashes
                end = text.find(closing, i + len(m_raw.group(0)))
                if end < 0:
                    return None
                i = end + len(closing)
                continue
        # Normal string
        if ch == '"':
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                i += 1
            else:
                return None
            continue
        # Character literal `'x'` or `'\n'` (careful not to confuse Rust lifetimes `'a`)
        if ch == "'":
            m_char = re.match(r"'(?:\\.|[^'\\\n])'", text[i:])
            if m_char:
                i += len(m_char.group(0))
                continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        i += 1
    return i if depth == 0 else None


def _strip_rust_non_doc_comments(text):
    """Replace non-doc comments with spaces (preserving newlines for line counts)."""
    out = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            end = n if nl < 0 else nl
            out.append(" " * (end - i))
            i = end
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            bdepth = 1
            start = i
            i += 2
            while i < n and bdepth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    bdepth += 1
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    bdepth -= 1
                    i += 2
                else:
                    i += 1
            chunk = text[start:i]
            out.append("".join("\n" if c == "\n" else " " for c in chunk))
            continue
        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                out.append(text[i])
                if text[i] == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def parse_mcp_secret_guard(mcp_text, rel_path="rust/crates/mastercoin-mcp/src/lib.rs"):
    """Parse FORBIDDEN_SECRET_SUBSTRINGS and ALLOWED_PUBLIC_PREIMAGE_KEYS from mastercoin-mcp."""
    cleaned = _strip_rust_non_doc_comments(mcp_text)
    unparsed = []

    def _extract_str_slice(const_name, required):
        pat = re.compile(
            r"(?:pub(?:\([^)]*\))?\s+)?const\s+"
            + re.escape(const_name)
            + r"\s*:[^=]+=\s*&?\[(.*?)\]\s*;",
            flags=re.DOTALL,
        )
        m = pat.search(cleaned)
        if not m:
            if required:
                unparsed.append({
                    "item": const_name,
                    "reason": f"constant {const_name} not found or malformed",
                    "location": rel_path,
                })
            return [], None
        line_no = cleaned[: m.start()].count("\n") + 1
        loc = f"{rel_path}:{line_no}"
        body = m.group(1).strip()
        if not body:
            return [], loc
        items = []
        for raw_elem in _split_top_level_args(body):
            if not raw_elem:
                continue
            lit = _unescape_cpp_string_literals(raw_elem)
            if lit is None:
                unparsed.append({
                    "item": const_name,
                    "reason": f"non-literal element in {const_name}: {raw_elem}",
                    "location": loc,
                })
            else:
                items.append(lit)
        return items, loc

    forbidden, loc = _extract_str_slice("FORBIDDEN_SECRET_SUBSTRINGS", required=True)
    allowed_pub, _ = _extract_str_slice("ALLOWED_PUBLIC_PREIMAGE_KEYS", required=False)
    return {
        "location": loc or rel_path,
        "forbidden_secret_substrings": forbidden,
        "allowed_public_preimage_keys": allowed_pub,
    }, unparsed


def _split_rust_struct_entries(body_text, body_start_line):
    """Split a Rust struct `{ ... }` body into top-level comma-delimited chunks
    `(chunk_text, chunk_start_line)`, ignoring commas inside `<>`, `()`, `[]`, `{}`."""
    entries = []
    cur = []
    cur_start_line = body_start_line
    line = body_start_line
    depth_angle = 0
    depth_paren = 0
    depth_bracket = 0
    depth_brace = 0
    in_str = False
    i = 0
    n = len(body_text)
    while i < n:
        ch = body_text[i]
        if in_str:
            cur.append(ch)
            if ch == "\n":
                line += 1
            if ch == "\\" and i + 1 < n:
                if body_text[i + 1] == "\n":
                    line += 1
                cur.append(body_text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == "/" and i + 1 < n and body_text[i + 1] == "/":
            nl = body_text.find("\n", i)
            end = n if nl < 0 else nl + 1
            seg = body_text[i:end]
            cur.append(seg)
            line += seg.count("\n")
            i = end
            continue
        if ch == "/" and i + 1 < n and body_text[i + 1] == "*":
            end = body_text.find("*/", i + 2)
            stop = n if end < 0 else end + 2
            seg = body_text[i:stop]
            cur.append(seg)
            line += seg.count("\n")
            i = stop
            continue
        if ch == "\n":
            line += 1
            cur.append(ch)
            i += 1
            continue
        if ch == '"':
            in_str = True
            cur.append(ch)
        elif ch == "<":
            depth_angle += 1
            cur.append(ch)
        elif ch == ">" and depth_angle > 0:
            depth_angle -= 1
            cur.append(ch)
        elif ch == "(":
            depth_paren += 1
            cur.append(ch)
        elif ch == ")":
            depth_paren = max(0, depth_paren - 1)
            cur.append(ch)
        elif ch == "[":
            depth_bracket += 1
            cur.append(ch)
        elif ch == "]":
            depth_bracket = max(0, depth_bracket - 1)
            cur.append(ch)
        elif ch == "{":
            depth_brace += 1
            cur.append(ch)
        elif ch == "}":
            depth_brace = max(0, depth_brace - 1)
            cur.append(ch)
        elif (
            ch == ","
            and depth_angle == 0
            and depth_paren == 0
            and depth_bracket == 0
            and depth_brace == 0
        ):
            entries.append(("".join(cur), cur_start_line))
            cur = []
            cur_start_line = line
        else:
            cur.append(ch)
        i += 1
    if "".join(cur).strip():
        entries.append(("".join(cur), cur_start_line))
    return entries


def _strip_leading_attributes(text):
    """Strip leading `#[...]` Rust attributes from a field declaration chunk."""
    s = text.lstrip()
    while s.startswith("#["):
        depth = 0
        in_str = False
        i = 0
        n = len(s)
        while i < n:
            ch = s[i]
            if in_str:
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == '"':
                    in_str = False
                i += 1
                continue
            if ch == '"':
                in_str = True
            elif ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
                if depth == 0:
                    i += 1
                    break
            i += 1
        else:
            break
        s = s[i:].lstrip()
    return s


def _scan_rust_scalar_constants(texts):
    """Extract literal scalar/string `const IDENT: Type = LITERAL;` values from Rust source texts."""
    consts = {}
    pat = re.compile(
        r"(?:^|\n)[ \t]*(?:pub(?:\([^)]*\))?\s+)?const\s+([A-Z][A-Z0-9_]*)\s*:[^=\n]+=\s*([^;\n]+);"
    )
    for txt in texts:
        cleaned = _strip_rust_non_doc_comments(txt)
        for m in pat.finditer(cleaned):
            name, val = m.group(1), m.group(2).strip()
            if (
                val in ("true", "false")
                or re.fullmatch(r"-?[0-9][0-9_]*", val)
                or _unescape_cpp_string_literals(val) is not None
            ):
                consts[name] = val
    return consts


def _substitute_rust_constants(expr, rust_constants):
    """Substitute whole-word `UPPER_SNAKE` identifiers outside string literals."""
    if not rust_constants:
        return expr
    out = []
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                out.append(expr[i])
                if expr[i] == "\\" and i + 1 < n:
                    out.append(expr[i + 1])
                    i += 2
                    continue
                if expr[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        if ch.isupper() or ch == "_":
            start = i
            while i < n and (expr[i].isalnum() or expr[i] == "_"):
                i += 1
            ident = expr[start:i]
            out.append(rust_constants.get(ident, ident))
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _normalize_rust_default_expr(expr, rust_constants=None):
    """Normalize common Rust Default expressions into clean display strings."""
    s = " ".join(expr.strip().split())
    if rust_constants:
        s = _substitute_rust_constants(s, rust_constants)
    for pat in (
        r'^("[^"\\]*(?:\\.[^"\\]*)*")\.(?:to_string|to_owned|into)\(\)$',
        r'^String::from\(("[^"\\]*(?:\\.[^"\\]*)*")\)$',
        r'^("[^"\\]*(?:\\.[^"\\]*)*")\.parse(?:::<[^>]+>)?\(\)\.unwrap\(\)$',
    ):
        m = re.match(pat, s)
        if m:
            return m.group(1)
    if s == "String::new()":
        return '""'
    if s in ("Vec::new()", "vec![]"):
        return "[]"
    # Simplify `vec!["literal".to_string()]` -> `vec!["literal"]`
    s = re.sub(
        r'("[^"\\]*(?:\\.[^"\\]*)*")\.(?:to_string|to_owned|into)\(\)',
        r"\1",
        s,
    )
    return s


def _derived_default_for_type(rust_type):
    """Return standard Rust `#[derive(Default)]` value for primitive/std types."""
    t = " ".join(rust_type.split())
    if t == "bool":
        return "false"
    if t in {"u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize"}:
        return "0"
    if t == "String":
        return '""'
    if t.startswith("Option<"):
        return "None"
    if t.startswith("Vec<"):
        return "[]"
    return None


def _parse_rust_impl_default(rs_text, struct_name, rust_constants=None):
    """Extract `{field_name: normalized_default_str}` from `impl Default for <struct_name>`."""
    m = re.search(
        r"\bimpl\s+Default\s+for\s+" + re.escape(struct_name) + r"\b[^{]*\{",
        rs_text,
    )
    if not m:
        return {}
    impl_open = m.end() - 1
    impl_close = _find_matching_brace(rs_text, impl_open)
    if impl_close is None:
        return {}
    impl_body = rs_text[impl_open + 1 : impl_close - 1]

    m_fn = re.search(
        r"\bfn\s+default\s*\(\s*\)\s*->\s*(?:Self|" + re.escape(struct_name) + r")\s*\{",
        impl_body,
    )
    if not m_fn:
        return {}
    fn_open = m_fn.end() - 1
    fn_close = _find_matching_brace(impl_body, fn_open)
    if fn_close is None:
        return {}
    fn_body = impl_body[fn_open + 1 : fn_close - 1]

    m_ctor = re.search(r"\b(?:Self|" + re.escape(struct_name) + r")\s*\{", fn_body)
    if not m_ctor:
        return {}
    ctor_open = m_ctor.end() - 1
    ctor_close = _find_matching_brace(fn_body, ctor_open)
    if ctor_close is None:
        return {}
    ctor_body = fn_body[ctor_open + 1 : ctor_close - 1]
    cleaned_ctor = _strip_rust_non_doc_comments(ctor_body)

    defaults = {}
    for item in _split_top_level_args(cleaned_ctor):
        if not item or item.startswith(".."):
            continue
        if ":" in item:
            fname, fexpr = item.split(":", 1)
            fname = fname.strip()
            if re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", fname):
                defaults[fname] = _normalize_rust_default_expr(fexpr, rust_constants=rust_constants)
    return defaults


def _extract_preceding_struct_meta(lines, struct_line_1based):
    """Walk immediately preceding doc comments and `#[...]` attributes above a struct."""
    doc_lines = []
    attr_lines = []
    idx = struct_line_1based - 2  # 0-based line before struct line
    in_multiline_attr = False
    while idx >= 0:
        raw = lines[idx].strip()
        if not raw:
            break
        if in_multiline_attr:
            attr_lines.append(raw)
            if raw.startswith("#["):
                in_multiline_attr = False
            idx -= 1
            continue
        if raw.startswith("///"):
            doc_lines.append(raw[3:].strip())
            idx -= 1
            continue
        if raw.startswith("#[") and raw.endswith("]"):
            attr_lines.append(raw)
            idx -= 1
            continue
        if raw.endswith("]") and not raw.startswith("//"):
            attr_lines.append(raw)
            in_multiline_attr = True
            idx -= 1
            continue
        if raw.startswith("//"):
            idx -= 1
            continue
        break
    doc_lines.reverse()
    attrs_joined = " ".join(reversed(attr_lines))
    derives_default = bool(re.search(r"#\[derive\([^\]]*\bDefault\b[^\]]*\)\]", attrs_joined))
    return " ".join(d for d in doc_lines if d), derives_default


def parse_rust_struct(
    rs_text,
    struct_name,
    crate_name,
    rel_path,
    forbidden_substrings=(),
    allowed_public_keys=(),
    rust_constants=None,
):
    """Brace-match and parse a `pub struct <struct_name>` definition in `rs_text`.
    Returns `(struct_dict_or_None, unparsed_list)`."""
    unparsed = []
    pat = re.compile(
        r"(?:^|\n)[ \t]*pub(?:\([^)]*\))?\s+struct\s+"
        + re.escape(struct_name)
        + r"\b(?:<[^>]*>)?(?:\s+where\b[^{]+)?\s*\{"
    )
    m = pat.search(rs_text)
    if not m:
        unparsed.append({
            "item": f"{crate_name}::{struct_name}",
            "reason": f"pub struct {struct_name} not found",
            "location": rel_path,
        })
        return None, unparsed

    sig_offset = m.start() + (1 if rs_text[m.start()] == "\n" else 0)
    struct_line = rs_text[:sig_offset].count("\n") + 1
    open_brace = m.end() - 1
    close_brace = _find_matching_brace(rs_text, open_brace)
    if close_brace is None:
        unparsed.append({
            "item": f"{crate_name}::{struct_name}",
            "reason": "unclosed struct brace '{'",
            "location": f"{rel_path}:{struct_line}",
        })
        return None, unparsed

    lines = rs_text.splitlines()
    struct_doc, derives_default = _extract_preceding_struct_meta(lines, struct_line)
    effective_consts = rust_constants if rust_constants is not None else _scan_rust_scalar_constants([rs_text])
    impl_defaults = _parse_rust_impl_default(rs_text, struct_name, rust_constants=effective_consts)

    body_text = rs_text[open_brace + 1 : close_brace - 1]
    body_start_line = rs_text[: open_brace + 1].count("\n") + 1
    raw_entries = _split_rust_struct_entries(body_text, body_start_line)

    fields = []
    allowed_pub_lower = {k.lower() for k in allowed_public_keys}

    for chunk, chunk_start_line in raw_entries:
        doc_parts = []
        code_lines = []
        first_code_line = None
        for offset, raw_line in enumerate(chunk.splitlines()):
            lineno = chunk_start_line + offset
            stripped = raw_line.strip()
            if stripped.startswith("///"):
                doc_parts.append(stripped[3:].strip())
                continue
            if not stripped or stripped.startswith("//"):
                continue
            if first_code_line is None and not stripped.startswith("#["):
                first_code_line = lineno
            code_lines.append(raw_line)

        cleaned_code = _strip_rust_non_doc_comments("\n".join(code_lines)).strip()
        cleaned_code = _strip_leading_attributes(cleaned_code)
        if not cleaned_code:
            continue

        field_line = first_code_line or chunk_start_line
        loc = f"{rel_path}:{field_line}"
        collapsed = " ".join(cleaned_code.split())

        m_pub = re.fullmatch(
            r"pub(?:\([^)]*\))?\s+(?:r#)?([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*(.+)",
            collapsed,
        )
        if not m_pub:
            m_priv = re.fullmatch(r"(?:r#)?([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*(.+)", collapsed)
            if m_priv:
                # Internal private struct field (not part of the public operator surface).
                continue
            unparsed.append({
                "item": f"{struct_name}::<field>",
                "reason": f"unparsed struct member declaration: {collapsed}",
                "location": loc,
            })
            continue

        fname = m_pub.group(1)
        ftype = m_pub.group(2).strip()
        fdoc = " ".join(p for p in doc_parts if p)

        if fname in impl_defaults:
            raw_default = impl_defaults[fname]
        elif derives_default:
            raw_default = _derived_default_for_type(ftype)
        else:
            raw_default = None

        sensitivity = classify_sensitivity(fname, extra_public_keys=allowed_public_keys)
        default_redacted = False
        fdoc_out = fdoc
        if sensitivity == "secret":
            if raw_default is not None:
                default_out = REDACTED_SENTINEL
                default_redacted = True
            else:
                default_out = None
            if fdoc_out:
                fdoc_out = re.sub(
                    r"\(default:\s*[^)]+\)",
                    f"(default: {REDACTED_SENTINEL})",
                    fdoc_out,
                    flags=re.IGNORECASE,
                )
        else:
            default_out = raw_default

        scope, restart_required = classify_scope(fdoc or struct_doc)

        if sensitivity == "secret":
            lower_fname = fname.lower()
            if lower_fname in allowed_pub_lower:
                matched_subs = []
            else:
                matched_subs = [sub for sub in forbidden_substrings if sub in lower_fname]
            mcp_covered = bool(matched_subs)
        else:
            matched_subs = []
            mcp_covered = None

        fields.append({
            "name": fname,
            "rust_type": ftype,
            "default": default_out,
            "default_redacted": default_redacted,
            "scope": scope,
            "restart_required": restart_required,
            "sensitivity": sensitivity,
            "mcp_redaction_covered": mcp_covered,
            "matched_mcp_substrings": matched_subs,
            "description": fdoc_out,
            "location": loc,
        })

    return {
        "crate": crate_name,
        "struct": struct_name,
        "description": struct_doc,
        "location": f"{rel_path}:{struct_line}",
        "fields": fields,
    }, unparsed


def _discover_config_struct_names(rs_text):
    """Discover `pub struct *Config` / `*Policy` names in a Rust source file."""
    cleaned = _strip_rust_non_doc_comments(rs_text)
    found = []
    for m in re.finditer(
        r"(?:^|\n)[ \t]*pub(?:\([^)]*\))?\s+struct\s+([A-Za-z_][A-Za-z0-9_]*(?:Config|Policy))\b",
        cleaned,
    ):
        name = m.group(1)
        if name not in found:
            found.append(name)
    return found


def scan_rust_operator_configs(repo_root):
    """Scan workspace Rust operator configuration structs and cross-check MCP secret redaction."""
    root = Path(repo_root)
    is_full_workspace = (root / "rust/Cargo.toml").is_file()
    unparsed = []

    mcp_rel = "rust/crates/mastercoin-mcp/src/lib.rs"
    mcp_path = root / mcp_rel
    if mcp_path.is_file():
        mcp_guard, guard_unparsed = parse_mcp_secret_guard(
            mcp_path.read_text(encoding="utf-8"), mcp_rel
        )
        unparsed.extend(guard_unparsed)
    else:
        mcp_guard = {
            "location": mcp_rel,
            "forbidden_secret_substrings": [],
            "allowed_public_preimage_keys": [],
        }
        if is_full_workspace:
            unparsed.append({
                "item": "FORBIDDEN_SECRET_SUBSTRINGS",
                "reason": "missing rust/crates/mastercoin-mcp/src/lib.rs",
                "location": mcp_rel,
            })

    forbidden_subs = mcp_guard["forbidden_secret_substrings"]
    allowed_pub = mcp_guard["allowed_public_preimage_keys"]

    structs_out = []
    visited_files = set()

    for crate_name, rel_path, expected_structs in RUST_TARGET_MODULES:
        full_path = root / rel_path
        visited_files.add(rel_path)
        if not full_path.is_file():
            if is_full_workspace:
                unparsed.append({
                    "item": f"{crate_name} ({rel_path})",
                    "reason": "target Rust config module not found",
                    "location": rel_path,
                })
            continue
        rs_text = full_path.read_text(encoding="utf-8")
        sibling_texts = [
            p.read_text(encoding="utf-8")
            for p in sorted(full_path.parent.glob("*.rs"))
            if p.is_file()
        ]
        crate_consts = _scan_rust_scalar_constants(sibling_texts or [rs_text])
        target_names = list(expected_structs)
        for auto_name in _discover_config_struct_names(rs_text):
            if auto_name not in target_names:
                target_names.append(auto_name)

        for sname in target_names:
            parsed_struct, s_unparsed = parse_rust_struct(
                rs_text,
                sname,
                crate_name,
                rel_path,
                forbidden_substrings=forbidden_subs,
                allowed_public_keys=allowed_pub,
                rust_constants=crate_consts,
            )
            unparsed.extend(s_unparsed)
            if parsed_struct is not None:
                structs_out.append(parsed_struct)

    # In synthetic / custom test trees without `rust/Cargo.toml`, also scan any other
    # `rust/crates/<crate>/src/**/*.rs` files for `pub struct *Config` / `*Policy`.
    crates_dir = root / "rust/crates"
    if not is_full_workspace and crates_dir.is_dir():
        for rs_file in sorted(crates_dir.glob("*/src/**/*.rs")):
            rel_path = rs_file.relative_to(root).as_posix()
            if rel_path in visited_files:
                continue
            crate_name = rs_file.relative_to(crates_dir).parts[0]
            rs_text = rs_file.read_text(encoding="utf-8")
            crate_consts = _scan_rust_scalar_constants([rs_text])
            for sname in _discover_config_struct_names(rs_text):
                parsed_struct, s_unparsed = parse_rust_struct(
                    rs_text,
                    sname,
                    crate_name,
                    rel_path,
                    forbidden_substrings=forbidden_subs,
                    allowed_public_keys=allowed_pub,
                    rust_constants=crate_consts,
                )
                unparsed.extend(s_unparsed)
                if parsed_struct is not None:
                    structs_out.append(parsed_struct)

    covered_secrets = []
    unredacted_secrets = []
    missing_substrings = []

    for st in structs_out:
        for fld in st["fields"]:
            if fld["sensitivity"] != "secret":
                continue
            qualified = f"{st['struct']}.{fld['name']}"
            if fld["mcp_redaction_covered"]:
                covered_secrets.append({
                    "crate": st["crate"],
                    "struct": st["struct"],
                    "field": fld["name"],
                    "qualified": qualified,
                    "matched_substrings": fld["matched_mcp_substrings"],
                    "location": fld["location"],
                })
            else:
                rec_sub = recommend_mcp_substring(fld["name"])
                if rec_sub not in missing_substrings:
                    missing_substrings.append(rec_sub)
                unredacted_secrets.append({
                    "crate": st["crate"],
                    "struct": st["struct"],
                    "field": fld["name"],
                    "qualified": qualified,
                    "recommended_substring": rec_sub,
                    "location": fld["location"],
                })

    mcp_guard["covered_secret_fields"] = covered_secrets
    mcp_guard["unredacted_secret_fields"] = unredacted_secrets
    mcp_guard["recommended_missing_substrings"] = missing_substrings

    return structs_out, mcp_guard, unredacted_secrets, unparsed


# ---------------------------------------------------------------------------
# Inventory builder & Markdown renderer
# ---------------------------------------------------------------------------


def build_inventory(repo_root):
    """Build the complete C++ `-omni*` & Rust operator configuration inventory."""
    cpp_flags, cpp_unparsed = scan_cpp_omni_flags(repo_root)
    rust_structs, mcp_guard, unredacted_secrets, rust_unparsed = scan_rust_operator_configs(
        repo_root
    )
    unparsed = cpp_unparsed + rust_unparsed

    auth_flags = [f for f in cpp_flags if f["authority_override"]]
    general_flags = [f for f in cpp_flags if not f["authority_override"]]
    rust_fields = [fld for st in rust_structs for fld in st["fields"]]

    secret_count = sum(1 for f in cpp_flags if f["sensitivity"] == "secret") + sum(
        1 for fld in rust_fields if fld["sensitivity"] == "secret"
    )
    public_count = sum(1 for f in cpp_flags if f["sensitivity"] == "public") + sum(
        1 for fld in rust_fields if fld["sensitivity"] == "public"
    )

    sources = ["src/init.cpp", "src/omnicore/*.cpp"] + [
        rel_path for _, rel_path, _ in RUST_TARGET_MODULES
    ]
    dedup_sources = list(dict.fromkeys(sources))

    return {
        "schema": SCHEMA_VERSION,
        "generated_by": "contrib/mastercoin/tools/operator_config_inventory.py",
        "attribution": ATTRIBUTION,
        "sources": dedup_sources,
        "summary": {
            "cpp_flag_count": len(cpp_flags),
            "cpp_authority_override_count": len(auth_flags),
            "cpp_general_flag_count": len(general_flags),
            "rust_struct_count": len(rust_structs),
            "rust_field_count": len(rust_fields),
            "secret_setting_count": secret_count,
            "public_setting_count": public_count,
            "unredacted_secret_field_count": len(unredacted_secrets),
            "unparsed_count": len(unparsed),
        },
        "cpp_omni_flags": cpp_flags,
        "rust_config_structs": rust_structs,
        "mcp_secret_guard": mcp_guard,
        "unredacted_secret_fields": unredacted_secrets,
        "unparsed": unparsed,
    }


def _md_escape(text):
    if not text:
        return "—"
    cleaned = " ".join(str(text).splitlines()).strip()
    cleaned = cleaned.replace("|", "\\|")
    return cleaned or "—"


def _md_default_cell(default_val, sensitivity):
    if default_val is None:
        if sensitivity == "secret":
            return "— (required; **SECRET**)"
        return "— (required)"
    return f"`{default_val}`"


def _md_sensitivity_cell(sensitivity):
    if sensitivity == "secret":
        return "**SECRET**"
    return "public"


def _md_locations_cell(locations):
    if not locations:
        return "—"
    return ", ".join(f"`{loc}`" for loc in locations)


def render_markdown(inv):
    """Render deterministic Markdown for `doc/mastercoin/OPERATOR-CONFIG.md`."""
    out = []
    out.append("# Mastercoin operator configuration & secret-sensitivity inventory")
    out.append("")
    out.append("Generated by `contrib/mastercoin/tools/operator_config_inventory.py` from")
    out.append("`src/init.cpp`, `src/omnicore/*.cpp`, and `rust/crates/*/src/*.rs`. Do not edit")
    out.append("by hand: regenerate with `--markdown`, and verify with")
    out.append("`--check doc/mastercoin/OPERATOR-CONFIG.md`.")
    out.append("")
    out.append(f"> {ATTRIBUTION}")
    out.append(">")
    out.append("> Architecture reference: `doc/mastercoin/DUCTOR-ADOPTION.md` §1.4.")
    out.append("")

    s = inv["summary"]
    out.append(
        f"Inventory summary: **{s['cpp_flag_count']}** C++ `-omni*` daemon flags "
        f"({s['cpp_authority_override_count']} consensus-authority overrides, "
        f"{s['cpp_general_flag_count']} general daemon flags) and "
        f"**{s['rust_field_count']}** public fields across **{s['rust_struct_count']}** "
        f"Rust service configuration structs (**{s['secret_setting_count']}** `SECRET`, "
        f"**{s['public_setting_count']}** `public`)."
    )
    out.append("")

    auth_flags = [f for f in inv["cpp_omni_flags"] if f["authority_override"]]
    general_flags = [f for f in inv["cpp_omni_flags"] if not f["authority_override"]]

    out.append("## 1. C++ Consensus-Authority Override Flags (`-omni*`)")
    out.append("")
    out.append("These node-local overrides alter sender authorization for feature activation")
    out.append("(Type `65534`), feature deactivation (Type `65533`), and protocol alerts /")
    out.append("client-expiry shutdowns (Type `65535`) on top of the active legacy or steward")
    out.append("authority set (`doc/mastercoin/authority-rotation.md`). Never enable them on")
    out.append("production mainnet nodes outside explicitly coordinated emergency or test runs.")
    out.append("")
    if auth_flags:
        out.append("| Flag | Kind | Default | Lifecycle Scope | Sensitivity | Authority Override | Description | Source(s) |")
        out.append("|---|---|---|---|---|---|---|---|")
        for f in auth_flags:
            out.append(
                "| `{syn}` | `{kind}` | {dflt} | `{scope}` | {sens} | **YES** | {desc} | {locs} |".format(
                    syn=f["syntax"],
                    kind=f["kind"],
                    dflt=_md_default_cell(f["default"], f["sensitivity"]),
                    scope=f["scope"],
                    sens=_md_sensitivity_cell(f["sensitivity"]),
                    desc=_md_escape(f["description"]),
                    locs=_md_locations_cell(f["locations"]),
                )
            )
    else:
        out.append("None.")
    out.append("")

    out.append("## 2. C++ General Daemon Flags (`-omni*`)")
    out.append("")
    if general_flags:
        out.append("| Flag | Kind | Default | Lifecycle Scope | Sensitivity | Description | Source(s) |")
        out.append("|---|---|---|---|---|---|---|")
        for f in general_flags:
            out.append(
                "| `{syn}` | `{kind}` | {dflt} | `{scope}` | {sens} | {desc} | {locs} |".format(
                    syn=f["syntax"],
                    kind=f["kind"],
                    dflt=_md_default_cell(f["default"], f["sensitivity"]),
                    scope=f["scope"],
                    sens=_md_sensitivity_cell(f["sensitivity"]),
                    desc=_md_escape(f["description"]),
                    locs=_md_locations_cell(f["locations"]),
                )
            )
    else:
        out.append("None.")
    out.append("")

    out.append("## 3. Rust Service Configuration Structs")
    out.append("")
    if not inv["rust_config_structs"]:
        out.append("None.")
        out.append("")
    for st in inv["rust_config_structs"]:
        out.append(f"### `{st['crate']}` — `{st['struct']}` (`{st['location']}`)")
        out.append("")
        if st["description"]:
            out.append(_md_escape(st["description"]))
            out.append("")
        out.append("| Field | Type | Default | Lifecycle Scope | Sensitivity | MCP Redaction Guard | Description | Source |")
        out.append("|---|---|---|---|---|---|---|---|")
        for fld in st["fields"]:
            if fld["sensitivity"] == "secret":
                if fld["mcp_redaction_covered"]:
                    matched = ", ".join(f"`{m}`" for m in fld["matched_mcp_substrings"])
                    guard_cell = f"COVERED ({matched})"
                else:
                    rec = recommend_mcp_substring(fld["name"])
                    guard_cell = f"UNCOVERED (needs `{rec}`)"
            else:
                guard_cell = "—"
            out.append(
                "| `{name}` | `{rtype}` | {dflt} | `{scope}` | {sens} | {guard} | {desc} | `{loc}` |".format(
                    name=fld["name"],
                    rtype=fld["rust_type"].replace("|", "\\|"),
                    dflt=_md_default_cell(fld["default"], fld["sensitivity"]),
                    scope=fld["scope"],
                    sens=_md_sensitivity_cell(fld["sensitivity"]),
                    guard=guard_cell,
                    desc=_md_escape(fld["description"]),
                    loc=fld["location"],
                )
            )
        out.append("")

    out.append("## 4. MCP Secret-Redaction Parity (`FORBIDDEN_SECRET_SUBSTRINGS`)")
    out.append("")
    guard = inv["mcp_secret_guard"]
    subs_fmt = ", ".join(f"`{x}`" for x in guard["forbidden_secret_substrings"]) or "—"
    pub_fmt = ", ".join(f"`{x}`" for x in guard["allowed_public_preimage_keys"]) or "—"
    out.append(f"- Guard source: `{guard['location']}`")
    out.append(f"- `FORBIDDEN_SECRET_SUBSTRINGS`: {subs_fmt}")
    out.append(f"- `ALLOWED_PUBLIC_PREIMAGE_KEYS`: {pub_fmt}")
    out.append("")
    if inv["unredacted_secret_fields"]:
        rec_fmt = ", ".join(f"`{x}`" for x in guard["recommended_missing_substrings"])
        out.append(
            f"`SECRET` Rust configuration fields not yet matched by `FORBIDDEN_SECRET_SUBSTRINGS` "
            f"(recommended additions: {rec_fmt}):"
        )
        out.append("")
        for item in inv["unredacted_secret_fields"]:
            out.append(
                f"- `{item['crate']}::{item['qualified']}` (`{item['location']}`) "
                f"— needs substring `{item['recommended_substring']}`"
            )
    else:
        out.append(
            "All `SECRET` Rust configuration fields are covered by `FORBIDDEN_SECRET_SUBSTRINGS`."
        )
    out.append("")

    out.append("## UNPARSED")
    out.append("")
    if inv["unparsed"]:
        out.append("These definitions could not be parsed confidently and are listed rather than guessed:")
        out.append("")
        for u in inv["unparsed"]:
            out.append(f"- `{u['item']}`: {u['reason']} — `{u['location']}`")
    else:
        out.append(
            "None. Every C++ `-omni*` flag and Rust operator configuration struct field was parsed confidently."
        )
    out.append("")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo-root", default=str(Path(__file__).resolve().parents[3]))
    ap.add_argument("--markdown", action="store_true", help="emit deterministic Markdown to stdout")
    ap.add_argument(
        "--check",
        metavar="PATH",
        help="compare generated Markdown against PATH; exit 1 with unified diff on drift",
    )
    ap.add_argument(
        "--require-mcp-redaction",
        action="store_true",
        help="exit 1 if any SECRET Rust config field is not covered by mastercoin-mcp FORBIDDEN_SECRET_SUBSTRINGS",
    )
    args = ap.parse_args(argv)
    inv = build_inventory(args.repo_root)

    redaction_failed = False
    if args.require_mcp_redaction and inv["unredacted_secret_fields"]:
        redaction_failed = True
        print(
            f"mcp-redaction: {len(inv['unredacted_secret_fields'])} SECRET Rust field(s) "
            "not covered by FORBIDDEN_SECRET_SUBSTRINGS:",
            file=sys.stderr,
        )
        for item in inv["unredacted_secret_fields"]:
            print(
                f"  - {item['crate']}::{item['qualified']} ({item['location']}) "
                f"[needs '{item['recommended_substring']}']",
                file=sys.stderr,
            )

    if args.check:
        generated = render_markdown(inv)
        try:
            committed = Path(args.check).read_text(encoding="utf-8")
        except OSError as e:
            print(f"check: cannot read {args.check}: {e}", file=sys.stderr)
            return 2
        if committed.rstrip("\n") != generated.rstrip("\n"):
            print(
                f"check: DRIFT — {args.check} differs from the generated inventory",
                file=sys.stderr,
            )
            for line in difflib.unified_diff(
                committed.splitlines(),
                generated.splitlines(),
                fromfile=str(args.check),
                tofile="generated",
                lineterm="",
            ):
                print(line, file=sys.stderr)
            return 1
        if redaction_failed:
            return 1
        s = inv["summary"]
        print(
            f"check: {args.check} is in sync "
            f"({s['cpp_flag_count']} C++ flags, {s['rust_field_count']} Rust fields)"
        )
        return 0

    if args.markdown:
        sys.stdout.write(render_markdown(inv).rstrip("\n") + "\n")
    else:
        json.dump(inv, sys.stdout, indent=2)
        print()

    return 1 if redaction_failed else 0


if __name__ == "__main__":
    sys.exit(main())
