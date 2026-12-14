#!/usr/bin/env python3
"""Declarative routing bundle parser, CEL-subset validator, and routing simulator.

Adopted from Ductor (github.com/ductor-io/ductor, PR #188) by Alex Gibson (realtydev), Apache-2.0, re-implemented in stdlib Python for mastercoin-core.
Adopted from Ductor (github.com/ductor-io/ductor) by Alex Gibson (realtydev), Apache-2.0, re-implemented for mastercoin-core.

Enforces Ductor #188 literal-bundle invariants and CONTEXT.md routing semantics:
  - Strict literal YAML subset + JSON parser (100% Python 3 stdlib, zero pip deps).
  - Parse-time rejection of `${...}` secret/env interpolation, YAML tags (`!include`,
    `!!...`), YAML anchors/aliases (`&anchor`, `*alias`), and duplicate mapping keys.
  - Strict schema (`mastercoin.routing-bundle/v1`), unknown-key rejection across
    top-level, `pool`, `recipient`, `rule`, and `workflow` entries, registered
    strategy checks, handle uniqueness, referential integrity, numeric digit-only
    workflow versions (`"1"`, rejecting `"v1"`), and ascending `priority` (`1..=999`)
    with mandatory `priority: 999` terminal catch-all rule.
  - Safe hand-written recursive-descent CEL-subset tokenizer, AST parser, static
    namespace/type validator, and pure evaluator (never calls `eval()`).
  - Deterministic routing simulator (`route_request`) returning `RoutingDecision`
    with explicit `ClaimLeaseMetadata` separating *Routing decision* from *Claim*,
    *Unknown delivery*, and *Business outcome*.

Usage:
    python3 contrib/mastercoin/tools/routing_bundle_validator.py --check FILE
    python3 contrib/mastercoin/tools/routing_bundle_validator.py --check FILE --json
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import sys
from typing import Any, Mapping, Optional, Sequence, Tuple, Union

SCHEMA_VERSION = "mastercoin.routing-bundle/v1"

REGISTERED_STRATEGIES = frozenset({
    "weighted_round_robin",
    "direct_hold",
    "least_claimed",
    "geographic_fallback",
})

ALLOWED_TOP_LEVEL_KEYS = frozenset({
    "schema",
    "bundle_id",
    "description",
    "require_unconditional_catchall",
    "pools",
    "recipients",
    "rules",
    "workflows",
})

ALLOWED_POOL_KEYS = frozenset({
    "name",
    "strategy",
    "enabled",
    "description",
    "claim_budget_max_unreleased",
    "claim_lease_ttl_secs",
    "recipient_filter",
    "fallback_regions",
})

ALLOWED_RECIPIENT_KEYS = frozenset({
    "name",
    "id",
    "pool_name",
    "weight",
    "enabled",
    "region",
    "cuda",
    "wot_role",
    "msc_bond_sats",
    "cpu_pct",
    "claim_budget_max_unreleased",
    "attributes",
})

ALLOWED_RULE_KEYS = frozenset({
    "name",
    "priority",
    "pool_name",
    "expression",
    "recipient_filter",
    "enabled",
    "description",
    "workflow",
})

ALLOWED_WORKFLOW_KEYS = frozenset({
    "family_slug",
    "version",
    "description",
    "enabled",
    "pool_name",
})

ALLOWED_RULE_WORKFLOW_REF_KEYS = frozenset({
    "family_slug",
    "version",
})

ALLOWED_CEL_NAMESPACES = frozenset({"routable", "recipient"})

# Untrusted-input defense-in-depth bounds
MAX_BUNDLE_BYTES = 1_048_576  # 1 MiB
MAX_COLLECTION_DEPTH = 32
MAX_POOLS = 256
MAX_RECIPIENTS = 1_000
MAX_RULES = 999
MAX_WORKFLOWS = 512
MAX_RECIPIENT_WEIGHT = 1_000
MAX_POOL_TOTAL_WEIGHT = 10_000
MAX_CLAIM_BUDGET = 10_000
MAX_LEASE_TTL_SECS = 604_800  # 7 days
MAX_INT64 = (1 << 63) - 1
MIN_INT64 = -(1 << 63)
MAX_CEL_EXPR_LEN = 4_096
MAX_CEL_TOKENS = 512
MAX_CEL_DEPTH = 64
MAX_ATTR_PATH_SEGMENTS = 16

_HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*\Z")
_INT_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)\Z")
_FLOAT_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)\.[0-9]+(?:[eE][+-]?[0-9]+)?\Z")
_KEY_IDENT_RE = re.compile(r"^[A-Za-z0-9_.-]+\Z")


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class RoutingBundleError(ValueError):
    """Base error for routing bundle parsing, validation, CEL, or simulation."""


class BundleParseError(RoutingBundleError):
    """Raised when raw YAML/JSON fails literal-bundle parsing rules."""


class BundleValidationError(RoutingBundleError):
    """Raised when structural schema or semantic invariants fail."""


class CelError(BundleValidationError):
    """Base error for CEL-subset expression parsing and validation."""


class CelSyntaxError(CelError):
    """Raised on lexical or grammar errors in a CEL-subset expression."""


class CelValidationError(CelError):
    """Raised on disallowed identifiers, functions, or static type errors."""


# ---------------------------------------------------------------------------
# Safe CEL-subset Tokenizer, AST, Validator, and Evaluator (NO eval())
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _CelToken:
    kind: str
    value: Any
    pos: int


@dataclass(frozen=True)
class BoolLiteral:
    value: bool


@dataclass(frozen=True)
class IntLiteral:
    value: int


@dataclass(frozen=True)
class StrLiteral:
    value: str


@dataclass(frozen=True)
class AttrPath:
    parts: Tuple[str, ...]


@dataclass(frozen=True)
class HasExpr:
    target: AttrPath


@dataclass(frozen=True)
class UnaryNot:
    operand: "CelNode"


@dataclass(frozen=True)
class BinaryBool:
    op: str  # "&&" or "||"
    left: "CelNode"
    right: "CelNode"


@dataclass(frozen=True)
class CompareExpr:
    op: str  # "==", "!=", "<", "<=", ">", ">="
    left: "CelNode"
    right: "CelNode"


CelNode = Union[
    BoolLiteral,
    IntLiteral,
    StrLiteral,
    AttrPath,
    HasExpr,
    UnaryNot,
    BinaryBool,
    CompareExpr,
]


class _MissingSentinel:
    pass


_MISSING = _MissingSentinel()


def tokenize_cel(source: str) -> list[_CelToken]:
    """Tokenize a CEL-subset expression into deterministic tokens."""
    if not isinstance(source, str):
        raise CelSyntaxError("CEL expression must be a string")
    if len(source) > MAX_CEL_EXPR_LEN:
        raise CelSyntaxError(
            f"CEL expression length {len(source)} exceeds maximum {MAX_CEL_EXPR_LEN}"
        )
    if "${" in source:
        raise BundleParseError(
            "Secret/env interpolation '${...}' is forbidden in CEL expressions"
        )

    tokens: list[_CelToken] = []
    n = len(source)
    i = 0

    while i < n:
        if len(tokens) >= MAX_CEL_TOKENS:
            raise CelSyntaxError(
                f"CEL expression exceeds maximum token count ({MAX_CEL_TOKENS})"
            )
        ch = source[i]
        if ch in (" ", "\t", "\r", "\n"):
            i += 1
            continue

        if source.startswith("&&", i):
            tokens.append(_CelToken("AND", "&&", i))
            i += 2
            continue
        if source.startswith("||", i):
            tokens.append(_CelToken("OR", "||", i))
            i += 2
            continue
        if source.startswith("==", i):
            tokens.append(_CelToken("COMP", "==", i))
            i += 2
            continue
        if source.startswith("!=", i):
            tokens.append(_CelToken("COMP", "!=", i))
            i += 2
            continue
        if source.startswith("<=", i):
            tokens.append(_CelToken("COMP", "<=", i))
            i += 2
            continue
        if source.startswith(">=", i):
            tokens.append(_CelToken("COMP", ">=", i))
            i += 2
            continue

        if ch in ("<", ">"):
            tokens.append(_CelToken("COMP", ch, i))
            i += 1
            continue
        if ch == "!":
            tokens.append(_CelToken("NOT", "!", i))
            i += 1
            continue
        if ch == "(":
            tokens.append(_CelToken("LPAREN", "(", i))
            i += 1
            continue
        if ch == ")":
            tokens.append(_CelToken("RPAREN", ")", i))
            i += 1
            continue
        if ch == ".":
            tokens.append(_CelToken("DOT", ".", i))
            i += 1
            continue
        if ch == ",":
            tokens.append(_CelToken("COMMA", ",", i))
            i += 1
            continue
        if ch == "-":
            tokens.append(_CelToken("MINUS", "-", i))
            i += 1
            continue

        if ch in ("'", '"'):
            quote = ch
            start = i
            i += 1
            chars: list[str] = []
            closed = False
            while i < n:
                c = source[i]
                if c == "\\":
                    i += 1
                    if i >= n:
                        raise CelSyntaxError(
                            f"Trailing backslash in string literal at position {start}"
                        )
                    esc = source[i]
                    esc_map = {
                        "'": "'",
                        '"': '"',
                        "\\": "\\",
                        "n": "\n",
                        "t": "\t",
                        "r": "\r",
                    }
                    if esc not in esc_map:
                        raise CelSyntaxError(
                            f"Unsupported escape '\\{esc}' in CEL string at position {i - 1}"
                        )
                    chars.append(esc_map[esc])
                    i += 1
                elif c == quote:
                    closed = True
                    i += 1
                    break
                else:
                    chars.append(c)
                    i += 1
            if not closed:
                raise CelSyntaxError(
                    f"Unterminated string literal starting at position {start}"
                )
            tokens.append(_CelToken("STRING", "".join(chars), start))
            continue

        if ch.isdigit():
            start = i
            while i < n and source[i].isdigit():
                i += 1
            if i < n and (source[i].isalpha() or source[i] == "_"):
                raise CelSyntaxError(
                    f"Invalid numeric literal at position {start}"
                )
            raw_num = source[start:i]
            if len(raw_num) > 1 and raw_num.startswith("0"):
                raise CelSyntaxError(
                    f"Leading zeros are not permitted in integer literal {raw_num!r} at position {start}"
                )
            if len(raw_num) > 20:
                raise CelSyntaxError(
                    f"Integer literal {raw_num!r} overflows 64-bit signed range at position {start}"
                )
            num_val = int(raw_num)
            if num_val > (1 << 63):
                raise CelSyntaxError(
                    f"Integer literal {raw_num!r} overflows 64-bit signed range at position {start}"
                )
            tokens.append(_CelToken("INT", num_val, start))
            continue

        if ch.isalpha() or ch == "_":
            start = i
            while i < n and (source[i].isalnum() or source[i] == "_"):
                i += 1
            ident = source[start:i]
            if ident == "true":
                tokens.append(_CelToken("BOOL", True, start))
            elif ident == "false":
                tokens.append(_CelToken("BOOL", False, start))
            else:
                tokens.append(_CelToken("IDENT", ident, start))
            continue

        raise CelSyntaxError(
            f"Unexpected character {ch!r} in CEL expression at position {i}"
        )

    tokens.append(_CelToken("EOF", None, n))
    return tokens


class _CelParser:
    """Recursive-descent CEL-subset parser with static namespace/type validation."""

    def __init__(self, tokens: Sequence[_CelToken], source: str) -> None:
        self._tokens = tokens
        self._source = source
        self._pos = 0
        self._depth = 0

    def _peek(self) -> _CelToken:
        return self._tokens[self._pos]

    def _advance(self) -> _CelToken:
        tok = self._tokens[self._pos]
        self._pos += 1
        return tok

    def _expect(self, kind: str) -> _CelToken:
        tok = self._peek()
        if tok.kind != kind:
            raise CelSyntaxError(
                f"Expected {kind} but found {tok.kind} ({tok.value!r}) at position {tok.pos}"
            )
        return self._advance()

    def parse(self) -> CelNode:
        if self._peek().kind == "EOF":
            raise CelSyntaxError("CEL expression cannot be empty")
        node = self._parse_or()
        if self._peek().kind != "EOF":
            tok = self._peek()
            raise CelSyntaxError(
                f"Unexpected trailing token {tok.value!r} at position {tok.pos}"
            )
        _validate_cel_boolean_node(node, context="top-level predicate")
        return node

    def _parse_or(self) -> CelNode:
        node = self._parse_and()
        while self._peek().kind == "OR":
            self._advance()
            right = self._parse_and()
            _validate_cel_boolean_node(node, context="'||' left operand")
            _validate_cel_boolean_node(right, context="'||' right operand")
            node = BinaryBool("||", node, right)
        return node

    def _parse_and(self) -> CelNode:
        node = self._parse_comparison()
        while self._peek().kind == "AND":
            self._advance()
            right = self._parse_comparison()
            _validate_cel_boolean_node(node, context="'&&' left operand")
            _validate_cel_boolean_node(right, context="'&&' right operand")
            node = BinaryBool("&&", node, right)
        return node

    def _parse_comparison(self) -> CelNode:
        left = self._parse_unary()
        if self._peek().kind == "COMP":
            op_tok = self._advance()
            right = self._parse_unary()
            if self._peek().kind == "COMP":
                chained = self._peek()
                raise CelSyntaxError(
                    f"Chained comparison {chained.value!r} at position {chained.pos} is not supported; use '&&'"
                )
            _validate_cel_comparison(op_tok.value, left, right)
            return CompareExpr(op_tok.value, left, right)
        return left

    def _parse_unary(self) -> CelNode:
        tok = self._peek()
        if tok.kind == "NOT":
            self._depth += 1
            if self._depth > MAX_CEL_DEPTH:
                raise CelSyntaxError(
                    f"CEL expression exceeds maximum nesting depth ({MAX_CEL_DEPTH})"
                )
            try:
                self._advance()
                operand = self._parse_unary()
            finally:
                self._depth -= 1
            _validate_cel_boolean_node(operand, context="'!' operand")
            return UnaryNot(operand)
        if tok.kind == "MINUS":
            self._advance()
            num_tok = self._peek()
            if num_tok.kind != "INT":
                raise CelSyntaxError(
                    f"Unary '-' is only supported on integer literals at position {tok.pos}"
                )
            self._advance()
            neg_val = -num_tok.value
            if neg_val < MIN_INT64:
                raise CelSyntaxError(
                    f"Integer literal {neg_val} overflows 64-bit signed range at position {tok.pos}"
                )
            return IntLiteral(neg_val)
        return self._parse_primary()

    def _parse_primary(self) -> CelNode:
        tok = self._peek()
        if tok.kind == "LPAREN":
            self._depth += 1
            if self._depth > MAX_CEL_DEPTH:
                raise CelSyntaxError(
                    f"CEL expression exceeds maximum nesting depth ({MAX_CEL_DEPTH})"
                )
            try:
                self._advance()
                inner = self._parse_or()
                self._expect("RPAREN")
            finally:
                self._depth -= 1
            return inner
        if tok.kind == "BOOL":
            self._advance()
            return BoolLiteral(tok.value)
        if tok.kind == "INT":
            if tok.value > MAX_INT64:
                raise CelSyntaxError(
                    f"Integer literal {tok.value} overflows 64-bit signed range at position {tok.pos}"
                )
            self._advance()
            return IntLiteral(tok.value)
        if tok.kind == "STRING":
            self._advance()
            return StrLiteral(tok.value)
        if tok.kind == "IDENT":
            return self._parse_ident_or_call()
        raise CelSyntaxError(
            f"Unexpected token {tok.kind} ({tok.value!r}) at position {tok.pos}"
        )

    def _parse_ident_or_call(self) -> CelNode:
        first = self._expect("IDENT")
        if self._peek().kind == "LPAREN":
            if first.value != "has":
                raise CelValidationError(
                    f"Disallowed function call {first.value!r} at position {first.pos}; "
                    f"only has(...) is permitted"
                )
            self._advance()  # consume '('
            if self._peek().kind != "IDENT":
                bad = self._peek()
                raise CelValidationError(
                    f"has(...) requires an attribute path argument at position {bad.pos}"
                )
            attr_node = self._parse_attr_path(self._expect("IDENT"))
            if self._peek().kind == "COMMA":
                comma = self._peek()
                raise CelValidationError(
                    f"has(...) takes exactly 1 attribute path argument at position {comma.pos}"
                )
            self._expect("RPAREN")
            return HasExpr(attr_node)

        return self._parse_attr_path(first)

    def _parse_attr_path(self, first: _CelToken) -> AttrPath:
        parts = [first.value]
        while self._peek().kind == "DOT":
            self._advance()
            seg = self._expect("IDENT")
            if self._peek().kind == "LPAREN":
                raise CelValidationError(
                    f"Disallowed method call '.{seg.value}(...)' at position {seg.pos}"
                )
            parts.append(seg.value)

        root = parts[0]
        if root not in ALLOWED_CEL_NAMESPACES:
            raise CelValidationError(
                f"Disallowed identifier {root!r} at position {first.pos}; "
                f"attribute paths must be rooted in 'routable.' or 'recipient.'"
            )
        if len(parts) < 2:
            raise CelValidationError(
                f"Bare namespace {root!r} at position {first.pos} must select a field "
                f"(e.g. '{root}.<field>')"
            )
        if len(parts) > MAX_ATTR_PATH_SEGMENTS:
            raise CelValidationError(
                f"Attribute path exceeds maximum segment depth ({MAX_ATTR_PATH_SEGMENTS})"
            )
        for seg_name in parts:
            if seg_name.startswith("__"):
                raise CelValidationError(
                    f"Disallowed dunder attribute segment {seg_name!r}"
                )
        return AttrPath(tuple(parts))


def _literal_kind(node: CelNode) -> Optional[str]:
    if isinstance(node, BoolLiteral):
        return "bool"
    if isinstance(node, IntLiteral):
        return "int"
    if isinstance(node, StrLiteral):
        return "str"
    return None


def _validate_cel_boolean_node(node: CelNode, *, context: str) -> None:
    if isinstance(node, (IntLiteral, StrLiteral)):
        raise CelValidationError(
            f"Non-boolean literal in {context}: expected boolean expression"
        )


def _validate_cel_comparison(op: str, left: CelNode, right: CelNode) -> None:
    if isinstance(left, (BinaryBool, UnaryNot, CompareExpr)) or isinstance(
        right, (BinaryBool, UnaryNot, CompareExpr)
    ):
        # Allow boolean equality `(a && b) == true`, but forbid ordering `<`, `<=`, `>`, `>=` on booleans.
        if op not in ("==", "!="):
            raise CelValidationError(
                f"Ordering operator {op!r} cannot be applied to boolean expressions"
            )
    lk = _literal_kind(left)
    rk = _literal_kind(right)
    if op in ("<", "<=", ">", ">="):
        if lk == "bool" or rk == "bool":
            raise CelValidationError(
                f"Ordering operator {op!r} cannot be applied to boolean literal"
            )
    if lk is not None and rk is not None and lk != rk:
        raise CelValidationError(
            f"Type mismatch in comparison ({lk} {op} {rk})"
        )


def parse_cel_expression(source: str) -> CelNode:
    """Parse and statically validate a CEL-subset predicate expression."""
    tokens = tokenize_cel(source)
    return _CelParser(tokens, source).parse()


def cel_uses_namespace(node: CelNode, namespace: str) -> bool:
    """Return True if the AST references `<namespace>.*`."""
    if isinstance(node, AttrPath):
        return node.parts[0] == namespace
    if isinstance(node, HasExpr):
        return node.target.parts[0] == namespace
    if isinstance(node, UnaryNot):
        return cel_uses_namespace(node.operand, namespace)
    if isinstance(node, BinaryBool):
        return cel_uses_namespace(node.left, namespace) or cel_uses_namespace(
            node.right, namespace
        )
    if isinstance(node, CompareExpr):
        return cel_uses_namespace(node.left, namespace) or cel_uses_namespace(
            node.right, namespace
        )
    return False


def is_unconditional_true_cel(node: CelNode) -> bool:
    """Return True iff the CEL AST is the canonical unconditional `true` literal."""
    return isinstance(node, BoolLiteral) and node.value is True


def _resolve_attr_path(parts: Tuple[str, ...], env: Mapping[str, Any]) -> Any:
    curr: Any = env
    for seg in parts:
        if not isinstance(curr, Mapping) or seg not in curr:
            return _MISSING
        curr = curr[seg]
    if curr is None:
        return _MISSING
    return curr


def _eval_cel_value(node: CelNode, env: Mapping[str, Any]) -> Any:
    if isinstance(node, BoolLiteral):
        return node.value
    if isinstance(node, IntLiteral):
        return node.value
    if isinstance(node, StrLiteral):
        return node.value
    if isinstance(node, AttrPath):
        return _resolve_attr_path(node.parts, env)
    if isinstance(node, HasExpr):
        parent_parts = node.target.parts[:-1]
        leaf = node.target.parts[-1]
        parent = _resolve_attr_path(parent_parts, env)
        if parent is _MISSING or not isinstance(parent, Mapping):
            return False
        return leaf in parent and parent[leaf] is not None
    if isinstance(node, UnaryNot):
        return not _eval_cel_bool(node.operand, env)
    if isinstance(node, BinaryBool):
        if node.op == "&&":
            return _eval_cel_bool(node.left, env) and _eval_cel_bool(
                node.right, env
            )
        if node.op == "||":
            return _eval_cel_bool(node.left, env) or _eval_cel_bool(
                node.right, env
            )
        raise CelError(f"Unsupported boolean operator {node.op!r}")
    if isinstance(node, CompareExpr):
        lv = _eval_cel_value(node.left, env)
        rv = _eval_cel_value(node.right, env)
        # Fail-closed on missing values or mismatched runtime types (avoiding Python's bool-is-int coercion).
        if lv is _MISSING or rv is _MISSING:
            return False
        if type(lv) is not type(rv):
            return False
        if not isinstance(lv, (bool, int, str)):
            return False
        if node.op == "==":
            return lv == rv
        if node.op == "!=":
            return lv != rv
        if isinstance(lv, bool):
            return False
        if node.op == "<":
            return lv < rv
        if node.op == "<=":
            return lv <= rv
        if node.op == ">":
            return lv > rv
        if node.op == ">=":
            return lv >= rv
        raise CelError(f"Unsupported comparison operator {node.op!r}")
    raise CelError(f"Unsupported AST node {type(node).__name__}")


def _eval_cel_bool(node: CelNode, env: Mapping[str, Any]) -> bool:
    val = _eval_cel_value(node, env)
    if isinstance(val, bool):
        return val
    return False


def evaluate_cel(
    expr_or_ast: Union[str, CelNode],
    *,
    routable: Optional[Mapping[str, Any]] = None,
    recipient: Optional[Mapping[str, Any]] = None,
) -> bool:
    """Evaluate a validated CEL-subset predicate in a pure read-only namespace."""
    ast = (
        parse_cel_expression(expr_or_ast)
        if isinstance(expr_or_ast, str)
        else expr_or_ast
    )
    env = {
        "routable": dict(routable) if routable is not None else {},
        "recipient": dict(recipient) if recipient is not None else {},
    }
    return _eval_cel_bool(ast, env)


# ---------------------------------------------------------------------------
# Strict Literal YAML Subset + JSON Parser (100% stdlib)
# ---------------------------------------------------------------------------


def _check_no_interpolation_in_str(text: str, location: str) -> None:
    if "${" in text:
        raise BundleParseError(
            f"{location}: secret/env templating interpolation '${{...}}' is forbidden in literal routing bundles"
        )


def _scan_yaml_line(raw_line: str, line_no: int) -> Tuple[int, str]:
    """Strip comments while enforcing quote balance, no tab indent, no `${...}`,
    and no YAML tags (`!`), anchors (`&`), or aliases (`*`)."""
    idx = 0
    n = len(raw_line)
    while idx < n and raw_line[idx] in (" ", "\t"):
        if raw_line[idx] == "\t":
            raise BundleParseError(
                f"Line {line_no}: tab indentation is forbidden in literal YAML"
            )
        idx += 1
    indent = idx

    in_quote: Optional[str] = None
    unquoted_buf: list[str] = []
    content_end = n
    i = idx

    while i < n:
        ch = raw_line[i]
        if in_quote is None:
            if ch == "#" and (i == idx or raw_line[i - 1] in (" ", "\t")):
                content_end = i
                break
            if ch in ("'", '"'):
                _check_unquoted_yaml_segment("".join(unquoted_buf), line_no)
                unquoted_buf.clear()
                in_quote = ch
                i += 1
                continue
            unquoted_buf.append(ch)
            i += 1
        elif in_quote == '"':
            if ch == "\\":
                if i + 1 >= n:
                    raise BundleParseError(
                        f"Line {line_no}: trailing backslash in double-quoted string"
                    )
                i += 2
                continue
            if ch == '"':
                in_quote = None
            i += 1
        else:  # single quote
            if ch == "'":
                if i + 1 < n and raw_line[i + 1] == "'":
                    i += 2
                    continue
                in_quote = None
            i += 1

    if in_quote is not None:
        raise BundleParseError(
            f"Line {line_no}: unclosed {in_quote} quoted string"
        )

    _check_unquoted_yaml_segment("".join(unquoted_buf), line_no)
    active = raw_line[idx:content_end].rstrip(" \t")
    _check_no_interpolation_in_str(active, f"Line {line_no}")
    return indent, active


def _check_unquoted_yaml_segment(segment: str, line_no: int) -> None:
    if not segment:
        return
    _check_no_interpolation_in_str(segment, f"Line {line_no}")
    # Reject YAML tags (`!include`, `!!str`, `!tag`), allowing `!=` in expressions.
    if re.search(r"!(?!=)", segment):
        raise BundleParseError(
            f"Line {line_no}: YAML tags ('!...') are forbidden in literal routing bundles"
        )
    # Reject YAML anchors (`&anchor`), allowing `&&` boolean operator.
    if re.search(r"(?:^|(?<!&))&(?![&])", segment):
        raise BundleParseError(
            f"Line {line_no}: YAML anchors ('&...') are forbidden in literal routing bundles"
        )
    # Reject YAML aliases (`*alias`).
    if "*" in segment:
        raise BundleParseError(
            f"Line {line_no}: YAML aliases ('*...') are forbidden in literal routing bundles"
        )


def _unescape_double_quoted(raw: str, line_no: int) -> str:
    assert len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"'
    inner = raw[1:-1]
    out: list[str] = []
    i = 0
    n = len(inner)
    esc_map = {
        '"': '"',
        "\\": "\\",
        "/": "/",
        "n": "\n",
        "t": "\t",
        "r": "\r",
    }
    while i < n:
        ch = inner[i]
        if ch == "\\":
            i += 1
            if i >= n or inner[i] not in esc_map:
                bad = inner[i] if i < n else ""
                raise BundleParseError(
                    f"Line {line_no}: unsupported escape sequence '\\{bad}'"
                )
            out.append(esc_map[inner[i]])
            i += 1
        elif ch == '"':
            raise BundleParseError(
                f"Line {line_no}: unexpected unescaped quote inside string"
            )
        else:
            out.append(ch)
            i += 1
    res = "".join(out)
    _check_no_interpolation_in_str(res, f"Line {line_no}")
    return res


def _unescape_single_quoted(raw: str, line_no: int) -> str:
    assert len(raw) >= 2 and raw[0] == "'" and raw[-1] == "'"
    inner = raw[1:-1]
    out: list[str] = []
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch == "'":
            if i + 1 < n and inner[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            raise BundleParseError(
                f"Line {line_no}: unexpected single quote inside single-quoted string"
            )
        out.append(ch)
        i += 1
    res = "".join(out)
    _check_no_interpolation_in_str(res, f"Line {line_no}")
    return res


def _split_top_level_csv(inner: str, line_no: int) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    in_quote: Optional[str] = None
    bracket_depth = 0
    brace_depth = 0
    i = 0
    n = len(inner)

    while i < n:
        ch = inner[i]
        if in_quote is None:
            if ch in ("'", '"'):
                in_quote = ch
                buf.append(ch)
                i += 1
                continue
            if ch == "[":
                bracket_depth += 1
            elif ch == "]":
                bracket_depth -= 1
                if bracket_depth < 0:
                    raise BundleParseError(
                        f"Line {line_no}: unbalanced ']' in inline collection"
                    )
            elif ch == "{":
                brace_depth += 1
            elif ch == "}":
                brace_depth -= 1
                if brace_depth < 0:
                    raise BundleParseError(
                        f"Line {line_no}: unbalanced '}}' in inline collection"
                    )
            elif ch == "," and bracket_depth == 0 and brace_depth == 0:
                item = "".join(buf).strip()
                if not item:
                    raise BundleParseError(
                        f"Line {line_no}: empty element in inline collection"
                    )
                parts.append(item)
                buf.clear()
                i += 1
                continue
            buf.append(ch)
            i += 1
        elif in_quote == '"':
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(inner[i + 1])
                i += 2
                continue
            if ch == '"':
                in_quote = None
            i += 1
        else:
            buf.append(ch)
            if ch == "'":
                if i + 1 < n and inner[i + 1] == "'":
                    buf.append("'")
                    i += 2
                    continue
                in_quote = None
            i += 1

    if bracket_depth != 0 or brace_depth != 0:
        raise BundleParseError(
            f"Line {line_no}: unbalanced brackets in inline collection"
        )
    tail = "".join(buf).strip()
    if not tail:
        raise BundleParseError(
            f"Line {line_no}: trailing comma in inline collection"
        )
    parts.append(tail)
    return parts


def _try_split_mapping_entry(text: str, line_no: int) -> Optional[Tuple[str, str]]:
    """If `text` is a `key: value` mapping line, return `(key, rest_value)`."""
    if not text:
        return None
    if text[0] in ("'", '"'):
        quote = text[0]
        i = 1
        n = len(text)
        while i < n:
            if quote == '"' and text[i] == "\\":
                i += 2
                continue
            if quote == "'" and text[i] == "'" and i + 1 < n and text[i + 1] == "'":
                i += 2
                continue
            if text[i] == quote:
                i += 1
                break
            i += 1
        if i >= len(text) or text[i] != ":":
            return None
        if i + 1 < len(text) and text[i + 1] not in (" ", "\t"):
            return None
        raw_key = text[:i]
        key = (
            _unescape_double_quoted(raw_key, line_no)
            if quote == '"'
            else _unescape_single_quoted(raw_key, line_no)
        )
        return key, text[i + 1 :].strip()

    colon_idx = text.find(":")
    if colon_idx <= 0:
        return None
    if colon_idx + 1 < len(text) and text[colon_idx + 1] not in (" ", "\t"):
        return None
    raw_key = text[:colon_idx].strip()
    if not _KEY_IDENT_RE.match(raw_key):
        return None
    return raw_key, text[colon_idx + 1 :].strip()


def _parse_inline_yaml_value(
    val_str: str, line_no: int, *, depth: int = 0
) -> Any:
    if depth > MAX_COLLECTION_DEPTH:
        raise BundleParseError(
            f"Line {line_no}: YAML inline collection exceeds maximum nesting depth ({MAX_COLLECTION_DEPTH})"
        )
    s = val_str.strip()
    if not s:
        raise BundleParseError(f"Line {line_no}: unexpected empty value")
    if s in ("|", ">", "|-", ">-", "|+", ">+"):
        raise BundleParseError(
            f"Line {line_no}: multi-line block scalar indicator {s!r} is not supported in literal YAML subset"
        )
    if s == "[]":
        return []
    if s == "{}":
        return {}
    if s.startswith("["):
        if not s.endswith("]"):
            raise BundleParseError(
                f"Line {line_no}: unclosed inline list {s!r}"
            )
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [
            _parse_inline_yaml_value(part, line_no, depth=depth + 1)
            for part in _split_top_level_csv(inner, line_no)
        ]
    if s.startswith("{"):
        if not s.endswith("}"):
            raise BundleParseError(
                f"Line {line_no}: unclosed inline mapping {s!r}"
            )
        inner = s[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for part in _split_top_level_csv(inner, line_no):
            kv = _try_split_mapping_entry(part, line_no)
            if kv is None or not kv[1]:
                raise BundleParseError(
                    f"Line {line_no}: malformed inline mapping entry {part!r}"
                )
            k, v_raw = kv
            if k in out:
                raise BundleParseError(
                    f"Line {line_no}: duplicate mapping key {k!r}"
                )
            out[k] = _parse_inline_yaml_value(v_raw, line_no, depth=depth + 1)
        return out
    if s.startswith('"'):
        if not s.endswith('"') or len(s) < 2:
            raise BundleParseError(
                f"Line {line_no}: malformed double-quoted value {s!r}"
            )
        return _unescape_double_quoted(s, line_no)
    if s.startswith("'"):
        if not s.endswith("'") or len(s) < 2:
            raise BundleParseError(
                f"Line {line_no}: malformed single-quoted value {s!r}"
            )
        return _unescape_single_quoted(s, line_no)
    if s == "true":
        return True
    if s == "false":
        return False
    if s in ("null", "~"):
        return None
    if _FLOAT_RE.match(s):
        raise BundleParseError(
            f"Line {line_no}: floating-point numbers are not supported in literal routing bundles"
        )
    if _INT_RE.match(s):
        digits = s[1:] if s.startswith("-") else s
        if len(digits) > 20:
            raise BundleParseError(
                f"Line {line_no}: integer literal {s!r} overflows 64-bit signed range"
            )
        ival = int(s)
        if not (MIN_INT64 <= ival <= MAX_INT64):
            raise BundleParseError(
                f"Line {line_no}: integer literal {s!r} overflows 64-bit signed range"
            )
        return ival
    if ": " in s or s.endswith(":"):
        raise BundleParseError(
            f"Line {line_no}: unquoted colon in scalar value {s!r}"
        )
    _check_no_interpolation_in_str(s, f"Line {line_no}")
    return s


def _is_seq_line(content: str) -> bool:
    return content == "-" or content.startswith("- ")


def _parse_yaml_block(
    items: Sequence[Tuple[int, int, str]],
    idx: int,
    min_indent: int,
    *,
    allow_eq_seq: bool = False,
    depth: int = 0,
) -> Tuple[Any, int]:
    line_no, indent, content = items[idx]
    if depth > MAX_COLLECTION_DEPTH:
        raise BundleParseError(
            f"Line {line_no}: YAML block nesting exceeds maximum depth ({MAX_COLLECTION_DEPTH})"
        )
    if _is_seq_line(content):
        if indent < min_indent:
            raise BundleParseError(
                f"Line {line_no}: invalid sequence indentation (column {indent}, expected >= {min_indent})"
            )
        seq_indent = indent
        seq: list[Any] = []
        while idx < len(items):
            lno, ind, text = items[idx]
            if ind < seq_indent:
                break
            if ind > seq_indent:
                raise BundleParseError(
                    f"Line {lno}: unexpected indentation (column {ind}, expected {seq_indent})"
                )
            if not _is_seq_line(text):
                break

            if text == "-":
                idx += 1
                if idx >= len(items) or items[idx][1] <= seq_indent:
                    raise BundleParseError(
                        f"Line {lno}: empty sequence item '-' with no nested value"
                    )
                child, idx = _parse_yaml_block(
                    items, idx, seq_indent + 1, allow_eq_seq=True, depth=depth + 1
                )
                seq.append(child)
                continue

            after_dash = text[1:]
            stripped_after = after_dash.lstrip(" ")
            spaces_after_dash = len(after_dash) - len(stripped_after)
            entry_indent = seq_indent + 1 + spaces_after_dash
            kv = _try_split_mapping_entry(stripped_after, lno)
            if kv is None:
                val = _parse_inline_yaml_value(stripped_after, lno)
                idx += 1
                if idx < len(items) and items[idx][1] > seq_indent:
                    raise BundleParseError(
                        f"Line {items[idx][0]}: unexpected indented block under scalar list item"
                    )
                seq.append(val)
                continue

            first_key, first_val_raw = kv
            entry: dict[str, Any] = {}
            idx += 1
            if first_val_raw != "":
                entry[first_key] = _parse_inline_yaml_value(first_val_raw, lno)
            else:
                if idx >= len(items):
                    raise BundleParseError(
                        f"Line {lno}: mapping key {first_key!r} has empty value"
                    )
                next_lno, next_ind, next_text = items[idx]
                if next_ind > entry_indent:
                    val, idx = _parse_yaml_block(
                        items, idx, entry_indent + 1, allow_eq_seq=True, depth=depth + 1
                    )
                elif next_ind == entry_indent and _is_seq_line(next_text):
                    val, idx = _parse_yaml_block(
                        items, idx, entry_indent, allow_eq_seq=True, depth=depth + 1
                    )
                else:
                    raise BundleParseError(
                        f"Line {next_lno}: expected indented block for key {first_key!r}"
                    )
                entry[first_key] = val

            if idx < len(items) and items[idx][1] > entry_indent:
                raise BundleParseError(
                    f"Line {items[idx][0]}: inconsistent indentation (column {items[idx][1]}, expected {entry_indent})"
                )

            while (
                idx < len(items)
                and items[idx][1] == entry_indent
                and not _is_seq_line(items[idx][2])
            ):
                sib_lno, _, sib_text = items[idx]
                sib_kv = _try_split_mapping_entry(sib_text, sib_lno)
                if sib_kv is None:
                    raise BundleParseError(
                        f"Line {sib_lno}: expected 'key: value' inside mapping"
                    )
                sk, sv_raw = sib_kv
                if sk in entry:
                    raise BundleParseError(
                        f"Line {sib_lno}: duplicate mapping key {sk!r}"
                    )
                idx += 1
                if sv_raw != "":
                    entry[sk] = _parse_inline_yaml_value(sv_raw, sib_lno)
                    if idx < len(items) and items[idx][1] > entry_indent:
                        raise BundleParseError(
                            f"Line {items[idx][0]}: unexpected indented block after inline value for key {sk!r}"
                        )
                else:
                    if idx >= len(items):
                        raise BundleParseError(
                            f"Line {sib_lno}: mapping key {sk!r} has empty value"
                        )
                    nlno, nind, ntxt = items[idx]
                    if nind > entry_indent:
                        sval, idx = _parse_yaml_block(
                            items, idx, entry_indent + 1, allow_eq_seq=True, depth=depth + 1
                        )
                    elif nind == entry_indent and _is_seq_line(ntxt):
                        sval, idx = _parse_yaml_block(
                            items, idx, entry_indent, allow_eq_seq=True, depth=depth + 1
                        )
                    else:
                        raise BundleParseError(
                            f"Line {nlno}: expected indented block for key {sk!r}"
                        )
                    entry[sk] = sval

                if idx < len(items) and items[idx][1] > entry_indent:
                    raise BundleParseError(
                        f"Line {items[idx][0]}: inconsistent dedent (column {items[idx][1]}, expected <= {entry_indent})"
                    )

            if idx < len(items) and seq_indent < items[idx][1] < entry_indent:
                raise BundleParseError(
                    f"Line {items[idx][0]}: misaligned indentation (column {items[idx][1]})"
                )
            seq.append(entry)

        return seq, idx

    # Mapping block
    if indent < min_indent:
        raise BundleParseError(
            f"Line {line_no}: invalid mapping indentation (column {indent}, expected >= {min_indent})"
        )
    map_indent = indent
    mapping: dict[str, Any] = {}
    while idx < len(items):
        lno, ind, text = items[idx]
        if ind < map_indent:
            break
        if ind > map_indent:
            raise BundleParseError(
                f"Line {lno}: unexpected indentation (column {ind}, expected {map_indent})"
            )
        if _is_seq_line(text):
            raise BundleParseError(
                f"Line {lno}: unexpected sequence item at mapping indentation {map_indent}"
            )
        kv = _try_split_mapping_entry(text, lno)
        if kv is None:
            raise BundleParseError(
                f"Line {lno}: expected 'key: value' mapping entry"
            )
        key, val_raw = kv
        if key in mapping:
            raise BundleParseError(
                f"Line {lno}: duplicate mapping key {key!r}"
            )
        idx += 1
        if val_raw != "":
            mapping[key] = _parse_inline_yaml_value(val_raw, lno)
            if idx < len(items) and items[idx][1] > map_indent:
                raise BundleParseError(
                    f"Line {items[idx][0]}: unexpected indented block after inline value for key {key!r}"
                )
        else:
            if idx >= len(items):
                raise BundleParseError(
                    f"Line {lno}: mapping key {key!r} has empty value"
                )
            nlno, nind, ntxt = items[idx]
            if nind > map_indent:
                child_val, idx = _parse_yaml_block(
                    items, idx, map_indent + 1, allow_eq_seq=True, depth=depth + 1
                )
            elif nind == map_indent and _is_seq_line(ntxt):
                child_val, idx = _parse_yaml_block(
                    items, idx, map_indent, allow_eq_seq=True, depth=depth + 1
                )
            else:
                raise BundleParseError(
                    f"Line {nlno}: expected indented block for key {key!r}"
                )
            mapping[key] = child_val

        if idx < len(items) and items[idx][1] > map_indent:
            raise BundleParseError(
                f"Line {items[idx][0]}: inconsistent dedent (column {items[idx][1]}, expected <= {map_indent})"
            )

    return mapping, idx


def parse_literal_yaml(text: str) -> Any:
    """Parse strict literal YAML subset text into Python dicts/lists/scalars."""
    if not isinstance(text, str):
        raise BundleParseError("YAML input must be a string")
    items: list[Tuple[int, int, str]] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        indent, content = _scan_yaml_line(raw_line, line_no)
        if not content or content in ("---", "..."):
            if content in ("---", "...") and items:
                raise BundleParseError(
                    f"Line {line_no}: multi-document YAML streams ('{content}') are forbidden in literal bundles"
                )
            continue
        items.append((line_no, indent, content))

    if not items:
        raise BundleParseError("Routing bundle is empty")
    if items[0][1] != 0:
        raise BundleParseError(
            f"Line {items[0][0]}: top-level entry must have zero indentation"
        )
    result, idx = _parse_yaml_block(items, 0, 0, allow_eq_seq=False)
    if idx != len(items):
        lno = items[idx][0]
        raise BundleParseError(f"Line {lno}: trailing unparsed YAML content")
    return result


def _json_pairs_no_duplicates(pairs: Sequence[Tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        _check_no_interpolation_in_str(k, f"JSON key {k!r}")
        if k in out:
            raise BundleParseError(f"Duplicate JSON key {k!r}")
        out[k] = v
    return out


def _walk_json_literals(node: Any, path: str = "$", depth: int = 0) -> None:
    if depth > MAX_COLLECTION_DEPTH:
        raise BundleParseError(
            f"{path}: collection nesting exceeds maximum depth ({MAX_COLLECTION_DEPTH})"
        )
    if isinstance(node, str):
        _check_no_interpolation_in_str(node, path)
    elif isinstance(node, float):
        raise BundleParseError(
            f"{path}: floating-point numbers are not supported in literal routing bundles"
        )
    elif _is_strict_int(node):
        if not (MIN_INT64 <= node <= MAX_INT64):
            raise BundleParseError(
                f"{path}: integer {node} overflows 64-bit signed range"
            )
    elif isinstance(node, list):
        for i, item in enumerate(node):
            _walk_json_literals(item, f"{path}[{i}]", depth + 1)
    elif isinstance(node, Mapping):
        for k, v in node.items():
            if isinstance(k, str):
                _check_no_interpolation_in_str(k, f"{path}.<key:{k}>")
            _walk_json_literals(v, f"{path}.{k}", depth + 1)


def parse_literal_json(text: str) -> Any:
    """Parse strict JSON bundle text rejecting duplicate keys, floats, and `${...}`."""
    def _reject_const(val: str) -> Any:
        raise BundleParseError(f"Non-standard JSON constant {val!r} is forbidden")

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_json_pairs_no_duplicates,
            parse_constant=_reject_const,
        )
    except RecursionError as exc:
        raise BundleParseError(
            f"JSON nesting exceeds maximum depth ({MAX_COLLECTION_DEPTH})"
        ) from exc
    except BundleParseError:
        raise
    except ValueError as exc:
        raise BundleParseError(f"Invalid JSON bundle: {exc}") from exc

    _walk_json_literals(parsed)
    return parsed


def parse_raw_bundle(text: str) -> dict[str, Any]:
    """Parse either JSON or strict literal YAML subset into a raw top-level dict."""
    if not isinstance(text, str):
        raise BundleParseError("Bundle content must be a string")
    if len(text.encode("utf-8")) > MAX_BUNDLE_BYTES:
        raise BundleParseError(
            f"Routing bundle exceeds maximum size ({MAX_BUNDLE_BYTES} bytes)"
        )
    stripped = text.lstrip()
    if not stripped:
        raise BundleParseError("Routing bundle is empty")
    if stripped[0] in ("{", "["):
        raw = parse_literal_json(text)
    else:
        raw = parse_literal_yaml(text)
    if not isinstance(raw, dict):
        raise BundleValidationError("Top-level routing bundle must be a mapping")
    return raw


# ---------------------------------------------------------------------------
# Validated Domain Model & Structural Schema Validator
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PoolConfig:
    name: str
    strategy: str
    enabled: bool = True
    description: str = ""
    claim_budget_max_unreleased: int = 1
    claim_lease_ttl_secs: int = 60
    recipient_filter: Optional[str] = None
    recipient_filter_ast: Optional[CelNode] = field(default=None, repr=False)
    fallback_regions: Tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "strategy": self.strategy,
            "enabled": self.enabled,
            "claim_budget_max_unreleased": self.claim_budget_max_unreleased,
            "claim_lease_ttl_secs": self.claim_lease_ttl_secs,
        }
        if self.description:
            out["description"] = self.description
        if self.recipient_filter is not None:
            out["recipient_filter"] = self.recipient_filter
        if self.fallback_regions:
            out["fallback_regions"] = list(self.fallback_regions)
        return out


@dataclass(frozen=True)
class RecipientConfig:
    name: str
    id: str
    pool_name: str
    weight: int = 1
    enabled: bool = True
    region: Optional[str] = None
    cuda: bool = False
    wot_role: Optional[str] = None
    msc_bond_sats: int = 0
    cpu_pct: Optional[int] = None
    claim_budget_max_unreleased: Optional[int] = None
    attributes: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "id": self.id,
            "pool_name": self.pool_name,
            "weight": self.weight,
            "enabled": self.enabled,
            "cuda": self.cuda,
            "msc_bond_sats": self.msc_bond_sats,
        }
        if self.region is not None:
            out["region"] = self.region
        if self.wot_role is not None:
            out["wot_role"] = self.wot_role
        if self.cpu_pct is not None:
            out["cpu_pct"] = self.cpu_pct
        if self.claim_budget_max_unreleased is not None:
            out["claim_budget_max_unreleased"] = self.claim_budget_max_unreleased
        if self.attributes:
            out["attributes"] = dict(self.attributes)
        return out


@dataclass(frozen=True)
class WorkflowRef:
    family_slug: str
    version: str

    def to_dict(self) -> dict[str, str]:
        return {"family_slug": self.family_slug, "version": self.version}


@dataclass(frozen=True)
class WorkflowConfig:
    family_slug: str
    version: str
    description: str = ""
    enabled: bool = True
    pool_name: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "family_slug": self.family_slug,
            "version": self.version,
            "enabled": self.enabled,
        }
        if self.description:
            out["description"] = self.description
        if self.pool_name is not None:
            out["pool_name"] = self.pool_name
        return out


@dataclass(frozen=True)
class RuleConfig:
    name: str
    priority: int
    pool_name: str
    expression: str
    expression_ast: CelNode = field(repr=False)
    recipient_filter: Optional[str] = None
    recipient_filter_ast: Optional[CelNode] = field(default=None, repr=False)
    enabled: bool = True
    description: str = ""
    workflow: Optional[WorkflowRef] = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "priority": self.priority,
            "pool_name": self.pool_name,
            "expression": self.expression,
            "enabled": self.enabled,
        }
        if self.recipient_filter is not None:
            out["recipient_filter"] = self.recipient_filter
        if self.description:
            out["description"] = self.description
        if self.workflow is not None:
            out["workflow"] = self.workflow.to_dict()
        return out


@dataclass(frozen=True)
class RoutingBundle:
    schema: str
    pools: Tuple[PoolConfig, ...]
    recipients: Tuple[RecipientConfig, ...]
    rules: Tuple[RuleConfig, ...]  # sorted in ascending priority order
    workflows: Tuple[WorkflowConfig, ...] = ()
    bundle_id: Optional[str] = None
    description: str = ""
    require_unconditional_catchall: bool = True

    def pool_by_name(self, name: str) -> PoolConfig:
        for p in self.pools:
            if p.name == name:
                return p
        raise KeyError(name)

    def recipients_for_pool(self, pool_name: str) -> list[RecipientConfig]:
        return [r for r in self.recipients if r.pool_name == pool_name]

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"schema": self.schema}
        if self.bundle_id is not None:
            out["bundle_id"] = self.bundle_id
        if self.description:
            out["description"] = self.description
        out["require_unconditional_catchall"] = self.require_unconditional_catchall
        out["pools"] = [p.to_dict() for p in self.pools]
        out["recipients"] = [r.to_dict() for r in self.recipients]
        out["rules"] = [r.to_dict() for r in self.rules]
        out["workflows"] = [w.to_dict() for w in self.workflows]
        return out


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _check_unknown_keys(
    mapping: Mapping[str, Any],
    allowed: frozenset[str],
    context: str,
) -> None:
    unknown = sorted(set(mapping.keys()) - allowed)
    if unknown:
        raise BundleValidationError(
            f"Unknown key(s) in {context}: {', '.join(repr(k) for k in unknown)}"
        )


def _require_handle(val: Any, field_name: str, context: str) -> str:
    if not isinstance(val, str) or not val or not _HANDLE_RE.match(val):
        raise BundleValidationError(
            f"Invalid {field_name!r} in {context}: expected non-empty slug handle matching {_HANDLE_RE.pattern}, got {val!r}"
        )
    return val


def _require_bool(val: Any, field_name: str, context: str) -> bool:
    if not isinstance(val, bool):
        raise BundleValidationError(
            f"Invalid {field_name!r} in {context}: expected boolean, got {val!r}"
        )
    return val


def _require_digit_version(val: Any, context: str) -> str:
    if not isinstance(val, str) or not val or not (val.isascii() and val.isdigit()):
        raise BundleValidationError(
            f"Invalid 'version' in {context}: must be a string of ASCII digits (e.g. \"1\"), got {val!r}"
        )
    return val


def validate_bundle(
    raw: Mapping[str, Any],
    *,
    require_unconditional_catchall: Optional[bool] = None,
) -> RoutingBundle:
    """Validate raw parsed bundle mapping into an immutable `RoutingBundle`."""
    if not isinstance(raw, Mapping):
        raise BundleValidationError("Top-level routing bundle must be a mapping")

    # Enforce no `${...}` even when caller passes an in-memory dict directly.
    _walk_json_literals(dict(raw))

    _check_unknown_keys(raw, ALLOWED_TOP_LEVEL_KEYS, "top-level bundle")

    schema = raw.get("schema")
    if schema != SCHEMA_VERSION:
        raise BundleValidationError(
            f"Unsupported or missing 'schema': expected {SCHEMA_VERSION!r}, got {schema!r}"
        )

    bundle_id: Optional[str] = None
    if "bundle_id" in raw:
        bundle_id = _require_handle(raw["bundle_id"], "bundle_id", "top-level bundle")

    description = ""
    if "description" in raw:
        if not isinstance(raw["description"], str):
            raise BundleValidationError("'description' at top-level must be a string")
        description = raw["description"]

    bundle_req_catchall = True
    if "require_unconditional_catchall" in raw:
        bundle_req_catchall = _require_bool(
            raw["require_unconditional_catchall"],
            "require_unconditional_catchall",
            "top-level bundle",
        )
    effective_req_catchall = (
        bundle_req_catchall
        if require_unconditional_catchall is None
        else require_unconditional_catchall
    )

    # --- Pools ---
    raw_pools = raw.get("pools")
    if not isinstance(raw_pools, list) or not raw_pools:
        raise BundleValidationError("'pools' must be a non-empty list")
    if len(raw_pools) > MAX_POOLS:
        raise BundleValidationError(
            f"'pools' count {len(raw_pools)} exceeds maximum ({MAX_POOLS})"
        )

    pools: list[PoolConfig] = []
    pool_map: dict[str, PoolConfig] = {}
    for idx, p_raw in enumerate(raw_pools):
        ctx = f"pools[{idx}]"
        if not isinstance(p_raw, Mapping):
            raise BundleValidationError(f"{ctx} must be a mapping")
        _check_unknown_keys(p_raw, ALLOWED_POOL_KEYS, ctx)

        name = _require_handle(p_raw.get("name"), "name", ctx)
        ctx = f"pool {name!r}"
        if name in pool_map:
            raise BundleValidationError(f"Duplicate pool name handle: {name!r}")

        strategy = p_raw.get("strategy")
        if not isinstance(strategy, str) or strategy not in REGISTERED_STRATEGIES:
            raise BundleValidationError(
                f"Unregistered strategy {strategy!r} in {ctx}; "
                f"registered strategies: {sorted(REGISTERED_STRATEGIES)}"
            )

        enabled = (
            _require_bool(p_raw["enabled"], "enabled", ctx)
            if "enabled" in p_raw
            else True
        )

        p_desc = ""
        if "description" in p_raw:
            if not isinstance(p_raw["description"], str):
                raise BundleValidationError(f"'description' in {ctx} must be a string")
            p_desc = p_raw["description"]

        budget = p_raw.get("claim_budget_max_unreleased", 1)
        if not _is_strict_int(budget) or not (1 <= budget <= MAX_CLAIM_BUDGET):
            raise BundleValidationError(
                f"'claim_budget_max_unreleased' in {ctx} must be an integer in 1..={MAX_CLAIM_BUDGET}, got {budget!r}"
            )

        lease_ttl = p_raw.get("claim_lease_ttl_secs", 60)
        if not _is_strict_int(lease_ttl) or not (
            1 <= lease_ttl <= MAX_LEASE_TTL_SECS
        ):
            raise BundleValidationError(
                f"'claim_lease_ttl_secs' in {ctx} must be an integer in 1..={MAX_LEASE_TTL_SECS}, got {lease_ttl!r}"
            )

        rec_filter: Optional[str] = None
        rec_filter_ast: Optional[CelNode] = None
        if "recipient_filter" in p_raw:
            rf = p_raw["recipient_filter"]
            if not isinstance(rf, str):
                raise BundleValidationError(
                    f"'recipient_filter' in {ctx} must be a CEL string"
                )
            rec_filter = rf
            rec_filter_ast = parse_cel_expression(rf)

        fallback_regions: Tuple[str, ...] = ()
        if "fallback_regions" in p_raw:
            fr = p_raw["fallback_regions"]
            if not isinstance(fr, list) or not all(
                isinstance(x, str) and bool(x) for x in fr
            ):
                raise BundleValidationError(
                    f"'fallback_regions' in {ctx} must be a list of non-empty strings"
                )
            fallback_regions = tuple(fr)

        pool_cfg = PoolConfig(
            name=name,
            strategy=strategy,
            enabled=enabled,
            description=p_desc,
            claim_budget_max_unreleased=budget,
            claim_lease_ttl_secs=lease_ttl,
            recipient_filter=rec_filter,
            recipient_filter_ast=rec_filter_ast,
            fallback_regions=fallback_regions,
        )
        pools.append(pool_cfg)
        pool_map[name] = pool_cfg

    # --- Recipients ---
    if "recipients" not in raw or not isinstance(raw["recipients"], list):
        raise BundleValidationError("'recipients' must be a list")
    if len(raw["recipients"]) > MAX_RECIPIENTS:
        raise BundleValidationError(
            f"'recipients' count {len(raw['recipients'])} exceeds maximum ({MAX_RECIPIENTS})"
        )

    recipients: list[RecipientConfig] = []
    seen_recipient_names: set[str] = set()
    pool_weight_totals: dict[str, int] = {}
    for idx, r_raw in enumerate(raw["recipients"]):
        ctx = f"recipients[{idx}]"
        if not isinstance(r_raw, Mapping):
            raise BundleValidationError(f"{ctx} must be a mapping")
        _check_unknown_keys(r_raw, ALLOWED_RECIPIENT_KEYS, ctx)

        name = _require_handle(r_raw.get("name"), "name", ctx)
        ctx = f"recipient {name!r}"
        if name in seen_recipient_names:
            raise BundleValidationError(f"Duplicate recipient name handle: {name!r}")
        seen_recipient_names.add(name)

        rec_id = name
        if "id" in r_raw:
            rec_id = _require_handle(r_raw["id"], "id", ctx)

        pool_name = r_raw.get("pool_name")
        if not isinstance(pool_name, str) or pool_name not in pool_map:
            raise BundleValidationError(
                f"Referential integrity error in {ctx}: 'pool_name' {pool_name!r} does not reference a declared pool"
            )

        weight = r_raw.get("weight", 1)
        if not _is_strict_int(weight) or not (
            1 <= weight <= MAX_RECIPIENT_WEIGHT
        ):
            raise BundleValidationError(
                f"'weight' in {ctx} must be an integer in 1..={MAX_RECIPIENT_WEIGHT}, got {weight!r}"
            )
        pool_weight_totals[pool_name] = (
            pool_weight_totals.get(pool_name, 0) + weight
        )
        if pool_weight_totals[pool_name] > MAX_POOL_TOTAL_WEIGHT:
            raise BundleValidationError(
                f"Total recipient weight in pool {pool_name!r} exceeds maximum ({MAX_POOL_TOTAL_WEIGHT})"
            )

        enabled = (
            _require_bool(r_raw["enabled"], "enabled", ctx)
            if "enabled" in r_raw
            else True
        )

        region: Optional[str] = None
        if "region" in r_raw:
            if not isinstance(r_raw["region"], str) or not r_raw["region"]:
                raise BundleValidationError(
                    f"'region' in {ctx} must be a non-empty string"
                )
            region = r_raw["region"]

        cuda = (
            _require_bool(r_raw["cuda"], "cuda", ctx) if "cuda" in r_raw else False
        )

        wot_role: Optional[str] = None
        if "wot_role" in r_raw:
            if not isinstance(r_raw["wot_role"], str) or not r_raw["wot_role"]:
                raise BundleValidationError(
                    f"'wot_role' in {ctx} must be a non-empty string"
                )
            wot_role = r_raw["wot_role"]

        msc_bond_sats = r_raw.get("msc_bond_sats", 0)
        if not _is_strict_int(msc_bond_sats) or not (
            0 <= msc_bond_sats <= MAX_INT64
        ):
            raise BundleValidationError(
                f"'msc_bond_sats' in {ctx} must be an integer in 0..={MAX_INT64}, got {msc_bond_sats!r}"
            )

        cpu_pct: Optional[int] = None
        if "cpu_pct" in r_raw:
            cp = r_raw["cpu_pct"]
            if not _is_strict_int(cp) or not (0 <= cp <= 100):
                raise BundleValidationError(
                    f"'cpu_pct' in {ctx} must be an integer in 0..=100, got {cp!r}"
                )
            cpu_pct = cp

        rec_budget: Optional[int] = None
        if "claim_budget_max_unreleased" in r_raw:
            rb = r_raw["claim_budget_max_unreleased"]
            if not _is_strict_int(rb) or not (1 <= rb <= MAX_CLAIM_BUDGET):
                raise BundleValidationError(
                    f"'claim_budget_max_unreleased' in {ctx} must be an integer in 1..={MAX_CLAIM_BUDGET}, got {rb!r}"
                )
            rec_budget = rb

        attrs: dict[str, Any] = {}
        if "attributes" in r_raw:
            if not isinstance(r_raw["attributes"], Mapping):
                raise BundleValidationError(
                    f"'attributes' in {ctx} must be a mapping"
                )
            attrs = dict(r_raw["attributes"])

        recipients.append(
            RecipientConfig(
                name=name,
                id=rec_id,
                pool_name=pool_name,
                weight=weight,
                enabled=enabled,
                region=region,
                cuda=cuda,
                wot_role=wot_role,
                msc_bond_sats=msc_bond_sats,
                cpu_pct=cpu_pct,
                claim_budget_max_unreleased=rec_budget,
                attributes=attrs,
            )
        )

    # Enforce unique `(pool_name, id)` within each pool so two recipients in the same pool cannot share an id.
    seen_pool_rec_ids: set[Tuple[str, str]] = set()
    for rec in recipients:
        key = (rec.pool_name, rec.id)
        if key in seen_pool_rec_ids:
            raise BundleValidationError(
                f"Duplicate recipient id {rec.id!r} inside pool {rec.pool_name!r}"
            )
        seen_pool_rec_ids.add(key)

    # --- Workflows (optional) ---
    workflows: list[WorkflowConfig] = []
    workflow_map: dict[Tuple[str, str], WorkflowConfig] = {}
    if "workflows" in raw:
        raw_workflows = raw["workflows"]
        if not isinstance(raw_workflows, list):
            raise BundleValidationError("'workflows' must be a list")
        if len(raw_workflows) > MAX_WORKFLOWS:
            raise BundleValidationError(
                f"'workflows' count {len(raw_workflows)} exceeds maximum ({MAX_WORKFLOWS})"
            )
        for idx, w_raw in enumerate(raw_workflows):
            ctx = f"workflows[{idx}]"
            if not isinstance(w_raw, Mapping):
                raise BundleValidationError(f"{ctx} must be a mapping")
            _check_unknown_keys(w_raw, ALLOWED_WORKFLOW_KEYS, ctx)

            slug = _require_handle(w_raw.get("family_slug"), "family_slug", ctx)
            ver = _require_digit_version(w_raw.get("version"), f"workflow {slug!r}")
            wf_key = (slug, ver)
            if wf_key in workflow_map:
                raise BundleValidationError(
                    f"Duplicate workflow (family_slug, version): ({slug!r}, {ver!r})"
                )

            w_desc = ""
            if "description" in w_raw:
                if not isinstance(w_raw["description"], str):
                    raise BundleValidationError(
                        f"'description' in workflow {slug!r} must be a string"
                    )
                w_desc = w_raw["description"]

            w_enabled = (
                _require_bool(w_raw["enabled"], "enabled", f"workflow {slug!r}")
                if "enabled" in w_raw
                else True
            )

            w_pool: Optional[str] = None
            if "pool_name" in w_raw:
                wp = w_raw["pool_name"]
                if not isinstance(wp, str) or wp not in pool_map:
                    raise BundleValidationError(
                        f"Referential integrity error in workflow {slug!r}: 'pool_name' {wp!r} does not reference a declared pool"
                    )
                w_pool = wp

            wf_cfg = WorkflowConfig(
                family_slug=slug,
                version=ver,
                description=w_desc,
                enabled=w_enabled,
                pool_name=w_pool,
            )
            workflows.append(wf_cfg)
            workflow_map[wf_key] = wf_cfg

    # --- Rules ---
    raw_rules = raw.get("rules")
    if not isinstance(raw_rules, list) or not raw_rules:
        raise BundleValidationError("'rules' must be a non-empty list")
    if len(raw_rules) > MAX_RULES:
        raise BundleValidationError(
            f"'rules' count {len(raw_rules)} exceeds maximum ({MAX_RULES})"
        )

    rules: list[RuleConfig] = []
    seen_rule_names: set[str] = set()
    enabled_priorities: dict[int, str] = {}

    for idx, rl_raw in enumerate(raw_rules):
        ctx = f"rules[{idx}]"
        if not isinstance(rl_raw, Mapping):
            raise BundleValidationError(f"{ctx} must be a mapping")
        _check_unknown_keys(rl_raw, ALLOWED_RULE_KEYS, ctx)

        name = _require_handle(rl_raw.get("name"), "name", ctx)
        ctx = f"rule {name!r}"
        if name in seen_rule_names:
            raise BundleValidationError(f"Duplicate rule name handle: {name!r}")
        seen_rule_names.add(name)

        priority = rl_raw.get("priority")
        if not _is_strict_int(priority) or not (1 <= priority <= 999):
            raise BundleValidationError(
                f"'priority' in {ctx} must be an integer in 1..=999, got {priority!r}"
            )

        pool_name = rl_raw.get("pool_name")
        if not isinstance(pool_name, str) or pool_name not in pool_map:
            raise BundleValidationError(
                f"Referential integrity error in {ctx}: 'pool_name' {pool_name!r} does not reference a declared pool"
            )

        expression = rl_raw.get("expression")
        if not isinstance(expression, str):
            raise BundleValidationError(
                f"'expression' in {ctx} must be a CEL string (e.g. \"true\"), got {expression!r}"
            )
        expr_ast = parse_cel_expression(expression)

        rec_filter: Optional[str] = None
        rec_filter_ast: Optional[CelNode] = None
        if "recipient_filter" in rl_raw:
            rf = rl_raw["recipient_filter"]
            if not isinstance(rf, str):
                raise BundleValidationError(
                    f"'recipient_filter' in {ctx} must be a CEL string"
                )
            rec_filter = rf
            rec_filter_ast = parse_cel_expression(rf)

        enabled = (
            _require_bool(rl_raw["enabled"], "enabled", ctx)
            if "enabled" in rl_raw
            else True
        )

        r_desc = ""
        if "description" in rl_raw:
            if not isinstance(rl_raw["description"], str):
                raise BundleValidationError(
                    f"'description' in {ctx} must be a string"
                )
            r_desc = rl_raw["description"]

        wf_ref: Optional[WorkflowRef] = None
        if "workflow" in rl_raw:
            w_obj = rl_raw["workflow"]
            if not isinstance(w_obj, Mapping):
                raise BundleValidationError(
                    f"'workflow' in {ctx} must be a mapping with 'family_slug' and 'version'"
                )
            _check_unknown_keys(
                w_obj, ALLOWED_RULE_WORKFLOW_REF_KEYS, f"{ctx}.workflow"
            )
            w_slug = _require_handle(
                w_obj.get("family_slug"), "family_slug", f"{ctx}.workflow"
            )
            w_ver = _require_digit_version(
                w_obj.get("version"), f"{ctx}.workflow"
            )
            if (w_slug, w_ver) not in workflow_map:
                raise BundleValidationError(
                    f"Referential integrity error in {ctx}: workflow ({w_slug!r}, {w_ver!r}) is not declared in 'workflows'"
                )
            if enabled and not workflow_map[(w_slug, w_ver)].enabled:
                raise BundleValidationError(
                    f"Enabled {ctx} references disabled workflow ({w_slug!r}, {w_ver!r})"
                )
            wf_ref = WorkflowRef(family_slug=w_slug, version=w_ver)

        if enabled:
            if priority in enabled_priorities:
                other = enabled_priorities[priority]
                raise BundleValidationError(
                    f"Duplicate priority {priority} across enabled rules {other!r} and {name!r}"
                )
            enabled_priorities[priority] = name

            target_pool = pool_map[pool_name]
            if not target_pool.enabled:
                raise BundleValidationError(
                    f"Enabled {ctx} references disabled pool {pool_name!r}"
                )
            if target_pool.strategy != "direct_hold":
                enabled_recs = [
                    r for r in recipients if r.pool_name == pool_name and r.enabled
                ]
                if not enabled_recs:
                    raise BundleValidationError(
                        f"Referential integrity error: enabled pool {pool_name!r} "
                        f"(strategy={target_pool.strategy!r}, referenced by {ctx}) "
                        f"has zero enabled recipients"
                    )

        rules.append(
            RuleConfig(
                name=name,
                priority=priority,
                pool_name=pool_name,
                expression=expression,
                expression_ast=expr_ast,
                recipient_filter=rec_filter,
                recipient_filter_ast=rec_filter_ast,
                enabled=enabled,
                description=r_desc,
                workflow=wf_ref,
            )
        )

    # Catch-all terminal rule check at priority 999.
    catchall_rules = [r for r in rules if r.enabled and r.priority == 999]
    if not catchall_rules:
        raise BundleValidationError(
            "Missing required enabled terminal catch-all rule at priority: 999"
        )
    catchall = catchall_rules[0]
    if effective_req_catchall and not is_unconditional_true_cel(
        catchall.expression_ast
    ):
        raise BundleValidationError(
            f"Terminal catch-all rule {catchall.name!r} at priority 999 must have unconditional "
            f'expression "true" (got {catchall.expression!r})'
        )
    if (
        isinstance(catchall.expression_ast, BoolLiteral)
        and catchall.expression_ast.value is False
    ):
        raise BundleValidationError(
            f"Terminal catch-all rule {catchall.name!r} at priority 999 cannot have expression 'false'"
        )

    # Deterministic ascending priority order (lower number = higher precedence).
    sorted_rules = tuple(
        sorted(rules, key=lambda r: (r.priority, 0 if r.enabled else 1, r.name))
    )

    return RoutingBundle(
        schema=schema,
        pools=tuple(pools),
        recipients=tuple(recipients),
        rules=sorted_rules,
        workflows=tuple(workflows),
        bundle_id=bundle_id,
        description=description,
        require_unconditional_catchall=effective_req_catchall,
    )


def load_and_validate_bundle(
    text: str,
    *,
    require_unconditional_catchall: Optional[bool] = None,
) -> RoutingBundle:
    """Parse raw YAML/JSON text and validate all bundle invariants."""
    raw = parse_raw_bundle(text)
    return validate_bundle(
        raw, require_unconditional_catchall=require_unconditional_catchall
    )


def load_and_validate_bundle_file(
    path: Union[str, Path],
    *,
    require_unconditional_catchall: Optional[bool] = None,
) -> RoutingBundle:
    """Read a YAML/JSON routing bundle file from disk and validate it."""
    p = Path(path)
    if p.stat().st_size > MAX_BUNDLE_BYTES:
        raise BundleParseError(
            f"Routing bundle {p} exceeds maximum size ({MAX_BUNDLE_BYTES} bytes)"
        )
    text = p.read_text(encoding="utf-8")
    return load_and_validate_bundle(
        text, require_unconditional_catchall=require_unconditional_catchall
    )


# ---------------------------------------------------------------------------
# Routing Simulator (`route_request`) & Ductor CONTEXT.md State Separation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ClaimLeaseMetadata:
    """Explicit separation of *Routing decision* from *Claim*, *Unknown delivery*,
    and *Business outcome* per Ductor CONTEXT.md."""

    routing_stage: str
    claim_state: str
    requires_explicit_claim: bool
    lease_ttl_secs: int
    claim_budget_max_unreleased: int
    recipient_unreleased_claims: int
    delivery_state: str
    unknown_delivery_policy: str
    business_outcome: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "routing_stage": self.routing_stage,
            "claim_state": self.claim_state,
            "requires_explicit_claim": self.requires_explicit_claim,
            "lease_ttl_secs": self.lease_ttl_secs,
            "claim_budget_max_unreleased": self.claim_budget_max_unreleased,
            "recipient_unreleased_claims": self.recipient_unreleased_claims,
            "delivery_state": self.delivery_state,
            "unknown_delivery_policy": self.unknown_delivery_policy,
            "business_outcome": self.business_outcome,
        }


@dataclass(frozen=True)
class RoutingDecision:
    selected_rule: str
    selected_rule_priority: int
    selected_pool: str
    strategy: str
    eligible_recipients: list[str]
    selected_recipient: Optional[str]
    hold: bool
    hold_reason: Optional[str]
    workflow: Optional[dict[str, str]]
    claim_lease: ClaimLeaseMetadata

    def to_dict(self) -> dict[str, Any]:
        return {
            "selected_rule": self.selected_rule,
            "selected_rule_priority": self.selected_rule_priority,
            "selected_pool": self.selected_pool,
            "strategy": self.strategy,
            "eligible_recipients": list(self.eligible_recipients),
            "selected_recipient": self.selected_recipient,
            "hold": self.hold,
            "hold_reason": self.hold_reason,
            "workflow": dict(self.workflow) if self.workflow is not None else None,
            "claim_lease": self.claim_lease.to_dict(),
        }


def _build_recipient_cel_view(
    rec: RecipientConfig,
    runtime_entry: Optional[Mapping[str, Any]],
) -> dict[str, Any]:
    """Merge validated static recipient attributes with untrusted runtime telemetry.

    Identity fields (`name`, `id`, `pool_name`) are pinned from the validated
    bundle so runtime state telemetry can never spoof `recipient.id` to bypass
    `recipient.id != routable.author_id` guards.
    """
    merged_attrs = dict(rec.attributes)
    if runtime_entry is not None and isinstance(
        runtime_entry.get("attributes"), Mapping
    ):
        merged_attrs.update(runtime_entry["attributes"])

    view: dict[str, Any] = {
        "name": rec.name,
        "id": rec.id,
        "pool_name": rec.pool_name,
        "weight": rec.weight,
        "enabled": rec.enabled,
        "cuda": rec.cuda,
        "msc_bond_sats": rec.msc_bond_sats,
        "attributes": merged_attrs,
    }
    if rec.region is not None:
        view["region"] = rec.region
    if rec.wot_role is not None:
        view["wot_role"] = rec.wot_role
    if rec.cpu_pct is not None:
        view["cpu_pct"] = rec.cpu_pct

    if runtime_entry is not None:
        for mutable_key in ("cpu_pct", "cuda", "wot_role", "msc_bond_sats", "region"):
            if mutable_key in runtime_entry:
                view[mutable_key] = runtime_entry[mutable_key]
    return view


def _smooth_weighted_round_robin(
    candidates: Sequence[RecipientConfig],
    rr_index: int,
) -> RecipientConfig:
    """Deterministic Nginx-style smooth weighted round-robin selection."""
    assert candidates
    if len(candidates) == 1:
        return candidates[0]
    weights = [c.weight for c in candidates]
    total_weight = sum(weights)
    steps = (rr_index % total_weight) + 1
    current = [0 for _ in candidates]
    chosen_idx = 0
    for _ in range(steps):
        for i, w in enumerate(weights):
            current[i] += w
        # Tie-break by higher static weight, then declaration order.
        chosen_idx = max(
            range(len(candidates)),
            key=lambda i: (current[i], weights[i], -i),
        )
        current[chosen_idx] -= total_weight
    return candidates[chosen_idx]


def _select_recipient_by_strategy(
    pool: PoolConfig,
    eligible: Sequence[Tuple[RecipientConfig, Mapping[str, Any], int]],
    routable_attrs: Mapping[str, Any],
    rr_index: int,
) -> Tuple[RecipientConfig, int]:
    assert eligible
    if pool.strategy == "weighted_round_robin":
        chosen = _smooth_weighted_round_robin(
            [item[0] for item in eligible], rr_index
        )
        for rec, _, unrel in eligible:
            if rec.name == chosen.name:
                return rec, unrel

    if pool.strategy == "least_claimed":
        chosen_rec, _, chosen_unrel = min(
            eligible,
            key=lambda item: (item[2], -item[0].weight),
        )
        return chosen_rec, chosen_unrel

    if pool.strategy == "geographic_fallback":
        preferred_regions: list[str] = []
        req_region = routable_attrs.get("region")
        if isinstance(req_region, str) and req_region:
            preferred_regions.append(req_region)
        for fb in pool.fallback_regions:
            if fb not in preferred_regions:
                preferred_regions.append(fb)
        for target_reg in preferred_regions:
            tier = [
                item
                for item in eligible
                if item[1].get("region") == target_reg
            ]
            if tier:
                chosen = _smooth_weighted_round_robin(
                    [item[0] for item in tier], rr_index
                )
                for rec, _, unrel in tier:
                    if rec.name == chosen.name:
                        return rec, unrel
        chosen = _smooth_weighted_round_robin(
            [item[0] for item in eligible], rr_index
        )
        for rec, _, unrel in eligible:
            if rec.name == chosen.name:
                return rec, unrel

    raise RoutingBundleError(f"Unsupported pool strategy {pool.strategy!r}")


def route_request(
    bundle: Union[RoutingBundle, Mapping[str, Any]],
    routable_attrs: Optional[Mapping[str, Any]] = None,
    recipients_runtime_state: Optional[Mapping[str, Mapping[str, Any]]] = None,
    *,
    rr_index: int = 0,
) -> RoutingDecision:
    """Simulate deterministic request routing across ascending-priority rules."""
    validated = (
        bundle
        if isinstance(bundle, RoutingBundle)
        else validate_bundle(bundle)
    )
    if rr_index < 0 or not _is_strict_int(rr_index):
        raise RoutingBundleError(
            f"rr_index must be an integer >= 0, got {rr_index!r}"
        )

    routable = dict(routable_attrs) if routable_attrs is not None else {}
    runtime_map = (
        dict(recipients_runtime_state)
        if recipients_runtime_state is not None
        else {}
    )

    for rule in validated.rules:
        if not rule.enabled:
            continue

        pool = validated.pool_by_name(rule.pool_name)
        rule_uses_rec = cel_uses_namespace(rule.expression_ast, "recipient")

        if not rule_uses_rec:
            if not evaluate_cel(rule.expression_ast, routable=routable):
                continue
        else:
            # Rule predicate directly references `recipient.*`; match iff at least one enabled pool recipient matches.
            any_match = False
            for rec in validated.recipients_for_pool(pool.name):
                if not rec.enabled:
                    continue
                rt_entry = runtime_map.get(rec.name)
                if rt_entry is None and rec.id != rec.name:
                    rt_entry = runtime_map.get(rec.id)
                rec_view = _build_recipient_cel_view(rec, rt_entry)
                if evaluate_cel(
                    rule.expression_ast, routable=routable, recipient=rec_view
                ):
                    any_match = True
                    break
            if not any_match:
                continue

        wf_dict = rule.workflow.to_dict() if rule.workflow is not None else None

        if pool.strategy == "direct_hold":
            return RoutingDecision(
                selected_rule=rule.name,
                selected_rule_priority=rule.priority,
                selected_pool=pool.name,
                strategy=pool.strategy,
                eligible_recipients=[],
                selected_recipient=None,
                hold=True,
                hold_reason="direct_hold_strategy",
                workflow=wf_dict,
                claim_lease=ClaimLeaseMetadata(
                    routing_stage="decided",
                    claim_state="held",
                    requires_explicit_claim=False,
                    lease_ttl_secs=pool.claim_lease_ttl_secs,
                    claim_budget_max_unreleased=pool.claim_budget_max_unreleased,
                    recipient_unreleased_claims=0,
                    delivery_state="not_dispatched",
                    unknown_delivery_policy="retain_claim_until_lease_expiry_or_idempotent_ack",
                    business_outcome="pending",
                ),
            )

        eligible: list[Tuple[RecipientConfig, Mapping[str, Any], int]] = []
        for rec in validated.recipients_for_pool(pool.name):
            if not rec.enabled:
                continue
            rt_entry = runtime_map.get(rec.name)
            if rt_entry is None and rec.id != rec.name:
                rt_entry = runtime_map.get(rec.id)

            if rt_entry is not None:
                if rt_entry.get("enabled") is False:
                    continue
                if rt_entry.get("online") is False:
                    continue
                if rt_entry.get("healthy") is False:
                    continue

            unreleased = 0
            if rt_entry is not None and "unreleased_claims" in rt_entry:
                uc = rt_entry["unreleased_claims"]
                if not _is_strict_int(uc) or uc < 0:
                    continue
                unreleased = uc

            effective_budget = (
                rec.claim_budget_max_unreleased
                if rec.claim_budget_max_unreleased is not None
                else pool.claim_budget_max_unreleased
            )
            if unreleased >= effective_budget:
                continue

            rec_view = _build_recipient_cel_view(rec, rt_entry)
            if rule_uses_rec and not evaluate_cel(
                rule.expression_ast, routable=routable, recipient=rec_view
            ):
                continue
            if pool.recipient_filter_ast is not None and not evaluate_cel(
                pool.recipient_filter_ast, routable=routable, recipient=rec_view
            ):
                continue
            if rule.recipient_filter_ast is not None and not evaluate_cel(
                rule.recipient_filter_ast, routable=routable, recipient=rec_view
            ):
                continue

            eligible.append((rec, rec_view, unreleased))

        if not eligible:
            return RoutingDecision(
                selected_rule=rule.name,
                selected_rule_priority=rule.priority,
                selected_pool=pool.name,
                strategy=pool.strategy,
                eligible_recipients=[],
                selected_recipient=None,
                hold=True,
                hold_reason="no_eligible_recipients",
                workflow=wf_dict,
                claim_lease=ClaimLeaseMetadata(
                    routing_stage="decided",
                    claim_state="held",
                    requires_explicit_claim=False,
                    lease_ttl_secs=pool.claim_lease_ttl_secs,
                    claim_budget_max_unreleased=pool.claim_budget_max_unreleased,
                    recipient_unreleased_claims=0,
                    delivery_state="not_dispatched",
                    unknown_delivery_policy="retain_claim_until_lease_expiry_or_idempotent_ack",
                    business_outcome="pending",
                ),
            )

        selected_rec, selected_unreleased = _select_recipient_by_strategy(
            pool, eligible, routable, rr_index
        )
        selected_budget = (
            selected_rec.claim_budget_max_unreleased
            if selected_rec.claim_budget_max_unreleased is not None
            else pool.claim_budget_max_unreleased
        )

        return RoutingDecision(
            selected_rule=rule.name,
            selected_rule_priority=rule.priority,
            selected_pool=pool.name,
            strategy=pool.strategy,
            eligible_recipients=[item[0].name for item in eligible],
            selected_recipient=selected_rec.name,
            hold=False,
            hold_reason=None,
            workflow=wf_dict,
            claim_lease=ClaimLeaseMetadata(
                routing_stage="decided",
                claim_state="pending_claim",
                requires_explicit_claim=True,
                lease_ttl_secs=pool.claim_lease_ttl_secs,
                claim_budget_max_unreleased=selected_budget,
                recipient_unreleased_claims=selected_unreleased,
                delivery_state="not_dispatched",
                unknown_delivery_policy="retain_claim_until_lease_expiry_or_idempotent_ack",
                business_outcome="pending",
            ),
        )

    raise RoutingBundleError(
        "No routing rule matched request (terminal catch-all invariant violated)"
    )


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate declarative Mastercoin routing bundles (Ductor #188 pattern)."
    )
    parser.add_argument(
        "--check",
        metavar="BUNDLE_FILE",
        help="Path to YAML or JSON routing bundle to validate.",
    )
    parser.add_argument(
        "bundle_file",
        nargs="?",
        help="Optional positional path to YAML or JSON routing bundle.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit structured JSON validation/routing report to stdout.",
    )
    parser.add_argument(
        "--route",
        metavar="ROUTABLE_JSON",
        help="Optional JSON object of routable attributes to simulate routing.",
    )
    parser.add_argument(
        "--runtime-state",
        metavar="RUNTIME_JSON",
        help="Optional JSON object of recipients runtime telemetry for --route.",
    )

    args = parser.parse_args(argv)
    target = args.check or args.bundle_file
    if not target:
        parser.error("must provide --check BUNDLE_FILE or a positional BUNDLE_FILE")

    path = Path(target)
    try:
        bundle = load_and_validate_bundle_file(path)
        decision: Optional[RoutingDecision] = None
        if args.route is not None:
            routable_obj = json.loads(args.route)
            if not isinstance(routable_obj, dict):
                raise RoutingBundleError("--route must decode to a JSON object")
            runtime_obj: Optional[dict[str, Any]] = None
            if args.runtime_state is not None:
                parsed_rt = json.loads(args.runtime_state)
                if not isinstance(parsed_rt, dict):
                    raise RoutingBundleError(
                        "--runtime-state must decode to a JSON object"
                    )
                runtime_obj = parsed_rt
            decision = route_request(bundle, routable_obj, runtime_obj)
    except (OSError, json.JSONDecodeError, RoutingBundleError) as exc:
        if args.json_output:
            print(
                json.dumps(
                    {
                        "valid": False,
                        "path": str(path),
                        "error_type": type(exc).__name__,
                        "error": str(exc),
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
        else:
            print(f"ERROR: {path}: {exc}", file=sys.stderr)
        return 1

    catchall_rule = next(
        r.name for r in bundle.rules if r.enabled and r.priority == 999
    )
    summary = {
        "pools": len(bundle.pools),
        "recipients": len(bundle.recipients),
        "rules": len(bundle.rules),
        "workflows": len(bundle.workflows),
        "catchall_rule": catchall_rule,
    }

    if args.json_output:
        payload: dict[str, Any] = {
            "valid": True,
            "path": str(path),
            "schema": bundle.schema,
            "summary": summary,
            "bundle": bundle.to_dict(),
        }
        if decision is not None:
            payload["routing_decision"] = decision.to_dict()
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(
            f"OK: {path} (schema={bundle.schema}, "
            f"pools={summary['pools']}, recipients={summary['recipients']}, "
            f"rules={summary['rules']}, workflows={summary['workflows']})"
        )
        if decision is not None:
            print(json.dumps(decision.to_dict(), indent=2, sort_keys=True))

    return 0


if __name__ == "__main__":
    sys.exit(main())
