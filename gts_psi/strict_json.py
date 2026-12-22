# SPDX-FileCopyrightText: 2026 Guild Technology Solutions
# SPDX-License-Identifier: Apache-2.0
"""SPEC-RB-04 — Strict duplicate-key, depth & BiDi-rejecting JSON loader.

Zero-dependency (stdlib-only) fail-closed JSON loader used *prior to*
Draft 2020-12 schema validation by ``tools/validate_security_profile.py``
and any downstream policy/cartridge/MCP JSON consumer.

Enforcement ladder (deterministic, first violation wins):

1. Byte budget: ``len(data) > MAX_BYTES (1_048_576)`` ->
   :data:`EXIT_SCHEMA_OR_BUDGET_ERROR` (2).
2. Strict UTF-8 decoding (``errors="strict"``) ->
   :data:`EXIT_LOCAL_POLICY_DENIED` (3).
3. Duplicate object keys at ANY nesting level via ``object_pairs_hook`` ->
   :data:`EXIT_LOCAL_POLICY_DENIED` (3).
4. Trojan Source Unicode BiDi codepoints (``U+202A..U+202E``,
   ``U+2066..U+2069``) in any key or string value ->
   :data:`EXIT_LOCAL_POLICY_DENIED` (3).
5. Recursion/nesting depth ``> MAX_DEPTH (32)`` ->
   :data:`EXIT_SCHEMA_OR_BUDGET_ERROR` (2).

Exit-code contract (clean-room ``SPEC-RB-01..06``): ``0`` PASS | ``1`` runtime
I/O failure | ``2`` schema/arg/budget error | ``3`` ``LOCAL_POLICY_DENIED`` |
``4`` ``APPROVAL_REQUIRED`` | ``5`` epistemic/hash drift.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

#: Hard byte budget for a single JSON document (SPEC-RB-04).
MAX_BYTES: int = 1_048_576

#: Maximum container nesting depth; root object/array counts as depth 1.
MAX_DEPTH: int = 32

#: CLI exit code for ``LOCAL_POLICY_DENIED`` denials.
EXIT_LOCAL_POLICY_DENIED: int = 3

#: CLI exit code for schema/argument/budget errors.
EXIT_SCHEMA_OR_BUDGET_ERROR: int = 2

#: Trojan Source BiDi codepoints rejected anywhere in keys or string values.
BIDI_CODEPOINTS: frozenset[int] = frozenset(
    {0x202A, 0x202B, 0x202C, 0x202D, 0x202E}
    | {0x2066, 0x2067, 0x2068, 0x2069}
)


class StrictJsonError(Exception):
    """Fail-closed violation raised by the strict JSON loader.

    Attributes
    ----------
    reason:
        Machine-readable violation tag (e.g. ``DUPLICATE_OBJECT_KEY``).
    exit_code:
        Deterministic CLI exit code per the clean-room contract (2 or 3).
    detail:
        Human-readable detail (key name, codepoint, depth, ...).
    """

    def __init__(self, reason: str, exit_code: int, detail: str = "") -> None:
        self.reason = reason
        self.exit_code = exit_code
        self.detail = detail
        super().__init__(f"{reason}: {detail}" if detail else reason)


def _object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate object keys at any nesting level."""
    seen: set[str] = set()
    for key, _ in pairs:
        if key in seen:
            raise StrictJsonError(
                "DUPLICATE_OBJECT_KEY",
                EXIT_LOCAL_POLICY_DENIED,
                f"duplicate key {key!r}",
            )
        seen.add(key)
    return dict(pairs)


def _scan_bidi(node: Any) -> None:
    """Raise on the first BiDi codepoint found in any key or string value."""
    stack: list[Any] = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            for ch in current:
                if ord(ch) in BIDI_CODEPOINTS:
                    raise StrictJsonError(
                        "BIDI_CODEPOINT_REJECTED",
                        EXIT_LOCAL_POLICY_DENIED,
                        f"U+{ord(ch):04X}",
                    )
        elif isinstance(current, dict):
            stack.extend(current.values())
            stack.extend(current.keys())
        elif isinstance(current, list):
            stack.extend(current)


def _check_depth(node: Any) -> None:
    """Raise when container nesting exceeds :data:`MAX_DEPTH`."""
    root_depth = 1 if isinstance(node, (dict, list)) else 0
    if root_depth > MAX_DEPTH:
        raise StrictJsonError(
            "DEPTH_CEILING_EXCEEDED",
            EXIT_SCHEMA_OR_BUDGET_ERROR,
            f"depth {root_depth} > {MAX_DEPTH}",
        )
    stack: list[tuple[Any, int]] = [(node, root_depth)]
    while stack:
        current, depth = stack.pop()
        if isinstance(current, dict):
            if depth >= MAX_DEPTH:
                # Only children of a max-depth container can overflow.
                for value in current.values():
                    if isinstance(value, (dict, list)):
                        raise StrictJsonError(
                            "DEPTH_CEILING_EXCEEDED",
                            EXIT_SCHEMA_OR_BUDGET_ERROR,
                            f"depth {depth + 1} > {MAX_DEPTH}",
                        )
            else:
                for value in current.values():
                    if isinstance(value, (dict, list)):
                        stack.append((value, depth + 1))
        elif isinstance(current, list):
            if depth >= MAX_DEPTH:
                for item in current:
                    if isinstance(item, (dict, list)):
                        raise StrictJsonError(
                            "DEPTH_CEILING_EXCEEDED",
                            EXIT_SCHEMA_OR_BUDGET_ERROR,
                            f"depth {depth + 1} > {MAX_DEPTH}",
                        )
            else:
                for item in current:
                    if isinstance(item, (dict, list)):
                        stack.append((item, depth + 1))


def strict_json_load_bytes(data: bytes) -> Any:
    """Load JSON from raw bytes with the full SPEC-RB-04 enforcement ladder."""
    if len(data) > MAX_BYTES:
        raise StrictJsonError(
            "BYTE_BUDGET_EXCEEDED",
            EXIT_SCHEMA_OR_BUDGET_ERROR,
            f"{len(data)} bytes > {MAX_BYTES}",
        )
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise StrictJsonError(
            "UTF8_DECODE_ERROR", EXIT_LOCAL_POLICY_DENIED, str(exc)
        ) from exc
    return _parse_and_scan(text)


def strict_json_loads(text: str) -> Any:
    """Load JSON from an already-decoded string (BiDi/dup-key/depth still enforced)."""
    if not isinstance(text, str):
        raise TypeError(
            f"strict_json_loads() expects str, got {type(text).__name__}"
        )
    return _parse_and_scan(text)


def strict_json_load_path(path: Path | str) -> Any:
    """Load JSON from a filesystem path with the full enforcement ladder."""
    return strict_json_load_bytes(Path(path).read_bytes())


def _parse_and_scan(text: str) -> Any:
    try:
        document = json.loads(
            text, object_pairs_hook=_object_pairs_hook
        )
    except StrictJsonError:
        raise
    except json.JSONDecodeError as exc:
        raise StrictJsonError(
            "JSON_SYNTAX_ERROR", EXIT_LOCAL_POLICY_DENIED, str(exc)
        ) from exc
    except RecursionError as exc:
        # The C scanner recurses on pathological nesting; treat as depth breach.
        raise StrictJsonError(
            "DEPTH_CEILING_EXCEEDED",
            EXIT_SCHEMA_OR_BUDGET_ERROR,
            f"parser recursion limit exceeded (>{MAX_DEPTH})",
        ) from exc
    _check_depth(document)
    _scan_bidi(document)
    return document