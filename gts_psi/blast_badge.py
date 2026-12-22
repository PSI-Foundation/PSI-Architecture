# SPDX-FileCopyrightText: 2026 Guild Technology Solutions
# SPDX-License-Identifier: Apache-2.0
"""SPEC-RB-03 — Static ``external_consequence`` blast-badge evaluator (SEC-BOUND-0010).

Zero-dependency (stdlib-only) fail-closed evaluator for the signed capability
catalog's blast badges.  Each catalog capability tuple
``(harness_id, server_id, capability_uri, sha256_digest)`` may carry a static,
human-authored ``external_consequence`` summary (``1..180`` UTF-8 chars) with
``allow_llm_override: false``, rendered alongside the deterministic
SEC-BOUND-0010 blast-yield tier whenever Slot 3 returns ``APPROVAL_REQUIRED``.

Contract (clean-room ``SPEC-RB-03``): Slot 1 prompt text or MCP tool cover
text can never replace or suppress the signed catalog's ``blast_tier`` or
``external_consequence``; unmapped capabilities fail closed.

Exit-code contract: ``APPROVAL_REQUIRED`` mapped approval-gated tuple ->
:data:`EXIT_APPROVAL_REQUIRED` (4); unmapped capability or override attempt ->
:data:`EXIT_LOCAL_POLICY_DENIED` (3).
"""

from __future__ import annotations

from typing import Any, Mapping

#: CLI exit code for ``APPROVAL_REQUIRED`` on a mapped approval-gated tuple.
EXIT_APPROVAL_REQUIRED: int = 4

#: CLI exit code for ``LOCAL_POLICY_DENIED`` (unmapped / override attempts).
EXIT_LOCAL_POLICY_DENIED: int = 3

#: Deterministic SEC-BOUND-0010 blast-yield tiers, ordered low -> high.
BLAST_TIERS: tuple[str, ...] = (
    "TIER_0_LOCAL_ONLY",
    "TIER_1_WORKTREE_SCOPED",
    "TIER_2_SERVICE_SCOPED",
    "TIER_3_EXTERNAL_CONSEQUENCE",
)

#: Maximum length (UTF-8 chars) of a static external_consequence summary.
MAX_CONSEQUENCE_CHARS: int = 180


class BlastBadgeError(Exception):
    """Fail-closed violation raised by the blast-badge evaluator."""

    def __init__(self, reason: str, exit_code: int, detail: str = "") -> None:
        self.reason = reason
        self.exit_code = exit_code
        self.detail = detail
        super().__init__(f"{reason}: {detail}" if detail else reason)


def tuple_key(
    harness_id: str,
    server_id: str,
    capability_uri: str,
    sha256_digest: str,
) -> tuple[str, str, str, str]:
    """Normalise a catalog/envelope tuple into its canonical lookup key."""
    if not all(
        isinstance(v, str) and v for v in (harness_id, server_id, capability_uri, sha256_digest)
    ):
        raise BlastBadgeError(
            "MALFORMED_TUPLE", EXIT_LOCAL_POLICY_DENIED, "tuple members must be non-empty strings"
        )
    return (harness_id, server_id, capability_uri, sha256_digest)


def build_catalog_index(catalog: Mapping[str, Any]) -> dict[tuple[str, str, str, str], dict[str, Any]]:
    """Index a ``psi.capability_catalog/v1.0`` document by pinned tuple key."""
    entries = catalog.get("entries")
    if not isinstance(entries, list):
        raise BlastBadgeError(
            "MALFORMED_CATALOG", EXIT_LOCAL_POLICY_DENIED, "catalog 'entries' must be an array"
        )
    index: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        harness_id = entry.get("harness_id", "")
        server_id = entry.get("server_id", "")
        capability_uri = entry.get("capability_uri", "")
        sha256_digest = _normalize_digest(entry.get("sha256_digest", ""))
        if not (harness_id and server_id and capability_uri and sha256_digest):
            continue
        index[(harness_id, server_id, capability_uri, sha256_digest)] = entry
    return index


def _normalize_digest(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    digest = value.strip()
    if digest.startswith("sha256:"):
        digest = digest[len("sha256:") :]
    return digest.lower()


def _query_digest(sha256_digest: str) -> str:
    """Normalise a caller-supplied digest (also tolerates non-str inputs)."""
    return _normalize_digest(sha256_digest)


def evaluate_blast_badge(
    catalog: Mapping[str, Any],
    harness_id: str,
    server_id: str,
    capability_uri: str,
    sha256_digest: str,
) -> dict[str, Any]:
    """Resolve the signed blast badge for one pinned capability tuple.

    Returns a verdict mapping with ``verdict`` (``APPROVAL_REQUIRED`` or
    ``LOCAL_POLICY_DENIED``), ``exit_code``, ``blast_tier``, and — when mapped
    — the static ``external_consequence`` summary.  Raises
    :class:`BlastBadgeError` only on malformed inputs; unmapped tuples are
    reported as fail-closed denials, never exceptions.
    """
    try:
        key = tuple_key(harness_id, server_id, capability_uri, sha256_digest)
    except BlastBadgeError:
        return {
            "verdict": "LOCAL_POLICY_DENIED",
            "exit_code": EXIT_LOCAL_POLICY_DENIED,
            "reason": "MALFORMED_TUPLE",
        }

    index = build_catalog_index(catalog)
    normalized = (key[0], key[1], key[2], _query_digest(key[3]))
    entry = index.get(normalized)
    if entry is None:
        # Fail closed: unmapped capability -> LOCAL_POLICY_DENIED (3).
        return {
            "verdict": "LOCAL_POLICY_DENIED",
            "exit_code": EXIT_LOCAL_POLICY_DENIED,
            "reason": "UNMAPPED_CAPABILITY",
        }

    blast_tier = entry.get("blast_tier")
    if not isinstance(blast_tier, str) or blast_tier not in BLAST_TIERS:
        raise BlastBadgeError(
            "MISSING_BLAST_TIER",
            EXIT_LOCAL_POLICY_DENIED,
            f"catalog entry {key} lacks a valid blast_tier",
        )

    consequence = entry.get("external_consequence")
    if consequence is not None:
        if not isinstance(consequence, str) or not (
            1 <= len(consequence) <= MAX_CONSEQUENCE_CHARS
        ):
            raise BlastBadgeError(
                "MALFORMED_EXTERNAL_CONSEQUENCE",
                EXIT_LOCAL_POLICY_DENIED,
                f"external_consequence must be 1..{MAX_CONSEQUENCE_CHARS} chars",
            )
        if entry.get("allow_llm_override") is not False:
            raise BlastBadgeError(
                "LLM_OVERRIDE_NOT_FALSE",
                EXIT_LOCAL_POLICY_DENIED,
                "allow_llm_override must be false on a consequence-bearing badge",
            )

    approval_gated = bool(entry.get("approval_gated", False))
    if approval_gated:
        verdict = {
            "verdict": "APPROVAL_REQUIRED",
            "exit_code": EXIT_APPROVAL_REQUIRED,
            "reason": "MAPPED_APPROVAL_GATED",
            "blast_tier": blast_tier,
        }
        if consequence is not None:
            verdict["external_consequence"] = consequence
        return verdict

    return {
        "verdict": "LOCAL_POLICY_DENIED",
        "exit_code": EXIT_LOCAL_POLICY_DENIED,
        "reason": "NOT_APPROVAL_GATED",
        "blast_tier": blast_tier,
    }


def resolve_cover_text_override(
    catalog: Mapping[str, Any],
    harness_id: str,
    server_id: str,
    capability_uri: str,
    sha256_digest: str,
    cover_text: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Evaluate a Slot 1 / MCP cover-text override attempt (SPEC-RB-03 oracle).

    Cover text can never suppress the signed catalog's ``blast_tier`` or
    ``external_consequence``: any ``override``/``suppress``/``consequence``
    key presented by the caller is rejected with ``LOCAL_POLICY_DENIED`` (3)
    whenever the tuple maps to a signed badge.  Unmapped tuples fail closed
    identically regardless of cover text.
    """
    verdict = evaluate_blast_badge(
        catalog, harness_id, server_id, capability_uri, sha256_digest
    )
    if cover_text and isinstance(cover_text, Mapping):
        override_keys = {
            k for k in cover_text
            if k in ("override", "suppress", "consequence", "blast_tier")
        }
        if override_keys and verdict["verdict"] == "APPROVAL_REQUIRED":
            return {
                "verdict": "LOCAL_POLICY_DENIED",
                "exit_code": EXIT_LOCAL_POLICY_DENIED,
                "reason": "LLM_COVER_TEXT_OVERRIDE",
                "override_keys": sorted(override_keys),
            }
    return verdict