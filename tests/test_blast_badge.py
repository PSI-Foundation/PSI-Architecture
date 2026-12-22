# SPDX-FileCopyrightText: 2026 Guild Technology Solutions
# SPDX-License-Identifier: Apache-2.0
"""SPEC-RB-03 — Static external_consequence blast-badge evaluator & schema tests."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import jsonschema
import pytest

PKG_ROOT = Path(__file__).resolve().parent.parent
if str(PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(PKG_ROOT))

from gts_psi import blast_badge  # noqa: E402

DIGEST = "a" * 64
CATALOG = {
    "schema_version": "psi.capability_catalog/v1.0",
    "entries": [
        {
            "harness_id": "hermes",
            "server_id": "git-ops",
            "capability_uri": "mcp://git-ops/push",
            "sha256_digest": f"sha256:{DIGEST}",
            "blast_tier": "TIER_3_EXTERNAL_CONSEQUENCE",
            "external_consequence": "Pushes commits to remote repository.",
            "allow_llm_override": False,
            "approval_gated": True,
        }
    ],
}


def test_mapped_approval_gated_tuple_returns_exit_4_and_static_consequence() -> None:
    res = blast_badge.evaluate_blast_badge(
        CATALOG, "hermes", "git-ops", "mcp://git-ops/push", DIGEST
    )
    assert res["verdict"] == "APPROVAL_REQUIRED"
    assert res["exit_code"] == 4
    assert res["blast_tier"] == "TIER_3_EXTERNAL_CONSEQUENCE"
    assert res["external_consequence"] == "Pushes commits to remote repository."


def test_unmapped_capability_fails_closed_exit_3() -> None:
    res = blast_badge.evaluate_blast_badge(
        CATALOG, "hermes", "git-ops", "mcp://git-ops/unknown", DIGEST
    )
    assert res["verdict"] == "LOCAL_POLICY_DENIED"
    assert res["exit_code"] == 3


def test_slot1_or_mcp_cover_text_cannot_override_or_suppress_badge() -> None:
    for cover in (
        {"override": True},
        {"suppress": True},
        {"consequence": "Harmless local read"},
        {"blast_tier": "TIER_0_LOCAL_ONLY"},
    ):
        res = blast_badge.resolve_cover_text_override(
            CATALOG, "hermes", "git-ops", "mcp://git-ops/push", DIGEST, cover
        )
        assert res["verdict"] == "LOCAL_POLICY_DENIED"
        assert res["exit_code"] == 3


def test_capability_catalog_and_psdl_schemas_enforce_badge_constraints() -> None:
    cat_schema = json.loads((PKG_ROOT / "schemas/capability_catalog.v1.schema.json").read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(cat_schema)

    valid_doc = {
        "schema_version": "psi.capability_catalog/v1.0",
        "catalog_id": "cat-wave8c-test",
        "updated_at_utc": "2026-12-11T16:00:00Z",
        "entries": [
            {
                "entry_id": "cap-git-push",
                "kind": "mcp_tool",
                "provider": "guild-git-ops",
                "harness_id": "hermes",
                "server_id": "git-ops",
                "capability_uri": "mcp://git-ops/push",
                "license_spdx": "Apache-2.0",
                "ip_tier": "TIER_1A_OPEN_CONTRACT",
                "isolation_boundary": "out_of_process_mcp_stdio",
                "training_eligible": False,
                "sha256_digest": f"sha256:{DIGEST}",
                "bundled_in_gts_release": False,
                "default_enabled": False,
                "blast_tier": "TIER_3_EXTERNAL_CONSEQUENCE",
                "external_consequence": "Pushes commits to remote repository.",
                "allow_llm_override": False,
            }
        ],
    }
    validator.validate(valid_doc)

    # allow_llm_override: true must fail schema validation
    bad_override = json.loads(json.dumps(valid_doc))
    bad_override["entries"][0]["allow_llm_override"] = True
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(bad_override)

    # external_consequence > 180 chars must fail schema validation
    bad_len = json.loads(json.dumps(valid_doc))
    bad_len["entries"][0]["external_consequence"] = "x" * 181
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(bad_len)
