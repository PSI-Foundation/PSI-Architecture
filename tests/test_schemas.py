"""Gate A & Gate C Verification Suite for all 7 Tier 1A Draft 2020-12 JSON Schemas."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import unittest

from jsonschema import Draft202012Validator, ValidationError

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMAS_DIR = REPO_ROOT / "schemas"
VALID_DIR = REPO_ROOT / "tests" / "fixtures" / "valid"

SCHEMA_FIXTURE_PAIRS: tuple[tuple[str, str], ...] = (
    ("xrd_context_mask.v1.schema.json", "xrd_context_mask.valid.json"),
    ("invariants.v1.schema.json", "invariants.valid.json"),
    ("capability_envelope.v1.schema.json", "capability_envelope.valid.json"),
    ("psdl_policy.v1.schema.json", "psdl_policy.valid.json"),
    ("psdl_policy.v1.schema.json", "psdl_decision.valid.json"),
    ("hikari_handoff.v1.schema.json", "hikari_handoff.valid.json"),
    ("capability_catalog.v1.schema.json", "capability_catalog.valid.json"),
    ("reb_trajectory.v1.schema.json", "reb_trajectory.valid.json"),
)


class Tier1ASchemasTestSuite(unittest.TestCase):
    """Verifies Draft 2020-12 meta-schemas, valid workstation fixtures, and adversarial rejections."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.validators: dict[str, Draft202012Validator] = {}
        cls.schemas: dict[str, dict] = {}
        for schema_name, _ in SCHEMA_FIXTURE_PAIRS:
            if schema_name not in cls.schemas:
                doc = json.loads((SCHEMAS_DIR / schema_name).read_text(encoding="utf-8"))
                Draft202012Validator.check_schema(doc)
                cls.schemas[schema_name] = doc
                cls.validators[schema_name] = Draft202012Validator(doc)

    def _fixture(self, name: str) -> dict:
        return copy.deepcopy(json.loads((VALID_DIR / name).read_text(encoding="utf-8")))

    def _assert_rejected(self, schema_name: str, payload: dict) -> None:
        with self.assertRaises(ValidationError):
            self.validators[schema_name].validate(payload)

    def test_01_all_seven_schemas_exist_and_pass_2020_12_meta_validation(self) -> None:
        self.assertEqual(len(self.schemas), 7)
        for name, doc in self.schemas.items():
            self.assertEqual(doc["$schema"], "https://json-schema.org/draft/2020-12/schema", name)

    def test_02_all_valid_workstation_fixtures_pass(self) -> None:
        for schema_name, fixture_name in SCHEMA_FIXTURE_PAIRS:
            with self.subTest(schema=schema_name, fixture=fixture_name):
                self.validators[schema_name].validate(self._fixture(fixture_name))

    def test_03_mask_rejects_ceiling_above_4096_without_gate_d_override(self) -> None:
        doc = self._fixture("xrd_context_mask.valid.json")
        doc["token_budgets"]["hard_ceiling"] = 6000
        self._assert_rejected("xrd_context_mask.v1.schema.json", doc)

    def test_04_mask_allows_8000_ceiling_only_when_gate_d_override_true(self) -> None:
        doc = self._fixture("xrd_context_mask.valid.json")
        doc["token_budgets"]["gate_d_override"] = True
        doc["token_budgets"]["tier2_max"] = 7500
        doc["token_budgets"]["hard_ceiling"] = 8000
        self.validators["xrd_context_mask.v1.schema.json"].validate(doc)

    def test_05_mask_rejects_forensic_hold_mount_and_superseded_inclusion(self) -> None:
        doc = self._fixture("xrd_context_mask.valid.json")
        doc["filesystem_mounts"][0]["host_path"] = (
            "/workspace/Guild Technology Solutions/Hikari/Hikari-Hermes-Pilot"
        )
        self._assert_rejected("xrd_context_mask.v1.schema.json", doc)

        doc2 = self._fixture("xrd_context_mask.valid.json")
        doc2["graph_scope"]["exclude_superseded"] = False
        self._assert_rejected("xrd_context_mask.v1.schema.json", doc2)

    def test_06_invariants_rejects_shell_string_command_and_excess_retries(self) -> None:
        doc = self._fixture("invariants.valid.json")
        doc["gate_c_checks"]["unit_test_cmd"] = "python3 -m unittest"
        self._assert_rejected("invariants.v1.schema.json", doc)

        doc2 = self._fixture("invariants.valid.json")
        doc2["circuit_breaker"]["max_retries"] = 6
        self._assert_rejected("invariants.v1.schema.json", doc2)

    def test_07_invariants_rejects_disabled_secret_scan_and_incomplete_gate_d(self) -> None:
        doc = self._fixture("invariants.valid.json")
        doc["gate_b_checks"]["secret_scan_enabled"] = False
        self._assert_rejected("invariants.v1.schema.json", doc)

        doc2 = self._fixture("invariants.valid.json")
        doc2["gate_d_checks"] = {"enabled": True}
        self._assert_rejected("invariants.v1.schema.json", doc2)

    def test_08_envelope_rejects_endpoints_when_deny_all(self) -> None:
        doc = self._fixture("capability_envelope.valid.json")
        doc["network_egress"]["allowed_endpoints"] = [
            {"host": "127.0.0.1", "port": 11435, "protocol": "http"}
        ]
        self._assert_rejected("capability_envelope.v1.schema.json", doc)

    def test_09_envelope_rejects_wildcard_bind_and_traversal_write_root(self) -> None:
        doc = self._fixture("capability_envelope.valid.json")
        doc["network_egress"] = {
            "mode": "ALLOWLIST_ONLY",
            "allowed_endpoints": [{"host": "0.0.0.0", "port": 8880, "protocol": "http"}],
        }
        self._assert_rejected("capability_envelope.v1.schema.json", doc)

        doc2 = self._fixture("capability_envelope.valid.json")
        doc2["allowed_write_roots"] = ["/var/lib/psi/worktrees/../secrets"]
        self._assert_rejected("capability_envelope.v1.schema.json", doc2)

    def test_10_envelope_rejects_unpinned_capability_digest(self) -> None:
        doc = self._fixture("capability_envelope.valid.json")
        doc["pinned_capabilities"][0]["sha256_digest"] = "latest"
        self._assert_rejected("capability_envelope.v1.schema.json", doc)

    def test_11_psdl_rejects_allow_default_and_wildcard_shell_allow(self) -> None:
        doc = self._fixture("psdl_policy.valid.json")
        doc["default_effect"] = "ALLOW"
        self._assert_rejected("psdl_policy.v1.schema.json", doc)

        doc2 = self._fixture("psdl_policy.valid.json")
        doc2["rules"][1]["actions"] = ["shell.execute(*)"]
        self._assert_rejected("psdl_policy.v1.schema.json", doc2)

    def test_12_psdl_decision_rejects_non_canonical_verdict_code(self) -> None:
        doc = self._fixture("psdl_decision.valid.json")
        doc["verdict"] = "GENERIC_ACCESS_DENIED"
        self._assert_rejected("psdl_policy.v1.schema.json", doc)

    def test_13_handoff_rejects_injected_host_credentials_and_forensic_staging(self) -> None:
        doc = self._fixture("hikari_handoff.valid.json")
        doc["unexpected_credential_field"] = "forbidden"
        self._assert_rejected("hikari_handoff.v1.schema.json", doc)

        doc2 = self._fixture("hikari_handoff.valid.json")
        doc2["output_staging_dir"] = "/storage/F02/output"
        self._assert_rejected("hikari_handoff.v1.schema.json", doc2)

    def test_14_catalog_rejects_tier3_bundled_enabled_training_or_in_process(self) -> None:
        for field, bad_val in (
            ("bundled_in_gts_release", True),
            ("default_enabled", True),
            ("training_eligible", True),
            ("isolation_boundary", "in_process"),
        ):
            with self.subTest(field=field):
                doc = self._fixture("capability_catalog.valid.json")
                doc["entries"][2][field] = bad_val
                self._assert_rejected("capability_catalog.v1.schema.json", doc)

    def test_15_catalog_rejects_copyleft_in_tier1a_and_0000_endpoint(self) -> None:
        doc = self._fixture("capability_catalog.valid.json")
        doc["entries"][0]["license_spdx"] = "AGPL-3.0-only"
        self._assert_rejected("capability_catalog.v1.schema.json", doc)

        doc2 = self._fixture("capability_catalog.valid.json")
        doc2["entries"][0]["endpoint"]["host"] = "0.0.0.0"
        self._assert_rejected("capability_catalog.v1.schema.json", doc2)

    def test_16_reb_rejects_llm_verified_or_ground_truth_promotion(self) -> None:
        doc = self._fixture("reb_trajectory.valid.json")
        doc["epistemic_claims"][0]["verified_by_deterministic_watcher"] = False
        self._assert_rejected("reb_trajectory.v1.schema.json", doc)

        doc2 = self._fixture("reb_trajectory.valid.json")
        doc2["epistemic_claims"][0] = {
            "claim_id": "clm-llm-hallucination",
            "claim_text": "Unverified model inference attempting ground-truth promotion.",
            "istl_tag": "INFERENCE",
            "source_rank": "INFERENCE",
            "verified_by_deterministic_watcher": False,
            "promoted_to_ground_truth": True,
        }
        self._assert_rejected("reb_trajectory.v1.schema.json", doc2)

    def test_17_reb_rejects_promoted_when_breaker_tripped_or_unsigned(self) -> None:
        doc = self._fixture("reb_trajectory.valid.json")
        doc["final_outcome"]["circuit_breaker_tripped"] = True
        self._assert_rejected("reb_trajectory.v1.schema.json", doc)

        doc2 = self._fixture("reb_trajectory.valid.json")
        doc2["provenance"]["sigstore_bundle_uri"] = None
        self._assert_rejected("reb_trajectory.v1.schema.json", doc2)

        doc3 = self._fixture("reb_trajectory.valid.json")
        doc3["final_outcome"]["human_merge_gate_status"] = "pending"
        self._assert_rejected("reb_trajectory.v1.schema.json", doc3)

    def test_18_reb_allows_unsigned_diagnostic_bundle_on_clean_breaker_trip(self) -> None:
        doc = self._fixture("reb_trajectory.valid.json")
        doc["final_outcome"] = {
            "status": "unresolved",
            "circuit_breaker_tripped": True,
            "retry_count": 3,
            "human_merge_gate_status": "not_reached",
        }
        doc["provenance"]["sigstore_bundle_uri"] = None
        self.validators["reb_trajectory.v1.schema.json"].validate(doc)

    def test_19_reb_rejects_tier3_training_eligible_executor(self) -> None:
        doc = self._fixture("reb_trajectory.valid.json")
        doc["executor"]["ip_tier"] = "TIER_3_QUARANTINED"
        doc["executor"]["training_eligible"] = True
        self._assert_rejected("reb_trajectory.v1.schema.json", doc)


if __name__ == "__main__":
    unittest.main()
