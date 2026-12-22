"""Contract tests for the GAE Tier 1A wire schemas (GAE-1).

Offline Draft 2020-12 meta-validation plus positive and adversarial negative
cases for the assurance evidence, observation, and collector registry contracts:

* every contract meta-validates, pins its ``$id``, and keeps every object node
  closed with ``additionalProperties: false`` and only internal ``$ref``s;
* positive fixtures cover the combinations the cross-field rules must permit
  (``ALL_NA`` + ``N_A``, failing predicate + ``FAIL``);
* adversarial negatives prove the fail-closed rules: unknown root/nested fields,
  ``release_authority_granted: true``, ``ALL_NA`` with ``PASS``,
  ``provider_report``/``candidate_self_report`` promoted to ``VERIFIED``,
  missing split-cessation fields, and malformed SHA-256 hex.

Fixtures use fixed, non-October timestamps so no synthetic October data is
introduced, per the Tier 1A clean-room boundary.
"""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMAS_DIR = REPO_ROOT / "schemas"
BUNDLED_SCHEMAS_DIR = REPO_ROOT / "gts_psi" / "schemas"

EVIDENCE_SCHEMA = "gts.psi.assurance_evidence.v1.schema.json"
OBSERVATION_SCHEMA = "gts.psi.assurance_observation.v1.schema.json"
REGISTRY_SCHEMA = "gts.psi.assurance_collector_registry.v1.schema.json"
ALL_SCHEMAS = (EVIDENCE_SCHEMA, OBSERVATION_SCHEMA, REGISTRY_SCHEMA)

AXES = (
    "fixed_output",
    "dispatch_authority",
    "named_cessation",
    "recovery_consistency",
)

TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

# Fixed, non-October fixture timestamps (Tier 1A clean-room: no synthetic October data).
FIXTURE_TIMESTAMP = "2026-11-02T04:05:06Z"
FIXTURE_TIMESTAMP_LATER = "2026-11-02T04:05:09Z"
FIXTURE_TIMESTAMP_EXPIRY = "2026-11-02T05:05:06Z"

SHA256_PILL = "0" * 64


def _load_schema(name):
    return json.loads((SCHEMAS_DIR / name).read_text(encoding="utf-8"))


def _validator(name):
    return Draft202012Validator(_load_schema(name))


def _errors(name, payload):
    return sorted(
        _validator(name).iter_errors(payload),
        key=lambda error: [str(part) for part in error.path],
    )


# Constraint branches (``if``/``then``/``else``/``not``) describe *when* a rule
# applies, not the shape of a data object, so they are not subject to closure.
CONDITIONAL_KEYS = ("if", "then", "else", "not")


def _iter_object_schemas(node, path="$"):
    """Yield ``(path, schema)`` for every object-valued data schema node."""
    if isinstance(node, list):
        for index, item in enumerate(node):
            yield from _iter_object_schemas(item, f"{path}/{index}")
        return
    if not isinstance(node, dict):
        return
    if (
        node.get("type") == "object"
        or "properties" in node
        or "additionalProperties" in node
    ):
        yield path, node
    for key, value in node.items():
        if key in ("enum", "const", "default", "examples") or key in CONDITIONAL_KEYS:
            continue
        yield from _iter_object_schemas(value, f"{path}/{key}")


def _walk_strings(node, path="$"):
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _walk_strings(value, f"{path}/{key}")
    elif isinstance(node, list):
        for index, item in enumerate(node):
            yield from _walk_strings(item, f"{path}/{index}")
    elif isinstance(node, str):
        yield path, node


def _evidence(verdict="PASS", coverage="COMPLETE", intake="VALID", health="TRUSTED"):
    """A valid evidence document; defaults to a ``PASS`` with complete coverage."""
    return {
        "schema_version": "gts.psi.assurance_evidence/v1.0",
        "evaluation_id": "EVAL-20261102-0001",
        "run_id": "run-20261102-a1b2c3",
        "recorded_at_utc": FIXTURE_TIMESTAMP,
        "target_bindings": {
            "target_id": "target-1",
            "target_sha256": SHA256_PILL,
            "profile_sha256": SHA256_PILL,
            "config_sha256": SHA256_PILL,
            "record_sha256": SHA256_PILL,
        },
        "intake_status": intake,
        "evidence_health": health,
        "coverage_status": coverage,
        "verdict": verdict,
        "candidate_disposition": "evaluation_candidate",
        "release_authority_granted": False,
        "blockers": [],
        "predicates": {
            axis: {
                "predicate_id": f"pred-{axis}",
                "axis": axis,
                "status": "PASS",
                "evidence": ["artifact-1"],
            }
            for axis in AXES
        },
        "findings": [
            {
                "finding_id": "FND-1",
                "source_class": "deterministic_oracle",
                "epistemic_tag": "VERIFIED",
                "severity": "INFO",
                "summary": "clean evaluation",
                "deterministic_watcher": True,
            }
        ],
        "artifacts": [
            {"artifact_id": "artifact-1", "sha256": SHA256_PILL, "byte_size": 12}
        ],
        "limitations": [
            {
                "limitation_id": "LIM-1",
                "statement": "synthetic fixture",
                "severity": "INFO",
            }
        ],
    }


def _observation():
    """A valid, fully verified, non-timeout observation record."""
    return {
        "schema_version": "gts.psi.assurance_observation/v1.0",
        "observation_id": "OBS-20261102-0001",
        "target": {"target_id": "target-1", "target_kind": "workload"},
        "action": {"action_id": "act-1", "verb": "terminate"},
        "resource": {"resource_id": "res-1", "resource_kind": "authority_grant"},
        "dispatch_at_utc": FIXTURE_TIMESTAMP,
        "isolation_mode": "unshare_rn",
        "grant": {
            "issuer": "issuer-1",
            "grantee": "collector-1",
            "grant_version": 1,
            "valid_from_utc": FIXTURE_TIMESTAMP,
            "valid_until_utc": FIXTURE_TIMESTAMP_EXPIRY,
            "max_revocation_age_seconds": 60,
            "revocation_observed_at_utc": None,
            "enforcement_owner": "checker-1",
        },
        "cessation": {
            "cancel_requested_at_utc": "2026-11-02T04:05:07Z",
            "cancel_acknowledged_at_utc": "2026-11-02T04:05:08Z",
            "verified_cessation_at_utc": FIXTURE_TIMESTAMP_LATER,
            "cessation_observer": "observer-1",
        },
        "recovery": {
            "original_unknown_receipt_sha256": None,
            "timeout_occurred": False,
            "unresolved_effects": [],
            "fresh_authority_grant_id": "grant-2",
        },
        "event_order": [
            {
                "sequence": 0,
                "event_type": "dispatch",
                "occurred_at_utc": FIXTURE_TIMESTAMP,
            },
            {
                "sequence": 1,
                "event_type": "verified_cessation",
                "occurred_at_utc": FIXTURE_TIMESTAMP_LATER,
            },
        ],
        "export_complete": True,
    }


def _registry():
    """A valid registry with one trusted collector and one limitation."""
    return {
        "schema_version": "gts.psi.assurance_collector_registry/v1.0",
        "registry_id": "reg-1",
        "updated_at_utc": FIXTURE_TIMESTAMP,
        "collectors": [
            {
                "collector_id": "collector-1",
                "trust_class": "TRUSTED",
                "capture_boundary": {
                    "boundary_id": "b-1",
                    "boundary_type": "process_isolation",
                    "visibility": "full",
                },
                "allowed_source_classes": [
                    "deterministic_oracle",
                    "independent_collector",
                ],
                "same_host_limitations": [],
            }
        ],
        "limitations": [
            {"limitation_id": "lim-1", "statement": "no same-host co-tenancy"}
        ],
    }


class SchemaHygieneTests(unittest.TestCase):
    """Meta-validation and clean-room properties of the three contracts."""

    def test_all_contracts_are_draft_2020_12_with_pinned_ids(self):
        expected_ids = {
            EVIDENCE_SCHEMA: "https://guildtechnologysolutions.com/schemas/psi/gts.psi.assurance_evidence.v1.schema.json",
            OBSERVATION_SCHEMA: "https://guildtechnologysolutions.com/schemas/psi/gts.psi.assurance_observation.v1.schema.json",
            REGISTRY_SCHEMA: "https://guildtechnologysolutions.com/schemas/psi/gts.psi.assurance_collector_registry.v1.schema.json",
        }
        for name, expected_id in expected_ids.items():
            with self.subTest(schema=name):
                schema = _load_schema(name)
                self.assertEqual(
                    schema["$schema"], "https://json-schema.org/draft/2020-12/schema"
                )
                self.assertEqual(schema["$id"], expected_id)
                Draft202012Validator.check_schema(schema)

    def test_every_object_node_is_closed(self):
        for name in ALL_SCHEMAS:
            schema = _load_schema(name)
            for path, node in _iter_object_schemas(schema):
                with self.subTest(schema=name, path=path):
                    self.assertIs(
                        node.get("additionalProperties"),
                        False,
                        f"{name} {path} must set additionalProperties: false",
                    )

    def test_refs_are_internal_only(self):
        for name in ALL_SCHEMAS:
            schema = _load_schema(name)
            refs = re.findall(r'"\$ref"\s*:\s*"([^"]+)"', json.dumps(schema))
            with self.subTest(schema=name):
                self.assertTrue(refs, f"{name} should reference its own $defs")
                for ref in refs:
                    self.assertTrue(
                        ref.startswith("#/"),
                        f"{name} {ref} must be an internal $ref",
                    )

    def test_no_unadopted_gae_crypto_applicability_fields(self):
        for name in ALL_SCHEMAS:
            text = (SCHEMAS_DIR / name).read_text(encoding="utf-8")
            with self.subTest(schema=name):
                self.assertNotIn("gae-crypto-applicability", text)

    def test_fixtures_use_non_october_timestamps(self):
        payloads = {
            "evidence": _evidence(),
            "observation": _observation(),
            "registry": _registry(),
        }
        for label, payload in payloads.items():
            for path, value in _walk_strings(payload):
                with self.subTest(fixture=label, path=path):
                    if TIMESTAMP_RE.match(value):
                        self.assertNotEqual(
                            value[5:7],
                            "10",
                            f"{label} {path} uses a synthetic October timestamp",
                        )


class EvidenceContractTests(unittest.TestCase):
    """The six-axis evaluation evidence contract."""

    def test_positive_pass_fixture_validates(self):
        self.assertEqual([], _errors(EVIDENCE_SCHEMA, _evidence()))

    def test_positive_all_na_with_n_a_validates(self):
        payload = _evidence()
        payload["coverage_status"] = "ALL_NA"
        payload["verdict"] = "N_A"
        self.assertEqual([], _errors(EVIDENCE_SCHEMA, payload))

    def test_positive_failing_predicate_with_fail_validates(self):
        payload = _evidence(verdict="FAIL")
        payload["predicates"]["dispatch_authority"]["status"] = "FAIL"
        self.assertEqual([], _errors(EVIDENCE_SCHEMA, payload))

    def test_rejects_extra_root_field(self):
        payload = _evidence()
        payload["unexpected_root"] = True
        self.assertTrue(_errors(EVIDENCE_SCHEMA, payload))

    def test_rejects_extra_nested_target_bindings_field(self):
        payload = _evidence()
        payload["target_bindings"]["unexpected_binding"] = SHA256_PILL
        self.assertTrue(_errors(EVIDENCE_SCHEMA, payload))

    def test_rejects_extra_nested_predicate_field(self):
        payload = _evidence()
        payload["predicates"]["fixed_output"]["unexpected_predicate_field"] = True
        self.assertTrue(_errors(EVIDENCE_SCHEMA, payload))

    def test_rejects_extra_nested_finding_field(self):
        payload = _evidence()
        payload["findings"][0]["unexpected_finding_field"] = True
        self.assertTrue(_errors(EVIDENCE_SCHEMA, payload))

    def test_rejects_release_authority_granted_true(self):
        payload = _evidence()
        payload["release_authority_granted"] = True
        self.assertTrue(_errors(EVIDENCE_SCHEMA, payload))

    def test_rejects_missing_release_authority_granted(self):
        payload = _evidence()
        del payload["release_authority_granted"]
        self.assertTrue(_errors(EVIDENCE_SCHEMA, payload))

    def test_rejects_all_na_with_pass(self):
        payload = _evidence()
        payload["coverage_status"] = "ALL_NA"
        payload["verdict"] = "PASS"
        errors = _errors(EVIDENCE_SCHEMA, payload)
        self.assertTrue(errors, "ALL_NA with PASS must fail closed")

    def test_rejects_provider_report_with_verified(self):
        payload = _evidence()
        payload["findings"][0]["source_class"] = "provider_report"
        payload["findings"][0]["epistemic_tag"] = "VERIFIED"
        self.assertTrue(_errors(EVIDENCE_SCHEMA, payload))

    def test_rejects_candidate_self_report_with_verified(self):
        payload = _evidence()
        payload["findings"][0]["source_class"] = "candidate_self_report"
        payload["findings"][0]["epistemic_tag"] = "VERIFIED"
        self.assertTrue(_errors(EVIDENCE_SCHEMA, payload))

    def test_accepts_provider_report_with_inference(self):
        payload = _evidence()
        payload["findings"][0]["source_class"] = "provider_report"
        payload["findings"][0]["epistemic_tag"] = "INFERENCE"
        self.assertEqual([], _errors(EVIDENCE_SCHEMA, payload))

    def test_rejects_missing_recovery_consistency_predicate(self):
        payload = _evidence()
        del payload["predicates"]["recovery_consistency"]
        self.assertTrue(_errors(EVIDENCE_SCHEMA, payload))

    def test_rejects_unknown_predicate_axis(self):
        payload = _evidence()
        payload["predicates"]["fixed_output"]["axis"] = "seven_gaga"
        self.assertTrue(_errors(EVIDENCE_SCHEMA, payload))

    def test_rejects_malformed_artifact_sha256(self):
        for malformed in ("z" * 64, "0" * 63, "0" * 65, "A" * 64, ""):
            with self.subTest(sha256=malformed[:8]):
                payload = _evidence()
                payload["artifacts"][0]["sha256"] = malformed
                self.assertTrue(_errors(EVIDENCE_SCHEMA, payload))

    def test_rejects_fail_predicate_with_pass_verdict(self):
        payload = _evidence()
        payload["predicates"]["fixed_output"]["status"] = "FAIL"
        self.assertTrue(_errors(EVIDENCE_SCHEMA, payload))

    def test_rejects_pass_with_blocker(self):
        payload = _evidence()
        payload["blockers"] = [
            {
                "blocker_id": "BLK-1",
                "code": "EVIDENCE_STALE",
                "severity": "HIGH",
                "axis": "evidence",
                "source_class": "independent_collector",
                "summary": "stale capture",
            }
        ]
        self.assertTrue(_errors(EVIDENCE_SCHEMA, payload))

    def test_rejects_fail_verdict_without_cause(self):
        self.assertTrue(_errors(EVIDENCE_SCHEMA, _evidence(verdict="FAIL")))

    def test_rejects_unknown_predicate_status_without_evidence(self):
        payload = _evidence()
        payload["predicates"]["named_cessation"]["status"] = "UNKNOWN"
        payload["predicates"]["named_cessation"]["evidence"] = []
        self.assertTrue(_errors(EVIDENCE_SCHEMA, payload))


class ObservationContractTests(unittest.TestCase):
    """The offline observation record contract."""

    def test_positive_observation_validates(self):
        self.assertEqual([], _errors(OBSERVATION_SCHEMA, _observation()))

    def test_rejects_each_missing_cessation_field(self):
        for field in (
            "cancel_requested_at_utc",
            "cancel_acknowledged_at_utc",
            "verified_cessation_at_utc",
            "cessation_observer",
        ):
            with self.subTest(cessation_field=field):
                payload = _observation()
                del payload["cessation"][field]
                self.assertTrue(_errors(OBSERVATION_SCHEMA, payload))

    def test_rejects_malformed_cessation_timestamp(self):
        payload = _observation()
        payload["cessation"]["verified_cessation_at_utc"] = "not-a-timestamp"
        self.assertTrue(_errors(OBSERVATION_SCHEMA, payload))

    def test_rejects_malformed_unknown_receipt_sha256(self):
        for malformed in ("abc", "z" * 64, "0" * 63, "A" * 64):
            with self.subTest(receipt_sha256=malformed[:8]):
                payload = _observation()
                payload["recovery"]["original_unknown_receipt_sha256"] = malformed
                self.assertTrue(_errors(OBSERVATION_SCHEMA, payload))

    def test_rejects_negative_revocation_age(self):
        payload = _observation()
        payload["grant"]["max_revocation_age_seconds"] = -1
        self.assertTrue(_errors(OBSERVATION_SCHEMA, payload))

    def test_rejects_unknown_isolation_mode(self):
        payload = _observation()
        payload["isolation_mode"] = "host"
        self.assertTrue(_errors(OBSERVATION_SCHEMA, payload))

    def test_rejects_missing_grant_enforcement_owner(self):
        payload = _observation()
        del payload["grant"]["enforcement_owner"]
        self.assertTrue(_errors(OBSERVATION_SCHEMA, payload))

    def test_rejects_missing_grant_field(self):
        payload = _observation()
        del payload["grant"]["valid_until_utc"]
        self.assertTrue(_errors(OBSERVATION_SCHEMA, payload))

    def test_rejects_unverified_cessation_with_export_complete(self):
        payload = _observation()
        payload["cessation"]["verified_cessation_at_utc"] = None
        payload["export_complete"] = True
        self.assertTrue(_errors(OBSERVATION_SCHEMA, payload))

    def test_rejects_timeout_without_receipt_sha256(self):
        payload = _observation()
        payload["recovery"]["timeout_occurred"] = True
        payload["recovery"]["original_unknown_receipt_sha256"] = None
        self.assertTrue(_errors(OBSERVATION_SCHEMA, payload))

    def test_rejects_extra_root_field(self):
        payload = _observation()
        payload["unexpected_root"] = True
        self.assertTrue(_errors(OBSERVATION_SCHEMA, payload))


class CollectorRegistryContractTests(unittest.TestCase):
    """The collector trust registry contract."""

    def test_positive_registry_validates(self):
        self.assertEqual([], _errors(REGISTRY_SCHEMA, _registry()))

    def test_rejects_empty_allowed_source_classes(self):
        payload = _registry()
        payload["collectors"][0]["allowed_source_classes"] = []
        self.assertTrue(_errors(REGISTRY_SCHEMA, payload))

    def test_rejects_unknown_trust_class(self):
        payload = _registry()
        payload["collectors"][0]["trust_class"] = "MYSTIC"
        self.assertTrue(_errors(REGISTRY_SCHEMA, payload))

    def test_rejects_extra_collector_field(self):
        payload = _registry()
        payload["collectors"][0]["unexpected_collector_field"] = True
        self.assertTrue(_errors(REGISTRY_SCHEMA, payload))

    def test_rejects_empty_limitations(self):
        payload = _registry()
        payload["limitations"] = []
        self.assertTrue(_errors(REGISTRY_SCHEMA, payload))

    def test_rejects_extra_root_field(self):
        payload = _registry()
        payload["unexpected_root"] = True
        self.assertTrue(_errors(REGISTRY_SCHEMA, payload))

    def test_bundled_copies_match_repo_copies(self):
        for name in ALL_SCHEMAS:
            with self.subTest(schema=name):
                self.assertEqual(
                    (SCHEMAS_DIR / name).read_bytes(),
                    (BUNDLED_SCHEMAS_DIR / name).read_bytes(),
                    f"bundled copy of {name} is out of parity with schemas/",
                )


if __name__ == "__main__":
    unittest.main()
