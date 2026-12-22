# SPDX-FileCopyrightText: 2026 Guild Technology Solutions
# SPDX-License-Identifier: Apache-2.0
"""Tests for the hikari-native harness descriptor contract and its JSON Schema.

Covers positive conformance, every fail-closed security flip, frozen-hold
refusal, digest/suite/limit bounds, and loader behavior. Fully offline.
"""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, ValidationError

from gts_psi.xrd_native_harness import (
    DEFAULT_MAX_PLAIN_BYTES,
    DEFAULT_MAX_WRAPPED_KEY_BYTES,
    FROZEN_HOLD_NAMES,
    NativeHarnessError,
    load_descriptor,
    validate_descriptor,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = REPO_ROOT / "schemas" / "xrd_native_harness.v1.schema.json"
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "valid" / "xrd_native_harness.valid.json"


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


from typing import Any

def _validator() -> Any:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


class NativeHarnessDescriptorTest(unittest.TestCase):
    def setUp(self) -> None:
        self.descriptor = _fixture()
        self.validator = _validator()

    def _errors(self, mutate) -> list[str]:
        candidate = copy.deepcopy(self.descriptor)
        mutate(candidate)
        return validate_descriptor(candidate)

    def _assert_invalid(self, mutate, fragment: str) -> None:
        errors = self._errors(mutate)
        self.assertTrue(errors, "expected descriptor violations")
        self.assertTrue(
            any(fragment in error for error in errors),
            f"expected {fragment!r} in errors, got {errors}",
        )

    # -- positive --------------------------------------------------------
    def test_01_valid_descriptor_passes_logic_and_schema(self) -> None:
        self.assertEqual(validate_descriptor(self.descriptor), [])
        self.validator.validate(self.descriptor)

    def test_02_schema_meta_validation_is_2020_12(self) -> None:
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        self.assertEqual(
            schema["$schema"], "https://json-schema.org/draft/2020-12/schema"
        )

    # -- fail-closed security flips --------------------------------------
    def test_03_rejects_non_loopback_execution(self) -> None:
        self._assert_invalid(
            lambda d: d["execution"].__setitem__("loopback_only", False),
            "loopback_only",
        )

    def test_04_rejects_default_enabled(self) -> None:
        self._assert_invalid(
            lambda d: d["execution"].__setitem__("default_enabled", True),
            "default_enabled",
        )

    def test_05_rejects_bundled_in_gts_release(self) -> None:
        self._assert_invalid(
            lambda d: d["execution"].__setitem__("bundled_in_gts_release", True),
            "bundled_in_gts_release",
        )

    def test_06_rejects_training_eligible(self) -> None:
        self._assert_invalid(
            lambda d: d["execution"].__setitem__("training_eligible", True),
            "training_eligible",
        )

    def test_07_rejects_stage3_federation(self) -> None:
        self._assert_invalid(
            lambda d: d["boundaries"].__setitem__("stage_3_federation_enabled", True),
            "stage_3_federation_enabled",
        )

    def test_08_rejects_training_unlocked(self) -> None:
        self._assert_invalid(
            lambda d: d["boundaries"].__setitem__("training_unlocked", True),
            "training_unlocked",
        )

    def test_09_rejects_shell_interpolation(self) -> None:
        self._assert_invalid(
            lambda d: d["boundaries"].__setitem__("shell_interpolation", True),
            "shell_interpolation",
        )

    def test_10_rejects_llm_verified_promotion(self) -> None:
        self._assert_invalid(
            lambda d: d["execution"].__setitem__("allow_llm_verified_promotion", True),
            "allow_llm_verified_promotion",
        )

    def test_11_rejects_frozen_hold_path(self) -> None:
        def mutate(d: dict) -> None:
            d["boundaries"]["frozen_hold_paths"] = ["/hold/F02"]

        errors = self._errors(mutate)
        self.assertTrue(any("frozen forensic hold" in e for e in errors), errors)

    def test_12_rejects_nonempty_frozen_hold_paths(self) -> None:
        def mutate(d: dict) -> None:
            d["boundaries"]["frozen_hold_paths"] = ["native"]

        self.assertTrue(any("must be empty" in e for e in self._errors(mutate)))

    def test_13_rejects_path_traversal_in_frozen_holds(self) -> None:
        def mutate(d: dict) -> None:
            d["boundaries"]["frozen_hold_paths"] = ["/tmp/../../native"]

        self.assertTrue(any("traversal" in e for e in self._errors(mutate)))

    def test_14_rejects_malformed_capability_digest(self) -> None:
        self._assert_invalid(
            lambda d: d["capability_pins"][0].__setitem__("sha256_digest", "zzzz"),
            "sha256_digest",
        )

    def test_15_rejects_empty_capability_pins(self) -> None:
        self._assert_invalid(lambda d: d.__setitem__("capability_pins", []), "capability_pins")

    def test_16_rejects_oversized_plain_ceiling(self) -> None:
        self._assert_invalid(
            lambda d: d["resource_limits"].__setitem__(
                "max_plain_bytes", DEFAULT_MAX_PLAIN_BYTES + 1
            ),
            "max_plain_bytes",
        )

    def test_17_rejects_oversized_wrapped_key_ceiling(self) -> None:
        self._assert_invalid(
            lambda d: d["resource_limits"].__setitem__(
                "max_wrapped_key_bytes", DEFAULT_MAX_WRAPPED_KEY_BYTES + 1
            ),
            "max_wrapped_key_bytes",
        )

    def test_18_rejects_malformed_kem_suite(self) -> None:
        self._assert_invalid(
            lambda d: d["algorithmic_agility"]["kem_suites"].__setitem__(0, "0xZZ"),
            "kem_suites",
        )

    def test_19_rejects_unknown_top_level_field(self) -> None:
        self._assert_invalid(lambda d: d.__setitem__("unexpected", 1), "unsupported descriptor fields")

    def test_20_rejects_non_object_descriptor(self) -> None:
        self.assertTrue(validate_descriptor([1, 2, 3]))

    # -- loader ----------------------------------------------------------
    def test_21_loader_accepts_valid_fixture(self) -> None:
        self.assertEqual(validate_descriptor(load_descriptor(FIXTURE_PATH)), [])

    def test_22_loader_refuses_directory_and_bad_json(self) -> None:
        with self.assertRaises(NativeHarnessError):
            load_descriptor(REPO_ROOT)
        bad = REPO_ROOT / "tests" / "fixtures" / "invalid" / "broken.json"
        bad.parent.mkdir(parents=True, exist_ok=True)
        bad.write_text("{not json", encoding="utf-8")
        try:
            with self.assertRaises(NativeHarnessError):
                load_descriptor(bad)
        finally:
            bad.unlink(missing_ok=True)

    def test_23_frozen_hold_names_are_known(self) -> None:
        for name in ("native", "Hikari-Hermes-Pilot", "CODEX-UNREBASED-HOLD", "-recovery1"):
            self.assertIn(name, FROZEN_HOLD_NAMES)

    def test_24_schema_rejects_security_flip(self) -> None:
        candidate = copy.deepcopy(self.descriptor)
        candidate["execution"]["default_enabled"] = True
        with self.assertRaises(ValidationError):
            self.validator.validate(candidate)


if __name__ == "__main__":
    unittest.main()