"""Gate C Unit & Adversarial Negative Test Suite for tools/validate_security_profile.py."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))

import validate_security_profile as vsp  # noqa: E402


class ValidateSecurityProfileTestSuite(unittest.TestCase):
    """Verifies positive baseline pass and fail-closed rejection across 9 adversarial mutations."""

    def _clone_minimal_fixture(self, dst: Path) -> Path:
        (dst / "security").mkdir(parents=True, exist_ok=True)
        (dst / "LICENSES").mkdir(parents=True, exist_ok=True)
        for rel in (
            "NOTICE",
            "REUSE.toml",
            "LICENSES/Apache-2.0.txt",
            "LICENSES/CC-BY-4.0.txt",
            "security/security_profile.yaml",
            "security/SECURITY_BOUNDARIES.md",
        ):
            shutil.copy2(REPO_ROOT / rel, dst / rel)
        return dst

    def _load_yaml(self, root: Path) -> dict:
        return yaml.safe_load(
            (root / "security" / "security_profile.yaml").read_text(encoding="utf-8")
        )

    def _save_yaml(self, root: Path, data: dict) -> None:
        (root / "security" / "security_profile.yaml").write_text(
            yaml.safe_dump(data, sort_keys=False),
            encoding="utf-8",
        )

    def test_01_live_repository_passes_all_gates(self) -> None:
        ok, errors, _ = vsp.validate_repository(REPO_ROOT)
        self.assertTrue(ok, f"Live repository failed validation: {errors}")

    def test_02_negative_rejects_unknown_top_level_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._clone_minimal_fixture(Path(tmp))
            data = self._load_yaml(root)
            data["unexpected_typo_field"] = True
            self._save_yaml(root, data)
            ok, errors, _ = vsp.validate_repository(root)
            self.assertFalse(ok)
            self.assertTrue(any("Additional properties" in e for e in errors), errors)

    def test_03_negative_rejects_missing_sec_bound_rule(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._clone_minimal_fixture(Path(tmp))
            data = self._load_yaml(root)
            del data["rules"]["SEC-BOUND-0004"]
            self._save_yaml(root, data)
            ok, errors, _ = vsp.validate_repository(root)
            self.assertFalse(ok)
            self.assertTrue(any("SEC-BOUND-0004" in e for e in errors), errors)

    def test_04_negative_rejects_active_profile_rule_not_applicable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._clone_minimal_fixture(Path(tmp))
            data = self._load_yaml(root)
            data["rules"]["SEC-BOUND-0004"] = {
                "title": "Short-Lived Ephemeral Capability Envelopes",
                "profile": "B_EPHEMERAL_PROVENANCE",
                "status": "NOT_APPLICABLE",
                "rationale": "Attempted bypass of active Profile B rule.",
            }
            self._save_yaml(root, data)
            ok, errors, _ = vsp.validate_repository(root)
            self.assertFalse(ok)
            self.assertTrue(any("CANNOT be NOT_APPLICABLE" in e for e in errors), errors)

    def test_05_negative_rejects_adapted_without_rationale(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._clone_minimal_fixture(Path(tmp))
            data = copy.deepcopy(self._load_yaml(root))
            del data["rules"]["SEC-BOUND-0004"]["rationale"]
            self._save_yaml(root, data)
            ok, errors, _ = vsp.validate_repository(root)
            self.assertFalse(ok)
            self.assertTrue(any("SEC-BOUND-0004" in e and "rationale" in e for e in errors), errors)

    def test_06_negative_rejects_blast_radius_matrix_under_three_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._clone_minimal_fixture(Path(tmp))
            md = (
                "# Security Boundaries\n"
                "Project: gts-psi | A_CORE_CONTAINMENT | B_EPHEMERAL_PROVENANCE\n"
                "## 4. Blast Radius Matrix (SEC-BOUND-0010)\n"
                "| Compromised Component | Worst-Case Impact | Mitigating Boundary |\n"
                "| :--- | :--- | :--- |\n"
                "| Only One Row | Bad | None |\n"
            )
            (root / "security" / "SECURITY_BOUNDARIES.md").write_text(md, encoding="utf-8")
            ok, errors, _ = vsp.validate_repository(root)
            self.assertFalse(ok)
            self.assertTrue(any("Blast Radius Matrix" in e for e in errors), errors)

    def test_07_negative_rejects_ownership_transfer_or_agpl_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._clone_minimal_fixture(Path(tmp))
            data = self._load_yaml(root)
            data["ip_governance"]["allowed_in_process_dependency_licenses"].append("AGPL-3.0-only")
            self._save_yaml(root, data)
            ok, errors, _ = vsp.validate_repository(root)
            self.assertFalse(ok)
            self.assertTrue(any("[IP-01]" in e for e in errors), errors)

    def test_08_negative_rejects_copyleft_dependency_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._clone_minimal_fixture(Path(tmp))
            (root / "package.json").write_text(
                json.dumps(
                    {
                        "name": "bad-pkg",
                        "license": "Apache-2.0",
                        "dependencies": {"comfyui-mosaicrestore": "1.0.0"},
                    }
                ),
                encoding="utf-8",
            )
            ok, errors, _ = vsp.validate_repository(root)
            self.assertFalse(ok)
            self.assertTrue(any("[IP-02]" in e for e in errors), errors)

    def test_09_negative_rejects_bundled_tier3_adapter_and_certified_overclaim(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._clone_minimal_fixture(Path(tmp))
            data = self._load_yaml(root)
            data["ip_governance"]["quarantined_tier_3_adapters"][0]["bundled_in_gts_release"] = True
            data["compliance_mappings"]["architecturally_aligned"]["governance_and_safety"].append(
                "ISO-42001-Certified"
            )
            self._save_yaml(root, data)
            ok, errors, _ = vsp.validate_repository(root)
            self.assertFalse(ok)
            self.assertTrue(any("[IP-04]" in e for e in errors), errors)
            self.assertTrue(any("[PSI-RES-OPS-0001]" in e for e in errors), errors)

    def test_10_negative_aborts_inside_excluded_forensic_hold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            forensic_dir = Path(tmp) / "Hikari-Hermes-Pilot" / "subrepo"
            self._clone_minimal_fixture(forensic_dir)
            ok, errors, _ = vsp.validate_repository(forensic_dir)
            self.assertFalse(ok)
            self.assertTrue(any("[FORENSIC_HOLD_VIOLATION]" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
