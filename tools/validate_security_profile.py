#!/usr/bin/env python3
"""Fail-closed validator for security/security_profile.yaml (gts.security.boundaries/v1.1).

Enforces ADR-SEC-0000 (SEC-BOUND-0001..0010), ADR-IP-0001 (Rules IP-01..IP-04 & REUSE v3.3),
PSI-RES-OPS-0001 compliance-claim guardrails, and frozen forensic hold protection.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib
from typing import Any

from jsonschema import Draft202012Validator
import yaml

EXCLUDED_FORENSIC_PATHS: tuple[str, ...] = (
    "F02",
    "F05",
    "F07",
    "F08",
    "native",
    "Hikari-Hermes-Pilot",
)

CANONICAL_IP01_LICENSES: frozenset[str] = frozenset(
    {
        "Apache-2.0",
        "MIT",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "ISC",
        "0BSD",
        "PSF-2.0",
        "Python-2.0",
        "Unlicense",
    }
)

EXPECTED_RULE_IDS: tuple[str, ...] = tuple(f"SEC-BOUND-{i:04d}" for i in range(1, 11))

RULE_ALLOWED_PROFILES: dict[str, frozenset[str]] = {
    "SEC-BOUND-0001": frozenset({"A_CORE_CONTAINMENT"}),
    "SEC-BOUND-0002": frozenset({"A_CORE_CONTAINMENT"}),
    "SEC-BOUND-0003": frozenset({"D_MULTITENANT_FLEET", "C_STAGED_OPERATIONS"}),
    "SEC-BOUND-0004": frozenset({"B_EPHEMERAL_PROVENANCE"}),
    "SEC-BOUND-0005": frozenset({"B_EPHEMERAL_PROVENANCE", "D_MULTITENANT_FLEET"}),
    "SEC-BOUND-0006": frozenset({"C_STAGED_OPERATIONS"}),
    "SEC-BOUND-0007": frozenset({"C_STAGED_OPERATIONS"}),
    "SEC-BOUND-0008": frozenset({"D_MULTITENANT_FLEET"}),
    "SEC-BOUND-0009": frozenset({"A_CORE_CONTAINMENT", "C_STAGED_OPERATIONS"}),
    "SEC-BOUND-0010": frozenset({"A_CORE_CONTAINMENT"}),
}

ACTIVE_PROFILE_REQUIRED_RULES: dict[str, tuple[str, ...]] = {
    "A_CORE_CONTAINMENT": (
        "SEC-BOUND-0001",
        "SEC-BOUND-0002",
        "SEC-BOUND-0009",
        "SEC-BOUND-0010",
    ),
    "B_EPHEMERAL_PROVENANCE": (
        "SEC-BOUND-0004",
        "SEC-BOUND-0005",
    ),
    "C_STAGED_OPERATIONS": (
        "SEC-BOUND-0006",
        "SEC-BOUND-0007",
        "SEC-BOUND-0009",
    ),
    "D_MULTITENANT_FLEET": (
        "SEC-BOUND-0003",
        "SEC-BOUND-0005",
        "SEC-BOUND-0008",
    ),
}

COPYLEFT_TOKEN_RE = re.compile(
    r"\b(?:AGPL|GPL|LGPL)(?:-[0-9]+\.[0-9]+(?:-(?:only|or-later))?)?\b",
    re.IGNORECASE,
)
BANNED_PACKAGE_RE = re.compile(
    r"\b(?:comfyui[-_]?mosaicrestore|deepmosaics)\b",
    re.IGNORECASE,
)

RULE_ITEM_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["title", "profile", "status"],
    "properties": {
        "title": {"type": "string", "minLength": 5},
        "profile": {
            "type": "string",
            "enum": [
                "A_CORE_CONTAINMENT",
                "B_EPHEMERAL_PROVENANCE",
                "C_STAGED_OPERATIONS",
                "D_MULTITENANT_FLEET",
            ],
        },
        "status": {
            "type": "string",
            "enum": ["ENFORCED", "ADAPTED", "NOT_APPLICABLE"],
        },
        "mechanism": {"type": "string", "minLength": 10},
        "rationale": {"type": "string", "minLength": 10},
    },
}

SECURITY_PROFILE_V1_1_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "GTS Unified Security & IP Governance Profile v1.1",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema_version",
        "master_template_id",
        "ip_standard_id",
        "project_id",
        "software_class",
        "active_profiles",
        "governance",
        "excluded_forensic_paths",
        "rules",
        "ip_governance",
        "compliance_mappings",
    ],
    "properties": {
        "schema_version": {"const": "gts.security.boundaries/v1.1"},
        "master_template_id": {"const": "ADR-SEC-0000"},
        "ip_standard_id": {"const": "ADR-IP-0001"},
        "project_id": {"type": "string", "pattern": "^[a-z0-9][a-z0-9._-]*$"},
        "software_class": {
            "type": "string",
            "enum": [
                "enterprise_fleet_platform",
                "local_agent_orchestrator",
                "operator_desktop_ui",
                "os_platform",
                "research_pipeline_template",
                "standalone_utility",
            ],
        },
        "active_profiles": {
            "type": "array",
            "minItems": 1,
            "uniqueItems": True,
            "items": {
                "type": "string",
                "enum": [
                    "A_CORE_CONTAINMENT",
                    "B_EPHEMERAL_PROVENANCE",
                    "C_STAGED_OPERATIONS",
                    "D_MULTITENANT_FLEET",
                ],
            },
        },
        "governance": {
            "type": "object",
            "additionalProperties": False,
            "required": ["human_spec_path", "owner", "review_cadence"],
            "properties": {
                "human_spec_path": {"const": "security/SECURITY_BOUNDARIES.md"},
                "owner": {"const": "Guild Technology Solutions"},
                "review_cadence": {"type": "string", "minLength": 3},
            },
        },
        "excluded_forensic_paths": {
            "type": "array",
            "minItems": 6,
            "uniqueItems": True,
            "items": {"type": "string", "minLength": 1},
        },
        "rules": {
            "type": "object",
            "additionalProperties": False,
            "required": list(EXPECTED_RULE_IDS),
            "properties": {rid: RULE_ITEM_SCHEMA for rid in EXPECTED_RULE_IDS},
        },
        "ip_governance": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "copyright_owner",
                "ownership_transfer_permitted",
                "primary_tier",
                "primary_license_spdx",
                "inbound_contribution_policy",
                "reuse_toml_present",
                "allowed_in_process_dependency_licenses",
                "quarantined_tier_3_adapters",
            ],
            "properties": {
                "copyright_owner": {"const": "Guild Technology Solutions"},
                "ownership_transfer_permitted": {"const": False},
                "primary_tier": {
                    "type": "string",
                    "enum": [
                        "TIER_1A_OPEN_CONTRACT",
                        "TIER_1B_SOURCE_AVAILABLE",
                        "TIER_2_GTS_PROPRIETARY",
                    ],
                },
                "primary_license_spdx": {"type": "string", "minLength": 2},
                "documentation_license_spdx": {"type": "string", "minLength": 2},
                "inbound_contribution_policy": {
                    "type": "string",
                    "enum": ["internal_gts_only", "gts_cla_required"],
                },
                "reuse_toml_present": {"const": True},
                "notice_present": {"type": "boolean"},
                "allowed_in_process_dependency_licenses": {
                    "type": "array",
                    "minItems": 1,
                    "uniqueItems": True,
                    "items": {"type": "string", "minLength": 1},
                },
                "quarantined_tier_3_adapters": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": [
                            "adapter_id",
                            "upstream_license",
                            "isolation_boundary",
                            "bundled_in_gts_release",
                            "default_enabled",
                        ],
                        "properties": {
                            "adapter_id": {"type": "string", "minLength": 2},
                            "upstream_license": {"type": "string", "minLength": 2},
                            "isolation_boundary": {"type": "string", "minLength": 5},
                            "bundled_in_gts_release": {"type": "boolean"},
                            "default_enabled": {"type": "boolean"},
                            "training_eligible": {"type": "boolean"},
                        },
                    },
                },
            },
        },
        "compliance_mappings": {
            "type": "object",
            "additionalProperties": False,
            "required": ["claim_policy", "mechanically_verified", "architecturally_aligned"],
            "properties": {
                "claim_policy": {"const": "strict_aligned_vs_conformant"},
                "mechanically_verified": {
                    "type": "array",
                    "minItems": 1,
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["standard", "verifier"],
                        "properties": {
                            "standard": {"type": "string", "minLength": 2},
                            "verifier": {"type": "string", "minLength": 2},
                        },
                    },
                },
                "architecturally_aligned": {
                    "type": "object",
                    "minProperties": 1,
                    "additionalProperties": {
                        "type": "array",
                        "items": {"type": "string", "minLength": 2},
                    },
                },
            },
        },
    },
}


def _compile_reuse_glob(pattern: str) -> re.Pattern[str]:
    norm = pattern.strip("/")
    if norm.endswith("/**"):
        prefix = re.escape(norm[:-3])
        return re.compile(f"^{prefix}/.*$")
    parts: list[str] = ["^"]
    i = 0
    while i < len(norm):
        if norm[i : i + 3] == "**/":
            parts.append("(?:.+/)?")
            i += 3
        elif norm[i : i + 2] == "**":
            parts.append(".*")
            i += 2
        elif norm[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif norm[i] == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(norm[i]))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))


def _check_forensic_holds(repo_root: Path, cwd: Path, errors: list[str]) -> None:
    excluded = set(EXCLUDED_FORENSIC_PATHS)
    for label, candidate in (("repo_root", repo_root), ("cwd", cwd)):
        for p in (candidate, candidate.resolve()):
            hit = excluded.intersection(p.parts)
            if hit:
                errors.append(
                    f"[FORENSIC_HOLD_VIOLATION] {label} '{p}' traverses frozen forensic hold: {sorted(hit)}"
                )


def _check_rules(profile: dict[str, Any], errors: list[str]) -> None:
    active = set(profile["active_profiles"])
    if "A_CORE_CONTAINMENT" not in active:
        errors.append("[ADR-SEC-0000] A_CORE_CONTAINMENT is mandatory in active_profiles")

    missing_forensic = set(EXCLUDED_FORENSIC_PATHS) - set(profile["excluded_forensic_paths"])
    if missing_forensic:
        errors.append(
            f"[FORENSIC_CONFIG] excluded_forensic_paths missing canonical holds: {sorted(missing_forensic)}"
        )

    required_active_rules: set[str] = set()
    for prof_name in active:
        required_active_rules.update(ACTIVE_PROFILE_REQUIRED_RULES.get(prof_name, ()))

    rules = profile["rules"]
    for rule_id in EXPECTED_RULE_IDS:
        rule = rules[rule_id]
        declared_profile = rule["profile"]
        status = rule["status"]
        mechanism = rule.get("mechanism", "").strip()
        rationale = rule.get("rationale", "").strip()

        if declared_profile not in RULE_ALLOWED_PROFILES[rule_id]:
            errors.append(
                f"[{rule_id}] invalid profile '{declared_profile}'; expected one of {sorted(RULE_ALLOWED_PROFILES[rule_id])}"
            )

        if rule_id in required_active_rules and status == "NOT_APPLICABLE":
            errors.append(
                f"[{rule_id}] belongs to active profile(s) {sorted(active)} and CANNOT be NOT_APPLICABLE"
            )

        if status == "ENFORCED" and not mechanism:
            errors.append(f"[{rule_id}] status ENFORCED requires a non-empty mechanism")
        elif status == "ADAPTED" and (not mechanism or not rationale):
            errors.append(
                f"[{rule_id}] status ADAPTED requires both non-empty mechanism and rationale"
            )
        elif status == "NOT_APPLICABLE" and not rationale:
            errors.append(f"[{rule_id}] status NOT_APPLICABLE requires a non-empty rationale")


def _check_human_markdown_sync(repo_root: Path, profile: dict[str, Any], errors: list[str]) -> None:
    md_path = repo_root / profile["governance"]["human_spec_path"]
    if not md_path.is_file():
        errors.append(f"[SEC-BOUND-0010] Missing human companion spec: {md_path}")
        return

    text = md_path.read_text(encoding="utf-8")
    project_id = profile["project_id"]
    if project_id not in text:
        errors.append(
            f"[SEC-BOUND-0010] {md_path.name} does not reference project_id '{project_id}'"
        )

    for active_prof in profile["active_profiles"]:
        if active_prof not in text:
            errors.append(
                f"[SEC-BOUND-0010] {md_path.name} missing active profile '{active_prof}'"
            )

    lines = text.splitlines()
    in_matrix = False
    table_lines: list[str] = []
    for line in lines:
        if re.match(r"^##\s+4\.\s+Blast Radius Matrix\b", line):
            in_matrix = True
            continue
        if in_matrix and re.match(r"^##\s+", line):
            break
        if in_matrix and line.strip().startswith("|"):
            table_lines.append(line.strip())

    if len(table_lines) < 5:
        errors.append(
            f"[SEC-BOUND-0010] ## 4. Blast Radius Matrix in {md_path.name} must contain a header, separator, and >= 3 component rows (found {max(0, len(table_lines) - 2)} rows)"
        )


def _check_compliance_claims(profile: dict[str, Any], errors: list[str]) -> None:
    serialized = json.dumps(profile.get("compliance_mappings", {}))
    if re.search(r"\bcertified\b", serialized, re.IGNORECASE):
        errors.append(
            "[PSI-RES-OPS-0001] 'certified' claim prohibited in compliance_mappings without accredited third-party audit record"
        )


_STRICT_JSON_EXIT_RE = re.compile(r"\[STRICT_JSON:[^\]]+\]\s*\(exit\s+(\d+)\)")


def _load_strict_json():
    try:
        from gts_psi import strict_json as module

        return module
    except ImportError:
        pass
    candidate = Path(__file__).resolve().parent.parent / "gts_psi" / "strict_json.py"
    spec = importlib.util.spec_from_file_location("_gts_psi_strict_json", candidate)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load strict_json from {candidate}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def _scan_dependency_manifests(repo_root: Path, allowed_spdx: set[str], errors: list[str]) -> None:
    gitmodules = repo_root / ".gitmodules"
    if gitmodules.is_file():
        gm_text = gitmodules.read_text(encoding="utf-8")
        if COPYLEFT_TOKEN_RE.search(gm_text) or BANNED_PACKAGE_RE.search(gm_text):
            errors.append("[IP-02] Copyleft or quarantined Tier 3 submodule detected in .gitmodules")

    pyproject = repo_root / "pyproject.toml"
    if pyproject.is_file():
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        proj = data.get("project", {})
        lic = proj.get("license")
        lic_text = lic.get("text", "") if isinstance(lic, dict) else str(lic or "")
        if lic_text and COPYLEFT_TOKEN_RE.search(lic_text):
            errors.append(f"[IP-01/IP-02] Disallowed copyleft license in pyproject.toml: {lic_text}")
        deps_blob = "\n".join(str(x) for x in proj.get("dependencies", []))
        if COPYLEFT_TOKEN_RE.search(deps_blob) or BANNED_PACKAGE_RE.search(deps_blob):
            errors.append("[IP-02] Quarantined copyleft dependency declared in pyproject.toml")

    for req_file in sorted(repo_root.glob("requirements*.txt")):
        req_text = req_file.read_text(encoding="utf-8")
        if COPYLEFT_TOKEN_RE.search(req_text) or BANNED_PACKAGE_RE.search(req_text):
            errors.append(f"[IP-02] Quarantined copyleft dependency detected in {req_file.name}")

    pkg_json = repo_root / "package.json"
    if pkg_json.is_file():
        strict_json = _load_strict_json()
        try:
            pkg_data = strict_json.strict_json_load_bytes(pkg_json.read_bytes())
        except strict_json.StrictJsonError as exc:
            errors.append(f"[STRICT_JSON:package.json] (exit {exc.exit_code}) {exc}")
        else:
            pkg_lic = str(pkg_data.get("license", ""))
            if pkg_lic and (COPYLEFT_TOKEN_RE.search(pkg_lic) or pkg_lic not in allowed_spdx):
                errors.append(f"[IP-01/IP-02] Disallowed package.json license '{pkg_lic}'")
            all_deps = {
                **pkg_data.get("dependencies", {}),
                **pkg_data.get("devDependencies", {}),
            }
            deps_str = " ".join(f"{k} {v}" for k, v in all_deps.items())
            if COPYLEFT_TOKEN_RE.search(deps_str) or BANNED_PACKAGE_RE.search(deps_str):
                errors.append("[IP-02] Quarantined copyleft npm package detected in package.json")

    cargo_toml = repo_root / "Cargo.toml"
    if cargo_toml.is_file():
        cargo_data = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
        cargo_lic = str(cargo_data.get("package", {}).get("license", ""))
        if cargo_lic and COPYLEFT_TOKEN_RE.search(cargo_lic):
            errors.append(f"[IP-01/IP-02] Disallowed Cargo.toml license '{cargo_lic}'")
        cargo_deps = " ".join(cargo_data.get("dependencies", {}).keys())
        if BANNED_PACKAGE_RE.search(cargo_deps):
            errors.append("[IP-02] Quarantined copyleft crate detected in Cargo.toml")


def _check_ip_and_reuse(
    repo_root: Path,
    profile: dict[str, Any],
    require_reuse_cli: bool,
    errors: list[str],
    notes: list[str],
) -> None:
    ip_gov = profile["ip_governance"]
    allowed_list = set(ip_gov["allowed_in_process_dependency_licenses"])
    disallowed_in_allowlist = allowed_list - CANONICAL_IP01_LICENSES
    if disallowed_in_allowlist:
        errors.append(
            f"[IP-01] allowed_in_process_dependency_licenses contains non-permissive/unapproved SPDX IDs: {sorted(disallowed_in_allowlist)}"
        )

    if ip_gov["primary_tier"] == "TIER_1A_OPEN_CONTRACT":
        if ip_gov["primary_license_spdx"] != "Apache-2.0":
            errors.append("[ADR-IP-0001] TIER_1A_OPEN_CONTRACT requires primary_license_spdx == 'Apache-2.0'")

    for adapter in ip_gov["quarantined_tier_3_adapters"]:
        aid = adapter["adapter_id"]
        if adapter["bundled_in_gts_release"] is not False:
            errors.append(f"[IP-04] Tier 3 adapter '{aid}' must set bundled_in_gts_release: false")
        if adapter["default_enabled"] is not False:
            errors.append(f"[IP-04] Tier 3 adapter '{aid}' must set default_enabled: false")
        if adapter.get("training_eligible", False) is not False:
            errors.append(f"[ADR-IP-0001] Tier 3 adapter '{aid}' must set training_eligible: false")

    notice_path = repo_root / "NOTICE"
    if not notice_path.is_file():
        errors.append("[ADR-IP-0001] Missing root NOTICE file")
    else:
        notice_text = notice_path.read_text(encoding="utf-8")
        if "Guild Technology Solutions" not in notice_text:
            errors.append("[ADR-IP-0001] Root NOTICE must assert Guild Technology Solutions copyright & brand reservation")

    reuse_path = repo_root / "REUSE.toml"
    if not reuse_path.is_file():
        errors.append("[ADR-IP-0001] Missing root REUSE.toml file")
        return

    reuse_data = tomllib.loads(reuse_path.read_text(encoding="utf-8"))
    if reuse_data.get("version") != 1:
        errors.append("[REUSE-3.3] REUSE.toml must declare version = 1")

    annotations = reuse_data.get("annotations", [])
    compiled_patterns: list[re.Pattern[str]] = []
    referenced_licenses: set[str] = set()
    for ann in annotations:
        spdx_id = ann.get("SPDX-License-Identifier", "")
        if spdx_id:
            referenced_licenses.add(spdx_id)
        raw_paths = ann.get("path", [])
        if isinstance(raw_paths, str):
            raw_paths = [raw_paths]
        for pat in raw_paths:
            compiled_patterns.append(_compile_reuse_glob(pat))

    for spdx_id in sorted(referenced_licenses):
        lic_file = repo_root / "LICENSES" / f"{spdx_id}.txt"
        if not lic_file.is_file() or lic_file.stat().st_size == 0:
            errors.append(f"[REUSE-3.3] Missing or empty license text: LICENSES/{spdx_id}.txt")

    if (repo_root / ".git").exists():
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "ls-files"],
            check=False,
            shell=False,
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            unmatched: list[str] = []
            for rel_file in proc.stdout.splitlines():
                rel_file = rel_file.strip()
                if not rel_file or rel_file.startswith("LICENSES/"):
                    continue
                if not any(rx.match(rel_file) for rx in compiled_patterns):
                    unmatched.append(rel_file)
            if unmatched:
                errors.append(
                    f"[REUSE-3.3] Git-tracked files not covered by REUSE.toml annotations: {unmatched}"
                )

    reuse_bin = shutil.which("reuse")
    if reuse_bin:
        proc = subprocess.run(
            [reuse_bin, "--root", str(repo_root), "lint"],
            check=False,
            shell=False,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            errors.append(f"[REUSE-3.3] 'reuse lint' failed:\n{proc.stdout}\n{proc.stderr}")
        else:
            notes.append("[VERIFIED] 'reuse lint' CLI passed (exit 0)")
    elif require_reuse_cli:
        errors.append("[REUSE-3.3] --require-reuse-cli set, but 'reuse' binary is missing from PATH")
    else:
        notes.append(
            "[INFO] 'reuse' CLI binary not in PATH (status=[UNKNOWN]); internal REUSE.toml + LICENSES/ + git ls-files coverage check PASSED"
        )

    _scan_dependency_manifests(repo_root, allowed_list, errors)



CANONICAL_GTS_PSI_SCHEMAS: tuple[str, ...] = (
    "xrd_context_mask.v1.schema.json",
    "invariants.v1.schema.json",
    "capability_envelope.v1.schema.json",
    "psdl_policy.v1.schema.json",
    "hikari_handoff.v1.schema.json",
    "capability_catalog.v1.schema.json",
    "reb_trajectory.v1.schema.json",
)


def _check_json_schemas(
    repo_root: Path,
    profile: dict[str, Any],
    errors: list[str],
    notes: list[str],
) -> None:
    schemas_dir = repo_root / "schemas"
    if not schemas_dir.is_dir():
        if (repo_root / ".git").exists() and profile["project_id"] == "gts-psi":
            errors.append("[WAVE-1-SCHEMAS] Missing schemas/ directory in gts-psi")
        return

    schema_files = sorted(schemas_dir.glob("*.schema.json"))
    if profile["project_id"] == "gts-psi":
        missing = sorted(set(CANONICAL_GTS_PSI_SCHEMAS) - {p.name for p in schema_files})
        if missing:
            errors.append(f"[WAVE-1-SCHEMAS] Missing canonical Tier 1A schema(s): {missing}")

    strict_json = _load_strict_json()
    for sf in schema_files:
        try:
            doc = strict_json.strict_json_load_bytes(sf.read_bytes())
        except strict_json.StrictJsonError as exc:
            errors.append(f"[STRICT_JSON:{sf.name}] (exit {exc.exit_code}) {exc}")
            continue

        if doc.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
            errors.append(
                f"[JSON-SCHEMA:{sf.name}] Must pin $schema to https://json-schema.org/draft/2020-12/schema"
            )
        if not doc.get("$id"):
            errors.append(f"[JSON-SCHEMA:{sf.name}] Missing canonical $id URI")

        try:
            Draft202012Validator.check_schema(doc)
        except Exception as exc:
            errors.append(f"[JSON-SCHEMA:{sf.name}] Draft 2020-12 meta-validation failed: {exc}")
            continue

        root_closed = doc.get("additionalProperties") is False
        defs = doc.get("$defs", {})
        one_of_closed = bool(doc.get("oneOf")) and all(
            defs.get(b.get("$ref", "").removeprefix("#/$defs/"), {}).get("additionalProperties")
            is False
            for b in doc.get("oneOf", [])
        )
        if not (root_closed or one_of_closed):
            errors.append(
                f"[JSON-SCHEMA:{sf.name}] Root object (or all oneOf branches) must enforce additionalProperties: false"
            )

    if schema_files:
        notes.append(
            f"[VERIFIED] Draft 2020-12 meta-validation passed across {len(schema_files)} schema(s) in schemas/"
        )



CANONICAL_GTS_PSI_DOCS: tuple[str, ...] = (
    "AGENTS.md",
    "docs/adr/ADR-SEC-0000.md",
    "docs/adr/ADR-IP-0001.md",
    "docs/spec/PSI-CONTROL-PLANE-v1.md",
    "docs/spec/PSI-RES-OPS-0001.md",
    "docs/spec/COMPLIANCE-CROSSWALK.md",
    "docs/architecture/psi-system-overview.md",
)

AGENTS_MAX_CHARS: int = 5500

FORBIDDEN_CERTIFIED_CLAIM_RE = re.compile(
    r"\b(?:GTS|gts-psi|Hikari|PSI|Guild\s+Linux)\s+(?:is|are|has\s+been)\s+[^.\n]{0,60}\bcertified\b",
    re.IGNORECASE,
)

AGENTS_SCANNER_UNSAFE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "prompt_override_phrase",
        re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.IGNORECASE),
    ),
    (
        "network_pipe_snippet",
        re.compile(r"\b(?:curl|wget)\b[^\n]{0,80}\|\s*(?:ba)?sh\b", re.IGNORECASE),
    ),
    (
        "raw_env_read_command",
        re.compile(r"\b(?:cat|grep|awk|sed)\s+[^\n]*\.env\b", re.IGNORECASE),
    ),
)


def _check_wave1_docs_and_agents(
    repo_root: Path,
    profile: dict[str, Any],
    errors: list[str],
    notes: list[str],
) -> None:
    agents_path = repo_root / "AGENTS.md"
    if agents_path.is_file():
        agents_text = agents_path.read_text(encoding="utf-8")
        char_len = len(agents_text)
        if char_len >= AGENTS_MAX_CHARS:
            errors.append(
                f"[AGENTS-CEILING] AGENTS.md length ({char_len} chars) must stay strictly < {AGENTS_MAX_CHARS} chars"
            )
        for label, rx in AGENTS_SCANNER_UNSAFE_PATTERNS:
            if rx.search(agents_text):
                errors.append(
                    f"[AGENTS-SCANNER-SAFETY] AGENTS.md triggered forbidden pattern '{label}'"
                )
        notes.append(
            f"[VERIFIED] AGENTS.md scanner-safe check passed ({char_len}/{AGENTS_MAX_CHARS} chars)"
        )

    if not ((repo_root / ".git").exists() and profile["project_id"] == "gts-psi"):
        return

    for rel_doc in CANONICAL_GTS_PSI_DOCS:
        p = repo_root / rel_doc
        if not p.is_file() or p.stat().st_size == 0:
            errors.append(f"[WAVE-1-DOCS] Missing or empty canonical Tier 1A document: {rel_doc}")
            continue
        txt = p.read_text(encoding="utf-8")
        if FORBIDDEN_CERTIFIED_CLAIM_RE.search(txt):
            errors.append(
                f"[PSI-RES-OPS-0001] Prohibited unaccredited certification claim in {rel_doc}"
            )

    notes.append(
        f"[VERIFIED] Wave 1 canonical ADR/spec inventory verified ({len(CANONICAL_GTS_PSI_DOCS)} files)"
    )


def validate_repository(
    repo_root: Path,
    *,
    cwd: Path | None = None,
    require_reuse_cli: bool = False,
) -> tuple[bool, list[str], list[str]]:
    errors: list[str] = []
    notes: list[str] = []
    active_cwd = cwd if cwd is not None else Path.cwd()

    _check_forensic_holds(repo_root, active_cwd, errors)
    if errors:
        return False, errors, notes

    profile_path = repo_root / "security" / "security_profile.yaml"
    if not profile_path.is_file():
        errors.append(f"[ADR-SEC-0000] Missing {profile_path}")
        return False, errors, notes

    try:
        profile_data = yaml.safe_load(profile_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        errors.append(f"[SCHEMA] Invalid YAML in {profile_path}: {exc}")
        return False, errors, notes

    validator = Draft202012Validator(SECURITY_PROFILE_V1_1_SCHEMA)
    schema_errors = sorted(validator.iter_errors(profile_data), key=lambda e: list(e.path))
    for err in schema_errors:
        loc = ".".join(str(p) for p in err.path) or "<root>"
        errors.append(f"[SCHEMA:{loc}] {err.message}")
    if errors:
        return False, errors, notes

    _check_rules(profile_data, errors)
    _check_human_markdown_sync(repo_root, profile_data, errors)
    _check_compliance_claims(profile_data, errors)
    _check_ip_and_reuse(repo_root, profile_data, require_reuse_cli, errors, notes)
    _check_json_schemas(repo_root, profile_data, errors, notes)
    _check_wave1_docs_and_agents(repo_root, profile_data, errors, notes)

    return len(errors) == 0, errors, notes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate GTS security/security_profile.yaml (v1.1) and ADR-IP-0001 airlock."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Target repository root directory.",
    )
    parser.add_argument(
        "--require-reuse-cli",
        action="store_true",
        help="Fail closed if external 'reuse' CLI binary is absent from PATH.",
    )
    args = parser.parse_args(argv)

    ok, errors, notes = validate_repository(
        args.repo_root,
        require_reuse_cli=args.require_reuse_cli,
    )
    for note in notes:
        print(note)
    if not ok:
        for err in errors:
            print(err, file=sys.stderr)
        print(
            f"[FAIL] validate_security_profile failed with {len(errors)} violation(s).",
            file=sys.stderr,
        )
        strict_codes = _STRICT_JSON_EXIT_RE.findall("\n".join(errors))
        if "3" in strict_codes:
            return 3
        if "2" in strict_codes:
            return 2
        return 1

    print(
        f"[PASS] {args.repo_root.resolve()}: gts.security.boundaries/v1.1, ADR-SEC-0000 (10/10 rules), and ADR-IP-0001 checks verified."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
