# SPDX-FileCopyrightText: 2026 Guild Technology Solutions
# SPDX-License-Identifier: Apache-2.0
"""Descriptor contract and fail-closed validation for a standalone hikari-native harness.

The descriptor is declarative: it carries no key material and no secrets. Validation
enforces the security envelope from ADR-SEC-0000 / ADR-IP-0001 and refuses any
descriptor that touches a frozen forensic hold, enables training or federation, or
relies on shell interpolation.

Pure stdlib. Run with ``python3 -B`` and ``shell=False`` argument arrays.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "gts.hikari.native_harness.v1"
DIGEST_PATTERN = re.compile(r"^[0-9a-f]{64}$")
SUITE_PATTERN = re.compile(r"^0x[0-9a-f]{2,4}$")

# Frozen forensic holds and recovery paths that must never appear in a descriptor.
FROZEN_HOLD_NAMES: tuple[str, ...] = (
    "F02",
    "F05",
    "F07",
    "F08",
    "native",
    "Hikari-Hermes-Pilot",
    "CODEX-UNREBASED-HOLD",
    "-recovery1",
)

DEFAULT_MAX_PLAIN_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_WRAPPED_KEY_BYTES = 16 * 1024


class NativeHarnessError(ValueError):
    """A descriptor violates the contract; never coerced into a pass."""


def _require_mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise NativeHarnessError(f"{label}: must be an object")
    return value


def _check_frozen_holds(*paths: str) -> list[str]:
    violations: list[str] = []
    for raw in paths:
        if not isinstance(raw, str):
            violations.append(f"frozen_hold_paths entry must be a string, got {raw!r}")
            continue
        parts = Path(raw).parts
        if any(part in FROZEN_HOLD_NAMES for part in parts):
            violations.append(f"frozen forensic hold referenced: {raw!r}")
        if ".." in Path(raw).parts:
            violations.append(f"path traversal in frozen_hold_paths: {raw!r}")
    return violations


def validate_descriptor(descriptor: Any) -> list[str]:
    """Return a list of contract violations; empty means conformant.

    The function is total: it never raises on malformed input, it returns errors
    so callers can aggregate and fail closed.
    """
    if not isinstance(descriptor, dict):
        return ["descriptor: top level must be an object"]

    errors: list[str] = []

    if descriptor.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"schema_version must be {SCHEMA_VERSION!r}")

    harness_id = descriptor.get("harness_id")
    if not isinstance(harness_id, str) or not harness_id:
        errors.append("harness_id must be a non-empty string")

    execution = _require_mapping(descriptor.get("execution"), "execution")
    for field, expected in (
        ("execution_mode", "hikari_native"),
        ("bundled_in_gts_release", False),
        ("default_enabled", False),
        ("out_of_process", True),
        ("loopback_only", True),
        ("allow_llm_verified_promotion", False),
        ("training_eligible", False),
    ):
        if execution.get(field) != expected:
            errors.append(f"execution.{field} must be {expected!r}, got {execution.get(field)!r}")

    boundaries = _require_mapping(descriptor.get("boundaries"), "boundaries")
    for field, expected in (
        ("stage_3_federation_enabled", False),
        ("training_unlocked", False),
        ("shell_interpolation", False),
        ("argument_style", "argv_array"),
    ):
        if boundaries.get(field) != expected:
            errors.append(f"boundaries.{field} must be {expected!r}, got {boundaries.get(field)!r}")

    frozen = boundaries.get("frozen_hold_paths")
    if not isinstance(frozen, list):
        errors.append("boundaries.frozen_hold_paths must be an array")
        frozen = []
    elif frozen:
        errors.append("boundaries.frozen_hold_paths must be empty for a standalone harness")
    errors.extend(_check_frozen_holds(*[item for item in frozen if isinstance(item, str)]))

    pins = descriptor.get("capability_pins")
    if not isinstance(pins, list) or not pins:
        errors.append("capability_pins must be a non-empty array")
        pins = []
    for index, pin in enumerate(pins):
        label = f"capability_pins[{index}]"
        pin_map = _require_mapping(pin, label)
        for field in ("harness_id", "server_id", "capability_uri"):
            if not isinstance(pin_map.get(field), str) or not pin_map[field]:
                errors.append(f"{label}.{field} must be a non-empty string")
        digest = pin_map.get("sha256_digest")
        if not isinstance(digest, str) or not DIGEST_PATTERN.fullmatch(digest):
            errors.append(f"{label}.sha256_digest must be 64 lowercase hex characters")

    agility = _require_mapping(descriptor.get("algorithmic_agility"), "algorithmic_agility")
    for field, pattern in (
        ("kem_suites", SUITE_PATTERN),
        ("signature_suites", None),
        ("aead_suites", None),
    ):
        value = agility.get(field)
        if not isinstance(value, list) or not value:
            errors.append(f"algorithmic_agility.{field} must be a non-empty array")
            continue
        for item in value:
            if not isinstance(item, str):
                errors.append(f"algorithmic_agility.{field} entries must be strings")
                continue
            if pattern is not None and not pattern.fullmatch(item):
                errors.append(f"algorithmic_agility.{field} has malformed suite id {item!r}")

    limits = _require_mapping(descriptor.get("resource_limits"), "resource_limits")
    max_plain = limits.get("max_plain_bytes")
    max_wrapped = limits.get("max_wrapped_key_bytes")
    if not isinstance(max_plain, int) or isinstance(max_plain, bool):
        errors.append("resource_limits.max_plain_bytes must be an integer")
    elif not (1 <= max_plain <= DEFAULT_MAX_PLAIN_BYTES):
        errors.append(
            f"resource_limits.max_plain_bytes out of bounds (1..{DEFAULT_MAX_PLAIN_BYTES})"
        )
    if not isinstance(max_wrapped, int) or isinstance(max_wrapped, bool):
        errors.append("resource_limits.max_wrapped_key_bytes must be an integer")
    elif not (1 <= max_wrapped <= DEFAULT_MAX_WRAPPED_KEY_BYTES):
        errors.append(
            "resource_limits.max_wrapped_key_bytes out of bounds "
            f"(1..{DEFAULT_MAX_WRAPPED_KEY_BYTES})"
        )

    unknown = sorted(set(descriptor) - {
        "schema_version",
        "harness_id",
        "display_name",
        "execution",
        "boundaries",
        "capability_pins",
        "algorithmic_agility",
        "resource_limits",
    })
    if unknown:
        errors.append(f"unsupported descriptor fields: {', '.join(unknown)}")

    return errors


def load_descriptor(path: Path) -> dict[str, Any]:
    """Load and return a descriptor object, refusing paths and non-objects."""
    resolved = Path(path)
    if resolved.is_dir():
        raise NativeHarnessError(f"descriptor path is a directory: {resolved}")
    try:
        descriptor = json.loads(resolved.read_text(encoding="utf-8"))
    except OSError as exc:
        raise NativeHarnessError(f"cannot read descriptor {resolved}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise NativeHarnessError(f"descriptor {resolved} is not valid JSON: {exc}") from exc
    if not isinstance(descriptor, dict):
        raise NativeHarnessError(f"descriptor {resolved}: top level must be an object")
    return descriptor


def validate_descriptor_file(path: Path) -> list[str]:
    """Convenience wrapper: load then validate."""
    return validate_descriptor(load_descriptor(Path(path)))