# SPDX-FileCopyrightText: 2026 Guild Technology Solutions
# SPDX-License-Identifier: Apache-2.0
"""SPEC-RB-04 — Strict JSON loader & validate_security_profile integration tests."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

PKG_ROOT = Path(__file__).resolve().parent.parent
if str(PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(PKG_ROOT))

from gts_psi import strict_json  # noqa: E402


def test_accepts_clean_nested_json_within_depth_budget() -> None:
    node: object = {"leaf": "ok"}
    for _ in range(31):  # total container depth = 32
        node = [node]
    raw = strict_json.json.dumps(node).encode("utf-8")  # type: ignore[attr-defined]
    parsed = strict_json.strict_json_load_bytes(raw)
    assert isinstance(parsed, list)


def test_rejects_duplicate_object_keys_exit_3() -> None:
    payload = b'{"policy": {"mode": "deny", "mode": "allow"}}'
    with pytest.raises(strict_json.StrictJsonError) as exc_info:
        strict_json.strict_json_load_bytes(payload)
    assert exc_info.value.exit_code == 3


@pytest.mark.parametrize("cp", ["\u202a", "\u202e", "\u2066", "\u2069"])
def test_rejects_trojan_source_bidi_codepoints_exit_3(cp: str) -> None:
    payload = f'{{"note": "safe{cp}spoof"}}'.encode("utf-8")
    with pytest.raises(strict_json.StrictJsonError) as exc_info:
        strict_json.strict_json_load_bytes(payload)
    assert exc_info.value.exit_code == 3


def test_rejects_nesting_depth_over_32_exit_2() -> None:
    node: object = {"leaf": 1}
    for _ in range(32):  # total container depth = 33
        node = [node]
    payload = ("[" * 33 + "1" + "]" * 33).encode("utf-8")
    with pytest.raises(strict_json.StrictJsonError) as exc_info:
        strict_json.strict_json_load_bytes(payload)
    assert exc_info.value.exit_code == 2


def test_rejects_payload_over_1mib_exit_2() -> None:
    oversized = b'{"blob": "' + (b"x" * (1_048_576 + 64)) + b'"}'
    with pytest.raises(strict_json.StrictJsonError) as exc_info:
        strict_json.strict_json_load_bytes(oversized)
    assert exc_info.value.exit_code == 2


def test_rejects_invalid_utf8_exit_3() -> None:
    with pytest.raises(strict_json.StrictJsonError) as exc_info:
        strict_json.strict_json_load_bytes(b'{"bad": "\xff\xfe"}')
    assert exc_info.value.exit_code == 3


def test_validate_security_profile_cli_propagates_strict_json_exit_codes(tmp_path: Path) -> None:
    repo = tmp_path / "gts-psi-clone"
    shutil.copytree(PKG_ROOT / "security", repo / "security")
    shutil.copytree(PKG_ROOT / "LICENSES", repo / "LICENSES")
    shutil.copy2(PKG_ROOT / "NOTICE", repo / "NOTICE")
    shutil.copy2(PKG_ROOT / "REUSE.toml", repo / "REUSE.toml")
    shutil.copytree(PKG_ROOT / "schemas", repo / "schemas")

    # Duplicate-key schema -> CLI exit 3
    (repo / "schemas" / "poison.schema.json").write_bytes(
        b'{"$schema": "https://json-schema.org/draft/2020-12/schema", "a": 1, "a": 2}'
    )
    res_dup = subprocess.run(
        [sys.executable, "-B", str(PKG_ROOT / "tools/validate_security_profile.py"), "--repo-root", str(repo)],
        shell=False,
        text=True,
        capture_output=True,
        check=False,
    )
    assert res_dup.returncode == 3
    assert "[STRICT_JSON:poison.schema.json]" in res_dup.stderr

    # Depth > 32 schema -> CLI exit 2
    (repo / "schemas" / "poison.schema.json").write_bytes(
        b"[" * 33 + b"1" + b"]" * 33
    )
    res_depth = subprocess.run(
        [sys.executable, "-B", str(PKG_ROOT / "tools/validate_security_profile.py"), "--repo-root", str(repo)],
        shell=False,
        text=True,
        capture_output=True,
        check=False,
    )
    assert res_depth.returncode == 2
    assert "[STRICT_JSON:poison.schema.json]" in res_depth.stderr
