# SPDX-FileCopyrightText: 2026 Guild Technology Solutions
# SPDX-License-Identifier: Apache-2.0
"""Atheris fuzz harness for Tier 1A Draft 2020-12 JSON Schema wire contracts.

Run standalone with Google Atheris (Apache-2.0):
    python3 tests/fuzz/fuzz_schemas.py -runs=10000
"""

from __future__ import annotations

import json
import pathlib
import sys

import atheris
from jsonschema import Draft202012Validator, ValidationError

SCHEMA_DIR = pathlib.Path(__file__).resolve().parents[2] / "schemas"
VALIDATORS: list[Draft202012Validator] = []


def _load_validators() -> list[Draft202012Validator]:
    validators: list[Draft202012Validator] = []
    for schema_path in sorted(SCHEMA_DIR.glob("*.schema.json")):
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        validators.append(Draft202012Validator(schema))
    return validators


def test_one_input(data: bytes) -> None:
    if not VALIDATORS:
        return
    fdp = atheris.FuzzedDataProvider(data)
    validator = VALIDATORS[fdp.ConsumeIntInRange(0, len(VALIDATORS) - 1)]
    raw_text = fdp.ConsumeUnicodeNoSurrogates(4096)
    try:
        candidate = json.loads(raw_text)
    except (ValueError, RecursionError):
        return

    try:
        validator.validate(candidate)
    except ValidationError:
        return

    # Any accepted payload MUST survive strict canonical JSON re-serialization
    reserialized = json.loads(json.dumps(candidate, sort_keys=True))
    validator.validate(reserialized)


def main() -> None:
    global VALIDATORS
    VALIDATORS = _load_validators()
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
