"""Gate A/C tests for the Tier 1A XCP envelope and adapter capability manifest.

Both contracts are Draft 2020-12 JSON Schemas with closed objects.  The suite
asserts meta-validation, positive fixtures, and four fail-closed negative cases:
LLM_SCRIBE verified/accepted promotion, capability_equals_authority=true, a
non-post-quantum age1... recipient, and SILENT_DOWNGRADE on lattice violations.
"""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, ValidationError

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMAS_DIR = REPO_ROOT / "schemas"
VALID_DIR = REPO_ROOT / "tests" / "fixtures" / "valid"

SCHEMA_FIXTURE_PAIRS: tuple[tuple[str, str], ...] = (
    ("xcp_envelope.v1.schema.json", "xcp_envelope.valid.json"),
    (
        "xrd_adapter_capabilities.v1.schema.json",
        "xrd_adapter_capabilities.valid.json",
    ),
)

NON_PQ_RECIPIENT = "age1secp256k11qxhy3k9m2v8p4z7n1r6t0w5y2c8"


def _iter_object_schemas(node: object, path: str = "$"):
    """Yield (json_path, schema) for every object-valued schema node."""
    if isinstance(node, dict):
        if (
            node.get("type") == "object"
            or "additionalProperties" in node
        ) and node.get("additionalProperties") is not False:
            yield path, node
        for key, value in node.items():
            yield from _iter_object_schemas(value, f"{path}.{key}")
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _iter_object_schemas(value, f"{path}[{index}]")


class XcpSchemaTestSuite(unittest.TestCase):
    """Validates both Draft 2020-12 contracts and their fail-closed edges."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.schemas: dict[str, dict] = {}
        cls.validators: dict[str, Draft202012Validator] = {}
        for schema_name, _ in SCHEMA_FIXTURE_PAIRS:
            doc = json.loads(
                (SCHEMAS_DIR / schema_name).read_text(encoding="utf-8")
            )
            Draft202012Validator.check_schema(doc)
            cls.schemas[schema_name] = doc
            cls.validators[schema_name] = Draft202012Validator(doc)

    def _fixture(self, name: str) -> dict:
        return copy.deepcopy(
            json.loads((VALID_DIR / name).read_text(encoding="utf-8"))
        )

    def _assert_valid(self, schema_name: str, payload: dict) -> None:
        self.validators[schema_name].validate(payload)

    def _assert_rejected(self, schema_name: str, payload: dict) -> None:
        with self.assertRaises(ValidationError):
            self.validators[schema_name].validate(payload)

    def test_01_both_schemas_are_draft_2020_12_and_every_object_is_closed(self) -> None:
        self.assertEqual(set(self.schemas), {name for name, _ in SCHEMA_FIXTURE_PAIRS})
        for schema_name, doc in self.schemas.items():
            self.assertEqual(
                doc["$schema"],
                "https://json-schema.org/draft/2020-12/schema",
                schema_name,
            )
            self.assertEqual(doc["additionalProperties"], False, schema_name)
            for json_path, subschema in _iter_object_schemas(doc):
                self.assertEqual(
                    subschema.get("additionalProperties"),
                    False,
                    f"{schema_name}:{json_path} must set additionalProperties:false",
                )

    def test_02_positive_fixtures_validate_against_their_schemas(self) -> None:
        for schema_name, fixture_name in SCHEMA_FIXTURE_PAIRS:
            with self.subTest(schema=schema_name, fixture=fixture_name):
                self._assert_valid(schema_name, self._fixture(fixture_name))

    def test_03_negative_rejects_llm_scribe_verified_or_accepted_promotion(self) -> None:
        schema_name = "xcp_envelope.v1.schema.json"

        verified = self._fixture("xcp_envelope.valid.json")
        verified["writer_kind"] = "LLM_SCRIBE"
        verified["source_rank"] = "VERIFIED_LIVE_STATE"
        self._assert_rejected(schema_name, verified)

        accepted = self._fixture("xcp_envelope.valid.json")
        accepted["writer_kind"] = "LLM_SCRIBE"
        accepted["source_rank"] = "INFERENCE"
        accepted["status"] = "ACCEPTED"
        self._assert_rejected(schema_name, accepted)

        # The guard is fail-closed, not a blanket ban on LLM_SCRIBE: lower-rank,
        # non-accepted scribe output remains representable.
        scoped = self._fixture("xcp_envelope.valid.json")
        scoped["writer_kind"] = "LLM_SCRIBE"
        scoped["source_rank"] = "INFERENCE"
        scoped["status"] = "PROPOSED"
        self._assert_valid(schema_name, scoped)

    def test_04_negative_rejects_capability_equals_authority_true(self) -> None:
        schema_name = "xcp_envelope.v1.schema.json"
        doc = self._fixture("xcp_envelope.valid.json")
        doc["capability_equals_authority"] = True
        self._assert_rejected(schema_name, doc)

    def test_05_negative_rejects_non_post_quantum_age_recipients(self) -> None:
        schema_name = "xcp_envelope.v1.schema.json"

        string_form = self._fixture("xcp_envelope.valid.json")
        string_form["recipients"] = [NON_PQ_RECIPIENT]
        self._assert_rejected(schema_name, string_form)

        object_form = self._fixture("xcp_envelope.valid.json")
        object_form["recipients"] = [{"recipient": NON_PQ_RECIPIENT}]
        self._assert_rejected(schema_name, object_form)

    def test_06_negative_rejects_silent_lattice_downgrade(self) -> None:
        schema_name = "xrd_adapter_capabilities.v1.schema.json"

        root_form = self._fixture("xrd_adapter_capabilities.valid.json")
        root_form["on_lattice_violation"] = "SILENT_DOWNGRADE"
        self._assert_rejected(schema_name, root_form)

        nested_form = self._fixture("xrd_adapter_capabilities.valid.json")
        nested_form["capabilities"] = {
            "supports_kv_salt": True,
            "supports_prefix_cache": True,
            "strict_role_alternation": True,
            "supports_tool_tombstones": True,
            "enforces_ro_mounts": True,
            "enforces_net_unshare": True,
            "enforces_sha256_pins": True,
            "on_lattice_violation": "SILENT_DOWNGRADE",
        }
        self._assert_rejected(schema_name, nested_form)


class SchemaLoaderTestSuite(unittest.TestCase):
    """Gate A tests for the offline ``gts_psi`` schema loader.

    The loader must work with ``PYTHONPATH`` restricted to the ``gts-psi``
    package directory (no repository root, no installed dependencies) and
    must never let a caller mutate the parsed registry.
    """

    PACKAGE_DIR = REPO_ROOT / "gts_psi"
    # PYTHONPATH must point at the directory that *contains* the package.
    PYTHONPATH_DIR = REPO_ROOT
    BUNDLED_SCHEMAS = PACKAGE_DIR / "schemas"

    def _run_loader_subprocess(self, code: str, *, isolated: bool) -> subprocess.CompletedProcess[str]:
        # /usr/bin/python3 is the interpreter the release gate pins; the
        # sys.executable shim may not honour a scrubbed environment under -S.
        python = Path("/usr/bin/python3")
        if not python.is_file():
            python = Path(sys.executable)
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "PYTHONPATH": str(self.PYTHONPATH_DIR),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        if isolated:
            # -S disables site-packages: proves the loader is stdlib-only.
            return subprocess.run(
                [str(python), "-B", "-S", "-c", code],
                cwd="/tmp",
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        return subprocess.run(
            [str(python), "-B", "-c", code],
            cwd="/tmp",
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    def test_07_load_schema_accepts_logical_and_on_disk_names(self) -> None:
        import gts_psi

        logical = gts_psi.load_schema("xcp_envelope.v1")
        on_disk = gts_psi.load_schema("xcp_envelope.v1.schema.json")
        dsse = gts_psi.load_schema("dsse_envelope.v3")

        self.assertEqual(logical, on_disk)
        self.assertEqual(logical["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertEqual(logical["properties"]["verb"]["enum"][0], "xcp.resolve")
        self.assertIn("schema_version", logical["required"])
        self.assertEqual(dsse["properties"]["monotonic_epoch"]["type"], "integer")
        self.assertEqual(dsse["properties"]["schema_version"]["const"], "gts.psi.dsse_envelope/v3.0")
        self.assertEqual(dsse["properties"]["signatures"]["minItems"], 2)
        self.assertIn("sig_role", dsse["properties"]["signatures"]["items"]["required"])

    def test_08_load_schema_returns_deep_copy(self) -> None:
        import gts_psi

        first = gts_psi.load_schema("xcp_envelope.v1")
        first["properties"]["verb"]["enum"].append("tampered.verb")
        first["required"] = []

        second = gts_psi.load_schema("xcp_envelope.v1")
        self.assertNotIn("tampered.verb", second["properties"]["verb"]["enum"])
        self.assertEqual(len(second["required"]), 9)

    def test_09_load_schema_rejects_unknown_names_and_paths(self) -> None:
        import gts_psi

        with self.assertRaises(FileNotFoundError):
            gts_psi.load_schema("does_not_exist.v9")
        with self.assertRaises(ValueError):
            gts_psi.load_schema("../../etc/passwd")
        with self.assertRaises(ValueError):
            gts_psi.load_schema("/etc/passwd")
        with self.assertRaises(ValueError):
            gts_psi.load_schema("   ")

    def test_10_loader_works_with_pythonpath_restricted_to_package(self) -> None:
        code = (
            "import importlib.util, json\n"
            "import gts_psi\n"
            "out = {\n"
            "  'same': gts_psi.load_schema('xcp_envelope.v1')"
            " == gts_psi.load_schema('xcp_envelope.v1.schema.json'),\n"
            "  'draft': gts_psi.load_schema('xcp_envelope.v1')['$schema'],\n"
            "  'verb': gts_psi.load_schema('xcp_envelope.v1')"
            "['properties']['verb']['enum'][0],\n"
            "  'dsse_epoch': gts_psi.load_schema('dsse_envelope.v3')"
            "['properties']['monotonic_epoch']['type'],\n"
            "  'schemas_dir': str(gts_psi.get_schemas_dir()),\n"
            "  'src_importable': importlib.util.find_spec('src') is not None,\n"
            "  'repo_root_importable': importlib.util.find_spec('gts_psi') is not None,\n"
            "}\n"
            "print(json.dumps(out))\n"
        )
        proc = self._run_loader_subprocess(code, isolated=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["same"])
        self.assertEqual(
            payload["draft"], "https://json-schema.org/draft/2020-12/schema"
        )
        self.assertEqual(payload["verb"], "xcp.resolve")
        self.assertEqual(payload["dsse_epoch"], "integer")
        # The child runs with cwd=/tmp and only the package on PYTHONPATH, so
        # neither the repository root nor a legacy ``src`` package may leak in.
        self.assertFalse(payload["src_importable"])
        schemas_dir = Path(payload["schemas_dir"])
        self.assertTrue(schemas_dir.is_dir())
        for name in ("xcp_envelope.v1.schema.json", "dsse_envelope.v3.schema.json"):
            self.assertTrue((schemas_dir / name).is_file(), name)

    def test_11_bundled_schemas_match_repo_schemas(self) -> None:
        bundled = {p.name: p.read_bytes() for p in self.BUNDLED_SCHEMAS.glob("*.json")}
        upstream = {p.name: p.read_bytes() for p in (REPO_ROOT / "schemas").glob("*.json")}
        self.assertEqual(bundled, upstream)
        self.assertIn("xcp_envelope.v1.schema.json", bundled)
        self.assertIn("dsse_envelope.v3.schema.json", bundled)


if __name__ == "__main__":
    unittest.main()