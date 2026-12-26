# SPDX-FileCopyrightText: 2026 Guild Technology Solutions
# SPDX-License-Identifier: Apache-2.0
"""Packaging gates for the Tier 1A ``gts-psi`` distribution.

Proves the package is offline-installable with ``setuptools.build_meta`` and
that a fresh install carries its own ``schemas/`` directory (so
``load_schema`` works from any working directory without a checkout).

The build happens in a temporary copy of the package so the source tree is
never polluted with ``build/``/``*.egg-info`` artifacts (which would also
break ``reuse lint``).
"""

from __future__ import annotations

import json
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
PYTHON = Path(sys.executable)

_IGNORE = shutil.ignore_patterns(
    ".git",
    "build",
    "dist",
    "*.egg-info",
    "__pycache__",
    "*.py[cod]",
    ".pytest_cache",
)


def _child_env(**extra: str) -> dict[str, str]:
    env: dict[str, str] = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    env.update(extra)
    return env


class OfflineInstallTest(unittest.TestCase):
    def test_offline_install_with_no_deps_and_no_build_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            source = tmp_path / "src"
            shutil.copytree(REPO_ROOT, source, ignore=_IGNORE)
            target = tmp_path / "site"

            install = subprocess.run(
                [
                    str(PYTHON),
                    "-m",
                    "pip",
                    "install",
                    "--no-deps",
                    "--no-build-isolation",
                    "--no-index",
                    "--target",
                    str(target),
                    str(source),
                ],
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
            self.assertEqual(
                install.returncode,
                0,
                f"offline install failed:\n{install.stdout[-2000:]}\n{install.stderr[-2000:]}",
            )
            # The build must not have leaked into the working tree.
            self.assertFalse((REPO_ROOT / "build").exists())
            self.assertFalse((REPO_ROOT / "gts_psi.egg-info").exists())

            code = (
                "import json, gts_psi\n"
                "out = {\n"
                "  'version': gts_psi.__version__,\n"
                "  'dir': str(gts_psi.get_schemas_dir()),\n"
                "  'xcp': gts_psi.load_schema('xcp_envelope.v1')['title'],\n"
                "  'dsse': gts_psi.load_schema('dsse_envelope.v3')['title'],\n"
                "  'suffix': gts_psi.load_schema('xcp_envelope.v1.schema.json')"
                " == gts_psi.load_schema('xcp_envelope.v1'),\n"
                "}\n"
                "print(json.dumps(out))\n"
            )
            run = subprocess.run(
                [str(PYTHON), "-B", "-c", code],
                cwd="/tmp",
                env=_child_env(PYTHONPATH=str(target)),
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(run.returncode, 0, run.stderr)
            payload = json.loads(run.stdout)
            self.assertEqual(payload["version"], "0.2.0b2")
            self.assertTrue(payload["suffix"])
            self.assertTrue(payload["dir"].startswith(str(target)))
            self.assertIn("gts_psi/schemas", payload["dir"])
            self.assertIn("XCP", payload["xcp"].upper())
            self.assertIn("DSSE", payload["dsse"].upper())


if __name__ == "__main__":
    unittest.main()
