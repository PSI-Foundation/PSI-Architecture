# SPDX-FileCopyrightText: 2026 Guild Technology Solutions
# SPDX-License-Identifier: Apache-2.0
"""Clean wrapper/re-export for the fail-closed security-profile validator.

The canonical implementation lives at ``tools/validate_security_profile.py``
(alongside ``security/security_profile.yaml``).  This module delegates to it
so callers can use either::

    from gts_psi.validate_security_profile import main, validate_repository
    from gts_psi import validate_security_profile

The tool imports ``jsonschema``/``yaml``, which are *not* dependencies of this
zero-dependency package.  Import of this module therefore never pulls them in;
the tool is loaded on first attribute access (``__getattr__``) or when
``main()``/``validate_repository()`` is called.

In an installed wheel the ``tools/`` directory is not shipped; the wrapper
then raises a clear :class:`ImportError` rather than silently skipping the
security gate.  Install from a source checkout (or use ``pip install -e``)
when you need the validator through the package namespace.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

__all__ = [
    "EXCLUDED_FORENSIC_PATHS",
    "TOOL_FILENAME",
    "load_tool",
    "main",
    "validate_repository",
]

TOOL_FILENAME = "validate_security_profile.py"
EXCLUDED_FORENSIC_PATHS: tuple[str, ...] = (
    "F02",
    "F05",
    "F07",
    "F08",
    "native",
    "Hikari-Hermes-Pilot",
)

_TOOL_MODULE_NAME = "_gts_psi_tool_validate_security_profile"
_TOOL: Any | None = None


def _source_root() -> Path:
    """Return the repository root that contains ``tools/`` (if any)."""
    return Path(__file__).resolve().parent.parent


def _candidate_tool_paths() -> list[Path]:
    root = _source_root()
    candidates = [
        root / "tools" / TOOL_FILENAME,
        Path.cwd() / "tools" / TOOL_FILENAME,
    ]
    # De-duplicate while preserving order.
    seen: set[Path] = set()
    unique: list[Path] = []
    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique.append(candidate)
    return unique


def load_tool() -> Any:
    """Load and return the canonical validator module, cached.

    Raises
    ------
    ImportError
        If ``tools/validate_security_profile.py`` cannot be located.
    """
    global _TOOL
    if _TOOL is not None:
        return _TOOL

    errors: list[str] = []
    for path in _candidate_tool_paths():
        if not path.is_file():
            errors.append(f"missing: {path}")
            continue
        spec = importlib.util.spec_from_file_location(_TOOL_MODULE_NAME, path)
        if spec is None or spec.loader is None:
            errors.append(f"unloadable: {path}")
            continue
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        try:
            spec.loader.exec_module(module)
        except (OSError, ImportError, AttributeError, SyntaxError, ValueError) as exc:
            sys.modules.pop(spec.name, None)
            errors.append(f"{path}: {exc}")
            continue
        _TOOL = module
        return module

    raise ImportError(
        "gts_psi.validate_security_profile: cannot load the canonical validator "
        f"tools/{TOOL_FILENAME} ({'; '.join(errors) or 'not found'}). "
        "Install from a source checkout (pip install -e .) or run the tool "
        "directly with python3 tools/validate_security_profile.py."
    )


def __getattr__(name: str) -> Any:
    """Delegate any other attribute to the canonical validator module."""
    if name.startswith("__"):
        raise AttributeError(name)
    return getattr(load_tool(), name)


def main(argv: list[str] | None = None) -> int:
    """Run the canonical validator CLI and return its process exit code."""
    return int(load_tool().main(argv))


def validate_repository(repo_root: str | Path, *args: Any, **kwargs: Any) -> Any:
    """Delegate to ``validate_security_profile.validate_repository``.

    The canonical tool types its first argument as :class:`pathlib.Path`
    (its CLI already converts); accept strings too so callers never have to
    remember the difference.
    """
    return load_tool().validate_repository(Path(repo_root), *args, **kwargs)


def __dir__() -> list[str]:
    try:
        return sorted(set(globals()) | set(dir(load_tool())))
    except ImportError:
        return sorted(globals())
