# SPDX-FileCopyrightText: 2026 Guild Technology Solutions
# SPDX-License-Identifier: Apache-2.0
"""Tier 1A (Apache-2.0) Psi protocol schema loading.

This package is the zero-dependency, offline-installable face of the Tier 1A
XCP/DSSE contract set.  It ships a private copy of ``schemas/`` so that an
installed wheel works from any working directory with no repository checkout
and no network access.

Public API::

    >>> import gts_psi
    >>> schema = gts_psi.load_schema("xcp_envelope.v1")
    >>> schema["$schema"]
    'https://json-schema.org/draft/2020-12/schema'
    >>> gts_psi.get_schemas_dir().is_dir()
    True

``load_schema`` accepts both the logical name (``"xcp_envelope.v1"``) and the
on-disk name (``"xcp_envelope.v1.schema.json"``).  It returns a deep copy so
callers cannot mutate the process-wide registry by accident.
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from typing import Any

__all__ = [
    "__version__",
    "get_schemas_dir",
    "load_schema",
    "validate_security_profile",
]

__version__ = "0.2.0b2"

#: Suffixes stripped when resolving a logical schema name to a file.
_SCHEMA_SUFFIXES: tuple[str, ...] = (".schema.json", ".json")

#: Cache of parsed schemas, keyed by resolved absolute path.
_SCHEMA_CACHE: dict[str, dict[str, Any]] = {}


def _package_dir() -> Path:
    """Return the directory containing this module's ``__init__.py``."""
    return Path(__file__).resolve().parent


def _candidate_schema_dirs() -> list[Path]:
    """Return candidate ``schemas/`` directories in precedence order."""
    package_dir = _package_dir()
    candidates: list[Path] = []

    override = os.environ.get("GTS_PSI_SCHEMAS_DIR")
    if override:
        candidates.append(Path(override).expanduser())

    # Bundled inside the installed package (wheel/sdist parity).
    candidates.append(package_dir / "schemas")
    # Source checkout: <pkg root>/gts_psi/__init__.py -> <pkg root>/schemas.
    candidates.append(package_dir.parent / "schemas")
    # Last resort: caller-supplied working directory.
    candidates.append(Path.cwd() / "schemas")

    return candidates


def get_schemas_dir() -> Path:
    """Return the directory holding the XCP/DSSE JSON Schemas.

    Resolution order: ``$GTS_PSI_SCHEMAS_DIR``, the bundled ``schemas/``
    directory inside the installed package, the source-checkout ``schemas/``
    directory, and finally ``./schemas`` relative to the current working
    directory.  Raises :class:`FileNotFoundError` when no candidate exists.

    The returned path is absolute and is guaranteed to be a directory when
    this function returns without raising.
    """
    seen: set[Path] = set()
    for candidate in _candidate_schema_dirs():
        resolved = candidate.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        if resolved.is_dir():
            return resolved
    raise FileNotFoundError(
        "gts_psi: could not locate a schemas/ directory; looked in: "
        + ", ".join(str(c) for c in _candidate_schema_dirs())
    )


def _normalise_name(name: str) -> str:
    """Map a logical or on-disk schema name to its stem."""
    if not isinstance(name, str):
        raise TypeError(f"load_schema() expects str, got {type(name).__name__}")
    key = name.strip()
    if not key:
        raise ValueError("load_schema() requires a non-empty schema name")
    if key.startswith(("/", "~/")) or ".." in Path(key).parts:
        # Fail closed: schema names are identifiers, never paths.
        raise ValueError(f"load_schema() refuses non-identifier name: {name!r}")
    for suffix in _SCHEMA_SUFFIXES:
        if key.endswith(suffix):
            key = key[: -len(suffix)]
            break
    if not key:
        raise ValueError(f"load_schema() name is empty after normalisation: {name!r}")
    return key


def _schema_path(name: str) -> Path:
    """Resolve ``name`` to an existing schema file, or raise."""
    schemas_dir = get_schemas_dir()
    stem = _normalise_name(name)
    candidate = schemas_dir / f"{stem}.schema.json"
    if candidate.is_file():
        return candidate
    # Tolerate a caller passing a bare file name that already exists.
    alt = schemas_dir / f"{stem}.json"
    if alt.is_file():
        return alt
    available = sorted(p.name for p in schemas_dir.glob("*.schema.json"))
    raise FileNotFoundError(
        f"gts_psi: schema {name!r} not found under {schemas_dir}; "
        f"available schemas: {', '.join(available)}"
    )


def load_schema(name: str) -> dict[str, Any]:
    """Load and return a JSON Schema document by logical or on-disk name.

    Parameters
    ----------
    name:
        Either ``"<stem>"`` (e.g. ``"xcp_envelope.v1"``) or the on-disk
        filename (e.g. ``"xcp_envelope.v1.schema.json"``).  A trailing
        ``.json`` is also tolerated.

    Returns
    -------
    dict
        A deep copy of the parsed schema.  The document must be a JSON
        object; non-object documents raise :class:`ValueError`.

    Raises
    ------
    TypeError
        If ``name`` is not a string.
    ValueError
        If ``name`` is empty or looks like a filesystem path.
    FileNotFoundError
        If no such schema exists in the resolved schemas directory.
    json.JSONDecodeError
        If the on-disk document is not valid JSON (should not happen for
        shipped schemas).
    """
    path = _schema_path(name)
    cached = _SCHEMA_CACHE.get(str(path))
    if cached is None:
        with path.open("r", encoding="utf-8") as handle:
            document = json.load(handle)
        if not isinstance(document, dict):
            raise ValueError(f"gts_psi: schema {path} is not a JSON object")
        cached = document
        _SCHEMA_CACHE[str(path)] = document
    return copy.deepcopy(cached)


def __getattr__(name: str) -> Any:
    """Lazily re-export the fail-closed security-profile validator.

    ``tools/validate_security_profile.py`` requires third-party modules
    (``jsonschema``/``yaml``) that are deliberately not dependencies of this
    zero-dependency package.  The wrapper therefore resolves the tool on
    first attribute access instead of at import time, so ``import gts_psi``
    always works in a bare offline environment.
    """
    if name == "validate_security_profile":
        from . import validate_security_profile as wrapper

        return wrapper
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
